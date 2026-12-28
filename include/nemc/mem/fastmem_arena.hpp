// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "nemc/common/types.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <vector>

namespace nemc::mem {

enum class Prot : std::uint32_t {
    None = 0,
    Read = 1 << 0,
    Write = 1 << 1,
    Exec = 1 << 2,
    RW = Read | Write,
    RX = Read | Exec,
};

constexpr Prot operator|(Prot a, Prot b) noexcept {
    return static_cast<Prot>(static_cast<std::uint32_t>(a) | static_cast<std::uint32_t>(b));
}

constexpr bool HasProt(Prot flags, Prot bit) noexcept {
    return (static_cast<std::uint32_t>(flags) & static_cast<std::uint32_t>(bit)) != 0;
}

struct MappingRecord {
    GuestAddr base = 0;
    std::uint64_t size = 0;
    Prot prot = Prot::None;
    bool ever_exec = false;
};

// 0-offset 1:1 Host-direct low-47-bit virtual address arena (fastmem_pointer = nullptr).
// Guarantees GuestAddr == reinterpret_cast<uintptr_t>(host_ptr) so Host Thunks (ANGLE/zlib/I/O)
// can dereference Guest pointers directly with zero copy, while strictly enforcing W^X.
class FastmemArena {
public:
    FastmemArena() noexcept;
    ~FastmemArena();

    FastmemArena(const FastmemArena&) = delete;
    FastmemArena& operator=(const FastmemArena&) = delete;

    // Reserves a contiguous virtual address window inside the low 47-bit canonical space.
    [[nodiscard]] Result<void> Initialize(std::uint64_t reserve_bytes = 2ULL * 1024 * 1024 * 1024);
    void Shutdown();

    // Allocates and commits an aligned region (default 64KB alignment for 16KB Apple Silicon + Windows compat).
    [[nodiscard]] Result<GuestAddr> AllocateRegion(std::uint64_t size,
                                                   std::uint64_t alignment = kPageSize64K,
                                                   Prot initial_prot = Prot::RW);

    // Allocates a contiguous region whose leading [0, file_view_size) prefix is mapped directly from
    // file_path at file_offset via copy-on-write file view (zero Private Commit for unmodified pages)
    // and whose remaining [file_view_size, aligned_size) tail is anonymous committed memory.
    // Returns an error if file-backed mapping is unavailable on the host so callers can fall back cleanly.
    [[nodiscard]] Result<GuestAddr> AllocateFileBackedRegion(std::uint64_t total_size,
                                                             std::uint64_t alignment,
                                                             const std::filesystem::path& file_path,
                                                             std::uint64_t file_offset,
                                                             std::uint64_t file_view_size,
                                                             Prot tail_prot = Prot::RW);

    // Commits or updates W^X protection on a sub-range inside the arena (strictly forbids RWX).
    [[nodiscard]] Result<void> Protect(GuestAddr addr, std::uint64_t size, Prot prot);

    // Decommits whole 4 KiB pages strictly within [addr, addr + size) back to the OS and recycles
    // the freed VA range for future AllocateRegion() calls (removing decommitted records from mappings_).
    // If out_had_exec is non-null, reports whether any page in the decommitted range ever had Prot::Exec.
    [[nodiscard]] Result<void> DecommitRegion(GuestAddr addr,
                                              std::uint64_t size,
                                              bool* out_had_exec = nullptr);

    // Decommits whole 4 KiB pages strictly within [addr, addr + size) back to the OS while keeping
    // the VA reserved in mappings_ as Prot::None so AllocateRegion() cannot steal it and later
    // Protect(..., Prot::RW) can recommit it in place (used by sub-slab interior trim & MAP_FIXED PROT_NONE).
    [[nodiscard]] Result<void> DecommitPagesKeepReserved(GuestAddr addr,
                                                         std::uint64_t size,
                                                         bool* out_had_exec = nullptr);

    // Returns true if any mapping overlapping [addr, addr + size) ever had Prot::Exec.
    [[nodiscard]] bool HasEverExecOverlap(GuestAddr addr, std::uint64_t size) const noexcept;

    // Marks overlapping mappings in [addr, addr + size) as ever_exec without changing host W^X protection.
    // Used when Guest RWX requests are downgraded to RW for W^X yet Guest may execute from those pages.
    void MarkEverExec(GuestAddr addr, std::uint64_t size);

    // Releases physical pages for writable range while keeping RW mapping zero-filled (MADV_DONTNEED).
    // Zeroes unaligned sub-page head/tail edges and evicts full 4 KiB interior pages from Working Set.
    [[nodiscard]] Result<void> DiscardPages(GuestAddr addr, std::uint64_t size);

    // Lazily releases physical pages for whole 4 KiB interior pages without zero-filling (MADV_FREE).
    [[nodiscard]] Result<void> DiscardPagesLazy(GuestAddr addr, std::uint64_t size);

    [[nodiscard]] bool Contains(GuestAddr addr, std::uint64_t size = 1) const noexcept;
    [[nodiscard]] bool IsCommitted(GuestAddr addr, std::uint64_t size = 1) const noexcept;
    [[nodiscard]] bool IsWritable(GuestAddr addr, std::uint64_t size = 1) const noexcept;
    [[nodiscard]] std::uint8_t* HostPtr(GuestAddr addr) const noexcept;

    // Thread-safe locked Guest memory accessors (never expose unlocked mappings() across threads).
    [[nodiscard]] bool ReadBytes(GuestAddr addr, void* dst, std::size_t len) const noexcept;
    [[nodiscard]] bool ReadWritableBytesSafe(GuestAddr addr, void* dst, std::size_t len) const noexcept;
    [[nodiscard]] bool WriteBytes(GuestAddr addr, const void* src, std::size_t len) const noexcept;

    // Executes fn() under shared_lock(mu_) only if [addr, addr + len) is currently committed writable,
    // preventing concurrent DecommitRegion calls from uncommitting OS pages mid-access.
    template <typename Fn>
    [[nodiscard]] bool WithWritableRangeLocked(GuestAddr addr, std::uint64_t len, Fn&& fn) const {
        if (addr == 0 || len == 0) return false;
        std::shared_lock<std::shared_mutex> lock(mu_);
        if (!CheckRangeLocked(addr, len, true, true)) return false;
        fn();
        return true;
    }
    [[nodiscard]] std::string ReadCString(GuestAddr addr, std::size_t max_len = 65536) const;
    [[nodiscard]] std::size_t BoundedStringLength(GuestAddr addr, std::size_t max_len) const noexcept;
    [[nodiscard]] std::uint64_t ContiguousReadableBytes(GuestAddr addr, std::uint64_t max_len) const noexcept;
    [[nodiscard]] std::vector<MappingRecord> SnapshotMappings() const;

    // Lock-free, allocation-free bounds queries safe inside Win32 VEH / signal handlers.
    [[nodiscard]] GuestAddr ReservedBase() const noexcept {
        return reserved_base_.load(std::memory_order_acquire);
    }
    [[nodiscard]] GuestAddr ReservedEnd() const noexcept {
        return reserved_end_.load(std::memory_order_acquire);
    }
    [[nodiscard]] bool IsInReservedRange(GuestAddr addr, std::uint64_t size = 1) const noexcept {
        const GuestAddr b = reserved_base_.load(std::memory_order_acquire);
        const GuestAddr e = reserved_end_.load(std::memory_order_acquire);
        if (b == 0 || e <= b || addr < b || addr >= e) return false;
        return size <= (e - addr);
    }

    [[nodiscard]] GuestAddr base() const noexcept {
        std::shared_lock<std::shared_mutex> lock(mu_);
        return base_;
    }
    [[nodiscard]] std::uint64_t reserved_size() const noexcept {
        std::shared_lock<std::shared_mutex> lock(mu_);
        return reserved_size_;
    }
    [[nodiscard]] std::uint64_t used_size() const noexcept {
        std::shared_lock<std::shared_mutex> lock(mu_);
        return cursor_ - base_;
    }
    [[nodiscard]] std::size_t mapping_count() const noexcept {
        std::shared_lock<std::shared_mutex> lock(mu_);
        return mappings_.size();
    }
    [[nodiscard]] std::size_t file_backed_view_count() const noexcept {
        std::shared_lock<std::shared_mutex> lock(mu_);
        return mapped_views_.size();
    }
    [[nodiscard]] std::uint64_t arena_id() const noexcept { return arena_id_; }
    [[nodiscard]] const std::vector<MappingRecord>& mappings() const noexcept { return mappings_; }
    [[nodiscard]] std::uint64_t snapshot_version() const noexcept {
        return WithMappings([](std::uint64_t sid, GuestAddr, std::uint64_t, const auto&) noexcept { return sid; });
    }

private:
    struct MappingSnapshot {
        std::uint64_t snapshot_id = 0;
        GuestAddr base = 0;
        std::uint64_t reserved_size = 0;
        std::vector<MappingRecord> mappings;
    };

    struct TlsSnapshotCache {
        bool* destroyed_flag = nullptr;
        std::uint64_t arena_id = 0;
        std::uint64_t epoch = 0;
        std::shared_ptr<const MappingSnapshot> snap;
        ~TlsSnapshotCache() noexcept {
            if (destroyed_flag) *destroyed_flag = true;
        }
    };

    [[nodiscard]] const std::shared_ptr<const MappingSnapshot>& RefreshTlsSnapshot(
        TlsSnapshotCache& tls) const noexcept;
    [[nodiscard]] std::shared_ptr<const MappingSnapshot> CopyActiveSnapshot() const noexcept;
    void StoreActiveSnapshot(std::shared_ptr<const MappingSnapshot> snap) noexcept;

    void PublishSnapshotLocked();
    template <typename Fn>
    decltype(auto) WithMappings(Fn&& fn) const {
        thread_local bool tls_destroyed = false;
        if (!tls_destroyed) [[likely]] {
            thread_local TlsSnapshotCache tls{&tls_destroyed};
            const std::uint64_t epoch = snapshot_epoch_.load(std::memory_order_acquire);
            const auto& snap = (tls.arena_id == arena_id_ && tls.epoch == epoch)
                ? tls.snap
                : RefreshTlsSnapshot(tls);
            if (snap) return fn(snap->snapshot_id, snap->base, snap->reserved_size, snap->mappings);
        } else if (const auto snap = CopyActiveSnapshot()) {
            return fn(snap->snapshot_id, snap->base, snap->reserved_size, snap->mappings);
        }
        std::shared_lock<std::shared_mutex> lock(mu_);
        return fn(std::uint64_t{0}, base_, reserved_size_, mappings_);
    }
    struct VaSpan {
        GuestAddr base = 0;
        std::uint64_t size = 0;
    };

    [[nodiscard]] bool ContainsReservedLocked(GuestAddr addr, std::uint64_t size) const noexcept;
    [[nodiscard]] bool CheckRangeLocked(GuestAddr addr, std::uint64_t size,
                                        bool require_committed, bool require_write) const noexcept;
    [[nodiscard]] bool IsCoveredByMappedOrFreeLocked(GuestAddr start, GuestAddr end) const noexcept;
    [[nodiscard]] bool OverlapsFileBackedViewLocked(GuestAddr start, GuestAddr end) const noexcept;
    [[nodiscard]] bool TryPopFreeVaLocked(std::uint64_t aligned_size,
                                          std::uint64_t alignment,
                                          GuestAddr& out_addr);
    void InsertFreeVaLocked(GuestAddr start, std::uint64_t len);
    void InsertMappingSortedLocked(const MappingRecord& rec);
    [[nodiscard]] Result<void> EnsurePrivateVadForTailLocked(GuestAddr start, std::uint64_t len);
    [[nodiscard]] Result<void> SplitTailPlaceholderLocked(GuestAddr split_base, std::uint64_t split_size);

    const std::uint64_t arena_id_;
    mutable std::shared_mutex mu_;
    std::atomic<GuestAddr> reserved_base_{0};
    std::atomic<GuestAddr> reserved_end_{0};
    std::atomic<std::uint64_t> snapshot_epoch_{0};
    mutable std::mutex snapshot_mu_;
    std::shared_ptr<const MappingSnapshot> active_snapshot_;
    GuestAddr base_ = 0;
    GuestAddr cursor_ = 0;
    std::uint64_t reserved_size_ = 0;
    bool placeholder_mode_ = false;
    GuestAddr tail_placeholder_base_ = 0;
    GuestAddr tail_placeholder_end_ = 0;
    GuestAddr active_private_vad_base_ = 0;
    GuestAddr active_private_vad_end_ = 0;
    std::vector<VaSpan> placeholders_;
    std::vector<VaSpan> private_vads_;
    std::vector<VaSpan> mapped_views_;
    std::vector<VaSpan> free_va_spans_;
    std::vector<MappingRecord> mappings_;
};

} // namespace nemc::mem
