// SPDX-License-Identifier: Apache-2.0
// Implements 0-offset 47-bit FastmemArena with strict W^X and lock-free mapping snapshots.
// nemc-size-exempt: cohesive 0-offset FastmemArena virtual memory and snapshot manager
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/common/log.hpp"
#include "mem/fastmem_os_ops.hpp"
#include "mem/fastmem_snapshot.hpp"

#include <algorithm>
#include <cstring>
#include <limits>
#include <mutex>
#include <sstream>

namespace nemc::mem {

namespace {

constexpr bool IsPowerOfTwo(std::uint64_t v) noexcept {
    return v != 0 && (v & (v - 1ULL)) == 0;
}

std::uint64_t AllocateArenaId() noexcept {
    static std::atomic<std::uint64_t> next_arena_id{1};
    return next_arena_id.fetch_add(1, std::memory_order_relaxed);
}

bool RangeHasEverExec(const std::vector<MappingRecord>& mappings,
                      GuestAddr start,
                      GuestAddr end) noexcept {
    if (end <= start || mappings.empty()) return false;
    auto it = std::upper_bound(
        mappings.begin(), mappings.end(), start,
        [](GuestAddr target, const MappingRecord& rec) { return target < rec.base; });
    if (it != mappings.begin()) --it;
    while (it != mappings.end() && it->base < end) {
        const GuestAddr rec_end = it->base + it->size;
        if (rec_end > start && it->ever_exec) return true;
        ++it;
    }
    return false;
}

void UpdateMappingsRangeWithExec(std::vector<MappingRecord>& mappings,
                                 GuestAddr start,
                                 GuestAddr end,
                                 Prot prot,
                                 bool clear_ever_exec) {
    const bool mark_exec = HasProt(prot, Prot::Exec);
    std::vector<MappingRecord> updated;
    updated.reserve(mappings.size() + 2);
    auto append_coalesced = [&updated](const MappingRecord& rec) {
        if (rec.size == 0) return;
        if (!updated.empty()) {
            auto& back = updated.back();
            if (back.prot == rec.prot && back.ever_exec == rec.ever_exec &&
                back.base + back.size == rec.base) {
                back.size += rec.size;
                return;
            }
        }
        updated.push_back(rec);
    };
    for (const auto& rec : mappings) {
        const GuestAddr rec_end = rec.base + rec.size;
        if (rec_end <= start || rec.base >= end) {
            append_coalesced(rec);
            continue;
        }
        if (rec.base < start) {
            append_coalesced(MappingRecord{rec.base, start - rec.base, rec.prot, rec.ever_exec});
        }
        const GuestAddr ov_start = std::max(rec.base, start);
        const GuestAddr ov_end = std::min(rec_end, end);
        const bool next_exec = clear_ever_exec ? mark_exec : (rec.ever_exec || mark_exec);
        append_coalesced(MappingRecord{ov_start, ov_end - ov_start, prot, next_exec});
        if (rec_end > end) {
            append_coalesced(MappingRecord{end, rec_end - end, rec.prot, rec.ever_exec});
        }
    }
    mappings = std::move(updated);
}

bool MarkRangeEverExec(std::vector<MappingRecord>& mappings,
                       GuestAddr start,
                       GuestAddr end) {
    bool changed = false;
    std::vector<MappingRecord> updated;
    updated.reserve(mappings.size() + 2);
    auto append_coalesced = [&updated](const MappingRecord& rec) {
        if (rec.size == 0) return;
        if (!updated.empty()) {
            auto& back = updated.back();
            if (back.prot == rec.prot && back.ever_exec == rec.ever_exec &&
                back.base + back.size == rec.base) {
                back.size += rec.size;
                return;
            }
        }
        updated.push_back(rec);
    };
    for (const auto& rec : mappings) {
        const GuestAddr rec_end = rec.base + rec.size;
        if (rec_end <= start || rec.base >= end || rec.ever_exec) {
            append_coalesced(rec);
            continue;
        }
        changed = true;
        if (rec.base < start) {
            append_coalesced(MappingRecord{rec.base, start - rec.base, rec.prot, rec.ever_exec});
        }
        const GuestAddr ov_start = std::max(rec.base, start);
        const GuestAddr ov_end = std::min(rec_end, end);
        append_coalesced(MappingRecord{ov_start, ov_end - ov_start, rec.prot, true});
        if (rec_end > end) {
            append_coalesced(MappingRecord{end, rec_end - end, rec.prot, rec.ever_exec});
        }
    }
    if (changed) mappings = std::move(updated);
    return changed;
}

} // namespace

FastmemArena::FastmemArena() noexcept : arena_id_(AllocateArenaId()) {}

FastmemArena::~FastmemArena() {
    Shutdown();
}

const std::shared_ptr<const FastmemArena::MappingSnapshot>& FastmemArena::RefreshTlsSnapshot(
    TlsSnapshotCache& tls) const noexcept {
    std::shared_ptr<const MappingSnapshot> fresh;
    std::uint64_t fresh_epoch = 0;
    {
        std::lock_guard<std::mutex> lock(snapshot_mu_);
        fresh = active_snapshot_;
        fresh_epoch = snapshot_epoch_.load(std::memory_order_relaxed);
    }
    tls.arena_id = arena_id_;
    tls.epoch = fresh_epoch;
    tls.snap = std::move(fresh);
    return tls.snap;
}

std::shared_ptr<const FastmemArena::MappingSnapshot> FastmemArena::CopyActiveSnapshot() const noexcept {
    std::lock_guard<std::mutex> lock(snapshot_mu_);
    return active_snapshot_;
}

void FastmemArena::StoreActiveSnapshot(std::shared_ptr<const MappingSnapshot> snap) noexcept {
    std::shared_ptr<const MappingSnapshot> old_snap;
    {
        std::lock_guard<std::mutex> lock(snapshot_mu_);
        old_snap = std::move(active_snapshot_);
        active_snapshot_ = std::move(snap);
        snapshot_epoch_.fetch_add(1, std::memory_order_release);
    }
}

void FastmemArena::PublishSnapshotLocked() {
    if (base_ == 0) {
        StoreActiveSnapshot(nullptr);
        return;
    }
    static std::atomic<std::uint64_t> next_snapshot_id{1};
    auto snap = std::make_shared<MappingSnapshot>();
    snap->snapshot_id = next_snapshot_id.fetch_add(1, std::memory_order_relaxed);
    snap->base = base_;
    snap->reserved_size = reserved_size_;
    snap->mappings = mappings_;
    StoreActiveSnapshot(std::move(snap));
}

Result<void> FastmemArena::Initialize(std::uint64_t reserve_bytes) {
    std::unique_lock<std::shared_mutex> lock(mu_);
    if (base_ != 0) return Result<void>::Ok();
    if (reserve_bytes == 0 || reserve_bytes > (1ULL << 46)) {
        return Result<void>::Err("Invalid FastmemArena reservation size");
    }
    reserve_bytes = AlignUp(reserve_bytes, kPageSize64K);

    auto reserved = detail::OsReserveArena(reserve_bytes);
    if (!reserved) return Result<void>::Err(reserved.error());
    const GuestAddr reserved_base = reserved.value();

    // Verify 0-offset low-47-bit canonical user VA contract (required for fastmem_pointer = nullptr).
    if (reserved_base > (1ULL << 47) || reserve_bytes > ((1ULL << 47) - reserved_base)) {
        detail::OsReleaseArena(reserved_base, reserve_bytes);
        return Result<void>::Err("FastmemArena reservation exceeded 47-bit user VA boundary");
    }

    base_ = reserved_base;
    reserved_size_ = reserve_bytes;
    cursor_ = base_ + kPageSize64K; // Keep a leading 64KB guard region.
    mappings_.clear();
    reserved_base_.store(base_, std::memory_order_release);
    reserved_end_.store(base_ + reserved_size_, std::memory_order_release);
    PublishSnapshotLocked();

    std::ostringstream oss;
    oss << "Reserved 0-offset 47-bit FastmemArena base=0x" << std::hex << base_
        << " size=" << std::dec << (reserved_size_ / (1024 * 1024)) << " MiB";
    log::Info("Fastmem", oss.str());
    return Result<void>::Ok();
}

void FastmemArena::Shutdown() {
    std::unique_lock<std::shared_mutex> lock(mu_);
    if (base_ == 0) return;
    StoreActiveSnapshot(nullptr);
    reserved_end_.store(0, std::memory_order_release);
    reserved_base_.store(0, std::memory_order_release);
    detail::OsReleaseArena(base_, reserved_size_);
    base_ = 0; cursor_ = 0; reserved_size_ = 0;
    mappings_.clear();
}

Result<GuestAddr> FastmemArena::AllocateRegion(std::uint64_t size,
                                               std::uint64_t alignment,
                                               Prot initial_prot) {
    std::unique_lock<std::shared_mutex> lock(mu_);
    if (base_ == 0) return Result<GuestAddr>::Err("FastmemArena is not initialized");
    if (size == 0 || size > reserved_size_) return Result<GuestAddr>::Err("Invalid allocation size in FastmemArena");
    if (HasProt(initial_prot, Prot::Write) && HasProt(initial_prot, Prot::Exec)) {
        return Result<GuestAddr>::Err("W^X violation: RWX initial protection is forbidden");
    }
    if (alignment == 0 || !IsPowerOfTwo(alignment)) {
        return Result<GuestAddr>::Err("FastmemArena alignment must be a power of two");
    }
    if (alignment < kPageSize16K) alignment = kPageSize16K;

    if (size > std::numeric_limits<std::uint64_t>::max() - kPageSize16K) {
        return Result<GuestAddr>::Err("FastmemArena allocation size overflow");
    }
    const std::uint64_t aligned_size = AlignUp(size, kPageSize16K);
    if (cursor_ > std::numeric_limits<std::uint64_t>::max() - alignment) {
        return Result<GuestAddr>::Err("FastmemArena cursor alignment overflow");
    }
    const std::uint64_t aligned_addr = AlignUp(cursor_, alignment);
    const std::uint64_t arena_end = base_ + reserved_size_;
    if (aligned_addr >= arena_end || aligned_size > (arena_end - aligned_addr) ||
        kPageSize64K > (arena_end - aligned_addr - aligned_size)) {
        return Result<GuestAddr>::Err("FastmemArena out of reserved virtual address space");
    }
    const std::uint64_t next_cursor = aligned_addr + aligned_size + kPageSize64K;

    if (initial_prot != Prot::None) {
        if (auto res = detail::OsCommitOrProtect(aligned_addr, aligned_size, initial_prot); !res) {
            return Result<GuestAddr>::Err(res.error());
        }
    }

    cursor_ = next_cursor;
    mappings_.push_back(MappingRecord{
        aligned_addr, aligned_size, initial_prot, HasProt(initial_prot, Prot::Exec)});
    PublishSnapshotLocked();
    return Result<GuestAddr>::Ok(aligned_addr);
}

Result<void> FastmemArena::DecommitRegion(GuestAddr addr, std::uint64_t size, bool* out_had_exec) {
    if (out_had_exec) *out_had_exec = false;
    if (size == 0) return Result<void>::Ok();
    std::unique_lock<std::shared_mutex> lock(mu_);
    if (!ContainsReservedLocked(addr, size)) return Result<void>::Err("DecommitRegion outside FastmemArena");
    const GuestAddr start = AlignUp(addr, kPageSize4K);
    const GuestAddr end = AlignDown(addr + size, kPageSize4K);
    if (end <= start) return Result<void>::Ok();
    const std::uint64_t len = end - start;
    if (!CheckRangeLocked(start, len, false, false)) return Result<void>::Err("DecommitRegion includes unmapped memory");
    const bool had_exec = RangeHasEverExec(mappings_, start, end);
    if (detail::IsRangeUniformProt(mappings_, start, end, Prot::None)) {
        if (had_exec) {
            UpdateMappingsRangeWithExec(mappings_, start, end, Prot::None, true);
            PublishSnapshotLocked();
        }
        if (out_had_exec) *out_had_exec = had_exec;
        return Result<void>::Ok();
    }
    if (auto res = detail::OsDecommitRange(start, len); !res) return res;
    UpdateMappingsRangeWithExec(mappings_, start, end, Prot::None, true);
    PublishSnapshotLocked();
    if (out_had_exec) *out_had_exec = had_exec;
    return Result<void>::Ok();
}

bool FastmemArena::HasEverExecOverlap(GuestAddr addr, std::uint64_t size) const noexcept {
    if (size == 0) return false;
    const GuestAddr end = (size > std::numeric_limits<GuestAddr>::max() - addr)
        ? std::numeric_limits<GuestAddr>::max()
        : (addr + size);
    return WithMappings([&](std::uint64_t, GuestAddr, std::uint64_t, const auto& m) noexcept {
        return RangeHasEverExec(m, addr, end);
    });
}

void FastmemArena::MarkEverExec(GuestAddr addr, std::uint64_t size) {
    if (size == 0) return;
    std::unique_lock<std::shared_mutex> lock(mu_);
    if (!ContainsReservedLocked(addr, size)) return;
    const GuestAddr start = AlignDown(addr, kPageSize4K);
    const GuestAddr raw_end = addr + size;
    if (raw_end < addr || raw_end > std::numeric_limits<std::uint64_t>::max() - kPageSize4K) return;
    const GuestAddr end = AlignUp(raw_end, kPageSize4K);
    if (MarkRangeEverExec(mappings_, start, end)) {
        PublishSnapshotLocked();
    }
}

Result<void> FastmemArena::DiscardPages(GuestAddr addr, std::uint64_t size) {
    if (size == 0) return Result<void>::Ok();
    if (size > std::numeric_limits<std::uint64_t>::max() - addr) {
        return Result<void>::Err("DiscardPages outside FastmemArena");
    }
    const GuestAddr req_end = addr + size;
    const GuestAddr start = AlignUp(addr, kPageSize4K);
    const GuestAddr end = AlignDown(req_end, kPageSize4K);

    bool has_prot_none = false;
    {
        std::shared_lock<std::shared_mutex> lock(mu_);
        if (!ContainsReservedLocked(addr, size)) return Result<void>::Err("DiscardPages outside FastmemArena");
        if (end <= start) {
            if (CheckRangeLocked(addr, size, true, true)) {
                std::memset(reinterpret_cast<void*>(addr), 0, static_cast<std::size_t>(size));
            }
            return Result<void>::Ok();
        }
        if (start > addr && CheckRangeLocked(addr, start - addr, true, true)) {
            std::memset(reinterpret_cast<void*>(addr), 0, static_cast<std::size_t>(start - addr));
        }
        const std::uint64_t len = end - start;
        if (CheckRangeLocked(start, len, true, true)) {
            if (auto res = detail::OsDiscardWritableRange(start, len); !res) {
                lock.unlock();
                std::unique_lock<std::shared_mutex> ulock(mu_);
                if (ContainsReservedLocked(start, len)) {
                    UpdateMappingsRangeWithExec(mappings_, start, end, Prot::None, false);
                    PublishSnapshotLocked();
                }
                return res;
            }
        } else {
            auto it = std::upper_bound(
                mappings_.begin(), mappings_.end(), start,
                [](GuestAddr target, const MappingRecord& rec) { return target < rec.base; });
            if (it != mappings_.begin()) --it;
            while (it != mappings_.end() && it->base < end) {
                const GuestAddr rec_end = it->base + it->size;
                if (rec_end > start) {
                    const GuestAddr ov_s = AlignUp(std::max(it->base, start), kPageSize4K);
                    const GuestAddr ov_e = AlignDown(std::min(rec_end, end), kPageSize4K);
                    if (ov_e > ov_s) {
                        if (it->prot == Prot::None) {
                            has_prot_none = true;
                        } else if (HasProt(it->prot, Prot::Write)) {
                            (void)detail::OsDiscardWritableRange(ov_s, ov_e - ov_s);
                        }
                    }
                }
                ++it;
            }
        }
        if (req_end > end && CheckRangeLocked(end, req_end - end, true, true)) {
            std::memset(reinterpret_cast<void*>(end), 0, static_cast<std::size_t>(req_end - end));
        }
    }
    if (has_prot_none) {
        // Re-verify Prot::None sub-ranges under exclusive lock before decommitting so a
        // concurrent Protect(RW) cannot race with VirtualFree(MEM_DECOMMIT).
        std::unique_lock<std::shared_mutex> ulock(mu_);
        if (!ContainsReservedLocked(addr, size)) return Result<void>::Ok();
        auto it = std::upper_bound(
            mappings_.begin(), mappings_.end(), start,
            [](GuestAddr target, const MappingRecord& rec) { return target < rec.base; });
        if (it != mappings_.begin()) --it;
        while (it != mappings_.end() && it->base < end) {
            const GuestAddr rec_end = it->base + it->size;
            if (rec_end > start && it->prot == Prot::None) {
                const GuestAddr ov_s = AlignUp(std::max(it->base, start), kPageSize4K);
                const GuestAddr ov_e = AlignDown(std::min(rec_end, end), kPageSize4K);
                if (ov_e > ov_s) {
                    (void)detail::OsDecommitRange(ov_s, ov_e - ov_s);
                }
            }
            ++it;
        }
    }
    return Result<void>::Ok();
}

Result<void> FastmemArena::DiscardPagesLazy(GuestAddr addr, std::uint64_t size) {
    if (size < kPageSize4K) return Result<void>::Ok();
    std::shared_lock<std::shared_mutex> lock(mu_);
    if (!ContainsReservedLocked(addr, size)) return Result<void>::Err("DiscardPagesLazy outside FastmemArena");
    const GuestAddr start = AlignUp(addr, kPageSize4K);
    const GuestAddr end = AlignDown(addr + size, kPageSize4K);
    if (end <= start) return Result<void>::Ok();
    const std::uint64_t len = end - start;
    if (!CheckRangeLocked(start, len, true, true)) return Result<void>::Ok();
    return detail::OsDiscardWritableRangeLazy(start, len);
}

Result<void> FastmemArena::Protect(GuestAddr addr, std::uint64_t size, Prot prot) {
    if (HasProt(prot, Prot::Write) && HasProt(prot, Prot::Exec)) {
        return Result<void>::Err("W^X violation: RWX protection is forbidden");
    }
    if (size == 0) return Result<void>::Ok();

    std::unique_lock<std::shared_mutex> lock(mu_);
    if (!ContainsReservedLocked(addr, size)) {
        return Result<void>::Err("Protect range outside FastmemArena");
    }
    const GuestAddr start = AlignDown(addr, kPageSize4K);
    const GuestAddr raw_end = addr + size;
    if (raw_end < addr || raw_end > std::numeric_limits<std::uint64_t>::max() - kPageSize4K) {
        return Result<void>::Err("Protect range overflow");
    }
    const GuestAddr end = AlignUp(raw_end, kPageSize4K);
    const std::uint64_t len = end - start;
    if (!CheckRangeLocked(start, len, false, false)) {
        return Result<void>::Err("Protect range includes unmapped memory in FastmemArena");
    }
    if (detail::IsRangeUniformProt(mappings_, start, end, prot)) {
        return Result<void>::Ok();
    }

    if (prot != Prot::None) {
        if (auto res = detail::OsCommitOrProtect(start, len, prot); !res) return res;
    } else {
        if (auto res = detail::OsProtectNoAccess(start, end, mappings_); !res) return res;
    }

    UpdateMappingsRangeWithExec(mappings_, start, end, prot, false);
    PublishSnapshotLocked();
    return Result<void>::Ok();
}

bool FastmemArena::ContainsReservedLocked(GuestAddr addr, std::uint64_t size) const noexcept {
    return detail::ContainsReserved(base_, reserved_size_, addr, size);
}

bool FastmemArena::CheckRangeLocked(GuestAddr addr,
                                    std::uint64_t size,
                                    bool require_committed,
                                    bool require_write) const noexcept {
    return detail::CheckRangeInMappings(0, base_, reserved_size_, mappings_, addr, size,
                                        require_committed, require_write);
}

bool FastmemArena::Contains(GuestAddr addr, std::uint64_t size) const noexcept {
    return WithMappings([&](std::uint64_t sid, GuestAddr b, std::uint64_t sz, const auto& m) noexcept {
        return detail::CheckRangeInMappings(sid, b, sz, m, addr, size, true, false);
    });
}

bool FastmemArena::IsCommitted(GuestAddr addr, std::uint64_t size) const noexcept {
    return Contains(addr, size);
}

bool FastmemArena::IsWritable(GuestAddr addr, std::uint64_t size) const noexcept {
    return WithMappings([&](std::uint64_t sid, GuestAddr b, std::uint64_t sz, const auto& m) noexcept {
        return detail::CheckRangeInMappings(sid, b, sz, m, addr, size, true, true);
    });
}

std::uint8_t* FastmemArena::HostPtr(GuestAddr addr) const noexcept {
    return Contains(addr, 1) ? reinterpret_cast<std::uint8_t*>(addr) : nullptr;
}

bool FastmemArena::ReadBytes(GuestAddr addr, void* dst, std::size_t len) const noexcept {
    if (len == 0) return true;
    if (addr == 0 || !dst) return false;
    return WithMappings([&](std::uint64_t sid, GuestAddr b, std::uint64_t sz, const auto& m) noexcept {
        if (!detail::CheckRangeInMappings(sid, b, sz, m, addr, len, true, false)) return false;
        std::memcpy(dst, reinterpret_cast<const void*>(addr), len);
        return true;
    });
}

bool FastmemArena::ReadWritableBytesSafe(GuestAddr addr, void* dst, std::size_t len) const noexcept {
    if (len == 0) return true;
    if (addr == 0 || !dst) return false;
    std::shared_lock<std::shared_mutex> lock(mu_);
    if (!CheckRangeLocked(addr, len, true, true)) return false;
    std::memcpy(dst, reinterpret_cast<const void*>(addr), len);
    return true;
}

bool FastmemArena::WriteBytes(GuestAddr addr, const void* src, std::size_t len) const noexcept {
    if (len == 0) return true;
    if (addr == 0 || !src) return false;
    return WithMappings([&](std::uint64_t sid, GuestAddr b, std::uint64_t sz, const auto& m) noexcept {
        if (!detail::CheckRangeInMappings(sid, b, sz, m, addr, len, true, true)) return false;
        std::memcpy(reinterpret_cast<void*>(addr), src, len);
        return true;
    });
}

std::string FastmemArena::ReadCString(GuestAddr addr, std::size_t max_len) const {
    if (addr == 0 || max_len == 0) return {};
    return WithMappings([&](std::uint64_t, GuestAddr b, std::uint64_t sz, const auto& m) {
        return detail::ReadCStringFromMappings(b, sz, m, addr, max_len);
    });
}

std::size_t FastmemArena::BoundedStringLength(GuestAddr addr, std::size_t max_len) const noexcept {
    if (addr == 0 || max_len == 0) return 0;
    return WithMappings([&](std::uint64_t, GuestAddr b, std::uint64_t sz, const auto& m) noexcept {
        return detail::BoundedStringLengthInMappings(b, sz, m, addr, max_len);
    });
}

std::uint64_t FastmemArena::ContiguousReadableBytes(GuestAddr addr, std::uint64_t max_len) const noexcept {
    if (addr == 0 || max_len == 0) return 0;
    return WithMappings([&](std::uint64_t, GuestAddr b, std::uint64_t sz, const auto& m) noexcept {
        return detail::ContiguousReadableInMappings(b, sz, m, addr, max_len);
    });
}

std::vector<MappingRecord> FastmemArena::SnapshotMappings() const {
    return WithMappings([](std::uint64_t, GuestAddr, std::uint64_t, const auto& m) { return m; });
}

} // namespace nemc::mem
