// SPDX-License-Identifier: Apache-2.0
// Implements 0-offset 47-bit FastmemArena with strict W^X, VA reuse, file views, and lock-free snapshots.
// nemc-size-exempt: cohesive 0-offset FastmemArena virtual memory, VA free-list, file view, and snapshot manager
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

void RemoveMappingsRange(std::vector<MappingRecord>& mappings,
                         GuestAddr start,
                         GuestAddr end) {
    std::vector<MappingRecord> updated;
    updated.reserve(mappings.size() + 1);
    for (const auto& rec : mappings) {
        const GuestAddr rec_end = rec.base + rec.size;
        if (rec_end <= start || rec.base >= end) {
            updated.push_back(rec);
            continue;
        }
        if (rec.base < start) {
            updated.push_back(MappingRecord{rec.base, start - rec.base, rec.prot, rec.ever_exec});
        }
        if (rec_end > end) {
            updated.push_back(MappingRecord{end, rec_end - end, rec.prot, rec.ever_exec});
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

    bool use_placeholders = false;
    auto reserved = detail::OsReserveArena(reserve_bytes, use_placeholders);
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
    placeholder_mode_ = use_placeholders;
    tail_placeholder_base_ = use_placeholders ? base_ : 0;
    tail_placeholder_end_ = use_placeholders ? (base_ + reserved_size_) : 0;
    active_private_vad_base_ = 0;
    active_private_vad_end_ = 0;
    placeholders_.clear();
    private_vads_.clear();
    mapped_views_.clear();
    free_va_spans_.clear();
    mappings_.clear();
    reserved_base_.store(base_, std::memory_order_release);
    reserved_end_.store(base_ + reserved_size_, std::memory_order_release);
    PublishSnapshotLocked();

    std::ostringstream oss;
    oss << "Reserved 0-offset 47-bit FastmemArena base=0x" << std::hex << base_
        << " size=" << std::dec << (reserved_size_ / (1024 * 1024)) << " MiB"
        << (placeholder_mode_ ? " (placeholder/file-view enabled)" : "");
    log::Info("Fastmem", oss.str());
    return Result<void>::Ok();
}

void FastmemArena::Shutdown() {
    std::unique_lock<std::shared_mutex> lock(mu_);
    if (base_ == 0) return;
    StoreActiveSnapshot(nullptr);
    reserved_end_.store(0, std::memory_order_release);
    reserved_base_.store(0, std::memory_order_release);
#ifdef _WIN32
    if (placeholder_mode_) {
        for (const auto& v : mapped_views_) detail::OsUnmapFileViewWin32(v.base);
        for (const auto& vad : private_vads_) detail::OsReleaseArena(vad.base, vad.size);
        for (const auto& ph : placeholders_) detail::OsReleaseArena(ph.base, ph.size);
        if (tail_placeholder_end_ > tail_placeholder_base_) {
            detail::OsReleaseArena(tail_placeholder_base_, tail_placeholder_end_ - tail_placeholder_base_);
        }
    } else {
        detail::OsReleaseArena(base_, reserved_size_);
    }
#else
    detail::OsReleaseArena(base_, reserved_size_);
#endif
    base_ = 0;
    cursor_ = 0;
    reserved_size_ = 0;
    placeholder_mode_ = false;
    tail_placeholder_base_ = 0;
    tail_placeholder_end_ = 0;
    active_private_vad_base_ = 0;
    active_private_vad_end_ = 0;
    placeholders_.clear();
    private_vads_.clear();
    mapped_views_.clear();
    free_va_spans_.clear();
    mappings_.clear();
}

Result<void> FastmemArena::SplitTailPlaceholderLocked(GuestAddr split_base, std::uint64_t split_size) {
#ifdef _WIN32
    if (!placeholder_mode_) return Result<void>::Ok();
    const GuestAddr split_end = split_base + split_size;
    if (split_base < tail_placeholder_base_ || split_end > tail_placeholder_end_ ||
        (split_base & (kPageSize64K - 1ULL)) != 0ULL || (split_size & (kPageSize64K - 1ULL)) != 0ULL) {
        return Result<void>::Err("Invalid placeholder split bounds in FastmemArena");
    }
    if (split_base == tail_placeholder_base_ && split_end == tail_placeholder_end_) {
        tail_placeholder_base_ = tail_placeholder_end_;
        return Result<void>::Ok();
    }
    if (auto res = detail::OsSplitPlaceholderWin32(split_base, split_size); !res) return res;
    if (split_base > tail_placeholder_base_) {
        placeholders_.push_back(VaSpan{tail_placeholder_base_, split_base - tail_placeholder_base_});
    }
    tail_placeholder_base_ = split_end;
    return Result<void>::Ok();
#else
    (void)split_base;
    (void)split_size;
    return Result<void>::Ok();
#endif
}

Result<void> FastmemArena::EnsurePrivateVadForTailLocked(GuestAddr start, std::uint64_t len) {
#ifdef _WIN32
    if (!placeholder_mode_) return Result<void>::Ok();
    const GuestAddr end = start + len;
    if (start >= active_private_vad_base_ && end <= active_private_vad_end_) {
        return Result<void>::Ok();
    }
    const GuestAddr vad_base = AlignDown(start, kPageSize64K);
    if (vad_base < tail_placeholder_base_) {
        return Result<void>::Err("Private VAD request straddles previous VAD boundary");
    }
    constexpr std::uint64_t kInitialPrivateVadChunk = 16ULL * 1024 * 1024;
    constexpr std::uint64_t kDefaultPrivateVadChunk = 64ULL * 1024 * 1024;
    const std::uint64_t min_need = AlignUp(end - vad_base, kPageSize64K);
    const std::uint64_t avail = tail_placeholder_end_ - vad_base;
    if (min_need > avail) return Result<void>::Err("FastmemArena out of reserved virtual address space");
    const std::uint64_t target_chunk = private_vads_.empty()
        ? std::min<std::uint64_t>(kInitialPrivateVadChunk,
                                  AlignUp(std::max<std::uint64_t>(min_need, reserved_size_ / 4ULL), kPageSize64K))
        : kDefaultPrivateVadChunk;
    const std::uint64_t vad_size = std::min<std::uint64_t>(
        avail, std::max<std::uint64_t>(target_chunk, min_need));
    if (auto sp = SplitTailPlaceholderLocked(vad_base, vad_size); !sp) return sp;
    if (auto rep = detail::OsReplacePlaceholderPrivateWin32(vad_base, vad_size); !rep) {
        placeholders_.push_back(VaSpan{vad_base, vad_size});
        return rep;
    }
    private_vads_.push_back(VaSpan{vad_base, vad_size});
    active_private_vad_base_ = vad_base;
    active_private_vad_end_ = vad_base + vad_size;
    return Result<void>::Ok();
#else
    (void)start;
    (void)len;
    return Result<void>::Ok();
#endif
}

void FastmemArena::InsertMappingSortedLocked(const MappingRecord& rec) {
    auto it = std::lower_bound(
        mappings_.begin(), mappings_.end(), rec.base,
        [](const MappingRecord& existing, GuestAddr target) noexcept { return existing.base < target; });
    mappings_.insert(it, rec);
}

bool FastmemArena::OverlapsFileBackedViewLocked(GuestAddr start, GuestAddr end) const noexcept {
    for (const auto& v : mapped_views_) {
        if (v.base < end && (v.base + v.size) > start) return true;
    }
    return false;
}

bool FastmemArena::IsCoveredByMappedOrFreeLocked(GuestAddr start, GuestAddr end) const noexcept {
    if (end <= start) return true;
    GuestAddr covered = start;
    auto mit = std::upper_bound(
        mappings_.begin(), mappings_.end(), covered,
        [](GuestAddr target, const MappingRecord& rec) { return target < rec.base; });
    if (mit != mappings_.begin()) --mit;
    auto fit = std::upper_bound(
        free_va_spans_.begin(), free_va_spans_.end(), covered,
        [](GuestAddr target, const VaSpan& sp) { return target < sp.base; });
    if (fit != free_va_spans_.begin()) --fit;

    while (covered < end) {
        while (mit != mappings_.end() && (mit->base + mit->size) <= covered) ++mit;
        while (fit != free_va_spans_.end() && (fit->base + fit->size) <= covered) ++fit;
        GuestAddr next = covered;
        if (mit != mappings_.end() && mit->base <= covered) {
            next = std::max(next, std::min(mit->base + mit->size, end));
        }
        if (fit != free_va_spans_.end() && fit->base <= covered) {
            next = std::max(next, std::min(fit->base + fit->size, end));
        }
        if (next <= covered) return false;
        covered = next;
    }
    return true;
}

bool FastmemArena::TryPopFreeVaLocked(std::uint64_t aligned_size,
                                      std::uint64_t alignment,
                                      GuestAddr& out_addr) {
    std::size_t best_idx = free_va_spans_.size();
    GuestAddr best_cand = 0;
    std::uint64_t best_waste = std::numeric_limits<std::uint64_t>::max();
    constexpr std::uint64_t kMinSplitRemainder = kPageSize64K + kPageSize16K;

    for (std::size_t i = 0; i < free_va_spans_.size(); ++i) {
        const VaSpan& sp = free_va_spans_[i];
        if (sp.size < aligned_size) continue;
        const GuestAddr sp_end = sp.base + sp.size;
        if (sp.base > std::numeric_limits<std::uint64_t>::max() - alignment) continue;
        const GuestAddr cand = AlignUp(sp.base, alignment);
        if (cand >= sp_end || aligned_size > (sp_end - cand)) continue;
        const std::uint64_t lead = cand - sp.base;
        const std::uint64_t trail = sp_end - (cand + aligned_size);
        // Preserve 64 KiB guard gaps around any split prefix/suffix so adjacent allocations stay guarded.
        if (lead != 0ULL && lead < kMinSplitRemainder) continue;
        if (trail != 0ULL && trail < kMinSplitRemainder) continue;
        const std::uint64_t waste = lead + trail;
        if (waste < best_waste) {
            best_waste = waste;
            best_idx = i;
            best_cand = cand;
            if (waste == 0ULL) break; // Exact fit.
        }
    }
    if (best_idx >= free_va_spans_.size()) return false;

    const VaSpan chosen = free_va_spans_[best_idx];
    const GuestAddr chosen_end = chosen.base + chosen.size;
    const GuestAddr alloc_end = best_cand + aligned_size;
    free_va_spans_.erase(free_va_spans_.begin() + static_cast<std::ptrdiff_t>(best_idx));

    if (best_cand > chosen.base) {
        const std::uint64_t prefix_size = (best_cand - kPageSize64K) - chosen.base;
        if (prefix_size >= kPageSize16K) {
            InsertFreeVaLocked(chosen.base, prefix_size);
        }
    }
    if (chosen_end > alloc_end) {
        const GuestAddr suffix_base = alloc_end + kPageSize64K;
        if (chosen_end > suffix_base && (chosen_end - suffix_base) >= kPageSize16K) {
            InsertFreeVaLocked(suffix_base, chosen_end - suffix_base);
        }
    }
    out_addr = best_cand;
    return true;
}

void FastmemArena::InsertFreeVaLocked(GuestAddr start, std::uint64_t len) {
    if (len == 0) return;
    const GuestAddr end = start + len;
    auto can_coalesce = [&](GuestAddr left_end, GuestAddr right_base) noexcept -> bool {
        if (left_end != right_base) return false;
        if (!placeholder_mode_) return true;
        // Never coalesce free VA spans across two separate Win32 private VADs.
        for (const auto& vad : private_vads_) {
            if (left_end > vad.base && left_end < vad.base + vad.size) return true;
        }
        return false;
    };

    auto it = std::lower_bound(
        free_va_spans_.begin(), free_va_spans_.end(), start,
        [](const VaSpan& sp, GuestAddr target) noexcept { return sp.base < target; });

    // Trim any overlap with preceding/following free spans so free_va_spans_ stays strictly disjoint.
    GuestAddr cur_s = start;
    GuestAddr cur_e = end;
    if (it != free_va_spans_.begin()) {
        auto prev = it - 1;
        const GuestAddr prev_end = prev->base + prev->size;
        if (prev_end > cur_s) {
            cur_s = std::min(cur_e, prev_end);
        }
    }
    while (it != free_va_spans_.end() && it->base < cur_e) {
        if (it->base > cur_s) {
            const GuestAddr piece_len = it->base - cur_s;
            it = free_va_spans_.insert(it, VaSpan{cur_s, piece_len});
            ++it;
        }
        cur_s = std::min(cur_e, it->base + it->size);
        ++it;
    }
    if (cur_e > cur_s) {
        auto ins = std::lower_bound(
            free_va_spans_.begin(), free_va_spans_.end(), cur_s,
            [](const VaSpan& sp, GuestAddr target) noexcept { return sp.base < target; });
        free_va_spans_.insert(ins, VaSpan{cur_s, cur_e - cur_s});
    }

    // Coalesce adjacent spans within the same VAD.
    if (free_va_spans_.size() >= 2U) {
        std::size_t write_idx = 0;
        for (std::size_t read_idx = 1; read_idx < free_va_spans_.size(); ++read_idx) {
            auto& prev = free_va_spans_[write_idx];
            const auto& cur = free_va_spans_[read_idx];
            if (can_coalesce(prev.base + prev.size, cur.base)) {
                prev.size += cur.size;
            } else {
                free_va_spans_[++write_idx] = cur;
            }
        }
        free_va_spans_.resize(write_idx + 1U);
    }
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

    // 1. Prefer reusing a previously decommitted VA span so cursor_ and mappings_ stay bounded.
    GuestAddr reused_addr = 0;
    if (TryPopFreeVaLocked(aligned_size, alignment, reused_addr)) {
        if (initial_prot != Prot::None) {
            if (auto res = detail::OsCommitOrProtect(reused_addr, aligned_size, initial_prot); !res) {
                InsertFreeVaLocked(reused_addr, aligned_size);
                return Result<GuestAddr>::Err(res.error());
            }
        }
        InsertMappingSortedLocked(MappingRecord{
            reused_addr, aligned_size, initial_prot, HasProt(initial_prot, Prot::Exec)});
        PublishSnapshotLocked();
        return Result<GuestAddr>::Ok(reused_addr);
    }

    // 2. Otherwise bump-allocate from the reserved tail (backing with a private VAD in placeholder mode).
    if (cursor_ > std::numeric_limits<std::uint64_t>::max() - alignment) {
        return Result<GuestAddr>::Err("FastmemArena cursor alignment overflow");
    }
    GuestAddr aligned_addr = AlignUp(cursor_, alignment);
    const std::uint64_t arena_end = base_ + reserved_size_;

    if (placeholder_mode_) {
        const bool fits_active_vad =
            (active_private_vad_end_ > active_private_vad_base_) &&
            aligned_addr >= active_private_vad_base_ &&
            aligned_size <= (active_private_vad_end_ - aligned_addr);
        if (!fits_active_vad) {
            const GuestAddr min_tail = std::max(cursor_, tail_placeholder_base_);
            if (min_tail > std::numeric_limits<std::uint64_t>::max() - alignment) {
                return Result<GuestAddr>::Err("FastmemArena tail alignment overflow");
            }
            aligned_addr = AlignUp(min_tail, alignment);
        }
    }

    if (aligned_addr >= arena_end || aligned_size > (arena_end - aligned_addr) ||
        kPageSize64K > (arena_end - aligned_addr - aligned_size)) {
        return Result<GuestAddr>::Err("FastmemArena out of reserved virtual address space");
    }
    if (placeholder_mode_) {
        if (auto vad_res = EnsurePrivateVadForTailLocked(aligned_addr, aligned_size); !vad_res) {
            return Result<GuestAddr>::Err(vad_res.error());
        }
    }
    const std::uint64_t next_cursor = aligned_addr + aligned_size + kPageSize64K;

    if (initial_prot != Prot::None) {
        if (auto res = detail::OsCommitOrProtect(aligned_addr, aligned_size, initial_prot); !res) {
            return Result<GuestAddr>::Err(res.error());
        }
    }

    cursor_ = next_cursor;
    InsertMappingSortedLocked(MappingRecord{
        aligned_addr, aligned_size, initial_prot, HasProt(initial_prot, Prot::Exec)});
    PublishSnapshotLocked();
    return Result<GuestAddr>::Ok(aligned_addr);
}

Result<GuestAddr> FastmemArena::AllocateFileBackedRegion(std::uint64_t total_size,
                                                         std::uint64_t alignment,
                                                         const std::filesystem::path& file_path,
                                                         std::uint64_t file_offset,
                                                         std::uint64_t file_view_size,
                                                         Prot tail_prot) {
#ifdef _WIN32
    std::unique_lock<std::shared_mutex> lock(mu_);
    if (base_ == 0) return Result<GuestAddr>::Err("FastmemArena is not initialized");
    if (!placeholder_mode_) return Result<GuestAddr>::Err("File-backed Fastmem views unavailable");
    if (total_size == 0 || file_view_size == 0 || total_size > reserved_size_) {
        return Result<GuestAddr>::Err("Invalid file-backed region size");
    }
    if ((file_offset & (kPageSize64K - 1ULL)) != 0ULL || (file_view_size & (kPageSize64K - 1ULL)) != 0ULL) {
        return Result<GuestAddr>::Err("File-backed Fastmem view requires 64 KiB aligned offset and size");
    }
    if (HasProt(tail_prot, Prot::Write) && HasProt(tail_prot, Prot::Exec)) {
        return Result<GuestAddr>::Err("W^X violation: RWX tail protection is forbidden");
    }
    if (alignment == 0 || !IsPowerOfTwo(alignment)) {
        return Result<GuestAddr>::Err("FastmemArena alignment must be a power of two");
    }
    if (alignment < kPageSize64K) alignment = kPageSize64K;

    const std::uint64_t aligned_total = AlignUp(total_size, kPageSize16K);
    if (file_view_size > aligned_total) {
        return Result<GuestAddr>::Err("File-backed view exceeds total region size");
    }
    const std::uint64_t tail_bytes = aligned_total - file_view_size;
    const std::uint64_t tail_vad_bytes = (tail_bytes > 0ULL) ? AlignUp(tail_bytes, kPageSize64K) : 0ULL;

    const GuestAddr min_start = std::max(cursor_, tail_placeholder_base_);
    if (min_start > std::numeric_limits<std::uint64_t>::max() - alignment) {
        return Result<GuestAddr>::Err("File-backed Fastmem alignment overflow");
    }
    const GuestAddr view_base = AlignUp(min_start, alignment);
    const std::uint64_t reserve_span = file_view_size + tail_vad_bytes;
    if (view_base >= tail_placeholder_end_ || reserve_span > (tail_placeholder_end_ - view_base) ||
        kPageSize64K > (tail_placeholder_end_ - view_base - reserve_span)) {
        return Result<GuestAddr>::Err("FastmemArena out of reserved placeholder space for file view");
    }

    if (auto sp = SplitTailPlaceholderLocked(view_base, file_view_size); !sp) {
        return Result<GuestAddr>::Err(sp.error());
    }
    if (auto mv = detail::OsMapFileViewPlaceholderWin32(file_path, view_base, file_offset, file_view_size); !mv) {
        placeholders_.push_back(VaSpan{view_base, file_view_size});
        return Result<GuestAddr>::Err(mv.error());
    }
    auto vit = std::lower_bound(
        mapped_views_.begin(), mapped_views_.end(), view_base,
        [](const VaSpan& existing, GuestAddr target) noexcept { return existing.base < target; });
    mapped_views_.insert(vit, VaSpan{view_base, file_view_size});

    if (tail_vad_bytes > 0ULL) {
        const GuestAddr tail_base = view_base + file_view_size;
        if (auto tsp = SplitTailPlaceholderLocked(tail_base, tail_vad_bytes); !tsp) {
            return Result<GuestAddr>::Err(tsp.error());
        }
        if (auto trep = detail::OsReplacePlaceholderPrivateWin32(tail_base, tail_vad_bytes); !trep) {
            placeholders_.push_back(VaSpan{tail_base, tail_vad_bytes});
            return Result<GuestAddr>::Err(trep.error());
        }
        private_vads_.push_back(VaSpan{tail_base, tail_vad_bytes});
        if (tail_prot != Prot::None) {
            if (auto cm = detail::OsCommitOrProtect(tail_base, tail_bytes, tail_prot); !cm) {
                return Result<GuestAddr>::Err(cm.error());
            }
        }
    }

    cursor_ = view_base + reserve_span + kPageSize64K;
    // File view starts strictly RX (PAGE_EXECUTE_READ, 0 Private Commit, strict W^X); single-page
    // COW patching flips only touched pages briefly via Protect(RW) -> WriteBytes -> Protect(RX).
    InsertMappingSortedLocked(MappingRecord{view_base, file_view_size, Prot::RX, true});
    if (tail_bytes > 0ULL) {
        InsertMappingSortedLocked(MappingRecord{
            view_base + file_view_size, tail_bytes, tail_prot, HasProt(tail_prot, Prot::Exec)});
    }
    PublishSnapshotLocked();
    return Result<GuestAddr>::Ok(view_base);
#else
    (void)total_size; (void)alignment; (void)file_path; (void)file_offset; (void)file_view_size; (void)tail_prot;
    return Result<GuestAddr>::Err("File-backed Fastmem views only implemented on Win32");
#endif
}

Result<void> FastmemArena::DecommitRegion(GuestAddr addr, std::uint64_t size, bool* out_had_exec) {
    if (out_had_exec) *out_had_exec = false;
    if (size == 0) return Result<void>::Ok();
    std::unique_lock<std::shared_mutex> lock(mu_);
    if (!ContainsReservedLocked(addr, size)) return Result<void>::Err("DecommitRegion outside FastmemArena");
    const GuestAddr start = AlignUp(addr, kPageSize4K);
    const GuestAddr end = AlignDown(addr + size, kPageSize4K);
    if (end <= start) return Result<void>::Ok();
    if (!IsCoveredByMappedOrFreeLocked(start, end)) {
        return Result<void>::Err("DecommitRegion includes unmapped memory");
    }
    if (OverlapsFileBackedViewLocked(start, end)) {
        return Result<void>::Err("DecommitRegion cannot decommit file-backed view");
    }
    const bool had_exec = RangeHasEverExec(mappings_, start, end);

    // Decommit every committed sub-range overlapping [start, end).
    bool had_any_mapping = false;
    auto it = std::upper_bound(
        mappings_.begin(), mappings_.end(), start,
        [](GuestAddr target, const MappingRecord& rec) { return target < rec.base; });
    if (it != mappings_.begin()) --it;
    GuestAddr batch_s = 0;
    GuestAddr batch_e = 0;
    auto flush_decommit = [&]() -> Result<void> {
        if (batch_e > batch_s) {
            if (auto res = detail::OsDecommitRange(batch_s, batch_e - batch_s); !res) return res;
            batch_s = 0;
            batch_e = 0;
        }
        return Result<void>::Ok();
    };
    while (it != mappings_.end() && it->base < end) {
        const GuestAddr rec_end = it->base + it->size;
        if (rec_end > start) {
            had_any_mapping = true;
            if (it->prot != Prot::None) {
                const GuestAddr ov_s = std::max(it->base, start);
                const GuestAddr ov_e = std::min(rec_end, end);
                if (batch_e == ov_s) {
                    batch_e = ov_e;
                } else {
                    if (auto r = flush_decommit(); !r) return r;
                    batch_s = ov_s;
                    batch_e = ov_e;
                }
            }
        }
        ++it;
    }
    if (auto r = flush_decommit(); !r) return r;

    if (had_any_mapping) {
        RemoveMappingsRange(mappings_, start, end);
        InsertFreeVaLocked(start, end - start);
        PublishSnapshotLocked();
    }
    if (out_had_exec) *out_had_exec = had_exec;
    return Result<void>::Ok();
}

Result<void> FastmemArena::DecommitPagesKeepReserved(GuestAddr addr, std::uint64_t size, bool* out_had_exec) {
    if (out_had_exec) *out_had_exec = false;
    if (size == 0) return Result<void>::Ok();
    std::unique_lock<std::shared_mutex> lock(mu_);
    if (!ContainsReservedLocked(addr, size)) return Result<void>::Err("DecommitPagesKeepReserved outside FastmemArena");
    const GuestAddr start = AlignUp(addr, kPageSize4K);
    const GuestAddr end = AlignDown(addr + size, kPageSize4K);
    if (end <= start) return Result<void>::Ok();
    const std::uint64_t len = end - start;
    if (!CheckRangeLocked(start, len, false, false)) {
        return Result<void>::Err("DecommitPagesKeepReserved includes unmapped memory");
    }
    if (OverlapsFileBackedViewLocked(start, end)) {
        return Result<void>::Err("DecommitPagesKeepReserved cannot decommit file-backed view");
    }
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
                if (ov_e > ov_s && !OverlapsFileBackedViewLocked(ov_s, ov_e)) {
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

#ifdef _WIN32
    // Split OS protect calls across any file-backed view / private VAD boundary so Windows never sees
    // a VirtualAlloc/VirtualProtect call spanning two distinct VADs.
    GuestAddr cur = start;
    for (const auto& view : mapped_views_) {
        const GuestAddr v_end = view.base + view.size;
        if (v_end <= cur) continue;
        if (view.base >= end) break;
        if (view.base > cur) {
            const GuestAddr priv_end = std::min(view.base, end);
            if (prot != Prot::None) {
                if (auto res = detail::OsCommitOrProtect(cur, priv_end - cur, prot); !res) return res;
            } else {
                if (auto res = detail::OsProtectNoAccess(cur, priv_end, mappings_); !res) return res;
            }
            cur = priv_end;
        }
        const GuestAddr view_ov_end = std::min(v_end, end);
        if (view_ov_end > cur) {
            if (auto res = detail::OsProtectFileViewWin32(cur, view_ov_end - cur, prot); !res) return res;
            cur = view_ov_end;
        }
    }
    if (cur < end) {
        if (prot != Prot::None) {
            if (auto res = detail::OsCommitOrProtect(cur, end - cur, prot); !res) return res;
        } else {
            if (auto res = detail::OsProtectNoAccess(cur, end, mappings_); !res) return res;
        }
    }
#else
    if (prot != Prot::None) {
        if (auto res = detail::OsCommitOrProtect(start, len, prot); !res) return res;
    } else {
        if (auto res = detail::OsProtectNoAccess(start, end, mappings_); !res) return res;
    }
#endif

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
