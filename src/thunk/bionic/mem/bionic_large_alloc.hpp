// SPDX-License-Identifier: Apache-2.0
// Bounded hot-recycling + OS-decommitting large Guest allocator (>=256 KiB).
// Keeps hot 256 KiB..4 MiB spans RW-committed (zero TLB shootdowns) within a 128 MiB budget.
#pragma once

#include "thunk/bionic/bionic_internal.hpp"
#include "thunk/bionic/mem/bionic_heap.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <vector>

namespace nemc::thunk::bionic::detail {

inline constexpr std::size_t   kLargeAllocThreshold      = 256ULL * 1024;
inline constexpr std::uint64_t kLargeHotMaxBlockBytes    = 4ULL * 1024 * 1024;
inline constexpr std::uint64_t kLargeHotBudgetBytes      = 128ULL * 1024 * 1024;
inline constexpr std::uint64_t kPostHudLargeHotBudgetBytes = 64ULL * 1024 * 1024;
inline constexpr std::size_t   kMaxHotLargeSpans         = 128;
inline constexpr std::size_t   kMaxCachedLargeSpans      = 64;

inline void SubAtomicClamped(std::atomic<std::uint64_t>& target, std::uint64_t delta) noexcept {
    std::uint64_t cur = target.load(std::memory_order_relaxed);
    while (cur >= delta &&
           !target.compare_exchange_weak(cur, cur - delta, std::memory_order_relaxed)) {
    }
}

[[nodiscard]] inline bool IsLargeBlock(const GuestHeapBlock* hdr) noexcept {
    const std::uint32_t flags = std::atomic_ref<std::uint32_t>(
        const_cast<GuestHeapBlock*>(hdr)->flags).load(std::memory_order_acquire);
    return (flags & kFlagLarge) != 0U;
}

template <typename SpanContainer>
[[nodiscard]] inline std::size_t FindBestFitSpan(const SpanContainer& spans,
                                                 std::uint64_t need_bytes) noexcept {
    std::size_t best_idx = spans.size();
    const std::uint64_t max_accept = need_bytes + (need_bytes / 2U);
    for (std::size_t i = 0; i < spans.size(); ++i) {
        if (spans[i].size >= need_bytes && spans[i].size <= max_accept) {
            if (best_idx == spans.size() || spans[i].size < spans[best_idx].size) {
                best_idx = i;
            }
        }
    }
    return best_idx;
}

[[nodiscard]] inline GuestAddr AllocateLargeBlock(BionicContext& ctx,
                                                  std::size_t req_size,
                                                  std::size_t eff_align) {
    const std::size_t pad = (eff_align > kHeaderSize) ? eff_align : 0U;
    const std::uint64_t need_bytes = AlignUp(req_size + kHeaderSize + pad, kPageSize16K);

    GuestAddr region_base = 0;
    std::uint64_t region_cap = need_bytes;
    bool from_hot_cache = false;
    {
        std::lock_guard<std::mutex> lk(ctx.heap.large_mu);
        auto& hot = ctx.heap.hot_large_spans;
        if (const std::size_t idx = FindBestFitSpan(hot, need_bytes); idx < hot.size()) {
            region_base = hot[idx].base;
            region_cap = hot[idx].size;
            hot[idx] = hot.back();
            hot.pop_back();
            ctx.heap.hot_large_bytes = (ctx.heap.hot_large_bytes >= region_cap)
                ? (ctx.heap.hot_large_bytes - region_cap) : 0ULL;
            from_hot_cache = true;
        } else {
            auto& cold = ctx.heap.decommitted_large_spans;
            if (const std::size_t cidx = FindBestFitSpan(cold, need_bytes); cidx < cold.size()) {
                region_base = cold[cidx].base;
                region_cap = cold[cidx].size;
                cold[cidx] = cold.back();
                cold.pop_back();
            }
        }
    }

    if (region_base != 0 && !from_hot_cache) {
        // Recommit full region_cap so the span remains uniform RW and never splits MappingRecord.
        if (!ctx.arena.Protect(region_base, region_cap, mem::Prot::RW)) {
            region_base = 0;
        }
    }
    if (region_base == 0) {
        auto reg = ctx.arena.AllocateRegion(need_bytes, kPageSize64K, mem::Prot::RW);
        if (!reg) {
            log::Error("BionicHeap", "Large Guest allocation failed: " + reg.error());
            return 0;
        }
        region_base = reg.value();
        region_cap = need_bytes;
    }

    const GuestAddr aligned_payload = AlignUp(region_base + kHeaderSize, eff_align);
    const GuestAddr blk_va = aligned_payload - kHeaderSize;
    auto* hdr = reinterpret_cast<GuestHeapBlock*>(blk_va);
    StoreBlockMagic(hdr, kHeapMagic);
    StoreBlockFlags(hdr, EncodeShardFlags(0, false, false) | kFlagLarge);
    hdr->size = req_size;
    hdr->prev_block = region_base;
    hdr->next_block = region_cap;

    if (!from_hot_cache) {
        ctx.heap.large_allocated.fetch_add(region_cap, std::memory_order_relaxed);
    }
    ctx.heap.large_in_use.fetch_add(req_size, std::memory_order_relaxed);
    return aligned_payload;
}

inline void FreeClaimedLargeBlock(BionicContext& ctx,
                                  GuestAddr region_base,
                                  std::uint64_t region_cap,
                                  std::uint64_t req_size) noexcept {
    SubAtomicClamped(ctx.heap.large_in_use, req_size);
    if (region_base == 0 || region_cap == 0) return;

    const std::uint64_t hot_budget = ctx.heap.hot_large_budget_bytes.load(std::memory_order_relaxed);
    std::vector<LargeSpanEntry> to_decommit;
    if (region_cap <= kLargeHotMaxBlockBytes && region_cap <= hot_budget) {
        std::lock_guard<std::mutex> lk(ctx.heap.large_mu);
        auto& hot = ctx.heap.hot_large_spans;
        // Evict oldest hot spans (FIFO) in O(1) if adding this span exceeds budget or slot cap.
        while (!hot.empty() &&
               (hot.size() >= kMaxHotLargeSpans ||
                ctx.heap.hot_large_bytes + region_cap > hot_budget)) {
            to_decommit.push_back(hot.front());
            ctx.heap.hot_large_bytes = (ctx.heap.hot_large_bytes >= hot.front().size)
                ? (ctx.heap.hot_large_bytes - hot.front().size) : 0ULL;
            hot.pop_front();
        }
        hot.push_back(LargeSpanEntry{region_base, region_cap});
        ctx.heap.hot_large_bytes += region_cap;
    } else {
        to_decommit.push_back(LargeSpanEntry{region_base, region_cap});
    }

    for (const auto& span : to_decommit) {
        SubAtomicClamped(ctx.heap.large_allocated, span.size);
        if (ctx.arena.DecommitRegion(span.base, span.size).ok()) {
            std::lock_guard<std::mutex> lk(ctx.heap.large_mu);
            if (ctx.heap.decommitted_large_spans.size() < kMaxCachedLargeSpans) {
                ctx.heap.decommitted_large_spans.push_back(span);
            }
        }
    }
}

inline void FreeLargeBlock(BionicContext& ctx, GuestHeapBlock* hdr) noexcept {
    const GuestAddr cur_va = reinterpret_cast<GuestAddr>(hdr);
    GuestAddr region_base = 0;
    std::uint64_t region_cap = 0;
    std::uint64_t req_size = 0;
    bool claimed = false;
    (void)ctx.arena.WithWritableRangeLocked(cur_va, kHeaderSize, [&]() noexcept {
        std::uint32_t expected = std::atomic_ref<std::uint32_t>(hdr->flags).load(std::memory_order_acquire);
        if ((expected & (kFlagFree | kFlagCached)) != 0U || (expected & kFlagLarge) == 0U) return;
        if (!std::atomic_ref<std::uint32_t>(hdr->flags).compare_exchange_strong(
                expected, expected | kFlagFree, std::memory_order_acq_rel, std::memory_order_relaxed)) {
            return;
        }
        region_base = hdr->prev_block;
        region_cap = hdr->next_block;
        req_size = hdr->size;
        claimed = true;
    });
    if (!claimed) return;
    FreeClaimedLargeBlock(ctx, region_base, region_cap, req_size);
}

inline void TrimLargeHotSpans(BionicContext& ctx,
                              std::uint64_t target_budget_bytes,
                              std::uint64_t& out_freed_bytes) noexcept {
    out_freed_bytes = 0;
    std::vector<LargeSpanEntry> to_decommit;
    {
        std::lock_guard<std::mutex> lk(ctx.heap.large_mu);
        auto& hot = ctx.heap.hot_large_spans;
        while (!hot.empty() && ctx.heap.hot_large_bytes > target_budget_bytes) {
            const LargeSpanEntry span = hot.front();
            hot.pop_front();
            ctx.heap.hot_large_bytes = (ctx.heap.hot_large_bytes >= span.size)
                ? (ctx.heap.hot_large_bytes - span.size) : 0ULL;
            to_decommit.push_back(span);
        }
    }
    for (const auto& span : to_decommit) {
        SubAtomicClamped(ctx.heap.large_allocated, span.size);
        if (ctx.arena.DecommitRegion(span.base, span.size).ok()) {
            out_freed_bytes += span.size;
            std::lock_guard<std::mutex> lk(ctx.heap.large_mu);
            if (ctx.heap.decommitted_large_spans.size() < kMaxCachedLargeSpans) {
                ctx.heap.decommitted_large_spans.push_back(span);
            }
        }
    }
}

} // namespace nemc::thunk::bionic::detail
