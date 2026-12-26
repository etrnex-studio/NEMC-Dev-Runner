// SPDX-License-Identifier: Apache-2.0
// Lock-free thread-local small+medium bin magazine cache (<=4 KiB) atop the sharded Guest heap.
#pragma once

#include "thunk/bionic/bionic_internal.hpp"
#include "thunk/bionic/mem/bionic_heap.hpp"

#include <array>
#include <atomic>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>

namespace nemc::thunk::bionic::detail {

inline constexpr std::size_t kTcacheMaxSize        = 512U;
inline constexpr std::size_t kTcacheClasses        = 32U; // Host magazine: 16..512B (16B steps)
inline constexpr std::size_t kTcacheMaxPerBin      = 48U;
inline constexpr std::size_t kTcacheFlushHalf      = 24U;
inline constexpr std::size_t kTcacheRefillBatch    = 16U;
inline constexpr std::size_t kTlsMedMaxSize        = 4096U;
inline constexpr std::size_t kTlsTotalClasses      = 46U; // 32 small (<=512B) + 14 med (768..4096B)
inline constexpr std::size_t kTlsMedMaxPerBin      = 12U;
inline constexpr std::size_t kTlsMedFlushHalf      = 6U;
inline constexpr std::size_t kTlsMedRefillBatch    = 6U;
inline constexpr std::uint64_t kGuestTlsHeapHeadsOffset  = 0x1000ULL;
inline constexpr std::uint64_t kGuestTlsHeapCountsOffset = 0x1200ULL;

[[nodiscard]] inline std::size_t GuestTlsClassForExactSize(std::uint64_t sz) noexcept {
    if (sz >= 16ULL && sz <= kTcacheMaxSize && (sz & 15ULL) == 0ULL) {
        return static_cast<std::size_t>((sz >> 4) - 1ULL);
    }
    if (sz > kTcacheMaxSize && sz <= kTlsMedMaxSize && (sz & 255ULL) == 0ULL) {
        return 30U + static_cast<std::size_t>((sz - 1ULL) >> 8);
    }
    return kTlsTotalClasses;
}

inline void FlushCachedSliceToShards(BionicContext& ctx, const GuestAddr* ptrs, std::size_t count) noexcept {
    if (count == 0 || ctx.arena.ReservedBase() == 0) return;
    std::uint32_t locked_sid = kHeapShards;
    std::unique_lock<std::mutex> shard_lock;
    std::array<std::pair<std::uint32_t, PendingSlabDecommit>, 16> pending_decommits{};
    std::size_t decommit_count = 0;

    for (std::size_t i = 0; i < count; ++i) {
        const GuestAddr ptr = ptrs[i];
        if (ptr < kHeaderSize || !ctx.arena.IsWritable(ptr - kHeaderSize, kHeaderSize)) continue;
        const GuestAddr cur_va = ptr - kHeaderSize;
        auto* hdr = reinterpret_cast<GuestHeapBlock*>(cur_va);
        const std::uint32_t magic = std::atomic_ref<std::uint32_t>(hdr->magic).load(std::memory_order_acquire);
        const std::uint32_t flags = std::atomic_ref<std::uint32_t>(hdr->flags).load(std::memory_order_acquire);
        const std::uint32_t sid = DecodeShardId(flags);
        if (magic != kHeapMagic || (flags & kFlagCached) == 0 || (flags & kFlagFree) != 0 || sid >= kHeapShards) {
            continue;
        }
        if (sid != locked_sid) {
            if (shard_lock.owns_lock()) shard_lock.unlock();
            shard_lock = std::unique_lock<std::mutex>(ctx.heap.shards[sid].mu);
            locked_sid = sid;
        }
        PendingSlabDecommit pd{};
        FreeBlockInShardLocked(ctx.arena, ctx.heap.shards[sid], sid, cur_va, hdr,
                               (decommit_count < pending_decommits.size()) ? &pd : nullptr);
        if (pd.size > 0 && decommit_count < pending_decommits.size()) {
            pending_decommits[decommit_count++] = {sid, pd};
        }
    }
    if (shard_lock.owns_lock()) shard_lock.unlock();
    for (std::size_t i = 0; i < decommit_count; ++i) {
        ExecutePendingSlabDecommit(ctx.arena, ctx.heap.shards[pending_decommits[i].first],
                                   pending_decommits[i].second);
    }
}

struct ThreadHeapMagazine {
    std::uint64_t context_id = 0;
    std::uint64_t epoch = 0;
    std::weak_ptr<BionicContext> owner;
    std::array<std::array<GuestAddr, kTcacheMaxPerBin>, kTcacheClasses> bins{};
    std::array<std::uint16_t, kTcacheClasses> counts{};
    std::uint32_t non_empty_mask = 0;

    ~ThreadHeapMagazine() { FlushAll(); }

    void FlushAll() noexcept {
        if (non_empty_mask == 0U) {
            owner.reset();
            context_id = 0;
            epoch = 0;
            return;
        }
        if (auto ctx = owner.lock()) {
            std::uint32_t mask = non_empty_mask;
            while (mask != 0U) {
                const std::size_t cls = static_cast<std::size_t>(std::countr_zero(mask));
                mask &= (mask - 1U);
                const std::size_t cnt = counts[cls];
                counts[cls] = 0;
                FlushCachedSliceToShards(*ctx, bins[cls].data(), cnt);
            }
        } else {
            counts.fill(0);
        }
        non_empty_mask = 0;
        owner.reset();
        context_id = 0;
        epoch = 0;
    }

    void BindContext(BionicContext& ctx) noexcept {
        const std::uint64_t ep = ctx.heap.reset_epoch.load(std::memory_order_acquire);
        if (context_id == ctx.context_id && epoch == ep) return;
        FlushAll();
        context_id = ctx.context_id;
        epoch = ep;
        owner = ctx.weak_from_this();
        // Ensure FastmemArena TLS cache initializes while this thread is live (never during TLS teardown).
        (void)ctx.arena.snapshot_version();
    }

    [[nodiscard]] GuestAddr TryPop(BionicContext& ctx, std::size_t req_size) noexcept {
        BindContext(ctx);
        const std::size_t cls = (req_size >> 4) - 1U;
        auto& cnt = counts[cls];
        if (cnt == 0U) return 0;
        const GuestAddr ptr = bins[cls][--cnt];
        if (cnt == 0U) non_empty_mask &= ~(1U << cls);
        auto* hdr = reinterpret_cast<GuestHeapBlock*>(ptr - kHeaderSize);
        const std::uint32_t sid = DecodeShardId(hdr->flags);
        StoreBlockFlags(hdr, EncodeShardFlags(sid, false, false));
        return ptr;
    }

    [[nodiscard]] bool TryPush(BionicContext& ctx,
                               GuestAddr ptr,
                               GuestHeapBlock* hdr,
                               std::uint32_t sid) noexcept {
        const std::uint64_t sz = hdr->size;
        if (sz < 16ULL || sz > kTcacheMaxSize || (sz & 15ULL) != 0ULL) return false;
        std::uint32_t expected = EncodeShardFlags(sid, false, false);
        const std::uint32_t desired = EncodeShardFlags(sid, false, true);
        if (!std::atomic_ref<std::uint32_t>(hdr->flags).compare_exchange_strong(
                expected, desired, std::memory_order_acq_rel, std::memory_order_relaxed)) {
            // Block was already freed or cached concurrently; safely ignore duplicate free.
            return true;
        }
        BindContext(ctx);
        const std::size_t cls = static_cast<std::size_t>((sz >> 4) - 1ULL);
        auto& bin = bins[cls];
        auto& cnt = counts[cls];
        if (cnt >= kTcacheMaxPerBin) {
            const std::size_t keep = cnt - kTcacheFlushHalf;
            FlushCachedSliceToShards(ctx, bin.data() + keep, kTcacheFlushHalf);
            cnt = static_cast<std::uint16_t>(keep);
        }
        bin[cnt++] = ptr;
        non_empty_mask |= (1U << cls);
        return true;
    }

    // Batch-refills exact 16B bins (<=256B) while the caller already holds shard.mu.
    void RefillExactFromShardLocked(BionicContext& ctx,
                                    GuestHeapShard& shard,
                                    std::uint32_t sid,
                                    std::size_t req_size) noexcept {
        if (req_size < 16U || req_size > 256U) return;
        const std::uint64_t ep = ctx.heap.reset_epoch.load(std::memory_order_acquire);
        // Never invoke FlushAll() while shard.mu is held; TryPop already bound this context.
        if (context_id != ctx.context_id || epoch != ep) return;
        const std::size_t cls = (req_size >> 4) - 1U;
        if ((shard.non_empty_mask & (1ULL << cls)) == 0ULL) return;
        auto& bin = bins[cls];
        auto& cnt = counts[cls];
        std::size_t refilled = 0;
        while (refilled < kTcacheRefillBatch && cnt < kTcacheMaxPerBin && shard.bin_heads[cls] != 0) {
            const GuestAddr p = TryPopFromBinLocked(ctx.arena, shard, sid, cls, req_size, 16U, 1U);
            if (p == 0) break;
            auto* hdr = reinterpret_cast<GuestHeapBlock*>(p - kHeaderSize);
            if (hdr->size != req_size) {
                FreeBlockInShardLocked(ctx.arena, shard, sid, p - kHeaderSize, hdr);
                break;
            }
            StoreBlockFlags(hdr, EncodeShardFlags(sid, false, true));
            bin[cnt++] = p;
            non_empty_mask |= (1U << cls);
            ++refilled;
        }
    }
};

inline ThreadHeapMagazine& LocalHeapMagazine() noexcept {
    thread_local ThreadHeapMagazine mag{};
    return mag;
}

inline void FlushCurrentThreadHeapCache() noexcept {
    LocalHeapMagazine().FlushAll();
}

[[nodiscard]] inline bool ValidGuestTlsHeap(const mem::FastmemArena& arena, GuestAddr tpidr_el0) noexcept {
    return tpidr_el0 != 0 && arena.IsWritable(tpidr_el0 + kGuestTlsHeapHeadsOffset, 0x300ULL);
}

[[nodiscard]] inline GuestAddr GuestTlsTryPop(BionicContext& ctx,
                                              GuestAddr tpidr_el0,
                                              std::size_t req_size) noexcept {
    const std::size_t cls = GuestTlsClassForExactSize(req_size);
    if (cls >= kTlsTotalClasses || !ValidGuestTlsHeap(ctx.arena, tpidr_el0)) return 0;
    auto* heads = reinterpret_cast<GuestAddr*>(tpidr_el0 + kGuestTlsHeapHeadsOffset);
    auto* counts = reinterpret_cast<std::uint32_t*>(tpidr_el0 + kGuestTlsHeapCountsOffset);
    const GuestAddr ptr = heads[cls];
    if (ptr == 0 || !ctx.arena.IsWritable(ptr, 8)) return 0;
    GuestAddr next = 0;
    std::memcpy(&next, reinterpret_cast<const void*>(ptr), 8);
    heads[cls] = next;
    if (counts[cls] > 0U) --counts[cls];
    auto* hdr = reinterpret_cast<GuestHeapBlock*>(ptr - kHeaderSize);
    StoreBlockFlags(hdr, EncodeShardFlags(DecodeShardId(hdr->flags), false, false));
    return ptr;
}

inline void GuestTlsRefillFromShardLocked(BionicContext& ctx,
                                          GuestHeapShard& shard,
                                          std::uint32_t sid,
                                          std::size_t req_size,
                                          GuestAddr tpidr_el0) noexcept {
    const std::size_t cls = GuestTlsClassForExactSize(req_size);
    if (cls >= kTlsTotalClasses || !ValidGuestTlsHeap(ctx.arena, tpidr_el0)) return;
    const std::size_t max_bin = (cls < kTcacheClasses) ? kTcacheMaxPerBin : kTlsMedMaxPerBin;
    const std::size_t batch_lim = (cls < kTcacheClasses) ? kTcacheRefillBatch : kTlsMedRefillBatch;
    auto* heads = reinterpret_cast<GuestAddr*>(tpidr_el0 + kGuestTlsHeapHeadsOffset);
    auto* counts = reinterpret_cast<std::uint32_t*>(tpidr_el0 + kGuestTlsHeapCountsOffset);
    std::size_t refilled = 0;
    while (refilled < batch_lim && counts[cls] < max_bin) {
        const GuestAddr p = AllocateFromFreeListLocked(ctx.arena, shard, sid, req_size, 16U);
        if (p == 0) break;
        auto* hdr = reinterpret_cast<GuestHeapBlock*>(p - kHeaderSize);
        if (hdr->size != req_size) {
            FreeBlockInShardLocked(ctx.arena, shard, sid, p - kHeaderSize, hdr);
            break;
        }
        StoreBlockFlags(hdr, EncodeShardFlags(sid, false, true));
        const GuestAddr old_head = heads[cls];
        std::memcpy(reinterpret_cast<void*>(p), &old_head, 8);
        heads[cls] = p;
        ++counts[cls];
        ++refilled;
    }
}

[[nodiscard]] inline bool GuestTlsTryPushOrFlush(BionicContext& ctx,
                                                 GuestAddr ptr,
                                                 GuestHeapBlock* hdr,
                                                 std::uint32_t sid,
                                                 GuestAddr tpidr_el0) noexcept {
    const std::size_t cls = GuestTlsClassForExactSize(hdr->size);
    if (cls >= kTlsTotalClasses || !ValidGuestTlsHeap(ctx.arena, tpidr_el0)) return false;
    std::uint32_t expected = EncodeShardFlags(sid, false, false);
    const std::uint32_t desired = EncodeShardFlags(sid, false, true);
    if (!std::atomic_ref<std::uint32_t>(hdr->flags).compare_exchange_strong(
            expected, desired, std::memory_order_acq_rel, std::memory_order_relaxed)) {
        return true;
    }
    const std::size_t max_bin = (cls < kTcacheClasses) ? kTcacheMaxPerBin : kTlsMedMaxPerBin;
    const std::size_t flush_n = (cls < kTcacheClasses) ? kTcacheFlushHalf : kTlsMedFlushHalf;
    auto* heads = reinterpret_cast<GuestAddr*>(tpidr_el0 + kGuestTlsHeapHeadsOffset);
    auto* counts = reinterpret_cast<std::uint32_t*>(tpidr_el0 + kGuestTlsHeapCountsOffset);
    if (counts[cls] >= max_bin) {
        std::array<GuestAddr, kTcacheFlushHalf> batch{};
        std::size_t n = 0;
        GuestAddr cur = heads[cls];
        while (n < flush_n && cur != 0 && ctx.arena.IsWritable(cur, 8)) {
            batch[n++] = cur;
            GuestAddr nxt = 0;
            std::memcpy(&nxt, reinterpret_cast<const void*>(cur), 8);
            cur = nxt;
        }
        heads[cls] = cur;
        counts[cls] = (counts[cls] >= static_cast<std::uint32_t>(n))
            ? (counts[cls] - static_cast<std::uint32_t>(n)) : 0U;
        FlushCachedSliceToShards(ctx, batch.data(), n);
    }
    const GuestAddr old_head = heads[cls];
    std::memcpy(reinterpret_cast<void*>(ptr), &old_head, 8);
    heads[cls] = ptr;
    ++counts[cls];
    return true;
}

inline void FlushGuestTlsHeapCache(BionicContext& ctx, GuestAddr tpidr_el0) noexcept {
    if (!ValidGuestTlsHeap(ctx.arena, tpidr_el0)) return;
    auto* heads = reinterpret_cast<GuestAddr*>(tpidr_el0 + kGuestTlsHeapHeadsOffset);
    auto* counts = reinterpret_cast<std::uint32_t*>(tpidr_el0 + kGuestTlsHeapCountsOffset);
    std::array<GuestAddr, kTcacheMaxPerBin + 8U> batch{};
    for (std::size_t cls = 0; cls < kTlsTotalClasses; ++cls) {
        GuestAddr cur = heads[cls];
        heads[cls] = 0;
        counts[cls] = 0;
        std::size_t n = 0;
        while (cur != 0 && n < batch.size() && ctx.arena.IsWritable(cur, 8)) {
            batch[n++] = cur;
            GuestAddr nxt = 0;
            std::memcpy(&nxt, reinterpret_cast<const void*>(cur), 8);
            cur = nxt;
        }
        if (n > 0) FlushCachedSliceToShards(ctx, batch.data(), n);
    }
}

} // namespace nemc::thunk::bionic::detail
