// SPDX-License-Identifier: Apache-2.0
// Lock-free thread-local small+medium bin magazine cache (<=32 KiB) atop the sharded Guest heap.
// nemc-size-exempt: cohesive host magazine and Guest TLS heap cache push/pop/refill/flush routines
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
inline constexpr std::size_t kTlsMedClasses        = 14U; // 768..4096B (256B steps)
inline constexpr std::size_t kTlsLargeMedMaxSize   = 32768U; // 32 KiB
inline constexpr std::size_t kTlsLargeMedClasses   = 3U;  // 8 KiB, 16 KiB, 32 KiB
inline constexpr std::size_t kTlsTotalClasses      = 49U; // 32 small + 14 med + 3 large-med (8/16/32 KiB)
inline constexpr std::size_t kTlsMedMaxPerBin      = 12U;
inline constexpr std::size_t kTlsMedFlushHalf      = 6U;
inline constexpr std::size_t kTlsMedRefillBatch    = 6U;
inline constexpr std::size_t kTlsLargeMedMaxCap    = 16U;
// Bounded 4-32 KiB per-thread caps: 16*8K (128K) + 12*16K (192K) + 8*32K (256K) = 576 KiB <= 1 MiB/thread.
inline constexpr std::array<std::size_t, kTlsLargeMedClasses> kTlsLargeMedMaxPerBin   = {16U, 12U, 8U};
inline constexpr std::array<std::size_t, kTlsLargeMedClasses> kTlsLargeMedFlushHalf   = {8U, 6U, 4U};
inline constexpr std::array<std::size_t, kTlsLargeMedClasses> kTlsLargeMedRefillBatch = {4U, 3U, 2U};
inline constexpr std::uint64_t kGuestTlsHeapHeadsOffset  = 0x1000ULL;
inline constexpr std::uint64_t kGuestTlsHeapCountsOffset = 0x1200ULL;

// Tight-slack rounding for 4097..32768 B: snap to 8/16/32 KiB TLS bins only within <=33% slack;
// route intermediate ranges (4097..6144, 8193..12288, 16385..24576) directly to 1/2/4 KiB slab bins.
[[nodiscard]] inline std::size_t RoundUpLargeMedSize(std::size_t sz) noexcept {
    if (sz <= 6144U) return static_cast<std::size_t>(AlignUp(sz, 1024ULL));  // 5 KiB, 6 KiB (direct slab)
    if (sz <= 8192U) return 8192U;                                            // 8 KiB (TLS bin 46)
    if (sz <= 12288U) return static_cast<std::size_t>(AlignUp(sz, 2048ULL));  // 10 KiB, 12 KiB (direct slab)
    if (sz <= 16384U) return 16384U;                                          // 16 KiB (TLS bin 47)
    if (sz <= 24576U) return static_cast<std::size_t>(AlignUp(sz, 4096ULL));  // 20 KiB, 24 KiB (direct slab)
    return 32768U;                                                            // 32 KiB (TLS bin 48)
}

[[nodiscard]] inline std::size_t LargeMedIndexForExactSize(std::uint64_t sz) noexcept {
    if (sz == 8192ULL) return 0U;
    if (sz == 16384ULL) return 1U;
    if (sz == 32768ULL) return 2U;
    return kTlsLargeMedClasses;
}

[[nodiscard]] inline bool IsHostMagazineExactSize(std::uint64_t sz) noexcept {
    return (sz >= 16ULL && sz <= kTcacheMaxSize && (sz & 15ULL) == 0ULL) ||
           (LargeMedIndexForExactSize(sz) < kTlsLargeMedClasses);
}

[[nodiscard]] inline std::size_t GuestTlsClassForExactSize(std::uint64_t sz) noexcept {
    if (sz >= 16ULL && sz <= kTcacheMaxSize && (sz & 15ULL) == 0ULL) {
        return static_cast<std::size_t>((sz >> 4) - 1ULL);
    }
    if (sz > kTcacheMaxSize && sz <= kTlsMedMaxSize && (sz & 255ULL) == 0ULL) {
        return 30U + static_cast<std::size_t>((sz - 1ULL) >> 8);
    }
    const std::size_t lm = LargeMedIndexForExactSize(sz);
    if (lm < kTlsLargeMedClasses) return kTcacheClasses + kTlsMedClasses + lm;
    return kTlsTotalClasses;
}

[[nodiscard]] inline std::size_t GuestTlsBinMax(std::size_t cls) noexcept {
    if (cls < kTcacheClasses) return kTcacheMaxPerBin;
    if (cls < kTcacheClasses + kTlsMedClasses) return kTlsMedMaxPerBin;
    return kTlsLargeMedMaxPerBin[cls - (kTcacheClasses + kTlsMedClasses)];
}

[[nodiscard]] inline std::size_t GuestTlsBinFlushHalf(std::size_t cls) noexcept {
    if (cls < kTcacheClasses) return kTcacheFlushHalf;
    if (cls < kTcacheClasses + kTlsMedClasses) return kTlsMedFlushHalf;
    return kTlsLargeMedFlushHalf[cls - (kTcacheClasses + kTlsMedClasses)];
}

[[nodiscard]] inline std::size_t GuestTlsBinRefillBatch(std::size_t cls) noexcept {
    if (cls < kTcacheClasses) return kTcacheRefillBatch;
    if (cls < kTcacheClasses + kTlsMedClasses) return kTlsMedRefillBatch;
    return kTlsLargeMedRefillBatch[cls - (kTcacheClasses + kTlsMedClasses)];
}

inline void FlushCachedSliceToShards(BionicContext& ctx, const GuestAddr* ptrs, std::size_t count) noexcept {
    if (count == 0 || ctx.arena.ReservedBase() == 0) return;
    std::uint32_t locked_sid = kHeapShards;
    std::unique_lock<std::mutex> shard_lock;
    std::array<std::pair<std::uint32_t, PendingSlabDecommit>, 16> pending_decommits{};
    std::size_t decommit_count = 0;

    const bool aggressive_decommit = ctx.heap.in_lobby_mode.load(std::memory_order_acquire);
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
                               (decommit_count < pending_decommits.size()) ? &pd : nullptr,
                               aggressive_decommit);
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
    std::array<std::array<GuestAddr, kTlsLargeMedMaxCap>, kTlsLargeMedClasses> med_bins{};
    std::array<std::uint16_t, kTlsLargeMedClasses> med_counts{};
    std::uint8_t med_non_empty_mask = 0;

    ~ThreadHeapMagazine() { FlushAll(); }

    void FlushAll() noexcept {
        if (non_empty_mask == 0U && med_non_empty_mask == 0U) {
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
            std::uint32_t mmask = med_non_empty_mask;
            while (mmask != 0U) {
                const std::size_t lm = static_cast<std::size_t>(std::countr_zero(mmask));
                mmask &= (mmask - 1U);
                const std::size_t cnt = med_counts[lm];
                med_counts[lm] = 0;
                FlushCachedSliceToShards(*ctx, med_bins[lm].data(), cnt);
            }
        } else {
            counts.fill(0);
            med_counts.fill(0);
        }
        non_empty_mask = 0;
        med_non_empty_mask = 0;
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
        GuestAddr ptr = 0;
        if (req_size >= 16U && req_size <= kTcacheMaxSize && (req_size & 15U) == 0U) {
            const std::size_t cls = (req_size >> 4) - 1U;
            auto& cnt = counts[cls];
            if (cnt == 0U) return 0;
            ptr = bins[cls][--cnt];
            if (cnt == 0U) non_empty_mask &= ~(1U << cls);
        } else if (const std::size_t lm = LargeMedIndexForExactSize(req_size); lm < kTlsLargeMedClasses) {
            auto& cnt = med_counts[lm];
            if (cnt == 0U) return 0;
            ptr = med_bins[lm][--cnt];
            if (cnt == 0U) med_non_empty_mask &= static_cast<std::uint8_t>(~(1U << lm));
        } else {
            return 0;
        }
        auto* hdr = reinterpret_cast<GuestHeapBlock*>(ptr - kHeaderSize);
        const std::uint32_t sid = DecodeShardId(hdr->flags);
        StoreBlockFlags(hdr, EncodeShardFlags(sid, false, false));
        return ptr;
    }

    // Pushes a block whose header was already atomically claimed with kFlagCached.
    void PushClaimed(BionicContext& ctx, GuestAddr ptr, std::uint64_t sz) noexcept {
        BindContext(ctx);
        if (sz >= 16ULL && sz <= kTcacheMaxSize && (sz & 15ULL) == 0ULL) {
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
            return;
        }
        const std::size_t lm = LargeMedIndexForExactSize(sz);
        if (lm < kTlsLargeMedClasses) {
            auto& bin = med_bins[lm];
            auto& cnt = med_counts[lm];
            if (cnt >= kTlsLargeMedMaxPerBin[lm]) {
                const std::size_t flush_n = kTlsLargeMedFlushHalf[lm];
                const std::size_t keep = cnt - flush_n;
                FlushCachedSliceToShards(ctx, bin.data() + keep, flush_n);
                cnt = static_cast<std::uint16_t>(keep);
            }
            bin[cnt++] = ptr;
            med_non_empty_mask |= static_cast<std::uint8_t>(1U << lm);
        }
    }

    [[nodiscard]] bool TryPush(BionicContext& ctx,
                               GuestAddr ptr,
                               GuestHeapBlock* hdr,
                               std::uint32_t sid) noexcept {
        if (ptr < kHeaderSize) return true;
        const GuestAddr cur_va = ptr - kHeaderSize;
        std::uint64_t sz = 0;
        bool eligible = false;
        bool bad_or_dup = false;
        const bool locked = ctx.arena.WithWritableRangeLocked(cur_va, kHeaderSize, [&]() noexcept {
            if (std::atomic_ref<std::uint32_t>(hdr->magic).load(std::memory_order_acquire) != kHeapMagic) {
                bad_or_dup = true;
                return;
            }
            sz = hdr->size;
            if (!IsHostMagazineExactSize(sz)) return;
            eligible = true;
            std::uint32_t expected = EncodeShardFlags(sid, false, false);
            const std::uint32_t desired = EncodeShardFlags(sid, false, true);
            if (!std::atomic_ref<std::uint32_t>(hdr->flags).compare_exchange_strong(
                    expected, desired, std::memory_order_acq_rel, std::memory_order_relaxed)) {
                // Block was already freed or cached concurrently; safely ignore duplicate free.
                bad_or_dup = true;
            }
        });
        if (!locked || bad_or_dup) return true;
        if (!eligible) return false;
        PushClaimed(ctx, ptr, sz);
        return true;
    }

    // Batch-refills exact 16B bins (<=256B) and exact 8/16/32 KiB bins while shard.mu is held.
    void RefillExactFromShardLocked(BionicContext& ctx,
                                    GuestHeapShard& shard,
                                    std::uint32_t sid,
                                    std::size_t req_size) noexcept {
        const std::uint64_t ep = ctx.heap.reset_epoch.load(std::memory_order_acquire);
        // Never invoke FlushAll() while shard.mu is held; TryPop already bound this context.
        if (context_id != ctx.context_id || epoch != ep) return;
        if (req_size >= 16U && req_size <= 256U && (req_size & 15U) == 0U) {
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
            return;
        }
        if (const std::size_t lm = LargeMedIndexForExactSize(req_size); lm < kTlsLargeMedClasses) {
            const std::size_t hbin = SizeToBin(req_size);
            if ((shard.non_empty_mask & (1ULL << hbin)) == 0ULL) return;
            auto& bin = med_bins[lm];
            auto& cnt = med_counts[lm];
            const std::size_t max_bin = kTlsLargeMedMaxPerBin[lm];
            const std::size_t batch_lim = kTlsLargeMedRefillBatch[lm];
            std::size_t refilled = 0;
            while (refilled < batch_lim && cnt < max_bin && shard.bin_heads[hbin] != 0) {
                const GuestAddr p = TryPopFromBinLocked(ctx.arena, shard, sid, hbin, req_size, 16U, 4U);
                if (p == 0) break;
                auto* hdr = reinterpret_cast<GuestHeapBlock*>(p - kHeaderSize);
                if (hdr->size != req_size) {
                    FreeBlockInShardLocked(ctx.arena, shard, sid, p - kHeaderSize, hdr);
                    break;
                }
                StoreBlockFlags(hdr, EncodeShardFlags(sid, false, true));
                bin[cnt++] = p;
                med_non_empty_mask |= static_cast<std::uint8_t>(1U << lm);
                ++refilled;
            }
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
    const std::size_t max_bin = GuestTlsBinMax(cls);
    const std::size_t batch_lim = GuestTlsBinRefillBatch(cls);
    const bool exact_bin_only = (cls >= kTcacheClasses + kTlsMedClasses);
    const std::size_t hbin = exact_bin_only ? SizeToBin(req_size) : 0U;
    if (exact_bin_only && (shard.non_empty_mask & (1ULL << hbin)) == 0ULL) return;
    auto* heads = reinterpret_cast<GuestAddr*>(tpidr_el0 + kGuestTlsHeapHeadsOffset);
    auto* counts = reinterpret_cast<std::uint32_t*>(tpidr_el0 + kGuestTlsHeapCountsOffset);
    std::size_t refilled = 0;
    while (refilled < batch_lim && counts[cls] < max_bin) {
        const GuestAddr p = exact_bin_only
            ? TryPopFromBinLocked(ctx.arena, shard, sid, hbin, req_size, 16U, 4U)
            : AllocateFromFreeListLocked(ctx.arena, shard, sid, req_size, 16U);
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

// Pushes a block whose header was already atomically claimed with kFlagCached.
inline void GuestTlsPushClaimedOrFlush(BionicContext& ctx,
                                       GuestAddr ptr,
                                       std::size_t cls,
                                       GuestAddr tpidr_el0) noexcept {
    const std::size_t max_bin = GuestTlsBinMax(cls);
    const std::size_t flush_n = GuestTlsBinFlushHalf(cls);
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
}

[[nodiscard]] inline bool GuestTlsTryPushOrFlush(BionicContext& ctx,
                                                 GuestAddr ptr,
                                                 GuestHeapBlock* hdr,
                                                 std::uint32_t sid,
                                                 GuestAddr tpidr_el0) noexcept {
    if (ptr < kHeaderSize) return true;
    if (!ValidGuestTlsHeap(ctx.arena, tpidr_el0)) return false;
    const GuestAddr cur_va = ptr - kHeaderSize;
    std::size_t cls = kTlsTotalClasses;
    bool bad_or_dup = false;
    const bool locked = ctx.arena.WithWritableRangeLocked(cur_va, kHeaderSize, [&]() noexcept {
        if (std::atomic_ref<std::uint32_t>(hdr->magic).load(std::memory_order_acquire) != kHeapMagic) {
            bad_or_dup = true;
            return;
        }
        cls = GuestTlsClassForExactSize(hdr->size);
        if (cls >= kTlsTotalClasses) return;
        std::uint32_t expected = EncodeShardFlags(sid, false, false);
        const std::uint32_t desired = EncodeShardFlags(sid, false, true);
        if (!std::atomic_ref<std::uint32_t>(hdr->flags).compare_exchange_strong(
                expected, desired, std::memory_order_acq_rel, std::memory_order_relaxed)) {
            bad_or_dup = true;
        }
    });
    if (!locked || bad_or_dup) return true;
    if (cls >= kTlsTotalClasses) return false;
    GuestTlsPushClaimedOrFlush(ctx, ptr, cls, tpidr_el0);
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
        while (cur != 0) {
            std::size_t n = 0;
            while (cur != 0 && n < batch.size() && ctx.arena.IsWritable(cur, 8)) {
                batch[n++] = cur;
                GuestAddr nxt = 0;
                std::memcpy(&nxt, reinterpret_cast<const void*>(cur), 8);
                cur = nxt;
            }
            if (n == 0) break;
            FlushCachedSliceToShards(ctx, batch.data(), n);
        }
    }
}

// Per-thread epoch check called on slow-path malloc/free, sched_yield, and condvar/futex wakeup:
// whenever TrimBionicHeapForLobby advances tls_flush_epoch, each live guest thread flushes
// its own GuestTlsHeapCache (tpidr_el0 + 0x1000) and host magazine back to shards.
inline void MaybeFlushThreadHeapCacheOnEpoch(BionicContext& ctx, GuestAddr tpidr_el0) noexcept {
    const std::uint64_t epoch = ctx.heap.tls_flush_epoch.load(std::memory_order_acquire);
    struct ThreadFlushEpochTracker {
        std::uint64_t context_id = 0;
        std::uint64_t last_seen_flush_epoch = 0;
    };
    thread_local ThreadFlushEpochTracker tracker{};
    if (tracker.context_id == ctx.context_id && tracker.last_seen_flush_epoch == epoch) [[likely]] {
        return;
    }
    tracker.context_id = ctx.context_id;
    tracker.last_seen_flush_epoch = epoch;
    if (epoch == 0ULL) return;
    if (tpidr_el0 != 0) FlushGuestTlsHeapCache(ctx, tpidr_el0);
    FlushCurrentThreadHeapCache();
}

} // namespace nemc::thunk::bionic::detail
