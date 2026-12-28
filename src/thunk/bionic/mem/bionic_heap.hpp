// SPDX-License-Identifier: Apache-2.0
// Sharded multi-arena O(1) segregated free-list Guest heap allocator for bionic_mem.cpp.
// nemc-size-exempt: cohesive sharded Guest heap allocator, sub-slab interior decommit, and slab trim manager
#pragma once

#include "thunk/bionic/bionic_internal.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>
#include <atomic>
#include <bit>
#include <cstring>
#include <vector>

namespace nemc::thunk::bionic::detail {

inline constexpr std::uint32_t kHeapMagic               = 0x4E454D43U;
inline constexpr std::uint32_t kFlagFree                = 1U;
inline constexpr std::uint32_t kFlagCached              = 2U;
inline constexpr std::uint32_t kFlagLarge               = 4U;
inline constexpr std::uint32_t kFlagHasDecommittedPages = 8U;
inline constexpr std::uint64_t kHeaderSize              = sizeof(GuestHeapBlock);
inline constexpr std::size_t   kMaxSingleAlloc          = 512ULL * 1024 * 1024;
inline constexpr std::uint64_t kSubSlabDecommitMinBytes = 128ULL * 1024;
inline constexpr std::size_t   kSubSlabMinBin           = 51U; // SizeToBin(128 KiB) == 51
inline constexpr std::size_t   kEmptySlabMinBin         = 59U; // SizeToBin(512 KiB - 32) == 59

struct PendingSlabDecommit {
    GuestAddr base = 0;
    std::uint64_t size = 0;
};

struct PendingBlockRecommit {
    GuestAddr blk_va = 0;
    std::uint64_t blk_size = 0;
    std::size_t req_size = 0;
    std::uint32_t shard_id = 0;
};

inline void SubAtomicBounded(std::atomic<std::uint64_t>& target, std::uint64_t delta) noexcept {
    std::uint64_t cur = target.load(std::memory_order_relaxed);
    while (cur >= delta && !target.compare_exchange_weak(cur, cur - delta, std::memory_order_relaxed)) {}
}

struct FreeListNode {
    GuestAddr prev_free = 0;
    GuestAddr next_free = 0;
};
static_assert(sizeof(FreeListNode) == 16, "FreeListNode must fit in minimum 16-byte payload");

inline bool IsPowerOfTwo(std::size_t v) noexcept { return v != 0 && (v & (v - 1)) == 0; }

inline constexpr std::uint32_t EncodeShardFlags(std::uint32_t shard_id,
                                                bool is_free,
                                                bool is_cached = false,
                                                bool has_decommitted = false) noexcept {
    return ((shard_id & 0xFFU) << 8) |
           (is_free ? kFlagFree : 0U) |
           (is_cached ? kFlagCached : 0U) |
           (has_decommitted ? kFlagHasDecommittedPages : 0U);
}

inline constexpr std::uint32_t DecodeShardId(std::uint32_t flags) noexcept {
    return (flags >> 8) & 0xFFU;
}

inline std::uint32_t CurrentThreadShardId() noexcept {
    static std::atomic<std::uint32_t> next_shard{0};
    thread_local const std::uint32_t tls_shard =
        next_shard.fetch_add(1U, std::memory_order_relaxed) & static_cast<std::uint32_t>(kHeapShards - 1U);
    return tls_shard;
}

// Monotonic 64-bin segregated size mapping:
// Bins 0..15: exact 16-byte steps (16..256 B); bins 16..63: 4 sub-bins per power-of-2 up to 1 MiB+.
inline std::size_t SizeToBin(std::uint64_t size) noexcept {
    if (size <= 256ULL) {
        return (size <= 16ULL) ? 0U : static_cast<std::size_t>((size >> 4) - 1ULL);
    }
    const std::uint64_t s = size - 1ULL;
    const unsigned msb = static_cast<unsigned>(std::bit_width(s)) - 1U;
    const unsigned sub = static_cast<unsigned>((s >> (msb - 2U)) & 3ULL);
    const std::size_t bin = 16U + static_cast<std::size_t>(msb - 8U) * 4U + sub;
    return std::min<std::size_t>(bin, kHeapBins - 1U);
}

// Computes the strictly interior 64 KiB-aligned page range inside a free block >= 128 KiB,
// guaranteeing that the block header, FreeListNode, and any neighbor boundary pages remain committed.
[[nodiscard]] inline constexpr bool ComputeInteriorDecommitRange(GuestAddr blk_va,
                                                                 std::uint64_t blk_size,
                                                                 GuestAddr& out_start,
                                                                 std::uint64_t& out_len) noexcept {
    if (blk_size < kSubSlabDecommitMinBytes) return false;
    const GuestAddr meta_end = blk_va + kHeaderSize + sizeof(FreeListNode);
    const GuestAddr blk_end = blk_va + kHeaderSize + blk_size;
    const GuestAddr int_start = AlignUp(meta_end, kPageSize64K);
    const GuestAddr int_end = AlignDown(blk_end, kPageSize64K);
    if (int_end <= int_start) return false;
    out_start = int_start;
    out_len = int_end - int_start;
    return true;
}

inline void StoreBlockFlags(GuestHeapBlock* hdr, std::uint32_t flags) noexcept {
    std::atomic_ref<std::uint32_t>(hdr->flags).store(flags, std::memory_order_release);
}

inline void StoreBlockMagic(GuestHeapBlock* hdr, std::uint32_t magic) noexcept {
    std::atomic_ref<std::uint32_t>(hdr->magic).store(magic, std::memory_order_release);
}

inline bool ResolveOwnerShard(const mem::FastmemArena& arena,
                              GuestAddr ptr,
                              GuestAddr& out_cur_va,
                              std::uint32_t& out_shard_id,
                              std::uint64_t* out_size = nullptr,
                              std::uint32_t* out_flags = nullptr) noexcept {
    if (ptr < kHeaderSize) return false;
    const GuestAddr cur_va = ptr - kHeaderSize;
    std::uint32_t magic = 0;
    std::uint32_t flags = 0;
    std::uint64_t blk_size = 0;
    const bool readable = arena.WithWritableRangeLocked(cur_va, kHeaderSize, [&]() noexcept {
        auto* hdr = reinterpret_cast<GuestHeapBlock*>(cur_va);
        magic = std::atomic_ref<std::uint32_t>(hdr->magic).load(std::memory_order_acquire);
        flags = std::atomic_ref<std::uint32_t>(hdr->flags).load(std::memory_order_acquire);
        blk_size = hdr->size;
    });
    if (!readable) return false;
    const std::uint32_t sid = DecodeShardId(flags);
    if (magic != kHeapMagic || (flags & (kFlagFree | kFlagCached)) != 0 || sid >= kHeapShards) return false;
    out_cur_va = cur_va;
    out_shard_id = sid;
    if (out_size) *out_size = blk_size;
    if (out_flags) *out_flags = flags;
    return true;
}

inline void LinkNextPrev(const mem::FastmemArena& arena, GuestAddr next_va, GuestAddr prev_va) noexcept {
    if (next_va != 0 && arena.IsWritable(next_va, kHeaderSize)) {
        auto* nxt = reinterpret_cast<GuestHeapBlock*>(next_va);
        if (nxt->magic == kHeapMagic) nxt->prev_block = prev_va;
    }
}

inline void InsertFreeBlockLocked(const mem::FastmemArena& arena,
                                  GuestHeapShard& shard,
                                  GuestAddr blk_va,
                                  std::uint64_t size) noexcept {
    const std::size_t bin = SizeToBin(size);
    auto* node = reinterpret_cast<FreeListNode*>(blk_va + kHeaderSize);
    const GuestAddr old_head = shard.bin_heads[bin];
    node->prev_free = 0;
    node->next_free = old_head;
    if (old_head != 0 && arena.IsWritable(old_head, kHeaderSize + sizeof(FreeListNode))) {
        reinterpret_cast<FreeListNode*>(old_head + kHeaderSize)->prev_free = blk_va;
    }
    shard.bin_heads[bin] = blk_va;
    shard.non_empty_mask |= (1ULL << bin);
}

inline void RemoveFreeBlockLocked(const mem::FastmemArena& arena,
                                  GuestHeapShard& shard,
                                  GuestAddr blk_va,
                                  std::uint64_t size) noexcept {
    const std::size_t bin = SizeToBin(size);
    auto* node = reinterpret_cast<FreeListNode*>(blk_va + kHeaderSize);
    const GuestAddr prev_va = node->prev_free;
    const GuestAddr next_va = node->next_free;
    if (prev_va != 0) {
        if (arena.IsWritable(prev_va, kHeaderSize + sizeof(FreeListNode))) {
            reinterpret_cast<FreeListNode*>(prev_va + kHeaderSize)->next_free = next_va;
        }
    } else if (shard.bin_heads[bin] == blk_va) {
        shard.bin_heads[bin] = next_va;
    }
    if (next_va != 0 && arena.IsWritable(next_va, kHeaderSize + sizeof(FreeListNode))) {
        reinterpret_cast<FreeListNode*>(next_va + kHeaderSize)->prev_free = prev_va;
    }
    node->prev_free = 0;
    node->next_free = 0;
    if (shard.bin_heads[bin] == 0) {
        shard.non_empty_mask &= ~(1ULL << bin);
    }
}

inline GuestAddr TryPopFromBinLocked(const mem::FastmemArena& arena,
                                     GuestHeapShard& shard,
                                     std::uint32_t shard_id,
                                     std::size_t bin,
                                     std::size_t req_size,
                                     std::size_t eff_align,
                                     std::size_t scan_limit,
                                     PendingBlockRecommit* out_recommit = nullptr) noexcept {
    GuestAddr cur = shard.bin_heads[bin];
    std::size_t steps = 0;
    while (cur != 0) {
        if (scan_limit > 0 && steps++ >= scan_limit) break;
        if (!arena.IsWritable(cur, kHeaderSize + sizeof(FreeListNode))) break;
        auto* hdr = reinterpret_cast<GuestHeapBlock*>(cur);
        if (hdr->magic != kHeapMagic || (hdr->flags & kFlagFree) == 0 ||
            DecodeShardId(hdr->flags) != shard_id) {
            break;
        }
        const GuestAddr next_free = reinterpret_cast<const FreeListNode*>(cur + kHeaderSize)->next_free;
        const GuestAddr payload = cur + kHeaderSize;
        if (hdr->size >= req_size && (payload % eff_align) == 0) {
            if ((hdr->flags & kFlagHasDecommittedPages) != 0U) {
                if (!out_recommit) {
                    cur = next_free;
                    continue;
                }
                RemoveFreeBlockLocked(arena, shard, cur, hdr->size);
                // Mark claimed (kFlagCached) so no concurrent free/coalesce/alloc can touch this block
                // while shard.mu is released to recommit pages via arena.Protect.
                StoreBlockFlags(hdr, EncodeShardFlags(shard_id, false, true, true));
                *out_recommit = PendingBlockRecommit{cur, hdr->size, req_size, shard_id};
                return 0;
            }
            RemoveFreeBlockLocked(arena, shard, cur, hdr->size);
            if (hdr->size >= req_size + kHeaderSize + 16) {
                const GuestAddr split_va = payload + req_size;
                auto* split = reinterpret_cast<GuestHeapBlock*>(split_va);
                StoreBlockMagic(split, kHeapMagic);
                StoreBlockFlags(split, EncodeShardFlags(shard_id, true));
                split->size = hdr->size - req_size - kHeaderSize;
                split->prev_block = cur;
                split->next_block = hdr->next_block;
                LinkNextPrev(arena, hdr->next_block, split_va);
                hdr->size = req_size;
                hdr->next_block = split_va;
                InsertFreeBlockLocked(arena, shard, split_va, split->size);
            }
            StoreBlockFlags(hdr, EncodeShardFlags(shard_id, false));
            shard.total_in_use.fetch_add(hdr->size, std::memory_order_relaxed);
            return payload;
        }
        cur = next_free;
    }
    return 0;
}

inline GuestAddr AllocateFromFreeListLocked(const mem::FastmemArena& arena,
                                            GuestHeapShard& shard,
                                            std::uint32_t shard_id,
                                            std::size_t req_size,
                                            std::size_t eff_align,
                                            PendingBlockRecommit* out_recommit = nullptr) noexcept {
    const std::size_t start_bin = SizeToBin(req_size);
    if ((shard.non_empty_mask & (1ULL << start_bin)) != 0ULL) {
        const std::size_t lim = (start_bin == kHeapBins - 1U)
            ? 0U : ((eff_align == 16U && start_bin < 16U) ? 1U : 16U);
        if (const GuestAddr p = TryPopFromBinLocked(arena, shard, shard_id, start_bin, req_size, eff_align, lim, out_recommit);
            p != 0 || (out_recommit && out_recommit->blk_va != 0)) {
            return p;
        }
    }
    if (start_bin + 1U < kHeapBins) {
        std::uint64_t mask = shard.non_empty_mask & (~0ULL << (start_bin + 1U));
        while (mask != 0ULL) {
            const std::size_t bin = static_cast<std::size_t>(std::countr_zero(mask));
            mask &= (mask - 1ULL);
            const std::size_t lim = (eff_align == 16U) ? 1U : 8U;
            if (const GuestAddr p = TryPopFromBinLocked(arena, shard, shard_id, bin, req_size, eff_align, lim, out_recommit);
                p != 0 || (out_recommit && out_recommit->blk_va != 0)) {
                return p;
            }
            if (eff_align == 16U) break;
        }
    }
    return 0;
}

inline GuestAddr FinishRecommitAndSplitAllocation(mem::FastmemArena& arena,
                                                  GuestHeapShard& shard,
                                                  const PendingBlockRecommit& req) noexcept {
    const GuestAddr payload = req.blk_va + kHeaderSize;
    const GuestAddr blk_end = payload + req.blk_size;
    const bool will_split = (req.blk_size >= req.req_size + kHeaderSize + 16);
    const GuestAddr need_end = will_split
        ? std::min<GuestAddr>(blk_end, payload + req.req_size + kHeaderSize + sizeof(FreeListNode))
        : blk_end;
    const GuestAddr recommit_start = AlignDown(payload, kPageSize4K);
    const GuestAddr recommit_end = std::min<GuestAddr>(AlignUp(need_end, kPageSize4K), AlignUp(blk_end, kPageSize4K));
    const bool ok = (recommit_end <= recommit_start) ||
                    arena.Protect(recommit_start, recommit_end - recommit_start, mem::Prot::RW).ok();

    std::lock_guard<std::mutex> lock(shard.mu);
    auto* hdr = reinterpret_cast<GuestHeapBlock*>(req.blk_va);
    if (!ok) {
        StoreBlockFlags(hdr, EncodeShardFlags(req.shard_id, true, false, true));
        InsertFreeBlockLocked(arena, shard, req.blk_va, hdr->size);
        return 0;
    }
    if (will_split) {
        const GuestAddr split_va = payload + req.req_size;
        const bool tail_may_have_decommit = (blk_end > recommit_end);
        auto* split = reinterpret_cast<GuestHeapBlock*>(split_va);
        StoreBlockMagic(split, kHeapMagic);
        StoreBlockFlags(split, EncodeShardFlags(req.shard_id, true, false, tail_may_have_decommit));
        split->size = hdr->size - req.req_size - kHeaderSize;
        split->prev_block = req.blk_va;
        split->next_block = hdr->next_block;
        LinkNextPrev(arena, hdr->next_block, split_va);
        hdr->size = req.req_size;
        hdr->next_block = split_va;
        InsertFreeBlockLocked(arena, shard, split_va, split->size);
    }
    StoreBlockFlags(hdr, EncodeShardFlags(req.shard_id, false, false, false));
    shard.total_in_use.fetch_add(hdr->size, std::memory_order_relaxed);
    return payload;
}

inline GuestAddr AllocateFromNewSlab(mem::FastmemArena& arena,
                                     GuestHeapShard& shard,
                                     std::uint32_t shard_id,
                                     std::uint32_t slab_count_hint,
                                     std::size_t req_size,
                                     std::size_t eff_align) {
    // 512 KiB for first 2 slabs, 1 MiB for next 2 slabs, 2 MiB max — halves FastmemArena::mu_ slab
    // allocation churn vs 1 MiB while Lobby sub-slab 64 KiB interior decommit still reclaims 2 MiB slabs.
    const std::uint64_t default_slab = (slab_count_hint < 2U)
        ? (512ULL * 1024)
        : ((slab_count_hint < 4U) ? (1ULL * 1024 * 1024) : (2ULL * 1024 * 1024));
    const std::size_t pad = (eff_align > kHeaderSize) ? eff_align : 0;
    const std::uint64_t slab_bytes = std::max<std::uint64_t>(
        default_slab, AlignUp(req_size + kHeaderSize * 2 + pad, kPageSize64K));

    auto slab_res = arena.AllocateRegion(slab_bytes, kPageSize64K, mem::Prot::RW);
    if (!slab_res) {
        log::Error("BionicHeap", "Guest heap slab allocation failed: " + slab_res.error());
        return 0;
    }
    const GuestAddr slab_base = slab_res.value();

    const GuestAddr aligned_payload = AlignUp(slab_base + kHeaderSize, eff_align);
    const GuestAddr blk_va = aligned_payload - kHeaderSize;

    auto* blk = reinterpret_cast<GuestHeapBlock*>(blk_va);
    StoreBlockMagic(blk, kHeapMagic);
    StoreBlockFlags(blk, EncodeShardFlags(shard_id, false));
    blk->size = req_size;
    blk->prev_block = 0;
    blk->next_block = 0;

    GuestAddr rem_va = 0;
    std::uint64_t rem_size = 0;
    const GuestAddr cand_rem = aligned_payload + req_size;
    const GuestAddr slab_end = slab_base + slab_bytes;
    if (slab_end > cand_rem + kHeaderSize + 16) {
        rem_va = cand_rem;
        rem_size = slab_end - rem_va - kHeaderSize;
        auto* rem = reinterpret_cast<GuestHeapBlock*>(rem_va);
        StoreBlockMagic(rem, kHeapMagic);
        StoreBlockFlags(rem, EncodeShardFlags(shard_id, true));
        rem->size = rem_size;
        rem->prev_block = blk_va;
        rem->next_block = 0;
        blk->next_block = rem_va;
    }

    {
        std::lock_guard<std::mutex> lock(shard.mu);
        if (rem_va != 0) InsertFreeBlockLocked(arena, shard, rem_va, rem_size);
        ++shard.slab_count;
    }
    shard.total_allocated.fetch_add(slab_bytes, std::memory_order_relaxed);
    shard.total_in_use.fetch_add(req_size, std::memory_order_relaxed);
    return aligned_payload;
}

inline bool TryExpandInPlaceLocked(const mem::FastmemArena& arena,
                                   GuestHeapShard& shard,
                                   std::uint32_t shard_id,
                                   GuestAddr cur_va,
                                   GuestHeapBlock* hdr,
                                   std::size_t req_size) noexcept {
    const GuestAddr payload = cur_va + kHeaderSize;
    if (hdr->next_block != payload + hdr->size ||
        !arena.IsWritable(hdr->next_block, kHeaderSize + sizeof(FreeListNode))) {
        return false;
    }
    auto* nxt = reinterpret_cast<GuestHeapBlock*>(hdr->next_block);
    if (nxt->magic != kHeapMagic || (nxt->flags & kFlagFree) == 0 ||
        (nxt->flags & kFlagHasDecommittedPages) != 0U ||
        DecodeShardId(nxt->flags) != shard_id) {
        return false;
    }
    const std::uint64_t combined = hdr->size + kHeaderSize + nxt->size;
    if (combined < req_size) return false;

    RemoveFreeBlockLocked(arena, shard, hdr->next_block, nxt->size);
    const GuestAddr after_nxt = nxt->next_block;
    const std::uint64_t old_sz = hdr->size;
    if (combined >= req_size + kHeaderSize + 16) {
        const GuestAddr split_va = payload + req_size;
        auto* split = reinterpret_cast<GuestHeapBlock*>(split_va);
        StoreBlockMagic(split, kHeapMagic);
        StoreBlockFlags(split, EncodeShardFlags(shard_id, true));
        split->size = combined - req_size - kHeaderSize;
        split->prev_block = cur_va;
        split->next_block = after_nxt;
        LinkNextPrev(arena, after_nxt, split_va);
        hdr->size = req_size;
        hdr->next_block = split_va;
        InsertFreeBlockLocked(arena, shard, split_va, split->size);
    } else {
        hdr->size = combined;
        hdr->next_block = after_nxt;
        LinkNextPrev(arena, after_nxt, cur_va);
    }
    shard.total_in_use.fetch_add(hdr->size - old_sz, std::memory_order_relaxed);
    return true;
}

inline bool HasSpareFullSlabLocked(const mem::FastmemArena& arena, const GuestHeapShard& shard,
                                   std::uint32_t shard_id) noexcept {
    std::uint64_t mask = shard.non_empty_mask & (~0ULL << kEmptySlabMinBin);
    while (mask != 0ULL) {
        const std::size_t bin = static_cast<std::size_t>(std::countr_zero(mask));
        mask &= (mask - 1ULL);
        GuestAddr cur = shard.bin_heads[bin];
        for (std::size_t steps = 0; cur != 0 && steps < 64U; ++steps) {
            if (!arena.IsWritable(cur, kHeaderSize + sizeof(FreeListNode))) break;
            const auto* h = reinterpret_cast<const GuestHeapBlock*>(cur);
            if (h->magic != kHeapMagic || (h->flags & kFlagFree) == 0 || DecodeShardId(h->flags) != shard_id) break;
            if (h->prev_block == 0 && h->next_block == 0) return true;
            cur = reinterpret_cast<const FreeListNode*>(cur + kHeaderSize)->next_free;
        }
    }
    return false;
}

inline void CoalesceAndReleaseLocked(const mem::FastmemArena& arena, GuestHeapShard& shard,
                                     std::uint32_t shard_id, GuestAddr cur_va, GuestHeapBlock* hdr,
                                     PendingSlabDecommit* pending_decommit,
                                     bool aggressive_empty_slab_decommit = false) noexcept {
    bool has_decommitted = (hdr->flags & kFlagHasDecommittedPages) != 0U;
    if (hdr->next_block == cur_va + kHeaderSize + hdr->size &&
        arena.IsWritable(hdr->next_block, kHeaderSize + sizeof(FreeListNode))) {
        auto* nxt = reinterpret_cast<GuestHeapBlock*>(hdr->next_block);
        if (nxt->magic == kHeapMagic && (nxt->flags & kFlagFree) != 0 && DecodeShardId(nxt->flags) == shard_id) {
            has_decommitted = has_decommitted || ((nxt->flags & kFlagHasDecommittedPages) != 0U);
            RemoveFreeBlockLocked(arena, shard, hdr->next_block, nxt->size);
            hdr->size += kHeaderSize + nxt->size;
            hdr->next_block = nxt->next_block;
            LinkNextPrev(arena, hdr->next_block, cur_va);
        }
    }
    if (hdr->prev_block != 0 && arena.IsWritable(hdr->prev_block, kHeaderSize + sizeof(FreeListNode))) {
        auto* prev = reinterpret_cast<GuestHeapBlock*>(hdr->prev_block);
        if (prev->magic == kHeapMagic && (prev->flags & kFlagFree) != 0 && DecodeShardId(prev->flags) == shard_id &&
            hdr->prev_block + kHeaderSize + prev->size == cur_va) {
            has_decommitted = has_decommitted || ((prev->flags & kFlagHasDecommittedPages) != 0U);
            RemoveFreeBlockLocked(arena, shard, hdr->prev_block, prev->size);
            prev->size += kHeaderSize + hdr->size;
            prev->next_block = hdr->next_block;
            LinkNextPrev(arena, prev->next_block, hdr->prev_block);
            cur_va = hdr->prev_block;
            hdr = prev;
        }
    }
    if (pending_decommit != nullptr && hdr->prev_block == 0 && hdr->next_block == 0 &&
        (aggressive_empty_slab_decommit ||
         (shard.slab_count > 1U && HasSpareFullSlabLocked(arena, shard, shard_id)))) {
        const GuestAddr slab_base = AlignDown(cur_va, kPageSize64K);
        const GuestAddr slab_end = AlignUp(cur_va + kHeaderSize + hdr->size, kPageSize64K);
        const std::uint64_t slab_bytes = (slab_end > slab_base) ? (slab_end - slab_base) : 0ULL;
        if (slab_bytes >= kPageSize64K) {
            StoreBlockMagic(hdr, 0U);
            StoreBlockFlags(hdr, 0U);
            if (shard.slab_count > 0U) --shard.slab_count;
            SubAtomicBounded(shard.total_allocated, slab_bytes);
            *pending_decommit = PendingSlabDecommit{slab_base, slab_bytes};
            return;
        }
    }
    StoreBlockFlags(hdr, EncodeShardFlags(shard_id, true, false, has_decommitted));
    InsertFreeBlockLocked(arena, shard, cur_va, hdr->size);
}

inline void FreeBlockInShardLocked(const mem::FastmemArena& arena, GuestHeapShard& shard,
                                   std::uint32_t shard_id, GuestAddr cur_va, GuestHeapBlock* hdr,
                                   PendingSlabDecommit* pending_decommit = nullptr,
                                   bool aggressive_empty_slab_decommit = false) noexcept {
    StoreBlockFlags(hdr, EncodeShardFlags(shard_id, true));
    SubAtomicBounded(shard.total_in_use, hdr->size);
    CoalesceAndReleaseLocked(arena, shard, shard_id, cur_va, hdr, pending_decommit, aggressive_empty_slab_decommit);
}

inline bool ExecutePendingSlabDecommit(mem::FastmemArena& arena, GuestHeapShard& shard,
                                       const PendingSlabDecommit& pending) noexcept {
    (void)shard;
    if (pending.base == 0 || pending.size == 0) return false;
    // Decommit empty slabs back to the OS (MEM_DECOMMIT) and recycle their VA range in FastmemArena.
    // ResolveOwnerShard and GuestFree guard header reads via FastmemArena::WithWritableRangeLocked.
    return arena.DecommitRegion(pending.base, pending.size).ok();
}

inline void TrimEmptyHeapSlabs(BionicContext& ctx,
                               std::uint64_t& out_freed_bytes,
                               std::size_t& out_freed_slabs,
                               bool trim_subslab_interior = true) noexcept {
    out_freed_bytes = 0;
    out_freed_slabs = 0;
    struct PendingSubSlabDecommit {
        GuestAddr blk_va = 0;
        GuestAddr int_start = 0;
        std::uint64_t int_len = 0;
        bool ok = false;
    };
    const bool aggressive = ctx.heap.in_lobby_mode.load(std::memory_order_acquire);

    for (std::uint32_t sid = 0; sid < kHeapShards; ++sid) {
        auto& shard = ctx.heap.shards[sid];
        std::vector<PendingSlabDecommit> pending_slabs;
        std::vector<PendingSubSlabDecommit> pending_subslabs;
        {
            std::lock_guard<std::mutex> lock(shard.mu);
            const std::size_t min_bin = trim_subslab_interior ? kSubSlabMinBin : kEmptySlabMinBin;
            std::uint64_t mask = shard.non_empty_mask & (~0ULL << min_bin);
            while (mask != 0ULL) {
                const std::size_t bin = static_cast<std::size_t>(std::countr_zero(mask));
                mask &= (mask - 1ULL);
                GuestAddr cur = shard.bin_heads[bin];
                std::size_t steps = 0;
                while (cur != 0 && steps++ < 256U) {
                    if (!ctx.arena.IsWritable(cur, kHeaderSize + sizeof(FreeListNode))) break;
                    auto* h = reinterpret_cast<GuestHeapBlock*>(cur);
                    if (h->magic != kHeapMagic || (h->flags & kFlagFree) == 0 ||
                        DecodeShardId(h->flags) != sid) {
                        break;
                    }
                    const GuestAddr next_free =
                        reinterpret_cast<const FreeListNode*>(cur + kHeaderSize)->next_free;
                    if (h->prev_block == 0 && h->next_block == 0) {
                        const GuestAddr slab_base = AlignDown(cur, kPageSize64K);
                        const GuestAddr slab_end = AlignUp(cur + kHeaderSize + h->size, kPageSize64K);
                        const std::uint64_t slab_bytes =
                            (slab_end > slab_base) ? (slab_end - slab_base) : 0ULL;
                        if (slab_bytes >= kPageSize64K) {
                            RemoveFreeBlockLocked(ctx.arena, shard, cur, h->size);
                            StoreBlockMagic(h, 0U);
                            StoreBlockFlags(h, 0U);
                            if (shard.slab_count > 0U) --shard.slab_count;
                            SubAtomicBounded(shard.total_allocated, slab_bytes);
                            pending_slabs.push_back(PendingSlabDecommit{slab_base, slab_bytes});
                        }
                    } else if (trim_subslab_interior && (h->flags & kFlagHasDecommittedPages) == 0U) {
                        GuestAddr int_start = 0;
                        std::uint64_t int_len = 0;
                        if (ComputeInteriorDecommitRange(cur, h->size, int_start, int_len)) {
                            // Claim block as kFlagCached before releasing shard.mu so no concurrent
                            // allocator/coalescer can touch [int_start, int_start + int_len).
                            RemoveFreeBlockLocked(ctx.arena, shard, cur, h->size);
                            StoreBlockFlags(h, EncodeShardFlags(sid, false, true, false));
                            pending_subslabs.push_back(PendingSubSlabDecommit{cur, int_start, int_len, false});
                        }
                    }
                    cur = next_free;
                }
            }
        }
        for (const auto& pending : pending_slabs) {
            if (ExecutePendingSlabDecommit(ctx.arena, shard, pending)) {
                out_freed_bytes += pending.size;
                ++out_freed_slabs;
            }
        }
        if (!pending_subslabs.empty()) {
            for (auto& sub : pending_subslabs) {
                sub.ok = ctx.arena.DecommitPagesKeepReserved(sub.int_start, sub.int_len).ok();
                if (sub.ok) out_freed_bytes += sub.int_len;
            }
            std::vector<PendingSlabDecommit> extra_slabs;
            {
                std::lock_guard<std::mutex> lock(shard.mu);
                for (const auto& sub : pending_subslabs) {
                    if (!ctx.arena.IsWritable(sub.blk_va, kHeaderSize + sizeof(FreeListNode))) continue;
                    auto* h = reinterpret_cast<GuestHeapBlock*>(sub.blk_va);
                    StoreBlockFlags(h, EncodeShardFlags(sid, true, false, sub.ok));
                    PendingSlabDecommit extra{};
                    CoalesceAndReleaseLocked(ctx.arena, shard, sid, sub.blk_va, h, &extra, aggressive);
                    if (extra.size > 0) extra_slabs.push_back(extra);
                }
            }
            for (const auto& extra : extra_slabs) {
                if (ExecutePendingSlabDecommit(ctx.arena, shard, extra)) {
                    out_freed_bytes += extra.size;
                    ++out_freed_slabs;
                }
            }
        }
    }
}

} // namespace nemc::thunk::bionic::detail
