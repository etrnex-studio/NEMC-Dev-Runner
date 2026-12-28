// SPDX-License-Identifier: Apache-2.0
// Cache-line-aligned per-shard state types for the multi-arena Guest heap allocator.
#pragma once

#include "nemc/common/types.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>

namespace nemc::thunk::bionic {

inline constexpr std::size_t kHeapShards = 32;
inline constexpr std::size_t kHeapBins   = 64;

struct LargeSpanEntry {
    GuestAddr base = 0;
    std::uint64_t size = 0;
};

struct GuestHeapBlock {
    std::uint32_t magic = 0;       // 0x4E454D43U
    std::uint32_t flags = 0;       // bit 0: free, bit 1: cached, bit 2: large, bit 3: decommitted interior, bits 8..15: shard_id
    std::uint64_t size = 0;        // usable payload bytes (multiple of 16, >= 16)
    GuestAddr prev_block = 0;      // previous physically contiguous block in same slab
    GuestAddr next_block = 0;      // next physically contiguous block in same slab
};
static_assert(sizeof(GuestHeapBlock) == 32, "GuestHeapBlock must be 32 bytes (16B aligned)");

#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4324) // Intentional cache-line alignment padding for lock-striped shards.
#endif
struct alignas(64) GuestHeapShard {
    std::mutex mu;
    std::uint64_t non_empty_mask = 0;
    std::array<GuestAddr, kHeapBins> bin_heads{};
    std::atomic<std::uint64_t> total_allocated{0};
    std::atomic<std::uint64_t> total_in_use{0};
    std::uint32_t slab_count = 0;
};
#ifdef _MSC_VER
#pragma warning(pop)
#endif

struct ShardedGuestHeap {
    static constexpr std::uint64_t kDefaultHotLargeBudgetBytes = 128ULL * 1024 * 1024;
    std::array<GuestHeapShard, kHeapShards> shards;
    std::atomic<std::uint64_t> reset_epoch{1};
    std::atomic<std::uint64_t> tls_flush_epoch{0};
    std::atomic<bool> in_lobby_mode{false};
    std::atomic<std::uint64_t> large_allocated{0};
    std::atomic<std::uint64_t> large_in_use{0};
    std::atomic<std::uint64_t> hot_large_budget_bytes{kDefaultHotLargeBudgetBytes};
    std::atomic<bool> post_hud_trimmed{false};
    std::mutex large_mu;
    std::uint64_t hot_large_bytes = 0;
    std::deque<LargeSpanEntry> hot_large_spans;
};

} // namespace nemc::thunk::bionic
