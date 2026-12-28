// SPDX-License-Identifier: Apache-2.0
// Implements Guest heap entry points and bounds-checked memory/mmap Bionic shims.
// nemc-size-exempt: cohesive Bionic heap, mmap/madvise, and post-HUD trim shims
#include "thunk/bionic/bionic_internal.hpp"
#include "thunk/bionic/io/bionic_pipe.hpp"
#include "thunk/bionic/mem/bionic_heap.hpp"
#include "thunk/bionic/mem/bionic_large_alloc.hpp"
#include "thunk/bionic/mem/bionic_shared_map.hpp"
#include "thunk/bionic/mem/bionic_tcache.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>

namespace nemc::thunk::bionic {

namespace {

mem::Prot PosixProtToArenaProt(std::uint64_t prot) noexcept {
    mem::Prot out = mem::Prot::None;
    if (prot & 0x1ULL) out = out | mem::Prot::Read;
    if ((prot & 0x2ULL) && (prot & 0x4ULL)) {
        static std::atomic<std::uint64_t> wx_downgrade_count{0};
        const std::uint64_t n = wx_downgrade_count.fetch_add(1, std::memory_order_relaxed) + 1ULL;
        if (n == 1ULL || (n >= 64ULL && ((n & (n - 1ULL)) == 0ULL))) {
            char msg[96]{};
            std::snprintf(msg, sizeof(msg),
                          "W^X downgrade: mmap/mprotect requested RWX, clamping to RW (count=%llu)",
                          static_cast<unsigned long long>(n));
            log::Warn("BionicMem", msg);
        }
        out = out | mem::Prot::Write;
    } else if (prot & 0x4ULL) {
        out = out | mem::Prot::Exec;
    } else if (prot & 0x2ULL) {
        out = out | mem::Prot::Write;
    }
    return out;
}

void InvalidateCodeIfBound(const BionicContext& ctx, GuestAddr addr, std::uint64_t len) noexcept {
    if (addr == 0 || len == 0) return;
    if (auto* spawner = ctx.thunks.thread_spawner()) {
        spawner->InvalidateGuestCodeRange(addr, static_cast<std::size_t>(len));
    }
}

std::mutex g_mem_ctx_mu;
std::unordered_map<const ThunkTable*, std::weak_ptr<BionicContext>> g_mem_ctx_by_table;

void RegisterMemContext(const std::shared_ptr<BionicContext>& ctx) {
    std::lock_guard<std::mutex> lk(g_mem_ctx_mu);
    for (auto it = g_mem_ctx_by_table.begin(); it != g_mem_ctx_by_table.end();) {
        if (it->second.expired()) {
            it = g_mem_ctx_by_table.erase(it);
        } else {
            ++it;
        }
    }
    g_mem_ctx_by_table[&ctx->thunks] = ctx;
}

std::shared_ptr<BionicContext> LookupMemContext(const ThunkTable& thunks) noexcept {
    std::lock_guard<std::mutex> lk(g_mem_ctx_mu);
    auto it = g_mem_ctx_by_table.find(&thunks);
    if (it == g_mem_ctx_by_table.end()) return {};
    auto sp = it->second.lock();
    if (!sp) g_mem_ctx_by_table.erase(it);
    return sp;
}

void TrimBionicHeapAfterHudInternal(BionicContext& ctx) noexcept {
    ctx.heap.in_lobby_mode.store(false, std::memory_order_release);
    ctx.heap.hot_large_budget_bytes.store(detail::kPostHudLargeHotBudgetBytes, std::memory_order_relaxed);
    ctx.heap.post_hud_trimmed.store(true, std::memory_order_release);
    detail::FlushCurrentThreadHeapCache();
    std::uint64_t large_freed_bytes = 0;
    detail::TrimLargeHotSpans(ctx, detail::kPostHudLargeHotBudgetBytes, large_freed_bytes);
    std::uint64_t slabs_freed_bytes = 0;
    std::size_t slabs_freed_count = 0;
    detail::TrimEmptyHeapSlabs(ctx, slabs_freed_bytes, slabs_freed_count, /*trim_subslab_interior=*/false);
    char msg[176]{};
    std::snprintf(
        msg, sizeof(msg),
        "Post-HUD trim: decommitted %.2f MiB large hot spans + %.2f MiB (%zu empty slabs); hot_budget=%llu MiB",
        static_cast<double>(large_freed_bytes) / (1024.0 * 1024.0),
        static_cast<double>(slabs_freed_bytes) / (1024.0 * 1024.0),
        slabs_freed_count,
        static_cast<unsigned long long>(detail::kPostHudLargeHotBudgetBytes / (1024ULL * 1024ULL)));
    log::Info("BionicHeap", msg);
}

void TrimBionicHeapForLobbyInternal(BionicContext& ctx) noexcept {
    ctx.heap.in_lobby_mode.store(true, std::memory_order_release);
    ctx.heap.hot_large_budget_bytes.store(detail::kLobbyLargeHotBudgetBytes, std::memory_order_relaxed);
    const std::uint64_t epoch = ctx.heap.tls_flush_epoch.fetch_add(1ULL, std::memory_order_release) + 1ULL;
    detail::FlushCurrentThreadHeapCache();
    std::uint64_t large_freed_bytes = 0;
    detail::TrimLargeHotSpans(ctx, detail::kLobbyLargeHotBudgetBytes, large_freed_bytes);
    std::uint64_t slabs_freed_bytes = 0;
    std::size_t slabs_freed_count = 0;
    detail::TrimEmptyHeapSlabs(ctx, slabs_freed_bytes, slabs_freed_count, true);
    char msg[192]{};
    std::snprintf(
        msg, sizeof(msg),
        "Lobby trim (epoch=%llu): decommitted %.2f MiB large hot spans + %.2f MiB (%zu empty slabs + sub-slab); hot_budget=%llu MiB",
        static_cast<unsigned long long>(epoch),
        static_cast<double>(large_freed_bytes) / (1024.0 * 1024.0),
        static_cast<double>(slabs_freed_bytes) / (1024.0 * 1024.0),
        slabs_freed_count,
        static_cast<unsigned long long>(detail::kLobbyLargeHotBudgetBytes / (1024ULL * 1024ULL)));
    log::Info("BionicHeap", msg);
}

void RestoreBionicHeapForWorldInternal(BionicContext& ctx) noexcept {
    ctx.heap.in_lobby_mode.store(false, std::memory_order_release);
    ctx.heap.hot_large_budget_bytes.store(detail::kPostHudLargeHotBudgetBytes, std::memory_order_relaxed);
    char msg[128]{};
    std::snprintf(
        msg, sizeof(msg),
        "Restored world heap budgets: hot_budget=%llu MiB, 1-spare-slab hysteresis enabled",
        static_cast<unsigned long long>(detail::kPostHudLargeHotBudgetBytes / (1024ULL * 1024ULL)));
    log::Info("BionicHeap", msg);
}

} // namespace

GuestAddr BionicContext::GuestMalloc(std::size_t size, std::size_t align, GuestAddr tpidr_el0) {
    detail::MaybeFlushThreadHeapCacheOnEpoch(*this, tpidr_el0);
    if (size > detail::kMaxSingleAlloc || !detail::IsPowerOfTwo(align)) return 0;
    const std::size_t eff_align = std::max<std::size_t>(16, align);
    if (eff_align > kPageSize64K) return 0;
    std::size_t req_size = std::max<std::size_t>(16, AlignUp(size, 16));
    if (eff_align == 16U) {
        if (req_size > detail::kTcacheMaxSize && req_size <= detail::kTlsMedMaxSize) {
            req_size = static_cast<std::size_t>(AlignUp(req_size, 256));
        } else if (req_size > detail::kTlsMedMaxSize && req_size <= detail::kTlsLargeMedMaxSize) {
            req_size = detail::RoundUpLargeMedSize(req_size);
        }
    }

    if (req_size >= detail::kLargeAllocThreshold) {
        return detail::AllocateLargeBlock(*this, req_size, eff_align);
    }
    if (eff_align == 16U && req_size <= detail::kTlsLargeMedMaxSize) {
        if (tpidr_el0 != 0) {
            if (const GuestAddr gfast = detail::GuestTlsTryPop(*this, tpidr_el0, req_size); gfast != 0) return gfast;
        } else if (req_size <= detail::kTcacheMaxSize ||
                   detail::LargeMedIndexForExactSize(req_size) < detail::kTlsLargeMedClasses) {
            if (const GuestAddr fast = detail::LocalHeapMagazine().TryPop(*this, req_size); fast != 0) return fast;
        }
    }

    const std::uint32_t sid = detail::CurrentThreadShardId();
    auto& shard = heap.shards[sid];
    std::uint32_t slab_hint = 0;
    detail::PendingBlockRecommit pending_recommit{};
    {
        std::lock_guard<std::mutex> lock(shard.mu);
        if (const GuestAddr reused = detail::AllocateFromFreeListLocked(
                arena, shard, sid, req_size, eff_align, &pending_recommit);
            reused != 0) {
            if (eff_align == 16U && req_size <= detail::kTlsLargeMedMaxSize) {
                if (tpidr_el0 != 0) detail::GuestTlsRefillFromShardLocked(*this, shard, sid, req_size, tpidr_el0);
                else detail::LocalHeapMagazine().RefillExactFromShardLocked(*this, shard, sid, req_size);
            }
            return reused;
        }
        slab_hint = shard.slab_count;
    }
    if (pending_recommit.blk_va != 0) {
        if (const GuestAddr recommitted = detail::FinishRecommitAndSplitAllocation(arena, shard, pending_recommit);
            recommitted != 0) {
            return recommitted;
        }
    }
    const GuestAddr fresh = detail::AllocateFromNewSlab(arena, shard, sid, slab_hint, req_size, eff_align);
    if (fresh != 0 && tpidr_el0 != 0 && eff_align == 16U && req_size <= detail::kTlsMedMaxSize) {
        std::lock_guard<std::mutex> lock(shard.mu);
        detail::GuestTlsRefillFromShardLocked(*this, shard, sid, req_size, tpidr_el0);
    }
    return fresh;
}

GuestAddr BionicContext::GuestCalloc(std::size_t count, std::size_t elem_size, GuestAddr tpidr_el0) {
    if (count == 0 || elem_size == 0) return GuestMalloc(16, 16, tpidr_el0);
    if (count > (detail::kMaxSingleAlloc / elem_size)) return 0;
    const std::size_t total = count * elem_size;
    const GuestAddr p = GuestMalloc(total, 16, tpidr_el0);
    if (p != 0) std::memset(reinterpret_cast<void*>(p), 0, total);
    return p;
}

std::size_t BionicContext::GuestUsableSize(GuestAddr ptr) {
    GuestAddr cur_va = 0;
    std::uint32_t sid = 0;
    std::uint64_t blk_size = 0;
    if (!detail::ResolveOwnerShard(arena, ptr, cur_va, sid, &blk_size)) return 0;
    return static_cast<std::size_t>(blk_size);
}

GuestAddr BionicContext::GuestRealloc(GuestAddr ptr, std::size_t new_size, GuestAddr tpidr_el0) {
    if (ptr == 0) return GuestMalloc(new_size, 16, tpidr_el0);
    if (new_size == 0) { GuestFree(ptr, tpidr_el0); return 0; }
    if (new_size > detail::kMaxSingleAlloc) return 0;
    const std::size_t req_size = std::max<std::size_t>(16, AlignUp(new_size, 16));

    GuestAddr cur_va = 0;
    std::uint32_t sid = 0;
    std::uint64_t fast_old_u64 = 0;
    std::uint32_t fast_flags = 0;
    if (!detail::ResolveOwnerShard(arena, ptr, cur_va, sid, &fast_old_u64, &fast_flags)) return 0;

    const std::size_t fast_old = static_cast<std::size_t>(fast_old_u64);
    const bool is_large = (fast_flags & detail::kFlagLarge) != 0U;
    if (fast_old >= req_size && (!is_large || (fast_old - req_size) < detail::kLargeAllocThreshold)) {
        return ptr;
    }

    std::size_t old_size = fast_old;
    if (!is_large) {
        auto& shard = heap.shards[sid];
        std::lock_guard<std::mutex> lock(shard.mu);
        bool valid_hdr = false;
        (void)arena.WithWritableRangeLocked(cur_va, detail::kHeaderSize, [&]() noexcept {
            auto* hdr = reinterpret_cast<GuestHeapBlock*>(cur_va);
            if (hdr->magic == detail::kHeapMagic &&
                (hdr->flags & (detail::kFlagFree | detail::kFlagCached)) == 0 &&
                detail::DecodeShardId(hdr->flags) == sid) {
                old_size = static_cast<std::size_t>(hdr->size);
                valid_hdr = true;
            }
        });
        if (!valid_hdr) return 0;
        auto* hdr = reinterpret_cast<GuestHeapBlock*>(cur_va);
        if (old_size >= req_size || detail::TryExpandInPlaceLocked(arena, shard, sid, cur_va, hdr, req_size)) {
            return ptr;
        }
    }

    const GuestAddr fresh = GuestMalloc(new_size, 16, tpidr_el0);
    if (fresh == 0) return 0;
    const std::size_t copy_n = std::min(old_size, req_size);
    if (copy_n > 0 && arena.Contains(ptr, copy_n)) {
        std::memcpy(reinterpret_cast<void*>(fresh), reinterpret_cast<const void*>(ptr), copy_n);
    }
    GuestFree(ptr, tpidr_el0);
    return fresh;
}

void BionicContext::GuestFree(GuestAddr ptr, GuestAddr tpidr_el0) {
    if (ptr < detail::kHeaderSize) return;
    const GuestAddr cur_va = ptr - detail::kHeaderSize;
    const bool has_guest_tls = (tpidr_el0 != 0) && detail::ValidGuestTlsHeap(arena, tpidr_el0);

    enum class FreeAction : std::uint8_t { Ignore, Large, GuestTls, HostMag, DirectShard };
    FreeAction action = FreeAction::Ignore;
    std::uint32_t sid = 0;
    std::uint64_t blk_size = 0;
    std::size_t tls_cls = detail::kTlsTotalClasses;
    GuestAddr large_base = 0;
    std::uint64_t large_cap = 0;

    // Single FastmemArena::WithWritableRangeLocked acquisition validates header, resolves owner
    // shard, and atomically claims ownership (kFlagFree for large, kFlagCached for slab) so
    // concurrent DecommitRegion or duplicate frees cannot race or fault.
    (void)arena.WithWritableRangeLocked(cur_va, detail::kHeaderSize, [&]() noexcept {
        auto* hdr = reinterpret_cast<GuestHeapBlock*>(cur_va);
        if (std::atomic_ref<std::uint32_t>(hdr->magic).load(std::memory_order_acquire) != detail::kHeapMagic) {
            return;
        }
        std::uint32_t flags = std::atomic_ref<std::uint32_t>(hdr->flags).load(std::memory_order_acquire);
        if ((flags & (detail::kFlagFree | detail::kFlagCached)) != 0U) return;

        if ((flags & detail::kFlagLarge) != 0U) {
            if (!std::atomic_ref<std::uint32_t>(hdr->flags).compare_exchange_strong(
                    flags, flags | detail::kFlagFree, std::memory_order_acq_rel, std::memory_order_relaxed)) {
                return;
            }
            large_base = hdr->prev_block;
            large_cap = hdr->next_block;
            blk_size = hdr->size;
            action = FreeAction::Large;
            return;
        }

        sid = detail::DecodeShardId(flags);
        if (sid >= kHeapShards) return;
        std::uint32_t expected = detail::EncodeShardFlags(sid, false, false);
        if (flags != expected) return;
        const std::uint32_t desired = detail::EncodeShardFlags(sid, false, true);
        if (!std::atomic_ref<std::uint32_t>(hdr->flags).compare_exchange_strong(
                expected, desired, std::memory_order_acq_rel, std::memory_order_relaxed)) {
            return;
        }
        blk_size = hdr->size;
        if (has_guest_tls) {
            tls_cls = detail::GuestTlsClassForExactSize(blk_size);
            if (tls_cls < detail::kTlsTotalClasses) {
                action = FreeAction::GuestTls;
                return;
            }
        } else if (tpidr_el0 == 0 && detail::IsHostMagazineExactSize(blk_size)) {
            action = FreeAction::HostMag;
            return;
        }
        action = FreeAction::DirectShard;
    });

    switch (action) {
        case FreeAction::Ignore:
            break;
        case FreeAction::Large:
            detail::FreeClaimedLargeBlock(*this, large_base, large_cap, blk_size);
            break;
        case FreeAction::GuestTls:
            detail::GuestTlsPushClaimedOrFlush(*this, ptr, tls_cls, tpidr_el0);
            break;
        case FreeAction::HostMag:
            detail::LocalHeapMagazine().PushClaimed(*this, ptr, blk_size);
            break;
        case FreeAction::DirectShard: {
            auto& shard = heap.shards[sid];
            const bool aggressive_decommit = heap.in_lobby_mode.load(std::memory_order_acquire);
            detail::PendingSlabDecommit pending_decommit{};
            {
                std::lock_guard<std::mutex> lock(shard.mu);
                if (arena.IsWritable(cur_va, detail::kHeaderSize)) {
                    auto* hdr = reinterpret_cast<GuestHeapBlock*>(cur_va);
                    detail::FreeBlockInShardLocked(arena, shard, sid, cur_va, hdr,
                                                   &pending_decommit, aggressive_decommit);
                }
            }
            (void)detail::ExecutePendingSlabDecommit(arena, shard, pending_decommit);
            break;
        }
    }
    detail::MaybeFlushThreadHeapCacheOnEpoch(*this, tpidr_el0);
}

GuestAddr BionicContext::AllocGuestCString(std::string_view text, GuestAddr tpidr_el0) {
    const GuestAddr p = GuestMalloc(text.size() + 1, 16, tpidr_el0);
    if (p == 0) return 0;
    if (!text.empty()) (void)WriteGuestBytes(p, text.data(), text.size());
    const char nul = '\0';
    (void)WriteGuestBytes(p + text.size(), &nul, 1);
    return p;
}

void RegisterBionicMemSubmodule(const std::shared_ptr<BionicContext>& ctx) {
    RegisterMemContext(ctx);
    auto& t = ctx->thunks;
    void* u = ctx.get();
    auto fast_malloc = [](void* p, GuestCpuState& st) { st.x[0] = static_cast<BionicContext*>(p)->GuestMalloc(static_cast<std::size_t>(st.x[0]), 16, st.tpidr_el0); };
    auto fast_free = [](void* p, GuestCpuState& st) { static_cast<BionicContext*>(p)->GuestFree(st.x[0], st.tpidr_el0); st.x[0] = 0; };
    for (const char* s : {"malloc", "_Znwm", "_Znam"}) (void)t.RegisterFast(s, "libc.so", fast_malloc, u, false, 1);
    for (const char* s : {"free", "_ZdlPv", "_ZdaPv"}) (void)t.RegisterFast(s, "libc.so", fast_free, u, false, 1);
    for (const char* s : {"_ZdlPvm", "_ZdaPvm"}) (void)t.RegisterFast(s, "libc.so", fast_free, u, false, 2);
    (void)t.RegisterFast("calloc", "libc.so", [](void* p, GuestCpuState& st) {
        st.x[0] = static_cast<BionicContext*>(p)->GuestCalloc(static_cast<std::size_t>(st.x[0]), static_cast<std::size_t>(st.x[1]), st.tpidr_el0);
    }, u, false, 2);
    (void)t.RegisterFast("realloc", "libc.so", [](void* p, GuestCpuState& st) {
        st.x[0] = static_cast<BionicContext*>(p)->GuestRealloc(st.x[0], static_cast<std::size_t>(st.x[1]), st.tpidr_el0);
    }, u, false, 2);
    for (const char* s : {"memalign", "aligned_alloc"}) {
        (void)t.RegisterFast(s, "libc.so", [](void* p, GuestCpuState& st) {
            st.x[0] = static_cast<BionicContext*>(p)->GuestMalloc(static_cast<std::size_t>(st.x[1]), static_cast<std::size_t>(st.x[0]), st.tpidr_el0);
        }, u, false, 2);
    }
    (void)t.RegisterFast("posix_memalign", "libc.so", [](void* p, GuestCpuState& st) {
        auto* c = static_cast<BionicContext*>(p);
        const std::size_t align = static_cast<std::size_t>(st.x[1]);
        if (align < sizeof(void*) || !detail::IsPowerOfTwo(align) || !c->arena.IsWritable(st.x[0], 8)) { st.x[0] = 22; return; }
        const GuestAddr ptr = c->GuestMalloc(static_cast<std::size_t>(st.x[2]), align, st.tpidr_el0);
        st.x[0] = (ptr != 0 && c->WriteGuestBytes(st.x[0], &ptr, sizeof(ptr))) ? 0ULL : 12ULL;
    }, u, false, 3);
    (void)t.RegisterFast("malloc_usable_size", "libc.so", [](void* p, GuestCpuState& st) {
        st.x[0] = static_cast<BionicContext*>(p)->GuestUsableSize(st.x[0]);
    }, u, false, 1);
    (void)t.Register("mallinfo", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[8] != 0 && ctx->arena.IsWritable(st.x[8], 80)) {
            std::uint64_t total_alloc = ctx->heap.large_allocated.load(std::memory_order_relaxed);
            std::uint64_t total_in_use = ctx->heap.large_in_use.load(std::memory_order_relaxed);
            for (const auto& shard : ctx->heap.shards) {
                total_alloc += shard.total_allocated.load(std::memory_order_relaxed);
                total_in_use += shard.total_in_use.load(std::memory_order_relaxed);
            }
            std::uint64_t info[10]{};
            info[0] = total_alloc; info[7] = total_in_use; info[8] = total_alloc - std::min(total_alloc, total_in_use);
            std::memcpy(reinterpret_cast<void*>(st.x[8]), info, sizeof(info));
        }
        st.x[0] = st.x[8];
    }, false, 9);

    auto fast_memcpy = [](void* p, GuestCpuState& st) {
        auto* c = static_cast<BionicContext*>(p);
        const std::size_t n = static_cast<std::size_t>(st.x[2]);
        if (n == 0 || st.x[0] == st.x[1]) return;
        if (!c->arena.IsWritable(st.x[0], n) || !c->arena.Contains(st.x[1], n)) return;
        const std::uintptr_t d = static_cast<std::uintptr_t>(st.x[0]);
        const std::uintptr_t s = static_cast<std::uintptr_t>(st.x[1]);
        if (d < s ? (s - d >= n) : (d - s >= n)) {
            std::memcpy(reinterpret_cast<void*>(st.x[0]), reinterpret_cast<const void*>(st.x[1]), n);
        } else {
            std::memmove(reinterpret_cast<void*>(st.x[0]), reinterpret_cast<const void*>(st.x[1]), n);
        }
    };
    auto fast_memmove = [](void* p, GuestCpuState& st) {
        auto* c = static_cast<BionicContext*>(p);
        const std::size_t n = static_cast<std::size_t>(st.x[2]);
        if (n > 0 && st.x[0] != st.x[1] && c->arena.IsWritable(st.x[0], n) && c->arena.Contains(st.x[1], n))
            std::memmove(reinterpret_cast<void*>(st.x[0]), reinterpret_cast<const void*>(st.x[1]), n);
    };
    for (const char* s : {"memcpy", "__memcpy_chk", "__nemc_host_memcpy"}) (void)t.RegisterFast(s, "libc.so", fast_memcpy, u, false, 3);
    for (const char* s : {"memmove", "__memmove_chk", "__nemc_host_memmove"}) (void)t.RegisterFast(s, "libc.so", fast_memmove, u, false, 3);
    auto fast_memset = [](void* p, GuestCpuState& st) {
        auto* c = static_cast<BionicContext*>(p);
        const std::size_t n = static_cast<std::size_t>(st.x[2]);
        if (n > 0 && c->arena.IsWritable(st.x[0], n))
            std::memset(reinterpret_cast<void*>(st.x[0]), static_cast<int>(st.x[1] & 0xFFU), n);
    };
    for (const char* s : {"memset", "__memset_chk", "__nemc_host_memset"}) (void)t.RegisterFast(s, "libc.so", fast_memset, u, false, 3);
    auto fast_memcmp = [](void* p, GuestCpuState& st) {
        auto* c = static_cast<BionicContext*>(p);
        const std::size_t n = static_cast<std::size_t>(st.x[2]);
        if (n == 0 || st.x[0] == st.x[1] || !c->arena.Contains(st.x[0], n) || !c->arena.Contains(st.x[1], n)) {
            st.x[0] = 0;
            return;
        }
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(
            std::memcmp(reinterpret_cast<const void*>(st.x[0]), reinterpret_cast<const void*>(st.x[1]), n)));
    };
    for (const char* s : {"memcmp", "__nemc_host_memcmp"}) (void)t.RegisterFast(s, "libc.so", fast_memcmp, u, false, 3);
    (void)t.RegisterFast("memchr", "libc.so", [](void* p, GuestCpuState& st) {
        auto* c = static_cast<BionicContext*>(p);
        const std::size_t n = static_cast<std::size_t>(st.x[2]);
        if (n == 0 || !c->arena.Contains(st.x[0], n)) { st.x[0] = 0; return; }
        const auto* base = reinterpret_cast<const std::uint8_t*>(st.x[0]);
        const void* f = std::memchr(base, static_cast<int>(st.x[1] & 0xFFU), n);
        st.x[0] = f ? (st.x[0] + static_cast<std::uint64_t>(static_cast<const std::uint8_t*>(f) - base)) : 0;
    }, u, false, 3);
    (void)t.RegisterFast("memrchr", "libc.so", [](void* p, GuestCpuState& st) {
        auto* c = static_cast<BionicContext*>(p);
        const std::size_t n = static_cast<std::size_t>(st.x[2]);
        const std::uint8_t ch = static_cast<std::uint8_t>(st.x[1] & 0xFFU);
        if (n == 0 || !c->arena.Contains(st.x[0], n)) { st.x[0] = 0; return; }
        const auto* ptr = reinterpret_cast<const std::uint8_t*>(st.x[0]);
        for (std::size_t i = n; i > 0; --i) if (ptr[i - 1] == ch) { st.x[0] = st.x[0] + (i - 1); return; }
        st.x[0] = 0;
    }, u, false, 3);

    auto hub = detail::GetOrCreateFdHub(ctx->thunks);
    auto shared_maps = std::make_shared<detail::SharedMapRegistry>(ctx->arena, hub);
    {
        std::weak_ptr<detail::SharedMapRegistry> weak_maps = shared_maps;
        std::lock_guard lk(ctx->wakers_mu);
        ctx->extra_wakers.push_back([weak_maps]() {
            if (auto sp = weak_maps.lock()) sp->FlushAll();
        });
    }

    (void)t.Register("mmap", "libc.so", [ctx, hub, shared_maps](GuestCpuState& st) {
        const GuestAddr hint = st.x[0];
        const std::uint64_t req_len = st.x[1];
        const std::uint64_t raw_prot = st.x[2];
        const mem::Prot arena_prot = PosixProtToArenaProt(raw_prot);
        const std::uint64_t flags = st.x[3];
        const int fd = static_cast<int>(static_cast<std::int32_t>(st.x[4]));
        const std::int64_t file_off = static_cast<std::int64_t>(st.x[5]);
        if (req_len == 0) { ctx->SetGuestErrno(st, 22); st.x[0] = ~0ULL; return; }
        const bool is_file_backed = ((flags & 0x20ULL) == 0 && fd >= 0);
        if (is_file_backed && (flags & 0x1ULL) != 0 && mem::HasProt(arena_prot, mem::Prot::Write) &&
            hub->fs().IsReadOnlyFd(fd)) {
            ctx->SetGuestErrno(st, detail::kPosixErofs); st.x[0] = ~0ULL; return;
        }
        if ((flags & 0x10ULL) != 0 && hint != 0) {
            const std::uint64_t fixed_len = AlignUp(req_len, kPageSize4K);
            shared_maps->FlushRange(hint, fixed_len, true);
            if ((flags & 0x20ULL) != 0 && arena_prot == mem::Prot::None) {
                bool had_exec = false;
                if (!ctx->arena.DecommitPagesKeepReserved(hint, fixed_len, &had_exec)) {
                    ctx->SetGuestErrno(st, 12);
                    st.x[0] = ~0ULL;
                    return;
                }
                if (had_exec) InvalidateCodeIfBound(*ctx, hint, fixed_len);
                st.x[0] = hint;
                return;
            }
            const bool had_exec = ctx->arena.HasEverExecOverlap(hint, fixed_len);
            const mem::Prot stage_prot = is_file_backed ? mem::Prot::RW : arena_prot;
            auto prot_res = ctx->arena.Protect(hint, fixed_len, stage_prot);
            if (!prot_res) { ctx->SetGuestErrno(st, 12); st.x[0] = ~0ULL; return; }
            if (is_file_backed) {
                if (ctx->arena.IsWritable(hint, fixed_len)) {
                    std::memset(ctx->arena.HostPtr(hint), 0, static_cast<std::size_t>(fixed_len));
                }
                if (hub->fs().Has(fd)) {
                    const std::int64_t off = std::max<std::int64_t>(0, file_off);
                    (void)hub->fs().Read(fd, ctx->arena.HostPtr(hint), static_cast<std::size_t>(req_len), off);
                    if ((flags & 0x1ULL) != 0 && mem::HasProt(arena_prot, mem::Prot::Write)) {
                        shared_maps->Track(hint, req_len, fd, off);
                    }
                } else {
                    log::Debug("BionicMem", "File MAP_FIXED mmap on non-sandbox fd=" + std::to_string(fd) + "; zero-backed");
                }
                if (arena_prot != mem::Prot::RW) (void)ctx->arena.Protect(hint, fixed_len, arena_prot);
            } else if (mem::HasProt(arena_prot, mem::Prot::Write) && ctx->arena.IsWritable(hint, fixed_len)) {
                std::memset(ctx->arena.HostPtr(hint), 0, static_cast<std::size_t>(fixed_len));
            }
            if ((raw_prot & 0x4ULL) != 0) ctx->arena.MarkEverExec(hint, fixed_len);
            if (had_exec || (raw_prot & 0x4ULL) != 0) InvalidateCodeIfBound(*ctx, hint, fixed_len);
            st.x[0] = hint;
            return;
        }
        const std::uint64_t aligned_len = AlignUp(req_len, kPageSize16K);
        constexpr std::uint64_t k4GiB = 1ULL << 32;
        std::uint64_t align = kPageSize64K;
        if (aligned_len >= k4GiB && ctx->arena.reserved_size() >= (k4GiB * 2ULL)) align = k4GiB;
        const mem::Prot alloc_prot = is_file_backed ? mem::Prot::RW : arena_prot;
        auto res = ctx->arena.AllocateRegion(aligned_len, align, alloc_prot);
        if (!res && align > kPageSize64K) res = ctx->arena.AllocateRegion(aligned_len, kPageSize64K, alloc_prot);
        if (!res) { ctx->SetGuestErrno(st, 12); st.x[0] = ~0ULL; return; }
        const GuestAddr va = res.value();
        if (is_file_backed) {
            if (hub->fs().Has(fd)) {
                const std::int64_t off = std::max<std::int64_t>(0, file_off);
                (void)hub->fs().Read(fd, ctx->arena.HostPtr(va), static_cast<std::size_t>(req_len), off);
                if ((flags & 0x1ULL) != 0 && mem::HasProt(arena_prot, mem::Prot::Write)) {
                    shared_maps->Track(va, req_len, fd, off);
                }
            } else {
                log::Debug("BionicMem", "File mmap on non-sandbox fd=" + std::to_string(fd) + "; zero-backed");
            }
            if (arena_prot != mem::Prot::RW) (void)ctx->arena.Protect(va, aligned_len, arena_prot);
        }
        if ((raw_prot & 0x4ULL) != 0) {
            ctx->arena.MarkEverExec(va, aligned_len);
            InvalidateCodeIfBound(*ctx, va, aligned_len);
        }
        st.x[0] = va;
    }, false, 6);
    (void)t.Register("msync", "libc.so", [shared_maps](GuestCpuState& st) {
        shared_maps->FlushRange(st.x[0], st.x[1], false);
        st.x[0] = 0;
    }, false, 3);
    (void)t.Register("munmap", "libc.so", [ctx, shared_maps](GuestCpuState& st) {
        const GuestAddr addr = st.x[0];
        const std::uint64_t len = st.x[1];
        shared_maps->FlushRange(addr, len, true);
        if (addr != 0 && len > 0) {
            const std::uint64_t aligned = AlignUp(len, kPageSize4K);
            bool had_exec = false;
            if (ctx->arena.DecommitRegion(addr, aligned, &had_exec).ok() && had_exec) {
                InvalidateCodeIfBound(*ctx, addr, aligned);
            }
        }
        st.x[0] = 0;
    }, false, 2);
    (void)t.Register("mprotect", "libc.so", [ctx](GuestCpuState& st) {
        const std::uint64_t raw_prot = st.x[2];
        const bool ok = ctx->arena.Protect(st.x[0], st.x[1], PosixProtToArenaProt(raw_prot)).ok();
        if (ok && (raw_prot & 0x4ULL) != 0 && st.x[0] != 0 && st.x[1] > 0) {
            const GuestAddr start = AlignDown(st.x[0], kPageSize4K);
            const GuestAddr end = AlignUp(st.x[0] + st.x[1], kPageSize4K);
            ctx->arena.MarkEverExec(start, end - start);
            InvalidateCodeIfBound(*ctx, start, end - start);
        }
        st.x[0] = ok ? 0ULL : static_cast<std::uint64_t>(-1LL);
    }, false, 3);
    (void)t.Register("madvise", "libc.so", [ctx](GuestCpuState& st) {
        const int advice = static_cast<int>(st.x[2]);
        if (st.x[0] != 0 && st.x[1] > 0) {
            if (advice == 4) { // MADV_DONTNEED
                (void)ctx->arena.DiscardPages(st.x[0], st.x[1]);
            } else if (advice == 8) { // MADV_FREE
                (void)ctx->arena.DiscardPagesLazy(st.x[0], st.x[1]);
            }
        }
        st.x[0] = 0;
    }, false, 3);
    (void)t.Register("mremap", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[2] == 0) { ctx->SetGuestErrno(st, 22); st.x[0] = ~0ULL; return; }
        const GuestAddr old_va = st.x[0];
        const std::uint64_t old_len = st.x[1];
        const std::uint64_t new_len = AlignUp(st.x[2], kPageSize16K);
        auto res = ctx->arena.AllocateRegion(new_len, kPageSize64K, mem::Prot::RW);
        if (!res) { st.x[0] = ~0ULL; return; }
        const std::uint64_t copy_n = std::min(old_len, new_len);
        if (copy_n > 0 && ctx->arena.Contains(old_va, copy_n)) {
            std::memcpy(ctx->arena.HostPtr(res.value()), ctx->arena.HostPtr(old_va), static_cast<std::size_t>(copy_n));
        }
        if (old_va != 0 && old_len > 0) {
            const std::uint64_t aligned = AlignUp(old_len, kPageSize4K);
            bool had_exec = false;
            if (ctx->arena.DecommitRegion(old_va, aligned, &had_exec).ok() && had_exec) {
                InvalidateCodeIfBound(*ctx, old_va, aligned);
            }
        }
        st.x[0] = res.value();
    }, false, 5);
}

} // namespace nemc::thunk::bionic

namespace nemc::thunk {

void TrimBionicHeapAfterHud(ThunkTable& thunks) noexcept {
    if (auto ctx = bionic::LookupMemContext(thunks)) {
        bionic::TrimBionicHeapAfterHudInternal(*ctx);
    }
}

void TrimBionicHeapForLobby(ThunkTable& thunks) {
    if (auto ctx = bionic::LookupMemContext(thunks)) {
        bionic::TrimBionicHeapForLobbyInternal(*ctx);
    }
}

void RestoreBionicHeapForWorld(ThunkTable& thunks) {
    if (auto ctx = bionic::LookupMemContext(thunks)) {
        bionic::RestoreBionicHeapForWorldInternal(*ctx);
    }
}

} // namespace nemc::thunk
