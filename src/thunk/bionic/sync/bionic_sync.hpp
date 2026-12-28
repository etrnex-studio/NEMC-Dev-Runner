// SPDX-License-Identifier: Apache-2.0
// Private thread-safe pthread sync lookup, TID resolution, and deadlock-free condvar waits.
#pragma once

#include "thunk/bionic/bionic_internal.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <cstring>
#include <functional>
#include <memory>
#include <thread>
#include <type_traits>

namespace nemc::thunk::bionic::detail {

inline bool IsStopRequested(const BionicContext& ctx) noexcept {
    if (const auto* sp = ctx.thunks.thread_spawner()) return sp->IsStopRequested();
    return false;
}

inline std::uint64_t ThreadIdentity(const GuestCpuState& st) noexcept {
    if (st.tpidr_el0 != 0) return st.tpidr_el0;
    return static_cast<std::uint64_t>(std::hash<std::thread::id>{}(std::this_thread::get_id()));
}

inline std::uint64_t ResolveGuestTid(const BionicContext& ctx,
                                     const GuestCpuState& st,
                                     std::uint64_t thread_handle = 0) noexcept {
    const std::uint64_t handle = (thread_handle != 0) ? thread_handle : st.tpidr_el0;
    if (auto* spawner = ctx.thunks.thread_spawner()) {
        const std::uint64_t tid = spawner->GetGuestTid(handle);
        if (tid != 0) return tid;
    }
    if (handle != 0) {
        std::uint64_t tls_tid = 0;
        if (ctx.arena.ReadBytes(handle + kTlsSlotTidValueOffset, &tls_tid, sizeof(tls_tid)) && tls_tid != 0) {
            return tls_tid;
        }
    }
    return kVirtualGuestTid;
}

struct ThreadMutexCache {
    struct Way {
        GuestAddr addr = 0;
        std::shared_ptr<GuestMutex> mu;
    };
    struct Set {
        std::uint64_t epoch = 0;
        std::uint8_t victim = 0;
        std::array<Way, 2> ways{};
    };
    static constexpr std::size_t kSets = ShardedSyncTable<GuestMutex>::kShards;
    std::uint64_t context_id = 0;
    std::uint64_t occupied_mask = 0;
    std::array<Set, kSets> sets{};

    void ClearAll() noexcept {
        std::uint64_t m = occupied_mask;
        while (m != 0ULL) {
            const std::size_t idx = static_cast<std::size_t>(std::countr_zero(m));
            m &= (m - 1ULL);
            auto& s = sets[idx];
            s.epoch = 0;
            s.ways[0].addr = 0;
            s.ways[0].mu.reset();
            s.ways[1].addr = 0;
            s.ways[1].mu.reset();
        }
        occupied_mask = 0;
    }
};

inline ThreadMutexCache& LocalMutexCache() noexcept {
    thread_local ThreadMutexCache cache{};
    return cache;
}

// Returns a pointer to the TLS-held shared_ptr<GuestMutex> with zero shard locks and zero refcount ops on hit.
inline std::shared_ptr<GuestMutex>& ResolveFastMutex(BionicContext& ctx, GuestAddr addr) {
    auto& cache = LocalMutexCache();
    if (cache.context_id != ctx.context_id) {
        cache.ClearAll();
        cache.context_id = ctx.context_id;
    }
    const std::size_t idx = static_cast<std::size_t>((addr >> 4) & (ThreadMutexCache::kSets - 1U));
    const std::uint64_t ep = ctx.mutex_epochs[idx].load(std::memory_order_acquire);
    auto& set = cache.sets[idx];
    if (set.epoch == ep) {
        if (set.ways[0].addr == addr && set.ways[0].mu) return set.ways[0].mu;
        if (set.ways[1].addr == addr && set.ways[1].mu) return set.ways[1].mu;
    } else {
        set.ways[0].addr = 0;
        set.ways[0].mu.reset();
        set.ways[1].addr = 0;
        set.ways[1].mu.reset();
        set.epoch = ep;
    }
    // Load ep before GetOrCreate so any concurrent Erase + epoch++ invalidates on next access.
    auto sp = ctx.mutexes.GetOrCreate(addr);
    const std::size_t slot = (!set.ways[0].mu) ? 0U : ((!set.ways[1].mu) ? 1U : static_cast<std::size_t>(set.victim ^= 1U));
    set.ways[slot].addr = addr;
    set.ways[slot].mu = std::move(sp);
    cache.occupied_mask |= (1ULL << idx);
    return set.ways[slot].mu;
}

inline void InvalidateLocalMutex(BionicContext& ctx, GuestAddr addr) noexcept {
    auto& cache = LocalMutexCache();
    if (cache.context_id != ctx.context_id) return;
    const std::size_t idx = static_cast<std::size_t>((addr >> 4) & (ThreadMutexCache::kSets - 1U));
    auto& set = cache.sets[idx];
    for (auto& w : set.ways) {
        if (w.addr == addr) {
            w.addr = 0;
            w.mu.reset();
        }
    }
}

inline std::shared_ptr<GuestMutex> GetOrCreateMutex(BionicContext& ctx, GuestAddr addr) {
    return ctx.mutexes.GetOrCreate(addr);
}

inline std::shared_ptr<CondState> GetOrCreateCond(BionicContext& ctx, GuestAddr addr) {
    return ctx.conds.GetOrCreate(addr);
}

inline std::shared_ptr<RwlockState> GetOrCreateRwlock(BionicContext& ctx, GuestAddr addr) {
    return ctx.rwlocks.GetOrCreate(addr);
}

inline std::shared_ptr<SemaphoreState> GetOrCreateSem(BionicContext& ctx,
                                                      GuestAddr addr,
                                                      std::uint32_t init_val = 0) {
    return ctx.sems.GetOrCreate(addr, [init_val](SemaphoreState& s) noexcept { s.count = init_val; });
}

inline std::shared_ptr<OnceState> GetOrCreateOnce(BionicContext& ctx, GuestAddr addr) {
    std::lock_guard<std::mutex> lock(ctx.sync_mu);
    auto& ptr = ctx.once_controls[addr];
    if (!ptr) ptr = std::make_shared<OnceState>();
    return ptr;
}

inline bool ReadTimespec(const BionicContext& ctx, GuestAddr ts_va, std::int64_t& sec, std::int64_t& nsec) {
    std::int64_t vals[2]{};
    if (!ctx.arena.ReadBytes(ts_va, vals, sizeof(vals))) return false;
    sec = vals[0];
    nsec = vals[1];
    return nsec >= 0 && nsec < 1000000000LL;
}

inline std::uint32_t ResolveMutexOwnerTag(const BionicContext& ctx, const GuestCpuState& st) noexcept {
    if (st.tpidr_el0 != 0 && ctx.arena.Contains(st.tpidr_el0 + kTlsSlotTidValueOffset, 4)) {
        std::uint32_t tls_tid = 0;
        std::memcpy(&tls_tid, reinterpret_cast<const void*>(st.tpidr_el0 + kTlsSlotTidValueOffset), 4);
        if (tls_tid != 0U) return MakeMutexOwnerTag(tls_tid);
    }
    return MakeMutexOwnerTag(FastHostThreadId());
}

struct ScopedCondWaiterWord {
    std::uint32_t* word = nullptr;
    explicit ScopedCondWaiterWord(std::uint32_t* w) noexcept : word(w) {
        if (word) std::atomic_ref<std::uint32_t>(*word).fetch_add(1U, std::memory_order_seq_cst);
    }
    ~ScopedCondWaiterWord() {
        if (word) std::atomic_ref<std::uint32_t>(*word).fetch_sub(1U, std::memory_order_release);
    }
    ScopedCondWaiterWord(const ScopedCondWaiterWord&) = delete;
    ScopedCondWaiterWord& operator=(const ScopedCondWaiterWord&) = delete;
};

inline int WaitCondStateInterruptible(const BionicContext& ctx,
                                      CondState& cond,
                                      std::uint32_t* cond_waiters_word,
                                      GuestMutex& mu,
                                      std::uint32_t* mu_word,
                                      std::uint32_t owner_tag) {
    if (IsStopRequested(ctx)) {
        (void)mu.ReleaseAllForCondWait(mu_word, owner_tag);
        return 4; // EINTR
    }
    std::uint32_t saved_rec = 1;
    {
        std::unique_lock<std::mutex> clk(cond.mu);
        ScopedCondWaiterWord waiter_guard(cond_waiters_word);
        const std::uint64_t start_seq = cond.seq;
        // Unlock guest mutex under cond.mu AFTER seq_cst waiter increment (Dekker-safe zero-waiter signal!).
        saved_rec = mu.ReleaseAllForCondWait(mu_word, owner_tag);
        while (cond.seq == start_seq) {
            if (IsStopRequested(ctx)) return 4;
            (void)cond.cv.wait_for(clk, std::chrono::milliseconds(50), [&] {
                return cond.seq != start_seq || IsStopRequested(ctx);
            });
        }
    }
    if (!mu.RelockAfterCondWait(mu_word, owner_tag, saved_rec, [&] { return IsStopRequested(ctx); })) return 4;
    return 0;
}

template <typename Clock>
[[nodiscard]] inline typename Clock::time_point ClampAbsTimespecToTimePoint(
    std::int64_t sec,
    std::int64_t nsec) noexcept {
    // Clamp sec before converting to nanoseconds so far-future deadlines (e.g. INT64_MAX)
    // cannot overflow signed 64-bit nanoseconds (~9.22e9 s) into a negative past timestamp.
    constexpr std::int64_t kMaxSafeSec = std::is_same_v<Clock, std::chrono::system_clock>
        ? 4'000'000'000LL   // Year 2096
        : 3'000'000'000LL;  // ~95 years steady uptime
    const std::int64_t clamped_sec = std::clamp<std::int64_t>(sec, 0LL, kMaxSafeSec);
    const std::int64_t clamped_nsec = std::clamp<std::int64_t>(nsec, 0LL, 999'999'999LL);
    const auto dur_ns = std::chrono::seconds(clamped_sec) + std::chrono::nanoseconds(clamped_nsec);
    return typename Clock::time_point(std::chrono::duration_cast<typename Clock::duration>(dur_ns));
}

template <typename Clock>
inline int WaitCondClockUntil(const BionicContext& ctx,
                              CondState& cond,
                              std::uint32_t* cond_waiters_word,
                              GuestMutex& mu,
                              std::uint32_t* mu_word,
                              std::uint32_t owner_tag,
                              std::int64_t sec,
                              std::int64_t nsec) {
    if (IsStopRequested(ctx)) {
        (void)mu.ReleaseAllForCondWait(mu_word, owner_tag);
        return 4;
    }
    const auto target = ClampAbsTimespecToTimePoint<Clock>(sec, nsec);
    constexpr auto kSlice = std::chrono::milliseconds(50);
    int rc = 0;
    std::uint32_t saved_rec = 1;
    {
        std::unique_lock<std::mutex> clk(cond.mu);
        ScopedCondWaiterWord waiter_guard(cond_waiters_word);
        const std::uint64_t start_seq = cond.seq;
        saved_rec = mu.ReleaseAllForCondWait(mu_word, owner_tag);
        while (cond.seq == start_seq) {
            if (IsStopRequested(ctx)) return 4;
            const auto now = Clock::now();
            if (now >= target) { rc = 110; break; } // ETIMEDOUT
            (void)cond.cv.wait_until(clk, std::min(target, now + kSlice), [&] {
                return cond.seq != start_seq || IsStopRequested(ctx);
            });
        }
    }
    if (!mu.RelockAfterCondWait(mu_word, owner_tag, saved_rec, [&] { return IsStopRequested(ctx); })) return 4;
    return rc;
}

inline int WaitCondUntilInterruptible(const BionicContext& ctx,
                                      CondState& cond,
                                      std::uint32_t* cond_waiters_word,
                                      GuestMutex& mu,
                                      std::uint32_t* mu_word,
                                      std::uint32_t owner_tag,
                                      int clock_id,
                                      std::int64_t sec,
                                      std::int64_t nsec) {
    if (clock_id == 1) {
        return WaitCondClockUntil<std::chrono::steady_clock>(
            ctx, cond, cond_waiters_word, mu, mu_word, owner_tag, sec, nsec);
    }
    return WaitCondClockUntil<std::chrono::system_clock>(
        ctx, cond, cond_waiters_word, mu, mu_word, owner_tag, sec, nsec);
}

} // namespace nemc::thunk::bionic::detail
