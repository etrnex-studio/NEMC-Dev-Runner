// SPDX-License-Identifier: Apache-2.0
// Private pthread mutex, condvar, rwlock, and semaphore thunk registrar for bionic_pthread.cpp.
// nemc-size-exempt: Cohesive POSIX pthread sync primitive thunk registrar (mutex/cond/rwlock/sem)
#pragma once

#include "thunk/bionic/bionic_internal.hpp"
#include "thunk/bionic/mem/bionic_tcache.hpp"
#include "thunk/bionic/sync/bionic_sync.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <limits>
#include <memory>

namespace nemc::thunk::bionic::detail {

inline constexpr std::uint32_t kGuestSemMagic            = 0x53454D31U; // 'SEM1'
inline constexpr std::uint32_t kGuestMutexTypeNormal     = 0U;
inline constexpr std::uint32_t kGuestMutexTypeRecursive  = 1U;
inline constexpr std::uint32_t kGuestMutexTypeErrorcheck = 2U;

[[nodiscard]] inline std::uint32_t ReadGuestMutexType(const BionicContext& ctx,
                                                      GuestAddr addr,
                                                      std::uint32_t cur_word0) noexcept {
    if (cur_word0 == 0x4000U) return kGuestMutexTypeRecursive;
    if (cur_word0 == 0x8000U) return kGuestMutexTypeErrorcheck;
    if (ctx.arena.IsWritable(addr, 8)) {
        auto* words = reinterpret_cast<std::uint32_t*>(addr);
        return std::atomic_ref<std::uint32_t>(words[1]).load(std::memory_order_acquire);
    }
    return kGuestMutexTypeNormal;
}

inline void PersistStaticMutexType(const BionicContext& ctx, GuestAddr addr, std::uint32_t cur_word0) noexcept {
    if ((cur_word0 == 0x4000U || cur_word0 == 0x8000U) && ctx.arena.IsWritable(addr, 8)) {
        auto* words = reinterpret_cast<std::uint32_t*>(addr);
        const std::uint32_t mtype = (cur_word0 == 0x4000U) ? kGuestMutexTypeRecursive : kGuestMutexTypeErrorcheck;
        std::atomic_ref<std::uint32_t>(words[1]).store(mtype, std::memory_order_release);
    }
}

[[nodiscard]] inline std::int32_t* TryGetFastSemWords(const BionicContext& ctx, GuestAddr addr) noexcept {
    if (addr < 0x10000ULL || (addr & 3ULL) != 0ULL || !ctx.arena.IsWritable(addr, 16)) return nullptr;
    auto* magic = reinterpret_cast<std::uint32_t*>(addr);
    if (std::atomic_ref<std::uint32_t>(*magic).load(std::memory_order_acquire) != kGuestSemMagic) return nullptr;
    return reinterpret_cast<std::int32_t*>(addr);
}

[[nodiscard]] inline bool TryDecrementGuestSem(std::int32_t* count_ptr) noexcept {
    std::atomic_ref<std::int32_t> cnt(*count_ptr);
    std::int32_t cur = cnt.load(std::memory_order_acquire);
    while (cur > 0) {
        if (cnt.compare_exchange_weak(cur, cur - 1, std::memory_order_acq_rel, std::memory_order_acquire)) {
            return true;
        }
    }
    return false;
}

[[nodiscard]] inline std::uint32_t* TryGetGuestRwlockWord(const BionicContext& ctx, GuestAddr addr) noexcept {
    if (addr < 0x10000ULL || (addr & 3ULL) != 0ULL || !ctx.arena.IsWritable(addr, 4)) return nullptr;
    return reinterpret_cast<std::uint32_t*>(addr);
}

// Tracks both Guest sem->waiters and Host sleeping_waiters under sem->mu; refunds excess handoff tickets on exit.
struct ScopedFastSemSleeper {
    SemaphoreState* sem = nullptr;
    std::int32_t* words = nullptr;
    explicit ScopedFastSemSleeper(SemaphoreState& s, std::int32_t* w) noexcept : sem(&s), words(w) {
        ++sem->sleeping_waiters;
        std::atomic_ref<std::int32_t>(words[2]).fetch_add(1, std::memory_order_seq_cst);
    }
    ~ScopedFastSemSleeper() {
        std::atomic_ref<std::int32_t>(words[2]).fetch_sub(1, std::memory_order_release);
        if (sem->sleeping_waiters > 0U) --sem->sleeping_waiters;
        if (sem->handoff_tickets > sem->sleeping_waiters) {
            const std::uint32_t excess = sem->handoff_tickets - sem->sleeping_waiters;
            sem->handoff_tickets = sem->sleeping_waiters;
            std::atomic_ref<std::int32_t>(words[1]).fetch_add(
                static_cast<std::int32_t>(excess), std::memory_order_acq_rel);
        }
        if (sem->handoff_tickets > 0U) sem->cv.notify_one();
    }
    ScopedFastSemSleeper(const ScopedFastSemSleeper&) = delete;
    ScopedFastSemSleeper& operator=(const ScopedFastSemSleeper&) = delete;
};

inline void RegisterPthreadSyncPrimitives(const std::shared_ptr<BionicContext>& ctx) {
    auto& t = ctx->thunks;
    (void)t.Register("pthread_mutex_init", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] != 0) {
            std::uint32_t mutex_type = kGuestMutexTypeNormal;
            if (st.x[1] != 0) {
                std::lock_guard lk(ctx->sync_mu);
                if (auto it = ctx->mutexattr_types.find(st.x[1]); it != ctx->mutexattr_types.end()) {
                    if (it->second == 1 || it->second == 2) mutex_type = static_cast<std::uint32_t>(it->second);
                }
            }
            if (ctx->arena.IsWritable(st.x[0], 8)) {
                auto* words = reinterpret_cast<std::uint32_t*>(st.x[0]);
                std::atomic_ref<std::uint32_t>(words[0]).store(0U, std::memory_order_release);
                std::atomic_ref<std::uint32_t>(words[1]).store(mutex_type, std::memory_order_release);
            } else if (ctx->arena.IsWritable(st.x[0], 4)) {
                std::atomic_ref<std::uint32_t>(*reinterpret_cast<std::uint32_t*>(st.x[0]))
                    .store(0U, std::memory_order_release);
            }
            // Lazy host GuestMutex allocation: only clear any stale entry on re-init, never allocate eagerly.
            if (ctx->mutexes.Erase(st.x[0])) {
                const std::size_t idx = static_cast<std::size_t>(
                    (st.x[0] >> 4) & (ShardedSyncTable<GuestMutex>::kShards - 1U));
                ctx->mutex_epochs[idx].fetch_add(1, std::memory_order_release);
                InvalidateLocalMutex(*ctx, st.x[0]);
            }
        }
        st.x[0] = 0;
    }, false, 2);
    (void)t.Register("pthread_mutex_destroy", "libc.so", [ctx](GuestCpuState& st) {
        const GuestAddr addr = st.x[0];
        if (addr != 0) {
            if (ctx->arena.IsWritable(addr, 8)) {
                auto* words = reinterpret_cast<std::uint32_t*>(addr);
                std::atomic_ref<std::uint32_t>(words[0]).store(0U, std::memory_order_release);
                std::atomic_ref<std::uint32_t>(words[1]).store(0U, std::memory_order_release);
            } else if (ctx->arena.IsWritable(addr, 4)) {
                std::atomic_ref<std::uint32_t>(*reinterpret_cast<std::uint32_t*>(addr))
                    .store(0U, std::memory_order_release);
            }
            ctx->mutexes.Erase(addr);
            const std::size_t idx = static_cast<std::size_t>((addr >> 4) & (ShardedSyncTable<GuestMutex>::kShards - 1U));
            ctx->mutex_epochs[idx].fetch_add(1, std::memory_order_release);
            InvalidateLocalMutex(*ctx, addr);
        }
        st.x[0] = 0;
    }, false, 1);
    (void)t.Register("pthread_mutex_lock", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] == 0 || !ctx->arena.IsWritable(st.x[0], 4)) { st.x[0] = 22; return; }
        if (IsStopRequested(*ctx)) { st.x[0] = 130; return; }
        auto* word = reinterpret_cast<std::uint32_t*>(st.x[0]);
        const std::uint32_t tag = ResolveMutexOwnerTag(*ctx, st);
        const std::uint32_t cur = std::atomic_ref<std::uint32_t>(*word).load(std::memory_order_acquire);
        const std::uint32_t mtype = ReadGuestMutexType(*ctx, st.x[0], cur);
        if (mtype == kGuestMutexTypeErrorcheck && (cur & kMutexValueMask) == tag) {
            st.x[0] = 35ULL; // EDEADLK
            return;
        }
        PersistStaticMutexType(*ctx, st.x[0], cur);
        // Zero-allocation uncontended fast-path: only materialize host GuestMutex on contention or recursion.
        if (IsMutexWordUnlocked(cur)) {
            std::uint32_t expected = cur;
            if (std::atomic_ref<std::uint32_t>(*word).compare_exchange_strong(
                    expected, tag, std::memory_order_acquire, std::memory_order_relaxed)) {
                st.x[0] = 0;
                return;
            }
        }
        auto& cached = ResolveFastMutex(*ctx, st.x[0]);
        if (cached->TryLock(word, tag)) { st.x[0] = 0; return; }
        auto mu = cached;
        st.x[0] = mu->LockInterruptible(word, tag, [&] { return IsStopRequested(*ctx); }) ? 0ULL : 130ULL;
    }, false, 1);
    (void)t.Register("pthread_mutex_trylock", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] == 0 || !ctx->arena.IsWritable(st.x[0], 4)) { st.x[0] = 22; return; }
        auto* word = reinterpret_cast<std::uint32_t*>(st.x[0]);
        const std::uint32_t tag = ResolveMutexOwnerTag(*ctx, st);
        const std::uint32_t cur = std::atomic_ref<std::uint32_t>(*word).load(std::memory_order_acquire);
        const std::uint32_t mtype = ReadGuestMutexType(*ctx, st.x[0], cur);
        if (mtype != kGuestMutexTypeRecursive && (cur & kMutexValueMask) == tag) {
            st.x[0] = 16ULL; // EBUSY
            return;
        }
        PersistStaticMutexType(*ctx, st.x[0], cur);
        if (IsMutexWordUnlocked(cur)) {
            std::uint32_t expected = cur;
            if (std::atomic_ref<std::uint32_t>(*word).compare_exchange_strong(
                    expected, tag, std::memory_order_acquire, std::memory_order_relaxed)) {
                st.x[0] = 0;
                return;
            }
            if ((expected & kMutexValueMask) != tag) {
                st.x[0] = 16ULL;
                return;
            }
        } else if ((cur & kMutexValueMask) != tag) {
            st.x[0] = 16ULL;
            return;
        }
        auto& cached = ResolveFastMutex(*ctx, st.x[0]);
        st.x[0] = cached->TryLock(word, tag) ? 0ULL : 16ULL;
    }, false, 1);
    (void)t.Register("pthread_mutex_unlock", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] == 0 || !ctx->arena.IsWritable(st.x[0], 4)) { st.x[0] = 22; return; }
        auto* word = reinterpret_cast<std::uint32_t*>(st.x[0]);
        const std::uint32_t tag = ResolveMutexOwnerTag(*ctx, st);
        const std::uint32_t cur = std::atomic_ref<std::uint32_t>(*word).load(std::memory_order_acquire);
        if (ReadGuestMutexType(*ctx, st.x[0], cur) == kGuestMutexTypeErrorcheck &&
            (cur & kMutexValueMask) != tag) {
            st.x[0] = 1ULL; // EPERM
            return;
        }
        if (cur == tag) {
            std::uint32_t expected = tag;
            if (std::atomic_ref<std::uint32_t>(*word).compare_exchange_strong(
                    expected, 0U, std::memory_order_release, std::memory_order_relaxed)) {
                st.x[0] = 0;
                return;
            }
        }
        auto& cached = ResolveFastMutex(*ctx, st.x[0]);
        cached->Unlock(word, tag);
        st.x[0] = 0;
    }, false, 1);

    (void)t.Register("pthread_condattr_init", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] != 0) { std::lock_guard lk(ctx->sync_mu); ctx->condattr_clocks[st.x[0]] = 0; }
        st.x[0] = 0;
    }, false, 1);
    (void)t.Register("pthread_condattr_destroy", "libc.so", [ctx](GuestCpuState& st) {
        std::lock_guard lk(ctx->sync_mu);
        ctx->condattr_clocks.erase(st.x[0]);
        st.x[0] = 0;
    }, false, 1);
    (void)t.Register("pthread_condattr_setclock", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] != 0) { std::lock_guard lk(ctx->sync_mu); ctx->condattr_clocks[st.x[0]] = static_cast<int>(st.x[1]); }
        st.x[0] = 0;
    }, false, 2);
    (void)t.Register("pthread_cond_init", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] != 0) {
            if (ctx->arena.IsWritable(st.x[0] + 8ULL, 4)) {
                std::atomic_ref<std::uint32_t>(*reinterpret_cast<std::uint32_t*>(st.x[0] + 8ULL))
                    .store(0U, std::memory_order_release);
            }
            int clk = 0;
            if (st.x[1] != 0) {
                std::lock_guard lk(ctx->sync_mu);
                if (auto it = ctx->condattr_clocks.find(st.x[1]); it != ctx->condattr_clocks.end()) clk = it->second;
            }
            auto cv = GetOrCreateCond(*ctx, st.x[0]);
            cv->clock_id.store(clk, std::memory_order_release);
        }
        st.x[0] = 0;
    }, false, 2);
    (void)t.Register("pthread_cond_destroy", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] != 0 && ctx->arena.IsWritable(st.x[0] + 8ULL, 4)) {
            std::atomic_ref<std::uint32_t>(*reinterpret_cast<std::uint32_t*>(st.x[0] + 8ULL))
                .store(0U, std::memory_order_release);
        }
        ctx->conds.Erase(st.x[0]);
        st.x[0] = 0;
    }, false, 1);
    (void)t.Register("pthread_cond_signal", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] != 0) {
            auto cv = GetOrCreateCond(*ctx, st.x[0]);
            { std::lock_guard lk(cv->mu); ++cv->seq; }
            cv->cv.notify_one();
        }
        st.x[0] = 0;
    }, false, 1);
    (void)t.Register("pthread_cond_broadcast", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] != 0) {
            auto cv = GetOrCreateCond(*ctx, st.x[0]);
            { std::lock_guard lk(cv->mu); ++cv->seq; }
            cv->cv.notify_all();
        }
        st.x[0] = 0;
    }, false, 1);
    (void)t.Register("pthread_cond_wait", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] == 0 || st.x[1] == 0 || !ctx->arena.IsWritable(st.x[1], 4)) { st.x[0] = 22; return; }
        auto cv = GetOrCreateCond(*ctx, st.x[0]);
        auto mu = GetOrCreateMutex(*ctx, st.x[1]);
        auto* cw = ctx->arena.IsWritable(st.x[0] + 8ULL, 4)
            ? reinterpret_cast<std::uint32_t*>(st.x[0] + 8ULL) : nullptr;
        auto* word = reinterpret_cast<std::uint32_t*>(st.x[1]);
        st.x[0] = static_cast<std::uint64_t>(
            WaitCondStateInterruptible(*ctx, *cv, cw, *mu, word, ResolveMutexOwnerTag(*ctx, st)));
        MaybeFlushThreadHeapCacheOnEpoch(*ctx, st.tpidr_el0);
    }, false, 2);
    (void)t.Register("pthread_cond_timedwait", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] == 0 || st.x[1] == 0 || !ctx->arena.IsWritable(st.x[1], 4)) { st.x[0] = 22; return; }
        std::int64_t sec = 0, nsec = 0;
        if (!ReadTimespec(*ctx, st.x[2], sec, nsec)) { st.x[0] = 22; return; }
        auto cv = GetOrCreateCond(*ctx, st.x[0]);
        const int clk = cv->clock_id.load(std::memory_order_acquire);
        auto mu = GetOrCreateMutex(*ctx, st.x[1]);
        auto* cw = ctx->arena.IsWritable(st.x[0] + 8ULL, 4)
            ? reinterpret_cast<std::uint32_t*>(st.x[0] + 8ULL) : nullptr;
        auto* word = reinterpret_cast<std::uint32_t*>(st.x[1]);
        st.x[0] = static_cast<std::uint64_t>(
            WaitCondUntilInterruptible(*ctx, *cv, cw, *mu, word, ResolveMutexOwnerTag(*ctx, st), clk, sec, nsec));
        MaybeFlushThreadHeapCacheOnEpoch(*ctx, st.tpidr_el0);
    }, false, 3);

    (void)t.Register("pthread_rwlock_init", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] != 0) {
            if (auto* w = TryGetGuestRwlockWord(*ctx, st.x[0])) {
                std::atomic_ref<std::uint32_t>(*w).store(0U, std::memory_order_release);
            }
            ctx->rwlocks.Erase(st.x[0]);
        }
        st.x[0] = 0;
    }, false, 2);
    (void)t.Register("pthread_rwlock_destroy", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] != 0) {
            if (auto* w = TryGetGuestRwlockWord(*ctx, st.x[0])) {
                std::atomic_ref<std::uint32_t>(*w).store(0U, std::memory_order_release);
            }
            ctx->rwlocks.Erase(st.x[0]);
        }
        st.x[0] = 0;
    }, false, 1);
    (void)t.Register("pthread_rwlock_rdlock", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] == 0) { st.x[0] = 22; return; }
        auto rw = GetOrCreateRwlock(*ctx, st.x[0]);
        auto* w = TryGetGuestRwlockWord(*ctx, st.x[0]);
        st.x[0] = rw->RdLockInterruptible(w ? w : &rw->fallback_word, [&] { return IsStopRequested(*ctx); }) ? 0ULL : 4ULL;
    }, false, 1);
    (void)t.Register("pthread_rwlock_tryrdlock", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] == 0) { st.x[0] = 22; return; }
        auto rw = GetOrCreateRwlock(*ctx, st.x[0]);
        auto* w = TryGetGuestRwlockWord(*ctx, st.x[0]);
        st.x[0] = rw->TryRdLock(w ? w : &rw->fallback_word) ? 0ULL : 16ULL;
    }, false, 1);
    (void)t.Register("pthread_rwlock_wrlock", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] == 0) { st.x[0] = 22; return; }
        auto rw = GetOrCreateRwlock(*ctx, st.x[0]);
        auto* w = TryGetGuestRwlockWord(*ctx, st.x[0]);
        st.x[0] = rw->WrLockInterruptible(w ? w : &rw->fallback_word, [&] { return IsStopRequested(*ctx); }) ? 0ULL : 4ULL;
    }, false, 1);
    (void)t.Register("pthread_rwlock_trywrlock", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] == 0) { st.x[0] = 22; return; }
        auto rw = GetOrCreateRwlock(*ctx, st.x[0]);
        auto* w = TryGetGuestRwlockWord(*ctx, st.x[0]);
        st.x[0] = rw->TryWrLock(w ? w : &rw->fallback_word) ? 0ULL : 16ULL;
    }, false, 1);
    (void)t.Register("pthread_rwlock_unlock", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] == 0) { st.x[0] = 22; return; }
        auto rw = GetOrCreateRwlock(*ctx, st.x[0]);
        auto* w = TryGetGuestRwlockWord(*ctx, st.x[0]);
        rw->Unlock(w ? w : &rw->fallback_word);
        st.x[0] = 0;
    }, false, 1);

    (void)t.Register("sem_init", "libc.so", [ctx](GuestCpuState& st) {
        const GuestAddr addr = st.x[0];
        const std::uint64_t raw_val = st.x[2];
        if (addr == 0 || raw_val > static_cast<std::uint64_t>(std::numeric_limits<std::int32_t>::max())) {
            ctx->SetGuestErrno(st, 22);
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        const auto init_val = static_cast<std::int32_t>(raw_val);
        if (addr >= 0x10000ULL && (addr & 3ULL) == 0ULL && ctx->arena.IsWritable(addr, 16)) {
            auto* words = reinterpret_cast<std::int32_t*>(addr);
            std::atomic_ref<std::int32_t>(words[1]).store(init_val, std::memory_order_relaxed);
            std::atomic_ref<std::int32_t>(words[2]).store(0, std::memory_order_relaxed);
            std::atomic_ref<std::int32_t>(words[3]).store(0, std::memory_order_relaxed);
            std::atomic_ref<std::uint32_t>(*reinterpret_cast<std::uint32_t*>(addr))
                .store(kGuestSemMagic, std::memory_order_release);
            ctx->sems.Erase(addr);
        } else {
            auto sem = GetOrCreateSem(*ctx, addr, static_cast<std::uint32_t>(init_val));
            std::lock_guard lk(sem->mu);
            sem->count = static_cast<std::uint32_t>(init_val);
        }
        st.x[0] = 0;
    }, false, 3);
    (void)t.Register("sem_destroy", "libc.so", [ctx](GuestCpuState& st) {
        const GuestAddr addr = st.x[0];
        if (addr != 0) {
            if (addr >= 0x10000ULL && (addr & 3ULL) == 0ULL && ctx->arena.IsWritable(addr, 16)) {
                std::atomic_ref<std::uint32_t>(*reinterpret_cast<std::uint32_t*>(addr))
                    .store(0U, std::memory_order_release);
            }
            ctx->sems.Erase(addr);
        }
        st.x[0] = 0;
    }, false, 1);
    (void)t.Register("sem_wait", "libc.so", [ctx](GuestCpuState& st) {
        const GuestAddr addr = st.x[0];
        if (addr == 0) { ctx->SetGuestErrno(st, 22); st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        if (auto* words = TryGetFastSemWords(*ctx, addr)) {
            std::atomic_ref<std::int32_t> cnt(words[1]);
            std::atomic_ref<std::int32_t> waiters(words[2]);
            // Gate fast-decrement & spin on waiters == 0 so arriving threads cannot barge queued GIL waiters.
            if (waiters.load(std::memory_order_acquire) == 0) {
                if (TryDecrementGuestSem(&words[1])) { st.x[0] = 0; return; }
                for (int i = 0; i < 16; ++i) {
                    CpuSpinRelax();
                    if (waiters.load(std::memory_order_relaxed) != 0) break;
                    if (cnt.load(std::memory_order_relaxed) > 0 && TryDecrementGuestSem(&words[1])) { st.x[0] = 0; return; }
                }
            }
            auto sem = GetOrCreateSem(*ctx, addr);
            std::unique_lock lk(sem->mu);
            ScopedFastSemSleeper sleeper(*sem, words);
            for (;;) {
                if (sem->handoff_tickets > 0U) { --sem->handoff_tickets; st.x[0] = 0; return; }
                if (TryDecrementGuestSem(&words[1])) { st.x[0] = 0; return; }
                if (IsStopRequested(*ctx)) { ctx->SetGuestErrno(st, 4); st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
                (void)sem->cv.wait_for(lk, std::chrono::milliseconds(50), [&] {
                    return sem->handoff_tickets > 0U || cnt.load(std::memory_order_acquire) > 0 || IsStopRequested(*ctx);
                });
            }
        }
        auto sem = GetOrCreateSem(*ctx, addr);
        std::unique_lock lk(sem->mu);
        for (;;) {
            if (sem->count > 0) { --sem->count; st.x[0] = 0; return; }
            if (IsStopRequested(*ctx)) { ctx->SetGuestErrno(st, 4); st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
            (void)sem->cv.wait_for(lk, std::chrono::milliseconds(50), [&] { return sem->count > 0 || IsStopRequested(*ctx); });
        }
    }, false, 1);
    (void)t.Register("sem_trywait", "libc.so", [ctx](GuestCpuState& st) {
        const GuestAddr addr = st.x[0];
        if (addr == 0) { ctx->SetGuestErrno(st, 22); st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        if (auto* words = TryGetFastSemWords(*ctx, addr)) {
            if (TryDecrementGuestSem(&words[1])) { st.x[0] = 0; return; }
            ctx->SetGuestErrno(st, 11);
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        auto sem = GetOrCreateSem(*ctx, addr);
        std::lock_guard lk(sem->mu);
        if (sem->count > 0) { --sem->count; st.x[0] = 0; return; }
        ctx->SetGuestErrno(st, 11);
        st.x[0] = static_cast<std::uint64_t>(-1LL);
    }, false, 1);
    (void)t.Register("sem_timedwait", "libc.so", [ctx](GuestCpuState& st) {
        const GuestAddr addr = st.x[0];
        if (addr == 0) { ctx->SetGuestErrno(st, 22); st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        std::int64_t sec = 0, nsec = 0;
        if (!ReadTimespec(*ctx, st.x[1], sec, nsec)) {
            ctx->SetGuestErrno(st, 22);
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        const auto target = ClampAbsTimespecToTimePoint<std::chrono::system_clock>(sec, nsec);
        if (auto* words = TryGetFastSemWords(*ctx, addr)) {
            std::atomic_ref<std::int32_t> cnt(words[1]);
            if (std::atomic_ref<std::int32_t>(words[2]).load(std::memory_order_acquire) == 0 &&
                TryDecrementGuestSem(&words[1])) {
                st.x[0] = 0;
                return;
            }
            auto sem = GetOrCreateSem(*ctx, addr);
            std::unique_lock lk(sem->mu);
            ScopedFastSemSleeper sleeper(*sem, words);
            for (;;) {
                if (sem->handoff_tickets > 0U) { --sem->handoff_tickets; st.x[0] = 0; return; }
                if (TryDecrementGuestSem(&words[1])) { st.x[0] = 0; return; }
                if (IsStopRequested(*ctx)) { ctx->SetGuestErrno(st, 4); st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
                const auto now = std::chrono::system_clock::now();
                if (now >= target) { ctx->SetGuestErrno(st, 110); st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
                const auto step = std::min(target, now + std::chrono::milliseconds(50));
                (void)sem->cv.wait_until(lk, step, [&] {
                    return sem->handoff_tickets > 0U || cnt.load(std::memory_order_acquire) > 0 || IsStopRequested(*ctx);
                });
            }
        }
        auto sem = GetOrCreateSem(*ctx, addr);
        std::unique_lock lk(sem->mu);
        for (;;) {
            if (sem->count > 0) { --sem->count; st.x[0] = 0; return; }
            if (IsStopRequested(*ctx)) { ctx->SetGuestErrno(st, 4); st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
            const auto now = std::chrono::system_clock::now();
            if (now >= target) { ctx->SetGuestErrno(st, 110); st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
            const auto step = std::min(target, now + std::chrono::milliseconds(50));
            (void)sem->cv.wait_until(lk, step, [&] { return sem->count > 0 || IsStopRequested(*ctx); });
        }
    }, false, 2);
    (void)t.Register("sem_post", "libc.so", [ctx](GuestCpuState& st) {
        const GuestAddr addr = st.x[0];
        if (addr == 0) { ctx->SetGuestErrno(st, 22); st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        if (auto* words = TryGetFastSemWords(*ctx, addr)) {
            auto sem = GetOrCreateSem(*ctx, addr);
            bool need_notify = false;
            {
                std::lock_guard lk(sem->mu);
                if (sem->sleeping_waiters > sem->handoff_tickets) {
                    // Direct-ticket handoff: keep words[1]==0 so barging threads cannot starve queued waiters.
                    ++sem->handoff_tickets;
                    need_notify = true;
                } else {
                    std::atomic_ref<std::int32_t> cnt(words[1]);
                    std::int32_t cur = cnt.load(std::memory_order_acquire);
                    for (;;) {
                        if (cur < 0 || cur == std::numeric_limits<std::int32_t>::max()) {
                            ctx->SetGuestErrno(st, 75); // EOVERFLOW
                            st.x[0] = static_cast<std::uint64_t>(-1LL);
                            return;
                        }
                        if (cnt.compare_exchange_weak(cur, cur + 1, std::memory_order_acq_rel, std::memory_order_acquire)) break;
                    }
                    std::atomic_thread_fence(std::memory_order_seq_cst);
                    need_notify = (std::atomic_ref<std::int32_t>(words[2]).load(std::memory_order_acquire) > 0);
                }
            }
            if (need_notify) sem->cv.notify_one();
            st.x[0] = 0;
            return;
        }
        auto sem = GetOrCreateSem(*ctx, addr);
        { std::lock_guard lk(sem->mu); ++sem->count; }
        sem->cv.notify_one();
        st.x[0] = 0;
    }, false, 1);
    (void)t.Register("__nemc_sem_post_wake", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] != 0) {
            auto sem = GetOrCreateSem(*ctx, st.x[0]);
            { std::lock_guard lk(sem->mu); }
            sem->cv.notify_one();
        }
        st.x[0] = 0;
    }, false, 1);
    (void)t.Register("sem_getvalue", "libc.so", [ctx](GuestCpuState& st) {
        const GuestAddr addr = st.x[0], out_va = st.x[1];
        if (addr == 0 || out_va == 0 || !ctx->arena.IsWritable(out_va, 4)) {
            ctx->SetGuestErrno(st, 22);
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        std::int32_t val = 0;
        if (auto* words = TryGetFastSemWords(*ctx, addr)) {
            val = std::atomic_ref<std::int32_t>(words[1]).load(std::memory_order_acquire);
        } else {
            auto sem = GetOrCreateSem(*ctx, addr);
            std::lock_guard lk(sem->mu);
            val = static_cast<std::int32_t>(sem->count);
        }
        (void)ctx->WriteGuestBytes(out_va, &val, sizeof(val));
        st.x[0] = 0;
    }, false, 2);
}

} // namespace nemc::thunk::bionic::detail
