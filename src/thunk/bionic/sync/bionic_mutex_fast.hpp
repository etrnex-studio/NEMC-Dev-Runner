// SPDX-License-Identifier: Apache-2.0
// Unified Guest-word atomic recursive GuestMutex pairing with zero-trap AArch64 inline fast-paths.
#pragma once

#include "nemc/common/types.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <thread>

#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
#include <immintrin.h>
#endif

namespace nemc::thunk::bionic {

inline constexpr std::uint32_t kMutexTagBit    = 0x40000000U;
inline constexpr std::uint32_t kMutexWaiterBit = 0x80000000U;
inline constexpr std::uint32_t kMutexOwnerMask = 0x3FFFFFFFU;
inline constexpr std::uint32_t kMutexValueMask = 0x7FFFFFFFU;

inline constexpr std::uint32_t MakeMutexOwnerTag(std::uint64_t tid) noexcept {
    const std::uint32_t lo = static_cast<std::uint32_t>(tid & kMutexOwnerMask);
    return kMutexTagBit | ((lo != 0U) ? lo : 1U);
}

inline constexpr bool IsMutexWordUnlocked(std::uint32_t v) noexcept {
    // 0 = PTHREAD_MUTEX_INITIALIZER; 0x4000/0x8000 = Bionic RECURSIVE/ERRORCHECK static initializers.
    return v == 0U || v == 0x4000U || v == 0x8000U;
}

inline std::uint64_t FastHostThreadId() noexcept {
    static std::atomic<std::uint64_t> next_id{1};
    thread_local const std::uint64_t tid = next_id.fetch_add(1, std::memory_order_relaxed);
    return tid;
}

inline void CpuSpinRelax() noexcept {
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
    ::_mm_pause();
#elif defined(__x86_64__) || defined(__i386__)
    __builtin_ia32_pause();
#elif defined(__aarch64__)
    asm volatile("yield" ::: "memory");
#else
    std::this_thread::yield();
#endif
}

// Guest-memory atomic word (`*(uint32_t*)mu_va`) is the single source of truth for lock ownership:
//   0                -> unlocked
//   0x40000000 | tid -> fast-locked (depth 1, no waiters; unlocked in-guest with zero HLT traps)
//   0xC0000000 | tid -> slow-locked (waiters present OR recursion > 1; traps to Host on unlock)
struct GuestMutex {
    std::uint32_t recursion = 0;
    std::uint32_t waiters = 0;
    std::mutex wait_mu;
    std::condition_variable wait_cv;

    [[nodiscard]] bool TryLock(std::uint32_t* word, std::uint32_t tag) noexcept {
        std::atomic_ref<std::uint32_t> state(*word);
        std::uint32_t cur = state.load(std::memory_order_acquire);
        if (IsMutexWordUnlocked(cur)) {
            const bool is_static_rec = (cur == 0x4000U);
            if (state.compare_exchange_strong(cur, tag,
                                              std::memory_order_acquire,
                                              std::memory_order_relaxed)) {
                if (is_static_rec) {
                    std::atomic_ref<std::uint32_t>(word[1]).store(1U, std::memory_order_release);
                }
                return true;
            }
        }
        if ((cur & kMutexValueMask) == tag) {
            std::lock_guard<std::mutex> lk(wait_mu);
            cur = state.load(std::memory_order_acquire);
            if ((cur & kMutexValueMask) == tag) {
                if (recursion == 0U) recursion = 1U;
                ++recursion;
                state.store(tag | kMutexWaiterBit, std::memory_order_release);
                return true;
            }
        }
        return false;
    }

    void Unlock(std::uint32_t* word, std::uint32_t tag) noexcept {
        std::atomic_ref<std::uint32_t> state(*word);
        std::uint32_t expected = tag;
        if (state.compare_exchange_strong(expected, 0U,
                                          std::memory_order_release,
                                          std::memory_order_relaxed)) {
            return;
        }
        std::lock_guard<std::mutex> lk(wait_mu);
        const std::uint32_t cur = state.load(std::memory_order_acquire);
        if ((cur & kMutexValueMask) != tag) return;
        if (recursion > 1U) {
            --recursion;
            if (recursion == 1U) {
                recursion = 0U;
                if (waiters == 0U) state.store(tag, std::memory_order_release);
            }
            return;
        }
        recursion = 0U;
        state.store(0U, std::memory_order_release);
        if (waiters > 0U) wait_cv.notify_one();
    }

    template <typename StopFn>
    [[nodiscard]] bool LockInterruptible(std::uint32_t* word, std::uint32_t tag, StopFn&& is_stop) {
        if (TryLock(word, tag)) return true;
        std::atomic_ref<std::uint32_t> state(*word);
        for (int i = 0; i < 16; ++i) {
            CpuSpinRelax();
            if (IsMutexWordUnlocked(state.load(std::memory_order_relaxed)) && TryLock(word, tag)) {
                return true;
            }
        }
        if (is_stop()) return false;
        std::unique_lock<std::mutex> lk(wait_mu);
        ++waiters;
        for (;;) {
            std::uint32_t cur = state.load(std::memory_order_acquire);
            if (IsMutexWordUnlocked(cur)) {
                const std::uint32_t desired = (waiters > 1U) ? (tag | kMutexWaiterBit) : tag;
                if (state.compare_exchange_strong(cur, desired,
                                                  std::memory_order_acquire,
                                                  std::memory_order_relaxed)) {
                    --waiters;
                    if (is_stop()) {
                        lk.unlock();
                        Unlock(word, tag);
                        return false;
                    }
                    return true;
                }
                continue;
            }
            if ((cur & kMutexValueMask) == tag) {
                --waiters;
                if (recursion == 0U) recursion = 1U;
                ++recursion;
                state.store(tag | kMutexWaiterBit, std::memory_order_release);
                return true;
            }
            if ((cur & kMutexWaiterBit) == 0U) {
                if (!state.compare_exchange_strong(cur, cur | kMutexWaiterBit,
                                                   std::memory_order_acq_rel,
                                                   std::memory_order_relaxed)) {
                    continue;
                }
            }
            if (is_stop()) {
                --waiters;
                return false;
            }
            (void)wait_cv.wait_for(lk, std::chrono::milliseconds(50));
        }
    }

    [[nodiscard]] std::uint32_t ReleaseAllForCondWait(std::uint32_t* word, std::uint32_t tag) noexcept {
        std::lock_guard<std::mutex> lk(wait_mu);
        std::atomic_ref<std::uint32_t> state(*word);
        const std::uint32_t cur = state.load(std::memory_order_acquire);
        if ((cur & kMutexValueMask) != tag) return 1U;
        const std::uint32_t saved = (recursion > 1U) ? recursion : 1U;
        recursion = 0U;
        state.store(0U, std::memory_order_release);
        if (waiters > 0U) wait_cv.notify_one();
        return saved;
    }

    template <typename StopFn>
    [[nodiscard]] bool RelockAfterCondWait(std::uint32_t* word,
                                           std::uint32_t tag,
                                           std::uint32_t saved_recursion,
                                           StopFn&& is_stop) {
        if (is_stop()) return false;
        if (!LockInterruptible(word, tag, is_stop)) return false;
        if (saved_recursion > 1U) {
            std::lock_guard<std::mutex> lk(wait_mu);
            recursion = saved_recursion;
            std::atomic_ref<std::uint32_t>(*word).store(tag | kMutexWaiterBit, std::memory_order_release);
        }
        return true;
    }

    void NotifyAllWaiters() noexcept {
        std::lock_guard<std::mutex> lk(wait_mu);
        wait_cv.notify_all();
    }
};

} // namespace nemc::thunk::bionic
