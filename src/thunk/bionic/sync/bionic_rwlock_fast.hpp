// SPDX-License-Identifier: Apache-2.0
// Unified Guest-word atomic writer-preferring GuestRwlock pairing with AArch64 inline fast-paths.
#pragma once

#include "nemc/common/types.hpp"
#include "thunk/bionic/sync/bionic_mutex_fast.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <mutex>

namespace nemc::thunk::bionic {

inline constexpr std::uint32_t kRwlockReaderMask = 0x3FFFFFFFU;
inline constexpr std::uint32_t kRwlockWriterBit  = 0x40000000U;
inline constexpr std::uint32_t kRwlockWaiterBit  = 0x80000000U;

// Guest-memory atomic word (`*(uint32_t*)rw_va`) is the single source of truth (0 = PTHREAD_RWLOCK_INITIALIZER):
//   bits [0..29] -> active reader count
//   bit 30       -> writer active (0x40000000)
//   bit 31       -> waiters present (0x80000000, writer-preference gate & slow-unlock trigger)
struct GuestRwlock {
    std::mutex mu;
    std::condition_variable cv;
    std::uint32_t waiting_readers = 0;
    std::uint32_t waiting_writers = 0;
    std::uint32_t fallback_word = 0;

    [[nodiscard]] bool TryRdLock(std::uint32_t* word) noexcept {
        std::atomic_ref<std::uint32_t> state(*word);
        std::uint32_t cur = state.load(std::memory_order_acquire);
        while ((cur & (kRwlockWriterBit | kRwlockWaiterBit)) == 0U &&
               (cur & kRwlockReaderMask) < kRwlockReaderMask) {
            if (state.compare_exchange_weak(cur, cur + 1U,
                                            std::memory_order_acquire,
                                            std::memory_order_relaxed)) {
                return true;
            }
        }
        if ((cur & kRwlockWriterBit) != 0U || (cur & kRwlockWaiterBit) == 0U) return false;
        std::lock_guard<std::mutex> lk(mu);
        if (waiting_writers > 0U) return false;
        for (;;) {
            cur = state.load(std::memory_order_acquire);
            if ((cur & kRwlockWriterBit) != 0U) return false;
            const std::uint32_t readers = cur & kRwlockReaderMask;
            if (readers >= kRwlockReaderMask) return false;
            const std::uint32_t wbit = (waiting_readers > 0U) ? kRwlockWaiterBit : 0U;
            if (state.compare_exchange_weak(cur, (readers + 1U) | wbit,
                                            std::memory_order_acquire,
                                            std::memory_order_relaxed)) {
                return true;
            }
        }
    }

    [[nodiscard]] bool TryWrLock(std::uint32_t* word) noexcept {
        std::atomic_ref<std::uint32_t> state(*word);
        std::uint32_t expected = 0U;
        if (state.compare_exchange_strong(expected, kRwlockWriterBit,
                                          std::memory_order_acquire,
                                          std::memory_order_relaxed)) {
            return true;
        }
        if ((expected & (kRwlockWriterBit | kRwlockReaderMask)) != 0U) return false;
        std::lock_guard<std::mutex> lk(mu);
        for (;;) {
            std::uint32_t cur = state.load(std::memory_order_acquire);
            if ((cur & (kRwlockWriterBit | kRwlockReaderMask)) != 0U) return false;
            const std::uint32_t wbit = (waiting_readers + waiting_writers > 0U) ? kRwlockWaiterBit : 0U;
            if (state.compare_exchange_weak(cur, kRwlockWriterBit | wbit,
                                            std::memory_order_acquire,
                                            std::memory_order_relaxed)) {
                return true;
            }
        }
    }

    template <typename StopFn>
    [[nodiscard]] bool RdLockInterruptible(std::uint32_t* word, StopFn&& is_stop) {
        if (TryRdLock(word)) return true;
        if (is_stop()) return false;
        std::atomic_ref<std::uint32_t> state(*word);
        std::unique_lock<std::mutex> lk(mu);
        ++waiting_readers;
        for (;;) {
            std::uint32_t cur = state.load(std::memory_order_acquire);
            if (waiting_writers == 0U && (cur & kRwlockWriterBit) == 0U &&
                (cur & kRwlockReaderMask) < kRwlockReaderMask) {
                const std::uint32_t rem = (waiting_readers - 1U) + waiting_writers;
                const std::uint32_t desired = ((cur & kRwlockReaderMask) + 1U) | (rem > 0U ? kRwlockWaiterBit : 0U);
                if (state.compare_exchange_strong(cur, desired,
                                                  std::memory_order_acquire,
                                                  std::memory_order_relaxed)) {
                    --waiting_readers;
                    if (is_stop()) {
                        lk.unlock();
                        Unlock(word);
                        return false;
                    }
                    return true;
                }
                continue;
            }
            if ((cur & kRwlockWaiterBit) == 0U) {
                if (!state.compare_exchange_strong(cur, cur | kRwlockWaiterBit,
                                                   std::memory_order_acq_rel,
                                                   std::memory_order_relaxed)) {
                    continue;
                }
            }
            if (waiting_writers > 0U && (cur & (kRwlockWriterBit | kRwlockReaderMask)) == 0U) {
                cv.notify_all();
            }
            if (is_stop()) {
                --waiting_readers;
                ClearWaiterBitIfIdleLocked(state);
                return false;
            }
            (void)cv.wait_for(lk, std::chrono::milliseconds(50));
        }
    }

    template <typename StopFn>
    [[nodiscard]] bool WrLockInterruptible(std::uint32_t* word, StopFn&& is_stop) {
        if (TryWrLock(word)) return true;
        std::atomic_ref<std::uint32_t> state(*word);
        for (int i = 0; i < 16; ++i) {
            CpuSpinRelax();
            if (state.load(std::memory_order_relaxed) == 0U && TryWrLock(word)) return true;
        }
        if (is_stop()) return false;
        std::unique_lock<std::mutex> lk(mu);
        ++waiting_writers;
        for (;;) {
            std::uint32_t cur = state.load(std::memory_order_acquire);
            if ((cur & (kRwlockWriterBit | kRwlockReaderMask)) == 0U) {
                const std::uint32_t rem = waiting_readers + (waiting_writers - 1U);
                const std::uint32_t desired = kRwlockWriterBit | (rem > 0U ? kRwlockWaiterBit : 0U);
                if (state.compare_exchange_strong(cur, desired,
                                                  std::memory_order_acquire,
                                                  std::memory_order_relaxed)) {
                    --waiting_writers;
                    if (is_stop()) {
                        lk.unlock();
                        Unlock(word);
                        return false;
                    }
                    return true;
                }
                continue;
            }
            if ((cur & kRwlockWaiterBit) == 0U) {
                if (!state.compare_exchange_strong(cur, cur | kRwlockWaiterBit,
                                                   std::memory_order_acq_rel,
                                                   std::memory_order_relaxed)) {
                    continue;
                }
            }
            if (is_stop()) {
                --waiting_writers;
                if (waiting_writers == 0U && waiting_readers > 0U) cv.notify_all();
                else ClearWaiterBitIfIdleLocked(state);
                return false;
            }
            (void)cv.wait_for(lk, std::chrono::milliseconds(50));
        }
    }

    void Unlock(std::uint32_t* word) noexcept {
        std::atomic_ref<std::uint32_t> state(*word);
        std::uint32_t cur = state.load(std::memory_order_acquire);
        while (cur != 0U && (cur & kRwlockWaiterBit) == 0U) {
            const std::uint32_t next = ((cur & kRwlockWriterBit) != 0U) ? 0U : (cur - 1U);
            if (state.compare_exchange_weak(cur, next,
                                            std::memory_order_release,
                                            std::memory_order_relaxed)) {
                return;
            }
        }
        if (cur == 0U) return;

        bool wake_one = false;
        bool wake_all = false;
        {
            std::lock_guard<std::mutex> lk(mu);
            for (;;) {
                cur = state.load(std::memory_order_acquire);
                if ((cur & (kRwlockWriterBit | kRwlockReaderMask)) == 0U) {
                    if (waiting_readers == 0U && waiting_writers == 0U && cur != 0U) {
                        (void)state.compare_exchange_weak(cur, 0U,
                                                          std::memory_order_release,
                                                          std::memory_order_relaxed);
                    }
                    return;
                }
                const bool has_waiters = (waiting_readers + waiting_writers) > 0U;
                const std::uint32_t wbit = has_waiters ? kRwlockWaiterBit : 0U;
                if ((cur & kRwlockWriterBit) != 0U) {
                    if (state.compare_exchange_weak(cur, wbit,
                                                    std::memory_order_release,
                                                    std::memory_order_relaxed)) {
                        if (waiting_writers > 0U && waiting_readers == 0U) wake_one = true;
                        else if (has_waiters) wake_all = true;
                        break;
                    }
                } else {
                    const std::uint32_t new_readers = (cur & kRwlockReaderMask) - 1U;
                    if (state.compare_exchange_weak(cur, new_readers | wbit,
                                                    std::memory_order_release,
                                                    std::memory_order_relaxed)) {
                        if (new_readers == 0U) {
                            if (waiting_writers > 0U && waiting_readers == 0U) wake_one = true;
                            else if (has_waiters) wake_all = true;
                        }
                        break;
                    }
                }
            }
        }
        if (wake_all) cv.notify_all();
        else if (wake_one) cv.notify_one();
    }

    void NotifyAllWaiters() noexcept {
        std::lock_guard<std::mutex> lk(mu);
        cv.notify_all();
    }

private:
    void ClearWaiterBitIfIdleLocked(std::atomic_ref<std::uint32_t>& state) const noexcept {
        if (waiting_readers != 0U || waiting_writers != 0U) return;
        std::uint32_t cur = state.load(std::memory_order_acquire);
        while ((cur & kRwlockWaiterBit) != 0U) {
            if (state.compare_exchange_weak(cur, cur & ~kRwlockWaiterBit,
                                            std::memory_order_release,
                                            std::memory_order_relaxed)) {
                break;
            }
        }
    }
};

} // namespace nemc::thunk::bionic
