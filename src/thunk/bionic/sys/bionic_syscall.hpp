// SPDX-License-Identifier: Apache-2.0
// Implements Linux AArch64 libc.so!syscall(nr, ...) dispatch (gettid, clock, getrandom, futex).
// nemc-size-exempt: cohesive Linux AArch64 libc syscall dispatch (futex, prctl, nanosleep, clock, getrandom)
#pragma once

#include "thunk/bionic/bionic_internal.hpp"
#include "thunk/bionic/mem/bionic_tcache.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace nemc::thunk::bionic::detail {

struct InterruptibleSleepState {
    std::mutex mu;
    std::condition_variable cv;
    bool stop = false;
};

inline constexpr std::int64_t kMaxInterruptibleSleepSec = 86400LL;

// Waits for `dur` on the runtime stop CV; returns true if completed, false if interrupted.
inline bool InterruptibleWaitNs(const BionicContext& ctx,
                                InterruptibleSleepState& ss,
                                std::chrono::nanoseconds dur,
                                std::chrono::nanoseconds& remaining_out) {
    remaining_out = std::chrono::nanoseconds::zero();
    if (dur <= std::chrono::nanoseconds::zero()) return true;
    auto is_stopped = [&]() noexcept -> bool {
        if (ss.stop) return true;
        const auto* sp = ctx.thunks.thread_spawner();
        return sp && sp->IsStopRequested();
    };
    const auto deadline = std::chrono::steady_clock::now() + dur;
    std::unique_lock lk(ss.mu);
    while (!is_stopped()) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return true;
        const auto step = std::min(deadline, now + std::chrono::milliseconds(50));
        (void)ss.cv.wait_until(lk, step, [&] { return is_stopped(); });
    }
    const auto now = std::chrono::steady_clock::now();
    remaining_out = (deadline > now) ? (deadline - now) : std::chrono::nanoseconds::zero();
    return false;
}

// Preserves zero-latency sched_yield for short bursts while breaking multi-second guest busy-spin loops
// (such as NetEase WebService timeout polling) via shutdown-interruptible micro-sleeps.
inline void HandleAdaptiveGuestYield(const BionicContext& ctx,
                                     InterruptibleSleepState& ss) {
    struct ThreadYieldTracker {
        std::uint64_t ctx_id = 0;
        std::chrono::steady_clock::time_point last_tp{};
        std::uint32_t streak = 0;
    };
    thread_local ThreadYieldTracker tr{};
    const auto now = std::chrono::steady_clock::now();
    if (tr.ctx_id != ctx.context_id ||
        tr.last_tp == std::chrono::steady_clock::time_point{} ||
        (now - tr.last_tp) > std::chrono::milliseconds(5)) {
        tr.ctx_id = ctx.context_id;
        tr.streak = 0;
    }
    ++tr.streak;
    tr.last_tp = now;
    if (tr.streak < 64U) {
        std::this_thread::yield();
        return;
    }
    const auto pause = (tr.streak < 128U)
        ? std::chrono::microseconds(500)
        : std::chrono::milliseconds(2);
    std::chrono::nanoseconds rem{};
    (void)InterruptibleWaitNs(ctx, ss, pause, rem);
    tr.last_tp = std::chrono::steady_clock::now();
}

inline void HandleGuestNanosleep(const BionicContext& ctx,
                                 InterruptibleSleepState& ss,
                                 GuestCpuState& st,
                                 GuestAddr req_va,
                                 GuestAddr rem_va) {
    if (req_va == 0 || !ctx.arena.Contains(req_va, 16)) {
        ctx.SetGuestErrno(st, 14); // EFAULT
        st.x[0] = static_cast<std::uint64_t>(-1LL);
        return;
    }
    std::int64_t ts[2]{};
    std::memcpy(ts, ctx.arena.HostPtr(req_va), 16);
    if (ts[0] < 0 || ts[1] < 0 || ts[1] >= 1000000000LL) {
        ctx.SetGuestErrno(st, 22); // EINVAL
        st.x[0] = static_cast<std::uint64_t>(-1LL);
        return;
    }
    const std::int64_t clamped_sec = std::min<std::int64_t>(ts[0], kMaxInterruptibleSleepSec);
    const auto dur = std::chrono::seconds(clamped_sec) + std::chrono::nanoseconds(ts[1]);
    std::chrono::nanoseconds rem{};
    if (!InterruptibleWaitNs(ctx, ss, dur, rem)) {
        if (rem_va != 0 && ctx.arena.IsWritable(rem_va, 16)) {
            const std::int64_t rem_ns = rem.count();
            const std::int64_t rem_ts[2] = {rem_ns / 1000000000LL, rem_ns % 1000000000LL};
            (void)ctx.WriteGuestBytes(rem_va, rem_ts, sizeof(rem_ts));
        }
        ctx.SetGuestErrno(st, 4); // EINTR
        st.x[0] = static_cast<std::uint64_t>(-1LL);
        return;
    }
    st.x[0] = 0;
}

struct SyscallFutexTable {
    static constexpr std::size_t kStripeCount = 256U;
#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4324) // Intentional cache-line alignment padding for striped futex buckets.
#endif
    struct alignas(64) Bucket {
        std::mutex mu;
        std::condition_variable cv;
        std::uint64_t epoch = 0;
        std::uint32_t waiters = 0;
    };
#ifdef _MSC_VER
#pragma warning(pop)
#endif
    std::array<Bucket, kStripeCount> buckets;

    static constexpr std::size_t IndexFor(GuestAddr va) noexcept {
        return static_cast<std::size_t>(((va >> 2U) ^ (va >> 10U)) & (kStripeCount - 1U));
    }

    Bucket& Get(GuestAddr va) noexcept {
        return buckets[IndexFor(va)];
    }

    void WakeAll() {
        for (auto& b : buckets) {
            bool has_waiters = false;
            {
                std::lock_guard blk(b.mu);
                ++b.epoch;
                has_waiters = (b.waiters > 0);
            }
            if (has_waiters) b.cv.notify_all();
        }
    }
};

inline std::uint64_t ResolveCurrentGuestTid(const BionicContext& ctx, const GuestCpuState& st) noexcept {
    if (auto* spawner = ctx.thunks.thread_spawner()) {
        if (const std::uint64_t tid = spawner->GetGuestTid(st.tpidr_el0); tid != 0) return tid;
    }
    std::uint64_t tls_tid = 0;
    if (st.tpidr_el0 != 0 && ctx.arena.ReadBytes(st.tpidr_el0 + kTlsSlotTidValueOffset, &tls_tid, 8) && tls_tid != 0) {
        return tls_tid;
    }
    return kVirtualGuestTid;
}

inline void HandleGuestPrctl(BionicContext& ctx,
                             GuestCpuState& st,
                             std::uint64_t option,
                             std::uint64_t arg2) {
    constexpr std::uint64_t kPrSetName = 15ULL;
    constexpr std::uint64_t kPrGetName = 16ULL;
    constexpr std::size_t kTaskCommLen = 16U;
    const std::uint64_t handle = (st.tpidr_el0 != 0)
        ? st.tpidr_el0
        : static_cast<std::uint64_t>(std::hash<std::thread::id>{}(std::this_thread::get_id()));
    if (option == kPrSetName) {
        if (arg2 == 0 || !ctx.arena.Contains(arg2, 1)) {
            ctx.SetGuestErrno(st, 14); // EFAULT
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        // Linux PR_SET_NAME stores at most 15 chars + NUL (TASK_COMM_LEN = 16) with Fastmem bounds check.
        const std::string name = ctx.ReadGuestCString(arg2, kTaskCommLen - 1U);
        if (auto* spawner = ctx.thunks.thread_spawner()) {
            (void)spawner->SetThreadName(handle, name);
        }
        {
            std::lock_guard<std::mutex> lk(ctx.sync_mu);
            ctx.thread_names[handle] = name;
        }
        st.x[0] = 0;
        return;
    }
    if (option == kPrGetName) {
        if (arg2 == 0 || !ctx.arena.IsWritable(arg2, kTaskCommLen)) {
            ctx.SetGuestErrno(st, 14); // EFAULT
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        std::string name;
        if (auto* spawner = ctx.thunks.thread_spawner()) name = spawner->GetThreadName(handle);
        if (name.empty()) {
            std::lock_guard<std::mutex> lk(ctx.sync_mu);
            if (auto it = ctx.thread_names.find(handle); it != ctx.thread_names.end()) name = it->second;
        }
        char buf[kTaskCommLen]{};
        const std::size_t n = std::min<std::size_t>(name.size(), kTaskCommLen - 1U);
        if (n > 0) std::memcpy(buf, name.data(), n);
        if (!ctx.WriteGuestBytes(arg2, buf, kTaskCommLen)) {
            ctx.SetGuestErrno(st, 14); // EFAULT
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        st.x[0] = 0;
        return;
    }
    st.x[0] = 0;
}

inline void RegisterSyscallShim(const std::shared_ptr<BionicContext>& ctx,
                                const std::shared_ptr<InterruptibleSleepState>& sleep_state) {
    auto futex_tbl = std::make_shared<SyscallFutexTable>();
    {
        std::lock_guard lk(ctx->wakers_mu);
        ctx->extra_wakers.push_back([futex_tbl]() { futex_tbl->WakeAll(); });
    }
    (void)ctx->thunks.Register("syscall", "libc.so", [ctx, futex_tbl, sleep_state](GuestCpuState& st) {
        const std::int64_t nr = static_cast<std::int64_t>(st.x[0]);
        const std::uint64_t a0 = st.x[1], a1 = st.x[2], a2 = st.x[3], a3 = st.x[4];

        switch (nr) {
            case 178: // SYS_gettid
                st.x[0] = ResolveCurrentGuestTid(*ctx, st);
                return;
            case 172: // SYS_getpid
                st.x[0] = kVirtualGuestPid;
                return;
            case 173: // SYS_getppid
                st.x[0] = 1;
                return;
            case 174: case 175: case 176: case 177: // getuid/euid/gid/egid
                st.x[0] = 10000;
                return;
            case 113: { // SYS_clock_gettime(clk_id, timespec*)
                if (a1 == 0 || !ctx->arena.IsWritable(a1, 16)) {
                    ctx->SetGuestErrno(st, 14);
                    st.x[0] = static_cast<std::uint64_t>(-1LL);
                    return;
                }
                const std::int64_t ns = (static_cast<int>(a0) == 0)
                    ? std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::system_clock::now().time_since_epoch()).count()
                    : std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
                const std::int64_t ts[2] = {ns / 1000000000LL, ns % 1000000000LL};
                std::memcpy(reinterpret_cast<void*>(a1), ts, sizeof(ts));
                st.x[0] = 0;
                return;
            }
            case 114: { // SYS_clock_getres
                if (a1 != 0) {
                    const std::int64_t res[2] = {0, 1};
                    (void)ctx->WriteGuestBytes(a1, res, sizeof(res));
                }
                st.x[0] = 0;
                return;
            }
            case 169: { // SYS_gettimeofday
                const auto us = std::chrono::duration_cast<std::chrono::microseconds>(
                    std::chrono::system_clock::now().time_since_epoch()).count();
                const std::int64_t tv[2] = {us / 1000000LL, us % 1000000LL};
                if (a0 != 0) (void)ctx->WriteGuestBytes(a0, tv, sizeof(tv));
                st.x[0] = 0;
                return;
            }
            case 124: // SYS_sched_yield
                MaybeFlushThreadHeapCacheOnEpoch(*ctx, st.tpidr_el0);
                HandleAdaptiveGuestYield(*ctx, *sleep_state);
                st.x[0] = 0;
                return;
            case 101: // SYS_nanosleep(req, rem)
                HandleGuestNanosleep(*ctx, *sleep_state, st, a0, a1);
                return;
            case 278: { // SYS_getrandom(buf, buflen, flags)
                const std::size_t n = std::min<std::size_t>(static_cast<std::size_t>(a1), 16ULL * 1024 * 1024);
                if (n > 0 && a0 != 0 && ctx->arena.IsWritable(a0, n)) {
                    std::vector<std::uint8_t> tmp(n);
                    std::uint32_t s = ctx->rand_state.fetch_add(0x9E3779B9U, std::memory_order_relaxed);
                    for (std::size_t i = 0; i < n; ++i) {
                        s = s * 1664525U + 1013904223U;
                        tmp[i] = static_cast<std::uint8_t>(s >> 24);
                    }
                    (void)ctx->WriteGuestBytes(a0, tmp.data(), n);
                }
                st.x[0] = n;
                return;
            }
            case 98: { // SYS_futex(uaddr, op, val, timeout, uaddr2, val3)
                const GuestAddr uaddr = a0;
                const std::uint32_t raw_op = static_cast<std::uint32_t>(a1);
                const std::uint32_t op = raw_op & 0x7FU;
                const std::uint32_t val = static_cast<std::uint32_t>(a2);
                const GuestAddr timeout_va = a3;
                auto& bucket = futex_tbl->Get(uaddr);
                auto is_stopped = [&]() noexcept -> bool {
                    const auto* sp = ctx->thunks.thread_spawner();
                    return sp && sp->IsStopRequested();
                };
                if (op == 0U || op == 9U) { // FUTEX_WAIT / FUTEX_WAIT_BITSET
                    if (uaddr == 0 || (uaddr & 3ULL) != 0 || !ctx->arena.Contains(uaddr, 4)) {
                        ctx->SetGuestErrno(st, 14); // EFAULT
                        st.x[0] = static_cast<std::uint64_t>(-1LL);
                        return;
                    }
                    if (is_stopped()) {
                        ctx->SetGuestErrno(st, 4); // EINTR
                        st.x[0] = static_cast<std::uint64_t>(-1LL);
                        return;
                    }
                    bool has_timeout = false;
                    bool use_realtime = false;
                    std::chrono::steady_clock::time_point steady_deadline{};
                    std::chrono::system_clock::time_point system_deadline{};
                    if (timeout_va != 0) {
                        std::int64_t ts[2]{};
                        if (!ctx->arena.ReadBytes(timeout_va, ts, sizeof(ts))) {
                            ctx->SetGuestErrno(st, 14); // EFAULT
                            st.x[0] = static_cast<std::uint64_t>(-1LL);
                            return;
                        }
                        if (ts[0] < 0 || ts[1] < 0 || ts[1] >= 1000000000LL) {
                            ctx->SetGuestErrno(st, 22); // EINVAL
                            st.x[0] = static_cast<std::uint64_t>(-1LL);
                            return;
                        }
                        has_timeout = true;
                        if (op == 9U) { // FUTEX_WAIT_BITSET uses absolute timespec
                            use_realtime = (raw_op & 0x100U) != 0U;
                            if (use_realtime) {
                                const std::int64_t sec = std::min<std::int64_t>(ts[0], 4'000'000'000LL);
                                system_deadline = std::chrono::system_clock::time_point(
                                    std::chrono::duration_cast<std::chrono::system_clock::duration>(
                                        std::chrono::seconds(sec) + std::chrono::nanoseconds(ts[1])));
                            } else {
                                const std::int64_t sec = std::min<std::int64_t>(ts[0], 3'000'000'000LL);
                                steady_deadline = std::chrono::steady_clock::time_point(
                                    std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                                        std::chrono::seconds(sec) + std::chrono::nanoseconds(ts[1])));
                            }
                        } else { // FUTEX_WAIT uses relative timespec
                            const std::int64_t sec = std::min<std::int64_t>(ts[0], 31'536'000LL);
                            steady_deadline = std::chrono::steady_clock::now() +
                                std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                                    std::chrono::seconds(sec) + std::chrono::nanoseconds(ts[1]));
                        }
                    }
                    std::unique_lock lk(bucket.mu);
                    if (!ctx->arena.Contains(uaddr, 4)) {
                        ctx->SetGuestErrno(st, 14); // EFAULT
                        st.x[0] = static_cast<std::uint64_t>(-1LL);
                        return;
                    }
                    const std::uint32_t cur = std::atomic_ref<std::uint32_t>(
                        *reinterpret_cast<std::uint32_t*>(ctx->arena.HostPtr(uaddr))).load(std::memory_order_acquire);
                    if (cur != val) {
                        ctx->SetGuestErrno(st, 11); // EAGAIN
                        st.x[0] = static_cast<std::uint64_t>(-1LL);
                        return;
                    }
                    const std::uint64_t start_ep = bucket.epoch;
                    constexpr auto kSlice = std::chrono::milliseconds(25);
                    ++bucket.waiters;
                    int wait_err = 0;
                    while (bucket.epoch == start_ep) {
                        if (is_stopped()) { wait_err = 4; break; } // EINTR
                        if (!has_timeout) {
                            (void)bucket.cv.wait_for(lk, kSlice);
                        } else if (use_realtime) {
                            const auto now = std::chrono::system_clock::now();
                            if (now >= system_deadline) { wait_err = 110; break; } // ETIMEDOUT
                            (void)bucket.cv.wait_until(lk, std::min(system_deadline, now + kSlice));
                        } else {
                            const auto now = std::chrono::steady_clock::now();
                            if (now >= steady_deadline) { wait_err = 110; break; } // ETIMEDOUT
                            (void)bucket.cv.wait_until(lk, std::min(steady_deadline, now + kSlice));
                        }
                    }
                    --bucket.waiters;
                    lk.unlock();
                    MaybeFlushThreadHeapCacheOnEpoch(*ctx, st.tpidr_el0);
                    if (wait_err != 0) {
                        ctx->SetGuestErrno(st, wait_err);
                        st.x[0] = static_cast<std::uint64_t>(-1LL);
                        return;
                    }
                    st.x[0] = 0;
                    return;
                }
                if (op == 1U || op == 10U) { // FUTEX_WAKE / FUTEX_WAKE_BITSET
                    if (val == 0U) { st.x[0] = 0; return; }
                    std::uint32_t woken = 0U;
                    {
                        std::lock_guard lk(bucket.mu);
                        ++bucket.epoch;
                        woken = std::min<std::uint32_t>(val, bucket.waiters);
                    }
                    // Always notify_all on striped buckets so hash collisions never miss a matching waiter.
                    if (woken > 0U) bucket.cv.notify_all();
                    st.x[0] = woken;
                    return;
                }
                if (op == 3U || op == 4U) { // FUTEX_REQUEUE / FUTEX_CMP_REQUEUE
                    const std::uint32_t nr_wake = val;
                    const std::uint32_t nr_requeue = static_cast<std::uint32_t>(timeout_va);
                    const GuestAddr uaddr2 = st.x[5];
                    const std::uint32_t val3 = static_cast<std::uint32_t>(st.x[6]);
                    if (op == 4U && (uaddr == 0 || (uaddr & 3ULL) != 0 || !ctx->arena.Contains(uaddr, 4))) {
                        ctx->SetGuestErrno(st, 14);
                        st.x[0] = static_cast<std::uint64_t>(-1LL);
                        return;
                    }
                    std::uint32_t total_waiters = 0U;
                    {
                        std::lock_guard lk(bucket.mu);
                        if (op == 4U) {
                            if (!ctx->arena.Contains(uaddr, 4)) {
                                ctx->SetGuestErrno(st, 14);
                                st.x[0] = static_cast<std::uint64_t>(-1LL);
                                return;
                            }
                            const std::uint32_t cur = std::atomic_ref<std::uint32_t>(
                                *reinterpret_cast<std::uint32_t*>(ctx->arena.HostPtr(uaddr)))
                                .load(std::memory_order_acquire);
                            if (cur != val3) {
                                ctx->SetGuestErrno(st, 11); // EAGAIN
                                st.x[0] = static_cast<std::uint64_t>(-1LL);
                                return;
                            }
                        }
                        if (nr_wake == 0U && nr_requeue == 0U) { st.x[0] = 0; return; }
                        total_waiters = bucket.waiters;
                        ++bucket.epoch;
                    }
                    if (total_waiters > 0U) bucket.cv.notify_all();
                    if (nr_requeue > 0U && uaddr2 != 0) {
                        auto& bucket2 = futex_tbl->Get(uaddr2);
                        if (&bucket2 != &bucket) {
                            bool has_waiters2 = false;
                            {
                                std::lock_guard lk(bucket2.mu);
                                ++bucket2.epoch;
                                has_waiters2 = (bucket2.waiters > 0U);
                            }
                            if (has_waiters2) bucket2.cv.notify_all();
                        }
                    }
                    const std::uint64_t limit = (op == 4U)
                        ? (static_cast<std::uint64_t>(nr_wake) + nr_requeue)
                        : static_cast<std::uint64_t>(nr_wake);
                    st.x[0] = std::min<std::uint64_t>(total_waiters, limit);
                    return;
                }
                st.x[0] = 0;
                return;
            }
            case 167: // SYS_prctl(option, arg2, ...)
                HandleGuestPrctl(*ctx, st, a0, a1);
                return;
            case 130: case 131: // tkill / tgkill
                st.x[0] = 0;
                return;
            default:
                log::Debug("BionicSys", "Unsupported libc syscall nr=" + std::to_string(nr));
                ctx->SetGuestErrno(st, 38); // ENOSYS
                st.x[0] = static_cast<std::uint64_t>(-1LL);
                return;
        }
    }, false);
}

} // namespace nemc::thunk::bionic::detail
