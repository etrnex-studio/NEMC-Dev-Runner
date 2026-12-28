// SPDX-License-Identifier: Apache-2.0
// Implements Linux AArch64 SVC #0 syscall dispatch table on top of FastmemArena.
// Unknown syscalls are logged with Guest PC and return -ENOSYS deterministically.
// nemc-size-exempt: cohesive Linux AArch64 SVC #0 syscall dispatch table and futex wait/wake handler
#include "jit/syscall/linux_syscall.hpp"
#include "nemc/common/device_profile.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <limits>
#include <mutex>
#include <sstream>

namespace nemc::jit {

namespace {

constexpr std::uint64_t kErrNoEntry = static_cast<std::uint64_t>(-2);
constexpr std::uint64_t kErrIntr    = static_cast<std::uint64_t>(-4);
constexpr std::uint64_t kErrBadFd   = static_cast<std::uint64_t>(-9);
constexpr std::uint64_t kErrAgain   = static_cast<std::uint64_t>(-11);
constexpr std::uint64_t kErrFault   = static_cast<std::uint64_t>(-14);
constexpr std::uint64_t kErrInval   = static_cast<std::uint64_t>(-22);
constexpr std::uint64_t kErrNoTty   = static_cast<std::uint64_t>(-25);
constexpr std::uint64_t kErrNoSys   = static_cast<std::uint64_t>(-38);
constexpr std::uint64_t kErrTimedOut = static_cast<std::uint64_t>(-110);

constexpr std::uint64_t kSysIoctl          = 29;
constexpr std::uint64_t kSysOpenat         = 56;
constexpr std::uint64_t kSysClose          = 57;
constexpr std::uint64_t kSysRead           = 63;
constexpr std::uint64_t kSysWrite          = 64;
constexpr std::uint64_t kSysWritev         = 66;
constexpr std::uint64_t kSysReadlinkat     = 78;
constexpr std::uint64_t kSysNewfstatat     = 79;
constexpr std::uint64_t kSysFstat          = 80;
constexpr std::uint64_t kSysExit           = 93;
constexpr std::uint64_t kSysExitGroup      = 94;
constexpr std::uint64_t kSysSetTidAddress  = 96;
constexpr std::uint64_t kSysFutex          = 98;
constexpr std::uint64_t kSysSetRobustList  = 99;
constexpr std::uint64_t kSysNanosleep      = 101;
constexpr std::uint64_t kSysClockGettime   = 113;
constexpr std::uint64_t kSysClockGetres    = 114;
constexpr std::uint64_t kSysClockNanosleep = 115;
constexpr std::uint64_t kSysSchedSetaff    = 122;
constexpr std::uint64_t kSysSchedGetaff    = 123;
constexpr std::uint64_t kSysSchedYield     = 124;
constexpr std::uint64_t kSysKill           = 129;
constexpr std::uint64_t kSysTgkill         = 131;
constexpr std::uint64_t kSysSigaltstack    = 132;
constexpr std::uint64_t kSysRtSigaction    = 134;
constexpr std::uint64_t kSysRtSigprocmask  = 135;
constexpr std::uint64_t kSysUname          = 160;
constexpr std::uint64_t kSysPrctl          = 167;
constexpr std::uint64_t kSysGettimeofday   = 169;
constexpr std::uint64_t kSysGetPid         = 172;
constexpr std::uint64_t kSysGetPPid        = 173;
constexpr std::uint64_t kSysGetUid         = 174;
constexpr std::uint64_t kSysGetEUid        = 175;
constexpr std::uint64_t kSysGetGid         = 176;
constexpr std::uint64_t kSysGetEGid        = 177;
constexpr std::uint64_t kSysGetTid         = 178;
constexpr std::uint64_t kSysSysinfo        = 179;
constexpr std::uint64_t kSysBrk            = 214;
constexpr std::uint64_t kSysMunmap         = 215;
constexpr std::uint64_t kSysMmap           = 222;
constexpr std::uint64_t kSysMprotect       = 226;
constexpr std::uint64_t kSysMadvise        = 233;
constexpr std::uint64_t kSysPrlimit64      = 261;
constexpr std::uint64_t kSysGetRandom      = 278;

// Self-contained striped futex wait/wake table for direct SVC #0 SYS_futex.
// L3:jit cannot include L2:thunk private header src/thunk/bionic/sys/bionic_syscall.hpp
// under the 6-layer DAG, so direct SVC futexes sleep/wake cleanly here with bounded slices.
struct SvcFutexTable {
    static constexpr std::size_t kStripeCount = 256U;
    struct Bucket {
        std::mutex mu;
        std::condition_variable cv;
        std::uint64_t epoch = 0;
        std::uint32_t waiters = 0;
    };
    std::array<Bucket, kStripeCount> buckets;

    Bucket& Get(GuestAddr va) noexcept {
        const std::size_t idx = static_cast<std::size_t>(((va >> 2U) ^ (va >> 10U)) & (kStripeCount - 1U));
        return buckets[idx];
    }

    void WakeAll() noexcept {
        for (auto& b : buckets) {
            bool has_waiters = false;
            {
                std::lock_guard<std::mutex> lk(b.mu);
                ++b.epoch;
                has_waiters = (b.waiters > 0U);
            }
            if (has_waiters) b.cv.notify_all();
        }
    }
};

SvcFutexTable& GlobalSvcFutexTable() noexcept {
    static SvcFutexTable table;
    return table;
}

bool ReadGuestFutexWord(const mem::FastmemArena& arena,
                        GuestAddr addr,
                        std::uint32_t& out_val) noexcept {
    if (addr == 0 || (addr & 3ULL) != 0 || !arena.Contains(addr, 4)) return false;
    auto* ptr = reinterpret_cast<std::uint32_t*>(arena.HostPtr(addr));
    if (!ptr) return false;
    out_val = std::atomic_ref<std::uint32_t>(*ptr).load(std::memory_order_acquire);
    return true;
}

bool IsStopFlagSet(const std::atomic<bool>* stop_flag) noexcept {
    return stop_flag != nullptr && stop_flag->load(std::memory_order_acquire);
}

std::uint64_t HandleDirectSvcFutex(const mem::FastmemArena& arena,
                                   const thunk::GuestCpuState& state,
                                   const std::atomic<bool>* stop_flag) {
    const GuestAddr uaddr = state.x[0];
    const std::uint32_t raw_op = static_cast<std::uint32_t>(state.x[1]);
    const std::uint32_t op = raw_op & 0x7FU;
    const std::uint32_t val = static_cast<std::uint32_t>(state.x[2]);
    const GuestAddr timeout_va = state.x[3];
    auto& bucket = GlobalSvcFutexTable().Get(uaddr);

    if (op == 0U || op == 9U) { // FUTEX_WAIT / FUTEX_WAIT_BITSET
        if (uaddr == 0 || (uaddr & 3ULL) != 0 || !arena.Contains(uaddr, 4)) return kErrFault;
        if (IsStopFlagSet(stop_flag)) return kErrIntr;
        bool has_timeout = false;
        bool use_realtime = false;
        std::chrono::steady_clock::time_point steady_deadline{};
        std::chrono::system_clock::time_point system_deadline{};
        if (timeout_va != 0) {
            std::int64_t ts[2]{};
            if (!arena.ReadBytes(timeout_va, ts, sizeof(ts))) return kErrFault;
            if (ts[0] < 0 || ts[1] < 0 || ts[1] >= 1000000000LL) return kErrInval;
            has_timeout = true;
            if (op == 9U) {
                use_realtime = (raw_op & 0x100U) != 0U;
                if (use_realtime) {
                    const std::int64_t sec = std::min<std::int64_t>(ts[0], 9000000000LL);
                    system_deadline = std::chrono::system_clock::time_point(
                        std::chrono::duration_cast<std::chrono::system_clock::duration>(
                            std::chrono::seconds(sec)) +
                        std::chrono::duration_cast<std::chrono::system_clock::duration>(
                            std::chrono::nanoseconds(ts[1])));
                } else {
                    const std::int64_t sec = std::min<std::int64_t>(ts[0], 3153600000LL);
                    steady_deadline = std::chrono::steady_clock::time_point(
                        std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                            std::chrono::seconds(sec) + std::chrono::nanoseconds(ts[1])));
                }
            } else {
                const std::int64_t sec = std::min<std::int64_t>(ts[0], 31536000LL);
                steady_deadline = std::chrono::steady_clock::now() +
                    std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                        std::chrono::seconds(sec) + std::chrono::nanoseconds(ts[1]));
            }
        }
        std::unique_lock<std::mutex> lk(bucket.mu);
        std::uint32_t cur = 0;
        if (!ReadGuestFutexWord(arena, uaddr, cur)) return kErrFault;
        if (cur != val) return kErrAgain;
        const std::uint64_t start_ep = bucket.epoch;
        constexpr auto kSlice = std::chrono::milliseconds(25);
        ++bucket.waiters;
        std::uint64_t result = 0ULL;
        while (bucket.epoch == start_ep) {
            if (IsStopFlagSet(stop_flag)) {
                result = kErrIntr;
                break;
            }
            if (!has_timeout) {
                if (stop_flag == nullptr) {
                    (void)bucket.cv.wait_for(lk, std::chrono::milliseconds(50));
                    break;
                }
                (void)bucket.cv.wait_for(lk, kSlice);
            } else if (use_realtime) {
                const auto now = std::chrono::system_clock::now();
                if (now >= system_deadline) {
                    result = kErrTimedOut;
                    break;
                }
                (void)bucket.cv.wait_until(lk, std::min(system_deadline, now + kSlice));
            } else {
                const auto now = std::chrono::steady_clock::now();
                if (now >= steady_deadline) {
                    result = kErrTimedOut;
                    break;
                }
                (void)bucket.cv.wait_until(lk, std::min(steady_deadline, now + kSlice));
            }
        }
        --bucket.waiters;
        return result;
    }
    if (op == 1U || op == 10U) { // FUTEX_WAKE / FUTEX_WAKE_BITSET
        if (val == 0U) return 0ULL;
        std::uint32_t woken = 0U;
        {
            std::lock_guard<std::mutex> lk(bucket.mu);
            ++bucket.epoch;
            woken = std::min<std::uint32_t>(val, bucket.waiters);
        }
        if (woken > 0U) bucket.cv.notify_all();
        return woken;
    }
    if (op == 3U || op == 4U) { // FUTEX_REQUEUE / FUTEX_CMP_REQUEUE
        const std::uint32_t nr_wake = val;
        const std::uint32_t nr_requeue = static_cast<std::uint32_t>(state.x[3]);
        const GuestAddr uaddr2 = state.x[4];
        const std::uint32_t val3 = static_cast<std::uint32_t>(state.x[5]);
        if (op == 4U && (uaddr == 0 || (uaddr & 3ULL) != 0 || !arena.Contains(uaddr, 4))) return kErrFault;
        std::uint32_t total_waiters = 0U;
        {
            std::lock_guard<std::mutex> lk(bucket.mu);
            if (op == 4U) {
                std::uint32_t cur = 0;
                if (!ReadGuestFutexWord(arena, uaddr, cur)) return kErrFault;
                if (cur != val3) return kErrAgain;
            }
            if (nr_wake == 0U && nr_requeue == 0U) return 0ULL;
            total_waiters = bucket.waiters;
            ++bucket.epoch;
        }
        if (total_waiters > 0U) bucket.cv.notify_all();
        if (nr_requeue > 0U && uaddr2 != 0) {
            auto& bucket2 = GlobalSvcFutexTable().Get(uaddr2);
            if (&bucket2 != &bucket) {
                bool has_waiters2 = false;
                {
                    std::lock_guard<std::mutex> lk(bucket2.mu);
                    ++bucket2.epoch;
                    has_waiters2 = (bucket2.waiters > 0U);
                }
                if (has_waiters2) bucket2.cv.notify_all();
            }
        }
        const std::uint64_t limit = (op == 4U)
            ? (static_cast<std::uint64_t>(nr_wake) + nr_requeue)
            : static_cast<std::uint64_t>(nr_wake);
        return std::min<std::uint64_t>(total_waiters, limit);
    }
    return 0ULL;
}

} // namespace

LinuxSyscallDispatcher::LinuxSyscallDispatcher(mem::FastmemArena& arena) : arena_(arena) {}

void LinuxSyscallDispatcher::WakeAllFutexWaiters() noexcept {
    GlobalSvcFutexTable().WakeAll();
}

SyscallOutcome LinuxSyscallDispatcher::Dispatch(std::uint32_t swinum,
                                                thunk::GuestCpuState& state,
                                                std::uint64_t guest_tid) {
    (void)swinum;
    SyscallOutcome out{};
    const std::uint64_t nr = state.x[8];

    switch (nr) {
        case kSysIoctl:
            state.x[0] = kErrNoTty;
            return out;
        case kSysOpenat:
        case kSysReadlinkat:
        case kSysNewfstatat:
            state.x[0] = kErrNoEntry;
            return out;
        case kSysClose:
            state.x[0] = (state.x[0] >= 3ULL) ? 0ULL : kErrBadFd;
            return out;
        case kSysRead:
        case kSysFstat:
            state.x[0] = kErrBadFd;
            return out;
        case kSysWrite:
            state.x[0] = HandleWrite(state);
            return out;
        case kSysWritev:
            state.x[0] = HandleWritev(state);
            return out;
        case kSysExit:
        case kSysExitGroup:
            out.should_halt = true;
            out.clean_exit = true;
            out.exit_code = state.x[0];
            out.note = "Guest invoked exit syscall (nr=" + std::to_string(nr) +
                       ", code=" + std::to_string(state.x[0]) + ")";
            log::Info("SVC", out.note);
            return out;
        case kSysKill:
        case kSysTgkill: {
            const std::uint64_t sig = (nr == kSysTgkill) ? state.x[2] : state.x[1];
            if (sig == 6 || sig == 9 || sig == 11) {
                out.should_halt = true;
                out.clean_exit = false;
                out.exit_code = 128 + sig;
                out.note = "Guest sent fatal signal " + std::to_string(sig) + " via syscall " + std::to_string(nr);
                log::Error("SVC", out.note);
            } else {
                state.x[0] = 0;
            }
            return out;
        }
        case kSysSetTidAddress:
            if (state.x[0] != 0 && arena_.IsWritable(state.x[0], 4)) {
                const auto tid32 = static_cast<std::uint32_t>(guest_tid);
                std::memcpy(arena_.HostPtr(state.x[0]), &tid32, 4);
            }
            state.x[0] = guest_tid;
            return out;
        case kSysFutex:
            state.x[0] = HandleDirectSvcFutex(arena_, state, stop_requested_);
            return out;
        case kSysSetRobustList:
        case kSysNanosleep:
        case kSysClockNanosleep:
        case kSysSchedSetaff:
        case kSysSchedYield:
        case kSysSigaltstack:
        case kSysRtSigaction:
        case kSysPrctl:
            state.x[0] = 0;
            return out;
        case kSysMunmap: {
            const GuestAddr addr = state.x[0];
            const std::uint64_t len = state.x[1];
            if (addr != 0 && len > 0 && len <= std::numeric_limits<std::uint64_t>::max() - kPageSize4K) {
                const std::uint64_t aligned = AlignUp(len, kPageSize4K);
                bool had_exec = false;
                if (arena_.DecommitRegion(addr, aligned, &had_exec).ok() && had_exec && invalidate_code_cb_) {
                    invalidate_code_cb_(addr, static_cast<std::size_t>(aligned));
                }
            }
            state.x[0] = 0;
            return out;
        }
        case kSysMadvise: {
            const GuestAddr addr = state.x[0];
            const std::uint64_t len = state.x[1];
            const int advice = static_cast<int>(state.x[2]);
            if (addr != 0 && len > 0) {
                if (advice == 4) (void)arena_.DiscardPages(addr, len);       // MADV_DONTNEED
                else if (advice == 8) (void)arena_.DiscardPagesLazy(addr, len); // MADV_FREE
            }
            state.x[0] = 0;
            return out;
        }
        case kSysClockGettime:
            state.x[0] = HandleClockGettime(state);
            return out;
        case kSysClockGetres:
            if (state.x[1] != 0 && arena_.Contains(state.x[1], 16)) {
                const std::int64_t res[2] = {0, 1};
                std::memcpy(arena_.HostPtr(state.x[1]), res, 16);
            }
            state.x[0] = 0;
            return out;
        case kSysSchedGetaff: {
            const std::uint64_t cpusetsize = state.x[1];
            const GuestAddr mask_va = state.x[2];
            if (cpusetsize < sizeof(std::uint64_t) || cpusetsize > (1ULL << 20)) {
                state.x[0] = kErrInval;
                return out;
            }
            const std::uint64_t clear_len = std::min<std::uint64_t>(cpusetsize, 1024ULL);
            if (mask_va == 0 || !arena_.IsWritable(mask_va, clear_len)) {
                state.x[0] = kErrFault;
                return out;
            }
            std::uint8_t* dst = arena_.HostPtr(mask_va);
            std::memset(dst, 0, static_cast<std::size_t>(clear_len));
            const std::uint32_t cores = std::clamp<std::uint32_t>(DetectOptimalGuestCoreCount(), 1U, 64U);
            const std::uint64_t mask = (cores >= 64U) ? ~0ULL : ((1ULL << cores) - 1ULL);
            std::memcpy(dst, &mask, sizeof(mask));
            // Linux sched_getaffinity(2) syscall returns bytes written (multiple of sizeof(unsigned long)).
            state.x[0] = sizeof(std::uint64_t);
            return out;
        }
        case kSysRtSigprocmask:
            if (state.x[2] != 0) {
                const std::uint64_t sz = std::min<std::uint64_t>(state.x[3], 16ULL);
                if (sz > 0 && arena_.Contains(state.x[2], sz)) {
                    std::memset(arena_.HostPtr(state.x[2]), 0, static_cast<std::size_t>(sz));
                }
            }
            state.x[0] = 0;
            return out;
        case kSysUname: {
            constexpr std::uint64_t kUtsSize = 65ULL * 6ULL;
            if (!arena_.Contains(state.x[0], kUtsSize)) {
                state.x[0] = kErrFault;
                return out;
            }
            auto* dst = reinterpret_cast<char*>(arena_.HostPtr(state.x[0]));
            std::memset(dst, 0, static_cast<std::size_t>(kUtsSize));
            std::memcpy(dst + 0,   "Linux", 6);
            std::memcpy(dst + 65,  "nemc-guest", 11);
            std::memcpy(dst + 130, "5.15.0-android", 15);
            std::memcpy(dst + 195, "#1 SMP PREEMPT", 15);
            std::memcpy(dst + 260, "aarch64", 8);
            state.x[0] = 0;
            return out;
        }
        case kSysGettimeofday: state.x[0] = HandleGetTimeOfDay(state); return out;
        case kSysGetPid:       state.x[0] = kVirtualGuestPid; return out;
        case kSysGetPPid:      state.x[0] = 1; return out;
        case kSysGetUid:
        case kSysGetEUid:
        case kSysGetGid:
        case kSysGetEGid:      state.x[0] = 1000; return out;
        case kSysGetTid:       state.x[0] = guest_tid; return out;
        case kSysSysinfo: {
            constexpr std::uint64_t kSysinfoSize = 112ULL;
            if (!arena_.Contains(state.x[0], kSysinfoSize)) {
                state.x[0] = kErrFault;
                return out;
            }
            auto* dst = arena_.HostPtr(state.x[0]);
            std::memset(dst, 0, kSysinfoSize);
            const std::uint64_t total_ram = 8ULL * 1024 * 1024 * 1024;
            const std::uint64_t free_ram = 6ULL * 1024 * 1024 * 1024;
            const std::uint32_t mem_unit = 1;
            std::memcpy(dst + 32, &total_ram, 8);
            std::memcpy(dst + 40, &free_ram, 8);
            std::memcpy(dst + 104, &mem_unit, 4);
            state.x[0] = 0;
            return out;
        }
        case kSysPrlimit64:
            if (state.x[3] != 0 && arena_.Contains(state.x[3], 16)) {
                const std::uint64_t lim[2] = {8ULL * 1024 * 1024, 16ULL * 1024 * 1024};
                std::memcpy(arena_.HostPtr(state.x[3]), lim, 16);
            }
            state.x[0] = 0;
            return out;
        case kSysBrk:       state.x[0] = HandleBrk(state.x[0]); return out;
        case kSysMmap:      state.x[0] = HandleMmap(state.x[0], state.x[1], state.x[2], state.x[3]); return out;
        case kSysMprotect:  state.x[0] = HandleMprotect(state.x[0], state.x[1], state.x[2]); return out;
        case kSysGetRandom: state.x[0] = HandleGetRandom(state.x[0], state.x[1]); return out;
        default: {
            std::ostringstream oss;
            oss << "Unimplemented Linux ARM64 syscall nr=" << nr
                << " at PC=0x" << std::hex << state.pc
                << " (x0=0x" << state.x[0] << ", x1=0x" << state.x[1] << ")";
            log::Warn("SVC", oss.str());
            state.x[0] = kErrNoSys;
            return out;
        }
    }
}

} // namespace nemc::jit
