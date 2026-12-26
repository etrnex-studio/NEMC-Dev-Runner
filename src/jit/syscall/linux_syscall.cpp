// SPDX-License-Identifier: Apache-2.0
// Implements Linux AArch64 SVC #0 syscall dispatch table on top of FastmemArena.
// Unknown syscalls are logged with Guest PC and return -ENOSYS deterministically.
#include "jit/syscall/linux_syscall.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>
#include <cstring>
#include <sstream>
#include <thread>

namespace nemc::jit {

namespace {

constexpr std::uint64_t kErrNoEntry = static_cast<std::uint64_t>(-2);
constexpr std::uint64_t kErrBadFd   = static_cast<std::uint64_t>(-9);
constexpr std::uint64_t kErrAgain   = static_cast<std::uint64_t>(-11);
constexpr std::uint64_t kErrFault   = static_cast<std::uint64_t>(-14);
constexpr std::uint64_t kErrInval   = static_cast<std::uint64_t>(-22);
constexpr std::uint64_t kErrNoTty   = static_cast<std::uint64_t>(-25);
constexpr std::uint64_t kErrNoSys   = static_cast<std::uint64_t>(-38);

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

} // namespace

LinuxSyscallDispatcher::LinuxSyscallDispatcher(mem::FastmemArena& arena) : arena_(arena) {}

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
        case kSysFutex: {
            const std::uint32_t op = static_cast<std::uint32_t>(state.x[1]) & 0x7FU;
            if (op == 0U || op == 9U) {
                std::this_thread::yield();
                state.x[0] = kErrAgain;
            } else {
                state.x[0] = 0ULL;
            }
            return out;
        }
        case kSysSetRobustList:
        case kSysNanosleep:
        case kSysClockNanosleep:
        case kSysSchedSetaff:
        case kSysSchedYield:
        case kSysSigaltstack:
        case kSysRtSigaction:
        case kSysPrctl:
        case kSysMunmap:
        case kSysMadvise:
            state.x[0] = 0;
            return out;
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
            const std::uint64_t len = std::min<std::uint64_t>(state.x[1], 128ULL);
            if (len < 8 || !arena_.Contains(state.x[2], len)) {
                state.x[0] = kErrInval;
                return out;
            }
            std::memset(arena_.HostPtr(state.x[2]), 0, static_cast<std::size_t>(len));
            const std::uint64_t mask = 0x0FULL;
            std::memcpy(arena_.HostPtr(state.x[2]), &mask, 8);
            state.x[0] = 8;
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
