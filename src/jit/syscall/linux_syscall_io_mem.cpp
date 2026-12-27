// SPDX-License-Identifier: Apache-2.0
// Implements Linux AArch64 SVC #0 I/O, clock, memory (brk/mmap/mprotect), and getrandom handlers.
// Enforces FastmemArena bounds checks and W^X downgrades on all Guest pointers.
#include "jit/syscall/linux_syscall.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>

namespace nemc::jit {

namespace {

constexpr std::uint64_t kErrNoEntry = static_cast<std::uint64_t>(-2);
constexpr std::uint64_t kErrBadFd   = static_cast<std::uint64_t>(-9);
constexpr std::uint64_t kErrNoMem   = static_cast<std::uint64_t>(-12);
constexpr std::uint64_t kErrFault   = static_cast<std::uint64_t>(-14);
constexpr std::uint64_t kErrInval   = static_cast<std::uint64_t>(-22);
constexpr std::uint64_t kBrkArenaBytes = 16ULL * 1024 * 1024;

mem::Prot DecodeLinuxProt(std::uint64_t linux_prot) noexcept {
    mem::Prot out = mem::Prot::None;
    if ((linux_prot & 0x1U) != 0) out = out | mem::Prot::Read;
    if ((linux_prot & 0x2U) != 0) out = out | mem::Prot::Write;
    if ((linux_prot & 0x4U) != 0) out = out | mem::Prot::Exec;
    // Enforce W^X invariant: downgrade RWX requests to RW so FastmemArena never maps RWX.
    if (mem::HasProt(out, mem::Prot::Write) && mem::HasProt(out, mem::Prot::Exec)) {
        out = mem::Prot::RW;
    }
    return out;
}

} // namespace

std::uint64_t LinuxSyscallDispatcher::HandleWrite(const thunk::GuestCpuState& state) {
    const std::uint64_t fd = state.x[0];
    const GuestAddr buf_va = state.x[1];
    const std::uint64_t count = state.x[2];
    if (fd != 1 && fd != 2) return kErrBadFd;
    if (count == 0) return 0;
    const std::uint64_t clamped = std::min<std::uint64_t>(count, 4096ULL);
    if (!arena_.Contains(buf_va, clamped)) return kErrFault;
    std::string text(reinterpret_cast<const char*>(arena_.HostPtr(buf_va)),
                     static_cast<std::size_t>(clamped));
    while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) text.pop_back();
    if (!text.empty()) {
        log::Info(fd == 2 ? "GuestStderr" : "GuestStdout", text);
    }
    return count;
}

std::uint64_t LinuxSyscallDispatcher::HandleWritev(const thunk::GuestCpuState& state) {
    const std::uint64_t fd = state.x[0];
    const GuestAddr iov_va = state.x[1];
    const auto iovcnt = static_cast<std::int64_t>(state.x[2]);
    if (fd != 1 && fd != 2) return kErrBadFd;
    if (iovcnt < 0 || iovcnt > 64) return kErrInval;
    if (iovcnt == 0) return 0;
    if (!arena_.Contains(iov_va, static_cast<std::uint64_t>(iovcnt) * 16ULL)) return kErrFault;
    std::uint64_t total = 0;
    std::string combined;
    for (std::int64_t i = 0; i < iovcnt; ++i) {
        GuestAddr base = 0;
        std::uint64_t len = 0;
        std::memcpy(&base, arena_.HostPtr(iov_va + static_cast<std::uint64_t>(i) * 16ULL), 8);
        std::memcpy(&len, arena_.HostPtr(iov_va + static_cast<std::uint64_t>(i) * 16ULL + 8), 8);
        total += len;
        const std::uint64_t take = std::min<std::uint64_t>(len, 1024ULL);
        if (take > 0 && arena_.Contains(base, take) && combined.size() < 4096) {
            combined.append(reinterpret_cast<const char*>(arena_.HostPtr(base)), static_cast<std::size_t>(take));
        }
    }
    while (!combined.empty() && (combined.back() == '\n' || combined.back() == '\r')) combined.pop_back();
    if (!combined.empty()) log::Info(fd == 2 ? "GuestStderr" : "GuestStdout", combined);
    return total;
}

std::uint64_t LinuxSyscallDispatcher::HandleClockGettime(const thunk::GuestCpuState& state) {
    const std::uint64_t clk_id = state.x[0];
    const GuestAddr tp_va = state.x[1];
    if (!arena_.Contains(tp_va, 16)) return kErrFault;
    using namespace std::chrono;
    const nanoseconds ns = (clk_id == 0)
        ? duration_cast<nanoseconds>(system_clock::now().time_since_epoch())
        : duration_cast<nanoseconds>(steady_clock::now().time_since_epoch());
    const std::int64_t tv[2] = {ns.count() / 1'000'000'000LL, ns.count() % 1'000'000'000LL};
    std::memcpy(arena_.HostPtr(tp_va), tv, 16);
    return 0;
}

std::uint64_t LinuxSyscallDispatcher::HandleGetTimeOfDay(const thunk::GuestCpuState& state) {
    if (state.x[0] == 0) return 0;
    if (!arena_.Contains(state.x[0], 16)) return kErrFault;
    using namespace std::chrono;
    const microseconds us = duration_cast<microseconds>(system_clock::now().time_since_epoch());
    const std::int64_t tv[2] = {us.count() / 1'000'000LL, us.count() % 1'000'000LL};
    std::memcpy(arena_.HostPtr(state.x[0]), tv, 16);
    return 0;
}

std::uint64_t LinuxSyscallDispatcher::HandleBrk(std::uint64_t requested_end) {
    std::lock_guard<std::mutex> lock(mu_);
    if (brk_base_ == 0) {
        auto reg = arena_.AllocateRegion(kBrkArenaBytes, kPageSize64K, mem::Prot::RW);
        if (!reg) return 0;
        brk_base_ = reg.value();
        brk_curr_ = brk_base_;
        brk_limit_ = brk_base_ + kBrkArenaBytes;
    }
    if (requested_end >= brk_base_ && requested_end <= brk_limit_) brk_curr_ = requested_end;
    return brk_curr_;
}

std::uint64_t LinuxSyscallDispatcher::HandleMmap(std::uint64_t addr,
                                                 std::uint64_t len,
                                                 std::uint64_t prot,
                                                 std::uint64_t flags) {
    (void)addr;
    if (len == 0) return kErrInval;
    constexpr std::uint64_t kMapAnonymous = 0x20ULL;
    if ((flags & kMapAnonymous) == 0) return kErrNoEntry;
    const auto alloc = arena_.AllocateRegion(len, kPageSize16K, DecodeLinuxProt(prot));
    if (!alloc) return kErrNoMem;
    if ((prot & 0x4ULL) != 0) {
        arena_.MarkEverExec(alloc.value(), AlignUp(len, kPageSize16K));
        if (invalidate_code_cb_) invalidate_code_cb_(alloc.value(), static_cast<std::size_t>(AlignUp(len, kPageSize16K)));
    }
    return alloc.value();
}

std::uint64_t LinuxSyscallDispatcher::HandleMprotect(std::uint64_t addr,
                                                     std::uint64_t len,
                                                     std::uint64_t prot) {
    if (len == 0) return 0;
    if (!arena_.Protect(addr, len, DecodeLinuxProt(prot))) return kErrInval;
    if ((prot & 0x4ULL) != 0) {
        arena_.MarkEverExec(addr, len);
        if (invalidate_code_cb_) invalidate_code_cb_(addr, static_cast<std::size_t>(len));
    }
    return 0ULL;
}

std::uint64_t LinuxSyscallDispatcher::HandleGetRandom(std::uint64_t buf_va, std::uint64_t len) {
    if (len == 0) return 0;
    const std::uint64_t clamped = std::min<std::uint64_t>(len, 4096ULL);
    if (!arena_.IsWritable(buf_va, clamped)) return kErrFault;
    std::uint8_t* dst = arena_.HostPtr(buf_va);
    std::lock_guard<std::mutex> lock(mu_);
    for (std::uint64_t i = 0; i < clamped; ++i) {
        prng_state_ += 0x9E3779B97F4A7C15ULL;
        std::uint64_t z = prng_state_;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        dst[i] = static_cast<std::uint8_t>((z ^ (z >> 31)) & 0xFFU);
    }
    return clamped;
}

} // namespace nemc::jit
