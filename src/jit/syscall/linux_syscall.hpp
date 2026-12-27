// SPDX-License-Identifier: Apache-2.0
// Private L3 Linux AArch64 SVC #0 syscall dispatcher bound to FastmemArena.
// Thread-safe across concurrent Guest worker threads with per-thread TID reporting.
#pragma once

#include "nemc/common/types.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>

namespace nemc::jit {

struct SyscallOutcome {
    bool should_halt = false;
    bool clean_exit = false;
    std::uint64_t exit_code = 0;
    std::string note;
};

class LinuxSyscallDispatcher {
public:
    explicit LinuxSyscallDispatcher(mem::FastmemArena& arena);

    using CodeInvalidationFn = std::function<void(GuestAddr, std::size_t)>;
    void SetCodeInvalidationCallback(CodeInvalidationFn fn) { invalidate_code_cb_ = std::move(fn); }
    void SetStopRequestedFlag(const std::atomic<bool>* stop_flag) noexcept { stop_requested_ = stop_flag; }
    static void WakeAllFutexWaiters() noexcept;

    [[nodiscard]] SyscallOutcome Dispatch(std::uint32_t swinum,
                                          thunk::GuestCpuState& state,
                                          std::uint64_t guest_tid = kVirtualGuestTid);

private:
    std::uint64_t HandleWrite(const thunk::GuestCpuState& state);
    std::uint64_t HandleWritev(const thunk::GuestCpuState& state);
    std::uint64_t HandleClockGettime(const thunk::GuestCpuState& state);
    std::uint64_t HandleGetTimeOfDay(const thunk::GuestCpuState& state);
    std::uint64_t HandleBrk(std::uint64_t requested_end);
    std::uint64_t HandleMmap(std::uint64_t addr,
                             std::uint64_t len,
                             std::uint64_t prot,
                             std::uint64_t flags);
    std::uint64_t HandleMprotect(std::uint64_t addr, std::uint64_t len, std::uint64_t prot);
    std::uint64_t HandleGetRandom(std::uint64_t buf_va, std::uint64_t len);

    mem::FastmemArena& arena_;
    std::mutex mu_;
    GuestAddr brk_base_ = 0;
    GuestAddr brk_curr_ = 0;
    GuestAddr brk_limit_ = 0;
    std::uint64_t prng_state_ = 0x9E3779B97F4A7C15ULL;
    CodeInvalidationFn invalidate_code_cb_;
    const std::atomic<bool>* stop_requested_ = nullptr;
};

} // namespace nemc::jit
