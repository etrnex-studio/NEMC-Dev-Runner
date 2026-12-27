// SPDX-License-Identifier: Apache-2.0
// L0 DAG-safe interface allowing L2 Bionic pthread thunks to spawn real Guest ARM64 threads.
// Implemented by L3:jit (DynarmicBackend) and wired into L2:thunk via L4:runtime.
#pragma once

#include "nemc/common/types.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace nemc {

struct GuestThreadSpawnRequest {
    GuestAddr start_routine = 0;
    std::uint64_t arg = 0;
    std::uint64_t stack_size = 2ULL * 1024 * 1024;
    bool detached = false;
};

struct GuestThreadInfo {
    std::uint64_t thread_handle = 0; // Matches Guest tpidr_el0 so pthread_self() equals pthread_t.
    std::uint64_t guest_tid = 0;
    GuestAddr tpidr_el0 = 0;
};

struct GuestThreadStats {
    std::uint64_t threads_spawned = 0;
    std::uint64_t threads_joined = 0;
    std::uint64_t threads_detached = 0;
    std::uint64_t threads_detached_on_shutdown = 0;
    std::uint64_t threads_completed = 0;
    std::uint64_t active_threads = 0;
    std::uint64_t total_worker_ticks = 0;
    std::uint64_t total_worker_thunks = 0;
    std::uint64_t total_worker_svcs = 0;
    std::uint64_t jit_pool_hits = 0;
    std::uint64_t jit_pool_misses = 0;
};

class IGuestThreadSpawner {
public:
    virtual ~IGuestThreadSpawner() = default;

    [[nodiscard]] virtual Result<GuestThreadInfo> SpawnThread(const GuestThreadSpawnRequest& req) = 0;
    [[nodiscard]] virtual Result<std::uint64_t> JoinThread(std::uint64_t thread_handle) = 0;
    [[nodiscard]] virtual Result<void> DetachThread(std::uint64_t thread_handle) = 0;
    virtual void ExitCurrentThread(std::uint64_t retval) noexcept = 0;

    virtual bool SetThreadName(std::uint64_t thread_handle, std::string_view name) = 0;
    [[nodiscard]] virtual std::string GetThreadName(std::uint64_t thread_handle) const = 0;
    [[nodiscard]] virtual std::uint64_t GetGuestTid(std::uint64_t thread_handle = 0) const noexcept = 0;

    virtual void RequestStopAllThreads() noexcept = 0;
    virtual void JoinAllThreads() noexcept = 0;
    virtual void InvalidateGuestCodeRange(GuestAddr /*addr*/, std::size_t /*len*/) noexcept {}
    [[nodiscard]] virtual bool IsStopRequested() const noexcept = 0;
    [[nodiscard]] virtual std::string LastWorkerError() const = 0;
    [[nodiscard]] virtual GuestThreadStats ThreadStats() const noexcept = 0;
};

} // namespace nemc
