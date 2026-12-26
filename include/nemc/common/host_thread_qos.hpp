// SPDX-License-Identifier: Apache-2.0
// Cross-platform 3-tier host thread QoS and high-resolution timer RAII helper.
// Implemented with Win32 Hybrid CPU Sets + HighQoS on Windows; clean no-op on other OSes.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace nemc {

enum class ThreadQosTier : std::uint8_t {
    CriticalLatency = 0,   // Tier-A: RenderThread / ServerThread / Main GameThread (HighQoS + P-cores)
    NormalWorker = 1,      // Tier-B: Bedrock gameplay / chunk workers (NORMAL unrestricted)
    BackgroundUtility = 2, // Tier-C: JIT compiler / Persistence / Watchdog / FMOD (BELOW_NORMAL + E-cores)
};

struct HostCpuTopologyInfo {
    std::size_t logical_cores = 0;
    std::size_t physical_cores = 0;
    std::size_t p_core_logical_count = 0;
    std::size_t e_core_logical_count = 0;
    std::size_t p_core_selected_logical_count = 0;
    std::size_t os_reserved_physical_cores = 0;
    bool is_hybrid = false;
    bool user_affinity_overridden = false;
};

[[nodiscard]] HostCpuTopologyInfo QueryHostCpuTopology() noexcept;
[[nodiscard]] bool IsServerThreadName(std::string_view thread_name) noexcept;
[[nodiscard]] ThreadQosTier ClassifyGuestThreadTier(std::string_view thread_name) noexcept;

// Applies Tier-A / Tier-B / Tier-C QoS + optional P/E CPU set selection to the calling thread.
bool ApplyCurrentThreadQos(ThreadQosTier tier) noexcept;

// Applies Tier-A / Tier-B / Tier-C QoS to an OS thread handle (Win32 HANDLE; no-op elsewhere).
bool ApplyNativeThreadQos(void* native_thread_handle, ThreadQosTier tier) noexcept;

// RAII 1 ms OS timer resolution guard (Win32 timeBeginPeriod(1) / timeEndPeriod(1)).
class ScopedHighResTimer {
public:
    ScopedHighResTimer() noexcept;
    ~ScopedHighResTimer() noexcept;
    ScopedHighResTimer(const ScopedHighResTimer&) = delete;
    ScopedHighResTimer& operator=(const ScopedHighResTimer&) = delete;
    ScopedHighResTimer(ScopedHighResTimer&& other) noexcept;
    ScopedHighResTimer& operator=(ScopedHighResTimer&& other) noexcept;
    [[nodiscard]] bool active() const noexcept { return active_; }

private:
    bool active_ = false;
};

} // namespace nemc
