// SPDX-License-Identifier: Apache-2.0
// Implements 3-tier Win32 Hybrid CPU scheduling (HighQoS + GetSystemCpuSetInformation P/E pools)
// and RAII timeBeginPeriod(1) with strict #ifdef _WIN32 isolation.
#include "nemc/common/host_thread_qos.hpp"

#include <algorithm>
#include <cctype>
#include <map>
#include <string>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <mmsystem.h>
#endif

namespace nemc {

namespace {

bool ContainsIgnoreCase(std::string_view hay, std::string_view needle) noexcept {
    if (needle.empty() || hay.size() < needle.size()) return false;
    for (std::size_t i = 0; i + needle.size() <= hay.size(); ++i) {
        bool match = true;
        for (std::size_t j = 0; j < needle.size(); ++j) {
            const auto a = static_cast<unsigned char>(hay[i + j]);
            const auto b = static_cast<unsigned char>(needle[j]);
            if (std::tolower(a) != std::tolower(b)) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

#ifdef _WIN32
struct Win32TopologyCache {
    HostCpuTopologyInfo info{};
    std::vector<ULONG> p_core_cpu_sets;
    std::vector<ULONG> e_core_cpu_sets;
    std::vector<ULONG> bg_reserved_cpu_sets;
};

const Win32TopologyCache& GetWin32Topology() noexcept {
    static const Win32TopologyCache cache = []() {
        Win32TopologyCache out{};
        DWORD_PTR proc_mask = 0;
        DWORD_PTR sys_mask = 0;
        if (::GetProcessAffinityMask(::GetCurrentProcess(), &proc_mask, &sys_mask) &&
            sys_mask != 0 && proc_mask != sys_mask) {
            out.info.user_affinity_overridden = true;
        }

        auto apply_fallback_counts = [&]() {
            if (out.info.logical_cores == 0U) {
                const DWORD active = ::GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
                out.info.logical_cores = (active > 0U) ? static_cast<std::size_t>(active) : 1U;
            }
            if (out.info.physical_cores == 0U) {
                out.info.physical_cores = std::max<std::size_t>(1U, out.info.logical_cores);
            }
        };

        ULONG needed = 0;
        (void)::GetSystemCpuSetInformation(nullptr, 0, &needed, ::GetCurrentProcess(), 0);
        if (needed == 0) {
            apply_fallback_counts();
            return out;
        }

        std::vector<std::uint8_t> buf(needed);
        if (!::GetSystemCpuSetInformation(
                reinterpret_cast<PSYSTEM_CPU_SET_INFORMATION>(buf.data()),
                needed, &needed, ::GetCurrentProcess(), 0)) {
            apply_fallback_counts();
            return out;
        }

        struct CoreBucket {
            BYTE efficiency = 0;
            std::vector<ULONG> ids;
        };
        std::map<std::uint32_t, CoreBucket> cores;
        BYTE max_eff = 0;
        BYTE min_eff = 255;

        std::size_t offset = 0;
        while (offset + sizeof(DWORD) <= needed) {
            const auto* rec = reinterpret_cast<const SYSTEM_CPU_SET_INFORMATION*>(buf.data() + offset);
            if (rec->Size == 0 || offset + rec->Size > needed) break;
            if (rec->Type == CpuSetInformation) {
                const auto& cs = rec->CpuSet;
                const std::uint32_t key = (static_cast<std::uint32_t>(cs.Group) << 16) |
                                          static_cast<std::uint32_t>(cs.CoreIndex);
                auto& bucket = cores[key];
                bucket.efficiency = cs.EfficiencyClass;
                bucket.ids.push_back(cs.Id);
                max_eff = std::max(max_eff, cs.EfficiencyClass);
                min_eff = std::min(min_eff, cs.EfficiencyClass);
                ++out.info.logical_cores;
            }
            offset += rec->Size;
        }

        out.info.physical_cores = cores.size();
        apply_fallback_counts();
        out.info.is_hybrid = (!cores.empty() && max_eff > min_eff);

        std::vector<const CoreBucket*> p_cores;
        std::vector<const CoreBucket*> e_cores;
        for (const auto& [key, bucket] : cores) {
            (void)key;
            if (!out.info.is_hybrid || bucket.efficiency == max_eff) {
                p_cores.push_back(&bucket);
                out.info.p_core_logical_count += bucket.ids.size();
            } else {
                e_cores.push_back(&bucket);
                out.info.e_core_logical_count += bucket.ids.size();
            }
        }

        // Reserve at least 2 physical cores for the OS/background whenever total physical cores > 4.
        std::size_t p_select_count = p_cores.size();
        if (out.info.physical_cores > 4U) {
            const std::size_t max_allowed = out.info.physical_cores - 2U;
            if (p_select_count > max_allowed) {
                p_select_count = std::max<std::size_t>(2U, max_allowed);
            }
        }
        out.info.os_reserved_physical_cores =
            (out.info.physical_cores > p_select_count) ? (out.info.physical_cores - p_select_count) : 0U;

        for (std::size_t i = 0; i < p_select_count; ++i) {
            for (const ULONG id : p_cores[i]->ids) {
                out.p_core_cpu_sets.push_back(id);
            }
        }
        out.info.p_core_selected_logical_count = out.p_core_cpu_sets.size();

        for (std::size_t i = p_select_count; i < p_cores.size(); ++i) {
            for (const ULONG id : p_cores[i]->ids) {
                out.bg_reserved_cpu_sets.push_back(id);
            }
        }

        for (const auto* bucket : e_cores) {
            for (const ULONG id : bucket->ids) {
                out.e_core_cpu_sets.push_back(id);
            }
        }
        return out;
    }();
    return cache;
}

bool ApplyWin32ThreadQos(HANDLE thread_handle, ThreadQosTier tier) noexcept {
    if (!thread_handle) return false;
    const auto& topo = GetWin32Topology();
    bool ok = true;

    THREAD_POWER_THROTTLING_STATE throttle{};
    throttle.Version = THREAD_POWER_THROTTLING_CURRENT_VERSION;
    if (tier == ThreadQosTier::CriticalLatency) {
        throttle.ControlMask = THREAD_POWER_THROTTLING_EXECUTION_SPEED;
        throttle.StateMask = 0; // HighQoS: disable EcoQoS throttling on Render/Server/Main thread
        (void)::SetThreadInformation(thread_handle, ThreadPowerThrottling, &throttle, sizeof(throttle));
        ok = (::SetThreadPriority(thread_handle, THREAD_PRIORITY_ABOVE_NORMAL) != 0) && ok;
        if (!topo.info.user_affinity_overridden) {
            if (topo.info.is_hybrid && !topo.p_core_cpu_sets.empty()) {
                (void)::SetThreadSelectedCpuSets(
                    thread_handle, topo.p_core_cpu_sets.data(),
                    static_cast<ULONG>(topo.p_core_cpu_sets.size()));
            } else {
                // On homogeneous CPUs, avoid boxing CriticalLatency into a subset while NormalWorkers roam free.
                (void)::SetThreadSelectedCpuSets(thread_handle, nullptr, 0);
            }
        }
    } else if (tier == ThreadQosTier::BackgroundUtility) {
        throttle.ControlMask = THREAD_POWER_THROTTLING_EXECUTION_SPEED;
        throttle.StateMask = THREAD_POWER_THROTTLING_EXECUTION_SPEED;
        (void)::SetThreadInformation(thread_handle, ThreadPowerThrottling, &throttle, sizeof(throttle));
        ok = (::SetThreadPriority(thread_handle, THREAD_PRIORITY_BELOW_NORMAL) != 0) && ok;
        if (!topo.info.user_affinity_overridden) {
            if (topo.info.is_hybrid && !topo.e_core_cpu_sets.empty()) {
                (void)::SetThreadSelectedCpuSets(
                    thread_handle, topo.e_core_cpu_sets.data(),
                    static_cast<ULONG>(topo.e_core_cpu_sets.size()));
            } else if (!topo.info.is_hybrid && !topo.bg_reserved_cpu_sets.empty()) {
                (void)::SetThreadSelectedCpuSets(
                    thread_handle, topo.bg_reserved_cpu_sets.data(),
                    static_cast<ULONG>(topo.bg_reserved_cpu_sets.size()));
            }
        }
    } else {
        throttle.ControlMask = 0;
        throttle.StateMask = 0;
        (void)::SetThreadInformation(thread_handle, ThreadPowerThrottling, &throttle, sizeof(throttle));
        ok = (::SetThreadPriority(thread_handle, THREAD_PRIORITY_NORMAL) != 0) && ok;
        if (!topo.info.user_affinity_overridden) {
            (void)::SetThreadSelectedCpuSets(thread_handle, nullptr, 0);
        }
    }
    return ok;
}
#endif

bool EqualsIgnoreCase(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

bool ContainsDelimitedIgnoreCase(std::string_view hay, std::string_view needle) noexcept {
    if (needle.empty() || hay.size() < needle.size()) return false;
    for (std::size_t i = 0; i + needle.size() <= hay.size(); ++i) {
        if (i > 0U && std::isalpha(static_cast<unsigned char>(hay[i - 1U])) != 0) continue;
        bool match = true;
        for (std::size_t j = 0; j < needle.size(); ++j) {
            if (std::tolower(static_cast<unsigned char>(hay[i + j])) !=
                static_cast<unsigned char>(needle[j])) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

} // namespace

HostCpuTopologyInfo QueryHostCpuTopology() noexcept {
#ifdef _WIN32
    return GetWin32Topology().info;
#else
    return {};
#endif
}

bool IsServerThreadName(std::string_view thread_name) noexcept {
    if (EqualsIgnoreCase(thread_name, "server")) return true;
    return ContainsIgnoreCase(thread_name, "serverinst") ||
           ContainsDelimitedIgnoreCase(thread_name, "server thread") ||
           ContainsDelimitedIgnoreCase(thread_name, "serverthread") ||
           ContainsDelimitedIgnoreCase(thread_name, "server_thread") ||
           ContainsDelimitedIgnoreCase(thread_name, "mc_server") ||
           ContainsDelimitedIgnoreCase(thread_name, "mcserver");
}

ThreadQosTier ClassifyGuestThreadTier(std::string_view thread_name) noexcept {
    if (IsServerThreadName(thread_name) ||
        ContainsIgnoreCase(thread_name, "render") ||
        ContainsIgnoreCase(thread_name, "glthread") ||
        ContainsIgnoreCase(thread_name, "gamethread") ||
        ContainsIgnoreCase(thread_name, "android_main") ||
        ContainsIgnoreCase(thread_name, "mcthread")) {
        return ThreadQosTier::CriticalLatency;
    }
    if (ContainsIgnoreCase(thread_name, "fmod") ||
        ContainsIgnoreCase(thread_name, "audio") ||
        ContainsIgnoreCase(thread_name, "mixer") ||
        ContainsIgnoreCase(thread_name, "watchdog") ||
        ContainsIgnoreCase(thread_name, "jitcompile") ||
        ContainsIgnoreCase(thread_name, "persist") ||
        ContainsIgnoreCase(thread_name, "tracy")) {
        return ThreadQosTier::BackgroundUtility;
    }
    return ThreadQosTier::NormalWorker;
}

bool ApplyCurrentThreadQos(ThreadQosTier tier) noexcept {
#ifdef _WIN32
    return ApplyWin32ThreadQos(::GetCurrentThread(), tier);
#else
    (void)tier;
    return true;
#endif
}

bool ApplyNativeThreadQos(void* native_thread_handle, ThreadQosTier tier) noexcept {
#ifdef _WIN32
    return ApplyWin32ThreadQos(static_cast<HANDLE>(native_thread_handle), tier);
#else
    (void)native_thread_handle;
    (void)tier;
    return true;
#endif
}

ScopedHighResTimer::ScopedHighResTimer() noexcept {
#ifdef _WIN32
    active_ = (::timeBeginPeriod(1) == TIMERR_NOERROR);
#endif
}

ScopedHighResTimer::~ScopedHighResTimer() noexcept {
#ifdef _WIN32
    if (active_) {
        (void)::timeEndPeriod(1);
        active_ = false;
    }
#endif
}

ScopedHighResTimer::ScopedHighResTimer(ScopedHighResTimer&& other) noexcept
    : active_(std::exchange(other.active_, false)) {}

ScopedHighResTimer& ScopedHighResTimer::operator=(ScopedHighResTimer&& other) noexcept {
    if (this != &other) {
#ifdef _WIN32
        if (active_) (void)::timeEndPeriod(1);
#endif
        active_ = std::exchange(other.active_, false);
    }
    return *this;
}

} // namespace nemc
