// SPDX-License-Identifier: Apache-2.0
// Implements OS process memory queries (Win32 K32GetProcessMemoryInfo / Linux /proc/self/status).
#include "nemc/common/process_memory.hpp"

#ifdef _WIN32
#include <windows.h>
#include <psapi.h>
#elif defined(__linux__)
#include <fstream>
#include <string>
#endif

namespace nemc {

ProcessMemorySnapshot QueryProcessMemoryUsage() noexcept {
    ProcessMemorySnapshot snap{};
    constexpr double kBytesPerMiB = 1024.0 * 1024.0;
#ifdef _WIN32
    PROCESS_MEMORY_COUNTERS_EX pmc{};
    pmc.cb = sizeof(pmc);
    if (::K32GetProcessMemoryInfo(
            ::GetCurrentProcess(),
            reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc),
            sizeof(pmc))) {
        snap.working_set_mib = static_cast<double>(pmc.WorkingSetSize) / kBytesPerMiB;
        snap.peak_working_set_mib = static_cast<double>(pmc.PeakWorkingSetSize) / kBytesPerMiB;
        snap.private_bytes_mib = static_cast<double>(pmc.PrivateUsage) / kBytesPerMiB;
    }
#elif defined(__linux__)
    std::ifstream ifs("/proc/self/status");
    std::string key;
    unsigned long long kb = 0;
    std::string unit;
    while (ifs >> key) {
        if (key == "VmRSS:" && (ifs >> kb >> unit)) {
            snap.working_set_mib = static_cast<double>(kb) / 1024.0;
        } else if (key == "VmHWM:" && (ifs >> kb >> unit)) {
            snap.peak_working_set_mib = static_cast<double>(kb) / 1024.0;
        } else if (key == "RssAnon:" && (ifs >> kb >> unit)) {
            snap.private_bytes_mib = static_cast<double>(kb) / 1024.0;
        } else {
            ifs.ignore(4096, '\n');
        }
    }
#endif
    return snap;
}

} // namespace nemc
