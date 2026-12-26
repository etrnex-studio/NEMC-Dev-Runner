// SPDX-License-Identifier: Apache-2.0
// L0 cross-platform process memory telemetry helper (WorkingSet, PeakWorkingSet, PrivateBytes).
#pragma once

namespace nemc {

struct ProcessMemorySnapshot {
    double working_set_mib = 0.0;
    double peak_working_set_mib = 0.0;
    double private_bytes_mib = 0.0;
};

[[nodiscard]] ProcessMemorySnapshot QueryProcessMemoryUsage() noexcept;

} // namespace nemc
