// SPDX-License-Identifier: Apache-2.0
// L0 DAG-safe interface allowing L2 thunks to invoke Guest ARM64 callbacks re-entrantly.
// Implemented by L3:jit (DynarmicBackend) and injected via L4:runtime.
#pragma once

#include "nemc/common/types.hpp"

#include <array>
#include <cstdint>

namespace nemc {

class IGuestCallbackInvoker {
public:
    virtual ~IGuestCallbackInvoker() = default;

    // Re-entrantly invokes a Guest ARM64 function on the current thread's Guest stack and TLS,
    // preserving and restoring caller Guest CPU registers cleanly across the nested call.
    [[nodiscard]] virtual Result<std::uint64_t> InvokeGuestCallback(
        GuestAddr entry_pc,
        std::uint64_t x0 = 0,
        std::uint64_t x1 = 0,
        std::uint64_t x2 = 0,
        std::uint64_t x3 = 0,
        std::uint64_t x4 = 0,
        std::uint64_t x5 = 0) = 0;

    [[nodiscard]] virtual Result<std::uint64_t> InvokeGuestCallbackEx(
        GuestAddr entry_pc,
        const std::array<std::uint64_t, 8>& args) {
        return InvokeGuestCallback(entry_pc, args[0], args[1], args[2], args[3], args[4], args[5]);
    }
};

} // namespace nemc
