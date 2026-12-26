// SPDX-License-Identifier: Apache-2.0
// L0 DAG-safe Guest VA symbolizer contract implemented by L2:elf and consumed by L3:jit/L4.
// Enables instant module+RVA+symbol diagnostics on unhandled Guest faults without violating DAG.
#pragma once

#include "nemc/common/types.hpp"

#include <cstdint>
#include <sstream>
#include <string>

namespace nemc {

struct ResolvedSymbol {
    bool found = false;
    std::string module_name;
    std::uint64_t rva = 0;
    std::string symbol_name;
    std::uint64_t symbol_offset = 0;
};

class IAddressSymbolizer {
public:
    virtual ~IAddressSymbolizer() = default;

    [[nodiscard]] virtual ResolvedSymbol ResolveAddressSymbol(GuestAddr va) const = 0;
};

[[nodiscard]] inline std::string FormatResolvedSymbol(GuestAddr va, const ResolvedSymbol& sym) {
    std::ostringstream oss;
    oss << "0x" << std::hex << va;
    if (sym.found) {
        oss << " (" << sym.module_name << "+0x" << sym.rva;
        if (!sym.symbol_name.empty()) {
            oss << " [" << sym.symbol_name;
            if (sym.symbol_offset > 0) {
                oss << "+0x" << sym.symbol_offset;
            }
            oss << "]";
        }
        oss << ")";
    }
    return oss.str();
}

} // namespace nemc
