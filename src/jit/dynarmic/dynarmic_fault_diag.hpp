// SPDX-License-Identifier: Apache-2.0
// Private L3 helper formatting symbolized Guest PC/LR, X0..X7/SP, and FP backtrace on faults.
// Consumes L0 IAddressSymbolizer without violating the L3:jit -> L2:elf DAG isolation rule.
#pragma once

#include "nemc/common/symbolizer.hpp"
#include "nemc/common/types.hpp"
#include "nemc/mem/fastmem_arena.hpp"

#include <array>
#include <cstdint>
#include <sstream>
#include <string>

namespace nemc::jit::detail {

[[nodiscard]] inline std::string SymbolizeAddr(const IAddressSymbolizer* symbolizer, GuestAddr va) {
    if (!symbolizer || va == 0) {
        std::ostringstream oss;
        oss << "0x" << std::hex << va;
        return oss.str();
    }
    return FormatResolvedSymbol(va, symbolizer->ResolveAddressSymbol(va));
}

[[nodiscard]] inline std::string FormatFaultRegs(const IAddressSymbolizer* symbolizer,
                                                 GuestAddr pc,
                                                 GuestAddr sp,
                                                 const std::array<std::uint64_t, 31>& x,
                                                 const mem::FastmemArena* arena = nullptr) {
    std::ostringstream oss;
    oss << "PC=" << SymbolizeAddr(symbolizer, pc)
        << " LR=" << SymbolizeAddr(symbolizer, x[30])
        << " SP=0x" << std::hex << sp
        << " [X0=0x" << x[0] << " X1=0x" << x[1]
        << " X2=0x" << x[2] << " X3=0x" << x[3]
        << " X4=0x" << x[4] << " X5=0x" << x[5]
        << " X6=0x" << x[6] << " X7=0x" << x[7] << "]";
    if (arena) {
        GuestAddr fp = x[29];
        bool header = false;
        for (int depth = 0; depth < 6 && fp != 0 && (fp & 7ULL) == 0 && arena->IsCommitted(fp, 16); ++depth) {
            GuestAddr next_fp = 0;
            GuestAddr saved_lr = 0;
            if (!arena->ReadBytes(fp, &next_fp, 8) || !arena->ReadBytes(fp + 8, &saved_lr, 8)) break;
            if (saved_lr == 0) break;
            if (!header) {
                oss << " BT=[";
                header = true;
            } else {
                oss << " <- ";
            }
            oss << SymbolizeAddr(symbolizer, saved_lr);
            if (next_fp <= fp || next_fp - fp > 0x100000ULL) break;
            fp = next_fp;
        }
        if (header) oss << "]";
    }
    return oss.str();
}

} // namespace nemc::jit::detail
