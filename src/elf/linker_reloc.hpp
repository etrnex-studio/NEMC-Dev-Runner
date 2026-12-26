// SPDX-License-Identifier: Apache-2.0
// Private ELF64 RELA, COPY, IRELATIVE, and RELR relocation applier declarations.
#pragma once

#include "nemc/elf/linker.hpp"

#include <cstdint>
#include <functional>
#include <vector>

namespace nemc::elf::detail {

using SymbolResolveFn = std::function<Result<GuestAddr>(const DynSymbol&, bool&, bool&)>;

struct CachedRelocSym {
    GuestAddr addr = 0;
    std::uint8_t state = 0; // 0=unvisited, 1=resolved, 2=thunked, 3=weak_zero
};

[[nodiscard]] Result<void> ApplyRelaVector(mem::FastmemArena& arena,
                                           thunk::ThunkTable& thunks,
                                           const Elf64Image& img,
                                           GuestAddr load_bias,
                                           LoadedModule& mod,
                                           const std::vector<RelaEntry>& relas,
                                           const SymbolResolveFn& resolve_fn,
                                           std::vector<CachedRelocSym>& sym_cache);

void ApplyRelrTable(mem::FastmemArena& arena,
                    const Elf64Image& img,
                    GuestAddr load_bias,
                    LoadedModule& mod);

} // namespace nemc::elf::detail
