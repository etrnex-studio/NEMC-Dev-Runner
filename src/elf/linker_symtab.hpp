// SPDX-License-Identifier: Apache-2.0
// Private sorted symbol-range index for O(log N) Guest VA symbolization inside L2:elf.
#pragma once

#include "nemc/common/symbolizer.hpp"
#include "nemc/elf/elf64.hpp"
#include "nemc/elf/linker.hpp"

#include <algorithm>
#include <cstdint>
#include <vector>

namespace nemc::elf::detail {

inline std::vector<ModuleSymbolEntry> BuildSortedSymbolIndex(const Elf64Image& img, GuestAddr load_bias) {
    std::vector<ModuleSymbolEntry> entries;
    entries.reserve(img.dynsyms.size());
    for (const auto& sym : img.dynsyms) {
        if (sym.IsUndefined() || sym.name.empty() || sym.value == 0) continue;
        entries.push_back(ModuleSymbolEntry{load_bias + sym.value, sym.size, sym.name});
    }
    std::sort(entries.begin(), entries.end(), [](const ModuleSymbolEntry& a, const ModuleSymbolEntry& b) {
        if (a.addr != b.addr) return a.addr < b.addr;
        return a.size > b.size;
    });
    return entries;
}

inline void LookupSymbolInModule(const std::vector<ModuleSymbolEntry>& syms,
                                 GuestAddr va,
                                 ResolvedSymbol& out) {
    if (syms.empty()) return;
    auto it = std::upper_bound(
        syms.begin(), syms.end(), va,
        [](GuestAddr target, const ModuleSymbolEntry& entry) { return target < entry.addr; });
    if (it == syms.begin()) return;
    --it;
    const std::uint64_t off = va - it->addr;
    // Match exact sized range when st_size > 0, or bounded proximity for unsized export labels.
    constexpr std::uint64_t kUnsizedSymbolMaxOffset = 0x4000ULL;
    const bool in_range = (it->size > 0) ? (off < it->size) : (off < kUnsizedSymbolMaxOffset);
    if (in_range) {
        out.symbol_name = it->name;
        out.symbol_offset = off;
    }
}

} // namespace nemc::elf::detail
