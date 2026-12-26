// SPDX-License-Identifier: Apache-2.0
// Implements ELF64 RELA, COPY, IRELATIVE, and RELR relocation appliers with sym_index caching.
#include "elf/linker_reloc.hpp"
#include "nemc/common/log.hpp"

#include <cstring>

namespace nemc::elf::detail {

Result<void> ApplyRelaVector(mem::FastmemArena& arena,
                             thunk::ThunkTable& thunks,
                             const Elf64Image& img,
                             GuestAddr load_bias,
                             LoadedModule& mod,
                             const std::vector<RelaEntry>& relas,
                             const SymbolResolveFn& resolve_fn,
                             std::vector<CachedRelocSym>& sym_cache) {
    const GuestAddr mod_lo = mod.base_addr;
    const GuestAddr mod_hi = (mod.mapped_size >= 8ULL) ? (mod_lo + mod.mapped_size - 8ULL) : 0ULL;
    std::uint8_t* const mod_host = (mod_hi >= mod_lo) ? arena.HostPtr(mod_lo) : nullptr;

    auto resolve_cached = [&](std::uint32_t sym_idx, const DynSymbol& sym,
                              bool& is_thunked, bool& is_weak_zero) -> Result<GuestAddr> {
        auto& entry = sym_cache[sym_idx];
        if (entry.state != 0U) {
            is_thunked = (entry.state == 2U);
            is_weak_zero = (entry.state == 3U);
            return Result<GuestAddr>::Ok(entry.addr);
        }
        auto res = resolve_fn(sym, is_thunked, is_weak_zero);
        if (!res) return res;
        entry.addr = res.value();
        entry.state = is_thunked ? 2U : (is_weak_zero ? 3U : 1U);
        return res;
    };

    for (const auto& r : relas) {
        const GuestAddr target_va = load_bias + r.offset;
        std::uint8_t* slot = nullptr;
        if (mod_host && target_va >= mod_lo && target_va <= mod_hi) {
            slot = mod_host + (target_va - mod_lo);
        } else {
            slot = arena.HostPtr(target_va);
            if (!slot || !arena.IsWritable(target_va, 8)) {
                return Result<void>::Err("Relocation target out of bounds");
            }
        }
        if (r.type == kRAArch64None) continue;
        if (r.type == kRAArch64Copy) {
            if (r.sym_index >= img.dynsyms.size()) {
                return Result<void>::Err("COPY symbol index out of range");
            }
            const auto& sym = img.dynsyms[r.sym_index];
            bool is_thunked = false;
            bool is_weak_zero = false;
            auto res = resolve_cached(r.sym_index, sym, is_thunked, is_weak_zero);
            if (!res) return Result<void>::Err(res.error());
            if (is_thunked) ++mod.thunked_symbols;
            if (sym.size > 0 && res.value() != 0 && arena.Contains(res.value(), sym.size) &&
                arena.IsWritable(target_va, sym.size)) {
                std::memcpy(slot, arena.HostPtr(res.value()), static_cast<std::size_t>(sym.size));
            }
            ++mod.relocations_applied;
            continue;
        }

        std::uint64_t value = 0;
        if (r.type == kRAArch64Relative) {
            value = static_cast<std::uint64_t>(static_cast<std::int64_t>(load_bias) + r.addend);
        } else if (r.type == kRAArch64IRelative) {
            const GuestAddr resolver = static_cast<GuestAddr>(
                static_cast<std::int64_t>(load_bias) + r.addend);
            if (auto* inv = thunks.callback_invoker()) {
                if (auto resolved = inv->InvokeGuestCallback(resolver); resolved) {
                    value = resolved.value();
                } else {
                    log::Warn("Linker", "IRELATIVE resolver failed in " + mod.name + ": " + resolved.error());
                    value = resolver;
                }
            } else {
                log::Warn("Linker", "R_AARCH64_IRELATIVE deferred (no JIT invoker yet) in " + mod.name);
                value = resolver;
            }
        } else if (r.type == kRAArch64Abs64 || r.type == kRAArch64GlobDat || r.type == kRAArch64JumpSlot) {
            if (r.sym_index >= img.dynsyms.size()) {
                return Result<void>::Err("Relocation symbol index out of range");
            }
            const auto& sym = img.dynsyms[r.sym_index];
            GuestAddr sym_addr = 0;
            if (!sym.IsUndefined()) {
                sym_addr = load_bias + sym.value;
            } else {
                bool is_thunked = false;
                bool is_weak_zero = false;
                auto res = resolve_cached(r.sym_index, sym, is_thunked, is_weak_zero);
                if (!res) return Result<void>::Err(res.error());
                sym_addr = res.value();
                if (is_thunked) ++mod.thunked_symbols;
                if (is_weak_zero) ++mod.unresolved_weak_symbols;
            }
            value = static_cast<std::uint64_t>(static_cast<std::int64_t>(sym_addr) + r.addend);
        } else {
            continue;
        }
        std::memcpy(slot, &value, sizeof(value));
        ++mod.relocations_applied;
    }
    return Result<void>::Ok();
}

void ApplyRelrTable(mem::FastmemArena& arena,
                    const Elf64Image& img,
                    GuestAddr load_bias,
                    LoadedModule& mod) {
    if (img.relr_vaddr == 0 || img.relr_size < 8) return;
    const GuestAddr table_va = load_bias + img.relr_vaddr;
    if (!arena.Contains(table_va, img.relr_size)) return;
    const std::uint8_t* relr_ptr = arena.HostPtr(table_va);
    const std::size_t entries = static_cast<std::size_t>(img.relr_size / 8ULL);
    const GuestAddr mod_lo = mod.base_addr;
    const GuestAddr mod_hi = (mod.mapped_size >= 8ULL) ? (mod_lo + mod.mapped_size - 8ULL) : 0ULL;
    std::uint8_t* const mod_host = (mod_hi >= mod_lo) ? arena.HostPtr(mod_lo) : nullptr;

    auto add_relr = [&](GuestAddr addr) {
        std::uint8_t* p = nullptr;
        if (mod_host && addr >= mod_lo && addr <= mod_hi) {
            p = mod_host + (addr - mod_lo);
        } else if (arena.IsWritable(addr, 8)) {
            p = arena.HostPtr(addr);
        }
        if (p) {
            std::uint64_t cur = 0;
            std::memcpy(&cur, p, 8);
            cur += load_bias;
            std::memcpy(p, &cur, 8);
            ++mod.relocations_applied;
        }
    };

    GuestAddr where = 0;
    for (std::size_t i = 0; i < entries; ++i) {
        std::uint64_t entry = 0;
        std::memcpy(&entry, relr_ptr + i * 8ULL, 8);
        if ((entry & 1ULL) == 0) {
            where = load_bias + entry;
            add_relr(where);
            where += 8;
        } else {
            const std::uint64_t bitmap = entry >> 1;
            for (std::uint64_t bit = 0; bit < 63; ++bit) {
                if (bitmap & (1ULL << bit)) add_relr(where + bit * 8ULL);
            }
            where += 63ULL * 8ULL;
        }
    }
}

} // namespace nemc::elf::detail
