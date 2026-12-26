// SPDX-License-Identifier: Apache-2.0
// Clean-room ELF64 dynamic linker with topological loading, RELA/RELR/COPY, and dl hooks.
#pragma once

#include "nemc/common/symbolizer.hpp"
#include "nemc/common/types.hpp"
#include "nemc/elf/elf64.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <unordered_map>
#include <vector>

namespace nemc::elf {

struct LoadedModule {
    std::string name;
    std::string soname;
    GuestAddr load_bias = 0;
    GuestAddr base_addr = 0;
    std::uint64_t mapped_size = 0;
    GuestAddr phdr_addr = 0;
    std::uint16_t phnum = 0;
    GuestAddr jni_onload_addr = 0;
    GuestAddr init_addr = 0;
    std::vector<GuestAddr> init_array_addrs;
    GuestAddr eh_frame_addr = 0;
    std::uint64_t eh_frame_size = 0;
    std::uint64_t relocations_applied = 0;
    std::uint64_t thunked_symbols = 0;
    std::uint64_t unresolved_weak_symbols = 0;
    std::vector<std::string> unresolved_strong_symbols;
    std::vector<std::string> java_exports;
};

struct LinkReport {
    std::vector<LoadedModule> modules; // In topological load order (dependencies first).
    std::uint64_t total_mapped_bytes = 0;
    std::uint64_t total_relocations = 0;
    std::uint64_t total_thunk_bindings = 0;
    std::uint64_t total_unresolved_strong = 0;
};

using ResolvedSymbol = nemc::ResolvedSymbol;

struct ModuleSymbolEntry {
    GuestAddr addr = 0;
    std::uint64_t size = 0;
    std::string name;
};

class Linker final : public nemc::IAddressSymbolizer {
public:
    Linker(mem::FastmemArena& arena, thunk::ThunkTable& thunks);
    ~Linker() override;

    Linker(const Linker&) = delete;
    Linker& operator=(const Linker&) = delete;

    // Loads a root library (e.g. "libminecraftpe.so") and its full APK-internal DT_NEEDED closure.
    [[nodiscard]] Result<LinkReport> LoadWithDependencies(
        const std::filesystem::path& lib_dir,
        const std::string& root_lib_name);

    // Loads an already-parsed ELF64 image directly (used by unit tests & synthetic fixtures).
    [[nodiscard]] Result<LoadedModule> LoadImage(const Elf64Image& image);

    [[nodiscard]] GuestAddr FindExportedSymbol(const std::string& name) const noexcept;
    [[nodiscard]] ResolvedSymbol ResolveAddressSymbol(GuestAddr va) const override;
    [[nodiscard]] const std::vector<LoadedModule>& modules() const noexcept { return modules_; }

private:
    Result<LoadedModule> MapAndRelocate(const Elf64Image& img);
    Result<GuestAddr> ResolveSymbol(const DynSymbol& sym,
                                    LoadedModule& mod,
                                    bool& is_thunked,
                                    bool& is_unresolved_weak);

    mem::FastmemArena& arena_;
    thunk::ThunkTable& thunks_;
    std::vector<LoadedModule> modules_;
    std::vector<std::vector<ModuleSymbolEntry>> module_symbols_;
    std::unordered_map<std::string, GuestAddr> global_exports_;
    std::unordered_map<std::string, GuestAddr> weak_exports_;
    std::unordered_map<std::string, std::unordered_map<std::string, GuestAddr>> module_exports_;
};

} // namespace nemc::elf
