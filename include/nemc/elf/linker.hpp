// SPDX-License-Identifier: Apache-2.0
// Clean-room ELF64 dynamic linker with topological loading, RELA/RELR/COPY, and dl hooks.
#pragma once

#include "nemc/common/symbolizer.hpp"
#include "nemc/common/types.hpp"
#include "nemc/elf/elf64.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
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

struct PreloadedElfClosure {
    std::vector<std::string> topo_order;
    std::unordered_map<std::string, Elf64Image> images;
    std::unordered_map<std::string, MappedBinaryFile> mapped_files;
};

class Linker final : public nemc::IAddressSymbolizer {
public:
    Linker(mem::FastmemArena& arena, thunk::ThunkTable& thunks);
    ~Linker() override;

    Linker(const Linker&) = delete;
    Linker& operator=(const Linker&) = delete;

    // Reads and parses the APK-internal DT_NEEDED ELF64 closure in parallel (safe off the UI thread).
    [[nodiscard]] static Result<PreloadedElfClosure> PreloadWithDependencies(
        const std::filesystem::path& lib_dir,
        const std::string& root_lib_name);

    // Maps, relocates, and W^X-protects a preloaded ELF64 closure.
    [[nodiscard]] Result<LinkReport> LoadPreloaded(PreloadedElfClosure&& preloaded);

    // Loads a root library (e.g. "libminecraftpe.so") and its full APK-internal DT_NEEDED closure.
    [[nodiscard]] Result<LinkReport> LoadWithDependencies(
        const std::filesystem::path& lib_dir,
        const std::string& root_lib_name);

    // Loads an already-parsed ELF64 image directly (used by unit tests & synthetic fixtures).
    [[nodiscard]] Result<LoadedModule> LoadImage(const Elf64Image& image);

    // Controls native x64 host interposition (libminecraftpe.so scoped hash overrides & 8B prologue patches).
    void SetNativeInterposeEnabled(bool enabled) noexcept;
    [[nodiscard]] bool native_interpose_enabled() const noexcept { return native_interpose_enabled_; }

    [[nodiscard]] GuestAddr FindExportedSymbol(std::string_view name) const noexcept;
    [[nodiscard]] ResolvedSymbol ResolveAddressSymbol(GuestAddr va) const override;
    [[nodiscard]] const std::vector<LoadedModule>& modules() const noexcept { return modules_; }

    // Drops link-only hash maps (global_exports_, weak_exports_, module_exports_) into a compact
    // sorted vector so post-link dlsym/dladdr stay exact while freeing ~15+ MiB of hash nodes.
    void TrimPostLinkTables();
    [[nodiscard]] std::size_t LinkHashMapEntryCount() const noexcept {
        std::size_t n = global_exports_.size() + weak_exports_.size();
        for (const auto& [_, m] : module_exports_) n += m.size();
        return n;
    }

private:
    struct InternedSymbolEntry {
        GuestAddr addr = 0;
        std::uint64_t size = 0;
        std::string_view name;
    };

    struct ModuleExportVal {
        GuestAddr addr = 0;
        bool is_weak = false;
    };

    struct CompactExport {
        const char* name_ptr = nullptr;
        std::uint32_t name_len = 0;
        std::uint32_t mod_idx_and_weak = 0; // bits 0..30: module_idx, bit 31: is_weak
        GuestAddr addr = 0;

        [[nodiscard]] std::string_view Name() const noexcept {
            return std::string_view(name_ptr, name_len);
        }
        [[nodiscard]] std::uint32_t ModuleIdx() const noexcept {
            return mod_idx_and_weak & 0x7FFFFFFFU;
        }
        [[nodiscard]] bool IsWeak() const noexcept {
            return (mod_idx_and_weak & 0x80000000U) != 0U;
        }
    };
    static_assert(sizeof(CompactExport) == 24, "CompactExport must remain 24 bytes");

    struct TransparentStringHash {
        using is_transparent = void;
        [[nodiscard]] std::size_t operator()(std::string_view sv) const noexcept {
            return std::hash<std::string_view>{}(sv);
        }
    };

    using ExportTable = std::unordered_map<std::string_view, GuestAddr>;
    using ModuleExportTable = std::unordered_map<std::string_view, ModuleExportVal>;

    static void LookupInternedSymbol(const std::vector<InternedSymbolEntry>& syms,
                                     GuestAddr va,
                                     ResolvedSymbol& out);
    [[nodiscard]] GuestAddr FindModuleExportCompact(std::size_t module_idx,
                                                    std::string_view sym_name) const noexcept;
    void RestoreLinkHashMapsIfTrimmed();
    Result<LoadedModule> MapAndRelocate(const Elf64Image& img,
                                        const std::uint8_t* raw_data,
                                        std::size_t raw_size,
                                        MappedBinaryFile* mapped_file);
    Result<GuestAddr> ResolveSymbol(const DynSymbol& sym,
                                    LoadedModule& mod,
                                    bool& is_thunked,
                                    bool& is_unresolved_weak);

    mem::FastmemArena& arena_;
    thunk::ThunkTable& thunks_;
    bool native_interpose_enabled_ = true;
    std::vector<LoadedModule> modules_;
    // Immutable per-module string slabs backing all string_view keys/entries below; declared first
    // so C++ reverse member destruction tears down all view-holding containers before freeing slabs.
    std::vector<std::unique_ptr<char[]>> symbol_string_pools_;
    std::vector<std::vector<InternedSymbolEntry>> module_symbols_;
    std::vector<CompactExport> compact_exports_;
    ExportTable global_exports_;
    ExportTable weak_exports_;
    std::unordered_map<std::string, ModuleExportTable, TransparentStringHash, std::equal_to<>> module_exports_;
};

} // namespace nemc::elf
