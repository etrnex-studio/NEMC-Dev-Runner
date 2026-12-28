// SPDX-License-Identifier: Apache-2.0
// Implements topological ELF64 loading, RELA/RELR/COPY relocations, W^X hardening, and dl hooks.
// nemc-size-exempt: cohesive ELF64 linker, interned symbol pool, W^X mapping, and dlopen/dlsym/dladdr hooks
#include "nemc/elf/linker.hpp"
#include "nemc/common/atomic_file.hpp"
#include "elf/linker_preload.hpp"
#include "elf/linker_reloc.hpp"
#include "nemc/common/log.hpp"
#include "nemc/thunk/bionic_shim.hpp"

#include <algorithm>
#include <cstring>
#include <limits>
#include <sstream>

namespace nemc::elf {

namespace {

bool IsSystemThunkLibrary(std::string_view name) noexcept {
    static constexpr std::string_view kSysLibs[] = {
        "libc.so", "libm.so", "libdl.so", "liblog.so", "libz.so",
        "libandroid.so", "libaaudio.so", "libEGL.so", "libGLESv2.so", "libGLESv3.so", "libOpenSLES.so",
    };
    for (auto s : kSysLibs) {
        if (name == s) return true;
    }
    return false;
}

bool IsVerifiedMinecraftHashOverride(std::string_view name) noexcept {
    static constexpr std::string_view kSyms[] = {
        "_ZN7leveldb6crc32c6ExtendEjPKcm",
        "_ZN6crc32c6ExtendEjPKhm",
        "_ZN6crc32c11ExtendArm64EjPKhm",
        "_ZN6crc32c14ExtendPortableEjPKhm",
        "crc32c_extend",
        "crc32c_value",
        "crc32",
        "crc32_z",
        "adler32",
        "adler32_z",
    };
    for (auto s : kSyms) {
        if (name == s) return true;
    }
    return false;
}

GuestAddr FindModuleScopedOverride(const thunk::ThunkTable& thunks,
                                   std::string_view owner_soname,
                                   const std::string& sym_name,
                                   bool enable_native_interpose) noexcept {
    if (owner_soname == "libc++_shared.so") {
        return thunks.FindScopedOverride("libc++_shared.so", sym_name);
    }
    if (enable_native_interpose &&
        owner_soname == "libminecraftpe.so" &&
        IsVerifiedMinecraftHashOverride(sym_name)) {
        const GuestAddr stub = thunks.FindStubAddr(sym_name);
        if (stub == 0) return 0;
        const auto* desc = thunks.LookupByStubAddr(stub);
        return (desc && !desc->is_trap) ? stub : 0;
    }
    return 0;
}

bool IsInExecutableSegment(const Elf64Image& img, std::uint64_t vaddr, std::uint64_t len) noexcept {
    for (const auto& ph : img.phdrs) {
        if (ph.type != kPtLoad || (ph.flags & kPfX) == 0 || ph.memsz < len) continue;
        if (vaddr >= ph.vaddr && vaddr - ph.vaddr <= ph.memsz - len) return true;
    }
    return false;
}

// Checks whether the leading non-writable PT_LOAD segment can be cleanly file-backed via 64 KiB-aligned
// OS copy-on-write mapping (zero relocations, zero BSS, zero RELRO overlap, exact 64 KiB alignment).
bool ComputeFileBackedPrefixView(const Elf64Image& img,
                                 std::size_t raw_size,
                                 std::uint64_t& out_file_off,
                                 std::uint64_t& out_view_size) noexcept {
    constexpr std::uint64_t kMinFileViewBytes = 256ULL * 1024;
    if (img.relr_size > 0ULL) return false;

    const ProgramHeader* first_load = nullptr;
    for (const auto& ph : img.phdrs) {
        if (ph.type != kPtLoad || ph.memsz == 0ULL) continue;
        if (ph.vaddr == img.min_vaddr) {
            first_load = &ph;
            break;
        }
    }
    if (!first_load) return false;
    if ((first_load->flags & kPfW) != 0U) return false;
    if (first_load->filesz != first_load->memsz) return false;
    if ((first_load->offset & (kPageSize64K - 1ULL)) != 0ULL ||
        (first_load->vaddr & (kPageSize64K - 1ULL)) != 0ULL) {
        return false;
    }
    const std::uint64_t view_size = AlignDown(first_load->filesz, kPageSize64K);
    if (view_size < kMinFileViewBytes) return false;
    if (first_load->offset > raw_size || view_size > raw_size - first_load->offset) return false;

    const std::uint64_t view_va_end = first_load->vaddr + view_size;
    if (img.has_relro && img.relro_memsz > 0ULL && img.relro_vaddr < view_va_end) return false;
    for (const auto& ph : img.phdrs) {
        if (&ph == first_load || ph.type != kPtLoad || ph.memsz == 0ULL) continue;
        if (ph.vaddr < view_va_end) return false;
    }
    for (const auto& r : img.rela_dyn) {
        if (r.type != kRAArch64None && r.offset < view_va_end) return false;
    }
    for (const auto& r : img.rela_plt) {
        if (r.type != kRAArch64None && r.offset < view_va_end) return false;
    }

    out_file_off = first_load->offset;
    out_view_size = view_size;
    return true;
}

} // namespace

Linker::Linker(mem::FastmemArena& arena, thunk::ThunkTable& thunks)
    : arena_(arena), thunks_(thunks) {
    thunk::DynamicLinkerHooks hooks{};
    hooks.dlopen_fn = [this](std::string_view lib_name) -> GuestAddr {
        if (lib_name.empty()) return 0xD1000001ULL;
        const std::size_t slash = lib_name.find_last_of('/');
        const std::string_view base = (slash == std::string_view::npos) ? lib_name : lib_name.substr(slash + 1);
        for (std::size_t i = 0; i < modules_.size(); ++i) {
            if (modules_[i].name == base || modules_[i].soname == base) {
                return 0xD1000001ULL + static_cast<GuestAddr>(i);
            }
        }
        return IsSystemThunkLibrary(base) ? 0xD100FFFFULL : 0ULL;
    };
    hooks.dlsym_fn = [this](GuestAddr handle, std::string_view sym_name) -> GuestAddr {
        // Handle-scoped lookup when caller passed a specific loaded module handle.
        if (handle >= 0xD1000001ULL && handle < 0xD1000001ULL + modules_.size()) {
            const std::size_t idx = static_cast<std::size_t>(handle - 0xD1000001ULL);
            const auto& m = modules_[idx];
            if (!module_exports_.empty()) {
                if (auto it = module_exports_.find(m.soname); it != module_exports_.end()) {
                    if (auto sit = it->second.find(sym_name); sit != it->second.end()) return sit->second.addr;
                }
                return 0;
            }
            return FindModuleExportCompact(idx, sym_name);
        }
        if (const GuestAddr exp = FindExportedSymbol(sym_name); exp != 0) return exp;
        return thunks_.FindStubAddr(std::string(sym_name));
    };
    hooks.dladdr_fn = [this](GuestAddr addr, thunk::DlSymbolInfo& out) -> bool {
        for (std::size_t i = 0; i < modules_.size(); ++i) {
            const auto& m = modules_[i];
            if (addr >= m.base_addr && addr < m.base_addr + m.mapped_size) {
                out.module_name = m.soname;
                out.module_base = m.base_addr;
                ResolvedSymbol sym{};
                LookupInternedSymbol(module_symbols_[i], addr, sym);
                if (!sym.symbol_name.empty()) {
                    out.symbol_name = sym.symbol_name;
                    out.symbol_addr = addr - sym.symbol_offset;
                }
                return true;
            }
        }
        if (const auto* desc = thunks_.LookupByStubAddr(addr)) {
            out.module_name = desc->library;
            out.module_base = desc->stub_addr;
            out.symbol_name = desc->symbol;
            out.symbol_addr = desc->stub_addr;
            return true;
        }
        return false;
    };
    hooks.list_modules_fn = [this]() -> std::vector<thunk::DlPhdrEntry> {
        std::vector<thunk::DlPhdrEntry> out;
        out.reserve(modules_.size());
        for (const auto& m : modules_) {
            out.push_back(thunk::DlPhdrEntry{m.load_bias, m.soname, m.phdr_addr, m.phnum});
        }
        return out;
    };
    thunk::SetDynamicLinkerHooks(thunks_, std::move(hooks));
}

Linker::~Linker() {
    thunk::SetDynamicLinkerHooks(thunks_, {});
}

void Linker::SetNativeInterposeEnabled(bool enabled) noexcept {
    native_interpose_enabled_ = enabled;
}

void Linker::LookupInternedSymbol(const std::vector<InternedSymbolEntry>& syms,
                                  GuestAddr va,
                                  ResolvedSymbol& out) {
    if (syms.empty()) return;
    auto it = std::upper_bound(
        syms.begin(), syms.end(), va,
        [](GuestAddr target, const InternedSymbolEntry& entry) noexcept { return target < entry.addr; });
    if (it == syms.begin()) return;
    --it;
    const std::uint64_t off = va - it->addr;
    // Match exact sized range when st_size > 0, or bounded proximity for unsized export labels.
    constexpr std::uint64_t kUnsizedSymbolMaxOffset = 0x4000ULL;
    const bool in_range = (it->size > 0) ? (off < it->size) : (off < kUnsizedSymbolMaxOffset);
    if (in_range) {
        out.symbol_name.assign(it->name.data(), it->name.size());
        out.symbol_offset = off;
    }
}

GuestAddr Linker::FindModuleExportCompact(std::size_t module_idx,
                                          std::string_view sym_name) const noexcept {
    auto it = std::lower_bound(
        compact_exports_.begin(), compact_exports_.end(), sym_name,
        [](const CompactExport& e, std::string_view key) noexcept { return e.Name() < key; });
    while (it != compact_exports_.end() && it->Name() == sym_name) {
        if (static_cast<std::size_t>(it->ModuleIdx()) == module_idx) return it->addr;
        ++it;
    }
    return 0;
}

GuestAddr Linker::FindExportedSymbol(std::string_view name) const noexcept {
    if (!global_exports_.empty() || !weak_exports_.empty()) {
        if (auto it = global_exports_.find(name); it != global_exports_.end()) return it->second;
        if (auto it = weak_exports_.find(name); it != weak_exports_.end()) return it->second;
        return 0;
    }
    auto it = std::lower_bound(
        compact_exports_.begin(), compact_exports_.end(), name,
        [](const CompactExport& e, std::string_view key) noexcept { return e.Name() < key; });
    if (it != compact_exports_.end() && it->Name() == name) return it->addr;
    return 0;
}

void Linker::TrimPostLinkTables() {
    if (global_exports_.empty() && weak_exports_.empty() && module_exports_.empty()) return;

    std::size_t total = 0;
    for (const auto& [_, mod_tbl] : module_exports_) total += mod_tbl.size();
    compact_exports_.clear();
    compact_exports_.reserve(total);

    for (std::size_t idx = 0; idx < modules_.size(); ++idx) {
        auto mit = module_exports_.find(modules_[idx].soname);
        if (mit == module_exports_.end()) continue;
        const std::uint32_t mod_bits = static_cast<std::uint32_t>(idx) & 0x7FFFFFFFU;
        for (const auto& [name_sv, val] : mit->second) {
            if (name_sv.size() > std::numeric_limits<std::uint32_t>::max()) continue;
            compact_exports_.push_back(CompactExport{
                .name_ptr = name_sv.data(),
                .name_len = static_cast<std::uint32_t>(name_sv.size()),
                .mod_idx_and_weak = mod_bits | (val.is_weak ? 0x80000000U : 0U),
                .addr = val.addr,
            });
        }
    }
    // Sort by (Name, is_weak, module_idx) so lower_bound lands on global-before-weak, first-loaded-module.
    std::sort(compact_exports_.begin(), compact_exports_.end(),
              [](const CompactExport& a, const CompactExport& b) noexcept {
                  const int cmp = a.Name().compare(b.Name());
                  if (cmp != 0) return cmp < 0;
                  if (a.IsWeak() != b.IsWeak()) return !a.IsWeak();
                  return a.ModuleIdx() < b.ModuleIdx();
              });
    compact_exports_.shrink_to_fit();

    ExportTable().swap(global_exports_);
    ExportTable().swap(weak_exports_);
    decltype(module_exports_)().swap(module_exports_);
}

void Linker::RestoreLinkHashMapsIfTrimmed() {
    if (compact_exports_.empty()) return;
    for (const auto& e : compact_exports_) {
        const std::string_view sv = e.Name();
        const std::size_t idx = static_cast<std::size_t>(e.ModuleIdx());
        if (e.IsWeak()) {
            weak_exports_.try_emplace(sv, e.addr);
        } else {
            global_exports_.try_emplace(sv, e.addr);
        }
        if (idx < modules_.size()) {
            module_exports_[modules_[idx].soname].try_emplace(sv, ModuleExportVal{e.addr, e.IsWeak()});
        }
    }
    std::vector<CompactExport>().swap(compact_exports_);
}

ResolvedSymbol Linker::ResolveAddressSymbol(GuestAddr va) const {
    ResolvedSymbol out{};
    if (va == 0) return out;
    for (std::size_t i = 0; i < modules_.size(); ++i) {
        const auto& m = modules_[i];
        if (va >= m.base_addr && va < m.base_addr + m.mapped_size) {
            out.found = true;
            out.module_name = m.soname;
            out.rva = va - m.load_bias;
            LookupInternedSymbol(module_symbols_[i], va, out);
            return out;
        }
    }
    if (const auto* desc = thunks_.LookupByStubAddr(va)) {
        out.found = true;
        out.module_name = desc->library;
        out.rva = 0;
        out.symbol_name = desc->symbol;
        out.symbol_offset = va - desc->stub_addr;
    }
    return out;
}

Result<PreloadedElfClosure> Linker::PreloadWithDependencies(
    const std::filesystem::path& lib_dir,
    const std::string& root_lib_name) {
    return detail::PreloadElfClosureParallel(lib_dir, root_lib_name);
}

Result<LinkReport> Linker::LoadPreloaded(PreloadedElfClosure&& preloaded) {
    LinkReport report{};
    for (const auto& name : preloaded.topo_order) {
        auto it = preloaded.images.find(name);
        if (it == preloaded.images.end()) {
            return Result<LinkReport>::Err("Preloaded ELF closure missing module: " + name);
        }
        auto mit = preloaded.mapped_files.find(name);
        MappedBinaryFile* mapped_ptr =
            (mit != preloaded.mapped_files.end() && mit->second.is_open()) ? &mit->second : nullptr;
        const std::uint8_t* raw_data = mapped_ptr ? mapped_ptr->data() : it->second.raw_bytes.data();
        const std::size_t raw_size = mapped_ptr ? mapped_ptr->size() : it->second.raw_bytes.size();

        auto mod_res = MapAndRelocate(it->second, raw_data, raw_size, mapped_ptr);
        if (mit != preloaded.mapped_files.end()) preloaded.mapped_files.erase(mit);
        preloaded.images.erase(it); // Drop parsed dynsyms/relas immediately after mapping.
        if (!mod_res) return Result<LinkReport>::Err("Failed loading " + name + ": " + mod_res.error());
        const auto& m = mod_res.value();
        report.total_mapped_bytes      += m.mapped_size;
        report.total_relocations       += m.relocations_applied;
        report.total_thunk_bindings    += m.thunked_symbols;
        report.total_unresolved_strong += m.unresolved_strong_symbols.size();
        report.modules.push_back(m);
    }
    TrimPostLinkTables();
    return Result<LinkReport>::Ok(std::move(report));
}

Result<LinkReport> Linker::LoadWithDependencies(
    const std::filesystem::path& lib_dir,
    const std::string& root_lib_name) {
    auto preloaded = PreloadWithDependencies(lib_dir, root_lib_name);
    if (!preloaded) return Result<LinkReport>::Err(preloaded.error());
    return LoadPreloaded(std::move(preloaded.value()));
}

Result<LoadedModule> Linker::LoadImage(const Elf64Image& image) {
    return MapAndRelocate(image, image.raw_bytes.data(), image.raw_bytes.size(), nullptr);
}

Result<GuestAddr> Linker::ResolveSymbol(const DynSymbol& sym,
                                        LoadedModule& mod,
                                        bool& is_thunked,
                                        bool& is_unresolved_weak) {
    is_thunked = false;
    is_unresolved_weak = false;
    if (sym.name.empty()) return Result<GuestAddr>::Ok(0);

    auto maybe_scoped_override = [&](GuestAddr resolved_addr) -> GuestAddr {
        static constexpr std::string_view kScopedOwners[] = {
            "libc++_shared.so",
            "libminecraftpe.so",
        };
        for (const std::string_view owner : kScopedOwners) {
            const GuestAddr ov = FindModuleScopedOverride(thunks_, owner, sym.name, native_interpose_enabled_);
            if (ov == 0) continue;
            const auto mit = module_exports_.find(owner);
            if (mit == module_exports_.end()) continue;
            const auto sit = mit->second.find(sym.name);
            if (sit != mit->second.end() && sit->second.addr == resolved_addr) return ov;
        }
        return 0;
    };
    auto resolve_export = [&](const auto& table) -> GuestAddr {
        const auto it = table.find(sym.name);
        if (it == table.end()) return 0;
        if (const GuestAddr ov = maybe_scoped_override(it->second); ov != 0) {
            is_thunked = true;
            return ov;
        }
        return it->second;
    };
    if (const GuestAddr addr = resolve_export(global_exports_); addr != 0) return Result<GuestAddr>::Ok(addr);
    if (const GuestAddr addr = resolve_export(weak_exports_); addr != 0) return Result<GuestAddr>::Ok(addr);

    if (const GuestAddr thunk_addr = thunks_.FindStubAddr(sym.name); thunk_addr != 0) {
        is_thunked = true;
        return Result<GuestAddr>::Ok(thunk_addr);
    }
    if (sym.IsWeak()) {
        is_unresolved_weak = true;
        return Result<GuestAddr>::Ok(0);
    }
    mod.unresolved_strong_symbols.push_back(sym.name);
    return Result<GuestAddr>::Ok(thunks_.GetOrCreateUnresolvedTrap(sym.name));
}

Result<LoadedModule> Linker::MapAndRelocate(const Elf64Image& img,
                                            const std::uint8_t* raw_data,
                                            std::size_t raw_size,
                                            MappedBinaryFile* mapped_file) {
    RestoreLinkHashMapsIfTrimmed();
    const std::uint64_t span = img.max_vaddr - img.min_vaddr;
    const std::uint64_t align = std::max<std::uint64_t>(img.min_pt_load_align, kPageSize64K);

    GuestAddr base_addr = 0;
    std::uint64_t file_backed_view_size = 0;
    std::uint64_t file_backed_off = 0;
    if (mapped_file && mapped_file->is_open() && !mapped_file->path().empty() &&
        ComputeFileBackedPrefixView(img, raw_size, file_backed_off, file_backed_view_size)) {
        auto fb_res = arena_.AllocateFileBackedRegion(
            span, align, mapped_file->path(), file_backed_off, file_backed_view_size, mem::Prot::RW);
        if (fb_res) {
            base_addr = fb_res.value();
            std::ostringstream fb_oss;
            fb_oss << "Mapped file-backed RX prefix for " << img.filename << ": "
                   << (file_backed_view_size / (1024ULL * 1024ULL)) << "."
                   << ((file_backed_view_size % (1024ULL * 1024ULL)) * 100ULL / (1024ULL * 1024ULL))
                   << " MiB (0 Private Commit)";
            log::Info("Linker", fb_oss.str());
        } else {
            file_backed_view_size = 0;
            file_backed_off = 0;
        }
    }
    if (base_addr == 0) {
        auto alloc_res = arena_.AllocateRegion(span, align, mem::Prot::RW);
        if (!alloc_res) return Result<LoadedModule>::Err(alloc_res.error());
        base_addr = alloc_res.value();
    }

    const GuestAddr load_bias = base_addr - img.min_vaddr;
    const std::uint64_t file_backed_va_end = img.min_vaddr + file_backed_view_size;

    for (const auto& ph : img.phdrs) {
        if (ph.type != kPtLoad || ph.memsz == 0) continue;
        const GuestAddr dst_addr = load_bias + ph.vaddr;
        std::uint8_t* dst = arena_.HostPtr(dst_addr);
        if (!dst || !arena_.Contains(dst_addr, ph.memsz)) {
            return Result<LoadedModule>::Err("PT_LOAD segment outside allocated region");
        }
        std::uint64_t copy_skip = 0;
        if (file_backed_view_size > 0ULL && ph.vaddr == img.min_vaddr &&
            ph.vaddr + ph.filesz >= file_backed_va_end) {
            // Leading [0, file_backed_view_size) is already mapped directly from disk via MapViewOfFile3.
            copy_skip = file_backed_view_size;
        }
        if (ph.filesz > copy_skip) {
            if (!raw_data || ph.offset > raw_size || ph.filesz > raw_size - ph.offset) {
                return Result<LoadedModule>::Err("PT_LOAD file range truncated");
            }
            std::memcpy(dst + copy_skip, raw_data + ph.offset + copy_skip,
                        static_cast<std::size_t>(ph.filesz - copy_skip));
        }
        if (ph.memsz > ph.filesz) {
            std::memset(dst + ph.filesz, 0, static_cast<std::size_t>(ph.memsz - ph.filesz));
        }
    }

    LoadedModule mod{};
    mod.name        = img.filename;
    mod.soname      = img.soname.empty() ? img.filename : img.soname;
    mod.load_bias   = load_bias;
    mod.base_addr   = base_addr;
    mod.mapped_size = AlignUp(span, kPageSize16K);
    mod.phnum       = static_cast<std::uint16_t>(img.phdrs.size());
    if (raw_data && raw_size >= 40U) {
        std::uint64_t e_phoff = 0;
        std::memcpy(&e_phoff, raw_data + 32, 8);
        mod.phdr_addr = base_addr + e_phoff;
    }
    if (mapped_file) {
        // Release the read-only file mapping immediately once PT_LOAD bytes are in FastmemArena.
        mapped_file->Close();
    }
    if (img.has_eh_frame) {
        mod.eh_frame_addr = load_bias + img.eh_frame_vaddr;
        mod.eh_frame_size = img.eh_frame_memsz;
    }
    if (img.init_vaddr != 0) mod.init_addr = load_bias + img.init_vaddr;

    std::size_t pool_bytes = 0;
    std::size_t global_count = 0;
    std::size_t weak_count = 0;
    std::size_t sym_index_count = 0;
    for (const auto& sym : img.dynsyms) {
        if (sym.IsUndefined() || sym.name.empty()) continue;
        const bool is_global = (sym.bind == kStbGlobal);
        const bool is_weak = (sym.bind == kStbWeak);
        const bool is_indexed = (sym.value != 0);
        if (!is_global && !is_weak && !is_indexed) continue;
        pool_bytes += sym.name.size() + 1U;
        if (is_global) ++global_count;
        else if (is_weak) ++weak_count;
        if (is_indexed) ++sym_index_count;
    }

    char* pool_base = nullptr;
    if (pool_bytes > 0U) {
        std::unique_ptr<char[]> pool(new char[pool_bytes]);
        pool_base = pool.get();
        // Register slab ownership BEFORE inserting any string_view into export maps so error paths stay valid.
        symbol_string_pools_.push_back(std::move(pool));
    }

    if (global_count > 0U) global_exports_.reserve(global_exports_.size() + global_count);
    if (weak_count > 0U) weak_exports_.reserve(weak_exports_.size() + weak_count);
    auto& mod_exports = module_exports_[mod.soname];
    if (global_count + weak_count > 0U) {
        mod_exports.reserve(mod_exports.size() + global_count + weak_count);
    }
    std::vector<InternedSymbolEntry> sym_entries;
    sym_entries.reserve(sym_index_count);

    std::size_t pool_cursor = 0;
    for (const auto& sym : img.dynsyms) {
        if (sym.IsUndefined() || sym.name.empty()) continue;
        const GuestAddr addr = load_bias + sym.value;
        const bool is_global = (sym.bind == kStbGlobal);
        const bool is_weak = (sym.bind == kStbWeak);
        const bool is_indexed = (sym.value != 0);

        std::string_view name_view = sym.name;
        if (is_global || is_weak || is_indexed) {
            char* dst_str = pool_base + pool_cursor;
            std::memcpy(dst_str, sym.name.data(), sym.name.size());
            dst_str[sym.name.size()] = '\0';
            name_view = std::string_view(dst_str, sym.name.size());
            pool_cursor += sym.name.size() + 1U;
        }

        if (is_global) {
            global_exports_.try_emplace(name_view, addr);
            mod_exports.try_emplace(name_view, ModuleExportVal{addr, false});
        } else if (is_weak) {
            weak_exports_.try_emplace(name_view, addr);
            mod_exports.try_emplace(name_view, ModuleExportVal{addr, true});
        }
        if (is_indexed) {
            sym_entries.push_back(InternedSymbolEntry{addr, sym.size, name_view});
        }
        if (name_view == "JNI_OnLoad") mod.jni_onload_addr = addr;
        else if (name_view.starts_with("Java_")) mod.java_exports.emplace_back(name_view);
    }

    auto resolve_cb = [&](const DynSymbol& sym, bool& is_thunked, bool& is_weak_zero) {
        return ResolveSymbol(sym, mod, is_thunked, is_weak_zero);
    };
    std::vector<detail::CachedRelocSym> sym_cache(img.dynsyms.size());
    if (auto r1 = detail::ApplyRelaVector(arena_, thunks_, img, load_bias, mod, img.rela_dyn, resolve_cb, sym_cache); !r1) {
        return Result<LoadedModule>::Err(r1.error());
    }
    if (auto r2 = detail::ApplyRelaVector(arena_, thunks_, img, load_bias, mod, img.rela_plt, resolve_cb, sym_cache); !r2) {
        return Result<LoadedModule>::Err(r2.error());
    }
    detail::ApplyRelrTable(arena_, img, load_bias, mod);

    if (img.init_array_vaddr != 0 && img.init_array_count > 0) {
        const GuestAddr arr_va = load_bias + img.init_array_vaddr;
        const std::uint8_t* arr_ptr = arena_.HostPtr(arr_va);
        if (arr_ptr && arena_.Contains(arr_va, img.init_array_count * 8ULL)) {
            mod.init_array_addrs.reserve(static_cast<std::size_t>(img.init_array_count));
            for (std::uint64_t i = 0; i < img.init_array_count; ++i) {
                std::uint64_t fn = 0;
                std::memcpy(&fn, arr_ptr + i * 8ULL, 8);
                if (fn != 0 && fn != ~0ULL) mod.init_array_addrs.push_back(fn);
            }
        }
    }

    if (native_interpose_enabled_ && mod.soname == "libminecraftpe.so") {
        constexpr std::uint8_t kSttFunc = 2U;
        std::uint64_t patched_hashes = 0;
        for (const auto& sym : img.dynsyms) {
            if (sym.IsUndefined() || sym.name.empty() || sym.type != kSttFunc || sym.size < 8ULL) continue;
            if (sym.bind != kStbGlobal && sym.bind != kStbWeak) continue;
            const GuestAddr stub = FindModuleScopedOverride(thunks_, mod.soname, sym.name, native_interpose_enabled_);
            if (stub == 0) continue;
            const auto* desc = thunks_.LookupByStubAddr(stub);
            if (!desc || desc->is_trap || desc->id == 0) continue;
            if ((sym.value & 3ULL) != 0ULL || !IsInExecutableSegment(img, sym.value, 8ULL)) continue;
            const GuestAddr fn_va = load_bias + sym.value;
            const std::uint32_t patch[2] = {
                thunk::ThunkTable::EncodeSvcThunk(desc->id),
                thunk::ThunkTable::kArm64Ret,
            };
            const bool need_cow_flip = (file_backed_view_size > 0ULL && !arena_.IsWritable(fn_va, sizeof(patch)));
            if (need_cow_flip && !arena_.Protect(fn_va, sizeof(patch), mem::Prot::RW)) continue;
            if (arena_.IsWritable(fn_va, sizeof(patch)) && arena_.WriteBytes(fn_va, patch, sizeof(patch))) {
                ++mod.thunked_symbols;
                ++patched_hashes;
            }
            if (need_cow_flip) (void)arena_.Protect(fn_va, sizeof(patch), mem::Prot::RX);
        }
        if (patched_hashes > 0) {
            log::Info("Linker", "Interposed " + std::to_string(patched_hashes) +
                                    " native x64 hash prologues in " + mod.soname);
        }
    } else if (!native_interpose_enabled_ && mod.soname == "libminecraftpe.so") {
        log::Info("Linker", "Native x64 interposition disabled (--no-native-interpose); "
                            "skipping hash prologue patching in " + mod.soname);
    }

    for (const auto& ph : img.phdrs) {
        if (ph.type != kPtLoad || ph.memsz == 0) continue;
        mem::Prot prot = mem::Prot::None;
        if (ph.flags & kPfR) prot = prot | mem::Prot::Read;
        if (ph.flags & kPfX) prot = prot | mem::Prot::Exec;
        else if (ph.flags & kPfW) prot = prot | mem::Prot::Write;
        if (auto pr = arena_.Protect(load_bias + ph.vaddr, ph.memsz, prot); !pr) {
            return Result<LoadedModule>::Err("W^X PT_LOAD protect failed for " + mod.name + ": " + pr.error());
        }
    }
    if (img.has_relro && img.relro_memsz > 0) {
        if (auto pr = arena_.Protect(load_bias + img.relro_vaddr, img.relro_memsz, mem::Prot::Read); !pr) {
            return Result<LoadedModule>::Err("PT_GNU_RELRO protect failed for " + mod.name + ": " + pr.error());
        }
    }

    std::ostringstream oss;
    oss << "Loaded " << mod.name << " @ 0x" << std::hex << mod.base_addr
        << " (" << std::dec << (mod.mapped_size / 1024) << " KiB, relocs=" << mod.relocations_applied
        << ", thunks=" << mod.thunked_symbols << ", ctors=" << mod.init_array_addrs.size()
        << ", unresolved_strong=" << mod.unresolved_strong_symbols.size() << ")";
    log::Info("Linker", oss.str());

    std::sort(sym_entries.begin(), sym_entries.end(),
              [](const InternedSymbolEntry& a, const InternedSymbolEntry& b) noexcept {
                  if (a.addr != b.addr) return a.addr < b.addr;
                  return a.size > b.size;
              });
    modules_.push_back(mod);
    module_symbols_.push_back(std::move(sym_entries));
    return Result<LoadedModule>::Ok(std::move(mod));
}

} // namespace nemc::elf
