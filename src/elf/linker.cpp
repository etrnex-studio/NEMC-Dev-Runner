// SPDX-License-Identifier: Apache-2.0
// Implements topological ELF64 loading, RELA/RELR/COPY relocations, W^X hardening, and dl hooks.
#include "nemc/elf/linker.hpp"
#include "nemc/common/atomic_file.hpp"
#include "elf/linker_reloc.hpp"
#include "elf/linker_symtab.hpp"
#include "nemc/common/log.hpp"
#include "nemc/thunk/bionic_shim.hpp"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <functional>
#include <sstream>
#include <unordered_set>

namespace nemc::elf {

namespace {

bool ReadBinaryFile(const std::filesystem::path& p, std::vector<std::uint8_t>& out) {
    std::ifstream f(p, std::ios::binary | std::ios::ate);
    if (!f) return false;
    const auto sz = f.tellg();
    if (sz < 0) return false;
    out.resize(static_cast<std::size_t>(sz));
    f.seekg(0, std::ios::beg);
    if (sz > 0) {
        f.read(reinterpret_cast<char*>(out.data()), sz);
        if (!f) return false;
    }
    return true;
}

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
                                   const std::string& sym_name) noexcept {
    if (owner_soname == "libc++_shared.so") {
        return thunks.FindScopedOverride("libc++_shared.so", sym_name);
    }
    if (owner_soname == "libminecraftpe.so" && IsVerifiedMinecraftHashOverride(sym_name)) {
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
        const std::string key(sym_name);
        // Handle-scoped lookup when caller passed a specific loaded module handle.
        if (handle >= 0xD1000001ULL && handle < 0xD1000001ULL + modules_.size()) {
            const std::size_t idx = static_cast<std::size_t>(handle - 0xD1000001ULL);
            const auto& m = modules_[idx];
            if (auto it = module_exports_.find(m.soname); it != module_exports_.end()) {
                if (auto sit = it->second.find(key); sit != it->second.end()) return sit->second;
            }
            return 0;
        }
        if (const GuestAddr exp = FindExportedSymbol(key); exp != 0) return exp;
        return thunks_.FindStubAddr(key);
    };
    hooks.dladdr_fn = [this](GuestAddr addr, thunk::DlSymbolInfo& out) -> bool {
        for (std::size_t i = 0; i < modules_.size(); ++i) {
            const auto& m = modules_[i];
            if (addr >= m.base_addr && addr < m.base_addr + m.mapped_size) {
                out.module_name = m.soname;
                out.module_base = m.base_addr;
                ResolvedSymbol sym{};
                detail::LookupSymbolInModule(module_symbols_[i], addr, sym);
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

GuestAddr Linker::FindExportedSymbol(const std::string& name) const noexcept {
    if (auto it = global_exports_.find(name); it != global_exports_.end()) return it->second;
    if (auto it = weak_exports_.find(name); it != weak_exports_.end()) return it->second;
    return 0;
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
            detail::LookupSymbolInModule(module_symbols_[i], va, out);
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

Result<LinkReport> Linker::LoadWithDependencies(
    const std::filesystem::path& lib_dir,
    const std::string& root_lib_name) {
    std::unordered_map<std::string, Elf64Image> parsed;
    std::unordered_set<std::string> visiting;
    std::unordered_set<std::string> visited;
    std::vector<std::string> topo_order;
    std::string parse_err;

    std::function<bool(const std::string&)> dfs = [&](const std::string& name) -> bool {
        if (visited.contains(name) || visiting.contains(name)) return true;
        const std::filesystem::path candidate = lib_dir / name;
        std::error_code ec;
        if (!std::filesystem::exists(candidate, ec) || ec) return true;
        visiting.insert(name);

        std::vector<std::uint8_t> raw;
        if (!ReadBinaryFile(candidate, raw)) {
            parse_err = "Failed to read ELF file: " + HostPathToUtf8(candidate);
            return false;
        }
        auto img_res = ParseElf64(name, std::move(raw));
        if (!img_res) {
            parse_err = img_res.error();
            return false;
        }
        const auto deps = img_res.value().dt_needed;
        parsed.emplace(name, std::move(img_res.value()));
        for (const auto& dep : deps) {
            if (!dfs(dep)) return false;
        }
        visiting.erase(name);
        visited.insert(name);
        topo_order.push_back(name);
        return true;
    };

    if (!dfs(root_lib_name)) return Result<LinkReport>::Err(parse_err);
    if (!parsed.contains(root_lib_name)) {
        return Result<LinkReport>::Err("Root library not found in cache: " + HostPathToUtf8(lib_dir / root_lib_name));
    }

    LinkReport report{};
    for (const auto& name : topo_order) {
        auto it = parsed.find(name);
        auto mod_res = MapAndRelocate(it->second);
        parsed.erase(it); // Drop raw_bytes/relas immediately after mapping to cut boot RSS peak.
        if (!mod_res) return Result<LinkReport>::Err("Failed loading " + name + ": " + mod_res.error());
        const auto& m = mod_res.value();
        report.total_mapped_bytes      += m.mapped_size;
        report.total_relocations       += m.relocations_applied;
        report.total_thunk_bindings    += m.thunked_symbols;
        report.total_unresolved_strong += m.unresolved_strong_symbols.size();
        report.modules.push_back(m);
    }
    return Result<LinkReport>::Ok(std::move(report));
}

Result<LoadedModule> Linker::LoadImage(const Elf64Image& image) {
    return MapAndRelocate(image);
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
            const GuestAddr ov = FindModuleScopedOverride(thunks_, owner, sym.name);
            if (ov == 0) continue;
            const auto mit = module_exports_.find(std::string(owner));
            if (mit == module_exports_.end()) continue;
            const auto sit = mit->second.find(sym.name);
            if (sit != mit->second.end() && sit->second == resolved_addr) return ov;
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

Result<LoadedModule> Linker::MapAndRelocate(const Elf64Image& img) {
    const std::uint64_t span = img.max_vaddr - img.min_vaddr;
    const std::uint64_t align = std::max<std::uint64_t>(img.min_pt_load_align, kPageSize64K);

    auto alloc_res = arena_.AllocateRegion(span, align, mem::Prot::RW);
    if (!alloc_res) return Result<LoadedModule>::Err(alloc_res.error());

    const GuestAddr base_addr = alloc_res.value();
    const GuestAddr load_bias = base_addr - img.min_vaddr;

    for (const auto& ph : img.phdrs) {
        if (ph.type != kPtLoad || ph.memsz == 0) continue;
        const GuestAddr dst_addr = load_bias + ph.vaddr;
        std::uint8_t* dst = arena_.HostPtr(dst_addr);
        if (!dst || !arena_.Contains(dst_addr, ph.memsz)) {
            return Result<LoadedModule>::Err("PT_LOAD segment outside allocated region");
        }
        if (ph.filesz > 0) {
            if (ph.offset + ph.filesz > img.raw_bytes.size()) {
                return Result<LoadedModule>::Err("PT_LOAD file range truncated");
            }
            std::memcpy(dst, img.raw_bytes.data() + ph.offset, static_cast<std::size_t>(ph.filesz));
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
    if (img.raw_bytes.size() >= 40) {
        std::uint64_t e_phoff = 0;
        std::memcpy(&e_phoff, img.raw_bytes.data() + 32, 8);
        mod.phdr_addr = base_addr + e_phoff;
    }
    if (img.has_eh_frame) {
        mod.eh_frame_addr = load_bias + img.eh_frame_vaddr;
        mod.eh_frame_size = img.eh_frame_memsz;
    }
    if (img.init_vaddr != 0) mod.init_addr = load_bias + img.init_vaddr;

    for (const auto& sym : img.dynsyms) {
        if (sym.IsUndefined() || sym.name.empty()) continue;
        const GuestAddr addr = load_bias + sym.value;
        if (sym.bind == kStbGlobal) {
            global_exports_.try_emplace(sym.name, addr);
            module_exports_[mod.soname].try_emplace(sym.name, addr);
        } else if (sym.bind == kStbWeak) {
            weak_exports_.try_emplace(sym.name, addr);
            module_exports_[mod.soname].try_emplace(sym.name, addr);
        }
        if (sym.name == "JNI_OnLoad") mod.jni_onload_addr = addr;
        else if (sym.name.rfind("Java_", 0) == 0) mod.java_exports.push_back(sym.name);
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

    if (mod.soname == "libminecraftpe.so") {
        constexpr std::uint8_t kSttFunc = 2U;
        std::uint64_t patched_hashes = 0;
        for (const auto& sym : img.dynsyms) {
            if (sym.IsUndefined() || sym.name.empty() || sym.type != kSttFunc || sym.size < 8ULL) continue;
            if (sym.bind != kStbGlobal && sym.bind != kStbWeak) continue;
            const GuestAddr stub = FindModuleScopedOverride(thunks_, mod.soname, sym.name);
            if (stub == 0) continue;
            const auto* desc = thunks_.LookupByStubAddr(stub);
            if (!desc || desc->is_trap || desc->id == 0) continue;
            if ((sym.value & 3ULL) != 0ULL || !IsInExecutableSegment(img, sym.value, 8ULL)) continue;
            const GuestAddr fn_va = load_bias + sym.value;
            const std::uint32_t patch[2] = {
                thunk::ThunkTable::EncodeSvcThunk(desc->id),
                thunk::ThunkTable::kArm64Ret,
            };
            if (arena_.IsWritable(fn_va, sizeof(patch)) && arena_.WriteBytes(fn_va, patch, sizeof(patch))) {
                ++mod.thunked_symbols;
                ++patched_hashes;
            }
        }
        if (patched_hashes > 0) {
            log::Info("Linker", "Interposed " + std::to_string(patched_hashes) +
                                    " native x64 hash prologues in " + mod.soname);
        }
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

    modules_.push_back(mod);
    module_symbols_.push_back(detail::BuildSortedSymbolIndex(img, load_bias));
    return Result<LoadedModule>::Ok(std::move(mod));
}

} // namespace nemc::elf
