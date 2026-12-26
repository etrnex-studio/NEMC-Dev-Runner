// SPDX-License-Identifier: Apache-2.0
// Minimal bounds-checked ELF64 PT_DYNAMIC/DT_NEEDED scanner for L1:byob cross-version APK discovery.
#pragma once

#include "byob/zip/zip_reader.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace nemc::byob::detail {

struct ElfLoadSeg {
    std::uint64_t vaddr = 0;
    std::uint64_t offset = 0;
    std::uint64_t filesz = 0;
};

inline bool ElfVaddrToFileOff(const std::vector<ElfLoadSeg>& loads,
                              std::uint64_t vaddr,
                              std::uint64_t& out_off) noexcept {
    for (const auto& seg : loads) {
        if (vaddr >= seg.vaddr && (vaddr - seg.vaddr) < seg.filesz) {
            out_off = seg.offset + (vaddr - seg.vaddr);
            return true;
        }
    }
    return false;
}

// Reads DT_NEEDED library names from an unencrypted AArch64 ELF64 binary on disk.
// Returns empty vector safely on non-ELF or malformed input (never throws).
inline std::vector<std::string> ScanElf64DtNeededFromFile(const std::filesystem::path& elf_path) {
    std::error_code ec;
    const auto file_size = std::filesystem::file_size(elf_path, ec);
    if (ec || file_size < 64) return {};

    std::ifstream f(elf_path, std::ios::binary);
    if (!f) return {};

    std::uint8_t ehdr[64]{};
    if (!ReadFileAt(f, 0, ehdr, sizeof(ehdr))) return {};
    if (ehdr[0] != 0x7F || ehdr[1] != 'E' || ehdr[2] != 'L' || ehdr[3] != 'F') return {};
    if (ehdr[4] != 2 || ehdr[5] != 1) return {}; // ELFCLASS64, ELFDATA2LSB

    const std::uint64_t e_phoff = ReadU64LE(ehdr + 32);
    const std::uint16_t e_phentsize = ReadU16LE(ehdr + 54);
    const std::uint16_t e_phnum = ReadU16LE(ehdr + 56);
    if (e_phentsize < 56 || e_phnum == 0 || e_phnum > 512) return {};
    const std::uint64_t ph_bytes = static_cast<std::uint64_t>(e_phentsize) * e_phnum;
    if (!RangeWithin(e_phoff, ph_bytes, file_size)) return {};

    std::vector<std::uint8_t> phbuf(static_cast<std::size_t>(ph_bytes));
    if (!ReadFileAt(f, e_phoff, phbuf.data(), phbuf.size())) return {};

    std::vector<ElfLoadSeg> loads;
    std::uint64_t dyn_off = 0, dyn_filesz = 0;
    for (std::uint16_t i = 0; i < e_phnum; ++i) {
        const std::uint8_t* p = phbuf.data() + static_cast<std::size_t>(i) * e_phentsize;
        const std::uint32_t p_type = ReadU32LE(p + 0);
        const std::uint64_t p_offset = ReadU64LE(p + 8);
        const std::uint64_t p_vaddr = ReadU64LE(p + 16);
        const std::uint64_t p_filesz = ReadU64LE(p + 32);
        if (p_type == 1U) { // PT_LOAD
            loads.push_back(ElfLoadSeg{p_vaddr, p_offset, p_filesz});
        } else if (p_type == 2U) { // PT_DYNAMIC
            dyn_off = p_offset;
            dyn_filesz = p_filesz;
        }
    }
    if (dyn_filesz < 16 || dyn_filesz > 16ULL * 1024 * 1024 || !RangeWithin(dyn_off, dyn_filesz, file_size)) {
        return {};
    }

    std::vector<std::uint8_t> dynbuf(static_cast<std::size_t>(dyn_filesz));
    if (!ReadFileAt(f, dyn_off, dynbuf.data(), dynbuf.size())) return {};

    std::uint64_t strtab_va = 0, strsz = 0;
    std::vector<std::uint64_t> needed_offsets;
    for (std::size_t pos = 0; pos + 16 <= dynbuf.size(); pos += 16) {
        const std::int64_t tag = static_cast<std::int64_t>(ReadU64LE(dynbuf.data() + pos));
        const std::uint64_t val = ReadU64LE(dynbuf.data() + pos + 8);
        if (tag == 0) break;             // DT_NULL
        else if (tag == 1) needed_offsets.push_back(val); // DT_NEEDED
        else if (tag == 5) strtab_va = val;               // DT_STRTAB
        else if (tag == 10) strsz = val;                  // DT_STRSZ
    }
    if (needed_offsets.empty() || strtab_va == 0 || strsz == 0 || strsz > 32ULL * 1024 * 1024) {
        return {};
    }

    std::uint64_t strtab_off = 0;
    if (!ElfVaddrToFileOff(loads, strtab_va, strtab_off) || !RangeWithin(strtab_off, strsz, file_size)) {
        return {};
    }

    std::vector<char> strtab(static_cast<std::size_t>(strsz));
    if (!ReadFileAt(f, strtab_off, reinterpret_cast<std::uint8_t*>(strtab.data()), strtab.size())) {
        return {};
    }

    std::vector<std::string> out;
    out.reserve(needed_offsets.size());
    for (std::uint64_t off : needed_offsets) {
        if (off >= strtab.size()) continue;
        std::size_t end = static_cast<std::size_t>(off);
        while (end < strtab.size() && strtab[end] != '\0') ++end;
        if (end > off) out.emplace_back(strtab.data() + off, end - static_cast<std::size_t>(off));
    }
    return out;
}

} // namespace nemc::byob::detail
