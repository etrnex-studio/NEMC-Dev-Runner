// SPDX-License-Identifier: Apache-2.0
// ELF64 image metadata structures, zero-copy parser overloads, and read-only RAII file mapping.
#pragma once

#include "nemc/common/types.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace nemc::elf {

// Standard ELF64 constants (System V ABI & ARM64 AAPCS64).
inline constexpr std::uint16_t kEmAArch64     = 183;
inline constexpr std::uint32_t kPtLoad        = 1;
inline constexpr std::uint32_t kPtDynamic     = 2;
inline constexpr std::uint32_t kPtTls         = 7;
inline constexpr std::uint32_t kPtGnuEhFrame  = 0x6474E550U;
inline constexpr std::uint32_t kPtGnuRelro    = 0x6474E552U;

inline constexpr std::uint32_t kPfX = 1;
inline constexpr std::uint32_t kPfW = 2;
inline constexpr std::uint32_t kPfR = 4;

inline constexpr std::int64_t kDtNull          = 0;
inline constexpr std::int64_t kDtNeeded        = 1;
inline constexpr std::int64_t kDtPltRelSz      = 2;
inline constexpr std::int64_t kDtHash          = 4;
inline constexpr std::int64_t kDtStrtab        = 5;
inline constexpr std::int64_t kDtSymtab        = 6;
inline constexpr std::int64_t kDtRela          = 7;
inline constexpr std::int64_t kDtRelaSz        = 8;
inline constexpr std::int64_t kDtRelaEnt       = 9;
inline constexpr std::int64_t kDtStrSz         = 10;
inline constexpr std::int64_t kDtInit          = 12;
inline constexpr std::int64_t kDtSoname        = 14;
inline constexpr std::int64_t kDtJmpRel        = 23;
inline constexpr std::int64_t kDtInitArray     = 25;
inline constexpr std::int64_t kDtFiniArray     = 26;
inline constexpr std::int64_t kDtInitArraySz   = 27;
inline constexpr std::int64_t kDtFiniArraySz   = 28;
inline constexpr std::int64_t kDtRelrSz        = 35;
inline constexpr std::int64_t kDtRelr          = 36;
inline constexpr std::int64_t kDtGnuHash       = 0x6FFFFEF5LL;

inline constexpr std::uint32_t kRAArch64None      = 0;
inline constexpr std::uint32_t kRAArch64Abs64     = 257;
inline constexpr std::uint32_t kRAArch64Copy      = 1024;
inline constexpr std::uint32_t kRAArch64GlobDat   = 1025;
inline constexpr std::uint32_t kRAArch64JumpSlot  = 1026;
inline constexpr std::uint32_t kRAArch64Relative  = 1027;
inline constexpr std::uint32_t kRAArch64IRelative = 1032;

inline constexpr std::uint8_t kStbLocal  = 0;
inline constexpr std::uint8_t kStbGlobal = 1;
inline constexpr std::uint8_t kStbWeak   = 2;

struct ProgramHeader {
    std::uint32_t type = 0;
    std::uint32_t flags = 0;
    std::uint64_t offset = 0;
    std::uint64_t vaddr = 0;
    std::uint64_t paddr = 0;
    std::uint64_t filesz = 0;
    std::uint64_t memsz = 0;
    std::uint64_t align = 0;
};

struct DynSymbol {
    std::string name;
    std::uint8_t bind = 0;
    std::uint8_t type = 0;
    std::uint16_t shndx = 0;
    std::uint64_t value = 0;
    std::uint64_t size = 0;

    [[nodiscard]] bool IsUndefined() const noexcept { return shndx == 0; }
    [[nodiscard]] bool IsWeak() const noexcept { return bind == kStbWeak; }
};

struct RelaEntry {
    std::uint64_t offset = 0;
    std::uint32_t sym_index = 0;
    std::uint32_t type = 0;
    std::int64_t addend = 0;
};

struct Elf64Image {
    std::string filename;
    std::string soname;
    std::uint16_t machine = 0;
    std::uint64_t entry_vaddr = 0;
    std::uint64_t min_vaddr = 0;
    std::uint64_t max_vaddr = 0;
    std::uint64_t min_pt_load_align = 0;
    bool pass_16kb_align = true;
    bool has_relro = false;
    bool has_eh_frame = false;
    bool has_pt_tls = false;
    std::uint64_t relro_vaddr = 0;
    std::uint64_t relro_memsz = 0;
    std::uint64_t eh_frame_vaddr = 0;
    std::uint64_t eh_frame_memsz = 0;
    std::uint64_t init_vaddr = 0;
    std::uint64_t init_array_vaddr = 0;
    std::uint64_t init_array_count = 0;
    std::uint64_t relr_vaddr = 0;
    std::uint64_t relr_size = 0;

    std::vector<ProgramHeader> phdrs;
    std::vector<std::string> dt_needed;
    std::vector<DynSymbol> dynsyms;
    std::vector<RelaEntry> rela_dyn;
    std::vector<RelaEntry> rela_plt;
    std::vector<std::uint8_t> raw_bytes;
};

// Move-only RAII read-only memory mapping for streaming large ELF64 files without heap copies.
class MappedBinaryFile {
public:
    MappedBinaryFile() noexcept = default;
    ~MappedBinaryFile() noexcept;

    MappedBinaryFile(const MappedBinaryFile&) = delete;
    MappedBinaryFile& operator=(const MappedBinaryFile&) = delete;
    MappedBinaryFile(MappedBinaryFile&& other) noexcept;
    MappedBinaryFile& operator=(MappedBinaryFile&& other) noexcept;

    [[nodiscard]] static Result<MappedBinaryFile> Open(const std::filesystem::path& path);
    void Close() noexcept;

    [[nodiscard]] const std::uint8_t* data() const noexcept { return data_; }
    [[nodiscard]] std::size_t size() const noexcept { return size_; }
    [[nodiscard]] bool empty() const noexcept { return size_ == 0U; }
    [[nodiscard]] bool is_open() const noexcept { return is_open_; }
    [[nodiscard]] const std::filesystem::path& path() const noexcept { return path_; }
    [[nodiscard]] explicit operator bool() const noexcept { return is_open_; }

private:
    const std::uint8_t* data_ = nullptr;
    std::size_t size_ = 0;
    bool is_open_ = false;
    std::filesystem::path path_;
#ifdef _WIN32
    void* os_file_handle_ = nullptr;
    void* os_map_handle_ = nullptr;
#else
    int posix_fd_ = -1;
#endif
};

// Parses ELF64 metadata directly from a borrowed read-only byte span (leaves raw_bytes empty).
[[nodiscard]] Result<Elf64Image> ParseElf64(const std::string& filename,
                                            const std::uint8_t* data,
                                            std::size_t size);

// Parses ELF64 metadata from an owned byte buffer and retains bytes in Elf64Image::raw_bytes.
[[nodiscard]] Result<Elf64Image> ParseElf64(const std::string& filename,
                                            std::vector<std::uint8_t> bytes);

} // namespace nemc::elf
