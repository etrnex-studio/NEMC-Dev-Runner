// SPDX-License-Identifier: Apache-2.0
// Implements RAII read-only MappedBinaryFile and zero-copy ELF64 header/dynamic/symbol/RELA parsing.
// nemc-size-exempt: cohesive cross-platform MappedBinaryFile RAII wrapper and zero-copy ELF64 parser
#include "nemc/elf/elf64.hpp"
#include "nemc/common/atomic_file.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <limits>
#include <utility>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace nemc::elf {

MappedBinaryFile::~MappedBinaryFile() noexcept {
    Close();
}

MappedBinaryFile::MappedBinaryFile(MappedBinaryFile&& other) noexcept
    : data_(std::exchange(other.data_, nullptr)),
      size_(std::exchange(other.size_, 0U)),
      is_open_(std::exchange(other.is_open_, false)),
      path_(std::move(other.path_)),
#ifdef _WIN32
      os_file_handle_(std::exchange(other.os_file_handle_, nullptr)),
      os_map_handle_(std::exchange(other.os_map_handle_, nullptr))
#else
      posix_fd_(std::exchange(other.posix_fd_, -1))
#endif
{}

MappedBinaryFile& MappedBinaryFile::operator=(MappedBinaryFile&& other) noexcept {
    if (this == &other) return *this;
    Close();
    data_ = std::exchange(other.data_, nullptr);
    size_ = std::exchange(other.size_, 0U);
    is_open_ = std::exchange(other.is_open_, false);
    path_ = std::move(other.path_);
#ifdef _WIN32
    os_file_handle_ = std::exchange(other.os_file_handle_, nullptr);
    os_map_handle_ = std::exchange(other.os_map_handle_, nullptr);
#else
    posix_fd_ = std::exchange(other.posix_fd_, -1);
#endif
    return *this;
}

void MappedBinaryFile::Close() noexcept {
#ifdef _WIN32
    if (data_) {
        ::UnmapViewOfFile(data_);
        data_ = nullptr;
    }
    if (os_map_handle_) {
        ::CloseHandle(static_cast<HANDLE>(os_map_handle_));
        os_map_handle_ = nullptr;
    }
    if (os_file_handle_) {
        ::CloseHandle(static_cast<HANDLE>(os_file_handle_));
        os_file_handle_ = nullptr;
    }
#else
    if (data_ && size_ > 0U) {
        ::munmap(const_cast<std::uint8_t*>(data_), size_);
        data_ = nullptr;
    }
    if (posix_fd_ >= 0) {
        ::close(posix_fd_);
        posix_fd_ = -1;
    }
#endif
    size_ = 0U;
    is_open_ = false;
    path_.clear();
}

Result<MappedBinaryFile> MappedBinaryFile::Open(const std::filesystem::path& path) {
    const auto io_path = ToExtendedHostPath(path);
    if (io_path.empty()) {
        return Result<MappedBinaryFile>::Err("Failed to open binary file: empty or invalid path");
    }

    MappedBinaryFile out{};
#ifdef _WIN32
    HANDLE hfile = ::CreateFileW(io_path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                 OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (hfile == INVALID_HANDLE_VALUE) {
        return Result<MappedBinaryFile>::Err(
            "Failed to open binary file: " + HostPathToUtf8(path) +
            " (win32=" + std::to_string(::GetLastError()) + ")");
    }
    LARGE_INTEGER li{};
    if (::GetFileSizeEx(hfile, &li) == FALSE || li.QuadPart < 0) {
        const DWORD err = ::GetLastError();
        ::CloseHandle(hfile);
        return Result<MappedBinaryFile>::Err(
            "Failed to query binary file size: " + HostPathToUtf8(path) +
            " (win32=" + std::to_string(err) + ")");
    }
    const auto file_size = static_cast<std::uint64_t>(li.QuadPart);
    if (file_size > static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max())) {
        ::CloseHandle(hfile);
        return Result<MappedBinaryFile>::Err("Binary file exceeds addressable size: " + HostPathToUtf8(path));
    }
    if (file_size == 0ULL) {
        ::CloseHandle(hfile);
        out.is_open_ = true;
        return Result<MappedBinaryFile>::Ok(std::move(out));
    }
    HANDLE hmap = ::CreateFileMappingW(hfile, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (!hmap) {
        const DWORD err = ::GetLastError();
        ::CloseHandle(hfile);
        return Result<MappedBinaryFile>::Err(
            "CreateFileMappingW failed for: " + HostPathToUtf8(path) +
            " (win32=" + std::to_string(err) + ")");
    }
    void* view = ::MapViewOfFile(hmap, FILE_MAP_READ, 0, 0, 0);
    if (!view) {
        const DWORD err = ::GetLastError();
        ::CloseHandle(hmap);
        ::CloseHandle(hfile);
        return Result<MappedBinaryFile>::Err(
            "MapViewOfFile failed for: " + HostPathToUtf8(path) +
            " (win32=" + std::to_string(err) + ")");
    }
    out.os_file_handle_ = hfile;
    out.os_map_handle_ = hmap;
    out.data_ = static_cast<const std::uint8_t*>(view);
    out.size_ = static_cast<std::size_t>(file_size);
    out.path_ = path;
    out.is_open_ = true;
    return Result<MappedBinaryFile>::Ok(std::move(out));
#else
    const int fd = ::open(io_path.c_str(), O_RDONLY);
    if (fd < 0) {
        return Result<MappedBinaryFile>::Err(
            "Failed to open binary file: " + HostPathToUtf8(path) +
            " (errno=" + std::to_string(errno) + ")");
    }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || st.st_size < 0 || !S_ISREG(st.st_mode)) {
        const int err = errno;
        ::close(fd);
        return Result<MappedBinaryFile>::Err(
            "Failed to stat regular binary file: " + HostPathToUtf8(path) +
            " (errno=" + std::to_string(err) + ")");
    }
    const auto file_size = static_cast<std::uint64_t>(st.st_size);
    if (file_size > static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max())) {
        ::close(fd);
        return Result<MappedBinaryFile>::Err("Binary file exceeds addressable size: " + HostPathToUtf8(path));
    }
    if (file_size == 0ULL) {
        ::close(fd);
        out.is_open_ = true;
        return Result<MappedBinaryFile>::Ok(std::move(out));
    }
    void* view = ::mmap(nullptr, static_cast<std::size_t>(file_size), PROT_READ, MAP_PRIVATE, fd, 0);
    if (view == MAP_FAILED) {
        const int err = errno;
        ::close(fd);
        return Result<MappedBinaryFile>::Err(
            "mmap failed for: " + HostPathToUtf8(path) +
            " (errno=" + std::to_string(err) + ")");
    }
    out.posix_fd_ = fd;
    out.data_ = static_cast<const std::uint8_t*>(view);
    out.size_ = static_cast<std::size_t>(file_size);
    out.path_ = path;
    out.is_open_ = true;
    return Result<MappedBinaryFile>::Ok(std::move(out));
#endif
}

namespace {

template <typename T>
T ReadLE(const std::uint8_t* p) noexcept {
    T val{};
    std::memcpy(&val, p, sizeof(T));
    return val;
}

bool RangeFits(std::uint64_t offset, std::uint64_t len, std::uint64_t limit) noexcept {
    return offset <= limit && len <= (limit - offset);
}

bool VaddrToFileOffset(const std::vector<ProgramHeader>& phdrs,
                       std::uint64_t vaddr,
                       std::uint64_t& out_off) noexcept {
    for (const auto& ph : phdrs) {
        if (ph.type == kPtLoad && vaddr >= ph.vaddr && (vaddr - ph.vaddr) < ph.filesz) {
            const std::uint64_t delta = vaddr - ph.vaddr;
            if (ph.offset > std::numeric_limits<std::uint64_t>::max() - delta) return false;
            out_off = ph.offset + delta;
            return true;
        }
    }
    return false;
}

std::string ReadCString(const std::uint8_t* buf,
                        std::size_t buf_size,
                        std::uint64_t base_off,
                        std::uint64_t max_len,
                        std::uint64_t idx) {
    if (idx >= max_len || !RangeFits(base_off, idx + 1, buf_size)) return {};
    const std::size_t start = static_cast<std::size_t>(base_off + idx);
    const std::uint64_t capped_len = std::min<std::uint64_t>(max_len, buf_size - base_off);
    const std::size_t limit = static_cast<std::size_t>(base_off + capped_len);
    std::size_t end = start;
    while (end < limit && buf[end] != 0) ++end;
    return std::string(reinterpret_cast<const char*>(buf + start), end - start);
}

void ParseRelaTable(const std::uint8_t* raw,
                    std::size_t raw_size,
                    const std::vector<ProgramHeader>& phdrs,
                    std::uint64_t rela_vaddr,
                    std::uint64_t rela_sz,
                    std::vector<RelaEntry>& out) {
    if (rela_vaddr == 0 || rela_sz == 0) return;
    std::uint64_t file_off = 0;
    if (!VaddrToFileOffset(phdrs, rela_vaddr, file_off)) return;
    if (!RangeFits(file_off, rela_sz, raw_size)) return;

    const std::size_t count = static_cast<std::size_t>(rela_sz / 24ULL);
    out.resize(count);
    for (std::size_t i = 0; i < count; ++i) {
        const std::uint8_t* p = raw + file_off + i * 24ULL;
        const std::uint64_t r_offset = ReadLE<std::uint64_t>(p);
        const std::uint64_t r_info   = ReadLE<std::uint64_t>(p + 8);
        const std::int64_t  r_addend = ReadLE<std::int64_t>(p + 16);
        out[i] = RelaEntry{
            .offset = r_offset,
            .sym_index = static_cast<std::uint32_t>(r_info >> 32),
            .type = static_cast<std::uint32_t>(r_info & 0xFFFFFFFFULL),
            .addend = r_addend,
        };
    }
}

std::uint64_t InferDynsymCount(const std::uint8_t* raw,
                               std::size_t raw_size,
                               const std::vector<ProgramHeader>& phdrs,
                               std::uint64_t hash_vaddr,
                               std::uint64_t gnu_hash_vaddr) {
    // Prefer section header SHT_DYNSYM if present.
    const std::uint64_t e_shoff     = ReadLE<std::uint64_t>(raw + 40);
    const std::uint16_t e_shentsize = ReadLE<std::uint16_t>(raw + 58);
    const std::uint16_t e_shnum     = ReadLE<std::uint16_t>(raw + 60);
    if (e_shoff != 0 && e_shentsize >= 64 &&
        RangeFits(e_shoff, static_cast<std::uint64_t>(e_shentsize) * e_shnum, raw_size)) {
        for (std::uint16_t i = 0; i < e_shnum; ++i) {
            const std::uint8_t* sh = raw + e_shoff + static_cast<std::uint64_t>(i) * e_shentsize;
            const std::uint32_t sh_type = ReadLE<std::uint32_t>(sh + 4);
            if (sh_type == 11U) { // SHT_DYNSYM
                const std::uint64_t sh_size = ReadLE<std::uint64_t>(sh + 32);
                return sh_size / 24ULL;
            }
        }
    }

    // Fallback 1: DT_HASH nchain.
    if (hash_vaddr != 0) {
        std::uint64_t off = 0;
        if (VaddrToFileOffset(phdrs, hash_vaddr, off) && off + 8 <= raw_size) {
            return ReadLE<std::uint32_t>(raw + off + 4);
        }
    }

    // Fallback 2: DT_GNU_HASH walk.
    if (gnu_hash_vaddr != 0) {
        std::uint64_t off = 0;
        if (VaddrToFileOffset(phdrs, gnu_hash_vaddr, off) && off + 16 <= raw_size) {
            const std::uint32_t nbuckets   = ReadLE<std::uint32_t>(raw + off);
            const std::uint32_t symoffset  = ReadLE<std::uint32_t>(raw + off + 4);
            const std::uint32_t bloom_size = ReadLE<std::uint32_t>(raw + off + 8);
            const std::uint64_t bloom_bytes = static_cast<std::uint64_t>(bloom_size) * 8ULL;
            const std::uint64_t buckets_bytes = static_cast<std::uint64_t>(nbuckets) * 4ULL;
            if (RangeFits(off, 16ULL + bloom_bytes + buckets_bytes, raw_size)) {
                const std::uint64_t buckets_off = off + 16ULL + bloom_bytes;
                const std::uint64_t chains_off  = buckets_off + buckets_bytes;
                std::uint32_t max_sym = 0;
                for (std::uint32_t b = 0; b < nbuckets; ++b) {
                    const std::uint32_t idx = ReadLE<std::uint32_t>(raw + buckets_off + b * 4ULL);
                    if (idx > max_sym) max_sym = idx;
                }
                if (max_sym == 0U || max_sym < symoffset) {
                    return symoffset;
                }
                while (chains_off + static_cast<std::uint64_t>(max_sym - symoffset + 1ULL) * 4ULL <= raw_size) {
                    const std::uint32_t h = ReadLE<std::uint32_t>(
                        raw + chains_off + static_cast<std::uint64_t>(max_sym - symoffset) * 4ULL);
                    ++max_sym;
                    if (h & 1U) break;
                }
                return max_sym;
            }
        }
    }
    return 0;
}

} // namespace

Result<Elf64Image> ParseElf64(const std::string& filename,
                              const std::uint8_t* data,
                              std::size_t size) {
    if (!data && size > 0U) {
        return Result<Elf64Image>::Err(filename + ": null ELF64 byte buffer");
    }
    if (size < 64U) {
        return Result<Elf64Image>::Err(filename + ": file smaller than ELF64 header");
    }
    if (data[0] != 0x7F || data[1] != 'E' || data[2] != 'L' || data[3] != 'F') {
        return Result<Elf64Image>::Err(filename + ": invalid ELF magic");
    }
    if (data[4] != 2 || data[5] != 1) {
        return Result<Elf64Image>::Err(filename + ": only 64-bit little-endian ELF64 is supported");
    }

    Elf64Image img{};
    img.filename    = filename;
    img.machine     = ReadLE<std::uint16_t>(data + 18);
    img.entry_vaddr = ReadLE<std::uint64_t>(data + 24);
    if (img.machine != kEmAArch64) {
        return Result<Elf64Image>::Err(filename + ": unsupported ELF machine (expected AArch64=183)");
    }

    const std::uint64_t e_phoff     = ReadLE<std::uint64_t>(data + 32);
    const std::uint16_t e_phentsize = ReadLE<std::uint16_t>(data + 54);
    const std::uint16_t e_phnum     = ReadLE<std::uint16_t>(data + 56);
    if (e_phentsize < 56 ||
        !RangeFits(e_phoff, static_cast<std::uint64_t>(e_phentsize) * e_phnum, size)) {
        return Result<Elf64Image>::Err(filename + ": program header table out of bounds");
    }

    img.min_vaddr = std::numeric_limits<std::uint64_t>::max();
    img.max_vaddr = 0;
    img.min_pt_load_align = std::numeric_limits<std::uint64_t>::max();

    const ProgramHeader* dyn_ph = nullptr;
    img.phdrs.reserve(e_phnum);
    for (std::uint16_t i = 0; i < e_phnum; ++i) {
        const std::uint8_t* p = data + e_phoff + static_cast<std::uint64_t>(i) * e_phentsize;
        ProgramHeader ph{};
        ph.type   = ReadLE<std::uint32_t>(p + 0);
        ph.flags  = ReadLE<std::uint32_t>(p + 4);
        ph.offset = ReadLE<std::uint64_t>(p + 8);
        ph.vaddr  = ReadLE<std::uint64_t>(p + 16);
        ph.paddr  = ReadLE<std::uint64_t>(p + 24);
        ph.filesz = ReadLE<std::uint64_t>(p + 32);
        ph.memsz  = ReadLE<std::uint64_t>(p + 40);
        ph.align  = ReadLE<std::uint64_t>(p + 48);

        if (ph.type == kPtLoad) {
            if (ph.vaddr > std::numeric_limits<std::uint64_t>::max() - ph.memsz ||
                ph.vaddr + ph.memsz > std::numeric_limits<std::uint64_t>::max() - kPageSize4K) {
                return Result<Elf64Image>::Err(filename + ": PT_LOAD vaddr/memsz overflow");
            }
            img.min_vaddr = std::min(img.min_vaddr, AlignDown(ph.vaddr, kPageSize4K));
            img.max_vaddr = std::max(img.max_vaddr, AlignUp(ph.vaddr + ph.memsz, kPageSize4K));
            if (ph.align > 0) {
                img.min_pt_load_align = std::min(img.min_pt_load_align, ph.align);
                if (ph.align < kPageSize16K) img.pass_16kb_align = false;
            }
        } else if (ph.type == kPtGnuRelro) {
            img.has_relro = true;
            img.relro_vaddr = ph.vaddr;
            img.relro_memsz = ph.memsz;
        } else if (ph.type == kPtGnuEhFrame) {
            img.has_eh_frame = true;
            img.eh_frame_vaddr = ph.vaddr;
            img.eh_frame_memsz = ph.memsz;
        } else if (ph.type == kPtTls) {
            img.has_pt_tls = true;
        }
        img.phdrs.push_back(ph);
    }

    for (const auto& ph : img.phdrs) {
        if (ph.type == kPtDynamic) {
            dyn_ph = &ph;
            break;
        }
    }
    if (img.min_vaddr == std::numeric_limits<std::uint64_t>::max()) {
        return Result<Elf64Image>::Err(filename + ": ELF contains no PT_LOAD segments");
    }
    if (img.min_pt_load_align == std::numeric_limits<std::uint64_t>::max()) {
        img.min_pt_load_align = 0;
    }

    // Parse PT_DYNAMIC table.
    std::uint64_t strtab_vaddr = 0, strsz = 0, symtab_vaddr = 0;
    std::uint64_t rela_vaddr = 0, relasz = 0;
    std::uint64_t jmprel_vaddr = 0, pltrelsz = 0;
    std::uint64_t hash_vaddr = 0, gnu_hash_vaddr = 0;
    std::uint64_t soname_idx = std::numeric_limits<std::uint64_t>::max();
    std::vector<std::uint64_t> needed_indices;

    if (dyn_ph && RangeFits(dyn_ph->offset, dyn_ph->filesz, size)) {
        const std::size_t n = static_cast<std::size_t>(dyn_ph->filesz / 16ULL);
        for (std::size_t i = 0; i < n; ++i) {
            const std::uint8_t* p = data + dyn_ph->offset + i * 16ULL;
            const std::int64_t  tag = ReadLE<std::int64_t>(p);
            const std::uint64_t val = ReadLE<std::uint64_t>(p + 8);
            if (tag == kDtNull) break;
            switch (tag) {
                case kDtNeeded:      needed_indices.push_back(val); break;
                case kDtSoname:      soname_idx = val; break;
                case kDtStrtab:      strtab_vaddr = val; break;
                case kDtStrSz:       strsz = val; break;
                case kDtSymtab:      symtab_vaddr = val; break;
                case kDtRela:        rela_vaddr = val; break;
                case kDtRelaSz:      relasz = val; break;
                case kDtJmpRel:      jmprel_vaddr = val; break;
                case kDtPltRelSz:    pltrelsz = val; break;
                case kDtHash:        hash_vaddr = val; break;
                case kDtGnuHash:     gnu_hash_vaddr = val; break;
                case kDtInit:        img.init_vaddr = val; break;
                case kDtInitArray:   img.init_array_vaddr = val; break;
                case kDtInitArraySz: img.init_array_count = val / 8ULL; break;
                case kDtRelr:        img.relr_vaddr = val; break;
                case kDtRelrSz:      img.relr_size = val; break;
                default: break;
            }
        }
    }

    std::uint64_t strtab_off = 0;
    if (strtab_vaddr != 0 && VaddrToFileOffset(img.phdrs, strtab_vaddr, strtab_off)) {
        if (soname_idx != std::numeric_limits<std::uint64_t>::max()) {
            img.soname = ReadCString(data, size, strtab_off, strsz, soname_idx);
        }
        for (const auto idx : needed_indices) {
            auto dep = ReadCString(data, size, strtab_off, strsz, idx);
            if (!dep.empty()) img.dt_needed.push_back(std::move(dep));
        }

        // Parse dynamic symbols.
        std::uint64_t symtab_off = 0;
        const std::uint64_t sym_count = InferDynsymCount(data, size, img.phdrs, hash_vaddr, gnu_hash_vaddr);
        if (symtab_vaddr != 0 && sym_count > 0 && sym_count <= (size / 24ULL) &&
            VaddrToFileOffset(img.phdrs, symtab_vaddr, symtab_off) &&
            RangeFits(symtab_off, sym_count * 24ULL, size)) {
            img.dynsyms.reserve(static_cast<std::size_t>(sym_count));
            for (std::uint64_t i = 0; i < sym_count; ++i) {
                const std::uint8_t* sp = data + symtab_off + i * 24ULL;
                const std::uint32_t st_name  = ReadLE<std::uint32_t>(sp);
                const std::uint8_t  st_info  = sp[4];
                const std::uint16_t st_shndx = ReadLE<std::uint16_t>(sp + 6);
                const std::uint64_t st_value = ReadLE<std::uint64_t>(sp + 8);
                const std::uint64_t st_size  = ReadLE<std::uint64_t>(sp + 16);
                img.dynsyms.push_back(DynSymbol{
                    .name = (st_name > 0) ? ReadCString(data, size, strtab_off, strsz, st_name) : std::string{},
                    .bind = static_cast<std::uint8_t>(st_info >> 4),
                    .type = static_cast<std::uint8_t>(st_info & 0x0FU),
                    .shndx = st_shndx,
                    .value = st_value,
                    .size = st_size,
                });
            }
        }
    }

    ParseRelaTable(data, size, img.phdrs, rela_vaddr, relasz, img.rela_dyn);
    ParseRelaTable(data, size, img.phdrs, jmprel_vaddr, pltrelsz, img.rela_plt);

    return Result<Elf64Image>::Ok(std::move(img));
}

Result<Elf64Image> ParseElf64(const std::string& filename, std::vector<std::uint8_t> bytes) {
    auto res = ParseElf64(filename, bytes.data(), bytes.size());
    if (!res) return res;
    res.value().raw_bytes = std::move(bytes);
    return res;
}

} // namespace nemc::elf
