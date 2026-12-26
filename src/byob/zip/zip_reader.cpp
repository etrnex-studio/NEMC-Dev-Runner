// SPDX-License-Identifier: Apache-2.0
// Implements ZIP/ZIP64 Central Directory parsing and path-traversal validation for L1:byob.
#include "byob/zip/zip_reader.hpp"
#include "nemc/common/atomic_file.hpp"

#include <algorithm>

namespace nemc::byob::detail {

bool ReadFileAt(std::ifstream& f, std::uint64_t offset, std::uint8_t* dst, std::size_t len) {
    f.clear();
    f.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
    if (!f) return false;
    f.read(reinterpret_cast<char*>(dst), static_cast<std::streamsize>(len));
    return f.gcount() == static_cast<std::streamsize>(len);
}

bool IsSafeZipRelativePath(std::string_view name) noexcept {
    if (name.empty() || name[0] == '/' || name[0] == '\\') return false;
    if (name.find('\\') != std::string_view::npos) return false;
    if (name.find('\0') != std::string_view::npos) return false;
    std::size_t pos = 0;
    while (pos <= name.size()) {
        const std::size_t next = name.find('/', pos);
        const std::string_view seg = (next == std::string_view::npos)
                                         ? name.substr(pos)
                                         : name.substr(pos, next - pos);
        if (seg == "..") return false;
        if (next == std::string_view::npos) break;
        pos = next + 1;
    }
    return true;
}

std::string_view NormalizeZipAssetPathView(std::string_view raw_path,
                                           char* stack_buf,
                                           std::size_t stack_cap,
                                           std::string& heap_fallback) {
    while (!raw_path.empty() && (raw_path.front() == '/' || raw_path.front() == '\\')) raw_path.remove_prefix(1);
    while (!raw_path.empty() && (raw_path.back() == '/' || raw_path.back() == '\\')) raw_path.remove_suffix(1);
    if (raw_path.empty()) return {};

    bool has_backslash = false;
    for (char ch : raw_path) {
        if (ch == '\0') return {};
        if (ch == '\\') has_backslash = true;
    }
    std::string_view candidate = raw_path;
    if (has_backslash) {
        if (raw_path.size() <= stack_cap) {
            for (std::size_t i = 0; i < raw_path.size(); ++i) {
                stack_buf[i] = (raw_path[i] == '\\') ? '/' : raw_path[i];
            }
            candidate = std::string_view(stack_buf, raw_path.size());
        } else {
            heap_fallback.resize(raw_path.size());
            for (std::size_t i = 0; i < raw_path.size(); ++i) {
                heap_fallback[i] = (raw_path[i] == '\\') ? '/' : raw_path[i];
            }
            candidate = heap_fallback;
        }
    }
    return IsSafeZipRelativePath(candidate) ? candidate : std::string_view{};
}

Result<std::vector<ZipEntryInfo>> ParseZipCentralDirectory(const std::filesystem::path& apk_path) {
    std::error_code ec;
    const auto file_size = std::filesystem::file_size(apk_path, ec);
    if (ec || file_size < 22) {
        return Result<std::vector<ZipEntryInfo>>::Err("APK file missing or too small: " + HostPathToUtf8(apk_path));
    }

    std::ifstream f(apk_path, std::ios::binary);
    if (!f) {
        return Result<std::vector<ZipEntryInfo>>::Err("Failed to open APK: " + HostPathToUtf8(apk_path));
    }

    const std::uint64_t tail_len = std::min<std::uint64_t>(file_size, 65557ULL);
    const std::uint64_t tail_off = file_size - tail_len;
    std::vector<std::uint8_t> tail(static_cast<std::size_t>(tail_len));
    if (!ReadFileAt(f, tail_off, tail.data(), tail.size())) {
        return Result<std::vector<ZipEntryInfo>>::Err("Failed to read APK EOCD tail");
    }

    std::int64_t eocd_pos = -1;
    for (std::int64_t i = static_cast<std::int64_t>(tail.size()) - 22; i >= 0; --i) {
        if (ReadU32LE(tail.data() + i) == kSigEocd) {
            const std::uint16_t comment_len = ReadU16LE(tail.data() + i + 20);
            if (static_cast<std::size_t>(i) + 22 + comment_len == tail.size()) {
                eocd_pos = i;
                break;
            }
        }
    }
    if (eocd_pos < 0) {
        return Result<std::vector<ZipEntryInfo>>::Err("Invalid APK: ZIP EOCD signature not found");
    }

    const std::uint8_t* eocd = tail.data() + eocd_pos;
    std::uint64_t total_entries = ReadU16LE(eocd + 10);
    std::uint64_t cd_size       = ReadU32LE(eocd + 12);
    std::uint64_t cd_offset     = ReadU32LE(eocd + 16);

    if (eocd_pos >= 20 && ReadU32LE(tail.data() + eocd_pos - 20) == kSigZip64Locator) {
        const std::uint64_t z64_eocd_off = ReadU64LE(tail.data() + eocd_pos - 20 + 8);
        std::uint8_t z64_hdr[56]{};
        if (RangeWithin(z64_eocd_off, 56, file_size) && ReadFileAt(f, z64_eocd_off, z64_hdr, 56) &&
            ReadU32LE(z64_hdr) == kSigZip64Eocd) {
            total_entries = ReadU64LE(z64_hdr + 32);
            cd_size       = ReadU64LE(z64_hdr + 40);
            cd_offset     = ReadU64LE(z64_hdr + 48);
        }
    }

    constexpr std::uint64_t kMaxCentralDirBytes = 256ULL * 1024 * 1024;
    if (!RangeWithin(cd_offset, cd_size, file_size) || cd_size > kMaxCentralDirBytes) {
        return Result<std::vector<ZipEntryInfo>>::Err("Invalid APK: Central Directory out of bounds");
    }

    std::vector<std::uint8_t> cd(static_cast<std::size_t>(cd_size));
    if (cd_size > 0 && !ReadFileAt(f, cd_offset, cd.data(), cd.size())) {
        return Result<std::vector<ZipEntryInfo>>::Err("Failed to read ZIP Central Directory");
    }

    std::vector<ZipEntryInfo> entries;
    entries.reserve(static_cast<std::size_t>(std::min<std::uint64_t>(total_entries, 100000ULL)));

    std::size_t pos = 0;
    while (pos + 46 <= cd.size()) {
        if (ReadU32LE(cd.data() + pos) != kSigCentralDir) break;
        const std::uint8_t* p = cd.data() + pos;

        ZipEntryInfo e{};
        e.compression_method  = ReadU16LE(p + 10);
        e.crc32               = ReadU32LE(p + 16);
        e.compressed_size     = ReadU32LE(p + 20);
        e.uncompressed_size   = ReadU32LE(p + 24);
        const std::uint16_t name_len    = ReadU16LE(p + 28);
        const std::uint16_t extra_len   = ReadU16LE(p + 30);
        const std::uint16_t comment_len = ReadU16LE(p + 32);
        e.local_header_offset = ReadU32LE(p + 42);

        const std::size_t var_len = static_cast<std::size_t>(name_len) + extra_len + comment_len;
        if (var_len > cd.size() - (pos + 46)) break;
        const std::size_t next_pos = pos + 46 + var_len;

        e.name.assign(reinterpret_cast<const char*>(p + 46), name_len);

        if (e.uncompressed_size == 0xFFFFFFFFULL || e.compressed_size == 0xFFFFFFFFULL ||
            e.local_header_offset == 0xFFFFFFFFULL) {
            const std::uint8_t* ex = p + 46 + name_len;
            std::size_t epos = 0;
            while (epos + 4 <= extra_len) {
                const std::uint16_t tag = ReadU16LE(ex + epos);
                const std::uint16_t sz  = ReadU16LE(ex + epos + 2);
                if (sz > extra_len - (epos + 4)) break;
                if (tag == 0x0001U) {
                    std::size_t zpos = epos + 4;
                    const std::size_t zend = zpos + sz;
                    if (e.uncompressed_size == 0xFFFFFFFFULL && zpos + 8 <= zend) {
                        e.uncompressed_size = ReadU64LE(ex + zpos);
                        zpos += 8;
                    }
                    if (e.compressed_size == 0xFFFFFFFFULL && zpos + 8 <= zend) {
                        e.compressed_size = ReadU64LE(ex + zpos);
                        zpos += 8;
                    }
                    if (e.local_header_offset == 0xFFFFFFFFULL && zpos + 8 <= zend) {
                        e.local_header_offset = ReadU64LE(ex + zpos);
                    }
                    break;
                }
                epos += 4 + sz;
            }
        }

        entries.push_back(std::move(e));
        pos = next_pos;
    }

    return Result<std::vector<ZipEntryInfo>>::Ok(std::move(entries));
}

} // namespace nemc::byob::detail
