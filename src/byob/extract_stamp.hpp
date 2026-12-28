// SPDX-License-Identifier: Apache-2.0
// Fast warm-start .extract_stamp metadata persistence and exact file stat checks for L1:byob.
// Eliminates 344 MiB disk CRC32 re-hashing on warm launches while invalidating on any size/mtime/CRC drift.
#pragma once

#include "nemc/byob/apk_extractor.hpp"
#include "nemc/common/atomic_file.hpp"

#include <charconv>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <sys/stat.h>
#endif

namespace nemc::byob::detail {

inline constexpr std::string_view kExtractStampVersion = "nemc_extract_stamp_v1";
inline constexpr const char* kExtractStampFilename = ".extract_stamp";

struct StampLibRecord {
    std::string name;
    std::uint32_t crc32 = 0;
    std::uint64_t size = 0;
    std::int64_t mtime_ns = 0;
};

[[nodiscard]] inline bool QueryFileStat(const std::filesystem::path& path,
                                        std::uint64_t& out_size,
                                        std::int64_t& out_mtime_ns) noexcept {
    const auto io_path = ToExtendedHostPath(path);
    if (io_path.empty()) return false;
#ifdef _WIN32
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (::GetFileAttributesExW(io_path.c_str(), GetFileExInfoStandard, &fad) == FALSE) return false;
    if ((fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0U) return false;
    out_size = (static_cast<std::uint64_t>(fad.nFileSizeHigh) << 32) |
               static_cast<std::uint64_t>(fad.nFileSizeLow);
    const std::uint64_t ft = (static_cast<std::uint64_t>(fad.ftLastWriteTime.dwHighDateTime) << 32) |
                             static_cast<std::uint64_t>(fad.ftLastWriteTime.dwLowDateTime);
    constexpr std::int64_t kWinToUnixEpoch100Ns = 116444736000000000LL;
    const std::int64_t ticks_100ns = static_cast<std::int64_t>(ft) - kWinToUnixEpoch100Ns;
    out_mtime_ns = ticks_100ns * 100LL;
    return true;
#else
    struct stat st{};
    if (::stat(io_path.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) return false;
    out_size = static_cast<std::uint64_t>(st.st_size);
#if defined(__APPLE__)
    out_mtime_ns = static_cast<std::int64_t>(st.st_mtimespec.tv_sec) * 1000000000LL +
                   static_cast<std::int64_t>(st.st_mtimespec.tv_nsec);
#else
    out_mtime_ns = static_cast<std::int64_t>(st.st_mtim.tv_sec) * 1000000000LL +
                   static_cast<std::int64_t>(st.st_mtim.tv_nsec);
#endif
    return true;
#endif
}

template <typename IntT>
[[nodiscard]] inline bool ParseDecimalInt(std::string_view sv, IntT& out) noexcept {
    if (sv.empty()) return false;
    const char* begin = sv.data();
    const char* end = sv.data() + sv.size();
    const auto res = std::from_chars(begin, end, out, 10);
    return res.ec == std::errc{} && res.ptr == end;
}

[[nodiscard]] inline bool ParseHexU32(std::string_view sv, std::uint32_t& out) noexcept {
    if (sv.empty() || sv.size() > 8U) return false;
    const char* begin = sv.data();
    const char* end = sv.data() + sv.size();
    const auto res = std::from_chars(begin, end, out, 16);
    return res.ec == std::errc{} && res.ptr == end;
}

[[nodiscard]] inline std::string FormatHex8(std::uint32_t val) {
    char buf[16]{};
    std::snprintf(buf, sizeof(buf), "%08x", val);
    return std::string(buf);
}

[[nodiscard]] inline bool TryValidateExtractStamp(
    const std::filesystem::path& cache_dir,
    const std::filesystem::path& lib_dir,
    const ApkZipIndex& zip_index,
    std::uint32_t expected_bucket_crc,
    const std::unordered_map<std::string, const ZipEntryInfo*>& apk_libs_by_name,
    const ZipEntryInfo* vanilla_entry,
    std::vector<ExtractedLibrary>& out_libs) {
    out_libs.clear();
    if (zip_index.file_size == 0) return false;

    auto text_res = ReadFileText(lib_dir / kExtractStampFilename, 256U * 1024U);
    if (!text_res) return false;

    std::string_view rest = text_res.value();
    auto next_line = [&](std::string_view& line) -> bool {
        if (rest.empty()) return false;
        const std::size_t nl = rest.find('\n');
        if (nl == std::string_view::npos) {
            line = rest;
            rest = {};
        } else {
            line = rest.substr(0, nl);
            rest.remove_prefix(nl + 1);
        }
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        return true;
    };

    std::string_view line;
    if (!next_line(line) || line != kExtractStampVersion) return false;

    auto read_kv = [&](std::string_view key, std::string_view& val) -> bool {
        if (!next_line(line)) return false;
        if (!line.starts_with(key) || line.size() <= key.size() || line[key.size()] != '=') return false;
        val = line.substr(key.size() + 1);
        return true;
    };

    std::string_view v;
    std::uint64_t stamp_apk_size = 0;
    std::int64_t stamp_apk_mtime = 0;
    std::uint32_t stamp_bucket_crc = 0;
    std::uint32_t vanilla_present = 0;
    std::uint32_t stamp_vanilla_crc = 0;
    std::uint64_t stamp_vanilla_size = 0;
    std::int64_t stamp_vanilla_mtime = 0;
    std::uint64_t lib_count = 0;

    if (!read_kv("apk_size", v) || !ParseDecimalInt(v, stamp_apk_size)) return false;
    if (!read_kv("apk_mtime_ns", v) || !ParseDecimalInt(v, stamp_apk_mtime)) return false;
    if (!read_kv("bucket_crc", v) || !ParseHexU32(v, stamp_bucket_crc)) return false;
    if (!read_kv("vanilla_present", v) || !ParseDecimalInt(v, vanilla_present)) return false;
    if (!read_kv("vanilla_crc", v) || !ParseHexU32(v, stamp_vanilla_crc)) return false;
    if (!read_kv("vanilla_size", v) || !ParseDecimalInt(v, stamp_vanilla_size)) return false;
    if (!read_kv("vanilla_mtime_ns", v) || !ParseDecimalInt(v, stamp_vanilla_mtime)) return false;
    if (!read_kv("lib_count", v) || !ParseDecimalInt(v, lib_count)) return false;

    if (stamp_apk_size != zip_index.file_size ||
        stamp_apk_mtime != zip_index.mtime_ns ||
        stamp_bucket_crc != expected_bucket_crc) {
        return false;
    }

    if (vanilla_entry != nullptr) {
        if (vanilla_present != 1U ||
            stamp_vanilla_crc != vanilla_entry->crc32 ||
            stamp_vanilla_size != vanilla_entry->uncompressed_size) {
            return false;
        }
        std::uint64_t disk_sz = 0;
        std::int64_t disk_mtime = 0;
        if (!QueryFileStat(cache_dir / "vanilla.mcp", disk_sz, disk_mtime) ||
            disk_sz != stamp_vanilla_size || disk_mtime != stamp_vanilla_mtime) {
            return false;
        }
    } else if (vanilla_present != 0U) {
        return false;
    }

    if (lib_count == 0 || lib_count > 128U) return false;

    std::unordered_set<std::string> seen;
    seen.reserve(static_cast<std::size_t>(lib_count));
    std::vector<ExtractedLibrary> parsed_libs;
    parsed_libs.reserve(static_cast<std::size_t>(lib_count));

    for (std::uint64_t i = 0; i < lib_count; ++i) {
        if (!read_kv("lib", v)) return false;
        const std::size_t p1 = v.find('|');
        if (p1 == std::string_view::npos || p1 == 0) return false;
        const std::size_t p2 = v.find('|', p1 + 1);
        if (p2 == std::string_view::npos) return false;
        const std::size_t p3 = v.find('|', p2 + 1);
        if (p3 == std::string_view::npos || v.find('|', p3 + 1) != std::string_view::npos) return false;

        const std::string name(v.substr(0, p1));
        std::uint32_t rec_crc = 0;
        std::uint64_t rec_size = 0;
        std::int64_t rec_mtime = 0;
        if (!ParseHexU32(v.substr(p1 + 1, p2 - p1 - 1), rec_crc) ||
            !ParseDecimalInt(v.substr(p2 + 1, p3 - p2 - 1), rec_size) ||
            !ParseDecimalInt(v.substr(p3 + 1), rec_mtime)) {
            return false;
        }

        if (!seen.insert(name).second) return false;
        const auto it = apk_libs_by_name.find(name);
        if (it == apk_libs_by_name.end()) return false;
        const ZipEntryInfo* entry = it->second;
        if (entry->crc32 != rec_crc || entry->uncompressed_size != rec_size) return false;

        const std::filesystem::path dst = lib_dir / name;
        std::uint64_t disk_sz = 0;
        std::int64_t disk_mtime = 0;
        if (!QueryFileStat(dst, disk_sz, disk_mtime) ||
            disk_sz != rec_size || disk_mtime != rec_mtime) {
            return false;
        }

        parsed_libs.push_back(ExtractedLibrary{
            .name = name,
            .disk_path = dst,
            .size_bytes = rec_size,
            .crc32 = rec_crc,
        });
    }

    // Reject trailing garbage lines.
    while (next_line(line)) {
        if (!line.empty()) return false;
    }

    // Ensure every Phase-1 core lib present in this APK is covered by the stamp.
    for (const char* core_name : kPhase1CoreLibs) {
        if (apk_libs_by_name.contains(core_name) && !seen.contains(core_name)) {
            return false;
        }
    }
    out_libs = std::move(parsed_libs);
    return true;
}

inline void WriteExtractStamp(const std::filesystem::path& cache_dir,
                              const std::filesystem::path& lib_dir,
                              const ApkZipIndex& zip_index,
                              std::uint32_t bucket_crc,
                              const ZipEntryInfo* vanilla_entry,
                              const std::vector<ExtractedLibrary>& libs) {
    if (zip_index.file_size == 0 || libs.empty()) return;

    std::uint64_t vanilla_sz = 0;
    std::int64_t vanilla_mtime = 0;
    bool vanilla_ok = false;
    if (vanilla_entry != nullptr) {
        vanilla_ok = QueryFileStat(cache_dir / "vanilla.mcp", vanilla_sz, vanilla_mtime) &&
                     vanilla_sz == vanilla_entry->uncompressed_size;
        if (!vanilla_ok) return;
    }

    std::string out;
    out.reserve(512U + libs.size() * 80U);
    out.append(kExtractStampVersion).push_back('\n');
    out.append("apk_size=").append(std::to_string(zip_index.file_size)).push_back('\n');
    out.append("apk_mtime_ns=").append(std::to_string(zip_index.mtime_ns)).push_back('\n');
    out.append("bucket_crc=").append(FormatHex8(bucket_crc)).push_back('\n');
    out.append("vanilla_present=").append(vanilla_ok ? "1" : "0").push_back('\n');
    out.append("vanilla_crc=").append(FormatHex8(vanilla_ok ? vanilla_entry->crc32 : 0U)).push_back('\n');
    out.append("vanilla_size=").append(std::to_string(vanilla_ok ? vanilla_sz : 0ULL)).push_back('\n');
    out.append("vanilla_mtime_ns=").append(std::to_string(vanilla_ok ? vanilla_mtime : 0LL)).push_back('\n');
    out.append("lib_count=").append(std::to_string(libs.size())).push_back('\n');

    for (const auto& lib : libs) {
        std::uint64_t disk_sz = 0;
        std::int64_t disk_mtime = 0;
        if (!QueryFileStat(lib.disk_path, disk_sz, disk_mtime) || disk_sz != lib.size_bytes) {
            return;
        }
        out.append("lib=").append(lib.name).push_back('|');
        out.append(FormatHex8(lib.crc32)).push_back('|');
        out.append(std::to_string(lib.size_bytes)).push_back('|');
        out.append(std::to_string(disk_mtime)).push_back('\n');
    }

    (void)AtomicWriteFile(lib_dir / kExtractStampFilename, out);
}

} // namespace nemc::byob::detail
