// SPDX-License-Identifier: Apache-2.0
// Implements BYOB APK inspection, on-demand ZIP entry reads, and CRC32-verified 9-lib extraction.
#include "nemc/byob/apk_extractor.hpp"
#include "byob/elf_needed_scan.hpp"
#include "byob/zip/inflate.hpp"
#include "byob/zip/zip_reader.hpp"
#include "nemc/common/atomic_file.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <deque>
#include <fstream>
#include <unordered_map>
#include <unordered_set>

namespace nemc::byob {

namespace {

std::string FileBaseName(const std::string& zip_path) {
    const auto slash = zip_path.find_last_of('/');
    return (slash == std::string::npos) ? zip_path : zip_path.substr(slash + 1);
}

std::uint32_t UpdateCrc32(std::uint32_t crc, const std::uint8_t* data, std::size_t size) noexcept {
    static const auto kTable = []() {
        std::array<std::uint32_t, 256> tbl{};
        for (std::uint32_t i = 0; i < 256; ++i) {
            std::uint32_t c = i;
            for (int k = 0; k < 8; ++k) c = (c & 1U) ? (0xEDB88320U ^ (c >> 1)) : (c >> 1);
            tbl[i] = c;
        }
        return tbl;
    }();

    for (std::size_t i = 0; i < size; ++i) {
        crc = kTable[(crc ^ data[i]) & 0xFFU] ^ (crc >> 8);
    }
    return crc;
}

bool VerifyCachedFileCrc(const std::filesystem::path& path,
                         std::uint64_t expected_size,
                         std::uint32_t expected_crc) {
    std::error_code ec;
    const auto io_path = ToExtendedHostPath(path);
    if (io_path.empty() || !std::filesystem::exists(io_path, ec) || ec) return false;
    if (std::filesystem::file_size(io_path, ec) != expected_size || ec) return false;
    if (expected_crc == 0) return true;

    std::ifstream in(io_path, std::ios::binary);
    if (!in) return false;

    std::array<std::uint8_t, 65536> buf{};
    std::uint32_t crc = 0xFFFFFFFFU;
    std::uint64_t total = 0;
    while (in) {
        in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
        const auto got = static_cast<std::size_t>(in.gcount());
        if (got == 0) break;
        total += got;
        crc = UpdateCrc32(crc, buf.data(), got);
    }
    return total == expected_size && (crc ^ 0xFFFFFFFFU) == expected_crc;
}

std::string FormatCrc8Hex(std::uint32_t crc) {
    char buf[16]{};
    std::snprintf(buf, sizeof(buf), "%08x", crc);
    return std::string(buf);
}

} // namespace

std::uint32_t ApkExtractor::ComputeCrc32(const std::uint8_t* data, std::size_t size) noexcept {
    return UpdateCrc32(0xFFFFFFFFU, data, size) ^ 0xFFFFFFFFU;
}

std::uint32_t ApkExtractor::ComputeApkBucketCrc32(const ApkInspection& inspection) noexcept {
    std::uint32_t crc = 0xFFFFFFFFU;
    std::vector<const ZipEntryInfo*> sorted;
    sorted.reserve(inspection.arm64_libs.size());
    for (const auto& e : inspection.arm64_libs) sorted.push_back(&e);
    std::sort(sorted.begin(), sorted.end(), [](const ZipEntryInfo* a, const ZipEntryInfo* b) {
        return a->name < b->name;
    });
    for (const ZipEntryInfo* e : sorted) {
        crc = UpdateCrc32(crc, reinterpret_cast<const std::uint8_t*>(e->name.data()), e->name.size());
        crc = UpdateCrc32(crc, reinterpret_cast<const std::uint8_t*>(&e->crc32), sizeof(e->crc32));
        crc = UpdateCrc32(crc, reinterpret_cast<const std::uint8_t*>(&e->uncompressed_size), sizeof(e->uncompressed_size));
    }
    crc = UpdateCrc32(crc, reinterpret_cast<const std::uint8_t*>(&inspection.asset_total_bytes),
                      sizeof(inspection.asset_total_bytes));
    return crc ^ 0xFFFFFFFFU;
}

Result<ApkInspection> ApkExtractor::Inspect(const std::filesystem::path& apk_path) {
    auto entries_res = detail::ParseZipCentralDirectory(apk_path);
    if (!entries_res) return Result<ApkInspection>::Err(entries_res.error());

    ApkInspection out{};
    out.apk_path = apk_path;
    out.total_entries = entries_res.value().size();

    for (const auto& e : entries_res.value()) {
        if (e.name == "AndroidManifest.xml") {
            out.has_manifest = true;
        } else if (e.name.rfind("META-INF/", 0) == 0 &&
                   (e.name.ends_with(".RSA") || e.name.ends_with(".DSA") || e.name.ends_with(".EC"))) {
            out.has_signature_cert = true;
        } else if (e.name.rfind("assets/", 0) == 0 && !e.name.ends_with("/")) {
            ++out.asset_file_count;
            out.asset_total_bytes += e.uncompressed_size;
        } else if (e.name.rfind("lib/arm64-v8a/", 0) == 0 && e.name.ends_with(".so")) {
            if (e.name == "lib/arm64-v8a/libminecraftpe.so") {
                out.has_arm64_libminecraftpe = true;
            }
            out.arm64_libs.push_back(e);
        }
    }

    std::sort(out.arm64_libs.begin(), out.arm64_libs.end(),
              [](const ZipEntryInfo& a, const ZipEntryInfo& b) {
                  return a.uncompressed_size > b.uncompressed_size;
              });
    return Result<ApkInspection>::Ok(std::move(out));
}

Result<std::vector<std::uint8_t>> ApkExtractor::ReadEntry(
    const std::filesystem::path& apk_path,
    const ZipEntryInfo& entry) {
    std::error_code ec;
    const auto file_size = std::filesystem::file_size(apk_path, ec);
    if (ec) {
        return Result<std::vector<std::uint8_t>>::Err("Failed to stat APK: " + HostPathToUtf8(apk_path));
    }
    if (!detail::RangeWithin(entry.local_header_offset, 30, file_size)) {
        return Result<std::vector<std::uint8_t>>::Err("ZIP local header offset out of bounds for: " + entry.name);
    }

    std::ifstream f(apk_path, std::ios::binary);
    if (!f) {
        return Result<std::vector<std::uint8_t>>::Err("Failed to open APK: " + HostPathToUtf8(apk_path));
    }

    std::uint8_t lfh[30]{};
    if (!detail::ReadFileAt(f, entry.local_header_offset, lfh, 30) ||
        detail::ReadU32LE(lfh) != detail::kSigLocalHeader) {
        return Result<std::vector<std::uint8_t>>::Err("Invalid ZIP local file header for: " + entry.name);
    }
    const std::uint16_t name_len  = detail::ReadU16LE(lfh + 26);
    const std::uint16_t extra_len = detail::ReadU16LE(lfh + 28);
    const std::uint64_t hdr_total = 30ULL + name_len + extra_len;
    if (!detail::RangeWithin(entry.local_header_offset, hdr_total, file_size)) {
        return Result<std::vector<std::uint8_t>>::Err("ZIP local header overflow for: " + entry.name);
    }
    const std::uint64_t data_off = entry.local_header_offset + hdr_total;

    constexpr std::uint64_t kMaxEntryBytes = 1024ULL * 1024 * 1024;
    if (!detail::RangeWithin(data_off, entry.compressed_size, file_size) ||
        entry.compressed_size > kMaxEntryBytes || entry.uncompressed_size > kMaxEntryBytes) {
        return Result<std::vector<std::uint8_t>>::Err("ZIP payload range invalid for: " + entry.name);
    }

    std::vector<std::uint8_t> compressed(static_cast<std::size_t>(entry.compressed_size));
    if (entry.compressed_size > 0 && !detail::ReadFileAt(f, data_off, compressed.data(), compressed.size())) {
        return Result<std::vector<std::uint8_t>>::Err("Failed to read compressed payload for: " + entry.name);
    }

    std::vector<std::uint8_t> raw;
    if (entry.compression_method == 0) {
        raw = std::move(compressed);
    } else if (entry.compression_method == 8) {
        auto inf = detail::InflateRaw(compressed.data(), compressed.size(),
                                      static_cast<std::size_t>(entry.uncompressed_size));
        if (!inf) {
            return Result<std::vector<std::uint8_t>>::Err("DEFLATE failed for " + entry.name + ": " + inf.error());
        }
        raw = std::move(inf.value());
    } else {
        return Result<std::vector<std::uint8_t>>::Err(
            "Unsupported ZIP compression method " + std::to_string(entry.compression_method) + " for " + entry.name);
    }

    if (raw.size() != entry.uncompressed_size) {
        return Result<std::vector<std::uint8_t>>::Err(
            "Size mismatch for " + entry.name + ": got " + std::to_string(raw.size()) +
            ", expected " + std::to_string(entry.uncompressed_size));
    }
    const std::uint32_t actual_crc = ComputeCrc32(raw.data(), raw.size());
    if (entry.crc32 != 0 && actual_crc != entry.crc32) {
        return Result<std::vector<std::uint8_t>>::Err("CRC32 mismatch for " + entry.name);
    }
    return Result<std::vector<std::uint8_t>>::Ok(std::move(raw));
}

Result<ExtractionResult> ApkExtractor::ExtractPhase1CoreLibs(
    const std::filesystem::path& apk_path,
    const std::filesystem::path& cache_root) {
    auto insp = Inspect(apk_path);
    if (!insp) return Result<ExtractionResult>::Err(insp.error());
    if (!insp.value().has_arm64_libminecraftpe) {
        return Result<ExtractionResult>::Err("APK does not contain lib/arm64-v8a/libminecraftpe.so");
    }

    std::unordered_map<std::string, const ZipEntryInfo*> apk_libs_by_name;
    for (const auto& entry : insp.value().arm64_libs) {
        if (!detail::IsSafeZipRelativePath(entry.name)) continue;
        apk_libs_by_name.emplace(FileBaseName(entry.name), &entry);
    }

    const std::string bucket_name =
        SanitizeFilenameComponent(HostPathToUtf8(apk_path.stem()), "apk") + "_" +
        FormatCrc8Hex(ComputeApkBucketCrc32(insp.value()));
    const std::filesystem::path cache_dir = cache_root / "apks" / bucket_name;
    const std::filesystem::path lib_dir   = cache_dir / "lib" / "arm64-v8a";
    std::error_code ec;
    std::filesystem::create_directories(ToExtendedHostPath(lib_dir), ec);
    if (ec) {
        return Result<ExtractionResult>::Err("Failed to create cache dir: " + HostPathToUtf8(lib_dir));
    }

    std::unordered_set<std::string> queued;
    std::deque<std::string> worklist;
    auto enqueue = [&](const std::string& lib_name) {
        if (apk_libs_by_name.contains(lib_name) && queued.insert(lib_name).second) {
            worklist.push_back(lib_name);
        }
    };
    for (const char* name : kPhase1CoreLibs) enqueue(name);

    ExtractionResult res{};
    res.cache_dir = cache_dir;
    res.lib_dir   = lib_dir;

    while (!worklist.empty()) {
        const std::string base = std::move(worklist.front());
        worklist.pop_front();
        const ZipEntryInfo& entry = *apk_libs_by_name.at(base);

        const std::filesystem::path dst = lib_dir / base;
        if (!VerifyCachedFileCrc(dst, entry.uncompressed_size, entry.crc32)) {
            log::Info("BYOB", "Extracting " + base + " (" +
                                  std::to_string(entry.uncompressed_size / (1024 * 1024)) + " MiB)...");
            auto data = ReadEntry(apk_path, entry);
            if (!data) return Result<ExtractionResult>::Err(data.error());

            const std::string_view payload(reinterpret_cast<const char*>(data.value().data()),
                                           data.value().size());
            if (auto wr = AtomicWriteFile(dst, payload); !wr) {
                return Result<ExtractionResult>::Err("Failed to write cached library: " + wr.error());
            }
        } else {
            log::Info("BYOB", "Cache hit (CRC32 verified): " + base);
        }

        // Dynamic transitive DT_NEEDED discovery for cross-version APK core-lib resilience.
        for (const std::string& dep : detail::ScanElf64DtNeededFromFile(dst)) {
            if (apk_libs_by_name.contains(dep) && !queued.contains(dep)) {
                log::Info("BYOB", "Discovered transitive DT_NEEDED core lib: " + dep + " (from " + base + ")");
                enqueue(dep);
            }
        }

        res.libraries.push_back(ExtractedLibrary{
            .name = base,
            .disk_path = dst,
            .size_bytes = entry.uncompressed_size,
            .crc32 = entry.crc32,
        });
    }

    return Result<ExtractionResult>::Ok(std::move(res));
}

} // namespace nemc::byob
