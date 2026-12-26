// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "nemc/common/types.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace nemc::byob {

struct ZipEntryInfo {
    std::string name;
    std::uint16_t compression_method = 0; // 0 = stored, 8 = deflate
    std::uint32_t crc32 = 0;
    std::uint64_t compressed_size = 0;
    std::uint64_t uncompressed_size = 0;
    std::uint64_t local_header_offset = 0;
};

struct ApkInspection {
    std::filesystem::path apk_path;
    std::uint64_t total_entries = 0;
    bool has_manifest = false;
    bool has_signature_cert = false;
    bool has_arm64_libminecraftpe = false;
    std::uint64_t asset_file_count = 0;
    std::uint64_t asset_total_bytes = 0;
    std::vector<ZipEntryInfo> arm64_libs;
};

struct ExtractedLibrary {
    std::string name;               // e.g. "libminecraftpe.so"
    std::filesystem::path disk_path;
    std::uint64_t size_bytes = 0;
    std::uint32_t crc32 = 0;
};

struct ExtractionResult {
    std::filesystem::path cache_dir;
    std::filesystem::path lib_dir;
    std::vector<ExtractedLibrary> libraries;
};

// Phase-1 core library closure rooted at libminecraftpe.so (verified against dev_launcher 3.11.100).
inline constexpr const char* kPhase1CoreLibs[] = {
    "libminecraftpe.so",
    "libPlayFabMultiplayer.so",
    "libPhysX.so",
    "libPhysXCommon.so",
    "libPhysXCooking.so",
    "libPhysXFoundation.so",
    "libfmod.so",
    "libHttpClient.Android.so",
    "libc++_shared.so",
};

class ApkExtractor {
public:
    // Read-only ZIP / ZIP64 Central Directory scan of a user-supplied APK.
    [[nodiscard]] static Result<ApkInspection> Inspect(const std::filesystem::path& apk_path);

    // Extracts a single entry from an APK into memory (supports STORED and DEFLATE).
    [[nodiscard]] static Result<std::vector<std::uint8_t>> ReadEntry(
        const std::filesystem::path& apk_path,
        const ZipEntryInfo& entry);

    // Extracts only the Phase-1 core arm64-v8a libraries into cache_root/apks/<stem>_<crc8>/lib/arm64-v8a/
    // with CRC32-verified reuse (skips re-extraction if cached file size & CRC match).
    [[nodiscard]] static Result<ExtractionResult> ExtractPhase1CoreLibs(
        const std::filesystem::path& apk_path,
        const std::filesystem::path& cache_root);

    [[nodiscard]] static std::uint32_t ComputeCrc32(const std::uint8_t* data, std::size_t size) noexcept;
    [[nodiscard]] static std::uint32_t ComputeApkBucketCrc32(const ApkInspection& inspection) noexcept;
};

} // namespace nemc::byob
