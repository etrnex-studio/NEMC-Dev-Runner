// SPDX-License-Identifier: Apache-2.0
// Private ZIP/ZIP64 Central Directory parser interface and LE binary readers for L1:byob.
#pragma once

#include "nemc/byob/apk_extractor.hpp"
#include "nemc/common/types.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <vector>

namespace nemc::byob::detail {

inline constexpr std::uint32_t kSigLocalHeader  = 0x04034B50U;
inline constexpr std::uint32_t kSigCentralDir   = 0x02014B50U;
inline constexpr std::uint32_t kSigEocd         = 0x06054B50U;
inline constexpr std::uint32_t kSigZip64Locator = 0x07064B50U;
inline constexpr std::uint32_t kSigZip64Eocd    = 0x06064B50U;

inline std::uint16_t ReadU16LE(const std::uint8_t* p) noexcept {
    return static_cast<std::uint16_t>(p[0] | (static_cast<std::uint16_t>(p[1]) << 8));
}

inline std::uint32_t ReadU32LE(const std::uint8_t* p) noexcept {
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) |
           (static_cast<std::uint32_t>(p[3]) << 24);
}

inline std::uint64_t ReadU64LE(const std::uint8_t* p) noexcept {
    return static_cast<std::uint64_t>(ReadU32LE(p)) |
           (static_cast<std::uint64_t>(ReadU32LE(p + 4)) << 32);
}

inline bool RangeWithin(std::uint64_t offset, std::uint64_t len, std::uint64_t limit) noexcept {
    return offset <= limit && len <= (limit - offset);
}

[[nodiscard]] bool ReadFileAt(std::ifstream& f, std::uint64_t offset, std::uint8_t* dst, std::size_t len);
[[nodiscard]] bool IsSafeZipRelativePath(std::string_view name) noexcept;
[[nodiscard]] std::string_view NormalizeZipAssetPathView(std::string_view raw_path,
                                                         char* stack_buf,
                                                         std::size_t stack_cap,
                                                         std::string& heap_fallback);
[[nodiscard]] Result<std::vector<ZipEntryInfo>> ParseZipCentralDirectory(const std::filesystem::path& apk_path);

} // namespace nemc::byob::detail
