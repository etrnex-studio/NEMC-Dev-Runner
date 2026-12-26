// SPDX-License-Identifier: Apache-2.0
// L0 atomic file I/O, extended-length Windows path conversion, and safe filename sanitization.
#pragma once

#include "nemc/common/types.hpp"

#include <cstddef>
#include <filesystem>
#include <string>
#include <string_view>

namespace nemc {

// Converts a UTF-8 path string to std::filesystem::path without Windows ACP mangling.
[[nodiscard]] inline std::filesystem::path Utf8ToHostPath(std::string_view utf8) {
    std::u8string u8;
    u8.reserve(utf8.size());
    for (const unsigned char c : utf8) {
        u8.push_back(static_cast<char8_t>(c));
    }
    return std::filesystem::path(u8);
}

// Converts a host filesystem path to a UTF-8 string safely on all locales.
[[nodiscard]] inline std::string HostPathToUtf8(const std::filesystem::path& path) {
    const std::u8string u8 = path.u8string();
    return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
}

// Converts a host filesystem path to a forward-slash UTF-8 string safely on all locales.
[[nodiscard]] inline std::string HostPathToGenericUtf8(const std::filesystem::path& path) {
    const std::u8string u8 = path.generic_u8string();
    return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
}

// Converts an absolute Windows path to extended-length (\\?\) form; returns empty on NUL/empty input.
[[nodiscard]] std::filesystem::path ToExtendedHostPath(const std::filesystem::path& path);

// Atomically replaces dst with src using MoveFileExW on Windows or std::filesystem::rename on POSIX.
[[nodiscard]] bool RenameFileAtomic(const std::filesystem::path& src,
                                    const std::filesystem::path& dst) noexcept;

// Writes content via a unique sibling temporary file and atomically replaces path.
[[nodiscard]] Result<void> AtomicWriteFile(const std::filesystem::path& path,
                                           std::string_view content);

// Reads a UTF-8 text file up to max_bytes.
[[nodiscard]] Result<std::string> ReadFileText(const std::filesystem::path& path,
                                               std::size_t max_bytes = 4U * 1024U * 1024U);

// Sanitizes a user or guest identifier into a safe single filename component (no traversal/slashes).
[[nodiscard]] std::string SanitizeFilenameComponent(std::string_view raw,
                                                    std::string_view fallback = "default");

} // namespace nemc
