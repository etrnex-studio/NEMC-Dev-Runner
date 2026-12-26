// SPDX-License-Identifier: Apache-2.0
// Implements L0 crash-safe atomic file writes, text reads, and filename component sanitization.
#include "nemc/common/atomic_file.hpp"

#include <atomic>
#include <cctype>
#include <cwctype>
#include <fstream>
#include <system_error>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace nemc {

namespace {

std::uint64_t CurrentPid() noexcept {
#ifdef _WIN32
    return static_cast<std::uint64_t>(::GetCurrentProcessId());
#else
    return static_cast<std::uint64_t>(::getpid());
#endif
}

} // namespace

std::filesystem::path ToExtendedHostPath(const std::filesystem::path& path) {
    if (path.empty()) return {};
#ifdef _WIN32
    const std::wstring& raw = path.native();
    if (raw.find(L'\0') != std::wstring::npos) return {};
    std::wstring w = path.lexically_normal().make_preferred().native();
    while (w.size() > 3U && w.back() == L'\\' && w[w.size() - 2U] != L':') {
        w.pop_back();
    }
    if (w.empty()) return {};
    if (w.rfind(L"\\\\?\\", 0) == 0) return std::filesystem::path(std::move(w));
    if (w.size() >= 3U && std::iswalpha(w[0]) != 0 && w[1] == L':' && w[2] == L'\\') {
        return std::filesystem::path(L"\\\\?\\" + w);
    }
    if (w.size() >= 2U && w[0] == L'\\' && w[1] == L'\\') {
        return std::filesystem::path(L"\\\\?\\UNC\\" + w.substr(2));
    }
    return std::filesystem::path(std::move(w));
#else
    const std::string& raw = path.native();
    if (raw.find('\0') != std::string::npos) return {};
    return path;
#endif
}

bool RenameFileAtomic(const std::filesystem::path& src,
                      const std::filesystem::path& dst) noexcept {
    if (src.empty() || dst.empty()) return false;
    std::error_code ec;
    if (dst.has_parent_path()) {
        std::filesystem::create_directories(ToExtendedHostPath(dst.parent_path()), ec);
    }
    const auto src_io = ToExtendedHostPath(src);
    const auto dst_io = ToExtendedHostPath(dst);
    if (src_io.empty() || dst_io.empty()) return false;
#ifdef _WIN32
    if (::MoveFileExW(src_io.c_str(), dst_io.c_str(),
                      MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != FALSE) {
        return true;
    }
#endif
    std::filesystem::rename(src_io, dst_io, ec);
    return !ec;
}

Result<void> AtomicWriteFile(const std::filesystem::path& path, std::string_view content) {
    if (path.empty()) return Result<void>::Err("AtomicWriteFile: empty path");
    std::error_code ec;
    if (path.has_parent_path()) {
        std::filesystem::create_directories(ToExtendedHostPath(path.parent_path()), ec);
        if (ec) {
            return Result<void>::Err("AtomicWriteFile: failed to create parent dir for " + HostPathToUtf8(path));
        }
    }
    static std::atomic<std::uint64_t> seq{1};
    const std::string suffix = ".tmp." + std::to_string(CurrentPid()) + "." +
                               std::to_string(seq.fetch_add(1, std::memory_order_relaxed));
    std::filesystem::path tmp_path = path;
    tmp_path += suffix;
    const auto tmp_io = ToExtendedHostPath(tmp_path);
    if (tmp_io.empty()) return Result<void>::Err("AtomicWriteFile: invalid path");

    {
        std::ofstream ofs(tmp_io, std::ios::binary | std::ios::trunc);
        if (!ofs) {
            return Result<void>::Err("AtomicWriteFile: failed to open temp file " + HostPathToUtf8(tmp_path));
        }
        if (!content.empty()) {
            ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
        }
        ofs.flush();
        if (!ofs) {
            ofs.close();
            std::filesystem::remove(tmp_io, ec);
            return Result<void>::Err("AtomicWriteFile: write failed for " + HostPathToUtf8(tmp_path));
        }
    }

    if (!RenameFileAtomic(tmp_path, path)) {
        std::filesystem::remove(tmp_io, ec);
        return Result<void>::Err("AtomicWriteFile: atomic rename failed for " + HostPathToUtf8(path));
    }
    return Result<void>::Ok();
}

Result<std::string> ReadFileText(const std::filesystem::path& path, std::size_t max_bytes) {
    if (path.empty()) return Result<std::string>::Err("ReadFileText: empty path");
    const auto io_path = ToExtendedHostPath(path);
    if (io_path.empty()) return Result<std::string>::Err("ReadFileText: invalid path");
    std::error_code ec;
    const auto sz = std::filesystem::file_size(io_path, ec);
    if (ec) return Result<std::string>::Err("ReadFileText: file not found: " + HostPathToUtf8(path));
    if (sz > max_bytes) {
        return Result<std::string>::Err("ReadFileText: file exceeds size limit: " + HostPathToUtf8(path));
    }
    std::ifstream ifs(io_path, std::ios::binary);
    if (!ifs) return Result<std::string>::Err("ReadFileText: failed to open: " + HostPathToUtf8(path));
    std::string out(static_cast<std::size_t>(sz), '\0');
    if (sz > 0 && !ifs.read(out.data(), static_cast<std::streamsize>(sz))) {
        return Result<std::string>::Err("ReadFileText: truncated read: " + HostPathToUtf8(path));
    }
    return Result<std::string>::Ok(std::move(out));
}

std::string SanitizeFilenameComponent(std::string_view raw, std::string_view fallback) {
    std::string out;
    out.reserve(std::min<std::size_t>(raw.size(), 96U));
    bool has_non_dot = false;
    for (const char c : raw) {
        if (out.size() >= 96U) break;
        const unsigned char uc = static_cast<unsigned char>(c);
        if (std::isalnum(uc) != 0 || c == '_' || c == '-' || c == '.') {
            if (c != '.') has_non_dot = true;
            out.push_back(c);
        } else {
            out.push_back('_');
            has_non_dot = true;
        }
    }
    if (out.empty() || !has_non_dot || out == "." || out == "..") {
        return std::string(fallback.empty() ? "default" : fallback);
    }
    return out;
}

} // namespace nemc
