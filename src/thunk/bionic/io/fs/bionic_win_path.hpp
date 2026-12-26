// SPDX-License-Identifier: Apache-2.0
// Windows extended-length (\\?\) path, single-syscall stat, UTF-8, and ENOENT cache helpers.
#pragma once

#include "nemc/common/atomic_file.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cwctype>
#include <filesystem>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_set>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <io.h>
#include <windows.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace nemc::thunk::bionic::detail {

inline bool HasParentTraversal(std::string_view norm) noexcept {
    std::size_t pos = 0;
    while (pos < norm.size()) {
        const std::size_t slash = norm.find('/', pos);
        const std::size_t len = (slash == std::string_view::npos) ? (norm.size() - pos) : (slash - pos);
        if (len == 2 && norm[pos] == '.' && norm[pos + 1] == '.') return true;
        if (slash == std::string_view::npos) break;
        pos = slash + 1;
    }
    return false;
}

inline std::filesystem::path Utf8ToHostPath(std::string_view utf8) {
    std::u8string u8;
    u8.reserve(utf8.size());
    for (unsigned char c : utf8) u8.push_back(static_cast<char8_t>(c));
    return std::filesystem::path(u8);
}

inline std::string HostPathToGenericUtf8(const std::filesystem::path& p) {
    const std::u8string u8 = p.generic_u8string();
    return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
}

inline std::string HostFilenameToUtf8(const std::filesystem::path& p) {
    const std::u8string u8 = p.filename().u8string();
    return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
}

inline std::filesystem::path StripExtendedPrefix(const std::filesystem::path& p) {
#ifdef _WIN32
    const std::wstring& w = p.native();
    if (w.rfind(L"\\\\?\\UNC\\", 0) == 0) return std::filesystem::path(L"\\\\" + w.substr(8));
    if (w.rfind(L"\\\\?\\", 0) == 0) return std::filesystem::path(w.substr(4));
#endif
    return p;
}

inline std::filesystem::path ToHostIoPath(const std::filesystem::path& p) {
    return nemc::ToExtendedHostPath(p);
}

inline bool IsValidHostStdioMode(const char* mode) noexcept {
    if (!mode || mode[0] == '\0') return false;
    const char first = mode[0];
    if (first != 'r' && first != 'w' && first != 'a') return false;
    for (const char* c = mode + 1; *c != '\0'; ++c) {
        if (*c != 'b' && *c != 't' && *c != '+' && *c != 'x' && *c != 'c' && *c != 'n') return false;
    }
    return true;
}

inline std::FILE* OpenHostStdioFile(const std::filesystem::path& p, const char* mode) noexcept {
    if (p.empty() || !IsValidHostStdioMode(mode)) return nullptr;
    const auto io_p = ToHostIoPath(p);
    if (io_p.empty()) return nullptr;
#ifdef _WIN32
    std::wstring wmode;
    for (const char* c = mode; *c != '\0'; ++c) wmode.push_back(static_cast<wchar_t>(*c));
    return ::_wfopen(io_p.c_str(), wmode.c_str());
#else
    return std::fopen(io_p.c_str(), mode);
#endif
}

inline std::int64_t HostStdioTell64(std::FILE* fp) noexcept {
#ifdef _WIN32
    return static_cast<std::int64_t>(::_ftelli64(fp));
#else
    return static_cast<std::int64_t>(::ftello(fp));
#endif
}

inline bool HostStdioSeek64(std::FILE* fp, std::int64_t off, int whence) noexcept {
#ifdef _WIN32
    return ::_fseeki64(fp, static_cast<__int64>(off), whence) == 0;
#else
    return ::fseeko(fp, static_cast<off_t>(off), whence) == 0;
#endif
}

struct HostFileEntry {
    enum class IoDir : std::uint8_t { None = 0, Read, Write };
    mutable std::mutex io_mu;
    std::FILE* fp = nullptr;
    std::filesystem::path host_path;
    std::string guest_posix_path;
    bool is_dir = false;
    bool owns_fp = true;
    bool read_only = false;
    bool is_synthetic_dir = false;
    std::uint32_t synthetic_mode = 0040755U;
    int open_flags = 0;
    IoDir last_dir = IoDir::None;

    ~HostFileEntry() {
        if (fp && owns_fp) std::fclose(fp);
    }

    void FlushIfWriteDirtyLocked() noexcept {
        if (fp && last_dir == IoDir::Write) {
            std::fflush(fp);
            last_dir = IoDir::None;
        }
    }

    std::int64_t ReadLocked(std::uint8_t* dst, std::size_t count, std::int64_t pread_off) noexcept {
        if (!fp) return -1;
        const std::int64_t saved = (pread_off >= 0) ? HostStdioTell64(fp) : 0;
        if (pread_off >= 0) { if (!HostStdioSeek64(fp, pread_off, SEEK_SET)) return -1; }
        else FlushIfWriteDirtyLocked();
        const std::size_t got = std::fread(dst, 1, count, fp);
        if (pread_off >= 0 && saved >= 0) { (void)HostStdioSeek64(fp, saved, SEEK_SET); last_dir = IoDir::None; }
        else last_dir = IoDir::Read;
        return static_cast<std::int64_t>(got);
    }

    std::int64_t WriteLocked(const std::uint8_t* src, std::size_t count, std::int64_t pwrite_off) noexcept {
        if (!fp || read_only) return -1;
        const std::int64_t saved = (pwrite_off >= 0) ? HostStdioTell64(fp) : 0;
        if (pwrite_off >= 0) { if (!HostStdioSeek64(fp, pwrite_off, SEEK_SET)) return -1; }
        else if (last_dir == IoDir::Read) (void)HostStdioSeek64(fp, 0, SEEK_CUR);
        const std::size_t put = std::fwrite(src, 1, count, fp);
        if (pwrite_off >= 0 && saved >= 0) { (void)HostStdioSeek64(fp, saved, SEEK_SET); last_dir = IoDir::None; }
        else last_dir = IoDir::Write;
        return static_cast<std::int64_t>(put);
    }

    bool SyncLocked() noexcept {
        if (is_dir || !fp) return true;
        std::fflush(fp);
        last_dir = IoDir::None;
#ifdef _WIN32
        const int os_fd = ::_fileno(fp);
        if (os_fd >= 0) (void)::_commit(os_fd);
#else
        const int os_fd = ::fileno(fp);
        if (os_fd >= 0) (void)::fsync(os_fd);
#endif
        return true;
    }

    bool TruncateLocked(std::int64_t length) noexcept {
        if (!fp || read_only || length < 0) return false;
        std::fflush(fp);
        last_dir = IoDir::None;
#ifdef _WIN32
        const int os_fd = ::_fileno(fp);
        return os_fd >= 0 && ::_chsize_s(os_fd, static_cast<__int64>(length)) == 0;
#else
        const int os_fd = ::fileno(fp);
        return os_fd >= 0 && ::ftruncate(os_fd, static_cast<off_t>(length)) == 0;
#endif
    }
};

struct HostPathStat {
    bool exists = false;
    bool is_dir = false;
    std::uint64_t size = 0;
    std::int64_t mtime_sec = 0;
};

// Single-syscall host stat (Win32 GetFileAttributesExW / POSIX ::stat).
inline HostPathStat StatHostPath(const std::filesystem::path& p) noexcept {
    HostPathStat out{};
#ifdef _WIN32
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    const auto io_p = ToHostIoPath(p);
    if (::GetFileAttributesExW(io_p.c_str(), GetFileExInfoStandard, &fad) == FALSE) return out;
    out.exists = true;
    out.is_dir = (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    out.size = out.is_dir ? 4096ULL
        : ((static_cast<std::uint64_t>(fad.nFileSizeHigh) << 32) | static_cast<std::uint64_t>(fad.nFileSizeLow));
    const std::uint64_t ft =
        (static_cast<std::uint64_t>(fad.ftLastWriteTime.dwHighDateTime) << 32) |
        static_cast<std::uint64_t>(fad.ftLastWriteTime.dwLowDateTime);
    constexpr std::uint64_t kWinToUnixEpoch100ns = 116444736000000000ULL;
    out.mtime_sec = (ft >= kWinToUnixEpoch100ns) ? static_cast<std::int64_t>((ft - kWinToUnixEpoch100ns) / 10000000ULL) : 0;
#else
    struct stat st{};
    if (::stat(p.c_str(), &st) != 0) return out;
    out.exists = true;
    out.is_dir = S_ISDIR(st.st_mode);
    out.size = out.is_dir ? 4096ULL : static_cast<std::uint64_t>(st.st_size);
    out.mtime_sec = static_cast<std::int64_t>(st.st_mtime);
#endif
    return out;
}

class EnoentCache {
public:
    static constexpr std::size_t kMaxEntries = 4096U;

    bool IsMissing(const std::filesystem::path& p) const {
        const std::string key = MakeKey(p);
        std::lock_guard lk(mu_);
        return missing_.contains(key);
    }

    void NoteMissing(const std::filesystem::path& p) {
        const std::string key = MakeKey(p);
        std::lock_guard lk(mu_);
        if (missing_.size() >= kMaxEntries) missing_.clear();
        missing_.insert(std::move(key));
    }

    void Invalidate(const std::filesystem::path& p) {
        const std::string key = MakeKey(p);
        std::lock_guard lk(mu_);
        missing_.erase(key);
    }

    void Clear() {
        std::lock_guard lk(mu_);
        missing_.clear();
    }

private:
    static std::string MakeKey(const std::filesystem::path& p) {
        std::string s = HostPathToGenericUtf8(p);
#ifdef _WIN32
        std::transform(s.begin(), s.end(), s.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
#endif
        return s;
    }

    mutable std::mutex mu_;
    std::unordered_set<std::string> missing_;
};

} // namespace nemc::thunk::bionic::detail
