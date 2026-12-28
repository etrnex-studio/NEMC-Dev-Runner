// SPDX-License-Identifier: Apache-2.0
// Windows extended-length (\\?\) path, single-syscall stat, UTF-8, and ENOENT cache helpers.
// nemc-size-exempt: cohesive Win32 extended-path, overlapped FILE*/ReOpenFile I/O, stat, and ENOENT helpers
#pragma once

#include "nemc/common/atomic_file.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cwctype>
#include <filesystem>
#include <mutex>
#include <shared_mutex>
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
    mutable std::shared_mutex io_mu;
    std::FILE* fp = nullptr;
#ifdef _WIN32
    HANDLE overlapped_handle = INVALID_HANDLE_VALUE;
    bool overlapped_open_failed = false;
#endif
    std::filesystem::path host_path;
    std::string guest_posix_path;
    bool is_dir = false;
    bool owns_fp = true;
    bool read_only = false;
    bool can_overlapped_pread = false;
    bool can_overlapped_pwrite = false;
    bool is_synthetic_dir = false;
    std::uint32_t synthetic_mode = 0040755U;
    int open_flags = 0;
    IoDir last_dir = IoDir::None;

    ~HostFileEntry() { CloseHandlesLocked(); }

    void CloseHandlesLocked() noexcept {
        if (fp) {
            if (owns_fp) std::fclose(fp);
            fp = nullptr;
        }
#ifdef _WIN32
        if (overlapped_handle != INVALID_HANDLE_VALUE) {
            ::CloseHandle(overlapped_handle);
            overlapped_handle = INVALID_HANDLE_VALUE;
        }
#endif
    }

    void FlushIfWriteDirtyLocked() noexcept {
        if (fp && last_dir == IoDir::Write) {
            std::fflush(fp);
            last_dir = IoDir::None;
        }
    }

#ifdef _WIN32
    struct ThreadOverlappedEvent {
        HANDLE ev = nullptr;
        ThreadOverlappedEvent() noexcept : ev(::CreateEventW(nullptr, TRUE, FALSE, nullptr)) {}
        ~ThreadOverlappedEvent() { if (ev) ::CloseHandle(ev); }
        ThreadOverlappedEvent(const ThreadOverlappedEvent&) = delete;
        ThreadOverlappedEvent& operator=(const ThreadOverlappedEvent&) = delete;
    };

    template <bool IsWrite>
    static std::int64_t OverlappedTransferAt(HANDLE h,
                                             void* buf,
                                             std::size_t count,
                                             std::uint64_t offset) noexcept {
        if (count == 0) return 0;
        thread_local ThreadOverlappedEvent tls_ev;
        if (!tls_ev.ev) return -2;
        auto* bytes = static_cast<std::uint8_t*>(buf);
        std::size_t total = 0;
        while (total < count) {
            const DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(count - total, 0x40000000ULL));
            OVERLAPPED ov{};
            const std::uint64_t cur_off = offset + total;
            ov.Offset = static_cast<DWORD>(cur_off & 0xFFFFFFFFULL);
            ov.OffsetHigh = static_cast<DWORD>(cur_off >> 32);
            ov.hEvent = tls_ev.ev;
            DWORD done = 0;
            const BOOL ok = [&]() noexcept {
                if constexpr (IsWrite) return ::WriteFile(h, bytes + total, chunk, nullptr, &ov);
                else return ::ReadFile(h, bytes + total, chunk, nullptr, &ov);
            }();
            if (ok != FALSE) {
                if (::GetOverlappedResult(h, &ov, &done, FALSE) == FALSE) {
                    if constexpr (!IsWrite) { if (::GetLastError() == ERROR_HANDLE_EOF) break; }
                    return (total > 0) ? static_cast<std::int64_t>(total) : -1;
                }
            } else {
                const DWORD err = ::GetLastError();
                if (err == ERROR_IO_PENDING) {
                    if (::GetOverlappedResult(h, &ov, &done, TRUE) == FALSE) {
                        const DWORD oerr = ::GetLastError();
                        if (!HasOverlappedIoCompleted(&ov)) {
                            (void)::CancelIoEx(h, &ov);
                            DWORD cancel_done = 0;
                            (void)::GetOverlappedResult(h, &ov, &cancel_done, TRUE);
                            return (total > 0) ? static_cast<std::int64_t>(total) : -1;
                        }
                        if constexpr (!IsWrite) { if (oerr == ERROR_HANDLE_EOF) break; }
                        return (total > 0) ? static_cast<std::int64_t>(total) : -1;
                    }
                } else {
                    if constexpr (!IsWrite) { if (err == ERROR_HANDLE_EOF) break; }
                    return (total > 0) ? static_cast<std::int64_t>(total) : -1;
                }
            }
            if (done == 0) break;
            total += static_cast<std::size_t>(done);
            if (done < chunk) break;
        }
        return static_cast<std::int64_t>(total);
    }

    bool SyncStdioBeforeOverlappedLocked(bool for_write) noexcept {
        if (!fp) return false;
        if (last_dir == IoDir::Write) {
            if (std::fflush(fp) != 0) return false;
            last_dir = IoDir::None;
        } else if (for_write && last_dir == IoDir::Read) {
            if (!HostStdioSeek64(fp, 0, SEEK_CUR)) return false;
            last_dir = IoDir::None;
        }
        return true;
    }

    bool EnsureOverlappedHandleLocked() noexcept {
        if (overlapped_handle != INVALID_HANDLE_VALUE) return true;
        if (overlapped_open_failed) return false;
        DWORD access = 0;
        if (can_overlapped_pread) access |= GENERIC_READ;
        if (can_overlapped_pwrite && !read_only) access |= GENERIC_WRITE;
        if (access == 0) { overlapped_open_failed = true; return false; }

        HANDLE h = INVALID_HANDLE_VALUE;
        if (fp) {
            const int os_fd = ::_fileno(fp);
            if (os_fd >= 0) {
                const std::intptr_t raw_h = ::_get_osfhandle(os_fd);
                if (raw_h != -1 && raw_h != -2) {
                    // ReOpenFile opens a fresh overlapped handle to the exact same underlying file object,
                    // remaining immune to concurrent rename/unlink on host_path.
                    h = ::ReOpenFile(
                        reinterpret_cast<HANDLE>(raw_h), access,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        FILE_FLAG_OVERLAPPED | FILE_FLAG_RANDOM_ACCESS);
                }
            }
        }
        if (h == INVALID_HANDLE_VALUE) {
            std::filesystem::path io_p;
            try {
                io_p = ToHostIoPath(host_path);
            } catch (...) {
                overlapped_open_failed = true;
                return false;
            }
            if (io_p.empty()) { overlapped_open_failed = true; return false; }
            h = ::CreateFileW(
                io_p.c_str(), access,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr, OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED | FILE_FLAG_RANDOM_ACCESS,
                nullptr);
        }
        if (h == INVALID_HANDLE_VALUE) { overlapped_open_failed = true; return false; }
        overlapped_handle = h;
        return true;
    }

    // Concurrent lock-free positioned I/O on a dedicated FILE_FLAG_OVERLAPPED handle (never moves fp cursor).
    // Returns >= 0 on success, -1 on I/O error, -2 to fall back to the FILE* path.
    template <bool IsWrite>
    std::int64_t TryOverlappedAt(void* buf, std::size_t count, std::int64_t off) noexcept {
        if (off < 0) return -2;
        if constexpr (IsWrite) { if (!can_overlapped_pwrite || read_only) return -2; }
        else { if (!can_overlapped_pread) return -2; }
        if (count == 0) { std::shared_lock lk(io_mu); return fp ? 0 : -1; }
        auto dir_ready = [&]() noexcept -> bool {
            if constexpr (IsWrite) return last_dir == IoDir::None;
            else return last_dir != IoDir::Write;
        };
        {
            std::shared_lock lk(io_mu);
            if (!fp) return -1;
            if (dir_ready() && overlapped_handle != INVALID_HANDLE_VALUE) {
                return OverlappedTransferAt<IsWrite>(overlapped_handle, buf, count, static_cast<std::uint64_t>(off));
            }
            if (overlapped_open_failed) return -2;
        }
        {
            std::unique_lock lk(io_mu);
            if (!fp) return -1;
            if (!SyncStdioBeforeOverlappedLocked(IsWrite) || !EnsureOverlappedHandleLocked()) return -2;
        }
        std::shared_lock lk(io_mu);
        if (!fp) return -1;
        if (overlapped_handle == INVALID_HANDLE_VALUE || !dir_ready()) return -2;
        return OverlappedTransferAt<IsWrite>(overlapped_handle, buf, count, static_cast<std::uint64_t>(off));
    }
#endif

    std::int64_t Read(std::uint8_t* dst, std::size_t count, std::int64_t pread_off) noexcept {
#ifdef _WIN32
        if (pread_off >= 0 && can_overlapped_pread) {
            const std::int64_t r = TryOverlappedAt<false>(dst, count, pread_off);
            if (r != -2) return r;
        }
#endif
        std::unique_lock lk(io_mu);
        return ReadLocked(dst, count, pread_off);
    }

    std::int64_t Write(const std::uint8_t* src, std::size_t count, std::int64_t pwrite_off) noexcept {
#ifdef _WIN32
        if (pwrite_off >= 0 && can_overlapped_pwrite && !read_only) {
            const std::int64_t r = TryOverlappedAt<true>(const_cast<std::uint8_t*>(src), count, pwrite_off);
            if (r != -2) return r;
        }
#endif
        std::unique_lock lk(io_mu);
        return WriteLocked(src, count, pwrite_off);
    }

    std::int64_t ReadLocked(std::uint8_t* dst, std::size_t count, std::int64_t pread_off) noexcept {
        if (!fp) return -1;
        if (count == 0) return 0;
        const std::int64_t saved = (pread_off >= 0) ? HostStdioTell64(fp) : 0;
        if (pread_off >= 0) { if (!HostStdioSeek64(fp, pread_off, SEEK_SET)) return -1; }
        else FlushIfWriteDirtyLocked();
        const std::size_t got = std::fread(dst, 1, count, fp);
        if (pread_off >= 0 && saved >= 0) { (void)HostStdioSeek64(fp, saved, SEEK_SET); last_dir = IoDir::None; }
        else last_dir = IoDir::Read;
        return static_cast<std::int64_t>(got);
    }

    std::int64_t WriteLocked(const std::uint8_t* src, std::size_t count, std::int64_t pwrite_off) noexcept {
        if (!fp || read_only || (open_flags & 3) == 0) return -1;
        if (count == 0) return 0;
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

#ifdef _WIN32
inline HostPathStat HostPathStatFromWin32Attrs(const WIN32_FILE_ATTRIBUTE_DATA& fad) noexcept {
    HostPathStat out{};
    out.exists = true;
    out.is_dir = (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    out.size = out.is_dir ? 4096ULL
        : ((static_cast<std::uint64_t>(fad.nFileSizeHigh) << 32) | static_cast<std::uint64_t>(fad.nFileSizeLow));
    const std::uint64_t ft =
        (static_cast<std::uint64_t>(fad.ftLastWriteTime.dwHighDateTime) << 32) |
        static_cast<std::uint64_t>(fad.ftLastWriteTime.dwLowDateTime);
    constexpr std::uint64_t kWinToUnixEpoch100ns = 116444736000000000ULL;
    out.mtime_sec = (ft >= kWinToUnixEpoch100ns)
        ? static_cast<std::int64_t>((ft - kWinToUnixEpoch100ns) / 10000000ULL)
        : 0;
    return out;
}
#endif

// Single-syscall host stat (Win32 GetFileAttributesExW / POSIX ::stat).
inline HostPathStat StatHostPath(const std::filesystem::path& p) noexcept {
    HostPathStat out{};
#ifdef _WIN32
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    const auto io_p = ToHostIoPath(p);
    if (::GetFileAttributesExW(io_p.c_str(), GetFileExInfoStandard, &fad) == FALSE) return out;
    return HostPathStatFromWin32Attrs(fad);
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
        std::shared_lock lk(mu_);
        return missing_.contains(key);
    }

    void NoteMissing(const std::filesystem::path& p) {
        const std::string key = MakeKey(p);
        std::unique_lock lk(mu_);
        if (missing_.size() >= kMaxEntries) missing_.clear();
        missing_.insert(std::move(key));
    }

    void Invalidate(const std::filesystem::path& p) {
        const std::string key = MakeKey(p);
        std::unique_lock lk(mu_);
        missing_.erase(key);
    }

    void Clear() {
        std::unique_lock lk(mu_);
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

    mutable std::shared_mutex mu_;
    std::unordered_set<std::string> missing_;
};

} // namespace nemc::thunk::bionic::detail
