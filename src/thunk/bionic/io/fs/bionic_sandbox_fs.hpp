// SPDX-License-Identifier: Apache-2.0
// Private sandboxed host file descriptor table with CRT-safe opens, virtual mounts, and 64-bit I/O.
#pragma once

#include "thunk/bionic/io/fs/bionic_path_resolver.hpp"
#include "thunk/bionic/io/mount/bionic_overlay_mounts.hpp"

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace nemc::thunk::bionic::detail {

class SandboxFs {
public:
    static constexpr int kMinSandboxFd = 4000;
    static bool IsValidStdioMode(const char* mode) noexcept { return IsValidHostStdioMode(mode); }
    static std::FILE* OpenHostFile(const std::filesystem::path& p, const char* mode) noexcept {
        return OpenHostStdioFile(p, mode);
    }
    static std::int64_t Tell64(std::FILE* fp) noexcept { return HostStdioTell64(fp); }
    static bool Seek64(std::FILE* fp, std::int64_t off, int whence) noexcept {
        return HostStdioSeek64(fp, off, whence);
    }

    void SetRoot(const std::filesystem::path& root) {
        std::unique_lock lk(mu_);
        enoent_.Clear();
        if (root.empty()) {
            sandbox_root_.clear();
            sandbox_root_lc_.clear();
            return;
        }
        std::error_code ec;
        const auto io_root = ToHostIoPath(root);
        std::filesystem::create_directories(io_root, ec);
        sandbox_root_ = StripExtendedPrefix(std::filesystem::weakly_canonical(io_root, ec));
        if (ec) sandbox_root_ = StripExtendedPrefix(root.lexically_normal());
        sandbox_root_lc_ = NormalizePathForCompare(HostPathToGenericUtf8(sandbox_root_));
    }

    void SetVirtualMounts(std::vector<VirtualDirMount> mounts) {
        auto table = std::make_shared<OverlayMountTable>();
        table->SetMounts(std::move(mounts));
        std::unique_lock lk(mu_);
        enoent_.Clear();
        overlays_ = std::move(table);
    }

    EnoentCache& enoent_cache() noexcept { return enoent_; }
    const EnoentCache& enoent_cache() const noexcept { return enoent_; }

    void InvalidateEnoentPath(const std::filesystem::path& host_path) {
        std::filesystem::path cur = host_path;
        while (!cur.empty()) {
            enoent_.Invalidate(cur);
            auto parent = cur.parent_path();
            if (parent == cur) break;
            cur = std::move(parent);
        }
    }

    bool ResolvePathDetailed(const std::string& guest_path,
                             ResolvedFsPath& out,
                             bool need_guest_posix = false) const {
        out = {};
        std::filesystem::path root;
        std::string root_lc;
        std::shared_ptr<const OverlayMountTable> overlays;
        {
            std::shared_lock lk(mu_);
            root = sandbox_root_;
            root_lc = sandbox_root_lc_;
            overlays = overlays_;
        }
        std::string norm;
        if (!NormalizeGuestPosixPath(guest_path, norm)) return false;

        if (overlays && !overlays->Empty() && norm[0] == '/') {
            const std::string canon = CanonicalizeGuestOverlayPosix(norm);
            if (overlays->TryResolve(canon, out, &enoent_)) {
                if (out.kind == ResolvedPathKind::None) return false;
                if (out.kind == ResolvedPathKind::VirtualAncestorDir && !root.empty() && !root_lc.empty()) {
                    std::filesystem::path sb_host;
                    if (ResolveNormalizedSandboxHostPath(root, root_lc, canon, sb_host)) {
                        out.host_path = std::move(sb_host);
                    }
                }
                return true;
            }
        }
        std::filesystem::path host_p;
        if (root.empty() || !ResolveNormalizedSandboxHostPath(root, root_lc, norm, host_p)) return false;
        out.kind = ResolvedPathKind::SandboxPath;
        out.host_path = std::move(host_p);
        if (need_guest_posix) {
            (void)HostPathToCanonicalGuestPosix(root_lc, out.host_path, out.canonical_guest_path);
        }
        return true;
    }

    bool ResolvePath(const std::string& guest_path, std::filesystem::path& out_host) const {
        ResolvedFsPath res;
        if (!ResolvePathDetailed(guest_path, res) || res.host_path.empty()) return false;
        out_host = std::move(res.host_path);
        return true;
    }

    std::vector<std::string> CollectVirtualChildDirs(std::string_view canon_guest) const {
        std::shared_ptr<const OverlayMountTable> overlays;
        {
            std::shared_lock lk(mu_);
            overlays = overlays_;
        }
        return overlays ? overlays->CollectDirectVirtualChildDirs(canon_guest) : std::vector<std::string>{};
    }

    bool ResolveRealpathGuest(const std::string& guest_path, std::string& out_guest_posix) const {
        std::string root_lc;
        std::shared_ptr<const OverlayMountTable> overlays;
        {
            std::shared_lock lk(mu_);
            root_lc = sandbox_root_lc_;
            overlays = overlays_;
        }
        std::string norm;
        if (!NormalizeGuestPosixPath(guest_path, norm)) return false;
        if (norm[0] != '/' && overlays && !overlays->Empty() &&
            overlays->HostPathToGuestPosix(Utf8ToHostPath(norm), out_guest_posix)) {
            return true;
        }
        ResolvedFsPath res;
        if (!ResolvePathDetailed(guest_path, res)) return false;
        if (res.kind == ResolvedPathKind::OverlayFileOrDir && overlays &&
            overlays->HostPathToGuestPosix(res.host_path, out_guest_posix)) {
            return true;
        }
        if (res.kind == ResolvedPathKind::SyntheticReadOnlyDir || res.kind == ResolvedPathKind::VirtualAncestorDir) {
            out_guest_posix = res.canonical_guest_path;
            return !out_guest_posix.empty();
        }
        return !root_lc.empty() && HostPathToCanonicalGuestPosix(root_lc, res.host_path, out_guest_posix);
    }

    bool ResolveAtDetailed(int dirfd,
                           const std::string& guest_path,
                           ResolvedFsPath& out,
                           bool need_guest_posix = false) const {
        if (dirfd == -100 || guest_path.empty() || guest_path[0] == '/' ||
            (guest_path.size() >= 2 && guest_path[1] == ':')) {
            return ResolvePathDetailed(guest_path, out, need_guest_posix);
        }
        auto entry = LookupEntry(dirfd);
        if (!entry) return ResolvePathDetailed(guest_path, out, need_guest_posix);
        if (!entry->guest_posix_path.empty()) {
            return ResolvePathDetailed(entry->guest_posix_path + "/" + guest_path, out, need_guest_posix);
        }
        return ResolvePathDetailed(
            HostPathToGenericUtf8(entry->host_path / Utf8ToHostPath(guest_path)), out, need_guest_posix);
    }

    bool ResolveAt(int dirfd, const std::string& guest_path, std::filesystem::path& out_host) const {
        ResolvedFsPath res;
        if (!ResolveAtDetailed(dirfd, guest_path, res) || res.host_path.empty()) return false;
        out_host = std::move(res.host_path);
        return true;
    }

    int OpenResolved(const ResolvedFsPath& res, int flags, int& out_errno) {
        if (res.read_only && OpenFlagsRequestWrite(flags)) { out_errno = kPosixErofs; return -1; }
        if (res.kind == ResolvedPathKind::SyntheticReadOnlyDir ||
            (res.kind == ResolvedPathKind::VirtualAncestorDir && !StatHostPath(res.host_path).exists)) {
            if ((flags & 3) != 0) { out_errno = 21; return -1; }
            auto entry = std::make_shared<HostFileEntry>();
            entry->host_path = res.host_path;
            entry->guest_posix_path = res.canonical_guest_path;
            entry->is_dir = true;
            entry->owns_fp = false;
            entry->read_only = res.read_only;
            entry->is_synthetic_dir = true;
            entry->synthetic_mode = (res.kind == ResolvedPathKind::SyntheticReadOnlyDir) ? 0040555U : 0040755U;
            entry->open_flags = flags;
            return InsertEntry(std::move(entry));
        }
        const bool use_enoent = (res.kind == ResolvedPathKind::SandboxPath) ||
                                (res.kind == ResolvedPathKind::OverlayFileOrDir && res.read_only);
        const HostPathStat* cached_stat = (res.read_only && res.has_cached_stat) ? &res.cached_stat : nullptr;
        return OpenHostInternal(res.host_path, res.canonical_guest_path, res.read_only,
                                use_enoent, flags, out_errno, cached_stat);
    }

    int Open(const std::filesystem::path& host_path, int flags, int& out_errno) {
        return OpenHostInternal(host_path, {}, false, true, flags, out_errno);
    }

    int RegisterBorrowedStream(std::FILE* fp, const std::filesystem::path& host_path, bool read_only = false) {
        auto entry = std::make_shared<HostFileEntry>();
        entry->fp = fp; entry->host_path = host_path; entry->is_dir = false;
        entry->owns_fp = false; entry->read_only = read_only; entry->open_flags = read_only ? 0 : 2;
        return InsertEntry(std::move(entry));
    }

    int DuplicateFd(int fd, int& out_errno) {
        auto entry = LookupEntry(fd);
        if (!entry) { out_errno = 9; return -1; }
        { std::unique_lock iolk(entry->io_mu); entry->FlushIfWriteDirtyLocked(); }
        if (entry->is_synthetic_dir) {
            auto copy = std::make_shared<HostFileEntry>();
            copy->host_path = entry->host_path;
            copy->guest_posix_path = entry->guest_posix_path;
            copy->is_dir = true;
            copy->owns_fp = false;
            copy->read_only = entry->read_only;
            copy->is_synthetic_dir = true;
            copy->synthetic_mode = entry->synthetic_mode;
            copy->open_flags = entry->open_flags & ~(0x40 | 0x80 | 0x200);
            return InsertEntry(std::move(copy));
        }
        const int flags = entry->open_flags & ~(0x40 | 0x80 | 0x200);
        return OpenHostInternal(entry->host_path, entry->guest_posix_path, entry->read_only, !entry->read_only,
                                entry->is_dir ? 0 : flags, out_errno);
    }

    bool Has(int fd) const {
        if (fd < kMinSandboxFd) return false;
        std::shared_lock lk(mu_);
        return files_.contains(fd);
    }

    bool IsReadOnlyFd(int fd) const {
        auto entry = LookupEntry(fd);
        return entry && entry->read_only;
    }

    bool TryRead(int fd, std::uint8_t* dst, std::size_t count, std::int64_t pread_off, std::int64_t& out_got) {
        auto entry = LookupEntry(fd);
        if (!entry) return false;
        out_got = entry->Read(dst, count, pread_off);
        return true;
    }

    std::int64_t Read(int fd, std::uint8_t* dst, std::size_t count, std::int64_t pread_off = -1) {
        std::int64_t got = -1;
        return TryRead(fd, dst, count, pread_off, got) ? got : -1;
    }

    bool TryWrite(int fd, const std::uint8_t* src, std::size_t count, std::int64_t pwrite_off,
                  std::int64_t& out_put, bool& out_read_only) {
        auto entry = LookupEntry(fd);
        if (!entry) return false;
        out_read_only = entry->read_only;
        if (entry->read_only) { out_put = -1; return true; }
        out_put = entry->Write(src, count, pwrite_off);
        return true;
    }

    std::int64_t Write(int fd, const std::uint8_t* src, std::size_t count, std::int64_t pwrite_off = -1) {
        std::int64_t put = -1;
        bool ro = false;
        return (TryWrite(fd, src, count, pwrite_off, put, ro) && !ro) ? put : -1;
    }

    bool TrySeek(int fd, std::int64_t off, int whence, std::int64_t& out_pos) {
        auto entry = LookupEntry(fd);
        if (!entry) return false;
        if (whence < 0 || whence > 2) { out_pos = -1; return true; }
        std::unique_lock iolk(entry->io_mu);
        if (!entry->fp || !Seek64(entry->fp, off, whence)) { out_pos = -1; return true; }
        entry->last_dir = HostFileEntry::IoDir::None;
        out_pos = Tell64(entry->fp);
        return true;
    }

    std::int64_t Seek(int fd, std::int64_t off, int whence) {
        std::int64_t pos = -1;
        return TrySeek(fd, off, whence, pos) ? pos : -1;
    }

    bool Sync(int fd) {
        auto entry = LookupEntry(fd);
        if (!entry) return false;
        std::unique_lock iolk(entry->io_mu);
        return entry->SyncLocked();
    }

    bool TruncateFd(int fd, std::int64_t length) {
        auto entry = LookupEntry(fd);
        if (!entry || entry->read_only) return false;
        std::unique_lock iolk(entry->io_mu);
        return entry->TruncateLocked(length);
    }

    bool StatFdDetailed(int fd, std::filesystem::path& out_path, bool& out_is_synthetic,
                        std::uint32_t& out_synthetic_mode, std::string& out_guest_key) const {
        auto entry = LookupEntry(fd);
        if (!entry) return false;
        { std::unique_lock iolk(entry->io_mu); entry->FlushIfWriteDirtyLocked(); }
        out_path = entry->host_path;
        out_is_synthetic = entry->is_synthetic_dir;
        out_synthetic_mode = entry->synthetic_mode;
        out_guest_key = entry->guest_posix_path;
        return true;
    }

    bool StatFd(int fd, std::filesystem::path& out_path) const {
        bool syn = false;
        std::uint32_t mode = 0;
        std::string gkey;
        return StatFdDetailed(fd, out_path, syn, mode, gkey);
    }

    bool Close(int fd) {
        if (fd < kMinSandboxFd) return false;
        std::shared_ptr<HostFileEntry> entry;
        {
            std::unique_lock lk(mu_);
            auto it = files_.find(fd);
            if (it == files_.end()) return false;
            entry = std::move(it->second);
            files_.erase(it);
        }
        std::unique_lock iolk(entry->io_mu);
        entry->CloseHandlesLocked();
        return true;
    }

    ~SandboxFs() { std::unique_lock lk(mu_); files_.clear(); }

private:
    int InsertEntry(std::shared_ptr<HostFileEntry> entry) {
        std::unique_lock lk(mu_);
        const int fd = next_fd_++;
        files_[fd] = std::move(entry);
        return fd;
    }

    int OpenHostInternal(const std::filesystem::path& host_path, const std::string& guest_posix,
                         bool read_only, bool use_enoent_cache, int flags, int& out_errno,
                         const HostPathStat* cached_stat = nullptr) {
        const int acc = flags & 3;
        const bool create = (flags & 0x40) != 0, excl = (flags & 0x80) != 0;
        const bool trunc = (flags & 0x200) != 0, append = (flags & 0x400) != 0;
        if (read_only && OpenFlagsRequestWrite(flags)) { out_errno = kPosixErofs; return -1; }
        if (!cached_stat && use_enoent_cache && !create && enoent_.IsMissing(host_path)) { out_errno = 2; return -1; }
        const HostPathStat st = cached_stat ? *cached_stat : StatHostPath(host_path);
        if (cached_stat && !st.exists && !create) {
            if (use_enoent_cache) enoent_.NoteMissing(host_path);
            out_errno = 2;
            return -1;
        }
        std::error_code ec;

        if (st.exists && st.is_dir) {
            if (acc != 0) { out_errno = 21; return -1; }
            auto entry = std::make_shared<HostFileEntry>();
            entry->host_path = host_path; entry->guest_posix_path = guest_posix;
            entry->is_dir = true; entry->owns_fp = false; entry->read_only = read_only; entry->open_flags = flags;
            return InsertEntry(std::move(entry));
        }
        if (create && excl && st.exists) { out_errno = 17; return -1; }
        if (create && host_path.has_parent_path()) std::filesystem::create_directories(ToHostIoPath(host_path.parent_path()), ec);
        const char* mode = (acc == 0) ? "rb" : (append ? ((acc == 2) ? "a+b" : "ab")
                         : ((trunc || (create && !st.exists)) ? ((acc == 2) ? "w+b" : "wb") : "r+b"));
        std::FILE* fp = OpenHostFile(host_path, mode);
        if (!fp && create && acc != 0) fp = OpenHostFile(host_path, "w+b");
        if (!fp) {
            if (use_enoent_cache && !create && !st.exists) enoent_.NoteMissing(host_path);
            out_errno = 2;
            return -1;
        }
        if (create) InvalidateEnoentPath(host_path);
        if (acc != 0) (void)std::setvbuf(fp, nullptr, _IOFBF, 65536);
        auto entry = std::make_shared<HostFileEntry>();
        entry->fp = fp; entry->host_path = host_path; entry->guest_posix_path = guest_posix;
        entry->is_dir = false; entry->owns_fp = true; entry->read_only = read_only;
        entry->can_overlapped_pread = (!append && (acc == 0 || acc == 2));
        entry->can_overlapped_pwrite = (!read_only && !append && (acc == 1 || acc == 2));
        entry->open_flags = flags;
        return InsertEntry(std::move(entry));
    }

    std::shared_ptr<HostFileEntry> LookupEntry(int fd) const {
        if (fd < kMinSandboxFd) return nullptr;
        std::shared_lock lk(mu_);
        auto it = files_.find(fd);
        return (it != files_.end()) ? it->second : nullptr;
    }

    mutable std::shared_mutex mu_;
    mutable EnoentCache enoent_;
    int next_fd_ = kMinSandboxFd;
    std::filesystem::path sandbox_root_;
    std::string sandbox_root_lc_;
    std::shared_ptr<const OverlayMountTable> overlays_;
    std::unordered_map<int, std::shared_ptr<HostFileEntry>> files_;
};

} // namespace nemc::thunk::bionic::detail
