// SPDX-License-Identifier: Apache-2.0
// Private virtual overlay mount table, EROFS write guards, synthetic dir stat, and reverse realpath.
#pragma once

#include "nemc/thunk/bionic_shim.hpp"
#include "thunk/bionic/io/fs/bionic_path_resolver.hpp"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <set>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace nemc::thunk::bionic::detail {

inline constexpr int kPosixErofs = 30;

[[nodiscard]] inline bool OpenFlagsRequestWrite(int flags) noexcept {
    const int acc = flags & 3;
    return acc == 1 || acc == 2 || (flags & (0x40 | 0x200 | 0x400)) != 0;
}

[[nodiscard]] inline bool StdioModeRequestsWrite(std::string_view mode) noexcept {
    if (mode.empty()) return false;
    return mode[0] == 'w' || mode[0] == 'a' || mode.find('+') != std::string_view::npos;
}

enum class ResolvedPathKind : std::uint8_t {
    None = 0,
    SandboxPath,
    OverlayFileOrDir,
    SyntheticReadOnlyDir,
    VirtualAncestorDir,
};

struct ResolvedFsPath {
    ResolvedPathKind kind = ResolvedPathKind::None;
    std::filesystem::path host_path;
    std::string canonical_guest_path;
    bool read_only = false;
    bool synthesize_entities_child = false;
    bool has_cached_stat = false;
    HostPathStat cached_stat{};
};

// Rewrites Android alias prefixes (e.g. /data/data/<pkg>/files -> /data/user/0/<pkg>/files).
[[nodiscard]] inline std::string CanonicalizeGuestOverlayPosix(std::string_view norm_posix) {
    const GuestMountEntry* entry = nullptr;
    std::string_view rel;
    if (MatchGuestMountPrefix(norm_posix, entry, rel)) {
        std::string out(entry->canonical_guest_prefix);
        if (!rel.empty()) {
            out.push_back('/');
            out.append(rel.data(), rel.size());
        }
        return out;
    }
    return std::string(norm_posix);
}

[[nodiscard]] inline std::uint64_t HashPathKeyInode(std::string_view key) noexcept {
    std::uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : key) {
        h ^= c;
        h *= 1099511628211ULL;
    }
    return h != 0 ? h : 1ULL;
}

[[nodiscard]] inline std::uint64_t HashPathInode(const std::filesystem::path& p) noexcept {
    return HashPathKeyInode(HostPathToGenericUtf8(p));
}

inline bool WriteHostPathStatFields(const BionicContext& ctx, GuestAddr stat_va,
                                    const std::filesystem::path& p, const HostPathStat& st) {
    if (stat_va == 0 || !st.exists) return false;
    GuestStatFields f{};
    f.dev = 1ULL;
    f.ino = HashPathInode(p);
    f.mode = st.is_dir ? 0040755U : 0100644U;
    f.size = st.size;
    f.blocks = (f.size + 511ULL) / 512ULL;
    f.mtime_sec = st.mtime_sec;
    return WriteGuestStatStruct(ctx, stat_va, f);
}

inline bool WriteHostPathStat(const BionicContext& ctx, GuestAddr stat_va, const std::filesystem::path& p) {
    return stat_va != 0 && WriteHostPathStatFields(ctx, stat_va, p, StatHostPath(p));
}

inline bool WriteSyntheticDirStat(const BionicContext& ctx, GuestAddr stat_va,
                                  std::string_view guest_key, std::uint32_t mode) {
    if (stat_va == 0) return false;
    GuestStatFields f{};
    f.dev = 1ULL; f.ino = HashPathKeyInode(guest_key); f.mode = mode; f.nlink = 2U; f.size = 4096ULL; f.blocks = 8ULL;
    return WriteGuestStatStruct(ctx, stat_va, f);
}

inline bool WriteResolvedFsStat(const BionicContext& ctx,
                                GuestAddr stat_va,
                                const ResolvedFsPath& res,
                                EnoentCache& enoent) {
    if (res.kind == ResolvedPathKind::SyntheticReadOnlyDir) {
        return WriteSyntheticDirStat(ctx, stat_va, res.canonical_guest_path, 0040555U);
    }
    if (res.kind == ResolvedPathKind::VirtualAncestorDir) {
        if (!res.host_path.empty() && WriteHostPathStat(ctx, stat_va, res.host_path)) return true;
        return WriteSyntheticDirStat(ctx, stat_va, res.canonical_guest_path, 0040755U);
    }
    if (res.kind == ResolvedPathKind::OverlayFileOrDir) {
        if (res.read_only && res.has_cached_stat) {
            if (!res.cached_stat.exists) { enoent.NoteMissing(res.host_path); return false; }
            return WriteHostPathStatFields(ctx, stat_va, res.host_path, res.cached_stat);
        }
        if (res.read_only && enoent.IsMissing(res.host_path)) return false;
        if (WriteHostPathStat(ctx, stat_va, res.host_path)) return true;
        if (res.read_only) enoent.NoteMissing(res.host_path);
        return false;
    }
    if (res.kind == ResolvedPathKind::SandboxPath && !enoent.IsMissing(res.host_path)) {
        if (WriteHostPathStat(ctx, stat_va, res.host_path)) return true;
        enoent.NoteMissing(res.host_path);
    }
    return false;
}

class OverlayMountTable {
public:
    void SetMounts(std::vector<VirtualDirMount> raw_mounts) {
        entries_.clear();
        entries_.reserve(raw_mounts.size());
        { std::unique_lock lk(dir_cache_mu_); verified_safe_dirs_.clear(); }
        { std::unique_lock rlk(ro_stat_mu_); ro_stat_cache_.clear(); }
        for (auto& m : raw_mounts) {
            if (m.guest_posix_prefix.empty() || m.host_dir.empty()) continue;
            std::string norm;
            if (!NormalizeGuestPosixPath(m.guest_posix_prefix, norm) || norm.empty() || norm[0] != '/' || norm == "/") {
                continue;
            }
            std::string canon_guest = CanonicalizeGuestOverlayPosix(norm);
            std::error_code ec;
            const auto io_host = ToHostIoPath(m.host_dir);
            std::filesystem::path host_p = StripExtendedPrefix(std::filesystem::weakly_canonical(io_host, ec));
            if (ec || host_p.empty()) host_p = StripExtendedPrefix(m.host_dir.lexically_normal());
            std::string host_lc = NormalizePathForCompare(HostPathToGenericUtf8(host_p));
            if (host_lc.empty()) continue;
            NoteVerifiedSafeDir(host_lc);
            entries_.push_back(Entry{
                .guest_prefix = std::move(canon_guest),
                .host_dir = std::move(host_p),
                .host_dir_lc = std::move(host_lc),
                .read_only = m.read_only,
                .synthesize_entities_dir = m.synthesize_entities_dir,
            });
        }
        std::sort(entries_.begin(), entries_.end(), [](const Entry& a, const Entry& b) {
            if (a.guest_prefix.size() != b.guest_prefix.size()) return a.guest_prefix.size() > b.guest_prefix.size();
            return a.guest_prefix < b.guest_prefix;
        });
    }

    [[nodiscard]] bool Empty() const noexcept { return entries_.empty(); }

    // Returns true if canon_guest matched a mount (including Fail-Closed escape rejection with out.kind == None)
    // or is a strict ancestor directory of at least one mount.
    [[nodiscard]] bool TryResolve(std::string_view canon_guest,
                                  ResolvedFsPath& out,
                                  const EnoentCache* enoent = nullptr) const {
        out = {};
        if (entries_.empty() || canon_guest.empty() || canon_guest[0] != '/') return false;

        for (const auto& e : entries_) {
            if (canon_guest.size() < e.guest_prefix.size()) continue;
            if (canon_guest.compare(0, e.guest_prefix.size(), e.guest_prefix) != 0) continue;
            if (canon_guest.size() > e.guest_prefix.size() && canon_guest[e.guest_prefix.size()] != '/') continue;

            const std::string_view rel = (canon_guest.size() == e.guest_prefix.size())
                ? std::string_view{}
                : canon_guest.substr(e.guest_prefix.size() + 1U);
            const std::filesystem::path cand = rel.empty() ? e.host_dir : (e.host_dir / Utf8ToHostPath(rel));
            const std::filesystem::path resolved = StripExtendedPrefix(cand.lexically_normal());
            const std::string resolved_lc = NormalizePathForCompare(HostPathToGenericUtf8(resolved));
            if (!IsPathUnderRoot(resolved_lc, e.host_dir_lc)) {
                return true; // Matched mount prefix, blocked Fail-Closed.
            }
            bool has_stat = false;
            HostPathStat cached_st{};
            if (!VerifyOverlayContainment(e, resolved, resolved_lc, enoent, has_stat, cached_st)) {
                return true; // Symlink escape or canonicalization failure blocked Fail-Closed.
            }

            out.kind = ResolvedPathKind::OverlayFileOrDir;
            out.host_path = resolved;
            out.canonical_guest_path = std::string(canon_guest);
            out.read_only = e.read_only;
            out.has_cached_stat = has_stat;
            out.cached_stat = cached_st;
            if (e.synthesize_entities_dir &&
                (rel.empty() || rel == "entities" ||
                 (rel.size() > 9U && rel.compare(0, 9U, "entities/") == 0)) &&
                !StatHostPath(e.host_dir / "entities").exists) {
                if (rel == "entities") {
                    out.kind = ResolvedPathKind::SyntheticReadOnlyDir;
                    out.read_only = true;
                    out.has_cached_stat = false;
                } else if (rel.size() > 9U && rel.compare(0, 9U, "entities/") == 0) {
                    out.read_only = true;
                } else {
                    out.synthesize_entities_child = true;
                }
            }
            return true;
        }

        for (const auto& e : entries_) {
            if (IsStrictAncestor(canon_guest, e.guest_prefix)) {
                out.kind = ResolvedPathKind::VirtualAncestorDir;
                out.canonical_guest_path = std::string(canon_guest);
                out.read_only = false;
                return true;
            }
        }
        return false;
    }

    [[nodiscard]] std::vector<std::string> CollectDirectVirtualChildDirs(std::string_view canon_guest) const {
        std::set<std::string> unique_children;
        for (const auto& e : entries_) {
            if (!IsStrictAncestor(canon_guest, e.guest_prefix)) continue;
            const std::size_t start = (canon_guest == "/") ? 1U : (canon_guest.size() + 1U);
            const std::size_t slash = e.guest_prefix.find('/', start);
            const std::string_view seg = (slash == std::string::npos)
                ? std::string_view(e.guest_prefix).substr(start)
                : std::string_view(e.guest_prefix).substr(start, slash - start);
            if (!seg.empty()) unique_children.emplace(seg);
        }
        return std::vector<std::string>(unique_children.begin(), unique_children.end());
    }

    [[nodiscard]] bool HostPathToGuestPosix(const std::filesystem::path& host_p,
                                            std::string& out_guest_posix) const {
        if (entries_.empty() || host_p.empty()) return false;
        auto try_match = [&](const std::filesystem::path& p) -> bool {
            const auto clean = StripExtendedPrefix(p.lexically_normal());
            const std::string host_utf8 = HostPathToGenericUtf8(clean);
            const std::string host_lc = NormalizePathForCompare(host_utf8);
            const Entry* best = nullptr;
            for (const auto& e : entries_) {
                if (!IsPathUnderRoot(host_lc, e.host_dir_lc)) continue;
                if (!best || e.host_dir_lc.size() > best->host_dir_lc.size()) best = &e;
            }
            if (!best) return false;
            std::string_view rel(host_utf8);
            rel.remove_prefix(best->host_dir_lc.size());
            if (!rel.empty() && rel.front() == '/') rel.remove_prefix(1U);
            out_guest_posix = rel.empty() ? best->guest_prefix : (best->guest_prefix + "/" + std::string(rel));
            return true;
        };
        if (try_match(host_p)) return true;
        // Expand Windows 8.3 short paths (e.g. RUNNER~1 -> runneradmin) or symlinks to match canonicalized mounts.
        std::error_code ec;
        const auto canon = StripExtendedPrefix(std::filesystem::weakly_canonical(ToHostIoPath(host_p), ec));
        return !ec && !canon.empty() && try_match(canon);
    }

private:
    struct Entry {
        std::string guest_prefix;
        std::filesystem::path host_dir;
        std::string host_dir_lc;
        bool read_only = true;
        bool synthesize_entities_dir = false;
    };

    static bool IsStrictAncestor(std::string_view ancestor, std::string_view descendant) noexcept {
        if (ancestor.empty() || descendant.size() <= ancestor.size()) return false;
        if (ancestor == "/") return descendant[0] == '/';
        return descendant.compare(0, ancestor.size(), ancestor) == 0 && descendant[ancestor.size()] == '/';
    }

    static constexpr std::size_t kMaxRoStatEntries = 16384U;

    enum class LeafCheck : std::uint8_t { SafeMissing = 0, SafeFile, SafeDir, NeedsCanonical };

    static LeafCheck CheckLeafReparseOrMissing(const std::filesystem::path& p,
                                               HostPathStat* out_stat = nullptr) noexcept {
#ifdef _WIN32
        WIN32_FILE_ATTRIBUTE_DATA fad{};
        const auto io_p = ToHostIoPath(p);
        if (::GetFileAttributesExW(io_p.c_str(), GetFileExInfoStandard, &fad) == FALSE) {
            const DWORD err = ::GetLastError();
            return (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
                ? LeafCheck::SafeMissing
                : LeafCheck::NeedsCanonical;
        }
        if ((fad.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0U) return LeafCheck::NeedsCanonical;
        if (out_stat) *out_stat = HostPathStatFromWin32Attrs(fad);
        return ((fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0U)
            ? LeafCheck::SafeDir
            : LeafCheck::SafeFile;
#else
        struct stat st{};
        if (::lstat(p.c_str(), &st) != 0) {
            return (errno == ENOENT || errno == ENOTDIR) ? LeafCheck::SafeMissing : LeafCheck::NeedsCanonical;
        }
        if (S_ISLNK(st.st_mode)) return LeafCheck::NeedsCanonical;
        if (out_stat) {
            out_stat->exists = true;
            out_stat->is_dir = S_ISDIR(st.st_mode);
            out_stat->size = out_stat->is_dir ? 4096ULL : static_cast<std::uint64_t>(st.st_size);
            out_stat->mtime_sec = static_cast<std::int64_t>(st.st_mtime);
        }
        return S_ISDIR(st.st_mode) ? LeafCheck::SafeDir : LeafCheck::SafeFile;
#endif
    }

    bool TryGetCachedRoStat(const std::string& path_lc, HostPathStat& out) const {
        std::shared_lock lk(ro_stat_mu_);
        const auto it = ro_stat_cache_.find(path_lc);
        if (it == ro_stat_cache_.end()) return false;
        out = it->second;
        return true;
    }

    void NoteCachedRoStat(const std::string& path_lc, const HostPathStat& st) const {
        if (!st.exists) return;
        std::unique_lock lk(ro_stat_mu_);
        if (ro_stat_cache_.size() >= kMaxRoStatEntries) ro_stat_cache_.clear();
        ro_stat_cache_.emplace(path_lc, st);
    }

    static bool VerifyWithWeaklyCanonical(const Entry& e, const std::filesystem::path& resolved) {
        std::error_code ec;
        const auto canon_host = StripExtendedPrefix(std::filesystem::weakly_canonical(ToHostIoPath(resolved), ec));
        return !ec && !canon_host.empty() &&
               IsPathUnderRoot(NormalizePathForCompare(HostPathToGenericUtf8(canon_host)), e.host_dir_lc);
    }

    bool IsVerifiedSafeDir(const std::string& dir_lc) const {
        std::shared_lock lk(dir_cache_mu_);
        return verified_safe_dirs_.contains(dir_lc);
    }

    void NoteVerifiedSafeDir(const std::string& dir_lc) const {
        std::unique_lock lk(dir_cache_mu_);
        if (verified_safe_dirs_.size() < 8192U) verified_safe_dirs_.insert(dir_lc);
    }

    bool VerifyAncestorChain(const Entry& e,
                             const std::filesystem::path& parent,
                             const std::string& parent_lc) const {
        if (!IsPathUnderRoot(parent_lc, e.host_dir_lc)) return false;
        std::vector<std::pair<std::filesystem::path, std::string>> chain;
        std::filesystem::path cur = parent;
        std::string cur_lc = parent_lc;
        while (cur_lc != e.host_dir_lc && !IsVerifiedSafeDir(cur_lc)) {
            if (!IsPathUnderRoot(cur_lc, e.host_dir_lc)) return false;
            chain.emplace_back(cur, cur_lc);
            const auto next = cur.parent_path();
            if (next == cur) return false;
            cur = next;
            cur_lc = NormalizePathForCompare(HostPathToGenericUtf8(cur));
        }
        for (auto it = chain.rbegin(); it != chain.rend(); ++it) {
            const LeafCheck st = CheckLeafReparseOrMissing(it->first);
            if (st == LeafCheck::SafeDir) {
                NoteVerifiedSafeDir(it->second);
                continue;
            }
            if (st == LeafCheck::SafeMissing) return true;
            return false;
        }
        return true;
    }

    bool VerifyOverlayContainment(const Entry& e,
                                  const std::filesystem::path& resolved,
                                  const std::string& resolved_lc,
                                  const EnoentCache* enoent,
                                  bool& out_has_stat,
                                  HostPathStat& out_stat) const {
        out_has_stat = false;
        if (e.read_only && TryGetCachedRoStat(resolved_lc, out_stat)) {
            out_has_stat = true;
            return true;
        }
        if (resolved_lc == e.host_dir_lc) {
            if (e.read_only) {
                const HostPathStat st = StatHostPath(resolved);
                if (st.exists) {
                    NoteCachedRoStat(resolved_lc, st);
                    out_stat = st;
                    out_has_stat = true;
                }
            }
            return true;
        }
        const std::filesystem::path parent = resolved.parent_path();
        const std::string parent_lc = NormalizePathForCompare(HostPathToGenericUtf8(parent));
        if (!IsVerifiedSafeDir(parent_lc) && !VerifyAncestorChain(e, parent, parent_lc)) {
            return VerifyWithWeaklyCanonical(e, resolved);
        }
        if (e.read_only && enoent && enoent->IsMissing(resolved)) return true;
        HostPathStat leaf_stat{};
        const LeafCheck leaf = CheckLeafReparseOrMissing(resolved, e.read_only ? &leaf_stat : nullptr);
        if (leaf == LeafCheck::SafeMissing) {
            if (e.read_only) { out_stat = {}; out_has_stat = true; }
            return true;
        }
        if (leaf == LeafCheck::SafeFile || leaf == LeafCheck::SafeDir) {
            if (leaf == LeafCheck::SafeDir) NoteVerifiedSafeDir(resolved_lc);
            if (e.read_only && leaf_stat.exists) {
                NoteCachedRoStat(resolved_lc, leaf_stat);
                out_stat = leaf_stat;
                out_has_stat = true;
            }
            return true;
        }
        return VerifyWithWeaklyCanonical(e, resolved);
    }

    std::vector<Entry> entries_;
    mutable std::shared_mutex dir_cache_mu_;
    mutable std::unordered_set<std::string> verified_safe_dirs_;
    mutable std::shared_mutex ro_stat_mu_;
    mutable std::unordered_map<std::string, HostPathStat> ro_stat_cache_;
};

} // namespace nemc::thunk::bionic::detail
