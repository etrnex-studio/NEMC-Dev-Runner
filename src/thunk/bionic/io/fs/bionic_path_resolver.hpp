// SPDX-License-Identifier: Apache-2.0
// Private sandboxed path resolver mapping Android virtual POSIX mounts to host profile subdirs.
#pragma once

#include "thunk/bionic/io/bionic_virtual_paths.hpp"
#include "thunk/bionic/io/fs/bionic_win_path.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <string>
#include <string_view>
#include <system_error>

namespace nemc::thunk::bionic::detail {

inline std::string NormalizePathForCompare(std::string s) {
#ifdef _WIN32
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
#endif
    return s;
}

inline bool IsPathUnderRoot(std::string_view candidate, std::string_view root_prefix) noexcept {
    if (candidate.size() < root_prefix.size()) return false;
    if (candidate.compare(0, root_prefix.size(), root_prefix) != 0) return false;
    return candidate.size() == root_prefix.size() || candidate[root_prefix.size()] == '/';
}

// Resolves an already-normalized guest POSIX or sandbox-relative path strictly under root.
inline bool ResolveNormalizedSandboxHostPath(const std::filesystem::path& root,
                                             std::string_view root_lc,
                                             std::string_view norm,
                                             std::filesystem::path& out_host) {
    if (root.empty() || root_lc.empty() || norm.empty()) return false;

    std::filesystem::path cand;
    if (norm[0] == '/') {
        const GuestMountEntry* mount = nullptr;
        std::string_view rel;
        if (MatchGuestMountPrefix(norm, mount, rel)) {
            cand = root / Utf8ToHostPath(mount->profile_subdir);
            if (!rel.empty()) cand /= Utf8ToHostPath(rel);
        } else if (HasSandboxVirtualPrefix(norm)) {
            cand = root / Utf8ToHostPath(norm.substr(1));
        } else {
            return false;
        }
    } else {
        const std::string norm_lc = NormalizePathForCompare(std::string(norm));
        if (IsPathUnderRoot(norm_lc, root_lc)) {
            cand = Utf8ToHostPath(norm);
        } else if (norm.size() < 2U || norm[1] != ':') {
            cand = root / Utf8ToHostPath(norm);
        } else {
            std::error_code ec;
            const auto canon = StripExtendedPrefix(
                std::filesystem::weakly_canonical(ToHostIoPath(Utf8ToHostPath(norm)), ec));
            if (ec || canon.empty() ||
                !IsPathUnderRoot(NormalizePathForCompare(HostPathToGenericUtf8(canon)), root_lc)) {
                return false;
            }
            cand = canon;
        }
    }

    const auto resolved = StripExtendedPrefix(cand.lexically_normal());
    if (!IsPathUnderRoot(NormalizePathForCompare(HostPathToGenericUtf8(resolved)), root_lc)) {
        return false;
    }
    out_host = resolved;
    return true;
}

// Resolves a guest POSIX or sandbox-relative path to a validated host path strictly under root.
inline bool ResolveSandboxHostPath(const std::filesystem::path& root,
                                   std::string_view root_lc,
                                   std::string_view guest_path,
                                   std::filesystem::path& out_host) {
    if (root.empty() || root_lc.empty()) return false;
    std::string norm;
    if (!NormalizeGuestPosixPath(guest_path, norm)) return false;
    return ResolveNormalizedSandboxHostPath(root, root_lc, norm, out_host);
}

// Translates a validated host path strictly under root back to its canonical Android POSIX path.
inline bool HostPathToCanonicalGuestPosix(std::string_view root_lc,
                                          const std::filesystem::path& host_p,
                                          std::string& out_guest_posix) {
    if (root_lc.empty()) return false;
    const std::string host_utf8 = HostPathToGenericUtf8(host_p);
    const std::string host_lc = NormalizePathForCompare(host_utf8);
    if (!IsPathUnderRoot(host_lc, root_lc)) return false;

    std::string_view rel(host_utf8);
    rel.remove_prefix(root_lc.size());
    if (!rel.empty() && rel.front() == '/') rel.remove_prefix(1U);
    if (rel.empty()) {
        out_guest_posix = std::string(kGuestInternalDir);
        return true;
    }
    const std::size_t slash = rel.find('/');
    const std::string_view first = (slash == std::string_view::npos) ? rel : rel.substr(0, slash);
    const std::string_view rest = (slash == std::string_view::npos) ? std::string_view{} : rel.substr(slash + 1U);
    const std::string mapped = CanonicalGuestPrefixForSubdir(first);
    if (!mapped.empty()) {
        out_guest_posix = rest.empty() ? mapped : (mapped + "/" + std::string(rest));
        return true;
    }
    out_guest_posix = "/" + std::string(rel);
    return true;
}

} // namespace nemc::thunk::bionic::detail
