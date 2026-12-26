// SPDX-License-Identifier: Apache-2.0
// SSOT for Bionic virtual POSIX paths (/dev/*, /proc/*, /sys/*), Android mount table, and stat helpers.
#pragma once

#include "nemc/common/runtime_paths.hpp"
#include "thunk/bionic/bionic_internal.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

namespace nemc::thunk::bionic::detail {

inline constexpr std::string_view kGuestDefaultCwd     = kGuestTmpDir;
inline constexpr std::string_view kDevUrandom          = "/dev/urandom";
inline constexpr std::string_view kDevRandom           = "/dev/random";
inline constexpr std::string_view kDevNull             = "/dev/null";
inline constexpr std::string_view kDevZero             = "/dev/zero";
inline constexpr std::string_view kSysCpuPossible      = "/sys/devices/system/cpu/possible";
inline constexpr std::string_view kSysCpuPresent       = "/sys/devices/system/cpu/present";
inline constexpr std::string_view kSysCpuOnline        = "/sys/devices/system/cpu/online";
inline constexpr std::string_view kSysCpuKernelMax     = "/sys/devices/system/cpu/kernel_max";
inline constexpr std::string_view kSysCpuUnitPrefix    = "/sys/devices/system/cpu/cpu";
inline constexpr std::string_view kProcCpuinfo         = "/proc/cpuinfo";
inline constexpr std::string_view kProcMeminfo         = "/proc/meminfo";
inline constexpr std::string_view kProcSelfCmdline     = "/proc/self/cmdline";
inline constexpr std::string_view kSystemBuildProp     = "/system/build.prop";
inline constexpr std::string_view kVendorBuildProp     = "/vendor/build.prop";
inline constexpr std::string_view kSystemCaCertsDir    = "/system/etc/security/cacerts";
inline constexpr std::string_view kSystemSslCertsDir   = "/system/etc/ssl/certs";
inline constexpr std::string_view kEtcSslCertsDir      = "/etc/ssl/certs";
inline constexpr std::string_view kSystemMockCaPem     = "/system/etc/security/cacerts/nemc-mock-ca.pem";
inline constexpr std::string_view kSystemCaCertPem     = "/system/etc/security/cacerts/cacert.pem";
inline constexpr std::string_view kSystemCaBundleCrt   = "/system/etc/security/cacerts/ca-certificates.crt";
inline constexpr std::string_view kSystemSslCaBundle   = "/system/etc/ssl/certs/ca-certificates.crt";
inline constexpr std::string_view kSystemSslMockCaPem  = "/system/etc/ssl/certs/nemc-mock-ca.pem";
inline constexpr std::string_view kEtcSslCaBundle      = "/etc/ssl/certs/ca-certificates.crt";
inline constexpr std::string_view kEtcSslMockCaPem     = "/etc/ssl/certs/nemc-mock-ca.pem";
inline constexpr std::string_view kEtcSslCertPem       = "/etc/ssl/cert.pem";

[[nodiscard]] inline std::string_view CollapseShortPosixSlashes(std::string_view path,
                                                                 char (&buf)[128]) noexcept {
    if (path.find("//") == std::string_view::npos) return path;
    std::size_t n = 0;
    for (char c : path) {
        if (c == '/' && n > 0 && buf[n - 1] == '/') continue;
        if (n >= sizeof(buf)) return {};
        buf[n++] = c;
    }
    return std::string_view(buf, n);
}

[[nodiscard]] inline bool IsVirtualCaCertsDir(std::string_view path) noexcept {
    char buf[128]{};
    std::string_view p = CollapseShortPosixSlashes(path, buf);
    while (p.size() > 1U && p.back() == '/') p.remove_suffix(1U);
    return p == kSystemCaCertsDir || p == kSystemSslCertsDir || p == kEtcSslCertsDir;
}

[[nodiscard]] inline bool IsVirtualCaCertFile(std::string_view path) noexcept {
    char buf[128]{};
    const std::string_view p = CollapseShortPosixSlashes(path, buf);
    return p == kSystemMockCaPem || p == kSystemCaCertPem || p == kSystemCaBundleCrt ||
           p == kSystemSslCaBundle || p == kSystemSslMockCaPem ||
           p == kEtcSslCaBundle || p == kEtcSslMockCaPem || p == kEtcSslCertPem;
}

struct GuestMountEntry {
    std::string_view guest_prefix;
    std::string_view profile_subdir;
    std::string_view canonical_guest_prefix;
};

// Longest-prefix-first Android virtual POSIX mount table mapped onto isolated profile subdirectories.
inline constexpr std::array<GuestMountEntry, 13> kGuestMountTable = {{
    {kGuestExternalDir,       "external",     kGuestExternalDir},
    {kGuestExternalCacheDir,  "cache",        kGuestCacheDir},
    {kGuestObbDir,            "obb",          kGuestObbDir},
    {kGuestSharedPrefsDir,    "shared_prefs", kGuestSharedPrefsDir},
    {kGuestSharedPrefsAltDir, "shared_prefs", kGuestSharedPrefsDir},
    {kGuestInternalDir,       "internal",     kGuestInternalDir},
    {kGuestInternalAltDir,    "internal",     kGuestInternalDir},
    {kGuestCacheDir,          "cache",        kGuestCacheDir},
    {kGuestCacheAltDir,       "cache",        kGuestCacheDir},
    {kGuestTmpDir,            "tmp",          kGuestTmpDir},
    {"/mnt/sdcard",           "external",     kGuestExternalDir},
    {"/sdcard",               "external",     kGuestExternalDir},
    {"/tmp",                  "tmp",          kGuestTmpDir},
}};

inline constexpr std::array<std::string_view, 6> kSandboxVirtualPrefixes = {
    "/data/",
    "/storage/",
    "/sdcard/",
    "/mnt/sdcard/",
    "/tmp/",
    "/cache/",
};

[[nodiscard]] inline bool HasSandboxVirtualPrefix(std::string_view norm_path) noexcept {
    for (const std::string_view prefix : kSandboxVirtualPrefixes) {
        if (norm_path.size() >= prefix.size() &&
            norm_path.compare(0, prefix.size(), prefix) == 0) {
            return true;
        }
        const std::string_view no_slash = prefix.substr(0, prefix.size() - 1U);
        if (norm_path == no_slash) return true;
    }
    return false;
}

// Single-pass lexical normalizer: collapses '//' & '/./', strips trailing '/', rejects NUL & '..'.
[[nodiscard]] inline bool NormalizeGuestPosixPath(std::string_view raw, std::string& out) {
    out.clear();
    if (raw.empty() || raw.find('\0') != std::string_view::npos) return false;
    out.reserve(raw.size());
    const bool leading_slash = (raw[0] == '/' || raw[0] == '\\');
    if (leading_slash) out.push_back('/');

    std::size_t pos = 0;
    const std::size_t n = raw.size();
    while (pos < n) {
        while (pos < n && (raw[pos] == '/' || raw[pos] == '\\')) ++pos;
        if (pos >= n) break;
        const std::size_t start = pos;
        while (pos < n && raw[pos] != '/' && raw[pos] != '\\') ++pos;
        const std::string_view seg = raw.substr(start, pos - start);
        if (seg == ".") continue;
        if (seg == "..") return false;
        if (!out.empty() && out.back() != '/') out.push_back('/');
        out.append(seg.data(), seg.size());
    }
    return !out.empty();
}

// Matches a normalized absolute POSIX path against kGuestMountTable on exact segment boundaries.
[[nodiscard]] inline bool MatchGuestMountPrefix(std::string_view norm_posix,
                                                const GuestMountEntry*& out_entry,
                                                std::string_view& out_rel) noexcept {
    for (const auto& m : kGuestMountTable) {
        if (norm_posix.size() < m.guest_prefix.size()) continue;
        if (norm_posix.compare(0, m.guest_prefix.size(), m.guest_prefix) != 0) continue;
        if (norm_posix.size() == m.guest_prefix.size()) {
            out_entry = &m;
            out_rel = {};
            return true;
        }
        if (norm_posix[m.guest_prefix.size()] == '/') {
            out_entry = &m;
            out_rel = norm_posix.substr(m.guest_prefix.size() + 1U);
            return true;
        }
    }
    return false;
}

[[nodiscard]] inline std::string CanonicalGuestPrefixForSubdir(std::string_view subdir) {
    if (subdir == "internal") return std::string(kGuestInternalDir);
    if (subdir == "external") return std::string(kGuestExternalDir);
    if (subdir == "obb") return std::string(kGuestObbDir);
    if (subdir == "cache") return std::string(kGuestCacheDir);
    if (subdir == "shared_prefs") return std::string(kGuestSharedPrefsDir);
    if (subdir == "tmp") return std::string(kGuestTmpDir);
    return {};
}

inline void FailPosixInt(const BionicContext& ctx, GuestCpuState& st, int err) noexcept {
    ctx.SetGuestErrno(st, err);
    st.x[0] = static_cast<std::uint64_t>(-1LL);
}

inline void FailPosixPtr(const BionicContext& ctx, GuestCpuState& st, int err) noexcept {
    ctx.SetGuestErrno(st, err);
    st.x[0] = 0;
}

// Unified ARM64 Linux Bionic struct stat (128 bytes) serializer.
struct GuestStatFields {
    std::uint64_t dev = 0;
    std::uint64_t ino = 0;
    std::uint32_t mode = 0;
    std::uint32_t nlink = 1;
    std::uint64_t size = 0;
    std::uint32_t blksize = 4096;
    std::uint64_t blocks = 0;
    std::int64_t mtime_sec = 0;
};

[[nodiscard]] inline bool WriteGuestStatStruct(const BionicContext& ctx,
                                               GuestAddr stat_va,
                                               const GuestStatFields& f) {
    if (stat_va == 0 || !ctx.arena.IsWritable(stat_va, 128)) return false;
    std::uint8_t st[128]{};
    std::memcpy(st + 0,   &f.dev,       8);
    std::memcpy(st + 8,   &f.ino,       8);
    std::memcpy(st + 16,  &f.mode,      4);
    std::memcpy(st + 20,  &f.nlink,     4);
    std::memcpy(st + 48,  &f.size,      8);
    std::memcpy(st + 56,  &f.blksize,   4);
    std::memcpy(st + 64,  &f.blocks,    8);
    std::memcpy(st + 72,  &f.mtime_sec, 8);
    std::memcpy(st + 88,  &f.mtime_sec, 8);
    std::memcpy(st + 104, &f.mtime_sec, 8);
    return ctx.WriteGuestBytes(stat_va, st, sizeof(st));
}

} // namespace nemc::thunk::bionic::detail
