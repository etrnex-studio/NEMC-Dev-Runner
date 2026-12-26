// SPDX-License-Identifier: Apache-2.0
// L0 Single Source of Truth (SSOT) for shared cache, isolated profile paths, and Android POSIX paths.
// Constructed once and shared across RuntimeEngine, FakeJvm, MainActivity, and Bionic SandboxFs.
#pragma once

#include "nemc/common/atomic_file.hpp"

#include <filesystem>
#include <string>
#include <string_view>
#include <system_error>

namespace nemc {

// Pure Android Linux POSIX virtual paths exposed to ARM64 Guest (never host drive letters).
inline constexpr std::string_view kGuestPackageName        = "com.netease.x19";
inline constexpr std::string_view kGuestInternalDir        = "/data/user/0/com.netease.x19/files";
inline constexpr std::string_view kGuestInternalAltDir     = "/data/data/com.netease.x19/files";
inline constexpr std::string_view kGuestExternalDir        = "/storage/emulated/0/Android/data/com.netease.x19/files";
inline constexpr std::string_view kGuestExternalCacheDir   = "/storage/emulated/0/Android/data/com.netease.x19/cache";
inline constexpr std::string_view kGuestSharingDir         = "/storage/emulated/0/Android/data/com.netease.x19/files/sharing";
inline constexpr std::string_view kGuestGalleryDir         = "/storage/emulated/0/Android/data/com.netease.x19/files/gallery";
inline constexpr std::string_view kGuestObbDir             = "/storage/emulated/0/Android/obb/com.netease.x19";
inline constexpr std::string_view kGuestCacheDir           = "/data/user/0/com.netease.x19/cache";
inline constexpr std::string_view kGuestCacheAltDir        = "/data/data/com.netease.x19/cache";
inline constexpr std::string_view kGuestSharedPrefsDir     = "/data/user/0/com.netease.x19/shared_prefs";
inline constexpr std::string_view kGuestSharedPrefsAltDir  = "/data/data/com.netease.x19/shared_prefs";
inline constexpr std::string_view kGuestTmpDir             = "/data/local/tmp";

struct RuntimePaths {
    // Shared immutable/derived cache directories (--cache <dir>).
    std::filesystem::path cache_root;
    std::filesystem::path apk_cache_dir;
    std::filesystem::path assets_dir;
    std::filesystem::path shader_cache_dir;
    std::filesystem::path jit_cache_dir;

    // Per-instance isolated writable profile directories (--data-dir | --profile | --ephemeral).
    std::filesystem::path userdata_root;
    std::filesystem::path internal_dir;
    std::filesystem::path external_dir;
    std::filesystem::path sharing_dir;
    std::filesystem::path gallery_dir;
    std::filesystem::path obb_dir;
    std::filesystem::path app_cache_dir;
    std::filesystem::path shared_prefs_dir;
    std::filesystem::path tmp_dir;
    std::filesystem::path profile_meta_path;
    std::string profile_id;
    std::string legacy_external_dir; // Empty on Android 11-13 Scoped Storage (avoids false migration modal)

    [[nodiscard]] static std::filesystem::path Canonicalize(const std::filesystem::path& p) {
        if (p.empty()) return {};
        std::error_code ec;
        const auto abs_p = std::filesystem::absolute(p, ec);
        const auto& base = ec ? p : abs_p;
        ec.clear();
        const auto canon = std::filesystem::weakly_canonical(base, ec);
        return (!ec && !canon.empty()) ? canon : base;
    }

    [[nodiscard]] static RuntimePaths FromCacheDir(const std::filesystem::path& cache_dir) {
        return FromProfile(cache_dir, "default");
    }

    [[nodiscard]] static RuntimePaths FromProfile(const std::filesystem::path& cache_dir,
                                                  std::string_view profile_name,
                                                  const std::filesystem::path& apk_bucket_dir = {}) {
        const auto root = Canonicalize(cache_dir.empty() ? std::filesystem::path("./cache") : cache_dir);
        const std::string safe_name = SanitizeFilenameComponent(
            profile_name.empty() ? std::string_view("default") : profile_name, "default");
        auto rp = FromUserdataRoot(root / "profiles" / safe_name, root, apk_bucket_dir);
        rp.profile_id = safe_name;
        return rp;
    }

    [[nodiscard]] static RuntimePaths FromUserdataRoot(const std::filesystem::path& userdata_dir,
                                                       const std::filesystem::path& cache_dir = {},
                                                       const std::filesystem::path& apk_bucket_dir = {}) {
        const auto ud = Canonicalize(userdata_dir.empty() ? std::filesystem::path("./cache/profiles/default") : userdata_dir);
        const auto cr = cache_dir.empty() ? ud.parent_path() : Canonicalize(cache_dir);
        RuntimePaths rp{};
        rp.cache_root = cr;
        rp.apk_cache_dir = apk_bucket_dir.empty() ? cr : Canonicalize(apk_bucket_dir);
        rp.assets_dir = cr / "assets";
        rp.shader_cache_dir = cr / "shader_cache";
        rp.jit_cache_dir = cr / "jit_cache";
        rp.userdata_root = ud;
        rp.internal_dir = ud / "internal";
        rp.external_dir = ud / "external";
        rp.sharing_dir = rp.external_dir / "sharing";
        rp.gallery_dir = rp.external_dir / "gallery";
        rp.obb_dir = ud / "obb";
        rp.app_cache_dir = ud / "cache";
        rp.shared_prefs_dir = ud / "shared_prefs";
        rp.tmp_dir = ud / "tmp";
        rp.profile_meta_path = ud / "profile.json";
        rp.profile_id = SanitizeFilenameComponent(HostPathToUtf8(ud.filename()), "default");
        rp.legacy_external_dir.clear();
        return rp;
    }

    void EnsureDirectories() const noexcept {
        std::error_code ec;
        if (!internal_dir.empty())     std::filesystem::create_directories(internal_dir, ec);
        if (!external_dir.empty())     std::filesystem::create_directories(external_dir, ec);
        if (!sharing_dir.empty())      std::filesystem::create_directories(sharing_dir, ec);
        if (!gallery_dir.empty())      std::filesystem::create_directories(gallery_dir, ec);
        if (!obb_dir.empty())          std::filesystem::create_directories(obb_dir, ec);
        if (!app_cache_dir.empty())    std::filesystem::create_directories(app_cache_dir, ec);
        if (!shared_prefs_dir.empty()) std::filesystem::create_directories(shared_prefs_dir, ec);
        if (!tmp_dir.empty())          std::filesystem::create_directories(tmp_dir, ec);
    }

    [[nodiscard]] std::filesystem::path PyScriptStagePath() const {
        return internal_dir / "nemc_py_script.py";
    }

    [[nodiscard]] std::filesystem::path PyScriptOutputPath() const {
        return internal_dir / "nemc_py_out.txt";
    }

    [[nodiscard]] static std::string GuestInternalPathFor(std::string_view rel_name) {
        std::string out(kGuestInternalDir);
        if (!rel_name.empty()) {
            if (rel_name.front() != '/') out.push_back('/');
            out.append(rel_name.data(), rel_name.size());
        }
        return out;
    }

    [[nodiscard]] static std::string GuestPyScriptStagePath() {
        return GuestInternalPathFor("nemc_py_script.py");
    }

    [[nodiscard]] static std::string GuestPyScriptOutputPath() {
        return GuestInternalPathFor("nemc_py_out.txt");
    }
};

} // namespace nemc
