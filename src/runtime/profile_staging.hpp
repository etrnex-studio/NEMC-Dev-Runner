// SPDX-License-Identifier: Apache-2.0
// Private L4 helpers for shared-cache vs isolated-profile resolution and shared vanilla.mcp linking.
#pragma once

#include "nemc/byob/apk_asset_store.hpp"
#include "nemc/common/atomic_file.hpp"
#include "nemc/common/log.hpp"
#include "nemc/common/mod_pack_scanner.hpp"
#include "nemc/common/profile_store.hpp"
#include "nemc/common/runtime_paths.hpp"
#include "nemc/runtime/engine.hpp"
#include "nemc/thunk/bionic_shim.hpp"

#include <atomic>
#include <chrono>
#include <filesystem>
#include <string>
#include <system_error>
#include <vector>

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

namespace nemc::runtime::detail {

inline std::uint64_t CurrentProcessId() noexcept {
#ifdef _WIN32
    return static_cast<std::uint64_t>(::GetCurrentProcessId());
#else
    return static_cast<std::uint64_t>(::getpid());
#endif
}

// Validates mutually exclusive profile flags and resolves decoupled shared cache + profile paths.
inline Result<RuntimePaths> ResolveRuntimeProfile(const EngineOptions& opts,
                                                  const std::filesystem::path& apk_bucket_dir,
                                                  std::filesystem::path& out_ephemeral_dir) {
    const int mode_count = (!opts.data_dir.empty() ? 1 : 0) +
                           (!opts.profile_name.empty() ? 1 : 0) +
                           (opts.ephemeral_profile ? 1 : 0);
    if (mode_count > 1) {
        return Result<RuntimePaths>::Err(
            "Options --data-dir, --profile, and --ephemeral are mutually exclusive");
    }

    const std::filesystem::path shared_cache =
        RuntimePaths::Canonicalize(opts.cache_dir.empty() ? std::filesystem::path("./cache") : opts.cache_dir);

    if (opts.ephemeral_profile) {
        static std::atomic<std::uint64_t> seq{1};
        const auto stamp = static_cast<std::uint64_t>(
            std::chrono::steady_clock::now().time_since_epoch().count());
        const std::string leaf = "nemc_ephemeral_" + std::to_string(CurrentProcessId()) + "_" +
                                 std::to_string(seq.fetch_add(1, std::memory_order_relaxed)) + "_" +
                                 std::to_string(stamp & 0xFFFFFULL);
        std::error_code ec;
        const auto tmp_base = std::filesystem::temp_directory_path(ec);
        if (ec || tmp_base.empty()) {
            return Result<RuntimePaths>::Err("Failed to resolve system temp directory for --ephemeral");
        }
        out_ephemeral_dir = RuntimePaths::Canonicalize(tmp_base / leaf);
        auto rp = RuntimePaths::FromUserdataRoot(out_ephemeral_dir, shared_cache, apk_bucket_dir);
        rp.profile_id = leaf;
        return Result<RuntimePaths>::Ok(std::move(rp));
    }

    if (!opts.data_dir.empty()) {
        return Result<RuntimePaths>::Ok(
            RuntimePaths::FromUserdataRoot(opts.data_dir, shared_cache, apk_bucket_dir));
    }

    if (!opts.profile_name.empty()) {
        if (opts.profile_name.find("..") != std::string::npos ||
            opts.profile_name.find('/') != std::string::npos ||
            opts.profile_name.find('\\') != std::string::npos) {
            return Result<RuntimePaths>::Err("Invalid --profile name (must not contain path separators or '..')");
        }
    }
    const std::string_view prof = opts.profile_name.empty() ? std::string_view("default")
                                                            : std::string_view(opts.profile_name);
    return Result<RuntimePaths>::Ok(RuntimePaths::FromProfile(shared_cache, prof, apk_bucket_dir));
}

// Extracts immutable vanilla.mcp once into the shared APK cache bucket and hardlinks into the profile.
inline void StageSharedVanillaMcp(byob::ApkAssetStore& asset_store, const RuntimePaths& paths) {
    if (!asset_store.HasAsset("assets/vanilla.mcp")) return;
    const auto expected_sz = asset_store.GetAssetSize("assets/vanilla.mcp").value_or(0);
    const std::filesystem::path shared_dst = paths.apk_cache_dir / "vanilla.mcp";
    const std::filesystem::path profile_dst = paths.internal_dir / "games" / "com.netease" / "vanilla.mcp";

    std::error_code ec;
    const auto shared_io = ToExtendedHostPath(shared_dst);
    const bool shared_ok = std::filesystem::exists(shared_io, ec) && !ec &&
                           (expected_sz == 0 || std::filesystem::file_size(shared_io, ec) == expected_sz);
    if (!shared_ok) {
        auto pack = asset_store.ReadAsset("assets/vanilla.mcp");
        if (!pack) return;
        const std::string_view bytes(reinterpret_cast<const char*>(pack.value().data()), pack.value().size());
        auto wr = AtomicWriteFile(shared_dst, bytes);
        if (!wr) {
            log::Warn("Runtime", "Failed to stage shared vanilla.mcp: " + wr.error());
            return;
        }
        log::Info("Runtime", "Staged shared BYOB vanilla.mcp (" +
                                 std::to_string(pack.value().size()) + " B) -> " + HostPathToGenericUtf8(shared_dst));
    }

    const auto profile_io = ToExtendedHostPath(profile_dst);
    std::filesystem::create_directories(ToExtendedHostPath(profile_dst.parent_path()), ec);
    ec.clear();
    if (std::filesystem::exists(profile_io, ec) && !ec) {
        std::error_code eq_ec;
        if (std::filesystem::equivalent(shared_io, profile_io, eq_ec) && !eq_ec) return;
        std::filesystem::remove(profile_io, eq_ec);
    }

    ec.clear();
    std::filesystem::create_hard_link(shared_io, profile_io, ec);
    if (!ec) {
        log::Info("Runtime", "Hardlinked shared vanilla.mcp into profile (0 extra bytes)");
        return;
    }
    ec.clear();
    std::filesystem::create_symlink(shared_io, profile_io, ec);
    if (!ec) {
        log::Info("Runtime", "Symlinked shared vanilla.mcp into profile (0 extra bytes)");
        return;
    }
    ec.clear();
    std::filesystem::copy_file(shared_io, profile_io, std::filesystem::copy_options::overwrite_existing, ec);
    if (ec) {
        log::Warn("Runtime", "Failed to link/copy vanilla.mcp into profile: " + ec.message());
    }
}

// Resolves the effective deterministic device_seed: explicit CLI seed wins, else persisted profile.json.
inline std::string ResolveEffectiveDeviceSeed(const EngineOptions& opts, const RuntimePaths& paths) {
    if (!opts.device_seed.empty()) return opts.device_seed;
    if (auto meta = LoadOrCreateProfileMetadata(paths.userdata_root, paths.profile_id); meta) {
        return meta.value().device_seed;
    } else {
        log::Warn("Runtime", "Failed to load/create profile.json (falling back to profile id): " + meta.error());
    }
    return paths.profile_id.empty() ? std::string("default") : paths.profile_id;
}

struct PreparedModMounts {
    std::vector<thunk::VirtualDirMount> mounts;
    std::vector<std::string> resource_pack_names;
    std::vector<std::string> behavior_pack_names;
};

// Scans --mod local directories fail-fast and builds read-only SandboxFs overlay mount entries.
inline Result<PreparedModMounts> PrepareLocalModMounts(
    const std::vector<std::filesystem::path>& mod_paths) {
    PreparedModMounts out{};
    if (mod_paths.empty()) return Result<PreparedModMounts>::Ok(std::move(out));
    auto scanned = ScanLocalModPacks(mod_paths);
    if (!scanned) return Result<PreparedModMounts>::Err(scanned.error());
    for (const auto& pack : scanned.value()) {
        const bool is_bp = (pack.kind == ModPackKind::Behavior);
        const std::string sub = is_bp ? "behavior_packs" : "resource_packs";
        const std::string guest_prefix =
            std::string(kGuestInternalDir) + "/games/com.netease/" + sub + "/" + pack.mount_name;
        out.mounts.push_back(thunk::VirtualDirMount{
            .guest_posix_prefix = guest_prefix,
            .host_dir = pack.host_dir,
            .read_only = true,
            .synthesize_entities_dir = (is_bp && !pack.has_entities_dir),
        });
        if (is_bp) {
            out.behavior_pack_names.push_back(pack.mount_name);
            if (!pack.has_entities_dir) {
                log::Info("Mods", "Behavior pack '" + pack.display_name +
                                      "' has no entities/ directory; synthesizing virtual read-only entities/");
            }
        } else {
            out.resource_pack_names.push_back(pack.mount_name);
        }
        log::Info("Mods", std::string("Mounted ") + (is_bp ? "BP" : "RP") + " '" +
                              pack.display_name + "' (" + pack.mount_name + ") -> " + guest_prefix);
    }
    return Result<PreparedModMounts>::Ok(std::move(out));
}

} // namespace nemc::runtime::detail
