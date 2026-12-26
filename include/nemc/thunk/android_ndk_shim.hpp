// SPDX-License-Identifier: Apache-2.0
// Public configuration, telemetry, and registration entry point for Android NDK and EGL/GLES shims.
#pragma once

#include "nemc/common/asset_provider.hpp"
#include "nemc/common/runtime_paths.hpp"
#include "nemc/thunk/graphics_backend.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <cstdint>
#include <filesystem>

namespace nemc::thunk {

struct AssetManagerStats {
    std::uint64_t from_java_calls = 0;
    std::uint64_t open_calls = 0;
    std::uint64_t open_hits = 0;
    std::uint64_t open_misses = 0;
    std::uint64_t read_calls = 0;
    std::uint64_t bytes_read = 0;
    std::uint64_t get_buffer_calls = 0;
    std::uint64_t open_dir_calls = 0;
};

struct AndroidShimConfig {
    RuntimePaths paths;
    std::filesystem::path extracted_assets_dir;
    std::filesystem::path user_data_dir;
    const IAssetProvider* asset_provider = nullptr;
    IGraphicsBackend* graphics_backend = nullptr;
    std::uint32_t window_width = 1280;
    std::uint32_t window_height = 720;
};

// Registers libandroid.so NDK shims (AAssetManager, ANativeWindow, ALooper, ASensor) and
// modular stateful libEGL.so + libGLESv2.so Host Thunk stubs.
void RegisterAndroidAndGraphicsShims(ThunkTable& thunks, const AndroidShimConfig& cfg);

// Returns live AAssetManager telemetry counters for the given ThunkTable.
[[nodiscard]] AssetManagerStats GetAssetManagerStats(const ThunkTable& thunks) noexcept;

// Wakes all blocking ALooper_pollOnce waiters associated with this ThunkTable (for clean shutdown).
void WakeAllAndroidLoopers(const ThunkTable& thunks) noexcept;

// Dynamically updates ANativeWindow_getWidth/getHeight (and bound graphics backend) on window resize.
void SetAndroidWindowSize(ThunkTable& thunks, std::uint32_t width, std::uint32_t height) noexcept;

} // namespace nemc::thunk
