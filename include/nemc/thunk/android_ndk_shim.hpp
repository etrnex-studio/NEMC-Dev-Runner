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

struct AudioStats {
    std::uint64_t streams_opened = 0;
    std::uint64_t streams_started = 0;
    std::uint64_t callbacks_invoked = 0;
    std::uint64_t non_zero_callbacks = 0;
    std::uint64_t frames_rendered = 0;
    std::uint64_t wasapi_streams_started = 0;
    std::uint64_t xruns = 0;
    bool silent_sink = true;
    float peak_amplitude = 0.0f;
};

struct AndroidShimConfig {
    RuntimePaths paths;
    std::filesystem::path extracted_assets_dir;
    std::filesystem::path user_data_dir;
    const IAssetProvider* asset_provider = nullptr;
    IGraphicsBackend* graphics_backend = nullptr;
    std::uint32_t window_width = 1280;
    std::uint32_t window_height = 720;
    bool audio_silent_sink = true;
};

// Registers libandroid.so NDK shims (AAssetManager, ANativeWindow, ALooper, ASensor),
// libaaudio.so audio shims (WASAPI / null-sink), and modular stateful EGL/GLESv2 Host Thunks.
void RegisterAndroidAndGraphicsShims(ThunkTable& thunks, const AndroidShimConfig& cfg);

// Returns live AAssetManager telemetry counters for the given ThunkTable.
[[nodiscard]] AssetManagerStats GetAssetManagerStats(const ThunkTable& thunks) noexcept;

// Returns live libaaudio.so / WASAPI audio telemetry counters for the given ThunkTable.
[[nodiscard]] AudioStats GetAudioStats(const ThunkTable& thunks) noexcept;

// Wakes all blocking ALooper_pollOnce waiters and signals active AAudio streams to stop.
void WakeAllAndroidLoopers(const ThunkTable& thunks) noexcept;

// Erases an exiting guest thread's ALooper registration from LooperRegistry to prevent leaks.
void CleanupAndroidLooperThreadExit(const ThunkTable& thunks, GuestAddr tpidr_el0) noexcept;

// Signals all active AAudio/WASAPI audio streams associated with this ThunkTable to stop cleanly.
void StopAllAndroidAudio(const ThunkTable& thunks) noexcept;

// Opens/writes/closes push-mode PCM_I16 audio streams (for org/fmod/AudioDevice AudioTrack output).
[[nodiscard]] std::uint64_t OpenHostAudioOutput(ThunkTable& thunks,
                                                std::int32_t sample_rate,
                                                std::int32_t channel_count);
void WriteHostAudioOutputI16(ThunkTable& thunks,
                             std::uint64_t stream_id,
                             const std::int16_t* samples,
                             std::uint32_t frame_count);
void CloseHostAudioOutput(ThunkTable& thunks, std::uint64_t stream_id) noexcept;

// Dynamically updates ANativeWindow_getWidth/getHeight (and bound graphics backend) on window resize.
void SetAndroidWindowSize(ThunkTable& thunks, std::uint32_t width, std::uint32_t height) noexcept;

} // namespace nemc::thunk
