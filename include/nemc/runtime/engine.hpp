// SPDX-License-Identifier: Apache-2.0
// Top-level L4 runtime orchestrator combining BYOB, Fastmem, Thunks, ELF64, FakeJVM, and JIT.
// Provides dry-load, 9-module boot probing, and real GameActivity/MainActivity lifecycle runs.
#pragma once

#include "nemc/byob/apk_asset_store.hpp"
#include "nemc/byob/apk_extractor.hpp"
#include "nemc/common/device_profile.hpp"
#include "nemc/common/guest_thread.hpp"
#include "nemc/common/launch_mode.hpp"
#include "nemc/common/mock_proxy_config.hpp"
#include "nemc/common/process_memory.hpp"
#include "nemc/common/runtime_paths.hpp"
#include "nemc/common/tracy_config.hpp"
#include "nemc/common/types.hpp"
#include "nemc/common/world_config.hpp"
#include "nemc/elf/linker.hpp"
#include "nemc/jit/cpu_backend.hpp"
#include "nemc/jni/fake_jvm.hpp"
#include "nemc/jni/main_activity_bridge.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/runtime/lobby_mock_bridge.hpp"
#include "nemc/thunk/android_ndk_shim.hpp"
#include "nemc/thunk/font_rasterizer.hpp"
#include "nemc/thunk/graphics_backend.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace nemc::runtime {

struct EngineOptions {
    std::filesystem::path apk_path;
    std::filesystem::path cache_dir = "./cache";
    std::filesystem::path data_dir;
    std::string profile_name;
    bool ephemeral_profile = false;
    bool enable_jit_disk_cache = true;
    bool prewarm_shaders = false;
    bool ui_font_mipmaps = true;
    int lobby_fps_cap = 120;
    std::string world_id;
    bool offline_cocos_gui = false;
    LaunchMode launch_mode = LaunchMode::Direct;
    CocosSurfaceMode cocos_surface_mode = CocosSurfaceMode::Auto;
    bool hide_launcher_update_ui = false;
    bool hide_dev_watermark = false;
    bool plain_py_loader = false;
    std::vector<std::filesystem::path> mod_paths;
    bool enable_safaia_loopback = false;
    bool safaia_allow_lan = false;
    std::string safaia_target;
    std::string safaia_host;
    std::uint16_t safaia_port = 0;
    TracyConfig tracy{};
    WorldType world_type = WorldType::Flat;
    std::string world_config_spec;
    WorldCreationConfig world_config{};
    InputMode input_mode = InputMode::NativeKbMouse;
    std::string device_seed;
    MockProxyConfig mock_proxy{};
    std::filesystem::path ca_cert_path;
    std::string enter_world_name;
    bool silent_audio = false;
    bool enable_cycle_counting_in_run = false;
    std::uint64_t fastmem_reserve_bytes = 32ULL * 1024 * 1024 * 1024;
    bool enable_direct_fastmem = true;
    bool enable_native_interpose = true;
    jit::CpuBackendConfig jit_cfg{};
    std::size_t max_ctors_per_module = 0; // 0 = unlimited (execute all DT_INIT_ARRAY ctors)
    bool windowed = false;
    std::uint32_t window_width = 1280;
    std::uint32_t window_height = 720;
    std::uint32_t max_frames = 3;
    std::uint64_t timeout_ms = 8000;
    std::filesystem::path screenshot_path;
    std::filesystem::path py_script_path;
    std::string py_eval_expr;
    std::string js_call_json;
    std::string launch_command;
};

struct DryLoadSummary {
    byob::ExtractionResult extraction;
    elf::LinkReport link_report;
    jni::MainActivityBootPlan boot_plan;
    std::string jit_backend_name;
    bool direct_fastmem_enabled = false;
    std::string graphics_backend_name;
    GuestAddr main_thread_tls = 0;
    std::size_t registered_thunks = 0;
    std::size_t indexed_apk_assets = 0;
    std::uint64_t indexed_apk_asset_bytes = 0;
};

struct ModuleProbeResult {
    std::string name;
    bool init_attempted = false;
    bool init_succeeded = false;
    std::size_t ctors_total = 0;
    std::size_t ctors_attempted = 0;
    std::size_t ctors_succeeded = 0;
    bool jni_onload_attempted = false;
    bool jni_onload_succeeded = false;
    std::uint64_t jni_onload_return = 0;
    std::uint64_t ticks = 0;
    std::uint64_t thunk_calls = 0;
    std::uint64_t svc_calls = 0;
    std::string stop_reason;
};

struct BootProbeSummary {
    DryLoadSummary load;
    GuestAddr guest_stack_base = 0;
    GuestAddr guest_stack_top = 0;
    bool live_jit_enabled = false;
    std::size_t modules_completed = 0;
    std::size_t ctors_attempted = 0;
    std::size_t ctors_succeeded = 0;
    std::uint64_t total_ticks = 0;
    std::uint64_t total_thunk_calls = 0;
    std::uint64_t total_svc_calls = 0;
    bool fmod_jni_attempted = false;
    bool fmod_jni_succeeded = false;
    std::uint64_t fmod_jni_return = 0;
    bool minecraft_jni_attempted = false;
    bool minecraft_jni_succeeded = false;
    std::uint64_t minecraft_jni_return = 0;
    std::vector<ModuleProbeResult> module_results;
    std::vector<jni::RegisteredNativeMethod> registered_natives;
    jni::JniCallStats jni_stats{};
    thunk::GraphicsStats graphics_stats{};
    std::string first_stop_reason;
    std::vector<std::string> probe_events;
};

struct RunSummary {
    BootProbeSummary boot;
    bool game_activity_init_attempted = false;
    bool game_activity_init_succeeded = false;
    std::uint64_t game_activity_handle = 0;
    std::size_t lifecycle_steps_completed = 0;
    std::vector<std::string> lifecycle_events;
    bool engine_ready = false;
    std::uint64_t time_to_engine_ready_ms = 0;
    std::string engine_version;
    std::string game_sem_ver;
    std::uint64_t frames_pumped = 0;
    std::uint64_t run_elapsed_ms = 0;
    double avg_fps = 0.0;
    double p95_frame_ms = 0.0;
    double p99_frame_ms = 0.0;
    double max_frame_ms = 0.0;
    std::uint64_t spikes_gt_16ms = 0;
    std::uint64_t spikes_gt_50ms = 0;
    std::uint64_t spikes_gt_200ms = 0;
    double ticks_per_sec = 0.0;
    double thunks_per_sec = 0.0;
    bool interactive_closed_by_user = false;
    bool is_in_game = false;
    bool reached_hud_screen = false;
    std::uint64_t time_to_in_world_ms = 0;
    std::string top_screen;
    LaunchMode launch_mode = LaunchMode::Direct;
    WorldType world_type = WorldType::Flat;
    std::string proxy_url;
    bool proxy_login_ok = false;
    jni::LobbyJniStats lobby_stats{};
    std::uint64_t asset_lru_hits = 0;
    std::uint64_t asset_lru_misses = 0;
    bool cocos_surface_active = false;
    std::int32_t cocos_surface_slot = -1;
    std::uint64_t cocos_font_bitmaps_rendered = 0;
    std::uint64_t cocos_keyboard_events_sent = 0;
    bool enter_world_requested = false;
    bool js_call_invoked = false;
    jni::JsCallbackResult js_call_result{};
    std::uint64_t input_events_dispatched = 0;
    jit::FastmemTelemetry fastmem_telemetry{};
    jit::SharedJitCacheStats shared_jit_stats{};
    ProcessMemorySnapshot process_memory{};
    GuestThreadStats thread_stats{};
    thunk::AssetManagerStats asset_stats{};
    thunk::GraphicsStats graphics_stats{};
    jni::JniCallStats jni_stats{};
    std::vector<jni::RegisteredNativeMethod> registered_natives;
    bool screenshot_requested = false;
    bool screenshot_saved = false;
    std::uint32_t screenshot_width = 0;
    std::uint32_t screenshot_height = 0;
    double screenshot_non_black_ratio = 0.0;
    std::size_t screenshot_distinct_colors = 0;
    std::string screenshot_error;
    std::string run_stop_reason;
};

struct FramebufferCaptureInfo {
    std::uint32_t width = 0;
    std::uint32_t height = 0;
    std::uint64_t total_pixels = 0;
    std::uint64_t non_black_pixels = 0;
    double non_black_ratio = 0.0;
    std::size_t distinct_colors = 0;
};

[[nodiscard]] inline std::string FormatInitialWindowTitle(std::uint32_t width, std::uint32_t height) {
    return "NEMC-Dev-Runner | " + std::to_string(width) + "x" + std::to_string(height) + " | Loading...";
}

[[nodiscard]] inline std::string FormatLiveWindowTitle(double instant_fps,
                                                       std::uint32_t width,
                                                       std::uint32_t height,
                                                       bool engine_ready) {
    if (!engine_ready) return FormatInitialWindowTitle(width, height);
    const auto fps_int = std::llround(std::max(0.0, instant_fps));
    return "NEMC-Dev-Runner | " + std::to_string(fps_int) + " FPS | " +
           std::to_string(width) + "x" + std::to_string(height);
}

[[nodiscard]] Result<FramebufferCaptureInfo> SaveRgbaToBmp24(
    const std::filesystem::path& path,
    std::uint32_t width,
    std::uint32_t height,
    const std::vector<std::uint8_t>& rgba);

[[nodiscard]] std::filesystem::path StageDismissLauncherUpdateUiScript(const RuntimePaths& paths);
[[nodiscard]] std::filesystem::path StageEnterWorldScript(
    std::string_view world_name,
    WorldType world_type,
    const RuntimePaths& paths,
    bool hide_launcher_update_ui = true,
    bool offline_cocos_gui = false,
    std::string_view world_id = {},
    const std::vector<std::string>& resource_pack_names = {},
    const std::vector<std::string>& behavior_pack_names = {},
    bool hide_dev_watermark = false,
    const WorldCreationConfig& world_config = {});
[[nodiscard]] std::filesystem::path StagePostInGameRevealScript(const RuntimePaths& paths);
[[nodiscard]] std::filesystem::path StageRuntimeHookScript(const RuntimePaths& paths,
                                                           bool hide_dev_watermark = false);
[[nodiscard]] std::filesystem::path StagePlainPyLoaderScript(const RuntimePaths& paths,
                                                             bool enable_plain_py_loader,
                                                             std::string_view safaia_host = {},
                                                             std::uint16_t safaia_port = 0,
                                                             bool offline_mod_settings = false);

class RuntimeEngine {
public:
    RuntimeEngine() = default;
    ~RuntimeEngine();

    [[nodiscard]] Result<DryLoadSummary> PrepareAndLoad(const EngineOptions& opts);
    [[nodiscard]] Result<BootProbeSummary> BootProbe(const EngineOptions& opts);
    [[nodiscard]] Result<RunSummary> Run(const EngineOptions& opts);
    void CleanupEphemeralProfileOnly() noexcept;

private:
    void CancelAndJoinHudCleanupThread() noexcept;
    void JoinHudCleanupThread() noexcept;
    void LaunchCleanupTask(std::chrono::milliseconds delay, std::function<void()> task) noexcept;
    void ResetState() noexcept;
    [[nodiscard]] Result<BootProbeSummary> RunBootProbeInternal(const EngineOptions& opts);

    mem::FastmemArena arena_;
    GuestAddr gl_shadow_va_ = 0;
    RuntimePaths runtime_paths_{};
    std::filesystem::path ephemeral_profile_dir_;
    std::vector<std::string> mounted_resource_packs_;
    std::vector<std::string> mounted_behavior_packs_;
    WorldCreationConfig active_world_config_{};
    DeviceProfile device_profile_{};
    std::unique_ptr<byob::ApkAssetStore> asset_store_;
    std::unique_ptr<thunk::IFontRasterizer> font_rasterizer_;
    std::unique_ptr<thunk::IGraphicsBackend> graphics_;
    std::unique_ptr<thunk::ThunkTable> thunks_;
    std::unique_ptr<jni::FakeJvm> jvm_;
    std::unique_ptr<LobbyMockBridge> lobby_bridge_;
    std::unique_ptr<elf::Linker> linker_;
    std::unique_ptr<jit::ICpuBackend> cpu_;
    std::mutex cleanup_mu_;
    std::condition_variable cleanup_cv_;
    bool cleanup_cancel_requested_ = false;
    std::thread hud_cleanup_thread_;
};

} // namespace nemc::runtime
