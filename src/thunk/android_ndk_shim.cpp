// SPDX-License-Identifier: Apache-2.0
// Coordinates libandroid.so NDK shims (AAssetManager, ANativeWindow, ALooper, AConfig) and EGL/GLES.
#include "nemc/thunk/android_ndk_shim.hpp"
#include "nemc/common/log.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "thunk/android/asset_manager_shim.hpp"
#include "thunk/android/audio/aaudio_shim.hpp"
#include "thunk/android/looper_shim.hpp"
#include "thunk/arm64_inline/inline_gl.hpp"
#include "thunk/graphics/thunks/egl_gles_thunk.hpp"

#include <atomic>
#include <cstring>
#include <memory>
#include <mutex>
#include <unordered_map>

namespace nemc::thunk {

namespace {

constexpr GuestAddr kWindowHandle    = 0xA0B00001ULL;
constexpr GuestAddr kConfigHandle    = 0xA0D00001ULL;
constexpr GuestAddr kSensorMgrHandle = 0xA0E00001ULL;

struct WindowState {
    std::atomic<std::uint32_t> width{1280};
    std::atomic<std::uint32_t> height{720};
    std::atomic<std::int32_t> format{1}; // WINDOW_FORMAT_RGBA_8888
    std::atomic<std::uint32_t> ref_count{1};
    IGraphicsBackend* backend = nullptr;
};

std::mutex g_window_state_mu;
std::unordered_map<const ThunkTable*, std::weak_ptr<WindowState>> g_window_states;

} // namespace

AssetManagerStats GetAssetManagerStats(const ThunkTable& thunks) noexcept {
    return android::QueryAssetManagerStats(thunks);
}

AudioStats GetAudioStats(const ThunkTable& thunks) noexcept {
    return android::audio::QueryAudioStats(thunks);
}

void StopAllAndroidAudio(const ThunkTable& thunks) noexcept {
    android::audio::StopAllAAudioStreamsForTable(thunks);
}

std::uint64_t OpenHostAudioOutput(ThunkTable& thunks,
                                  std::int32_t sample_rate,
                                  std::int32_t channel_count) {
    return android::audio::OpenHostPcmStream(thunks, sample_rate, channel_count);
}

void WriteHostAudioOutputI16(ThunkTable& thunks,
                             std::uint64_t stream_id,
                             const std::int16_t* samples,
                             std::uint32_t frame_count) {
    android::audio::WriteHostPcmStreamI16(thunks, stream_id, samples, frame_count);
}

void CloseHostAudioOutput(ThunkTable& thunks, std::uint64_t stream_id) noexcept {
    android::audio::CloseHostPcmStream(thunks, stream_id);
}

void WakeAllAndroidLoopers(const ThunkTable& thunks) noexcept {
    android::WakeAllLoopersForTable(thunks);
    android::audio::StopAllAAudioStreamsForTable(thunks);
}

void CleanupAndroidLooperThreadExit(const ThunkTable& thunks, GuestAddr tpidr_el0) noexcept {
    android::CleanupLooperThreadExitForTable(thunks, tpidr_el0);
}

void SetAndroidWindowSize(ThunkTable& thunks, std::uint32_t width, std::uint32_t height) noexcept {
    if (width == 0 || height == 0) return;
    std::shared_ptr<WindowState> win;
    {
        std::lock_guard<std::mutex> lk(g_window_state_mu);
        if (auto it = g_window_states.find(&thunks); it != g_window_states.end()) {
            win = it->second.lock();
        }
    }
    if (!win) return;
    win->width.store(width, std::memory_order_release);
    win->height.store(height, std::memory_order_release);
    if (win->backend) {
        win->backend->SetWindowSize(width, height);
    }
}

void RegisterAndroidAndGraphicsShims(ThunkTable& thunks, const AndroidShimConfig& cfg) {
    if (!cfg.paths.userdata_root.empty()) {
        SetBionicSandboxPaths(thunks, cfg.paths);
    } else if (!cfg.user_data_dir.empty()) {
        SetBionicSandboxRoot(thunks, cfg.user_data_dir);
    }

    auto win = std::make_shared<WindowState>();
    win->width.store(cfg.window_width > 0 ? cfg.window_width : 1280, std::memory_order_relaxed);
    win->height.store(cfg.window_height > 0 ? cfg.window_height : 720, std::memory_order_relaxed);
    win->backend = cfg.graphics_backend;
    {
        std::lock_guard<std::mutex> lk(g_window_state_mu);
        for (auto it = g_window_states.begin(); it != g_window_states.end();) {
            if (it->second.expired()) it = g_window_states.erase(it);
            else ++it;
        }
        g_window_states[&thunks] = win;
    }

    // 1. Real on-demand APK-backed AAssetManager / AAsset / AAssetDir NDK shims + telemetry.
    android::RegisterAssetManagerShims(thunks, cfg);

    // 2. Stateful ANativeWindow geometry, format & lifecycle shims.
    (void)thunks.Register("ANativeWindow_fromSurface", "libandroid.so", [win](GuestCpuState& st) {
        if (st.x[1] == 0) { st.x[0] = 0; return; }
        win->ref_count.fetch_add(1, std::memory_order_relaxed);
        st.x[0] = kWindowHandle;
    }, false);
    (void)thunks.Register("ANativeWindow_acquire", "libandroid.so", [win](GuestCpuState& st) {
        if (st.x[0] != 0) win->ref_count.fetch_add(1, std::memory_order_relaxed);
        st.x[0] = 0;
    }, false);
    (void)thunks.Register("ANativeWindow_release", "libandroid.so", [win](GuestCpuState& st) {
        if (st.x[0] != 0) win->ref_count.fetch_sub(1, std::memory_order_relaxed);
        st.x[0] = 0;
    }, false);
    (void)thunks.Register("ANativeWindow_getWidth", "libandroid.so", [win](GuestCpuState& st) {
        const std::uint32_t bw = win->backend ? win->backend->WindowWidth() : 0U;
        st.x[0] = (bw > 0U) ? bw : win->width.load(std::memory_order_acquire);
    }, false);
    (void)thunks.Register("ANativeWindow_getHeight", "libandroid.so", [win](GuestCpuState& st) {
        const std::uint32_t bh = win->backend ? win->backend->WindowHeight() : 0U;
        st.x[0] = (bh > 0U) ? bh : win->height.load(std::memory_order_acquire);
    }, false);
    (void)thunks.Register("ANativeWindow_getFormat", "libandroid.so", [win](GuestCpuState& st) {
        st.x[0] = static_cast<std::uint64_t>(win->format.load(std::memory_order_acquire));
    }, false);
    (void)thunks.Register("ANativeWindow_setBuffersGeometry", "libandroid.so", [win](GuestCpuState& st) {
        const std::int32_t w = static_cast<std::int32_t>(st.x[1]);
        const std::int32_t h = static_cast<std::int32_t>(st.x[2]);
        const std::int32_t fmt = static_cast<std::int32_t>(st.x[3]);
        if (w > 0) win->width.store(static_cast<std::uint32_t>(w), std::memory_order_release);
        if (h > 0) win->height.store(static_cast<std::uint32_t>(h), std::memory_order_release);
        if (fmt > 0) win->format.store(fmt, std::memory_order_release);
        if (win->backend && w > 0 && h > 0) {
            win->backend->SetWindowSize(static_cast<std::uint32_t>(w), static_cast<std::uint32_t>(h));
        }
        st.x[0] = 0;
    }, false);

    // 3. AConfiguration locale queries ("en" / "US").
    (void)thunks.Register("AConfiguration_new", "libandroid.so", [](GuestCpuState& st) { st.x[0] = kConfigHandle; }, false, 0);
    (void)thunks.Register("AConfiguration_delete", "libandroid.so", [](GuestCpuState& st) { st.x[0] = 0; }, false, 1);
    (void)thunks.Register("AConfiguration_fromAssetManager", "libandroid.so", [](GuestCpuState& st) { st.x[0] = 0; }, false, 2);
    (void)thunks.Register("AConfiguration_getLanguage", "libandroid.so", [&thunks](GuestCpuState& st) {
        (void)thunks.arena().WriteBytes(st.x[1], "en", 2);
        st.x[0] = 0;
    }, false, 2);
    (void)thunks.Register("AConfiguration_getCountry", "libandroid.so", [&thunks](GuestCpuState& st) {
        (void)thunks.arena().WriteBytes(st.x[1], "US", 2);
        st.x[0] = 0;
    }, false, 2);

    // 4. Real ALooper pipe/fd event dispatch (required by AGDK GameActivity).
    android::RegisterLooperShims(thunks);

    // 5. ASensor & APerformanceHint shims.
    (void)thunks.Register("ASensorManager_getInstance", "libandroid.so", [](GuestCpuState& st) { st.x[0] = kSensorMgrHandle; }, false, 0);
    static constexpr const char* kAuxAndroid[] = {
        "APerformanceHint_closeSession", "APerformanceHint_createSession",
        "APerformanceHint_getManager", "APerformanceHint_reportActualWorkDuration",
        "ASensorEventQueue_disableSensor", "ASensorEventQueue_enableSensor",
        "ASensorEventQueue_getEvents", "ASensorEventQueue_setEventRate",
        "ASensorManager_createEventQueue", "ASensorManager_getDefaultSensor",
        "ASensor_getMinDelay",
    };
    for (const char* s : kAuxAndroid) {
        (void)thunks.Register(s, "libandroid.so", [s](GuestCpuState& st) {
            log::Debug("AndroidShim", std::string("Thunk invoked: ") + s);
            st.x[0] = 0;
        }, false, 4);
    }

    // 6. Real libaaudio.so NDK audio shims (WASAPI shared event-driven or silent null-sink).
    android::audio::RegisterAAudioShims(thunks, cfg);

    // 7. Modular stateful EGL 1.5 + GLESv2/ES 3.0 Host Thunk bridge + PIC ARM64 shadow fast-paths.
    graphics::RegisterGraphicsShims(thunks, cfg);
    arm64_inline::RegisterInlineGl(thunks);
}

} // namespace nemc::thunk
