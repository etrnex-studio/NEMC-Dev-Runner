// SPDX-License-Identifier: Apache-2.0
// Private thread-aware headless EGL 1.5 display/config/surface/context state helper for L2:thunk.
#pragma once

#include "nemc/thunk/graphics_backend.hpp"

#include <cstdint>
#include <thread>
#include <unordered_map>

namespace nemc::thunk::graphics::detail {

inline constexpr std::uint64_t kEglDisplayHandle = 0xE6100001ULL;
inline constexpr std::uint64_t kEglConfigHandle  = 0xE6CF0001ULL;
inline constexpr std::uint64_t kEglSurfaceBase   = 0xE65F0000ULL;
inline constexpr std::uint64_t kEglContextBase   = 0xE6C70000ULL;

inline constexpr std::uint32_t kEglSuccess    = 0x3000U;
inline constexpr std::uint32_t kEglBadContext = 0x3006U;
inline constexpr std::uint32_t kEglBadDisplay = 0x3008U;
inline constexpr std::uint32_t kEglBadSurface = 0x300DU;

struct EglSurfaceRecord {
    std::uint32_t width = 1280;
    std::uint32_t height = 720;
    bool is_pbuffer = false;
};

struct EglContextRecord {
    std::int32_t major_version = 3;
    std::int32_t minor_version = 0;
};

struct EglThreadBinding {
    std::uint64_t display = 0;
    std::uint64_t draw_surface = 0;
    std::uint64_t read_surface = 0;
    std::uint64_t context = 0;
};

class HeadlessEglState {
public:
    HeadlessEglState(std::uint32_t width, std::uint32_t height)
        : width_(width > 0 ? width : 1280), height_(height > 0 ? height : 720) {}

    std::uint32_t width() const noexcept { return width_; }
    std::uint32_t height() const noexcept { return height_; }
    void SetWindowSize(std::uint32_t w, std::uint32_t h) noexcept {
        if (w > 0) width_ = w;
        if (h > 0) height_ = h;
        for (auto& [id, surf] : surfaces_) {
            if (!surf.is_pbuffer) {
                surf.width = width_;
                surf.height = height_;
            }
        }
    }

    std::uint64_t GetDisplay(std::uint64_t) noexcept {
        egl_error_ = kEglSuccess;
        return kEglDisplayHandle;
    }
    bool Initialize(std::uint64_t display, std::int32_t* major, std::int32_t* minor, GraphicsStats& stats) noexcept {
        if (display != kEglDisplayHandle) { egl_error_ = kEglBadDisplay; return false; }
        initialized_ = true;
        ++stats.egl_init_calls;
        if (major) *major = 1;
        if (minor) *minor = 5;
        egl_error_ = kEglSuccess;
        return true;
    }
    bool Terminate(std::uint64_t display) noexcept {
        if (display != kEglDisplayHandle) { egl_error_ = kEglBadDisplay; return false; }
        initialized_ = false;
        bindings_.clear();
        egl_error_ = kEglSuccess;
        return true;
    }
    std::uint32_t GetError() noexcept {
        const std::uint32_t err = egl_error_;
        egl_error_ = kEglSuccess;
        return err;
    }
    const char* QueryString(std::int32_t name) const noexcept {
        switch (name) {
            case 0x3053: return "NEMC-Dev-Runner";
            case 0x3054: return "1.5 NEMC-Dev-Runner";
            case 0x3055:
                return "EGL_KHR_create_context EGL_KHR_surfaceless_context EGL_KHR_image_base "
                       "EGL_KHR_fence_sync EGL_KHR_wait_sync "
                       "EGL_ANDROID_presentation_time EGL_ANDROID_recordable EGL_EXT_create_context_robustness";
            case 0x308D: return "OpenGL_ES";
            default: return "";
        }
    }
    bool GetConfigs(std::uint64_t display, std::uint64_t* configs,
                    std::int32_t config_size, std::int32_t* num_config) noexcept {
        if (display != kEglDisplayHandle) { egl_error_ = kEglBadDisplay; return false; }
        if (configs && config_size > 0) configs[0] = kEglConfigHandle;
        if (num_config) *num_config = (configs && config_size <= 0) ? 0 : 1;
        egl_error_ = kEglSuccess;
        return true;
    }
    bool GetConfigAttrib(std::uint64_t display, std::int32_t attribute, std::int32_t* value) const noexcept {
        if (display != kEglDisplayHandle || !value) return false;
        switch (attribute) {
            case 0x3020: *value = 32; break;       // EGL_BUFFER_SIZE
            case 0x3021: case 0x3022: case 0x3023: case 0x3024: case 0x3026: *value = 8; break;
            case 0x3025: *value = 24; break;       // EGL_DEPTH_SIZE
            case 0x3027: *value = 0x3038; break;   // EGL_CONFIG_CAVEAT = EGL_NONE
            case 0x3028: case 0x302D: case 0x302E: case 0x3039: case 0x303A: case 0x303C: *value = 1; break;
            case 0x302A: case 0x302C: *value = 4096; break;
            case 0x302B: *value = 4096 * 4096; break;
            case 0x3033: *value = 0x0005; break;   // EGL_WINDOW_BIT | EGL_PBUFFER_BIT
            case 0x3034: *value = 0x3038; break;   // EGL_TRANSPARENT_TYPE = EGL_NONE
            case 0x303F: *value = 0x308E; break;   // EGL_COLOR_BUFFER_TYPE = EGL_RGB_BUFFER
            case 0x3040: case 0x3042: *value = 0x0044; break; // ES2 | ES3_KHR
            default: *value = 0; break;
        }
        return true;
    }
    std::uint64_t CreateWindowSurface(std::uint64_t display) {
        if (display != kEglDisplayHandle) { egl_error_ = kEglBadDisplay; return 0; }
        const std::uint64_t h = kEglSurfaceBase + next_surface_id_++;
        surfaces_[h] = EglSurfaceRecord{width_, height_, false};
        egl_error_ = kEglSuccess;
        return h;
    }
    std::uint64_t CreatePbufferSurface(std::uint64_t display, const std::int32_t* attrib_list) {
        if (display != kEglDisplayHandle) { egl_error_ = kEglBadDisplay; return 0; }
        std::uint32_t w = 1, h = 1;
        if (attrib_list) {
            for (std::size_t i = 0; i < 64 && attrib_list[i] != 0x3038; i += 2) {
                if (attrib_list[i] == 0x3057 && attrib_list[i + 1] > 0) w = static_cast<std::uint32_t>(attrib_list[i + 1]);
                if (attrib_list[i] == 0x3056 && attrib_list[i + 1] > 0) h = static_cast<std::uint32_t>(attrib_list[i + 1]);
            }
        }
        const std::uint64_t s = kEglSurfaceBase + next_surface_id_++;
        surfaces_[s] = EglSurfaceRecord{w, h, true};
        egl_error_ = kEglSuccess;
        return s;
    }
    bool DestroySurface(std::uint64_t display, std::uint64_t surface) {
        if (display != kEglDisplayHandle) { egl_error_ = kEglBadDisplay; return false; }
        surfaces_.erase(surface);
        for (auto& [tid, b] : bindings_) {
            if (b.draw_surface == surface) b.draw_surface = 0;
            if (b.read_surface == surface) b.read_surface = 0;
        }
        egl_error_ = kEglSuccess;
        return true;
    }
    bool QuerySurface(std::uint64_t display, std::uint64_t surface,
                      std::int32_t attribute, std::int32_t* value) const noexcept {
        if (display != kEglDisplayHandle || !value) return false;
        auto it = surfaces_.find(surface);
        const std::uint32_t w = (it != surfaces_.end()) ? it->second.width : width_;
        const std::uint32_t h = (it != surfaces_.end()) ? it->second.height : height_;
        switch (attribute) {
            case 0x3057: *value = static_cast<std::int32_t>(w); break; // EGL_WIDTH
            case 0x3056: *value = static_cast<std::int32_t>(h); break; // EGL_HEIGHT
            case 0x3028: *value = 1; break;                            // EGL_CONFIG_ID
            case 0x3080: case 0x3081: *value = 0x305C; break;          // EGL_NO_TEXTURE
            case 0x3086: *value = 0x3084; break;                       // EGL_BACK_BUFFER
            case 0x3090: case 0x3091: *value = 960000; break;          // DPI * 10000
            case 0x3092: *value = 10000; break;                        // EGL_PIXEL_ASPECT_RATIO
            case 0x3093: *value = 0x3095; break;                       // EGL_BUFFER_DESTROYED
            default: *value = 0; break;
        }
        return true;
    }
    std::uint64_t CreateContext(std::uint64_t display, const std::int32_t* attrib_list) {
        if (display != kEglDisplayHandle) { egl_error_ = kEglBadDisplay; return 0; }
        EglContextRecord rec{};
        if (attrib_list) {
            for (std::size_t i = 0; i < 32 && attrib_list[i] != 0x3038; i += 2) {
                if (attrib_list[i] == 0x3098) rec.major_version = attrib_list[i + 1];
                if (attrib_list[i] == 0x30FB) rec.minor_version = attrib_list[i + 1];
            }
        }
        const std::uint64_t ctx = kEglContextBase + next_context_id_++;
        contexts_[ctx] = rec;
        egl_error_ = kEglSuccess;
        return ctx;
    }
    bool DestroyContext(std::uint64_t display, std::uint64_t context) {
        if (display != kEglDisplayHandle) { egl_error_ = kEglBadDisplay; return false; }
        contexts_.erase(context);
        for (auto& [tid, b] : bindings_) {
            if (b.context == context) b = EglThreadBinding{};
        }
        egl_error_ = kEglSuccess;
        return true;
    }
    bool QueryContext(std::uint64_t display, std::uint64_t context,
                      std::int32_t attribute, std::int32_t* value) const noexcept {
        if (display != kEglDisplayHandle || !value) return false;
        auto it = contexts_.find(context);
        if (it == contexts_.end()) return false;
        switch (attribute) {
            case 0x3098: *value = it->second.major_version; break;
            case 0x30FB: *value = it->second.minor_version; break;
            case 0x3097: *value = 0x30A0; break; // EGL_OPENGL_ES_API
            case 0x3028: *value = 1; break;      // EGL_CONFIG_ID
            case 0x3086: *value = 0x3084; break; // EGL_BACK_BUFFER
            default: *value = 0; break;
        }
        return true;
    }
    bool MakeCurrent(std::uint64_t display, std::uint64_t draw_s,
                     std::uint64_t read_s, std::uint64_t context) {
        if (display != kEglDisplayHandle) { egl_error_ = kEglBadDisplay; return false; }
        if (context != 0 && !contexts_.contains(context)) { egl_error_ = kEglBadContext; return false; }
        if (draw_s != 0 && !surfaces_.contains(draw_s)) { egl_error_ = kEglBadSurface; return false; }
        if (read_s != 0 && !surfaces_.contains(read_s)) { egl_error_ = kEglBadSurface; return false; }
        const auto tid = std::this_thread::get_id();
        if (context == 0) {
            bindings_.erase(tid);
        } else {
            bindings_[tid] = EglThreadBinding{display, draw_s, read_s, context};
        }
        egl_error_ = kEglSuccess;
        return true;
    }
    bool ReleaseThread() noexcept {
        bindings_.erase(std::this_thread::get_id());
        egl_error_ = kEglSuccess;
        return true;
    }
    std::uint64_t CurrentDisplay() const noexcept {
        auto it = bindings_.find(std::this_thread::get_id());
        return (it != bindings_.end()) ? it->second.display : 0ULL;
    }
    std::uint64_t CurrentContext() const noexcept {
        auto it = bindings_.find(std::this_thread::get_id());
        return (it != bindings_.end()) ? it->second.context : 0ULL;
    }
    std::uint64_t CurrentSurface(std::int32_t readdraw) const noexcept {
        auto it = bindings_.find(std::this_thread::get_id());
        if (it == bindings_.end()) return 0ULL;
        return (readdraw == 0x305A) ? it->second.read_surface : it->second.draw_surface;
    }
    bool SwapBuffers(std::uint64_t display, std::uint64_t surface, GraphicsStats& stats) noexcept {
        if (display != kEglDisplayHandle) { egl_error_ = kEglBadDisplay; return false; }
        if (surface != 0 && !surfaces_.contains(surface)) { egl_error_ = kEglBadSurface; return false; }
        ++stats.egl_swap_buffers_calls;
        egl_error_ = kEglSuccess;
        return true;
    }
    bool SwapInterval(std::uint64_t display) noexcept {
        if (display != kEglDisplayHandle) { egl_error_ = kEglBadDisplay; return false; }
        egl_error_ = kEglSuccess;
        return true;
    }

private:
    std::uint32_t width_ = 1280;
    std::uint32_t height_ = 720;
    bool initialized_ = false;
    std::uint32_t egl_error_ = kEglSuccess;
    std::uint64_t next_surface_id_ = 1;
    std::uint64_t next_context_id_ = 1;
    std::unordered_map<std::thread::id, EglThreadBinding> bindings_;
    std::unordered_map<std::uint64_t, EglSurfaceRecord> surfaces_;
    std::unordered_map<std::uint64_t, EglContextRecord> contexts_;
};

} // namespace nemc::thunk::graphics::detail
