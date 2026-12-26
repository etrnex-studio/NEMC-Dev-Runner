// SPDX-License-Identifier: Apache-2.0
// Per-thread shared secondary WGL/ANGLE context registry for secondary EGL threads.
// Lets secondary RNGL/loader threads bind shared GPU contexts without disturbing RenderThread.
#pragma once

#ifdef _WIN32

#include "thunk/graphics/win32/win32_egl_loader.hpp"

#include <cstdint>
#include <cstring>
#include <unordered_map>

namespace nemc::thunk::graphics::detail {

struct SecondaryWglRegistry {
    using CreateAttribsFn = HGLRC(__stdcall*)(HDC, HGLRC, const int*);
    struct Entry {
        HGLRC primary = nullptr;
        HGLRC shared = nullptr;
        void* angle_display = nullptr;
        void* angle_primary = nullptr;
        void* angle_ctx = nullptr;
    };

    HGLRC cached_primary = nullptr;
    CreateAttribsFn create_attribs = nullptr;
    std::unordered_map<DWORD, Entry> by_tid;

    static SecondaryWglRegistry& Instance() noexcept {
        static SecondaryWglRegistry inst;
        return inst;
    }

    void CacheCreateAttribsLocked(const Win32GpuContext& gpu) noexcept {
        if (!gpu.using_wgl || !gpu.wgl_ctx || !gpu.wgl.wglGetProcAddress) return;
        if (cached_primary == gpu.wgl_ctx && create_attribs) return;
        cached_primary = gpu.wgl_ctx;
        create_attribs = nullptr;
        const PROC raw = gpu.wgl.wglGetProcAddress("wglCreateContextAttribsARB");
        const auto bits = reinterpret_cast<std::uintptr_t>(raw);
        if (bits > 3 && bits != static_cast<std::uintptr_t>(-1)) {
            std::memcpy(&create_attribs, &raw, sizeof(create_attribs));
        }
    }

    bool BindSecondaryLocked(const Win32GpuContext& gpu, HDC hdc, DWORD cur_tid) noexcept {
        auto& ent = by_tid[cur_tid];
        if (gpu.using_wgl && hdc && gpu.wgl_ctx && gpu.wgl.wglMakeCurrent) {
            if (ent.primary != gpu.wgl_ctx) {
                if (ent.shared && gpu.wgl.wglDeleteContext) (void)gpu.wgl.wglDeleteContext(ent.shared);
                ent.shared = nullptr;
                ent.primary = gpu.wgl_ctx;
            }
            if (!ent.shared && create_attribs) {
                const int compat43[] = {0x2091, 4, 0x2092, 3, 0x9126, 0x0002, 0};
                const int compat33[] = {0x2091, 3, 0x2092, 3, 0x9126, 0x0002, 0};
                const int core33[]   = {0x2091, 3, 0x2092, 3, 0x9126, 0x0001, 0};
                if (gpu.wgl_core_profile) {
                    ent.shared = create_attribs(hdc, gpu.wgl_ctx, core33);
                } else {
                    ent.shared = create_attribs(hdc, gpu.wgl_ctx, compat43);
                    if (!ent.shared) ent.shared = create_attribs(hdc, gpu.wgl_ctx, compat33);
                    if (!ent.shared) ent.shared = create_attribs(hdc, gpu.wgl_ctx, core33);
                }
            }
            if (ent.shared && gpu.wgl.wglMakeCurrent(hdc, ent.shared) != FALSE) return true;
        } else if (gpu.using_angle && gpu.angle_display && gpu.angle_ctx && gpu.angle.eglMakeCurrent) {
            if (ent.angle_display != gpu.angle_display || ent.angle_primary != gpu.angle_ctx) {
                if (ent.angle_ctx && ent.angle_display == gpu.angle_display && gpu.angle.eglDestroyContext) {
                    (void)gpu.angle.eglDestroyContext(gpu.angle_display, ent.angle_ctx);
                }
                ent.angle_ctx = nullptr;
                ent.angle_display = gpu.angle_display;
                ent.angle_primary = gpu.angle_ctx;
            }
            if (!ent.angle_ctx && gpu.angle.eglCreateContext) {
                const std::int32_t ctx_es3[] = {0x3098, 3, 0x3038};
                const std::int32_t ctx_es2[] = {0x3098, 2, 0x3038};
                ent.angle_ctx = gpu.angle.eglCreateContext(gpu.angle_display, gpu.angle_config, gpu.angle_ctx, ctx_es3);
                if (!ent.angle_ctx) ent.angle_ctx = gpu.angle.eglCreateContext(gpu.angle_display, gpu.angle_config, gpu.angle_ctx, ctx_es2);
            }
            if (ent.angle_ctx && gpu.angle.eglMakeCurrent(gpu.angle_display, nullptr, nullptr, ent.angle_ctx) != 0) {
                return true;
            }
        }
        return false;
    }

    void ReleaseSecondaryLocked(const Win32GpuContext& gpu, DWORD cur_tid) noexcept {
        auto it = by_tid.find(cur_tid);
        if (it == by_tid.end()) return;
        if (gpu.using_wgl && gpu.wgl.wglMakeCurrent) {
            (void)gpu.wgl.wglMakeCurrent(nullptr, nullptr);
            if (it->second.shared && gpu.wgl.wglDeleteContext) (void)gpu.wgl.wglDeleteContext(it->second.shared);
        } else if (gpu.using_angle && gpu.angle_display) {
            if (gpu.angle.eglMakeCurrent) (void)gpu.angle.eglMakeCurrent(gpu.angle_display, nullptr, nullptr, nullptr);
            if (it->second.angle_ctx && gpu.angle.eglDestroyContext) (void)gpu.angle.eglDestroyContext(gpu.angle_display, it->second.angle_ctx);
            if (gpu.angle.eglReleaseThread) (void)gpu.angle.eglReleaseThread();
        }
        by_tid.erase(it);
    }
};

} // namespace nemc::thunk::graphics::detail

#endif // _WIN32
