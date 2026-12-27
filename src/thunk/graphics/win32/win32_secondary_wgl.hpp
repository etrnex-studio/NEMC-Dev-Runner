// SPDX-License-Identifier: Apache-2.0
// Per-thread shared secondary WGL/ANGLE context registry & pre-compiler shared context factory.
// Lets secondary RNGL/loader/prewarm threads bind shared GPU contexts without disturbing RenderThread.
#pragma once

#ifdef _WIN32

#include "thunk/graphics/win32/win32_egl_loader.hpp"

#include <cstdint>
#include <cstring>
#include <unordered_map>

namespace nemc::thunk::graphics::detail {

struct SharedPrewarmContext {
    HGLRC wgl_ctx = nullptr;
    void* angle_ctx = nullptr;
    void* angle_display = nullptr;
    HDC hdc = nullptr;
    bool using_wgl = false;
    bool using_angle = false;

    [[nodiscard]] bool valid() const noexcept {
        return (using_wgl && wgl_ctx != nullptr && hdc != nullptr) ||
               (using_angle && angle_ctx != nullptr && angle_display != nullptr);
    }
};

struct SecondaryWglRegistry {
    using CreateAttribsFn = HGLRC(__stdcall*)(HDC, HGLRC, const int*);
    using ShareListsFn = BOOL(__stdcall*)(HGLRC, HGLRC);
    struct Entry {
        HGLRC primary = nullptr;
        HGLRC shared = nullptr;
        void* angle_display = nullptr;
        void* angle_primary = nullptr;
        void* angle_ctx = nullptr;
    };

    HGLRC cached_primary = nullptr;
    CreateAttribsFn create_attribs = nullptr;
    ShareListsFn share_lists = nullptr;
    std::unordered_map<DWORD, Entry> by_tid;

    static SecondaryWglRegistry& Instance() noexcept {
        static SecondaryWglRegistry inst;
        return inst;
    }

    void CacheCreateAttribsLocked(const Win32GpuContext& gpu) noexcept {
        if (!gpu.using_wgl || !gpu.wgl_ctx || !gpu.wgl.wglGetProcAddress) return;
        if (cached_primary == gpu.wgl_ctx && (create_attribs || share_lists)) return;
        cached_primary = gpu.wgl_ctx;
        create_attribs = nullptr;
        const PROC raw = gpu.wgl.wglGetProcAddress("wglCreateContextAttribsARB");
        const auto bits = reinterpret_cast<std::uintptr_t>(raw);
        if (bits > 3 && bits != static_cast<std::uintptr_t>(-1)) {
            std::memcpy(&create_attribs, &raw, sizeof(create_attribs));
        }
        if (gpu.wgl.gl_mod) {
            share_lists = LoadWinProc<ShareListsFn>(gpu.wgl.gl_mod, "wglShareLists");
        }
    }

    [[nodiscard]] HGLRC CreateSharedWglHandleLocked(const Win32GpuContext& gpu, HDC hdc,
                                                    bool primary_idle) noexcept {
        if (!gpu.using_wgl || !hdc || !gpu.wgl_ctx) return nullptr;
        HGLRC shared = nullptr;
        if (create_attribs) {
            const int compat43[] = {0x2091, 4, 0x2092, 3, 0x9126, 0x0002, 0};
            const int compat33[] = {0x2091, 3, 0x2092, 3, 0x9126, 0x0002, 0};
            const int core33[]   = {0x2091, 3, 0x2092, 3, 0x9126, 0x0001, 0};
            if (gpu.wgl_core_profile) {
                shared = create_attribs(hdc, gpu.wgl_ctx, core33);
            } else {
                shared = create_attribs(hdc, gpu.wgl_ctx, compat43);
                if (!shared) shared = create_attribs(hdc, gpu.wgl_ctx, compat33);
                if (!shared) shared = create_attribs(hdc, gpu.wgl_ctx, core33);
            }
        } else if (primary_idle && share_lists && gpu.wgl.wglCreateContext) {
            // Strict wglShareLists sync: only use legacy wglShareLists when primary context is idle.
            shared = gpu.wgl.wglCreateContext(hdc);
            if (shared && share_lists(gpu.wgl_ctx, shared) == FALSE) {
                if (gpu.wgl.wglDeleteContext) (void)gpu.wgl.wglDeleteContext(shared);
                shared = nullptr;
            }
        }
        return shared;
    }

    // Creates a dedicated temporary shared context for the background shader pre-compiler.
    [[nodiscard]] SharedPrewarmContext CreatePrewarmContextLocked(const Win32GpuContext& gpu,
                                                                  HDC hdc,
                                                                  bool primary_idle) noexcept {
        SharedPrewarmContext ctx{};
        if (gpu.using_wgl && hdc && gpu.wgl_ctx) {
            ctx.wgl_ctx = CreateSharedWglHandleLocked(gpu, hdc, primary_idle);
            if (ctx.wgl_ctx) {
                ctx.hdc = hdc;
                ctx.using_wgl = true;
            }
        } else if (gpu.using_angle && gpu.angle_display && gpu.angle_ctx && gpu.angle.eglCreateContext) {
            const std::int32_t ctx_es3[] = {0x3098, 3, 0x3038};
            const std::int32_t ctx_es2[] = {0x3098, 2, 0x3038};
            ctx.angle_ctx = gpu.angle.eglCreateContext(gpu.angle_display, gpu.angle_config, gpu.angle_ctx, ctx_es3);
            if (!ctx.angle_ctx) {
                ctx.angle_ctx = gpu.angle.eglCreateContext(gpu.angle_display, gpu.angle_config, gpu.angle_ctx, ctx_es2);
            }
            if (ctx.angle_ctx) {
                ctx.angle_display = gpu.angle_display;
                ctx.using_angle = true;
            }
        }
        return ctx;
    }

    static void DestroyPrewarmContext(const Win32GpuContext& gpu, SharedPrewarmContext& ctx) noexcept {
        if (ctx.using_wgl && ctx.wgl_ctx) {
            if (gpu.wgl.wglMakeCurrent) (void)gpu.wgl.wglMakeCurrent(nullptr, nullptr);
            if (gpu.wgl.wglDeleteContext) (void)gpu.wgl.wglDeleteContext(ctx.wgl_ctx);
        } else if (ctx.using_angle && ctx.angle_ctx && ctx.angle_display) {
            if (gpu.angle.eglMakeCurrent) (void)gpu.angle.eglMakeCurrent(ctx.angle_display, nullptr, nullptr, nullptr);
            if (gpu.angle.eglDestroyContext) (void)gpu.angle.eglDestroyContext(ctx.angle_display, ctx.angle_ctx);
            if (gpu.angle.eglReleaseThread) (void)gpu.angle.eglReleaseThread();
        }
        ctx = {};
    }

    bool BindSecondaryLocked(const Win32GpuContext& gpu, HDC hdc, DWORD cur_tid) noexcept {
        auto& ent = by_tid[cur_tid];
        if (gpu.using_wgl && hdc && gpu.wgl_ctx && gpu.wgl.wglMakeCurrent) {
            if (ent.primary != gpu.wgl_ctx) {
                if (ent.shared && gpu.wgl.wglDeleteContext) (void)gpu.wgl.wglDeleteContext(ent.shared);
                ent.shared = nullptr;
                ent.primary = gpu.wgl_ctx;
            }
            if (!ent.shared) ent.shared = CreateSharedWglHandleLocked(gpu, hdc, false);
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

    void ShutdownAllLocked(const Win32GpuContext& gpu) noexcept {
        const DWORD cur_tid = ::GetCurrentThreadId();
        for (auto it = by_tid.begin(); it != by_tid.end(); ) {
            const bool match_wgl = gpu.using_wgl && gpu.wgl_ctx && it->second.primary == gpu.wgl_ctx;
            const bool match_angle = gpu.using_angle && gpu.angle_display &&
                                     it->second.angle_display == gpu.angle_display &&
                                     it->second.angle_primary == gpu.angle_ctx;
            if (!match_wgl && !match_angle) {
                ++it;
                continue;
            }
            if (match_wgl) {
                if (it->first == cur_tid && gpu.wgl.wglMakeCurrent) (void)gpu.wgl.wglMakeCurrent(nullptr, nullptr);
                if (it->second.shared && gpu.wgl.wglDeleteContext) (void)gpu.wgl.wglDeleteContext(it->second.shared);
            } else if (match_angle) {
                if (it->first == cur_tid && gpu.angle.eglMakeCurrent) {
                    (void)gpu.angle.eglMakeCurrent(gpu.angle_display, nullptr, nullptr, nullptr);
                }
                if (it->second.angle_ctx && gpu.angle.eglDestroyContext) {
                    (void)gpu.angle.eglDestroyContext(gpu.angle_display, it->second.angle_ctx);
                }
            }
            it = by_tid.erase(it);
        }
        if (gpu.using_wgl && cached_primary == gpu.wgl_ctx) {
            cached_primary = nullptr;
            create_attribs = nullptr;
            share_lists = nullptr;
        }
    }
};

} // namespace nemc::thunk::graphics::detail

#endif // _WIN32
