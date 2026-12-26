// SPDX-License-Identifier: Apache-2.0
// Dynamic ANGLE (libEGL/libGLESv2) and WGL 3.3+ GPU context loader for Win32 desktop backend.
#pragma once

#ifdef _WIN32

#include "nemc/common/atomic_file.hpp"

#include <windows.h>

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

namespace nemc::thunk::graphics::detail {

template <typename Fn>
inline Fn LoadWinProc(HMODULE mod, const char* name) noexcept {
    if (!mod) return nullptr;
    const FARPROC raw = ::GetProcAddress(mod, name);
    Fn fn = nullptr;
    static_assert(sizeof(Fn) == sizeof(FARPROC), "Function pointer size mismatch");
    std::memcpy(&fn, &raw, sizeof(Fn));
    return fn;
}

inline std::filesystem::path CurrentExeDirectory() {
    wchar_t buf[MAX_PATH * 2]{};
    const DWORD len = ::GetModuleFileNameW(nullptr, buf, static_cast<DWORD>(std::size(buf)));
    if (len == 0 || len >= std::size(buf)) return {};
    return std::filesystem::path(buf).parent_path();
}

struct AngleProcs {
    HMODULE egl_mod = nullptr;
    HMODULE gles_mod = nullptr;
    std::string loaded_dir;

    void* (__stdcall* eglGetDisplay)(void*) = nullptr;
    unsigned int (__stdcall* eglInitialize)(void*, std::int32_t*, std::int32_t*) = nullptr;
    unsigned int (__stdcall* eglTerminate)(void*) = nullptr;
    std::uint32_t (__stdcall* eglGetError)() = nullptr;
    const char* (__stdcall* eglQueryString)(void*, std::int32_t) = nullptr;
    unsigned int (__stdcall* eglChooseConfig)(void*, const std::int32_t*, void**, std::int32_t, std::int32_t*) = nullptr;
    void* (__stdcall* eglCreateWindowSurface)(void*, void*, void*, const std::int32_t*) = nullptr;
    unsigned int (__stdcall* eglDestroySurface)(void*, void*) = nullptr;
    void* (__stdcall* eglCreateContext)(void*, void*, void*, const std::int32_t*) = nullptr;
    unsigned int (__stdcall* eglDestroyContext)(void*, void*) = nullptr;
    unsigned int (__stdcall* eglMakeCurrent)(void*, void*, void*, void*) = nullptr;
    unsigned int (__stdcall* eglSwapBuffers)(void*, void*) = nullptr;
    unsigned int (__stdcall* eglSwapInterval)(void*, std::int32_t) = nullptr;
    unsigned int (__stdcall* eglReleaseThread)() = nullptr;

    bool TryLoadFromDir(const std::filesystem::path& dir) {
        std::error_code ec;
        const auto egl_path = dir / L"libEGL.dll";
        const auto gles_path = dir / L"libGLESv2.dll";
        if (!std::filesystem::is_regular_file(egl_path, ec) || ec) return false;
        if (!std::filesystem::is_regular_file(gles_path, ec) || ec) return false;
        egl_mod = ::LoadLibraryExW(egl_path.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
        gles_mod = ::LoadLibraryExW(gles_path.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
        if (!egl_mod || !gles_mod) { Unload(); return false; }
        loaded_dir = HostPathToUtf8(dir);
        return true;
    }

    bool TryLoad() {
        std::vector<std::filesystem::path> dirs;
        if (wchar_t env_buf[MAX_PATH * 2]{};
            ::GetEnvironmentVariableW(L"NEMC_ANGLE_DIR", env_buf, static_cast<DWORD>(std::size(env_buf))) > 0) {
            dirs.emplace_back(env_buf);
        }
        if (const auto exe_dir = CurrentExeDirectory(); !exe_dir.empty()) {
            dirs.push_back(exe_dir);
            dirs.push_back(exe_dir / L"angle");
            dirs.push_back(exe_dir / L"bin");
        }
        bool loaded = false;
        for (const auto& dir : dirs) {
            if (TryLoadFromDir(dir)) { loaded = true; break; }
        }
        if (!loaded) {
            egl_mod = ::LoadLibraryW(L"libEGL.dll");
            gles_mod = ::LoadLibraryW(L"libGLESv2.dll");
            if (!egl_mod || !gles_mod) { Unload(); return false; }
            loaded_dir = "<system-path>";
        }
        eglGetDisplay          = LoadWinProc<decltype(eglGetDisplay)>(egl_mod, "eglGetDisplay");
        eglInitialize          = LoadWinProc<decltype(eglInitialize)>(egl_mod, "eglInitialize");
        eglTerminate           = LoadWinProc<decltype(eglTerminate)>(egl_mod, "eglTerminate");
        eglGetError            = LoadWinProc<decltype(eglGetError)>(egl_mod, "eglGetError");
        eglQueryString         = LoadWinProc<decltype(eglQueryString)>(egl_mod, "eglQueryString");
        eglChooseConfig        = LoadWinProc<decltype(eglChooseConfig)>(egl_mod, "eglChooseConfig");
        eglCreateWindowSurface = LoadWinProc<decltype(eglCreateWindowSurface)>(egl_mod, "eglCreateWindowSurface");
        eglDestroySurface      = LoadWinProc<decltype(eglDestroySurface)>(egl_mod, "eglDestroySurface");
        eglCreateContext       = LoadWinProc<decltype(eglCreateContext)>(egl_mod, "eglCreateContext");
        eglDestroyContext      = LoadWinProc<decltype(eglDestroyContext)>(egl_mod, "eglDestroyContext");
        eglMakeCurrent         = LoadWinProc<decltype(eglMakeCurrent)>(egl_mod, "eglMakeCurrent");
        eglSwapBuffers         = LoadWinProc<decltype(eglSwapBuffers)>(egl_mod, "eglSwapBuffers");
        eglSwapInterval        = LoadWinProc<decltype(eglSwapInterval)>(egl_mod, "eglSwapInterval");
        eglReleaseThread       = LoadWinProc<decltype(eglReleaseThread)>(egl_mod, "eglReleaseThread");
        if (!eglGetDisplay || !eglInitialize || !eglChooseConfig || !eglCreateWindowSurface ||
            !eglCreateContext || !eglMakeCurrent || !eglSwapBuffers) {
            Unload();
            return false;
        }
        return true;
    }

    void Unload() {
        if (gles_mod) { ::FreeLibrary(gles_mod); gles_mod = nullptr; }
        if (egl_mod)  { ::FreeLibrary(egl_mod);  egl_mod = nullptr; }
        loaded_dir.clear();
    }
};

struct WglProcs {
    HMODULE gl_mod = nullptr;
    HGLRC (__stdcall* wglCreateContext)(HDC) = nullptr;
    BOOL  (__stdcall* wglDeleteContext)(HGLRC) = nullptr;
    BOOL  (__stdcall* wglMakeCurrent)(HDC, HGLRC) = nullptr;
    PROC  (__stdcall* wglGetProcAddress)(const char*) = nullptr;
    BOOL  (__stdcall* wglSwapIntervalEXT)(int) = nullptr;

    bool TryLoad() {
        gl_mod = ::LoadLibraryW(L"opengl32.dll");
        if (!gl_mod) return false;
        wglCreateContext  = LoadWinProc<decltype(wglCreateContext)>(gl_mod, "wglCreateContext");
        wglDeleteContext  = LoadWinProc<decltype(wglDeleteContext)>(gl_mod, "wglDeleteContext");
        wglMakeCurrent    = LoadWinProc<decltype(wglMakeCurrent)>(gl_mod, "wglMakeCurrent");
        wglGetProcAddress = LoadWinProc<decltype(wglGetProcAddress)>(gl_mod, "wglGetProcAddress");
        if (!wglCreateContext || !wglDeleteContext || !wglMakeCurrent) {
            Unload();
            return false;
        }
        return true;
    }

    void Unload() {
        if (gl_mod) { ::FreeLibrary(gl_mod); gl_mod = nullptr; }
        wglSwapIntervalEXT = nullptr;
    }
};

struct Win32GpuContext {
    AngleProcs angle;
    WglProcs wgl;
    void* angle_display = nullptr;
    void* angle_config = nullptr;
    void* angle_surface = nullptr;
    void* angle_ctx = nullptr;
    HGLRC wgl_ctx = nullptr;
    bool using_angle = false;
    bool using_wgl = false;
    bool wgl_gl33_plus = false;
    bool wgl_core_profile = false;

    bool TryInitAngle(HWND hwnd, HDC hdc) {
        if (!angle.TryLoad()) return false;
        angle_display = angle.eglGetDisplay(hdc);
        std::int32_t maj = 0, min = 0;
        if (angle_display && angle.eglInitialize(angle_display, &maj, &min)) {
            const std::int32_t cfg_es3[] = {0x3024, 8, 0x3023, 8, 0x3022, 8, 0x3021, 8, 0x3025, 24, 0x3026, 8, 0x3040, 0x0040, 0x3038};
            const std::int32_t cfg_es2[] = {0x3024, 8, 0x3023, 8, 0x3022, 8, 0x3021, 8, 0x3025, 24, 0x3026, 8, 0x3040, 0x0004, 0x3038};
            std::int32_t ncfg = 0;
            if (!angle.eglChooseConfig(angle_display, cfg_es3, &angle_config, 1, &ncfg) || ncfg <= 0) {
                (void)angle.eglChooseConfig(angle_display, cfg_es2, &angle_config, 1, &ncfg);
            }
            if (ncfg > 0) {
                angle_surface = angle.eglCreateWindowSurface(angle_display, angle_config, hwnd, nullptr);
                const std::int32_t ctx_es3[] = {0x3098, 3, 0x3038};
                const std::int32_t ctx_es2[] = {0x3098, 2, 0x3038};
                angle_ctx = angle.eglCreateContext(angle_display, angle_config, nullptr, ctx_es3);
                if (!angle_ctx) angle_ctx = angle.eglCreateContext(angle_display, angle_config, nullptr, ctx_es2);
                if (angle_surface && angle_ctx) {
                    using_angle = true;
                    return true;
                }
            }
        }
        CleanupAngle();
        return false;
    }

    bool TryInitWgl(HDC hdc) {
        if (!wgl.TryLoad()) return false;
        PIXELFORMATDESCRIPTOR pfd{};
        pfd.nSize = sizeof(pfd);
        pfd.nVersion = 1;
        pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
        pfd.iPixelType = PFD_TYPE_RGBA;
        pfd.cColorBits = 32;
        pfd.cDepthBits = 24;
        pfd.cStencilBits = 8;
        const int pf = ::ChoosePixelFormat(hdc, &pfd);
        if (pf != 0 && ::SetPixelFormat(hdc, pf, &pfd)) {
            HGLRC legacy = wgl.wglCreateContext(hdc);
            if (legacy) {
                wgl_ctx = legacy;
                if (wgl.wglGetProcAddress && wgl.wglMakeCurrent(hdc, legacy) != FALSE) {
                    auto load_wgl_ext = [&](auto& slot, const char* name) {
                        const PROC raw = wgl.wglGetProcAddress(name);
                        const auto bits = reinterpret_cast<std::uintptr_t>(raw);
                        if (bits > 3 && bits != static_cast<std::uintptr_t>(-1)) {
                            std::memcpy(&slot, &raw, sizeof(slot));
                        }
                    };
                    using CreateAttribsFn = HGLRC(__stdcall*)(HDC, HGLRC, const int*);
                    CreateAttribsFn create_attribs = nullptr;
                    load_wgl_ext(create_attribs, "wglCreateContextAttribsARB");
                    load_wgl_ext(wgl.wglSwapIntervalEXT, "wglSwapIntervalEXT");
                    if (create_attribs) {
                        const int compat43[] = {0x2091, 4, 0x2092, 3, 0x9126, 0x0002, 0};
                        const int compat33[] = {0x2091, 3, 0x2092, 3, 0x9126, 0x0002, 0};
                        const int core33[]   = {0x2091, 3, 0x2092, 3, 0x9126, 0x0001, 0};
                        HGLRC modern = create_attribs(hdc, nullptr, compat43);
                        if (!modern) modern = create_attribs(hdc, nullptr, compat33);
                        if (!modern) {
                            modern = create_attribs(hdc, nullptr, core33);
                            if (modern) wgl_core_profile = true;
                        }
                        if (modern) { wgl_ctx = modern; wgl_gl33_plus = true; }
                    }
                    (void)wgl.wglMakeCurrent(nullptr, nullptr);
                    if (wgl_ctx != legacy) (void)wgl.wglDeleteContext(legacy);
                }
                using_wgl = true;
                return true;
            }
        }
        wgl.Unload();
        return false;
    }

    void CleanupAngle() noexcept {
        if (angle_display) {
            if (angle.eglMakeCurrent) (void)angle.eglMakeCurrent(angle_display, nullptr, nullptr, nullptr);
            if (angle_ctx && angle.eglDestroyContext) (void)angle.eglDestroyContext(angle_display, angle_ctx);
            if (angle_surface && angle.eglDestroySurface) (void)angle.eglDestroySurface(angle_display, angle_surface);
            if (angle.eglTerminate) (void)angle.eglTerminate(angle_display);
        }
        angle_display = angle_config = angle_surface = angle_ctx = nullptr;
        using_angle = false;
        angle.Unload();
    }

    void Shutdown() noexcept {
        CleanupAngle();
        if (wgl_ctx) {
            if (wgl.wglMakeCurrent) (void)wgl.wglMakeCurrent(nullptr, nullptr);
            if (wgl.wglDeleteContext) (void)wgl.wglDeleteContext(wgl_ctx);
            wgl_ctx = nullptr;
        }
        using_wgl = false;
        wgl_gl33_plus = false;
        wgl_core_profile = false;
        wgl.Unload();
    }
};

} // namespace nemc::thunk::graphics::detail

#endif // _WIN32
