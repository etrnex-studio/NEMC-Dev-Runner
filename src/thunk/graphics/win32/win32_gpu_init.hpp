// SPDX-License-Identifier: Apache-2.0
// Win32 desktop window + ANGLE/WGL GPU context initialization helper.
#pragma once

#ifdef _WIN32

#include "nemc/common/log.hpp"
#include "thunk/graphics/win32/gl/win32_gles_bridge.hpp"
#include "thunk/graphics/win32/win32_egl_loader.hpp"
#include "thunk/graphics/win32/win32_window.hpp"

#include <cstdint>
#include <string>
#include <string_view>

namespace nemc::thunk::graphics::detail {

inline void InitWin32DesktopSurfaceAndGpu(Win32SurfaceWindow& win,
                                          Win32GpuContext& gpu,
                                          Win32GlesBridge& bridge,
                                          std::uint32_t width,
                                          std::uint32_t height,
                                          std::string_view title) {
    if (!win.Create(width > 0 ? width : 1280, height > 0 ? height : 720, title)) {
        log::Warn("DesktopGfx", "Win32 window creation failed; falling back to HeadlessGLES3");
        return;
    }
    if (gpu.TryInitAngle(win.hwnd, win.hdc)) {
        bridge.translate_glsl_es = false;
        bridge.fwd.LoadFromAngle(gpu.angle.gles_mod);
        log::Info("DesktopGfx", "Initialized live Win32 + ANGLE GLES3 forwarder from " + gpu.angle.loaded_dir);
    } else if (gpu.TryInitWgl(win.hdc)) {
        bridge.translate_glsl_es = true;
        bridge.needs_default_vao = gpu.wgl_core_profile;
        log::Info("DesktopGfx", std::string("Initialized live Win32 + WGL ") +
                                    (gpu.wgl_gl33_plus ? "OpenGL 3.3+" : "OpenGL") + " forwarder backend");
    } else {
        log::Warn("DesktopGfx", "No ANGLE or WGL GPU context available; window open with headless GLES state");
    }
}

} // namespace nemc::thunk::graphics::detail

#endif // _WIN32
