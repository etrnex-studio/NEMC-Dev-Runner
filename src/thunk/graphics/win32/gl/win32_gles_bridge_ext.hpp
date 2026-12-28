// SPDX-License-Identifier: Apache-2.0
// Extended Win32 GLES3 bridge helpers, shared secondary WGL/ANGLE contexts, samplers & syncs.
#pragma once

#ifdef _WIN32

#include "nemc/common/log.hpp"
#include "nemc/thunk/glsl_translator.hpp"
#include "thunk/graphics/cache/win32_shader_precompiler.hpp"
#include "thunk/graphics/win32/gl/win32_gles_bridge.hpp"
#include "thunk/graphics/win32/win32_egl_loader.hpp"
#include "thunk/graphics/win32/win32_secondary_wgl.hpp"

namespace nemc::thunk::graphics::detail {

inline void BridgeFillStats(const Win32GlesBridge& b, GraphicsStats& s) noexcept {
    s.gl_draw_calls += b.live_draws.load(std::memory_order_relaxed);
    s.gl_clear_calls += b.live_clears.load(std::memory_order_relaxed);
    s.gl_use_program_calls += b.live_use_programs.load(std::memory_order_relaxed);
    s.uniform_updates += b.live_uniforms.load(std::memory_order_relaxed);
    s.buffer_uploads += b.live_buf_uploads.load(std::memory_order_relaxed);
    s.buffer_bytes_uploaded += b.live_buf_bytes.load(std::memory_order_relaxed);
    s.texture_uploads += b.live_tex_uploads.load(std::memory_order_relaxed);
    s.gpu_shaders_compiled = b.shader_counters.shaders_compiled.load(std::memory_order_relaxed);
    s.gpu_shaders_failed = b.shader_counters.shaders_failed.load(std::memory_order_relaxed);
    s.gpu_programs_linked = b.shader_counters.programs_linked.load(std::memory_order_relaxed);
    s.gpu_programs_failed = b.shader_counters.programs_failed.load(std::memory_order_relaxed);
    s.gpu_program_cache_hits = b.shader_counters.cache_hits.load(std::memory_order_relaxed);
    s.gpu_program_cache_misses = b.shader_counters.cache_misses.load(std::memory_order_relaxed);
    s.live_forwarded_calls += b.forwarded_calls.load(std::memory_order_relaxed);
    s.redundant_gl_calls_elided = b.elided_calls_mirror.load(std::memory_order_relaxed);
}

inline void BridgeReleaseLiveOnCurrentThreadLocked(Win32GlesBridge& b, Win32GpuContext& gpu) noexcept {
    const DWORD cur_tid = ::GetCurrentThreadId();
    if (!b.active || b.active_win_tid.load(std::memory_order_relaxed) != cur_tid) {
        if (b.secondary_ctx.IsBound(cur_tid)) {
            if (b.fwd.glFlush) b.fwd.glFlush();
            (void)b.secondary_ctx.Unregister(cur_tid);
        }
        SecondaryWglRegistry::Instance().ReleaseSecondaryLocked(gpu, cur_tid);
        return;
    }
    // Drain deferred deletes, harvest compiled shader binaries, and release persistent staging ring
    // WHILE the primary WGL/ANGLE context is still bound on this thread.
    b.SetContextBoundLocked(false, b.active_guest_ctx);
    if (gpu.using_angle && gpu.angle.eglMakeCurrent) {
        (void)gpu.angle.eglMakeCurrent(gpu.angle_display, nullptr, nullptr, nullptr);
        if (gpu.angle.eglReleaseThread) (void)gpu.angle.eglReleaseThread();
    } else if (gpu.using_wgl && gpu.wgl.wglMakeCurrent) {
        (void)gpu.wgl.wglMakeCurrent(nullptr, nullptr);
    }
}

inline bool ProbeWglBptcSupport(const Win32GlesForwarder& fwd, bool translate_glsl_es) noexcept {
    if (!translate_glsl_es || !fwd.loaded || !fwd.glGetIntegerv) return false;
    std::int32_t maj = 0, min = 0;
    fwd.glGetIntegerv(0x821BU, &maj);
    fwd.glGetIntegerv(0x821CU, &min);
    if (maj > 4 || (maj == 4 && min >= 2)) return true;
    if (!fwd.glGetStringi) return false;
    std::int32_t ext_n = 0;
    fwd.glGetIntegerv(0x821DU /*GL_NUM_EXTENSIONS*/, &ext_n);
    for (std::int32_t i = 0; i < ext_n; ++i) {
        const auto* s = reinterpret_cast<const char*>(fwd.glGetStringi(0x1F03U, static_cast<std::uint32_t>(i)));
        if (!s) continue;
        const std::string_view ext(s);
        if (ext == "GL_ARB_texture_compression_bptc" || ext == "GL_EXT_texture_compression_bptc") return true;
    }
    return false;
}

inline void BridgeTriggerShaderPrewarmLocked(Win32GlesBridge& b, Win32GpuContext& gpu, HDC hdc,
                                             Win32ShaderPrecompiler& precompiler, bool blocking) {
    if (precompiler.HasStarted() || (!gpu.using_wgl && !gpu.using_angle)) return;
    auto recipes = b.shader_cache.SnapshotRecipes();
    if (recipes.empty()) return;
    if (blocking) b.shader_cache.PreloadBinariesSync();
    const bool primary_idle = !b.active;
    if (!b.shader_cache.IsDriverProbed()) {
        if (!primary_idle) return;
        if (gpu.using_wgl && hdc && gpu.wgl_ctx && gpu.wgl.wglMakeCurrent &&
            gpu.wgl.wglMakeCurrent(hdc, gpu.wgl_ctx) != FALSE) {
            SecondaryWglRegistry::Instance().CacheCreateAttribsLocked(gpu);
            if (!b.fwd.loaded) b.fwd.LoadFromWgl(gpu.wgl.gl_mod, gpu.wgl.wglGetProcAddress);
            b.shader_cache.ProbeDriver(b.fwd, b.translate_glsl_es);
            (void)gpu.wgl.wglMakeCurrent(nullptr, nullptr);
        } else if (gpu.using_angle && gpu.angle_display && gpu.angle_ctx && gpu.angle.eglMakeCurrent &&
                   gpu.angle.eglMakeCurrent(gpu.angle_display, gpu.angle_surface, gpu.angle_surface, gpu.angle_ctx) != 0) {
            b.shader_cache.ProbeDriver(b.fwd, b.translate_glsl_es);
            (void)gpu.angle.eglMakeCurrent(gpu.angle_display, nullptr, nullptr, nullptr);
        }
    }
    if (!b.shader_cache.IsDriverProbed() || !b.shader_cache.IsProgramBinarySupported()) return;
    precompiler.LaunchLocked(gpu, hdc, primary_idle, b.translate_glsl_es,
                             b.shader_cache.DriverFingerprint(), b.shader_cache.DiskCache(),
                             std::move(recipes), blocking);
}

inline void BridgeBindLiveOnCurrentThreadLocked(Win32GlesBridge& b, Win32GpuContext& gpu,
                                                HDC hdc, std::uint64_t guest_ctx) noexcept {
    if (guest_ctx == 0) { BridgeReleaseLiveOnCurrentThreadLocked(b, gpu); return; }
    const DWORD cur_tid = ::GetCurrentThreadId();
    const DWORD owner_tid = b.active_win_tid.load(std::memory_order_relaxed);
    if (b.active && owner_tid != 0 && owner_tid != cur_tid) {
        // Primary GPU context is already live on another thread; bind a shared secondary context
        // on this calling thread without disturbing primary RenderThread lock-free ownership.
        if (SecondaryWglRegistry::Instance().BindSecondaryLocked(gpu, hdc, cur_tid, b.secondary_ctx.GetDetachGate())) {
            if (b.secondary_ctx.Register(cur_tid)) {
                if (b.translate_glsl_es && b.fwd.glDisable) b.fwd.glDisable(0x8DB9U /*GL_FRAMEBUFFER_SRGB*/);
                if (b.fwd.glActiveTexture) { b.fwd.glActiveTexture(0x84C0U); (void)b.CurrentStateCache().ShouldSetActiveTexture(0x84C0U); }
                return;
            }
            SecondaryWglRegistry::Instance().ReleaseSecondaryLocked(gpu, cur_tid);
        }
        log::Debug("DesktopGfx", "Secondary EGL thread falling back to headless context isolation");
        return;
    }
    if (b.secondary_ctx.IsBound(cur_tid)) {
        if (b.fwd.glFlush) b.fwd.glFlush();
        (void)b.secondary_ctx.Unregister(cur_tid);
        SecondaryWglRegistry::Instance().ReleaseSecondaryLocked(gpu, cur_tid);
    }
    bool bound = false;
    if (gpu.using_angle) {
        bound = gpu.angle.eglMakeCurrent(gpu.angle_display, gpu.angle_surface,
                                         gpu.angle_surface, gpu.angle_ctx) != 0;
        if (bound && gpu.angle.eglSwapInterval) (void)gpu.angle.eglSwapInterval(gpu.angle_display, 0);
    } else if (gpu.using_wgl && hdc) {
        bound = gpu.wgl.wglMakeCurrent(hdc, gpu.wgl_ctx) != FALSE;
        if (bound) {
            SecondaryWglRegistry::Instance().CacheCreateAttribsLocked(gpu);
            if (!b.fwd.loaded) b.fwd.LoadFromWgl(gpu.wgl.gl_mod, gpu.wgl.wglGetProcAddress);
            if (gpu.wgl.wglSwapIntervalEXT) (void)gpu.wgl.wglSwapIntervalEXT(0);
        }
    }
    if (bound) {
        b.SetContextBoundLocked(true, guest_ctx);
        if (!b.wgl_supports_bptc && b.translate_glsl_es && !b.wgl_supports_astc) {
            b.wgl_supports_bptc = ProbeWglBptcSupport(b.fwd, b.translate_glsl_es);
            if (b.wgl_supports_bptc) {
                log::Info("DesktopGfx", "Enabled hardware BC7 (GL_ARB_texture_compression_bptc) ASTC transcode path");
            }
        }
    }
    else if (gpu.using_angle || gpu.using_wgl) log::Debug("DesktopGfx", "EglMakeCurrent failed to bind live context on calling thread");
}

inline void BridgeShaderSource(Win32GlesBridge& b, std::uint32_t guest_id, std::string_view src) {
    if (!b.IsLiveOnCurrentThreadFast() || !b.fwd.glShaderSource) return;
    const std::uint32_t host = b.FindShader(guest_id);
    if (host == 0) return;
    const std::uint32_t ty = b.FindShaderType(guest_id);
    if (b.IsPrimaryLiveOnCurrentThreadFast()) {
        b.shader_cache.OnShaderSource(b.fwd, guest_id, host, ty, src, b.translate_glsl_es);
    } else {
        std::string translated;
        const char* ptr = src.data();
        std::int32_t len = static_cast<std::int32_t>(src.size());
        if (b.translate_glsl_es) {
            translated = TranslateGlslEsToDesktop330(src, ty);
            ptr = translated.c_str();
            len = static_cast<std::int32_t>(translated.size());
        }
        b.fwd.glShaderSource(host, 1, &ptr, &len);
    }
    b.BumpForwarded();
}

inline void BridgeCompileShader(Win32GlesBridge& b, std::uint32_t guest_id) {
    if (!b.IsLiveOnCurrentThreadFast() || !b.fwd.glCompileShader) return;
    const std::uint32_t host = b.FindShader(guest_id);
    if (host == 0) return;
    if (b.IsPrimaryLiveOnCurrentThreadFast()) b.shader_cache.OnCompileShader(b.fwd, guest_id, host, b.shader_counters);
    else b.fwd.glCompileShader(host);
    b.BumpForwarded();
}

inline void BridgeLinkProgram(Win32GlesBridge& b, std::uint32_t prog_id) {
    if (!b.IsLiveOnCurrentThreadFast() || !b.fwd.glLinkProgram) return;
    const std::uint32_t host = b.FindProgram(prog_id);
    if (host == 0) return;
    b.CurrentStateCache().InvalidateProgram(prog_id);
    if (b.IsPrimaryLiveOnCurrentThreadFast()) {
        b.loc_cache.InvalidateProgram(prog_id);
        b.shader_cache.OnLinkProgram(b.fwd, prog_id, host, b.shader_counters);
    } else {
        b.fwd.glLinkProgram(host);
    }
    b.BumpForwarded();
}

inline bool BridgeTryGetUniformBlockIndex(Win32GlesBridge& b, std::uint32_t prog_id,
                                          std::string_view name, std::uint32_t& out) {
    if (!b.IsLiveOnCurrentThreadFast() || !b.fwd.ext.glGetUniformBlockIndex) return false;
    const bool is_primary = b.IsPrimaryLiveOnCurrentThreadFast();
    if (is_primary && b.loc_cache.TryFindBlock(prog_id, name, out)) return true;
    const std::uint32_t host = b.FindProgram(prog_id);
    if (host == 0) return false;
    out = ProgramLocationCache::WithCStr(name, [&](const char* cstr) noexcept {
        return b.fwd.ext.glGetUniformBlockIndex(host, cstr);
    });
    if (is_primary) b.loc_cache.StoreBlock(prog_id, name, out);
    b.BumpForwarded();
    return true;
}

inline void BridgeUniformBlockBinding(Win32GlesBridge& b, std::uint32_t prog_id,
                                      std::uint32_t block_index, std::uint32_t binding) noexcept {
    if (!b.IsLiveOnCurrentThreadFast() || !b.fwd.ext.glUniformBlockBinding) return;
    const std::uint32_t host = b.FindProgram(prog_id);
    if (host == 0) return;
    b.fwd.ext.glUniformBlockBinding(host, block_index, binding);
    b.BumpForwarded();
}

inline void BridgeBindBufferBase(Win32GlesBridge& b, std::uint32_t target,
                                 std::uint32_t index, std::uint32_t guest_buf) noexcept {
    if (!b.IsLiveOnCurrentThreadFast() || !b.fwd.ext.glBindBufferBase) return;
    const std::uint32_t host = (guest_buf == 0) ? 0U : b.FindObject(GlObjectKind::Buffer, guest_buf);
    if (guest_buf != 0 && host == 0) return;
    if (target == 0x8A11U) b.CurrentStateCache().InvalidateUniformBuffer();
    b.fwd.ext.glBindBufferBase(target, index, host);
    b.BumpForwarded();
}

inline void BridgeBindBufferRange(Win32GlesBridge& b, std::uint32_t target, std::uint32_t index,
                                  std::uint32_t guest_buf, std::int64_t offset, std::int64_t size) noexcept {
    if (!b.IsLiveOnCurrentThreadFast() || !b.fwd.ext.glBindBufferRange) return;
    const std::uint32_t host = (guest_buf == 0) ? 0U : b.FindObject(GlObjectKind::Buffer, guest_buf);
    if (guest_buf != 0 && host == 0) return;
    if (target == 0x8A11U) b.CurrentStateCache().InvalidateUniformBuffer();
    b.fwd.ext.glBindBufferRange(target, index, host, static_cast<std::intptr_t>(offset), static_cast<std::intptr_t>(size));
    b.BumpForwarded();
}

inline bool BridgeTryGetActiveUniformBlockiv(const Win32GlesBridge& b, std::uint32_t prog_id,
                                             std::uint32_t block_index, std::uint32_t pname,
                                             std::int32_t* params) noexcept {
    return b.TryQueryProgram(prog_id, b.fwd.ext.glGetActiveUniformBlockiv, block_index, pname, params);
}

inline bool BridgeTryGetActiveUniformBlockName(const Win32GlesBridge& b, std::uint32_t prog_id,
                                               std::uint32_t block_index, std::int32_t buf_size,
                                               std::int32_t* length, char* name) noexcept {
    return b.TryQueryProgram(prog_id, b.fwd.ext.glGetActiveUniformBlockName, block_index, buf_size, length, name);
}

inline bool BridgeTryGetActiveUniform(const Win32GlesBridge& b, std::uint32_t prog_id, std::uint32_t idx,
                                      std::int32_t bs, std::int32_t* len, std::int32_t* sz,
                                      std::uint32_t* ty, char* name) noexcept {
    return b.TryQueryProgram(prog_id, b.fwd.ext.glGetActiveUniform, idx, bs, len, sz, ty, name);
}

inline bool BridgeTryGetActiveAttrib(const Win32GlesBridge& b, std::uint32_t prog_id, std::uint32_t idx,
                                     std::int32_t bs, std::int32_t* len, std::int32_t* sz,
                                     std::uint32_t* ty, char* name) noexcept {
    return b.TryQueryProgram(prog_id, b.fwd.ext.glGetActiveAttrib, idx, bs, len, sz, ty, name);
}

inline void BridgeBindSampler(Win32GlesBridge& b, std::uint32_t unit, std::uint32_t guest_id) noexcept {
    if (!b.IsLiveOnCurrentThreadFast() || !b.fwd.ext.glBindSampler) return;
    const std::uint32_t host_id = (guest_id == 0) ? 0U : b.FindObject(GlObjectKind::Sampler, guest_id);
    if (guest_id != 0 && host_id == 0) return;
    if (!b.CurrentStateCache().ShouldBindSampler(unit, guest_id, host_id)) return;
    b.fwd.ext.glBindSampler(unit, host_id);
    b.BumpForwarded();
}

template <typename Fn, typename Val>
inline void BridgeSamplerParam(Win32GlesBridge& b, Fn fn, std::uint32_t guest_id, std::uint32_t pn, Val v) noexcept {
    if (!b.IsLiveOnCurrentThreadFast() || !fn) return;
    if (const std::uint32_t host_id = b.FindObject(GlObjectKind::Sampler, guest_id); host_id != 0) {
        fn(host_id, pn, v);
        b.BumpForwarded();
    }
}
inline void BridgeSamplerParamI(Win32GlesBridge& b, std::uint32_t id, std::uint32_t pn, std::int32_t v) noexcept { BridgeSamplerParam(b, b.fwd.ext.glSamplerParameteri, id, pn, v); }
inline void BridgeSamplerParamF(Win32GlesBridge& b, std::uint32_t id, std::uint32_t pn, float v) noexcept { BridgeSamplerParam(b, b.fwd.ext.glSamplerParameterf, id, pn, v); }
inline void BridgeSamplerParamFv(Win32GlesBridge& b, std::uint32_t id, std::uint32_t pn, const float* v) noexcept { if (v) BridgeSamplerParam(b, b.fwd.ext.glSamplerParameterfv, id, pn, v); }
inline void BridgeSamplerParamIv(Win32GlesBridge& b, std::uint32_t id, std::uint32_t pn, const std::int32_t* v) noexcept { if (v) BridgeSamplerParam(b, b.fwd.ext.glSamplerParameteriv, id, pn, v); }

inline bool BridgeTryGetFragDataLocation(const Win32GlesBridge& b, std::uint32_t prog_id,
                                         std::string_view name, std::int32_t& out) {
    if (!b.IsLiveOnCurrentThreadFast() || !b.fwd.ext.glGetFragDataLocation) return false;
    const std::uint32_t ph = b.FindProgram(prog_id);
    if (ph == 0) return false;
    out = ProgramLocationCache::WithCStr(name, [&](const char* cstr) noexcept {
        return b.fwd.ext.glGetFragDataLocation(ph, cstr);
    });
    return true;
}

inline void BridgeFramebufferTexture2D(Win32GlesBridge& b, std::uint32_t t, std::uint32_t a,
                                       std::uint32_t tt, std::uint32_t guest_tex, std::int32_t lvl) noexcept {
    if (!b.IsLiveOnCurrentThreadFast() || !b.fwd.glFramebufferTexture2D) return;
    const std::uint32_t host_tex = (guest_tex == 0) ? 0U : b.FindObject(GlObjectKind::Texture, guest_tex);
    if (guest_tex != 0 && host_tex == 0) return;
    if (b.IsPrimaryLiveOnCurrentThreadFast()) b.ui_font_mip.OnFramebufferAttach(guest_tex);
    b.CurrentStateCache().OnFboColor0Attach(t, a, false, guest_tex);
    b.fwd.glFramebufferTexture2D(t, a, tt, host_tex, lvl);
    b.SyncFramebufferSrgb();
    b.BumpForwarded();
}

inline void BridgeFramebufferRenderbuffer(Win32GlesBridge& b, std::uint32_t t, std::uint32_t a,
                                          std::uint32_t rt, std::uint32_t guest_rb) noexcept {
    if (!b.IsLiveOnCurrentThreadFast() || !b.fwd.glFramebufferRenderbuffer) return;
    const std::uint32_t host_rb = (guest_rb == 0) ? 0U : b.FindObject(GlObjectKind::Renderbuffer, guest_rb);
    if (guest_rb != 0 && host_rb == 0) return;
    b.CurrentStateCache().OnFboColor0Attach(t, a, true, guest_rb);
    b.fwd.glFramebufferRenderbuffer(t, a, rt, host_rb);
    b.SyncFramebufferSrgb();
    b.BumpForwarded();
}

inline void BridgeFramebufferTextureLayer(Win32GlesBridge& b, std::uint32_t t, std::uint32_t a,
                                          std::uint32_t guest_tex, std::int32_t lvl, std::int32_t layer) noexcept {
    if (!b.IsLiveOnCurrentThreadFast() || !b.fwd.ext.glFramebufferTextureLayer) return;
    const std::uint32_t host_tex = (guest_tex == 0) ? 0U : b.FindObject(GlObjectKind::Texture, guest_tex);
    if (guest_tex != 0 && host_tex == 0) return;
    if (b.IsPrimaryLiveOnCurrentThreadFast()) b.ui_font_mip.OnFramebufferAttach(guest_tex);
    b.CurrentStateCache().OnFboColor0Attach(t, a, false, guest_tex);
    b.fwd.ext.glFramebufferTextureLayer(t, a, host_tex, lvl, layer);
    b.SyncFramebufferSrgb();
    b.BumpForwarded();
}

template <typename Fn, typename T>
inline void BridgeUniformVecDispatch(Win32GlesBridge& b, std::int32_t c,
                                     Fn fn1, Fn fn2, Fn fn3, Fn fn4,
                                     std::int32_t l, std::int32_t n, const T* v) noexcept {
    if (c == 1) b.FwdLiveUnchecked(fn1, l, n, v);
    else if (c == 2) b.FwdLiveUnchecked(fn2, l, n, v);
    else if (c == 3) b.FwdLiveUnchecked(fn3, l, n, v);
    else if (c == 4) b.FwdLiveUnchecked(fn4, l, n, v);
}

inline void BridgeUniformIv(Win32GlesBridge& b, std::int32_t c, std::int32_t l, std::int32_t n, const std::int32_t* v) noexcept {
    auto& sc = b.CurrentStateCache();
    if (!sc.uniforms.ShouldSet(sc.BoundProgramGuest(), sc.HasKnownProgram(),
                               l, Win32UniformCache::kTagInt, static_cast<std::uint8_t>(c), false, n, v)) return;
    BridgeUniformVecDispatch(b, c, b.fwd.glUniform1iv, b.fwd.glUniform2iv, b.fwd.glUniform3iv, b.fwd.glUniform4iv, l, n, v);
}

inline void BridgeUniformFv(Win32GlesBridge& b, std::int32_t c, std::int32_t l, std::int32_t n, const float* v) noexcept {
    auto& sc = b.CurrentStateCache();
    if (!sc.uniforms.ShouldSet(sc.BoundProgramGuest(), sc.HasKnownProgram(),
                               l, Win32UniformCache::kTagFloat, static_cast<std::uint8_t>(c), false, n, v)) return;
    BridgeUniformVecDispatch(b, c, b.fwd.glUniform1fv, b.fwd.glUniform2fv, b.fwd.glUniform3fv, b.fwd.glUniform4fv, l, n, v);
}

inline void BridgeUniformUiv(Win32GlesBridge& b, std::int32_t c, std::int32_t l, std::int32_t n, const std::uint32_t* v) noexcept {
    auto& sc = b.CurrentStateCache();
    if (!sc.uniforms.ShouldSet(sc.BoundProgramGuest(), sc.HasKnownProgram(),
                               l, Win32UniformCache::kTagUint, static_cast<std::uint8_t>(c), false, n, v)) return;
    BridgeUniformVecDispatch(b, c, b.fwd.ext.glUniform1uiv, b.fwd.ext.glUniform2uiv, b.fwd.ext.glUniform3uiv, b.fwd.ext.glUniform4uiv, l, n, v);
}

inline void BridgeUniformMatrixFv(Win32GlesBridge& b, std::int32_t d, std::int32_t l, std::int32_t n, bool tr, const float* v) noexcept {
    auto& sc = b.CurrentStateCache();
    const std::uint8_t words = static_cast<std::uint8_t>(d * d);
    if (!sc.uniforms.ShouldSet(sc.BoundProgramGuest(), sc.HasKnownProgram(),
                               l, Win32UniformCache::kTagMatrix, words, tr, n, v)) return;
    const std::uint8_t t = tr ? 1U : 0U;
    if (d == 2) b.FwdLiveUnchecked(b.fwd.glUniformMatrix2fv, l, n, t, v);
    else if (d == 3) b.FwdLiveUnchecked(b.fwd.glUniformMatrix3fv, l, n, t, v);
    else if (d == 4) b.FwdLiveUnchecked(b.fwd.glUniformMatrix4fv, l, n, t, v);
}

inline void BridgeUniformMatrixRectFv(Win32GlesBridge& b, std::int32_t c, std::int32_t r, std::int32_t l,
                                      std::int32_t n, bool tr, const float* v) noexcept {
    auto& sc = b.CurrentStateCache();
    const std::uint8_t words = static_cast<std::uint8_t>(c * r);
    if (!sc.uniforms.ShouldSet(sc.BoundProgramGuest(), sc.HasKnownProgram(),
                               l, Win32UniformCache::kTagMatrix, words, tr, n, v)) return;
    const std::uint8_t t = tr ? 1U : 0U;
    if (c == 2 && r == 3) b.FwdLiveUnchecked(b.fwd.ext.glUniformMatrix2x3fv, l, n, t, v);
    else if (c == 3 && r == 2) b.FwdLiveUnchecked(b.fwd.ext.glUniformMatrix3x2fv, l, n, t, v);
    else if (c == 2 && r == 4) b.FwdLiveUnchecked(b.fwd.ext.glUniformMatrix2x4fv, l, n, t, v);
    else if (c == 4 && r == 2) b.FwdLiveUnchecked(b.fwd.ext.glUniformMatrix4x2fv, l, n, t, v);
    else if (c == 3 && r == 4) b.FwdLiveUnchecked(b.fwd.ext.glUniformMatrix3x4fv, l, n, t, v);
    else if (c == 4 && r == 3) b.FwdLiveUnchecked(b.fwd.ext.glUniformMatrix4x3fv, l, n, t, v);
}

inline void BridgeClearDepthf(Win32GlesBridge& b, float d) noexcept {
    if (b.fwd.glClearDepthf) { b.fwd.glClearDepthf(d); b.BumpForwarded(); }
    else if (b.fwd.glClearDepth) { b.fwd.glClearDepth(static_cast<double>(d)); b.BumpForwarded(); }
}

inline void BridgeClearBuffer(Win32GlesBridge& b, std::uint32_t buf, std::int32_t db, std::uint8_t kind,
                              const void* vals, float depth, std::int32_t stencil) noexcept {
    if (kind == 0 && vals) b.FwdLiveUnchecked(b.fwd.ext.glClearBufferfv, buf, db, static_cast<const float*>(vals));
    else if (kind == 1 && vals) b.FwdLiveUnchecked(b.fwd.ext.glClearBufferiv, buf, db, static_cast<const std::int32_t*>(vals));
    else if (kind == 2 && vals) b.FwdLiveUnchecked(b.fwd.ext.glClearBufferuiv, buf, db, static_cast<const std::uint32_t*>(vals));
    else if (kind == 3) b.FwdLiveUnchecked(b.fwd.ext.glClearBufferfi, buf, db, depth, stencil);
}

inline void BridgeFenceSync(Win32GlesBridge& b, std::uint64_t guest_sync, std::uint32_t cond, std::uint32_t flags) {
    if (!b.IsLiveOnCurrentThreadFast() || !b.fwd.ext.glFenceSync) return;
    b.DrainDeferredDeletes();
    if (void* host = b.fwd.ext.glFenceSync(cond, flags)) b.MapSync(guest_sync, host);
    if (b.IsSecondaryLiveOnCurrentThreadFast() && b.fwd.glFlush) b.fwd.glFlush();
    b.BumpForwarded();
}

inline void BridgeDeleteSync(Win32GlesBridge& b, std::uint64_t guest_sync) {
    if (!b.IsLiveOnCurrentThreadFast()) {
        b.QueueDeferredDeleteSync(guest_sync);
        return;
    }
    void* host = b.EraseSync(guest_sync);
    if (host && b.fwd.ext.glDeleteSync) {
        b.fwd.ext.glDeleteSync(host);
        b.BumpForwarded();
    }
}

inline bool BridgeTryClientWaitSync(Win32GlesBridge& b, std::uint64_t guest_sync, std::uint32_t flags,
                                    std::uint64_t timeout_ns, std::uint32_t& out) noexcept {
    if (!b.IsLiveOnCurrentThreadFast() || !b.fwd.ext.glClientWaitSync) return false;
    void* host = b.FindSync(guest_sync);
    if (!host) return false;
    out = b.fwd.ext.glClientWaitSync(host, flags, timeout_ns);
    b.BumpForwarded();
    return true;
}

inline void BridgeWaitSync(Win32GlesBridge& b, std::uint64_t guest_sync, std::uint32_t flags, std::uint64_t timeout_ns) noexcept {
    if (!b.IsLiveOnCurrentThreadFast() || !b.fwd.ext.glWaitSync) return;
    void* host = b.FindSync(guest_sync);
    if (!host) return;
    b.fwd.ext.glWaitSync(host, flags, timeout_ns);
    b.BumpForwarded();
}

inline bool BridgeTryGetSynciv(const Win32GlesBridge& b, std::uint64_t guest_sync, std::uint32_t pname,
                               std::int32_t bs, std::int32_t* len, std::int32_t* vals) noexcept {
    if (!b.IsLiveOnCurrentThreadFast() || !b.fwd.ext.glGetSynciv) return false;
    void* host = b.FindSync(guest_sync);
    if (!host) return false;
    b.fwd.ext.glGetSynciv(host, pname, bs, len, vals);
    return true;
}

} // namespace nemc::thunk::graphics::detail

#endif // _WIN32
