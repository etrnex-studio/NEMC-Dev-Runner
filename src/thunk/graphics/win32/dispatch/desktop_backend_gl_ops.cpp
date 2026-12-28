// SPDX-License-Identifier: Apache-2.0
// Implements Win32DesktopGraphicsBackend shader, uniform, texture, FBO, draw & sync dispatch.
#include "thunk/graphics/win32/dispatch/desktop_backend_impl.hpp"

#ifdef _WIN32

#include "thunk/graphics/win32/gl/win32_gles_bridge_ext.hpp"
#include "thunk/graphics/win32/gl/win32_tex_compat.hpp"

namespace nemc::thunk::graphics::detail {

// Shaders, programs, reflection & uniforms.
std::uint32_t Win32DesktopGraphicsBackend::GlCreateShader(std::uint32_t ty) {
    bridge_.DrainDeferredDeletes();
    const auto id = headless_->GlCreateShader(ty);
    bridge_.CreateShader(id, ty);
    return id;
}
void Win32DesktopGraphicsBackend::GlDeleteShader(std::uint32_t s) {
    if (!headless_->GlIsShader(s)) return;
    if (!id_pool_->BeginDelete(GlIdNamespace::ShaderProgram, s)) return;
    headless_->GlDeleteShader(s);
    bridge_.DeleteShader(s);
}
bool Win32DesktopGraphicsBackend::GlIsShader(std::uint32_t s) const noexcept {
    bool v = false;
    return bridge_.TryIsShader(s, v) ? v : headless_->GlIsShader(s);
}
void Win32DesktopGraphicsBackend::GlShaderSource(std::uint32_t s, std::string_view src) {
    LiveOr([&] { BridgeShaderSource(bridge_, s, src); }, [&] { headless_->GlShaderSource(s, src); });
}
void Win32DesktopGraphicsBackend::GlCompileShader(std::uint32_t s) {
    headless_->GlCompileShader(s);
    BridgeCompileShader(bridge_, s);
}
void Win32DesktopGraphicsBackend::GlGetShaderiv(std::uint32_t s, std::uint32_t p, std::int32_t* o) const noexcept {
    if (!bridge_.TryGetShaderiv(s, p, o)) headless_->GlGetShaderiv(s, p, o);
}
void Win32DesktopGraphicsBackend::GlGetShaderInfoLog(std::uint32_t s, char* o, std::int32_t m,
                                                     std::int32_t* l) const noexcept {
    if (!bridge_.TryGetShaderInfoLog(s, o, m, l)) headless_->GlGetShaderInfoLog(s, o, m, l);
}
std::uint32_t Win32DesktopGraphicsBackend::GlCreateProgram() {
    bridge_.DrainDeferredDeletes();
    const auto id = headless_->GlCreateProgram();
    bridge_.CreateProgram(id);
    return id;
}
void Win32DesktopGraphicsBackend::GlDeleteProgram(std::uint32_t p) {
    if (!headless_->GlIsProgram(p)) return;
    if (!id_pool_->BeginDelete(GlIdNamespace::ShaderProgram, p)) return;
    headless_->GlDeleteProgram(p);
    bridge_.DeleteProgram(p);
}
bool Win32DesktopGraphicsBackend::GlIsProgram(std::uint32_t p) const noexcept {
    bool v = false;
    return bridge_.TryIsProgram(p, v) ? v : headless_->GlIsProgram(p);
}
void Win32DesktopGraphicsBackend::GlAttachShader(std::uint32_t p, std::uint32_t s) {
    headless_->GlAttachShader(p, s);
    bridge_.AttachShader(p, s);
}
void Win32DesktopGraphicsBackend::GlDetachShader(std::uint32_t p, std::uint32_t s) {
    headless_->GlDetachShader(p, s);
    bridge_.DetachShader(p, s);
}
void Win32DesktopGraphicsBackend::GlBindAttribLocation(std::uint32_t p, std::uint32_t i, std::string_view n) {
    headless_->GlBindAttribLocation(p, i, n);
    bridge_.BindAttribLocation(p, i, n);
}
void Win32DesktopGraphicsBackend::GlLinkProgram(std::uint32_t p) {
    headless_->GlLinkProgram(p);
    BridgeLinkProgram(bridge_, p);
}
void Win32DesktopGraphicsBackend::GlUseProgram(std::uint32_t p) {
    LiveOr([&] { bridge_.UseProgramLive(p); }, [&] { headless_->GlUseProgram(p); });
}
void Win32DesktopGraphicsBackend::GlGetProgramiv(std::uint32_t p, std::uint32_t pn, std::int32_t* o) const noexcept {
    if (!bridge_.TryGetProgramiv(p, pn, o)) headless_->GlGetProgramiv(p, pn, o);
}
void Win32DesktopGraphicsBackend::GlGetProgramInfoLog(std::uint32_t p, char* o, std::int32_t m,
                                                      std::int32_t* l) const noexcept {
    if (!bridge_.TryGetProgramInfoLog(p, o, m, l)) headless_->GlGetProgramInfoLog(p, o, m, l);
}
void Win32DesktopGraphicsBackend::GlGetActiveUniform(std::uint32_t p, std::uint32_t i, std::int32_t bs,
                                                     std::int32_t* l, std::int32_t* sz, std::uint32_t* ty,
                                                     char* nm) const noexcept {
    if (!BridgeTryGetActiveUniform(bridge_, p, i, bs, l, sz, ty, nm)) {
        headless_->GlGetActiveUniform(p, i, bs, l, sz, ty, nm);
    }
}
void Win32DesktopGraphicsBackend::GlGetActiveAttrib(std::uint32_t p, std::uint32_t i, std::int32_t bs,
                                                    std::int32_t* l, std::int32_t* sz, std::uint32_t* ty,
                                                    char* nm) const noexcept {
    if (!BridgeTryGetActiveAttrib(bridge_, p, i, bs, l, sz, ty, nm)) {
        headless_->GlGetActiveAttrib(p, i, bs, l, sz, ty, nm);
    }
}
std::int32_t Win32DesktopGraphicsBackend::GlGetUniformLocation(std::uint32_t p, std::string_view n) {
    std::int32_t loc = -1;
    return bridge_.TryGetUniformLocation(p, n, loc) ? loc : headless_->GlGetUniformLocation(p, n);
}
std::int32_t Win32DesktopGraphicsBackend::GlGetAttribLocation(std::uint32_t p, std::string_view n) {
    std::int32_t loc = -1;
    return bridge_.TryGetAttribLocation(p, n, loc) ? loc : headless_->GlGetAttribLocation(p, n);
}
std::uint32_t Win32DesktopGraphicsBackend::GlGetUniformBlockIndex(std::uint32_t p, std::string_view n) {
    std::uint32_t idx = 0xFFFFFFFFU;
    return BridgeTryGetUniformBlockIndex(bridge_, p, n, idx) ? idx : headless_->GlGetUniformBlockIndex(p, n);
}
void Win32DesktopGraphicsBackend::GlUniformBlockBinding(std::uint32_t p, std::uint32_t bi, std::uint32_t b) noexcept {
    LiveOr([&] { BridgeUniformBlockBinding(bridge_, p, bi, b); }, [&] { headless_->GlUniformBlockBinding(p, bi, b); });
}
void Win32DesktopGraphicsBackend::GlBindBufferBase(std::uint32_t t, std::uint32_t i, std::uint32_t buf) noexcept {
    LiveOr([&] { BridgeBindBufferBase(bridge_, t, i, buf); }, [&] { headless_->GlBindBufferBase(t, i, buf); });
}
void Win32DesktopGraphicsBackend::GlBindBufferRange(std::uint32_t t, std::uint32_t i, std::uint32_t buf,
                                                    std::int64_t o, std::int64_t sz) noexcept {
    LiveOr([&] { BridgeBindBufferRange(bridge_, t, i, buf, o, sz); },
           [&] { headless_->GlBindBufferRange(t, i, buf, o, sz); });
}
void Win32DesktopGraphicsBackend::GlGetActiveUniformBlockiv(std::uint32_t p, std::uint32_t bi,
                                                            std::uint32_t pn, std::int32_t* o) const noexcept {
    if (!BridgeTryGetActiveUniformBlockiv(bridge_, p, bi, pn, o)) {
        headless_->GlGetActiveUniformBlockiv(p, bi, pn, o);
    }
}
void Win32DesktopGraphicsBackend::GlGetActiveUniformBlockName(std::uint32_t p, std::uint32_t bi, std::int32_t bs,
                                                              std::int32_t* l, char* nm) const noexcept {
    if (!BridgeTryGetActiveUniformBlockName(bridge_, p, bi, bs, l, nm)) {
        headless_->GlGetActiveUniformBlockName(p, bi, bs, l, nm);
    }
}

void Win32DesktopGraphicsBackend::GlUniform1i(std::int32_t l, std::int32_t v0) noexcept {
    LiveUniform([&] { bridge_.FwdLiveUnchecked(bridge_.fwd.glUniform1i, l, v0); },
                [&] { headless_->GlUniform1i(l, v0); });
}
void Win32DesktopGraphicsBackend::GlUniform1f(std::int32_t l, float v0) noexcept {
    LiveUniform([&] { bridge_.FwdLiveUnchecked(bridge_.fwd.glUniform1f, l, v0); },
                [&] { headless_->GlUniform1f(l, v0); });
}
void Win32DesktopGraphicsBackend::GlUniform2f(std::int32_t l, float a, float b) noexcept {
    LiveUniform([&] { bridge_.FwdLiveUnchecked(bridge_.fwd.glUniform2f, l, a, b); },
                [&] { headless_->GlUniform2f(l, a, b); });
}
void Win32DesktopGraphicsBackend::GlUniform3f(std::int32_t l, float a, float b, float c) noexcept {
    LiveUniform([&] { bridge_.FwdLiveUnchecked(bridge_.fwd.glUniform3f, l, a, b, c); },
                [&] { headless_->GlUniform3f(l, a, b, c); });
}
void Win32DesktopGraphicsBackend::GlUniform4f(std::int32_t l, float a, float b, float c, float d) noexcept {
    LiveUniform([&] { bridge_.FwdLiveUnchecked(bridge_.fwd.glUniform4f, l, a, b, c, d); },
                [&] { headless_->GlUniform4f(l, a, b, c, d); });
}
void Win32DesktopGraphicsBackend::GlUniformIv(std::int32_t c, std::int32_t l, std::int32_t n,
                                              const std::int32_t* v) noexcept {
    LiveUniform([&] { BridgeUniformIv(bridge_, c, l, n, v); }, [&] { headless_->GlUniformIv(c, l, n, v); });
}
void Win32DesktopGraphicsBackend::GlUniformUiv(std::int32_t c, std::int32_t l, std::int32_t n,
                                               const std::uint32_t* v) noexcept {
    LiveUniform([&] { BridgeUniformUiv(bridge_, c, l, n, v); }, [&] { headless_->GlUniformUiv(c, l, n, v); });
}
void Win32DesktopGraphicsBackend::GlUniformFv(std::int32_t c, std::int32_t l, std::int32_t n,
                                              const float* v) noexcept {
    LiveUniform([&] { BridgeUniformFv(bridge_, c, l, n, v); }, [&] { headless_->GlUniformFv(c, l, n, v); });
}
void Win32DesktopGraphicsBackend::GlUniformMatrixFv(std::int32_t d, std::int32_t l, std::int32_t n,
                                                    bool tr, const float* v) noexcept {
    LiveUniform([&] { BridgeUniformMatrixFv(bridge_, d, l, n, tr, v); },
                [&] { headless_->GlUniformMatrixFv(d, l, n, tr, v); });
}
void Win32DesktopGraphicsBackend::GlUniformMatrixRectFv(std::int32_t c, std::int32_t r, std::int32_t l,
                                                        std::int32_t n, bool tr, const float* v) noexcept {
    LiveUniform([&] { BridgeUniformMatrixRectFv(bridge_, c, r, l, n, tr, v); },
                [&] { headless_->GlUniformMatrixFv(c, l, n, tr, v); });
}
std::int32_t Win32DesktopGraphicsBackend::GlGetFragDataLocation(std::uint32_t p, std::string_view n) const noexcept {
    std::int32_t loc = 0;
    return BridgeTryGetFragDataLocation(bridge_, p, n, loc) ? loc : headless_->GlGetFragDataLocation(p, n);
}

// Objects, buffers, textures, samplers & framebuffers.
void Win32DesktopGraphicsBackend::GlGenObjects(GlObjectKind k, std::int32_t n, std::uint32_t* ids) {
    bridge_.DrainDeferredDeletes();
    headless_->GlGenObjects(k, n, ids);
    bridge_.GenObjects(k, n, ids);
}
void Win32DesktopGraphicsBackend::GlDeleteObjects(GlObjectKind k, std::int32_t n, const std::uint32_t* ids) {
    DeleteLiveObjectsFiltered(k, n, ids);
}
bool Win32DesktopGraphicsBackend::GlIsObject(GlObjectKind k, std::uint32_t id) const noexcept {
    bool v = false;
    return bridge_.TryIsObject(k, id, v) ? v : headless_->GlIsObject(k, id);
}
void Win32DesktopGraphicsBackend::GlBindObject(GlObjectKind k, std::uint32_t t, std::uint32_t id) {
    LiveOr([&] { bridge_.BindObjectLive(k, t, id); }, [&] { headless_->GlBindObject(k, t, id); });
}
void Win32DesktopGraphicsBackend::GlBufferData(std::uint32_t t, std::int64_t sz, const void* d, std::uint32_t u) {
    LiveBuf(sz, [&] { bridge_.FwdLiveUnchecked(bridge_.fwd.glBufferData, t, static_cast<std::intptr_t>(sz), d, u); },
            [&] { headless_->GlBufferData(t, sz, d, u); });
}
void Win32DesktopGraphicsBackend::GlBufferSubData(std::uint32_t t, std::int64_t o, std::int64_t sz, const void* d) {
    LiveBuf(sz, [&] {
        bridge_.FwdLiveUnchecked(bridge_.fwd.glBufferSubData, t,
                                 static_cast<std::intptr_t>(o), static_cast<std::intptr_t>(sz), d);
    }, [&] { headless_->GlBufferSubData(t, o, sz, d); });
}
void Win32DesktopGraphicsBackend::GlActiveTexture(std::uint32_t tex) noexcept {
    LiveCached([&] { return bridge_.CurrentStateCache().ShouldSetActiveTexture(tex); }, bridge_.fwd.glActiveTexture,
               [&] { headless_->GlActiveTexture(tex); }, tex);
}
void Win32DesktopGraphicsBackend::GlTexImage2D(std::uint32_t t, std::int32_t l, std::int32_t ifmt, std::int32_t w,
                                               std::int32_t h, std::int32_t b, std::uint32_t f, std::uint32_t ty,
                                               const void* px) {
    LiveTex([&] {
        auto& sc = bridge_.CurrentStateCache();
        const std::uint32_t gtex = sc.BoundTexGuestId(t);
        if (l == 0) {
            sc.SetBoundTextureSrgb(t, IsSrgbInternalFmt(ifmt));
            if (gtex != 0) bridge_.astc_tex_mode.Set(gtex, 1U);
        }
        if (bridge_.IsPrimaryLiveOnCurrentThreadFast()) bridge_.ui_font_mip.OnTexImage2D(t, gtex, l, ifmt, w, h);
        bridge_.FwdLiveUnchecked(bridge_.fwd.glTexImage2D, t, l,
                                 NormalizeWglInternalFmt(bridge_.translate_glsl_es, ifmt, ty), w, h, b,
                                 NormalizeWglTexFormat(bridge_.translate_glsl_es, f),
                                 NormalizeWglTexType(bridge_.translate_glsl_es, ty), px);
    }, [&] { headless_->GlTexImage2D(t, l, ifmt, w, h, b, f, ty, px); });
}
void Win32DesktopGraphicsBackend::GlTexSubImage2D(std::uint32_t t, std::int32_t l, std::int32_t xo, std::int32_t yo,
                                                  std::int32_t w, std::int32_t h, std::uint32_t f, std::uint32_t ty,
                                                  const void* px) {
    LiveTex([&] {
        if (bridge_.IsPrimaryLiveOnCurrentThreadFast()) {
            bridge_.ui_font_mip.OnTexSubImage2D(t, bridge_.state_cache.BoundTexGuestId(t), l);
        }
        bridge_.FwdLiveUnchecked(bridge_.fwd.glTexSubImage2D, t, l, xo, yo, w, h,
                                 NormalizeWglTexFormat(bridge_.translate_glsl_es, f),
                                 NormalizeWglTexType(bridge_.translate_glsl_es, ty), px);
    }, [&] { headless_->GlTexSubImage2D(t, l, xo, yo, w, h, f, ty, px); });
}
void Win32DesktopGraphicsBackend::GlCompressedTexImage2D(std::uint32_t t, std::int32_t l, std::uint32_t ifmt,
                                                         std::int32_t w, std::int32_t h, std::int32_t b,
                                                         std::int32_t isz, const void* d) {
    LiveTex([&] {
        if (bridge_.IsPrimaryLiveOnCurrentThreadFast()) {
            bridge_.ui_font_mip.OnCompressedUpload(t, bridge_.state_cache.BoundTexGuestId(t));
        }
        BridgeCompressedTexImage2D(bridge_, t, l, ifmt, w, h, b, isz, d, GlHasUnpackBufferBound());
    }, [&] { headless_->GlCompressedTexImage2D(t, l, ifmt, w, h, b, isz, d); });
}
void Win32DesktopGraphicsBackend::GlCompressedTexSubImage2D(std::uint32_t t, std::int32_t l, std::int32_t xo,
                                                            std::int32_t yo, std::int32_t w, std::int32_t h,
                                                            std::uint32_t f, std::int32_t isz, const void* d) {
    LiveTex([&] {
        if (bridge_.IsPrimaryLiveOnCurrentThreadFast()) {
            bridge_.ui_font_mip.OnCompressedUpload(t, bridge_.state_cache.BoundTexGuestId(t));
        }
        BridgeCompressedTexSubImage2D(bridge_, t, l, xo, yo, w, h, f, isz, d, GlHasUnpackBufferBound());
    }, [&] { headless_->GlCompressedTexSubImage2D(t, l, xo, yo, w, h, f, isz, d); });
}
void Win32DesktopGraphicsBackend::GlTexStorage2D(std::uint32_t t, std::int32_t lv, std::uint32_t ifmt,
                                                 std::int32_t w, std::int32_t h) {
    LiveTex([&] {
        auto& sc = bridge_.CurrentStateCache();
        const std::uint32_t gtex = sc.BoundTexGuestId(t);
        sc.SetBoundTextureSrgb(t, IsSrgbInternalFmt(static_cast<std::int32_t>(ifmt)));
        if (gtex != 0) bridge_.astc_tex_mode.Set(gtex, 1U);
        const std::int32_t eff_lv = bridge_.IsPrimaryLiveOnCurrentThreadFast()
            ? bridge_.ui_font_mip.OnTexStorage2D(t, gtex, lv, ifmt, w, h, &bridge_.fwd, &sc) : lv;
        bridge_.FwdLiveUnchecked(bridge_.fwd.ext.glTexStorage2D, t, eff_lv, NormalizeWglStorageFmt(bridge_, ifmt), w, h);
    }, [&] { headless_->GlTexStorage2D(t, lv, ifmt, w, h); });
}
void Win32DesktopGraphicsBackend::GlTexParameteri(std::uint32_t t, std::uint32_t p, std::int32_t v) noexcept {
    LiveOr([&] {
        auto& sc = bridge_.CurrentStateCache();
        const std::int32_t eff_v = bridge_.IsPrimaryLiveOnCurrentThreadFast()
            ? bridge_.ui_font_mip.FilterTexParameteri(t, sc.BoundTexGuestId(t), p, v) : v;
        if (sc.ShouldSetTexParameteri(t, p, eff_v)) {
            bridge_.FwdLiveUnchecked(bridge_.fwd.glTexParameteri, t, p, eff_v);
        }
    }, [&] { headless_->GlTexParameteri(t, p, v); });
}
void Win32DesktopGraphicsBackend::GlTexParameterf(std::uint32_t t, std::uint32_t p, float v) noexcept {
    LiveOr([&] {
        if (bridge_.CurrentStateCache().ShouldSetTexParameterf(t, p, v)) {
            bridge_.FwdLiveUnchecked(bridge_.fwd.glTexParameterf, t, p, v);
        }
    }, [&] { headless_->GlTexParameterf(t, p, v); });
}
void Win32DesktopGraphicsBackend::GlTexParameterfv(std::uint32_t t, std::uint32_t p, const float* v) noexcept {
    LiveTexParam(t, bridge_.fwd.ext.glTexParameterfv, [&] { headless_->GlTexParameterfv(t, p, v); }, p, v);
}
void Win32DesktopGraphicsBackend::GlTexParameteriv(std::uint32_t t, std::uint32_t p, const std::int32_t* v) noexcept {
    LiveTexParam(t, bridge_.fwd.ext.glTexParameteriv, [&] { headless_->GlTexParameteriv(t, p, v); }, p, v);
}
void Win32DesktopGraphicsBackend::GlCopyTexImage2D(std::uint32_t t, std::int32_t l, std::uint32_t ifmt,
                                                   std::int32_t x, std::int32_t y, std::int32_t w,
                                                   std::int32_t h, std::int32_t b) noexcept {
    bridge_.FwdVoid(bridge_.fwd.ext.glCopyTexImage2D, t, l, ifmt, x, y, w, h, b);
}
void Win32DesktopGraphicsBackend::GlCopyTexSubImage2D(std::uint32_t t, std::int32_t l, std::int32_t xo,
                                                      std::int32_t yo, std::int32_t x, std::int32_t y,
                                                      std::int32_t w, std::int32_t h) noexcept {
    bridge_.FwdVoid(bridge_.fwd.ext.glCopyTexSubImage2D, t, l, xo, yo, x, y, w, h);
}
void Win32DesktopGraphicsBackend::GlTexImage3D(std::uint32_t t, std::int32_t l, std::int32_t ifmt, std::int32_t w,
                                               std::int32_t h, std::int32_t d, std::int32_t b, std::uint32_t f,
                                               std::uint32_t ty, const void* px) {
    LiveTex([&] {
        if (l == 0) bridge_.CurrentStateCache().SetBoundTextureSrgb(t, IsSrgbInternalFmt(ifmt));
        bridge_.FwdLiveUnchecked(bridge_.fwd.ext.glTexImage3D, t, l,
                                 NormalizeWglInternalFmt(bridge_.translate_glsl_es, ifmt, ty), w, h, d, b,
                                 NormalizeWglTexFormat(bridge_.translate_glsl_es, f),
                                 NormalizeWglTexType(bridge_.translate_glsl_es, ty), px);
    }, [&] { headless_->GlTexImage3D(t, l, ifmt, w, h, d, b, f, ty, px); });
}
void Win32DesktopGraphicsBackend::GlTexSubImage3D(std::uint32_t t, std::int32_t l, std::int32_t xo, std::int32_t yo,
                                                  std::int32_t zo, std::int32_t w, std::int32_t h, std::int32_t d,
                                                  std::uint32_t f, std::uint32_t ty, const void* px) {
    LiveTex([&] {
        bridge_.FwdLiveUnchecked(bridge_.fwd.ext.glTexSubImage3D, t, l, xo, yo, zo, w, h, d,
                                 NormalizeWglTexFormat(bridge_.translate_glsl_es, f),
                                 NormalizeWglTexType(bridge_.translate_glsl_es, ty), px);
    }, [&] { headless_->GlTexSubImage3D(t, l, xo, yo, zo, w, h, d, f, ty, px); });
}
void Win32DesktopGraphicsBackend::GlTexStorage3D(std::uint32_t t, std::int32_t lv, std::uint32_t ifmt,
                                                 std::int32_t w, std::int32_t h, std::int32_t d) {
    LiveTex([&] {
        bridge_.CurrentStateCache().SetBoundTextureSrgb(t, IsSrgbInternalFmt(static_cast<std::int32_t>(ifmt)));
        bridge_.FwdLiveUnchecked(bridge_.fwd.ext.glTexStorage3D, t, lv, NormalizeWglStorageFmt(bridge_, ifmt), w, h, d);
    }, [&] { headless_->GlTexStorage3D(t, lv, ifmt, w, h, d); });
}
void Win32DesktopGraphicsBackend::GlCompressedTexImage3D(std::uint32_t t, std::int32_t l, std::uint32_t ifmt,
                                                         std::int32_t w, std::int32_t h, std::int32_t d,
                                                         std::int32_t b, std::int32_t isz, const void* px) {
    LiveTex([&] { BridgeCompressedTexImage3D(bridge_, t, l, ifmt, w, h, d, b, isz, px, GlHasUnpackBufferBound()); },
            [&] { headless_->GlCompressedTexImage3D(t, l, ifmt, w, h, d, b, isz, px); });
}
void Win32DesktopGraphicsBackend::GlCompressedTexSubImage3D(std::uint32_t t, std::int32_t l, std::int32_t xo,
                                                            std::int32_t yo, std::int32_t zo, std::int32_t w,
                                                            std::int32_t h, std::int32_t d, std::uint32_t f,
                                                            std::int32_t isz, const void* px) {
    LiveTex([&] { BridgeCompressedTexSubImage3D(bridge_, t, l, xo, yo, zo, w, h, d, f, isz, px, GlHasUnpackBufferBound()); },
            [&] { headless_->GlCompressedTexSubImage3D(t, l, xo, yo, zo, w, h, d, f, isz, px); });
}
void Win32DesktopGraphicsBackend::GlCopyBufferSubData(std::uint32_t rt, std::uint32_t wt,
                                                      std::int64_t ro, std::int64_t wo, std::int64_t sz) noexcept {
    bridge_.FwdVoid(bridge_.fwd.ext.glCopyBufferSubData, rt, wt,
                    static_cast<std::intptr_t>(ro), static_cast<std::intptr_t>(wo), static_cast<std::intptr_t>(sz));
}
void Win32DesktopGraphicsBackend::GlCopyTexSubImage3D(std::uint32_t t, std::int32_t l, std::int32_t xo,
                                                      std::int32_t yo, std::int32_t zo, std::int32_t x,
                                                      std::int32_t y, std::int32_t w, std::int32_t h) noexcept {
    bridge_.FwdVoid(bridge_.fwd.ext.glCopyTexSubImage3D, t, l, xo, yo, zo, x, y, w, h);
}
void Win32DesktopGraphicsBackend::GlSamplerParameterfv(std::uint32_t s, std::uint32_t p, const float* v) noexcept {
    BridgeSamplerParamFv(bridge_, s, p, v);
}
void Win32DesktopGraphicsBackend::GlSamplerParameteriv(std::uint32_t s, std::uint32_t p, const std::int32_t* v) noexcept {
    BridgeSamplerParamIv(bridge_, s, p, v);
}
void Win32DesktopGraphicsBackend::GlVertexAttribI4i(std::uint32_t i, std::int32_t x, std::int32_t y,
                                                    std::int32_t z, std::int32_t w) noexcept {
    bridge_.FwdVoid(bridge_.fwd.ext.glVertexAttribI4i, i, x, y, z, w);
}
void Win32DesktopGraphicsBackend::GlVertexAttribI4ui(std::uint32_t i, std::uint32_t x, std::uint32_t y,
                                                     std::uint32_t z, std::uint32_t w) noexcept {
    bridge_.FwdVoid(bridge_.fwd.ext.glVertexAttribI4ui, i, x, y, z, w);
}
void Win32DesktopGraphicsBackend::GlFramebufferTextureLayer(std::uint32_t t, std::uint32_t a, std::uint32_t tx,
                                                            std::int32_t l, std::int32_t ly) noexcept {
    BridgeFramebufferTextureLayer(bridge_, t, a, tx, l, ly);
}
void Win32DesktopGraphicsBackend::GlLineWidth(float w) noexcept { bridge_.FwdVoid(bridge_.fwd.ext.glLineWidth, w); }
void Win32DesktopGraphicsBackend::GlVertexAttrib4f(std::uint32_t i, float x, float y, float z, float w) noexcept {
    bridge_.FwdVoid(bridge_.fwd.ext.glVertexAttrib4f, i, x, y, z, w);
}
bool Win32DesktopGraphicsBackend::GlHasUnpackBufferBound() const noexcept {
    return bridge_.IsLiveOnCurrentThreadFast()
        ? bridge_.CurrentStateCache().HasUnpackBufferBound() : headless_->GlHasUnpackBufferBound();
}
void Win32DesktopGraphicsBackend::GlGenerateMipmap(std::uint32_t t) noexcept {
    bridge_.FwdVoid(bridge_.fwd.glGenerateMipmap, t);
    if (bridge_.IsSecondaryLiveOnCurrentThreadFast() && bridge_.fwd.glFlush) bridge_.fwd.glFlush();
}
void Win32DesktopGraphicsBackend::GlBindSampler(std::uint32_t u, std::uint32_t s) noexcept { BridgeBindSampler(bridge_, u, s); }
void Win32DesktopGraphicsBackend::GlSamplerParameteri(std::uint32_t s, std::uint32_t p, std::int32_t v) noexcept {
    BridgeSamplerParamI(bridge_, s, p, v);
}
void Win32DesktopGraphicsBackend::GlSamplerParameterf(std::uint32_t s, std::uint32_t p, float v) noexcept {
    BridgeSamplerParamF(bridge_, s, p, v);
}
void Win32DesktopGraphicsBackend::GlFramebufferTexture2D(std::uint32_t t, std::uint32_t a, std::uint32_t tt,
                                                         std::uint32_t tx, std::int32_t l) noexcept {
    BridgeFramebufferTexture2D(bridge_, t, a, tt, tx, l);
}
void Win32DesktopGraphicsBackend::GlFramebufferRenderbuffer(std::uint32_t t, std::uint32_t a,
                                                            std::uint32_t rt, std::uint32_t rb) noexcept {
    BridgeFramebufferRenderbuffer(bridge_, t, a, rt, rb);
}
std::uint32_t Win32DesktopGraphicsBackend::PrepareRenderbufferFmt(std::uint32_t ifmt) noexcept {
    bridge_.CurrentStateCache().SetBoundRenderbufferSrgb(IsSrgbInternalFmt(static_cast<std::int32_t>(ifmt)));
    return static_cast<std::uint32_t>(
        NormalizeWglInternalFmt(bridge_.translate_glsl_es, static_cast<std::int32_t>(ifmt)));
}
void Win32DesktopGraphicsBackend::GlRenderbufferStorage(std::uint32_t t, std::uint32_t ifmt,
                                                        std::int32_t w, std::int32_t h) noexcept {
    if (!bridge_.IsLiveOnCurrentThreadFast()) return;
    bridge_.FwdLiveUnchecked(bridge_.fwd.glRenderbufferStorage, t, PrepareRenderbufferFmt(ifmt), w, h);
}
void Win32DesktopGraphicsBackend::GlRenderbufferStorageMultisample(std::uint32_t t, std::int32_t s,
                                                                   std::uint32_t ifmt, std::int32_t w,
                                                                   std::int32_t h) noexcept {
    if (!bridge_.IsLiveOnCurrentThreadFast()) return;
    bridge_.FwdLiveUnchecked(bridge_.fwd.ext.glRenderbufferStorageMultisample, t, s, PrepareRenderbufferFmt(ifmt), w, h);
}
std::uint32_t Win32DesktopGraphicsBackend::GlCheckFramebufferStatus(std::uint32_t t) const noexcept {
    if (bridge_.IsLiveOnCurrentThreadFast() && bridge_.fwd.glCheckFramebufferStatus) {
        return bridge_.fwd.glCheckFramebufferStatus(t);
    }
    return headless_->GlCheckFramebufferStatus(t);
}
void Win32DesktopGraphicsBackend::GlDrawBuffers(std::int32_t n, const std::uint32_t* b) noexcept {
    bridge_.FwdVoid(bridge_.fwd.ext.glDrawBuffers, n, b);
}
void Win32DesktopGraphicsBackend::GlReadBuffer(std::uint32_t s) noexcept {
    bridge_.FwdVoid(bridge_.fwd.ext.glReadBuffer, s);
}
void Win32DesktopGraphicsBackend::GlBlitFramebuffer(std::int32_t sx0, std::int32_t sy0, std::int32_t sx1,
                                                    std::int32_t sy1, std::int32_t dx0, std::int32_t dy0,
                                                    std::int32_t dx1, std::int32_t dy1,
                                                    std::uint32_t m, std::uint32_t f) noexcept {
    bridge_.FwdVoid(bridge_.fwd.ext.glBlitFramebuffer, sx0, sy0, sx1, sy1, dx0, dy0, dx1, dy1, m, f);
}
void Win32DesktopGraphicsBackend::GlReadPixels(std::int32_t x, std::int32_t y, std::int32_t w, std::int32_t h,
                                               std::uint32_t f, std::uint32_t ty, void* px, std::size_t bb) noexcept {
    if (bridge_.IsLiveOnCurrentThreadFast() && bridge_.fwd.ext.glReadPixels && px) {
        bridge_.fwd.ext.glReadPixels(x, y, w, h, f, ty, px);
        bridge_.BumpForwarded();
        return;
    }
    headless_->GlReadPixels(x, y, w, h, f, ty, px, bb);
}

// Vertex attributes, clears, draws & sync objects.
void Win32DesktopGraphicsBackend::GlVertexAttribPointer(std::uint32_t i, std::int32_t sz, std::uint32_t ty,
                                                        bool n, std::int32_t s, std::uintptr_t p) noexcept {
    bridge_.FwdVoid(bridge_.fwd.glVertexAttribPointer, i, sz,
                    NormalizeWglTexType(bridge_.translate_glsl_es, ty),
                    static_cast<std::uint8_t>(n ? 1 : 0), s, reinterpret_cast<const void*>(p));
}
void Win32DesktopGraphicsBackend::GlVertexAttribIPointer(std::uint32_t i, std::int32_t sz, std::uint32_t ty,
                                                         std::int32_t s, std::uintptr_t p) noexcept {
    bridge_.FwdVoid(bridge_.fwd.glVertexAttribIPointer, i, sz, ty, s, reinterpret_cast<const void*>(p));
}
void Win32DesktopGraphicsBackend::GlEnableVertexAttribArray(std::uint32_t i) noexcept {
    bridge_.FwdVoid(bridge_.fwd.glEnableVertexAttribArray, i);
}
void Win32DesktopGraphicsBackend::GlDisableVertexAttribArray(std::uint32_t i) noexcept {
    bridge_.FwdVoid(bridge_.fwd.glDisableVertexAttribArray, i);
}
void Win32DesktopGraphicsBackend::GlVertexAttribDivisor(std::uint32_t i, std::uint32_t d) noexcept {
    bridge_.FwdVoid(bridge_.fwd.glVertexAttribDivisor, i, d);
}
void Win32DesktopGraphicsBackend::GlClear(std::uint32_t m) noexcept {
    LiveCount(bridge_.live_clears, [&] { bridge_.FwdLiveUnchecked(bridge_.fwd.glClear, m); },
              [&] { headless_->GlClear(m); });
}
void Win32DesktopGraphicsBackend::GlClearBuffer(std::uint32_t b, std::int32_t db, std::uint8_t k,
                                                const void* v, float d, std::int32_t s) noexcept {
    LiveCount(bridge_.live_clears, [&] { BridgeClearBuffer(bridge_, b, db, k, v, d, s); },
              [&] { headless_->GlClearBuffer(b, db, k, v, d, s); });
}
void Win32DesktopGraphicsBackend::GlDrawArrays(std::uint32_t m, std::int32_t f, std::int32_t c) noexcept {
    LiveDraw([&] { bridge_.FwdLiveUnchecked(bridge_.fwd.glDrawArrays, m, f, c); },
             [&] { headless_->GlDrawArrays(m, f, c); });
}
void Win32DesktopGraphicsBackend::GlDrawElements(std::uint32_t m, std::int32_t c,
                                                 std::uint32_t ty, std::uintptr_t idx) noexcept {
    LiveDraw([&] { bridge_.FwdLiveUnchecked(bridge_.fwd.glDrawElements, m, c, ty, reinterpret_cast<const void*>(idx)); },
             [&] { headless_->GlDrawElements(m, c, ty, idx); });
}
void Win32DesktopGraphicsBackend::GlDrawRangeElements(std::uint32_t m, std::uint32_t st, std::uint32_t en,
                                                      std::int32_t c, std::uint32_t ty, std::uintptr_t idx) noexcept {
    LiveDraw([&] { bridge_.FwdLiveUnchecked(bridge_.fwd.ext.glDrawRangeElements, m, st, en, c, ty, reinterpret_cast<const void*>(idx)); },
             [&] { headless_->GlDrawRangeElements(m, st, en, c, ty, idx); });
}
void Win32DesktopGraphicsBackend::GlDrawArraysInstanced(std::uint32_t m, std::int32_t f,
                                                        std::int32_t c, std::int32_t inst) noexcept {
    LiveDraw([&] { bridge_.FwdLiveUnchecked(bridge_.fwd.glDrawArraysInstanced, m, f, c, inst); },
             [&] { headless_->GlDrawArraysInstanced(m, f, c, inst); });
}
void Win32DesktopGraphicsBackend::GlDrawElementsInstanced(std::uint32_t m, std::int32_t c, std::uint32_t ty,
                                                          std::uintptr_t idx, std::int32_t inst) noexcept {
    LiveDraw([&] { bridge_.FwdLiveUnchecked(bridge_.fwd.glDrawElementsInstanced, m, c, ty, reinterpret_cast<const void*>(idx), inst); },
             [&] { headless_->GlDrawElementsInstanced(m, c, ty, idx, inst); });
}
std::uint64_t Win32DesktopGraphicsBackend::GlFenceSync(std::uint32_t c, std::uint32_t f) {
    const auto id = headless_->GlFenceSync(c, f);
    BridgeFenceSync(bridge_, id, c, f);
    return id;
}
void Win32DesktopGraphicsBackend::GlDeleteSync(std::uint64_t s) {
    headless_->GlDeleteSync(s);
    BridgeDeleteSync(bridge_, s);
}
std::uint32_t Win32DesktopGraphicsBackend::GlClientWaitSync(std::uint64_t s, std::uint32_t f, std::uint64_t t) noexcept {
    std::uint32_t r = 0;
    return BridgeTryClientWaitSync(bridge_, s, f, t, r) ? r : headless_->GlClientWaitSync(s, f, t);
}
void Win32DesktopGraphicsBackend::GlWaitSync(std::uint64_t s, std::uint32_t f, std::uint64_t t) noexcept {
    BridgeWaitSync(bridge_, s, f, t);
}
bool Win32DesktopGraphicsBackend::GlIsSync(std::uint64_t s) const noexcept { return headless_->GlIsSync(s); }
void Win32DesktopGraphicsBackend::GlGetSynciv(std::uint64_t s, std::uint32_t pn, std::int32_t bs,
                                              std::int32_t* l, std::int32_t* v) const noexcept {
    if (!BridgeTryGetSynciv(bridge_, s, pn, bs, l, v)) headless_->GlGetSynciv(s, pn, bs, l, v);
}
void Win32DesktopGraphicsBackend::GlFlush() noexcept { bridge_.FwdVoid(bridge_.fwd.glFlush); }
void Win32DesktopGraphicsBackend::GlFinish() noexcept { bridge_.FwdVoid(bridge_.fwd.glFinish); }

} // namespace nemc::thunk::graphics::detail

#endif // _WIN32
