// SPDX-License-Identifier: Apache-2.0
// Private class declaration for Win32DesktopGraphicsBackend split across EGL/state and GL ops TUs.
#pragma once

#ifdef _WIN32

#include "nemc/thunk/graphics_backend.hpp"
#include "thunk/graphics/cache/win32_shader_precompiler.hpp"
#include "thunk/graphics/frame_interval_tracker.hpp"
#include "thunk/graphics/headless/gl_guest_id_pool.hpp"
#include "thunk/graphics/win32/gl/win32_gles_bridge.hpp"
#include "thunk/graphics/win32/gl/win32_tex_compat.hpp"
#include "thunk/graphics/win32/win32_egl_loader.hpp"
#include "thunk/graphics/win32/win32_frame_capture.hpp"
#include "thunk/graphics/win32/win32_window.hpp"

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace nemc::thunk::graphics::detail {

class Win32DesktopGraphicsBackend final : public IGraphicsBackend {
public:
    Win32DesktopGraphicsBackend(std::uint32_t width, std::uint32_t height, std::string_view title);
    ~Win32DesktopGraphicsBackend() override;

    // Lifecycle, window, input, capture & stats.
    std::string BackendName() const override;
    std::uint32_t WindowWidth() const noexcept override;
    std::uint32_t WindowHeight() const noexcept override;
    void SetWindowSize(std::uint32_t w, std::uint32_t h) noexcept override;
    void SetWindowTitle(std::string_view title) override;
    void SetCaptureEnabled(bool enabled) noexcept override;
    bool IsCaptureEnabled() const noexcept override;
    void RequestSingleFrameCapture() noexcept override;
    void SetShaderCacheDir(const std::filesystem::path& dir) override;
    void SetPrewarmShadersBlocking(bool blocking) noexcept override;
    void TriggerBackgroundShaderPrewarm() override;
    void SetPointerCapture(bool captured) noexcept override;
    bool IsPointerCaptured() const noexcept override;
    void SetTextInputActive(bool active) noexcept override;
    bool IsTextInputActive() const noexcept override;
    void SetLoadingSwapPacing(bool enabled) noexcept override;
    void SetLobbySwapPacing(bool active, int max_fps = 120) noexcept override;
    void NotifyHudScreenReached() noexcept override;
    void SetUiFontMipmapsEnabled(bool enabled) noexcept override;
    void BindGlShadowState(GlShadowState* s) noexcept override;
    bool IsPrimaryLiveContextOnCurrentThread() const noexcept override;
    std::size_t ReadRecentSwapIntervalsUs(std::vector<std::uint64_t>& out) const override;
    bool PollEvents() noexcept override;
    bool IsWindowOpen() const noexcept override;
    std::size_t DrainInputEvents(std::vector<DesktopInputEvent>& out) noexcept override;
    bool ReadFramebufferRgba(std::uint32_t& ow, std::uint32_t& oh, std::vector<std::uint8_t>& rgba) const override;
    void RecordEglProcAddressQuery(bool hit) noexcept override;
    GraphicsStats Stats() const noexcept override;

    // EGL 1.5 forwarding.
    std::uint64_t EglGetDisplay(std::uint64_t d) override;
    bool EglInitialize(std::uint64_t d, std::int32_t* maj, std::int32_t* min) override;
    bool EglTerminate(std::uint64_t d) override;
    std::uint32_t EglGetError() noexcept override;
    const char* EglQueryString(std::uint64_t d, std::int32_t n) const noexcept override;
    bool EglChooseConfig(std::uint64_t d, const std::int32_t* a, std::uint64_t* c, std::int32_t s, std::int32_t* n) override;
    bool EglGetConfigs(std::uint64_t d, std::uint64_t* c, std::int32_t s, std::int32_t* n) override;
    bool EglGetConfigAttrib(std::uint64_t d, std::uint64_t c, std::int32_t a, std::int32_t* v) const noexcept override;
    std::uint64_t EglCreateWindowSurface(std::uint64_t d, std::uint64_t c, std::uint64_t w) override;
    std::uint64_t EglCreatePbufferSurface(std::uint64_t d, std::uint64_t c, const std::int32_t* a) override;
    bool EglDestroySurface(std::uint64_t d, std::uint64_t s) override;
    bool EglQuerySurface(std::uint64_t d, std::uint64_t s, std::int32_t a, std::int32_t* v) const noexcept override;
    std::uint64_t EglCreateContext(std::uint64_t d, std::uint64_t c, std::uint64_t sh, const std::int32_t* a) override;
    bool EglDestroyContext(std::uint64_t d, std::uint64_t c) override;
    bool EglQueryContext(std::uint64_t d, std::uint64_t c, std::int32_t a, std::int32_t* v) const noexcept override;
    bool EglMakeCurrent(std::uint64_t d, std::uint64_t ds, std::uint64_t rs, std::uint64_t c) override;
    bool EglReleaseThread() noexcept override;
    std::uint64_t EglGetCurrentDisplay() const noexcept override;
    std::uint64_t EglGetCurrentContext() const noexcept override;
    std::uint64_t EglGetCurrentSurface(std::int32_t rd) const noexcept override;
    bool EglSwapBuffers(std::uint64_t d, std::uint64_t s) override;
    bool EglSwapInterval(std::uint64_t d, std::int32_t interval) override;

    // GLES3 queries & pipeline state.
    std::uint32_t GlGetError() noexcept override;
    const char* GlGetString(std::uint32_t n) const noexcept override;
    const char* GlGetStringi(std::uint32_t n, std::uint32_t i) const noexcept override;
    std::size_t GlGetIntegerv(std::uint32_t p, std::int32_t* o, std::size_t c) const noexcept override;
    std::size_t GlGetFloatv(std::uint32_t p, float* o, std::size_t c) const noexcept override;
    std::size_t GlGetBooleanv(std::uint32_t p, std::uint8_t* o, std::size_t c) const noexcept override;
    void GlGetShaderPrecisionFormat(std::uint32_t st, std::uint32_t pt, std::int32_t* r, std::int32_t* p) const noexcept override;
    void GlGetInternalformativ(std::uint32_t t, std::uint32_t ifmt, std::uint32_t pn, std::int32_t bs, std::int32_t* p) const noexcept override;
    void GlViewport(std::int32_t x, std::int32_t y, std::int32_t w, std::int32_t h) noexcept override;
    void GlScissor(std::int32_t x, std::int32_t y, std::int32_t w, std::int32_t h) noexcept override;
    void GlClearColor(float r, float g, float b, float a) noexcept override;
    void GlClearDepthf(float d) noexcept override;
    void GlClearStencil(std::int32_t s) noexcept override;
    void GlColorMask(bool r, bool g, bool b, bool a) noexcept override;
    void GlDepthMask(bool f) noexcept override;
    void GlDepthRangef(float n, float f) noexcept override;
    void GlBlendColor(float r, float g, float b, float a) noexcept override;
    void GlEnable(std::uint32_t c) noexcept override;
    void GlDisable(std::uint32_t c) noexcept override;
    bool GlIsEnabled(std::uint32_t c) const noexcept override;
    void GlBlendFunc(std::uint32_t s, std::uint32_t d) noexcept override;
    void GlBlendFuncSeparate(std::uint32_t sr, std::uint32_t dr, std::uint32_t sa, std::uint32_t da) noexcept override;
    void GlBlendEquation(std::uint32_t m) noexcept override;
    void GlBlendEquationSeparate(std::uint32_t mr, std::uint32_t ma) noexcept override;
    void GlDepthFunc(std::uint32_t f) noexcept override;
    void GlCullFace(std::uint32_t m) noexcept override;
    void GlFrontFace(std::uint32_t m) noexcept override;
    void GlStencilFunc(std::uint32_t f, std::int32_t r, std::uint32_t m) noexcept override;
    void GlStencilFuncSeparate(std::uint32_t fa, std::uint32_t f, std::int32_t r, std::uint32_t m) noexcept override;
    void GlStencilOp(std::uint32_t a, std::uint32_t b, std::uint32_t c) noexcept override;
    void GlStencilOpSeparate(std::uint32_t fa, std::uint32_t a, std::uint32_t b, std::uint32_t c) noexcept override;
    void GlStencilMask(std::uint32_t m) noexcept override;
    void GlStencilMaskSeparate(std::uint32_t fa, std::uint32_t m) noexcept override;
    void GlPolygonOffset(float fa, float u) noexcept override;
    void GlPixelStorei(std::uint32_t p, std::int32_t v) noexcept override;

    // Shaders, programs, reflection & uniforms (implemented in desktop_backend_gl_ops.cpp).
    std::uint32_t GlCreateShader(std::uint32_t ty) override;
    void GlDeleteShader(std::uint32_t s) override;
    bool GlIsShader(std::uint32_t s) const noexcept override;
    void GlShaderSource(std::uint32_t s, std::string_view src) override;
    void GlCompileShader(std::uint32_t s) override;
    void GlGetShaderiv(std::uint32_t s, std::uint32_t p, std::int32_t* o) const noexcept override;
    void GlGetShaderInfoLog(std::uint32_t s, char* o, std::int32_t m, std::int32_t* l) const noexcept override;
    std::uint32_t GlCreateProgram() override;
    void GlDeleteProgram(std::uint32_t p) override;
    bool GlIsProgram(std::uint32_t p) const noexcept override;
    void GlAttachShader(std::uint32_t p, std::uint32_t s) override;
    void GlDetachShader(std::uint32_t p, std::uint32_t s) override;
    void GlBindAttribLocation(std::uint32_t p, std::uint32_t i, std::string_view n) override;
    void GlLinkProgram(std::uint32_t p) override;
    void GlUseProgram(std::uint32_t p) override;
    void GlGetProgramiv(std::uint32_t p, std::uint32_t pn, std::int32_t* o) const noexcept override;
    void GlGetProgramInfoLog(std::uint32_t p, char* o, std::int32_t m, std::int32_t* l) const noexcept override;
    void GlGetActiveUniform(std::uint32_t p, std::uint32_t i, std::int32_t bs, std::int32_t* l,
                            std::int32_t* sz, std::uint32_t* ty, char* nm) const noexcept override;
    void GlGetActiveAttrib(std::uint32_t p, std::uint32_t i, std::int32_t bs, std::int32_t* l,
                           std::int32_t* sz, std::uint32_t* ty, char* nm) const noexcept override;
    std::int32_t GlGetUniformLocation(std::uint32_t p, std::string_view n) override;
    std::int32_t GlGetAttribLocation(std::uint32_t p, std::string_view n) override;
    std::uint32_t GlGetUniformBlockIndex(std::uint32_t p, std::string_view n) override;
    void GlUniformBlockBinding(std::uint32_t p, std::uint32_t bi, std::uint32_t b) noexcept override;
    void GlBindBufferBase(std::uint32_t t, std::uint32_t i, std::uint32_t buf) noexcept override;
    void GlBindBufferRange(std::uint32_t t, std::uint32_t i, std::uint32_t buf, std::int64_t o, std::int64_t sz) noexcept override;
    void GlGetActiveUniformBlockiv(std::uint32_t p, std::uint32_t bi, std::uint32_t pn, std::int32_t* o) const noexcept override;
    void GlGetActiveUniformBlockName(std::uint32_t p, std::uint32_t bi, std::int32_t bs, std::int32_t* l, char* nm) const noexcept override;
    void GlUniform1i(std::int32_t l, std::int32_t v0) noexcept override;
    void GlUniform1f(std::int32_t l, float v0) noexcept override;
    void GlUniform2f(std::int32_t l, float a, float b) noexcept override;
    void GlUniform3f(std::int32_t l, float a, float b, float c) noexcept override;
    void GlUniform4f(std::int32_t l, float a, float b, float c, float d) noexcept override;
    void GlUniformIv(std::int32_t c, std::int32_t l, std::int32_t n, const std::int32_t* v) noexcept override;
    void GlUniformUiv(std::int32_t c, std::int32_t l, std::int32_t n, const std::uint32_t* v) noexcept override;
    void GlUniformFv(std::int32_t c, std::int32_t l, std::int32_t n, const float* v) noexcept override;
    void GlUniformMatrixFv(std::int32_t d, std::int32_t l, std::int32_t n, bool tr, const float* v) noexcept override;
    void GlUniformMatrixRectFv(std::int32_t c, std::int32_t r, std::int32_t l, std::int32_t n, bool tr, const float* v) noexcept override;
    std::int32_t GlGetFragDataLocation(std::uint32_t p, std::string_view n) const noexcept override;

    // Objects, buffers, textures, samplers, framebuffers, draws & sync.
    void GlGenObjects(GlObjectKind k, std::int32_t n, std::uint32_t* ids) override;
    void GlDeleteObjects(GlObjectKind k, std::int32_t n, const std::uint32_t* ids) override;
    bool GlIsObject(GlObjectKind k, std::uint32_t id) const noexcept override;
    void GlBindObject(GlObjectKind k, std::uint32_t t, std::uint32_t id) override;
    void GlBufferData(std::uint32_t t, std::int64_t sz, const void* d, std::uint32_t u) override;
    void GlBufferSubData(std::uint32_t t, std::int64_t o, std::int64_t sz, const void* d) override;
    void GlActiveTexture(std::uint32_t tex) noexcept override;
    void GlTexImage2D(std::uint32_t t, std::int32_t l, std::int32_t ifmt, std::int32_t w, std::int32_t h,
                      std::int32_t b, std::uint32_t f, std::uint32_t ty, const void* px) override;
    void GlTexSubImage2D(std::uint32_t t, std::int32_t l, std::int32_t xo, std::int32_t yo,
                         std::int32_t w, std::int32_t h, std::uint32_t f, std::uint32_t ty, const void* px) override;
    void GlCompressedTexImage2D(std::uint32_t t, std::int32_t l, std::uint32_t ifmt, std::int32_t w,
                                std::int32_t h, std::int32_t b, std::int32_t isz, const void* d) override;
    void GlCompressedTexSubImage2D(std::uint32_t t, std::int32_t l, std::int32_t xo, std::int32_t yo,
                                   std::int32_t w, std::int32_t h, std::uint32_t f, std::int32_t isz, const void* d) override;
    void GlTexStorage2D(std::uint32_t t, std::int32_t lv, std::uint32_t ifmt, std::int32_t w, std::int32_t h) override;
    void GlTexParameteri(std::uint32_t t, std::uint32_t p, std::int32_t v) noexcept override;
    void GlTexParameterf(std::uint32_t t, std::uint32_t p, float v) noexcept override;
    void GlTexParameterfv(std::uint32_t t, std::uint32_t p, const float* v) noexcept override;
    void GlTexParameteriv(std::uint32_t t, std::uint32_t p, const std::int32_t* v) noexcept override;
    void GlCopyTexImage2D(std::uint32_t t, std::int32_t l, std::uint32_t ifmt, std::int32_t x,
                          std::int32_t y, std::int32_t w, std::int32_t h, std::int32_t b) noexcept override;
    void GlCopyTexSubImage2D(std::uint32_t t, std::int32_t l, std::int32_t xo, std::int32_t yo,
                             std::int32_t x, std::int32_t y, std::int32_t w, std::int32_t h) noexcept override;
    void GlTexImage3D(std::uint32_t t, std::int32_t l, std::int32_t ifmt, std::int32_t w, std::int32_t h,
                      std::int32_t d, std::int32_t b, std::uint32_t f, std::uint32_t ty, const void* px) override;
    void GlTexSubImage3D(std::uint32_t t, std::int32_t l, std::int32_t xo, std::int32_t yo, std::int32_t zo,
                         std::int32_t w, std::int32_t h, std::int32_t d, std::uint32_t f, std::uint32_t ty, const void* px) override;
    void GlTexStorage3D(std::uint32_t t, std::int32_t lv, std::uint32_t ifmt, std::int32_t w, std::int32_t h, std::int32_t d) override;
    void GlCompressedTexImage3D(std::uint32_t t, std::int32_t l, std::uint32_t ifmt, std::int32_t w, std::int32_t h,
                                std::int32_t d, std::int32_t b, std::int32_t isz, const void* px) override;
    void GlCompressedTexSubImage3D(std::uint32_t t, std::int32_t l, std::int32_t xo, std::int32_t yo, std::int32_t zo,
                                   std::int32_t w, std::int32_t h, std::int32_t d, std::uint32_t f, std::int32_t isz, const void* px) override;
    void GlCopyBufferSubData(std::uint32_t rt, std::uint32_t wt, std::int64_t ro, std::int64_t wo, std::int64_t sz) noexcept override;
    void GlCopyTexSubImage3D(std::uint32_t t, std::int32_t l, std::int32_t xo, std::int32_t yo, std::int32_t zo,
                             std::int32_t x, std::int32_t y, std::int32_t w, std::int32_t h) noexcept override;
    void GlSamplerParameterfv(std::uint32_t s, std::uint32_t p, const float* v) noexcept override;
    void GlSamplerParameteriv(std::uint32_t s, std::uint32_t p, const std::int32_t* v) noexcept override;
    void GlVertexAttribI4i(std::uint32_t i, std::int32_t x, std::int32_t y, std::int32_t z, std::int32_t w) noexcept override;
    void GlVertexAttribI4ui(std::uint32_t i, std::uint32_t x, std::uint32_t y, std::uint32_t z, std::uint32_t w) noexcept override;
    void GlFramebufferTextureLayer(std::uint32_t t, std::uint32_t a, std::uint32_t tx, std::int32_t l, std::int32_t ly) noexcept override;
    void GlLineWidth(float w) noexcept override;
    void GlVertexAttrib4f(std::uint32_t i, float x, float y, float z, float w) noexcept override;
    bool GlHasUnpackBufferBound() const noexcept override;
    void GlGenerateMipmap(std::uint32_t t) noexcept override;
    void GlBindSampler(std::uint32_t u, std::uint32_t s) noexcept override;
    void GlSamplerParameteri(std::uint32_t s, std::uint32_t p, std::int32_t v) noexcept override;
    void GlSamplerParameterf(std::uint32_t s, std::uint32_t p, float v) noexcept override;
    void GlFramebufferTexture2D(std::uint32_t t, std::uint32_t a, std::uint32_t tt, std::uint32_t tx, std::int32_t l) noexcept override;
    void GlFramebufferRenderbuffer(std::uint32_t t, std::uint32_t a, std::uint32_t rt, std::uint32_t rb) noexcept override;
    void GlRenderbufferStorage(std::uint32_t t, std::uint32_t ifmt, std::int32_t w, std::int32_t h) noexcept override;
    void GlRenderbufferStorageMultisample(std::uint32_t t, std::int32_t s, std::uint32_t ifmt, std::int32_t w, std::int32_t h) noexcept override;
    std::uint32_t GlCheckFramebufferStatus(std::uint32_t t) const noexcept override;
    void GlDrawBuffers(std::int32_t n, const std::uint32_t* b) noexcept override;
    void GlReadBuffer(std::uint32_t s) noexcept override;
    void GlBlitFramebuffer(std::int32_t sx0, std::int32_t sy0, std::int32_t sx1, std::int32_t sy1,
                           std::int32_t dx0, std::int32_t dy0, std::int32_t dx1, std::int32_t dy1,
                           std::uint32_t m, std::uint32_t f) noexcept override;
    void GlReadPixels(std::int32_t x, std::int32_t y, std::int32_t w, std::int32_t h,
                      std::uint32_t f, std::uint32_t ty, void* px, std::size_t bb) noexcept override;
    void GlVertexAttribPointer(std::uint32_t i, std::int32_t sz, std::uint32_t ty, bool n, std::int32_t s, std::uintptr_t p) noexcept override;
    void GlVertexAttribIPointer(std::uint32_t i, std::int32_t sz, std::uint32_t ty, std::int32_t s, std::uintptr_t p) noexcept override;
    void GlEnableVertexAttribArray(std::uint32_t i) noexcept override;
    void GlDisableVertexAttribArray(std::uint32_t i) noexcept override;
    void GlVertexAttribDivisor(std::uint32_t i, std::uint32_t d) noexcept override;
    void GlClear(std::uint32_t m) noexcept override;
    void GlClearBuffer(std::uint32_t b, std::int32_t db, std::uint8_t k, const void* v, float d, std::int32_t s) noexcept override;
    void GlDrawArrays(std::uint32_t m, std::int32_t f, std::int32_t c) noexcept override;
    void GlDrawElements(std::uint32_t m, std::int32_t c, std::uint32_t ty, std::uintptr_t idx) noexcept override;
    void GlDrawRangeElements(std::uint32_t m, std::uint32_t st, std::uint32_t en, std::int32_t c, std::uint32_t ty, std::uintptr_t idx) noexcept override;
    void GlDrawArraysInstanced(std::uint32_t m, std::int32_t f, std::int32_t c, std::int32_t inst) noexcept override;
    void GlDrawElementsInstanced(std::uint32_t m, std::int32_t c, std::uint32_t ty, std::uintptr_t idx, std::int32_t inst) noexcept override;
    std::uint64_t GlFenceSync(std::uint32_t c, std::uint32_t f) override;
    void GlDeleteSync(std::uint64_t s) override;
    std::uint32_t GlClientWaitSync(std::uint64_t s, std::uint32_t f, std::uint64_t t) noexcept override;
    void GlWaitSync(std::uint64_t s, std::uint32_t f, std::uint64_t t) noexcept override;
    bool GlIsSync(std::uint64_t s) const noexcept override;
    void GlGetSynciv(std::uint64_t s, std::uint32_t pn, std::int32_t bs, std::int32_t* l, std::int32_t* v) const noexcept override;
    void GlFlush() noexcept override;
    void GlFinish() noexcept override;

private:
    std::uint32_t PrepareRenderbufferFmt(std::uint32_t ifmt) noexcept;

    template <typename LiveFn, typename HeadlessFn>
    void LiveOr(LiveFn&& live, HeadlessFn&& fallback) noexcept {
        if (bridge_.IsLiveOnCurrentThreadFast()) live();
        else fallback();
    }
    template <typename CheckFn, typename GlFn, typename HeadlessFn, typename... Args>
    void LiveCached(CheckFn&& should_set, GlFn fn, HeadlessFn&& fallback, Args... args) noexcept {
        if (bridge_.IsLiveOnCurrentThreadFast()) {
            if (should_set()) bridge_.FwdLiveUnchecked(fn, args...);
        } else {
            fallback();
        }
    }
    template <typename GlFn, typename HeadlessFn, typename... Args>
    void LiveTexParam(std::uint32_t target, GlFn fn, HeadlessFn&& fallback, Args... args) noexcept {
        LiveOr([&] {
            bridge_.CurrentStateCache().InvalidateBoundTexParams(target);
            bridge_.FwdLiveUnchecked(fn, target, args...);
        }, std::forward<HeadlessFn>(fallback));
    }
    template <typename LiveFn, typename HeadlessFn>
    void LiveCount(std::atomic<std::uint64_t>& ctr, LiveFn&& live, HeadlessFn&& fallback) {
        if (bridge_.IsLiveOnCurrentThreadFast()) {
            bridge_.BumpCounter(ctr);
            live();
        } else {
            fallback();
        }
    }
    template <typename LiveFn, typename HeadlessFn>
    void LiveUniform(LiveFn&& live, HeadlessFn&& fallback) noexcept {
        LiveCount(bridge_.live_uniforms, std::forward<LiveFn>(live), std::forward<HeadlessFn>(fallback));
    }
    template <typename LiveFn, typename HeadlessFn>
    void LiveTex(LiveFn&& live, HeadlessFn&& fallback) {
        LiveCount(bridge_.live_tex_uploads, [&] {
            MaybeTrimThreadLocalTexScratch();
            live();
            if (!bridge_.IsPrimaryLiveOnCurrentThreadFast() && bridge_.fwd.glFlush) {
                bridge_.fwd.glFlush();
            }
        }, std::forward<HeadlessFn>(fallback));
    }
    template <typename LiveFn, typename HeadlessFn>
    void LiveDraw(LiveFn&& live, HeadlessFn&& fallback) noexcept {
        LiveCount(bridge_.live_draws, [&] {
            bridge_.FlushUiFontMipmapsBeforeDraw();
            live();
        }, std::forward<HeadlessFn>(fallback));
    }
    template <typename LiveFn, typename HeadlessFn>
    void LiveBuf(std::int64_t sz, LiveFn&& live, HeadlessFn&& fallback) {
        if (bridge_.IsLiveOnCurrentThreadFast()) {
            bridge_.BumpCounter(bridge_.live_buf_uploads);
            if (sz > 0) {
                bridge_.BumpCounter(bridge_.live_buf_bytes, static_cast<std::uint64_t>(sz));
            }
            live();
        } else {
            fallback();
        }
    }

    void DeleteLiveObjectsFiltered(GlObjectKind k, std::int32_t n, const std::uint32_t* ids) {
        if (n <= 0 || !ids) return;
        const auto ns = ToGlIdNamespace(k);
        std::uint32_t stack_ids[16]{};
        std::vector<std::uint32_t> heap_ids;
        std::int32_t live_n = 0;
        for (std::int32_t i = 0; i < n; ++i) {
            if (!id_pool_->BeginDelete(ns, ids[i])) continue;
            if (live_n < 16 && heap_ids.empty()) stack_ids[live_n++] = ids[i];
            else {
                if (heap_ids.empty()) heap_ids.assign(stack_ids, stack_ids + live_n);
                heap_ids.push_back(ids[i]);
                ++live_n;
            }
        }
        if (live_n == 0) return;
        const std::uint32_t* ptr = heap_ids.empty() ? stack_ids : heap_ids.data();
        headless_->GlDeleteObjects(k, live_n, ptr);
        bridge_.DeleteObjects(k, live_n, ptr);
    }

    std::shared_ptr<GlGuestIdPool> id_pool_;
    std::unique_ptr<IGraphicsBackend> headless_;
    std::string title_;
    Win32SurfaceWindow win_;
    Win32GpuContext gpu_;
    Win32GlesBridge bridge_;
    Win32ShaderPrecompiler shader_precompiler_;
    std::atomic<bool> prewarm_shaders_blocking_{false};
    std::atomic<bool> pending_hud_render_trim_{false};
    Win32FrameCapture frame_capture_;
    FrameIntervalTracker frame_timing_;
};

} // namespace nemc::thunk::graphics::detail

#endif // _WIN32
