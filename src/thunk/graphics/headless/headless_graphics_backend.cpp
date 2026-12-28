// SPDX-License-Identifier: Apache-2.0
// Implements deterministic stateful headless IGraphicsBackend (EGL 1.5 + OpenGL ES 3.0).
#include "nemc/thunk/graphics_backend.hpp"
#include "thunk/graphics/frame_interval_tracker.hpp"
#include "thunk/graphics/headless/headless_egl_state.hpp"
#include "thunk/graphics/headless/headless_gles_state.hpp"

#include <atomic>
#include <cstring>
#include <mutex>

namespace nemc::thunk {

namespace {

class HeadlessGraphicsBackend final : public IGraphicsBackend {
public:
    HeadlessGraphicsBackend(std::uint32_t width, std::uint32_t height, bool track_swap_timing = true,
                            std::shared_ptr<graphics::detail::GlGuestIdPool> shared_id_pool = nullptr)
        : egl_(width, height),
          gles_(egl_.width(), egl_.height(), std::move(shared_id_pool)),
          track_swap_timing_(track_swap_timing) {}

    std::string BackendName() const override { return "HeadlessGLES3"; }
    std::uint32_t WindowWidth() const noexcept override { std::lock_guard lk(mu_); return egl_.width(); }
    std::uint32_t WindowHeight() const noexcept override { std::lock_guard lk(mu_); return egl_.height(); }
    void SetWindowSize(std::uint32_t w, std::uint32_t h) noexcept override {
        std::lock_guard lk(mu_);
        egl_.SetWindowSize(w, h);
        const auto iw = static_cast<std::int32_t>(egl_.width());
        const auto ih = static_cast<std::int32_t>(egl_.height());
        gles_.SetViewport(0, 0, iw, ih);
        gles_.SetScissor(0, 0, iw, ih);
        gles_.InvalidateViewportShadow();
    }
    void BindGlShadowState(GlShadowState* host_ptr) noexcept override { std::lock_guard lk(mu_); gles_.BindShadow(host_ptr); }
    bool IsPrimaryLiveContextOnCurrentThread() const noexcept override { std::lock_guard lk(mu_); return egl_.CurrentContext() != 0ULL; }
    void SetPointerCapture(bool captured) noexcept override { pointer_captured_.store(captured, std::memory_order_release); }
    bool IsPointerCaptured() const noexcept override { return pointer_captured_.load(std::memory_order_acquire); }
    void SetLobbySwapPacing(bool active, int max_fps = 120) noexcept override { frame_timing_.SetLobbyPacing(active, max_fps); }
    std::size_t ReadRecentSwapIntervalsUs(std::vector<std::uint64_t>& out) const override { return frame_timing_.ReadRecentUs(out); }
    GraphicsStats Stats() const noexcept override {
        GraphicsStats s{};
        { std::lock_guard lk(mu_); s = stats_; }
        s.gl_draw_calls += hot_draws_.load(std::memory_order_relaxed);
        s.gl_clear_calls += hot_clears_.load(std::memory_order_relaxed);
        s.gl_use_program_calls += hot_use_programs_.load(std::memory_order_relaxed);
        s.uniform_updates += hot_uniforms_.load(std::memory_order_relaxed);
        s.buffer_uploads += hot_buf_uploads_.load(std::memory_order_relaxed);
        s.buffer_bytes_uploaded += hot_buf_bytes_.load(std::memory_order_relaxed);
        s.texture_uploads += hot_tex_uploads_.load(std::memory_order_relaxed);
        s.redundant_gl_calls_elided += gles_.ShadowElidedCalls();
        frame_timing_.FillStats(s);
        return s;
    }
    void RecordEglProcAddressQuery(bool hit) noexcept override {
        std::lock_guard lk(mu_);
        ++stats_.egl_get_proc_address_calls;
        if (hit) ++stats_.egl_get_proc_address_hits;
    }

    // EGL 1.5 delegation.
    std::uint64_t EglGetDisplay(std::uint64_t d) override { std::lock_guard lk(mu_); return egl_.GetDisplay(d); }
    bool EglInitialize(std::uint64_t d, std::int32_t* maj, std::int32_t* min) override { std::lock_guard lk(mu_); return egl_.Initialize(d, maj, min, stats_); }
    bool EglTerminate(std::uint64_t d) override { std::lock_guard lk(mu_); gles_.ResetShadow(); return egl_.Terminate(d); }
    std::uint32_t EglGetError() noexcept override { std::lock_guard lk(mu_); return egl_.GetError(); }
    const char* EglQueryString(std::uint64_t, std::int32_t n) const noexcept override { return egl_.QueryString(n); }
    bool EglChooseConfig(std::uint64_t d, const std::int32_t*, std::uint64_t* c, std::int32_t s, std::int32_t* n) override {
        std::lock_guard lk(mu_);
        return egl_.GetConfigs(d, c, s, n);
    }
    bool EglGetConfigs(std::uint64_t d, std::uint64_t* c, std::int32_t s, std::int32_t* n) override {
        std::lock_guard lk(mu_);
        return egl_.GetConfigs(d, c, s, n);
    }
    bool EglGetConfigAttrib(std::uint64_t d, std::uint64_t, std::int32_t a, std::int32_t* v) const noexcept override {
        std::lock_guard lk(mu_);
        return egl_.GetConfigAttrib(d, a, v);
    }
    std::uint64_t EglCreateWindowSurface(std::uint64_t d, std::uint64_t, std::uint64_t) override { std::lock_guard lk(mu_); return egl_.CreateWindowSurface(d); }
    std::uint64_t EglCreatePbufferSurface(std::uint64_t d, std::uint64_t, const std::int32_t* a) override { std::lock_guard lk(mu_); return egl_.CreatePbufferSurface(d, a); }
    bool EglDestroySurface(std::uint64_t d, std::uint64_t s) override { std::lock_guard lk(mu_); return egl_.DestroySurface(d, s); }
    bool EglQuerySurface(std::uint64_t d, std::uint64_t s, std::int32_t a, std::int32_t* v) const noexcept override { std::lock_guard lk(mu_); return egl_.QuerySurface(d, s, a, v); }
    std::uint64_t EglCreateContext(std::uint64_t d, std::uint64_t, std::uint64_t, const std::int32_t* a) override { std::lock_guard lk(mu_); return egl_.CreateContext(d, a); }
    bool EglDestroyContext(std::uint64_t d, std::uint64_t c) override { std::lock_guard lk(mu_); return egl_.DestroyContext(d, c); }
    bool EglQueryContext(std::uint64_t d, std::uint64_t c, std::int32_t a, std::int32_t* v) const noexcept override { std::lock_guard lk(mu_); return egl_.QueryContext(d, c, a, v); }
    bool EglMakeCurrent(std::uint64_t d, std::uint64_t ds, std::uint64_t rs, std::uint64_t c) override {
        std::lock_guard lk(mu_);
        if (!egl_.MakeCurrent(d, ds, rs, c)) return false;
        gles_.ResetShadow();
        if (c != 0) gles_.SetActiveTexture(0x84C0U);
        return true;
    }
    bool EglReleaseThread() noexcept override { std::lock_guard lk(mu_); gles_.ResetShadow(); return egl_.ReleaseThread(); }
    std::uint64_t EglGetCurrentDisplay() const noexcept override { std::lock_guard lk(mu_); return egl_.CurrentDisplay(); }
    std::uint64_t EglGetCurrentContext() const noexcept override { std::lock_guard lk(mu_); return egl_.CurrentContext(); }
    std::uint64_t EglGetCurrentSurface(std::int32_t rd) const noexcept override { std::lock_guard lk(mu_); return egl_.CurrentSurface(rd); }
    bool EglSwapBuffers(std::uint64_t d, std::uint64_t s) override {
        bool ok = false;
        { std::lock_guard lk(mu_); ok = egl_.SwapBuffers(d, s, stats_); }
        if (ok && track_swap_timing_) frame_timing_.RecordSwap();
        return ok;
    }
    bool EglSwapInterval(std::uint64_t d, std::int32_t) override { std::lock_guard lk(mu_); return egl_.SwapInterval(d); }

    // GLES 3.0 queries, state, shaders, buffers, textures, FBOs, samplers & draws.
    std::uint32_t GlGetError() noexcept override { return 0; }
    const char* GlGetString(std::uint32_t name) const noexcept override { return gles_.GetString(name); }
    const char* GlGetStringi(std::uint32_t name, std::uint32_t index) const noexcept override { return gles_.GetStringi(name, index); }
    std::size_t GlGetIntegerv(std::uint32_t p, std::int32_t* o, std::size_t c) const noexcept override { std::lock_guard lk(mu_); return gles_.GetIntegerv(p, o, c); }
    std::size_t GlGetFloatv(std::uint32_t p, float* o, std::size_t c) const noexcept override { std::lock_guard lk(mu_); return gles_.GetFloatv(p, o, c); }
    std::size_t GlGetBooleanv(std::uint32_t p, std::uint8_t* o, std::size_t c) const noexcept override { std::lock_guard lk(mu_); return gles_.GetBooleanv(p, o, c); }
    void GlGetShaderPrecisionFormat(std::uint32_t, std::uint32_t pt, std::int32_t* r, std::int32_t* p) const noexcept override { gles_.GetShaderPrecisionFormat(pt, r, p); }
    void GlGetInternalformativ(std::uint32_t, std::uint32_t, std::uint32_t pn, std::int32_t bs, std::int32_t* p) const noexcept override { gles_.GetInternalformativ(pn, bs, p); }
    void GlViewport(std::int32_t x, std::int32_t y, std::int32_t w, std::int32_t h) noexcept override { std::lock_guard lk(mu_); gles_.SetViewport(x, y, w, h); }
    void GlScissor(std::int32_t x, std::int32_t y, std::int32_t w, std::int32_t h) noexcept override { std::lock_guard lk(mu_); gles_.SetScissor(x, y, w, h); }
    void GlClearColor(float r, float g, float b, float a) noexcept override { std::lock_guard lk(mu_); gles_.SetClearColor(r, g, b, a); }
    void GlClearDepthf(float d) noexcept override { std::lock_guard lk(mu_); gles_.SetClearDepth(d); }
    void GlClearStencil(std::int32_t) noexcept override {}
    void GlColorMask(bool r, bool g, bool b, bool a) noexcept override { std::lock_guard lk(mu_); gles_.SetColorMask(r, g, b, a); }
    void GlDepthMask(bool f) noexcept override { std::lock_guard lk(mu_); gles_.SetDepthMask(f); }
    void GlDepthRangef(float n, float f) noexcept override { std::lock_guard lk(mu_); gles_.SetDepthRange(n, f); }
    void GlBlendColor(float, float, float, float) noexcept override {}
    void GlEnable(std::uint32_t cap) noexcept override { std::lock_guard lk(mu_); gles_.Enable(cap); }
    void GlDisable(std::uint32_t cap) noexcept override { std::lock_guard lk(mu_); gles_.Disable(cap); }
    bool GlIsEnabled(std::uint32_t cap) const noexcept override { std::lock_guard lk(mu_); return gles_.IsEnabled(cap); }
    void GlBlendFunc(std::uint32_t s, std::uint32_t d) noexcept override { std::lock_guard lk(mu_); gles_.SetBlendFunc(s, d, s, d); }
    void GlBlendFuncSeparate(std::uint32_t sr, std::uint32_t dr, std::uint32_t sa, std::uint32_t da) noexcept override { std::lock_guard lk(mu_); gles_.SetBlendFunc(sr, dr, sa, da); }
    void GlBlendEquation(std::uint32_t m) noexcept override { std::lock_guard lk(mu_); gles_.SetBlendEquation(m, m); }
    void GlBlendEquationSeparate(std::uint32_t mr, std::uint32_t ma) noexcept override { std::lock_guard lk(mu_); gles_.SetBlendEquation(mr, ma); }
    void GlDepthFunc(std::uint32_t f) noexcept override { std::lock_guard lk(mu_); gles_.SetDepthFunc(f); }
    void GlCullFace(std::uint32_t m) noexcept override { std::lock_guard lk(mu_); gles_.SetCullFace(m); }
    void GlFrontFace(std::uint32_t m) noexcept override { std::lock_guard lk(mu_); gles_.SetFrontFace(m); }
    void GlStencilFunc(std::uint32_t f, std::int32_t r, std::uint32_t m) noexcept override { std::lock_guard lk(mu_); gles_.SetStencilFunc(f, r, m); }
    void GlStencilFuncSeparate(std::uint32_t, std::uint32_t f, std::int32_t r, std::uint32_t m) noexcept override { std::lock_guard lk(mu_); gles_.SetStencilFunc(f, r, m); }
    void GlStencilOp(std::uint32_t, std::uint32_t, std::uint32_t) noexcept override {}
    void GlStencilOpSeparate(std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t) noexcept override {}
    void GlStencilMask(std::uint32_t m) noexcept override { std::lock_guard lk(mu_); gles_.SetStencilMask(m); }
    void GlStencilMaskSeparate(std::uint32_t, std::uint32_t m) noexcept override { std::lock_guard lk(mu_); gles_.SetStencilMask(m); }
    void GlPolygonOffset(float, float) noexcept override {}
    void GlPixelStorei(std::uint32_t pn, std::int32_t v) noexcept override { std::lock_guard lk(mu_); gles_.SetPixelStorei(pn, v); }

    std::uint32_t GlCreateShader(std::uint32_t ty) override { std::lock_guard lk(mu_); return gles_.CreateShader(ty, stats_); }
    void GlDeleteShader(std::uint32_t s) override { std::lock_guard lk(mu_); gles_.DeleteShader(s); }
    bool GlIsShader(std::uint32_t s) const noexcept override { std::lock_guard lk(mu_); return gles_.IsShader(s); }
    void GlShaderSource(std::uint32_t s, std::string_view src) override { std::lock_guard lk(mu_); gles_.ShaderSource(s, src); }
    void GlCompileShader(std::uint32_t s) override { std::lock_guard lk(mu_); gles_.CompileShader(s, stats_); }
    void GlGetShaderiv(std::uint32_t s, std::uint32_t p, std::int32_t* o) const noexcept override { std::lock_guard lk(mu_); gles_.GetShaderiv(s, p, o); }
    void GlGetShaderInfoLog(std::uint32_t, char* out, std::int32_t max_len, std::int32_t* len) const noexcept override {
        if (len) *len = 0;
        if (out && max_len > 0) out[0] = '\0';
    }
    std::uint32_t GlCreateProgram() override { std::lock_guard lk(mu_); return gles_.CreateProgram(stats_); }
    void GlDeleteProgram(std::uint32_t p) override { std::lock_guard lk(mu_); gles_.DeleteProgram(p); }
    bool GlIsProgram(std::uint32_t p) const noexcept override { std::lock_guard lk(mu_); return gles_.IsProgram(p); }
    void GlAttachShader(std::uint32_t p, std::uint32_t s) override { std::lock_guard lk(mu_); gles_.AttachShader(p, s); }
    void GlDetachShader(std::uint32_t p, std::uint32_t s) override { std::lock_guard lk(mu_); gles_.DetachShader(p, s); }
    void GlBindAttribLocation(std::uint32_t p, std::uint32_t i, std::string_view n) override { std::lock_guard lk(mu_); gles_.BindAttribLocation(p, i, n); }
    void GlLinkProgram(std::uint32_t p) override { std::lock_guard lk(mu_); gles_.LinkProgram(p, stats_); }
    void GlUseProgram(std::uint32_t p) override { gles_.UseProgram(p); hot_use_programs_.fetch_add(1, std::memory_order_relaxed); }
    void GlGetProgramiv(std::uint32_t p, std::uint32_t pn, std::int32_t* o) const noexcept override { std::lock_guard lk(mu_); gles_.GetProgramiv(p, pn, o); }
    void GlGetProgramInfoLog(std::uint32_t, char* out, std::int32_t max_len, std::int32_t* len) const noexcept override {
        if (len) *len = 0;
        if (out && max_len > 0) out[0] = '\0';
    }
    void GlGetActiveUniform(std::uint32_t p, std::uint32_t idx, std::int32_t bs, std::int32_t* len, std::int32_t* sz, std::uint32_t* ty, char* nm) const noexcept override {
        std::lock_guard lk(mu_); gles_.GetActiveEntry(p, true, idx, bs, len, sz, ty, nm);
    }
    void GlGetActiveAttrib(std::uint32_t p, std::uint32_t idx, std::int32_t bs, std::int32_t* len, std::int32_t* sz, std::uint32_t* ty, char* nm) const noexcept override {
        std::lock_guard lk(mu_); gles_.GetActiveEntry(p, false, idx, bs, len, sz, ty, nm);
    }
    std::int32_t GlGetUniformLocation(std::uint32_t p, std::string_view n) override { std::lock_guard lk(mu_); return gles_.GetUniformLocation(p, n); }
    std::int32_t GlGetAttribLocation(std::uint32_t p, std::string_view n) override { std::lock_guard lk(mu_); return gles_.GetAttribLocation(p, n); }
    std::uint32_t GlGetUniformBlockIndex(std::uint32_t p, std::string_view n) override { std::lock_guard lk(mu_); return gles_.GetUniformBlockIndex(p, n); }
    void GlUniformBlockBinding(std::uint32_t p, std::uint32_t bi, std::uint32_t b) noexcept override { std::lock_guard lk(mu_); gles_.UniformBlockBinding(p, bi, b); }
    void GlBindBufferBase(std::uint32_t, std::uint32_t, std::uint32_t) noexcept override {}
    void GlBindBufferRange(std::uint32_t, std::uint32_t, std::uint32_t, std::int64_t, std::int64_t) noexcept override {}
    void GlGetActiveUniformBlockiv(std::uint32_t p, std::uint32_t bi, std::uint32_t pn, std::int32_t* o) const noexcept override {
        std::lock_guard lk(mu_); gles_.GetActiveUniformBlockiv(p, bi, pn, o);
    }
    void GlGetActiveUniformBlockName(std::uint32_t p, std::uint32_t bi, std::int32_t bs, std::int32_t* l, char* nm) const noexcept override {
        std::lock_guard lk(mu_); gles_.GetActiveUniformBlockName(p, bi, bs, l, nm);
    }

    void GlUniform1i(std::int32_t, std::int32_t) noexcept override { hot_uniforms_.fetch_add(1, std::memory_order_relaxed); }
    void GlUniform1f(std::int32_t, float) noexcept override { hot_uniforms_.fetch_add(1, std::memory_order_relaxed); }
    void GlUniform2f(std::int32_t, float, float) noexcept override { hot_uniforms_.fetch_add(1, std::memory_order_relaxed); }
    void GlUniform3f(std::int32_t, float, float, float) noexcept override { hot_uniforms_.fetch_add(1, std::memory_order_relaxed); }
    void GlUniform4f(std::int32_t, float, float, float, float) noexcept override { hot_uniforms_.fetch_add(1, std::memory_order_relaxed); }
    void GlUniformIv(std::int32_t, std::int32_t, std::int32_t, const std::int32_t*) noexcept override { hot_uniforms_.fetch_add(1, std::memory_order_relaxed); }
    void GlUniformUiv(std::int32_t, std::int32_t, std::int32_t, const std::uint32_t*) noexcept override { hot_uniforms_.fetch_add(1, std::memory_order_relaxed); }
    void GlUniformFv(std::int32_t, std::int32_t, std::int32_t, const float*) noexcept override { hot_uniforms_.fetch_add(1, std::memory_order_relaxed); }
    void GlUniformMatrixFv(std::int32_t, std::int32_t, std::int32_t, bool, const float*) noexcept override { hot_uniforms_.fetch_add(1, std::memory_order_relaxed); }

    void GlGenObjects(GlObjectKind k, std::int32_t n, std::uint32_t* ids) override { std::lock_guard lk(mu_); gles_.GenObjects(k, n, ids, stats_); }
    void GlDeleteObjects(GlObjectKind k, std::int32_t n, const std::uint32_t* ids) override { std::lock_guard lk(mu_); gles_.DeleteObjects(k, n, ids); }
    bool GlIsObject(GlObjectKind k, std::uint32_t id) const noexcept override { std::lock_guard lk(mu_); return gles_.IsObject(k, id); }
    void GlBindObject(GlObjectKind k, std::uint32_t t, std::uint32_t id) override { gles_.BindObject(k, t, id); }
    void GlBufferData(std::uint32_t, std::int64_t size, const void*, std::uint32_t) override {
        hot_buf_uploads_.fetch_add(1, std::memory_order_relaxed);
        if (size > 0) hot_buf_bytes_.fetch_add(static_cast<std::uint64_t>(size), std::memory_order_relaxed);
    }
    void GlBufferSubData(std::uint32_t, std::int64_t, std::int64_t size, const void*) override {
        hot_buf_uploads_.fetch_add(1, std::memory_order_relaxed);
        if (size > 0) hot_buf_bytes_.fetch_add(static_cast<std::uint64_t>(size), std::memory_order_relaxed);
    }
    void GlActiveTexture(std::uint32_t tex) noexcept override { gles_.SetActiveTexture(tex); }
    void GlTexImage2D(std::uint32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t,
                      std::uint32_t, std::uint32_t, const void*) override { hot_tex_uploads_.fetch_add(1, std::memory_order_relaxed); }
    void GlTexSubImage2D(std::uint32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t,
                         std::uint32_t, std::uint32_t, const void*) override { hot_tex_uploads_.fetch_add(1, std::memory_order_relaxed); }
    void GlCompressedTexImage2D(std::uint32_t, std::int32_t, std::uint32_t, std::int32_t, std::int32_t, std::int32_t,
                                std::int32_t, const void*) override { hot_tex_uploads_.fetch_add(1, std::memory_order_relaxed); }
    void GlCompressedTexSubImage2D(std::uint32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t,
                                   std::uint32_t, std::int32_t, const void*) override { hot_tex_uploads_.fetch_add(1, std::memory_order_relaxed); }
    void GlTexStorage2D(std::uint32_t, std::int32_t, std::uint32_t, std::int32_t, std::int32_t) override { hot_tex_uploads_.fetch_add(1, std::memory_order_relaxed); }
    void GlTexImage3D(std::uint32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::uint32_t, std::uint32_t, const void*) override { hot_tex_uploads_.fetch_add(1, std::memory_order_relaxed); }
    void GlTexSubImage3D(std::uint32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::uint32_t, std::uint32_t, const void*) override { hot_tex_uploads_.fetch_add(1, std::memory_order_relaxed); }
    void GlTexStorage3D(std::uint32_t, std::int32_t, std::uint32_t, std::int32_t, std::int32_t, std::int32_t) override { hot_tex_uploads_.fetch_add(1, std::memory_order_relaxed); }
    void GlCompressedTexImage3D(std::uint32_t, std::int32_t, std::uint32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, const void*) override { hot_tex_uploads_.fetch_add(1, std::memory_order_relaxed); }
    void GlCompressedTexSubImage3D(std::uint32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::uint32_t, std::int32_t, const void*) override { hot_tex_uploads_.fetch_add(1, std::memory_order_relaxed); }
    bool GlHasUnpackBufferBound() const noexcept override { return gles_.HasUnpackBufferBound(); }
    void GlTexParameteri(std::uint32_t, std::uint32_t, std::int32_t) noexcept override {}
    void GlTexParameterf(std::uint32_t, std::uint32_t, float) noexcept override {}
    void GlGenerateMipmap(std::uint32_t) noexcept override {}
    void GlBindSampler(std::uint32_t u, std::uint32_t s) noexcept override { gles_.BindSampler(u, s); }
    void GlSamplerParameteri(std::uint32_t, std::uint32_t, std::int32_t) noexcept override {}
    void GlSamplerParameterf(std::uint32_t, std::uint32_t, float) noexcept override {}
    void GlFramebufferTexture2D(std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t, std::int32_t) noexcept override {}
    void GlFramebufferRenderbuffer(std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t) noexcept override {}
    void GlRenderbufferStorage(std::uint32_t, std::uint32_t, std::int32_t, std::int32_t) noexcept override {}
    void GlRenderbufferStorageMultisample(std::uint32_t, std::int32_t, std::uint32_t, std::int32_t, std::int32_t) noexcept override {}
    std::uint32_t GlCheckFramebufferStatus(std::uint32_t) const noexcept override { return 0x8CD5U; }
    void GlDrawBuffers(std::int32_t, const std::uint32_t*) noexcept override {}
    void GlReadBuffer(std::uint32_t) noexcept override {}
    void GlBlitFramebuffer(std::int32_t, std::int32_t, std::int32_t, std::int32_t,
                           std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::uint32_t, std::uint32_t) noexcept override {}
    void GlReadPixels(std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::uint32_t, std::uint32_t,
                      void* pixels, std::size_t buf_bytes) noexcept override {
        if (pixels && buf_bytes > 0) std::memset(pixels, 0, buf_bytes);
    }

    void GlVertexAttribPointer(std::uint32_t i, std::int32_t sz, std::uint32_t ty, bool n, std::int32_t s, std::uintptr_t p) noexcept override { gles_.SetAttribPointer(i, sz, ty, n ? 1U : 0U, s, p); }
    void GlVertexAttribIPointer(std::uint32_t i, std::int32_t sz, std::uint32_t ty, std::int32_t s, std::uintptr_t p) noexcept override { gles_.SetAttribPointer(i, sz, ty, 2U, s, p); }
    void GlEnableVertexAttribArray(std::uint32_t i) noexcept override { gles_.SetAttribEnabled(i, true); }
    void GlDisableVertexAttribArray(std::uint32_t i) noexcept override { gles_.SetAttribEnabled(i, false); }
    void GlVertexAttribDivisor(std::uint32_t i, std::uint32_t d) noexcept override { gles_.SetAttribDivisor(i, d); }
    void GlClear(std::uint32_t) noexcept override { hot_clears_.fetch_add(1, std::memory_order_relaxed); }
    void GlClearBuffer(std::uint32_t, std::int32_t, std::uint8_t, const void*, float, std::int32_t) noexcept override { hot_clears_.fetch_add(1, std::memory_order_relaxed); }
    void GlDrawArrays(std::uint32_t, std::int32_t, std::int32_t) noexcept override { hot_draws_.fetch_add(1, std::memory_order_relaxed); }
    void GlDrawElements(std::uint32_t, std::int32_t, std::uint32_t, std::uintptr_t) noexcept override { hot_draws_.fetch_add(1, std::memory_order_relaxed); }
    void GlDrawRangeElements(std::uint32_t, std::uint32_t, std::uint32_t, std::int32_t, std::uint32_t, std::uintptr_t) noexcept override { hot_draws_.fetch_add(1, std::memory_order_relaxed); }
    void GlDrawArraysInstanced(std::uint32_t, std::int32_t, std::int32_t, std::int32_t) noexcept override { hot_draws_.fetch_add(1, std::memory_order_relaxed); }
    void GlDrawElementsInstanced(std::uint32_t, std::int32_t, std::uint32_t, std::uintptr_t, std::int32_t) noexcept override { hot_draws_.fetch_add(1, std::memory_order_relaxed); }
    std::uint64_t GlFenceSync(std::uint32_t, std::uint32_t) override { std::lock_guard lk(mu_); return gles_.FenceSync(); }
    void GlDeleteSync(std::uint64_t s) override { std::lock_guard lk(mu_); gles_.DeleteSync(s); }
    std::uint32_t GlClientWaitSync(std::uint64_t, std::uint32_t, std::uint64_t) noexcept override { return 0x911AU; }
    void GlWaitSync(std::uint64_t, std::uint32_t, std::uint64_t) noexcept override {}
    bool GlIsSync(std::uint64_t s) const noexcept override { std::lock_guard lk(mu_); return gles_.IsSync(s); }
    void GlGetSynciv(std::uint64_t s, std::uint32_t pn, std::int32_t bs, std::int32_t* l, std::int32_t* v) const noexcept override {
        std::lock_guard lk(mu_); gles_.GetSynciv(s, pn, bs, l, v);
    }
    void GlFlush() noexcept override {}
    void GlFinish() noexcept override {}

private:
    mutable std::mutex mu_;
    graphics::detail::HeadlessEglState egl_;
    graphics::detail::HeadlessGlesState gles_;
    graphics::detail::FrameIntervalTracker frame_timing_;
    GraphicsStats stats_{};
    std::atomic<std::uint64_t> hot_draws_{0};
    std::atomic<std::uint64_t> hot_clears_{0};
    std::atomic<std::uint64_t> hot_use_programs_{0};
    std::atomic<std::uint64_t> hot_uniforms_{0};
    std::atomic<std::uint64_t> hot_buf_uploads_{0};
    std::atomic<std::uint64_t> hot_buf_bytes_{0};
    std::atomic<std::uint64_t> hot_tex_uploads_{0};
    std::atomic<bool> pointer_captured_{false};
    bool track_swap_timing_ = true;
};

} // namespace

namespace graphics::detail {

std::unique_ptr<IGraphicsBackend> CreateHeadlessGraphicsBackendInternal(
    std::uint32_t width, std::uint32_t height, bool track_swap_timing,
    std::shared_ptr<GlGuestIdPool> shared_id_pool) {
    return std::make_unique<HeadlessGraphicsBackend>(width, height, track_swap_timing, std::move(shared_id_pool));
}

} // namespace graphics::detail

std::unique_ptr<IGraphicsBackend> CreateHeadlessGraphicsBackend(std::uint32_t width, std::uint32_t height) {
    return std::make_unique<HeadlessGraphicsBackend>(width, height, true);
}

} // namespace nemc::thunk
