// SPDX-License-Identifier: Apache-2.0
// Implements Win32 desktop IGraphicsBackend lifecycle, EGL 1.5 forwarding & GLES3 pipeline state.
// nemc-size-exempt: Win32 IGraphicsBackend lifecycle, EGL 1.5 forwarding, GLES3 state & post-HUD trim.
#include "nemc/thunk/graphics_backend.hpp"
#include "nemc/common/log.hpp"
#include "thunk/graphics/astc/astc_cache.hpp"
#include "thunk/graphics/win32/dispatch/desktop_backend_impl.hpp"
#include "thunk/graphics/win32/gl/win32_gles_bridge_ext.hpp"
#include "thunk/graphics/win32/gl/win32_tex_compat.hpp"
#include "thunk/graphics/win32/win32_gpu_init.hpp"

#include <mutex>

namespace nemc::thunk {

#ifdef _WIN32

namespace graphics::detail {

Win32DesktopGraphicsBackend::Win32DesktopGraphicsBackend(std::uint32_t width,
                                                         std::uint32_t height,
                                                         std::string_view title)
    : id_pool_(std::make_shared<GlGuestIdPool>()),
      headless_(CreateHeadlessGraphicsBackendInternal(width, height, /*track_swap_timing=*/false, id_pool_)),
      title_(title) {
    bridge_.SetGuestIdPool(id_pool_.get());
    InitWin32DesktopSurfaceAndGpu(win_, gpu_, bridge_, width, height, title_);
}

Win32DesktopGraphicsBackend::~Win32DesktopGraphicsBackend() {
    win_.SetPointerCapture(false);
    shader_precompiler_.StopAndJoin();
    {
        std::lock_guard lk(bridge_.mu);
        bridge_.ShutdownResourcesLocked();
        SecondaryWglRegistry::Instance().ShutdownAllLocked(gpu_);
    }
    headless_->BindGlShadowState(nullptr);
    graphics::astc::ShutdownAstcDecodeRuntime();
    gpu_.Shutdown();
    win_.Destroy();
}

std::string Win32DesktopGraphicsBackend::BackendName() const {
    if (gpu_.using_angle) return "Win32Desktop(ANGLE-GLES3)";
    if (gpu_.using_wgl) return gpu_.wgl_gl33_plus ? "Win32Desktop(WGL-GL33)" : "Win32Desktop(WGL)";
    if (win_.open.load(std::memory_order_acquire)) return "Win32Desktop(SoftwareFallback)";
    return "HeadlessGLES3(Fallback)";
}

std::uint32_t Win32DesktopGraphicsBackend::WindowWidth() const noexcept {
    return win_.open.load(std::memory_order_acquire)
        ? win_.width.load(std::memory_order_relaxed) : headless_->WindowWidth();
}

std::uint32_t Win32DesktopGraphicsBackend::WindowHeight() const noexcept {
    return win_.open.load(std::memory_order_acquire)
        ? win_.height.load(std::memory_order_relaxed) : headless_->WindowHeight();
}

void Win32DesktopGraphicsBackend::SetWindowSize(std::uint32_t w, std::uint32_t h) noexcept {
    headless_->SetWindowSize(w, h);
    win_.SetLogicalSize(w, h);
    bridge_.MarkViewportDirty();
}

void Win32DesktopGraphicsBackend::SetWindowTitle(std::string_view title) { win_.SetTitle(title); }
void Win32DesktopGraphicsBackend::SetCaptureEnabled(bool enabled) noexcept { frame_capture_.SetEnabled(enabled); }
bool Win32DesktopGraphicsBackend::IsCaptureEnabled() const noexcept { return frame_capture_.IsEnabled(); }
void Win32DesktopGraphicsBackend::RequestSingleFrameCapture() noexcept { frame_capture_.RequestSingleShot(); }

void Win32DesktopGraphicsBackend::SetShaderCacheDir(const std::filesystem::path& dir) {
    shader_precompiler_.StopAndJoin();
    std::lock_guard lk(bridge_.mu);
    bridge_.shader_cache.SetCacheDir(dir);
}
void Win32DesktopGraphicsBackend::SetPrewarmShadersBlocking(bool blocking) noexcept {
    prewarm_shaders_blocking_.store(blocking, std::memory_order_release);
}
void Win32DesktopGraphicsBackend::TriggerBackgroundShaderPrewarm() {
    std::lock_guard lk(bridge_.mu);
    BridgeTriggerShaderPrewarmLocked(bridge_, gpu_, win_.hdc, shader_precompiler_,
                                     prewarm_shaders_blocking_.load(std::memory_order_acquire));
}

void Win32DesktopGraphicsBackend::SetPointerCapture(bool captured) noexcept { win_.SetPointerCapture(captured); }
bool Win32DesktopGraphicsBackend::IsPointerCaptured() const noexcept { return win_.IsPointerCaptured(); }
void Win32DesktopGraphicsBackend::SetTextInputActive(bool active) noexcept { win_.SetTextInputActive(active); }
bool Win32DesktopGraphicsBackend::IsTextInputActive() const noexcept { return win_.IsTextInputActive(); }
void Win32DesktopGraphicsBackend::SetLoadingSwapPacing(bool enabled) noexcept { frame_timing_.SetLoadingPacing(enabled); }
void Win32DesktopGraphicsBackend::SetLobbySwapPacing(bool active, int max_fps) noexcept {
    frame_timing_.SetLobbyPacing(active, max_fps);
}
void Win32DesktopGraphicsBackend::NotifyHudScreenReached() noexcept {
    frame_timing_.NotifyHudReached();
    pending_hud_render_trim_.store(true, std::memory_order_release);
    RequestAllThreadsTexScratchTrim();
    graphics::astc::TrimAstcLruCacheAfterHud();
    std::filesystem::path recipes_path;
    try {
        std::lock_guard lk(bridge_.mu);
        recipes_path = bridge_.shader_cache.RecipesPath();
    } catch (...) {}
    bridge_.shader_cache.TrimAfterHud(recipes_path);
}
void Win32DesktopGraphicsBackend::SetUiFontMipmapsEnabled(bool enabled) noexcept { bridge_.ui_font_mip.SetEnabled(enabled); }

void Win32DesktopGraphicsBackend::BindGlShadowState(GlShadowState* s) noexcept {
    std::lock_guard lk(bridge_.mu);
    if (gpu_.using_angle || gpu_.using_wgl) {
        bridge_.BindGlShadowStateLocked(s);
        headless_->BindGlShadowState(nullptr);
    } else {
        bridge_.BindGlShadowStateLocked(nullptr);
        headless_->BindGlShadowState(s);
    }
}

bool Win32DesktopGraphicsBackend::IsPrimaryLiveContextOnCurrentThread() const noexcept {
    if (gpu_.using_angle || gpu_.using_wgl) return bridge_.IsPrimaryLiveOnCurrentThreadFast();
    return headless_->IsPrimaryLiveContextOnCurrentThread();
}

std::size_t Win32DesktopGraphicsBackend::ReadRecentSwapIntervalsUs(std::vector<std::uint64_t>& out) const {
    return frame_timing_.ReadRecentUs(out);
}
bool Win32DesktopGraphicsBackend::PollEvents() noexcept { return win_.hwnd ? win_.PumpMessages() : true; }
bool Win32DesktopGraphicsBackend::IsWindowOpen() const noexcept { return win_.open.load(std::memory_order_acquire); }
std::size_t Win32DesktopGraphicsBackend::DrainInputEvents(std::vector<DesktopInputEvent>& out) noexcept {
    return win_.input_queue.Drain(out);
}
bool Win32DesktopGraphicsBackend::ReadFramebufferRgba(std::uint32_t& ow, std::uint32_t& oh,
                                                      std::vector<std::uint8_t>& rgba) const {
    return frame_capture_.ReadRgba(ow, oh, rgba);
}
void Win32DesktopGraphicsBackend::RecordEglProcAddressQuery(bool hit) noexcept { headless_->RecordEglProcAddressQuery(hit); }

GraphicsStats Win32DesktopGraphicsBackend::Stats() const noexcept {
    GraphicsStats s = headless_->Stats();
    BridgeFillStats(bridge_, s);
    s.input_events_captured = win_.input_queue.CapturedCount();
    s.frames_captured = frame_capture_.CapturedCount();
    frame_timing_.FillStats(s);
    return s;
}

// Cross-thread safe EGL forwarding.
std::uint64_t Win32DesktopGraphicsBackend::EglGetDisplay(std::uint64_t d) { return headless_->EglGetDisplay(d); }
bool Win32DesktopGraphicsBackend::EglInitialize(std::uint64_t d, std::int32_t* maj, std::int32_t* min) {
    return headless_->EglInitialize(d, maj, min);
}
bool Win32DesktopGraphicsBackend::EglTerminate(std::uint64_t d) {
    {
        std::lock_guard lk(bridge_.mu);
        BridgeReleaseLiveOnCurrentThreadLocked(bridge_, gpu_);
    }
    return headless_->EglTerminate(d);
}
std::uint32_t Win32DesktopGraphicsBackend::EglGetError() noexcept { return headless_->EglGetError(); }
const char* Win32DesktopGraphicsBackend::EglQueryString(std::uint64_t d, std::int32_t n) const noexcept {
    if (gpu_.using_angle && gpu_.angle.eglQueryString) {
        if (const char* s = gpu_.angle.eglQueryString(gpu_.angle_display, n)) return s;
    }
    return headless_->EglQueryString(d, n);
}
bool Win32DesktopGraphicsBackend::EglChooseConfig(std::uint64_t d, const std::int32_t* a, std::uint64_t* c,
                                                  std::int32_t s, std::int32_t* n) {
    return headless_->EglChooseConfig(d, a, c, s, n);
}
bool Win32DesktopGraphicsBackend::EglGetConfigs(std::uint64_t d, std::uint64_t* c, std::int32_t s, std::int32_t* n) {
    return headless_->EglGetConfigs(d, c, s, n);
}
bool Win32DesktopGraphicsBackend::EglGetConfigAttrib(std::uint64_t d, std::uint64_t c,
                                                     std::int32_t a, std::int32_t* v) const noexcept {
    return headless_->EglGetConfigAttrib(d, c, a, v);
}
std::uint64_t Win32DesktopGraphicsBackend::EglCreateWindowSurface(std::uint64_t d, std::uint64_t c, std::uint64_t w) {
    return headless_->EglCreateWindowSurface(d, c, w);
}
std::uint64_t Win32DesktopGraphicsBackend::EglCreatePbufferSurface(std::uint64_t d, std::uint64_t c, const std::int32_t* a) {
    return headless_->EglCreatePbufferSurface(d, c, a);
}
bool Win32DesktopGraphicsBackend::EglDestroySurface(std::uint64_t d, std::uint64_t s) {
    return headless_->EglDestroySurface(d, s);
}
bool Win32DesktopGraphicsBackend::EglQuerySurface(std::uint64_t d, std::uint64_t s,
                                                  std::int32_t a, std::int32_t* v) const noexcept {
    if (v && win_.open.load(std::memory_order_acquire)) {
        if (a == 0x3057) {
            *v = static_cast<std::int32_t>(win_.width.load(std::memory_order_relaxed));
            return true;
        }
        if (a == 0x3056) {
            *v = static_cast<std::int32_t>(win_.height.load(std::memory_order_relaxed));
            return true;
        }
    }
    return headless_->EglQuerySurface(d, s, a, v);
}
std::uint64_t Win32DesktopGraphicsBackend::EglCreateContext(std::uint64_t d, std::uint64_t c,
                                                            std::uint64_t sh, const std::int32_t* a) {
    return headless_->EglCreateContext(d, c, sh, a);
}
bool Win32DesktopGraphicsBackend::EglDestroyContext(std::uint64_t d, std::uint64_t c) {
    {
        std::lock_guard lk(bridge_.mu);
        if (bridge_.active_guest_ctx == c) BridgeReleaseLiveOnCurrentThreadLocked(bridge_, gpu_);
    }
    return headless_->EglDestroyContext(d, c);
}
bool Win32DesktopGraphicsBackend::EglQueryContext(std::uint64_t d, std::uint64_t c,
                                                  std::int32_t a, std::int32_t* v) const noexcept {
    return headless_->EglQueryContext(d, c, a, v);
}
bool Win32DesktopGraphicsBackend::EglMakeCurrent(std::uint64_t d, std::uint64_t ds, std::uint64_t rs, std::uint64_t c) {
    if (!headless_->EglMakeCurrent(d, ds, rs, c)) return false;
    std::lock_guard lk(bridge_.mu);
    BridgeBindLiveOnCurrentThreadLocked(bridge_, gpu_, win_.hdc, c);
    if (c != 0 && bridge_.active && !shader_precompiler_.HasStarted()) {
        BridgeTriggerShaderPrewarmLocked(bridge_, gpu_, win_.hdc, shader_precompiler_, false);
    }
    return true;
}
bool Win32DesktopGraphicsBackend::EglReleaseThread() noexcept {
    if (bridge_.IsLiveOnCurrentThreadFast()) {
        std::lock_guard lk(bridge_.mu);
        BridgeReleaseLiveOnCurrentThreadLocked(bridge_, gpu_);
    }
    return headless_->EglReleaseThread();
}
std::uint64_t Win32DesktopGraphicsBackend::EglGetCurrentDisplay() const noexcept { return headless_->EglGetCurrentDisplay(); }
std::uint64_t Win32DesktopGraphicsBackend::EglGetCurrentContext() const noexcept { return headless_->EglGetCurrentContext(); }
std::uint64_t Win32DesktopGraphicsBackend::EglGetCurrentSurface(std::int32_t rd) const noexcept {
    return headless_->EglGetCurrentSurface(rd);
}
bool Win32DesktopGraphicsBackend::EglSwapBuffers(std::uint64_t d, std::uint64_t s) {
    if (!headless_->EglSwapBuffers(d, s)) return false;
    if (bridge_.IsPrimaryLiveOnCurrentThreadFast() && win_.open.load(std::memory_order_acquire)) {
        if (pending_hud_render_trim_.load(std::memory_order_relaxed) &&
            pending_hud_render_trim_.exchange(false, std::memory_order_acq_rel)) {
            ShrinkThreadLocalTexScratchBuffers();
        }
        MaybeTrimThreadLocalTexScratch();
        bridge_.OnSwapBuffersLive();
        frame_capture_.CaptureFromActiveGlContext(
            win_.width.load(std::memory_order_relaxed),
            win_.height.load(std::memory_order_relaxed),
            bridge_.fwd);
        if (gpu_.using_angle) {
            (void)gpu_.angle.eglSwapBuffers(gpu_.angle_display, gpu_.angle_surface);
            bridge_.BumpForwarded();
        } else if (gpu_.using_wgl && win_.hdc) {
            (void)::SwapBuffers(win_.hdc);
            bridge_.BumpForwarded();
        }
    }
    frame_timing_.RecordSwap();
    if (win_.IsUiThread()) (void)win_.PumpMessages();
    return true;
}
bool Win32DesktopGraphicsBackend::EglSwapInterval(std::uint64_t d, std::int32_t interval) {
    if (bridge_.IsPrimaryLiveOnCurrentThreadFast()) {
        if (gpu_.using_angle && gpu_.angle.eglSwapInterval) {
            (void)gpu_.angle.eglSwapInterval(gpu_.angle_display, 0);
        } else if (gpu_.using_wgl && gpu_.wgl.wglSwapIntervalEXT) {
            (void)gpu_.wgl.wglSwapIntervalEXT(0);
        }
    }
    return headless_->EglSwapInterval(d, interval);
}

// GLES3 queries & pipeline state setters.
std::uint32_t Win32DesktopGraphicsBackend::GlGetError() noexcept {
    if (!bridge_.IsLiveOnCurrentThreadFast()) return headless_->GlGetError();
    return (log::GetLevel() == log::Level::Debug && bridge_.fwd.glGetError) ? bridge_.fwd.glGetError() : 0U;
}
const char* Win32DesktopGraphicsBackend::GlGetString(std::uint32_t n) const noexcept {
    if ((gpu_.using_angle || n == 0x1F00U || n == 0x1F01U) &&
        bridge_.IsLiveOnCurrentThreadFast() && bridge_.fwd.glGetString) {
        if (const auto* s = bridge_.fwd.glGetString(n)) return reinterpret_cast<const char*>(s);
    }
    return headless_->GlGetString(n);
}
const char* Win32DesktopGraphicsBackend::GlGetStringi(std::uint32_t n, std::uint32_t i) const noexcept {
    if (gpu_.using_angle && bridge_.IsLiveOnCurrentThreadFast() && bridge_.fwd.glGetStringi) {
        if (const auto* s = bridge_.fwd.glGetStringi(n, i)) return reinterpret_cast<const char*>(s);
    }
    return headless_->GlGetStringi(n, i);
}
std::size_t Win32DesktopGraphicsBackend::GlGetIntegerv(std::uint32_t p, std::int32_t* o, std::size_t c) const noexcept {
    std::size_t w = 0;
    const bool vp_stale = (p == 0x0BA2U || p == 0x0C10U) && bridge_.IsPrimaryLiveOnCurrentThreadFast() &&
                          bridge_.viewport_dirty.load(std::memory_order_acquire);
    if (!vp_stale && bridge_.IsLiveOnCurrentThreadFast() && bridge_.CurrentStateCache().TryGetIntegerv(p, o, c, w)) return w;
    return headless_->GlGetIntegerv(p, o, c);
}
std::size_t Win32DesktopGraphicsBackend::GlGetFloatv(std::uint32_t p, float* o, std::size_t c) const noexcept {
    return headless_->GlGetFloatv(p, o, c);
}
std::size_t Win32DesktopGraphicsBackend::GlGetBooleanv(std::uint32_t p, std::uint8_t* o, std::size_t c) const noexcept {
    std::size_t w = 0;
    if (bridge_.IsLiveOnCurrentThreadFast() && bridge_.CurrentStateCache().TryGetBooleanv(p, o, c, w)) return w;
    return headless_->GlGetBooleanv(p, o, c);
}
void Win32DesktopGraphicsBackend::GlGetShaderPrecisionFormat(std::uint32_t st, std::uint32_t pt,
                                                             std::int32_t* r, std::int32_t* p) const noexcept {
    if (gpu_.using_angle && bridge_.IsLiveOnCurrentThreadFast() && bridge_.fwd.ext.glGetShaderPrecisionFormat) {
        bridge_.fwd.ext.glGetShaderPrecisionFormat(st, pt, r, p);
        return;
    }
    headless_->GlGetShaderPrecisionFormat(st, pt, r, p);
}
void Win32DesktopGraphicsBackend::GlGetInternalformativ(std::uint32_t t, std::uint32_t ifmt, std::uint32_t pn,
                                                        std::int32_t bs, std::int32_t* p) const noexcept {
    if (gpu_.using_angle && bridge_.IsLiveOnCurrentThreadFast() && bridge_.fwd.ext.glGetInternalformativ) {
        bridge_.fwd.ext.glGetInternalformativ(t, ifmt, pn, bs, p);
        return;
    }
    headless_->GlGetInternalformativ(t, ifmt, pn, bs, p);
}

void Win32DesktopGraphicsBackend::GlViewport(std::int32_t x, std::int32_t y, std::int32_t w, std::int32_t h) noexcept {
    LiveOr([&] {
        if (bridge_.IsPrimaryLiveOnCurrentThreadFast()) bridge_.SyncViewportDirty();
        if (bridge_.CurrentStateCache().ShouldSetViewport(x, y, w, h)) bridge_.FwdLiveUnchecked(bridge_.fwd.glViewport, x, y, w, h);
    }, [&] { headless_->GlViewport(x, y, w, h); });
}
void Win32DesktopGraphicsBackend::GlScissor(std::int32_t x, std::int32_t y, std::int32_t w, std::int32_t h) noexcept {
    LiveOr([&] {
        if (bridge_.IsPrimaryLiveOnCurrentThreadFast()) bridge_.SyncViewportDirty();
        if (bridge_.CurrentStateCache().ShouldSetScissor(x, y, w, h)) bridge_.FwdLiveUnchecked(bridge_.fwd.glScissor, x, y, w, h);
    }, [&] { headless_->GlScissor(x, y, w, h); });
}
void Win32DesktopGraphicsBackend::GlClearColor(float r, float g, float b, float a) noexcept {
    LiveCached([&] { return bridge_.CurrentStateCache().ext.ShouldSetClearColor(r, g, b, a); }, bridge_.fwd.glClearColor,
               [&] { headless_->GlClearColor(r, g, b, a); }, r, g, b, a);
}
void Win32DesktopGraphicsBackend::GlClearDepthf(float d) noexcept {
    LiveOr([&] { if (bridge_.CurrentStateCache().ext.ShouldSetClearDepthf(d)) BridgeClearDepthf(bridge_, d); },
           [&] { headless_->GlClearDepthf(d); });
}
void Win32DesktopGraphicsBackend::GlClearStencil(std::int32_t s) noexcept {
    LiveCached([&] { return bridge_.CurrentStateCache().ext.ShouldSetClearStencil(s); }, bridge_.fwd.glClearStencil,
               [&] { headless_->GlClearStencil(s); }, s);
}
void Win32DesktopGraphicsBackend::GlColorMask(bool r, bool g, bool b, bool a) noexcept {
    LiveCached([&] { return bridge_.CurrentStateCache().ShouldSetColorMask(r, g, b, a); }, bridge_.fwd.glColorMask,
               [&] { headless_->GlColorMask(r, g, b, a); },
               static_cast<std::uint8_t>(r), static_cast<std::uint8_t>(g),
               static_cast<std::uint8_t>(b), static_cast<std::uint8_t>(a));
}
void Win32DesktopGraphicsBackend::GlDepthMask(bool f) noexcept {
    LiveCached([&] { return bridge_.CurrentStateCache().ShouldSetDepthMask(f); }, bridge_.fwd.glDepthMask,
               [&] { headless_->GlDepthMask(f); }, static_cast<std::uint8_t>(f));
}
void Win32DesktopGraphicsBackend::GlDepthRangef(float n, float f) noexcept {
    LiveCached([&] { return bridge_.CurrentStateCache().ext.ShouldSetDepthRangef(n, f); }, bridge_.fwd.ext.glDepthRangef,
               [&] { headless_->GlDepthRangef(n, f); }, n, f);
}
void Win32DesktopGraphicsBackend::GlBlendColor(float r, float g, float b, float a) noexcept {
    LiveCached([&] { return bridge_.CurrentStateCache().ext.ShouldSetBlendColor(r, g, b, a); }, bridge_.fwd.ext.glBlendColor,
               [&] { headless_->GlBlendColor(r, g, b, a); }, r, g, b, a);
}
void Win32DesktopGraphicsBackend::GlEnable(std::uint32_t c) noexcept {
    LiveCached([&] { return bridge_.CurrentStateCache().ShouldSetCap(c, true); }, bridge_.fwd.glEnable,
               [&] { headless_->GlEnable(c); }, c);
}
void Win32DesktopGraphicsBackend::GlDisable(std::uint32_t c) noexcept {
    LiveCached([&] { return bridge_.CurrentStateCache().ShouldSetCap(c, false); }, bridge_.fwd.glDisable,
               [&] { headless_->GlDisable(c); }, c);
}
bool Win32DesktopGraphicsBackend::GlIsEnabled(std::uint32_t c) const noexcept {
    if (bridge_.IsLiveOnCurrentThreadFast()) {
        bool en = false;
        if (bridge_.CurrentStateCache().TryIsEnabled(c, en)) return en;
        if (bridge_.fwd.glIsEnabled) return bridge_.fwd.glIsEnabled(c) != 0;
    }
    return headless_->GlIsEnabled(c);
}
void Win32DesktopGraphicsBackend::GlBlendFunc(std::uint32_t s, std::uint32_t d) noexcept {
    LiveCached([&] { return bridge_.CurrentStateCache().ShouldSetBlendFunc(s, d, s, d); }, bridge_.fwd.glBlendFunc,
               [&] { headless_->GlBlendFunc(s, d); }, s, d);
}
void Win32DesktopGraphicsBackend::GlBlendFuncSeparate(std::uint32_t sr, std::uint32_t dr,
                                                      std::uint32_t sa, std::uint32_t da) noexcept {
    LiveCached([&] { return bridge_.CurrentStateCache().ShouldSetBlendFunc(sr, dr, sa, da); }, bridge_.fwd.glBlendFuncSeparate,
               [&] { headless_->GlBlendFuncSeparate(sr, dr, sa, da); }, sr, dr, sa, da);
}
void Win32DesktopGraphicsBackend::GlBlendEquation(std::uint32_t m) noexcept {
    LiveCached([&] { return bridge_.CurrentStateCache().ShouldSetBlendEquation(m, m); }, bridge_.fwd.glBlendEquation,
               [&] { headless_->GlBlendEquation(m); }, m);
}
void Win32DesktopGraphicsBackend::GlBlendEquationSeparate(std::uint32_t mr, std::uint32_t ma) noexcept {
    LiveCached([&] { return bridge_.CurrentStateCache().ShouldSetBlendEquation(mr, ma); }, bridge_.fwd.glBlendEquationSeparate,
               [&] { headless_->GlBlendEquationSeparate(mr, ma); }, mr, ma);
}
void Win32DesktopGraphicsBackend::GlDepthFunc(std::uint32_t f) noexcept {
    LiveCached([&] { return bridge_.CurrentStateCache().ShouldSetDepthFunc(f); }, bridge_.fwd.glDepthFunc,
               [&] { headless_->GlDepthFunc(f); }, f);
}
void Win32DesktopGraphicsBackend::GlCullFace(std::uint32_t m) noexcept {
    LiveCached([&] { return bridge_.CurrentStateCache().ShouldSetCullFace(m); }, bridge_.fwd.glCullFace,
               [&] { headless_->GlCullFace(m); }, m);
}
void Win32DesktopGraphicsBackend::GlFrontFace(std::uint32_t m) noexcept {
    LiveCached([&] { return bridge_.CurrentStateCache().ShouldSetFrontFace(m); }, bridge_.fwd.glFrontFace,
               [&] { headless_->GlFrontFace(m); }, m);
}
void Win32DesktopGraphicsBackend::GlStencilFunc(std::uint32_t f, std::int32_t r, std::uint32_t m) noexcept {
    LiveCached([&] { return bridge_.CurrentStateCache().ext.ShouldSetStencilFunc(0x0408U, f, r, m); },
               bridge_.fwd.ext.glStencilFunc, [&] { headless_->GlStencilFunc(f, r, m); }, f, r, m);
}
void Win32DesktopGraphicsBackend::GlStencilFuncSeparate(std::uint32_t fa, std::uint32_t f,
                                                        std::int32_t r, std::uint32_t m) noexcept {
    LiveCached([&] { return bridge_.CurrentStateCache().ext.ShouldSetStencilFunc(fa, f, r, m); },
               bridge_.fwd.ext.glStencilFuncSeparate, [&] { headless_->GlStencilFuncSeparate(fa, f, r, m); },
               fa, f, r, m);
}
void Win32DesktopGraphicsBackend::GlStencilOp(std::uint32_t a, std::uint32_t b, std::uint32_t c) noexcept {
    LiveCached([&] { return bridge_.CurrentStateCache().ext.ShouldSetStencilOp(0x0408U, a, b, c); },
               bridge_.fwd.ext.glStencilOp, [&] { headless_->GlStencilOp(a, b, c); }, a, b, c);
}
void Win32DesktopGraphicsBackend::GlStencilOpSeparate(std::uint32_t fa, std::uint32_t a,
                                                      std::uint32_t b, std::uint32_t c) noexcept {
    LiveCached([&] { return bridge_.CurrentStateCache().ext.ShouldSetStencilOp(fa, a, b, c); },
               bridge_.fwd.ext.glStencilOpSeparate, [&] { headless_->GlStencilOpSeparate(fa, a, b, c); },
               fa, a, b, c);
}
void Win32DesktopGraphicsBackend::GlStencilMask(std::uint32_t m) noexcept {
    LiveCached([&] { return bridge_.CurrentStateCache().ext.ShouldSetStencilMask(0x0408U, m); },
               bridge_.fwd.ext.glStencilMask, [&] { headless_->GlStencilMask(m); }, m);
}
void Win32DesktopGraphicsBackend::GlStencilMaskSeparate(std::uint32_t fa, std::uint32_t m) noexcept {
    LiveCached([&] { return bridge_.CurrentStateCache().ext.ShouldSetStencilMask(fa, m); },
               bridge_.fwd.ext.glStencilMaskSeparate, [&] { headless_->GlStencilMaskSeparate(fa, m); }, fa, m);
}
void Win32DesktopGraphicsBackend::GlPolygonOffset(float fa, float u) noexcept {
    LiveCached([&] { return bridge_.CurrentStateCache().ext.ShouldSetPolygonOffset(fa, u); },
               bridge_.fwd.ext.glPolygonOffset, [&] { headless_->GlPolygonOffset(fa, u); }, fa, u);
}
void Win32DesktopGraphicsBackend::GlPixelStorei(std::uint32_t p, std::int32_t v) noexcept {
    LiveCached([&] { return bridge_.CurrentStateCache().ext.ShouldSetPixelStorei(p, v); },
               bridge_.fwd.glPixelStorei, [&] { headless_->GlPixelStorei(p, v); }, p, v);
}

} // namespace graphics::detail

std::unique_ptr<IGraphicsBackend> CreateDesktopGraphicsBackend(std::uint32_t width,
                                                               std::uint32_t height,
                                                               std::string_view title) {
    return std::make_unique<graphics::detail::Win32DesktopGraphicsBackend>(width, height, title);
}

#else

std::unique_ptr<IGraphicsBackend> CreateDesktopGraphicsBackend(std::uint32_t width,
                                                               std::uint32_t height,
                                                               std::string_view) {
    log::Warn("DesktopGfx", "Desktop window backend not yet implemented on this OS; using HeadlessGLES3");
    return CreateHeadlessGraphicsBackend(width, height);
}

#endif

void ClearAstcRgbaLruCache() noexcept {
    graphics::astc::ClearAstcRgbaLruCache();
}

} // namespace nemc::thunk
