// SPDX-License-Identifier: Apache-2.0
// Lock-free render-thread Win32 GLES3 handle mapper with state redundancy filter & shader cache.
#pragma once

#ifdef _WIN32

#include "nemc/thunk/graphics_backend.hpp"
#include "thunk/graphics/cache/win32_shader_cache_bridge.hpp"
#include "thunk/graphics/win32/gl/atlas/ui_font_mipmap.hpp"
#include "thunk/graphics/win32/gl/cache/win32_buffer_streamer.hpp"
#include "thunk/graphics/win32/gl/win32_dense_handles.hpp"
#include "thunk/graphics/win32/gl/win32_gl_state_cache.hpp"
#include "thunk/graphics/win32/gl/win32_gles_forwarder.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <unordered_map>
#include <vector>

namespace nemc::thunk::graphics::detail {

class Win32GlesBridge {
public:
    Win32GlesForwarder fwd;
    Win32GlStateCache state_cache;
    Win32BufferStreamer buf_streamer;
    ProgramLocationCache loc_cache;
    Win32ShaderBinaryBridge shader_cache;
    Win32ShaderCompileCounters shader_counters;
    UiFontMipmapTracker ui_font_mip;
    mutable std::mutex mu;
    bool active = false, translate_glsl_es = false, wgl_supports_etc2 = false, wgl_supports_bptc = false;
    bool wgl_supports_astc = false, wgl_astc_probed = false, needs_default_vao = false;
    DenseHandleTable astc_tex_mode; // 0=Unknown, 1=Rgba8, 2=Bc7 (locked on first upload)
    std::uint32_t default_vao = 0;
    std::atomic<DWORD> active_win_tid{0};
    std::uint64_t active_guest_ctx = 0;
    std::atomic<std::uint64_t> forwarded_calls{0}, live_draws{0}, live_clears{0}, live_use_programs{0};
    std::atomic<std::uint64_t> live_uniforms{0}, live_buf_uploads{0}, live_buf_bytes{0}, live_tex_uploads{0};
    std::atomic<std::uint64_t> elided_calls_mirror{0};
    std::atomic<bool> viewport_dirty{false};
    std::atomic<GlShadowState*> shadow_state{nullptr};

    static void BumpSingleWriter(std::atomic<std::uint64_t>& c, std::uint64_t n = 1) noexcept {
        c.store(c.load(std::memory_order_relaxed) + n, std::memory_order_relaxed);
    }
    void BindGlShadowStateLocked(GlShadowState* s) noexcept { shadow_state.store(s, std::memory_order_release); state_cache.BindShadow(s); }
    void MarkViewportDirty() noexcept { viewport_dirty.store(true, std::memory_order_release); if (auto* s = shadow_state.load(std::memory_order_acquire)) s->MarkViewportDirtyAtomic(); }
    void SyncViewportDirty() noexcept {
        if (viewport_dirty.load(std::memory_order_acquire) && viewport_dirty.exchange(false, std::memory_order_acq_rel)) {
            state_cache.InvalidateViewportAndScissor();
            if (viewport_dirty.load(std::memory_order_acquire)) { if (auto* s = shadow_state.load(std::memory_order_acquire)) s->MarkViewportDirtyAtomic(); }
        }
    }

    [[nodiscard]] static DWORD CurrentWinTidFast() noexcept { thread_local const DWORD tid = ::GetCurrentThreadId(); return tid; }
    [[nodiscard]] bool IsLiveOnCurrentThreadFast() const noexcept { const DWORD tid = active_win_tid.load(std::memory_order_acquire); return tid != 0 && tid == CurrentWinTidFast(); }
    [[nodiscard]] bool IsLiveOnCurrentThreadLocked() const noexcept { return active && fwd.loaded && active_win_tid.load(std::memory_order_relaxed) == CurrentWinTidFast(); }

    void SetContextBoundLocked(bool bound, std::uint64_t guest_ctx) noexcept {
        const DWORD cur_tid = CurrentWinTidFast();
        if (bound && fwd.loaded) {
            active = true;
            active_guest_ctx = guest_ctx;
            if (needs_default_vao && default_vao == 0 && fwd.glGenVertexArrays && fwd.glBindVertexArray) {
                fwd.glGenVertexArrays(1, &default_vao);
                if (default_vao != 0) fwd.glBindVertexArray(default_vao);
            }
            if (!wgl_astc_probed) {
                wgl_astc_probed = true;
                ui_font_mip.ProbeCaps(fwd, translate_glsl_es, wgl_supports_etc2, wgl_supports_astc);
            }
            if (translate_glsl_es && fwd.glDisable) fwd.glDisable(0x8DB9U /*GL_FRAMEBUFFER_SRGB*/);
            shader_cache.ProbeDriver(fwd, translate_glsl_es);
            buf_streamer.Reset(fwd, false);
            buf_streamer.ProbeCaps(fwd, translate_glsl_es);
            state_cache.Reset();
            ui_font_mip.ResetContext();
            shader_cache.ClearPendingHarvests(); astc_tex_mode = {};
            if (fwd.glActiveTexture) { fwd.glActiveTexture(0x84C0U); (void)state_cache.ShouldSetActiveTexture(0x84C0U); }
            loc_cache.Clear();
            viewport_dirty.store(false, std::memory_order_relaxed);
            active_win_tid.store(cur_tid, std::memory_order_release);
        } else if (active_win_tid.load(std::memory_order_relaxed) == cur_tid || active_guest_ctx == guest_ctx) {
            const bool cur_live = active && active_win_tid.load(std::memory_order_relaxed) == cur_tid;
            if (cur_live) { DrainDeferredDeletes(); shader_cache.HarvestAllReadyAndClear(fwd, shader_counters); }
            elided_calls_mirror.store(state_cache.ElidedCalls(), std::memory_order_relaxed);
            buf_streamer.Reset(fwd, cur_live);
            state_cache.Reset();
            ui_font_mip.ResetContext();
            shader_cache.ClearPendingHarvests(); astc_tex_mode = {};
            loc_cache.Clear();
            { std::lock_guard dlk(deferred_mu_); deferred_deletes_.clear(); has_deferred_deletes_.store(false, std::memory_order_release); }
            active_win_tid.store(0, std::memory_order_release);
            active = false;
            active_guest_ctx = 0;
        }
    }

    void BumpForwarded() noexcept { BumpSingleWriter(forwarded_calls); }
    void SyncElidedMirror() noexcept { elided_calls_mirror.store(state_cache.ElidedCalls(), std::memory_order_relaxed); }
    void OnSwapBuffersLive() { DrainDeferredDeletes(); SyncViewportDirty(); SyncElidedMirror(); ui_font_mip.OnFrameEnd(); shader_cache.HarvestOnePending(fwd, shader_counters); }
    void FlushUiFontMipmapsBeforeDraw() noexcept { ui_font_mip.FlushBeforeDraw(fwd, state_cache, obj_tables_[static_cast<std::size_t>(GlObjectKind::Texture)]); }

    template <typename Fn, typename... Args>
    void FwdVoid(Fn fn, Args... args) noexcept {
        if (!IsLiveOnCurrentThreadFast() || !fn) return;
        if constexpr (std::is_same_v<Fn, decltype(fwd.glVertexAttribPointer)>) {
            if (fn == fwd.glVertexAttribPointer) {
                auto [idx, sz, ty, norm, stride, ptr] = std::tuple(args...);
                if (!state_cache.vao_attribs.ShouldSetAttribPointer(
                        idx, state_cache.BoundArrayBufferGuest(), state_cache.HasKnownArrayBuffer(),
                        sz, ty, norm ? 1U : 0U, stride, reinterpret_cast<std::uintptr_t>(ptr), state_cache.Shadow())) return;
            }
        } else if constexpr (std::is_same_v<Fn, decltype(fwd.glVertexAttribIPointer)>) {
            if (fn == fwd.glVertexAttribIPointer) {
                auto [idx, sz, ty, stride, ptr] = std::tuple(args...);
                if (!state_cache.vao_attribs.ShouldSetAttribPointer(
                        idx, state_cache.BoundArrayBufferGuest(), state_cache.HasKnownArrayBuffer(),
                        sz, ty, 2U, stride, reinterpret_cast<std::uintptr_t>(ptr), state_cache.Shadow())) return;
            }
        } else if constexpr (std::is_same_v<Fn, decltype(fwd.glEnableVertexAttribArray)>) {
            if (fn == fwd.glEnableVertexAttribArray) {
                auto [idx] = std::tuple(args...);
                if (!state_cache.vao_attribs.ShouldSetEnabled(idx, true, state_cache.Shadow())) return;
            } else if (fn == fwd.glDisableVertexAttribArray) {
                auto [idx] = std::tuple(args...);
                if (!state_cache.vao_attribs.ShouldSetEnabled(idx, false, state_cache.Shadow())) return;
            }
        } else if constexpr (std::is_same_v<Fn, decltype(fwd.glVertexAttribDivisor)>) {
            if (fn == fwd.glVertexAttribDivisor) {
                auto [idx, div] = std::tuple(args...);
                if (!state_cache.vao_attribs.ShouldSetDivisor(idx, div, state_cache.Shadow())) return;
            }
        }
        fn(args...);
        BumpForwarded();
    }

    template <typename Fn, typename... Args>
    void FwdLiveUnchecked(Fn fn, Args... args) noexcept {
        if (!fn) return;
        if constexpr (std::is_same_v<Fn, decltype(fwd.glUniform1i)>) {
            if (fn == fwd.glUniform1i) {
                auto [loc, v0] = std::tuple(args...);
                if (!state_cache.uniforms.ShouldSet(state_cache.BoundProgramGuest(), state_cache.HasKnownProgram(),
                                                    loc, Win32UniformCache::kTagInt, 1, false, 1, &v0)) return;
            }
        } else if constexpr (std::is_same_v<Fn, decltype(fwd.glUniform1f)>) {
            if (fn == fwd.glUniform1f) {
                auto [loc, v0] = std::tuple(args...);
                if (!state_cache.uniforms.ShouldSet(state_cache.BoundProgramGuest(), state_cache.HasKnownProgram(),
                                                    loc, Win32UniformCache::kTagFloat, 1, false, 1, &v0)) return;
            }
        } else if constexpr (std::is_same_v<Fn, decltype(fwd.glUniform2f)>) {
            if (fn == fwd.glUniform2f) {
                auto [loc, a, b] = std::tuple(args...);
                const float v[2] = {a, b};
                if (!state_cache.uniforms.ShouldSet(state_cache.BoundProgramGuest(), state_cache.HasKnownProgram(),
                                                    loc, Win32UniformCache::kTagFloat, 2, false, 1, v)) return;
            }
        } else if constexpr (std::is_same_v<Fn, decltype(fwd.glUniform3f)>) {
            if (fn == fwd.glUniform3f) {
                auto [loc, a, b, c] = std::tuple(args...);
                const float v[3] = {a, b, c};
                if (!state_cache.uniforms.ShouldSet(state_cache.BoundProgramGuest(), state_cache.HasKnownProgram(),
                                                    loc, Win32UniformCache::kTagFloat, 3, false, 1, v)) return;
            }
        } else if constexpr (std::is_same_v<Fn, decltype(fwd.glUniform4f)>) {
            if (fn == fwd.glUniform4f) {
                auto [loc, a, b, c, d] = std::tuple(args...);
                const float v[4] = {a, b, c, d};
                if (!state_cache.uniforms.ShouldSet(state_cache.BoundProgramGuest(), state_cache.HasKnownProgram(),
                                                    loc, Win32UniformCache::kTagFloat, 4, false, 1, v)) return;
            }
        } else if constexpr (std::is_same_v<Fn, decltype(fwd.glBufferData)>) {
            if (fn == fwd.glBufferData) {
                auto [t, sz, d, u] = std::tuple(args...);
                buf_streamer.BufferData(fwd, t, state_cache.BoundBufferGuest(t), sz, d, u);
                BumpForwarded();
                return;
            }
        } else if constexpr (std::is_same_v<Fn, decltype(fwd.glBufferSubData)>) {
            if (fn == fwd.glBufferSubData) {
                auto [t, o, sz, d] = std::tuple(args...);
                buf_streamer.BufferSubData(fwd, t, state_cache.BoundBufferGuest(t), o, sz, d);
                BumpForwarded();
                return;
            }
        }
        fn(args...);
        BumpForwarded();
    }

    [[nodiscard]] std::uint32_t FindShader(std::uint32_t guest_id) const noexcept { return shaders_.Find(guest_id); }
    [[nodiscard]] std::uint32_t FindShaderType(std::uint32_t guest_id) const noexcept { return shader_types_.Find(guest_id); }
    [[nodiscard]] std::uint32_t FindProgram(std::uint32_t guest_id) const noexcept { return programs_.Find(guest_id); }
    [[nodiscard]] std::uint32_t FindObject(GlObjectKind k, std::uint32_t guest_id) const noexcept { return obj_tables_[static_cast<std::size_t>(k)].Find(guest_id); }
    void MapSync(std::uint64_t g, void* h) { syncs_[g] = h; }
    [[nodiscard]] void* FindSync(std::uint64_t g) const noexcept { auto it = syncs_.find(g); return (it != syncs_.end()) ? it->second : nullptr; }
    void* EraseSync(std::uint64_t g) noexcept { auto it = syncs_.find(g); if (it == syncs_.end()) return nullptr; void* h = it->second; syncs_.erase(it); return h; }

    // Shader & program handle mapping (render-thread fast path; off-thread deletes defer to render thread).
    struct DeferredDelete {
        enum class Kind : std::uint8_t { Shader = 0, Program = 1, Object = 2, Sync = 3 };
        Kind kind = Kind::Object;
        GlObjectKind obj_kind = GlObjectKind::Buffer;
        std::uint64_t guest_id = 0;
    };

    void QueueDeferredDeleteSync(std::uint64_t guest_sync) {
        if (guest_sync != 0 && fwd.loaded) EnqueueDeferred({DeferredDelete::Kind::Sync, GlObjectKind::Buffer, guest_sync});
    }

    void DrainDeferredDeletes() {
        if (!has_deferred_deletes_.load(std::memory_order_acquire)) return;
        std::vector<DeferredDelete> batch;
        { std::lock_guard lk(deferred_mu_); batch.swap(deferred_deletes_); has_deferred_deletes_.store(false, std::memory_order_release); }
        for (const auto& d : batch) {
            if (d.kind == DeferredDelete::Kind::Shader) DeleteShaderLive(static_cast<std::uint32_t>(d.guest_id));
            else if (d.kind == DeferredDelete::Kind::Program) DeleteProgramLive(static_cast<std::uint32_t>(d.guest_id));
            else if (d.kind == DeferredDelete::Kind::Object) { const auto id = static_cast<std::uint32_t>(d.guest_id); DeleteObjectsLive(d.obj_kind, 1, &id); }
            else if (d.kind == DeferredDelete::Kind::Sync) { if (void* h = EraseSync(d.guest_id); h && fwd.ext.glDeleteSync) { fwd.ext.glDeleteSync(h); BumpForwarded(); } }
        }
    }
    void CreateShader(std::uint32_t guest_id, std::uint32_t ty) {
        if (!IsLiveOnCurrentThreadFast()) return;
        DrainDeferredDeletes();
        shader_types_.Set(guest_id, ty);
        if (!fwd.glCreateShader) return;
        if (const std::uint32_t host_id = fwd.glCreateShader(ty); host_id != 0) shaders_.Set(guest_id, host_id);
        BumpForwarded();
    }
    void DeleteShader(std::uint32_t guest_id) {
        if (IsLiveOnCurrentThreadFast()) { DeleteShaderLive(guest_id); return; }
        if (guest_id != 0 && fwd.loaded) EnqueueDeferred({DeferredDelete::Kind::Shader, GlObjectKind::Buffer, guest_id});
    }

    template <typename Fn, typename... Args>
    bool TryQueryHandle(const DenseHandleTable& tbl, std::uint32_t g, Fn fn, Args... args) const noexcept {
        if (!IsLiveOnCurrentThreadFast() || !fn) return false;
        const std::uint32_t h = tbl.Find(g);
        if (h == 0) return false;
        fn(h, args...); return true;
    }
    template <typename Fn, typename... Args>
    bool TryQueryShader(std::uint32_t g, Fn fn, Args... args) const noexcept { return TryQueryHandle(shaders_, g, fn, args...); }
    template <typename Fn, typename... Args>
    bool TryQueryProgram(std::uint32_t g, Fn fn, Args... args) const noexcept { return TryQueryHandle(programs_, g, fn, args...); }
    bool TryIsShader(std::uint32_t g, bool& o) const noexcept { return TryIsHandle(shaders_, fwd.glIsShader, g, o); }
    bool TryGetShaderiv(std::uint32_t g, std::uint32_t p, std::int32_t* o) const noexcept {
        return IsLiveOnCurrentThreadFast() && (shader_cache.TryGetShaderivDeferred(g, p, o) || TryQueryShader(g, fwd.glGetShaderiv, p, o));
    }
    bool TryGetShaderInfoLog(std::uint32_t g, char* o, std::int32_t m, std::int32_t* l) const noexcept { return TryQueryShader(g, fwd.glGetShaderInfoLog, m, l, o); }
    void CreateProgram(std::uint32_t g) {
        if (!IsLiveOnCurrentThreadFast() || !fwd.glCreateProgram) return;
        DrainDeferredDeletes();
        if (const std::uint32_t h = fwd.glCreateProgram(); h != 0) programs_.Set(g, h);
        BumpForwarded();
    }
    void DeleteProgram(std::uint32_t g) {
        if (IsLiveOnCurrentThreadFast()) { DeleteProgramLive(g); return; }
        if (g != 0 && fwd.loaded) EnqueueDeferred({DeferredDelete::Kind::Program, GlObjectKind::Buffer, g});
    }
    bool TryIsProgram(std::uint32_t g, bool& o) const noexcept { return TryIsHandle(programs_, fwd.glIsProgram, g, o); }
    void AttachShader(std::uint32_t p, std::uint32_t s) {
        if (!IsLiveOnCurrentThreadFast() || !fwd.glAttachShader) return;
        const std::uint32_t ph = programs_.Find(p), sh = shaders_.Find(s);
        if (ph != 0 && sh != 0) { shader_cache.OnAttachShader(p, s); fwd.glAttachShader(ph, sh); BumpForwarded(); }
    }
    void DetachShader(std::uint32_t p, std::uint32_t s) noexcept {
        if (!IsLiveOnCurrentThreadFast() || !fwd.glDetachShader) return;
        shader_cache.OnDetachShader(p, s);
        const std::uint32_t ph = programs_.Find(p), sh = shaders_.Find(s);
        if (ph != 0 && sh != 0) { fwd.glDetachShader(ph, sh); BumpForwarded(); }
    }
    void BindAttribLocation(std::uint32_t p, std::uint32_t i, std::string_view n) {
        if (!IsLiveOnCurrentThreadFast() || !fwd.glBindAttribLocation) return;
        const std::uint32_t ph = programs_.Find(p);
        if (ph == 0) return;
        shader_cache.OnBindAttribLocation(p, i, n);
        ProgramLocationCache::WithCStr(n, [&](const char* cstr) noexcept { fwd.glBindAttribLocation(ph, i, cstr); });
        BumpForwarded();
    }
    void UseProgramLive(std::uint32_t p) noexcept {
        BumpSingleWriter(live_use_programs);
        if (!fwd.glUseProgram) return;
        const std::uint32_t ph = (p == 0) ? 0U : programs_.Find(p);
        if ((p != 0 && ph == 0) || !state_cache.ShouldBindProgram(p, ph)) return;
        fwd.glUseProgram(ph); BumpForwarded();
    }
    bool TryGetProgramiv(std::uint32_t p, std::uint32_t pn, std::int32_t* o) const noexcept { return TryQueryProgram(p, fwd.glGetProgramiv, pn, o); }
    bool TryGetProgramInfoLog(std::uint32_t p, char* o, std::int32_t m, std::int32_t* l) const noexcept { return TryQueryProgram(p, fwd.glGetProgramInfoLog, m, l, o); }
    bool TryGetUniformLocation(std::uint32_t p, std::string_view n, std::int32_t& o) { return TryGetProgLoc(fwd.glGetUniformLocation, p, n, true, o); }
    bool TryGetAttribLocation(std::uint32_t p, std::string_view n, std::int32_t& o) { return TryGetProgLoc(fwd.glGetAttribLocation, p, n, false, o); }

    void GenObjects(GlObjectKind k, std::int32_t n, const std::uint32_t* guest_ids) {
        if (n <= 0 || !guest_ids || !IsLiveOnCurrentThreadFast()) return;
        DrainDeferredDeletes();
        std::uint32_t stack_ids[16]{};
        std::vector<std::uint32_t> heap_ids;
        std::uint32_t* host_ids = stack_ids;
        if (n > 16) { heap_ids.assign(static_cast<std::size_t>(n), 0U); host_ids = heap_ids.data(); }
        if (k == GlObjectKind::Buffer && fwd.glGenBuffers) fwd.glGenBuffers(n, host_ids);
        else if (k == GlObjectKind::Texture && fwd.glGenTextures) fwd.glGenTextures(n, host_ids);
        else if (k == GlObjectKind::Framebuffer && fwd.glGenFramebuffers) fwd.glGenFramebuffers(n, host_ids);
        else if (k == GlObjectKind::Renderbuffer && fwd.glGenRenderbuffers) fwd.glGenRenderbuffers(n, host_ids);
        else if (k == GlObjectKind::VertexArray && fwd.glGenVertexArrays) fwd.glGenVertexArrays(n, host_ids);
        else if (k == GlObjectKind::Sampler && fwd.ext.glGenSamplers) fwd.ext.glGenSamplers(n, host_ids);
        else if (k == GlObjectKind::Query && fwd.ext.glGenQueries) fwd.ext.glGenQueries(n, host_ids);
        else return;
        auto& tbl = obj_tables_[static_cast<std::size_t>(k)];
        for (std::int32_t i = 0; i < n; ++i) { if (host_ids[i] != 0) tbl.Set(guest_ids[i], host_ids[i]); }
        BumpForwarded();
    }

    void DeleteObjects(GlObjectKind k, std::int32_t n, const std::uint32_t* guest_ids) {
        if (n <= 0 || !guest_ids) return;
        if (IsLiveOnCurrentThreadFast()) { DeleteObjectsLive(k, n, guest_ids); return; }
        if (!fwd.loaded) return;
        std::lock_guard lk(deferred_mu_);
        for (std::int32_t i = 0; i < n; ++i) {
            if (guest_ids[i] != 0 && deferred_deletes_.size() < 65536U) deferred_deletes_.push_back({DeferredDelete::Kind::Object, k, guest_ids[i]});
        }
        if (!deferred_deletes_.empty()) has_deferred_deletes_.store(true, std::memory_order_release);
    }

    bool TryIsObject(GlObjectKind k, std::uint32_t guest_id, bool& out) const noexcept {
        if (!IsLiveOnCurrentThreadFast()) return false;
        const std::uint32_t host = FindObject(k, guest_id);
        if (host == 0) return false;
        if (k == GlObjectKind::Buffer && fwd.glIsBuffer) { out = fwd.glIsBuffer(host) != 0; return true; }
        if (k == GlObjectKind::Texture && fwd.glIsTexture) { out = fwd.glIsTexture(host) != 0; return true; }
        if (k == GlObjectKind::Framebuffer && fwd.glIsFramebuffer) { out = fwd.glIsFramebuffer(host) != 0; return true; }
        if (k == GlObjectKind::Renderbuffer && fwd.glIsRenderbuffer) { out = fwd.glIsRenderbuffer(host) != 0; return true; }
        if (k == GlObjectKind::VertexArray && fwd.glIsVertexArray) { out = fwd.glIsVertexArray(host) != 0; return true; }
        if (k == GlObjectKind::Sampler && fwd.ext.glIsSampler) { out = fwd.ext.glIsSampler(host) != 0; return true; }
        if (k == GlObjectKind::Query && fwd.ext.glIsQuery) { out = fwd.ext.glIsQuery(host) != 0; return true; }
        return false;
    }

    void SyncFramebufferSrgb() noexcept {
        if (!translate_glsl_es) return;
        const bool want = state_cache.ShouldEnableFramebufferSrgbForDrawFbo();
        if (want == state_cache.IsFramebufferSrgbEnabled()) return;
        if (want && fwd.glEnable) fwd.glEnable(0x8DB9U);
        else if (!want && fwd.glDisable) fwd.glDisable(0x8DB9U);
        state_cache.SetFramebufferSrgbEnabled(want);
    }

    void BindObjectLive(GlObjectKind k, std::uint32_t target, std::uint32_t guest_id) noexcept {
        const std::uint32_t host_id = (guest_id == 0) ? 0U : FindObject(k, guest_id);
        if (guest_id != 0 && host_id == 0) return;
        const std::uint32_t actual_host =
            (k == GlObjectKind::VertexArray && guest_id == 0 && needs_default_vao && default_vao != 0)
                ? default_vao : host_id;
        if (!state_cache.ShouldBindObject(k, target, guest_id, actual_host)) return;
        if (k == GlObjectKind::Buffer && fwd.glBindBuffer) {
            if (target == 0x8F36U) buf_streamer.OnBindCopyReadBuffer(actual_host);
            fwd.glBindBuffer(target, actual_host);
        }
        else if (k == GlObjectKind::Texture && fwd.glBindTexture) fwd.glBindTexture(target, actual_host);
        else if (k == GlObjectKind::Framebuffer && fwd.glBindFramebuffer) {
            fwd.glBindFramebuffer(target, actual_host);
            if (target == 0x8D40U || target == 0x8CA9U) SyncFramebufferSrgb();
        } else if (k == GlObjectKind::Renderbuffer && fwd.glBindRenderbuffer) fwd.glBindRenderbuffer(target, actual_host);
        else if (k == GlObjectKind::VertexArray && fwd.glBindVertexArray) fwd.glBindVertexArray(actual_host);
        else return;
        BumpForwarded();
    }

private:
    void EnqueueDeferred(DeferredDelete item) {
        std::lock_guard lk(deferred_mu_);
        if (deferred_deletes_.size() < 65536U) { deferred_deletes_.push_back(item); has_deferred_deletes_.store(true, std::memory_order_release); }
    }
    void DeleteShaderLive(std::uint32_t guest_id) {
        shader_cache.OnDeleteShader(guest_id); shader_types_.Erase(guest_id);
        if (const std::uint32_t h = shaders_.Take(guest_id); h != 0 && fwd.glDeleteShader) { fwd.glDeleteShader(h); BumpForwarded(); }
    }
    void DeleteProgramLive(std::uint32_t g) {
        state_cache.InvalidateProgram(g); loc_cache.InvalidateProgram(g); shader_cache.OnDeleteProgram(g);
        if (const std::uint32_t h = programs_.Take(g); h != 0 && fwd.glDeleteProgram) { fwd.glDeleteProgram(h); BumpForwarded(); }
    }
    void DeleteObjectsLive(GlObjectKind k, std::int32_t n, const std::uint32_t* guest_ids) {
        if (k == GlObjectKind::Texture) { ui_font_mip.OnDeleteTextures(n, guest_ids); for (std::int32_t i = 0; i < n; ++i) astc_tex_mode.Erase(guest_ids[i]); }
        state_cache.InvalidateObjects(k, n, guest_ids);
        auto& tbl = obj_tables_[static_cast<std::size_t>(k)];
        std::uint32_t stack_ids[16]{};
        std::vector<std::uint32_t> heap_ids;
        std::int32_t cnt = 0;
        for (std::int32_t i = 0; i < n; ++i) {
            const std::uint32_t h = tbl.Take(guest_ids[i]);
            if (k == GlObjectKind::Buffer) buf_streamer.OnDeleteBuffer(guest_ids[i], h);
            if (h == 0) continue;
            if (cnt < 16 && heap_ids.empty()) stack_ids[cnt++] = h;
            else { if (heap_ids.empty()) heap_ids.assign(stack_ids, stack_ids + cnt); heap_ids.push_back(h); ++cnt; }
        }
        if (cnt == 0) return;
        const std::uint32_t* ptr = heap_ids.empty() ? stack_ids : heap_ids.data();
        if (k == GlObjectKind::Buffer && fwd.glDeleteBuffers) fwd.glDeleteBuffers(cnt, ptr);
        else if (k == GlObjectKind::Texture && fwd.glDeleteTextures) fwd.glDeleteTextures(cnt, ptr);
        else if (k == GlObjectKind::Framebuffer && fwd.glDeleteFramebuffers) fwd.glDeleteFramebuffers(cnt, ptr);
        else if (k == GlObjectKind::Renderbuffer && fwd.glDeleteRenderbuffers) fwd.glDeleteRenderbuffers(cnt, ptr);
        else if (k == GlObjectKind::VertexArray && fwd.glDeleteVertexArrays) fwd.glDeleteVertexArrays(cnt, ptr);
        else if (k == GlObjectKind::Sampler && fwd.ext.glDeleteSamplers) fwd.ext.glDeleteSamplers(cnt, ptr);
        else if (k == GlObjectKind::Query && fwd.ext.glDeleteQueries) fwd.ext.glDeleteQueries(cnt, ptr);
        BumpForwarded();
    }

    template <typename Fn>
    bool TryIsHandle(const DenseHandleTable& tbl, Fn fn, std::uint32_t g, bool& out) const noexcept {
        if (!IsLiveOnCurrentThreadFast() || !fn) return false;
        const std::uint32_t h = tbl.Find(g);
        if (h == 0) return false;
        out = fn(h) != 0;
        return true;
    }
    template <typename Fn>
    bool TryGetProgLoc(Fn fn, std::uint32_t p, std::string_view n, bool is_uniform, std::int32_t& out) {
        if (!IsLiveOnCurrentThreadFast() || !fn) return false;
        if (is_uniform ? loc_cache.TryFindUniform(p, n, out) : loc_cache.TryFindAttrib(p, n, out)) return true;
        const std::uint32_t ph = programs_.Find(p);
        if (ph == 0) return false;
        out = ProgramLocationCache::WithCStr(n, [&](const char* cstr) noexcept { return fn(ph, cstr); });
        if (is_uniform) loc_cache.StoreUniform(p, n, out); else loc_cache.StoreAttrib(p, n, out);
        BumpForwarded();
        return true;
    }

    DenseHandleTable shaders_, shader_types_, programs_;
    std::array<DenseHandleTable, 7> obj_tables_;
    std::unordered_map<std::uint64_t, void*> syncs_;
    mutable std::mutex deferred_mu_;
    std::vector<DeferredDelete> deferred_deletes_;
    std::atomic<bool> has_deferred_deletes_{false};
};

} // namespace nemc::thunk::graphics::detail

#endif // _WIN32
