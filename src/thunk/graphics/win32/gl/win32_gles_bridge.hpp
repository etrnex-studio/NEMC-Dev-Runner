// SPDX-License-Identifier: Apache-2.0
// Lock-free render-thread Win32 GLES3 handle mapper with state redundancy filter & shader cache.
// nemc-size-exempt: Cohesive lock-free Win32 GLES3 handle mapper, state cache & context bridge.
#pragma once

#ifdef _WIN32

#include "nemc/thunk/graphics_backend.hpp"
#include "thunk/graphics/cache/win32_shader_cache_bridge.hpp"
#include "thunk/graphics/headless/gl_guest_id_pool.hpp"
#include "thunk/graphics/win32/gl/atlas/ui_font_mipmap.hpp"
#include "thunk/graphics/win32/gl/cache/win32_buffer_streamer.hpp"
#include "thunk/graphics/win32/gl/cache/win32_secondary_state.hpp"
#include "thunk/graphics/win32/gl/win32_dense_handles.hpp"
#include "thunk/graphics/win32/gl/win32_gl_state_cache.hpp"
#include "thunk/graphics/win32/gl/win32_gles_forwarder.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <mutex>
#include <string_view>
#include <tuple>
#include <type_traits>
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
    Win32SecondaryContextTable secondary_ctx;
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
    GlGuestIdPool* id_pool = nullptr;

    void SetGuestIdPool(GlGuestIdPool* pool) noexcept { id_pool = pool; }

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
    [[nodiscard]] bool IsPrimaryLiveOnCurrentThreadFast() const noexcept { const DWORD tid = active_win_tid.load(std::memory_order_acquire); return tid != 0 && tid == CurrentWinTidFast(); }
    [[nodiscard]] bool IsSecondaryLiveOnCurrentThreadFast() const noexcept { return secondary_ctx.HasAnyBound() && fwd.loaded && secondary_ctx.IsBound(CurrentWinTidFast()); }
    [[nodiscard]] bool IsLiveOnCurrentThreadFast() const noexcept { return IsPrimaryLiveOnCurrentThreadFast() || IsSecondaryLiveOnCurrentThreadFast(); }
    [[nodiscard]] bool IsLiveOnCurrentThreadLocked() const noexcept { return (active && fwd.loaded && active_win_tid.load(std::memory_order_relaxed) == CurrentWinTidFast()) || IsSecondaryLiveOnCurrentThreadFast(); }
    [[nodiscard]] Win32GlStateCache& CurrentStateCache() noexcept {
        if (IsPrimaryLiveOnCurrentThreadFast()) return state_cache;
        auto* sc = secondary_ctx.FindStateCache(CurrentWinTidFast());
        return sc ? *sc : state_cache;
    }
    [[nodiscard]] const Win32GlStateCache& CurrentStateCache() const noexcept {
        if (IsPrimaryLiveOnCurrentThreadFast()) return state_cache;
        const auto* sc = secondary_ctx.FindStateCache(CurrentWinTidFast());
        return sc ? *sc : state_cache;
    }
    void BumpCounter(std::atomic<std::uint64_t>& c, std::uint64_t n = 1) noexcept {
        if (!secondary_ctx.HasAnyBound()) BumpSingleWriter(c, n); else c.fetch_add(n, std::memory_order_relaxed);
    }

    void SetContextBoundLocked(bool bound, std::uint64_t guest_ctx) noexcept {
        const DWORD cur_tid = CurrentWinTidFast();
        if (bound && fwd.loaded) {
            const bool already_live = active && active_win_tid.load(std::memory_order_relaxed) == cur_tid;
            if (already_live) { DrainDeferredDeletes(); shader_cache.HarvestAllReadyAndClear(fwd, shader_counters); }
            active = true; active_guest_ctx = guest_ctx;
            if (needs_default_vao && default_vao == 0 && fwd.glGenVertexArrays && fwd.glBindVertexArray) {
                fwd.glGenVertexArrays(1, &default_vao);
                if (default_vao != 0) fwd.glBindVertexArray(default_vao);
            }
            if (!wgl_astc_probed) { wgl_astc_probed = true; ui_font_mip.ProbeCaps(fwd, translate_glsl_es, wgl_supports_etc2, wgl_supports_astc); }
            if (translate_glsl_es && fwd.glDisable) fwd.glDisable(0x8DB9U /*GL_FRAMEBUFFER_SRGB*/);
            shader_cache.ProbeDriver(fwd, translate_glsl_es);
            buf_streamer.Reset(fwd, already_live); buf_streamer.ProbeCaps(fwd, translate_glsl_es);
            state_cache.Reset(); ui_font_mip.ResetContext(); shader_cache.ClearPendingHarvests(); loc_cache.Clear();
            if (fwd.glActiveTexture) { fwd.glActiveTexture(0x84C0U); (void)state_cache.ShouldSetActiveTexture(0x84C0U); }
            viewport_dirty.store(false, std::memory_order_relaxed);
            active_win_tid.store(cur_tid, std::memory_order_release);
        } else if (active_win_tid.load(std::memory_order_relaxed) == cur_tid || active_guest_ctx == guest_ctx) {
            const bool cur_live = active && active_win_tid.load(std::memory_order_relaxed) == cur_tid;
            if (cur_live) { DrainDeferredDeletes(); shader_cache.HarvestAllReadyAndClear(fwd, shader_counters); }
            elided_calls_mirror.store(state_cache.ElidedCalls(), std::memory_order_relaxed);
            buf_streamer.Reset(fwd, cur_live);
            state_cache.Reset(); ui_font_mip.ResetContext(); shader_cache.ClearPendingHarvests(); loc_cache.Clear();
            active_win_tid.store(0, std::memory_order_release); active = false; active_guest_ctx = 0;
        }
    }
    void ShutdownResourcesLocked() noexcept {
        BindGlShadowStateLocked(nullptr); active_win_tid.store(0, std::memory_order_release);
        secondary_ctx.ClearAll(); astc_tex_mode.Clear(); deferred_deletes_.Clear();
        active = false; active_guest_ctx = 0; shader_cache.Shutdown();
    }

    void BumpForwarded() noexcept { BumpCounter(forwarded_calls); }
    void SyncElidedMirror() noexcept { elided_calls_mirror.store(state_cache.ElidedCalls(), std::memory_order_relaxed); }
    void OnSwapBuffersLive() { DrainDeferredDeletes(); SyncViewportDirty(); SyncElidedMirror(); ui_font_mip.OnFrameEnd(); shader_cache.HarvestOnePending(fwd, shader_counters); }
    void FlushUiFontMipmapsBeforeDraw() noexcept { if (IsPrimaryLiveOnCurrentThreadFast()) ui_font_mip.FlushBeforeDraw(fwd, state_cache, obj_tables_[static_cast<std::size_t>(GlObjectKind::Texture)]); }

    template <typename Fn, typename... Args>
    void FwdVoid(Fn fn, Args... args) noexcept {
        if (!IsLiveOnCurrentThreadFast() || !fn) return;
        auto& sc = CurrentStateCache();
        if constexpr (std::is_same_v<Fn, decltype(fwd.glVertexAttribPointer)>) {
            if (fn == fwd.glVertexAttribPointer) {
                auto [idx, sz, ty, norm, stride, ptr] = std::tuple(args...);
                if (!sc.vao_attribs.ShouldSetAttribPointer(
                        idx, sc.BoundArrayBufferGuest(), sc.HasKnownArrayBuffer(),
                        sz, ty, norm ? 1U : 0U, stride, reinterpret_cast<std::uintptr_t>(ptr), sc.Shadow())) return;
            }
        } else if constexpr (std::is_same_v<Fn, decltype(fwd.glVertexAttribIPointer)>) {
            if (fn == fwd.glVertexAttribIPointer) {
                auto [idx, sz, ty, stride, ptr] = std::tuple(args...);
                if (!sc.vao_attribs.ShouldSetAttribPointer(
                        idx, sc.BoundArrayBufferGuest(), sc.HasKnownArrayBuffer(),
                        sz, ty, 2U, stride, reinterpret_cast<std::uintptr_t>(ptr), sc.Shadow())) return;
            }
        } else if constexpr (std::is_same_v<Fn, decltype(fwd.glEnableVertexAttribArray)>) {
            if (fn == fwd.glEnableVertexAttribArray) {
                auto [idx] = std::tuple(args...);
                if (!sc.vao_attribs.ShouldSetEnabled(idx, true, sc.Shadow())) return;
            } else if (fn == fwd.glDisableVertexAttribArray) {
                auto [idx] = std::tuple(args...);
                if (!sc.vao_attribs.ShouldSetEnabled(idx, false, sc.Shadow())) return;
            }
        } else if constexpr (std::is_same_v<Fn, decltype(fwd.glVertexAttribDivisor)>) {
            if (fn == fwd.glVertexAttribDivisor) {
                auto [idx, div] = std::tuple(args...);
                if (!sc.vao_attribs.ShouldSetDivisor(idx, div, sc.Shadow())) return;
            }
        }
        fn(args...);
        BumpForwarded();
    }

    template <typename Fn, typename... Args>
    void FwdLiveUnchecked(Fn fn, Args... args) noexcept {
        if (!fn) return;
        auto& sc = CurrentStateCache();
        if constexpr (std::is_same_v<Fn, decltype(fwd.glUniform1i)>) {
            if (fn == fwd.glUniform1i) {
                auto [loc, v0] = std::tuple(args...);
                if (!sc.uniforms.ShouldSet(sc.BoundProgramGuest(), sc.HasKnownProgram(),
                                           loc, Win32UniformCache::kTagInt, 1, false, 1, &v0)) return;
            }
        } else if constexpr (std::is_same_v<Fn, decltype(fwd.glUniform1f)>) {
            if (fn == fwd.glUniform1f) {
                auto [loc, v0] = std::tuple(args...);
                if (!sc.uniforms.ShouldSet(sc.BoundProgramGuest(), sc.HasKnownProgram(),
                                           loc, Win32UniformCache::kTagFloat, 1, false, 1, &v0)) return;
            }
        } else if constexpr (std::is_same_v<Fn, decltype(fwd.glUniform2f)>) {
            if (fn == fwd.glUniform2f) {
                auto [loc, a, b] = std::tuple(args...);
                const float v[2] = {a, b};
                if (!sc.uniforms.ShouldSet(sc.BoundProgramGuest(), sc.HasKnownProgram(),
                                           loc, Win32UniformCache::kTagFloat, 2, false, 1, v)) return;
            }
        } else if constexpr (std::is_same_v<Fn, decltype(fwd.glUniform3f)>) {
            if (fn == fwd.glUniform3f) {
                auto [loc, a, b, c] = std::tuple(args...);
                const float v[3] = {a, b, c};
                if (!sc.uniforms.ShouldSet(sc.BoundProgramGuest(), sc.HasKnownProgram(),
                                           loc, Win32UniformCache::kTagFloat, 3, false, 1, v)) return;
            }
        } else if constexpr (std::is_same_v<Fn, decltype(fwd.glUniform4f)>) {
            if (fn == fwd.glUniform4f) {
                auto [loc, a, b, c, d] = std::tuple(args...);
                const float v[4] = {a, b, c, d};
                if (!sc.uniforms.ShouldSet(sc.BoundProgramGuest(), sc.HasKnownProgram(),
                                           loc, Win32UniformCache::kTagFloat, 4, false, 1, v)) return;
            }
        } else if constexpr (std::is_same_v<Fn, decltype(fwd.glBufferData)>) {
            if (fn == fwd.glBufferData && IsPrimaryLiveOnCurrentThreadFast()) {
                auto [t, sz, d, u] = std::tuple(args...);
                buf_streamer.BufferData(fwd, t, sc.BoundBufferGuest(t), sz, d, u);
                BumpForwarded();
                return;
            }
        } else if constexpr (std::is_same_v<Fn, decltype(fwd.glBufferSubData)>) {
            if (fn == fwd.glBufferSubData && IsPrimaryLiveOnCurrentThreadFast()) {
                auto [t, o, sz, d] = std::tuple(args...);
                buf_streamer.BufferSubData(fwd, t, sc.BoundBufferGuest(t), o, sz, d);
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
    void MapSync(std::uint64_t g, void* h) { syncs_.Set(g, h); }
    [[nodiscard]] void* FindSync(std::uint64_t g) const noexcept { return syncs_.Find(g); }
    void* EraseSync(std::uint64_t g) noexcept { return syncs_.Take(g); }

    void QueueDeferredDeleteSync(std::uint64_t guest_sync) {
        if (guest_sync != 0 && fwd.loaded) deferred_deletes_.Push({Win32DeferredDeleteItem::Kind::Sync, GlObjectKind::Buffer, guest_sync});
    }

    void DrainDeferredDeletes() {
        if (!IsPrimaryLiveOnCurrentThreadFast() || !deferred_deletes_.HasPending()) return;
        std::vector<Win32DeferredDeleteItem> batch;
        deferred_deletes_.TakeAll(batch);
        for (const auto& d : batch) {
            if (d.kind == Win32DeferredDeleteItem::Kind::Shader) DeleteShaderLive(static_cast<std::uint32_t>(d.guest_id));
            else if (d.kind == Win32DeferredDeleteItem::Kind::Program) DeleteProgramLive(static_cast<std::uint32_t>(d.guest_id));
            else if (d.kind == Win32DeferredDeleteItem::Kind::Object) { const auto id = static_cast<std::uint32_t>(d.guest_id); DeleteObjectsLive(d.obj_kind, 1, &id); }
            else if (d.kind == Win32DeferredDeleteItem::Kind::Sync) { if (void* h = EraseSync(d.guest_id); h && fwd.ext.glDeleteSync) { fwd.ext.glDeleteSync(h); BumpForwarded(); } }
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
        if (IsPrimaryLiveOnCurrentThreadFast()) { DeleteShaderLive(guest_id); return; }
        if (guest_id != 0 && fwd.loaded) {
            deferred_deletes_.Push({Win32DeferredDeleteItem::Kind::Shader, GlObjectKind::Buffer, guest_id});
            return;
        }
        if (id_pool) id_pool->CompleteDelete(GlIdNamespace::ShaderProgram, guest_id);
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
        if (!IsLiveOnCurrentThreadFast()) return false;
        return (IsPrimaryLiveOnCurrentThreadFast() && shader_cache.TryGetShaderivDeferred(g, p, o)) || TryQueryShader(g, fwd.glGetShaderiv, p, o);
    }
    bool TryGetShaderInfoLog(std::uint32_t g, char* o, std::int32_t m, std::int32_t* l) const noexcept { return TryQueryShader(g, fwd.glGetShaderInfoLog, m, l, o); }
    void CreateProgram(std::uint32_t g) {
        if (!IsLiveOnCurrentThreadFast() || !fwd.glCreateProgram) return;
        DrainDeferredDeletes();
        if (const std::uint32_t h = fwd.glCreateProgram(); h != 0) programs_.Set(g, h);
        CurrentStateCache().InvalidateProgram(g);
        if (IsPrimaryLiveOnCurrentThreadFast()) {
            loc_cache.InvalidateProgram(g);
            secondary_ctx.NotifyPrimaryObjectRecycled();
        }
        BumpForwarded();
    }
    void DeleteProgram(std::uint32_t g) {
        if (IsPrimaryLiveOnCurrentThreadFast()) { DeleteProgramLive(g); return; }
        if (IsSecondaryLiveOnCurrentThreadFast()) CurrentStateCache().InvalidateProgram(g);
        if (g != 0 && fwd.loaded) {
            deferred_deletes_.Push({Win32DeferredDeleteItem::Kind::Program, GlObjectKind::Buffer, g});
            return;
        }
        if (id_pool) id_pool->CompleteDelete(GlIdNamespace::ShaderProgram, g);
    }
    bool TryIsProgram(std::uint32_t g, bool& o) const noexcept { return TryIsHandle(programs_, fwd.glIsProgram, g, o); }
    void AttachShader(std::uint32_t p, std::uint32_t s) {
        if (!IsLiveOnCurrentThreadFast() || !fwd.glAttachShader) return;
        const std::uint32_t ph = programs_.Find(p), sh = shaders_.Find(s);
        if (ph != 0 && sh != 0) { if (IsPrimaryLiveOnCurrentThreadFast()) shader_cache.OnAttachShader(p, s); fwd.glAttachShader(ph, sh); BumpForwarded(); }
    }
    void DetachShader(std::uint32_t p, std::uint32_t s) noexcept {
        if (!IsLiveOnCurrentThreadFast() || !fwd.glDetachShader) return;
        if (IsPrimaryLiveOnCurrentThreadFast()) shader_cache.OnDetachShader(p, s);
        const std::uint32_t ph = programs_.Find(p), sh = shaders_.Find(s);
        if (ph != 0 && sh != 0) { fwd.glDetachShader(ph, sh); BumpForwarded(); }
    }
    void BindAttribLocation(std::uint32_t p, std::uint32_t i, std::string_view n) {
        if (!IsLiveOnCurrentThreadFast() || !fwd.glBindAttribLocation) return;
        const std::uint32_t ph = programs_.Find(p);
        if (ph == 0) return;
        if (IsPrimaryLiveOnCurrentThreadFast()) shader_cache.OnBindAttribLocation(p, i, n);
        ProgramLocationCache::WithCStr(n, [&](const char* cstr) noexcept { fwd.glBindAttribLocation(ph, i, cstr); });
        BumpForwarded();
    }
    void UseProgramLive(std::uint32_t p) noexcept {
        BumpCounter(live_use_programs);
        if (!fwd.glUseProgram) return;
        const std::uint32_t ph = (p == 0) ? 0U : programs_.Find(p);
        if ((p != 0 && ph == 0) || !CurrentStateCache().ShouldBindProgram(p, ph)) return;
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
        // Clear any stale per-context cached parameters/bindings/flags for recycled guest IDs.
        CurrentStateCache().InvalidateObjects(k, n, guest_ids);
        if (IsPrimaryLiveOnCurrentThreadFast()) secondary_ctx.NotifyPrimaryObjectRecycled();
        BumpForwarded();
    }

    [[nodiscard]] static constexpr bool IsNonSharedContainerObject(GlObjectKind k) noexcept {
        return k == GlObjectKind::Framebuffer || k == GlObjectKind::VertexArray || k == GlObjectKind::Query;
    }

    void DeleteObjects(GlObjectKind k, std::int32_t n, const std::uint32_t* guest_ids) {
        if (n <= 0 || !guest_ids) return;
        if (IsPrimaryLiveOnCurrentThreadFast()) { DeleteObjectsLive(k, n, guest_ids); return; }
        if (IsSecondaryLiveOnCurrentThreadFast()) {
            CurrentStateCache().InvalidateObjects(k, n, guest_ids);
            // Non-shared container objects (FBO/VAO/Query) are context-local: delete on owning secondary thread.
            if (IsNonSharedContainerObject(k)) { DeleteObjectsHostOnly(k, n, guest_ids, false); return; }
        }
        if (fwd.loaded) {
            deferred_deletes_.PushObjects(k, n, guest_ids);
            return;
        }
        RecycleObjects(k, n, guest_ids);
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
        auto& sc = CurrentStateCache();
        const bool want = sc.ShouldEnableFramebufferSrgbForDrawFbo();
        if (want == sc.IsFramebufferSrgbEnabled()) return;
        if (want && fwd.glEnable) fwd.glEnable(0x8DB9U);
        else if (!want && fwd.glDisable) fwd.glDisable(0x8DB9U);
        sc.SetFramebufferSrgbEnabled(want);
    }

    void BindObjectLive(GlObjectKind k, std::uint32_t target, std::uint32_t guest_id) noexcept {
        const std::uint32_t host_id = (guest_id == 0) ? 0U : FindObject(k, guest_id);
        if (guest_id != 0 && host_id == 0) return;
        const bool is_primary = IsPrimaryLiveOnCurrentThreadFast();
        auto& sc = is_primary ? state_cache : CurrentStateCache();
        const std::uint32_t actual_host =
            (k == GlObjectKind::VertexArray && guest_id == 0 && is_primary && needs_default_vao && default_vao != 0)
                ? default_vao : host_id;
        if (!sc.ShouldBindObject(k, target, guest_id, actual_host)) return;
        if (k == GlObjectKind::Buffer && fwd.glBindBuffer) {
            if (is_primary && target == 0x8F36U) buf_streamer.OnBindCopyReadBuffer(actual_host);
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
    void RecycleObjects(GlObjectKind k, std::int32_t n, const std::uint32_t* guest_ids) noexcept {
        if (!id_pool || n <= 0 || !guest_ids) return;
        const auto ns = ToGlIdNamespace(k);
        for (std::int32_t i = 0; i < n; ++i) id_pool->CompleteDelete(ns, guest_ids[i]);
    }
    void DeleteShaderLive(std::uint32_t guest_id) {
        shader_cache.OnDeleteShader(guest_id); shader_types_.Erase(guest_id);
        if (const std::uint32_t h = shaders_.Take(guest_id); h != 0 && fwd.glDeleteShader) { fwd.glDeleteShader(h); BumpForwarded(); }
        if (id_pool) id_pool->CompleteDelete(GlIdNamespace::ShaderProgram, guest_id);
    }
    void DeleteProgramLive(std::uint32_t g) {
        state_cache.InvalidateProgram(g); loc_cache.InvalidateProgram(g); shader_cache.OnDeleteProgram(g);
        secondary_ctx.NotifyPrimaryObjectRecycled();
        if (const std::uint32_t h = programs_.Take(g); h != 0 && fwd.glDeleteProgram) { fwd.glDeleteProgram(h); BumpForwarded(); }
        if (id_pool) id_pool->CompleteDelete(GlIdNamespace::ShaderProgram, g);
    }
    void DeleteObjectsLive(GlObjectKind k, std::int32_t n, const std::uint32_t* guest_ids) {
        if (k == GlObjectKind::Texture) { ui_font_mip.OnDeleteTextures(n, guest_ids); for (std::int32_t i = 0; i < n; ++i) astc_tex_mode.Erase(guest_ids[i]); }
        state_cache.InvalidateObjects(k, n, guest_ids);
        secondary_ctx.NotifyPrimaryObjectRecycled();
        DeleteObjectsHostOnly(k, n, guest_ids, true);
    }
    void DeleteObjectsHostOnly(GlObjectKind k, std::int32_t n, const std::uint32_t* guest_ids, bool is_primary) {
        auto& tbl = obj_tables_[static_cast<std::size_t>(k)];
        std::uint32_t stack_ids[16]{};
        std::vector<std::uint32_t> heap_ids;
        std::int32_t cnt = 0;
        for (std::int32_t i = 0; i < n; ++i) {
            const std::uint32_t h = tbl.Take(guest_ids[i]);
            if (is_primary && k == GlObjectKind::Buffer) buf_streamer.OnDeleteBuffer(guest_ids[i], h);
            if (h == 0) continue;
            if (cnt < 16 && heap_ids.empty()) stack_ids[cnt++] = h;
            else { if (heap_ids.empty()) heap_ids.assign(stack_ids, stack_ids + cnt); heap_ids.push_back(h); ++cnt; }
        }
        if (cnt > 0) {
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
        // Only recycle guest IDs AFTER host deletion has completed.
        RecycleObjects(k, n, guest_ids);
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
        const bool is_primary = IsPrimaryLiveOnCurrentThreadFast();
        if (is_primary && (is_uniform ? loc_cache.TryFindUniform(p, n, out) : loc_cache.TryFindAttrib(p, n, out))) return true;
        const std::uint32_t ph = programs_.Find(p);
        if (ph == 0) return false;
        out = ProgramLocationCache::WithCStr(n, [&](const char* cstr) noexcept { return fn(ph, cstr); });
        if (is_primary) { if (is_uniform) loc_cache.StoreUniform(p, n, out); else loc_cache.StoreAttrib(p, n, out); }
        BumpForwarded();
        return true;
    }

    DenseHandleTable shaders_, shader_types_, programs_;
    std::array<DenseHandleTable, 7> obj_tables_;
    Win32SyncHandleMap syncs_;
    Win32DeferredDeleteQueue deferred_deletes_;
};

} // namespace nemc::thunk::graphics::detail

#endif // _WIN32
