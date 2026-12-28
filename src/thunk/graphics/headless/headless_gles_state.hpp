// SPDX-License-Identifier: Apache-2.0
// Private headless GLES 3.0 object, rasterizer, sync & delegated program state helper.
#pragma once

#include "nemc/thunk/graphics_backend.hpp"
#include "thunk/graphics/headless/gl_guest_id_pool.hpp"
#include "thunk/graphics/headless/headless_gles_caps.hpp"
#include "thunk/graphics/headless/headless_program_state.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_set>

namespace nemc::thunk::graphics::detail {

class HeadlessGlesState {
public:
    HeadlessGlesState(std::uint32_t width, std::uint32_t height,
                      std::shared_ptr<GlGuestIdPool> shared_id_pool = nullptr)
        : extensions_joined_(JoinGles3Extensions()),
          immediate_recycle_(shared_id_pool == nullptr),
          id_pool_(shared_id_pool ? std::move(shared_id_pool) : std::make_shared<GlGuestIdPool>()) {
        viewport_ = {0, 0, static_cast<std::int32_t>(width), static_cast<std::int32_t>(height)};
        scissor_ = viewport_;
    }

    const char* GetString(std::uint32_t name) const noexcept {
        switch (name) {
            case 0x1F00: return "NEMC-Dev-Runner";
            case 0x1F01: return "NEMC GLES 3.0";
            case 0x1F02: return "OpenGL ES 3.0 NEMC-Dev-Runner";
            case 0x8B8C: return "OpenGL ES GLSL ES 3.00";
            case 0x1F03: return extensions_joined_.c_str();
            default: return "";
        }
    }
    const char* GetStringi(std::uint32_t name, std::uint32_t index) const noexcept {
        return (name == 0x1F03 && index < std::size(kGles3Extensions)) ? kGles3Extensions[index] : "";
    }

    std::size_t GetIntegerv(std::uint32_t pname, std::int32_t* out, std::size_t cap) const noexcept {
        if (!out || cap == 0) return 0;
        if (const std::size_t n = QueryStaticGles3Integer(pname, out, cap); n > 0) return n;
        switch (pname) {
            case 0x0BA2: return CopyArr(viewport_, out, cap);
            case 0x0C10: return CopyArr(scissor_, out, cap);
            case 0x8B8D: out[0] = static_cast<std::int32_t>(current_program_.load(std::memory_order_relaxed)); return 1;
            case 0x8CA6: out[0] = static_cast<std::int32_t>(bound_framebuffer_.load(std::memory_order_relaxed)); return 1;
            case 0x8CAA: out[0] = static_cast<std::int32_t>(bound_read_framebuffer_.load(std::memory_order_relaxed)); return 1;
            case 0x8CA7: out[0] = static_cast<std::int32_t>(bound_renderbuffer_.load(std::memory_order_relaxed)); return 1;
            case 0x8894: out[0] = static_cast<std::int32_t>(bound_array_buffer_.load(std::memory_order_relaxed)); return 1;
            case 0x8895: out[0] = static_cast<std::int32_t>(bound_element_buffer_.load(std::memory_order_relaxed)); return 1;
            case 0x8A28: out[0] = static_cast<std::int32_t>(bound_uniform_buffer_.load(std::memory_order_relaxed)); return 1;
            case 0x88EF: out[0] = static_cast<std::int32_t>(bound_unpack_buffer_.load(std::memory_order_relaxed)); return 1;
            case 0x8069: out[0] = static_cast<std::int32_t>(bound_texture_2d_[ActiveTexUnit()].load(std::memory_order_relaxed)); return 1;
            case 0x8514: out[0] = static_cast<std::int32_t>(bound_texture_cube_[ActiveTexUnit()].load(std::memory_order_relaxed)); return 1;
            case 0x806A: out[0] = static_cast<std::int32_t>(bound_texture_3d_[ActiveTexUnit()].load(std::memory_order_relaxed)); return 1;
            case 0x8C1D: out[0] = static_cast<std::int32_t>(bound_texture_2d_array_[ActiveTexUnit()].load(std::memory_order_relaxed)); return 1;
            case 0x85B5: out[0] = static_cast<std::int32_t>(bound_vao_.load(std::memory_order_relaxed)); return 1;
            case 0x84E0: out[0] = static_cast<std::int32_t>(active_texture_.load(std::memory_order_relaxed)); return 1;
            case 0x0CF5: out[0] = unpack_alignment_; return 1;
            case 0x0D05: out[0] = pack_alignment_; return 1;
            case 0x80C9: out[0] = static_cast<std::int32_t>(blend_src_rgb_); return 1;
            case 0x80C8: out[0] = static_cast<std::int32_t>(blend_dst_rgb_); return 1;
            case 0x80CB: out[0] = static_cast<std::int32_t>(blend_src_alpha_); return 1;
            case 0x80CA: out[0] = static_cast<std::int32_t>(blend_dst_alpha_); return 1;
            case 0x8009: out[0] = static_cast<std::int32_t>(blend_eq_rgb_); return 1;
            case 0x883D: out[0] = static_cast<std::int32_t>(blend_eq_alpha_); return 1;
            case 0x0B74: out[0] = static_cast<std::int32_t>(depth_func_); return 1;
            case 0x0B45: out[0] = static_cast<std::int32_t>(cull_face_mode_); return 1;
            case 0x0B46: out[0] = static_cast<std::int32_t>(front_face_); return 1;
            case 0x0B92: out[0] = static_cast<std::int32_t>(stencil_func_); return 1;
            case 0x0B97: out[0] = stencil_ref_; return 1;
            case 0x0B93: out[0] = static_cast<std::int32_t>(stencil_val_mask_); return 1;
            case 0x0B98: out[0] = static_cast<std::int32_t>(stencil_write_mask_); return 1;
            default: out[0] = 0; return 1;
        }
    }
    std::size_t GetFloatv(std::uint32_t pname, float* out, std::size_t cap) const noexcept {
        if (!out || cap == 0) return 0;
        if (pname == 0x0C22) return CopyArr(clear_color_, out, cap);
        if (pname == 0x0B73) { out[0] = clear_depth_; return 1; }
        if (pname == 0x0B70) { out[0] = depth_range_[0]; if (cap > 1) { out[1] = depth_range_[1]; return 2; } return 1; }
        if (pname == 0x846D) { out[0] = 1.0f; if (cap > 1) { out[1] = 64.0f; return 2; } return 1; }
        if (pname == 0x846E) { out[0] = 1.0f; if (cap > 1) { out[1] = 16.0f; return 2; } return 1; }
        if (pname == 0x84FF) { out[0] = 16.0f; return 1; }
        if (pname == 0x84FD) { out[0] = 2.0f; return 1; }
        std::array<std::int32_t, 4> iv{};
        const std::size_t n = GetIntegerv(pname, iv.data(), std::min<std::size_t>(cap, 4));
        for (std::size_t i = 0; i < n; ++i) out[i] = static_cast<float>(iv[i]);
        return n;
    }
    std::size_t GetBooleanv(std::uint32_t pname, std::uint8_t* out, std::size_t cap) const noexcept {
        if (!out || cap == 0) return 0;
        if (pname == 0x0C23) return CopyArr(color_mask_, out, cap);
        if (pname == 0x0B72) { out[0] = depth_mask_ ? 1U : 0U; return 1; }
        if (pname == 0x8DFA) { out[0] = 1U; return 1; }
        out[0] = enabled_caps_.contains(pname) ? 1U : 0U;
        return 1;
    }
    void GetShaderPrecisionFormat(std::uint32_t pt, std::int32_t* r, std::int32_t* p) const noexcept { QueryGles3ShaderPrecision(pt, r, p); }
    void GetInternalformativ(std::uint32_t pn, std::int32_t bs, std::int32_t* p) const noexcept { QueryGles3Internalformat(pn, bs, p); }

    void BindShadow(GlShadowState* s) noexcept { shadow_.store(s, std::memory_order_release); if (s) s->Init(); }
    void ResetShadow() noexcept { if (auto* s = shadow_.load(std::memory_order_acquire)) s->ResetState(); }
    [[nodiscard]] std::uint64_t ShadowElidedCalls() const noexcept { auto* s = shadow_.load(std::memory_order_acquire); return s ? s->ReadElidedTotalAtomic() : 0ULL; }

    void SetViewport(std::int32_t x, std::int32_t y, std::int32_t w, std::int32_t h) noexcept { viewport_ = {x, y, w, h}; if (auto* s = shadow_.load(std::memory_order_acquire)) s->SetViewport(x, y, w, h); }
    void SetScissor(std::int32_t x, std::int32_t y, std::int32_t w, std::int32_t h) noexcept { scissor_ = {x, y, w, h}; if (auto* s = shadow_.load(std::memory_order_acquire)) s->SetScissor(x, y, w, h); }
    void InvalidateViewportShadow() noexcept { if (auto* s = shadow_.load(std::memory_order_acquire)) s->InvalidateViewportAndScissor(); }
    void SetClearColor(float r, float g, float b, float a) noexcept { clear_color_ = {r, g, b, a}; }
    void SetClearDepth(float d) noexcept { clear_depth_ = d; }
    void SetDepthRange(float n, float f) noexcept { depth_range_ = {n, f}; }
    void SetColorMask(bool r, bool g, bool b, bool a) noexcept { color_mask_ = {r ? 1U : 0U, g ? 1U : 0U, b ? 1U : 0U, a ? 1U : 0U}; if (auto* s = shadow_.load(std::memory_order_acquire)) s->SetColorMask(r, g, b, a); }
    void SetDepthMask(bool f) noexcept { depth_mask_ = f; if (auto* s = shadow_.load(std::memory_order_acquire)) s->SetDepthMask(f); }
    void SetPixelStorei(std::uint32_t pname, std::int32_t v) noexcept {
        if (pname == 0x0CF5U) unpack_alignment_ = v;
        else if (pname == 0x0D05U) pack_alignment_ = v;
    }
    void Enable(std::uint32_t cap) { enabled_caps_.insert(cap); if (auto* s = shadow_.load(std::memory_order_acquire)) s->SetCap(cap, true); }
    void Disable(std::uint32_t cap) { enabled_caps_.erase(cap); if (auto* s = shadow_.load(std::memory_order_acquire)) s->SetCap(cap, false); }
    bool IsEnabled(std::uint32_t cap) const noexcept { return enabled_caps_.contains(cap); }
    void SetActiveTexture(std::uint32_t unit) noexcept { active_texture_.store(unit, std::memory_order_relaxed); if (auto* s = shadow_.load(std::memory_order_acquire)) s->SetActiveTexture(unit); }
    void SetBlendFunc(std::uint32_t sr, std::uint32_t dr, std::uint32_t sa, std::uint32_t da) noexcept {
        blend_src_rgb_ = sr; blend_dst_rgb_ = dr; blend_src_alpha_ = sa; blend_dst_alpha_ = da;
        if (auto* s = shadow_.load(std::memory_order_acquire)) s->SetBlendFunc(sr, dr, sa, da);
    }
    void SetBlendEquation(std::uint32_t mr, std::uint32_t ma) noexcept {
        blend_eq_rgb_ = mr; blend_eq_alpha_ = ma;
        if (auto* s = shadow_.load(std::memory_order_acquire)) s->SetBlendEq(mr, ma);
    }
    void SetDepthFunc(std::uint32_t f) noexcept { depth_func_ = f; if (auto* s = shadow_.load(std::memory_order_acquire)) s->SetDepthFunc(f); }
    void SetCullFace(std::uint32_t m) noexcept { cull_face_mode_ = m; if (auto* s = shadow_.load(std::memory_order_acquire)) s->SetCullFace(m); }
    void SetFrontFace(std::uint32_t m) noexcept { front_face_ = m; if (auto* s = shadow_.load(std::memory_order_acquire)) s->SetFrontFace(m); }
    void BindSampler(std::uint32_t unit, std::uint32_t id) noexcept { if (auto* s = shadow_.load(std::memory_order_acquire)) s->SetBoundSampler(unit, id); }
    void SetAttribEnabled(std::uint32_t idx, bool en) noexcept { if (auto* s = shadow_.load(std::memory_order_acquire)) s->SetAttribEnabled(idx, en); }
    void SetAttribPointer(std::uint32_t idx, std::int32_t sz, std::uint32_t ty, std::uint32_t nk, std::int32_t stride, std::uint64_t ptr) noexcept {
        if (auto* s = shadow_.load(std::memory_order_acquire)) {
            const std::uint32_t ab = bound_array_buffer_.load(std::memory_order_relaxed);
            if (ab != 0) s->SetAttribPointer(idx, ab, sz, ty, nk, stride, ptr);
            else if (idx < kGlShadowMaxAttribs) s->attrib_ptr_valid &= ~(1U << idx);
        }
    }
    void SetAttribDivisor(std::uint32_t idx, std::uint32_t div) noexcept { if (auto* s = shadow_.load(std::memory_order_acquire)) s->SetAttribDivisor(idx, div); }
    void SetStencilFunc(std::uint32_t f, std::int32_t r, std::uint32_t m) noexcept {
        stencil_func_ = f; stencil_ref_ = r; stencil_val_mask_ = m;
    }
    void SetStencilMask(std::uint32_t m) noexcept { stencil_write_mask_ = m; }
    [[nodiscard]] bool HasUnpackBufferBound() const noexcept { return bound_unpack_buffer_.load(std::memory_order_relaxed) != 0; }

    // Delegated shader, program & UBO reflection API.
    std::uint32_t CreateShader(std::uint32_t ty, GraphicsStats& s) {
        return progs_.CreateShader(id_pool_->Allocate(GlIdNamespace::ShaderProgram), ty, s);
    }
    void DeleteShader(std::uint32_t sh) {
        if (!progs_.IsShader(sh)) return;
        progs_.DeleteShader(sh);
        if (immediate_recycle_) id_pool_->DeleteImmediate(GlIdNamespace::ShaderProgram, sh);
    }
    bool IsShader(std::uint32_t sh) const noexcept { return progs_.IsShader(sh); }
    void ShaderSource(std::uint32_t sh, std::string_view src) { progs_.ShaderSource(sh, src); }
    void CompileShader(std::uint32_t sh, GraphicsStats& s) { progs_.CompileShader(sh, s); }
    void GetShaderiv(std::uint32_t sh, std::uint32_t pn, std::int32_t* o) const noexcept { progs_.GetShaderiv(sh, pn, o); }
    std::uint32_t CreateProgram(GraphicsStats& s) {
        return progs_.CreateProgram(id_pool_->Allocate(GlIdNamespace::ShaderProgram), s);
    }
    void DeleteProgram(std::uint32_t p) {
        if (!progs_.IsProgram(p)) return;
        progs_.DeleteProgram(p);
        if (auto* s = shadow_.load(std::memory_order_acquire)) s->InvalidateProgram(p);
        if (immediate_recycle_) id_pool_->DeleteImmediate(GlIdNamespace::ShaderProgram, p);
    }
    bool IsProgram(std::uint32_t p) const noexcept { return progs_.IsProgram(p); }
    void AttachShader(std::uint32_t p, std::uint32_t sh) { progs_.AttachShader(p, sh); }
    void DetachShader(std::uint32_t p, std::uint32_t sh) { progs_.DetachShader(p, sh); }
    void BindAttribLocation(std::uint32_t p, std::uint32_t idx, std::string_view n) { progs_.BindAttribLocation(p, idx, n); }
    void LinkProgram(std::uint32_t p, GraphicsStats& s) { progs_.LinkProgram(p, s); if (auto* sh = shadow_.load(std::memory_order_acquire)) sh->InvalidateProgram(p); }
    void UseProgram(std::uint32_t p) noexcept { current_program_.store(p, std::memory_order_relaxed); if (auto* s = shadow_.load(std::memory_order_acquire)) s->SetCurrentProgram(p); }
    void GetProgramiv(std::uint32_t p, std::uint32_t pn, std::int32_t* o) const noexcept { progs_.GetProgramiv(p, pn, o); }
    void GetActiveEntry(std::uint32_t p, bool u, std::uint32_t idx, std::int32_t bs, std::int32_t* l, std::int32_t* sz, std::uint32_t* ty, char* nm) const noexcept {
        progs_.GetActiveEntry(p, u, idx, bs, l, sz, ty, nm);
    }
    std::int32_t GetUniformLocation(std::uint32_t p, std::string_view n) { return progs_.GetUniformLocation(p, n); }
    std::int32_t GetAttribLocation(std::uint32_t p, std::string_view n) { return progs_.GetAttribLocation(p, n); }
    std::uint32_t GetUniformBlockIndex(std::uint32_t p, std::string_view n) const noexcept { return progs_.GetUniformBlockIndex(p, n); }
    void UniformBlockBinding(std::uint32_t p, std::uint32_t bi, std::uint32_t b) noexcept { progs_.UniformBlockBinding(p, bi, b); }
    void GetActiveUniformBlockiv(std::uint32_t p, std::uint32_t bi, std::uint32_t pn, std::int32_t* o) const noexcept { progs_.GetActiveUniformBlockiv(p, bi, pn, o); }
    void GetActiveUniformBlockName(std::uint32_t p, std::uint32_t bi, std::int32_t bs, std::int32_t* l, char* nm) const noexcept {
        progs_.GetActiveUniformBlockName(p, bi, bs, l, nm);
    }

    // Object & sync handles.
    void GenObjects(GlObjectKind kind, std::int32_t n, std::uint32_t* ids, GraphicsStats& stats) {
        if (n <= 0 || !ids) return;
        auto& set = ObjectSet(kind);
        const auto ns = ToGlIdNamespace(kind);
        for (std::int32_t i = 0; i < n; ++i) {
            const std::uint32_t id = id_pool_->Allocate(ns);
            set.insert(id);
            ids[i] = id;
        }
        if (kind == GlObjectKind::Buffer) stats.buffers_generated += static_cast<std::uint64_t>(n);
        else if (kind == GlObjectKind::Texture) stats.textures_generated += static_cast<std::uint64_t>(n);
        else if (kind == GlObjectKind::Framebuffer) stats.framebuffers_generated += static_cast<std::uint64_t>(n);
        else if (kind == GlObjectKind::VertexArray) stats.vaos_generated += static_cast<std::uint64_t>(n);
    }
    void DeleteObjects(GlObjectKind kind, std::int32_t n, const std::uint32_t* ids) {
        if (n <= 0 || !ids) return;
        auto& set = ObjectSet(kind);
        const auto ns = ToGlIdNamespace(kind);
        GlShadowState* sh = shadow_.load(std::memory_order_acquire);
        for (std::int32_t i = 0; i < n; ++i) {
            set.erase(ids[i]);
            if (immediate_recycle_) id_pool_->DeleteImmediate(ns, ids[i]);
            if (!sh) continue;
            if (kind == GlObjectKind::Buffer) sh->InvalidateBuffer(ids[i]);
            else if (kind == GlObjectKind::Texture) sh->InvalidateTexture(ids[i]);
            else if (kind == GlObjectKind::VertexArray) sh->InvalidateVao(ids[i]);
            else if (kind == GlObjectKind::Framebuffer) sh->InvalidateFbo(ids[i]);
            else if (kind == GlObjectKind::Sampler) sh->InvalidateSampler(ids[i]);
        }
    }
    bool IsObject(GlObjectKind kind, std::uint32_t id) const noexcept { return ObjectSetConst(kind).contains(id); }
    void BindObject(GlObjectKind kind, std::uint32_t target, std::uint32_t id) noexcept {
        GlShadowState* sh = shadow_.load(std::memory_order_acquire);
        if (kind == GlObjectKind::Buffer) {
            if (target == 0x8892U) { bound_array_buffer_.store(id, std::memory_order_relaxed); if (sh) sh->SetBoundArrayBuf(id); }
            else if (target == 0x8893U) { bound_element_buffer_.store(id, std::memory_order_relaxed); if (sh) sh->SetBoundElemBuf(id); }
            else if (target == 0x8A11U) { bound_uniform_buffer_.store(id, std::memory_order_relaxed); if (sh) sh->SetBoundUniformBuf(id); }
            else if (target == 0x88ECU) bound_unpack_buffer_.store(id, std::memory_order_relaxed);
        } else if (kind == GlObjectKind::Texture) {
            const std::size_t u = ActiveTexUnit();
            if (target == 0x0DE1U) { bound_texture_2d_[u].store(id, std::memory_order_relaxed); if (sh) sh->SetBoundTex2D(static_cast<std::uint32_t>(u), id); }
            else if (target == 0x8513U) bound_texture_cube_[u].store(id, std::memory_order_relaxed);
            else if (target == 0x806FU) bound_texture_3d_[u].store(id, std::memory_order_relaxed);
            else if (target == 0x8C1AU) bound_texture_2d_array_[u].store(id, std::memory_order_relaxed);
        } else if (kind == GlObjectKind::Framebuffer) {
            if (target == 0x8CA8U) bound_read_framebuffer_.store(id, std::memory_order_relaxed);
            else if (target == 0x8CA9U) bound_framebuffer_.store(id, std::memory_order_relaxed);
            else {
                bound_framebuffer_.store(id, std::memory_order_relaxed);
                bound_read_framebuffer_.store(id, std::memory_order_relaxed);
            }
            if (sh) sh->SetBoundFbo(target, id);
        } else if (kind == GlObjectKind::Renderbuffer) bound_renderbuffer_.store(id, std::memory_order_relaxed);
        else if (kind == GlObjectKind::VertexArray) { bound_vao_.store(id, std::memory_order_relaxed); if (sh) sh->SetBoundVao(id); }
    }

    std::uint64_t FenceSync() { const std::uint64_t h = 0x51C00000ULL + next_sync_id_++; syncs_.insert(h); return h; }
    void DeleteSync(std::uint64_t s) { syncs_.erase(s); }
    bool IsSync(std::uint64_t s) const noexcept { return syncs_.contains(s); }
    void GetSynciv(std::uint64_t s, std::uint32_t pname, std::int32_t buf_size, std::int32_t* len, std::int32_t* vals) const noexcept {
        if (!vals || buf_size <= 0 || !syncs_.contains(s)) { if (len) *len = 0; return; }
        if (pname == 0x9114U) vals[0] = 0x9119;
        else if (pname == 0x9116U) vals[0] = 0x9116;
        else if (pname == 0x9117U) vals[0] = 0x9117;
        else vals[0] = 0;
        if (len) *len = 1;
    }

private:
    template <typename T, std::size_t N>
    static std::size_t CopyArr(const std::array<T, N>& src, T* out, std::size_t cap) noexcept {
        const std::size_t n = std::min<std::size_t>(N, cap);
        for (std::size_t i = 0; i < n; ++i) out[i] = src[i];
        return n;
    }
    std::unordered_set<std::uint32_t>& ObjectSet(GlObjectKind k) { return obj_sets_[static_cast<std::size_t>(k)]; }
    const std::unordered_set<std::uint32_t>& ObjectSetConst(GlObjectKind k) const { return obj_sets_[static_cast<std::size_t>(k)]; }

    std::size_t ActiveTexUnit() const noexcept {
        const std::uint32_t t = active_texture_.load(std::memory_order_relaxed);
        return (t >= 0x84C0U && t < 0x84E0U) ? static_cast<std::size_t>(t - 0x84C0U) : 0U;
    }

    std::atomic<GlShadowState*> shadow_{nullptr};
    std::string extensions_joined_;
    bool immediate_recycle_ = true;
    std::shared_ptr<GlGuestIdPool> id_pool_;
    std::uint64_t next_sync_id_ = 1;
    std::atomic<std::uint32_t> current_program_{0}, bound_array_buffer_{0}, bound_element_buffer_{0};
    std::atomic<std::uint32_t> bound_uniform_buffer_{0}, bound_unpack_buffer_{0};
    std::array<std::atomic<std::uint32_t>, 32> bound_texture_2d_{};
    std::array<std::atomic<std::uint32_t>, 32> bound_texture_cube_{};
    std::array<std::atomic<std::uint32_t>, 32> bound_texture_3d_{};
    std::array<std::atomic<std::uint32_t>, 32> bound_texture_2d_array_{};
    std::atomic<std::uint32_t> bound_framebuffer_{0}, bound_read_framebuffer_{0}, bound_renderbuffer_{0}, bound_vao_{0};
    std::atomic<std::uint32_t> active_texture_{0x84C0U};
    std::int32_t unpack_alignment_ = 4, pack_alignment_ = 4;
    std::uint32_t blend_src_rgb_ = 1, blend_dst_rgb_ = 0, blend_src_alpha_ = 1, blend_dst_alpha_ = 0;
    std::uint32_t blend_eq_rgb_ = 0x8006U, blend_eq_alpha_ = 0x8006U;
    std::uint32_t depth_func_ = 0x0201U, cull_face_mode_ = 0x0405U, front_face_ = 0x0901U;
    std::uint32_t stencil_func_ = 0x0207U, stencil_val_mask_ = 0xFFFFFFFFU, stencil_write_mask_ = 0xFFFFFFFFU;
    std::int32_t stencil_ref_ = 0;
    float clear_depth_ = 1.0f;
    bool depth_mask_ = true;
    std::array<std::int32_t, 4> viewport_{}, scissor_{};
    std::array<float, 4> clear_color_{0.0f, 0.0f, 0.0f, 1.0f};
    std::array<float, 2> depth_range_{0.0f, 1.0f};
    std::array<std::uint8_t, 4> color_mask_{1, 1, 1, 1};
    std::unordered_set<std::uint32_t> enabled_caps_;
    HeadlessProgramStore progs_;
    std::array<std::unordered_set<std::uint32_t>, 7> obj_sets_;
    std::unordered_set<std::uint64_t> syncs_;
};

} // namespace nemc::thunk::graphics::detail
