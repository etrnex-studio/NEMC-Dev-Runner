// SPDX-License-Identifier: Apache-2.0
// Per-context render-thread GLES3 state redundancy filter and guest-handle shadow query cache.
#pragma once

#include "nemc/thunk/gl_shadow_state.hpp"
#include "nemc/thunk/graphics_types.hpp"
#include "thunk/graphics/win32/gl/cache/win32_uniform_cache.hpp"
#include "thunk/graphics/win32/gl/cache/win32_vao_attrib_cache.hpp"
#include "thunk/graphics/win32/gl/win32_dense_handles.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>

namespace nemc::thunk::graphics::detail {

// Single-threaded cache owned by the active GL context thread; invalidated on eglMakeCurrent/Delete.
class Win32GlStateCache {
public:
    static constexpr std::size_t kMaxTexUnits = 32;
    static constexpr std::size_t kBufSlotCount = 4; // ARRAY, ELEMENT_ARRAY, UNIFORM, PIXEL_UNPACK
    static constexpr std::size_t kTexTargetCount = 4; // 2D, CUBE, 3D, 2D_ARRAY

    struct BoundSlot { bool known = false; std::uint32_t guest = 0; std::uint32_t host = 0; };

    void BindShadow(GlShadowState* s) noexcept {
        shadow_ = s;
        if (!shadow_) return;
        shadow_->Init();
        if (known_active_tex_) shadow_->SetActiveTexture(active_tex_enum_);
        if (buffers_[0].known) shadow_->SetBoundArrayBuf(buffers_[0].guest);
        if (buffers_[1].known) shadow_->SetBoundElemBuf(buffers_[1].guest);
        if (buffers_[2].known) shadow_->SetBoundUniformBuf(buffers_[2].guest);
        if (program_.known) shadow_->SetCurrentProgram(program_.guest);
        if (vao_.known) shadow_->SetBoundVao(vao_.guest);
        if (draw_fbo_.known) shadow_->SetBoundFbo(0x8CA9U, draw_fbo_.guest);
        if (read_fbo_.known) shadow_->SetBoundFbo(0x8CA8U, read_fbo_.guest);
        if (known_viewport_) shadow_->SetViewport(viewport_[0], viewport_[1], viewport_[2], viewport_[3]);
        if (known_scissor_) shadow_->SetScissor(scissor_[0], scissor_[1], scissor_[2], scissor_[3]);
        if (known_blend_func_) shadow_->SetBlendFunc(blend_func_[0], blend_func_[1], blend_func_[2], blend_func_[3]);
        if (known_blend_eq_) shadow_->SetBlendEq(blend_eq_[0], blend_eq_[1]);
        if (known_depth_mask_) shadow_->SetDepthMask(depth_mask_);
        if (known_depth_func_) shadow_->SetDepthFunc(depth_func_);
        if (known_color_mask_) shadow_->SetColorMask(color_mask_[0] != 0, color_mask_[1] != 0, color_mask_[2] != 0, color_mask_[3] != 0);
        if (known_cull_face_) shadow_->SetCullFace(cull_face_);
        if (known_front_face_) shadow_->SetFrontFace(front_face_);
        shadow_->cap_bits_valid = known_caps_mask_;
        shadow_->cap_bits_state = enabled_caps_mask_;
        for (std::uint32_t u = 0; u < kMaxTexUnits; ++u) {
            if (textures_[u][0].known) shadow_->SetBoundTex2D(u, textures_[u][0].guest);
            if (samplers_[u].known) shadow_->SetBoundSampler(u, samplers_[u].guest);
        }
        vao_attribs.SyncToShadow(shadow_);
    }

    void Reset() noexcept {
        program_ = vao_ = draw_fbo_ = read_fbo_ = rbo_ = {};
        known_active_tex_ = false;
        active_tex_enum_ = 0x84C0U;
        buffers_.fill({});
        for (auto& u : textures_) u.fill({});
        samplers_.fill({});
        known_caps_mask_ = enabled_caps_mask_ = 0;
        known_blend_func_ = known_blend_eq_ = known_depth_mask_ = false;
        known_depth_func_ = known_cull_face_ = known_front_face_ = false;
        known_color_mask_ = known_viewport_ = known_scissor_ = fbo_srgb_enabled_ = false;
        tex_is_srgb_.Clear();
        rbo_is_srgb_.Clear();
        fbo_is_srgb_.Clear();
        tex_params_.Clear();
        ext.Reset();
        vao_attribs.Reset();
        uniforms.Reset();
        if (shadow_) shadow_->ResetState();
    }

    // Flushes per-ID caches & object bindings on secondary contexts when primary recycles guest IDs.
    void InvalidateRecycledObjectCaches() noexcept {
        program_ = vao_ = draw_fbo_ = read_fbo_ = rbo_ = {};
        buffers_.fill({});
        for (auto& u : textures_) u.fill({});
        samplers_.fill({});
        tex_is_srgb_.Clear();
        rbo_is_srgb_.Clear();
        fbo_is_srgb_.Clear();
        tex_params_.Clear();
        vao_attribs.Reset();
        uniforms.Reset();
    }

    GlExtRasterStateCache ext;
    Win32VaoAttribCache vao_attribs;
    Win32UniformCache uniforms;

    [[nodiscard]] GlShadowState* Shadow() noexcept { return shadow_; }
    [[nodiscard]] bool HasKnownProgram() const noexcept { return program_.known; }
    [[nodiscard]] std::uint32_t BoundProgramGuest() const noexcept { return program_.known ? program_.guest : 0U; }
    [[nodiscard]] bool HasKnownArrayBuffer() const noexcept { return buffers_[0].known; }
    [[nodiscard]] std::uint32_t BoundArrayBufferGuest() const noexcept { return buffers_[0].known ? buffers_[0].guest : 0U; }
    [[nodiscard]] std::uint32_t BoundBufferGuest(std::uint32_t target) const noexcept {
        const int slot = BufferSlotIndex(target);
        return (slot >= 0 && buffers_[static_cast<std::size_t>(slot)].known)
            ? buffers_[static_cast<std::size_t>(slot)].guest : 0U;
    }

    [[nodiscard]] bool ShouldBindProgram(std::uint32_t guest, std::uint32_t host) noexcept {
        if (!UpdateSlot(program_, guest, host)) return false;
        if (shadow_) shadow_->SetCurrentProgram(guest);
        return true;
    }
    void InvalidateProgram(std::uint32_t guest) noexcept {
        if (program_.known && program_.guest == guest) program_.known = false;
        uniforms.InvalidateProgram(guest);
        if (shadow_) shadow_->InvalidateProgram(guest);
    }
    [[nodiscard]] bool ShouldSetActiveTexture(std::uint32_t tex_enum) noexcept {
        if (!UpdateCached(known_active_tex_, active_tex_enum_, tex_enum)) return false;
        if (shadow_) shadow_->SetActiveTexture(tex_enum);
        return true;
    }

    [[nodiscard]] bool ShouldBindObject(GlObjectKind kind, std::uint32_t target,
                                        std::uint32_t guest, std::uint32_t host) {
        if (kind == GlObjectKind::VertexArray) {
            if (!UpdateSlot(vao_, guest, host)) return false;
            buffers_[1].known = false; // GL_ELEMENT_ARRAY_BUFFER is part of VAO state.
            vao_attribs.OnBindVao(guest, shadow_);
            return true;
        }
        if (kind == GlObjectKind::Buffer) {
            const int slot = BufferSlotIndex(target);
            if (slot < 0) return true;
            if (!UpdateSlot(buffers_[static_cast<std::size_t>(slot)], guest, host)) return false;
            if (shadow_) {
                if (slot == 0) shadow_->SetBoundArrayBuf(guest);
                else if (slot == 1) shadow_->SetBoundElemBuf(guest);
                else if (slot == 2) shadow_->SetBoundUniformBuf(guest);
            }
            return true;
        }
        if (kind == GlObjectKind::Texture) {
            const int tgt = TexTargetIndex(target);
            const std::size_t unit = ActiveTexUnitIndex();
            if (tgt < 0 || !known_active_tex_ || unit >= kMaxTexUnits) return true;
            if (!UpdateSlot(textures_[unit][static_cast<std::size_t>(tgt)], guest, host)) return false;
            if (tgt == 0 && shadow_) shadow_->SetBoundTex2D(static_cast<std::uint32_t>(unit), guest);
            return true;
        }
        if (kind == GlObjectKind::Framebuffer) {
            if (target == 0x8CA8U) {
                if (!UpdateSlot(read_fbo_, guest, host)) return false;
                if (shadow_) shadow_->SetBoundFbo(target, guest);
                return true;
            }
            if (target == 0x8CA9U) {
                if (!UpdateSlot(draw_fbo_, guest, host)) return false;
                if (shadow_) shadow_->SetBoundFbo(target, guest);
                return true;
            }
            if (draw_fbo_.known && read_fbo_.known &&
                draw_fbo_.guest == guest && draw_fbo_.host == host &&
                read_fbo_.guest == guest && read_fbo_.host == host) {
                ++elided_calls_;
                return false;
            }
            draw_fbo_ = {true, guest, host};
            read_fbo_ = {true, guest, host};
            if (shadow_) shadow_->SetBoundFbo(0x8D40U, guest);
            return true;
        }
        if (kind == GlObjectKind::Renderbuffer) return UpdateSlot(rbo_, guest, host);
        return true;
    }

    void InvalidateObjects(GlObjectKind kind, std::int32_t n, const std::uint32_t* guest_ids) noexcept {
        if (n <= 0 || !guest_ids) return;
        for (std::int32_t i = 0; i < n; ++i) {
            const std::uint32_t g = guest_ids[i];
            if (g == 0) continue;
            if (kind == GlObjectKind::Buffer) {
                for (auto& b : buffers_) { if (b.known && b.guest == g) b.known = false; }
                vao_attribs.OnDeleteBuffer(g);
                if (shadow_) shadow_->InvalidateBuffer(g);
            } else if (kind == GlObjectKind::Texture) {
                tex_is_srgb_.Erase(g); tex_params_.Erase(g);
                for (auto& unit : textures_) { for (auto& s : unit) { if (s.known && s.guest == g) s.known = false; } }
                if (shadow_) shadow_->InvalidateTexture(g);
            } else if (kind == GlObjectKind::VertexArray) {
                if (vao_.known && vao_.guest == g) { vao_.known = false; buffers_[1].known = false; }
                vao_attribs.OnDeleteVao(g, shadow_);
            } else if (kind == GlObjectKind::Framebuffer) {
                fbo_is_srgb_.Erase(g);
                if (draw_fbo_.known && draw_fbo_.guest == g) draw_fbo_.known = false;
                if (read_fbo_.known && read_fbo_.guest == g) read_fbo_.known = false;
                if (shadow_) shadow_->InvalidateFbo(g);
            } else if (kind == GlObjectKind::Renderbuffer) {
                rbo_is_srgb_.Erase(g);
                if (rbo_.known && rbo_.guest == g) rbo_.known = false;
            } else if (kind == GlObjectKind::Sampler) {
                for (auto& s : samplers_) { if (s.known && s.guest == g) s.known = false; }
                if (shadow_) shadow_->InvalidateSampler(g);
            }
        }
    }

    void InvalidateUniformBuffer() noexcept { buffers_[2].known = false; if (shadow_) shadow_->InvalidateUniformBuf(); }
    void InvalidateViewportAndScissor() noexcept { known_viewport_ = known_scissor_ = false; if (shadow_) shadow_->InvalidateViewportAndScissor(); }

    // Per-FBO color-attachment-0 sRGB tracking (GL_FRAMEBUFFER_SRGB must NEVER be enabled on FBO 0).
    [[nodiscard]] std::uint32_t BoundTexGuestId(std::uint32_t target) const noexcept {
        const int tgt = TexTargetIndex(target);
        const std::size_t u = ActiveTexUnitIndex();
        if (tgt < 0 || !known_active_tex_ || u >= kMaxTexUnits) return 0;
        const auto& s = textures_[u][static_cast<std::size_t>(tgt)];
        return s.known ? s.guest : 0U;
    }
    void SetBoundTextureSrgb(std::uint32_t target, bool is_srgb) { if (const std::uint32_t g = BoundTexGuestId(target); g != 0) tex_is_srgb_.Set(g, is_srgb); }
    [[nodiscard]] bool ShouldSetTexParameteri(std::uint32_t target, std::uint32_t pname, std::int32_t val) {
        const std::uint32_t g = BoundTexGuestId(target);
        if (g != 0 && !tex_params_.ShouldSet(g, pname, val)) { ++elided_calls_; return false; }
        return true;
    }
    [[nodiscard]] bool ShouldSetTexParameterf(std::uint32_t target, std::uint32_t pname, float val) {
        const std::uint32_t g = BoundTexGuestId(target);
        if (g != 0 && !tex_params_.ShouldSetFloat(g, pname, val)) { ++elided_calls_; return false; }
        return true;
    }
    void InvalidateTexParamsById(std::uint32_t guest_id) noexcept { tex_params_.Erase(guest_id); }
    void InvalidateBoundTexParams(std::uint32_t target) noexcept { if (const std::uint32_t g = BoundTexGuestId(target); g != 0) tex_params_.Erase(g); }
    void SetBoundRenderbufferSrgb(bool is_srgb) { if (rbo_.known && rbo_.guest != 0) rbo_is_srgb_.Set(rbo_.guest, is_srgb); }
    void OnFboColor0Attach(std::uint32_t fbo_target, std::uint32_t attachment, bool is_renderbuffer, std::uint32_t obj_guest) {
        if (attachment != 0x8CE0U || (fbo_target != 0x8D40U && fbo_target != 0x8CA9U) || !draw_fbo_.known || draw_fbo_.guest == 0) return;
        fbo_is_srgb_.Set(draw_fbo_.guest, (obj_guest != 0) && (is_renderbuffer ? rbo_is_srgb_.Contains(obj_guest) : tex_is_srgb_.Contains(obj_guest)));
    }
    [[nodiscard]] bool ShouldEnableFramebufferSrgbForDrawFbo() const noexcept { return draw_fbo_.known && draw_fbo_.guest != 0 && fbo_is_srgb_.Contains(draw_fbo_.guest); }
    [[nodiscard]] bool IsFramebufferSrgbEnabled() const noexcept { return fbo_srgb_enabled_; }
    void SetFramebufferSrgbEnabled(bool en) noexcept { fbo_srgb_enabled_ = en; }
    [[nodiscard]] bool ShouldBindSampler(std::uint32_t unit, std::uint32_t guest, std::uint32_t host) noexcept {
        if (unit >= kMaxTexUnits) return true;
        if (!UpdateSlot(samplers_[unit], guest, host)) return false;
        if (shadow_) shadow_->SetBoundSampler(unit, guest);
        return true;
    }

    [[nodiscard]] bool ShouldSetCap(std::uint32_t cap, bool enable) noexcept {
        const std::uint32_t bit = CapBit(cap);
        if (bit == 0) return true;
        if ((known_caps_mask_ & bit) != 0 && (((enabled_caps_mask_ & bit) != 0) == enable)) { ++elided_calls_; return false; }
        known_caps_mask_ |= bit;
        if (enable) enabled_caps_mask_ |= bit; else enabled_caps_mask_ &= ~bit;
        if (shadow_) shadow_->SetCap(cap, enable);
        return true;
    }

    [[nodiscard]] bool TryIsEnabled(std::uint32_t cap, bool& out) const noexcept {
        const std::uint32_t bit = CapBit(cap);
        if (bit == 0 || (known_caps_mask_ & bit) == 0) return false;
        out = (enabled_caps_mask_ & bit) != 0;
        return true;
    }

    [[nodiscard]] bool ShouldSetBlendFunc(std::uint32_t sr, std::uint32_t dr, std::uint32_t sa, std::uint32_t da) noexcept {
        if (!UpdateCached(known_blend_func_, blend_func_, std::array<std::uint32_t, 4>{sr, dr, sa, da})) return false;
        if (shadow_) shadow_->SetBlendFunc(sr, dr, sa, da);
        return true;
    }
    [[nodiscard]] bool ShouldSetBlendEquation(std::uint32_t mr, std::uint32_t ma) noexcept {
        if (!UpdateCached(known_blend_eq_, blend_eq_, std::array<std::uint32_t, 2>{mr, ma})) return false;
        if (shadow_) shadow_->SetBlendEq(mr, ma);
        return true;
    }
    [[nodiscard]] bool ShouldSetDepthMask(bool flag) noexcept {
        if (!UpdateCached(known_depth_mask_, depth_mask_, flag)) return false;
        if (shadow_) shadow_->SetDepthMask(flag);
        return true;
    }
    [[nodiscard]] bool ShouldSetDepthFunc(std::uint32_t f) noexcept {
        if (!UpdateCached(known_depth_func_, depth_func_, f)) return false;
        if (shadow_) shadow_->SetDepthFunc(f);
        return true;
    }
    [[nodiscard]] bool ShouldSetCullFace(std::uint32_t m) noexcept {
        if (!UpdateCached(known_cull_face_, cull_face_, m)) return false;
        if (shadow_) shadow_->SetCullFace(m);
        return true;
    }
    [[nodiscard]] bool ShouldSetFrontFace(std::uint32_t m) noexcept {
        if (!UpdateCached(known_front_face_, front_face_, m)) return false;
        if (shadow_) shadow_->SetFrontFace(m);
        return true;
    }
    [[nodiscard]] bool ShouldSetColorMask(bool r, bool g, bool b, bool a) noexcept {
        if (!UpdateCached(known_color_mask_, color_mask_, std::array<std::uint8_t, 4>{
            static_cast<std::uint8_t>(r ? 1 : 0), static_cast<std::uint8_t>(g ? 1 : 0),
            static_cast<std::uint8_t>(b ? 1 : 0), static_cast<std::uint8_t>(a ? 1 : 0)})) return false;
        if (shadow_) shadow_->SetColorMask(r, g, b, a);
        return true;
    }
    [[nodiscard]] bool ShouldSetViewport(std::int32_t x, std::int32_t y, std::int32_t w, std::int32_t h) noexcept {
        if (!UpdateCached(known_viewport_, viewport_, std::array<std::int32_t, 4>{x, y, w, h})) return false;
        if (shadow_) shadow_->SetViewport(x, y, w, h);
        return true;
    }
    [[nodiscard]] bool ShouldSetScissor(std::int32_t x, std::int32_t y, std::int32_t w, std::int32_t h) noexcept {
        if (!UpdateCached(known_scissor_, scissor_, std::array<std::int32_t, 4>{x, y, w, h})) return false;
        if (shadow_) shadow_->SetScissor(x, y, w, h);
        return true;
    }
    [[nodiscard]] bool HasUnpackBufferBound() const noexcept { return buffers_[3].known && buffers_[3].guest != 0; }

    [[nodiscard]] bool TryGetIntegerv(std::uint32_t pname, std::int32_t* out, std::size_t cap, std::size_t& written) const noexcept {
        if (!out || cap == 0) return false;
        auto w1 = [&](std::int32_t v) noexcept { out[0] = v; written = 1; return true; };
        auto w4 = [&](const std::array<std::int32_t, 4>& a) noexcept {
            const std::size_t n = std::min<std::size_t>(cap, 4);
            for (std::size_t i = 0; i < n; ++i) out[i] = a[i];
            written = n; return true;
        };
        const std::size_t u = ActiveTexUnitIndex();
        switch (pname) {
            case 0x0BA2: return known_viewport_ && w4(viewport_);
            case 0x0C10: return known_scissor_ && w4(scissor_);
            case 0x8B8D: return program_.known && w1(static_cast<std::int32_t>(program_.guest));
            case 0x84E0: return known_active_tex_ && w1(static_cast<std::int32_t>(active_tex_enum_));
            case 0x85B5: return vao_.known && w1(static_cast<std::int32_t>(vao_.guest));
            case 0x8894: return buffers_[0].known && w1(static_cast<std::int32_t>(buffers_[0].guest));
            case 0x8895: return buffers_[1].known && w1(static_cast<std::int32_t>(buffers_[1].guest));
            case 0x8A28: return buffers_[2].known && w1(static_cast<std::int32_t>(buffers_[2].guest));
            case 0x88EF: return buffers_[3].known && w1(static_cast<std::int32_t>(buffers_[3].guest));
            case 0x8CA6: return draw_fbo_.known && w1(static_cast<std::int32_t>(draw_fbo_.guest));
            case 0x8CAA: return read_fbo_.known && w1(static_cast<std::int32_t>(read_fbo_.guest));
            case 0x8CA7: return rbo_.known && w1(static_cast<std::int32_t>(rbo_.guest));
            case 0x8069: return u < kMaxTexUnits && textures_[u][0].known && w1(static_cast<std::int32_t>(textures_[u][0].guest));
            case 0x8514: return u < kMaxTexUnits && textures_[u][1].known && w1(static_cast<std::int32_t>(textures_[u][1].guest));
            case 0x806A: return u < kMaxTexUnits && textures_[u][2].known && w1(static_cast<std::int32_t>(textures_[u][2].guest));
            case 0x8C1D: return u < kMaxTexUnits && textures_[u][3].known && w1(static_cast<std::int32_t>(textures_[u][3].guest));
            case 0x80C9: return known_blend_func_ && w1(static_cast<std::int32_t>(blend_func_[0]));
            case 0x80C8: return known_blend_func_ && w1(static_cast<std::int32_t>(blend_func_[1]));
            case 0x80CB: return known_blend_func_ && w1(static_cast<std::int32_t>(blend_func_[2]));
            case 0x80CA: return known_blend_func_ && w1(static_cast<std::int32_t>(blend_func_[3]));
            case 0x8009: return known_blend_eq_ && w1(static_cast<std::int32_t>(blend_eq_[0]));
            case 0x883D: return known_blend_eq_ && w1(static_cast<std::int32_t>(blend_eq_[1]));
            case 0x0B74: return known_depth_func_ && w1(static_cast<std::int32_t>(depth_func_));
            case 0x0B45: return known_cull_face_ && w1(static_cast<std::int32_t>(cull_face_));
            case 0x0B46: return known_front_face_ && w1(static_cast<std::int32_t>(front_face_));
            default: { std::int32_t ps = 0; return ext.TryGetPixelStorei(pname, ps) && w1(ps); }
        }
    }

    [[nodiscard]] bool TryGetBooleanv(std::uint32_t pname, std::uint8_t* out, std::size_t cap, std::size_t& written) const noexcept {
        if (!out || cap == 0) return false;
        if (pname == 0x0C23 && known_color_mask_) {
            const std::size_t n = std::min<std::size_t>(cap, 4);
            for (std::size_t i = 0; i < n; ++i) out[i] = color_mask_[i];
            written = n; return true;
        }
        if (pname == 0x0B72 && known_depth_mask_) { out[0] = depth_mask_ ? 1U : 0U; written = 1; return true; }
        bool en = false;
        if (TryIsEnabled(pname, en)) { out[0] = en ? 1U : 0U; written = 1; return true; }
        return false;
    }

    [[nodiscard]] std::uint64_t ElidedCalls() const noexcept {
        return elided_calls_ + ext.ElidedCalls() + vao_attribs.ElidedCalls() + uniforms.ElidedCalls() +
               (shadow_ ? shadow_->ReadElidedTotalAtomic() : 0ULL);
    }

private:
    template <typename T>
    bool UpdateCached(bool& known, T& slot, const T& next) noexcept {
        if (known && slot == next) { ++elided_calls_; return false; }
        known = true; slot = next; return true;
    }
    bool UpdateSlot(BoundSlot& slot, std::uint32_t guest, std::uint32_t host) noexcept {
        if (slot.known && slot.guest == guest && slot.host == host) { ++elided_calls_; return false; }
        slot = {true, guest, host}; return true;
    }
    static constexpr int BufferSlotIndex(std::uint32_t target) noexcept {
        return (target == 0x8892U) ? 0 : (target == 0x8893U) ? 1 : (target == 0x8A11U) ? 2 : (target == 0x88ECU) ? 3 : -1;
    }
    static constexpr int TexTargetIndex(std::uint32_t target) noexcept {
        if (target == 0x0DE1U) return 0; // GL_TEXTURE_2D
        if (target == 0x8513U || (target >= 0x8515U && target <= 0x851AU)) return 1; // GL_TEXTURE_CUBE_MAP & faces
        if (target == 0x806FU) return 2; // GL_TEXTURE_3D
        if (target == 0x8C1AU) return 3; // GL_TEXTURE_2D_ARRAY
        return -1;
    }
    static constexpr std::uint32_t CapBit(std::uint32_t cap) noexcept { return static_cast<std::uint32_t>(GlShadowCapMask(cap)); }
    [[nodiscard]] std::size_t ActiveTexUnitIndex() const noexcept {
        return (active_tex_enum_ >= 0x84C0U && active_tex_enum_ < 0x84C0U + kMaxTexUnits)
            ? static_cast<std::size_t>(active_tex_enum_ - 0x84C0U) : kMaxTexUnits;
    }

    GlShadowState* shadow_ = nullptr;
    BoundSlot program_{}, vao_{}, draw_fbo_{}, read_fbo_{}, rbo_{};
    bool known_active_tex_ = false;
    std::uint32_t active_tex_enum_ = 0x84C0U;
    std::array<BoundSlot, kBufSlotCount> buffers_{};
    std::array<std::array<BoundSlot, kTexTargetCount>, kMaxTexUnits> textures_{};
    std::array<BoundSlot, kMaxTexUnits> samplers_{};
    std::uint32_t known_caps_mask_ = 0, enabled_caps_mask_ = 0;
    bool known_blend_func_ = false, known_blend_eq_ = false, known_depth_mask_ = false;
    bool known_depth_func_ = false, known_cull_face_ = false, known_front_face_ = false;
    bool known_color_mask_ = false, known_viewport_ = false, known_scissor_ = false;
    std::array<std::uint32_t, 4> blend_func_{};
    std::array<std::uint32_t, 2> blend_eq_{};
    std::uint32_t depth_func_ = 0, cull_face_ = 0, front_face_ = 0;
    bool depth_mask_ = true;
    std::array<std::uint8_t, 4> color_mask_{1, 1, 1, 1};
    std::array<std::int32_t, 4> viewport_{}, scissor_{};
    bool fbo_srgb_enabled_ = false;
    DenseFlagSet tex_is_srgb_, rbo_is_srgb_, fbo_is_srgb_;
    DenseTexParamCache tex_params_;
    std::uint64_t elided_calls_ = 0;
};

} // namespace nemc::thunk::graphics::detail
