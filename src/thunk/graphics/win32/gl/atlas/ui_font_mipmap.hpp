// SPDX-License-Identifier: Apache-2.0
// Auto-mipmap & sharpened LOD bias tracker for single-level dynamic 2D UI/font texture atlases.
// Strictly excludes FBO-attached, multi-level, and compressed textures; regenerates at most once/frame.
#pragma once

#ifdef _WIN32

#include "thunk/graphics/spike_counters.hpp"
#include "thunk/graphics/win32/gl/win32_dense_handles.hpp"
#include "thunk/graphics/win32/gl/win32_gl_state_cache.hpp"
#include "thunk/graphics/win32/gl/win32_gles_forwarder.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <string_view>
#include <vector>

namespace nemc::thunk::graphics::detail {

class UiFontMipmapTracker {
public:
    static constexpr std::uint32_t kGlTexture2D = 0x0DE1U;
    static constexpr std::uint32_t kGlTextureMinFilter = 0x2801U;
    static constexpr std::uint32_t kGlLinear = 0x2601U;
    static constexpr std::uint32_t kGlLinearMipmapLinear = 0x2703U;
    static constexpr std::uint32_t kGlTextureMaxLevel = 0x813DU;
    static constexpr std::uint32_t kGlTextureLodBias = 0x8501U;
    static constexpr std::uint32_t kGlTextureMaxAnisotropyExt = 0x84FEU;
    static constexpr std::uint32_t kGlMaxTextureMaxAnisotropyExt = 0x84FFU;
    static constexpr float kSharpenLodBias = -0.5f;
    static constexpr float kTargetAnisotropy = 4.0f;
    static constexpr std::int32_t kMaxAutoMipLevel = 3;
    static constexpr std::uint64_t kRegenCooldownFrames = 6ULL;

    [[nodiscard]] static constexpr bool IsDynamicTextAtlasSize(std::int32_t w, std::int32_t h) noexcept {
        return (w == 512 && h == 512) || (w == 1024 && h == 512) ||
               (w == 1024 && h == 1024) || (w == 2048 && h == 1024);
    }

    [[nodiscard]] static constexpr bool IsCandidateFormat(std::int32_t ifmt) noexcept {
        switch (static_cast<std::uint32_t>(ifmt)) {
            case 0x8229U: // GL_R8
            case 0x1903U: // GL_RED
            case 0x1908U: // GL_RGBA
            case 0x8058U: // GL_RGBA8
                return true;
            default:
                return false;
        }
    }

    [[nodiscard]] static constexpr std::int32_t ComputeFullMipLevels(std::int32_t w, std::int32_t h) noexcept {
        std::int32_t m = (w > h) ? w : h;
        std::int32_t levels = 1;
        while (m > 1) { m >>= 1; ++levels; }
        return levels;
    }

    void SetEnabled(bool enabled) noexcept { enabled_.store(enabled, std::memory_order_release); }
    [[nodiscard]] bool IsEnabled() const noexcept { return enabled_.load(std::memory_order_acquire); }

    void ProbeCaps(const Win32GlesForwarder& fwd, bool is_desktop_gl,
                   bool& out_etc2, bool& out_astc_ldr) noexcept {
        supports_lod_bias_ = is_desktop_gl;
        anisotropy_level_ = 1.0f;
        if (!fwd.glGetIntegerv) return;
        if (is_desktop_gl && !out_etc2) {
            std::int32_t maj = 0, min = 0;
            fwd.glGetIntegerv(0x821BU, &maj);
            fwd.glGetIntegerv(0x821CU, &min);
            out_etc2 = (maj > 4) || (maj == 4 && min >= 3);
        }
        if (!fwd.glGetStringi) return;
        std::int32_t ext_n = 0;
        fwd.glGetIntegerv(0x821DU /*GL_NUM_EXTENSIONS*/, &ext_n);
        bool has_aniso = false;
        for (std::int32_t i = 0; i < ext_n; ++i) {
            const auto* s = reinterpret_cast<const char*>(fwd.glGetStringi(0x1F03U, static_cast<std::uint32_t>(i)));
            if (!s) continue;
            const std::string_view ext(s);
            if (is_desktop_gl && ext == "GL_KHR_texture_compression_astc_ldr") {
                out_astc_ldr = true;
            } else if (ext == "GL_EXT_texture_filter_anisotropic" || ext == "GL_ARB_texture_filter_anisotropic") {
                has_aniso = true;
            } else if (ext == "GL_EXT_texture_lod_bias") {
                supports_lod_bias_ = true;
            }
        }
        if (has_aniso && fwd.glGetFloatv) {
            float hw_max = 1.0f;
            fwd.glGetFloatv(kGlMaxTextureMaxAnisotropyExt, &hw_max);
            if (hw_max >= 2.0f) anisotropy_level_ = std::min<float>(kTargetAnisotropy, hw_max);
        }
    }

    void ResetContext() noexcept {
        candidates_.clear();
        linear_filter_set_ = {};
        disqualified_ = {};
        any_dirty_ = false;
        any_cooldown_fallback_ = false;
        frame_id_ = 1;
    }

    void OnTexImage2D(std::uint32_t target, std::uint32_t guest_tex,
                      std::int32_t level, std::int32_t ifmt, std::int32_t w, std::int32_t h) {
        if (target != kGlTexture2D || guest_tex == 0) return;
        if (level > 0) { Disqualify(guest_tex); return; }
        if (!IsEnabled() || disqualified_.Contains(guest_tex) ||
            !IsCandidateFormat(ifmt) || !IsDynamicTextAtlasSize(w, h)) {
            EraseCandidate(guest_tex);
            return;
        }
        (void)MarkCandidateDirty(guest_tex, std::min<std::int32_t>(ComputeFullMipLevels(w, h) - 1, kMaxAutoMipLevel), true, false);
    }

    [[nodiscard]] std::int32_t OnTexStorage2D(std::uint32_t target, std::uint32_t guest_tex,
                                              std::int32_t levels, std::uint32_t ifmt,
                                              std::int32_t w, std::int32_t h,
                                              const Win32GlesForwarder* fwd = nullptr,
                                              Win32GlStateCache* state_cache = nullptr) {
        if (target != kGlTexture2D || guest_tex == 0) return levels;
        if (levels > 1) { Disqualify(guest_tex); return levels; }
        if (!IsEnabled() || levels != 1 || disqualified_.Contains(guest_tex) ||
            !IsCandidateFormat(static_cast<std::int32_t>(ifmt)) || !IsDynamicTextAtlasSize(w, h)) {
            EraseCandidate(guest_tex);
            return levels;
        }
        const std::int32_t capped_levels = std::min<std::int32_t>(ComputeFullMipLevels(w, h), kMaxAutoMipLevel + 1);
        if (!MarkCandidateDirty(guest_tex, capped_levels - 1, true, true)) {
            return levels;
        }
        // Clamp MAX_LEVEL=0 immediately so sampler objects or default mipmap filters never sample
        // uninitialized/black mips 1..3 before FlushBeforeDraw runs glGenerateMipmap.
        if (fwd && fwd->glTexParameteri) {
            fwd->glTexParameteri(target, kGlTextureMaxLevel, 0);
            if (state_cache) state_cache->InvalidateTexParamsById(guest_tex);
        }
        return capped_levels;
    }

    void OnTexSubImage2D(std::uint32_t target, std::uint32_t guest_tex, std::int32_t level) noexcept {
        if (target != kGlTexture2D || guest_tex == 0) return;
        if (level > 0) { Disqualify(guest_tex); return; }
        if (candidates_.empty()) return;
        if (auto* c = FindCandidate(guest_tex)) {
            c->dirty = true;
            if (CanRegenNow(*c)) {
                if (linear_filter_set_.Contains(guest_tex)) any_dirty_ = true;
            } else if (c->upgraded && !c->sampling_level0_only) {
                // Temporarily sample level 0 only during cooldown so new glyphs never read stale mips 1..3.
                c->need_level0_fallback = true;
                any_cooldown_fallback_ = true;
            }
        }
    }

    void OnCompressedUpload(std::uint32_t target, std::uint32_t guest_tex) {
        if (target == kGlTexture2D && guest_tex != 0) Disqualify(guest_tex);
    }

    void OnFramebufferAttach(std::uint32_t guest_tex) {
        if (guest_tex != 0) Disqualify(guest_tex);
    }

    [[nodiscard]] std::int32_t FilterTexParameteri(std::uint32_t target, std::uint32_t guest_tex,
                                                   std::uint32_t pname, std::int32_t val) {
        if (target != kGlTexture2D || guest_tex == 0) return val;
        if (pname == kGlTextureMinFilter) {
            const bool wants_linear = (static_cast<std::uint32_t>(val) == kGlLinear);
            linear_filter_set_.Set(guest_tex, wants_linear);
            if (auto* c = FindCandidate(guest_tex)) {
                if (!wants_linear) {
                    c->upgraded = false;
                    c->need_level0_fallback = false;
                    c->sampling_level0_only = false;
                } else {
                    if (c->dirty && CanRegenNow(*c)) any_dirty_ = true;
                    if (c->upgraded && !c->sampling_level0_only && !c->need_level0_fallback && IsEnabled()) {
                        return static_cast<std::int32_t>(kGlLinearMipmapLinear);
                    }
                }
            }
        } else if (pname == kGlTextureMaxLevel && val == 0 && IsEnabled()) {
            if (const auto* c = FindCandidate(guest_tex);
                c && c->upgraded && !c->sampling_level0_only && !c->need_level0_fallback) {
                return c->max_mip_level;
            }
        }
        return val;
    }

    void OnDeleteTextures(std::int32_t n, const std::uint32_t* guest_ids) noexcept {
        if (n <= 0 || !guest_ids) return;
        for (std::int32_t i = 0; i < n; ++i) {
            const std::uint32_t g = guest_ids[i];
            if (g == 0) continue;
            linear_filter_set_.Erase(g);
            disqualified_.Erase(g);
            EraseCandidate(g);
        }
    }

    void OnFrameEnd() noexcept {
        ++frame_id_;
        if (candidates_.empty()) { any_dirty_ = false; return; }
        any_dirty_ = false;
        for (const auto& c : candidates_) {
            if (c.dirty && CanRegenNow(c) && linear_filter_set_.Contains(c.guest_id)) { any_dirty_ = true; break; }
        }
    }

    void FlushBeforeDraw(const Win32GlesForwarder& fwd,
                         Win32GlStateCache& state_cache,
                         const DenseHandleTable& tex_table) noexcept {
        if ((!any_dirty_ && !any_cooldown_fallback_) || !IsEnabled() ||
            !fwd.glGenerateMipmap || !fwd.glBindTexture || !fwd.glTexParameteri) {
            return;
        }
        const std::uint32_t prev_guest = state_cache.BoundTexGuestId(kGlTexture2D);
        const std::uint32_t prev_host = (prev_guest == 0) ? 0U : tex_table.Find(prev_guest);
        std::uint32_t cur_host = prev_host;
        auto& sc = RenderFrameSpikeCounters::Current();

        for (auto& c : candidates_) {
            const std::uint32_t host_id = tex_table.Find(c.guest_id);
            if (host_id == 0) continue;
            if (c.dirty && CanRegenNow(c) && linear_filter_set_.Contains(c.guest_id)) {
                ScopedSpikeTimer timer(sc.mipmap_gen_ns);
                ++sc.mipmap_gens;
                if (cur_host != host_id) { fwd.glBindTexture(kGlTexture2D, host_id); cur_host = host_id; }
                fwd.glTexParameteri(kGlTexture2D, kGlTextureMaxLevel, c.max_mip_level);
                fwd.glTexParameteri(kGlTexture2D, kGlTextureMinFilter, static_cast<std::int32_t>(kGlLinearMipmapLinear));
                fwd.glGenerateMipmap(kGlTexture2D);
                if (supports_lod_bias_ && fwd.glTexParameterf) {
                    fwd.glTexParameterf(kGlTexture2D, kGlTextureLodBias, kSharpenLodBias);
                }
                if (anisotropy_level_ > 1.0f && fwd.glTexParameterf) {
                    fwd.glTexParameterf(kGlTexture2D, kGlTextureMaxAnisotropyExt, anisotropy_level_);
                }
                state_cache.InvalidateTexParamsById(c.guest_id);
                c.dirty = false;
                c.upgraded = true;
                c.need_level0_fallback = false;
                c.sampling_level0_only = false;
                c.last_gen_frame = frame_id_;
            } else if (c.need_level0_fallback && c.upgraded) {
                if (cur_host != host_id) { fwd.glBindTexture(kGlTexture2D, host_id); cur_host = host_id; }
                fwd.glTexParameteri(kGlTexture2D, kGlTextureMaxLevel, 0);
                fwd.glTexParameteri(kGlTexture2D, kGlTextureMinFilter, static_cast<std::int32_t>(kGlLinear));
                state_cache.InvalidateTexParamsById(c.guest_id);
                c.need_level0_fallback = false;
                c.sampling_level0_only = true;
            }
        }
        if (cur_host != prev_host) fwd.glBindTexture(kGlTexture2D, prev_host);
        any_dirty_ = false;
        any_cooldown_fallback_ = false;
    }

private:
    struct Candidate {
        std::uint32_t guest_id = 0;
        std::int32_t max_mip_level = kMaxAutoMipLevel;
        bool dirty = false;
        bool upgraded = false;
        bool need_level0_fallback = false;
        bool sampling_level0_only = false;
        std::uint64_t last_gen_frame = 0;
    };

    [[nodiscard]] bool CanRegenNow(const Candidate& c) const noexcept {
        return c.last_gen_frame == 0ULL || (frame_id_ >= c.last_gen_frame + kRegenCooldownFrames);
    }

    Candidate* FindCandidate(std::uint32_t guest_id) noexcept {
        for (auto& c : candidates_) { if (c.guest_id == guest_id) return &c; }
        return nullptr;
    }
    void EraseCandidate(std::uint32_t guest_id) noexcept {
        for (std::size_t i = 0; i < candidates_.size(); ++i) {
            if (candidates_[i].guest_id == guest_id) {
                candidates_[i] = candidates_.back();
                candidates_.pop_back();
                return;
            }
        }
    }
    void Disqualify(std::uint32_t guest_id) {
        disqualified_.Set(guest_id, true);
        EraseCandidate(guest_id);
    }
    [[nodiscard]] bool MarkCandidateDirty(std::uint32_t guest_id, std::int32_t max_mip_level,
                                          bool reset_storage, bool start_level0_only) {
        if (auto* c = FindCandidate(guest_id)) {
            c->max_mip_level = max_mip_level;
            c->dirty = true;
            if (reset_storage) {
                c->upgraded = false;
                c->need_level0_fallback = false;
                c->sampling_level0_only = start_level0_only;
                c->last_gen_frame = 0ULL;
            }
            if (CanRegenNow(*c) && linear_filter_set_.Contains(guest_id)) any_dirty_ = true;
            return true;
        }
        if (candidates_.size() >= 64U) return false;
        candidates_.push_back(Candidate{guest_id, max_mip_level, true, false, false, start_level0_only, 0ULL});
        if (linear_filter_set_.Contains(guest_id)) any_dirty_ = true;
        return true;
    }

    std::atomic<bool> enabled_{true};
    bool supports_lod_bias_ = false;
    float anisotropy_level_ = 1.0f;
    bool any_dirty_ = false;
    bool any_cooldown_fallback_ = false;
    std::uint64_t frame_id_ = 1;
    std::vector<Candidate> candidates_;
    DenseFlagSet linear_filter_set_;
    DenseFlagSet disqualified_;
};

} // namespace nemc::thunk::graphics::detail

#endif // _WIN32
