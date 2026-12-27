// SPDX-License-Identifier: Apache-2.0
// WGL GLES3 texture format normalization and 2D/3D compressed ETC2/ASTC bridge helpers.
#pragma once

#ifdef _WIN32

#include "thunk/graphics/astc/astc_decoder.hpp"
#include "thunk/graphics/win32/gl/win32_etc2_decoder.hpp"
#include "thunk/graphics/win32/gl/win32_gles_bridge.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace nemc::thunk::graphics::detail {

inline std::uint32_t NormalizeWglTexType(bool translate_es, std::uint32_t ty) noexcept {
    if (translate_es && ty == 0x8D61U) return 0x140BU; // GL_HALF_FLOAT_OES -> GL_HALF_FLOAT
    return ty;
}

inline std::uint32_t NormalizeWglTexFormat(bool translate_es, std::uint32_t fmt) noexcept {
    if (!translate_es) return fmt;
    // Desktop OpenGL forbids GL_SRGB/GL_SRGB_ALPHA as pixel transfer formats (GL_INVALID_ENUM).
    if (fmt == 0x8C40U) return 0x1907U; // GL_SRGB -> GL_RGB
    if (fmt == 0x8C42U) return 0x1908U; // GL_SRGB_ALPHA -> GL_RGBA
    return fmt;
}

inline std::int32_t NormalizeWglInternalFmt(bool translate_es, std::int32_t ifmt, std::uint32_t ty = 0) noexcept {
    if (!translate_es) return ifmt;
    if (ifmt == 0x80E1 || ifmt == 0x93A1) return 0x8058; // GL_BGRA_EXT / GL_BGRA8_EXT -> GL_RGBA8
    if (ifmt == 0x8C40) return 0x8C41;                   // GL_SRGB -> GL_SRGB8
    if (ifmt == 0x8C42) return 0x8C43;                   // GL_SRGB_ALPHA -> GL_SRGB8_ALPHA8
    // Preserve GLES OES_texture_half_float / OES_texture_float HDR precision on Desktop WGL.
    if (ty == 0x8D61U || ty == 0x140BU) {
        if (ifmt == 0x1908) return 0x881A; // GL_RGBA -> GL_RGBA16F
        if (ifmt == 0x1907) return 0x881B; // GL_RGB -> GL_RGB16F
        if (ifmt == 0x8227) return 0x822F; // GL_RG -> GL_RG16F
        if (ifmt == 0x1903) return 0x822D; // GL_RED -> GL_R16F
    } else if (ty == 0x1406U) {
        if (ifmt == 0x1908) return 0x8814; // GL_RGBA -> GL_RGBA32F
        if (ifmt == 0x1907) return 0x8815; // GL_RGB -> GL_RGB32F
        if (ifmt == 0x8227) return 0x8230; // GL_RG -> GL_RG32F
        if (ifmt == 0x1903) return 0x822E; // GL_RED -> GL_R32F
    }
    return ifmt;
}

inline std::uint32_t NormalizeWglStorageFmt(const Win32GlesBridge& b, std::uint32_t ifmt) noexcept {
    if (b.translate_glsl_es && !b.wgl_supports_astc && astc::IsAstcCompressedFormat(ifmt)) {
        return astc::IsAstcSrgbFormat(ifmt) ? 0x8C43U : 0x8058U;
    }
    return static_cast<std::uint32_t>(NormalizeWglInternalFmt(b.translate_glsl_es, static_cast<std::int32_t>(ifmt)));
}

inline bool IsSrgbInternalFmt(std::int32_t ifmt) noexcept {
    return ifmt == 0x8C40 || ifmt == 0x8C41 || ifmt == 0x8C42 || ifmt == 0x8C43 ||
           ifmt == static_cast<std::int32_t>(astc::kGlCompressedSrgbAlphaBptcUnorm) ||
           ifmt == static_cast<std::int32_t>(kGlCompressedSrgb8Etc2) ||
           ifmt == static_cast<std::int32_t>(kGlCompressedSrgb8A1Etc2) ||
           ifmt == static_cast<std::int32_t>(kGlCompressedSrgb8A8Etc2) ||
           astc::IsAstcSrgbFormat(static_cast<std::uint32_t>(ifmt));
}

inline bool IsEtcCompressedFormat(std::uint32_t fmt) noexcept {
    return fmt == kGlEtc1Rgb8Oes ||
           (fmt >= kGlCompressedRgb8Etc2 && fmt <= kGlCompressedSrgb8A8Etc2);
}

inline bool IsEtcSrgbFormat(std::uint32_t fmt) noexcept {
    return fmt == kGlCompressedSrgb8Etc2 || fmt == kGlCompressedSrgb8A1Etc2 ||
           fmt == kGlCompressedSrgb8A8Etc2;
}

// Temporarily resets non-default unpack pixel-store state when substituting glTexImage* for compressed uploads.
struct ScopedLinearUnpack {
    Win32GlesBridge& b;
    std::int32_t row_len = 0, skip_rows = 0, skip_px = 0, align = 4;
    bool ch_row = false, ch_srow = false, ch_spx = false, ch_align = false;

    explicit ScopedLinearUnpack(Win32GlesBridge& bridge) noexcept : b(bridge) {
        if (!b.fwd.glPixelStorei) return;
        if (b.state_cache.ext.TryGetPixelStorei(0x0CF2U, row_len) && row_len != 0) { b.fwd.glPixelStorei(0x0CF2U, 0); ch_row = true; }
        if (b.state_cache.ext.TryGetPixelStorei(0x0CF3U, skip_rows) && skip_rows != 0) { b.fwd.glPixelStorei(0x0CF3U, 0); ch_srow = true; }
        if (b.state_cache.ext.TryGetPixelStorei(0x0CF4U, skip_px) && skip_px != 0) { b.fwd.glPixelStorei(0x0CF4U, 0); ch_spx = true; }
        if (b.state_cache.ext.TryGetPixelStorei(0x0CF5U, align) && align > 4) { b.fwd.glPixelStorei(0x0CF5U, 4); ch_align = true; }
    }
    ~ScopedLinearUnpack() {
        if (!b.fwd.glPixelStorei) return;
        if (ch_row) b.fwd.glPixelStorei(0x0CF2U, row_len);
        if (ch_srow) b.fwd.glPixelStorei(0x0CF3U, skip_rows);
        if (ch_spx) b.fwd.glPixelStorei(0x0CF4U, skip_px);
        if (ch_align) b.fwd.glPixelStorei(0x0CF5U, align);
    }
};

inline std::vector<std::uint8_t>& ThreadLocalDecodeRgbaScratch() {
    thread_local std::vector<std::uint8_t> buf;
    return buf;
}

// Resets stale ASTC format lock on level 0 for GL_TEXTURE_2D so reused 2D texture IDs never force CPU BC7.
// Cubemap faces preserve their shared lock regardless of face upload order (cleared on glDeleteTextures).
inline std::uint32_t ResolveAstcTexModeForUpload(DenseHandleTable& astc_tex_mode,
                                                 std::uint32_t target,
                                                 std::int32_t level,
                                                 std::uint32_t guest_tex) noexcept {
    if (guest_tex == 0) return 0U;
    if (level == 0 && target == 0x0DE1U) {
        astc_tex_mode.Erase(guest_tex);
        return 0U;
    }
    return astc_tex_mode.Find(guest_tex);
}

inline void BridgeCompressedTexImage2D(Win32GlesBridge& b, std::uint32_t target, std::int32_t level,
                                       std::uint32_t ifmt, std::int32_t w, std::int32_t h,
                                       std::int32_t border, std::int32_t image_size,
                                       const void* data, bool has_pbo = false) {
    if (!b.IsLiveOnCurrentThreadFast()) return;
    if (level == 0) b.state_cache.SetBoundTextureSrgb(target, IsSrgbInternalFmt(static_cast<std::int32_t>(ifmt)));
    if (b.translate_glsl_es && !b.wgl_supports_astc && !has_pbo && astc::IsAstcCompressedFormat(ifmt)) {
        const std::uint32_t guest_tex = b.state_cache.BoundTexGuestId(target);
        const bool can_bptc = b.wgl_supports_bptc && (b.fwd.ext.glCompressedTexImage2D != nullptr);
        // 3-state per-texture format lock (0=Unknown, 1=Rgba8, 2=Bc7) prevents mixed-format mips/cubemaps.
        const std::uint32_t mode = ResolveAstcTexModeForUpload(b.astc_tex_mode, target, level, guest_tex);
        const bool allow_new_bc7 = (mode == 0U && can_bptc && level == 0);
        const bool locked_bc7 = (mode == 2U && can_bptc);
        if (allow_new_bc7 || locked_bc7) {
            if (auto p = astc::ResolveAstcUploadPayload(ifmt, w, h, data, image_size, true, locked_bc7); p.valid()) {
                if (p.is_bc7) {
                    if (guest_tex != 0) b.astc_tex_mode.Set(guest_tex, 2U);
                    b.fwd.ext.glCompressedTexImage2D(target, level, p.host_gl_fmt, w, h, 0,
                                                     static_cast<std::int32_t>(p.size()), p.data());
                    b.BumpForwarded();
                    return;
                }
                if (b.fwd.glTexImage2D && !locked_bc7) {
                    if (guest_tex != 0) b.astc_tex_mode.Set(guest_tex, 1U);
                    ScopedLinearUnpack guard(b);
                    b.fwd.glTexImage2D(target, level, static_cast<std::int32_t>(p.host_gl_fmt), w, h, 0,
                                       0x1908U, 0x1401U, p.data());
                    b.BumpForwarded();
                    return;
                }
            }
        } else if (auto rgba = astc::DecodeAstcToRgba8Cached(ifmt, w, h, data, image_size, can_bptc);
                   rgba && b.fwd.glTexImage2D) {
            if (guest_tex != 0) b.astc_tex_mode.Set(guest_tex, 1U);
            ScopedLinearUnpack guard(b);
            b.fwd.glTexImage2D(target, level, astc::IsAstcSrgbFormat(ifmt) ? 0x8C43 : 0x8058, w, h, 0,
                               0x1908U, 0x1401U, rgba->data());
            b.BumpForwarded();
            return;
        }
    }
    if (b.translate_glsl_es && IsEtcCompressedFormat(ifmt)) {
        if (b.wgl_supports_etc2) {
            const std::uint32_t host_fmt = (ifmt == kGlEtc1Rgb8Oes) ? kGlCompressedRgb8Etc2 : ifmt;
            b.FwdVoid(b.fwd.ext.glCompressedTexImage2D, target, level, host_fmt, w, h, border, image_size, data);
            return;
        }
        auto& rgba = ThreadLocalDecodeRgbaScratch();
        if (!has_pbo && DecodeEtcToRgba8(ifmt, w, h, data, image_size, rgba) && b.fwd.glTexImage2D) {
            ScopedLinearUnpack guard(b);
            b.fwd.glTexImage2D(target, level, IsEtcSrgbFormat(ifmt) ? 0x8C43 : 0x8058, w, h, 0,
                               0x1908U, 0x1401U, rgba.data());
            b.BumpForwarded();
            return;
        }
    }
    b.FwdVoid(b.fwd.ext.glCompressedTexImage2D, target, level, ifmt, w, h, border, image_size, data);
}

inline void BridgeCompressedTexSubImage2D(Win32GlesBridge& b, std::uint32_t target, std::int32_t level,
                                          std::int32_t xoff, std::int32_t yoff, std::int32_t w, std::int32_t h,
                                          std::uint32_t fmt, std::int32_t image_size,
                                          const void* data, bool has_pbo = false) {
    if (!b.IsLiveOnCurrentThreadFast()) return;
    if (b.translate_glsl_es && !b.wgl_supports_astc && !has_pbo && astc::IsAstcCompressedFormat(fmt)) {
        const std::uint32_t guest_tex = b.state_cache.BoundTexGuestId(target);
        const std::uint32_t mode = (guest_tex != 0) ? b.astc_tex_mode.Find(guest_tex) : 0U;
        if (mode == 2U) {
            // Never call glTexSubImage2D on a BC7-allocated texture (GL_INVALID_OPERATION).
            if (b.wgl_supports_bptc && ((xoff & 3) == 0) && ((yoff & 3) == 0) &&
                b.fwd.ext.glCompressedTexSubImage2D) {
                if (auto p = astc::ResolveAstcUploadPayload(fmt, w, h, data, image_size, true, true);
                    p.valid() && p.is_bc7) {
                    b.fwd.ext.glCompressedTexSubImage2D(target, level, xoff, yoff, w, h, p.host_gl_fmt,
                                                        static_cast<std::int32_t>(p.size()), p.data());
                    b.BumpForwarded();
                }
            }
            return;
        }
        if (auto rgba = astc::DecodeAstcToRgba8Cached(fmt, w, h, data, image_size, b.wgl_supports_bptc);
            rgba && b.fwd.glTexSubImage2D) {
            if (guest_tex != 0 && mode == 0U) b.astc_tex_mode.Set(guest_tex, 1U);
            ScopedLinearUnpack guard(b);
            b.fwd.glTexSubImage2D(target, level, xoff, yoff, w, h, 0x1908U, 0x1401U, rgba->data());
            b.BumpForwarded();
            return;
        }
    }
    if (b.translate_glsl_es && IsEtcCompressedFormat(fmt)) {
        if (b.wgl_supports_etc2) {
            const std::uint32_t host_fmt = (fmt == kGlEtc1Rgb8Oes) ? kGlCompressedRgb8Etc2 : fmt;
            b.FwdVoid(b.fwd.ext.glCompressedTexSubImage2D, target, level, xoff, yoff, w, h, host_fmt, image_size, data);
            return;
        }
        auto& rgba = ThreadLocalDecodeRgbaScratch();
        if (!has_pbo && DecodeEtcToRgba8(fmt, w, h, data, image_size, rgba) && b.fwd.glTexSubImage2D) {
            ScopedLinearUnpack guard(b);
            b.fwd.glTexSubImage2D(target, level, xoff, yoff, w, h, 0x1908U, 0x1401U, rgba.data());
            b.BumpForwarded();
            return;
        }
    }
    b.FwdVoid(b.fwd.ext.glCompressedTexSubImage2D, target, level, xoff, yoff, w, h, fmt, image_size, data);
}

inline bool DecodeEtcVolumeToRgba8(std::uint32_t fmt, std::int32_t w, std::int32_t h, std::int32_t d,
                                   std::int32_t image_size, const void* data,
                                   std::vector<std::uint8_t>& out_vol) {
    if (w <= 0 || h <= 0 || d <= 0 || !data) return false;
    const std::int32_t slice_bytes = image_size / d;
    out_vol.resize(static_cast<std::size_t>(w) * static_cast<std::size_t>(h) * static_cast<std::size_t>(d) * 4ULL);
    std::vector<std::uint8_t> slice_rgba;
    const auto* src = static_cast<const std::uint8_t*>(data);
    for (std::int32_t z = 0; z < d; ++z) {
        if (!DecodeEtcToRgba8(fmt, w, h, src + static_cast<std::size_t>(z) * slice_bytes, slice_bytes, slice_rgba)) {
            return false;
        }
        std::copy(slice_rgba.begin(), slice_rgba.end(),
                  out_vol.begin() + static_cast<std::size_t>(z) * slice_rgba.size());
    }
    return true;
}

inline void BridgeCompressedTexImage3D(Win32GlesBridge& b, std::uint32_t target, std::int32_t level,
                                       std::uint32_t ifmt, std::int32_t w, std::int32_t h, std::int32_t d,
                                       std::int32_t border, std::int32_t image_size,
                                       const void* data, bool has_pbo = false) {
    if (!b.IsLiveOnCurrentThreadFast()) return;
    if (level == 0) b.state_cache.SetBoundTextureSrgb(target, IsSrgbInternalFmt(static_cast<std::int32_t>(ifmt)));
    if (b.translate_glsl_es && !b.wgl_supports_astc && !has_pbo && astc::IsAstcCompressedFormat(ifmt) &&
        b.fwd.ext.glTexImage3D) {
        auto& vol = ThreadLocalDecodeRgbaScratch();
        if (astc::DecodeAstcVolumeToRgba8(ifmt, w, h, d, image_size, data, vol)) {
            ScopedLinearUnpack guard(b);
            b.fwd.ext.glTexImage3D(target, level, astc::IsAstcSrgbFormat(ifmt) ? 0x8C43 : 0x8058,
                                   w, h, d, 0, 0x1908U, 0x1401U, vol.data());
            b.BumpForwarded();
            return;
        }
    }
    if (b.translate_glsl_es && !b.wgl_supports_etc2 && !has_pbo && IsEtcCompressedFormat(ifmt) &&
        b.fwd.ext.glTexImage3D) {
        auto& vol = ThreadLocalDecodeRgbaScratch();
        if (DecodeEtcVolumeToRgba8(ifmt, w, h, d, image_size, data, vol)) {
            ScopedLinearUnpack guard(b);
            b.fwd.ext.glTexImage3D(target, level, IsEtcSrgbFormat(ifmt) ? 0x8C43 : 0x8058,
                                   w, h, d, 0, 0x1908U, 0x1401U, vol.data());
            b.BumpForwarded();
            return;
        }
    }
    const std::uint32_t host_fmt = (b.translate_glsl_es && ifmt == kGlEtc1Rgb8Oes) ? kGlCompressedRgb8Etc2 : ifmt;
    b.FwdVoid(b.fwd.ext.glCompressedTexImage3D, target, level, host_fmt, w, h, d, border, image_size, data);
}

inline void BridgeCompressedTexSubImage3D(Win32GlesBridge& b, std::uint32_t target, std::int32_t level,
                                          std::int32_t xo, std::int32_t yo, std::int32_t zo,
                                          std::int32_t w, std::int32_t h, std::int32_t d,
                                          std::uint32_t fmt, std::int32_t image_size,
                                          const void* data, bool has_pbo = false) {
    if (!b.IsLiveOnCurrentThreadFast()) return;
    if (b.translate_glsl_es && !b.wgl_supports_astc && !has_pbo && astc::IsAstcCompressedFormat(fmt) &&
        b.fwd.ext.glTexSubImage3D) {
        auto& vol = ThreadLocalDecodeRgbaScratch();
        if (astc::DecodeAstcVolumeToRgba8(fmt, w, h, d, image_size, data, vol)) {
            ScopedLinearUnpack guard(b);
            b.fwd.ext.glTexSubImage3D(target, level, xo, yo, zo, w, h, d, 0x1908U, 0x1401U, vol.data());
            b.BumpForwarded();
            return;
        }
    }
    if (b.translate_glsl_es && !b.wgl_supports_etc2 && !has_pbo && IsEtcCompressedFormat(fmt) &&
        b.fwd.ext.glTexSubImage3D) {
        auto& vol = ThreadLocalDecodeRgbaScratch();
        if (DecodeEtcVolumeToRgba8(fmt, w, h, d, image_size, data, vol)) {
            ScopedLinearUnpack guard(b);
            b.fwd.ext.glTexSubImage3D(target, level, xo, yo, zo, w, h, d, 0x1908U, 0x1401U, vol.data());
            b.BumpForwarded();
            return;
        }
    }
    const std::uint32_t host_fmt = (b.translate_glsl_es && fmt == kGlEtc1Rgb8Oes) ? kGlCompressedRgb8Etc2 : fmt;
    b.FwdVoid(b.fwd.ext.glCompressedTexSubImage3D, target, level, xo, yo, zo, w, h, d, host_fmt, image_size, data);
}

} // namespace nemc::thunk::graphics::detail

#endif // _WIN32
