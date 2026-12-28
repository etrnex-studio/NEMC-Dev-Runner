// SPDX-License-Identifier: Apache-2.0
// WGL GLES3 texture format normalization and 2D/3D compressed ETC2/ASTC bridge helpers.
// nemc-size-exempt: Cohesive WGL texture format normalization, ASTC/ETC2 bridge & scratch trim.
#pragma once

#ifdef _WIN32

#include "nemc/common/log.hpp"
#include "thunk/graphics/astc/astc_decoder.hpp"
#include "thunk/graphics/win32/gl/win32_etc2_decoder.hpp"
#include "thunk/graphics/win32/gl/win32_gles_bridge.hpp"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace nemc::thunk::graphics::detail {

inline std::uint32_t NormalizeWglTexType(bool translate_es, std::uint32_t ty) noexcept {
    return (translate_es && ty == 0x8D61U) ? 0x140BU : ty; // GL_HALF_FLOAT_OES -> GL_HALF_FLOAT
}

inline std::uint32_t NormalizeWglTexFormat(bool translate_es, std::uint32_t fmt) noexcept {
    if (!translate_es) return fmt;
    return (fmt == 0x8C40U) ? 0x1907U : (fmt == 0x8C42U) ? 0x1908U : fmt; // GL_SRGB[_ALPHA] -> GL_RGB[A]
}

inline std::int32_t NormalizeWglInternalFmt(bool translate_es, std::int32_t ifmt, std::uint32_t ty = 0) noexcept {
    if (!translate_es) return ifmt;
    if (ifmt == 0x80E1 || ifmt == 0x93A1) return 0x8058; // GL_BGRA_EXT / GL_BGRA8_EXT -> GL_RGBA8
    if (ifmt == 0x8C40) return 0x8C41;                   // GL_SRGB -> GL_SRGB8
    if (ifmt == 0x8C42) return 0x8C43;                   // GL_SRGB_ALPHA -> GL_SRGB8_ALPHA8
    if (ty == 0x8D61U || ty == 0x140BU) {
        if (ifmt == 0x1908) return 0x881A; if (ifmt == 0x1907) return 0x881B;
        if (ifmt == 0x8227) return 0x822F; if (ifmt == 0x1903) return 0x822D;
    } else if (ty == 0x1406U) {
        if (ifmt == 0x1908) return 0x8814; if (ifmt == 0x1907) return 0x8815;
        if (ifmt == 0x8227) return 0x8230; if (ifmt == 0x1903) return 0x822E;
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
    return fmt == kGlEtc1Rgb8Oes || (fmt >= kGlCompressedRgb8Etc2 && fmt <= kGlCompressedSrgb8A8Etc2);
}

inline bool IsEtcSrgbFormat(std::uint32_t fmt) noexcept {
    return fmt == kGlCompressedSrgb8Etc2 || fmt == kGlCompressedSrgb8A1Etc2 || fmt == kGlCompressedSrgb8A8Etc2;
}

// Temporarily resets non-default unpack pixel-store state when substituting glTexImage* for compressed uploads.
struct ScopedLinearUnpack {
    Win32GlesBridge& b;
    std::int32_t row_len = 0, skip_rows = 0, skip_px = 0, align = 4;
    bool ch_row = false, ch_srow = false, ch_spx = false, ch_align = false;

    explicit ScopedLinearUnpack(Win32GlesBridge& bridge) noexcept : b(bridge) {
        if (!b.fwd.glPixelStorei) return;
        const auto& ext = b.CurrentStateCache().ext;
        if (ext.TryGetPixelStorei(0x0CF2U, row_len) && row_len != 0) { b.fwd.glPixelStorei(0x0CF2U, 0); ch_row = true; }
        if (ext.TryGetPixelStorei(0x0CF3U, skip_rows) && skip_rows != 0) { b.fwd.glPixelStorei(0x0CF3U, 0); ch_srow = true; }
        if (ext.TryGetPixelStorei(0x0CF4U, skip_px) && skip_px != 0) { b.fwd.glPixelStorei(0x0CF4U, 0); ch_spx = true; }
        if (ext.TryGetPixelStorei(0x0CF5U, align) && align > 4) { b.fwd.glPixelStorei(0x0CF5U, 4); ch_align = true; }
    }
    ~ScopedLinearUnpack() {
        if (!b.fwd.glPixelStorei) return;
        if (ch_row) b.fwd.glPixelStorei(0x0CF2U, row_len);
        if (ch_srow) b.fwd.glPixelStorei(0x0CF3U, skip_rows);
        if (ch_spx) b.fwd.glPixelStorei(0x0CF4U, skip_px);
        if (ch_align) b.fwd.glPixelStorei(0x0CF5U, align);
    }
};

inline constexpr std::size_t kPostHudTexScratchMaxBytes = 4ULL * 1024 * 1024;
inline std::atomic<std::uint64_t> g_tex_scratch_trim_epoch{0};

inline void RequestAllThreadsTexScratchTrim() noexcept {
    g_tex_scratch_trim_epoch.fetch_add(1ULL, std::memory_order_release);
}

inline std::vector<std::uint8_t>& RawThreadLocalDecodeRgbaScratch() {
    thread_local std::vector<std::uint8_t> buf;
    return buf;
}
inline std::vector<std::uint8_t>& RawThreadLocalPboReadScratch() {
    thread_local std::vector<std::uint8_t> buf;
    return buf;
}

inline void ShrinkTexScratchIfOversized(std::vector<std::uint8_t>& buf,
                                        std::size_t max_keep_bytes = kPostHudTexScratchMaxBytes) noexcept {
    if (buf.capacity() > max_keep_bytes) {
        std::vector<std::uint8_t>{}.swap(buf);
    }
}

inline void ShrinkThreadLocalTexScratchBuffers(std::size_t max_keep_bytes = kPostHudTexScratchMaxBytes) noexcept {
    ShrinkTexScratchIfOversized(RawThreadLocalDecodeRgbaScratch(), max_keep_bytes);
    ShrinkTexScratchIfOversized(RawThreadLocalPboReadScratch(), max_keep_bytes);
}

inline std::vector<std::uint8_t>& ThreadLocalDecodeRgbaScratch() {
    thread_local std::uint64_t seen_epoch = 0;
    auto& buf = RawThreadLocalDecodeRgbaScratch();
    const std::uint64_t cur = g_tex_scratch_trim_epoch.load(std::memory_order_acquire);
    if (cur != seen_epoch) {
        seen_epoch = cur;
        ShrinkTexScratchIfOversized(buf);
    }
    return buf;
}

inline std::vector<std::uint8_t>& ThreadLocalPboReadScratch() {
    thread_local std::uint64_t seen_epoch = 0;
    auto& buf = RawThreadLocalPboReadScratch();
    const std::uint64_t cur = g_tex_scratch_trim_epoch.load(std::memory_order_acquire);
    if (cur != seen_epoch) {
        seen_epoch = cur;
        ShrinkTexScratchIfOversized(buf);
    }
    return buf;
}

inline void MaybeTrimThreadLocalTexScratch(std::size_t max_keep_bytes = kPostHudTexScratchMaxBytes) noexcept {
    thread_local std::uint64_t seen_epoch = 0;
    const std::uint64_t cur = g_tex_scratch_trim_epoch.load(std::memory_order_acquire);
    if (cur != seen_epoch) {
        seen_epoch = cur;
        ShrinkThreadLocalTexScratchBuffers(max_keep_bytes);
    }
}

inline bool ReadUnpackPboBytes(const Win32GlesBridge& b, const void* offset_ptr,
                               std::int32_t image_size, std::vector<std::uint8_t>& out) {
    if (image_size <= 0 || !b.fwd.ext.glMapBufferRange || !b.fwd.ext.glUnmapBuffer) return false;
    const auto offset = static_cast<std::intptr_t>(reinterpret_cast<std::uintptr_t>(offset_ptr));
    if (offset < 0) return false;
    out.resize(static_cast<std::size_t>(image_size));
    constexpr std::uint32_t kGlPixelUnpackBuffer = 0x88ECU;
    const void* mapped = b.fwd.ext.glMapBufferRange(
        kGlPixelUnpackBuffer, offset, static_cast<std::intptr_t>(image_size), 0x0001U /*GL_MAP_READ_BIT*/);
    if (!mapped) return false;
    std::memcpy(out.data(), mapped, static_cast<std::size_t>(image_size));
    (void)b.fwd.ext.glUnmapBuffer(kGlPixelUnpackBuffer);
    return true;
}

struct ScopedPboReadView {
    Win32GlesBridge& b;
    const void* data = nullptr;
    std::uint32_t prev_host = 0;
    bool unbound = false, ok = true;

    ScopedPboReadView(Win32GlesBridge& bridge, const void* ptr, std::int32_t size, bool has_pbo)
        : b(bridge), data(ptr) {
        if (!has_pbo) return;
        if (!b.fwd.glBindBuffer) { ok = false; return; }
        auto& scratch = ThreadLocalPboReadScratch();
        if (!ReadUnpackPboBytes(b, ptr, size, scratch)) { ok = false; return; }
        data = scratch.data();
        const std::uint32_t guest_pbo = b.CurrentStateCache().BoundBufferGuest(0x88ECU);
        prev_host = (guest_pbo != 0) ? b.FindObject(GlObjectKind::Buffer, guest_pbo) : 0U;
        b.fwd.glBindBuffer(0x88ECU, 0U);
        unbound = true;
    }
    ~ScopedPboReadView() { if (unbound && b.fwd.glBindBuffer) b.fwd.glBindBuffer(0x88ECU, prev_host); }
};

struct ScopedLinearPack {
    Win32GlesBridge& b;
    std::int32_t pbo = 0, row = 0, srow = 0, spx = 0, align = 4;
    bool ch_pbo = false, ch_row = false, ch_srow = false, ch_spx = false, ch_align = false, ok = true;

    explicit ScopedLinearPack(Win32GlesBridge& bridge) noexcept : b(bridge) {
        if (b.fwd.glGetIntegerv) {
            b.fwd.glGetIntegerv(0x88EDU /*GL_PIXEL_PACK_BUFFER_BINDING*/, &pbo);
            if (pbo != 0) {
                if (!b.fwd.glBindBuffer) { ok = false; return; }
                b.fwd.glBindBuffer(0x88EBU, 0U); ch_pbo = true;
            }
            if (b.fwd.glPixelStorei) {
                b.fwd.glGetIntegerv(0x0D02U, &row); if (row != 0) { b.fwd.glPixelStorei(0x0D02U, 0); ch_row = true; }
                b.fwd.glGetIntegerv(0x0D03U, &srow); if (srow != 0) { b.fwd.glPixelStorei(0x0D03U, 0); ch_srow = true; }
                b.fwd.glGetIntegerv(0x0D04U, &spx); if (spx != 0) { b.fwd.glPixelStorei(0x0D04U, 0); ch_spx = true; }
                b.fwd.glGetIntegerv(0x0D05U, &align); if (align > 4) { b.fwd.glPixelStorei(0x0D05U, 4); ch_align = true; }
            }
        } else if (b.fwd.glPixelStorei && b.CurrentStateCache().ext.TryGetPixelStorei(0x0D05U, align) && align > 4) {
            b.fwd.glPixelStorei(0x0D05U, 4); ch_align = true;
        }
    }
    ~ScopedLinearPack() {
        if (ch_pbo && b.fwd.glBindBuffer) b.fwd.glBindBuffer(0x88EBU, static_cast<std::uint32_t>(pbo));
        if (!b.fwd.glPixelStorei) return;
        if (ch_row) b.fwd.glPixelStorei(0x0D02U, row);
        if (ch_srow) b.fwd.glPixelStorei(0x0D03U, srow);
        if (ch_spx) b.fwd.glPixelStorei(0x0D04U, spx);
        if (ch_align) b.fwd.glPixelStorei(0x0D05U, align);
    }
};

inline bool CompositeRgbaSubRect(std::uint8_t* dst_rgba, std::int32_t dst_w, std::int32_t dst_h,
                                 std::int32_t xoff, std::int32_t yoff,
                                 const std::uint8_t* src_rgba, std::int32_t src_w, std::int32_t src_h) noexcept {
    if (!dst_rgba || !src_rgba || dst_w <= 0 || dst_h <= 0 || src_w <= 0 || src_h <= 0) return false;
    const auto x0 = static_cast<std::int64_t>(xoff), y0 = static_cast<std::int64_t>(yoff);
    if (x0 < 0 || y0 < 0 || x0 + src_w > dst_w || y0 + src_h > dst_h) return false;
    for (std::int32_t row = 0; row < src_h; ++row) {
        const std::size_t dst_off =
            (static_cast<std::size_t>(y0 + row) * static_cast<std::size_t>(dst_w) + static_cast<std::size_t>(x0)) * 4ULL;
        std::memcpy(dst_rgba + dst_off, src_rgba + static_cast<std::size_t>(row) * static_cast<std::size_t>(src_w) * 4ULL,
                    static_cast<std::size_t>(src_w) * 4ULL);
    }
    return true;
}

// Safely composites a non-4x4-aligned ASTC sub-upload into a BC7-locked texture via desktop GL readback.
inline bool FallbackSubUploadLockedBc7(Win32GlesBridge& b, std::uint32_t target, std::int32_t level,
                                       std::int32_t xoff, std::int32_t yoff, std::int32_t w, std::int32_t h,
                                       std::uint32_t fmt, std::int32_t image_size, const void* src_data) {
    if (!b.fwd.ext.glGetTexLevelParameteriv || !b.fwd.ext.glGetTexImage || !b.fwd.ext.glCompressedTexSubImage2D) {
        log::Debug("DesktopGfx", "BC7 non-4x4 sub-upload fallback skipped (missing desktop GL readback procs)");
        return false;
    }
    std::int32_t lw = 0, lh = 0;
    b.fwd.ext.glGetTexLevelParameteriv(target, level, 0x1000U, &lw);
    b.fwd.ext.glGetTexLevelParameteriv(target, level, 0x1001U, &lh);
    const auto x0 = static_cast<std::int64_t>(xoff), y0 = static_cast<std::int64_t>(yoff);
    if (lw <= 0 || lh <= 0 || w <= 0 || h <= 0 || x0 < 0 || y0 < 0 || x0 + w > lw || y0 + h > lh) {
        log::Debug("DesktopGfx", "BC7 non-4x4 sub-upload out-of-bounds for queried mip level dimensions");
        return false;
    }
    auto sub_rgba = astc::DecodeAstcToRgba8Cached(fmt, w, h, src_data, image_size, false);
    if (!sub_rgba) return false;
    std::vector<std::uint8_t> full_rgba(static_cast<std::size_t>(lw) * static_cast<std::size_t>(lh) * 4ULL);
    {
        ScopedLinearPack pack_guard(b);
        if (!pack_guard.ok) return false;
        b.fwd.ext.glGetTexImage(target, level, 0x1908U, 0x1401U, full_rgba.data());
    }
    if (!CompositeRgbaSubRect(full_rgba.data(), lw, lh, xoff, yoff, sub_rgba->data(), w, h)) return false;
    std::vector<std::uint8_t> full_bc7;
    astc::EncodeRgba8ToBc7Fast(full_rgba.data(), lw, lh, full_bc7);
    if (full_bc7.empty()) return false;
    const std::uint32_t bc7_fmt = astc::IsAstcSrgbFormat(fmt)
        ? astc::kGlCompressedSrgbAlphaBptcUnorm : astc::kGlCompressedRgbaBptcUnorm;
    b.fwd.ext.glCompressedTexSubImage2D(target, level, 0, 0, lw, lh, bc7_fmt,
                                        static_cast<std::int32_t>(full_bc7.size()), full_bc7.data());
    b.BumpForwarded();
    return true;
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
    auto& sc = b.CurrentStateCache();
    if (level == 0) sc.SetBoundTextureSrgb(target, IsSrgbInternalFmt(static_cast<std::int32_t>(ifmt)));
    if (b.translate_glsl_es && !b.wgl_supports_astc && astc::IsAstcCompressedFormat(ifmt)) {
        ScopedPboReadView pbo(b, data, image_size, has_pbo);
        if (!pbo.ok) { log::Debug("DesktopGfx", "ASTC PBO map failed on WGL; skipping raw ASTC forward"); return; }
        const std::uint32_t guest_tex = sc.BoundTexGuestId(target);
        const bool can_bptc = b.wgl_supports_bptc && (b.fwd.ext.glCompressedTexImage2D != nullptr);
        // 3-state per-texture format lock (0=Unknown, 1=Rgba8, 2=Bc7) prevents mixed-format mips/cubemaps.
        const std::uint32_t mode = ResolveAstcTexModeForUpload(b.astc_tex_mode, target, level, guest_tex);
        const bool allow_new_bc7 = (mode == 0U && can_bptc && level == 0);
        const bool locked_bc7 = (mode == 2U && can_bptc);
        if (allow_new_bc7 || locked_bc7) {
            if (auto p = astc::ResolveAstcUploadPayload(ifmt, w, h, pbo.data, image_size, true, locked_bc7); p.valid()) {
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
        } else if (auto rgba = astc::DecodeAstcToRgba8Cached(ifmt, w, h, pbo.data, image_size, can_bptc);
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
        ScopedPboReadView pbo(b, data, image_size, has_pbo);
        if (!pbo.ok) return;
        auto& rgba = ThreadLocalDecodeRgbaScratch();
        if (DecodeEtcToRgba8(ifmt, w, h, pbo.data, image_size, rgba) && b.fwd.glTexImage2D) {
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
    auto& sc = b.CurrentStateCache();
    if (b.translate_glsl_es && !b.wgl_supports_astc && astc::IsAstcCompressedFormat(fmt)) {
        ScopedPboReadView pbo(b, data, image_size, has_pbo);
        if (!pbo.ok) { log::Debug("DesktopGfx", "ASTC PBO sub-upload map failed on WGL; skipping raw ASTC forward"); return; }
        const std::uint32_t guest_tex = sc.BoundTexGuestId(target);
        const std::uint32_t mode = (guest_tex != 0) ? b.astc_tex_mode.Find(guest_tex) : 0U;
        if (mode == 2U) {
            if (b.wgl_supports_bptc && b.fwd.ext.glCompressedTexSubImage2D) {
                bool aligned_bc7 = ((xoff & 3) == 0) && ((yoff & 3) == 0) && ((w & 3) == 0) && ((h & 3) == 0);
                if (!aligned_bc7 && ((xoff & 3) == 0) && ((yoff & 3) == 0) && w > 0 && h > 0 &&
                    xoff >= 0 && yoff >= 0 && b.fwd.ext.glGetTexLevelParameteriv) {
                    std::int32_t lw = 0, lh = 0;
                    b.fwd.ext.glGetTexLevelParameteriv(target, level, 0x1000U, &lw);
                    b.fwd.ext.glGetTexLevelParameteriv(target, level, 0x1001U, &lh);
                    const auto x0 = static_cast<std::int64_t>(xoff), y0 = static_cast<std::int64_t>(yoff);
                    aligned_bc7 = (lw > 0 && lh > 0) &&
                                  (((w & 3) == 0) || (x0 + w == lw)) &&
                                  (((h & 3) == 0) || (y0 + h == lh));
                }
                if (aligned_bc7) {
                    if (auto p = astc::ResolveAstcUploadPayload(fmt, w, h, pbo.data, image_size, true, true);
                        p.valid() && p.is_bc7) {
                        b.fwd.ext.glCompressedTexSubImage2D(target, level, xoff, yoff, w, h, p.host_gl_fmt,
                                                            static_cast<std::int32_t>(p.size()), p.data());
                        b.BumpForwarded();
                        return;
                    }
                }
                (void)FallbackSubUploadLockedBc7(b, target, level, xoff, yoff, w, h, fmt, image_size, pbo.data);
            }
            return;
        }
        if (auto rgba = astc::DecodeAstcToRgba8Cached(fmt, w, h, pbo.data, image_size, b.wgl_supports_bptc);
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
        ScopedPboReadView pbo(b, data, image_size, has_pbo);
        if (!pbo.ok) return;
        auto& rgba = ThreadLocalDecodeRgbaScratch();
        if (DecodeEtcToRgba8(fmt, w, h, pbo.data, image_size, rgba) && b.fwd.glTexSubImage2D) {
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
    if (level == 0) b.CurrentStateCache().SetBoundTextureSrgb(target, IsSrgbInternalFmt(static_cast<std::int32_t>(ifmt)));
    if (b.translate_glsl_es && !b.wgl_supports_astc && astc::IsAstcCompressedFormat(ifmt) && b.fwd.ext.glTexImage3D) {
        ScopedPboReadView pbo(b, data, image_size, has_pbo);
        if (!pbo.ok) return;
        auto& vol = ThreadLocalDecodeRgbaScratch();
        if (astc::DecodeAstcVolumeToRgba8(ifmt, w, h, d, image_size, pbo.data, vol)) {
            ScopedLinearUnpack guard(b);
            b.fwd.ext.glTexImage3D(target, level, astc::IsAstcSrgbFormat(ifmt) ? 0x8C43 : 0x8058,
                                   w, h, d, 0, 0x1908U, 0x1401U, vol.data());
            b.BumpForwarded();
            return;
        }
    }
    if (b.translate_glsl_es && !b.wgl_supports_etc2 && IsEtcCompressedFormat(ifmt) && b.fwd.ext.glTexImage3D) {
        ScopedPboReadView pbo(b, data, image_size, has_pbo);
        if (!pbo.ok) return;
        auto& vol = ThreadLocalDecodeRgbaScratch();
        if (DecodeEtcVolumeToRgba8(ifmt, w, h, d, image_size, pbo.data, vol)) {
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
    if (b.translate_glsl_es && !b.wgl_supports_astc && astc::IsAstcCompressedFormat(fmt) && b.fwd.ext.glTexSubImage3D) {
        ScopedPboReadView pbo(b, data, image_size, has_pbo);
        if (!pbo.ok) return;
        auto& vol = ThreadLocalDecodeRgbaScratch();
        if (astc::DecodeAstcVolumeToRgba8(fmt, w, h, d, image_size, pbo.data, vol)) {
            ScopedLinearUnpack guard(b);
            b.fwd.ext.glTexSubImage3D(target, level, xo, yo, zo, w, h, d, 0x1908U, 0x1401U, vol.data());
            b.BumpForwarded();
            return;
        }
    }
    if (b.translate_glsl_es && !b.wgl_supports_etc2 && IsEtcCompressedFormat(fmt) && b.fwd.ext.glTexSubImage3D) {
        ScopedPboReadView pbo(b, data, image_size, has_pbo);
        if (!pbo.ok) return;
        auto& vol = ThreadLocalDecodeRgbaScratch();
        if (DecodeEtcVolumeToRgba8(fmt, w, h, d, image_size, pbo.data, vol)) {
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
