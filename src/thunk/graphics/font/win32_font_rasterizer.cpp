// SPDX-License-Identifier: Apache-2.0
// Implements Win32 GDI pure-grayscale fallback font rasterizer, headless fallback, and factory API.
#include "nemc/thunk/font_rasterizer.hpp"
#include "thunk/graphics/font/font_composite.hpp"
#include "thunk/graphics/font/headless_font_fallback.hpp"
#include "thunk/graphics/font/win32_dwrite_font_rasterizer.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#endif

namespace nemc::thunk {

namespace {

class HeadlessFontRasterizer final : public IFontRasterizer {
public:
    std::string BackendName() const override { return "HeadlessBitmapFont"; }

    FontBitmap Rasterize(const FontRasterizeRequest& req) const override {
        return graphics::font::detail::RasterizeHeadlessFallback(req);
    }

    void Measure(const FontRasterizeRequest& req,
                 std::uint32_t& out_width,
                 std::uint32_t& out_height) const override {
        if (req.text.empty()) {
            out_width = (req.max_width > 0) ? static_cast<std::uint32_t>(req.max_width) : 0U;
            out_height = (req.max_height > 0) ? static_cast<std::uint32_t>(req.max_height) : 0U;
            return;
        }
        const auto layout = graphics::font::detail::LayoutHeadlessLines(req);
        const std::uint32_t pad2 = req.tight_glyph_metrics ? 0U : 4U;
        out_width = (req.max_width > 0) ? static_cast<std::uint32_t>(req.max_width) : (layout.content_width + pad2);
        out_height = (req.max_height > 0) ? static_cast<std::uint32_t>(req.max_height) : (layout.content_height + pad2);
    }

    FontBitmap RasterizeCodepoint(std::uint32_t codepoint, float font_size_px) const override {
        FontRasterizeRequest req{};
        req.text = graphics::font::detail::EncodeCodepointUtf8(codepoint);
        req.font_size = font_size_px;
        req.tight_glyph_metrics = true;
        return Rasterize(req);
    }
};

#ifdef _WIN32

struct ScopedDc {
    HDC hdc = nullptr;
    explicit ScopedDc(HDC h) noexcept : hdc(h) {}
    ~ScopedDc() noexcept { if (hdc) ::DeleteDC(hdc); }
    ScopedDc(const ScopedDc&) = delete;
    ScopedDc& operator=(const ScopedDc&) = delete;
    explicit operator bool() const noexcept { return hdc != nullptr; }
};

template <typename HandleT>
struct ScopedGdiObj {
    HandleT handle = nullptr;
    explicit ScopedGdiObj(HandleT h) noexcept : handle(h) {}
    ~ScopedGdiObj() noexcept { if (handle) ::DeleteObject(handle); }
    ScopedGdiObj(const ScopedGdiObj&) = delete;
    ScopedGdiObj& operator=(const ScopedGdiObj&) = delete;
    explicit operator bool() const noexcept { return handle != nullptr; }
};

struct ScopedGdiSelect {
    HDC hdc = nullptr;
    HGDIOBJ prev = nullptr;
    ScopedGdiSelect(HDC dc, HGDIOBJ obj) noexcept : hdc(dc), prev(dc ? ::SelectObject(dc, obj) : nullptr) {}
    ~ScopedGdiSelect() noexcept { if (hdc && prev) ::SelectObject(hdc, prev); }
    ScopedGdiSelect(const ScopedGdiSelect&) = delete;
    ScopedGdiSelect& operator=(const ScopedGdiSelect&) = delete;
};

HFONT CreateGdiFont(const FontRasterizeRequest& req, const std::wstring& face) noexcept {
    const float px = graphics::font::detail::ClampFontSizePx(req.font_size);
    const int height = -static_cast<int>(std::lround(px));
    LOGFONTW lf{};
    lf.lfHeight = height;
    lf.lfWeight = req.bold ? FW_BOLD : FW_NORMAL;
    lf.lfItalic = req.italic ? TRUE : FALSE;
    lf.lfUnderline = req.underline ? TRUE : FALSE;
    lf.lfCharSet = DEFAULT_CHARSET;
    lf.lfOutPrecision = OUT_TT_PRECIS;
    lf.lfClipPrecision = CLIP_DEFAULT_PRECIS;
    // Pure symmetric grayscale AA (never ClearType LCD subpixel filtering).
    lf.lfQuality = ANTIALIASED_QUALITY;
    lf.lfPitchAndFamily = DEFAULT_PITCH | FF_SWISS;
    const std::size_t copy_len = std::min<std::size_t>(face.size(), LF_FACESIZE - 1);
    std::memcpy(lf.lfFaceName, face.data(), copy_len * sizeof(wchar_t));
    lf.lfFaceName[copy_len] = L'\0';
    return ::CreateFontIndirectW(&lf);
}

UINT BuildDrawTextFlags(const FontRasterizeRequest& req, bool allow_wrap) noexcept {
    UINT flags = DT_NOPREFIX | DT_EXPANDTABS;
    if (allow_wrap) flags |= DT_WORDBREAK | DT_EDITCONTROL;
    if (req.h_align == FontHAlign::Center) flags |= DT_CENTER;
    else if (req.h_align == FontHAlign::Right) flags |= DT_RIGHT;
    else flags |= DT_LEFT;
    return flags;
}

class Win32GdiFontRasterizer final : public IFontRasterizer {
public:
    std::string BackendName() const override { return "Win32GDI"; }

    void Measure(const FontRasterizeRequest& req,
                 std::uint32_t& out_width,
                 std::uint32_t& out_height) const override {
        if (req.text.empty()) {
            out_width = (req.max_width > 0) ? static_cast<std::uint32_t>(req.max_width) : 0U;
            out_height = (req.max_height > 0) ? static_cast<std::uint32_t>(req.max_height) : 0U;
            return;
        }
        const std::wstring face = graphics::font::detail::ResolveGdiFontFace(req.font_name);
        const std::wstring wide = nemc::Utf8ToWide(req.text);
        ScopedDc dc(::CreateCompatibleDC(nullptr));
        ScopedGdiObj<HFONT> font(dc ? CreateGdiFont(req, face) : nullptr);
        if (!dc || !font) {
            HeadlessFontRasterizer{}.Measure(req, out_width, out_height);
            return;
        }
        ScopedGdiSelect sel_font(dc.hdc, font.handle);
        const int pad = graphics::font::detail::ComputeFontPadding(req);
        int text_w = 1, text_h = 1, top_trim = 0;
        MeasureGdiExtent(dc.hdc, wide, req, pad, text_w, text_h, top_trim);

        out_width = static_cast<std::uint32_t>(
            std::clamp<int>(req.max_width > 0 ? req.max_width : (text_w + pad * 2), 1, 4096));
        out_height = static_cast<std::uint32_t>(
            std::clamp<int>(req.max_height > 0 ? req.max_height : (text_h + pad * 2), 1, 4096));
    }

    FontBitmap RasterizeCodepoint(std::uint32_t codepoint, float font_size_px) const override {
        FontRasterizeRequest req{};
        req.text = graphics::font::detail::EncodeCodepointUtf8(codepoint);
        req.font_size = font_size_px;
        req.tight_glyph_metrics = true;
        return Rasterize(req);
    }

    FontBitmap Rasterize(const FontRasterizeRequest& req) const override {
        if (req.text.empty()) {
            FontBitmap empty{};
            empty.width = (req.max_width > 0) ? static_cast<std::uint32_t>(req.max_width) : 1U;
            empty.height = (req.max_height > 0) ? static_cast<std::uint32_t>(req.max_height) : 1U;
            empty.rgba.assign(static_cast<std::size_t>(empty.width) * empty.height * 4ULL, 0U);
            empty.used_host_font = true;
            return empty;
        }

        const float px = graphics::font::detail::ClampFontSizePx(req.font_size);
        const std::wstring face = graphics::font::detail::ResolveGdiFontFace(req.font_name);
        auto lru_key = graphics::font::detail::MakeGlyphBitmapCacheKey(face, req, px);
        FontBitmap cached_bmp{};
        if (glyph_lru_.Get(lru_key, cached_bmp)) {
            return cached_bmp;
        }

        const std::wstring wide = nemc::Utf8ToWide(req.text);
        ScopedDc dc(::CreateCompatibleDC(nullptr));
        ScopedGdiObj<HFONT> font(dc ? CreateGdiFont(req, face) : nullptr);
        if (!dc || !font) {
            return graphics::font::detail::RasterizeHeadlessFallback(req);
        }

        ScopedGdiSelect sel_font(dc.hdc, font.handle);
        const int pad = graphics::font::detail::ComputeFontPadding(req);
        const bool wrap = (req.max_width > 0);
        int text_w = 1, text_h = 1, top_trim = 0;
        MeasureGdiExtent(dc.hdc, wide, req, pad, text_w, text_h, top_trim);
        const int w = std::clamp<int>(req.max_width > 0 ? req.max_width : (text_w + pad * 2), 1, 4096);
        const int h = std::clamp<int>(req.max_height > 0 ? req.max_height : (text_h + pad * 2), 1, 4096);

        BITMAPINFO bmi{};
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = w;
        bmi.bmiHeader.biHeight = -h;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;

        void* bits = nullptr;
        ScopedGdiObj<HBITMAP> dib(::CreateDIBSection(dc.hdc, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0));
        if (!dib || !bits) {
            return graphics::font::detail::RasterizeHeadlessFallback(req);
        }

        ScopedGdiSelect sel_bmp(dc.hdc, dib.handle);
        std::memset(bits, 0, static_cast<std::size_t>(w) * static_cast<std::size_t>(h) * 4ULL);
        ::SetBkMode(dc.hdc, TRANSPARENT);
        ::SetTextColor(dc.hdc, RGB(255, 255, 255));

        int y_off = pad;
        if (req.max_height > 0 && h > text_h + pad * 2) {
            if (req.v_align == FontVAlign::Center) y_off = (h - text_h) / 2;
            else if (req.v_align == FontVAlign::Bottom) y_off = std::max<int>(pad, h - text_h - pad);
        }
        RECT draw_rc{pad, y_off, std::max<int>(pad + 1, w - pad), std::max<int>(y_off + 1, h - pad)};
        if (req.tight_glyph_metrics && !wrap) {
            ::ExtTextOutW(dc.hdc, pad, y_off - top_trim, ETO_CLIPPED, &draw_rc, wide.c_str(),
                          static_cast<UINT>(wide.size()), nullptr);
        } else {
            ::DrawTextW(dc.hdc, wide.c_str(), static_cast<int>(wide.size()), &draw_rc,
                        BuildDrawTextFlags(req, wrap));
        }
        ::GdiFlush();

        const auto* src = static_cast<const std::uint8_t*>(bits);
        const std::size_t npix = static_cast<std::size_t>(w) * static_cast<std::size_t>(h);
        std::vector<std::uint8_t> cov(npix);
        for (std::size_t i = 0; i < npix; ++i) {
            const std::uint32_t b = src[i * 4ULL + 0];
            const std::uint32_t g = src[i * 4ULL + 1];
            const std::uint32_t r = src[i * 4ULL + 2];
            cov[i] = static_cast<std::uint8_t>((r + g + b + 1U) / 3U);
        }

        FontBitmap bmp{};
        bmp.width = static_cast<std::uint32_t>(w);
        bmp.height = static_cast<std::uint32_t>(h);
        bmp.used_host_font = true;
        graphics::font::detail::CompositeCoverageToRgba(cov, bmp.width, bmp.height, req, bmp.rgba, /*apply_contrast=*/true);
        glyph_lru_.Put(std::move(lru_key), bmp);
        return bmp;
    }

private:
    graphics::font::detail::GlyphBitmapLruCache glyph_lru_;

    static void MeasureGdiExtent(HDC hdc, const std::wstring& wide,
                                 const FontRasterizeRequest& req, int pad,
                                 int& text_w, int& text_h, int& top_trim) noexcept {
        top_trim = 0;
        const bool wrap = (req.max_width > 0);
        if (req.tight_glyph_metrics && !wrap) {
            SIZE sz{};
            TEXTMETRICW tm{};
            if (::GetTextExtentPoint32W(hdc, wide.c_str(), static_cast<int>(wide.size()), &sz)) {
                text_w = std::max<int>(1, static_cast<int>(sz.cx));
                text_h = std::max<int>(1, static_cast<int>(sz.cy));
            }
            if (::GetTextMetricsW(hdc, &tm)) {
                const int lead = std::max<int>(0, static_cast<int>(tm.tmInternalLeading));
                top_trim = (lead > 2) ? (lead - std::max<int>(1, lead / 4)) : 0;
                text_h = std::max<int>(1, static_cast<int>(tm.tmHeight) - top_trim);
            }
            return;
        }
        RECT rc{0, 0, wrap ? std::max<int>(1, req.max_width - pad * 2) : 0, 0};
        ::DrawTextW(hdc, wide.c_str(), static_cast<int>(wide.size()), &rc,
                    BuildDrawTextFlags(req, wrap) | DT_CALCRECT);
        text_w = std::max<int>(1, rc.right - rc.left);
        text_h = std::max<int>(1, rc.bottom - rc.top);
    }
};

#endif // _WIN32

} // namespace

std::uint8_t ApplyFontCoverageContrast(std::uint8_t coverage, float font_size_px) noexcept {
    return graphics::font::detail::ApplyCoverageContrastCurve(coverage, font_size_px);
}

std::unique_ptr<IFontRasterizer> CreateHostFontRasterizer() {
#ifdef _WIN32
    if (auto dwrite = graphics::font::detail::CreateWin32DirectWriteFontRasterizer()) {
        return dwrite;
    }
    return std::make_unique<Win32GdiFontRasterizer>();
#else
    return std::make_unique<HeadlessFontRasterizer>();
#endif
}

std::unique_ptr<IFontRasterizer> CreateWin32GdiFontRasterizer() {
#ifdef _WIN32
    return std::make_unique<Win32GdiFontRasterizer>();
#else
    return std::make_unique<HeadlessFontRasterizer>();
#endif
}

std::unique_ptr<IFontRasterizer> CreateHeadlessFontRasterizer() {
    return std::make_unique<HeadlessFontRasterizer>();
}

} // namespace nemc::thunk
