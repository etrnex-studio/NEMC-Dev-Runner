// SPDX-License-Identifier: Apache-2.0
// Pure-grayscale Win32 DirectWrite font rasterizer with generic family cache, 8 MiB glyph LRU,
// and direct IDWriteFontFace single-glyph fast path (falls back cleanly to IDWriteTextLayout).
#include "thunk/graphics/font/win32_dwrite_font_rasterizer.hpp"
#include "thunk/graphics/font/font_composite.hpp"
#include "thunk/graphics/font/headless_font_fallback.hpp"
#include "thunk/graphics/font/win32_dwrite_font_cache.hpp"

#ifdef _WIN32

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <vector>

namespace nemc::thunk::graphics::font::detail {

namespace {

using DWriteCreateFactoryFn = HRESULT(WINAPI*)(DWRITE_FACTORY_TYPE, REFIID, IUnknown**);

class Win32DirectWriteFontRasterizer final : public IFontRasterizer {
public:
    Win32DirectWriteFontRasterizer(HMODULE dwrite_mod,
                                   ComPtr<IDWriteFactory2> factory,
                                   ComPtr<IDWriteFontCollection> sys_fonts) noexcept
        : dwrite_mod_(dwrite_mod),
          factory_(std::move(factory)),
          sys_fonts_(std::move(sys_fonts)),
          dwrite_cache_(factory_.Get(), sys_fonts_.Get()) {}

    ~Win32DirectWriteFontRasterizer() override {
        glyph_lru_.Clear();
        dwrite_cache_.Clear();
        sys_fonts_.Reset();
        factory_.Reset();
        if (dwrite_mod_) ::FreeLibrary(dwrite_mod_);
    }

    std::string BackendName() const override { return "Win32DirectWrite"; }

    void Measure(const FontRasterizeRequest& req,
                 std::uint32_t& out_width,
                 std::uint32_t& out_height) const override {
        if (req.text.empty()) {
            out_width = (req.max_width > 0) ? static_cast<std::uint32_t>(req.max_width) : 0U;
            out_height = (req.max_height > 0) ? static_cast<std::uint32_t>(req.max_height) : 0U;
            return;
        }
        const std::wstring wide = nemc::Utf8ToWide(req.text);
        if (wide.empty()) {
            out_width = 1U;
            out_height = 1U;
            return;
        }

        const int pad = ComputeFontPadding(req);
        const float px = ClampFontSizePx(req.font_size);
        const ResolvedDWriteFamily resolved = dwrite_cache_.ResolveFamily(req.font_name);
        if (TryMeasureDirectGlyph(wide, req, resolved, px, pad, out_width, out_height)) {
            return;
        }

        ComPtr<IDWriteTextLayout> layout;
        int text_w = 1, text_h = 1;
        float baseline_shift = 0.0f;
        if (!BuildLayout(wide, req, resolved, px, pad, layout, text_w, text_h, baseline_shift)) {
            const auto hl = LayoutHeadlessLines(req);
            const std::uint32_t p2 = req.tight_glyph_metrics ? 0U : 4U;
            out_width = (req.max_width > 0) ? static_cast<std::uint32_t>(req.max_width) : (hl.content_width + p2);
            out_height = (req.max_height > 0) ? static_cast<std::uint32_t>(req.max_height) : (hl.content_height + p2);
            return;
        }
        out_width = static_cast<std::uint32_t>(
            std::clamp<int>(req.max_width > 0 ? req.max_width : (text_w + pad * 2), 1, 4096));
        out_height = static_cast<std::uint32_t>(
            std::clamp<int>(req.max_height > 0 ? req.max_height : (text_h + pad * 2), 1, 4096));
    }

    FontBitmap RasterizeCodepoint(std::uint32_t codepoint, float font_size_px) const override {
        FontRasterizeRequest req{};
        req.text = EncodeCodepointUtf8(codepoint);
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

        const float px = ClampFontSizePx(req.font_size);
        const ResolvedDWriteFamily resolved = dwrite_cache_.ResolveFamily(req.font_name);
        GlyphBitmapCacheKey lru_key = MakeGlyphBitmapCacheKey(resolved.face_name, req, px);
        FontBitmap cached_bmp{};
        if (glyph_lru_.Get(lru_key, cached_bmp)) {
            return cached_bmp;
        }

        const std::wstring wide = nemc::Utf8ToWide(req.text);
        if (wide.empty()) return RasterizeHeadlessFallback(req);

        const int pad = ComputeFontPadding(req);
        FontBitmap bmp{};
        if (TryRasterizeDirectGlyph(wide, req, resolved, px, pad, bmp)) {
            glyph_lru_.Put(std::move(lru_key), bmp);
            return bmp;
        }

        ComPtr<IDWriteTextLayout> layout;
        int text_w = 1, text_h = 1;
        float baseline_shift = 0.0f;
        if (!BuildLayout(wide, req, resolved, px, pad, layout, text_w, text_h, baseline_shift)) {
            return RasterizeHeadlessFallback(req);
        }

        const int w = std::clamp<int>(req.max_width > 0 ? req.max_width : (text_w + pad * 2), 1, 4096);
        const int h = std::clamp<int>(req.max_height > 0 ? req.max_height : (text_h + pad * 2), 1, 4096);

        float y_off = static_cast<float>(pad) + baseline_shift;
        if (req.max_height > 0 && h > text_h + pad * 2) {
            if (req.v_align == FontVAlign::Center) y_off = static_cast<float>((h - text_h) / 2) + baseline_shift;
            else if (req.v_align == FontVAlign::Bottom) y_off = static_cast<float>(std::max<int>(pad, h - text_h - pad)) + baseline_shift;
        }

        std::vector<std::uint8_t> cov(static_cast<std::size_t>(w) * static_cast<std::size_t>(h), 0U);
        GrayscaleTextRenderer renderer(factory_.Get(), cov, w, h, static_cast<float>(pad), y_off);
        (void)layout->Draw(nullptr, &renderer, 0.0f, 0.0f);

        bmp.width = static_cast<std::uint32_t>(w);
        bmp.height = static_cast<std::uint32_t>(h);
        bmp.used_host_font = true;
        CompositeCoverageToRgba(cov, bmp.width, bmp.height, req, bmp.rgba, /*apply_contrast=*/true);
        glyph_lru_.Put(std::move(lru_key), bmp);
        return bmp;
    }

private:
    [[nodiscard]] bool PrepareDirectGlyph(const std::wstring& wide,
                                          const FontRasterizeRequest& req,
                                          const ResolvedDWriteFamily& resolved,
                                          float px,
                                          ComPtr<IDWriteFontFace>& out_face,
                                          UINT16& out_glyph_index,
                                          float& out_advance_px,
                                          TightVerticalMetrics& out_tight) const noexcept {
        if (!req.tight_glyph_metrics || req.max_width > 0 || req.max_height > 0 || req.underline) {
            return false;
        }
        std::uint32_t cp = 0;
        if (!TryExtractSingleCodepoint(wide, cp)) return false;

        const DWRITE_FONT_WEIGHT weight = req.bold ? DWRITE_FONT_WEIGHT_BOLD : DWRITE_FONT_WEIGHT_NORMAL;
        const DWRITE_FONT_STYLE style = req.italic ? DWRITE_FONT_STYLE_ITALIC : DWRITE_FONT_STYLE_NORMAL;
        out_face = dwrite_cache_.GetOrCreateFace(resolved, weight, style);
        if (!out_face || out_face->GetSimulations() != DWRITE_FONT_SIMULATIONS_NONE) return false;

        UINT16 gid = 0;
        if (FAILED(out_face->GetGlyphIndices(&cp, 1U, &gid)) || gid == 0U) {
            // Codepoint not present in primary face; fall back to IDWriteTextLayout font fallback.
            return false;
        }

        DWRITE_FONT_METRICS fm{};
        out_face->GetMetrics(&fm);
        DWRITE_GLYPH_METRICS dgm{};
        if (fm.designUnitsPerEm == 0 ||
            FAILED(out_face->GetDesignGlyphMetrics(&gid, 1U, &dgm, FALSE))) {
            return false;
        }

        out_tight = dwrite_cache_.ResolveTightMetrics(resolved, out_face.Get(), weight, style, px);
        if (!out_tight.valid) return false;
        out_glyph_index = gid;
        out_advance_px = static_cast<float>(dgm.advanceWidth) * (px / static_cast<float>(fm.designUnitsPerEm));
        return true;
    }

    [[nodiscard]] bool TryMeasureDirectGlyph(const std::wstring& wide,
                                             const FontRasterizeRequest& req,
                                             const ResolvedDWriteFamily& resolved,
                                             float px,
                                             int pad,
                                             std::uint32_t& out_width,
                                             std::uint32_t& out_height) const noexcept {
        ComPtr<IDWriteFontFace> face;
        UINT16 gid = 0;
        float advance_px = 0.0f;
        TightVerticalMetrics tight{};
        if (!PrepareDirectGlyph(wide, req, resolved, px, face, gid, advance_px, tight)) return false;

        const int text_w = std::max<int>(1, static_cast<int>(std::ceil(advance_px)));
        out_width = static_cast<std::uint32_t>(std::clamp<int>(text_w + pad * 2, 1, 4096));
        out_height = static_cast<std::uint32_t>(std::clamp<int>(tight.height_px + pad * 2, 1, 4096));
        return true;
    }

    [[nodiscard]] bool TryRasterizeDirectGlyph(const std::wstring& wide,
                                               const FontRasterizeRequest& req,
                                               const ResolvedDWriteFamily& resolved,
                                               float px,
                                               int pad,
                                               FontBitmap& out_bmp) const {
        ComPtr<IDWriteFontFace> face;
        UINT16 gid = 0;
        float advance_px = 0.0f;
        TightVerticalMetrics tight{};
        if (!PrepareDirectGlyph(wide, req, resolved, px, face, gid, advance_px, tight)) return false;

        const int text_w = std::max<int>(1, static_cast<int>(std::ceil(advance_px)));
        const int w = std::clamp<int>(text_w + pad * 2, 1, 4096);
        const int h = std::clamp<int>(tight.height_px + pad * 2, 1, 4096);

        DWRITE_GLYPH_RUN run{};
        run.fontFace = face.Get();
        run.fontEmSize = px;
        run.glyphCount = 1U;
        run.glyphIndices = &gid;
        run.glyphAdvances = &advance_px;
        run.glyphOffsets = nullptr;
        run.isSideways = FALSE;
        run.bidiLevel = 0U;

        std::vector<std::uint8_t> cov(static_cast<std::size_t>(w) * static_cast<std::size_t>(h), 0U);
        std::vector<std::uint8_t> scratch;
        const float origin_x = static_cast<float>(pad);
        const float origin_y = std::round(static_cast<float>(pad + tight.ascent_px));
        if (!RasterizeGlyphRunToCoverage(factory_.Get(), &run, origin_x, origin_y, cov, scratch, w, h)) {
            return false;
        }

        out_bmp.width = static_cast<std::uint32_t>(w);
        out_bmp.height = static_cast<std::uint32_t>(h);
        out_bmp.used_host_font = true;
        CompositeCoverageToRgba(cov, out_bmp.width, out_bmp.height, req, out_bmp.rgba, /*apply_contrast=*/true);
        return true;
    }

    [[nodiscard]] bool BuildLayout(const std::wstring& wide,
                                   const FontRasterizeRequest& req,
                                   const ResolvedDWriteFamily& resolved,
                                   float px,
                                   int pad,
                                   ComPtr<IDWriteTextLayout>& out_layout,
                                   int& out_text_w,
                                   int& out_text_h,
                                   float& out_baseline_shift) const noexcept {
        const DWRITE_FONT_WEIGHT weight = req.bold ? DWRITE_FONT_WEIGHT_BOLD : DWRITE_FONT_WEIGHT_NORMAL;
        const DWRITE_FONT_STYLE style = req.italic ? DWRITE_FONT_STYLE_ITALIC : DWRITE_FONT_STYLE_NORMAL;
        const bool wrap = (req.max_width > 0);
        ComPtr<IDWriteTextFormat> fmt =
            dwrite_cache_.GetOrCreateFormat(resolved.face_name, weight, style, px, wrap, req.h_align);
        if (!fmt) return false;

        const float layout_max_w = wrap ? static_cast<float>(std::max<int>(1, req.max_width - pad * 2)) : 4096.0f;
        const float layout_max_h = (req.max_height > 0)
            ? static_cast<float>(std::max<int>(1, req.max_height - pad * 2)) : 4096.0f;

        const HRESULT hr = factory_->CreateTextLayout(
            wide.c_str(), static_cast<UINT32>(wide.size()), fmt.Get(),
            layout_max_w, layout_max_h, out_layout.Put());
        if (FAILED(hr) || !out_layout) return false;

        if (req.underline) {
            (void)out_layout->SetUnderline(TRUE, DWRITE_TEXT_RANGE{0U, static_cast<UINT32>(wide.size())});
        }

        DWRITE_TEXT_METRICS tm{};
        if (FAILED(out_layout->GetMetrics(&tm))) return false;
        out_text_w = std::max<int>(1, static_cast<int>(std::ceil(tm.widthIncludingTrailingWhitespace)));
        out_text_h = std::max<int>(1, static_cast<int>(std::ceil(tm.height)));
        out_baseline_shift = 0.0f;

        if (req.tight_glyph_metrics && !wrap && tm.lineCount <= 1U) {
            DWRITE_LINE_METRICS lm{};
            UINT32 actual_lines = 0;
            const TightVerticalMetrics tight =
                dwrite_cache_.ResolveTightMetrics(resolved, nullptr, weight, style, px);
            if (tight.valid && SUCCEEDED(out_layout->GetLineMetrics(&lm, 1U, &actual_lines)) && actual_lines >= 1U) {
                out_text_h = tight.height_px;
                out_baseline_shift = static_cast<float>(tight.ascent_px) - lm.baseline;
            }
        }
        return true;
    }

    HMODULE dwrite_mod_ = nullptr;
    ComPtr<IDWriteFactory2> factory_;
    ComPtr<IDWriteFontCollection> sys_fonts_;
    DirectWriteFontCache dwrite_cache_;
    GlyphBitmapLruCache glyph_lru_;
};

} // namespace

std::unique_ptr<IFontRasterizer> CreateWin32DirectWriteFontRasterizer() {
    HMODULE mod = ::LoadLibraryW(L"dwrite.dll");
    if (!mod) return nullptr;
    const auto create_fn = reinterpret_cast<DWriteCreateFactoryFn>(
        ::GetProcAddress(mod, "DWriteCreateFactory"));
    if (!create_fn) {
        ::FreeLibrary(mod);
        return nullptr;
    }

    ComPtr<IDWriteFactory2> factory2;
    HRESULT hr = create_fn(
        DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory2),
        reinterpret_cast<IUnknown**>(factory2.Put()));
    if (FAILED(hr) || !factory2) {
        hr = create_fn(
            DWRITE_FACTORY_TYPE_ISOLATED, __uuidof(IDWriteFactory2),
            reinterpret_cast<IUnknown**>(factory2.Put()));
    }
    if (FAILED(hr) || !factory2) {
        ::FreeLibrary(mod);
        return nullptr;
    }

    ComPtr<IDWriteFontCollection> sys_fonts;
    if (FAILED(factory2->GetSystemFontCollection(sys_fonts.Put(), FALSE)) || !sys_fonts) {
        factory2.Reset();
        ::FreeLibrary(mod);
        return nullptr;
    }

    return std::make_unique<Win32DirectWriteFontRasterizer>(
        mod, std::move(factory2), std::move(sys_fonts));
}

} // namespace nemc::thunk::graphics::font::detail

#endif // _WIN32
