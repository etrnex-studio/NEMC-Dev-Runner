// SPDX-License-Identifier: Apache-2.0
// Pure-grayscale Win32 DirectWrite font rasterizer with 8-bit coverage LRU, Measure() cache,
// simulated-face/multi-char direct glyph runs, dynamic fallback chain, and layout handoff.
#include "thunk/graphics/font/win32_dwrite_font_rasterizer.hpp"
#include "thunk/graphics/font/font_composite.hpp"
#include "thunk/graphics/font/headless_font_fallback.hpp"
#include "thunk/graphics/font/win32_dwrite_direct_run.hpp"

#ifdef _WIN32

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <memory>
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
        coverage_lru_.Clear();
        measure_cache_.Clear();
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

        const float px = ClampFontSizePx(req.font_size);
        const ResolvedDWriteFamily resolved = dwrite_cache_.ResolveFamily(req.font_name);
        GlyphCoverageCacheKey mkey = MakeFontMeasureCacheKey(resolved.face_name, req, px);
        if (measure_cache_.Get(mkey, out_width, out_height)) {
            return;
        }

        const std::wstring wide = nemc::Utf8ToWide(req.text);
        if (wide.empty()) {
            out_width = 1U;
            out_height = 1U;
            return;
        }

        const int pad = ComputeFontPadding(req);
        if (TryMeasureDirectString(wide, req, resolved, px, pad, out_width, out_height)) {
            measure_cache_.Put(std::move(mkey), out_width, out_height);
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
        measure_cache_.Put(mkey, out_width, out_height);
        dwrite_cache_.StashRecentLayout(std::move(mkey), std::move(layout), text_w, text_h, baseline_shift);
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
        GlyphCoverageCacheKey cov_key = MakeGlyphCoverageCacheKey(resolved.face_name, req, px);
        if (auto cached_mask = coverage_lru_.Get(cov_key)) {
            FontBitmap bmp{};
            bmp.width = cached_mask->width;
            bmp.height = cached_mask->height;
            bmp.used_host_font = cached_mask->used_host_font;
            CompositeCoverageToRgba(cached_mask->coverage, bmp.width, bmp.height, req, bmp.rgba, /*apply_contrast=*/true);
            return bmp;
        }

        const std::wstring wide = nemc::Utf8ToWide(req.text);
        if (wide.empty()) return RasterizeHeadlessFallback(req);

        const int pad = ComputeFontPadding(req);
        auto mask = std::make_shared<CachedCoverageMask>();
        if (TryRasterizeDirectString(wide, req, resolved, px, pad, *mask)) {
            measure_cache_.Put(ToMeasureCacheKey(cov_key), mask->width, mask->height);
            coverage_lru_.Put(std::move(cov_key), mask);
            FontBitmap bmp{};
            bmp.width = mask->width;
            bmp.height = mask->height;
            bmp.used_host_font = mask->used_host_font;
            CompositeCoverageToRgba(mask->coverage, bmp.width, bmp.height, req, bmp.rgba, /*apply_contrast=*/true);
            return bmp;
        }

        ComPtr<IDWriteTextLayout> layout;
        int text_w = 1, text_h = 1;
        float baseline_shift = 0.0f;
        const GlyphCoverageCacheKey mkey = ToMeasureCacheKey(cov_key);
        if (!dwrite_cache_.TakeRecentLayout(mkey, layout, text_w, text_h, baseline_shift)) {
            if (!BuildLayout(wide, req, resolved, px, pad, layout, text_w, text_h, baseline_shift)) {
                return RasterizeHeadlessFallback(req);
            }
        }

        const int w = std::clamp<int>(req.max_width > 0 ? req.max_width : (text_w + pad * 2), 1, 4096);
        const int h = std::clamp<int>(req.max_height > 0 ? req.max_height : (text_h + pad * 2), 1, 4096);

        float y_off = static_cast<float>(pad) + baseline_shift;
        if (req.max_height > 0 && h > text_h + pad * 2) {
            if (req.v_align == FontVAlign::Center) y_off = static_cast<float>((h - text_h) / 2) + baseline_shift;
            else if (req.v_align == FontVAlign::Bottom) y_off = static_cast<float>(std::max<int>(pad, h - text_h - pad)) + baseline_shift;
        }

        mask->width = static_cast<std::uint32_t>(w);
        mask->height = static_cast<std::uint32_t>(h);
        mask->used_host_font = true;
        mask->coverage.assign(static_cast<std::size_t>(w) * static_cast<std::size_t>(h), 0U);

        auto& scratch = GetDirectWriteTlsScratch();
        GrayscaleTextRenderer renderer(
            factory_.Get(), mask->coverage, scratch.alpha_scratch, w, h, static_cast<float>(pad), y_off);
        (void)layout->Draw(nullptr, &renderer, 0.0f, 0.0f);

        measure_cache_.Put(mkey, mask->width, mask->height);
        coverage_lru_.Put(std::move(cov_key), mask);

        FontBitmap bmp{};
        bmp.width = mask->width;
        bmp.height = mask->height;
        bmp.used_host_font = true;
        CompositeCoverageToRgba(mask->coverage, bmp.width, bmp.height, req, bmp.rgba, /*apply_contrast=*/true);
        return bmp;
    }

private:
    [[nodiscard]] bool TryMeasureDirectString(const std::wstring& wide,
                                              const FontRasterizeRequest& req,
                                              const ResolvedDWriteFamily& resolved,
                                              float px,
                                              int pad,
                                              std::uint32_t& out_width,
                                              std::uint32_t& out_height) const noexcept {
        auto& scratch = GetDirectWriteTlsScratch();
        PreparedDirectString prep{};
        if (!PrepareDirectStringRuns(dwrite_cache_, wide, req, resolved, px, scratch, prep)) {
            return false;
        }
        out_width = static_cast<std::uint32_t>(std::clamp<int>(prep.text_w + pad * 2, 1, 4096));
        out_height = static_cast<std::uint32_t>(std::clamp<int>(prep.text_h + pad * 2, 1, 4096));
        return true;
    }

    [[nodiscard]] bool TryRasterizeDirectString(const std::wstring& wide,
                                                const FontRasterizeRequest& req,
                                                const ResolvedDWriteFamily& resolved,
                                                float px,
                                                int pad,
                                                CachedCoverageMask& out_mask) const {
        auto& scratch = GetDirectWriteTlsScratch();
        PreparedDirectString prep{};
        if (!PrepareDirectStringRuns(dwrite_cache_, wide, req, resolved, px, scratch, prep)) {
            return false;
        }

        const int w = std::clamp<int>(prep.text_w + pad * 2, 1, 4096);
        const int h = std::clamp<int>(prep.text_h + pad * 2, 1, 4096);
        out_mask.width = static_cast<std::uint32_t>(w);
        out_mask.height = static_cast<std::uint32_t>(h);
        out_mask.used_host_font = true;
        out_mask.coverage.assign(static_cast<std::size_t>(w) * static_cast<std::size_t>(h), 0U);

        float origin_x = static_cast<float>(pad);
        const float origin_y = std::round(static_cast<float>(pad + prep.ascent_px));
        for (const auto& slice : scratch.runs) {
            DWRITE_GLYPH_RUN run{};
            run.fontFace = slice.face;
            run.fontEmSize = px;
            run.glyphCount = slice.glyph_count;
            run.glyphIndices = scratch.glyph_indices.data() + slice.glyph_offset;
            run.glyphAdvances = scratch.glyph_advances.data() + slice.glyph_offset;
            run.glyphOffsets = nullptr;
            run.isSideways = FALSE;
            run.bidiLevel = 0U;
            if (!RasterizeGlyphRunToCoverage(
                    factory_.Get(), &run, origin_x, origin_y,
                    out_mask.coverage, scratch.alpha_scratch, w, h)) {
                return false;
            }
            origin_x += slice.total_advance_px;
        }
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
            const FaceVerticalMetrics vm =
                dwrite_cache_.ResolveVerticalMetrics(resolved, nullptr, weight, style, px);
            if (vm.valid && SUCCEEDED(out_layout->GetLineMetrics(&lm, 1U, &actual_lines)) && actual_lines >= 1U) {
                out_text_h = vm.tight_height_px;
                out_baseline_shift = static_cast<float>(vm.tight_ascent_px) - lm.baseline;
            }
        }
        return true;
    }

    HMODULE dwrite_mod_ = nullptr;
    ComPtr<IDWriteFactory2> factory_;
    ComPtr<IDWriteFontCollection> sys_fonts_;
    DirectWriteFontCache dwrite_cache_;
    GlyphCoverageLruCache coverage_lru_;
    FontMeasureLruCache measure_cache_;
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
