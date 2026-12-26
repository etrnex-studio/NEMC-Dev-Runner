// SPDX-License-Identifier: Apache-2.0
// Pure-grayscale Win32 DirectWrite font rasterizer with Android StaticLayout-matched metrics.
// Dynamically loads dwrite.dll so environments without DirectWrite fall back cleanly to GDI.
#include "thunk/graphics/font/win32_dwrite_font_rasterizer.hpp"
#include "thunk/graphics/font/font_composite.hpp"
#include "thunk/graphics/font/headless_font_fallback.hpp"

#ifdef _WIN32

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace nemc::thunk::graphics::font::detail {

namespace {

using DWriteCreateFactoryFn = HRESULT(WINAPI*)(DWRITE_FACTORY_TYPE, REFIID, IUnknown**);

struct TightVerticalMetrics {
    int ascent_px = 0;
    int descent_px = 0;
    int height_px = 1;
    bool valid = false;
};

[[nodiscard]] std::int16_t ReadBeI16(const std::uint8_t* p) noexcept {
    return static_cast<std::int16_t>((static_cast<std::uint16_t>(p[0]) << 8) | p[1]);
}

[[nodiscard]] TightVerticalMetrics ComputeTightMetricsForFace(IDWriteFontFace* face,
                                                              float font_px) noexcept {
    TightVerticalMetrics out{};
    if (!face) return out;

    DWRITE_FONT_METRICS fm{};
    face->GetMetrics(&fm);
    if (fm.designUnitsPerEm == 0) return out;
    const float scale = font_px / static_cast<float>(fm.designUnitsPerEm);

    float asc_px = 0.0f;
    float desc_px = 0.0f;
    const void* tbl_data = nullptr;
    UINT32 tbl_size = 0;
    void* tbl_ctx = nullptr;
    BOOL exists = FALSE;
    if (SUCCEEDED(face->TryGetFontTable(DWRITE_MAKE_OPENTYPE_TAG('O', 'S', '/', '2'),
                                        &tbl_data, &tbl_size, &tbl_ctx, &exists)) &&
        exists && tbl_data && tbl_size >= 72U) {
        const auto* bytes = static_cast<const std::uint8_t*>(tbl_data);
        const std::int16_t typo_asc = ReadBeI16(bytes + 68);
        const std::int16_t typo_desc = ReadBeI16(bytes + 70);
        const int pos_desc = (typo_desc < 0) ? -static_cast<int>(typo_desc) : static_cast<int>(typo_desc);
        if (typo_asc > 0 && pos_desc >= 0 && (static_cast<int>(typo_asc) + pos_desc) > 0) {
            asc_px = static_cast<float>(typo_asc) * scale;
            desc_px = static_cast<float>(pos_desc) * scale;
        }
    }
    if (tbl_ctx) face->ReleaseFontTable(tbl_ctx);

    if (asc_px <= 0.0f) {
        const float raw_asc = static_cast<float>(fm.ascent) * scale;
        const float cap_h = static_cast<float>(fm.capHeight) * scale;
        asc_px = (cap_h > 0.0f && raw_asc > cap_h * 1.22f) ? (cap_h * 1.18f) : raw_asc;
        desc_px = static_cast<float>(fm.descent) * scale;
    }

    out.ascent_px = std::max<int>(1, static_cast<int>(std::ceil(asc_px)));
    out.descent_px = std::max<int>(0, static_cast<int>(std::ceil(desc_px)));
    out.height_px = std::max<int>(1, out.ascent_px + out.descent_px);
    out.valid = true;
    return out;
}

class Win32DirectWriteFontRasterizer final : public IFontRasterizer {
public:
    Win32DirectWriteFontRasterizer(HMODULE dwrite_mod,
                                   ComPtr<IDWriteFactory2> factory,
                                   ComPtr<IDWriteFontCollection> sys_fonts) noexcept
        : dwrite_mod_(dwrite_mod),
          factory_(std::move(factory)),
          sys_fonts_(std::move(sys_fonts)) {}

    ~Win32DirectWriteFontRasterizer() override {
        {
            std::lock_guard lk(cache_mu_);
            format_cache_.clear();
            metrics_cache_.clear();
        }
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
        ComPtr<IDWriteTextLayout> layout;
        int text_w = 1, text_h = 1;
        float baseline_shift = 0.0f;
        if (!BuildLayout(wide, req, pad, layout, text_w, text_h, baseline_shift)) {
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

        const std::wstring wide = nemc::Utf8ToWide(req.text);
        if (wide.empty()) return RasterizeHeadlessFallback(req);

        const int pad = ComputeFontPadding(req);
        ComPtr<IDWriteTextLayout> layout;
        int text_w = 1, text_h = 1;
        float baseline_shift = 0.0f;
        if (!BuildLayout(wide, req, pad, layout, text_w, text_h, baseline_shift)) {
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

        FontBitmap bmp{};
        bmp.width = static_cast<std::uint32_t>(w);
        bmp.height = static_cast<std::uint32_t>(h);
        bmp.used_host_font = true;
        CompositeCoverageToRgba(cov, bmp.width, bmp.height, req, bmp.rgba, /*apply_contrast=*/true);
        return bmp;
    }

private:
    static constexpr std::size_t kMaxCachedEntries = 256U;

    struct MetricsCacheKey {
        std::wstring face;
        std::uint32_t weight = 0;
        std::uint32_t style = 0;
        std::int32_t px_tenths = 0;
        bool operator==(const MetricsCacheKey& o) const noexcept = default;
    };
    struct MetricsCacheHash {
        [[nodiscard]] std::size_t operator()(const MetricsCacheKey& k) const noexcept {
            std::size_t h = std::hash<std::wstring>{}(k.face);
            h ^= (static_cast<std::size_t>(k.weight) * 0x9E3779B9U) + (h << 6) + (h >> 2);
            h ^= (static_cast<std::size_t>(k.style) * 0x85EBCA6BU) + (h << 6) + (h >> 2);
            h ^= (static_cast<std::size_t>(k.px_tenths) * 0xC2B2AE35U) + (h << 6) + (h >> 2);
            return h;
        }
    };

    struct FormatCacheKey {
        std::wstring face;
        std::uint32_t weight = 0;
        std::uint32_t style = 0;
        std::int32_t px_tenths = 0;
        std::uint8_t wrap = 0;
        std::uint8_t h_align = 0;
        bool operator==(const FormatCacheKey& o) const noexcept = default;
    };
    struct FormatCacheHash {
        [[nodiscard]] std::size_t operator()(const FormatCacheKey& k) const noexcept {
            std::size_t h = std::hash<std::wstring>{}(k.face);
            h ^= (static_cast<std::size_t>(k.weight) * 0x9E3779B9U) + (h << 6) + (h >> 2);
            h ^= (static_cast<std::size_t>(k.style) * 0x85EBCA6BU) + (h << 6) + (h >> 2);
            h ^= (static_cast<std::size_t>(k.px_tenths) * 0xC2B2AE35U) + (h << 6) + (h >> 2);
            h ^= (static_cast<std::size_t>((k.wrap << 4) | k.h_align) * 0x27D4EB2FU) + (h << 6) + (h >> 2);
            return h;
        }
    };

    [[nodiscard]] TightVerticalMetrics ResolveTightVerticalMetrics(const std::wstring& face_name,
                                                                   DWRITE_FONT_WEIGHT weight,
                                                                   DWRITE_FONT_STYLE style,
                                                                   float font_px) const noexcept {
        if (!sys_fonts_) return {};
        const MetricsCacheKey key{face_name, static_cast<std::uint32_t>(weight),
                                  static_cast<std::uint32_t>(style),
                                  static_cast<std::int32_t>(std::lround(font_px * 10.0f))};
        {
            std::lock_guard lk(cache_mu_);
            if (auto it = metrics_cache_.find(key); it != metrics_cache_.end()) return it->second;
        }
        UINT32 fam_idx = 0;
        BOOL exists = FALSE;
        auto try_family = [&](const wchar_t* name) noexcept -> bool {
            return name && name[0] != L'\0' &&
                   SUCCEEDED(sys_fonts_->FindFamilyName(name, &fam_idx, &exists)) && exists;
        };
        bool found = try_family(face_name.c_str());
        if (!found) {
            for (const wchar_t* cand : {L"Microsoft YaHei UI", L"Microsoft YaHei", L"Segoe UI", L"Arial", L"Tahoma"}) {
                if (try_family(cand)) { found = true; break; }
            }
        }
        if (!found) {
            if (sys_fonts_->GetFontFamilyCount() == 0U) return {};
            fam_idx = 0U;
        }
        ComPtr<IDWriteFontFamily> family;
        if (FAILED(sys_fonts_->GetFontFamily(fam_idx, family.Put())) || !family) return {};
        ComPtr<IDWriteFont> font;
        if (FAILED(family->GetFirstMatchingFont(weight, DWRITE_FONT_STRETCH_NORMAL, style, font.Put())) || !font) {
            return {};
        }
        ComPtr<IDWriteFontFace> face;
        if (FAILED(font->CreateFontFace(face.Put())) || !face) return {};
        const TightVerticalMetrics res = ComputeTightMetricsForFace(face.Get(), font_px);
        {
            std::lock_guard lk(cache_mu_);
            if (metrics_cache_.size() >= kMaxCachedEntries) metrics_cache_.clear();
            metrics_cache_[key] = res;
        }
        return res;
    }

    [[nodiscard]] ComPtr<IDWriteTextFormat> GetOrCreateTextFormat(const std::wstring& face,
                                                                  DWRITE_FONT_WEIGHT weight,
                                                                  DWRITE_FONT_STYLE style,
                                                                  float px,
                                                                  bool wrap,
                                                                  FontHAlign h_align) const noexcept {
        const FormatCacheKey key{face, static_cast<std::uint32_t>(weight),
                                 static_cast<std::uint32_t>(style),
                                 static_cast<std::int32_t>(std::lround(px * 10.0f)),
                                 static_cast<std::uint8_t>(wrap ? 1U : 0U),
                                 static_cast<std::uint8_t>(h_align)};
        {
            std::lock_guard lk(cache_mu_);
            if (auto it = format_cache_.find(key); it != format_cache_.end() && it->second) {
                IDWriteTextFormat* raw = it->second.Get();
                raw->AddRef();
                ComPtr<IDWriteTextFormat> ref;
                ref.Reset(raw);
                return ref;
            }
        }
        ComPtr<IDWriteTextFormat> fmt;
        const HRESULT hr = factory_->CreateTextFormat(
            face.c_str(), sys_fonts_.Get(), weight, style,
            DWRITE_FONT_STRETCH_NORMAL, px, L"zh-CN", fmt.Put());
        if (FAILED(hr) || !fmt) return {};
        (void)fmt->SetWordWrapping(wrap ? DWRITE_WORD_WRAPPING_WRAP : DWRITE_WORD_WRAPPING_NO_WRAP);
        if (h_align == FontHAlign::Center) (void)fmt->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER);
        else if (h_align == FontHAlign::Right) (void)fmt->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_TRAILING);
        else (void)fmt->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_LEADING);
        {
            std::lock_guard lk(cache_mu_);
            if (format_cache_.size() >= kMaxCachedEntries) format_cache_.clear();
            IDWriteTextFormat* raw = fmt.Get();
            raw->AddRef();
            ComPtr<IDWriteTextFormat> cached;
            cached.Reset(raw);
            format_cache_.emplace(key, std::move(cached));
        }
        return fmt;
    }

    [[nodiscard]] bool BuildLayout(const std::wstring& wide,
                                   const FontRasterizeRequest& req,
                                   int pad,
                                   ComPtr<IDWriteTextLayout>& out_layout,
                                   int& out_text_w,
                                   int& out_text_h,
                                   float& out_baseline_shift) const noexcept {
        const float px = ClampFontSizePx(req.font_size);
        const std::wstring face = ResolveWindowsFontFace(req.font_name);
        const DWRITE_FONT_WEIGHT weight = req.bold ? DWRITE_FONT_WEIGHT_BOLD : DWRITE_FONT_WEIGHT_NORMAL;
        const DWRITE_FONT_STYLE style = req.italic ? DWRITE_FONT_STYLE_ITALIC : DWRITE_FONT_STYLE_NORMAL;
        const bool wrap = (req.max_width > 0);
        ComPtr<IDWriteTextFormat> fmt = GetOrCreateTextFormat(face, weight, style, px, wrap, req.h_align);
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

        // Match Android StaticLayout(includePad=false): strip WinAscent/internal-leading bloat
        // and snap the line baseline to an exact integer pixel row.
        if (req.tight_glyph_metrics && !wrap && tm.lineCount <= 1U) {
            DWRITE_LINE_METRICS lm{};
            UINT32 actual_lines = 0;
            const TightVerticalMetrics tight = ResolveTightVerticalMetrics(face, weight, style, px);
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
    mutable std::mutex cache_mu_;
    mutable std::unordered_map<MetricsCacheKey, TightVerticalMetrics, MetricsCacheHash> metrics_cache_;
    mutable std::unordered_map<FormatCacheKey, ComPtr<IDWriteTextFormat>, FormatCacheHash> format_cache_;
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
