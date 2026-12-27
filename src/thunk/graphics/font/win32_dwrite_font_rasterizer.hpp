// SPDX-License-Identifier: Apache-2.0
// Win32 shared font helpers, RAII COM pointer, and DirectWrite grayscale glyph renderer.
#pragma once

#include "nemc/common/utf_codec.hpp"
#include "nemc/thunk/font_rasterizer.hpp"
#include "thunk/graphics/font/font_cache.hpp"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#include <dwrite_2.h>

namespace nemc::thunk::graphics::font::detail {

template <typename T>
class ComPtr {
public:
    ComPtr() noexcept = default;
    ~ComPtr() noexcept { Reset(); }
    ComPtr(const ComPtr&) = delete;
    ComPtr& operator=(const ComPtr&) = delete;
    ComPtr(ComPtr&& other) noexcept : ptr_(other.ptr_) { other.ptr_ = nullptr; }
    ComPtr& operator=(ComPtr&& other) noexcept {
        if (this != &other) { Reset(); ptr_ = other.ptr_; other.ptr_ = nullptr; }
        return *this;
    }

    void Reset(T* next = nullptr) noexcept { if (ptr_) ptr_->Release(); ptr_ = next; }
    [[nodiscard]] T* Get() const noexcept { return ptr_; }
    [[nodiscard]] T* operator->() const noexcept { return ptr_; }
    [[nodiscard]] explicit operator bool() const noexcept { return ptr_ != nullptr; }
    [[nodiscard]] T** Put() noexcept { Reset(); return &ptr_; }

private:
    T* ptr_ = nullptr;
};

template <typename T>
[[nodiscard]] inline ComPtr<T> RetainComPtr(T* raw) noexcept {
    ComPtr<T> out;
    if (raw) {
        raw->AddRef();
        out.Reset(raw);
    }
    return out;
}

struct FaceVerticalMetrics {
    int tight_ascent_px = 0;
    int tight_descent_px = 0;
    int tight_height_px = 1;
    int natural_ascent_px = 0;
    int natural_descent_px = 0;
    int natural_height_px = 1;
    bool valid = false;
};

[[nodiscard]] inline FaceVerticalMetrics ComputeVerticalMetricsForFace(IDWriteFontFace* face,
                                                                       float font_px) noexcept {
    FaceVerticalMetrics out{};
    if (!face) return out;
    DWRITE_FONT_METRICS fm{};
    face->GetMetrics(&fm);
    if (fm.designUnitsPerEm == 0) return out;
    const float scale = font_px / static_cast<float>(fm.designUnitsPerEm);
    out.natural_ascent_px = std::max<int>(1, static_cast<int>(std::ceil(static_cast<float>(fm.ascent) * scale)));
    out.natural_descent_px = std::max<int>(0, static_cast<int>(std::ceil(static_cast<float>(fm.descent) * scale)));
    const float nat_total = static_cast<float>(fm.ascent + fm.descent + std::max<INT16>(0, fm.lineGap)) * scale;
    out.natural_height_px = std::max<int>(out.natural_ascent_px + out.natural_descent_px,
                                          static_cast<int>(std::ceil(nat_total)));

    float asc_px = 0.0f, desc_px = 0.0f;
    const void* tbl_data = nullptr;
    UINT32 tbl_size = 0;
    void* tbl_ctx = nullptr;
    BOOL exists = FALSE;
    if (SUCCEEDED(face->TryGetFontTable(DWRITE_MAKE_OPENTYPE_TAG('O', 'S', '/', '2'),
                                        &tbl_data, &tbl_size, &tbl_ctx, &exists)) &&
        exists && tbl_data && tbl_size >= 72U) {
        const auto* b = static_cast<const std::uint8_t*>(tbl_data);
        const auto typo_asc = static_cast<std::int16_t>((static_cast<std::uint16_t>(b[68]) << 8) | b[69]);
        const auto typo_desc = static_cast<std::int16_t>((static_cast<std::uint16_t>(b[70]) << 8) | b[71]);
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
    out.tight_ascent_px = std::max<int>(1, static_cast<int>(std::ceil(asc_px)));
    out.tight_descent_px = std::max<int>(0, static_cast<int>(std::ceil(desc_px)));
    out.tight_height_px = std::max<int>(1, out.tight_ascent_px + out.tight_descent_px);
    out.valid = true;
    return out;
}

[[nodiscard]] inline bool IsWin32GdiFontInstalled(const wchar_t* face_name) noexcept {
    if (!face_name || face_name[0] == L'\0') return false;
    HDC hdc = ::CreateCompatibleDC(nullptr);
    if (!hdc) return false;
    LOGFONTW lf{};
    lf.lfCharSet = DEFAULT_CHARSET;
    const std::size_t len = std::min<std::size_t>(std::wcslen(face_name), LF_FACESIZE - 1U);
    std::memcpy(lf.lfFaceName, face_name, len * sizeof(wchar_t));
    lf.lfFaceName[len] = L'\0';
    bool found = false;
    auto cb = [](const LOGFONTW*, const TEXTMETRICW*, DWORD, LPARAM lp) -> int {
        *reinterpret_cast<bool*>(lp) = true;
        return 0;
    };
    (void)::EnumFontFamiliesExW(hdc, &lf, cb, reinterpret_cast<LPARAM>(&found), 0);
    ::DeleteDC(hdc);
    return found;
}

[[nodiscard]] inline const std::wstring& DefaultInstalledSansFace() {
    static const std::wstring kFace = []() -> std::wstring {
        for (const wchar_t* cand : {L"Microsoft YaHei UI", L"Microsoft YaHei", L"Segoe UI", L"Arial", L"Tahoma"}) {
            if (IsWin32GdiFontInstalled(cand)) return std::wstring(cand);
        }
        return std::wstring(L"Arial");
    }();
    return kFace;
}

[[nodiscard]] inline const std::wstring& DefaultInstalledSerifFace() {
    static const std::wstring kFace = []() -> std::wstring {
        for (const wchar_t* cand : {L"SimSun", L"Times New Roman", L"Georgia"}) {
            if (IsWin32GdiFontInstalled(cand)) return std::wstring(cand);
        }
        return DefaultInstalledSansFace();
    }();
    return kFace;
}

[[nodiscard]] inline const std::wstring& DefaultInstalledMonoFace() {
    static const std::wstring kFace = []() -> std::wstring {
        for (const wchar_t* cand : {L"Consolas", L"Cascadia Mono", L"Courier New"}) {
            if (IsWin32GdiFontInstalled(cand)) return std::wstring(cand);
        }
        return DefaultInstalledSansFace();
    }();
    return kFace;
}

// Generic cached GDI font-family resolver for the Win32 GDI fallback path (negative-caches misses).
[[nodiscard]] inline std::wstring ResolveGdiFontFace(std::string_view font_name) {
    const std::string key = NormalizeFontFamilyKey(font_name);
    const GenericFontAlias alias = ClassifyGenericFontAlias(key);
    if (alias == GenericFontAlias::Sans) return DefaultInstalledSansFace();
    if (alias == GenericFontAlias::Serif) return DefaultInstalledSerifFace();
    if (alias == GenericFontAlias::Monospace) return DefaultInstalledMonoFace();

    static std::mutex g_mu;
    static std::unordered_map<std::string, std::wstring> g_cache;
    {
        std::lock_guard lk(g_mu);
        if (auto it = g_cache.find(key); it != g_cache.end()) return it->second;
    }

    const std::wstring candidate = nemc::Utf8ToWide(StripFontPathAndExt(font_name));
    std::wstring resolved =
        (!candidate.empty() && candidate.size() < LF_FACESIZE && IsWin32GdiFontInstalled(candidate.c_str()))
            ? candidate
            : DefaultInstalledSansFace();

    {
        std::lock_guard lk(g_mu);
        if (g_cache.size() >= 512U) g_cache.clear();
        g_cache.emplace(key, resolved);
    }
    return resolved;
}

[[nodiscard]] inline int ComputeFontPadding(const FontRasterizeRequest& req) noexcept {
    int pad = req.tight_glyph_metrics ? 0 : 2;
    if (req.stroke_enabled && req.stroke_size > 0.0f) {
        pad += std::clamp<int>(static_cast<int>(std::ceil(req.stroke_size)), 1, 8);
    }
    if (req.italic) pad += 2;
    return pad;
}

[[nodiscard]] inline float ClampFontSizePx(float font_size) noexcept {
    return std::clamp(font_size > 0.0f ? font_size : 24.0f, 4.0f, 256.0f);
}

// Rasterizes a DirectWrite glyph run directly into an 8-bit grayscale coverage buffer.
[[nodiscard]] inline bool RasterizeGlyphRunToCoverage(IDWriteFactory2* factory,
                                                      DWRITE_GLYPH_RUN const* run,
                                                      float px,
                                                      float py,
                                                      std::vector<std::uint8_t>& cov,
                                                      std::vector<std::uint8_t>& alpha_scratch,
                                                      int width,
                                                      int height) noexcept {
    if (!run || run->glyphCount == 0 || !factory) return false;
    ComPtr<IDWriteGlyphRunAnalysis> analysis;
    HRESULT hr = factory->CreateGlyphRunAnalysis(
        run, nullptr, DWRITE_RENDERING_MODE_NATURAL_SYMMETRIC,
        DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_ENABLED,
        DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE, px, py, analysis.Put());
    if (FAILED(hr) || !analysis) {
        hr = factory->CreateGlyphRunAnalysis(
            run, nullptr, DWRITE_RENDERING_MODE_NATURAL,
            DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_ENABLED,
            DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE, px, py, analysis.Put());
        if (FAILED(hr) || !analysis) return false;
    }

    RECT rc{};
    hr = analysis->GetAlphaTextureBounds(DWRITE_TEXTURE_ALIASED_1x1, &rc);
    if (FAILED(hr)) return false;
    if (rc.right <= rc.left || rc.bottom <= rc.top) return true;

    const int bw = rc.right - rc.left;
    const int bh = rc.bottom - rc.top;
    const std::size_t sz = static_cast<std::size_t>(bw) * static_cast<std::size_t>(bh);
    if (sz == 0 || sz > 16ULL * 1024ULL * 1024ULL) return true;

    alpha_scratch.resize(sz);
    if (FAILED(analysis->CreateAlphaTexture(
            DWRITE_TEXTURE_ALIASED_1x1, &rc, alpha_scratch.data(), static_cast<UINT32>(sz)))) {
        return false;
    }

    for (int sy = 0; sy < bh; ++sy) {
        const int dy = rc.top + sy;
        if (dy < 0 || dy >= height) continue;
        const std::size_t dst_row = static_cast<std::size_t>(dy) * static_cast<std::size_t>(width);
        const std::size_t src_row = static_cast<std::size_t>(sy) * static_cast<std::size_t>(bw);
        for (int sx = 0; sx < bw; ++sx) {
            const int dx = rc.left + sx;
            if (dx < 0 || dx >= width) continue;
            const std::uint32_t s = alpha_scratch[src_row + static_cast<std::size_t>(sx)];
            if (s == 0U) continue;
            std::uint8_t& d = cov[dst_row + static_cast<std::size_t>(dx)];
            d = static_cast<std::uint8_t>(s + d - (s * d + 127U) / 255U);
        }
    }
    return true;
}

// Stack-scoped DirectWrite renderer capturing pure 8-bit grayscale glyph coverage (zero ClearType).
class GrayscaleTextRenderer final : public IDWriteTextRenderer {
public:
    GrayscaleTextRenderer(IDWriteFactory2* factory, std::vector<std::uint8_t>& cov,
                          std::vector<std::uint8_t>& alpha_scratch,
                          int width, int height, float x_offset, float y_offset) noexcept
        : factory_(factory), cov_(cov), alpha_scratch_(alpha_scratch),
          width_(width), height_(height), x_offset_(x_offset), y_offset_(y_offset) {}

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) noexcept override {
        if (!ppv) return E_POINTER;
        if (riid == __uuidof(IUnknown) || riid == __uuidof(IDWritePixelSnapping) ||
            riid == __uuidof(IDWriteTextRenderer)) {
            *ppv = static_cast<IDWriteTextRenderer*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() noexcept override { return ++ref_count_; }
    ULONG STDMETHODCALLTYPE Release() noexcept override { return (ref_count_ > 0) ? --ref_count_ : 0; }
    HRESULT STDMETHODCALLTYPE IsPixelSnappingDisabled(void*, BOOL* d) noexcept override {
        if (!d) return E_POINTER;
        *d = FALSE;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetCurrentTransform(void*, DWRITE_MATRIX* m) noexcept override {
        if (!m) return E_POINTER;
        *m = DWRITE_MATRIX{1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f};
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetPixelsPerDip(void*, FLOAT* p) noexcept override {
        if (!p) return E_POINTER;
        *p = 1.0f;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE DrawGlyphRun(void*, FLOAT ox, FLOAT oy, DWRITE_MEASURING_MODE,
                                           DWRITE_GLYPH_RUN const* run,
                                           DWRITE_GLYPH_RUN_DESCRIPTION const*,
                                           IUnknown*) noexcept override {
        const float px = ox + x_offset_;
        const float py = std::round(oy + y_offset_);
        (void)RasterizeGlyphRunToCoverage(factory_, run, px, py, cov_, alpha_scratch_, width_, height_);
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE DrawUnderline(void*, FLOAT ox, FLOAT oy,
                                            DWRITE_UNDERLINE const* ul, IUnknown*) noexcept override {
        if (!ul || ul->width <= 0.0f) return S_OK;
        const int x0 = std::max<int>(0, static_cast<int>(std::floor(ox + x_offset_)));
        const int x1 = std::min<int>(width_, static_cast<int>(std::ceil(ox + x_offset_ + ul->width)));
        const int thick = std::max<int>(1, static_cast<int>(std::lround(ul->thickness)));
        const int y0 = std::max<int>(0, static_cast<int>(std::lround(oy + y_offset_ + ul->offset)));
        const int y1 = std::min<int>(height_, y0 + thick);
        for (int y = y0; y < y1; ++y) {
            for (int x = x0; x < x1; ++x) {
                cov_[static_cast<std::size_t>(y) * static_cast<std::size_t>(width_) + static_cast<std::size_t>(x)] = 255U;
            }
        }
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE DrawStrikethrough(void*, FLOAT, FLOAT, DWRITE_STRIKETHROUGH const*, IUnknown*) noexcept override {
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE DrawInlineObject(void*, FLOAT, FLOAT, IDWriteInlineObject*, BOOL, BOOL, IUnknown*) noexcept override {
        return S_OK;
    }

private:
    ULONG ref_count_ = 1;
    IDWriteFactory2* factory_ = nullptr;
    std::vector<std::uint8_t>& cov_;
    std::vector<std::uint8_t>& alpha_scratch_;
    int width_ = 0;
    int height_ = 0;
    float x_offset_ = 0.0f;
    float y_offset_ = 0.0f;
};

[[nodiscard]] std::unique_ptr<IFontRasterizer> CreateWin32DirectWriteFontRasterizer();

} // namespace nemc::thunk::graphics::font::detail

#endif // _WIN32
