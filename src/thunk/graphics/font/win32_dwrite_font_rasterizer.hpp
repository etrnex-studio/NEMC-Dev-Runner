// SPDX-License-Identifier: Apache-2.0
// Win32 shared font helpers, RAII COM pointer, and DirectWrite grayscale text renderer.
#pragma once

#include "nemc/common/utf_codec.hpp"
#include "nemc/thunk/font_rasterizer.hpp"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <memory>
#include <string>
#include <string_view>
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

[[nodiscard]] inline std::wstring ResolveWindowsFontFace(std::string_view font_name) {
    if (font_name.empty()) return DefaultInstalledSansFace();
    const std::size_t slash = font_name.find_last_of("/\\");
    std::string_view base = (slash == std::string_view::npos) ? font_name : font_name.substr(slash + 1);
    if (const std::size_t dot = base.find_last_of('.'); dot != std::string_view::npos) {
        const std::string_view ext = base.substr(dot);
        if (ext == ".ttf" || ext == ".otf" || ext == ".ttc" || ext == ".TTF" || ext == ".OTF") {
            base = base.substr(0, dot);
        }
    }
    if (base.empty() || base == "default" || base == "sans-serif" || base == "Roboto" ||
        base == "DroidSans" || base == "DroidSansFallback" || base == "Helvetica" ||
        base == "Arial" || base == "NotoSansCJK" || base == "Minecraft" ||
        base == "FZLTHJW_1" || base == "NotoSansSC-Regular") {
        return DefaultInstalledSansFace();
    }
    if (base == "monospace" || base == "DroidSansMono") return L"Consolas";
    if (base == "serif") return DefaultInstalledSerifFace();
    std::wstring face = nemc::Utf8ToWide(base);
    if (face.empty() || face.size() >= LF_FACESIZE || !IsWin32GdiFontInstalled(face.c_str())) {
        return DefaultInstalledSansFace();
    }
    return face;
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

// Stack-scoped DirectWrite renderer capturing pure 8-bit grayscale glyph coverage (zero ClearType).
class GrayscaleTextRenderer final : public IDWriteTextRenderer {
public:
    GrayscaleTextRenderer(IDWriteFactory2* factory, std::vector<std::uint8_t>& cov,
                          int width, int height, float x_offset, float y_offset) noexcept
        : factory_(factory), cov_(cov), width_(width), height_(height),
          x_offset_(x_offset), y_offset_(y_offset) {}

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
        if (!run || run->glyphCount == 0 || !factory_) return S_OK;
        const float px = ox + x_offset_;
        const float py = std::round(oy + y_offset_);

        ComPtr<IDWriteGlyphRunAnalysis> analysis;
        HRESULT hr = factory_->CreateGlyphRunAnalysis(
            run, nullptr, DWRITE_RENDERING_MODE_NATURAL_SYMMETRIC,
            DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_ENABLED,
            DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE, px, py, analysis.Put());
        if (FAILED(hr) || !analysis) {
            hr = factory_->CreateGlyphRunAnalysis(
                run, nullptr, DWRITE_RENDERING_MODE_NATURAL,
                DWRITE_MEASURING_MODE_NATURAL, DWRITE_GRID_FIT_MODE_ENABLED,
                DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE, px, py, analysis.Put());
            if (FAILED(hr) || !analysis) return S_OK;
        }

        RECT rc{};
        hr = analysis->GetAlphaTextureBounds(DWRITE_TEXTURE_ALIASED_1x1, &rc);
        if (FAILED(hr) || rc.right <= rc.left || rc.bottom <= rc.top) return S_OK;

        const int bw = rc.right - rc.left;
        const int bh = rc.bottom - rc.top;
        const std::size_t sz = static_cast<std::size_t>(bw) * static_cast<std::size_t>(bh);
        if (sz == 0 || sz > 16ULL * 1024ULL * 1024ULL) return S_OK;

        alpha_scratch_.resize(sz);
        if (FAILED(analysis->CreateAlphaTexture(
                DWRITE_TEXTURE_ALIASED_1x1, &rc, alpha_scratch_.data(), static_cast<UINT32>(sz)))) {
            return S_OK;
        }

        for (int sy = 0; sy < bh; ++sy) {
            const int dy = rc.top + sy;
            if (dy < 0 || dy >= height_) continue;
            const std::size_t dst_row = static_cast<std::size_t>(dy) * static_cast<std::size_t>(width_);
            const std::size_t src_row = static_cast<std::size_t>(sy) * static_cast<std::size_t>(bw);
            for (int sx = 0; sx < bw; ++sx) {
                const int dx = rc.left + sx;
                if (dx < 0 || dx >= width_) continue;
                const std::uint32_t s = alpha_scratch_[src_row + static_cast<std::size_t>(sx)];
                if (s == 0U) continue;
                std::uint8_t& d = cov_[dst_row + static_cast<std::size_t>(dx)];
                d = static_cast<std::uint8_t>(s + d - (s * d + 127U) / 255U);
            }
        }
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
    std::vector<std::uint8_t> alpha_scratch_;
    int width_ = 0;
    int height_ = 0;
    float x_offset_ = 0.0f;
    float y_offset_ = 0.0f;
};

[[nodiscard]] std::unique_ptr<IFontRasterizer> CreateWin32DirectWriteFontRasterizer();

} // namespace nemc::thunk::graphics::font::detail

#endif // _WIN32
