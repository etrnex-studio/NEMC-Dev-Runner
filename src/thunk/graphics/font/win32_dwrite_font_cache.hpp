// SPDX-License-Identifier: Apache-2.0
// Generic Win32 DirectWrite family, font-face, tight-metrics, and text-format caches.
#pragma once

#include "thunk/graphics/font/win32_dwrite_font_rasterizer.hpp"

#ifdef _WIN32

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <initializer_list>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>

namespace nemc::thunk::graphics::font::detail {

struct TightVerticalMetrics {
    int ascent_px = 0;
    int descent_px = 0;
    int height_px = 1;
    bool valid = false;
};

[[nodiscard]] inline std::int16_t ReadBeI16(const std::uint8_t* p) noexcept {
    return static_cast<std::int16_t>((static_cast<std::uint16_t>(p[0]) << 8) | p[1]);
}

[[nodiscard]] inline bool TryExtractSingleCodepoint(const std::wstring& wide, std::uint32_t& out_cp) noexcept {
    if (wide.size() == 1U) {
        const std::uint16_t u = static_cast<std::uint16_t>(wide[0]);
        if (u < 0x20U || (u >= 0xD800U && u <= 0xDFFFU)) return false;
        out_cp = u;
        return true;
    }
    if (wide.size() == 2U) {
        const std::uint16_t hi = static_cast<std::uint16_t>(wide[0]);
        const std::uint16_t lo = static_cast<std::uint16_t>(wide[1]);
        if (hi >= 0xD800U && hi <= 0xDBFFU && lo >= 0xDC00U && lo <= 0xDFFFU) {
            out_cp = 0x10000U + ((static_cast<std::uint32_t>(hi - 0xD800U) << 10) |
                                 static_cast<std::uint32_t>(lo - 0xDC00U));
            return true;
        }
    }
    return false;
}

template <typename T>
[[nodiscard]] inline ComPtr<T> RetainComPtr(T* raw) noexcept {
    ComPtr<T> out;
    if (raw) {
        raw->AddRef();
        out.Reset(raw);
    }
    return out;
}

[[nodiscard]] inline TightVerticalMetrics ComputeTightMetricsForFace(IDWriteFontFace* face,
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

struct ResolvedDWriteFamily {
    std::wstring face_name;
    ComPtr<IDWriteFontFamily> family;
};

class DirectWriteFontCache {
public:
    DirectWriteFontCache(IDWriteFactory2* factory, IDWriteFontCollection* sys_fonts) noexcept
        : factory_(factory), sys_fonts_(sys_fonts) {
        InitDefaultFamilies();
    }

    void Clear() noexcept {
        {
            std::lock_guard lk(mu_);
            format_cache_.clear();
            face_cache_.clear();
            family_cache_.clear();
            metrics_cache_.clear();
        }
        default_sans_family_.Reset();
        default_serif_family_.Reset();
        default_mono_family_.Reset();
    }

    [[nodiscard]] ResolvedDWriteFamily ResolveFamily(std::string_view font_name) const {
        const std::string key = NormalizeFontFamilyKey(font_name);
        const GenericFontAlias alias = ClassifyGenericFontAlias(key);
        if (alias == GenericFontAlias::Sans) {
            return ResolvedDWriteFamily{default_sans_name_, RetainComPtr(default_sans_family_.Get())};
        }
        if (alias == GenericFontAlias::Serif) {
            return ResolvedDWriteFamily{default_serif_name_, RetainComPtr(default_serif_family_.Get())};
        }
        if (alias == GenericFontAlias::Monospace) {
            return ResolvedDWriteFamily{default_mono_name_, RetainComPtr(default_mono_family_.Get())};
        }

        {
            std::lock_guard lk(mu_);
            if (auto it = family_cache_.find(key); it != family_cache_.end()) {
                return ResolvedDWriteFamily{it->second.face_name, RetainComPtr(it->second.family.Get())};
            }
        }

        const std::wstring candidate = nemc::Utf8ToWide(StripFontPathAndExt(font_name));
        ResolvedDWriteFamily resolved{};
        ComPtr<IDWriteFontFamily> matched_family;
        if (!candidate.empty() && candidate.size() < LF_FACESIZE &&
            LookupFamily(candidate.c_str(), matched_family)) {
            resolved.face_name = candidate;
            resolved.family = std::move(matched_family);
        } else {
            // Negative-cache missing font names directly to the default installed sans family.
            resolved.face_name = default_sans_name_;
            resolved.family = RetainComPtr(default_sans_family_.Get());
        }

        {
            std::lock_guard lk(mu_);
            if (family_cache_.size() >= kMaxFamilyCacheEntries) family_cache_.clear();
            family_cache_.emplace(key, ResolvedDWriteFamily{resolved.face_name, RetainComPtr(resolved.family.Get())});
        }
        return resolved;
    }

    [[nodiscard]] ComPtr<IDWriteFontFace> GetOrCreateFace(const ResolvedDWriteFamily& resolved,
                                                          DWRITE_FONT_WEIGHT weight,
                                                          DWRITE_FONT_STYLE style) const noexcept {
        if (!resolved.family) return {};
        const FaceKey key{resolved.face_name, static_cast<std::uint32_t>(weight),
                          static_cast<std::uint32_t>(style)};
        {
            std::lock_guard lk(mu_);
            if (auto it = face_cache_.find(key); it != face_cache_.end() && it->second) {
                return RetainComPtr(it->second.Get());
            }
        }
        ComPtr<IDWriteFont> font;
        if (FAILED(resolved.family->GetFirstMatchingFont(weight, DWRITE_FONT_STRETCH_NORMAL, style, font.Put())) ||
            !font) {
            return {};
        }
        ComPtr<IDWriteFontFace> face;
        if (FAILED(font->CreateFontFace(face.Put())) || !face) return {};
        {
            std::lock_guard lk(mu_);
            if (face_cache_.size() >= kMaxCachedEntries) face_cache_.clear();
            face_cache_.emplace(key, RetainComPtr(face.Get()));
        }
        return face;
    }

    [[nodiscard]] TightVerticalMetrics ResolveTightMetrics(const ResolvedDWriteFamily& resolved,
                                                           IDWriteFontFace* known_face,
                                                           DWRITE_FONT_WEIGHT weight,
                                                           DWRITE_FONT_STYLE style,
                                                           float font_px) const noexcept {
        const MetricsKey key{resolved.face_name, static_cast<std::uint32_t>(weight),
                             static_cast<std::uint32_t>(style),
                             static_cast<std::int32_t>(std::lround(font_px * 10.0f))};
        {
            std::lock_guard lk(mu_);
            if (auto it = metrics_cache_.find(key); it != metrics_cache_.end()) return it->second;
        }
        ComPtr<IDWriteFontFace> owned_face;
        IDWriteFontFace* face = known_face;
        if (!face) {
            owned_face = GetOrCreateFace(resolved, weight, style);
            face = owned_face.Get();
        }
        if (!face) return {};
        const TightVerticalMetrics res = ComputeTightMetricsForFace(face, font_px);
        {
            std::lock_guard lk(mu_);
            if (metrics_cache_.size() >= kMaxCachedEntries) metrics_cache_.clear();
            metrics_cache_[key] = res;
        }
        return res;
    }

    [[nodiscard]] ComPtr<IDWriteTextFormat> GetOrCreateFormat(const std::wstring& face,
                                                              DWRITE_FONT_WEIGHT weight,
                                                              DWRITE_FONT_STYLE style,
                                                              float px,
                                                              bool wrap,
                                                              FontHAlign h_align) const noexcept {
        const FormatKey key{face, static_cast<std::uint32_t>(weight),
                            static_cast<std::uint32_t>(style),
                            static_cast<std::int32_t>(std::lround(px * 10.0f)),
                            static_cast<std::uint8_t>(wrap ? 1U : 0U),
                            static_cast<std::uint8_t>(h_align)};
        {
            std::lock_guard lk(mu_);
            if (auto it = format_cache_.find(key); it != format_cache_.end() && it->second) {
                return RetainComPtr(it->second.Get());
            }
        }
        ComPtr<IDWriteTextFormat> fmt;
        const HRESULT hr = factory_->CreateTextFormat(
            face.c_str(), sys_fonts_, weight, style,
            DWRITE_FONT_STRETCH_NORMAL, px, L"zh-CN", fmt.Put());
        if (FAILED(hr) || !fmt) return {};
        (void)fmt->SetWordWrapping(wrap ? DWRITE_WORD_WRAPPING_WRAP : DWRITE_WORD_WRAPPING_NO_WRAP);
        if (h_align == FontHAlign::Center) (void)fmt->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER);
        else if (h_align == FontHAlign::Right) (void)fmt->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_TRAILING);
        else (void)fmt->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_LEADING);
        {
            std::lock_guard lk(mu_);
            if (format_cache_.size() >= kMaxCachedEntries) format_cache_.clear();
            format_cache_.emplace(key, RetainComPtr(fmt.Get()));
        }
        return fmt;
    }

private:
    static constexpr std::size_t kMaxCachedEntries = 256U;
    static constexpr std::size_t kMaxFamilyCacheEntries = 512U;

    struct FaceKey {
        std::wstring face;
        std::uint32_t weight = 0;
        std::uint32_t style = 0;
        bool operator==(const FaceKey& o) const noexcept = default;
    };
    struct FaceKeyHash {
        [[nodiscard]] std::size_t operator()(const FaceKey& k) const noexcept {
            std::size_t h = std::hash<std::wstring>{}(k.face);
            h ^= (static_cast<std::size_t>(k.weight) * 0x9E3779B9U) + (h << 6) + (h >> 2);
            h ^= (static_cast<std::size_t>(k.style) * 0x85EBCA6BU) + (h << 6) + (h >> 2);
            return h;
        }
    };

    struct MetricsKey {
        std::wstring face;
        std::uint32_t weight = 0;
        std::uint32_t style = 0;
        std::int32_t px_tenths = 0;
        bool operator==(const MetricsKey& o) const noexcept = default;
    };
    struct MetricsKeyHash {
        [[nodiscard]] std::size_t operator()(const MetricsKey& k) const noexcept {
            std::size_t h = std::hash<std::wstring>{}(k.face);
            h ^= (static_cast<std::size_t>(k.weight) * 0x9E3779B9U) + (h << 6) + (h >> 2);
            h ^= (static_cast<std::size_t>(k.style) * 0x85EBCA6BU) + (h << 6) + (h >> 2);
            h ^= (static_cast<std::size_t>(k.px_tenths) * 0xC2B2AE35U) + (h << 6) + (h >> 2);
            return h;
        }
    };

    struct FormatKey {
        std::wstring face;
        std::uint32_t weight = 0;
        std::uint32_t style = 0;
        std::int32_t px_tenths = 0;
        std::uint8_t wrap = 0;
        std::uint8_t h_align = 0;
        bool operator==(const FormatKey& o) const noexcept = default;
    };
    struct FormatKeyHash {
        [[nodiscard]] std::size_t operator()(const FormatKey& k) const noexcept {
            std::size_t h = std::hash<std::wstring>{}(k.face);
            h ^= (static_cast<std::size_t>(k.weight) * 0x9E3779B9U) + (h << 6) + (h >> 2);
            h ^= (static_cast<std::size_t>(k.style) * 0x85EBCA6BU) + (h << 6) + (h >> 2);
            h ^= (static_cast<std::size_t>(k.px_tenths) * 0xC2B2AE35U) + (h << 6) + (h >> 2);
            h ^= (static_cast<std::size_t>((k.wrap << 4) | k.h_align) * 0x27D4EB2FU) + (h << 6) + (h >> 2);
            return h;
        }
    };

    [[nodiscard]] bool LookupFamily(const wchar_t* name, ComPtr<IDWriteFontFamily>& out_fam) const noexcept {
        if (!sys_fonts_ || !name || name[0] == L'\0') return false;
        UINT32 idx = 0;
        BOOL exists = FALSE;
        if (FAILED(sys_fonts_->FindFamilyName(name, &idx, &exists)) || !exists) return false;
        return SUCCEEDED(sys_fonts_->GetFontFamily(idx, out_fam.Put())) && static_cast<bool>(out_fam);
    }

    void InitDefaultFamilies() noexcept {
        auto pick = [&](std::initializer_list<const wchar_t*> candidates,
                        std::wstring& out_name,
                        ComPtr<IDWriteFontFamily>& out_fam) -> bool {
            for (const wchar_t* cand : candidates) {
                ComPtr<IDWriteFontFamily> fam;
                if (LookupFamily(cand, fam)) {
                    out_name = cand;
                    out_fam = std::move(fam);
                    return true;
                }
            }
            return false;
        };
        if (!pick({L"Microsoft YaHei UI", L"Microsoft YaHei", L"Segoe UI", L"Arial", L"Tahoma"},
                  default_sans_name_, default_sans_family_)) {
            if (sys_fonts_ && sys_fonts_->GetFontFamilyCount() > 0U) {
                (void)sys_fonts_->GetFontFamily(0U, default_sans_family_.Put());
            }
            default_sans_name_ = L"Arial";
        }
        if (!pick({L"SimSun", L"Times New Roman", L"Georgia"}, default_serif_name_, default_serif_family_)) {
            default_serif_name_ = default_sans_name_;
            default_serif_family_ = RetainComPtr(default_sans_family_.Get());
        }
        if (!pick({L"Consolas", L"Cascadia Mono", L"Courier New"}, default_mono_name_, default_mono_family_)) {
            default_mono_name_ = default_sans_name_;
            default_mono_family_ = RetainComPtr(default_sans_family_.Get());
        }
    }

    IDWriteFactory2* factory_ = nullptr;
    IDWriteFontCollection* sys_fonts_ = nullptr;
    std::wstring default_sans_name_;
    std::wstring default_serif_name_;
    std::wstring default_mono_name_;
    ComPtr<IDWriteFontFamily> default_sans_family_;
    ComPtr<IDWriteFontFamily> default_serif_family_;
    ComPtr<IDWriteFontFamily> default_mono_family_;
    mutable std::mutex mu_;
    mutable std::unordered_map<std::string, ResolvedDWriteFamily> family_cache_;
    mutable std::unordered_map<FaceKey, ComPtr<IDWriteFontFace>, FaceKeyHash> face_cache_;
    mutable std::unordered_map<MetricsKey, TightVerticalMetrics, MetricsKeyHash> metrics_cache_;
    mutable std::unordered_map<FormatKey, ComPtr<IDWriteTextFormat>, FormatKeyHash> format_cache_;
};

} // namespace nemc::thunk::graphics::font::detail

#endif // _WIN32
