// SPDX-License-Identifier: Apache-2.0
// Generic Win32 DirectWrite family, font-face, dynamic fallback chain, metrics, format & layout caches.
#pragma once

#include "thunk/graphics/font/win32_dwrite_font_rasterizer.hpp"

#ifdef _WIN32

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <initializer_list>
#include <list>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace nemc::thunk::graphics::font::detail {

inline constexpr std::size_t kMaxFallbackFaces = 6U;

struct FallbackFaceList {
    std::array<ComPtr<IDWriteFontFace>, kMaxFallbackFaces> faces;
    std::size_t count = 0;
};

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
            recent_layout_map_.clear();
            recent_layouts_.clear();
            format_cache_.clear();
            face_cache_.clear();
            family_cache_.clear();
            metrics_cache_.clear();
            for (auto& slot : fallback_faces_by_style_) {
                for (auto& f : slot.faces) f.Reset();
                slot.count = 0;
            }
            fallback_style_built_.fill(false);
            fallback_families_.clear();
            fallback_chain_built_ = false;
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
        UINT32 matched_idx = 0;
        if (!candidate.empty() && candidate.size() < LF_FACESIZE &&
            LookupFamily(candidate.c_str(), matched_family, &matched_idx)) {
            resolved.face_name = candidate;
            resolved.family = std::move(matched_family);
        } else {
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

    // Dynamically discovered generic fallback face chain from sys_fonts_ (zero hardcoded allowlists).
    [[nodiscard]] FallbackFaceList GetFallbackFaces(DWRITE_FONT_WEIGHT weight,
                                                    DWRITE_FONT_STYLE style) const noexcept {
        FallbackFaceList out{};
        const std::size_t slot = ((weight >= DWRITE_FONT_WEIGHT_SEMI_BOLD) ? 1U : 0U) |
                                 ((style != DWRITE_FONT_STYLE_NORMAL) ? 2U : 0U);
        std::lock_guard lk(mu_);
        if (!fallback_chain_built_) {
            DiscoverFallbackFamiliesLocked();
            fallback_chain_built_ = true;
        }
        if (!fallback_style_built_[slot]) {
            auto& cached = fallback_faces_by_style_[slot];
            cached.count = 0;
            for (const auto& fam : fallback_families_) {
                if (!fam || cached.count >= kMaxFallbackFaces) continue;
                ComPtr<IDWriteFont> font;
                if (FAILED(fam->GetFirstMatchingFont(weight, DWRITE_FONT_STRETCH_NORMAL, style, font.Put())) || !font) {
                    continue;
                }
                ComPtr<IDWriteFontFace> face;
                if (SUCCEEDED(font->CreateFontFace(face.Put())) && face) {
                    cached.faces[cached.count++] = std::move(face);
                }
            }
            fallback_style_built_[slot] = true;
        }
        const auto& cached = fallback_faces_by_style_[slot];
        out.count = cached.count;
        for (std::size_t i = 0; i < cached.count; ++i) out.faces[i] = RetainComPtr(cached.faces[i].Get());
        return out;
    }

    [[nodiscard]] FaceVerticalMetrics ResolveVerticalMetrics(const ResolvedDWriteFamily& resolved,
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
        if (!face) { owned_face = GetOrCreateFace(resolved, weight, style); face = owned_face.Get(); }
        if (!face) return {};
        const FaceVerticalMetrics res = ComputeVerticalMetricsForFace(face, font_px);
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
            face.c_str(), sys_fonts_, weight, style, DWRITE_FONT_STRETCH_NORMAL, px, L"zh-CN", fmt.Put());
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

    // Bounded single-owner layout handoff cache so Measure() -> Rasterize() never builds two layouts.
    void StashRecentLayout(GlyphCoverageCacheKey key, ComPtr<IDWriteTextLayout> layout,
                           int text_w, int text_h, float baseline_shift) const {
        if (!layout) return;
        std::lock_guard lk(mu_);
        if (auto it = recent_layout_map_.find(key); it != recent_layout_map_.end()) {
            it->second->layout = std::move(layout);
            it->second->text_w = text_w; it->second->text_h = text_h;
            it->second->baseline_shift = baseline_shift;
            recent_layouts_.splice(recent_layouts_.begin(), recent_layouts_, it->second);
            return;
        }
        while (recent_layouts_.size() >= kMaxRecentLayouts) {
            recent_layout_map_.erase(recent_layouts_.back().key);
            recent_layouts_.pop_back();
        }
        recent_layouts_.push_front(RecentLayoutEntry{
            std::move(key), std::move(layout), text_w, text_h, baseline_shift});
        auto front_it = recent_layouts_.begin();
        recent_layout_map_.emplace(front_it->key, front_it);
    }

    [[nodiscard]] bool TakeRecentLayout(const GlyphCoverageCacheKey& key,
                                        ComPtr<IDWriteTextLayout>& out_layout,
                                        int& out_text_w, int& out_text_h,
                                        float& out_baseline_shift) const noexcept {
        std::lock_guard lk(mu_);
        auto it = recent_layout_map_.find(key);
        if (it == recent_layout_map_.end()) return false;
        auto node_it = it->second;
        out_layout = std::move(node_it->layout);
        out_text_w = node_it->text_w; out_text_h = node_it->text_h;
        out_baseline_shift = node_it->baseline_shift;
        recent_layout_map_.erase(it);
        recent_layouts_.erase(node_it);
        return static_cast<bool>(out_layout);
    }

private:
    static constexpr std::size_t kMaxCachedEntries = 256U;
    static constexpr std::size_t kMaxFamilyCacheEntries = 512U;
    static constexpr std::size_t kMaxRecentLayouts = 16U;
    static constexpr UINT32 kInvalidFamilyIdx = 0xFFFFFFFFU;

    static void MixHash(std::size_t& h, std::size_t v) noexcept {
        h ^= v + 0x9E3779B97F4A7C15ULL + (h << 6) + (h >> 2);
    }

    struct FaceKey {
        std::wstring face; std::uint32_t weight = 0; std::uint32_t style = 0;
        bool operator==(const FaceKey& o) const noexcept = default;
    };
    struct FaceKeyHash {
        [[nodiscard]] std::size_t operator()(const FaceKey& k) const noexcept {
            std::size_t h = std::hash<std::wstring>{}(k.face);
            MixHash(h, k.weight); MixHash(h, k.style);
            return h;
        }
    };
    struct MetricsKey {
        std::wstring face; std::uint32_t weight = 0; std::uint32_t style = 0; std::int32_t px_tenths = 0;
        bool operator==(const MetricsKey& o) const noexcept = default;
    };
    struct MetricsKeyHash {
        [[nodiscard]] std::size_t operator()(const MetricsKey& k) const noexcept {
            std::size_t h = std::hash<std::wstring>{}(k.face);
            MixHash(h, k.weight); MixHash(h, k.style);
            MixHash(h, static_cast<std::uint32_t>(k.px_tenths));
            return h;
        }
    };
    struct FormatKey {
        std::wstring face; std::uint32_t weight = 0; std::uint32_t style = 0;
        std::int32_t px_tenths = 0; std::uint8_t wrap = 0; std::uint8_t h_align = 0;
        bool operator==(const FormatKey& o) const noexcept = default;
    };
    struct FormatKeyHash {
        [[nodiscard]] std::size_t operator()(const FormatKey& k) const noexcept {
            std::size_t h = std::hash<std::wstring>{}(k.face);
            MixHash(h, k.weight); MixHash(h, k.style);
            MixHash(h, static_cast<std::uint32_t>(k.px_tenths));
            MixHash(h, static_cast<std::size_t>((k.wrap << 4) | k.h_align));
            return h;
        }
    };
    struct RecentLayoutEntry {
        GlyphCoverageCacheKey key;
        ComPtr<IDWriteTextLayout> layout;
        int text_w = 1; int text_h = 1; float baseline_shift = 0.0f;
    };

    [[nodiscard]] bool LookupFamily(const wchar_t* name, ComPtr<IDWriteFontFamily>& out_fam,
                                    UINT32* out_idx = nullptr) const noexcept {
        if (!sys_fonts_ || !name || name[0] == L'\0') return false;
        UINT32 idx = 0; BOOL exists = FALSE;
        if (FAILED(sys_fonts_->FindFamilyName(name, &idx, &exists)) || !exists) return false;
        if (out_idx) *out_idx = idx;
        return SUCCEEDED(sys_fonts_->GetFontFamily(idx, out_fam.Put())) && static_cast<bool>(out_fam);
    }

    void DiscoverFallbackFamiliesLocked() const noexcept {
        fallback_families_.clear();
        if (!sys_fonts_) return;
        constexpr std::array<std::uint32_t, 6> kProbes = {0x4E2DU, 0x3002U, 0x2605U, 0x2190U, 0x0041U, 0x3042U};
        std::array<bool, kProbes.size()> covered{};
        std::array<UINT32, kMaxFallbackFaces> added_idx{};
        std::size_t added_count = 0;

        auto mark_and_add = [&](UINT32 fam_idx, IDWriteFontFamily* fam, bool force_add) -> bool {
            if (!fam || fallback_families_.size() >= kMaxFallbackFaces) return false;
            for (std::size_t i = 0; i < added_count; ++i) {
                if (fam_idx != kInvalidFamilyIdx && added_idx[i] == fam_idx) return false;
            }
            ComPtr<IDWriteFont> font;
            if (FAILED(fam->GetFirstMatchingFont(DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
                                                 DWRITE_FONT_STYLE_NORMAL, font.Put())) || !font) {
                return false;
            }
            bool adds_coverage = false;
            for (std::size_t p = 0; p < kProbes.size(); ++p) {
                if (covered[p]) continue;
                BOOL has = FALSE;
                if (SUCCEEDED(font->HasCharacter(kProbes[p], &has)) && has) { covered[p] = true; adds_coverage = true; }
            }
            if (!force_add && !adds_coverage) return false;
            if (fam_idx != kInvalidFamilyIdx && added_count < kMaxFallbackFaces) added_idx[added_count++] = fam_idx;
            fallback_families_.push_back(RetainComPtr(fam));
            return true;
        };

        (void)mark_and_add(default_sans_idx_, default_sans_family_.Get(), true);
        (void)mark_and_add(default_serif_idx_, default_serif_family_.Get(), false);
        (void)mark_and_add(default_mono_idx_, default_mono_family_.Get(), false);

        const UINT32 total = std::min<UINT32>(sys_fonts_->GetFontFamilyCount(), 256U);
        for (UINT32 idx = 0; idx < total && fallback_families_.size() < kMaxFallbackFaces; ++idx) {
            if (std::all_of(covered.begin(), covered.end(), [](bool c) { return c; })) break;
            ComPtr<IDWriteFontFamily> fam;
            if (SUCCEEDED(sys_fonts_->GetFontFamily(idx, fam.Put())) && fam) (void)mark_and_add(idx, fam.Get(), false);
        }
    }

    void InitDefaultFamilies() noexcept {
        auto pick = [&](std::initializer_list<const wchar_t*> cands, std::wstring& name,
                        ComPtr<IDWriteFontFamily>& fam, UINT32& idx) -> bool {
            for (const wchar_t* c : cands) {
                ComPtr<IDWriteFontFamily> f; UINT32 i = kInvalidFamilyIdx;
                if (LookupFamily(c, f, &i)) { name = c; fam = std::move(f); idx = i; return true; }
            }
            return false;
        };
        if (!pick({L"Microsoft YaHei UI", L"Microsoft YaHei", L"Segoe UI", L"Arial", L"Tahoma"},
                  default_sans_name_, default_sans_family_, default_sans_idx_)) {
            if (sys_fonts_ && sys_fonts_->GetFontFamilyCount() > 0U &&
                SUCCEEDED(sys_fonts_->GetFontFamily(0U, default_sans_family_.Put()))) {
                default_sans_idx_ = 0U;
            }
            default_sans_name_ = L"Arial";
        }
        if (!pick({L"SimSun", L"Times New Roman", L"Georgia"},
                  default_serif_name_, default_serif_family_, default_serif_idx_)) {
            default_serif_name_ = default_sans_name_;
            default_serif_family_ = RetainComPtr(default_sans_family_.Get());
            default_serif_idx_ = default_sans_idx_;
        }
        if (!pick({L"Consolas", L"Cascadia Mono", L"Courier New"},
                  default_mono_name_, default_mono_family_, default_mono_idx_)) {
            default_mono_name_ = default_sans_name_;
            default_mono_family_ = RetainComPtr(default_sans_family_.Get());
            default_mono_idx_ = default_sans_idx_;
        }
    }

    IDWriteFactory2* factory_ = nullptr;
    IDWriteFontCollection* sys_fonts_ = nullptr;
    std::wstring default_sans_name_, default_serif_name_, default_mono_name_;
    UINT32 default_sans_idx_ = kInvalidFamilyIdx, default_serif_idx_ = kInvalidFamilyIdx, default_mono_idx_ = kInvalidFamilyIdx;
    ComPtr<IDWriteFontFamily> default_sans_family_, default_serif_family_, default_mono_family_;
    mutable std::mutex mu_;
    mutable std::unordered_map<std::string, ResolvedDWriteFamily> family_cache_;
    mutable std::unordered_map<FaceKey, ComPtr<IDWriteFontFace>, FaceKeyHash> face_cache_;
    mutable std::unordered_map<MetricsKey, FaceVerticalMetrics, MetricsKeyHash> metrics_cache_;
    mutable std::unordered_map<FormatKey, ComPtr<IDWriteTextFormat>, FormatKeyHash> format_cache_;
    mutable bool fallback_chain_built_ = false;
    mutable std::vector<ComPtr<IDWriteFontFamily>> fallback_families_;
    mutable std::array<bool, 4> fallback_style_built_{};
    mutable std::array<FallbackFaceList, 4> fallback_faces_by_style_{};
    mutable std::list<RecentLayoutEntry> recent_layouts_;
    mutable std::unordered_map<GlyphCoverageCacheKey, std::list<RecentLayoutEntry>::iterator,
                               GlyphCoverageCacheHash> recent_layout_map_;
};

} // namespace nemc::thunk::graphics::font::detail

#endif // _WIN32
