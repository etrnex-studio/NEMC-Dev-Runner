// SPDX-License-Identifier: Apache-2.0
// Direct single-line multi-char DirectWrite glyph-run preparation with simulated faces & fallback chain.
#pragma once

#include "thunk/graphics/font/win32_dwrite_font_cache.hpp"

#ifdef _WIN32

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace nemc::thunk::graphics::font::detail {

inline constexpr std::size_t kMaxDirectRunCodepoints = 256U;

// Allows simple LTR Latin, punctuation/symbols, and CJK/Kana/Hangul BMP codepoints;
// rejects control chars, multiline, RTL/Bidi, Indic/Thai complex scripts, combining marks, and SMP emoji.
[[nodiscard]] inline bool IsSimpleDirectCodepoint(std::uint32_t cp) noexcept {
    if (cp >= 0x0020U && cp <= 0x007EU) return true; // Basic Latin
    if (cp >= 0x00A0U && cp <= 0x024FU) return true; // Latin-1 / Ext-A/B
    if (cp >= 0x2010U && cp <= 0x2027U) return true; // General punctuation (no ZWJ/Bidi)
    if (cp >= 0x2030U && cp <= 0x205EU) return true;
    if (cp >= 0x20A0U && cp <= 0x20CFU) return true; // Currency symbols
    if (cp >= 0x2100U && cp <= 0x27BFU) return true; // Letterlike, Arrows, Math, Box, Geometric, Dingbats
    if (cp >= 0x2E80U && cp <= 0x9FFFU) return true; // CJK Radicals, Symbols, Kana, Bopomofo, Unified Ideographs
    if (cp >= 0xAC00U && cp <= 0xD7A3U) return true; // Hangul Syllables
    if (cp >= 0xF900U && cp <= 0xFAFFU) return true; // CJK Compatibility Ideographs
    if (cp >= 0xFE30U && cp <= 0xFE6FU) return true; // CJK Compatibility Forms / Small Form Variants
    if (cp >= 0xFF00U && cp <= 0xFFEFU) return true; // Halfwidth & Fullwidth Forms
    return false;
}

[[nodiscard]] inline bool DecodeSimpleDirectCodepoints(const std::wstring& wide,
                                                       std::vector<std::uint32_t>& out_cps) noexcept {
    if (wide.empty() || wide.size() > kMaxDirectRunCodepoints) return false;
    out_cps.clear();
    out_cps.reserve(wide.size());
    for (wchar_t ch : wide) {
        const std::uint32_t u = static_cast<std::uint16_t>(ch);
        if (u >= 0xD800U && u <= 0xDFFFU) return false; // Surrogates/SMP -> IDWriteTextLayout
        if (!IsSimpleDirectCodepoint(u)) return false;
        out_cps.push_back(u);
    }
    return !out_cps.empty();
}

struct DirectGlyphRunSlice {
    IDWriteFontFace* face = nullptr; // Non-owning: points into stack-held primary/fallback ComPtrs.
    std::size_t glyph_offset = 0;
    std::uint32_t glyph_count = 0;
    float total_advance_px = 0.0f;
};

// Pure POD/vector TLS scratch (zero COM references retained across calls).
struct DirectWriteTlsScratch {
    std::vector<std::uint8_t> alpha_scratch;
    std::vector<std::uint32_t> codepoints;
    std::vector<UINT16> glyph_indices;
    std::vector<DWRITE_GLYPH_METRICS> design_metrics;
    std::vector<float> glyph_advances;
    std::vector<DirectGlyphRunSlice> runs;
};

[[nodiscard]] inline DirectWriteTlsScratch& GetDirectWriteTlsScratch() noexcept {
    thread_local DirectWriteTlsScratch tls{};
    return tls;
}

struct PreparedDirectString {
    ComPtr<IDWriteFontFace> primary_face;
    FallbackFaceList fallback_faces;
    int text_w = 1;
    int text_h = 1;
    int ascent_px = 1;
};

[[nodiscard]] inline bool PrepareDirectStringRuns(const DirectWriteFontCache& cache,
                                                  const std::wstring& wide,
                                                  const FontRasterizeRequest& req,
                                                  const ResolvedDWriteFamily& resolved,
                                                  float px,
                                                  DirectWriteTlsScratch& scratch,
                                                  PreparedDirectString& out) noexcept {
    if (req.max_width > 0 || req.max_height > 0 || req.underline) return false;
    if (!DecodeSimpleDirectCodepoints(wide, scratch.codepoints)) return false;

    const DWRITE_FONT_WEIGHT weight = req.bold ? DWRITE_FONT_WEIGHT_BOLD : DWRITE_FONT_WEIGHT_NORMAL;
    const DWRITE_FONT_STYLE style = req.italic ? DWRITE_FONT_STYLE_ITALIC : DWRITE_FONT_STYLE_NORMAL;
    out.primary_face = cache.GetOrCreateFace(resolved, weight, style);
    if (!out.primary_face) return false;

    const FaceVerticalMetrics vm =
        cache.ResolveVerticalMetrics(resolved, out.primary_face.Get(), weight, style, px);
    if (!vm.valid) return false;

    const std::size_t n = scratch.codepoints.size();
    scratch.glyph_indices.resize(n);
    if (FAILED(out.primary_face->GetGlyphIndices(
            scratch.codepoints.data(), static_cast<UINT32>(n), scratch.glyph_indices.data()))) {
        return false;
    }

    bool any_missing = false;
    for (std::size_t i = 0; i < n; ++i) {
        if (scratch.glyph_indices[i] == 0U) {
            any_missing = true;
            break;
        }
    }

    scratch.runs.clear();
    if (!any_missing) {
        scratch.runs.push_back(DirectGlyphRunSlice{
            out.primary_face.Get(), 0U, static_cast<std::uint32_t>(n), 0.0f});
    } else {
        out.fallback_faces = cache.GetFallbackFaces(weight, style);
        if (out.fallback_faces.count == 0U) return false;

        IDWriteFontFace* cur_face = nullptr;
        std::size_t run_start = 0;
        for (std::size_t i = 0; i < n; ++i) {
            IDWriteFontFace* chosen = nullptr;
            if (scratch.glyph_indices[i] != 0U) {
                chosen = out.primary_face.Get();
            } else {
                const UINT32 cp = scratch.codepoints[i];
                for (std::size_t fi = 0; fi < out.fallback_faces.count; ++fi) {
                    IDWriteFontFace* fb = out.fallback_faces.faces[fi].Get();
                    if (!fb || fb == out.primary_face.Get()) continue;
                    UINT16 gid = 0;
                    if (SUCCEEDED(fb->GetGlyphIndices(&cp, 1U, &gid)) && gid != 0U) {
                        scratch.glyph_indices[i] = gid;
                        chosen = fb;
                        break;
                    }
                }
            }
            if (!chosen) return false; // Missing in primary + fallback chain -> IDWriteTextLayout
            if (chosen != cur_face) {
                if (cur_face != nullptr) {
                    scratch.runs.push_back(DirectGlyphRunSlice{
                        cur_face, run_start, static_cast<std::uint32_t>(i - run_start), 0.0f});
                }
                cur_face = chosen;
                run_start = i;
            }
        }
        if (cur_face != nullptr) {
            scratch.runs.push_back(DirectGlyphRunSlice{
                cur_face, run_start, static_cast<std::uint32_t>(n - run_start), 0.0f});
        }
    }

    scratch.design_metrics.resize(n);
    scratch.glyph_advances.resize(n);
    float total_adv = 0.0f;
    int ascent_px = req.tight_glyph_metrics ? vm.tight_ascent_px : vm.natural_ascent_px;
    int descent_px = req.tight_glyph_metrics ? vm.tight_descent_px : vm.natural_descent_px;
    int height_px = req.tight_glyph_metrics ? vm.tight_height_px : vm.natural_height_px;

    for (auto& slice : scratch.runs) {
        DWRITE_FONT_METRICS fm{};
        slice.face->GetMetrics(&fm);
        if (fm.designUnitsPerEm == 0) return false;
        if (FAILED(slice.face->GetDesignGlyphMetrics(
                scratch.glyph_indices.data() + slice.glyph_offset, slice.glyph_count,
                scratch.design_metrics.data() + slice.glyph_offset, FALSE))) {
            return false;
        }
        const float scale = px / static_cast<float>(fm.designUnitsPerEm);
        float run_adv = 0.0f;
        for (std::uint32_t k = 0; k < slice.glyph_count; ++k) {
            const std::size_t idx = slice.glyph_offset + k;
            const float adv = static_cast<float>(scratch.design_metrics[idx].advanceWidth) * scale;
            scratch.glyph_advances[idx] = adv;
            run_adv += adv;
        }
        slice.total_advance_px = run_adv;
        total_adv += run_adv;

        if (!req.tight_glyph_metrics && slice.face != out.primary_face.Get()) {
            const int fb_asc = std::max<int>(1, static_cast<int>(std::ceil(static_cast<float>(fm.ascent) * scale)));
            const int fb_desc = std::max<int>(0, static_cast<int>(std::ceil(static_cast<float>(fm.descent) * scale)));
            ascent_px = std::max(ascent_px, fb_asc);
            descent_px = std::max(descent_px, fb_desc);
            height_px = std::max(height_px, ascent_px + descent_px);
        }
    }

    const float oblique_extra = req.italic ? std::ceil(px * 0.12f) : 0.0f;
    out.text_w = std::max<int>(1, static_cast<int>(std::ceil(total_adv + oblique_extra)));
    out.text_h = std::max<int>(1, height_px);
    out.ascent_px = ascent_px;
    return true;
}

} // namespace nemc::thunk::graphics::font::detail

#endif // _WIN32
