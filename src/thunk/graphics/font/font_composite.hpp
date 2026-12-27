// SPDX-License-Identifier: Apache-2.0
// Coverage contrast LUT, RGBA8888 compositing, and circular stroke dilation for host fonts.
#pragma once

#include "nemc/thunk/font_rasterizer.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <vector>

namespace nemc::thunk::graphics::font::detail {

inline constexpr double kCoverageContrastGamma = 0.82;
inline constexpr float kCoverageContrastMaxPx = 32.0f;

[[nodiscard]] inline const std::array<std::uint8_t, 256>& CoverageContrastLut() noexcept {
    static const auto kLut = []() {
        std::array<std::uint8_t, 256> lut{};
        lut[0] = 0U;
        lut[255] = 255U;
        for (std::uint32_t i = 1U; i < 255U; ++i) {
            const double norm = static_cast<double>(i) / 255.0;
            const double boosted = std::pow(norm, kCoverageContrastGamma);
            lut[i] = static_cast<std::uint8_t>(std::clamp(std::lround(boosted * 255.0), 0L, 255L));
        }
        return lut;
    }();
    return kLut;
}

[[nodiscard]] inline std::uint8_t ApplyCoverageContrastCurve(std::uint8_t cov,
                                                             float font_size_px) noexcept {
    if (font_size_px > kCoverageContrastMaxPx) return cov;
    return CoverageContrastLut()[cov];
}

inline void CompositeCoverageToRgba(const std::vector<std::uint8_t>& cov,
                                    std::uint32_t w,
                                    std::uint32_t h,
                                    const FontRasterizeRequest& req,
                                    std::vector<std::uint8_t>& out_rgba,
                                    bool apply_contrast = true) {
    const std::size_t npix = static_cast<std::size_t>(w) * h;
    out_rgba.assign(npix * 4ULL, 0U);
    if (npix == 0 || cov.size() < npix) return;

    const float font_px = req.font_size > 0.0f ? req.font_size : 24.0f;
    const bool use_lut = apply_contrast && (font_px <= kCoverageContrastMaxPx);
    const auto& lut = CoverageContrastLut();
    const int radius = (req.stroke_enabled && req.stroke_size > 0.0f)
        ? std::clamp<int>(static_cast<int>(std::ceil(req.stroke_size)), 1, 8) : 0;

    // Fast integer path for the common unstroked tint/hover/fade case (zero extra allocation).
    if (radius == 0) {
        const bool white_premul = req.premultiply_alpha &&
            req.color_r == 255U && req.color_g == 255U && req.color_b == 255U && req.color_a == 255U;
        const std::uint8_t* src = cov.data();
        std::uint8_t* dst = out_rgba.data();
        for (std::uint32_t y = 0; y < h; ++y) {
            const std::uint32_t out_y = req.flip_y ? (h - 1U - y) : y;
            const std::uint8_t* srow = src + static_cast<std::size_t>(y) * w;
            std::uint8_t* drow = dst + static_cast<std::size_t>(out_y) * w * 4ULL;
            if (white_premul) {
                for (std::uint32_t x = 0; x < w; ++x) {
                    const std::uint8_t raw = srow[x];
                    if (raw == 0U) continue;
                    const std::uint8_t c = use_lut ? lut[raw] : raw;
                    std::uint8_t* p = drow + static_cast<std::size_t>(x) * 4ULL;
                    p[0] = c; p[1] = c; p[2] = c; p[3] = c;
                }
            } else if (req.premultiply_alpha) {
                for (std::uint32_t x = 0; x < w; ++x) {
                    const std::uint8_t raw = srow[x];
                    if (raw == 0U) continue;
                    const std::uint8_t c = use_lut ? lut[raw] : raw;
                    const std::uint32_t fg_num = static_cast<std::uint32_t>(c) * req.color_a;
                    const std::uint32_t out_a = (fg_num + 127U) / 255U;
                    if (out_a == 0U) continue;
                    std::uint8_t* p = drow + static_cast<std::size_t>(x) * 4ULL;
                    p[0] = static_cast<std::uint8_t>((static_cast<std::uint32_t>(req.color_r) * fg_num + 32512U) / 65025U);
                    p[1] = static_cast<std::uint8_t>((static_cast<std::uint32_t>(req.color_g) * fg_num + 32512U) / 65025U);
                    p[2] = static_cast<std::uint8_t>((static_cast<std::uint32_t>(req.color_b) * fg_num + 32512U) / 65025U);
                    p[3] = static_cast<std::uint8_t>(out_a);
                }
            } else {
                for (std::uint32_t x = 0; x < w; ++x) {
                    const std::uint8_t raw = srow[x];
                    if (raw == 0U) continue;
                    const std::uint8_t c = use_lut ? lut[raw] : raw;
                    const std::uint32_t out_a = (static_cast<std::uint32_t>(c) * req.color_a + 127U) / 255U;
                    if (out_a == 0U) continue;
                    std::uint8_t* p = drow + static_cast<std::size_t>(x) * 4ULL;
                    p[0] = req.color_r;
                    p[1] = req.color_g;
                    p[2] = req.color_b;
                    p[3] = static_cast<std::uint8_t>(out_a);
                }
            }
        }
        return;
    }

    thread_local std::vector<std::uint8_t> stroke_cov;
    stroke_cov.assign(npix, 0U);
    const int r2 = radius * radius;
    for (int y = 0; y < static_cast<int>(h); ++y) {
        for (int x = 0; x < static_cast<int>(w); ++x) {
            const std::uint8_t raw = cov[static_cast<std::size_t>(y) * w + static_cast<std::size_t>(x)];
            const std::uint8_t c = use_lut ? lut[raw] : raw;
            if (c == 0) continue;
            for (int dy = -radius; dy <= radius; ++dy) {
                const int ny = y + dy;
                if (ny < 0 || ny >= static_cast<int>(h)) continue;
                for (int dx = -radius; dx <= radius; ++dx) {
                    if (dx * dx + dy * dy > r2) continue;
                    const int nx = x + dx;
                    if (nx < 0 || nx >= static_cast<int>(w)) continue;
                    auto& dst = stroke_cov[static_cast<std::size_t>(ny) * w + static_cast<std::size_t>(nx)];
                    if (c > dst) dst = c;
                }
            }
        }
    }

    for (std::uint32_t y = 0; y < h; ++y) {
        const std::uint32_t out_y = req.flip_y ? (h - 1U - y) : y;
        for (std::uint32_t x = 0; x < w; ++x) {
            const std::size_t idx = static_cast<std::size_t>(y) * w + x;
            const std::uint8_t c = use_lut ? lut[cov[idx]] : cov[idx];
            const float fg_a = (static_cast<float>(c) / 255.0f) * (static_cast<float>(req.color_a) / 255.0f);
            float out_r = static_cast<float>(req.color_r) * fg_a;
            float out_g = static_cast<float>(req.color_g) * fg_a;
            float out_b = static_cast<float>(req.color_b) * fg_a;
            float out_a = fg_a;

            if (stroke_cov[idx] > 0) {
                const float st_a = (static_cast<float>(stroke_cov[idx]) / 255.0f) *
                                   (static_cast<float>(req.stroke_a) / 255.0f);
                const float inv_fg = 1.0f - fg_a;
                out_r += static_cast<float>(req.stroke_r) * st_a * inv_fg;
                out_g += static_cast<float>(req.stroke_g) * st_a * inv_fg;
                out_b += static_cast<float>(req.stroke_b) * st_a * inv_fg;
                out_a = fg_a + st_a * inv_fg;
            }

            if (out_a <= 0.0f) continue;
            if (!req.premultiply_alpha) {
                out_r /= out_a;
                out_g /= out_a;
                out_b /= out_a;
            }
            const std::size_t off = (static_cast<std::size_t>(out_y) * w + x) * 4ULL;
            out_rgba[off + 0] = static_cast<std::uint8_t>(std::clamp(std::lround(out_r), 0L, 255L));
            out_rgba[off + 1] = static_cast<std::uint8_t>(std::clamp(std::lround(out_g), 0L, 255L));
            out_rgba[off + 2] = static_cast<std::uint8_t>(std::clamp(std::lround(out_b), 0L, 255L));
            out_rgba[off + 3] = static_cast<std::uint8_t>(std::clamp(std::lround(out_a * 255.0f), 0L, 255L));
        }
    }
    if (stroke_cov.capacity() > 2ULL * 1024 * 1024 && npix < 256ULL * 1024) {
        std::vector<std::uint8_t>().swap(stroke_cov);
    }
}

} // namespace nemc::thunk::graphics::font::detail
