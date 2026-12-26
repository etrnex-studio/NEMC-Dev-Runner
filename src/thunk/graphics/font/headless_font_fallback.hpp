// SPDX-License-Identifier: Apache-2.0
// Deterministic, zero-dependency UTF-8 bitmap fallback rasterizer for headless/non-Win32 runs.
#pragma once

#include "nemc/thunk/font_rasterizer.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <string_view>
#include <vector>

namespace nemc::thunk::graphics::font::detail {

inline std::vector<std::uint32_t> DecodeUtf8Codepoints(std::string_view text) {
    std::vector<std::uint32_t> cps;
    cps.reserve(text.size());
    std::size_t i = 0;
    while (i < text.size()) {
        const std::uint8_t c0 = static_cast<std::uint8_t>(text[i]);
        if (c0 < 0x80U) {
            cps.push_back(c0);
            ++i;
        } else if ((c0 & 0xE0U) == 0xC0U && i + 1 < text.size()) {
            const std::uint32_t cp = ((c0 & 0x1FU) << 6) | (static_cast<std::uint8_t>(text[i + 1]) & 0x3FU);
            cps.push_back(cp);
            i += 2;
        } else if ((c0 & 0xF0U) == 0xE0U && i + 2 < text.size()) {
            const std::uint32_t cp = ((c0 & 0x0FU) << 12) |
                                     ((static_cast<std::uint8_t>(text[i + 1]) & 0x3FU) << 6) |
                                     (static_cast<std::uint8_t>(text[i + 2]) & 0x3FU);
            cps.push_back(cp);
            i += 3;
        } else if ((c0 & 0xF8U) == 0xF0U && i + 3 < text.size()) {
            const std::uint32_t cp = ((c0 & 0x07U) << 18) |
                                     ((static_cast<std::uint8_t>(text[i + 1]) & 0x3FU) << 12) |
                                     ((static_cast<std::uint8_t>(text[i + 2]) & 0x3FU) << 6) |
                                     (static_cast<std::uint8_t>(text[i + 3]) & 0x3FU);
            cps.push_back(cp);
            i += 4;
        } else {
            cps.push_back('?');
            ++i;
        }
    }
    return cps;
}

inline bool IsWideGlyph(std::uint32_t cp) noexcept {
    return (cp >= 0x2E80U && cp <= 0x9FFFU) ||
           (cp >= 0xAC00U && cp <= 0xD7AFU) ||
           (cp >= 0xF900U && cp <= 0xFAFFU) ||
           (cp >= 0xFF00U && cp <= 0xFFEFU);
}

inline std::array<std::uint8_t, 7> GlyphBitmap5x7(std::uint32_t cp) noexcept {
    if (cp >= 'a' && cp <= 'z') cp -= 32;
    switch (cp) {
        case ' ': return {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
        case '!': return {0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04};
        case '.': return {0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C};
        case ',': return {0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x08};
        case ':': return {0x00, 0x04, 0x04, 0x00, 0x04, 0x04, 0x00};
        case '-': return {0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00};
        case '+': return {0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00};
        case '/': return {0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10};
        case '%': return {0x19, 0x19, 0x02, 0x04, 0x08, 0x13, 0x13};
        case '0': return {0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E};
        case '1': return {0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E};
        case '2': return {0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F};
        case '3': return {0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E};
        case '4': return {0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02};
        case '5': return {0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E};
        case '6': return {0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E};
        case '7': return {0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08};
        case '8': return {0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E};
        case '9': return {0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C};
        case 'A': return {0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11};
        case 'B': return {0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E};
        case 'C': return {0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E};
        case 'D': return {0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C};
        case 'E': return {0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F};
        case 'F': return {0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10};
        case 'G': return {0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F};
        case 'H': return {0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11};
        case 'I': return {0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E};
        case 'J': return {0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0C};
        case 'K': return {0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11};
        case 'L': return {0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F};
        case 'M': return {0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11};
        case 'N': return {0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11};
        case 'O': return {0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E};
        case 'P': return {0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10};
        case 'Q': return {0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D};
        case 'R': return {0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11};
        case 'S': return {0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E};
        case 'T': return {0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04};
        case 'U': return {0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E};
        case 'V': return {0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04};
        case 'W': return {0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11};
        case 'X': return {0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11};
        case 'Y': return {0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04};
        case 'Z': return {0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F};
        default: {
            // Deterministic 5x7 non-empty pattern for CJK/punctuation codepoints.
            const std::uint8_t h0 = static_cast<std::uint8_t>((cp & 0x1FU) | 0x11U);
            const std::uint8_t h1 = static_cast<std::uint8_t>(((cp >> 5) & 0x1FU) | 0x0EU);
            const std::uint8_t h2 = static_cast<std::uint8_t>(((cp >> 10) & 0x1FU) | 0x15U);
            return {0x1F, h0, h1, h2, h1, h0, 0x1F};
        }
    }
}

struct WrappedLines {
    std::vector<std::vector<std::uint32_t>> lines;
    std::vector<std::uint32_t> widths;
    std::uint32_t scale = 1;
    std::uint32_t line_height = 8;
    std::uint32_t content_width = 1;
    std::uint32_t content_height = 8;
};

inline WrappedLines LayoutHeadlessLines(const FontRasterizeRequest& req) {
    WrappedLines out{};
    const float clamped_px = std::clamp(req.font_size > 0.0f ? req.font_size : 16.0f, 7.0f, 256.0f);
    out.scale = std::max<std::uint32_t>(1U, static_cast<std::uint32_t>(std::lround(clamped_px / 8.0f)));
    out.line_height = 8U * out.scale;

    const auto cps = DecodeUtf8Codepoints(req.text);
    const std::uint32_t max_w = (req.max_width > 0) ? static_cast<std::uint32_t>(req.max_width) : 0U;

    std::vector<std::uint32_t> cur;
    std::uint32_t cur_w = 0;
    auto flush_line = [&]() {
        out.widths.push_back(cur_w);
        out.content_width = std::max(out.content_width, cur_w);
        out.lines.push_back(std::move(cur));
        cur.clear();
        cur_w = 0;
    };

    for (const std::uint32_t cp : cps) {
        if (cp == '\r') continue;
        if (cp == '\n') { flush_line(); continue; }
        const std::uint32_t adv = (IsWideGlyph(cp) ? 8U : 6U) * out.scale;
        if (max_w > 0 && cur_w > 0 && cur_w + adv > max_w) flush_line();
        cur.push_back(cp);
        cur_w += adv;
    }
    flush_line();
    out.content_height = std::max<std::uint32_t>(
        out.line_height, static_cast<std::uint32_t>(out.lines.size()) * out.line_height);
    return out;
}

inline std::string EncodeCodepointUtf8(std::uint32_t cp) {
    std::string out;
    if (cp == 0 || cp > 0x10FFFFU) return out;
    if (cp < 0x80U) {
        out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800U) {
        out.push_back(static_cast<char>(0xC0U | (cp >> 6)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else if (cp < 0x10000U) {
        out.push_back(static_cast<char>(0xE0U | (cp >> 12)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else {
        out.push_back(static_cast<char>(0xF0U | (cp >> 18)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 12) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    }
    return out;
}

inline FontBitmap RasterizeHeadlessFallback(const FontRasterizeRequest& req) {
    FontBitmap bmp{};
    if (req.text.empty()) {
        bmp.width = (req.max_width > 0) ? static_cast<std::uint32_t>(req.max_width) : 1U;
        bmp.height = (req.max_height > 0) ? static_cast<std::uint32_t>(req.max_height) : 1U;
        bmp.rgba.assign(static_cast<std::size_t>(bmp.width) * bmp.height * 4ULL, 0U);
        return bmp;
    }

    const WrappedLines layout = LayoutHeadlessLines(req);
    const std::uint32_t pad = req.tight_glyph_metrics ? 0U : 2U;
    bmp.width = std::clamp<std::uint32_t>(
        (req.max_width > 0) ? static_cast<std::uint32_t>(req.max_width) : (layout.content_width + pad * 2U),
        1U, 4096U);
    bmp.height = std::clamp<std::uint32_t>(
        (req.max_height > 0) ? static_cast<std::uint32_t>(req.max_height) : (layout.content_height + pad * 2U),
        1U, 4096U);
    bmp.rgba.assign(static_cast<std::size_t>(bmp.width) * bmp.height * 4ULL, 0U);

    const std::uint8_t a = req.color_a;
    const std::uint8_t r = req.premultiply_alpha ? static_cast<std::uint8_t>((req.color_r * a + 127U) / 255U) : req.color_r;
    const std::uint8_t g = req.premultiply_alpha ? static_cast<std::uint8_t>((req.color_g * a + 127U) / 255U) : req.color_g;
    const std::uint8_t b = req.premultiply_alpha ? static_cast<std::uint8_t>((req.color_b * a + 127U) / 255U) : req.color_b;

    std::uint32_t y_base = pad;
    if (req.max_height > 0 && bmp.height > layout.content_height) {
        if (req.v_align == FontVAlign::Center) y_base = (bmp.height - layout.content_height) / 2U;
        else if (req.v_align == FontVAlign::Bottom) y_base = bmp.height - layout.content_height;
    }

    for (std::size_t li = 0; li < layout.lines.size(); ++li) {
        const std::uint32_t lw = layout.widths[li];
        std::uint32_t x_cur = pad;
        if (bmp.width > lw) {
            if (req.h_align == FontHAlign::Center) x_cur = (bmp.width - lw) / 2U;
            else if (req.h_align == FontHAlign::Right) x_cur = bmp.width - lw;
        }
        const std::uint32_t y_line = y_base + static_cast<std::uint32_t>(li) * layout.line_height;
        for (const std::uint32_t cp : layout.lines[li]) {
            const auto rows = GlyphBitmap5x7(cp);
            const std::uint32_t adv = (IsWideGlyph(cp) ? 8U : 6U) * layout.scale;
            for (std::uint32_t gy = 0; gy < 7U; ++gy) {
                for (std::uint32_t gx = 0; gx < 5U; ++gx) {
                    if ((rows[gy] & (0x10U >> gx)) == 0) continue;
                    for (std::uint32_t sy = 0; sy < layout.scale; ++sy) {
                        const std::uint32_t py = y_line + gy * layout.scale + sy;
                        if (py >= bmp.height) continue;
                        const std::uint32_t out_y = req.flip_y ? (bmp.height - 1U - py) : py;
                        for (std::uint32_t sx = 0; sx < layout.scale; ++sx) {
                            const std::uint32_t px = x_cur + gx * layout.scale + sx;
                            if (px >= bmp.width) continue;
                            const std::size_t off = (static_cast<std::size_t>(out_y) * bmp.width + px) * 4ULL;
                            bmp.rgba[off + 0] = r;
                            bmp.rgba[off + 1] = g;
                            bmp.rgba[off + 2] = b;
                            bmp.rgba[off + 3] = a;
                        }
                    }
                }
            }
            x_cur += adv;
        }
    }
    return bmp;
}

} // namespace nemc::thunk::graphics::font::detail
