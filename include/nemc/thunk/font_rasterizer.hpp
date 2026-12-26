// SPDX-License-Identifier: Apache-2.0
// Host text/font rasterizer interface for CocosUIMTextFont (Win32 DirectWrite/GDI + headless fallback).
// Isolated in L2:thunk so L3:jni can rasterize UTF-8/CJK text without platform header leaks.
#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace nemc::thunk {

enum class FontHAlign : std::uint8_t {
    Left = 0,
    Center = 1,
    Right = 2,
};

enum class FontVAlign : std::uint8_t {
    Top = 0,
    Center = 1,
    Bottom = 2,
};

struct FontRasterizeRequest {
    std::string text;
    std::string font_name;
    float font_size = 24.0f;
    std::int32_t max_width = 0;   // 0 = unconstrained width
    std::int32_t max_height = 0;  // 0 = auto-fit height
    FontHAlign h_align = FontHAlign::Left;
    FontVAlign v_align = FontVAlign::Top;
    std::uint8_t color_r = 255;
    std::uint8_t color_g = 255;
    std::uint8_t color_b = 255;
    std::uint8_t color_a = 255;
    bool bold = false;
    bool italic = false;
    bool underline = false;
    bool stroke_enabled = false;
    float stroke_size = 0.0f;
    std::uint8_t stroke_r = 0;
    std::uint8_t stroke_g = 0;
    std::uint8_t stroke_b = 0;
    std::uint8_t stroke_a = 255;
    bool shadow_enabled = false;
    float shadow_dx = 0.0f;
    float shadow_dy = 0.0f;
    bool premultiply_alpha = true;
    bool flip_y = false;
    bool tight_glyph_metrics = false; // Exact advance + uniform baseline for single-codepoint atlases
};

struct FontBitmap {
    std::uint32_t width = 0;
    std::uint32_t height = 0;
    std::vector<std::uint8_t> rgba; // Tightly packed RGBA8888 (width * height * 4 bytes)
    bool used_host_font = false;
};

class IFontRasterizer {
public:
    virtual ~IFontRasterizer() = default;

    [[nodiscard]] virtual std::string BackendName() const = 0;
    [[nodiscard]] virtual FontBitmap Rasterize(const FontRasterizeRequest& req) const = 0;
    virtual void Measure(const FontRasterizeRequest& req,
                         std::uint32_t& out_width,
                         std::uint32_t& out_height) const = 0;
    // Convenience entry for CocosUIMTextFont.createTextBitmap(int codePoint, int fontSizePx).
    [[nodiscard]] virtual FontBitmap RasterizeCodepoint(std::uint32_t codepoint,
                                                        float font_size_px) const = 0;
};

// Applies the sRGB text-coverage contrast curve (pow(cov, 0.82) LUT for fontSize <= 32px).
[[nodiscard]] std::uint8_t ApplyFontCoverageContrast(std::uint8_t coverage, float font_size_px) noexcept;

// Creates the platform host font rasterizer (DirectWrite grayscale on Windows with GDI fallback).
[[nodiscard]] std::unique_ptr<IFontRasterizer> CreateHostFontRasterizer();

// Creates the Win32 GDI pure-grayscale fallback rasterizer (headless fallback on non-Win32).
[[nodiscard]] std::unique_ptr<IFontRasterizer> CreateWin32GdiFontRasterizer();

// Creates a deterministic, zero-OS-dependency bitmap fallback rasterizer for headless tests.
[[nodiscard]] std::unique_ptr<IFontRasterizer> CreateHeadlessFontRasterizer();

} // namespace nemc::thunk
