// SPDX-License-Identifier: Apache-2.0
// Zero-dependency 24-bit BMP writer and framebuffer pixel analyzer for live screenshot CLI.
// Used by L4 RuntimeEngine to persist RGBA captures and report non-black ratio & distinct colors.
#pragma once

#include "nemc/common/atomic_file.hpp"
#include "nemc/common/types.hpp"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace nemc::runtime::detail {

struct FramebufferMetrics {
    std::uint32_t width = 0;
    std::uint32_t height = 0;
    std::uint64_t total_pixels = 0;
    std::uint64_t non_black_pixels = 0;
    double non_black_ratio = 0.0;
    std::size_t distinct_colors = 0;
};

[[nodiscard]] inline FramebufferMetrics AnalyzeRgbaFramebuffer(
    std::uint32_t width,
    std::uint32_t height,
    const std::vector<std::uint8_t>& rgba) {
    FramebufferMetrics m{};
    m.width = width;
    m.height = height;
    const std::uint64_t expected_pixels = static_cast<std::uint64_t>(width) * height;
    if (expected_pixels == 0 || rgba.size() < expected_pixels * 4ULL) {
        return m;
    }
    m.total_pixels = expected_pixels;
    std::vector<std::uint32_t> packed_colors;
    packed_colors.reserve(static_cast<std::size_t>(std::min<std::uint64_t>(expected_pixels, 2'000'000ULL)));

    const std::size_t pixel_count = static_cast<std::size_t>(expected_pixels);
    for (std::size_t i = 0; i < pixel_count; ++i) {
        const std::uint8_t r = rgba[i * 4 + 0];
        const std::uint8_t g = rgba[i * 4 + 1];
        const std::uint8_t b = rgba[i * 4 + 2];
        if ((r | g | b) != 0U) {
            ++m.non_black_pixels;
        }
        const std::uint32_t rgb = (static_cast<std::uint32_t>(r) << 16) |
                                  (static_cast<std::uint32_t>(g) << 8) |
                                  static_cast<std::uint32_t>(b);
        packed_colors.push_back(rgb);
    }

    std::sort(packed_colors.begin(), packed_colors.end());
    packed_colors.erase(std::unique(packed_colors.begin(), packed_colors.end()), packed_colors.end());
    m.distinct_colors = packed_colors.size();
    m.non_black_ratio = static_cast<double>(m.non_black_pixels) / static_cast<double>(m.total_pixels);
    return m;
}

inline void WriteLe16(std::uint8_t* dst, std::uint16_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>(v & 0xFFU);
    dst[1] = static_cast<std::uint8_t>((v >> 8) & 0xFFU);
}

inline void WriteLe32(std::uint8_t* dst, std::uint32_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>(v & 0xFFU);
    dst[1] = static_cast<std::uint8_t>((v >> 8) & 0xFFU);
    dst[2] = static_cast<std::uint8_t>((v >> 16) & 0xFFU);
    dst[3] = static_cast<std::uint8_t>((v >> 24) & 0xFFU);
}

// Writes a standard uncompressed 24-bit bottom-up Windows BMP file from RGBA8 pixel data.
// When `input_is_bottom_up` is true (OpenGL glReadPixels order), rows are emitted directly;
// when false (top-down row 0 = top), rows are flipped vertically to BMP bottom-up order.
[[nodiscard]] inline Result<void> WriteBmp24FromRgba(
    const std::filesystem::path& path,
    std::uint32_t width,
    std::uint32_t height,
    const std::vector<std::uint8_t>& rgba,
    bool input_is_bottom_up = false) {
    if (width == 0 || height == 0) {
        return Result<void>::Err("Cannot write BMP for empty framebuffer");
    }
    const std::uint64_t expected_bytes = static_cast<std::uint64_t>(width) * height * 4ULL;
    if (rgba.size() < expected_bytes) {
        return Result<void>::Err("Framebuffer RGBA buffer smaller than width*height*4");
    }

    const std::uint32_t row_bytes = width * 3U;
    const std::uint32_t row_stride = (row_bytes + 3U) & ~3U;
    const std::uint64_t pixel_data_size = static_cast<std::uint64_t>(row_stride) * height;
    constexpr std::uint32_t kHeaderBytes = 14U + 40U;
    if (pixel_data_size + kHeaderBytes > 0xFFFFFFFFULL) {
        return Result<void>::Err("BMP file size exceeds 32-bit header limit");
    }

    if (path.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(path.parent_path(), ec);
    }

    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs) {
        return Result<void>::Err("Failed to open screenshot BMP path for writing: " + HostPathToUtf8(path));
    }

    std::uint8_t header[kHeaderBytes]{};
    header[0] = 'B';
    header[1] = 'M';
    WriteLe32(header + 2, static_cast<std::uint32_t>(kHeaderBytes + pixel_data_size));
    WriteLe32(header + 10, kHeaderBytes);
    WriteLe32(header + 14, 40U);
    WriteLe32(header + 18, width);
    WriteLe32(header + 22, height);
    WriteLe16(header + 26, 1U);
    WriteLe16(header + 28, 24U);
    WriteLe32(header + 30, 0U);
    WriteLe32(header + 34, static_cast<std::uint32_t>(pixel_data_size));
    WriteLe32(header + 38, 2835U);
    WriteLe32(header + 42, 2835U);
    ofs.write(reinterpret_cast<const char*>(header), sizeof(header));

    std::vector<std::uint8_t> row_buf(row_stride, 0U);
    for (std::uint32_t dst_y = 0; dst_y < height; ++dst_y) {
        const std::uint32_t src_y = input_is_bottom_up ? dst_y : (height - 1U - dst_y);
        const std::size_t src_row_off = static_cast<std::size_t>(src_y) * width * 4U;
        for (std::uint32_t x = 0; x < width; ++x) {
            const std::size_t s = src_row_off + static_cast<std::size_t>(x) * 4U;
            row_buf[static_cast<std::size_t>(x) * 3U + 0U] = rgba[s + 2U]; // B
            row_buf[static_cast<std::size_t>(x) * 3U + 1U] = rgba[s + 1U]; // G
            row_buf[static_cast<std::size_t>(x) * 3U + 2U] = rgba[s + 0U]; // R
        }
        ofs.write(reinterpret_cast<const char*>(row_buf.data()), static_cast<std::streamsize>(row_stride));
    }

    if (!ofs.good()) {
        return Result<void>::Err("I/O error while writing BMP screenshot: " + HostPathToUtf8(path));
    }
    return Result<void>::Ok();
}

} // namespace nemc::runtime::detail
