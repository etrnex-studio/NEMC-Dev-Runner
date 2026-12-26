// SPDX-License-Identifier: Apache-2.0
// Static OpenGL ES 3.0 extension, precision, internalformat & hardware capability tables.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace nemc::thunk::graphics::detail {

inline constexpr const char* kGles3Extensions[] = {
    "GL_OES_EGL_image", "GL_OES_EGL_image_external", "GL_OES_vertex_array_object",
    "GL_OES_depth24", "GL_OES_depth32", "GL_OES_packed_depth_stencil",
    "GL_OES_element_index_uint", "GL_OES_standard_derivatives", "GL_OES_texture_float",
    "GL_OES_texture_half_float", "GL_OES_texture_half_float_linear", "GL_OES_texture_npot",
    "GL_OES_rgb8_rgba8", "GL_EXT_texture_format_BGRA8888",
    "GL_EXT_color_buffer_float", "GL_EXT_color_buffer_half_float",
    "GL_EXT_texture_filter_anisotropic", "GL_EXT_discard_framebuffer", "GL_EXT_debug_marker",
    "GL_EXT_texture_storage", "GL_EXT_instanced_arrays", "GL_KHR_debug",
    "GL_OES_compressed_ETC1_RGB8_texture", "GL_EXT_texture_compression_s3tc",
    "GL_KHR_texture_compression_astc_ldr",
};

inline std::string JoinGles3Extensions() {
    std::string out;
    for (std::size_t i = 0; i < std::size(kGles3Extensions); ++i) {
        if (i > 0) out.push_back(' ');
        out += kGles3Extensions[i];
    }
    return out;
}

inline std::size_t QueryStaticGles3Integer(std::uint32_t pname, std::int32_t* out, std::size_t cap) noexcept {
    switch (pname) {
        case 0x0D3A: out[0] = 8192; if (cap > 1) { out[1] = 8192; return 2; } return 1;
        case 0x0D33: case 0x851C: case 0x84E8: out[0] = 8192; return 1;
        case 0x8073: out[0] = 2048; return 1;
        case 0x88FF: case 0x8DFB: case 0x8DFD: case 0x8A34: out[0] = 256; return 1;
        case 0x8869: case 0x8DFC: case 0x8872: case 0x8B4C: case 0x84FF: out[0] = 16; return 1;
        case 0x8B4D: out[0] = 32; return 1;
        case 0x8B49: case 0x8B4A: out[0] = 1024; return 1;
        case 0x8B4B: out[0] = 64; return 1;
        case 0x8A2B: case 0x8A2D: out[0] = 12; return 1;
        case 0x8A2E: case 0x8A2F: out[0] = 24; return 1;
        case 0x8A30: out[0] = 16384; return 1;
        case 0x80E8: case 0x80E9: out[0] = 65536; return 1;
        case 0x84FD: out[0] = 2; return 1;
        case 0x86A2: out[0] = 32; return 1;
        case 0x86A3: {
            static constexpr std::array<std::int32_t, 32> kCmpr{
                0x9274, 0x9278, 0x8D64, 0x83F0,
                0x93B0, 0x93B1, 0x93B2, 0x93B3, 0x93B4, 0x93B5, 0x93B6,
                0x93B7, 0x93B8, 0x93B9, 0x93BA, 0x93BB, 0x93BC, 0x93BD,
                0x93D0, 0x93D1, 0x93D2, 0x93D3, 0x93D4, 0x93D5, 0x93D6,
                0x93D7, 0x93D8, 0x93D9, 0x93DA, 0x93DB, 0x93DC, 0x93DD,
            };
            const std::size_t n = (cap < kCmpr.size()) ? cap : kCmpr.size();
            for (std::size_t i = 0; i < n; ++i) out[i] = kCmpr[i];
            return n;
        }
        case 0x821B: out[0] = 3; return 1;
        case 0x821C: out[0] = 0; return 1;
        case 0x821D: out[0] = static_cast<std::int32_t>(std::size(kGles3Extensions)); return 1;
        case 0x0D50: case 0x8D57: out[0] = 4; return 1;
        case 0x0D52: case 0x0D53: case 0x0D54: case 0x0D55: case 0x0D57:
        case 0x8CDF: case 0x8824: out[0] = 8; return 1;
        case 0x0D56: out[0] = 24; return 1;
        case 0x8B9A: out[0] = 0x1401; return 1;
        case 0x8B9B: out[0] = 0x1908; return 1;
        default: return 0;
    }
}

inline void QueryGles3ShaderPrecision(std::uint32_t precision_type, std::int32_t* range, std::int32_t* precision) noexcept {
    std::int32_t r0 = 127, r1 = 127, p = 23;
    if (precision_type == 0x8DF0U || precision_type == 0x8DF1U) { r0 = 15; r1 = 15; p = 10; }
    else if (precision_type == 0x8DF3U) { r0 = 8; r1 = 7; p = 0; }
    else if (precision_type == 0x8DF4U) { r0 = 15; r1 = 14; p = 0; }
    else if (precision_type == 0x8DF5U) { r0 = 31; r1 = 30; p = 0; }
    if (range) { range[0] = r0; range[1] = r1; }
    if (precision) *precision = p;
}

inline void QueryGles3Internalformat(std::uint32_t pname, std::int32_t buf_size, std::int32_t* params) noexcept {
    if (!params || buf_size <= 0) return;
    if (pname == 0x9380U) { params[0] = 2; return; }
    if (pname == 0x80A9U) { params[0] = 4; if (buf_size > 1) params[1] = 2; return; }
    params[0] = 0;
}

} // namespace nemc::thunk::graphics::detail
