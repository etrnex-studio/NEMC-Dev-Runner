// SPDX-License-Identifier: Apache-2.0
// Khronos BC7 (BPTC UNORM/sRGB) format constants, partition/anchor tables, bitstream IO & decoder.
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>

namespace nemc::thunk::graphics::astc {

inline constexpr std::uint32_t kGlCompressedRgbaBptcUnorm = 0x8E8CU;
inline constexpr std::uint32_t kGlCompressedSrgbAlphaBptcUnorm = 0x8E8DU;

// Khronos BC7 3-bit and 4-bit interpolation weight tables.
inline constexpr int kBc7Weight3[8] = {0, 9, 18, 27, 37, 46, 55, 64};
inline constexpr int kBc7Weight4[16] = {0, 4, 9, 13, 17, 21, 26, 30, 34, 38, 43, 47, 51, 55, 60, 64};

// Khronos BC7 2-subset partition table (64 patterns, bit i = subset for texel i in [0..15]).
inline constexpr std::uint16_t kBc7Partition2[64] = {
    0xCCCC, 0x8888, 0xEEEE, 0xECC8, 0xC880, 0xFEEC, 0xFEC8, 0xEC80,
    0xC800, 0xFFEC, 0xFE80, 0xE800, 0xFFE8, 0xFF00, 0xFFF0, 0xF000,
    0xF710, 0x008E, 0x7100, 0x08CE, 0x008C, 0x7310, 0x3100, 0x8CCE,
    0x088C, 0x3110, 0x6666, 0x366C, 0x17E8, 0x0FF0, 0x718E, 0x399C,
    0xAAAA, 0xF0F0, 0x5A5A, 0x33CC, 0x3C3C, 0x55AA, 0x9696, 0xA55A,
    0x73CE, 0x13C8, 0x324C, 0x3BDC, 0x6996, 0xC33C, 0x9966, 0x0660,
    0x0272, 0x04E4, 0x4E40, 0x2720, 0xC936, 0x936C, 0x39C6, 0x639C,
    0x9336, 0x9CC6, 0x817E, 0xE718, 0xCCF0, 0x0FCC, 0x7744, 0xEE22,
};

// Khronos BC7 2-subset second anchor index table.
inline constexpr std::uint8_t kBc7Anchor2[64] = {
    15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15,
    15,  2,  8,  2,  2,  8,  8, 15,  2,  8,  2,  2,  8,  8,  2,  2,
    15, 15,  6,  8,  2,  8, 15, 15,  2,  8,  2,  2,  2, 15, 15,  6,
     6,  2,  6,  8, 15, 15,  2,  2, 15, 15, 15, 15, 15,  2,  2, 15,
};

[[nodiscard]] inline std::size_t ComputeBc7ImageBytes(std::int32_t w, std::int32_t h) noexcept {
    if (w <= 0 || h <= 0) return 0;
    const std::size_t bx = (static_cast<std::size_t>(w) + 3ULL) >> 2;
    const std::size_t by = (static_cast<std::size_t>(h) + 3ULL) >> 2;
    return bx * by * 16ULL;
}

namespace detail {

struct BitWriter128 {
    std::uint64_t lo = 0;
    std::uint64_t hi = 0;
    int pos = 0;

    void Put(std::uint32_t val, int bits) noexcept {
        const std::uint64_t mask = (1ULL << bits) - 1ULL;
        const std::uint64_t v = static_cast<std::uint64_t>(val) & mask;
        if (pos < 64) {
            lo |= (v << pos);
            if (pos + bits > 64) hi |= (v >> (64 - pos));
        } else {
            hi |= (v << (pos - 64));
        }
        pos += bits;
    }

    void Store(std::uint8_t out[16]) const noexcept {
        std::memcpy(out, &lo, 8);
        std::memcpy(out + 8, &hi, 8);
    }
};

struct BitReader128 {
    std::uint64_t lo = 0;
    std::uint64_t hi = 0;
    int pos = 0;

    explicit BitReader128(const std::uint8_t in[16]) noexcept {
        std::memcpy(&lo, in, 8);
        std::memcpy(&hi, in + 8, 8);
    }

    [[nodiscard]] std::uint32_t Get(int bits) noexcept {
        const std::uint64_t mask = (1ULL << bits) - 1ULL;
        std::uint64_t v = 0;
        if (pos < 64) {
            v = lo >> pos;
            if (pos + bits > 64) v |= (hi << (64 - pos));
        } else {
            v = hi >> (pos - 64);
        }
        pos += bits;
        return static_cast<std::uint32_t>(v & mask);
    }
};

[[nodiscard]] inline int InterpBc7(int e0, int e1, int w) noexcept {
    return ((64 - w) * e0 + w * e1 + 32) >> 6;
}

[[nodiscard]] inline std::uint8_t ClampU8(float v) noexcept {
    if (v <= 0.0f) return 0;
    if (v >= 255.0f) return 255;
    return static_cast<std::uint8_t>(v + 0.5f);
}

[[nodiscard]] inline int Quantize7WithP(int v, int p) noexcept {
    const int c = std::clamp((v - p + 1) >> 1, 0, 127);
    return (c << 1) | p;
}

[[nodiscard]] inline int Quantize6WithP(int v, int p) noexcept {
    int best_q = 0;
    int best_d = 10000;
    const int base = std::clamp(v >> 2, 0, 63);
    for (int d = -1; d <= 1; ++d) {
        const int c = std::clamp(base + d, 0, 63);
        const int v7 = (c << 1) | p;
        const int recon = (v7 << 1) | (v7 >> 6);
        const int diff = std::abs(recon - v);
        if (diff < best_d) { best_d = diff; best_q = c; }
    }
    return best_q;
}

[[nodiscard]] inline int Unquantize6WithP(int c6, int p) noexcept {
    const int v7 = (c6 << 1) | p;
    return (v7 << 1) | (v7 >> 6);
}

} // namespace detail

// Khronos BC7 spec decoder for Mode 1 and Mode 6 blocks (used for PSNR validation & unit tests).
inline bool DecodeBc7Block(const std::uint8_t blk[16], std::uint8_t out_px[16][4]) noexcept {
    detail::BitReader128 br(blk);
    int mode = 0;
    while (mode < 8 && br.Get(1) == 0U) ++mode;
    if (mode == 6) {
        int c0[4]{}, c1[4]{};
        for (int c = 0; c < 4; ++c) {
            c0[c] = static_cast<int>(br.Get(7));
            c1[c] = static_cast<int>(br.Get(7));
        }
        const int p0 = static_cast<int>(br.Get(1));
        const int p1 = static_cast<int>(br.Get(1));
        int ep0[4]{}, ep1[4]{};
        for (int c = 0; c < 4; ++c) {
            ep0[c] = (c0[c] << 1) | p0;
            ep1[c] = (c1[c] << 1) | p1;
        }
        for (int i = 0; i < 16; ++i) {
            const int idx = static_cast<int>(br.Get(i == 0 ? 3 : 4));
            const int w = kBc7Weight4[idx];
            for (int c = 0; c < 4; ++c) out_px[i][c] = static_cast<std::uint8_t>(detail::InterpBc7(ep0[c], ep1[c], w));
        }
        return true;
    }
    if (mode == 1) {
        const std::uint32_t part = br.Get(6);
        const std::uint16_t m1 = kBc7Partition2[part];
        const int anchor1 = static_cast<int>(kBc7Anchor2[part]);
        int q0[2][3]{}, q1[2][3]{};
        for (int c = 0; c < 3; ++c) {
            q0[0][c] = static_cast<int>(br.Get(6));
            q1[0][c] = static_cast<int>(br.Get(6));
            q0[1][c] = static_cast<int>(br.Get(6));
            q1[1][c] = static_cast<int>(br.Get(6));
        }
        const int p0 = static_cast<int>(br.Get(1));
        const int p1 = static_cast<int>(br.Get(1));
        int ep0[2][3]{}, ep1[2][3]{};
        for (int c = 0; c < 3; ++c) {
            ep0[0][c] = detail::Unquantize6WithP(q0[0][c], p0);
            ep1[0][c] = detail::Unquantize6WithP(q1[0][c], p0);
            ep0[1][c] = detail::Unquantize6WithP(q0[1][c], p1);
            ep1[1][c] = detail::Unquantize6WithP(q1[1][c], p1);
        }
        for (int i = 0; i < 16; ++i) {
            const int idx = static_cast<int>(br.Get((i == 0 || i == anchor1) ? 2 : 3));
            const int s = (m1 >> i) & 1;
            const int w = kBc7Weight3[idx];
            for (int c = 0; c < 3; ++c) out_px[i][c] = static_cast<std::uint8_t>(detail::InterpBc7(ep0[s][c], ep1[s][c], w));
            out_px[i][3] = 255;
        }
        return true;
    }
    return false;
}

} // namespace nemc::thunk::graphics::astc
