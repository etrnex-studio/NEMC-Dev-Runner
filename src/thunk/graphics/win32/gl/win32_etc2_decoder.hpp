// SPDX-License-Identifier: Apache-2.0
// Clean-room ETC1/ETC2/EAC RGBA8888 software texture block decoder for WGL fallback.
#pragma once

#ifdef _WIN32

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace nemc::thunk::graphics::detail {

inline constexpr std::uint32_t kGlEtc1Rgb8Oes            = 0x8D64U;
inline constexpr std::uint32_t kGlCompressedRgb8Etc2     = 0x9274U;
inline constexpr std::uint32_t kGlCompressedSrgb8Etc2    = 0x9275U;
inline constexpr std::uint32_t kGlCompressedRgb8A1Etc2   = 0x9276U;
inline constexpr std::uint32_t kGlCompressedSrgb8A1Etc2  = 0x9277U;
inline constexpr std::uint32_t kGlCompressedRgba8Etc2Eac = 0x9278U;
inline constexpr std::uint32_t kGlCompressedSrgb8A8Etc2  = 0x9279U;

inline std::uint8_t ClampU8(int v) noexcept {
    return static_cast<std::uint8_t>(std::clamp(v, 0, 255));
}

inline int ExtendSign(int v, int bits) noexcept {
    const int mask = 1 << (bits - 1);
    return (v ^ mask) - mask;
}

inline int Expand4To8(int v) noexcept { return (v << 4) | v; }
inline int Expand5To8(int v) noexcept { return (v << 3) | (v >> 2); }
inline int Expand6To8(int v) noexcept { return (v << 2) | (v >> 4); }

inline std::uint64_t ReadBe64(const std::uint8_t* p) noexcept {
    return (static_cast<std::uint64_t>(p[0]) << 56) | (static_cast<std::uint64_t>(p[1]) << 48) |
           (static_cast<std::uint64_t>(p[2]) << 40) | (static_cast<std::uint64_t>(p[3]) << 32) |
           (static_cast<std::uint64_t>(p[4]) << 24) | (static_cast<std::uint64_t>(p[5]) << 16) |
           (static_cast<std::uint64_t>(p[6]) << 8)  |  static_cast<std::uint64_t>(p[7]);
}

inline void DecodeEtc2RgbBlock(const std::uint8_t* blk, std::uint8_t out_rgba[16][4],
                               bool allow_etc2, bool punchthrough) noexcept {
    static constexpr int kModTable[8][4] = {
        {2, 8, -2, -8},       {5, 17, -5, -17},     {9, 29, -9, -29},     {13, 42, -13, -42},
        {18, 60, -18, -60},   {24, 80, -24, -80},   {33, 106, -33, -106}, {47, 183, -47, -183},
    };
    static constexpr int kDistTable[8] = {3, 6, 11, 16, 23, 32, 41, 64};

    const std::uint64_t hi = ReadBe64(blk);
    const bool diff = ((hi >> 33) & 1ULL) != 0;
    const bool flip = ((hi >> 32) & 1ULL) != 0;

    if (allow_etc2 && (diff || punchthrough)) {
        const int r5 = static_cast<int>((hi >> 59) & 0x1FULL);
        const int dr = ExtendSign(static_cast<int>((hi >> 56) & 0x7ULL), 3);
        const int g5 = static_cast<int>((hi >> 51) & 0x1FULL);
        const int dg = ExtendSign(static_cast<int>((hi >> 48) & 0x7ULL), 3);
        const int b5 = static_cast<int>((hi >> 43) & 0x1FULL);
        const int db = ExtendSign(static_cast<int>((hi >> 40) & 0x7ULL), 3);
        const bool r_ovf = (r5 + dr < 0 || r5 + dr > 31);
        const bool g_ovf = (g5 + dg < 0 || g5 + dg > 31);
        const bool b_ovf = (b5 + db < 0 || b5 + db > 31);

        if (r_ovf || g_ovf || b_ovf) {
            if (r_ovf) { // T-mode
                const int r1 = Expand4To8(static_cast<int>(((hi >> 58) & 0xCULL) | ((hi >> 56) & 0x3ULL)));
                const int g1 = Expand4To8(static_cast<int>((hi >> 52) & 0xFULL));
                const int b1 = Expand4To8(static_cast<int>((hi >> 48) & 0xFULL));
                const int r2 = Expand4To8(static_cast<int>((hi >> 44) & 0xFULL));
                const int g2 = Expand4To8(static_cast<int>((hi >> 40) & 0xFULL));
                const int b2 = Expand4To8(static_cast<int>((hi >> 36) & 0xFULL));
                const int d = kDistTable[static_cast<int>(((hi >> 33) & 0x6ULL) | ((hi >> 32) & 0x1ULL))];
                const std::uint8_t pal[4][4] = {
                    {ClampU8(r1), ClampU8(g1), ClampU8(b1), 255},
                    {ClampU8(r2 + d), ClampU8(g2 + d), ClampU8(b2 + d), 255},
                    {ClampU8(r2), ClampU8(g2), ClampU8(b2), (punchthrough && !diff) ? std::uint8_t(0) : std::uint8_t(255)},
                    {ClampU8(r2 - d), ClampU8(g2 - d), ClampU8(b2 - d), 255},
                };
                for (int px = 0; px < 16; ++px) {
                    const int x = px >> 2, y = px & 3;
                    const int idx = static_cast<int>((((hi >> (px + 16)) & 1ULL) << 1) | ((hi >> px) & 1ULL));
                    auto* dst = out_rgba[y * 4 + x];
                    dst[0] = pal[idx][0]; dst[1] = pal[idx][1]; dst[2] = pal[idx][2]; dst[3] = pal[idx][3];
                }
                return;
            }
            if (g_ovf) { // H-mode
                const int r1 = Expand4To8(static_cast<int>((hi >> 59) & 0xFULL));
                const int g1 = Expand4To8(static_cast<int>(((hi >> 55) & 0xEULL) | ((hi >> 52) & 0x1ULL)));
                const int b1 = Expand4To8(static_cast<int>(((hi >> 48) & 0x8ULL) | ((hi >> 47) & 0x7ULL)));
                const int r2 = Expand4To8(static_cast<int>((hi >> 43) & 0xFULL));
                const int g2 = Expand4To8(static_cast<int>((hi >> 39) & 0xFULL));
                const int b2 = Expand4To8(static_cast<int>((hi >> 35) & 0xFULL));
                const int c1 = (r1 << 16) | (g1 << 8) | b1;
                const int c2 = (r2 << 16) | (g2 << 8) | b2;
                const int d_idx = static_cast<int>((((hi >> 34) & 1ULL) << 2) | (((hi >> 32) & 1ULL) << 1) | (c1 >= c2 ? 1ULL : 0ULL));
                const int d = kDistTable[d_idx];
                const std::uint8_t pal[4][4] = {
                    {ClampU8(r1 + d), ClampU8(g1 + d), ClampU8(b1 + d), 255},
                    {ClampU8(r1 - d), ClampU8(g1 - d), ClampU8(b1 - d), 255},
                    {ClampU8(r2 + d), ClampU8(g2 + d), ClampU8(b2 + d), (punchthrough && !diff) ? std::uint8_t(0) : std::uint8_t(255)},
                    {ClampU8(r2 - d), ClampU8(g2 - d), ClampU8(b2 - d), 255},
                };
                for (int px = 0; px < 16; ++px) {
                    const int x = px >> 2, y = px & 3;
                    const int idx = static_cast<int>((((hi >> (px + 16)) & 1ULL) << 1) | ((hi >> px) & 1ULL));
                    auto* dst = out_rgba[y * 4 + x];
                    dst[0] = pal[idx][0]; dst[1] = pal[idx][1]; dst[2] = pal[idx][2]; dst[3] = pal[idx][3];
                }
                return;
            }
            // Planar mode
            const int ro = Expand6To8(static_cast<int>((hi >> 57) & 0x3FULL));
            const int go = static_cast<int>((((hi >> 56) & 0x1ULL) << 6) | ((hi >> 49) & 0x3FULL));
            const int bo = static_cast<int>((((hi >> 48) & 0x1ULL) << 5) | (((hi >> 43) & 0x3ULL) << 3) | ((hi >> 39) & 0x7ULL));
            const int rh = Expand6To8(static_cast<int>((((hi >> 34) & 0x1FULL) << 1) | ((hi >> 32) & 0x1ULL)));
            const int gh = static_cast<int>((hi >> 25) & 0x7FULL);
            const int bh = Expand6To8(static_cast<int>((hi >> 19) & 0x3FULL));
            const int rv = Expand6To8(static_cast<int>((hi >> 13) & 0x3FULL));
            const int gv = static_cast<int>((hi >> 6) & 0x7FULL);
            const int bv = Expand6To8(static_cast<int>(hi & 0x3FULL));
            const int go8 = (go << 1) | (go >> 6), gh8 = (gh << 1) | (gh >> 6), gv8 = (gv << 1) | (gv >> 6);
            const int bo8 = Expand6To8(bo);
            for (int y = 0; y < 4; ++y) {
                for (int x = 0; x < 4; ++x) {
                    auto* dst = out_rgba[y * 4 + x];
                    dst[0] = ClampU8((x * (rh - ro) + y * (rv - ro) + 4 * ro + 2) >> 2);
                    dst[1] = ClampU8((x * (gh8 - go8) + y * (gv8 - go8) + 4 * go8 + 2) >> 2);
                    dst[2] = ClampU8((x * (bh - bo8) + y * (bv - bo8) + 4 * bo8 + 2) >> 2);
                    dst[3] = 255;
                }
            }
            return;
        }
    }

    int base[2][3]{};
    if (diff || punchthrough) {
        const int r1 = static_cast<int>((hi >> 59) & 0x1FULL);
        const int g1 = static_cast<int>((hi >> 51) & 0x1FULL);
        const int b1 = static_cast<int>((hi >> 43) & 0x1FULL);
        const int r2 = std::clamp(r1 + ExtendSign(static_cast<int>((hi >> 56) & 0x7ULL), 3), 0, 31);
        const int g2 = std::clamp(g1 + ExtendSign(static_cast<int>((hi >> 48) & 0x7ULL), 3), 0, 31);
        const int b2 = std::clamp(b1 + ExtendSign(static_cast<int>((hi >> 40) & 0x7ULL), 3), 0, 31);
        base[0][0] = Expand5To8(r1); base[0][1] = Expand5To8(g1); base[0][2] = Expand5To8(b1);
        base[1][0] = Expand5To8(r2); base[1][1] = Expand5To8(g2); base[1][2] = Expand5To8(b2);
    } else {
        base[0][0] = Expand4To8(static_cast<int>((hi >> 60) & 0xFULL));
        base[1][0] = Expand4To8(static_cast<int>((hi >> 56) & 0xFULL));
        base[0][1] = Expand4To8(static_cast<int>((hi >> 52) & 0xFULL));
        base[1][1] = Expand4To8(static_cast<int>((hi >> 48) & 0xFULL));
        base[0][2] = Expand4To8(static_cast<int>((hi >> 44) & 0xFULL));
        base[1][2] = Expand4To8(static_cast<int>((hi >> 40) & 0xFULL));
    }
    const int cw[2] = {static_cast<int>((hi >> 37) & 0x7ULL), static_cast<int>((hi >> 34) & 0x7ULL)};
    for (int px = 0; px < 16; ++px) {
        const int x = px >> 2, y = px & 3;
        const int sub = flip ? (y >= 2 ? 1 : 0) : (x >= 2 ? 1 : 0);
        const int msb = static_cast<int>((hi >> (px + 16)) & 1ULL);
        const int lsb = static_cast<int>((hi >> px) & 1ULL);
        const int idx = (msb << 1) | lsb;
        auto* dst = out_rgba[y * 4 + x];
        if (punchthrough && !diff && idx == 2) {
            dst[0] = dst[1] = dst[2] = dst[3] = 0;
            continue;
        }
        const int delta = (punchthrough && !diff && idx == 0) ? 0 : kModTable[cw[sub]][idx];
        dst[0] = ClampU8(base[sub][0] + delta);
        dst[1] = ClampU8(base[sub][1] + delta);
        dst[2] = ClampU8(base[sub][2] + delta);
        dst[3] = 255;
    }
}

inline void DecodeEacAlphaBlock(const std::uint8_t* blk, std::uint8_t out_rgba[16][4]) noexcept {
    static constexpr int kEacMod[16][8] = {
        {-3, -6, -9, -15, 2, 5, 8, 14},   {-3, -7, -10, -13, 2, 6, 9, 12},
        {-2, -5, -8, -13, 1, 4, 7, 12},   {-2, -4, -6, -13, 1, 3, 5, 12},
        {-3, -6, -8, -12, 2, 5, 7, 11},   {-3, -7, -9, -11, 2, 6, 8, 10},
        {-4, -7, -8, -11, 3, 6, 7, 10},   {-3, -5, -8, -11, 2, 4, 7, 10},
        {-2, -6, -8, -10, 1, 5, 7, 9},    {-2, -5, -8, -10, 1, 4, 7, 9},
        {-2, -4, -8, -10, 1, 3, 7, 9},    {-2, -5, -7, -10, 1, 4, 6, 9},
        {-3, -4, -7, -10, 2, 3, 6, 9},    {-1, -2, -3, -10, 0, 1, 2, 9},
        {-4, -6, -8, -9, 3, 5, 7, 8},     {-3, -5, -7, -9, 2, 4, 6, 8},
    };
    const std::uint64_t bits = ReadBe64(blk);
    const int base = static_cast<int>((bits >> 56) & 0xFFULL);
    const int mult = static_cast<int>((bits >> 52) & 0xFULL);
    const int tbl = static_cast<int>((bits >> 48) & 0xFULL);
    for (int px = 0; px < 16; ++px) {
        const int x = px >> 2, y = px & 3;
        const int shift = 45 - px * 3;
        const int idx = static_cast<int>((bits >> shift) & 0x7ULL);
        // Khronos ETC2/EAC 8-bit alpha spec: multiplier == 0 applies zero modifier (constant base).
        const int val = base + kEacMod[tbl][idx] * mult;
        out_rgba[y * 4 + x][3] = ClampU8(val);
    }
}

inline bool DecodeEtcToRgba8(std::uint32_t ifmt, std::int32_t w, std::int32_t h,
                             const void* data, std::int32_t image_size,
                             std::vector<std::uint8_t>& out_rgba) {
    if (!data || w <= 0 || h <= 0 || image_size <= 0) return false;
    const bool has_eac_alpha = (ifmt == kGlCompressedRgba8Etc2Eac || ifmt == kGlCompressedSrgb8A8Etc2);
    const bool punchthrough = (ifmt == kGlCompressedRgb8A1Etc2 || ifmt == kGlCompressedSrgb8A1Etc2);
    const bool allow_etc2 = (ifmt != kGlEtc1Rgb8Oes);
    if (allow_etc2 && !has_eac_alpha && !punchthrough &&
        ifmt != kGlCompressedRgb8Etc2 && ifmt != kGlCompressedSrgb8Etc2) {
        return false;
    }

    const std::size_t bx_cnt = (static_cast<std::size_t>(w) + 3ULL) / 4ULL;
    const std::size_t by_cnt = (static_cast<std::size_t>(h) + 3ULL) / 4ULL;
    const std::size_t blk_bytes = has_eac_alpha ? 16ULL : 8ULL;
    if (static_cast<std::size_t>(image_size) < bx_cnt * by_cnt * blk_bytes) return false;

    out_rgba.assign(static_cast<std::size_t>(w) * static_cast<std::size_t>(h) * 4ULL, 0U);
    const auto* src = static_cast<const std::uint8_t*>(data);
    std::uint8_t block_px[16][4]{};
    for (std::size_t by = 0; by < by_cnt; ++by) {
        for (std::size_t bx = 0; bx < bx_cnt; ++bx) {
            const std::uint8_t* blk = src + (by * bx_cnt + bx) * blk_bytes;
            if (has_eac_alpha) {
                DecodeEtc2RgbBlock(blk + 8, block_px, true, false);
                DecodeEacAlphaBlock(blk, block_px);
            } else {
                DecodeEtc2RgbBlock(blk, block_px, allow_etc2, punchthrough);
            }
            for (int py = 0; py < 4; ++py) {
                const std::size_t dy = by * 4ULL + static_cast<std::size_t>(py);
                if (dy >= static_cast<std::size_t>(h)) continue;
                for (int px = 0; px < 4; ++px) {
                    const std::size_t dx = bx * 4ULL + static_cast<std::size_t>(px);
                    if (dx >= static_cast<std::size_t>(w)) continue;
                    const std::size_t off = (dy * static_cast<std::size_t>(w) + dx) * 4ULL;
                    out_rgba[off + 0] = block_px[py * 4 + px][0];
                    out_rgba[off + 1] = block_px[py * 4 + px][1];
                    out_rgba[off + 2] = block_px[py * 4 + px][2];
                    out_rgba[off + 3] = block_px[py * 4 + px][3];
                }
            }
        }
    }
    return true;
}

} // namespace nemc::thunk::graphics::detail

#endif // _WIN32
