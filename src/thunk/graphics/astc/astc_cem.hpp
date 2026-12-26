// SPDX-License-Identifier: Apache-2.0
// Clean-room Khronos ASTC LDR block mode & color endpoint mode (CEM 0..15) decoders.
#pragma once

#include <algorithm>
#include <cstdint>

namespace nemc::thunk::graphics::astc {

struct AstcBlockMode {
    int grid_w = 0;
    int grid_h = 0;
    int weight_range = 0; // Index into kBiseRanges (0..11)
    bool dual_plane = false;
    bool void_extent = false;
    bool valid = false;
};

// Decodes 11-bit ASTC 2D block mode (Khronos Data Format Spec §C.2.10 Table C.2.8).
inline AstcBlockMode DecodeBlockMode2D(std::uint32_t mode) noexcept {
    AstcBlockMode bm{};
    if ((mode & 0x1FFU) == 0x1FCU) {
        bm.void_extent = true;
        bm.valid = true;
        return bm;
    }
    if ((mode & 0x0FU) == 0U) return bm; // Reserved

    const std::uint32_t d = (mode >> 10) & 1U;
    const std::uint32_t h = (mode >> 9) & 1U;
    std::uint32_t r = 0;
    int a = 0, b = 0;

    if ((mode & 3U) == 0U) {
        const std::uint32_t r0 = (mode >> 4) & 1U;
        const std::uint32_t r1 = (mode >> 2) & 1U;
        const std::uint32_t r2 = (mode >> 3) & 1U;
        r = (r2 << 2) | (r1 << 1) | r0;
        const std::uint32_t sel = (mode >> 7) & 3U;
        a = static_cast<int>((mode >> 5) & 3U);
        if (sel == 0U) { bm.grid_w = 12; bm.grid_h = a + 2; }
        else if (sel == 1U) { bm.grid_w = a + 2; bm.grid_h = 12; }
        else if (sel == 2U) {
            // For sel == 2: bits[10:9] are B (grid_h = B+6), H=0, D=0 (Khronos Table C.2.8).
            bm.grid_w = a + 6;
            bm.grid_h = static_cast<int>((mode >> 9) & 3U) + 6;
            bm.dual_plane = false;
            bm.weight_range = (r >= 2U) ? static_cast<int>(r - 2U) : -1;
            bm.valid = (bm.weight_range >= 0);
            return bm;
        } else {
            if ((mode & 0x60U) == 0x00U) { bm.grid_w = 6; bm.grid_h = 10; }
            else if ((mode & 0x60U) == 0x20U) { bm.grid_w = 10; bm.grid_h = 6; }
            else return bm; // Reserved
        }
    } else {
        const std::uint32_t r0 = (mode >> 4) & 1U;
        const std::uint32_t r1 = mode & 1U;
        const std::uint32_t r2 = (mode >> 1) & 1U;
        r = (r2 << 2) | (r1 << 1) | r0;
        const std::uint32_t sel = (mode >> 2) & 3U;
        a = static_cast<int>((mode >> 5) & 3U);
        b = static_cast<int>((mode >> 7) & 3U);
        if (sel == 0U) { bm.grid_w = b + 4; bm.grid_h = a + 2; }
        else if (sel == 1U) { bm.grid_w = b + 8; bm.grid_h = a + 2; }
        else if (sel == 2U) { bm.grid_w = a + 2; bm.grid_h = b + 8; }
        else if ((b & 2) == 0) { bm.grid_w = a + 2; bm.grid_h = (b & 1) + 6; }
        else { bm.grid_w = (b & 1) + 2; bm.grid_h = a + 2; }
    }

    if (r < 2U) return bm; // R=0,1 reserved
    // Weight range index in kBiseRanges: H=0 -> {0..5} (max 1,2,3,4,5,7), H=1 -> {6..11} (max 9,11,15,19,23,31).
    bm.weight_range = static_cast<int>((h ? 6U : 0U) + (r - 2U));
    bm.dual_plane = (d != 0U);
    bm.valid = (bm.grid_w >= 2 && bm.grid_h >= 2 && bm.weight_range >= 0 && bm.weight_range <= 11);
    return bm;
}

inline int CemValueCount(int cem) noexcept {
    return ((cem >> 2) + 1) * 2;
}

inline std::uint8_t ClampU8(int v) noexcept {
    return static_cast<std::uint8_t>(std::clamp(v, 0, 255));
}

inline void BitTransferSigned(int& a, int& b) noexcept {
    b >>= 1;
    b |= (a & 0x80);
    a >>= 1;
    a &= 0x3F;
    if ((a & 0x20) != 0) a -= 0x40;
}

inline void BlueContract(int r, int g, int b, int a, std::uint8_t out[4]) noexcept {
    out[0] = ClampU8((r + b) >> 1);
    out[1] = ClampU8((g + b) >> 1);
    out[2] = ClampU8(b);
    out[3] = ClampU8(a);
}

// Decodes one partition's LDR color endpoint pair (e0, e1) from unquantized bytes `v` (Khronos §C.2.14).
inline void DecodeColorEndpointsLdr(int cem, const std::uint8_t* v,
                                    std::uint8_t e0[4], std::uint8_t e1[4]) noexcept {
    auto set4 = [](std::uint8_t dst[4], int r, int g, int b, int a) noexcept {
        dst[0] = ClampU8(r); dst[1] = ClampU8(g); dst[2] = ClampU8(b); dst[3] = ClampU8(a);
    };
    auto swap_e = [&]() noexcept {
        for (int i = 0; i < 4; ++i) std::swap(e0[i], e1[i]);
    };

    switch (cem) {
        case 0: // LDR Luminance, direct
            set4(e0, v[0], v[0], v[0], 255);
            set4(e1, v[1], v[1], v[1], 255);
            return;
        case 1: { // LDR Luminance, base+offset
            const int l0 = (v[0] >> 2) | (v[1] & 0xC0);
            const int l1 = std::min(l0 + (v[1] & 0x3F), 255);
            set4(e0, l0, l0, l0, 255);
            set4(e1, l1, l1, l1, 255);
            return;
        }
        case 4: // LDR Luminance+Alpha, direct
            set4(e0, v[0], v[0], v[0], v[2]);
            set4(e1, v[1], v[1], v[1], v[3]);
            return;
        case 5: { // LDR Luminance+Alpha, base+offset
            int v0 = v[0], v1 = v[1], v2 = v[2], v3 = v[3];
            BitTransferSigned(v1, v0);
            BitTransferSigned(v3, v2);
            set4(e0, v0, v0, v0, v2);
            set4(e1, v0 + v1, v0 + v1, v0 + v1, v2 + v3);
            return;
        }
        case 6: // LDR RGB, base+scale
            set4(e0, (v[0] * v[3]) >> 8, (v[1] * v[3]) >> 8, (v[2] * v[3]) >> 8, 255);
            set4(e1, v[0], v[1], v[2], 255);
            return;
        case 8: { // LDR RGB, direct
            const int s0 = v[0] + v[2] + v[4];
            const int s1 = v[1] + v[3] + v[5];
            if (s1 >= s0) {
                set4(e0, v[0], v[2], v[4], 255);
                set4(e1, v[1], v[3], v[5], 255);
            } else {
                BlueContract(v[1], v[3], v[5], 255, e0);
                BlueContract(v[0], v[2], v[4], 255, e1);
            }
            return;
        }
        case 9: { // LDR RGB, base+offset
            int v0 = v[0], v1 = v[1], v2 = v[2], v3 = v[3], v4 = v[4], v5 = v[5];
            BitTransferSigned(v1, v0);
            BitTransferSigned(v3, v2);
            BitTransferSigned(v5, v4);
            if (v1 + v3 + v5 >= 0) {
                set4(e0, v0, v2, v4, 255);
                set4(e1, v0 + v1, v2 + v3, v4 + v5, 255);
            } else {
                BlueContract(v0 + v1, v2 + v3, v4 + v5, 255, e0);
                BlueContract(v0, v2, v4, 255, e1);
            }
            return;
        }
        case 10: // LDR RGB, base+scale plus two A
            set4(e0, (v[0] * v[3]) >> 8, (v[1] * v[3]) >> 8, (v[2] * v[3]) >> 8, v[4]);
            set4(e1, v[0], v[1], v[2], v[5]);
            return;
        case 12: { // LDR RGBA, direct
            const int s0 = v[0] + v[2] + v[4];
            const int s1 = v[1] + v[3] + v[5];
            if (s1 >= s0) {
                set4(e0, v[0], v[2], v[4], v[6]);
                set4(e1, v[1], v[3], v[5], v[7]);
            } else {
                BlueContract(v[1], v[3], v[5], v[7], e0);
                BlueContract(v[0], v[2], v[4], v[6], e1);
            }
            return;
        }
        case 13: { // LDR RGBA, base+offset
            int v0 = v[0], v1 = v[1], v2 = v[2], v3 = v[3];
            int v4 = v[4], v5 = v[5], v6 = v[6], v7 = v[7];
            BitTransferSigned(v1, v0);
            BitTransferSigned(v3, v2);
            BitTransferSigned(v5, v4);
            BitTransferSigned(v7, v6);
            if (v1 + v3 + v5 >= 0) {
                set4(e0, v0, v2, v4, v6);
                set4(e1, v0 + v1, v2 + v3, v4 + v5, v6 + v7);
            } else {
                BlueContract(v0 + v1, v2 + v3, v4 + v5, v6 + v7, e0);
                BlueContract(v0, v2, v4, v6, e1);
            }
            return;
        }
        default: // HDR CEMs (2,3,7,11,14,15): LDR profile renders error color (magenta).
            set4(e0, 255, 0, 255, 255);
            set4(e1, 255, 0, 255, 255);
            (void)swap_e;
            return;
    }
}

} // namespace nemc::thunk::graphics::astc
