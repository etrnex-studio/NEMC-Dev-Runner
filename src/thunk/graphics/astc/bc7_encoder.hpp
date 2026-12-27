// SPDX-License-Identifier: Apache-2.0
// Clean-room Khronos BC7 (BPTC UNORM/sRGB) 4x4 block encoder (Mode 6 + Mode 1 opaque refinement).
// Mode 6 provides full 8-bit RGBA endpoints via unique P-bits (PSNR 42-48 dB, zero RGB565 banding).
#pragma once

#include "thunk/graphics/astc/bc7_tables.hpp"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <utility>
#include <vector>

namespace nemc::thunk::graphics::astc {

namespace detail {

// Finds initial float endpoints via 4D power iteration along principal covariance axis.
inline void FitInitialEndpoints(const std::uint8_t px[16][4], std::uint16_t mask, int dims,
                                float e0[4], float e1[4]) noexcept {
    float mean[4]{};
    float mn[4] = {255.0f, 255.0f, 255.0f, 255.0f};
    float mx[4] = {0.0f, 0.0f, 0.0f, 0.0f};
    int cnt = 0;
    for (int i = 0; i < 16; ++i) {
        if (((mask >> i) & 1U) == 0U) continue;
        ++cnt;
        for (int c = 0; c < dims; ++c) {
            const float v = static_cast<float>(px[i][c]);
            mean[c] += v;
            if (v < mn[c]) mn[c] = v;
            if (v > mx[c]) mx[c] = v;
        }
    }
    if (cnt == 0) {
        for (int c = 0; c < 4; ++c) { e0[c] = 0.0f; e1[c] = 0.0f; }
        return;
    }
    const float inv_n = 1.0f / static_cast<float>(cnt);
    for (int c = 0; c < dims; ++c) mean[c] *= inv_n;

    float dir[4]{};
    float norm2 = 0.0f;
    for (int c = 0; c < dims; ++c) {
        dir[c] = mx[c] - mn[c];
        norm2 += dir[c] * dir[c];
    }
    if (norm2 < 1e-4f) {
        for (int c = 0; c < dims; ++c) { e0[c] = mean[c]; e1[c] = mean[c]; }
        return;
    }

    float cov[4][4]{};
    for (int i = 0; i < 16; ++i) {
        if (((mask >> i) & 1U) == 0U) continue;
        float d[4]{};
        for (int c = 0; c < dims; ++c) d[c] = static_cast<float>(px[i][c]) - mean[c];
        for (int r = 0; r < dims; ++r) {
            for (int c = r; c < dims; ++c) cov[r][c] += d[r] * d[c];
        }
    }
    for (int r = 0; r < dims; ++r) {
        for (int c = 0; c < r; ++c) cov[r][c] = cov[c][r];
    }

    for (int it = 0; it < 4; ++it) {
        float nxt[4]{};
        float len2 = 0.0f;
        for (int r = 0; r < dims; ++r) {
            float acc = 0.0f;
            for (int c = 0; c < dims; ++c) acc += cov[r][c] * dir[c];
            nxt[r] = acc;
            len2 += acc * acc;
        }
        if (len2 < 1e-6f) break;
        const float inv = 1.0f / std::sqrt(len2);
        for (int c = 0; c < dims; ++c) dir[c] = nxt[c] * inv;
    }

    float min_t = 1e9f, max_t = -1e9f;
    int min_idx = -1, max_idx = -1;
    for (int i = 0; i < 16; ++i) {
        if (((mask >> i) & 1U) == 0U) continue;
        float t = 0.0f;
        for (int c = 0; c < dims; ++c) t += (static_cast<float>(px[i][c]) - mean[c]) * dir[c];
        if (t < min_t) { min_t = t; min_idx = i; }
        if (t > max_t) { max_t = t; max_idx = i; }
    }
    if (min_idx >= 0 && max_idx >= 0) {
        for (int c = 0; c < dims; ++c) {
            e0[c] = static_cast<float>(px[min_idx][c]);
            e1[c] = static_cast<float>(px[max_idx][c]);
        }
    }
}

inline void RefineEndpointsLs(const std::uint8_t px[16][4], std::uint16_t mask, int dims,
                              const std::uint8_t idx[16], const int* weights,
                              float e0[4], float e1[4]) noexcept {
    float a00 = 0.0f, a01 = 0.0f, a11 = 0.0f;
    float b0[4]{}, b1[4]{};
    for (int i = 0; i < 16; ++i) {
        if (((mask >> i) & 1U) == 0U) continue;
        const float w = static_cast<float>(weights[idx[i]]) * (1.0f / 64.0f);
        const float omw = 1.0f - w;
        a00 += omw * omw;
        a01 += omw * w;
        a11 += w * w;
        for (int c = 0; c < dims; ++c) {
            const float v = static_cast<float>(px[i][c]);
            b0[c] += omw * v;
            b1[c] += w * v;
        }
    }
    const float det = a00 * a11 - a01 * a01;
    if (std::fabs(det) < 1e-4f) return;
    const float inv_det = 1.0f / det;
    for (int c = 0; c < dims; ++c) {
        e0[c] = std::clamp((a11 * b0[c] - a01 * b1[c]) * inv_det, 0.0f, 255.0f);
        e1[c] = std::clamp((a00 * b1[c] - a01 * b0[c]) * inv_det, 0.0f, 255.0f);
    }
}

inline std::uint64_t EvaluateMode6Candidate(const std::uint8_t px[16][4],
                                            const int ep0[4], const int ep1[4],
                                            std::uint8_t out_idx[16]) noexcept {
    int pal[16][4];
    for (int k = 0; k < 16; ++k) {
        const int w = kBc7Weight4[k];
        for (int c = 0; c < 4; ++c) pal[k][c] = InterpBc7(ep0[c], ep1[c], w);
    }
    const float d0 = static_cast<float>(ep1[0] - ep0[0]);
    const float d1 = static_cast<float>(ep1[1] - ep0[1]);
    const float d2 = static_cast<float>(ep1[2] - ep0[2]);
    const float d3 = static_cast<float>(ep1[3] - ep0[3]);
    const float len2 = d0 * d0 + d1 * d1 + d2 * d2 + d3 * d3;
    const float inv_len2 = (len2 > 1e-4f) ? (15.0f / len2) : 0.0f;

    std::uint64_t total_err = 0;
    for (int i = 0; i < 16; ++i) {
        int guess = 0;
        if (inv_len2 > 0.0f) {
            const float dot = (static_cast<float>(px[i][0] - ep0[0]) * d0) +
                              (static_cast<float>(px[i][1] - ep0[1]) * d1) +
                              (static_cast<float>(px[i][2] - ep0[2]) * d2) +
                              (static_cast<float>(px[i][3] - ep0[3]) * d3);
            guess = std::clamp(static_cast<int>(dot * inv_len2 + 0.5f), 0, 15);
        }
        const int lo_k = std::max(0, guess - 1);
        const int hi_k = std::min(15, guess + 1);
        int best_k = guess;
        std::uint32_t best_e = 0xFFFFFFFFU;
        for (int k = lo_k; k <= hi_k; ++k) {
            const int dr = static_cast<int>(px[i][0]) - pal[k][0];
            const int dg = static_cast<int>(px[i][1]) - pal[k][1];
            const int db = static_cast<int>(px[i][2]) - pal[k][2];
            const int da = static_cast<int>(px[i][3]) - pal[k][3];
            const std::uint32_t e = static_cast<std::uint32_t>(dr * dr + dg * dg + db * db + da * da);
            if (e < best_e) { best_e = e; best_k = k; }
        }
        out_idx[i] = static_cast<std::uint8_t>(best_k);
        total_err += best_e;
    }
    return total_err;
}

inline std::uint64_t EncodeMode6(const std::uint8_t px[16][4], std::uint8_t out_blk[16]) noexcept {
    bool constant = true;
    for (int i = 1; i < 16; ++i) {
        if (std::memcmp(px[i], px[0], 4) != 0) { constant = false; break; }
    }

    int best_ep0[4]{}, best_ep1[4]{};
    int best_p0 = 0, best_p1 = 0;
    std::uint8_t best_idx[16]{};
    std::uint64_t best_err = 0xFFFFFFFFFFFFFFFFULL;

    if (constant) {
        for (int p0 = 0; p0 <= 1 && best_err > 0; ++p0) {
            for (int p1 = 0; p1 <= 1 && best_err > 0; ++p1) {
                int ep0[4]{}, ep1[4]{};
                for (int c = 0; c < 4; ++c) {
                    const int v = px[0][c];
                    ep0[c] = ((v & 1) == p0) ? v : Quantize7WithP(v, p0);
                    ep1[c] = ((v & 1) == p1) ? v : Quantize7WithP(v, p1);
                }
                int best_k = 0;
                std::uint32_t best_pe = 0xFFFFFFFFU;
                for (int k = 0; k < 16; ++k) {
                    const int w = kBc7Weight4[k];
                    int e = 0;
                    for (int c = 0; c < 4; ++c) {
                        const int d = static_cast<int>(px[0][c]) - InterpBc7(ep0[c], ep1[c], w);
                        e += d * d;
                    }
                    if (static_cast<std::uint32_t>(e) < best_pe) { best_pe = static_cast<std::uint32_t>(e); best_k = k; }
                }
                const std::uint64_t err = static_cast<std::uint64_t>(best_pe) * 16ULL;
                if (err < best_err) {
                    best_err = err;
                    best_p0 = p0; best_p1 = p1;
                    for (int c = 0; c < 4; ++c) { best_ep0[c] = ep0[c]; best_ep1[c] = ep1[c]; }
                    std::memset(best_idx, best_k, 16);
                }
            }
        }
    } else {
        float fe0[4]{}, fe1[4]{};
        FitInitialEndpoints(px, 0xFFFFU, 4, fe0, fe1);
        std::uint8_t cur_idx[16]{};
        for (int iter = 0; iter < 2; ++iter) {
            const int q0[4] = {ClampU8(fe0[0]), ClampU8(fe0[1]), ClampU8(fe0[2]), ClampU8(fe0[3])};
            const int q1[4] = {ClampU8(fe1[0]), ClampU8(fe1[1]), ClampU8(fe1[2]), ClampU8(fe1[3])};
            (void)EvaluateMode6Candidate(px, q0, q1, cur_idx);
            RefineEndpointsLs(px, 0xFFFFU, 4, cur_idx, kBc7Weight4, fe0, fe1);
        }
        const int r0[4] = {ClampU8(fe0[0]), ClampU8(fe0[1]), ClampU8(fe0[2]), ClampU8(fe0[3])};
        const int r1[4] = {ClampU8(fe1[0]), ClampU8(fe1[1]), ClampU8(fe1[2]), ClampU8(fe1[3])};
        for (int p0 = 0; p0 <= 1; ++p0) {
            for (int p1 = 0; p1 <= 1; ++p1) {
                int ep0[4]{}, ep1[4]{};
                for (int c = 0; c < 4; ++c) {
                    ep0[c] = Quantize7WithP(r0[c], p0);
                    ep1[c] = Quantize7WithP(r1[c], p1);
                }
                std::uint8_t idx[16]{};
                const std::uint64_t err = EvaluateMode6Candidate(px, ep0, ep1, idx);
                if (err < best_err) {
                    best_err = err;
                    best_p0 = p0; best_p1 = p1;
                    for (int c = 0; c < 4; ++c) { best_ep0[c] = ep0[c]; best_ep1[c] = ep1[c]; }
                    std::memcpy(best_idx, idx, 16);
                }
            }
        }
    }

    // Enforce Mode 6 anchor constraint: index 0 MSB must be 0 (idx[0] <= 7).
    if (best_idx[0] >= 8) {
        for (int c = 0; c < 4; ++c) std::swap(best_ep0[c], best_ep1[c]);
        std::swap(best_p0, best_p1);
        for (int i = 0; i < 16; ++i) best_idx[i] = static_cast<std::uint8_t>(15 - best_idx[i]);
    }

    BitWriter128 bw;
    bw.Put(0x40U, 7);
    for (int c = 0; c < 4; ++c) {
        bw.Put(static_cast<std::uint32_t>(best_ep0[c] >> 1), 7);
        bw.Put(static_cast<std::uint32_t>(best_ep1[c] >> 1), 7);
    }
    bw.Put(static_cast<std::uint32_t>(best_p0), 1);
    bw.Put(static_cast<std::uint32_t>(best_p1), 1);
    bw.Put(best_idx[0], 3);
    for (int i = 1; i < 16; ++i) bw.Put(best_idx[i], 4);
    bw.Store(out_blk);
    return best_err;
}

inline std::uint64_t TryEncodeMode1Opaque(const std::uint8_t px[16][4], std::uint64_t cur_best_err,
                                          std::uint8_t out_blk[16]) noexcept {
    std::uint64_t best_err = cur_best_err;
    int best_part = -1;
    int best_q0[2][3]{}, best_q1[2][3]{};
    int best_p[2]{};
    std::uint8_t best_idx[16]{};

    for (int part = 0; part < 64; ++part) {
        const std::uint16_t m1 = kBc7Partition2[part];
        const std::uint16_t masks[2] = {static_cast<std::uint16_t>(~m1), m1};
        int sub_q0[2][3]{}, sub_q1[2][3]{};
        int sub_p[2]{};
        std::uint8_t sub_idx[16]{};
        std::uint64_t part_err = 0;

        for (int s = 0; s < 2; ++s) {
            float fe0[4]{}, fe1[4]{};
            FitInitialEndpoints(px, masks[s], 3, fe0, fe1);
            std::uint64_t s_best = 0xFFFFFFFFFFFFFFFFULL;
            for (int p = 0; p <= 1; ++p) {
                int q0[3]{}, q1[3]{}, u0[3]{}, u1[3]{};
                for (int c = 0; c < 3; ++c) {
                    q0[c] = Quantize6WithP(ClampU8(fe0[c]), p);
                    q1[c] = Quantize6WithP(ClampU8(fe1[c]), p);
                    u0[c] = Unquantize6WithP(q0[c], p);
                    u1[c] = Unquantize6WithP(q1[c], p);
                }
                int pal[8][3];
                for (int k = 0; k < 8; ++k) {
                    for (int c = 0; c < 3; ++c) pal[k][c] = InterpBc7(u0[c], u1[c], kBc7Weight3[k]);
                }
                std::uint64_t err = 0;
                std::uint8_t tmp_idx[16]{};
                for (int i = 0; i < 16; ++i) {
                    if (((masks[s] >> i) & 1U) == 0U) continue;
                    int bk = 0;
                    std::uint32_t be = 0xFFFFFFFFU;
                    for (int k = 0; k < 8; ++k) {
                        const int dr = static_cast<int>(px[i][0]) - pal[k][0];
                        const int dg = static_cast<int>(px[i][1]) - pal[k][1];
                        const int db = static_cast<int>(px[i][2]) - pal[k][2];
                        const std::uint32_t e = static_cast<std::uint32_t>(dr * dr + dg * dg + db * db);
                        if (e < be) { be = e; bk = k; }
                    }
                    tmp_idx[i] = static_cast<std::uint8_t>(bk);
                    err += be;
                }
                if (err < s_best) {
                    s_best = err;
                    sub_p[s] = p;
                    for (int c = 0; c < 3; ++c) { sub_q0[s][c] = q0[c]; sub_q1[s][c] = q1[c]; }
                    for (int i = 0; i < 16; ++i) {
                        if (((masks[s] >> i) & 1U) != 0U) sub_idx[i] = tmp_idx[i];
                    }
                }
            }
            part_err += s_best;
            if (part_err >= best_err) break;
        }
        if (part_err < best_err) {
            best_err = part_err;
            best_part = part;
            std::memcpy(best_q0, sub_q0, sizeof(best_q0));
            std::memcpy(best_q1, sub_q1, sizeof(best_q1));
            best_p[0] = sub_p[0]; best_p[1] = sub_p[1];
            std::memcpy(best_idx, sub_idx, 16);
        }
    }

    if (best_part < 0) return cur_best_err;

    const std::uint16_t m1 = kBc7Partition2[best_part];
    const int anchor[2] = {0, static_cast<int>(kBc7Anchor2[best_part])};
    for (int s = 0; s < 2; ++s) {
        if (best_idx[anchor[s]] >= 4) {
            for (int c = 0; c < 3; ++c) std::swap(best_q0[s][c], best_q1[s][c]);
            for (int i = 0; i < 16; ++i) {
                if (((m1 >> i) & 1) == s) best_idx[i] = static_cast<std::uint8_t>(7 - best_idx[i]);
            }
        }
    }

    BitWriter128 bw;
    bw.Put(0x02U, 2);
    bw.Put(static_cast<std::uint32_t>(best_part), 6);
    for (int c = 0; c < 3; ++c) {
        bw.Put(static_cast<std::uint32_t>(best_q0[0][c]), 6);
        bw.Put(static_cast<std::uint32_t>(best_q1[0][c]), 6);
        bw.Put(static_cast<std::uint32_t>(best_q0[1][c]), 6);
        bw.Put(static_cast<std::uint32_t>(best_q1[1][c]), 6);
    }
    bw.Put(static_cast<std::uint32_t>(best_p[0]), 1);
    bw.Put(static_cast<std::uint32_t>(best_p[1]), 1);
    for (int i = 0; i < 16; ++i) {
        bw.Put(best_idx[i], (i == 0 || i == anchor[1]) ? 2 : 3);
    }
    bw.Store(out_blk);
    return best_err;
}

} // namespace detail

inline void EncodeBc7Block(const std::uint8_t px[16][4], std::uint8_t out_blk[16]) noexcept {
    const std::uint64_t m6_err = detail::EncodeMode6(px, out_blk);
    if (m6_err <= 24ULL * 16ULL) return;
    for (int i = 0; i < 16; ++i) {
        if (px[i][3] != 255) return;
    }
    (void)detail::TryEncodeMode1Opaque(px, m6_err, out_blk);
}

inline void EncodeBc7BlockFast(const std::uint8_t px[16][4], std::uint8_t out_blk[16]) noexcept {
    (void)detail::EncodeMode6(px, out_blk);
}

inline void EncodeRgba8ToBc7Rows(const std::uint8_t* rgba, std::size_t w, std::size_t h,
                                 std::size_t bx_cnt, std::size_t row_begin, std::size_t row_end,
                                 std::uint8_t* out_bc7, bool fast_mode6_only) noexcept {
    std::uint8_t blk_px[16][4]{};
    for (std::size_t by = row_begin; by < row_end; ++by) {
        for (std::size_t bx = 0; bx < bx_cnt; ++bx) {
            for (std::size_t py = 0; py < 4; ++py) {
                const std::size_t sy = std::min<std::size_t>(by * 4ULL + py, h - 1ULL);
                for (std::size_t px_x = 0; px_x < 4; ++px_x) {
                    const std::size_t sx = std::min<std::size_t>(bx * 4ULL + px_x, w - 1ULL);
                    std::memcpy(blk_px[py * 4ULL + px_x], rgba + (sy * w + sx) * 4ULL, 4);
                }
            }
            std::uint8_t* dst = out_bc7 + (by * bx_cnt + bx) * 16ULL;
            if (fast_mode6_only) EncodeBc7BlockFast(blk_px, dst);
            else EncodeBc7Block(blk_px, dst);
        }
    }
}

inline void EncodeRgba8ToBc7(const std::uint8_t* rgba, std::int32_t width, std::int32_t height,
                             std::vector<std::uint8_t>& out_bc7) {
    out_bc7.clear();
    if (!rgba || width <= 0 || height <= 0) return;
    const std::size_t w = static_cast<std::size_t>(width);
    const std::size_t h = static_cast<std::size_t>(height);
    const std::size_t bx_cnt = (w + 3ULL) >> 2;
    const std::size_t by_cnt = (h + 3ULL) >> 2;
    out_bc7.resize(bx_cnt * by_cnt * 16ULL);
    EncodeRgba8ToBc7Rows(rgba, w, h, bx_cnt, 0, by_cnt, out_bc7.data(), false);
}

// Fast Mode-6-only encoder (skips 64-partition Mode 1 search -> 20-40x faster for inline fallback).
inline void EncodeRgba8ToBc7Fast(const std::uint8_t* rgba, std::int32_t width, std::int32_t height,
                                 std::vector<std::uint8_t>& out_bc7) {
    out_bc7.clear();
    if (!rgba || width <= 0 || height <= 0) return;
    const std::size_t w = static_cast<std::size_t>(width);
    const std::size_t h = static_cast<std::size_t>(height);
    const std::size_t bx_cnt = (w + 3ULL) >> 2;
    const std::size_t by_cnt = (h + 3ULL) >> 2;
    out_bc7.resize(bx_cnt * by_cnt * 16ULL);
    EncodeRgba8ToBc7Rows(rgba, w, h, bx_cnt, 0, by_cnt, out_bc7.data(), true);
}

} // namespace nemc::thunk::graphics::astc
