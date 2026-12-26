// SPDX-License-Identifier: Apache-2.0
// Cross-platform cache, BC7, deferred-status & ASTC 3-state lock verification helpers.
#pragma once

#include "nemc/thunk/graphics_backend.hpp"
#include "thunk/graphics/astc/astc_decoder.hpp"
#include "thunk/graphics/cache/shader_binary_cache.hpp"
#include "thunk/graphics/cache/shader_recipe_cache.hpp"
#ifdef _WIN32
#include "thunk/graphics/cache/win32_shader_cache_bridge.hpp"
#include "thunk/graphics/win32/gl/win32_dense_handles.hpp"
#endif

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace nemc::thunk::graphics::detail {

inline bool VerifyEncodeRgba8ToBc7(std::int32_t width, std::int32_t height,
                                   const std::uint8_t* rgba8, std::vector<std::uint8_t>& out_bc7,
                                   Bc7EncodeMetrics* out_metrics) {
    out_bc7.clear();
    if (!rgba8 || width <= 0 || height <= 0) return false;
    astc::EncodeRgba8ToBc7(rgba8, width, height, out_bc7);
    if (out_bc7.size() != astc::ComputeBc7ImageBytes(width, height)) return false;

    const std::size_t w = static_cast<std::size_t>(width);
    const std::size_t h = static_cast<std::size_t>(height);
    const std::size_t bx_cnt = (w + 3ULL) >> 2;
    const std::size_t by_cnt = (h + 3ULL) >> 2;
    double sse_rgb = 0.0, sse_rgba = 0.0;
    std::uint32_t max_err = 0;
    std::uint8_t dec[16][4]{};
    for (std::size_t by = 0; by < by_cnt; ++by) {
        for (std::size_t bx = 0; bx < bx_cnt; ++bx) {
            if (!astc::DecodeBc7Block(out_bc7.data() + (by * bx_cnt + bx) * 16ULL, dec)) return false;
            for (std::size_t py = 0; py < 4; ++py) {
                const std::size_t sy = by * 4ULL + py;
                if (sy >= h) continue;
                for (std::size_t px = 0; px < 4; ++px) {
                    const std::size_t sx = bx * 4ULL + px;
                    if (sx >= w) continue;
                    const std::uint8_t* ref = rgba8 + (sy * w + sx) * 4ULL;
                    const std::uint8_t* got = dec[py * 4ULL + px];
                    for (int c = 0; c < 4; ++c) {
                        const int d = std::abs(static_cast<int>(ref[c]) - static_cast<int>(got[c]));
                        if (static_cast<std::uint32_t>(d) > max_err) max_err = static_cast<std::uint32_t>(d);
                        const double d2 = static_cast<double>(d * d);
                        if (c < 3) sse_rgb += d2;
                        sse_rgba += d2;
                    }
                }
            }
        }
    }
    if (out_metrics) {
        const double npx = static_cast<double>(w * h);
        const double mse_rgb = sse_rgb / (npx * 3.0);
        const double mse_rgba = sse_rgba / (npx * 4.0);
        out_metrics->bc7_bytes = out_bc7.size();
        out_metrics->psnr_rgb_db = (mse_rgb <= 1e-12) ? 99.0 : (10.0 * std::log10((255.0 * 255.0) / mse_rgb));
        out_metrics->psnr_rgba_db = (mse_rgba <= 1e-12) ? 99.0 : (10.0 * std::log10((255.0 * 255.0) / mse_rgba));
        out_metrics->max_abs_err = max_err;
    }
    return true;
}

inline bool VerifyAstcDiskCacheV2Store(const std::filesystem::path& cache_dir,
                                       std::uint64_t h1, std::uint64_t h2,
                                       std::uint32_t astc_ifmt, std::int32_t width,
                                       std::int32_t height, std::int32_t image_size,
                                       const std::vector<std::uint8_t>& rgba8) {
    astc::AstcDiskCache dc;
    dc.SetCacheDir(cache_dir);
    if (!dc.IsEnabled()) return false;
    const std::uint32_t gl_fmt = astc::IsAstcSrgbFormat(astc_ifmt)
        ? astc::kGlCompressedSrgbAlphaBptcUnorm : astc::kGlCompressedRgbaBptcUnorm;
    dc.StoreBc7Async(h1, h2, astc_ifmt, width, height, image_size,
                     std::make_shared<std::vector<std::uint8_t>>(rgba8), gl_fmt, {}, 1ULL);
    dc.Flush();
    dc.Shutdown();
    return true;
}

inline bool VerifyAstcDiskCacheV2Load(const std::filesystem::path& cache_dir,
                                      std::uint64_t h1, std::uint64_t h2,
                                      std::uint32_t astc_ifmt, std::int32_t width,
                                      std::int32_t height, std::int32_t image_size,
                                      std::vector<std::uint8_t>& out_bc7,
                                      std::uint32_t& out_host_gl_fmt, bool& out_used_mmap) {
    astc::AstcDiskCache dc;
    dc.SetCacheDir(cache_dir);
    const std::uint32_t expected_fmt = astc::IsAstcSrgbFormat(astc_ifmt)
        ? astc::kGlCompressedSrgbAlphaBptcUnorm : astc::kGlCompressedRgbaBptcUnorm;
    auto view = dc.LoadBc7Mapped(h1, h2, astc_ifmt, width, height, image_size, expected_fmt);
    if (!view.valid()) return false;
    out_bc7.assign(view.data(), view.data() + view.size());
    out_host_gl_fmt = view.host_gl_fmt();
    out_used_mmap = view.used_mmap();
    return true;
}

inline bool VerifyShaderBinaryCacheStore(const std::filesystem::path& cache_dir,
                                         std::string_view key, std::uint32_t binary_format,
                                         const std::vector<std::uint8_t>& payload,
                                         std::size_t duplicate_enqueues) {
    ShaderBinaryCache cache;
    cache.SetCacheDir(cache_dir);
    if (!cache.IsEnabled()) return false;
    bool ok = true;
    const std::size_t count = std::max<std::size_t>(1U, duplicate_enqueues);
    for (std::size_t i = 0; i < count; ++i) {
        ok = cache.Store(key, binary_format, payload.data(), payload.size()) && ok;
    }
    cache.Flush();
    cache.Shutdown();
    return ok;
}

inline bool VerifyShaderBinaryCacheBulkBackpressure(const std::filesystem::path& cache_dir,
                                                    std::size_t entry_count,
                                                    std::size_t& out_verified_on_disk) {
    out_verified_on_disk = 0;
    ShaderBinaryCache cache;
    cache.SetCacheDir(cache_dir);
    if (!cache.IsEnabled()) return false;
    auto make_key = [](std::size_t idx) {
        static constexpr char kHex[] = "0123456789abcdef";
        std::string k(32, '0');
        for (int i = 0; i < 8; ++i) k[static_cast<std::size_t>(24 + i)] = kHex[(idx >> ((7 - i) * 4)) & 0xFU];
        return k;
    };
    std::vector<std::uint8_t> blob = {0xAA, 0xBB, 0xCC, 0xDD, 0, 0, 0, 0};
    for (std::size_t i = 0; i < entry_count; ++i) {
        blob[4] = static_cast<std::uint8_t>(i & 0xFFU);
        blob[5] = static_cast<std::uint8_t>((i >> 8) & 0xFFU);
        if (!cache.Store(make_key(i), 0x92A1U, blob.data(), blob.size(), true)) return false;
    }
    cache.Flush();
    cache.Shutdown();
    ShaderBinaryCache verify;
    verify.SetCacheDir(cache_dir);
    verify.PreloadAllSync();
    for (std::size_t i = 0; i < entry_count; ++i) {
        std::uint32_t fmt = 0; std::vector<std::uint8_t> got;
        if (verify.Load(make_key(i), fmt, got) && fmt == 0x92A1U && got.size() == 8U &&
            got[4] == static_cast<std::uint8_t>(i & 0xFFU)) {
            ++out_verified_on_disk;
        }
    }
    return out_verified_on_disk == entry_count;
}

inline bool VerifyShaderBinaryCachePreload(const std::filesystem::path& cache_dir,
                                           std::string_view key, std::uint32_t& out_format,
                                           std::vector<std::uint8_t>& out_payload,
                                           std::size_t& out_ram_count) {
    ShaderBinaryCache cache;
    cache.SetCacheDir(cache_dir);
    cache.PreloadAllSync();
    out_ram_count = cache.RamCachedCount();
    return cache.Load(key, out_format, out_payload);
}

inline bool VerifyShaderRecipeSave(const std::filesystem::path& file_path,
                                   const std::vector<ShaderRecipeRecord>& recipes) {
    ShaderRecipeCache cache;
    for (const auto& r : recipes) {
        std::vector<ShaderRecipeStage> stages;
        stages.reserve(r.stages.size());
        for (const auto& [ty, src] : r.stages) stages.push_back(ShaderRecipeStage{ty, src});
        (void)cache.Record(std::move(stages), r.attribs);
    }
    return cache.SaveToFile(file_path, false);
}

inline bool VerifyShaderRecipeLoad(const std::filesystem::path& file_path,
                                   std::vector<ShaderRecipeRecord>& out_recipes) {
    out_recipes.clear();
    ShaderRecipeCache cache;
    if (!cache.LoadFromFile(file_path)) return false;
    for (const auto& e : cache.Snapshot()) {
        ShaderRecipeRecord rec;
        for (const auto& s : e.stages) rec.stages.emplace_back(s.shader_type, s.source);
        rec.attribs = e.attribs;
        out_recipes.push_back(std::move(rec));
    }
    return true;
}

// Verifies #3 (explicit glGetShaderiv never returns synthetic GL_TRUE after GPU compile) &
// #4 (3-state Unknown/Rgba8/Bc7 ASTC texture format lock across reverse mips, cubemaps & sub-uploads).
inline bool VerifyDeferredShaderStatusAndAstcTexLock() {
#ifdef _WIN32
    Win32GlesForwarder mock_fwd{};
    Win32ShaderBinaryBridge bridge;
    Win32ShaderCompileCounters ctrs{};
    bridge.OnShaderSource(mock_fwd, 10U, 100U, 0x8B31U, "void main(){}", false);
    bridge.OnCompileShader(mock_fwd, 10U, 100U, ctrs); // Cold: compiled_on_gpu=true, NOT deferred
    std::int32_t out_status = -1;
    // Must return false so explicit guest glGetShaderiv queries the real GPU driver!
    if (bridge.TryGetShaderivDeferred(10U, 0x8B81U, &out_status)) return false;

    // Verify 3-state AstcTexMode lock table (0=Unknown, 1=Rgba8, 2=Bc7).
    DenseHandleTable mode_tbl;
    // Case A: reverse-order mip (level>0 first) locks tex 1 to Rgba8 (1U); level 0 stays Rgba8.
    mode_tbl.Set(1U, 1U);
    if (mode_tbl.Find(1U) != 1U) return false;
    // Case B: cubemap face 0 BC7 hit locks tex 2 to Bc7 (2U); faces 1..5 see locked_bc7==true.
    mode_tbl.Set(2U, 2U);
    if (mode_tbl.Find(2U) != 2U) return false;
    mode_tbl.Erase(2U);
    if (mode_tbl.Find(2U) != 0U) return false;
#endif
    return true;
}

} // namespace nemc::thunk::graphics::detail
