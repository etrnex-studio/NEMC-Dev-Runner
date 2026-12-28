// SPDX-License-Identifier: Apache-2.0
// Cross-platform cache, BC7, deferred-status & ASTC 3-state lock verification helpers.
// nemc-size-exempt: Cohesive cross-platform graphics cache, BC7 & post-HUD trim verification helpers.
#pragma once

#include "nemc/thunk/graphics_backend.hpp"
#include "thunk/graphics/astc/astc_decoder.hpp"
#include "thunk/graphics/cache/shader_binary_cache.hpp"
#include "thunk/graphics/cache/shader_recipe_cache.hpp"
#include "thunk/graphics/frame_interval_tracker.hpp"
#include "thunk/graphics/spike_counters.hpp"
#ifdef _WIN32
#include "thunk/graphics/cache/win32_shader_cache_bridge.hpp"
#include "thunk/graphics/win32/gl/atlas/ui_font_mipmap.hpp"
#include "thunk/graphics/win32/gl/cache/win32_gl_bridge_verify.hpp"
#include "thunk/graphics/win32/gl/win32_dense_handles.hpp"
#include "thunk/graphics/win32/gl/win32_tex_compat.hpp"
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

inline bool VerifyEncodeRgba8ToBc7Impl(std::int32_t width, std::int32_t height,
                                       const std::uint8_t* rgba8, std::vector<std::uint8_t>& out_bc7,
                                       Bc7EncodeMetrics* out_metrics, bool fast_mode6_only) {
    out_bc7.clear();
    if (!rgba8 || width <= 0 || height <= 0) return false;
    if (fast_mode6_only) astc::EncodeRgba8ToBc7Fast(rgba8, width, height, out_bc7);
    else astc::EncodeRgba8ToBc7(rgba8, width, height, out_bc7);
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
            const std::uint8_t* blk = out_bc7.data() + (by * bx_cnt + bx) * 16ULL;
            if (fast_mode6_only && (blk[0] & 0x7FU) != 0x40U) return false; // Mode 6 header = 0b1000000
            if (!astc::DecodeBc7Block(blk, dec)) return false;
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

inline bool VerifyEncodeRgba8ToBc7(std::int32_t width, std::int32_t height,
                                   const std::uint8_t* rgba8, std::vector<std::uint8_t>& out_bc7,
                                   Bc7EncodeMetrics* out_metrics) {
    return VerifyEncodeRgba8ToBc7Impl(width, height, rgba8, out_bc7, out_metrics, false);
}

inline bool VerifyEncodeRgba8ToBc7Fast(std::int32_t width, std::int32_t height,
                                       const std::uint8_t* rgba8, std::vector<std::uint8_t>& out_bc7,
                                       Bc7EncodeMetrics* out_metrics) {
    return VerifyEncodeRgba8ToBc7Impl(width, height, rgba8, out_bc7, out_metrics, true);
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

#ifdef _WIN32
struct VerifyMockGlProcs {
    static inline std::uint32_t mip_gens = 0;
    static inline std::int32_t last_max_lvl = -1;
    static inline std::int32_t last_min_filter = -1;
    static inline std::uint32_t ready_prog = 0;
    static inline std::uint32_t link_status_calls = 0;
    static void __stdcall BindTex(std::uint32_t, std::uint32_t) noexcept {}
    static void __stdcall TexParamI(std::uint32_t, std::uint32_t pn, std::int32_t v) noexcept {
        if (pn == 0x813DU) last_max_lvl = v;
        else if (pn == 0x2801U) last_min_filter = v;
    }
    static void __stdcall GenMip(std::uint32_t) noexcept { ++mip_gens; }
    static void __stdcall GetProgIv(std::uint32_t prog, std::uint32_t pname, std::int32_t* out) noexcept {
        if (!out) return;
        if (pname == 0x91B1U) *out = (prog == ready_prog) ? 1 : 0;
        else if (pname == 0x8B82U) { ++link_status_calls; *out = 1; }
    }
};
#endif

// Verifies #3 (explicit glGetShaderiv never returns synthetic GL_TRUE after GPU compile) &
// #4 (3-state Unknown/Rgba8/Bc7 ASTC texture format lock across reverse mips, cubemaps & sub-uploads).
inline bool VerifyDeferredShaderStatusAndAstcTexLock() {
    static_assert(astc::AstcDiskCache::kMinPixelsToCache == 16ULL);
    static_assert(astc::AstcDiskCache::kMaxQueuedWrites == 256U);
    static_assert(astc::AstcDiskCache::kMaxDiskEntries == 4096U);
    static_assert(ShaderBinaryCache::kMaxQueuedWrites == 512U);
#ifdef _WIN32
    Win32GlesForwarder mock_fwd{};
    Win32ShaderBinaryBridge bridge;
    Win32ShaderCompileCounters ctrs{};
    bridge.OnShaderSource(mock_fwd, 10U, 100U, 0x8B31U, "void main(){}", false);
    bridge.OnCompileShader(mock_fwd, 10U, 100U, ctrs);
    std::int32_t out_status = -1;
    if (bridge.TryGetShaderivDeferred(10U, 0x8B81U, &out_status)) return false;

    // Verify level == 0 astc_tex_mode reset on reused 2D texture IDs; cubemap faces preserve shared lock.
    DenseHandleTable mode_tbl;
    mode_tbl.Set(1U, 2U); // stale BC7 lock on reused 2D texture ID
    if (ResolveAstcTexModeForUpload(mode_tbl, 0x0DE1U, 0, 1U) != 0U || mode_tbl.Find(1U) != 0U) return false;
    mode_tbl.Set(1U, 2U);
    if (ResolveAstcTexModeForUpload(mode_tbl, 0x0DE1U, 1, 1U) != 2U) return false; // mip > 0 keeps lock
    mode_tbl.Set(2U, 2U); // cubemap locked BC7 (faces may upload in any order)
    if (ResolveAstcTexModeForUpload(mode_tbl, 0x8516U, 0, 2U) != 2U) return false;
    if (ResolveAstcTexModeForUpload(mode_tbl, 0x8515U, 0, 2U) != 2U) return false;

    // Verify UiFontMipmapTracker max_mip_level <= 3 cap, 6-frame cooldown level-0 fallback & resize reset.
    UiFontMipmapTracker mip;
    if (mip.OnTexStorage2D(0x0DE1U, 5U, 1, 0x8058U, 1024, 1024) != 4) return false;
    static_assert(UiFontMipmapTracker::kMaxAutoMipLevel == 3);
    static_assert(UiFontMipmapTracker::kRegenCooldownFrames == 6ULL);
    VerifyMockGlProcs::mip_gens = 0;
    VerifyMockGlProcs::last_max_lvl = -1;
    VerifyMockGlProcs::last_min_filter = -1;
    VerifyMockGlProcs::ready_prog = 0;
    VerifyMockGlProcs::link_status_calls = 0;
    Win32GlesForwarder mip_fwd{};
    mip_fwd.glBindTexture = &VerifyMockGlProcs::BindTex;
    mip_fwd.glTexParameteri = &VerifyMockGlProcs::TexParamI;
    mip_fwd.glGenerateMipmap = &VerifyMockGlProcs::GenMip;
    Win32GlStateCache sc{};
    DenseHandleTable tex_tbl;
    tex_tbl.Set(5U, 50U);
    (void)mip.FilterTexParameteri(0x0DE1U, 5U, 0x2801U, 0x2601U);
    mip.FlushBeforeDraw(mip_fwd, sc, tex_tbl);
    if (VerifyMockGlProcs::mip_gens != 1U || VerifyMockGlProcs::last_max_lvl != 3) return false;
    for (int f = 0; f < 5; ++f) {
        mip.OnFrameEnd();
        mip.OnTexSubImage2D(0x0DE1U, 5U, 0);
        mip.FlushBeforeDraw(mip_fwd, sc, tex_tbl);
    }
    // During cooldown: regen suppressed AND min filter temporarily falls back to GL_LINEAR / MAX_LEVEL=0.
    if (VerifyMockGlProcs::mip_gens != 1U || VerifyMockGlProcs::last_max_lvl != 0 ||
        VerifyMockGlProcs::last_min_filter != 0x2601) return false;
    mip.OnFrameEnd();
    mip.FlushBeforeDraw(mip_fwd, sc, tex_tbl);
    if (VerifyMockGlProcs::mip_gens != 2U || VerifyMockGlProcs::last_max_lvl != 3 ||
        VerifyMockGlProcs::last_min_filter != 0x2703) return false;
    // Level-0 reallocation during cooldown must reset cooldown and regen immediately (no black mips).
    mip.OnFrameEnd();
    mip.OnTexImage2D(0x0DE1U, 5U, 0, 0x8058U, 512, 512);
    mip.FlushBeforeDraw(mip_fwd, sc, tex_tbl);
    if (VerifyMockGlProcs::mip_gens != 3U || VerifyMockGlProcs::last_max_lvl != 3) return false;

    // Verify non-blocking ARB_parallel_shader_compile deferred harvest (max 1 ready per swap).
    mock_fwd.glGetProgramiv = &VerifyMockGlProcs::GetProgIv;
    bridge.SetParallelCompileForTest(true);
    bridge.OnAttachShader(20U, 10U);
    bridge.OnLinkProgram(mock_fwd, 20U, 200U, ctrs);
    bridge.OnAttachShader(21U, 10U);
    bridge.OnLinkProgram(mock_fwd, 21U, 201U, ctrs);
    if (VerifyMockGlProcs::link_status_calls != 0U || bridge.PendingHarvestCount() != 2U) return false;
    bridge.HarvestOnePending(mock_fwd, ctrs); // neither ready -> zero blocking
    if (VerifyMockGlProcs::link_status_calls != 0U || bridge.PendingHarvestCount() != 2U) return false;
    VerifyMockGlProcs::ready_prog = 200U;
    bridge.HarvestOnePending(mock_fwd, ctrs); // harvests exactly 1 ready program
    if (VerifyMockGlProcs::link_status_calls != 1U || bridge.PendingHarvestCount() != 1U || ctrs.programs_linked.load() != 1U) return false;
    bridge.OnDeleteProgram(21U); // deleting pending program removes it cleanly
    if (bridge.PendingHarvestCount() != 0U) return false;
    if (!VerifyUiTextureLossFixes()) return false;
#endif
    return true;
}

inline bool VerifyFrameIntervalSpikeTelemetry() {
    FrameIntervalTracker tracker;
    // Lobby pacing transition (e.g. --lobby-fps-cap 0 / shutdown) and pre-HUD spikes must not trigger post-HUD stats.
    tracker.SetLobbyPacing(true, 120);
    tracker.SetLobbyPacing(false, 0);
    tracker.RecordSwapIntervalUs(500'000ULL);
    GraphicsStats pre_st{};
    tracker.FillStats(pre_st);
    if (pre_st.spikes_gt_200ms != 0ULL || pre_st.max_frame_ms > 0.0) return false;
    tracker.NotifyHudReached();
    // Feed 100 post-HUD frames: 95x 3ms, 2x 20ms, 2x 80ms, 1x 250ms.
    for (int i = 0; i < 95; ++i) tracker.RecordSwapIntervalUs(3'000ULL);
    tracker.RecordSwapIntervalUs(20'000ULL);
    tracker.RecordSwapIntervalUs(20'000ULL);
    tracker.RecordSwapIntervalUs(80'000ULL);
    tracker.RecordSwapIntervalUs(80'000ULL);
    tracker.RecordSwapIntervalUs(250'000ULL);

    GraphicsStats st{};
    tracker.FillStats(st);
    if (st.max_frame_ms < 249.9 || st.max_frame_ms > 250.1) return false;
    if (st.p99_frame_ms < 79.9 || st.p99_frame_ms > 100.1) return false;
    if (st.spikes_gt_16ms != 5ULL || st.spikes_gt_50ms != 3ULL || st.spikes_gt_200ms != 1ULL) return false;

    auto& sc = RenderFrameSpikeCounters::Current();
    sc.Reset();
    { ScopedSpikeTimer t(sc.astc_bc7_ns); }
    ++sc.inline_bc7_encodes;
    ++sc.shader_misses;
    ++sc.mipmap_gens;
    if (sc.inline_bc7_encodes != 1U) return false;
    // A pre-HUD / wrapped tracker (post_hud_active_ == false) MUST NOT wipe TLS spike counters.
    FrameIntervalTracker pre_hud_tracker;
    pre_hud_tracker.RecordSwap();
    if (sc.inline_bc7_encodes != 1U || sc.shader_misses != 1U || sc.mipmap_gens != 1U) return false;
    // A post-HUD tracker's RecordSwap() reads and resets TLS spike counters cleanly.
    tracker.RecordSwap();
    return sc.astc_bc7_ns == 0ULL && sc.inline_bc7_encodes == 0U && sc.shader_misses == 0U && sc.mipmap_gens == 0U;
}

inline bool VerifyShaderBinaryCachePreloadSkipStat(const std::filesystem::path& cache_dir) {
    const std::string k1 = "11111111111111111111111111111111";
    const std::string k2 = "22222222222222222222222222222222";
    const std::string k3 = "33333333333333333333333333333333";
    const std::vector<std::uint8_t> blob = {0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC};
    {
        ShaderBinaryCache writer;
        writer.SetCacheDir(cache_dir);
        if (!writer.Store(k1, 0x92A0U, blob.data(), blob.size())) return false;
        if (!writer.Store(k2, 0x92A0U, blob.data(), blob.size())) return false;
        writer.Flush();
        writer.Shutdown();
    }
    ShaderBinaryCache reader;
    reader.SetCacheDir(cache_dir);
    reader.PreloadAllSync();
    if (!reader.IsPreloadComplete() || reader.RamCachedCount() != 2U) return false;

    // Write k3 directly behind reader's back; because preload_complete_ is true, Load(k3) must skip disk stat!
    {
        ShaderBinaryCache side;
        side.SetCacheDir(cache_dir);
        (void)side.Store(k3, 0x92A0U, blob.data(), blob.size());
        side.Flush();
        side.Shutdown();
    }
    std::uint32_t fmt = 0;
    std::vector<std::uint8_t> out;
    if (!reader.Load(k1, fmt, out) || out != blob) return false;
    if (reader.Load(k3, fmt, out)) return false; // skipped NTFS stat because preload covered full cache
    if (reader.DiskFallbackReads() != 0ULL) return false;

    // Post-HUD ClearRamCache() evicts RAM copies and re-enables clean disk fallback for all keys.
    reader.ClearRamCache();
    if (reader.RamCachedCount() != 0U || reader.RamCachedBytes() != 0U || reader.IsPreloadComplete()) return false;
    out.clear(); fmt = 0;
    if (!reader.Load(k1, fmt, out) || fmt != 0x92A0U || out != blob) return false;
    out.clear(); fmt = 0;
    if (!reader.Load(k2, fmt, out) || fmt != 0x92A0U || out != blob) return false;
    out.clear(); fmt = 0;
    if (!reader.HasKey(k3) || !reader.Load(k3, fmt, out) || fmt != 0x92A0U || out != blob) return false;
    if (reader.DiskFallbackReads() < 3ULL) return false;

    // Post-HUD burst Store(..., wait_if_full=false) exceeding kMaxQueuedWrites must NEVER leak dropped entries in RAM.
    {
        ShaderBinaryCache burst;
        burst.SetCacheDir(cache_dir / "burst_noleak");
        burst.ClearRamCache();
        for (std::size_t i = 0; i < ShaderBinaryCache::kMaxQueuedWrites + 64U; ++i) {
            static constexpr char kHex[] = "0123456789abcdef";
            std::string bk(32, 'a');
            for (int d = 0; d < 8; ++d) bk[static_cast<std::size_t>(24 + d)] = kHex[(i >> ((7 - d) * 4)) & 0xFU];
            (void)burst.Store(bk, 0x92A0U, blob.data(), blob.size(), /*wait_if_full=*/false);
        }
        burst.Flush();
        if (burst.RamCachedCount() != 0U || burst.RamCachedBytes() != 0U) return false;
        burst.Shutdown();
    }

    // Verify ShaderRecipeCache async checkpoint + post-HUD TrimAfterHud() string release & merge-on-save.
    const auto rpath = cache_dir / "shader_recipes_async.bin";
    ShaderRecipeCache rcache;
    (void)rcache.Record({{0x8B31U, "void main(){gl_Position=vec4(0.0);}"}}, {{0U, "aPos"}});
    if (!rcache.IsDirty()) return false;
    rcache.RequestAsyncCheckpoint(rpath);
    rcache.ShutdownAsync();
    if (rcache.IsDirty()) return false;
    rcache.TrimAfterHud(rpath);
    if (rcache.Count() != 0U || rcache.KnownKeyCount() != 1U || rcache.IsDirty()) return false;
    // Duplicate of already-saved recipe must be ignored without marking dirty.
    if (rcache.Record({{0x8B31U, "void main(){gl_Position=vec4(0.0);}"}}, {{0U, "aPos"}}) || rcache.IsDirty()) {
        return false;
    }
    // Late post-HUD new recipe must merge with the previously persisted recipe file (zero loss).
    if (!rcache.Record({{0x8B31U, "void main(){gl_Position=vec4(1.0);}"}}, {{0U, "aPos"}}) || !rcache.IsDirty()) {
        return false;
    }
    if (!rcache.SaveToFile(rpath, true) || rcache.IsDirty() || rcache.Count() != 0U) return false;
    ShaderRecipeCache rverify;
    if (!rverify.LoadFromFile(rpath) || rverify.Count() != 2U) return false;
    // If on-disk file cannot be read during merge-on-save, SaveToFile must refuse to overwrite it.
    if (!rcache.Record({{0x8B31U, "void main(){gl_Position=vec4(2.0);}"}}, {{0U, "aPos"}})) return false;
    const auto bad_rpath = cache_dir / "shader_recipes_corrupt.bin";
    if (!nemc::AtomicWriteFile(bad_rpath, "CORRUPT_HEADER").ok()) return false;
    if (rcache.SaveToFile(bad_rpath, true) || !rcache.IsDirty() || rcache.Count() != 1U) return false;

    // Verify AstcRgbaLruCache::TrimAfterHud() drops RGBA8 and caps retained BC7 to <= 24 MiB.
    {
        static_assert(astc::AstcRgbaLruCache::kPostHudMaxBytes == 24ULL * 1024 * 1024);
        astc::AstcRgbaLruCache lru;
        auto rgba_blob = std::make_shared<std::vector<std::uint8_t>>(2ULL * 1024 * 1024, 0x11U);
        lru.Put(astc::AstcCacheKey{1ULL, 1ULL, 0x93B0U, 512, 512, 4096}, rgba_blob, 0x8058U, false);
        for (std::uint64_t i = 0; i < 14ULL; ++i) {
            auto bc7_blob = std::make_shared<std::vector<std::uint8_t>>(2ULL * 1024 * 1024, static_cast<std::uint8_t>(i));
            lru.Put(astc::AstcCacheKey{100ULL + i, 200ULL + i, 0x93B0U, 512, 512, 4096}, bc7_blob, 0x8E8CU, true);
        }
        if (lru.CurrentBytes() <= astc::AstcRgbaLruCache::kPostHudMaxBytes) return false;
        lru.TrimAfterHud();
        if (lru.MaxBytes() != astc::AstcRgbaLruCache::kPostHudMaxBytes ||
            lru.CurrentBytes() > astc::AstcRgbaLruCache::kPostHudMaxBytes) {
            return false;
        }
        if (lru.Get(astc::AstcCacheKey{1ULL, 1ULL, 0x93B0U, 512, 512, 4096}) != nullptr) return false;
    }

#ifdef _WIN32
    // Verify Win32ShaderBinaryBridge::TrimAfterHud() keeps preloaded binary RAM cache warm while trimming recipes.
    {
        Win32ShaderBinaryBridge bridge;
        bridge.SetCacheDir(cache_dir);
        bridge.PreloadBinariesSync();
        if (bridge.DiskCache()->RamCachedCount() == 0U) return false;
        bridge.TrimAfterHud(bridge.RecipesPath());
        if (bridge.DiskCache()->RamCachedCount() == 0U || !bridge.DiskCache()->IsPreloadComplete()) return false;
        bridge.Shutdown();
    }
    // Verify RenderThread scratch buffers > 4 MiB shrink cleanly while <= 4 MiB stay intact.
    {
        auto& dec = ThreadLocalDecodeRgbaScratch();
        auto& pbo = ThreadLocalPboReadScratch();
        dec.reserve(kPostHudTexScratchMaxBytes + 1024ULL * 1024ULL);
        pbo.reserve(kPostHudTexScratchMaxBytes + 512ULL * 1024ULL);
        ShrinkThreadLocalTexScratchBuffers();
        if (dec.capacity() > kPostHudTexScratchMaxBytes || pbo.capacity() > kPostHudTexScratchMaxBytes) return false;
        dec.reserve(1024ULL * 1024ULL);
        pbo.reserve(1024ULL * 1024ULL);
        ShrinkThreadLocalTexScratchBuffers();
        if (dec.capacity() < 1024ULL * 1024ULL || pbo.capacity() < 1024ULL * 1024ULL) return false;
        std::vector<std::uint8_t>{}.swap(dec);
        std::vector<std::uint8_t>{}.swap(pbo);
    }
#endif
    return true;
}

} // namespace nemc::thunk::graphics::detail
