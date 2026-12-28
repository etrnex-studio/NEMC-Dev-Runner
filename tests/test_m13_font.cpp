// SPDX-License-Identifier: Apache-2.0
// Unit tests for grayscale DirectWrite/GDI font rasterization, coverage/Measure caches, and VFS inflate/LRU.
#include "test_harness.hpp"
#include "test_fixtures.hpp"
#include "nemc/byob/apk_asset_store.hpp"
#include "nemc/byob/apk_extractor.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/android_ndk_shim.hpp"
#include "nemc/thunk/font_rasterizer.hpp"
#include "nemc/thunk/graphics_backend.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>
#ifdef _WIN32
#include <windows.h>
#endif

namespace {

bool HostHasModernCjkOutlineFont() {
#ifdef _WIN32
    HDC hdc = ::CreateCompatibleDC(nullptr);
    if (!hdc) return false;
    bool found = false;
    auto cb = [](const LOGFONTW*, const TEXTMETRICW*, DWORD, LPARAM lp) -> int { *reinterpret_cast<bool*>(lp) = true; return 0; };
    for (const wchar_t* cand : {L"Microsoft YaHei UI", L"Microsoft YaHei"}) {
        LOGFONTW lf{}; lf.lfCharSet = DEFAULT_CHARSET;
        const std::size_t n = std::min<std::size_t>(std::wcslen(cand), LF_FACESIZE - 1U);
        std::memcpy(lf.lfFaceName, cand, n * sizeof(wchar_t)); lf.lfFaceName[n] = L'\0';
        (void)::EnumFontFamiliesExW(hdc, &lf, cb, reinterpret_cast<LPARAM>(&found), 0);
        if (found) break;
    }
    ::DeleteDC(hdc);
    return found;
#else
    return false;
#endif
}

struct InkBounds {
    bool has_ink = false;
    std::uint32_t min_x = 0, max_x = 0, min_y = 0, max_y = 0, uniq_alpha_levels = 0;
    double weighted_x_sum = 0.0, alpha_sum = 0.0;
};

InkBounds MeasureInkAndVerifyPureGrayscale(const nemc::thunk::FontBitmap& bmp) {
    EXPECT(bmp.width > 0 && bmp.height > 0 &&
           bmp.rgba.size() == static_cast<std::size_t>(bmp.width) * bmp.height * 4ULL);
    InkBounds out{};
    out.min_x = bmp.width; out.min_y = bmp.height;
    std::array<bool, 256> seen{};
    for (std::uint32_t y = 0; y < bmp.height; ++y) {
        for (std::uint32_t x = 0; x < bmp.width; ++x) {
            const std::size_t off = (static_cast<std::size_t>(y) * bmp.width + x) * 4ULL;
            const std::uint8_t r = bmp.rgba[off], g = bmp.rgba[off + 1], b = bmp.rgba[off + 2], a = bmp.rgba[off + 3];
            EXPECT(r == g && g == b && b == a);
            if (!seen[a]) { seen[a] = true; ++out.uniq_alpha_levels; }
            if (a > 0U) {
                out.has_ink = true;
                out.min_x = std::min(out.min_x, x); out.max_x = std::max(out.max_x, x);
                out.min_y = std::min(out.min_y, y); out.max_y = std::max(out.max_y, y);
                out.weighted_x_sum += static_cast<double>(x) * static_cast<double>(a);
                out.alpha_sum += static_cast<double>(a);
            }
        }
    }
    return out;
}

void TestContrastLutMonotonicityAndBounds() {
    for (float sz : {12.0f, 16.0f, 24.0f, 32.0f}) {
        EXPECT(nemc::thunk::ApplyFontCoverageContrast(0U, sz) == 0U &&
               nemc::thunk::ApplyFontCoverageContrast(255U, sz) == 255U);
        std::uint8_t prev = 0U;
        for (std::uint32_t c = 0; c <= 255U; ++c) {
            const std::uint8_t v = nemc::thunk::ApplyFontCoverageContrast(static_cast<std::uint8_t>(c), sz);
            EXPECT(v >= prev); prev = v;
        }
        EXPECT(nemc::thunk::ApplyFontCoverageContrast(64U, sz) > 64U &&
               nemc::thunk::ApplyFontCoverageContrast(128U, sz) > 128U);
    }
    for (std::uint32_t c = 0; c <= 255U; ++c) {
        EXPECT(nemc::thunk::ApplyFontCoverageContrast(static_cast<std::uint8_t>(c), 48.0f) == static_cast<std::uint8_t>(c));
    }
}

void VerifyRasterizerQuality(const nemc::thunk::IFontRasterizer& r) {
    const bool has_cjk = HostHasModernCjkOutlineFont();
    const bool is_dwrite = (r.BackendName() == "Win32DirectWrite");

    for (float sz : {16.0f, 24.0f, 32.0f}) {
        for (std::uint32_t cp : std::array<std::uint32_t, 4>{'H', 'I', 'O', 0x4E2DU}) {
            const InkBounds ink = MeasureInkAndVerifyPureGrayscale(r.RasterizeCodepoint(cp, sz));
            if (cp < 0x4E00U || has_cjk) {
                EXPECT(ink.has_ink);
                if (cp == 'O' && (is_dwrite || sz >= 20.0f)) EXPECT(ink.uniq_alpha_levels >= 4U);
                EXPECT(std::abs(ink.weighted_x_sum / ink.alpha_sum - 0.5 * static_cast<double>(ink.min_x + ink.max_x)) <= 0.55);
            }
        }
    }

    constexpr std::array<std::uint32_t, 7> kCjkAndAscii = {'A', 'g', 0x6211U, 0x7684U, 0x4E16U, 0x754CU, 0x4E00U};
    for (float sz : {16.0f, 20.0f, 24.0f, 32.0f}) {
        const auto ref = r.RasterizeCodepoint('A', sz);
        const auto min_h = static_cast<std::uint32_t>(std::floor(sz * 0.95f));
        const auto max_h = static_cast<std::uint32_t>(std::ceil(sz * 1.25f)) + 1U;
        EXPECT(ref.height >= min_h && ref.height <= max_h);
        for (std::uint32_t cp : kCjkAndAscii) {
            const auto bmp = r.RasterizeCodepoint(cp, sz);
            const InkBounds ink = MeasureInkAndVerifyPureGrayscale(bmp);
            if (cp < 0x4E00U || has_cjk) EXPECT(ink.has_ink);
            if ((cp == 'g' && (is_dwrite || sz >= 20.0f)) || (cp == 0x6211U && has_cjk)) EXPECT(ink.uniq_alpha_levels >= 4U);
            EXPECT(bmp.height == ref.height && bmp.width >= 1U &&
                   bmp.width <= static_cast<std::uint32_t>(std::ceil(sz * 1.5f)) + 2U);
        }
        const auto space = r.RasterizeCodepoint(' ', sz);
        EXPECT(!MeasureInkAndVerifyPureGrayscale(space).has_ink && space.width > 0U && space.height == ref.height);
    }

    for (const char* face : {"Segoe UI", "Arial", "NonExistentFont_CI_Probe"}) {
        for (float sz : {16.0f, 20.0f, 24.0f, 32.0f}) {
            const auto min_h = static_cast<std::uint32_t>(std::floor(sz * 0.95f));
            const auto max_h = static_cast<std::uint32_t>(std::ceil(sz * 1.25f)) + 1U;
            std::uint32_t ref_h = 0;
            for (const char ch : {'A', 'g', 'H', 'I', 'O'}) {
                nemc::thunk::FontRasterizeRequest fb{};
                fb.text.assign(1U, ch); fb.font_name = face; fb.font_size = sz; fb.tight_glyph_metrics = true;
                const auto fb_bmp = r.Rasterize(fb);
                const InkBounds fb_ink = MeasureInkAndVerifyPureGrayscale(fb_bmp);
                if (ref_h == 0) { ref_h = fb_bmp.height; EXPECT(ref_h >= min_h && ref_h <= max_h); }
                EXPECT(fb_bmp.height == ref_h && fb_ink.has_ink);
                if ((ch == 'O' || ch == 'g') && (is_dwrite || sz >= 20.0f)) EXPECT(fb_ink.uniq_alpha_levels >= 4U);
                if (ch == 'H' || ch == 'I' || ch == 'O') {
                    EXPECT(std::abs(fb_ink.weighted_x_sum / fb_ink.alpha_sum -
                                    0.5 * static_cast<double>(fb_ink.min_x + fb_ink.max_x)) <= 0.55);
                }
            }
        }
    }

    nemc::thunk::FontRasterizeRequest req{};
    req.text = "Hello \xE6\x88\x91\xE7\x9A\x84\xE4\xB8\x96\xE7\x95\x8C 720p";
    req.font_size = 22.0f; req.premultiply_alpha = true;
    std::uint32_t mw = 0, mh = 0;
    r.Measure(req, mw, mh);
    const auto bmp = r.Rasterize(req);
    EXPECT(bmp.width == mw && bmp.height == mh && MeasureInkAndVerifyPureGrayscale(bmp).has_ink);
    req.flip_y = true;
    const auto flipped = r.Rasterize(req);
    EXPECT(flipped.width == bmp.width && flipped.height == bmp.height);
    for (std::uint32_t y = 0; y < bmp.height; ++y) {
        const std::size_t rb = static_cast<std::size_t>(bmp.width) * 4ULL;
        EXPECT(std::equal(bmp.rgba.data() + y * rb, bmp.rgba.data() + (y + 1U) * rb,
                          flipped.rgba.data() + (bmp.height - 1U - y) * rb));
    }
    nemc::thunk::FontRasterizeRequest stroked = req;
    stroked.flip_y = false; stroked.stroke_enabled = true; stroked.stroke_size = 2.0f;
    stroked.stroke_r = 0; stroked.stroke_g = 0; stroked.stroke_b = 0; stroked.stroke_a = 255;
    const auto sbmp = r.Rasterize(stroked);
    EXPECT(sbmp.width > bmp.width && sbmp.height > bmp.height &&
           sbmp.rgba.size() == static_cast<std::size_t>(sbmp.width) * sbmp.height * 4ULL);
}

void TestWin32DirectWriteAndGdiGrayscaleRasterizers() {
    auto host = nemc::thunk::CreateHostFontRasterizer();
    EXPECT(host != nullptr);
#ifdef _WIN32
    EXPECT(host->BackendName() == "Win32DirectWrite");
    VerifyRasterizerQuality(*host);
    auto gdi = nemc::thunk::CreateWin32GdiFontRasterizer();
    EXPECT(gdi != nullptr && gdi->BackendName() == "Win32GDI");
    VerifyRasterizerQuality(*gdi);
#else
    VerifyRasterizerQuality(*host);
#endif
}

void TestGraphicsBackendUiFontMipmapToggle() {
    auto gfx = nemc::thunk::CreateHeadlessGraphicsBackend(1280, 720);
    EXPECT(gfx != nullptr);
    gfx->SetUiFontMipmapsEnabled(true);
    const std::uint64_t dpy = gfx->EglGetDisplay(0);
    std::int32_t maj = 0, min = 0;
    EXPECT(gfx->EglInitialize(dpy, &maj, &min));
    const std::uint64_t ctx = gfx->EglCreateContext(dpy, 1, 0, nullptr);
    const std::uint64_t surf = gfx->EglCreateWindowSurface(dpy, 1, 1);
    EXPECT(gfx->EglMakeCurrent(dpy, surf, surf, ctx));
    std::uint32_t tex = 0;
    gfx->GlGenObjects(nemc::thunk::GlObjectKind::Texture, 1, &tex);
    EXPECT(tex != 0);
    gfx->GlBindObject(nemc::thunk::GlObjectKind::Texture, 0x0DE1U, tex);
    gfx->GlTexParameteri(0x0DE1U, 0x2801U, 0x2601);
    gfx->GlTexImage2D(0x0DE1U, 0, 0x8229, 512, 512, 0, 0x1903U, 0x1401U, nullptr);
    gfx->GlTexSubImage2D(0x0DE1U, 0, 0, 0, 16, 16, 0x1903U, 0x1401U, nullptr);
    gfx->GlDrawArrays(0x0004U, 0, 6);
    EXPECT(gfx->EglSwapBuffers(dpy, surf));
    gfx->SetUiFontMipmapsEnabled(false);
    gfx->GlDeleteObjects(nemc::thunk::GlObjectKind::Texture, 1, &tex);
}

void TestCoverageTintCacheMeasureAndItalicCjk() {
    auto host = nemc::thunk::CreateHostFontRasterizer();
    EXPECT(host != nullptr);

    auto raster = [&](const char* font_name, const char* text, bool tight = true) {
        nemc::thunk::FontRasterizeRequest req{};
        req.font_name = font_name; req.text = text; req.font_size = 24.0f; req.tight_glyph_metrics = tight;
        return host->Rasterize(req);
    };
    const auto arial_a = raster("Arial", "A");
    EXPECT(arial_a.rgba == raster("aRiAl", "A").rgba && arial_a.rgba == raster("assets/fonts/Arial.TTF", "A").rgba);
    const auto def_sans = raster("", "Q");
    EXPECT(def_sans.rgba == raster("sans-serif", "Q").rgba &&
           def_sans.rgba == raster("SyntheticUnknownModFont_001.ttf", "Q").rgba);
    for (const char* css : {"serif", "monospace", "default"}) EXPECT(MeasureInkAndVerifyPureGrayscale(raster(css, "M")).has_ink);
    if (HostHasModernCjkOutlineFont()) EXPECT(MeasureInkAndVerifyPureGrayscale(raster("Arial", "\xE4\xB8\xAD", true)).has_ink);
    auto headless = nemc::thunk::CreateHeadlessFontRasterizer();
    EXPECT(headless != nullptr && headless->RasterizeCodepoint('A', 16.0f).width > 0U);

    // 8-bit coverage LRU tint hits across hover/fade color_rgba & premultiply modes.
    nemc::thunk::FontRasterizeRequest tint_req{};
    tint_req.text = "Hover \xE6\x8C\x89\xE9\x92\xAE 123"; tint_req.font_size = 22.0f;
    const auto white_bmp = host->Rasterize(tint_req);
    EXPECT(MeasureInkAndVerifyPureGrayscale(white_bmp).has_ink);
    tint_req.color_r = 255; tint_req.color_g = 200; tint_req.color_b = 40; tint_req.color_a = 255;
    const auto gold_bmp = host->Rasterize(tint_req);
    EXPECT(gold_bmp.width == white_bmp.width && gold_bmp.height == white_bmp.height);
    bool saw_gold_ink = false;
    for (std::size_t i = 0; i < white_bmp.rgba.size(); i += 4ULL) {
        EXPECT(gold_bmp.rgba[i + 3] == white_bmp.rgba[i + 3]);
        if (gold_bmp.rgba[i + 3] > 32U) {
            EXPECT(gold_bmp.rgba[i] >= gold_bmp.rgba[i + 1] && gold_bmp.rgba[i + 1] > gold_bmp.rgba[i + 2]);
            saw_gold_ink = true;
        }
    }
    EXPECT(saw_gold_ink);
    tint_req.color_r = 60; tint_req.color_g = 180; tint_req.color_b = 240; tint_req.color_a = 128;
    tint_req.premultiply_alpha = false;
    const auto fade_bmp = host->Rasterize(tint_req);
    EXPECT(fade_bmp.width == white_bmp.width && fade_bmp.height == white_bmp.height);
    for (std::size_t i = 0; i < fade_bmp.rgba.size(); i += 4ULL) {
        if (fade_bmp.rgba[i + 3] > 0U) {
            EXPECT(fade_bmp.rgba[i] == 60U && fade_bmp.rgba[i + 1] == 180U &&
                   fade_bmp.rgba[i + 2] == 240U && fade_bmp.rgba[i + 3] <= 128U);
        }
    }

    // Measure() cache hit consistency & Measure->Rasterize layout handoff (direct + wrapped multiline).
    auto verify_measure_pair = [&](const nemc::thunk::FontRasterizeRequest& q) {
        std::uint32_t w1 = 0, h1 = 0, w2 = 0, h2 = 0, w3 = 0, h3 = 0;
        host->Measure(q, w1, h1); host->Measure(q, w2, h2);
        const auto b = host->Rasterize(q);
        nemc::thunk::FontRasterizeRequest tinted = q;
        tinted.color_r = 120; tinted.color_g = 220; tinted.color_b = 90;
        host->Measure(tinted, w3, h3);
        EXPECT(w1 == w2 && h1 == h2 && w1 == b.width && h1 == b.height && w3 == w1 && h3 == h1);
        return b;
    };
    nemc::thunk::FontRasterizeRequest direct_q{};
    direct_q.text = "Play \xE6\x88\x91\xE7\x9A\x84\xE4\xB8\x96\xE7\x95\x8C"; direct_q.font_size = 24.0f;
    EXPECT(MeasureInkAndVerifyPureGrayscale(verify_measure_pair(direct_q)).has_ink);
    nemc::thunk::FontRasterizeRequest wrap_q{};
    wrap_q.text = "Line1\nLine2 \xE4\xB8\xAD\xE6\x96\x87 wrap"; wrap_q.font_size = 20.0f; wrap_q.max_width = 160;
    EXPECT(MeasureInkAndVerifyPureGrayscale(verify_measure_pair(wrap_q)).has_ink);

    // Italic/Bold-Italic CJK direct rasterization + CI Session-0 safe fallbacks.
    const bool has_cjk = HostHasModernCjkOutlineFont();
    for (bool bold : {false, true}) {
        nemc::thunk::FontRasterizeRequest it_q{};
        it_q.text = "Italic \xE6\x96\x9C\xE4\xBD\x93\xE4\xB8\xAD\xE6\x96\x87";
        it_q.font_size = 24.0f; it_q.bold = bold; it_q.italic = true;
        EXPECT(MeasureInkAndVerifyPureGrayscale(verify_measure_pair(it_q)).has_ink);
        nemc::thunk::FontRasterizeRequest sit{};
        sit.text = "\xE4\xB8\xAD"; sit.font_size = 24.0f; sit.bold = bold; sit.italic = true; sit.tight_glyph_metrics = true;
        const auto sink = MeasureInkAndVerifyPureGrayscale(verify_measure_pair(sit));
        if (has_cjk) EXPECT(sink.has_ink);
    }
    for (const char* special : {"A\nB", "\xD7\xA9\xD7\x9C\xD7\x95\xD7\x9D", "\xF0\x9F\x98\x80"}) {
        nemc::thunk::FontRasterizeRequest sp{}; sp.text = special; sp.font_size = 20.0f;
        EXPECT(verify_measure_pair(sp).width > 0U);
    }

    // Coverage LRU eviction stress + multi-threaded safety.
    auto make_box_req = [](int idx) {
        nemc::thunk::FontRasterizeRequest q{};
        q.text = "LRU_ENTRY_" + std::to_string(idx); q.font_size = 20.0f; q.max_width = 256; q.max_height = 64;
        return q;
    };
    const auto first_before = host->Rasterize(make_box_req(0));
    EXPECT(first_before.width == 256U && first_before.height == 64U && first_before.rgba == host->Rasterize(make_box_req(0)).rgba);
    for (int i = 1; i < 150; ++i) EXPECT(host->Rasterize(make_box_req(i)).width == 256U);
    EXPECT(host->Rasterize(make_box_req(0)).rgba == first_before.rgba);
    std::vector<std::thread> workers;
    for (int t = 0; t < 4; ++t) {
        workers.emplace_back([&, t]() {
            for (int k = 0; k < 24; ++k) {
                const auto b = host->RasterizeCodepoint(static_cast<std::uint32_t>('A' + ((t + k) % 26)), 20.0f);
                EXPECT(b.width > 0 && b.height > 0);
            }
        });
    }
    for (auto& w : workers) w.join();
}

std::vector<std::uint8_t> BuildDeflateZipSingleEntry(const std::string& entry_name,
                                                     const std::vector<std::uint8_t>& raw_def,
                                                     std::uint32_t usz, std::uint32_t crc) {
    auto zip = nemc::test_fixtures::BuildSyntheticStoredZip({
        {entry_name, std::string(reinterpret_cast<const char*>(raw_def.data()), raw_def.size())}});
    const std::size_t cd_off = 30U + entry_name.size() + raw_def.size();
    nemc::test_fixtures::WriteLE<std::uint16_t>(zip, 8U, 8U);
    nemc::test_fixtures::WriteLE<std::uint32_t>(zip, 14U, crc);
    nemc::test_fixtures::WriteLE<std::uint32_t>(zip, 22U, usz);
    nemc::test_fixtures::WriteLE<std::uint16_t>(zip, cd_off + 10U, 8U);
    nemc::test_fixtures::WriteLE<std::uint32_t>(zip, cd_off + 16U, crc);
    nemc::test_fixtures::WriteLE<std::uint32_t>(zip, cd_off + 24U, usz);
    return zip;
}

void TestVfsRetentionPoolReuseAnd11BitInflate() {
    const auto tmp_big = std::filesystem::temp_directory_path() / "nemc_test_vfs_96m_lru.zip";
    const auto tmp_def = std::filesystem::temp_directory_path() / "nemc_test_vfs_deflate.zip";
    const auto tmp_bad = std::filesystem::temp_directory_path() / "nemc_test_vfs_bad_def.zip";
    struct Cleanup {
        std::filesystem::path a, b, c;
        ~Cleanup() { std::error_code ec; std::filesystem::remove(a, ec); std::filesystem::remove(b, ec); std::filesystem::remove(c, ec); }
    } cleanup{tmp_big, tmp_def, tmp_bad};
    auto write_bin = [](const std::filesystem::path& p, const std::vector<std::uint8_t>& d) {
        std::ofstream ofs(p, std::ios::binary);
        ofs.write(reinterpret_cast<const char*>(d.data()), static_cast<std::streamsize>(d.size()));
    };

    // 1. AssetLruCache 4-shard 192 MiB boot / 64 MiB post-HUD retention (16 MiB/shard) + mmap retained.
    const std::string blob_a(2ULL * 1024 * 1024, 'A'), blob_b(3ULL * 1024 * 1024, '\x3C'), blob_c(10ULL * 1024 * 1024, '\x5A');
    write_bin(tmp_big, nemc::test_fixtures::BuildSyntheticStoredZip({
        {"assets/ui/atlas_a.astc", blob_a}, {"assets/ui/mid3m.bin", blob_b}, {"assets/ui/big10m.bin", blob_c}}));
    nemc::byob::ApkAssetStore store;
    EXPECT(store.Open(tmp_big).ok());
    EXPECT(store.cache_max_bytes() == 192ULL * 1024 * 1024);
    auto r3_boot = store.ReadAssetShared("ui/big10m.bin");
    auto r3_boot_hit = store.ReadAssetShared("ui/big10m.bin");
    EXPECT(r3_boot.ok() && r3_boot_hit.ok() && r3_boot_hit.value().get() == r3_boot.value().get());
    store.TrimAfterHud();
    EXPECT(store.is_mapped());
    EXPECT(store.cache_max_bytes() == nemc::byob::ApkAssetStore::kPostHudCacheMaxBytes && store.cache_max_bytes() == 64ULL * 1024 * 1024);
    auto r1 = store.ReadAssetShared("ui/atlas_a.astc"), r2 = store.ReadAssetShared("ui/mid3m.bin"), r3 = store.ReadAssetShared("ui/big10m.bin");
    EXPECT(r1.ok() && r2.ok() && r3.ok() && r3.value()->size() == blob_c.size());
    const std::uint64_t hits_before = store.cache_hits();
    auto r1h = store.ReadAssetShared("ui/atlas_a.astc"), r2h = store.ReadAssetShared("ui/mid3m.bin");
    EXPECT(r1h.ok() && r2h.ok() && store.cache_hits() >= hits_before + 2U &&
           r1h.value().get() == r1.value().get() && r2h.value().get() == r2.value().get());

    // 2. 11-bit LUT InflateRaw: stored + dynamic (1..11-bit LUT & 12-bit slow path) + fixed block.
    std::vector<std::uint8_t> raw_def;
    std::uint32_t bbuf = 0; int bcnt = 0;
    auto put_lsb = [&](std::uint32_t v, int n) {
        for (int i = 0; i < n; ++i) { bbuf |= ((v >> i) & 1U) << bcnt++; if (bcnt == 8) { raw_def.push_back(static_cast<std::uint8_t>(bbuf)); bbuf = 0; bcnt = 0; } }
    };
    auto put_msb = [&](std::uint32_t v, int n) { for (int i = n - 1; i >= 0; --i) put_lsb((v >> i) & 1U, 1); };
    auto align = [&]() { if (bcnt > 0) { raw_def.push_back(static_cast<std::uint8_t>(bbuf)); bbuf = 0; bcnt = 0; } };
    put_lsb(0, 3); align(); put_lsb(4, 16); put_lsb(static_cast<std::uint16_t>(~4U), 16);
    for (char c : std::string_view("ABCD")) raw_def.push_back(static_cast<std::uint8_t>(c));
    put_lsb(0, 1); put_lsb(2, 2); put_lsb(0, 5); put_lsb(0, 5); put_lsb(15, 4);
    constexpr std::array<std::uint8_t, 19> kClOrd = {16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};
    std::array<std::uint8_t, 19> cl_l{}; for (int s = 0; s <= 12; ++s) cl_l[s] = 4; cl_l[18] = 4;
    for (std::uint8_t sym : kClOrd) put_lsb(cl_l[sym], 3);
    auto emit_cl = [&](int s) { put_msb(static_cast<std::uint32_t>(s == 18 ? 13 : s), 4); };
    emit_cl(18); put_lsb(65 - 11, 7); for (int len = 1; len <= 12; ++len) emit_cl(len);
    emit_cl(18); put_lsb(138 - 11, 7); emit_cl(18); put_lsb(41 - 11, 7); emit_cl(12); emit_cl(0);
    std::string expected = "ABCD";
    for (int rep = 0; rep < 300; ++rep) {
        for (int len = 1; len <= 12; ++len) { put_msb((1U << len) - 2U, len); expected.push_back(static_cast<char>('A' + len - 1)); }
    }
    put_msb((1U << 12) - 1U, 12);
    put_lsb(3, 3); put_msb(48U + static_cast<std::uint32_t>('X'), 8); put_msb(4U, 7); put_msb(0U, 5);
    for (char c : std::string_view("123")) put_msb(48U + static_cast<std::uint32_t>(c), 8);
    put_msb(8U, 7); put_msb(2U, 5); put_msb(4U, 7); put_msb(6U, 5); put_lsb(1U, 2); put_msb(0U, 7); align();
    expected += "XXXXXXX1231231231231123123";

    const auto crc = nemc::byob::ApkExtractor::ComputeCrc32(reinterpret_cast<const std::uint8_t*>(expected.data()), expected.size());
    write_bin(tmp_def, BuildDeflateZipSingleEntry("assets/pack/stream.dat", raw_def, static_cast<std::uint32_t>(expected.size()), crc));
    nemc::byob::ApkAssetStore def_store;
    EXPECT(def_store.Open(tmp_def).ok());
    auto inf = def_store.ReadAsset("pack/stream.dat");
    EXPECT(inf.ok() && std::string(inf.value().begin(), inf.value().end()) == expected);

    // 2b. Malformed DEFLATE inputs must fail cleanly with zero ASan violations.
    for (const auto& bs : std::vector<std::vector<std::uint8_t>>{
             {}, {0x07U}, {0x01U, 0x05U, 0x00U}, {0x01U, 0x04U, 0x00U, 0x00U, 0x00U},
             {0x05U}, {0x03U, 0xFFU}, {0x03U, 0x02U, 0x00U}}) {
        write_bin(tmp_bad, BuildDeflateZipSingleEntry("assets/pack/bad.dat", bs, 16U, 0U));
        nemc::byob::ApkAssetStore bad_store;
        EXPECT(bad_store.Open(tmp_bad).ok() && !bad_store.ReadAsset("pack/bad.dat").ok());
    }

    // 3. 8 MiB AAsset reusable pool reuses a 3 MiB slot across close/reopen & releases on shutdown.
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::GuestAddr reused_va = 0;
    {
        nemc::thunk::ThunkTable thunks(arena);
        EXPECT(thunks.Initialize().ok());
        nemc::thunk::RegisterAndroidAndGraphicsShims(thunks, nemc::thunk::AndroidShimConfig{.asset_provider = &store});
        EXPECT(thunks.Seal().ok());
        auto path_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
        EXPECT(path_reg.ok() && arena.WriteBytes(path_reg.value(), "ui/mid3m.bin", 13));
        auto call = [&](const char* sym, std::uint64_t x0, std::uint64_t x1 = 0, std::uint64_t x2 = 0) {
            nemc::thunk::GuestCpuState st{}; st.x[0] = x0; st.x[1] = x1; st.x[2] = x2;
            EXPECT(thunks.Dispatch(thunks.FindThunkId(sym), st));
            return st.x[0];
        };
        const nemc::GuestAddr a1 = call("AAssetManager_open", 0, path_reg.value(), 0);
        const nemc::GuestAddr va1 = call("AAsset_getBuffer", a1);
        EXPECT(a1 != 0 && va1 != 0 && arena.IsCommitted(va1, 3ULL * 1024 * 1024));
        std::uint8_t probe = 0;
        EXPECT(arena.ReadBytes(va1 + 2ULL * 1024 * 1024, &probe, 1) && probe == 0x3CU);
        EXPECT(call("AAsset_close", a1) == 0ULL);
        const nemc::GuestAddr a2 = call("AAssetManager_open", 0, path_reg.value(), 0);
        const nemc::GuestAddr va2 = call("AAsset_getBuffer", a2);
        EXPECT(a2 != 0 && va2 == va1 && call("AAsset_close", a2) == 0ULL);
        reused_va = va1;
    }
    EXPECT(reused_va != 0 && !arena.IsCommitted(reused_va, 3ULL * 1024 * 1024));
}

} // namespace

void RunM13FontTests() {
    TestContrastLutMonotonicityAndBounds();
    TestWin32DirectWriteAndGdiGrayscaleRasterizers();
    TestGraphicsBackendUiFontMipmapToggle();
    TestCoverageTintCacheMeasureAndItalicCjk();
    TestVfsRetentionPoolReuseAnd11BitInflate();
}
