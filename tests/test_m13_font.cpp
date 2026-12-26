// SPDX-License-Identifier: Apache-2.0
// Unit tests for pure-grayscale DirectWrite/GDI font rasterization, tight metrics, and contrast LUT.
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
    auto cb = [](const LOGFONTW*, const TEXTMETRICW*, DWORD, LPARAM lp) -> int {
        *reinterpret_cast<bool*>(lp) = true;
        return 0;
    };
    for (const wchar_t* cand : {L"Microsoft YaHei UI", L"Microsoft YaHei"}) {
        LOGFONTW lf{};
        lf.lfCharSet = DEFAULT_CHARSET;
        const std::size_t n = std::min<std::size_t>(std::wcslen(cand), LF_FACESIZE - 1U);
        std::memcpy(lf.lfFaceName, cand, n * sizeof(wchar_t));
        lf.lfFaceName[n] = L'\0';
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
    std::uint32_t min_x = 0;
    std::uint32_t max_x = 0;
    std::uint32_t min_y = 0;
    std::uint32_t max_y = 0;
    std::uint32_t uniq_alpha_levels = 0;
    double weighted_x_sum = 0.0;
    double alpha_sum = 0.0;
};

InkBounds MeasureInkAndVerifyPureGrayscale(const nemc::thunk::FontBitmap& bmp) {
    EXPECT(bmp.width > 0 && bmp.height > 0);
    EXPECT(bmp.rgba.size() == static_cast<std::size_t>(bmp.width) * bmp.height * 4ULL);

    InkBounds out{};
    out.min_x = bmp.width;
    out.min_y = bmp.height;
    std::array<bool, 256> seen_alpha{};
    for (std::uint32_t y = 0; y < bmp.height; ++y) {
        for (std::uint32_t x = 0; x < bmp.width; ++x) {
            const std::size_t off = (static_cast<std::size_t>(y) * bmp.width + x) * 4ULL;
            const std::uint8_t r = bmp.rgba[off + 0];
            const std::uint8_t g = bmp.rgba[off + 1];
            const std::uint8_t b = bmp.rgba[off + 2];
            const std::uint8_t a = bmp.rgba[off + 3];
            // White premultiplied grayscale text must have identical RGB == A (zero LCD RGB fringe).
            EXPECT(r == g && g == b && b == a);
            if (!seen_alpha[a]) {
                seen_alpha[a] = true;
                ++out.uniq_alpha_levels;
            }
            if (a > 0U) {
                out.has_ink = true;
                out.min_x = std::min(out.min_x, x);
                out.max_x = std::max(out.max_x, x);
                out.min_y = std::min(out.min_y, y);
                out.max_y = std::max(out.max_y, y);
                out.weighted_x_sum += static_cast<double>(x) * static_cast<double>(a);
                out.alpha_sum += static_cast<double>(a);
            }
        }
    }
    return out;
}

void TestContrastLutMonotonicityAndBounds() {
    for (float sz : {12.0f, 16.0f, 24.0f, 32.0f}) {
        EXPECT(nemc::thunk::ApplyFontCoverageContrast(0U, sz) == 0U);
        EXPECT(nemc::thunk::ApplyFontCoverageContrast(255U, sz) == 255U);
        std::uint8_t prev = 0U;
        for (std::uint32_t c = 0; c <= 255U; ++c) {
            const std::uint8_t v = nemc::thunk::ApplyFontCoverageContrast(static_cast<std::uint8_t>(c), sz);
            EXPECT(v >= prev);
            prev = v;
        }
        EXPECT(nemc::thunk::ApplyFontCoverageContrast(64U, sz) > 64U);
        EXPECT(nemc::thunk::ApplyFontCoverageContrast(128U, sz) > 128U);
    }
    for (std::uint32_t c = 0; c <= 255U; ++c) {
        EXPECT(nemc::thunk::ApplyFontCoverageContrast(static_cast<std::uint8_t>(c), 48.0f) ==
               static_cast<std::uint8_t>(c));
    }
}

void VerifyRasterizerQuality(const nemc::thunk::IFontRasterizer& r) {
    const bool has_cjk = HostHasModernCjkOutlineFont();
    const bool is_dwrite = (r.BackendName() == "Win32DirectWrite");

    // 1. Symmetric glyphs must have pure grayscale channels and balanced horizontal ink symmetry.
    constexpr std::array<std::uint32_t, 4> kSymmetricCps = {'H', 'I', 'O', 0x4E2DU /*中*/};
    for (float sz : {16.0f, 24.0f, 32.0f}) {
        for (std::uint32_t cp : kSymmetricCps) {
            const bool is_cjk = (cp >= 0x4E00U);
            const auto bmp = r.RasterizeCodepoint(cp, sz);
            const InkBounds ink = MeasureInkAndVerifyPureGrayscale(bmp);
            if (!is_cjk || has_cjk) {
                EXPECT(ink.has_ink);
                // Smooth 8-bit grayscale AA on curved glyphs (GDI obeys TrueType gasp <= 17ppem on Latin faces).
                if (cp == 'O' && (is_dwrite || sz >= 20.0f)) EXPECT(ink.uniq_alpha_levels >= 4U);
                const double com_x = ink.weighted_x_sum / ink.alpha_sum;
                const double mid_x = 0.5 * static_cast<double>(ink.min_x + ink.max_x);
                EXPECT(std::abs(com_x - mid_x) <= 0.55);
            }
        }
    }

    // 2. Tight Android StaticLayout(includePad=false) metrics: no WinAscent bloat, uniform height.
    constexpr std::array<std::uint32_t, 7> kCjkAndAscii = {
        'A', 'g', 0x6211U /*我*/, 0x7684U /*的*/, 0x4E16U /*世*/, 0x754CU /*界*/, 0x4E00U /*一*/,
    };
    for (float sz : {16.0f, 20.0f, 24.0f, 32.0f}) {
        const auto ref = r.RasterizeCodepoint('A', sz);
        const std::uint32_t min_h = static_cast<std::uint32_t>(std::floor(sz * 0.95f));
        const std::uint32_t max_h = static_cast<std::uint32_t>(std::ceil(sz * 1.25f)) + 1U;
        EXPECT(ref.height >= min_h && ref.height <= max_h);
        for (std::uint32_t cp : kCjkAndAscii) {
            const bool is_cjk = (cp >= 0x4E00U);
            const auto bmp = r.RasterizeCodepoint(cp, sz);
            const InkBounds ink = MeasureInkAndVerifyPureGrayscale(bmp);
            if (!is_cjk || has_cjk) EXPECT(ink.has_ink);
            if ((cp == 'g' && (is_dwrite || sz >= 20.0f)) || (cp == 0x6211U && has_cjk)) {
                EXPECT(ink.uniq_alpha_levels >= 4U);
            }
            EXPECT(bmp.height == ref.height);
            EXPECT(bmp.width >= 1U && bmp.width <= static_cast<std::uint32_t>(std::ceil(sz * 1.5f)) + 2U);
        }
        const auto space = r.RasterizeCodepoint(' ', sz);
        const InkBounds space_ink = MeasureInkAndVerifyPureGrayscale(space);
        EXPECT(!space_ink.has_ink);
        EXPECT(space.width > 0U && space.height == ref.height);
    }

    // 2b. Verify explicit fallback faces (en-US Windows Server 2022 without Microsoft YaHei UI).
    for (const char* face : {"Segoe UI", "Arial", "NonExistentFont_CI_Probe"}) {
        for (float sz : {16.0f, 20.0f, 24.0f, 32.0f}) {
            const std::uint32_t min_h = static_cast<std::uint32_t>(std::floor(sz * 0.95f));
            const std::uint32_t max_h = static_cast<std::uint32_t>(std::ceil(sz * 1.25f)) + 1U;
            std::uint32_t ref_h = 0;
            for (const char ch : {'A', 'g', 'H', 'I', 'O'}) {
                nemc::thunk::FontRasterizeRequest fb{};
                fb.text.assign(1U, ch);
                fb.font_name = face;
                fb.font_size = sz;
                fb.tight_glyph_metrics = true;
                const auto fb_bmp = r.Rasterize(fb);
                const InkBounds fb_ink = MeasureInkAndVerifyPureGrayscale(fb_bmp);
                if (ref_h == 0) {
                    ref_h = fb_bmp.height;
                    EXPECT(ref_h >= min_h && ref_h <= max_h);
                }
                EXPECT(fb_bmp.height == ref_h && fb_ink.has_ink);
                if ((ch == 'O' || ch == 'g') && (is_dwrite || sz >= 20.0f)) {
                    EXPECT(fb_ink.uniq_alpha_levels >= 4U);
                }
                if (ch == 'H' || ch == 'I' || ch == 'O') {
                    const double com_x = fb_ink.weighted_x_sum / fb_ink.alpha_sum;
                    const double mid_x = 0.5 * static_cast<double>(fb_ink.min_x + fb_ink.max_x);
                    EXPECT(std::abs(com_x - mid_x) <= 0.55);
                }
            }
        }
    }

    // 3. Multi-glyph Measure / Rasterize consistency, stroke dilation, and Y-flip.
    nemc::thunk::FontRasterizeRequest req{};
    req.text = "Hello \xE6\x88\x91\xE7\x9A\x84\xE4\xB8\x96\xE7\x95\x8C 720p";
    req.font_size = 22.0f;
    req.premultiply_alpha = true;
    std::uint32_t mw = 0, mh = 0;
    r.Measure(req, mw, mh);
    const auto bmp = r.Rasterize(req);
    EXPECT(bmp.width == mw && bmp.height == mh);
    EXPECT(MeasureInkAndVerifyPureGrayscale(bmp).has_ink);

    req.flip_y = true;
    const auto flipped = r.Rasterize(req);
    EXPECT(flipped.width == bmp.width && flipped.height == bmp.height);
    for (std::uint32_t y = 0; y < bmp.height; ++y) {
        const std::size_t row_bytes = static_cast<std::size_t>(bmp.width) * 4ULL;
        const std::uint8_t* a = bmp.rgba.data() + static_cast<std::size_t>(y) * row_bytes;
        const std::uint8_t* b = flipped.rgba.data() + static_cast<std::size_t>(bmp.height - 1U - y) * row_bytes;
        EXPECT(std::equal(a, a + row_bytes, b));
    }

    nemc::thunk::FontRasterizeRequest stroked = req;
    stroked.flip_y = false;
    stroked.stroke_enabled = true;
    stroked.stroke_size = 2.0f;
    stroked.stroke_r = 0;
    stroked.stroke_g = 0;
    stroked.stroke_b = 0;
    stroked.stroke_a = 255;
    const auto sbmp = r.Rasterize(stroked);
    EXPECT(sbmp.width > bmp.width && sbmp.height > bmp.height);
    EXPECT(sbmp.rgba.size() == static_cast<std::size_t>(sbmp.width) * sbmp.height * 4ULL);
}

void TestWin32DirectWriteAndGdiGrayscaleRasterizers() {
    auto host = nemc::thunk::CreateHostFontRasterizer();
    EXPECT(host != nullptr);
#ifdef _WIN32
    EXPECT(host->BackendName() == "Win32DirectWrite");
    VerifyRasterizerQuality(*host);

    auto gdi = nemc::thunk::CreateWin32GdiFontRasterizer();
    EXPECT(gdi != nullptr);
    EXPECT(gdi->BackendName() == "Win32GDI");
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

void TestGenericFontCacheAndGlyphLruEviction() {
    auto host = nemc::thunk::CreateHostFontRasterizer();
    EXPECT(host != nullptr);

    // 1. Generic family-name cache hit, case/path/ext normalization, and negative-cache fallback.
    auto raster = [&](const char* font_name, const char* text, bool tight = true) {
        nemc::thunk::FontRasterizeRequest req{};
        req.font_name = font_name;
        req.text = text;
        req.font_size = 24.0f;
        req.tight_glyph_metrics = tight;
        return host->Rasterize(req);
    };
    const auto arial_a = raster("Arial", "A");
    const auto arial_mixed = raster("aRiAl", "A");
    const auto arial_path = raster("assets/fonts/Arial.TTF", "A");
    EXPECT(arial_a.width == arial_mixed.width && arial_a.height == arial_mixed.height &&
           arial_a.rgba == arial_mixed.rgba && arial_a.rgba == arial_path.rgba);

    const auto def_sans = raster("", "Q");
    EXPECT(def_sans.rgba == raster("sans-serif", "Q").rgba);
    EXPECT(def_sans.rgba == raster("SyntheticUnknownModFont_001.ttf", "Q").rgba);
    EXPECT(def_sans.rgba == raster("SyntheticUnknownModFont_001.ttf", "Q").rgba);
    for (const char* css : {"serif", "monospace", "default"}) {
        EXPECT(MeasureInkAndVerifyPureGrayscale(raster(css, "M")).has_ink);
    }

    // Direct IDWriteFontFace fast path must fall back to layout when primary face lacks a CJK glyph.
    if (HostHasModernCjkOutlineFont()) {
        EXPECT(MeasureInkAndVerifyPureGrayscale(raster("Arial", "\xE4\xB8\xAD", true)).has_ink);
    }
    auto headless = nemc::thunk::CreateHeadlessFontRasterizer();
    EXPECT(headless != nullptr && headless->RasterizeCodepoint('A', 16.0f).width > 0U);

    // 2. 8 MiB glyph LRU hit + byte-budget eviction stress (> 9 MiB total) + thread safety.
    auto make_box_req = [](int idx) {
        nemc::thunk::FontRasterizeRequest req{};
        req.text = "LRU_ENTRY_" + std::to_string(idx);
        req.font_size = 20.0f;
        req.max_width = 256;
        req.max_height = 64; // 64 KiB RGBA8888 per entry
        return req;
    };
    const auto first_before = host->Rasterize(make_box_req(0));
    EXPECT(first_before.width == 256U && first_before.height == 64U &&
           first_before.rgba == host->Rasterize(make_box_req(0)).rgba);
    for (int i = 1; i < 150; ++i) { // 150 * 64 KiB = 9.375 MiB > 8 MiB LRU ceiling
        EXPECT(host->Rasterize(make_box_req(i)).width == 256U);
    }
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

void TestVfsFourShardRetentionPoolReuseAndInflate() {
    const auto tmp_big = std::filesystem::temp_directory_path() / "nemc_test_vfs_64m_lru.zip";
    const auto tmp_def = std::filesystem::temp_directory_path() / "nemc_test_vfs_deflate.zip";
    struct Cleanup {
        std::filesystem::path a, b;
        ~Cleanup() { std::error_code ec; std::filesystem::remove(a, ec); std::filesystem::remove(b, ec); }
    } cleanup{tmp_big, tmp_def};
    auto write_bin = [](const std::filesystem::path& p, const std::vector<std::uint8_t>& d) {
        std::ofstream ofs(p, std::ios::binary);
        ofs.write(reinterpret_cast<const char*>(d.data()), static_cast<std::streamsize>(d.size()));
    };

    // 1. AssetLruCache 4-shard 64 MiB post-HUD retention (16 MiB/shard, zero 1 MiB cliff thrash).
    const std::string blob_a(3ULL * 1024 * 1024, 'A');
    const std::string blob_b(6ULL * 1024 * 1024, '\x3C');
    write_bin(tmp_big, nemc::test_fixtures::BuildSyntheticStoredZip({
        {"assets/ui/atlas_a.astc", blob_a}, {"assets/ui/mid6m.bin", blob_b},
    }));

    nemc::byob::ApkAssetStore store;
    EXPECT(store.Open(tmp_big).ok());
    store.TrimAfterHud();
    EXPECT(store.cache_max_bytes() == nemc::byob::ApkAssetStore::kPostHudCacheMaxBytes &&
           store.cache_max_bytes() == 64ULL * 1024 * 1024);
    auto r1 = store.ReadAssetShared("ui/atlas_a.astc");
    auto r2 = store.ReadAssetShared("ui/mid6m.bin");
    EXPECT(r1.ok() && r2.ok() && r1.value()->size() == blob_a.size() && r2.value()->size() == blob_b.size());
    const std::uint64_t hits_before = store.cache_hits();
    auto r1_hit = store.ReadAssetShared("ui/atlas_a.astc");
    auto r2_hit = store.ReadAssetShared("ui/mid6m.bin");
    EXPECT(r1_hit.ok() && r2_hit.ok() && store.cache_hits() >= hits_before + 2U);
    EXPECT(r1_hit.value().get() == r1.value().get() && r2_hit.value().get() == r2.value().get());

    // 2. InflateRaw zero-fill-free correctness: stored block + fixed Huffman + RLE + overlap + copy.
    std::vector<std::uint8_t> raw_def;
    std::uint32_t bbuf = 0;
    int bcnt = 0;
    auto put_lsb = [&](std::uint32_t v, int n) {
        for (int i = 0; i < n; ++i) {
            bbuf |= ((v >> i) & 1U) << bcnt++;
            if (bcnt == 8) { raw_def.push_back(static_cast<std::uint8_t>(bbuf)); bbuf = 0; bcnt = 0; }
        }
    };
    auto put_msb = [&](std::uint32_t v, int n) { for (int i = n - 1; i >= 0; --i) put_lsb((v >> i) & 1U, 1); };
    auto align = [&]() { if (bcnt > 0) { raw_def.push_back(static_cast<std::uint8_t>(bbuf)); bbuf = 0; bcnt = 0; } };
    put_lsb(0, 3); align(); // Block 1: non-final stored "ABCD"
    put_lsb(4, 16); put_lsb(static_cast<std::uint16_t>(~4U), 16);
    for (char c : std::string_view("ABCD")) raw_def.push_back(static_cast<std::uint8_t>(c));
    put_lsb(3, 3); // Block 2: final fixed Huffman (bfinal=1, btype=1)
    put_msb(48U + static_cast<std::uint32_t>('X'), 8);
    put_msb(4U, 7); put_msb(0U, 5); // len=6, dist=1 -> "XXXXXX"
    for (char c : std::string_view("123")) put_msb(48U + static_cast<std::uint32_t>(c), 8);
    put_msb(8U, 7); put_msb(2U, 5); // len=10, dist=3 -> "1231231231"
    put_msb(4U, 7); put_msb(6U, 5); put_lsb(1U, 2); // len=6, dist=10 -> "123123"
    put_msb(0U, 7); align();
    const std::string expected = "ABCDXXXXXXX1231231231231123123";
    const std::string entry_name = "assets/pack/stream.dat";
    auto def_zip = nemc::test_fixtures::BuildSyntheticStoredZip({
        {entry_name, std::string(reinterpret_cast<const char*>(raw_def.data()), raw_def.size())},
    });
    const auto crc = nemc::byob::ApkExtractor::ComputeCrc32(
        reinterpret_cast<const std::uint8_t*>(expected.data()), expected.size());
    const auto usz = static_cast<std::uint32_t>(expected.size());
    const std::size_t cd_off = 30U + entry_name.size() + raw_def.size();
    nemc::test_fixtures::WriteLE<std::uint16_t>(def_zip, 8U, 8U);
    nemc::test_fixtures::WriteLE<std::uint32_t>(def_zip, 14U, crc);
    nemc::test_fixtures::WriteLE<std::uint32_t>(def_zip, 22U, usz);
    nemc::test_fixtures::WriteLE<std::uint16_t>(def_zip, cd_off + 10U, 8U);
    nemc::test_fixtures::WriteLE<std::uint32_t>(def_zip, cd_off + 16U, crc);
    nemc::test_fixtures::WriteLE<std::uint32_t>(def_zip, cd_off + 24U, usz);
    write_bin(tmp_def, def_zip);
    nemc::byob::ApkAssetStore def_store;
    EXPECT(def_store.Open(tmp_def).ok());
    auto inf = def_store.ReadAsset("pack/stream.dat");
    EXPECT(inf.ok() && std::string(inf.value().begin(), inf.value().end()) == expected);

    // 3. 16 MiB AAsset reusable pool reuses a 6 MiB slot across close/reopen & releases on shutdown.
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::GuestAddr reused_va = 0;
    {
        nemc::thunk::ThunkTable thunks(arena);
        EXPECT(thunks.Initialize().ok());
        nemc::thunk::RegisterAndroidAndGraphicsShims(thunks, nemc::thunk::AndroidShimConfig{.asset_provider = &store});
        EXPECT(thunks.Seal().ok());
        auto path_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
        EXPECT(path_reg.ok() && arena.WriteBytes(path_reg.value(), "ui/mid6m.bin", 13));
        auto call = [&](const char* sym, std::uint64_t x0, std::uint64_t x1 = 0, std::uint64_t x2 = 0) {
            nemc::thunk::GuestCpuState st{};
            st.x[0] = x0; st.x[1] = x1; st.x[2] = x2;
            EXPECT(thunks.Dispatch(thunks.FindThunkId(sym), st));
            return st.x[0];
        };
        const nemc::GuestAddr a1 = call("AAssetManager_open", 0, path_reg.value(), 0);
        const nemc::GuestAddr va1 = call("AAsset_getBuffer", a1);
        EXPECT(a1 != 0 && va1 != 0 && arena.IsCommitted(va1, 6ULL * 1024 * 1024));
        std::uint8_t probe = 0;
        EXPECT(arena.ReadBytes(va1 + 5ULL * 1024 * 1024, &probe, 1) && probe == 0x3CU);
        EXPECT(call("AAsset_close", a1) == 0ULL);
        const nemc::GuestAddr a2 = call("AAssetManager_open", 0, path_reg.value(), 0);
        const nemc::GuestAddr va2 = call("AAsset_getBuffer", a2);
        EXPECT(a2 != 0 && va2 == va1 && call("AAsset_close", a2) == 0ULL);
        reused_va = va1;
    }
    EXPECT(reused_va != 0 && !arena.IsCommitted(reused_va, 6ULL * 1024 * 1024));
}

} // namespace

void RunM13FontTests() {
    TestContrastLutMonotonicityAndBounds();
    TestWin32DirectWriteAndGdiGrayscaleRasterizers();
    TestGraphicsBackendUiFontMipmapToggle();
    TestGenericFontCacheAndGlyphLruEviction();
    TestVfsFourShardRetentionPoolReuseAndInflate();
}
