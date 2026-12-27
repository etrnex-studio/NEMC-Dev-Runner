// SPDX-License-Identifier: Apache-2.0
// Tests M12 Tier-2 & Spike-Eliminator invariants: SharedCodeCache, BC7 fast/full, ASTC v2 cache,
// ShaderBinaryCache preload_complete_ skip-stat, glUniform4fv(count=4) ring drain & spike telemetry.
#include "test_fixtures.hpp"
#include "test_harness.hpp"
#include "nemc/byob/apk_asset_store.hpp"
#include "nemc/jit/cpu_backend.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/android_ndk_shim.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/gl_shadow_state.hpp"
#include "nemc/thunk/graphics_backend.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <array>
#include <bit>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

namespace {

void TestSilentAudioVirtualOverride() {
    const auto tmp_zip = std::filesystem::temp_directory_path() / "nemc_m12_silent_audio.zip";
    struct Cleanup { std::filesystem::path p; ~Cleanup() { std::error_code ec; std::filesystem::remove(p, ec); } } cl{tmp_zip};

    const auto zip_bytes = nemc::test_fixtures::BuildSyntheticStoredZip({
        {"assets/sounds/sound_definitions.json", "{\"mob.cow\":{\"sounds\":[\"cow1\"]}}"},
        {"assets/sounds/cow1.ogg", "OggS_FAKE_AUDIO_PAYLOAD_123456"},
        {"assets/sounds/music.fsb", "FSB5_FAKE_BANK_PAYLOAD_123456"},
        {"assets/ui/hud_screen.json", "{\"namespace\":\"hud\"}"},
    });
    { std::ofstream ofs(tmp_zip, std::ios::binary); ofs.write(reinterpret_cast<const char*>(zip_bytes.data()), static_cast<std::streamsize>(zip_bytes.size())); }

    nemc::byob::ApkAssetStore store;
    EXPECT(store.Open(tmp_zip).ok() && !store.silent_audio());
    EXPECT(store.GetAssetSize("sounds/cow1.ogg").value_or(0) > 10U);
    auto orig_def = store.ReadAsset("sounds/sound_definitions.json");
    EXPECT(orig_def.ok() && orig_def.value().size() > 10U);

    store.SetSilentAudio(true);
    EXPECT(store.silent_audio() && store.GetAssetSize("sounds/sound_definitions.json").value_or(99) == 2U);
    auto sil_def = store.ReadAsset("sounds/sound_definitions.json");
    EXPECT(sil_def.ok() && std::string(sil_def.value().begin(), sil_def.value().end()) == "{}");
    EXPECT(store.GetAssetSize("sounds/cow1.ogg").value_or(99) == 0U);
    auto sil_ogg = store.ReadAsset("sounds/cow1.ogg");
    auto sil_fsb = store.ReadAsset("sounds/music.fsb");
    auto hud = store.ReadAsset("ui/hud_screen.json");
    EXPECT(sil_ogg.ok() && sil_ogg.value().empty() && sil_fsb.ok() && sil_fsb.value().empty());
    EXPECT(hud.ok() && std::string(hud.value().begin(), hud.value().end()) == "{\"namespace\":\"hud\"}");
    EXPECT(store.silent_audio_overrides() >= 3U);
}

#ifdef NEMC_HAS_DYNARMIC
std::vector<std::uint32_t> BuildHotSharedTestRoutine(std::int32_t bl_helper_words) {
    const std::uint32_t bl_enc = 0x94000000U | (static_cast<std::uint32_t>(bl_helper_words) & 0x03FFFFFFU);
    return {
        0xA9BE7BFDU, 0xA90153F3U, 0xAA0003F3U, 0xD2800014U,
        0xB4000173U, 0xF240027FU, 0x54000060U, 0x91000694U,
        0x14000002U, 0x91000A94U, 0xAA1303E0U, bl_enc,
        0x8B000294U, 0xD1000673U, 0x17FFFFF6U, 0xAA1403E0U,
        0xA94153F3U, 0xA8C27BFDU, 0xD65F03C0U, 0x91000C00U, 0xD65F03C0U,
    };
}

std::uint64_t ExpectedHotSum(std::uint64_t n) {
    std::uint64_t acc = 0;
    for (std::uint64_t i = n; i > 0; --i) acc += (((i & 1ULL) != 0ULL) ? 1ULL : 2ULL) + (i + 3ULL);
    return acc;
}

void TestSharedCodeCacheMultiThreadAndPersistence() {
    const auto tmp_dir = std::filesystem::temp_directory_path() / "nemc_m12_jit_cache_test";
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
    struct Cleanup { std::filesystem::path d; ~Cleanup() { std::error_code e; std::filesystem::remove_all(d, e); } } cl{tmp_dir};

    const auto insns = BuildHotSharedTestRoutine(8);
    const std::uint64_t kIters = 2000ULL, kExpected = ExpectedHotSum(kIters);

    {
        nemc::mem::FastmemArena arena;
        EXPECT(arena.Initialize(256ULL * 1024 * 1024).ok());
        nemc::thunk::ThunkTable thunks(arena);
        EXPECT(thunks.Initialize().ok());
        nemc::thunk::RegisterBionicShims(thunks);
        const nemc::GuestAddr svc_va = thunks.RegisterFast(
            "m12_t2_add7", "libm12t2.so",
            [](void*, nemc::thunk::GuestCpuState& st) { st.x[0] = st.x[0] + 7ULL; }, nullptr, false, 1);
        EXPECT(svc_va != 0 && thunks.Seal().ok());

        auto code = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
        EXPECT(code.ok() && arena.WriteBytes(code.value(), insns.data(), insns.size() * 4U));
        EXPECT(arena.Protect(code.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());

        auto cpu = nemc::jit::CreateCpuBackend({});
        nemc::jit::CpuBackendConfig cfg{};
        cfg.enable_cycle_counting = false; cfg.enable_shared_code_cache = true;
        cfg.shared_code_cache_bytes = 64ULL * 1024 * 1024; cfg.shared_region_bytes = 8ULL * 1024 * 1024;
        cfg.shared_max_blocks = 65536U; cfg.shared_worker_count = 2; cfg.jit_cache_dir = tmp_dir;
        cfg.call_timeout_ms = 5000; cfg.worker_timeout_ms = 5000;
        EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
        cpu->RegisterCodeImage("m12_t2_hot_img", code.value(), nemc::kPageSize16K);
        cpu->RestoreCodeCachePersistence();

        auto stack = arena.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize64K, nemc::mem::Prot::RW);
        auto tls = nemc::thunk::AllocateBionicTls(arena);
        EXPECT(stack.ok() && tls.ok());
        const nemc::GuestAddr sp = nemc::AlignDown(stack.value() + nemc::kPageSize64K - 64ULL, 16ULL);
        auto svc_res = cpu->CallGuestFunction(svc_va, sp, tls.value().tpidr_el0, 35ULL);
        EXPECT(svc_res.ok() && svc_res.value() == 42ULL);

        std::vector<std::uint64_t> handles;
        for (int i = 0; i < 12; ++i) {
            auto spw = cpu->SpawnThread({.start_routine = code.value(), .arg = kIters, .stack_size = 512ULL * 1024});
            EXPECT(spw.ok());
            handles.push_back(spw.value().thread_handle);
        }
        for (const auto h : handles) { auto jr = cpu->JoinThread(h); EXPECT(jr.ok() && jr.value() == kExpected); }
        cpu->FlushCodeCachePersistence();
        const auto sc_stats = cpu->GetSharedCacheStats();
#ifdef NEMC_HAS_SHARED_CODE_CACHE
        EXPECT(sc_stats.enabled && sc_stats.persistence_failures == 0U && sc_stats.dropped_jobs == 0U);
#else
        (void)sc_stats;
#endif
    }

    {
        nemc::mem::FastmemArena arena2;
        EXPECT(arena2.Initialize(256ULL * 1024 * 1024).ok());
        nemc::thunk::ThunkTable thunks2(arena2);
        EXPECT(thunks2.Initialize().ok());
        nemc::thunk::RegisterBionicShims(thunks2);
        EXPECT(thunks2.Seal().ok());

        auto code2 = arena2.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
        EXPECT(code2.ok() && arena2.WriteBytes(code2.value(), insns.data(), insns.size() * 4U));
        EXPECT(arena2.Protect(code2.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());
        auto stack2 = arena2.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize64K, nemc::mem::Prot::RW);
        auto tls2 = nemc::thunk::AllocateBionicTls(arena2);
        EXPECT(stack2.ok() && tls2.ok());
        const nemc::GuestAddr sp2 = nemc::AlignDown(stack2.value() + nemc::kPageSize64K - 64ULL, 16ULL);

        auto cpu2 = nemc::jit::CreateCpuBackend({});
        nemc::jit::CpuBackendConfig cfg2{};
        cfg2.enable_cycle_counting = false; cfg2.enable_shared_code_cache = true;
        cfg2.shared_code_cache_bytes = 64ULL * 1024 * 1024; cfg2.shared_region_bytes = 8ULL * 1024 * 1024;
        cfg2.shared_max_blocks = 65536U; cfg2.shared_worker_count = 2; cfg2.jit_cache_dir = tmp_dir; cfg2.call_timeout_ms = 5000;
        EXPECT(cpu2->Initialize(arena2, thunks2, cfg2).ok());
        cpu2->RegisterCodeImage("m12_t2_hot_img", code2.value(), nemc::kPageSize16K);
        cpu2->RestoreCodeCachePersistence();
        auto r2 = cpu2->CallGuestFunction(code2.value(), sp2, tls2.value().tpidr_el0, kIters);
        EXPECT(r2.ok() && r2.value() == kExpected && cpu2->GetSharedCacheStats().persistence_failures == 0U);

        nemc::jit::CpuBackendConfig cfg_priv{};
        cfg_priv.enable_cycle_counting = false; cfg_priv.enable_shared_code_cache = false; cfg_priv.call_timeout_ms = 5000;
        EXPECT(cpu2->Initialize(arena2, thunks2, cfg_priv).ok() && !cpu2->GetSharedCacheStats().enabled);
        auto r3 = cpu2->CallGuestFunction(code2.value(), sp2, tls2.value().tpidr_el0, 200ULL);
        EXPECT(r3.ok() && r3.value() == ExpectedHotSum(200ULL));
    }
}

void TestHybridDirectIrAndLockFreeShardedCas() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(256ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());

    const std::array<std::uint32_t, 10> cas_insns = {
        0xD280FA01U, 0xB40000E1U, 0x885FFC02U, 0x11000442U, 0x8803FC02U,
        0x35FFFFA3U, 0xD1000421U, 0x17FFFFFAU, 0xD2800000U, 0xD65F03C0U,
    };
    auto code = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    auto data = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(code.ok() && data.ok() && arena.WriteBytes(code.value(), cas_insns.data(), cas_insns.size() * 4U));
    EXPECT(arena.Protect(code.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());
    const std::uint32_t zero = 0;
    EXPECT(arena.WriteBytes(data.value(), &zero, sizeof(zero)));

    auto cpu = nemc::jit::CreateCpuBackend({});
    nemc::jit::CpuBackendConfig cfg{};
    cfg.enable_cycle_counting = false; cfg.enable_shared_code_cache = true; cfg.enable_fastmem_exclusive_access = true;
    cfg.shared_code_cache_bytes = 64ULL * 1024 * 1024; cfg.shared_region_bytes = 8ULL * 1024 * 1024;
    cfg.shared_max_blocks = 65536U; cfg.shared_worker_count = 2; cfg.worker_timeout_ms = 5000;
    cfg.gl_shadow_guest_va = data.value() + 0x1000ULL;
    EXPECT(cpu->Initialize(arena, thunks, cfg).ok());

    std::vector<std::uint64_t> handles;
    for (int i = 0; i < 8; ++i) {
        auto spw = cpu->SpawnThread({.start_routine = code.value(), .arg = data.value(), .stack_size = 512ULL * 1024});
        EXPECT(spw.ok());
        handles.push_back(spw.value().thread_handle);
    }
    for (const auto h : handles) { auto jr = cpu->JoinThread(h); EXPECT(jr.ok() && jr.value() == 0ULL); }
    std::uint32_t final_count = 0;
    EXPECT(arena.ReadBytes(data.value(), &final_count, sizeof(final_count)) && final_count == 16000U);
}
#endif

void TestSnprintfLargeCapAndEdgeBounds() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());

    auto buf = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(buf.ok());
    const nemc::GuestAddr fmt_va = buf.value() + 0x100, arg_va = buf.value() + 0x200;
    const nemc::GuestAddr dst_va = buf.value() + nemc::kPageSize16K - 32ULL;
    const char* fmt = "chunk_%d_%s";
    const char* sarg = "ok";
    EXPECT(arena.WriteBytes(fmt_va, fmt, std::strlen(fmt) + 1) && arena.WriteBytes(arg_va, sarg, std::strlen(sarg) + 1));
    std::array<std::uint8_t, 16> poison; poison.fill(0xAAU);
    EXPECT(arena.WriteBytes(dst_va, poison.data(), poison.size()));

    const auto id = thunks.FindThunkId("snprintf");
    EXPECT(id != 0);
    nemc::thunk::GuestCpuState st{};
    st.x[0] = dst_va; st.x[1] = 0x7FFFFFFFULL; st.x[2] = fmt_va; st.x[3] = 42ULL; st.x[4] = arg_va;
    EXPECT(thunks.Dispatch(id, st) && st.x[0] == 11ULL);
    char out[16]{};
    EXPECT(arena.ReadBytes(dst_va, out, 12) && std::strcmp(out, "chunk_42_ok") == 0);
}

void TestBc7EncoderAndAstcDiskCacheV2() {
    std::vector<std::uint8_t> grad(16U * 16U * 4U);
    for (int y = 0; y < 16; ++y) {
        for (int x = 0; x < 16; ++x) {
            const std::size_t off = static_cast<std::size_t>(y * 16 + x) * 4U;
            const int t = x * 2 + y * 2;
            grad[off] = static_cast<std::uint8_t>(20 + t); grad[off + 1] = static_cast<std::uint8_t>(22 + t);
            grad[off + 2] = static_cast<std::uint8_t>(28 + t); grad[off + 3] = static_cast<std::uint8_t>(180 + t);
        }
    }
    std::vector<std::uint8_t> bc7;
    nemc::thunk::Bc7EncodeMetrics m{};
    EXPECT(nemc::thunk::EncodeAndVerifyRgba8ToBc7(16, 16, grad.data(), bc7, &m));
    EXPECT(m.bc7_bytes == 256U && m.psnr_rgb_db >= 45.0 && m.psnr_rgba_db >= 45.0 && m.max_abs_err <= 3U);

    // Mode-6-only fast encoder PSNR & speed check on 64x64 opaque high-contrast image.
    std::vector<std::uint8_t> hi64(64U * 64U * 4U, 255U);
    for (int y = 0; y < 64; ++y) {
        for (int x = 0; x < 64; ++x) {
            const std::size_t off = static_cast<std::size_t>(y * 64 + x) * 4U;
            const bool hi = ((x & 7) + (y & 7)) >= 7;
            hi64[off] = static_cast<std::uint8_t>(hi ? (210 + (x & 31)) : (15 + (y & 31)));
            hi64[off + 1] = static_cast<std::uint8_t>(hi ? (170 + (y & 31)) : (30 + (x & 31)));
            hi64[off + 2] = static_cast<std::uint8_t>(hi ? 40 : 210);
        }
    }
    std::vector<std::uint8_t> bc7_fast;
    nemc::thunk::Bc7EncodeMetrics m_full{}, m_fast{};
    EXPECT(nemc::thunk::EncodeAndVerifyRgba8ToBc7(64, 64, hi64.data(), bc7, &m_full) && m_full.psnr_rgb_db >= 40.0);
    EXPECT(nemc::thunk::EncodeAndVerifyRgba8ToBc7Fast(64, 64, hi64.data(), bc7_fast, &m_fast));
    EXPECT(m_fast.bc7_bytes == 4096U && m_fast.psnr_rgb_db >= 28.0);
    EXPECT(nemc::thunk::EncodeAndVerifyRgba8ToBc7Fast(16, 16, grad.data(), bc7_fast, &m_fast) && m_fast.psnr_rgba_db >= 45.0);
    // 4 non-collinear RGB quadrants inside one 4x4 block: full uses Mode 1 (2 subsets), Fast stays Mode 6.
    std::vector<std::uint8_t> quad4(4U * 4U * 4U, 255U);
    for (int y = 0; y < 4; ++y) {
        for (int x = 0; x < 4; ++x) {
            const std::size_t off = static_cast<std::size_t>(y * 4 + x) * 4U;
            const bool rx = (x >= 2), by = (y >= 2);
            quad4[off] = (!rx && !by) || (rx && by) ? 240U : 20U;
            quad4[off + 1] = rx ? 240U : 20U;
            quad4[off + 2] = (!rx && by) ? 240U : 20U;
        }
    }
    EXPECT(nemc::thunk::EncodeAndVerifyRgba8ToBc7(4, 4, quad4.data(), bc7, &m_full) && (bc7[0] & 0x03U) == 0x02U);
    EXPECT(nemc::thunk::EncodeAndVerifyRgba8ToBc7Fast(4, 4, quad4.data(), bc7_fast, &m_fast) && (bc7_fast[0] & 0x7FU) == 0x40U);
    EXPECT(bc7_fast != bc7 && m_full.psnr_rgb_db > m_fast.psnr_rgb_db);

    for (const auto [ew, eh] : std::array<std::pair<int, int>, 3>{{{1, 1}, {3, 5}, {13, 7}}}) {
        std::vector<std::uint8_t> edge(static_cast<std::size_t>(ew * eh) * 4U);
        for (int y = 0; y < eh; ++y) {
            for (int x = 0; x < ew; ++x) {
                const std::size_t off = static_cast<std::size_t>(y * ew + x) * 4U;
                const int t = x * 5 + y * 7;
                edge[off] = static_cast<std::uint8_t>(40 + t); edge[off + 1] = static_cast<std::uint8_t>(60 + t);
                edge[off + 2] = static_cast<std::uint8_t>(80 + t); edge[off + 3] = static_cast<std::uint8_t>(200 + t / 4);
            }
        }
        const std::size_t exp_bytes = static_cast<std::size_t>(((ew + 3) / 4) * ((eh + 3) / 4) * 16);
        EXPECT(nemc::thunk::EncodeAndVerifyRgba8ToBc7(ew, eh, edge.data(), bc7, &m) && m.bc7_bytes == exp_bytes && m.psnr_rgba_db >= 42.0);
    }

    const auto tmp_dir = std::filesystem::temp_directory_path() / "nemc_m12_astc_bc7_v2_test";
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
    struct Cleanup { std::filesystem::path d; ~Cleanup() { std::error_code e; std::filesystem::remove_all(d, e); } } cl{tmp_dir};

    EXPECT(nemc::thunk::AstcDiskCacheV2StoreAsyncAndFlush(tmp_dir, 0x1122ULL, 0x3344ULL, 0x93B4U, 16, 16, 144, grad));
    EXPECT(nemc::thunk::AstcDiskCacheV2StoreAsyncAndFlush(tmp_dir, 0x5566ULL, 0x7788ULL, 0x93D4U, 16, 16, 144, grad));
    std::vector<std::uint8_t> loaded_unorm, loaded_srgb;
    std::uint32_t gl_unorm = 0, gl_srgb = 0;
    bool mmap_unorm = false, mmap_srgb = false;
    EXPECT(nemc::thunk::AstcDiskCacheV2LoadMapped(tmp_dir, 0x1122ULL, 0x3344ULL, 0x93B4U, 16, 16, 144, loaded_unorm, gl_unorm, mmap_unorm));
    EXPECT(nemc::thunk::AstcDiskCacheV2LoadMapped(tmp_dir, 0x5566ULL, 0x7788ULL, 0x93D4U, 16, 16, 144, loaded_srgb, gl_srgb, mmap_srgb));
    EXPECT(gl_unorm == 0x8E8CU && gl_srgb == 0x8E8DU && loaded_unorm.size() == 256U && loaded_unorm == loaded_srgb);
#ifdef _WIN32
    EXPECT(mmap_unorm && mmap_srgb);
#endif
    for (const auto& ent : std::filesystem::directory_iterator(tmp_dir, ec)) {
        if (ent.path().extension() == ".astcbc7") {
            std::fstream fs(ent.path(), std::ios::binary | std::ios::in | std::ios::out);
            fs.seekg(60); char b = 0; fs.read(&b, 1); fs.seekp(60); b ^= 0x55; fs.write(&b, 1); break;
        }
    }
    EXPECT(!nemc::thunk::AstcDiskCacheV2LoadMapped(tmp_dir, 0x1122ULL, 0x3344ULL, 0x93B4U, 16, 16, 144, loaded_unorm, gl_unorm, mmap_unorm) ||
           !nemc::thunk::AstcDiskCacheV2LoadMapped(tmp_dir, 0x5566ULL, 0x7788ULL, 0x93D4U, 16, 16, 144, loaded_srgb, gl_srgb, mmap_srgb));
}

void TestAsyncShaderBinaryCacheAndRecipePersistence() {
    const auto tmp_dir = std::filesystem::temp_directory_path() / "nemc_m12_shader_v2_test";
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
    struct Cleanup { std::filesystem::path d; ~Cleanup() { std::error_code e; std::filesystem::remove_all(d, e); } } cl{tmp_dir};

    const std::string key = "0123456789abcdef0123456789abcdef";
    const std::vector<std::uint8_t> blob = {0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44};
    EXPECT(nemc::thunk::ShaderBinaryCacheAsyncStoreAndFlush(tmp_dir, key, 0x92A0U, blob, 4U));
    std::uint32_t fmt = 0; std::vector<std::uint8_t> loaded; std::size_t ram_n = 0;
    EXPECT(nemc::thunk::ShaderBinaryCachePreloadAndLoad(tmp_dir, key, fmt, loaded, ram_n) && fmt == 0x92A0U && loaded == blob && ram_n >= 1U);
    std::size_t bulk_verified = 0;
    EXPECT(nemc::thunk::ShaderBinaryCacheBulkStoreBackpressure(tmp_dir / "bulk80", 80U, bulk_verified) && bulk_verified == 80U);
    EXPECT(nemc::thunk::VerifyShaderBinaryCachePreloadSkipStat(tmp_dir / "skip_stat"));

    const auto rpath = tmp_dir / "shader_recipes.bin";
    const std::string vs = "attribute vec4 aPos; void main(){ gl_Position = aPos; }";
    const nemc::thunk::ShaderRecipeRecord r1{{{0x8B31U, vs}, {0x8B30U, "void main(){ gl_FragColor=vec4(1.0); }"}}, {{0U, "aPos"}}};
    const nemc::thunk::ShaderRecipeRecord r2{{{0x8B31U, vs}, {0x8B30U, "void main(){ gl_FragColor=vec4(0.5); }"}}, {{0U, "aPos"}}};
    EXPECT(nemc::thunk::ShaderRecipeCacheSave(rpath, {r1, r1, r2}));
    std::vector<nemc::thunk::ShaderRecipeRecord> out_recs;
    EXPECT(nemc::thunk::ShaderRecipeCacheLoad(rpath, out_recs) && out_recs.size() == 2U);
    EXPECT(out_recs[0].stages.size() == 2U && out_recs[0].attribs.size() == 1U && out_recs[0].attribs[0].second == "aPos");
    { std::fstream fs(rpath, std::ios::binary | std::ios::in | std::ios::out); fs.seekg(30); char c = 0; fs.read(&c, 1); fs.seekp(30); c ^= 0x7F; fs.write(&c, 1); }
    EXPECT(!nemc::thunk::ShaderRecipeCacheLoad(rpath, out_recs));
    std::filesystem::resize_file(rpath, 16, ec);
    EXPECT(!nemc::thunk::ShaderRecipeCacheLoad(rpath, out_recs));

    auto headless = nemc::thunk::CreateHeadlessGraphicsBackend(320, 240);
    headless->SetPrewarmShadersBlocking(true);
    headless->TriggerBackgroundShaderPrewarm();
    headless->NotifyHudScreenReached();
    EXPECT(nemc::thunk::VerifyDeferredShaderStatusAndAstcTexLock());
    EXPECT(nemc::thunk::VerifyFrameIntervalSpikeTelemetry());
}

void TestInlineUniform4fvSmallArrayRingDrain() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    auto gfx = nemc::thunk::CreateHeadlessGraphicsBackend(320, 240);
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    nemc::thunk::AndroidShimConfig cfg{};
    cfg.graphics_backend = gfx.get();
    nemc::thunk::RegisterAndroidAndGraphicsShims(thunks, cfg);
    EXPECT(thunks.Seal().ok());

    auto sh_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    auto tls = nemc::thunk::AllocateBionicTls(arena);
    EXPECT(sh_reg.ok() && tls.ok());
    auto* sh = reinterpret_cast<nemc::thunk::GlShadowState*>(arena.HostPtr(sh_reg.value()));
    sh->Init();
    const nemc::GuestAddr sh_va = sh_reg.value();
    EXPECT(arena.WriteBytes(tls.value().tpidr_el0 + nemc::thunk::kGlShadowTlsOffset, &sh_va, sizeof(sh_va)));

    // 1. Direct ring-drain check (4f x 4, 4i x 4, 2ui x 8) exercises GlUniform{Fv,Iv,Uiv} multi-count paths.
    std::array<float, 16> vec4x4{};
    for (std::size_t i = 0; i < 16U; ++i) vec4x4[i] = static_cast<float>(i) * 0.5f + 1.0f;
    sh->uniform_ring[0].op = nemc::thunk::kGlUniformOp4f; sh->uniform_ring[0].count = 4U; sh->uniform_ring[0].location = 7;
    std::memcpy(sh->uniform_ring[0].words, vec4x4.data(), sizeof(vec4x4));
    sh->uniform_ring[1].op = nemc::thunk::kGlUniformOp4i; sh->uniform_ring[1].count = 4U; sh->uniform_ring[1].location = 8;
    sh->uniform_ring[2].op = nemc::thunk::kGlUniformOp2ui; sh->uniform_ring[2].count = 8U; sh->uniform_ring[2].location = 9;
    sh->ring_count = 3U;
    const auto draw_id = thunks.FindThunkId("glDrawArrays");
    EXPECT(draw_id != 0);
    const std::uint64_t prev_u = gfx->Stats().uniform_updates;
    nemc::thunk::GuestCpuState st{};
    st.tpidr_el0 = tls.value().tpidr_el0;
    st.x[0] = 4U; st.x[1] = 0U; st.x[2] = 3U;
    EXPECT(thunks.Dispatch(draw_id, st) && sh->ring_count == 0U && sh->ring_flushes == 1U);
    EXPECT(gfx->Stats().uniform_updates == prev_u + 3ULL);

#ifdef NEMC_HAS_DYNARMIC
    // 2. Real ARM64 inline glUniform4fv(loc=3, count=4, ptr) producer -> 0 SVC traps, count==4, 16 words copied.
    auto stack = arena.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize64K, nemc::mem::Prot::RW);
    auto data = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(stack.ok() && data.ok() && arena.WriteBytes(data.value(), vec4x4.data(), sizeof(vec4x4)));
    auto cpu = nemc::jit::CreateCpuBackend({});
    nemc::jit::CpuBackendConfig jcfg{}; jcfg.enable_cycle_counting = false; jcfg.call_timeout_ms = 5000;
    EXPECT(cpu->Initialize(arena, thunks, jcfg).ok());
    const nemc::GuestAddr sp = nemc::AlignDown(stack.value() + nemc::kPageSize64K - 64ULL, 16ULL);
    const nemc::GuestAddr u4fv_va = thunks.FindStubAddr("glUniform4fv");
    const nemc::GuestAddr u1i_va = thunks.FindStubAddr("glUniform1i");
    EXPECT(u4fv_va != 0 && u1i_va != 0);
    // Dirty upper 32 bits of X1 verify w1 zero-extension; count=4 must queue inline with 0 SVC traps.
    EXPECT(cpu->CallGuestFunction(u4fv_va, sp, tls.value().tpidr_el0, 3ULL, 0xCAFE000000000004ULL, data.value()).ok());
    EXPECT(cpu->LastExecutionStats().thunk_calls == 0ULL && sh->ring_count == 1U);
    EXPECT(sh->uniform_ring[0].op == nemc::thunk::kGlUniformOp4f && sh->uniform_ring[0].count == 4U && sh->uniform_ring[0].location == 3);
    for (std::size_t i = 0; i < 16U; ++i) EXPECT(sh->uniform_ring[0].words[i] == std::bit_cast<std::uint32_t>(vec4x4[i]));
    // Drain, then overwrite slot 0 with scalar glUniform1i and confirm stale count==4 is cleared!
    EXPECT(thunks.Dispatch(draw_id, st) && sh->ring_count == 0U);
    EXPECT(cpu->CallGuestFunction(u1i_va, sp, tls.value().tpidr_el0, 5ULL, 99ULL).ok() && cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(sh->ring_count == 1U && sh->uniform_ring[0].count == 0U && sh->uniform_ring[0].words[0] == 99U);
    // count=5 exceeds 16/4=4 -> must fall back to slow SVC path cleanly.
    EXPECT(cpu->CallGuestFunction(u4fv_va, sp, tls.value().tpidr_el0, 3ULL, 5ULL, data.value()).ok());
    EXPECT(cpu->LastExecutionStats().thunk_calls >= 1ULL);
#endif
}

} // namespace

void RunM12Tier2Tests() {
    TestSilentAudioVirtualOverride();
    TestSnprintfLargeCapAndEdgeBounds();
    TestBc7EncoderAndAstcDiskCacheV2();
    TestAsyncShaderBinaryCacheAndRecipePersistence();
    TestInlineUniform4fvSmallArrayRingDrain();
#ifdef NEMC_HAS_DYNARMIC
    TestSharedCodeCacheMultiThreadAndPersistence();
    TestHybridDirectIrAndLockFreeShardedCas();
#endif
}
