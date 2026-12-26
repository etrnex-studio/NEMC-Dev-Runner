// SPDX-License-Identifier: Apache-2.0
// Tests M12 Tier-2: SharedCodeCache multi-thread concurrency, --jit-cache persistence round-trip,
// --no-shared-jit fallback, T2-C SVC/B/BL overlay + GetRegisterData, and --no-audio override.
#include "test_fixtures.hpp"
#include "test_harness.hpp"
#include "nemc/byob/apk_asset_store.hpp"
#include "nemc/jit/cpu_backend.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/graphics_backend.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

namespace {

void TestSilentAudioVirtualOverride() {
    const auto tmp_zip = std::filesystem::temp_directory_path() / "nemc_m12_silent_audio.zip";
    struct Cleanup {
        std::filesystem::path p;
        ~Cleanup() { std::error_code ec; std::filesystem::remove(p, ec); }
    } cleanup{tmp_zip};

    const auto zip_bytes = nemc::test_fixtures::BuildSyntheticStoredZip({
        {"assets/sounds/sound_definitions.json", "{\"mob.cow\":{\"sounds\":[\"cow1\"]}}"},
        {"assets/sounds/cow1.ogg", "OggS_FAKE_AUDIO_PAYLOAD_123456"},
        {"assets/sounds/music.fsb", "FSB5_FAKE_BANK_PAYLOAD_123456"},
        {"assets/ui/hud_screen.json", "{\"namespace\":\"hud\"}"},
    });
    {
        std::ofstream ofs(tmp_zip, std::ios::binary);
        ofs.write(reinterpret_cast<const char*>(zip_bytes.data()),
                  static_cast<std::streamsize>(zip_bytes.size()));
    }

    nemc::byob::ApkAssetStore store;
    EXPECT(store.Open(tmp_zip).ok());
    EXPECT(!store.silent_audio());
    EXPECT(store.GetAssetSize("sounds/cow1.ogg").value_or(0) > 10U);
    auto orig_def = store.ReadAsset("sounds/sound_definitions.json");
    EXPECT(orig_def.ok() && orig_def.value().size() > 10U);

    store.SetSilentAudio(true);
    EXPECT(store.silent_audio());
    EXPECT(store.GetAssetSize("sounds/sound_definitions.json").value_or(99) == 2U);
    auto sil_def = store.ReadAsset("sounds/sound_definitions.json");
    EXPECT(sil_def.ok() && std::string(sil_def.value().begin(), sil_def.value().end()) == "{}");
    EXPECT(store.GetAssetSize("sounds/cow1.ogg").value_or(99) == 0U);
    auto sil_ogg = store.ReadAsset("sounds/cow1.ogg");
    EXPECT(sil_ogg.ok() && sil_ogg.value().empty());
    auto sil_fsb = store.ReadAsset("sounds/music.fsb");
    EXPECT(sil_fsb.ok() && sil_fsb.value().empty());
    auto hud = store.ReadAsset("ui/hud_screen.json");
    EXPECT(hud.ok() && std::string(hud.value().begin(), hud.value().end()) == "{\"namespace\":\"hud\"}");
    EXPECT(store.silent_audio_overrides() >= 3U);
}

#ifdef NEMC_HAS_DYNARMIC
// Builds an ARM64 function: loops X0 times accumulating (i * 3) + helper(i), testing guarded branches,
// direct BL/RET, and high-bit SVC thunk dispatch under SharedCodeCache.
std::vector<std::uint32_t> BuildHotSharedTestRoutine(std::int32_t bl_helper_words) {
    const std::uint32_t bl_enc = 0x94000000U | (static_cast<std::uint32_t>(bl_helper_words) & 0x03FFFFFFU);
    return {
        0xA9BE7BFDU, // stp x29, x30, [sp, #-32]!
        0xA90153F3U, // stp x19, x20, [sp, #16]
        0xAA0003F3U, // mov x19, x0          ; loop count
        0xD2800014U, // mov x20, #0          ; accumulator
        // loop:
        0xB4000173U, // cbz x19, +44 (done)
        0xF240027FU, // tst x19, #1          ; guarded forward branch
        0x54000060U, // b.eq +12 (skip_odd)
        0x91000694U, // add x20, x20, #1
        0x14000002U, // b +8 (after_odd)     ; direct B continuation inside guarded trace
        // skip_odd:
        0x91000A94U, // add x20, x20, #2
        // after_odd:
        0xAA1303E0U, // mov x0, x19
        bl_enc,      // bl helper (returns x0 + 3)
        0x8B000294U, // add x20, x20, x0
        0xD1000673U, // sub x19, x19, #1
        0x17FFFFF6U, // b -40 (loop)
        // done:
        0xAA1403E0U, // mov x0, x20
        0xA94153F3U, // ldp x19, x20, [sp, #16]
        0xA8C27BFDU, // ldp x29, x30, [sp], #32
        0xD65F03C0U, // ret
        // helper:
        0x91000C00U, // add x0, x0, #3
        0xD65F03C0U, // ret
    };
}

std::uint64_t ExpectedHotSum(std::uint64_t n) {
    std::uint64_t acc = 0;
    for (std::uint64_t i = n; i > 0; --i) {
        acc += ((i & 1ULL) != 0ULL) ? 1ULL : 2ULL;
        acc += (i + 3ULL);
    }
    return acc;
}

void TestSharedCodeCacheMultiThreadAndPersistence() {
    const auto tmp_dir = std::filesystem::temp_directory_path() / "nemc_m12_jit_cache_test";
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
    struct Cleanup {
        std::filesystem::path d;
        ~Cleanup() { std::error_code e; std::filesystem::remove_all(d, e); }
    } cleanup{tmp_dir};

    const auto insns = BuildHotSharedTestRoutine(8); // helper is 8 words after BL (index 11 -> index 19)
    const std::uint64_t kIters = 2000ULL;
    const std::uint64_t kExpected = ExpectedHotSum(kIters);

    // Phase 1: Cold SharedCodeCache run with 12 concurrent threads + disk flush.
    {
        nemc::mem::FastmemArena arena;
        EXPECT(arena.Initialize(256ULL * 1024 * 1024).ok());
        nemc::thunk::ThunkTable thunks(arena);
        EXPECT(thunks.Initialize().ok());
        nemc::thunk::RegisterBionicShims(thunks);
        const nemc::GuestAddr svc_va = thunks.RegisterFast(
            "m12_t2_add7", "libm12t2.so",
            [](void*, nemc::thunk::GuestCpuState& st) { st.x[0] = st.x[0] + 7ULL; },
            nullptr, false, 1);
        EXPECT(svc_va != 0 && thunks.Seal().ok());

        auto code = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
        EXPECT(code.ok() && arena.WriteBytes(code.value(), insns.data(), insns.size() * 4U));
        EXPECT(arena.Protect(code.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());

        auto cpu = nemc::jit::CreateCpuBackend({});
        nemc::jit::CpuBackendConfig cfg{};
        cfg.enable_cycle_counting = false;
        cfg.enable_shared_code_cache = true;
        cfg.shared_code_cache_bytes = 64ULL * 1024 * 1024;
        cfg.shared_region_bytes = 8ULL * 1024 * 1024;
        cfg.shared_max_blocks = 65536U;
        cfg.shared_worker_count = 2;
        cfg.jit_cache_dir = tmp_dir;
        cfg.call_timeout_ms = 5000;
        cfg.worker_timeout_ms = 5000;
        EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
        cpu->RegisterCodeImage("m12_t2_hot_img", code.value(), nemc::kPageSize16K);
        cpu->RestoreCodeCachePersistence();

        auto stack = arena.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize64K, nemc::mem::Prot::RW);
        auto tls = nemc::thunk::AllocateBionicTls(arena);
        EXPECT(stack.ok() && tls.ok());
        const nemc::GuestAddr sp = nemc::AlignDown(stack.value() + nemc::kPageSize64K - 64ULL, 16ULL);

        // Verify high-bit SVC thunk overlay + GetRegisterData() fast snapshot.
        auto svc_res = cpu->CallGuestFunction(svc_va, sp, tls.value().tpidr_el0, 35ULL);
        EXPECT(svc_res.ok() && svc_res.value() == 42ULL);

        std::vector<std::uint64_t> handles;
        for (int i = 0; i < 12; ++i) {
            auto spw = cpu->SpawnThread(nemc::GuestThreadSpawnRequest{
                .start_routine = code.value(), .arg = kIters, .stack_size = 512ULL * 1024});
            EXPECT(spw.ok());
            handles.push_back(spw.value().thread_handle);
        }
        for (const auto h : handles) {
            auto jr = cpu->JoinThread(h);
            EXPECT(jr.ok() && jr.value() == kExpected);
        }
        cpu->FlushCodeCachePersistence();
        const auto sc_stats = cpu->GetSharedCacheStats();
#ifdef NEMC_HAS_SHARED_CODE_CACHE
        EXPECT(sc_stats.enabled && sc_stats.persistence_failures == 0U && sc_stats.dropped_jobs == 0U);
#else
        (void)sc_stats;
#endif
    }

    // Phase 2: Warm restore into a brand-new FastmemArena + DynarmicBackend + --no-shared-jit fallback check.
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
        cfg2.enable_cycle_counting = false;
        cfg2.enable_shared_code_cache = true;
        cfg2.shared_code_cache_bytes = 64ULL * 1024 * 1024;
        cfg2.shared_region_bytes = 8ULL * 1024 * 1024;
        cfg2.shared_max_blocks = 65536U;
        cfg2.shared_worker_count = 2;
        cfg2.jit_cache_dir = tmp_dir;
        cfg2.call_timeout_ms = 5000;
        EXPECT(cpu2->Initialize(arena2, thunks2, cfg2).ok());
        cpu2->RegisterCodeImage("m12_t2_hot_img", code2.value(), nemc::kPageSize16K);
        cpu2->RestoreCodeCachePersistence();
        auto r2 = cpu2->CallGuestFunction(code2.value(), sp2, tls2.value().tpidr_el0, kIters);
        EXPECT(r2.ok() && r2.value() == kExpected);
        EXPECT(cpu2->GetSharedCacheStats().persistence_failures == 0U);

        // Phase 3: Verify --no-shared-jit runtime fallback (Hunk 6 Direct-Linked Tier-1 IR).
        nemc::jit::CpuBackendConfig cfg_priv{};
        cfg_priv.enable_cycle_counting = false;
        cfg_priv.enable_shared_code_cache = false;
        cfg_priv.call_timeout_ms = 5000;
        EXPECT(cpu2->Initialize(arena2, thunks2, cfg_priv).ok());
        EXPECT(!cpu2->GetSharedCacheStats().enabled);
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

    // ARM64 LL/SC atomic increment loop: 2000x (ldaxr w2,[x0]; add w2,w2,#1; stlxr w3,w2,[x0]; cbnz w3,retry).
    const std::array<std::uint32_t, 10> cas_insns = {
        0xD280FA01U, // mov x1, #2000
        0xB40000E1U, // cbz x1, +28 (done)
        0x885FFC02U, // ldaxr w2, [x0]
        0x11000442U, // add w2, w2, #1
        0x8803FC02U, // stlxr w3, w2, [x0]
        0x35FFFFA3U, // cbnz w3, -12 (retry)
        0xD1000421U, // sub x1, x1, #1
        0x17FFFFFAU, // b -24 (loop)
        0xD2800000U, // mov x0, #0
        0xD65F03C0U, // ret
    };
    auto code = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    auto data = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(code.ok() && data.ok());
    EXPECT(arena.WriteBytes(code.value(), cas_insns.data(), cas_insns.size() * 4U));
    EXPECT(arena.Protect(code.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());
    const std::uint32_t zero = 0;
    EXPECT(arena.WriteBytes(data.value(), &zero, sizeof(zero)));

    auto cpu = nemc::jit::CreateCpuBackend({});
    nemc::jit::CpuBackendConfig cfg{};
    cfg.enable_cycle_counting = false;
    cfg.enable_shared_code_cache = true;
    cfg.enable_fastmem_exclusive_access = true;
    cfg.shared_code_cache_bytes = 64ULL * 1024 * 1024;
    cfg.shared_region_bytes = 8ULL * 1024 * 1024;
    cfg.shared_max_blocks = 65536U;
    cfg.shared_worker_count = 2;
    cfg.worker_timeout_ms = 5000;
    cfg.gl_shadow_guest_va = data.value() + 0x1000ULL; // Activates Hybrid Thread #1 Direct-IR + Workers SharedCodeCache.
    EXPECT(cpu->Initialize(arena, thunks, cfg).ok());

    // Thread #1 runs Direct-Linked Tier-1 IR; Threads #2..8 run SharedCodeCache (cross-tier LL/SC stress).
    std::vector<std::uint64_t> handles;
    for (int i = 0; i < 8; ++i) {
        auto spw = cpu->SpawnThread(nemc::GuestThreadSpawnRequest{
            .start_routine = code.value(), .arg = data.value(), .stack_size = 512ULL * 1024});
        EXPECT(spw.ok());
        handles.push_back(spw.value().thread_handle);
    }
    for (const auto h : handles) {
        auto jr = cpu->JoinThread(h);
        EXPECT(jr.ok() && jr.value() == 0ULL);
    }
    std::uint32_t final_count = 0;
    EXPECT(arena.ReadBytes(data.value(), &final_count, sizeof(final_count)));
    EXPECT(final_count == 16000U);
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
    const nemc::GuestAddr fmt_va = buf.value() + 0x100;
    const nemc::GuestAddr arg_va = buf.value() + 0x200;
    // Place destination near the end of the 16 KiB page so cap=0x7FFFFFFF crosses unmapped memory.
    const nemc::GuestAddr dst_va = buf.value() + nemc::kPageSize16K - 32ULL;
    const char* fmt = "chunk_%d_%s";
    const char* sarg = "ok";
    EXPECT(arena.WriteBytes(fmt_va, fmt, std::strlen(fmt) + 1));
    EXPECT(arena.WriteBytes(arg_va, sarg, std::strlen(sarg) + 1));
    const std::uint8_t poison[16] = {0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
                                     0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA};
    EXPECT(arena.WriteBytes(dst_va, poison, sizeof(poison)));

    const auto id = thunks.FindThunkId("snprintf");
    EXPECT(id != 0);
    nemc::thunk::GuestCpuState st{};
    st.x[0] = dst_va;
    st.x[1] = 0x7FFFFFFFULL;
    st.x[2] = fmt_va;
    st.x[3] = 42ULL;
    st.x[4] = arg_va;
    EXPECT(thunks.Dispatch(id, st) && st.x[0] == 11ULL);
    char out[16]{};
    EXPECT(arena.ReadBytes(dst_va, out, 12) && std::strcmp(out, "chunk_42_ok") == 0);
}

void TestBc7EncoderAndAstcDiskCacheV2() {
    // 1. Smooth dark UI gradient (16x16): verify high PSNR (>=45 dB) & zero RGB565 banding.
    std::vector<std::uint8_t> grad(16U * 16U * 4U);
    for (int y = 0; y < 16; ++y) {
        for (int x = 0; x < 16; ++x) {
            const std::size_t off = static_cast<std::size_t>(y * 16 + x) * 4U;
            const int t = x * 2 + y * 2;
            grad[off + 0] = static_cast<std::uint8_t>(20 + t);
            grad[off + 1] = static_cast<std::uint8_t>(22 + t);
            grad[off + 2] = static_cast<std::uint8_t>(28 + t);
            grad[off + 3] = static_cast<std::uint8_t>(180 + t);
        }
    }
    std::vector<std::uint8_t> bc7;
    nemc::thunk::Bc7EncodeMetrics m{};
    EXPECT(nemc::thunk::EncodeAndVerifyRgba8ToBc7(16, 16, grad.data(), bc7, &m));
    EXPECT(m.bc7_bytes == 256U && m.psnr_rgb_db >= 45.0 && m.psnr_rgba_db >= 45.0 && m.max_abs_err <= 3U);

    // 2. High-contrast opaque sharp edge (8x8, exercises Mode 1 + Mode 6) & odd mip edge sizes.
    std::vector<std::uint8_t> sharp(8U * 8U * 4U, 255U);
    for (int y = 0; y < 8; ++y) {
        for (int x = 0; x < 8; ++x) {
            const std::size_t off = static_cast<std::size_t>(y * 8 + x) * 4U;
            const bool hi = (x + y) >= 7;
            sharp[off + 0] = hi ? 240U : 15U; sharp[off + 1] = hi ? 200U : 30U; sharp[off + 2] = hi ? 40U : 220U;
        }
    }
    EXPECT(nemc::thunk::EncodeAndVerifyRgba8ToBc7(8, 8, sharp.data(), bc7, &m) && m.psnr_rgb_db >= 42.0);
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

    // 3. AstcDiskCache v2 async BC7 transcode + zero-copy MapViewOfFile round-trip (UNORM + sRGB + corruption).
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
    // Flip a payload byte on disk and confirm hash validation rejects corruption cleanly.
    for (const auto& ent : std::filesystem::directory_iterator(tmp_dir, ec)) {
        if (ent.path().extension() == ".astcbc7") {
            std::fstream fs(ent.path(), std::ios::binary | std::ios::in | std::ios::out);
            fs.seekg(60);
            char b = 0; fs.read(&b, 1); fs.seekp(60); b ^= 0x55; fs.write(&b, 1);
            break;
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

    // 1. Async ShaderBinaryCache::Store dedup + flush + RAM preload + >64 bulk backpressure (#5).
    const std::string key = "0123456789abcdef0123456789abcdef";
    const std::vector<std::uint8_t> blob = {0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44};
    EXPECT(nemc::thunk::ShaderBinaryCacheAsyncStoreAndFlush(tmp_dir, key, 0x92A0U, blob, 4U));
    std::uint32_t fmt = 0; std::vector<std::uint8_t> loaded; std::size_t ram_n = 0;
    EXPECT(nemc::thunk::ShaderBinaryCachePreloadAndLoad(tmp_dir, key, fmt, loaded, ram_n));
    EXPECT(fmt == 0x92A0U && loaded == blob && ram_n >= 1U);
    std::size_t bulk_verified = 0;
    EXPECT(nemc::thunk::ShaderBinaryCacheBulkStoreBackpressure(tmp_dir / "bulk80", 80U, bulk_verified));
    EXPECT(bulk_verified == 80U);

    // 2. shader_recipes.bin dedup, stage sharing, round-trip & corruption/truncation resilience.
    const auto rpath = tmp_dir / "shader_recipes.bin";
    const std::string vs = "attribute vec4 aPos; void main(){ gl_Position = aPos; }";
    const nemc::thunk::ShaderRecipeRecord r1{{{0x8B31U, vs}, {0x8B30U, "void main(){ gl_FragColor=vec4(1.0); }"}}, {{0U, "aPos"}}};
    const nemc::thunk::ShaderRecipeRecord r2{{{0x8B31U, vs}, {0x8B30U, "void main(){ gl_FragColor=vec4(0.5); }"}}, {{0U, "aPos"}}};
    EXPECT(nemc::thunk::ShaderRecipeCacheSave(rpath, {r1, r1, r2}));
    std::vector<nemc::thunk::ShaderRecipeRecord> out_recs;
    EXPECT(nemc::thunk::ShaderRecipeCacheLoad(rpath, out_recs) && out_recs.size() == 2U);
    EXPECT(out_recs[0].stages.size() == 2U && out_recs[0].attribs.size() == 1U && out_recs[0].attribs[0].second == "aPos");
    {
        std::fstream fs(rpath, std::ios::binary | std::ios::in | std::ios::out);
        fs.seekg(30); char c = 0; fs.read(&c, 1); fs.seekp(30); c ^= 0x7F; fs.write(&c, 1);
    }
    EXPECT(!nemc::thunk::ShaderRecipeCacheLoad(rpath, out_recs));
    std::filesystem::resize_file(rpath, 16, ec);
    EXPECT(!nemc::thunk::ShaderRecipeCacheLoad(rpath, out_recs));

    // 3. Headless IGraphicsBackend default no-ops + #3/#4 shader status & ASTC 3-state lock.
    auto headless = nemc::thunk::CreateHeadlessGraphicsBackend(320, 240);
    headless->SetPrewarmShadersBlocking(true);
    headless->TriggerBackgroundShaderPrewarm();
    EXPECT(nemc::thunk::VerifyDeferredShaderStatusAndAstcTexLock());
}

} // namespace

void RunM12Tier2Tests() {
    TestSilentAudioVirtualOverride();
    TestSnprintfLargeCapAndEdgeBounds();
    TestBc7EncoderAndAstcDiskCacheV2();
    TestAsyncShaderBinaryCacheAndRecipePersistence();
#ifdef NEMC_HAS_DYNARMIC
    TestSharedCodeCacheMultiThreadAndPersistence();
    TestHybridDirectIrAndLockFreeShardedCas();
#endif
}
