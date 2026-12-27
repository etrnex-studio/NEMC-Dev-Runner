// SPDX-License-Identifier: Apache-2.0
// Unit tests for v0.3.0 JIT upgrades: heat-ranked SnapshotHotLocations, inline rdtsc CNTPCT,
// Adaptive Burst-Guard + selective promotion, 2-way FDT/PIC, DisableShutdownPersistence, & crash reports.
#pragma once

#include "test_harness.hpp"
#include "nemc/byob/apk_asset_store.hpp"
#include "nemc/common/atomic_file.hpp"
#include "nemc/jit/cpu_backend.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

namespace nemc::jit {
[[nodiscard]] std::uint32_t MaxAdaptiveDirectIrThreads() noexcept;
} // namespace nemc::jit

namespace nemc::test_jit_v030 {

inline void TestBackgroundWorkerStarvationBudgets() {
    // 2 adaptive Direct-IR worker slots prevent a single chunk/mesh worker from starving UI/texture loaders.
    EXPECT(nemc::jit::MaxAdaptiveDirectIrThreads() == 2U);

    // 128 MiB post-HUD asset LRU cache (32 MiB/shard across 4 shards) keeps UI PNG/TGA/JSON warm under spikes.
    static_assert(nemc::byob::ApkAssetStore::kPostHudCacheMaxBytes == 128ULL * 1024 * 1024);
    nemc::byob::ApkAssetStore store;
    EXPECT(store.cache_max_bytes() == 256ULL * 1024 * 1024);
    store.TrimAfterHud();
    EXPECT(store.cache_max_bytes() == nemc::byob::ApkAssetStore::kPostHudCacheMaxBytes);
    EXPECT(store.cache_max_bytes() == 128ULL * 1024 * 1024);
}

inline void TestCrashReportPathResolution() {
    const auto p1 = nemc::jit::ResolveCrashReportPath({}, std::filesystem::path("cache") / "jit_cache");
    EXPECT(p1.filename() == "last_crash_report.txt" && p1.parent_path().filename() == "cache");
    const auto p2 = nemc::jit::ResolveCrashReportPath({}, std::filesystem::path("cache") / "jit_cache" / "v3");
    EXPECT(p2.filename() == "last_crash_report.txt" && p2.parent_path().filename() == "cache");
    const auto p3 = nemc::jit::ResolveCrashReportPath(std::filesystem::path("custom_dir"),
                                                      std::filesystem::path("cache") / "jit_cache");
    EXPECT(p3.filename() == "last_crash_report.txt" && p3.parent_path().filename() == "custom_dir");
    EXPECT(nemc::jit::ResolveCrashReportPath({}, {}).empty());
}

inline void TestInlineRdtscCntpctMonotonicParity() {
#ifdef NEMC_HAS_DYNARMIC
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(128ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());

    auto code_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    auto stack_reg = arena.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize64K, nemc::mem::Prot::RW);
    auto tls = nemc::thunk::AllocateBionicTls(arena);
    EXPECT(code_reg.ok() && stack_reg.ok() && tls.ok());

    // mrs x0, cntpct_el0 ; ret
    const std::uint32_t cntpct_insns[] = {0xD53BE020U, 0xD65F03C0U};
    const nemc::GuestAddr entry = code_reg.value();
    EXPECT(arena.WriteBytes(entry, cntpct_insns, sizeof(cntpct_insns)));
    EXPECT(arena.Protect(code_reg.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());

    nemc::jit::CpuBackendConfig cfg{};
    cfg.enable_cycle_counting = false;
    cfg.enable_shared_code_cache = false;
    cfg.call_timeout_ms = 5000;
    auto cpu = nemc::jit::CreateCpuBackend(cfg);
    EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
    cpu->NotifyHudScreenReached();

    const nemc::GuestAddr sp = nemc::AlignDown(stack_reg.value() + nemc::kPageSize64K - 64ULL, 16ULL);
    const nemc::GuestAddr tpidr = tls.value().tpidr_el0;

    std::uint64_t prev = 0;
    for (int i = 0; i < 64; ++i) {
        const auto host_before = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
        auto r = cpu->CallGuestFunction(entry, sp, tpidr);
        const auto host_after = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
        EXPECT(r.ok());
        const std::uint64_t guest_ns = r.value();
        EXPECT(guest_ns >= prev);
        prev = guest_ns;
        const std::uint64_t mid = host_before + ((host_after - host_before) >> 1);
        const std::uint64_t diff_ns = (guest_ns >= mid) ? (guest_ns - mid) : (mid - guest_ns);
        // Must stay strictly within < 2 ms (2,000,000 ns) of host steady_clock::now().
        EXPECT(diff_ns < 2'000'000ULL);
    }
#endif
}

inline void TestAdaptiveBurstGuardPromotionPicAndHeatRanking() {
#if defined(NEMC_HAS_DYNARMIC) && defined(NEMC_HAS_SHARED_CODE_CACHE)
    const auto tmp_dir = std::filesystem::temp_directory_path() / "nemc_v030_burst_heat_test";
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
    struct Cleanup {
        std::filesystem::path d;
        ~Cleanup() { std::error_code e; std::filesystem::remove_all(d, e); }
    } cleanup{tmp_dir};

    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(128ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());

    auto code_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    auto table_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    auto stack_reg = arena.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize64K, nemc::mem::Prot::RW);
    auto tls = nemc::thunk::AllocateBionicTls(arena);
    EXPECT(code_reg.ok() && table_reg.ok() && stack_reg.ok() && tls.ok());

    // Indirect BLR dispatcher: x0=table, x1=iters, x2=mod_mask (0=mono, 1=bimorphic, 31=mega).
    // Uses callee-saved x19 (table), x20 (remaining), x21 (mask), x22 (acc); returns sum of fn[i & mask](acc).
    const nemc::GuestAddr dispatch_va = code_reg.value();
    const nemc::GuestAddr funcs_va = code_reg.value() + 0x100;
    const std::uint32_t pic_driver[] = {
        0xA9BD7BFDU, 0xA90153F3U, 0xA9025BF5U,
        0xAA0003F3U, 0xAA0103F4U, 0xAA0203F5U, 0xD2800016U,
        0xB4000114U, // cbz x20, +32 (8 insns -> done)
        0xD1000694U, // sub x20, x20, #1
        0x8A150289U, // and x9, x20, x21
        0xF8697A6AU, // ldr x10, [x19, x9, lsl #3]
        0xAA1603E0U, // mov x0, x22
        0xD63F0140U, // blr x10
        0xAA0003F6U, // mov x22, x0
        0x17FFFFF9U, // b -28 (-7 insns -> loop)
        0xAA1603E0U, 0xA9425BF5U, 0xA94153F3U, 0xA8C37BFDU, 0xD65F03C0U,
    };
    EXPECT(arena.WriteBytes(dispatch_va, pic_driver, sizeof(pic_driver)));

    constexpr std::uint32_t kNumFuncs = 32U;
    std::uint64_t fn_ptrs[kNumFuncs]{};
    for (std::uint32_t k = 0; k < kNumFuncs; ++k) {
        const nemc::GuestAddr f_va = funcs_va + static_cast<std::uint64_t>(k) * 8ULL;
        const std::uint32_t f_insns[2] = {0x91000000U | ((k + 1U) << 10), 0xD65F03C0U};
        EXPECT(arena.WriteBytes(f_va, f_insns, sizeof(f_insns)));
        fn_ptrs[k] = f_va;
    }
    EXPECT(arena.WriteBytes(table_reg.value(), fn_ptrs, sizeof(fn_ptrs)));
    EXPECT(arena.Protect(code_reg.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());

    const nemc::GuestAddr sp = nemc::AlignDown(stack_reg.value() + nemc::kPageSize64K - 64ULL, 16ULL);
    const nemc::GuestAddr tpidr = tls.value().tpidr_el0;

    nemc::jit::CpuBackendConfig cfg{};
    cfg.enable_cycle_counting = false;
    cfg.enable_shared_code_cache = false;
    cfg.jit_cache_dir = tmp_dir / "jit_cache";
    cfg.call_timeout_ms = 5000;
    auto cpu = nemc::jit::CreateCpuBackend(cfg);
    EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
    cpu->RegisterCodeImage("test_v030.so", code_reg.value(), nemc::kPageSize16K);
    cpu->SetLoadingPhase(true);
    cpu->NotifyHudScreenReached();

    // 1. Normal steady post-HUD frame (< 16 blocks): straight to Superblock (burst_fast_blocks == 0)!
    auto r_mono = cpu->CallGuestFunction(dispatch_va, sp, tpidr, table_reg.value(), 20ULL, 0ULL);
    EXPECT(r_mono.ok() && r_mono.value() == 20ULL);
    auto r_bi = cpu->CallGuestFunction(dispatch_va, sp, tpidr, table_reg.value(), 20ULL, 1ULL);
    EXPECT(r_bi.ok() && r_bi.value() == 30ULL); // 10*(1+2)
    EXPECT(cpu->GetDirectIrTierStats().burst_fast_blocks == 0U);

    // 2. Burst frame (32 distinct blocks in < 16 ms -> exceeds 16-block window threshold):
    //    triggers fast-chained compilation (burst_fast_blocks > 0) AND megamorphic PIC/2-way FDT!
    //    Run 320 iterations (= 10 hits per block >= 4 warmup threshold) so burst blocks get hot!
    auto r_burst = cpu->CallGuestFunction(dispatch_va, sp, tpidr, table_reg.value(), 320ULL, 31ULL);
    // Sum(1..32) = 528; 10 rounds = 5280.
    EXPECT(r_burst.ok() && r_burst.value() == 5280ULL);
    const auto st_after_burst = cpu->GetDirectIrTierStats();
    EXPECT(st_after_burst.burst_fast_blocks > 0U);

    // 3. Selective promotion via TickIdlePrewarm promotes hot burst blocks to Superblocks!
    for (int i = 0; i < 8; ++i) {
        cpu->TickIdlePrewarm(2000ULL);
    }
    const auto st_after_promo = cpu->GetDirectIrTierStats();
    EXPECT(st_after_promo.burst_promoted_blocks > 0U);

    // Re-run after promotion (verifies Patch + FDT in-place update + RSB update + PIC reset)!
    auto r_post_promo = cpu->CallGuestFunction(dispatch_va, sp, tpidr, table_reg.value(), 320ULL, 31ULL);
    EXPECT(r_post_promo.ok() && r_post_promo.value() == 5280ULL);

    // 4. Real Heat-Ranked SnapshotHotLocations: manifest must have non-uniform scores (NOT all == 1)!
    cpu->FlushCodeCachePersistence();
    const auto mpath = tmp_dir / "jit_cache" / "v3" / "direct_hot_pcs.bin";
    EXPECT(std::filesystem::is_regular_file(mpath));
    const nemc::jit::CodeImageDescriptor img{"test_v030.so", code_reg.value(), nemc::kPageSize16K};
    const std::uint64_t fp = nemc::jit::ComputeCodeImageFingerprint(std::span{&img, 1U});
    const auto loaded = nemc::jit::LoadDirectHotManifest(mpath, fp);
    EXPECT(loaded.size() >= 16U);
    EXPECT(loaded.front().hit_count > 1U);
    EXPECT(loaded.front().hit_count > loaded.back().hit_count);
#endif
}

inline void TestDisableShutdownPersistenceAndCrashReport() {
    const auto tmp_dir = std::filesystem::temp_directory_path() / "nemc_v030_crash_persist_test";
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
    struct Cleanup {
        std::filesystem::path d;
        ~Cleanup() { std::error_code e; std::filesystem::remove_all(d, e); }
    } cleanup{tmp_dir};

    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(128ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());

    auto code_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    auto stack_reg = arena.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize64K, nemc::mem::Prot::RW);
    auto tls = nemc::thunk::AllocateBionicTls(arena);
    EXPECT(code_reg.ok() && stack_reg.ok() && tls.ok());

    // Block 0: add x0, x0, #1 ; ret
    // Block 1 (+0x40): ldr x0, [x0] ; ret (triggers Guest memory fault on unmapped VA!)
    const std::uint32_t ok_insns[] = {0x91000400U, 0xD65F03C0U};
    const std::uint32_t fault_insns[] = {0xF9400000U, 0xD65F03C0U};
    const nemc::GuestAddr ok_va = code_reg.value();
    const nemc::GuestAddr fault_va_code = code_reg.value() + 0x40;
    EXPECT(arena.WriteBytes(ok_va, ok_insns, sizeof(ok_insns)));
    EXPECT(arena.WriteBytes(fault_va_code, fault_insns, sizeof(fault_insns)));
    EXPECT(arena.Protect(code_reg.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());

    const nemc::GuestAddr sp = nemc::AlignDown(stack_reg.value() + nemc::kPageSize64K - 64ULL, 16ULL);
    const nemc::GuestAddr tpidr = tls.value().tpidr_el0;

    // 1. DisableShutdownPersistence() suppresses manifest & shared persistence on Flush + Destroy.
    {
        nemc::jit::CpuBackendConfig cfg{};
        cfg.enable_cycle_counting = false;
        cfg.enable_shared_code_cache = true;
        cfg.shared_code_cache_bytes = 64ULL * 1024 * 1024;
        cfg.shared_region_bytes = 8ULL * 1024 * 1024;
        cfg.shared_worker_count = 2;
        cfg.jit_cache_dir = tmp_dir / "no_persist" / "jit_cache";
        cfg.call_timeout_ms = 5000;
        auto cpu = nemc::jit::CreateCpuBackend(cfg);
        EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
        cpu->RegisterCodeImage("test_nopersist.so", code_reg.value(), nemc::kPageSize16K);
        cpu->NotifyHudScreenReached();
#ifdef NEMC_HAS_DYNARMIC
        auto r = cpu->CallGuestFunction(ok_va, sp, tpidr, 41ULL);
        EXPECT(r.ok() && r.value() == 42ULL);
#else
        (void)ok_va; (void)fault_va_code; (void)sp; (void)tpidr;
#endif
        cpu->DisableShutdownPersistence();
        cpu->FlushCodeCachePersistence();
    }
    EXPECT(!std::filesystem::exists(tmp_dir / "no_persist" / "jit_cache" / "v3" / "direct_hot_pcs.bin"));

#ifdef NEMC_HAS_DYNARMIC
    // 2. Guest fault atomically writes <cache_dir>/last_crash_report.txt with full diagnostics.
    {
        nemc::jit::CpuBackendConfig cfg{};
        cfg.enable_cycle_counting = false;
        cfg.enable_shared_code_cache = false;
        cfg.jit_cache_dir = tmp_dir / "fault_case" / "jit_cache";
        cfg.call_timeout_ms = 5000;
        auto cpu = nemc::jit::CreateCpuBackend(cfg);
        EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
        EXPECT(cpu->SetThreadName(tpidr, "TestFaultThread"));
        constexpr std::uint64_t kBadVa = 0x12340000ULL;
        auto r = cpu->CallGuestFunction(fault_va_code, sp, tpidr, kBadVa);
        EXPECT(!r.ok());
    }
    const auto report_path = tmp_dir / "fault_case" / "last_crash_report.txt";
    EXPECT(std::filesystem::is_regular_file(report_path));
    auto txt = nemc::ReadFileText(report_path);
    EXPECT(txt.ok());
    const std::string& body = txt.value();
    EXPECT(body.find("timestamp_utc=") != std::string::npos);
    EXPECT(body.find("tid=") != std::string::npos);
    EXPECT(body.find("thread_name=TestFaultThread") != std::string::npos);
    EXPECT(body.find("fault_va=0x12340000") != std::string::npos);
    EXPECT(body.find("veh_faults=") != std::string::npos);
    EXPECT(body.find("PC=") != std::string::npos && body.find("LR=") != std::string::npos);
#endif
}

inline void TestSelfModifyingCodeIcIvauAndIsb() {
#ifdef NEMC_HAS_DYNARMIC
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(128ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());

    auto driver_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    auto dyn_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    auto stack_reg = arena.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize64K, nemc::mem::Prot::RW);
    auto tls = nemc::thunk::AllocateBionicTls(arena);
    EXPECT(driver_reg.ok() && dyn_reg.ok() && stack_reg.ok() && tls.ok());

    // Driver: calls dyn_va via BLR, overwrites *(u32*)dyn_va = w1, executes IC IVAU + DSB ISH + ISB,
    // then calls dyn_va again via BLR and returns (first << 16) | second.
    const std::uint32_t smc_driver[] = {
        0xA9BD7BFDU, 0xA90153F3U, 0xA9025BF5U,
        0xAA0003F3U, 0xAA0103F4U,
        0xD63F0260U, // blr x19 (call #1: warms PIC/FDT/block cache)
        0xAA0003F5U, // mov x21, x0
        0xB9000274U, // str w20, [x19] (overwrite dynamic code in-place!)
        0xD50B7533U, // ic ivau, x19
        0xD5033B9FU, // dsb ish
        0xD5033FDFU, // isb
        0xD63F0260U, // blr x19 (call #2: must see patched instruction!)
        0xAA154000U, // orr x0, x0, x21, lsl #16
        0xA9425BF5U, 0xA94153F3U, 0xA8C37BFDU, 0xD65F03C0U,
    };
    EXPECT(arena.WriteBytes(driver_reg.value(), smc_driver, sizeof(smc_driver)));
    EXPECT(arena.Protect(driver_reg.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());

    const nemc::GuestAddr sp = nemc::AlignDown(stack_reg.value() + nemc::kPageSize64K - 64ULL, 16ULL);
    const nemc::GuestAddr tpidr = tls.value().tpidr_el0;
    const nemc::GuestAddr dyn_va = dyn_reg.value();

    for (bool use_shared : {false, true}) {
        const std::uint32_t init_code[2] = {0xD2800160U, 0xD65F03C0U}; // mov x0, #11 ; ret
        EXPECT(arena.WriteBytes(dyn_va, init_code, sizeof(init_code)));

        nemc::jit::CpuBackendConfig cfg{};
        cfg.enable_cycle_counting = false;
        cfg.enable_shared_code_cache = use_shared;
        cfg.shared_code_cache_bytes = 64ULL * 1024 * 1024;
        cfg.shared_region_bytes = 8ULL * 1024 * 1024;
        cfg.shared_worker_count = 2;
        cfg.call_timeout_ms = 5000;
        auto cpu = nemc::jit::CreateCpuBackend(cfg);
        EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
        cpu->NotifyHudScreenReached();

        constexpr std::uint32_t kMovX0_77 = 0xD28009A0U;
        auto r = cpu->CallGuestFunction(driver_reg.value(), sp, tpidr, dyn_va, kMovX0_77);
        EXPECT(r.ok() && r.value() == ((11ULL << 16) | 77ULL));

        // Also verify explicit host-driven InvalidateGuestCodeRange (mprotect/mmap hook).
        const std::uint32_t patch3[2] = {0xD2800C60U, 0xD65F03C0U}; // mov x0, #99 ; ret
        EXPECT(arena.WriteBytes(dyn_va, patch3, sizeof(patch3)));
        cpu->InvalidateGuestCodeRange(dyn_va, 64U);
        auto r2 = cpu->CallGuestFunction(dyn_va, sp, tpidr);
        EXPECT(r2.ok() && r2.value() == 99ULL);
    }
#endif
}

inline void RunServerJitV030Tests() {
    TestBackgroundWorkerStarvationBudgets();
    TestCrashReportPathResolution();
    TestInlineRdtscCntpctMonotonicParity();
    TestAdaptiveBurstGuardPromotionPicAndHeatRanking();
    TestDisableShutdownPersistenceAndCrashReport();
    TestSelfModifyingCodeIcIvauAndIsb();
}

} // namespace nemc::test_jit_v030
