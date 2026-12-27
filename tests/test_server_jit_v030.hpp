// SPDX-License-Identifier: Apache-2.0
// Unit tests for v0.3.0 JIT upgrades: heat-ranked SnapshotHotLocations, inline rdtsc CNTPCT,
// Adaptive Burst-Guard + selective promotion, WorkerPool Direct-IR promotion, & crash reports.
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
#include <thread>
#include <vector>

namespace nemc::jit {
[[nodiscard]] std::uint32_t MaxAdaptiveDirectIrThreads() noexcept;
[[nodiscard]] std::uint32_t ComputeAdaptiveDirectIrThreadsForHost(std::uint32_t hardware_threads) noexcept;
[[nodiscard]] std::uint32_t AdaptiveDirectIrActiveCount(const ICpuBackend& backend) noexcept;
[[nodiscard]] bool IsAdaptiveDirectIrSuppressedByLoadingPhase(const ICpuBackend& backend) noexcept;
[[nodiscard]] bool CanAdaptivelyPromoteDirectIr(bool loading_phase, bool already_adaptive,
                                                std::uint32_t current_adaptive_count,
                                                bool cache_stats_available,
                                                std::uint64_t baseline_reclaimed_segments) noexcept;
} // namespace nemc::jit

namespace nemc::test_jit_v030 {

struct ScopedTmpDir {
    std::filesystem::path dir;
    explicit ScopedTmpDir(const char* name) : dir(std::filesystem::temp_directory_path() / name) {
        std::error_code ec; std::filesystem::remove_all(dir, ec);
    }
    ~ScopedTmpDir() { std::error_code ec; std::filesystem::remove_all(dir, ec); }
};

inline nemc::jit::CpuBackendConfig MakeV030Cfg(bool shared, std::filesystem::path cache_dir = {}) {
    nemc::jit::CpuBackendConfig cfg{};
    cfg.enable_cycle_counting = false; cfg.enable_shared_code_cache = shared;
    cfg.shared_code_cache_bytes = 64ULL * 1024 * 1024; cfg.shared_region_bytes = 8ULL * 1024 * 1024;
    cfg.shared_worker_count = 2; cfg.jit_cache_dir = std::move(cache_dir);
    cfg.call_timeout_ms = 5000; cfg.worker_timeout_ms = 10000;
    return cfg;
}

template <typename Pred>
inline bool PollUntilMs(std::uint64_t timeout_ms, std::uint64_t step_ms, Pred&& pred) {
    const auto dl = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < dl) {
        if (pred()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(step_ms));
    }
    return pred();
}

#if defined(NEMC_HAS_DYNARMIC) && defined(NEMC_HAS_SHARED_CODE_CACHE)
inline void EmitPicBurstDriverAndTable(nemc::mem::FastmemArena& arena, nemc::GuestAddr dispatch_va,
                                       nemc::GuestAddr funcs_va, nemc::GuestAddr table_va, std::uint32_t num_funcs) {
    const std::uint32_t pic_driver[] = {
        0xA9BD7BFDU, 0xA90153F3U, 0xA9025BF5U, 0xAA0003F3U, 0xAA0103F4U, 0xAA0203F5U, 0xD2800016U,
        0xB4000114U, 0xD1000694U, 0x8A150289U, 0xF8697A6AU, 0xAA1603E0U, 0xD63F0140U, 0xAA0003F6U,
        0x17FFFFF9U, 0xAA1603E0U, 0xA9425BF5U, 0xA94153F3U, 0xA8C37BFDU, 0xD65F03C0U,
    };
    EXPECT(arena.WriteBytes(dispatch_va, pic_driver, sizeof(pic_driver)));
    std::vector<std::uint64_t> fn_ptrs(num_funcs, 0ULL);
    for (std::uint32_t k = 0; k < num_funcs; ++k) {
        const nemc::GuestAddr f_va = funcs_va + static_cast<std::uint64_t>(k) * 8ULL;
        const std::uint32_t f_insns[2] = {0x91000000U | (((k & 31U) + 1U) << 10), 0xD65F03C0U};
        EXPECT(arena.WriteBytes(f_va, f_insns, sizeof(f_insns)));
        fn_ptrs[k] = f_va;
    }
    EXPECT(arena.WriteBytes(table_va, fn_ptrs.data(), fn_ptrs.size() * sizeof(std::uint64_t)));
}
#endif

inline void TestBackgroundWorkerStarvationBudgets() {
    const std::uint32_t max_adaptive = nemc::jit::MaxAdaptiveDirectIrThreads();
    EXPECT(max_adaptive >= 4U && max_adaptive <= 10U);
    EXPECT(nemc::jit::ComputeAdaptiveDirectIrThreadsForHost(2U) == 4U &&
           nemc::jit::ComputeAdaptiveDirectIrThreadsForHost(4U) == 6U &&
           nemc::jit::ComputeAdaptiveDirectIrThreadsForHost(6U) == 8U &&
           nemc::jit::ComputeAdaptiveDirectIrThreadsForHost(8U) == 10U &&
           nemc::jit::ComputeAdaptiveDirectIrThreadsForHost(10U) == 10U &&
           nemc::jit::ComputeAdaptiveDirectIrThreadsForHost(16U) == 10U);

    static_assert(nemc::byob::ApkAssetStore::kPostHudCacheMaxBytes == 128ULL * 1024 * 1024);
    nemc::byob::ApkAssetStore store;
    EXPECT(store.cache_max_bytes() == 256ULL * 1024 * 1024);
    store.TrimAfterHud();
    EXPECT(store.cache_max_bytes() == nemc::byob::ApkAssetStore::kPostHudCacheMaxBytes);
}

inline void TestCrashReportPathResolution() {
    const auto p1 = nemc::jit::ResolveCrashReportPath({}, std::filesystem::path("cache") / "jit_cache");
    const auto p2 = nemc::jit::ResolveCrashReportPath({}, std::filesystem::path("cache") / "jit_cache" / "v3");
    const auto p3 = nemc::jit::ResolveCrashReportPath(std::filesystem::path("custom_dir"), std::filesystem::path("cache") / "jit_cache");
    EXPECT(p1.filename() == "last_crash_report.txt" && p1.parent_path().filename() == "cache" &&
           p2.filename() == "last_crash_report.txt" && p2.parent_path().filename() == "cache" &&
           p3.filename() == "last_crash_report.txt" && p3.parent_path().filename() == "custom_dir" &&
           nemc::jit::ResolveCrashReportPath({}, {}).empty());
}

inline void TestInlineRdtscCntpctMonotonicParity() {
#ifdef NEMC_HAS_DYNARMIC
    nemc::mem::FastmemArena arena; EXPECT(arena.Initialize(128ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena); EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks); EXPECT(thunks.Seal().ok());
    auto code_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    auto stack_reg = arena.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize64K, nemc::mem::Prot::RW);
    auto tls = nemc::thunk::AllocateBionicTls(arena);
    EXPECT(code_reg.ok() && stack_reg.ok() && tls.ok());

    const std::uint32_t cntpct_insns[] = {0xD53BE020U, 0xD65F03C0U}; // mrs x0, cntpct_el0 ; ret
    const nemc::GuestAddr entry = code_reg.value();
    EXPECT(arena.WriteBytes(entry, cntpct_insns, sizeof(cntpct_insns)) &&
           arena.Protect(entry, nemc::kPageSize16K, nemc::mem::Prot::RX).ok());
    const auto cfg = MakeV030Cfg(false);
    auto cpu = nemc::jit::CreateCpuBackend(cfg);
    EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
    cpu->NotifyHudScreenReached();

    const nemc::GuestAddr sp = nemc::AlignDown(stack_reg.value() + nemc::kPageSize64K - 64ULL, 16ULL);
    const nemc::GuestAddr tpidr = tls.value().tpidr_el0;
    std::uint64_t prev = 0;
    for (int i = 0; i < 64; ++i) {
        const auto t0 = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
        auto r = cpu->CallGuestFunction(entry, sp, tpidr);
        const auto t1 = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
        EXPECT(r.ok() && r.value() >= prev);
        prev = r.value();
        const std::uint64_t mid = t0 + ((t1 - t0) >> 1);
        EXPECT(((prev >= mid) ? (prev - mid) : (mid - prev)) < 2'000'000ULL);
    }
#endif
}

inline void TestAdaptiveBurstGuardPromotionPicAndHeatRanking() {
#if defined(NEMC_HAS_DYNARMIC) && defined(NEMC_HAS_SHARED_CODE_CACHE)
    ScopedTmpDir tmp("nemc_v030_burst_heat_test");
    nemc::mem::FastmemArena arena; EXPECT(arena.Initialize(128ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena); EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks); EXPECT(thunks.Seal().ok());
    auto code_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    auto table_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    auto stack_reg = arena.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize64K, nemc::mem::Prot::RW);
    auto tls = nemc::thunk::AllocateBionicTls(arena);
    EXPECT(code_reg.ok() && table_reg.ok() && stack_reg.ok() && tls.ok());

    const nemc::GuestAddr dispatch_va = code_reg.value();
    EmitPicBurstDriverAndTable(arena, dispatch_va, dispatch_va + 0x100, table_reg.value(), 32U);
    EXPECT(arena.Protect(dispatch_va, nemc::kPageSize16K, nemc::mem::Prot::RX).ok());
    const nemc::GuestAddr sp = nemc::AlignDown(stack_reg.value() + nemc::kPageSize64K - 64ULL, 16ULL);
    const nemc::GuestAddr tpidr = tls.value().tpidr_el0;
    const auto cfg = MakeV030Cfg(false, tmp.dir / "jit_cache");
    auto cpu = nemc::jit::CreateCpuBackend(cfg);
    EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
    cpu->RegisterCodeImage("test_v030.so", dispatch_va, nemc::kPageSize16K);
    cpu->SetLoadingPhase(true); cpu->NotifyHudScreenReached();

    auto r_mono = cpu->CallGuestFunction(dispatch_va, sp, tpidr, table_reg.value(), 20ULL, 0ULL);
    auto r_bi = cpu->CallGuestFunction(dispatch_va, sp, tpidr, table_reg.value(), 20ULL, 1ULL);
    EXPECT(r_mono.ok() && r_mono.value() == 20ULL && r_bi.ok() && r_bi.value() == 30ULL &&
           cpu->GetDirectIrTierStats().burst_fast_blocks == 0U);

    auto r_burst = cpu->CallGuestFunction(dispatch_va, sp, tpidr, table_reg.value(), 320ULL, 31ULL);
    EXPECT(r_burst.ok() && r_burst.value() == 5280ULL && cpu->GetDirectIrTierStats().burst_fast_blocks > 0U);
    for (int i = 0; i < 8; ++i) cpu->TickIdlePrewarm(2000ULL);
    EXPECT(cpu->GetDirectIrTierStats().burst_promoted_blocks > 0U);
    auto r_post = cpu->CallGuestFunction(dispatch_va, sp, tpidr, table_reg.value(), 320ULL, 31ULL);
    EXPECT(r_post.ok() && r_post.value() == 5280ULL);

    cpu->FlushCodeCachePersistence();
    const auto mpath = tmp.dir / "jit_cache" / "v3" / "direct_hot_pcs.bin";
    EXPECT(std::filesystem::is_regular_file(mpath));
    const nemc::jit::CodeImageDescriptor img{"test_v030.so", dispatch_va, nemc::kPageSize16K};
    const auto loaded = nemc::jit::LoadDirectHotManifest(
        mpath, nemc::jit::ComputeCodeImageFingerprint(std::span{&img, 1U}));
    EXPECT(loaded.size() >= 16U && loaded.front().hit_count > 1U &&
           loaded.front().hit_count > loaded.back().hit_count);
#endif
}

inline void TestDisableShutdownPersistenceAndCrashReport() {
    ScopedTmpDir tmp("nemc_v030_crash_persist_test");
    nemc::mem::FastmemArena arena; EXPECT(arena.Initialize(128ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena); EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks); EXPECT(thunks.Seal().ok());
    auto code_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    auto stack_reg = arena.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize64K, nemc::mem::Prot::RW);
    auto tls = nemc::thunk::AllocateBionicTls(arena);
    EXPECT(code_reg.ok() && stack_reg.ok() && tls.ok());

    const std::uint32_t ok_insns[] = {0x91000400U, 0xD65F03C0U}, fault_insns[] = {0xF9400000U, 0xD65F03C0U};
    const nemc::GuestAddr ok_va = code_reg.value(), fault_va_code = code_reg.value() + 0x40;
    EXPECT(arena.WriteBytes(ok_va, ok_insns, sizeof(ok_insns)) &&
           arena.WriteBytes(fault_va_code, fault_insns, sizeof(fault_insns)) &&
           arena.Protect(ok_va, nemc::kPageSize16K, nemc::mem::Prot::RX).ok());
    const nemc::GuestAddr sp = nemc::AlignDown(stack_reg.value() + nemc::kPageSize64K - 64ULL, 16ULL);
    const nemc::GuestAddr tpidr = tls.value().tpidr_el0;

    {
        const auto cfg = MakeV030Cfg(true, tmp.dir / "no_persist" / "jit_cache");
        auto cpu = nemc::jit::CreateCpuBackend(cfg);
        EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
        cpu->RegisterCodeImage("test_nopersist.so", ok_va, nemc::kPageSize16K);
        cpu->NotifyHudScreenReached();
#ifdef NEMC_HAS_DYNARMIC
        auto r = cpu->CallGuestFunction(ok_va, sp, tpidr, 41ULL);
        EXPECT(r.ok() && r.value() == 42ULL);
#else
        (void)fault_va_code; (void)sp; (void)tpidr;
#endif
        cpu->DisableShutdownPersistence(); cpu->FlushCodeCachePersistence();
    }
    EXPECT(!std::filesystem::exists(tmp.dir / "no_persist" / "jit_cache" / "v3" / "direct_hot_pcs.bin"));

#ifdef NEMC_HAS_DYNARMIC
    {
        const auto cfg = MakeV030Cfg(false, tmp.dir / "fault_case" / "jit_cache");
        auto cpu = nemc::jit::CreateCpuBackend(cfg);
        EXPECT(cpu->Initialize(arena, thunks, cfg).ok() && cpu->SetThreadName(tpidr, "TestFaultThread"));
        EXPECT(!cpu->CallGuestFunction(fault_va_code, sp, tpidr, 0x12340000ULL).ok());
    }
    const auto report_path = tmp.dir / "fault_case" / "last_crash_report.txt";
    EXPECT(std::filesystem::is_regular_file(report_path));
    auto txt = nemc::ReadFileText(report_path);
    EXPECT(txt.ok());
    const std::string& body = txt.value();
    EXPECT(body.find("timestamp_utc=") != std::string::npos && body.find("tid=") != std::string::npos &&
           body.find("thread_name=TestFaultThread") != std::string::npos &&
           body.find("fault_va=0x12340000") != std::string::npos &&
           body.find("veh_faults=") != std::string::npos &&
           body.find("PC=") != std::string::npos && body.find("LR=") != std::string::npos);
#endif
}

inline void TestSelfModifyingCodeIcIvauAndIsb() {
#ifdef NEMC_HAS_DYNARMIC
    nemc::mem::FastmemArena arena; EXPECT(arena.Initialize(128ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena); EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks); EXPECT(thunks.Seal().ok());
    auto driver_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    auto dyn_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    auto stack_reg = arena.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize64K, nemc::mem::Prot::RW);
    auto tls = nemc::thunk::AllocateBionicTls(arena);
    EXPECT(driver_reg.ok() && dyn_reg.ok() && stack_reg.ok() && tls.ok());

    const std::uint32_t smc_driver[] = {
        0xA9BD7BFDU, 0xA90153F3U, 0xA9025BF5U, 0xAA0003F3U, 0xAA0103F4U, 0xD63F0260U,
        0xAA0003F5U, 0xB9000274U, 0xD50B7533U, 0xD5033B9FU, 0xD5033FDFU, 0xD63F0260U,
        0xAA154000U, 0xA9425BF5U, 0xA94153F3U, 0xA8C37BFDU, 0xD65F03C0U,
    };
    EXPECT(arena.WriteBytes(driver_reg.value(), smc_driver, sizeof(smc_driver)) &&
           arena.Protect(driver_reg.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());
    const nemc::GuestAddr sp = nemc::AlignDown(stack_reg.value() + nemc::kPageSize64K - 64ULL, 16ULL);
    const nemc::GuestAddr tpidr = tls.value().tpidr_el0, dyn_va = dyn_reg.value();

    for (bool use_shared : {false, true}) {
        const std::uint32_t init_code[2] = {0xD2800160U, 0xD65F03C0U};
        EXPECT(arena.WriteBytes(dyn_va, init_code, sizeof(init_code)));
        const auto cfg = MakeV030Cfg(use_shared);
        auto cpu = nemc::jit::CreateCpuBackend(cfg);
        EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
        cpu->NotifyHudScreenReached();
        auto r = cpu->CallGuestFunction(driver_reg.value(), sp, tpidr, dyn_va, 0xD28009A0U);
        EXPECT(r.ok() && r.value() == ((11ULL << 16) | 77ULL));
        const std::uint32_t patch3[2] = {0xD2800C60U, 0xD65F03C0U};
        EXPECT(arena.WriteBytes(dyn_va, patch3, sizeof(patch3)));
        cpu->InvalidateGuestCodeRange(dyn_va, 64U);
        auto r2 = cpu->CallGuestFunction(dyn_va, sp, tpidr);
        EXPECT(r2.ok() && r2.value() == 99ULL);
    }
#endif
}

inline void TestAdaptivePromotionLoadingGateAndHwcapCrc32() {
    const std::uint32_t cap = nemc::jit::MaxAdaptiveDirectIrThreads();
    EXPECT(cap >= 4U && cap <= 10U && !nemc::jit::CanAdaptivelyPromoteDirectIr(true, false, 0U, true, 2ULL) &&
           !nemc::jit::CanAdaptivelyPromoteDirectIr(true, false, 0U, true, 16ULL) &&
           nemc::jit::CanAdaptivelyPromoteDirectIr(false, false, 0U, true, 2ULL) &&
           nemc::jit::CanAdaptivelyPromoteDirectIr(false, false, cap - 1U, true, 2ULL) &&
           !nemc::jit::CanAdaptivelyPromoteDirectIr(false, true, 0U, true, 2ULL) &&
           !nemc::jit::CanAdaptivelyPromoteDirectIr(false, false, cap, true, 2ULL) &&
           !nemc::jit::CanAdaptivelyPromoteDirectIr(false, false, 0U, false, 2ULL) &&
           !nemc::jit::CanAdaptivelyPromoteDirectIr(false, false, 0U, true, 1ULL));

    nemc::mem::FastmemArena arena; EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena); EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks); EXPECT(thunks.Seal().ok());

    const auto cfg = MakeV030Cfg(false);
    auto cpu = nemc::jit::CreateCpuBackend(cfg), cpu2 = nemc::jit::CreateCpuBackend(cfg);
    EXPECT(cpu->Initialize(arena, thunks, cfg).ok() && cpu2->Initialize(arena, thunks, cfg).ok());
    EXPECT(!nemc::jit::IsAdaptiveDirectIrSuppressedByLoadingPhase(*cpu) &&
           !nemc::jit::IsAdaptiveDirectIrSuppressedByLoadingPhase(*cpu2));
    cpu->SetLoadingPhase(true);
    EXPECT(nemc::jit::IsAdaptiveDirectIrSuppressedByLoadingPhase(*cpu) &&
           !nemc::jit::IsAdaptiveDirectIrSuppressedByLoadingPhase(*cpu2) &&
           !nemc::jit::CanAdaptivelyPromoteDirectIr(
               nemc::jit::IsAdaptiveDirectIrSuppressedByLoadingPhase(*cpu), false, 0U, true, 2ULL));
    cpu->SetLoadingPhase(false);
    EXPECT(nemc::jit::CanAdaptivelyPromoteDirectIr(
        nemc::jit::IsAdaptiveDirectIrSuppressedByLoadingPhase(*cpu), false, 0U, true, 2ULL));
    cpu->SetLoadingPhase(true); cpu->NotifyHudScreenReached();
    EXPECT(!nemc::jit::IsAdaptiveDirectIrSuppressedByLoadingPhase(*cpu));

    const nemc::ThunkId aux_id = thunks.FindThunkId("getauxval");
    EXPECT(aux_id != 0);
    nemc::thunk::GuestCpuState st{};
    st.x[0] = 16ULL; EXPECT(thunks.Dispatch(aux_id, st) && (st.x[0] & 0x83ULL) == 0x83ULL);
    st.x[0] = 6ULL; EXPECT(thunks.Dispatch(aux_id, st) && st.x[0] == nemc::kPageSize4K);
}

inline void TestWorkerPoolDirectIrPostHudBurstPromotionAndShutdown() {
#if defined(NEMC_HAS_DYNARMIC) && defined(NEMC_HAS_SHARED_CODE_CACHE)
    nemc::mem::FastmemArena arena; EXPECT(arena.Initialize(128ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena); EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    const nemc::GuestAddr nop_thunk = thunks.RegisterFast(
        "v030_nop_tick", "test", [](void*, nemc::thunk::GuestCpuState& s) { s.x[0] = 0ULL; }, nullptr, false, 0);
    const nemc::GuestAddr sleep_thunk = thunks.RegisterFast(
        "v030_sleep_poll", "test",
        [](void*, nemc::thunk::GuestCpuState& s) { std::this_thread::sleep_for(std::chrono::milliseconds(20)); s.x[0] = 0ULL; },
        nullptr, false, 0);
    EXPECT(nop_thunk != 0 && sleep_thunk != 0 && thunks.Seal().ok());

    auto code_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    auto data_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(code_reg.ok() && data_reg.ok());
    const nemc::GuestAddr dispatch_va = code_reg.value(), worker_va = dispatch_va + 0x100;
    const nemc::GuestAddr spin_va = dispatch_va + 0x200, poll_va = dispatch_va + 0x240, funcs_va = dispatch_va + 0x400;
    const nemc::GuestAddr table_va = data_reg.value(), name_va = table_va + 0x2800;
    const nemc::GuestAddr ready_va = table_va + 0x2840, gate_va = table_va + 0x2880;
    const nemc::GuestAddr arg_va = table_va + 0x28C0, poll_arg_va = table_va + 0x2940;
    EmitPicBurstDriverAndTable(arena, dispatch_va, funcs_va, table_va, 1024U);

    const std::uint32_t worker_code[] = {
        0xA9BD7BFDU, 0xA90153F3U, 0xA9025BF5U, 0xAA0003F3U, 0xF940026AU, 0xB400008AU,
        0xD28001E0U, 0xF9400661U, 0xD63F0140U, 0xF9401A74U, 0xB4000154U, 0xF940126AU,
        0xF9401660U, 0xD28080C1U, 0xD2807FE2U, 0xD63F0140U, 0xD2802015U, 0xD63F0280U,
        0xF10006B5U, 0x54FFFFC1U, 0xF9400A74U, 0xF9400E75U, 0x52800029U, 0xB9000289U,
        0xB94002A9U, 0x34FFFFE9U, 0xF940126AU, 0xF9401660U, 0xD2802801U, 0xD28003E2U,
        0xD63F0140U, 0xAA0003F6U, 0x52800049U, 0xB9000289U, 0xB94002A9U, 0x7100093FU,
        0x54FFFFC1U, 0xAA1603E0U, 0xA9425BF5U, 0xA94153F3U, 0xA8C37BFDU, 0xD65F03C0U,
    };
    const std::uint32_t spin_code[] = {0xB9400009U, 0x7100093FU, 0x54FFFFC1U, 0xD28000E0U, 0xD65F03C0U};
    const std::uint32_t poll_code[] = {
        0xA9BF7BFDU, 0xA9BF53F3U, 0xF9400013U, 0xF9400414U, 0xB9400269U, 0x7100093FU, 0x54000060U,
        0xD63F0280U, 0x17FFFFFCU, 0xA8C153F3U, 0xA8C17BFDU, 0xD2800000U, 0xD65F03C0U,
    };
    EXPECT(arena.WriteBytes(worker_va, worker_code, sizeof(worker_code)) &&
           arena.WriteBytes(spin_va, spin_code, sizeof(spin_code)) &&
           arena.WriteBytes(poll_va, poll_code, sizeof(poll_code)) &&
           arena.Protect(dispatch_va, nemc::kPageSize16K, nemc::mem::Prot::RX).ok());

    auto wait_u32 = [&](nemc::GuestAddr va, std::uint32_t target) {
        return PollUntilMs(4000ULL, 5ULL, [&]() {
            std::uint32_t v = 0; EXPECT(arena.ReadBytes(va, &v, sizeof(v))); return v >= target;
        });
    };
    const auto cfg = MakeV030Cfg(true); const std::uint32_t z = 0U, g1 = 1U, g2 = 2U;

    // Case A: Real OS CPU >= 35% (5x100ms=500ms) + 400ms stagger promotes busy workers only;
    //         idle/sleeping polling thread & FMOD stay excluded; Burst-Guard disabled on adaptive workers.
    {
        std::memcpy(arena.HostPtr(name_va), "WorkerPool-0", 13);
        const std::uint64_t args[7] = {thunks.FindStubAddr("prctl"), name_va, ready_va, gate_va, dispatch_va, table_va, 0ULL};
        const std::uint64_t poll_args[2] = {gate_va, sleep_thunk};
        EXPECT(arena.WriteBytes(ready_va, &z, 4) && arena.WriteBytes(gate_va, &z, 4) &&
               arena.WriteBytes(arg_va, args, sizeof(args)) && arena.WriteBytes(poll_arg_va, poll_args, sizeof(poll_args)));
        auto cpu = nemc::jit::CreateCpuBackend(cfg);
        EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
        thunks.SetThreadSpawner(cpu.get()); cpu->SetLoadingPhase(true);

        auto wp = cpu->SpawnThread({.start_routine = worker_va, .arg = arg_va, .stack_size = 256ULL * 1024});
        auto bg = cpu->SpawnThread({.start_routine = spin_va, .arg = gate_va, .stack_size = 256ULL * 1024});
        auto poll_w = cpu->SpawnThread({.start_routine = poll_va, .arg = poll_arg_va, .stack_size = 256ULL * 1024});
        EXPECT(wp.ok() && bg.ok() && poll_w.ok() &&
               cpu->SetThreadName(bg.value().thread_handle, "FMOD mixer") && wait_u32(ready_va, 1U));
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
        EXPECT(nemc::jit::AdaptiveDirectIrActiveCount(*cpu) == 0U);

        cpu->NotifyHudScreenReached();
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
        EXPECT(nemc::jit::AdaptiveDirectIrActiveCount(*cpu) == 0U);

        auto spin_w = cpu->SpawnThread({.start_routine = spin_va, .arg = gate_va, .stack_size = 256ULL * 1024});
        EXPECT(spin_w.ok() && PollUntilMs(4000ULL, 50ULL, [&]() {
            cpu->TickIdlePrewarm(500ULL);
            return nemc::jit::AdaptiveDirectIrActiveCount(*cpu) >= 1U;
        }));
        EXPECT(nemc::jit::AdaptiveDirectIrActiveCount(*cpu) == 1U);
        EXPECT(PollUntilMs(4000ULL, 50ULL, [&]() {
            cpu->TickIdlePrewarm(500ULL);
            return nemc::jit::AdaptiveDirectIrActiveCount(*cpu) >= 2U;
        }));
        for (int i = 0; i < 9; ++i) { cpu->TickIdlePrewarm(500ULL); std::this_thread::sleep_for(std::chrono::milliseconds(55)); }
        EXPECT(nemc::jit::AdaptiveDirectIrActiveCount(*cpu) == 2U); // poll_w (~0% CPU) & FMOD never promoted!
        EXPECT(arena.WriteBytes(gate_va, &g1, 4) && wait_u32(ready_va, 2U) && arena.WriteBytes(gate_va, &g2, 4));
        auto wp_res = cpu->JoinThread(wp.value().thread_handle);
        EXPECT(wp_res.ok() && wp_res.value() == 5280ULL);
        const auto tier = cpu->GetDirectIrTierStats();
        EXPECT(tier.post_hud_compiled_blocks > 0U && tier.burst_fast_blocks == 0U);
        cpu->RequestStopAllThreads(); cpu->JoinAllThreads();
        EXPECT(nemc::jit::AdaptiveDirectIrActiveCount(*cpu) == 0U && cpu->LastWorkerError().empty());
        thunks.SetThreadSpawner(nullptr);
    }

    // Case B: Pre-HUD promoted adaptive worker receives post_hud_active & reopt on HUD and compiles Superblocks directly.
    {
        const std::uint64_t args[7] = {0ULL, 0ULL, ready_va, gate_va, dispatch_va, table_va, nop_thunk};
        EXPECT(arena.WriteBytes(ready_va, &z, 4) && arena.WriteBytes(gate_va, &z, 4) && arena.WriteBytes(arg_va, args, sizeof(args)));
        auto cpu = nemc::jit::CreateCpuBackend(cfg);
        EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
        thunks.SetThreadSpawner(cpu.get());

        auto pre = cpu->SpawnThread({.start_routine = worker_va, .arg = arg_va, .stack_size = 256ULL * 1024});
        EXPECT(pre.ok() && wait_u32(ready_va, 1U) &&
               nemc::jit::AdaptiveDirectIrActiveCount(*cpu) == 1U && cpu->DirectIrPostHudReoptCount() == 0U);
        cpu->NotifyHudScreenReached();
        EXPECT(PollUntilMs(3000ULL, 5ULL, [&]() { return cpu->DirectIrPostHudReoptCount() >= 1U; }) &&
               cpu->DirectIrPostHudReoptCount() == 1U && arena.WriteBytes(gate_va, &g1, 4) &&
               wait_u32(ready_va, 2U) && arena.WriteBytes(gate_va, &g2, 4));
        auto r = cpu->JoinThread(pre.value().thread_handle);
        EXPECT(r.ok() && r.value() == 5280ULL);
        const auto tier = cpu->GetDirectIrTierStats();
        EXPECT(tier.post_hud_compiled_blocks > 0U && tier.burst_fast_blocks == 0U);
        cpu->RequestStopAllThreads(); cpu->JoinAllThreads();
        EXPECT(nemc::jit::AdaptiveDirectIrActiveCount(*cpu) == 0U && cpu->LastWorkerError().empty());
        thunks.SetThreadSpawner(nullptr);
    }
#endif
}

inline void RunServerJitV030Tests() {
    TestBackgroundWorkerStarvationBudgets(); TestAdaptivePromotionLoadingGateAndHwcapCrc32();
    TestWorkerPoolDirectIrPostHudBurstPromotionAndShutdown(); TestCrashReportPathResolution();
    TestInlineRdtscCntpctMonotonicParity(); TestAdaptiveBurstGuardPromotionPicAndHeatRanking();
    TestDisableShutdownPersistenceAndCrashReport(); TestSelfModifyingCodeIcIvauAndIsb();
}

} // namespace nemc::test_jit_v030
