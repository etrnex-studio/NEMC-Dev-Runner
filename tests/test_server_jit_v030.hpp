// SPDX-License-Identifier: Apache-2.0
// Unit tests for v0.3.0 JIT upgrades: heat-ranked SnapshotHotLocations, inline rdtsc CNTPCT,
// Adaptive Burst-Guard + selective promotion, WorkerPool Direct-IR promotion, & crash reports.
#pragma once
// nemc-size-exempt: Consolidated v0.3.0+ JIT direct-IR, loading-phase deferral, and burst-guard unit test suite.

#include "test_harness.hpp"
#include "nemc/byob/apk_asset_store.hpp"
#include "nemc/common/atomic_file.hpp"
#include "nemc/jit/cpu_backend.hpp"
#include "nemc/jit/dynarmic_backend.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <span>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace nemc::jit {
[[nodiscard]] std::uint32_t MaxAdaptiveDirectIrThreads() noexcept;
[[nodiscard]] std::uint32_t ComputeAdaptiveDirectIrThreadsForHost(std::uint32_t hardware_threads) noexcept;
[[nodiscard]] std::size_t ComputeAutoSharedCacheWorkersForHost(std::size_t capacity_bytes,
                                                               std::size_t region_size,
                                                               std::size_t hardware_threads) noexcept;
[[nodiscard]] std::uint32_t AdaptiveDirectIrActiveCount(const ICpuBackend& backend) noexcept;
[[nodiscard]] std::uint32_t DeferredPrimaryDirectIrCount(const ICpuBackend& backend) noexcept;
[[nodiscard]] bool IsThreadUsingDirectIr(const ICpuBackend& backend, std::uint64_t thread_handle) noexcept;
[[nodiscard]] std::size_t ThreadSlotCacheUsedBytes(const ICpuBackend& backend, std::uint64_t thread_handle) noexcept;
[[nodiscard]] std::size_t ThreadSlotCacheCapacityBytes(const ICpuBackend& backend, std::uint64_t thread_handle) noexcept;
[[nodiscard]] bool IsRenderDirectIrPrewarmReady(const ICpuBackend& backend) noexcept;
[[nodiscard]] std::uint64_t RenderDirectIrPrewarmHandoffCount(const ICpuBackend& backend) noexcept;
[[nodiscard]] bool IsAdaptiveDirectIrSuppressedByLoadingPhase(const ICpuBackend& backend) noexcept;
[[nodiscard]] bool CanAdaptivelyPromoteDirectIr(bool loading_phase, bool already_adaptive,
                                                std::uint32_t current_adaptive_count,
                                                bool cache_stats_available,
                                                std::uint64_t baseline_reclaimed_segments) noexcept;
[[nodiscard]] std::vector<DirectHotPcEntry> MergeHarvestedDirectHotEntriesForTest(
    std::span<const CodeImageDescriptor> images,
    std::span<const std::vector<std::pair<std::uint64_t, std::uint32_t>>> batches);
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

    static_assert(nemc::byob::ApkAssetStore::kPostHudCacheMaxBytes == 64ULL * 1024 * 1024);
    nemc::byob::ApkAssetStore store;
    EXPECT(store.cache_max_bytes() == 192ULL * 1024 * 1024);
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

    auto code_reg = arena.AllocateRegion(2U * nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    auto data_reg = arena.AllocateRegion(2U * nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(code_reg.ok() && data_reg.ok());
    const nemc::GuestAddr dispatch_va = code_reg.value(), worker_va = dispatch_va + 0x100;
    const nemc::GuestAddr spin_va = dispatch_va + 0x200, poll_va = dispatch_va + 0x240, funcs_va = dispatch_va + 0x400;
    const nemc::GuestAddr table_va = data_reg.value(), name_va = table_va + 0x4800;
    const nemc::GuestAddr ready_va = table_va + 0x4840, gate_va = table_va + 0x4880;
    const nemc::GuestAddr arg_va = table_va + 0x48C0, poll_arg_va = table_va + 0x4940;
    EmitPicBurstDriverAndTable(arena, dispatch_va, funcs_va, table_va, 2048U);

    const std::uint32_t worker_code[] = {
        0xA9BD7BFDU, 0xA90153F3U, 0xA9025BF5U, 0xAA0003F3U, 0xF940026AU, 0xB400008AU,
        0xD28001E0U, 0xF9400661U, 0xD63F0140U, 0xF9401A74U, 0xB4000154U, 0xF940126AU,
        0xF9401660U, 0xD2810101U, 0xD280FFE2U, 0xD63F0140U, 0xD2802015U, 0xD63F0280U,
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
           arena.Protect(dispatch_va, 2U * nemc::kPageSize16K, nemc::mem::Prot::RX).ok());

    auto wait_u32 = [&](nemc::GuestAddr va, std::uint32_t target) {
        return PollUntilMs(4000ULL, 5ULL, [&]() {
            std::uint32_t v = 0; EXPECT(arena.ReadBytes(va, &v, sizeof(v))); return v >= target;
        });
    };
    const auto cfg = MakeV030Cfg(true); const std::uint32_t z = 0U, g1 = 1U, g2 = 2U;

    // Case A: Real OS CPU >= 35% (5x100ms=500ms) + 600ms stagger promotes busy workers only;
    //         idle/sleeping polling thread & FMOD stay excluded; Burst-Guard enabled on adaptive workers.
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
        EXPECT(nemc::jit::ThreadSlotCacheCapacityBytes(*cpu, wp.value().thread_handle) == 32ULL * 1024 * 1024);
        EXPECT(arena.WriteBytes(gate_va, &g1, 4) && wait_u32(ready_va, 2U) && arena.WriteBytes(gate_va, &g2, 4));
        auto wp_res = cpu->JoinThread(wp.value().thread_handle);
        EXPECT(wp_res.ok() && wp_res.value() == 5280ULL);
        const auto tier = cpu->GetDirectIrTierStats();
        EXPECT(tier.post_hud_compiled_blocks > 0U && tier.burst_fast_blocks > 0U);
        cpu->RequestStopAllThreads(); cpu->JoinAllThreads();
        EXPECT(nemc::jit::AdaptiveDirectIrActiveCount(*cpu) == 0U && cpu->LastWorkerError().empty());
        thunks.SetThreadSpawner(nullptr);
    }

    // Case B: Pre-HUD promoted adaptive worker (>= 1024 blocks) receives post_hud_active & reopt on HUD with Burst-Guard active.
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
               cpu->DirectIrPostHudReoptCount() == 1U &&
               nemc::jit::ThreadSlotCacheCapacityBytes(*cpu, pre.value().thread_handle) == 32ULL * 1024 * 1024 &&
               arena.WriteBytes(gate_va, &g1, 4) &&
               wait_u32(ready_va, 2U) && arena.WriteBytes(gate_va, &g2, 4));
        auto r = cpu->JoinThread(pre.value().thread_handle);
        EXPECT(r.ok() && r.value() == 5280ULL);
        const auto tier = cpu->GetDirectIrTierStats();
        EXPECT(tier.post_hud_compiled_blocks > 0U && tier.burst_fast_blocks > 0U);
        cpu->RequestStopAllThreads(); cpu->JoinAllThreads();
        EXPECT(nemc::jit::AdaptiveDirectIrActiveCount(*cpu) == 0U && cpu->LastWorkerError().empty());
        thunks.SetThreadSpawner(nullptr);
    }
#endif
}

inline void TestLoadingPhaseDeferredPrimaryPromotionAndNoSharedFallback() {
    constexpr std::size_t kMiB = 1024U * 1024U;
    EXPECT(nemc::jit::ComputeAutoSharedCacheWorkersForHost(64U * kMiB, 8U * kMiB, 4U) == 3U &&
           nemc::jit::ComputeAutoSharedCacheWorkersForHost(64U * kMiB, 8U * kMiB, 12U) == 3U &&
           nemc::jit::ComputeAutoSharedCacheWorkersForHost(64U * kMiB, 8U * kMiB, 16U) == 3U);
    EXPECT(nemc::jit::ComputeAutoSharedCacheWorkersForHost(384U * kMiB, 8U * kMiB, 2U) == 3U &&
           nemc::jit::ComputeAutoSharedCacheWorkersForHost(384U * kMiB, 8U * kMiB, 4U) == 3U &&
           nemc::jit::ComputeAutoSharedCacheWorkersForHost(384U * kMiB, 8U * kMiB, 6U) == 4U &&
           nemc::jit::ComputeAutoSharedCacheWorkersForHost(384U * kMiB, 8U * kMiB, 8U) == 6U &&
           nemc::jit::ComputeAutoSharedCacheWorkersForHost(384U * kMiB, 8U * kMiB, 10U) == 8U &&
           nemc::jit::ComputeAutoSharedCacheWorkersForHost(384U * kMiB, 8U * kMiB, 12U) == 8U &&
           nemc::jit::ComputeAutoSharedCacheWorkersForHost(384U * kMiB, 8U * kMiB, 16U) == 8U);

#if defined(NEMC_HAS_DYNARMIC) && defined(NEMC_HAS_SHARED_CODE_CACHE)
    nemc::mem::FastmemArena arena; EXPECT(arena.Initialize(128ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena); EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks); EXPECT(thunks.Seal().ok());

    auto data_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    auto code_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(data_reg.ok() && code_reg.ok());
    const nemc::GuestAddr shadow_va = data_reg.value();
    const nemc::GuestAddr name_va = data_reg.value() + 0x100;
    const nemc::GuestAddr rt_ready_va = data_reg.value() + 0x140;
    const nemc::GuestAddr sv_ready_va = data_reg.value() + 0x160;
    const nemc::GuestAddr gate_va = data_reg.value() + 0x180;
    const nemc::GuestAddr rt_arg_va = data_reg.value() + 0x1C0;
    const nemc::GuestAddr sv_arg_va = data_reg.value() + 0x200;
    std::memcpy(arena.HostPtr(name_va), "MC_SERVER", 10);

    const nemc::GuestAddr rt_entry = code_reg.value();
    const nemc::GuestAddr sv_entry = code_reg.value() + 0x80;
    const std::uint32_t rt_insns[] = {
        0xF9400009U, 0x5280002AU, 0xB900012AU, 0xF940040BU, 0xD2800001U,
        0xB9400162U, 0x91000421U, 0x34FFFFC2U, 0x91019020U, 0xD65F03C0U,
    };
    const std::uint32_t sv_insns[] = {
        0xA9BF7BFDU, 0xA9BF53F3U, 0xAA0003F3U, 0xF940026AU, 0xF9400661U, 0xD28001E0U,
        0xD63F0140U, 0xF9400A69U, 0x52800022U, 0xB9000122U, 0xF9400E74U, 0xD2800001U,
        0xB9400282U, 0x91000421U, 0x34FFFFC2U, 0x91002C20U, 0xA8C153F3U, 0xA8C17BFDU, 0xD65F03C0U,
    };
    EXPECT(arena.WriteBytes(rt_entry, rt_insns, sizeof(rt_insns)) &&
           arena.WriteBytes(sv_entry, sv_insns, sizeof(sv_insns)) &&
           arena.Protect(code_reg.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());

    const std::uint64_t rt_args[2] = {rt_ready_va, gate_va};
    const std::uint64_t sv_args[4] = {thunks.FindStubAddr("prctl"), name_va, sv_ready_va, gate_va};
    EXPECT(sv_args[0] != 0ULL && arena.WriteBytes(rt_arg_va, rt_args, sizeof(rt_args)) &&
           arena.WriteBytes(sv_arg_va, sv_args, sizeof(sv_args)));

    auto wait_u32 = [&](nemc::GuestAddr va, std::uint32_t target) {
        return PollUntilMs(4000ULL, 5ULL, [&]() {
            std::uint32_t v = 0; EXPECT(arena.ReadBytes(va, &v, sizeof(v))); return v >= target;
        });
    };
    const std::uint32_t z = 0U, go = 1U;

    // (a) SharedCodeCache + loading_phase: RenderThread & ServerThread stay on SharedCodeCache until HUD,
    //     then promote cleanly to Direct-IR without consuming adaptive slots or wasting pre-HUD ClearCache().
    {
        EXPECT(arena.WriteBytes(rt_ready_va, &z, 4) && arena.WriteBytes(sv_ready_va, &z, 4) &&
               arena.WriteBytes(gate_va, &z, 4));
        auto cfg = MakeV030Cfg(true);
        cfg.gl_shadow_guest_va = shadow_va;
        auto cpu = nemc::jit::CreateCpuBackend(cfg);
        EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
        thunks.SetThreadSpawner(cpu.get());
        cpu->SetLoadingPhase(true);

        auto rt = cpu->SpawnThread({.start_routine = rt_entry, .arg = rt_arg_va, .stack_size = 256ULL * 1024});
        auto sv = cpu->SpawnThread({.start_routine = sv_entry, .arg = sv_arg_va, .stack_size = 256ULL * 1024});
        EXPECT(rt.ok() && sv.ok() && wait_u32(rt_ready_va, 1U) && wait_u32(sv_ready_va, 1U));
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        EXPECT(!nemc::jit::IsThreadUsingDirectIr(*cpu, rt.value().thread_handle) &&
               !nemc::jit::IsThreadUsingDirectIr(*cpu, sv.value().thread_handle) &&
               nemc::jit::DeferredPrimaryDirectIrCount(*cpu) == 2U &&
               nemc::jit::AdaptiveDirectIrActiveCount(*cpu) == 0U);

        cpu->NotifyHudScreenReached();
        EXPECT(PollUntilMs(4000ULL, 5ULL, [&]() { return cpu->DirectIrPostHudReoptCount() >= 2U; }) &&
               cpu->DirectIrPostHudReoptCount() == 2U &&
               nemc::jit::IsThreadUsingDirectIr(*cpu, rt.value().thread_handle) &&
               nemc::jit::IsThreadUsingDirectIr(*cpu, sv.value().thread_handle) &&
               nemc::jit::ThreadSlotCacheCapacityBytes(*cpu, rt.value().thread_handle) == 128ULL * 1024 * 1024 &&
               nemc::jit::ThreadSlotCacheCapacityBytes(*cpu, sv.value().thread_handle) == 64ULL * 1024 * 1024 &&
               nemc::jit::DeferredPrimaryDirectIrCount(*cpu) == 0U &&
               nemc::jit::AdaptiveDirectIrActiveCount(*cpu) == 0U);

        EXPECT(arena.WriteBytes(gate_va, &go, 4));
        auto rt_res = cpu->JoinThread(rt.value().thread_handle);
        auto sv_res = cpu->JoinThread(sv.value().thread_handle);
        EXPECT(rt_res.ok() && rt_res.value() > 100ULL && sv_res.ok() && sv_res.value() > 11ULL);
        const auto tier = cpu->GetDirectIrTierStats();
        EXPECT(tier.full_clears == 0U && tier.post_hud_compiled_blocks >= 2U);
        cpu->RequestStopAllThreads(); cpu->JoinAllThreads();
        EXPECT(nemc::jit::AdaptiveDirectIrActiveCount(*cpu) == 0U &&
               nemc::jit::DeferredPrimaryDirectIrCount(*cpu) == 0U &&
               cpu->ThreadStats().threads_detached_on_shutdown == 0U && cpu->LastWorkerError().empty());
        thunks.SetThreadSpawner(nullptr);
    }

    // (b) --no-shared-jit (shared_cache == nullptr): RenderThread uses immediate Direct-IR even during loading_phase.
    {
        EXPECT(arena.WriteBytes(rt_ready_va, &z, 4) && arena.WriteBytes(gate_va, &z, 4));
        auto cfg = MakeV030Cfg(false);
        cfg.gl_shadow_guest_va = shadow_va;
        auto cpu = nemc::jit::CreateCpuBackend(cfg);
        EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
        thunks.SetThreadSpawner(cpu.get());
        cpu->SetLoadingPhase(true);

        auto rt = cpu->SpawnThread({.start_routine = rt_entry, .arg = rt_arg_va, .stack_size = 256ULL * 1024});
        EXPECT(rt.ok() && wait_u32(rt_ready_va, 1U) &&
               nemc::jit::IsThreadUsingDirectIr(*cpu, rt.value().thread_handle) &&
               nemc::jit::ThreadSlotCacheCapacityBytes(*cpu, rt.value().thread_handle) == 128ULL * 1024 * 1024 &&
               nemc::jit::DeferredPrimaryDirectIrCount(*cpu) == 0U &&
               nemc::jit::AdaptiveDirectIrActiveCount(*cpu) == 0U);

        cpu->NotifyHudScreenReached();
        EXPECT(PollUntilMs(4000ULL, 5ULL, [&]() { return cpu->DirectIrPostHudReoptCount() >= 1U; }) &&
               arena.WriteBytes(gate_va, &go, 4));
        auto rt_res = cpu->JoinThread(rt.value().thread_handle);
        EXPECT(rt_res.ok() && rt_res.value() > 100ULL && cpu->GetDirectIrTierStats().full_clears >= 1U);
        cpu->RequestStopAllThreads(); cpu->JoinAllThreads();
        EXPECT(cpu->ThreadStats().threads_detached_on_shutdown == 0U && cpu->LastWorkerError().empty());
        thunks.SetThreadSpawner(nullptr);
    }
#endif
}

inline void TestBackgroundRenderDirectIrPrewarmHandoffAndCancel() {
#if defined(NEMC_HAS_DYNARMIC) && defined(NEMC_HAS_SHARED_CODE_CACHE)
    ScopedTmpDir tmp("nemc_bg_render_prewarm_test");
    nemc::mem::FastmemArena arena; EXPECT(arena.Initialize(128ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena); EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks); EXPECT(thunks.Seal().ok());

    auto code_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    auto data_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(code_reg.ok() && data_reg.ok());

    const nemc::GuestAddr dispatch_va = code_reg.value();
    const nemc::GuestAddr rt_va = code_reg.value() + 0x100;
    const nemc::GuestAddr funcs_va = code_reg.value() + 0x200;
    const nemc::GuestAddr shadow_va = data_reg.value();
    const nemc::GuestAddr table_va = data_reg.value() + 0x100;
    const nemc::GuestAddr ready_va = data_reg.value() + 0x1200;
    const nemc::GuestAddr gate_va = data_reg.value() + 0x1240;
    const nemc::GuestAddr arg_va = data_reg.value() + 0x1280;

    EmitPicBurstDriverAndTable(arena, dispatch_va, funcs_va, table_va, 256U);
    // rt_va(x0 = arg_va): arg[0]=ready_va, arg[1]=gate_va, arg[2]=dispatch_va, arg[3]=table_va
    // Sets *ready_va = 1, spins while *gate_va == 0, then calls dispatch_va(table_va, 256, 255) and returns x0.
    const std::uint32_t rt_insns[] = {
        0xA9BF7BFDU, // stp x29, x30, [sp, #-16]!
        0xA9BF53F3U, // stp x19, x20, [sp, #-16]!
        0xAA0003F3U, // mov x19, x0
        0xF9400269U, // ldr x9, [x19, #0] (ready_va)
        0x5280002AU, // mov w10, #1
        0xB900012AU, // str w10, [x9]
        0xF9400674U, // ldr x20, [x19, #8] (gate_va)
        0xB940028AU, // ldr w10, [x20]
        0x34FFFFEAU, // cbz w10, .-4
        0xF9400E60U, // ldr x0, [x19, #24] (table_va)
        0xD2802001U, // mov x1, #256
        0xD2801FE2U, // mov x2, #255
        0xF9400A6AU, // ldr x10, [x19, #16] (dispatch_va)
        0xD63F0140U, // blr x10
        0xA8C153F3U, // ldp x19, x20, [sp], #16
        0xA8C17BFDU, // ldp x29, x30, [sp], #16
        0xD65F03C0U, // ret
    };
    EXPECT(arena.WriteBytes(rt_va, rt_insns, sizeof(rt_insns)) &&
           arena.Protect(code_reg.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());

    const std::uint64_t rt_args[4] = {ready_va, gate_va, dispatch_va, table_va};
    EXPECT(arena.WriteBytes(arg_va, rt_args, sizeof(rt_args)));

    auto wait_u32 = [&](nemc::GuestAddr va, std::uint32_t target) {
        return PollUntilMs(4000ULL, 5ULL, [&]() {
            std::uint32_t v = 0; EXPECT(arena.ReadBytes(va, &v, sizeof(v))); return v >= target;
        });
    };
    const std::uint32_t z = 0U, go = 1U;
    constexpr std::uint64_t kExpectedSum = 4224ULL; // 8 * (32 * 33 / 2)

    // Phase 1: Cold run — deferred RenderThread promotes at HUD, executes 256 hot functions,
    //          and HarvestFromJit persists direct_hot_pcs.bin on clean shutdown.
    {
        EXPECT(arena.WriteBytes(ready_va, &z, 4) && arena.WriteBytes(gate_va, &z, 4));
        auto cfg = MakeV030Cfg(true, tmp.dir / "jit_cache");
        cfg.gl_shadow_guest_va = shadow_va;
        auto cpu = nemc::jit::CreateCpuBackend(cfg);
        EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
        thunks.SetThreadSpawner(cpu.get());
        cpu->RegisterCodeImage("test_bg_prewarm.so", code_reg.value(), nemc::kPageSize16K);
        cpu->SetLoadingPhase(true);

        auto rt = cpu->SpawnThread({.start_routine = rt_va, .arg = arg_va, .stack_size = 256ULL * 1024});
        EXPECT(rt.ok() && wait_u32(ready_va, 1U) &&
               !nemc::jit::IsThreadUsingDirectIr(*cpu, rt.value().thread_handle) &&
               nemc::jit::DeferredPrimaryDirectIrCount(*cpu) == 1U);

        cpu->NotifyHudScreenReached();
        EXPECT(PollUntilMs(4000ULL, 5ULL, [&]() {
            return nemc::jit::IsThreadUsingDirectIr(*cpu, rt.value().thread_handle);
        }));
        EXPECT(arena.WriteBytes(gate_va, &go, 4));
        auto rt_res = cpu->JoinThread(rt.value().thread_handle);
        EXPECT(rt_res.ok() && rt_res.value() == kExpectedSum);
        cpu->FlushCodeCachePersistence();
        EXPECT(cpu->GetDirectIrTierStats().manifest_entries_saved >= 64U &&
               std::filesystem::is_regular_file(tmp.dir / "jit_cache" / "v3" / "direct_hot_pcs.bin"));
        cpu->RequestStopAllThreads(); cpu->JoinAllThreads();
        thunks.SetThreadSpawner(nullptr);
    }

    // Phase 2: Warm run — background prewarm populates RenderThread's Direct-IR slot during loading_phase,
    //          then NotifyHudScreenReached() performs instant warm handoff with prewarmed_blocks > 0!
    {
        EXPECT(arena.WriteBytes(ready_va, &z, 4) && arena.WriteBytes(gate_va, &z, 4));
        auto cfg = MakeV030Cfg(true, tmp.dir / "jit_cache");
        cfg.gl_shadow_guest_va = shadow_va;
        auto cpu = nemc::jit::CreateCpuBackend(cfg);
        EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
        thunks.SetThreadSpawner(cpu.get());
        cpu->RegisterCodeImage("test_bg_prewarm.so", code_reg.value(), nemc::kPageSize16K);
        cpu->RestoreCodeCachePersistence();
        EXPECT(cpu->GetDirectIrTierStats().manifest_entries_loaded >= 64U);
        cpu->SetLoadingPhase(true);

        auto rt = cpu->SpawnThread({.start_routine = rt_va, .arg = arg_va, .stack_size = 256ULL * 1024});
        EXPECT(rt.ok() && wait_u32(ready_va, 1U));
        EXPECT(PollUntilMs(3000ULL, 5ULL, [&]() { return nemc::jit::IsRenderDirectIrPrewarmReady(*cpu); }));
        EXPECT(!nemc::jit::IsThreadUsingDirectIr(*cpu, rt.value().thread_handle) &&
               nemc::jit::DeferredPrimaryDirectIrCount(*cpu) == 1U &&
               nemc::jit::RenderDirectIrPrewarmHandoffCount(*cpu) == 0ULL);

        cpu->NotifyHudScreenReached();
        EXPECT(PollUntilMs(4000ULL, 5ULL, [&]() {
            return nemc::jit::IsThreadUsingDirectIr(*cpu, rt.value().thread_handle);
        }));
        EXPECT(nemc::jit::RenderDirectIrPrewarmHandoffCount(*cpu) == 1ULL &&
               cpu->GetDirectIrTierStats().prewarmed_blocks >= 32U &&
               nemc::jit::ThreadSlotCacheCapacityBytes(*cpu, rt.value().thread_handle) == 128ULL * 1024 * 1024 &&
               nemc::jit::ThreadSlotCacheUsedBytes(*cpu, rt.value().thread_handle) > 0U &&
               nemc::jit::ThreadSlotCacheUsedBytes(*cpu, rt.value().thread_handle) <= 64ULL * 1024 * 1024);
        EXPECT(arena.WriteBytes(gate_va, &go, 4));
        auto rt_res = cpu->JoinThread(rt.value().thread_handle);
        EXPECT(rt_res.ok() && rt_res.value() == kExpectedSum);
        // Verify warm-session FlushCodeCachePersistence preserves prewarmed hot blocks (no Session-2 wipeout).
        cpu->FlushCodeCachePersistence();
        EXPECT(cpu->GetDirectIrTierStats().manifest_entries_saved >= 64U);
        const nemc::jit::CodeImageDescriptor img{"test_bg_prewarm.so", code_reg.value(), nemc::kPageSize16K};
        const auto s2_manifest = nemc::jit::LoadDirectHotManifest(
            tmp.dir / "jit_cache" / "v3" / "direct_hot_pcs.bin",
            nemc::jit::ComputeCodeImageFingerprint(std::span{&img, 1U}));
        EXPECT(s2_manifest.size() >= 64U);
        cpu->RequestStopAllThreads(); cpu->JoinAllThreads();
        EXPECT(cpu->ThreadStats().threads_detached_on_shutdown == 0U && cpu->LastWorkerError().empty());
        thunks.SetThreadSpawner(nullptr);
    }

    // Phase 3: Early cancellation — StopAll + JoinAll BEFORE HUD cancels & joins background prewarm cleanly!
    {
        EXPECT(arena.WriteBytes(ready_va, &z, 4) && arena.WriteBytes(gate_va, &z, 4));
        auto cfg = MakeV030Cfg(true, tmp.dir / "jit_cache");
        cfg.gl_shadow_guest_va = shadow_va;
        auto cpu = nemc::jit::CreateCpuBackend(cfg);
        EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
        thunks.SetThreadSpawner(cpu.get());
        cpu->RegisterCodeImage("test_bg_prewarm.so", code_reg.value(), nemc::kPageSize16K);
        cpu->RestoreCodeCachePersistence();
        cpu->SetLoadingPhase(true);

        auto rt = cpu->SpawnThread({.start_routine = rt_va, .arg = arg_va, .stack_size = 256ULL * 1024});
        EXPECT(rt.ok() && wait_u32(ready_va, 1U));
        std::this_thread::sleep_for(std::chrono::milliseconds(2));

        const auto stop_t0 = std::chrono::steady_clock::now();
        cpu->RequestStopAllThreads();
        cpu->JoinAllThreads();
        const auto stop_ms = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - stop_t0).count());
        EXPECT(stop_ms < 500ULL &&
               !nemc::jit::IsRenderDirectIrPrewarmReady(*cpu) &&
               nemc::jit::RenderDirectIrPrewarmHandoffCount(*cpu) == 0ULL &&
               cpu->ThreadStats().threads_detached_on_shutdown == 0U &&
               cpu->LastWorkerError().empty());
        thunks.SetThreadSpawner(nullptr);
    }
#endif
}

inline void TestJoinThreadShutdownRaceAndInlineSemWaitWaiters() {
#ifdef NEMC_HAS_DYNARMIC
    nemc::mem::FastmemArena arena; EXPECT(arena.Initialize(128ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena); EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks); EXPECT(thunks.Seal().ok());

    auto code_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    auto data_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    auto stack_reg = arena.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize64K, nemc::mem::Prot::RW);
    auto tls = nemc::thunk::AllocateBionicTls(arena);
    EXPECT(code_reg.ok() && data_reg.ok() && stack_reg.ok() && tls.ok());

    // 1. Concurrent JoinThread(B) vs RequestStopAllThreads() + JoinAllThreads() must not std::terminate() or leak B.
    const std::uint32_t spin_insns[] = {0xB9400009U, 0x34FFFFE9U, 0xD2800000U, 0xD65F03C0U}; // loop: ldr w9,[x0]; cbz w9,loop; mov x0,#0; ret
    EXPECT(arena.WriteBytes(code_reg.value(), spin_insns, sizeof(spin_insns)) &&
           arena.Protect(code_reg.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());
    const std::uint32_t zero = 0U;
    EXPECT(arena.WriteBytes(data_reg.value(), &zero, 4));
    {
        const auto cfg = MakeV030Cfg(false);
        auto cpu = nemc::jit::CreateCpuBackend(cfg);
        EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
        auto worker = cpu->SpawnThread({.start_routine = code_reg.value(), .arg = data_reg.value(), .stack_size = 256ULL * 1024});
        EXPECT(worker.ok());
        std::thread joiner([&]() {
            (void)cpu->JoinThread(worker.value().thread_handle);
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
        const auto t0 = std::chrono::steady_clock::now();
        cpu->RequestStopAllThreads();
        cpu->JoinAllThreads();
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        joiner.join();
        EXPECT(ms < 1000 && cpu->ThreadStats().threads_detached_on_shutdown == 0U);
    }

    // 2. Inline sem_wait checks sem->waiters == 0 (traps to Host when waiters > 0); sem_trywait stays fast-path.
    {
        const auto cfg = MakeV030Cfg(false);
        auto cpu = nemc::jit::CreateCpuBackend(cfg);
        EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
        const nemc::GuestAddr sp = nemc::AlignDown(stack_reg.value() + nemc::kPageSize64K - 64ULL, 16ULL);
        const nemc::GuestAddr tpidr = tls.value().tpidr_el0;
        const nemc::GuestAddr sem_va = data_reg.value() + 0x100;
        const nemc::GuestAddr sem_wait_stub = thunks.FindStubAddr("sem_wait");
        const nemc::GuestAddr sem_trywait_stub = thunks.FindStubAddr("sem_trywait");
        EXPECT(sem_wait_stub != 0 && sem_trywait_stub != 0);

        // waiters == 0 -> zero-trap inline decrement.
        const std::uint32_t sem_uncontended[4] = {0x53454D31U, 1U, 0U, 0U};
        EXPECT(arena.WriteBytes(sem_va, sem_uncontended, sizeof(sem_uncontended)));
        auto r0 = cpu->CallGuestFunction(sem_wait_stub, sp, tpidr, sem_va);
        std::uint32_t count_after = 99U;
        EXPECT(r0.ok() && r0.value() == 0ULL && cpu->LastExecutionStats().thunk_calls == 0ULL &&
               arena.ReadBytes(sem_va + 4, &count_after, 4) && count_after == 0U);

        // waiters > 0 on sem_trywait -> still zero-trap fast-path.
        const std::uint32_t sem_with_waiters[4] = {0x53454D31U, 1U, 1U, 0U};
        EXPECT(arena.WriteBytes(sem_va, sem_with_waiters, sizeof(sem_with_waiters)));
        auto r1 = cpu->CallGuestFunction(sem_trywait_stub, sp, tpidr, sem_va);
        EXPECT(r1.ok() && r1.value() == 0ULL && cpu->LastExecutionStats().thunk_calls == 0ULL &&
               arena.ReadBytes(sem_va + 4, &count_after, 4) && count_after == 0U);

        // waiters > 0 on sem_wait -> yields to Host slow-path (thunk_calls >= 1) instead of barging.
        EXPECT(arena.WriteBytes(sem_va, sem_with_waiters, sizeof(sem_with_waiters)));
        auto r2 = cpu->CallGuestFunction(sem_wait_stub, sp, tpidr, sem_va);
        EXPECT(r2.ok() && r2.value() == 0ULL && cpu->LastExecutionStats().thunk_calls >= 1ULL);
    }
#endif
}

inline void TestDirectHotPrewarmHarvestDedupAndCap() {
    const std::vector<nemc::jit::CodeImageDescriptor> images = {
        {"libminecraftpe.so", 0x10000000ULL, 0x01000000U},
    };
    std::vector<std::vector<std::pair<std::uint64_t, std::uint32_t>>> batches;
    // Batch 1: 3000 distinct entries with hit_counts 1..3000.
    std::vector<std::pair<std::uint64_t, std::uint32_t>> b1;
    b1.reserve(3000U);
    for (std::uint32_t i = 0; i < 3000U; ++i) {
        b1.emplace_back(0x10000000ULL + static_cast<std::uint64_t>(i) * 4ULL, i + 1U);
    }
    batches.push_back(std::move(b1));
    // Batch 2: duplicate entry #10 with higher score (99999), duplicate entry #20 with lower score (5),
    // plus 3000 more entries (3000..5999) pushing total past kMaxDirectHotPcEntries (4096).
    std::vector<std::pair<std::uint64_t, std::uint32_t>> b2;
    b2.reserve(3002U);
    b2.emplace_back(0x10000000ULL + 10ULL * 4ULL, 99999U);
    b2.emplace_back(0x10000000ULL + 20ULL * 4ULL, 5U);
    for (std::uint32_t i = 3000U; i < 6000U; ++i) {
        b2.emplace_back(0x10000000ULL + static_cast<std::uint64_t>(i) * 4ULL, i + 1U);
    }
    batches.push_back(std::move(b2));
    // Batch 3: repeat batch 2 across simulated multi-world exits (must never grow past cap).
    batches.push_back(batches.back());

    const auto merged = nemc::jit::MergeHarvestedDirectHotEntriesForTest(images, batches);
    EXPECT(merged.size() == nemc::jit::kMaxDirectHotPcEntries);

    bool found_upgraded = false;
    std::uint32_t upgraded_count = 0U;
    std::uint32_t min_hits = UINT32_MAX;
    for (const auto& e : merged) {
        if (e.rva_offset == 10ULL * 4ULL) {
            found_upgraded = true;
            ++upgraded_count;
            EXPECT(e.hit_count == 99999U);
        }
        if (e.hit_count < min_hits) min_hits = e.hit_count;
    }
    EXPECT(found_upgraded && upgraded_count == 1U);
    // Top 4096 entries out of {1..6000 with #10 boosted to 99999} must all have hits >= 1906.
    EXPECT(min_hits >= 1906U);
}

inline void TestLobbyExitDemotesAdaptiveWorkersAndKeepsRenderWarm() {
#if defined(NEMC_HAS_DYNARMIC) && defined(NEMC_HAS_SHARED_CODE_CACHE)
    nemc::mem::FastmemArena arena; EXPECT(arena.Initialize(128ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena); EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks); EXPECT(thunks.Seal().ok());

    auto code_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    auto data_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    auto shadow_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(code_reg.ok() && data_reg.ok() && shadow_reg.ok());

    // Tight busy loop checking gate_va == 2 to exit; returns 77.
    const std::uint32_t spin_code[] = {0xB9400009U, 0x7100093FU, 0x54FFFFC1U, 0xD28009A0U, 0xD65F03C0U};
    const nemc::GuestAddr spin_va = code_reg.value();
    const nemc::GuestAddr gate_va = data_reg.value();
    const std::uint32_t z = 0U, stop_val = 2U;
    EXPECT(arena.WriteBytes(spin_va, spin_code, sizeof(spin_code)) &&
           arena.Protect(spin_va, nemc::kPageSize16K, nemc::mem::Prot::RX).ok() &&
           arena.WriteBytes(gate_va, &z, sizeof(z)));

    auto cfg = MakeV030Cfg(true);
    cfg.gl_shadow_guest_va = shadow_reg.value();
    auto cpu_base = nemc::jit::CreateCpuBackend(cfg);
    auto* dyn = dynamic_cast<nemc::jit::DynarmicBackend*>(cpu_base.get());
    EXPECT(dyn != nullptr && cpu_base->Initialize(arena, thunks, cfg).ok());
    dyn->SetLobbyAdaptiveDemoteDelayMsForTest(25ULL);

    std::atomic<std::uint32_t> exit_hook_calls{0U};
    cpu_base->SetThreadExitHook([&](nemc::GuestAddr) { exit_hook_calls.fetch_add(1U, std::memory_order_relaxed); });

    thunks.SetThreadSpawner(cpu_base.get());
    cpu_base->SetLoadingPhase(true);

    // First spawned thread is RenderThread (guest_tid == kVirtualGuestTid + 1); second is adaptive compute worker.
    auto render_t = cpu_base->SpawnThread({.start_routine = spin_va, .arg = gate_va, .stack_size = 256ULL * 1024});
    auto worker_t = cpu_base->SpawnThread({.start_routine = spin_va, .arg = gate_va, .stack_size = 256ULL * 1024});
    EXPECT(render_t.ok() && worker_t.ok());
    EXPECT(nemc::jit::DeferredPrimaryDirectIrCount(*cpu_base) == 1U);

    // Reach HUD #1: RenderThread promotes to Direct-IR (128 MiB); worker adaptively promotes after cooldown.
    cpu_base->NotifyHudScreenReached();
    EXPECT(PollUntilMs(3000ULL, 10ULL, [&]() {
        return nemc::jit::IsThreadUsingDirectIr(*cpu_base, render_t.value().thread_handle);
    }));
    EXPECT(PollUntilMs(4500ULL, 50ULL, [&]() {
        cpu_base->TickIdlePrewarm(500ULL);
        return nemc::jit::AdaptiveDirectIrActiveCount(*cpu_base) >= 1U &&
               nemc::jit::IsThreadUsingDirectIr(*cpu_base, worker_t.value().thread_handle);
    }));

    // Save & Quit window suppression: busy worker MUST NOT promote while suppressed,
    // and cancelling back to hud_screen re-enables promotion cleanly!
    cpu_base->SetAdaptivePromotionSuppressed(true);
    EXPECT(dyn->IsAdaptivePromotionSuppressed());
    auto saving_w = cpu_base->SpawnThread({.start_routine = spin_va, .arg = gate_va, .stack_size = 256ULL * 1024});
    EXPECT(saving_w.ok());
    for (int i = 0; i < 14; ++i) {
        cpu_base->TickIdlePrewarm(500ULL);
        std::this_thread::sleep_for(std::chrono::milliseconds(55));
    }
    EXPECT(nemc::jit::AdaptiveDirectIrActiveCount(*cpu_base) == 1U &&
           !nemc::jit::IsThreadUsingDirectIr(*cpu_base, saving_w.value().thread_handle));

    cpu_base->SetAdaptivePromotionSuppressed(false);
    EXPECT(!dyn->IsAdaptivePromotionSuppressed());
    EXPECT(PollUntilMs(4500ULL, 50ULL, [&]() {
        cpu_base->TickIdlePrewarm(500ULL);
        return nemc::jit::AdaptiveDirectIrActiveCount(*cpu_base) >= 2U &&
               nemc::jit::IsThreadUsingDirectIr(*cpu_base, saving_w.value().thread_handle);
    }));

    // Exit World #1 -> Lobby: TickIdlePrewarm runs ONLY Lobby demotion when !in_world_active
    // (demotes all adaptive workers back to SharedCodeCache, never promotes lobby_w, keeps RenderThread warm)!
    cpu_base->SetAdaptivePromotionSuppressed(true);
    cpu_base->NotifyWorldExitedToLobby();
    EXPECT(!dyn->IsInWorldActive() && !dyn->IsAdaptivePromotionSuppressed());
    auto lobby_w = cpu_base->SpawnThread({.start_routine = spin_va, .arg = gate_va, .stack_size = 256ULL * 1024});
    EXPECT(lobby_w.ok());
    std::this_thread::sleep_for(std::chrono::milliseconds(40));
    EXPECT(PollUntilMs(3000ULL, 20ULL, [&]() {
        cpu_base->TickIdlePrewarm(500ULL);
        return nemc::jit::AdaptiveDirectIrActiveCount(*cpu_base) == 0U &&
               !nemc::jit::IsThreadUsingDirectIr(*cpu_base, worker_t.value().thread_handle) &&
               !nemc::jit::IsThreadUsingDirectIr(*cpu_base, saving_w.value().thread_handle);
    }));
    // RenderThread MUST stay Direct-IR warm; lobby_w MUST NOT promote in Lobby!
    EXPECT(nemc::jit::IsThreadUsingDirectIr(*cpu_base, render_t.value().thread_handle));
    EXPECT(!nemc::jit::IsThreadUsingDirectIr(*cpu_base, lobby_w.value().thread_handle));

    // Re-enter World #2 loading: loading phase re-armed; World #2 HUD must NOT ClearCache RenderThread!
    cpu_base->NotifyWorldLoadingStarted();
    EXPECT(dyn->IsInWorldActive() && nemc::jit::IsAdaptiveDirectIrSuppressedByLoadingPhase(*cpu_base));
    const auto clears_before = cpu_base->GetDirectIrTierStats().full_clears;
    cpu_base->NotifyHudScreenReached();
    EXPECT(!nemc::jit::IsAdaptiveDirectIrSuppressedByLoadingPhase(*cpu_base));
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    EXPECT(nemc::jit::IsThreadUsingDirectIr(*cpu_base, render_t.value().thread_handle));
    EXPECT(cpu_base->GetDirectIrTierStats().full_clears == clears_before);

    EXPECT(arena.WriteBytes(gate_va, &stop_val, sizeof(stop_val)));
    auto rr = cpu_base->JoinThread(render_t.value().thread_handle);
    auto wr = cpu_base->JoinThread(worker_t.value().thread_handle);
    auto sr = cpu_base->JoinThread(saving_w.value().thread_handle);
    auto lr = cpu_base->JoinThread(lobby_w.value().thread_handle);
    EXPECT(rr.ok() && rr.value() == 77ULL && wr.ok() && wr.value() == 77ULL &&
           sr.ok() && sr.value() == 77ULL && lr.ok() && lr.value() == 77ULL);
    EXPECT(exit_hook_calls.load(std::memory_order_acquire) == 4U);
    cpu_base->SetThreadExitHook({});
    thunks.SetThreadSpawner(nullptr);
#endif
}

inline void TestCompactPatchTableLinkingUnpatchAndClearCacheDecommit() {
#if defined(NEMC_HAS_DYNARMIC) && defined(NEMC_HAS_SHARED_CODE_CACHE)
    nemc::mem::FastmemArena arena; EXPECT(arena.Initialize(128ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena); EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks); EXPECT(thunks.Seal().ok());

    constexpr std::uint32_t kChainBlocks = 2048U;
    constexpr std::size_t kCodeBytes = nemc::AlignUp(static_cast<std::size_t>(kChainBlocks) * 16U + 64U, nemc::kPageSize16K);
    auto code_reg = arena.AllocateRegion(kCodeBytes, nemc::kPageSize16K, nemc::mem::Prot::RW);
    auto stack_reg = arena.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize64K, nemc::mem::Prot::RW);
    auto tls = nemc::thunk::AllocateBionicTls(arena);
    EXPECT(code_reg.ok() && stack_reg.ok() && tls.ok());

    // Emit a 2048-block linked chain (each block: add x0, x0, #1; cbz x1, +8 -> forces real LinkBlock/LinkBlockFast patch sites).
    const nemc::GuestAddr base_va = code_reg.value();
    for (std::uint32_t i = 0; i < kChainBlocks; ++i) {
        const nemc::GuestAddr b_va = base_va + static_cast<std::uint64_t>(i) * 16ULL;
        const std::uint32_t insns[4] = {
            0x91000400U, // add x0, x0, #1
            (i + 1U < kChainBlocks) ? 0xB4000041U : 0xD503201FU, // cbz x1, +8 (runtime x1==0 -> next block) or nop
            0xD65F03C0U, // ret
            0x14000001U, // b +4 (next block)
        };
        EXPECT(arena.WriteBytes(b_va, insns, sizeof(insns)));
    }
    EXPECT(arena.Protect(base_va, kCodeBytes, nemc::mem::Prot::RX).ok());

    auto cfg = MakeV030Cfg(false); // Direct-IR main slot exercises EmitX64 compact patch_head_slots & block_descriptors.
    auto cpu = nemc::jit::CreateCpuBackend(cfg);
    auto* dyn = dynamic_cast<nemc::jit::DynarmicBackend*>(cpu.get());
    EXPECT(dyn != nullptr && cpu->Initialize(arena, thunks, cfg).ok());
    const nemc::GuestAddr sp = nemc::AlignDown(stack_reg.value() + nemc::kPageSize64K - 64ULL, 16ULL);
    const nemc::GuestAddr tpidr = tls.value().tpidr_el0;

    auto r0 = cpu->CallGuestFunction(base_va, sp, tpidr, 0ULL, 0ULL);
    EXPECT(r0.ok() && r0.value() == static_cast<std::uint64_t>(kChainBlocks));
    const std::size_t used_before_clear = dyn->MainSlotCacheUsedBytes();
    EXPECT(used_before_clear > 0U);

    // Patch middle block #1024 to add #10 instead of #1, invalidate its range -> tests compact Unpatch() + re-Patch().
    const nemc::GuestAddr mid_va = base_va + 1024ULL * 16ULL;
    EXPECT(arena.Protect(base_va, kCodeBytes, nemc::mem::Prot::RW).ok());
    const std::uint32_t add10 = 0x91002800U; // add x0, x0, #10
    EXPECT(arena.WriteBytes(mid_va, &add10, sizeof(add10)));
    EXPECT(arena.Protect(base_va, kCodeBytes, nemc::mem::Prot::RX).ok());
    cpu->InvalidateGuestCodeRange(mid_va, 16U);
    auto r1 = cpu->CallGuestFunction(base_va, sp, tpidr, 0ULL, 0ULL);
    EXPECT(r1.ok() && r1.value() == static_cast<std::uint64_t>(kChainBlocks + 9U));

    // Trigger full ClearCache() via post-HUD reopt (decommits unused RWX tail + releases compact patch/descriptor tables), then re-run single tail block + full chain!
    cpu->NotifyHudScreenReached();
    const nemc::GuestAddr tail_va = base_va + static_cast<std::uint64_t>(kChainBlocks - 1U) * 16ULL;
    auto r_tail = cpu->CallGuestFunction(tail_va, sp, tpidr, 41ULL, 0ULL);
    EXPECT(r_tail.ok() && r_tail.value() == 42ULL);
    const std::size_t used_after_clear = dyn->MainSlotCacheUsedBytes();
    EXPECT(cpu->GetDirectIrTierStats().full_clears >= 1U && used_after_clear < used_before_clear);
    auto r2 = cpu->CallGuestFunction(base_va, sp, tpidr, 5ULL, 0ULL);
    EXPECT(r2.ok() && r2.value() == static_cast<std::uint64_t>(5U + kChainBlocks + 9U));
#endif
}

inline void RunServerJitV030Tests() {
    TestBackgroundWorkerStarvationBudgets(); TestAdaptivePromotionLoadingGateAndHwcapCrc32();
    TestLoadingPhaseDeferredPrimaryPromotionAndNoSharedFallback();
    TestBackgroundRenderDirectIrPrewarmHandoffAndCancel();
    TestJoinThreadShutdownRaceAndInlineSemWaitWaiters();
    TestWorkerPoolDirectIrPostHudBurstPromotionAndShutdown(); TestCrashReportPathResolution();
    TestInlineRdtscCntpctMonotonicParity(); TestAdaptiveBurstGuardPromotionPicAndHeatRanking();
    TestDisableShutdownPersistenceAndCrashReport(); TestSelfModifyingCodeIcIvauAndIsb();
    TestDirectHotPrewarmHarvestDedupAndCap();
    TestLobbyExitDemotesAdaptiveWorkersAndKeepsRenderWarm();
    TestCompactPatchTableLinkingUnpatchAndClearCacheDecommit();
}

} // namespace nemc::test_jit_v030
