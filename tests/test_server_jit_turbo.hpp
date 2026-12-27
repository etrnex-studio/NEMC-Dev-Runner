// SPDX-License-Identifier: Apache-2.0
// Unit tests for post-HUD Direct-IR ClearCache + Superblocks, ResetCallRegisters & nested slots (J-A3),
// PGO direct_hot_pcs.bin idle-drip (J-B1b), and RSB=64/FDT turbo.
#pragma once

#include "test_harness.hpp"
#include "test_server_jit_v030.hpp"
#include "nemc/common/device_profile.hpp"
#include "nemc/jit/cpu_backend.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

namespace nemc::test_jit_turbo {

inline void TestTopologyCoreSelection() {
    EXPECT(nemc::SelectGuestCpuCoresForTopology(2U, 4U) == 4U && nemc::SelectGuestCpuCoresForTopology(4U, 8U) == 6U);
    EXPECT(nemc::SelectGuestCpuCoresForTopology(6U, 12U) == 8U && nemc::SelectGuestCpuCoresForTopology(8U, 16U) == 10U);
    EXPECT(nemc::SelectGuestCpuCoresForTopology(12U, 24U) == 12U && nemc::SelectGuestCpuCoresForTopology(16U, 32U) == 12U);
    EXPECT(nemc::SelectGuestCpuCoresForTopology(6U, 6U) == 6U && nemc::SelectGuestCpuCoresForTopology(8U, 8U) == 8U &&
           nemc::SelectGuestCpuCoresForTopology(2U, 2U) == 2U && nemc::SelectGuestCpuCoresForTopology(0U, 0U) == 1U);
    const std::uint32_t detected = nemc::DetectOptimalGuestCoreCount();
    EXPECT(detected >= nemc::kMinDynamicGuestCores && detected <= nemc::kMaxDynamicGuestCores);
}

inline void TestPgoManifestRoundtripAndCap() {
    static_assert(nemc::jit::kMaxDirectHotPcEntries == 4096U);
    const std::vector<nemc::jit::CodeImageDescriptor> imgs_a = {{"libb.so", 0x200000ULL, 0x4000U}, {"liba.so", 0x100000ULL, 0x8000U}};
    const std::vector<nemc::jit::CodeImageDescriptor> imgs_b = {{"liba.so", 0x500000ULL, 0x8000U}, {"libb.so", 0x600000ULL, 0x4000U}};
    const std::vector<nemc::jit::CodeImageDescriptor> imgs_c = {{"liba.so", 0x500000ULL, 0x9000U}, {"libb.so", 0x600000ULL, 0x4000U}};
    const std::uint64_t fp_a = nemc::jit::ComputeCodeImageFingerprint(imgs_a);
    EXPECT(fp_a != 0ULL && fp_a == nemc::jit::ComputeCodeImageFingerprint(imgs_b) && fp_a != nemc::jit::ComputeCodeImageFingerprint(imgs_c));

    const auto tmp_dir = std::filesystem::temp_directory_path() / "nemc_pgo_manifest_test";
    std::error_code ec; std::filesystem::remove_all(tmp_dir, ec);
    struct Cleanup { std::filesystem::path d; ~Cleanup() { std::error_code e; std::filesystem::remove_all(d, e); } } cleanup{tmp_dir};
    const auto manifest_path = tmp_dir / "direct_hot_pcs.bin";
    std::vector<nemc::jit::DirectHotPcEntry> raw = {
        {0x100ULL, 5U, 0U, 0x02U}, {0x200ULL, 50U, 0U, 0x00U}, {0x100ULL, 70U, 0U, 0x00U},
        {0x303ULL, 999U, 0U, 0x00U}, {0x400ULL, 12U, 1U, 0x00U},
    };
    auto saved = nemc::jit::SaveDirectHotManifest(manifest_path, fp_a, raw);
    EXPECT(saved.ok() && saved.value() == 3U);
    const auto loaded = nemc::jit::LoadDirectHotManifest(manifest_path, fp_a);
    EXPECT(loaded.size() == 3U && loaded[0].rva_offset == 0x100ULL && loaded[0].hit_count == 75U && loaded[0].flags_hi == 0U);
    EXPECT(loaded[1].rva_offset == 0x200ULL && loaded[1].hit_count == 50U && loaded[2].rva_offset == 0x400ULL && loaded[2].image_index == 1U);
    EXPECT(nemc::jit::LoadDirectHotManifest(manifest_path, fp_a ^ 1ULL).empty());
    { std::fstream fs(manifest_path, std::ios::in | std::ios::out | std::ios::binary); fs.seekp(35); char b = 0; fs.read(&b, 1); b ^= 0x01; fs.seekp(35); fs.write(&b, 1); }
    EXPECT(nemc::jit::LoadDirectHotManifest(manifest_path, fp_a).empty());
    { std::ofstream ofs(manifest_path, std::ios::binary | std::ios::trunc); ofs.write("NEMCHPC1\x01\x00", 10); }
    EXPECT(nemc::jit::LoadDirectHotManifest(manifest_path, fp_a).empty());

    // Verify kMaxDirectHotPcEntries (4096) PGO cap retains the hottest entries in descending hit_count order.
    std::vector<nemc::jit::DirectHotPcEntry> bulk;
    bulk.reserve(4500U);
    for (std::uint32_t i = 0; i < 4500U; ++i) {
        bulk.push_back(nemc::jit::DirectHotPcEntry{static_cast<std::uint64_t>(i) * 4ULL, i + 1U, 0U, 0U});
    }
    auto capped = nemc::jit::SaveDirectHotManifest(manifest_path, fp_a, std::move(bulk));
    EXPECT(capped.ok() && capped.value() == nemc::jit::kMaxDirectHotPcEntries);
    const auto loaded_cap = nemc::jit::LoadDirectHotManifest(manifest_path, fp_a);
    EXPECT(loaded_cap.size() == 4096U && loaded_cap.front().hit_count == 4500U && loaded_cap.back().hit_count == 405U);
}

inline void TestSharedCacheBootPriorityAndWorkerCount() {
#ifdef NEMC_HAS_SHARED_CODE_CACHE
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(128ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());

    nemc::jit::CpuBackendConfig cfg{};
    cfg.enable_cycle_counting = false;
    cfg.enable_shared_code_cache = true;
    cfg.shared_code_cache_bytes = 64ULL * 1024 * 1024;
    cfg.shared_region_bytes = 8ULL * 1024 * 1024;
    cfg.shared_worker_count = 0;
    cfg.call_timeout_ms = 5000;
    cfg.worker_timeout_ms = 5000;

    auto cpu = nemc::jit::CreateCpuBackend(cfg);
    EXPECT(cpu->Initialize(arena, thunks, cfg).ok());

    cpu->SetLoadingPhase(true);
    const auto loading_stats = cpu->GetSharedCacheStats();
    EXPECT(loading_stats.enabled && loading_stats.worker_count == 3U && loading_stats.loading_phase);
#ifdef _WIN32
    EXPECT(loading_stats.worker_thread_priority == 0);
#endif

    cpu->NotifyHudScreenReached();
    const auto steady_stats = cpu->GetSharedCacheStats();
    EXPECT(steady_stats.enabled && steady_stats.worker_count == 3U && !steady_stats.loading_phase);
#ifdef _WIN32
    EXPECT(steady_stats.worker_thread_priority == -1);
#endif
#endif
}

inline void TestPostHudClearCacheOnRenderAndServer() {
#ifdef NEMC_HAS_DYNARMIC
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(128ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());

    auto data_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(data_reg.ok());
    const nemc::GuestAddr shadow_va = data_reg.value();
    const nemc::GuestAddr name_va = data_reg.value() + 0x100;
    const nemc::GuestAddr ready_va = data_reg.value() + 0x140;
    const nemc::GuestAddr gate_va = data_reg.value() + 0x180;
    const nemc::GuestAddr arg_va = data_reg.value() + 0x1C0;
    std::memcpy(arena.HostPtr(name_va), "MC_SERVER", 10);
    const std::uint32_t zero = 0;
    EXPECT(arena.WriteBytes(ready_va, &zero, sizeof(zero)));
    EXPECT(arena.WriteBytes(gate_va, &zero, sizeof(zero)));

    const nemc::GuestAddr prctl_stub = thunks.FindStubAddr("prctl");
    EXPECT(prctl_stub != 0);
    const std::uint64_t server_args[4] = {prctl_stub, name_va, ready_va, gate_va};
    EXPECT(arena.WriteBytes(arg_va, server_args, sizeof(server_args)));

    auto code_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(code_reg.ok());
    const nemc::GuestAddr render_entry = code_reg.value();
    const nemc::GuestAddr server_entry = code_reg.value() + 0x80;

    const std::uint32_t render_insns[] = {
        0xD2800001U, 0xB9400002U, 0x91000421U, 0x34FFFFC2U, 0x91001C20U, 0xD65F03C0U,
    };
    const std::uint32_t server_insns[] = {
        0xA9BF7BFDU, 0xA9BF53F3U, 0xAA0003F3U, 0xF940026AU, 0xF9400661U, 0xD28001E0U,
        0xD63F0140U, 0xF9400A69U, 0x52800022U, 0xB9000122U, 0xF9400E74U, 0xD2800001U,
        0xB9400282U, 0x91000421U, 0x34FFFFC2U, 0x91002C20U, 0xA8C153F3U, 0xA8C17BFDU, 0xD65F03C0U,
    };
    EXPECT(arena.WriteBytes(render_entry, render_insns, sizeof(render_insns)));
    EXPECT(arena.WriteBytes(server_entry, server_insns, sizeof(server_insns)));
    EXPECT(arena.Protect(code_reg.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());

    nemc::jit::CpuBackendConfig cfg{};
    cfg.enable_cycle_counting = false;
    cfg.enable_shared_code_cache = true;
    cfg.shared_code_cache_bytes = 64ULL * 1024 * 1024;
    cfg.shared_region_bytes = 8ULL * 1024 * 1024;
    cfg.gl_shadow_guest_va = shadow_va;
    cfg.worker_timeout_ms = 5000;

    auto cpu = nemc::jit::CreateCpuBackend(cfg);
    EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
    thunks.SetThreadSpawner(cpu.get());
    cpu->SetLoadingPhase(true);

    auto rt = cpu->SpawnThread({.start_routine = render_entry, .arg = gate_va, .stack_size = 256ULL * 1024});
    auto sv = cpu->SpawnThread({.start_routine = server_entry, .arg = arg_va, .stack_size = 256ULL * 1024});
    EXPECT(rt.ok() && sv.ok());

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    std::uint32_t ready = 0;
    while (std::chrono::steady_clock::now() < deadline) {
        EXPECT(arena.ReadBytes(ready_va, &ready, sizeof(ready)));
        if (ready != 0) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    EXPECT(ready == 1U);
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    EXPECT(cpu->DirectIrPostHudReoptCount() == 0U);

    // One-time post-HUD ClearCache triggers cooperatively on BOTH RenderThread and MC_SERVER.
    cpu->NotifyHudScreenReached();
    const auto reopt_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (std::chrono::steady_clock::now() < reopt_deadline && cpu->DirectIrPostHudReoptCount() < 2U) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    EXPECT(cpu->DirectIrPostHudReoptCount() == 2U);
    cpu->NotifyHudScreenReached();
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    EXPECT(cpu->DirectIrPostHudReoptCount() == 2U);

    const std::uint32_t go = 1;
    EXPECT(arena.WriteBytes(gate_va, &go, sizeof(go)));
    auto rt_res = cpu->JoinThread(rt.value().thread_handle);
    auto sv_res = cpu->JoinThread(sv.value().thread_handle);
    EXPECT(rt_res.ok() && rt_res.value() > 7ULL && sv_res.ok() && sv_res.value() > 11ULL && cpu->LastWorkerError().empty());
#ifdef NEMC_HAS_SHARED_CODE_CACHE
    const auto tier = cpu->GetDirectIrTierStats();
    EXPECT(tier.full_clears == 2U && tier.post_hud_compiled_blocks >= 2U);
#endif
    thunks.SetThreadSpawner(nullptr);
#endif
}

inline void TestDirectIrDispatchTurboAndRsb64() {
#ifdef NEMC_HAS_DYNARMIC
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

    const nemc::GuestAddr adr_br_va = code_reg.value();
    const nemc::GuestAddr rec_va = code_reg.value() + 0x40;
    const nemc::GuestAddr dispatch_va = code_reg.value() + 0x100;
    const nemc::GuestAddr handlers_va = code_reg.value() + 0x200;

    const std::uint32_t adr_br_insns[] = {0x10000049U, 0xD61F0120U, 0x91003400U, 0xD65F03C0U};
    const std::uint32_t rec_insns[] = {
        0xB5000040U, 0xD65F03C0U, 0xA9BF7BFDU, 0xD1000400U,
        0x97FFFFFCU, 0x91000400U, 0xA8C17BFDU, 0xD65F03C0U,
    };
    const std::uint32_t dispatch_insns[] = {
        0xA9BD7BFDU, 0xA90153F3U, 0xA9025BF5U, 0xAA0003F3U, 0xAA0103F4U, 0xD2800015U, 0xD2800016U,
        0xB4000134U, 0x92400EA9U, 0xF8697A6AU, 0xAA1603E0U, 0xD63F0140U, 0xAA0003F6U, 0x910006B5U,
        0xD1000694U, 0x17FFFFF8U, 0xAA1603E0U, 0xA9425BF5U, 0xA94153F3U, 0xA8C37BFDU, 0xD65F03C0U,
    };
    EXPECT(arena.WriteBytes(adr_br_va, adr_br_insns, sizeof(adr_br_insns)));
    EXPECT(arena.WriteBytes(rec_va, rec_insns, sizeof(rec_insns)));
    EXPECT(arena.WriteBytes(dispatch_va, dispatch_insns, sizeof(dispatch_insns)));

    std::uint64_t handler_ptrs[16]{};
    for (std::uint32_t k = 0; k < 16U; ++k) {
        const nemc::GuestAddr h_va = handlers_va + static_cast<std::uint64_t>(k) * 8ULL;
        const std::uint32_t h_insns[2] = {0x91000000U | ((k + 1U) << 10), 0xD65F03C0U};
        EXPECT(arena.WriteBytes(h_va, h_insns, sizeof(h_insns)));
        handler_ptrs[k] = h_va;
    }
    EXPECT(arena.WriteBytes(table_reg.value(), handler_ptrs, sizeof(handler_ptrs)));
    EXPECT(arena.Protect(code_reg.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());

    const nemc::GuestAddr sp = nemc::AlignDown(stack_reg.value() + nemc::kPageSize64K - 64ULL, 16ULL);
    const nemc::GuestAddr tpidr = tls.value().tpidr_el0;

    for (bool cycle_counting : {false, true}) {
        nemc::jit::CpuBackendConfig cfg{};
        cfg.enable_cycle_counting = cycle_counting;
        cfg.enable_shared_code_cache = false;
        cfg.max_ticks_per_call = 500'000ULL;
        cfg.call_timeout_ms = 5000;

        auto cpu = nemc::jit::CreateCpuBackend(cfg);
        EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
        cpu->SetLoadingPhase(true);
        auto r0 = cpu->CallGuestFunction(adr_br_va, sp, tpidr, 29ULL);
        EXPECT(r0.ok() && r0.value() == 42ULL);
        EXPECT(cpu->DirectIrPostHudReoptCount() == 0U);
#ifdef NEMC_HAS_SHARED_CODE_CACHE
        EXPECT(cpu->GetDirectIrTierStats().post_hud_compiled_blocks == 0U);
#endif

        cpu->NotifyHudScreenReached();
        auto r1 = cpu->CallGuestFunction(adr_br_va, sp, tpidr, 100ULL);
        EXPECT(r1.ok() && r1.value() == 113ULL);
        EXPECT(cpu->DirectIrPostHudReoptCount() == 1U);

        for (int iter = 0; iter < 4; ++iter) {
            auto r2 = cpu->CallGuestFunction(rec_va, sp, tpidr, 56ULL);
            EXPECT(r2.ok() && r2.value() == 56ULL);
            auto r3 = cpu->CallGuestFunction(dispatch_va, sp, tpidr, table_reg.value(), 160ULL);
            EXPECT(r3.ok() && r3.value() == 1360ULL);
        }
        EXPECT(cpu->DirectIrPostHudReoptCount() == 1U);
#ifdef NEMC_HAS_SHARED_CODE_CACHE
        const auto tier = cpu->GetDirectIrTierStats();
        EXPECT(tier.full_clears == 1U && tier.post_hud_compiled_blocks > 0U);
#endif
    }
#endif
}

inline void TestResetCallRegistersNestedSlotsAndIdleDripRoundtrip() {
#if defined(NEMC_HAS_DYNARMIC) && defined(NEMC_HAS_SHARED_CODE_CACHE)
    const auto tmp_dir = std::filesystem::temp_directory_path() / "nemc_jb1b_idle_drip_test";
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

    nemc::jit::ICpuBackend* active_cpu = nullptr;
    nemc::GuestAddr leaf_entry = 0;
    const nemc::GuestAddr nested_cb_stub = thunks.Register("invoke_nested_cb", "test",
        [&](nemc::thunk::GuestCpuState& st) {
            auto r = active_cpu->InvokeGuestCallback(leaf_entry, st.x[0]);
            st.x[0] = r.ok() ? r.value() : 0ULL;
        });
    EXPECT(nested_cb_stub != 0ULL && thunks.Seal().ok());

    auto code_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    auto stack_reg = arena.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize64K, nemc::mem::Prot::RW);
    auto tls = nemc::thunk::AllocateBionicTls(arena);
    EXPECT(code_reg.ok() && stack_reg.ok() && tls.ok());

    const nemc::GuestAddr outer_entry = code_reg.value();
    leaf_entry = code_reg.value() + 0x40;
    const std::uint32_t outer_insns[] = {0xA9BF7BFDU, 0xD63F0020U, 0x91001400U, 0xA8C17BFDU, 0xD65F03C0U};
    const std::uint32_t leaf_insns[] = {0x91004400U, 0xD65F03C0U};
    EXPECT(arena.WriteBytes(outer_entry, outer_insns, sizeof(outer_insns)));
    EXPECT(arena.WriteBytes(leaf_entry, leaf_insns, sizeof(leaf_insns)));
    EXPECT(arena.Protect(code_reg.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());

    const nemc::GuestAddr sp = nemc::AlignDown(stack_reg.value() + nemc::kPageSize64K - 64ULL, 16ULL);
    const nemc::GuestAddr tpidr = tls.value().tpidr_el0;

    // Session 1: verify ResetCallRegisters + nested_slots preserved across HUD ClearCache + direct_hot_pcs.bin persist!
    {
        nemc::jit::CpuBackendConfig cfg{};
        cfg.enable_cycle_counting = false;
        cfg.enable_shared_code_cache = false;
        cfg.jit_cache_dir = tmp_dir;
        cfg.call_timeout_ms = 5000;
        auto cpu = nemc::jit::CreateCpuBackend(cfg);
        EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
        active_cpu = cpu.get();
        cpu->RegisterCodeImage("test_unit.so", code_reg.value(), nemc::kPageSize16K);
        cpu->SetLoadingPhase(true);

        auto pre_hud = cpu->CallGuestFunction(outer_entry, sp, tpidr, 10ULL, nested_cb_stub);
        EXPECT(pre_hud.ok() && pre_hud.value() == 32ULL);
        cpu->NotifyHudScreenReached();
        for (std::uint64_t i = 0; i < 40ULL; ++i) {
            auto r = cpu->CallGuestFunction(outer_entry, sp, tpidr, i, nested_cb_stub);
            EXPECT(r.ok() && r.value() == i + 22ULL);
        }
        const auto s1 = cpu->GetDirectIrTierStats();
        EXPECT(s1.full_clears == 1U && s1.post_hud_compiled_blocks > 0U);
        cpu->FlushCodeCachePersistence();
        EXPECT(cpu->GetDirectIrTierStats().manifest_entries_saved > 0U);
        const auto mpath = tmp_dir / "v3" / "direct_hot_pcs.bin";
        EXPECT(std::filesystem::is_regular_file(mpath));
        // Append an out-of-range RVA so LoadedCount() > TotalRebasedCount(), verifying finite drain termination.
        const nemc::jit::CodeImageDescriptor img{"test_unit.so", code_reg.value(), nemc::kPageSize16K};
        const std::uint64_t fp = nemc::jit::ComputeCodeImageFingerprint(std::span{&img, 1U});
        auto entries = nemc::jit::LoadDirectHotManifest(mpath, fp);
        entries.push_back(nemc::jit::DirectHotPcEntry{nemc::kPageSize16K + 0x100ULL, 1U, 0U, 0U});
        EXPECT(nemc::jit::SaveDirectHotManifest(mpath, fp, std::move(entries)).ok());
    }

    // Session 2: Fresh backend loads manifest (0 ms boot compile), flushes ClearCache first, then drips post-HUD!
    {
        nemc::jit::CpuBackendConfig cfg{};
        cfg.enable_cycle_counting = false;
        cfg.enable_shared_code_cache = false;
        cfg.jit_cache_dir = tmp_dir;
        cfg.call_timeout_ms = 5000;
        auto cpu = nemc::jit::CreateCpuBackend(cfg);
        EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
        active_cpu = cpu.get();
        cpu->RegisterCodeImage("test_unit.so", code_reg.value(), nemc::kPageSize16K);
        cpu->RestoreCodeCachePersistence();
        const auto boot_st = cpu->GetDirectIrTierStats();
        EXPECT(boot_st.manifest_entries_loaded > 0U && boot_st.prewarmed_blocks == 0U);
        cpu->TickIdlePrewarm(500ULL);
        EXPECT(cpu->GetDirectIrTierStats().prewarmed_blocks == 0U);

        cpu->NotifyHudScreenReached();
        cpu->TickIdlePrewarm(500ULL);
        const auto post_st = cpu->GetDirectIrTierStats();
        EXPECT(post_st.prewarmed_blocks > 0U && post_st.full_clears == 1U);
        // Second TickIdlePrewarm is a clean O(1) no-op once drained.
        cpu->TickIdlePrewarm(500ULL);
        EXPECT(cpu->GetDirectIrTierStats().prewarmed_blocks == post_st.prewarmed_blocks);
        auto r = cpu->CallGuestFunction(outer_entry, sp, tpidr, 100ULL, nested_cb_stub);
        EXPECT(r.ok() && r.value() == 122ULL);
    }
#endif
}

inline void RunServerJitTurboTests() {
    TestTopologyCoreSelection();
    TestPgoManifestRoundtripAndCap();
    TestSharedCacheBootPriorityAndWorkerCount();
    TestPostHudClearCacheOnRenderAndServer();
    TestDirectIrDispatchTurboAndRsb64();
    TestResetCallRegistersNestedSlotsAndIdleDripRoundtrip();
    nemc::test_jit_v030::RunServerJitV030Tests();
}

} // namespace nemc::test_jit_turbo
