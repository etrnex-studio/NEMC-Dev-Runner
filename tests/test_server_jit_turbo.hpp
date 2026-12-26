// SPDX-License-Identifier: Apache-2.0
// Unit tests for post-HUD Direct-IR superblock ClearCache, PrepareSharedDispatch + r11 PC caching,
// RSB=64 deep call stacks, L2-sized fast_dispatch_table, boot worker unthrottling, and core topology.
#pragma once

#include "test_harness.hpp"
#include "nemc/common/device_profile.hpp"
#include "nemc/jit/cpu_backend.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <chrono>
#include <cstdint>
#include <cstring>
#include <thread>
#include <vector>

namespace nemc::test_jit_turbo {

inline void TestTopologyCoreSelection() {
    EXPECT(nemc::SelectGuestCpuCoresForTopology(6U, 12U) == 8U); // 6c/12t Ryzen 5 9600X -> 8 Guest cores
    EXPECT(nemc::SelectGuestCpuCoresForTopology(8U, 16U) == 8U);
    EXPECT(nemc::SelectGuestCpuCoresForTopology(4U, 8U) == 6U);
    EXPECT(nemc::SelectGuestCpuCoresForTopology(6U, 6U) == 6U);
    EXPECT(nemc::SelectGuestCpuCoresForTopology(7U, 7U) == 7U);
    EXPECT(nemc::SelectGuestCpuCoresForTopology(8U, 8U) == 8U);
    EXPECT(nemc::SelectGuestCpuCoresForTopology(2U, 4U) == 6U);
    const std::uint32_t detected = nemc::DetectOptimalGuestCoreCount();
    EXPECT(detected >= nemc::kMinDynamicGuestCores && detected <= nemc::kMaxDynamicGuestCores);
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
    cfg.shared_worker_count = 0; // auto -> 3 boot-unthrottled workers
    cfg.call_timeout_ms = 5000;
    cfg.worker_timeout_ms = 5000;

    auto cpu = nemc::jit::CreateCpuBackend(cfg);
    EXPECT(cpu->Initialize(arena, thunks, cfg).ok());

    cpu->SetLoadingPhase(true);
    const auto loading_stats = cpu->GetSharedCacheStats();
    EXPECT(loading_stats.enabled);
    EXPECT(loading_stats.worker_count == 3U);
    EXPECT(loading_stats.loading_phase);
#ifdef _WIN32
    EXPECT(loading_stats.worker_thread_priority == 0); // THREAD_PRIORITY_NORMAL
#endif

    cpu->NotifyHudScreenReached();
    const auto steady_stats = cpu->GetSharedCacheStats();
    EXPECT(steady_stats.enabled);
    EXPECT(steady_stats.worker_count == 3U);
    EXPECT(!steady_stats.loading_phase);
#ifdef _WIN32
    EXPECT(steady_stats.worker_thread_priority == -1); // THREAD_PRIORITY_BELOW_NORMAL
#endif
#endif
}

inline void TestPostHudCooperativeClearCacheOnRenderAndServer() {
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

    // RenderThread (x0 = gate_va): spin while *(u32*)x0 == 0, incrementing x1; return x1 + 7.
    const std::uint32_t render_insns[] = {
        0xD2800001U, // mov x1, #0
        0xB9400002U, // loop: ldr w2, [x0]
        0x91000421U, // add x1, x1, #1
        0x34FFFFC2U, // cbz w2, loop (-8)
        0x91001C20U, // add x0, x1, #7
        0xD65F03C0U, // ret
    };
    // MC_SERVER (x0 = arg_va): call prctl(PR_SET_NAME, "MC_SERVER"), store ready=1, spin on gate, return x1 + 11.
    const std::uint32_t server_insns[] = {
        0xA9BF7BFDU, // stp x29, x30, [sp, #-16]!
        0xA9BF53F3U, // stp x19, x20, [sp, #-16]!
        0xAA0003F3U, // mov x19, x0
        0xF940026AU, // ldr x10, [x19, #0] (prctl_stub)
        0xF9400661U, // ldr x1, [x19, #8] (name_va)
        0xD28001E0U, // mov x0, #15 (PR_SET_NAME)
        0xD63F0140U, // blr x10
        0xF9400A69U, // ldr x9, [x19, #16] (ready_va)
        0x52800022U, // mov w2, #1
        0xB9000122U, // str w2, [x9]
        0xF9400E74U, // ldr x20, [x19, #24] (gate_va)
        0xD2800001U, // mov x1, #0
        0xB9400282U, // loop: ldr w2, [x20]
        0x91000421U, // add x1, x1, #1
        0x34FFFFC2U, // cbz w2, loop (-8)
        0x91002C20U, // add x0, x1, #11
        0xA8C153F3U, // ldp x19, x20, [sp], #16
        0xA8C17BFDU, // ldp x29, x30, [sp], #16
        0xD65F03C0U, // ret
    };
    EXPECT(arena.WriteBytes(render_entry, render_insns, sizeof(render_insns)));
    EXPECT(arena.WriteBytes(server_entry, server_insns, sizeof(server_insns)));
    EXPECT(arena.Protect(code_reg.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());

    nemc::jit::CpuBackendConfig cfg{};
    cfg.enable_cycle_counting = false;
    cfg.enable_shared_code_cache = true;
    cfg.shared_code_cache_bytes = 64ULL * 1024 * 1024;
    cfg.shared_region_bytes = 8ULL * 1024 * 1024;
    cfg.gl_shadow_guest_va = shadow_va; // marks guest_tid == kVirtualGuestTid + 1 as Direct-IR RenderThread
    cfg.worker_timeout_ms = 5000;

    auto cpu = nemc::jit::CreateCpuBackend(cfg);
    EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
    thunks.SetThreadSpawner(cpu.get());
    cpu->SetLoadingPhase(true);

    auto rt = cpu->SpawnThread({.start_routine = render_entry, .arg = gate_va, .stack_size = 256ULL * 1024});
    auto sv = cpu->SpawnThread({.start_routine = server_entry, .arg = arg_va, .stack_size = 256ULL * 1024});
    EXPECT(rt.ok() && sv.ok());

    // Wait until MC_SERVER finishes prctl promotion and enters its Direct-IR spin loop.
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

    // Calling NotifyHudScreenReached() a second time is strictly a one-time no-op.
    cpu->NotifyHudScreenReached();
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    EXPECT(cpu->DirectIrPostHudReoptCount() == 2U);

    const std::uint32_t go = 1;
    EXPECT(arena.WriteBytes(gate_va, &go, sizeof(go)));
    auto rt_res = cpu->JoinThread(rt.value().thread_handle);
    auto sv_res = cpu->JoinThread(sv.value().thread_handle);
    EXPECT(rt_res.ok() && rt_res.value() > 7ULL);
    EXPECT(sv_res.ok() && sv_res.value() > 11ULL);
    EXPECT(cpu->LastWorkerError().empty());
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

    // (1) Constant ADR + BR static dispatch (PrepareSharedDispatch -> Direct-IR LinkBlock).
    const std::uint32_t adr_br_insns[] = {
        0x10000049U, // adr x9, +8
        0xD61F0120U, // br x9
        0x91003400U, // add x0, x0, #13
        0xD65F03C0U, // ret
    };
    // (2) Deep 56-level recursive BL/RET (exceeds old RSBSize=32, fits cleanly in RSBSize=64).
    const std::uint32_t rec_insns[] = {
        0xB5000040U, // cbnz x0, +8
        0xD65F03C0U, // ret
        0xA9BF7BFDU, // stp x29, x30, [sp, #-16]!
        0xD1000400U, // sub x0, x0, #1
        0x97FFFFFCU, // bl rec_va (-16)
        0x91000400U, // add x0, x0, #1
        0xA8C17BFDU, // ldp x29, x30, [sp], #16
        0xD65F03C0U, // ret
    };
    // (3) Indirect jump-table loop (x0=table_va, x1=iters): exercises r11 PC caching + L2 512KiB FDT + RSB.
    const std::uint32_t dispatch_insns[] = {
        0xA9BD7BFDU, // stp x29, x30, [sp, #-48]!
        0xA90153F3U, // stp x19, x20, [sp, #16]
        0xA9025BF5U, // stp x21, x22, [sp, #32]
        0xAA0003F3U, // mov x19, x0
        0xAA0103F4U, // mov x20, x1
        0xD2800015U, // mov x21, #0
        0xD2800016U, // mov x22, #0
        0xB4000134U, // loop: cbz x20, done (+36)
        0x92400EA9U, // and x9, x21, #15
        0xF8697A6AU, // ldr x10, [x19, x9, lsl #3]
        0xAA1603E0U, // mov x0, x22
        0xD63F0140U, // blr x10
        0xAA0003F6U, // mov x22, x0
        0x910006B5U, // add x21, x21, #1
        0xD1000694U, // sub x20, x20, #1
        0x17FFFFF8U, // b loop (-32)
        0xAA1603E0U, // done: mov x0, x22
        0xA9425BF5U, // ldp x21, x22, [sp, #32]
        0xA94153F3U, // ldp x19, x20, [sp, #16]
        0xA8C37BFDU, // ldp x29, x30, [sp], #48
        0xD65F03C0U, // ret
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

        // Pre-HUD loading compile (single-block) -> NotifyHudScreenReached() -> post-HUD ClearCache + turbo!
        cpu->SetLoadingPhase(true);
        auto r0 = cpu->CallGuestFunction(adr_br_va, sp, tpidr, 29ULL);
        EXPECT(r0.ok() && r0.value() == 42ULL);
        EXPECT(cpu->DirectIrPostHudReoptCount() == 0U);

        cpu->NotifyHudScreenReached();
        auto r1 = cpu->CallGuestFunction(adr_br_va, sp, tpidr, 100ULL);
        EXPECT(r1.ok() && r1.value() == 113ULL);
        EXPECT(cpu->DirectIrPostHudReoptCount() == 1U);

        // Deep 56-level recursion + 160-iteration 16-target indirect dispatch post-HUD.
        auto r2 = cpu->CallGuestFunction(rec_va, sp, tpidr, 56ULL);
        EXPECT(r2.ok() && r2.value() == 56ULL);
        auto r3 = cpu->CallGuestFunction(dispatch_va, sp, tpidr, table_reg.value(), 160ULL);
        EXPECT(r3.ok() && r3.value() == 1360ULL);
        // Repeated call verifies hot RSB=64 + L2 FDT + r11 hit paths & one-time ClearCache stability.
        auto r4 = cpu->CallGuestFunction(dispatch_va, sp, tpidr, table_reg.value(), 160ULL);
        EXPECT(r4.ok() && r4.value() == 1360ULL);
        EXPECT(cpu->DirectIrPostHudReoptCount() == 1U);
    }
#endif
}

inline void RunServerJitTurboTests() {
    TestTopologyCoreSelection();
    TestSharedCacheBootPriorityAndWorkerCount();
    TestPostHudCooperativeClearCacheOnRenderAndServer();
    TestDirectIrDispatchTurboAndRsb64();
}

} // namespace nemc::test_jit_turbo
