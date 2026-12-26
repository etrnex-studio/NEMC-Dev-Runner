// SPDX-License-Identifier: Apache-2.0
// Tests inline ARM64 strdup (TLS magazine recycling + fallbacks) and atomic sem_wait/trywait/post.
#pragma once

#include "test_harness.hpp"
#include "nemc/jit/cpu_backend.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/android_ndk_shim.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/gl_shadow_state.hpp"
#include "nemc/thunk/graphics_backend.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace nemc::test_m12_inline {

inline void TestInlineStrdupAndTlsRecycling() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(256ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());

    auto tls = nemc::thunk::AllocateBionicTls(arena);
    auto data = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(tls.ok() && data.ok());
    const nemc::GuestAddr tls_va = tls.value().tpidr_el0;

    // 1. Host Dispatch check (covers non-Dynarmic + ASan builds): AllocGuestCString routes through Guest TLS.
    const nemc::GuestAddr src_va = data.value() + 0x100ULL;
    const char* sample = "PyCFunction_method_name";
    EXPECT(arena.WriteBytes(src_va, sample, std::strlen(sample) + 1));
    const auto strdup_id = thunks.FindThunkId("strdup");
    const auto strndup_id = thunks.FindThunkId("strndup");
    const auto free_id = thunks.FindThunkId("free");
    EXPECT(strdup_id != 0 && strndup_id != 0 && free_id != 0);

    nemc::thunk::GuestCpuState st{};
    st.tpidr_el0 = tls_va;
    st.x[0] = src_va;
    EXPECT(thunks.Dispatch(strdup_id, st) && st.x[0] != 0);
    const nemc::GuestAddr host_dup = st.x[0];
    EXPECT(arena.ReadCString(host_dup, 64) == sample);
    // GuestMalloc refilled Guest TLS bin 1 (32B) because AllocGuestCString passed st.tpidr_el0!
    std::uint32_t bin1_cnt = 0;
    EXPECT(arena.ReadBytes(tls_va + 0x1200ULL + 1ULL * 4ULL, &bin1_cnt, 4) && bin1_cnt > 0U);
    st.x[0] = host_dup;
    EXPECT(thunks.Dispatch(free_id, st));

    // strndup host check with TLS.
    st.x[0] = src_va;
    st.x[1] = 11ULL;
    EXPECT(thunks.Dispatch(strndup_id, st) && st.x[0] != 0);
    EXPECT(arena.ReadCString(st.x[0], 64) == "PyCFunction");
    st.x[0] = st.x[0];
    EXPECT(thunks.Dispatch(free_id, st));

#ifdef NEMC_HAS_DYNARMIC
    auto cpu = nemc::jit::CreateCpuBackend({});
    nemc::jit::CpuBackendConfig cfg{};
    cfg.enable_cycle_counting = false;
    cfg.call_timeout_ms = 5000;
    EXPECT(cpu->Initialize(arena, thunks, cfg).ok());

    auto stack = arena.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize64K, nemc::mem::Prot::RW);
    EXPECT(stack.ok());
    const nemc::GuestAddr sp = nemc::AlignDown(stack.value() + nemc::kPageSize64K - 64ULL, 16ULL);
    const nemc::GuestAddr strdup_va = thunks.FindStubAddr("strdup");
    const nemc::GuestAddr free_va = thunks.FindStubAddr("free");
    EXPECT(strdup_va != 0 && free_va != 0);

    // Unaligned small string (+3 offset), aligned short string, empty string, medium (600B), page-end, oversized (4500B).
    const nemc::GuestAddr unaligned_va = data.value() + 0x203ULL;
    const char* unaligned_str = "method_bind_20_chars";
    EXPECT(arena.WriteBytes(unaligned_va, unaligned_str, std::strlen(unaligned_str) + 1));

    const nemc::GuestAddr empty_va = data.value() + 0x300ULL;
    const char nul = '\0';
    EXPECT(arena.WriteBytes(empty_va, &nul, 1));

    const nemc::GuestAddr med_va = data.value() + 0x400ULL;
    const std::string med_str(600U, 'M');
    EXPECT(arena.WriteBytes(med_va, med_str.c_str(), med_str.size() + 1));

    const nemc::GuestAddr big_va = data.value() + 0x1000ULL;
    const std::string big_str(4500U, 'L');
    EXPECT(arena.WriteBytes(big_va, big_str.c_str(), big_str.size() + 1));

    const nemc::GuestAddr edge_va = data.value() + nemc::kPageSize16K - 5ULL;
    const char* edge_str = "edge";
    EXPECT(arena.WriteBytes(edge_va, edge_str, 5));

    // Warm bin 1 (32B) with 1 call, then run 100 strdup+free cycles with ZERO Host SVC traps and stable TLS count!
    auto warm = cpu->CallGuestFunction(strdup_va, sp, tls_va, unaligned_va);
    EXPECT(warm.ok() && warm.value() != 0 && arena.ReadCString(warm.value(), 64) == unaligned_str);
    EXPECT(cpu->CallGuestFunction(free_va, sp, tls_va, warm.value()).ok());

    std::uint32_t cnt_before = 0;
    EXPECT(arena.ReadBytes(tls_va + 0x1200ULL + 1ULL * 4ULL, &cnt_before, 4) && cnt_before > 0U);
    for (int i = 0; i < 100; ++i) {
        auto d = cpu->CallGuestFunction(strdup_va, sp, tls_va, unaligned_va);
        EXPECT(d.ok() && d.value() != 0 && cpu->LastExecutionStats().thunk_calls == 0ULL);
        if (i == 0 || i == 99) EXPECT(arena.ReadCString(d.value(), 64) == unaligned_str);
        auto f = cpu->CallGuestFunction(free_va, sp, tls_va, d.value());
        EXPECT(f.ok() && cpu->LastExecutionStats().thunk_calls == 0ULL);
    }
    std::uint32_t cnt_after = 0;
    EXPECT(arena.ReadBytes(tls_va + 0x1200ULL + 1ULL * 4ULL, &cnt_after, 4) && cnt_after == cnt_before);

    // Medium bin (600B -> 768B, bin 32): warm once, then verify 0-SVC inline strdup + free!
    auto med_warm = cpu->CallGuestFunction(strdup_va, sp, tls_va, med_va);
    EXPECT(med_warm.ok() && med_warm.value() != 0 && arena.ReadCString(med_warm.value(), 1024) == med_str);
    EXPECT(cpu->CallGuestFunction(free_va, sp, tls_va, med_warm.value()).ok());
    auto med_fast = cpu->CallGuestFunction(strdup_va, sp, tls_va, med_va);
    EXPECT(med_fast.ok() && med_fast.value() != 0 && cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(arena.ReadCString(med_fast.value(), 1024) == med_str);
    EXPECT(cpu->CallGuestFunction(free_va, sp, tls_va, med_fast.value()).ok() &&
           cpu->LastExecutionStats().thunk_calls == 0ULL);

    // Empty string & guard-page-end string.
    auto empty_r1 = cpu->CallGuestFunction(strdup_va, sp, tls_va, empty_va);
    EXPECT(empty_r1.ok() && empty_r1.value() != 0 && arena.ReadCString(empty_r1.value(), 16).empty());
    EXPECT(cpu->CallGuestFunction(free_va, sp, tls_va, empty_r1.value()).ok());
    auto empty_r2 = cpu->CallGuestFunction(strdup_va, sp, tls_va, empty_va);
    EXPECT(empty_r2.ok() && empty_r2.value() != 0 && cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(arena.ReadCString(empty_r2.value(), 16).empty());
    EXPECT(cpu->CallGuestFunction(free_va, sp, tls_va, empty_r2.value()).ok());

    auto edge_r = cpu->CallGuestFunction(strdup_va, sp, tls_va, edge_va);
    EXPECT(edge_r.ok() && edge_r.value() != 0 && cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(arena.ReadCString(edge_r.value(), 16) == edge_str);
    EXPECT(cpu->CallGuestFunction(free_va, sp, tls_va, edge_r.value()).ok());

    // NULL and oversized (>4096B) fallback to Host SVC:strdup.
    auto null_r = cpu->CallGuestFunction(strdup_va, sp, tls_va, 0ULL);
    EXPECT(null_r.ok() && null_r.value() != 0 && cpu->LastExecutionStats().thunk_calls >= 1ULL);
    EXPECT(cpu->CallGuestFunction(free_va, sp, tls_va, null_r.value()).ok());

    auto big_r = cpu->CallGuestFunction(strdup_va, sp, tls_va, big_va);
    EXPECT(big_r.ok() && big_r.value() != 0 && cpu->LastExecutionStats().thunk_calls >= 1ULL);
    EXPECT(arena.ReadCString(big_r.value(), 8192) == big_str);
    EXPECT(cpu->CallGuestFunction(free_va, sp, tls_va, big_r.value()).ok());
#endif
    nemc::thunk::FlushBionicThreadHeapCache(thunks, tls_va);
}

inline void TestInlineSemFastPathAndGilPingPong() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(256ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());

    auto tls = nemc::thunk::AllocateBionicTls(arena);
    auto data = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(tls.ok() && data.ok());
    const nemc::GuestAddr tls_va = tls.value().tpidr_el0;
    const nemc::GuestAddr sem_va = data.value() + 0x100ULL;
    const nemc::GuestAddr sval_va = data.value() + 0x140ULL;
    const nemc::GuestAddr ts_va = data.value() + 0x150ULL;
    const nemc::GuestAddr legacy_sem_va = data.value() + 0x180ULL;

    const auto sem_init_id = thunks.FindThunkId("sem_init");
    const auto sem_wait_id = thunks.FindThunkId("sem_wait");
    const auto sem_trywait_id = thunks.FindThunkId("sem_trywait");
    const auto sem_timedwait_id = thunks.FindThunkId("sem_timedwait");
    const auto sem_post_id = thunks.FindThunkId("sem_post");
    const auto sem_getvalue_id = thunks.FindThunkId("sem_getvalue");
    const auto sem_destroy_id = thunks.FindThunkId("sem_destroy");
    EXPECT(sem_init_id && sem_wait_id && sem_trywait_id && sem_timedwait_id &&
           sem_post_id && sem_getvalue_id && sem_destroy_id);

    auto read_sval = [&](nemc::GuestAddr s_va) -> std::int32_t {
        nemc::thunk::GuestCpuState gs{};
        gs.tpidr_el0 = tls_va;
        gs.x[0] = s_va;
        gs.x[1] = sval_va;
        EXPECT(thunks.Dispatch(sem_getvalue_id, gs) && gs.x[0] == 0ULL);
        std::int32_t v = -999;
        EXPECT(arena.ReadBytes(sval_va, &v, 4));
        return v;
    };

    // 1. Host Dispatch verification (covers non-Dynarmic + ASan builds).
    nemc::thunk::GuestCpuState st{};
    st.tpidr_el0 = tls_va;
    st.x[0] = sem_va; st.x[1] = 0; st.x[2] = 2;
    EXPECT(thunks.Dispatch(sem_init_id, st) && st.x[0] == 0ULL);
    std::uint32_t magic = 0;
    EXPECT(arena.ReadBytes(sem_va, &magic, 4) && magic == 0x53454D31U);
    EXPECT(read_sval(sem_va) == 2);

    st.x[0] = sem_va;
    EXPECT(thunks.Dispatch(sem_trywait_id, st) && st.x[0] == 0ULL && read_sval(sem_va) == 1);
    st.x[0] = sem_va;
    EXPECT(thunks.Dispatch(sem_wait_id, st) && st.x[0] == 0ULL && read_sval(sem_va) == 0);
    st.x[0] = sem_va;
    EXPECT(thunks.Dispatch(sem_trywait_id, st) && st.x[0] == static_cast<std::uint64_t>(-1LL));
    std::int32_t err_val = 0;
    EXPECT(arena.ReadBytes(tls.value().errno_addr, &err_val, 4) && err_val == 11); // EAGAIN

    // Expired sem_timedwait -> ETIMEDOUT (110).
    const std::int64_t past_ts[2] = {1LL, 0LL};
    EXPECT(arena.WriteBytes(ts_va, past_ts, sizeof(past_ts)));
    st.x[0] = sem_va; st.x[1] = ts_va;
    EXPECT(thunks.Dispatch(sem_timedwait_id, st) && st.x[0] == static_cast<std::uint64_t>(-1LL));
    EXPECT(arena.ReadBytes(tls.value().errno_addr, &err_val, 4) && err_val == 110);

    st.x[0] = sem_va;
    EXPECT(thunks.Dispatch(sem_post_id, st) && st.x[0] == 0ULL && read_sval(sem_va) == 1);
    st.x[0] = sem_va;
    EXPECT(thunks.Dispatch(sem_destroy_id, st) && st.x[0] == 0ULL);
    EXPECT(arena.ReadBytes(sem_va, &magic, 4) && magic == 0U);

    // Legacy zero-initialized sem_t (no sem_init) still works safely via slow path.
    const std::uint32_t zeros[4]{};
    EXPECT(arena.WriteBytes(legacy_sem_va, zeros, sizeof(zeros)));
    st.x[0] = legacy_sem_va;
    EXPECT(thunks.Dispatch(sem_post_id, st) && st.x[0] == 0ULL && read_sval(legacy_sem_va) == 1);
    st.x[0] = legacy_sem_va;
    EXPECT(thunks.Dispatch(sem_wait_id, st) && st.x[0] == 0ULL && read_sval(legacy_sem_va) == 0);

#ifdef NEMC_HAS_DYNARMIC
    auto cpu = nemc::jit::CreateCpuBackend({});
    nemc::jit::CpuBackendConfig cfg{};
    cfg.enable_cycle_counting = false;
    cfg.call_timeout_ms = 5000;
    cfg.worker_timeout_ms = 10000;
    EXPECT(cpu->Initialize(arena, thunks, cfg).ok());

    auto stack = arena.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize64K, nemc::mem::Prot::RW);
    auto code = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(stack.ok() && code.ok());
    const nemc::GuestAddr sp = nemc::AlignDown(stack.value() + nemc::kPageSize64K - 64ULL, 16ULL);

    const nemc::GuestAddr sem_init_va = thunks.FindStubAddr("sem_init");
    const nemc::GuestAddr sem_wait_va = thunks.FindStubAddr("sem_wait");
    const nemc::GuestAddr sem_trywait_va = thunks.FindStubAddr("sem_trywait");
    const nemc::GuestAddr sem_post_va = thunks.FindStubAddr("sem_post");
    EXPECT(sem_init_va && sem_wait_va && sem_trywait_va && sem_post_va);

    // 2. Live ARM64 zero-SVC uncontended fast-path checks!
    EXPECT(cpu->CallGuestFunction(sem_init_va, sp, tls_va, sem_va, 0ULL, 1ULL).ok());
    auto w1 = cpu->CallGuestFunction(sem_wait_va, sp, tls_va, sem_va);
    EXPECT(w1.ok() && w1.value() == 0ULL && cpu->LastExecutionStats().thunk_calls == 0ULL && read_sval(sem_va) == 0);
    auto p1 = cpu->CallGuestFunction(sem_post_va, sp, tls_va, sem_va);
    EXPECT(p1.ok() && p1.value() == 0ULL && cpu->LastExecutionStats().thunk_calls == 0ULL && read_sval(sem_va) == 1);
    auto tw1 = cpu->CallGuestFunction(sem_trywait_va, sp, tls_va, sem_va);
    EXPECT(tw1.ok() && tw1.value() == 0ULL && cpu->LastExecutionStats().thunk_calls == 0ULL && read_sval(sem_va) == 0);
    // Contended sem_trywait traps to Host to set errno=EAGAIN (11).
    auto tw2 = cpu->CallGuestFunction(sem_trywait_va, sp, tls_va, sem_va);
    EXPECT(tw2.ok() && tw2.value() == static_cast<std::uint64_t>(-1LL) &&
           cpu->LastExecutionStats().thunk_calls >= 1ULL);
    EXPECT(arena.ReadBytes(tls.value().errno_addr, &err_val, 4) && err_val == 11);

    // 3. Multi-threaded ARM64 ping-pong & GIL contention stress (12,000 + 12,000 handoffs, 0 deadlocks).
    // Worker(x0 = args_va): {wait_sem, post_sem, sem_wait_va, sem_post_va, counter_va, iters}
    const std::array<std::uint32_t, 29> worker_insns = {
        0xA9BC7BFDU, // stp x29, x30, [sp, #-64]!
        0xA90153F3U, // stp x19, x20, [sp, #16]
        0xA9025BF5U, // stp x21, x22, [sp, #32]
        0xA90363F7U, // stp x23, x24, [sp, #48]
        0xF9400013U, // ldr x19, [x0, #0]
        0xF9400414U, // ldr x20, [x0, #8]
        0xF9400815U, // ldr x21, [x0, #16]
        0xF9400C16U, // ldr x22, [x0, #24]
        0xF9401017U, // ldr x23, [x0, #32]
        0xF9401418U, // ldr x24, [x0, #40]
        0xB4000178U, // cbz x24, done (+11)
        0xAA1303E0U, // mov x0, x19
        0xD63F02A0U, // blr x21 (sem_wait)
        0xB50001C0U, // cbnz x0, fail (+14)
        0xF94002E1U, // ldr x1, [x23, #0]
        0x91000421U, // add x1, x1, #1
        0xF90002E1U, // str x1, [x23, #0]
        0xAA1403E0U, // mov x0, x20
        0xD63F02C0U, // blr x22 (sem_post)
        0xD1000718U, // sub x24, x24, #1
        0x17FFFFF6U, // b loop (-10)
        0xD2800000U, // done: mov x0, #0
        0xA94363F7U, // epilog: ldp x23, x24, [sp, #48]
        0xA9425BF5U, // ldp x21, x22, [sp, #32]
        0xA94153F3U, // ldp x19, x20, [sp, #16]
        0xA8C47BFDU, // ldp x29, x30, [sp], #64
        0xD65F03C0U, // ret
        0xD2800020U, // fail: mov x0, #1
        0x17FFFFFAU, // b epilog (-6)
    };
    EXPECT(arena.WriteBytes(code.value(), worker_insns.data(), worker_insns.size() * 4U));
    EXPECT(arena.Protect(code.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());

    const nemc::GuestAddr sem_a = data.value() + 0x200ULL;
    const nemc::GuestAddr sem_b = data.value() + 0x210ULL;
    const nemc::GuestAddr pp_counter = data.value() + 0x220ULL;
    const nemc::GuestAddr args_a = data.value() + 0x240ULL;
    const nemc::GuestAddr args_b = data.value() + 0x280ULL;
    constexpr std::uint64_t kPingPongRounds = 6000ULL; // 12,000 exact cross-thread handoffs!
    const std::uint64_t zero64 = 0ULL;
    EXPECT(arena.WriteBytes(pp_counter, &zero64, 8));
    EXPECT(cpu->CallGuestFunction(sem_init_va, sp, tls_va, sem_a, 0ULL, 1ULL).ok());
    EXPECT(cpu->CallGuestFunction(sem_init_va, sp, tls_va, sem_b, 0ULL, 0ULL).ok());

    const std::uint64_t a_cfg[6] = {sem_a, sem_b, sem_wait_va, sem_post_va, pp_counter, kPingPongRounds};
    const std::uint64_t b_cfg[6] = {sem_b, sem_a, sem_wait_va, sem_post_va, pp_counter, kPingPongRounds};
    EXPECT(arena.WriteBytes(args_a, a_cfg, sizeof(a_cfg)));
    EXPECT(arena.WriteBytes(args_b, b_cfg, sizeof(b_cfg)));

    auto ta = cpu->SpawnThread(nemc::GuestThreadSpawnRequest{.start_routine = code.value(), .arg = args_a, .stack_size = 512ULL * 1024});
    auto tb = cpu->SpawnThread(nemc::GuestThreadSpawnRequest{.start_routine = code.value(), .arg = args_b, .stack_size = 512ULL * 1024});
    EXPECT(ta.ok() && tb.ok());
    auto ja = cpu->JoinThread(ta.value().thread_handle);
    auto jb = cpu->JoinThread(tb.value().thread_handle);
    EXPECT(ja.ok() && ja.value() == 0ULL && jb.ok() && jb.value() == 0ULL);

    std::uint64_t pp_final = 0;
    std::int32_t waiters_a = -1, waiters_b = -1;
    EXPECT(arena.ReadBytes(pp_counter, &pp_final, 8) && pp_final == kPingPongRounds * 2ULL);
    EXPECT(read_sval(sem_a) == 1 && read_sval(sem_b) == 0);
    EXPECT(arena.ReadBytes(sem_a + 8ULL, &waiters_a, 4) && waiters_a == 0);
    EXPECT(arena.ReadBytes(sem_b + 8ULL, &waiters_b, 4) && waiters_b == 0);

    // 4-thread contended binary-semaphore (CPython GIL pattern): 4 * 3,000 = 12,000 mutual-exclusion cycles!
    const nemc::GuestAddr gil_sem = data.value() + 0x300ULL;
    const nemc::GuestAddr gil_counter = data.value() + 0x320ULL;
    const nemc::GuestAddr gil_args = data.value() + 0x340ULL;
    constexpr std::uint64_t kGilIters = 3000ULL;
    EXPECT(arena.WriteBytes(gil_counter, &zero64, 8));
    EXPECT(cpu->CallGuestFunction(sem_init_va, sp, tls_va, gil_sem, 0ULL, 1ULL).ok());
    const std::uint64_t g_cfg[6] = {gil_sem, gil_sem, sem_wait_va, sem_post_va, gil_counter, kGilIters};
    EXPECT(arena.WriteBytes(gil_args, g_cfg, sizeof(g_cfg)));

    std::vector<std::uint64_t> gil_handles;
    for (int i = 0; i < 4; ++i) {
        auto spw = cpu->SpawnThread(nemc::GuestThreadSpawnRequest{.start_routine = code.value(), .arg = gil_args, .stack_size = 512ULL * 1024});
        EXPECT(spw.ok());
        gil_handles.push_back(spw.value().thread_handle);
    }
    for (const auto h : gil_handles) {
        auto jr = cpu->JoinThread(h);
        EXPECT(jr.ok() && jr.value() == 0ULL);
    }
    std::uint64_t gil_final = 0;
    std::int32_t gil_waiters = -1;
    EXPECT(arena.ReadBytes(gil_counter, &gil_final, 8) && gil_final == 4ULL * kGilIters);
    EXPECT(read_sval(gil_sem) == 1);
    EXPECT(arena.ReadBytes(gil_sem + 8ULL, &gil_waiters, 4) && gil_waiters == 0);
#endif
}

inline void TestGlFlushUniformRingCacheAndArrayUniforms() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(128ULL * 1024 * 1024).ok());
    auto gfx = nemc::thunk::CreateHeadlessGraphicsBackend(1280, 720);
    auto shadow_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    auto data_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    auto tls1 = nemc::thunk::AllocateBionicTls(arena, 1001ULL);
    auto tls2 = nemc::thunk::AllocateBionicTls(arena, 1002ULL);
    EXPECT(shadow_reg.ok() && data_reg.ok() && tls1.ok() && tls2.ok());

    const nemc::GuestAddr shadow_va = shadow_reg.value();
    auto* sh = reinterpret_cast<nemc::thunk::GlShadowState*>(arena.HostPtr(shadow_va));
    sh->Init();
    gfx->BindGlShadowState(sh);

    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    nemc::thunk::RegisterAndroidAndGraphicsShims(thunks, nemc::thunk::AndroidShimConfig{
        .graphics_backend = gfx.get(),
        .window_width = 1280,
        .window_height = 720,
    });
    EXPECT(thunks.Seal().ok());

    // Bind shadow_va into tls1+0x180 and exercise cached FlushUniformRing across draws & eglMakeCurrent rebind.
    EXPECT(arena.WriteBytes(tls1.value().tpidr_el0 + nemc::thunk::kGlShadowTlsOffset, &shadow_va, 8));
    const auto draw_id = thunks.FindThunkId("glDrawElements");
    const auto mk_cur_id = thunks.FindThunkId("eglMakeCurrent");
    const auto umat4_id = thunks.FindThunkId("glUniformMatrix4fv");
    const auto u4fv_id = thunks.FindThunkId("glUniform4fv");
    const auto texpi_id = thunks.FindThunkId("glTexParameteri");
    const auto texpf_id = thunks.FindThunkId("glTexParameterf");
    EXPECT(draw_id && mk_cur_id && umat4_id && u4fv_id && texpi_id && texpf_id);

    auto queue_one = [&](std::int32_t loc, std::int32_t val) {
        auto& e = sh->uniform_ring[sh->ring_count++];
        e.op = nemc::thunk::kGlUniformOp1i;
        e.transpose = 0;
        e.location = loc;
        e.words[0] = static_cast<std::uint32_t>(val);
    };

    const std::uint64_t u0 = gfx->Stats().uniform_updates;
    nemc::thunk::GuestCpuState st{};
    st.tpidr_el0 = tls1.value().tpidr_el0;
    queue_one(1, 7);
    queue_one(2, 9);
    EXPECT(thunks.Dispatch(draw_id, st) && sh->ring_count == 0U && sh->ring_flushes == 1ULL);
    EXPECT(gfx->Stats().uniform_updates == u0 + 2ULL);

    // Second draw hits cached shadow_host_ptr directly and drains cleanly.
    queue_one(3, 11);
    EXPECT(thunks.Dispatch(draw_id, st) && sh->ring_count == 0U && sh->ring_flushes == 2ULL);
    EXPECT(gfx->Stats().uniform_updates == u0 + 3ULL);

    // Non-RenderThread tls2 has 0 at +0x180 and must not clobber or flush tls1's shadow.
    queue_one(4, 13);
    st.tpidr_el0 = tls2.value().tpidr_el0;
    EXPECT(thunks.Dispatch(draw_id, st) && sh->ring_count == 1U);

    // eglMakeCurrent flushes pending ring and invalidates cached shadow pointer cleanly.
    st.tpidr_el0 = tls1.value().tpidr_el0;
    st.x[0] = gfx->EglGetDisplay(0);
    st.x[1] = 0; st.x[2] = 0; st.x[3] = 0;
    EXPECT(thunks.Dispatch(mk_cur_id, st) && sh->ring_count == 0U && sh->ring_flushes == 3ULL);

    // Array uniforms (count > 1) and extended glTexParameter{i,f} dispatch cleanly.
    const float mats[64]{};
    EXPECT(arena.WriteBytes(data_reg.value(), mats, sizeof(mats)));
    st.x[0] = 0; st.x[1] = 4; st.x[2] = 0; st.x[3] = data_reg.value();
    EXPECT(thunks.Dispatch(umat4_id, st));
    st.x[0] = 4; st.x[1] = 4; st.x[2] = data_reg.value();
    EXPECT(thunks.Dispatch(u4fv_id, st));
    st.x[0] = 0x0DE1U; st.x[1] = 0x813DU; st.x[2] = 4; // GL_TEXTURE_MAX_LEVEL
    EXPECT(thunks.Dispatch(texpi_id, st));
    st.x[0] = 0x0DE1U; st.x[1] = 0x84FEU; st.SetS(0, 4.0f); // GL_TEXTURE_MAX_ANISOTROPY_EXT
    EXPECT(thunks.Dispatch(texpf_id, st));
    gfx->BindGlShadowState(nullptr);
}

} // namespace nemc::test_m12_inline
