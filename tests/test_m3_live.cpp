// SPDX-License-Identifier: Apache-2.0
// Milestone-3 tests for thread-safe Fastmem/FakeJvm, 8-arg ABI, and multi-threaded Dynarmic JIT.
// Exercises real pthread_create/pthread_join, shared ExclusiveMonitor LL/SC, and per-thread TLS.
#include "test_harness.hpp"
#include "nemc/byob/apk_asset_store.hpp"
#include "nemc/jit/cpu_backend.hpp"
#include "nemc/jni/fake_jvm.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/android_ndk_shim.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <array>
#include <atomic>
#include <cstring>
#include <thread>
#include <vector>

namespace {

void TestConcurrentFastmemAndFakeJvm() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());

    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    nemc::thunk::RegisterAndroidAndGraphicsShims(thunks, nemc::thunk::AndroidShimConfig{
        .window_width = 1280,
        .window_height = 720,
    });

    nemc::jni::FakeJvm jvm(arena, thunks);
    EXPECT(jvm.Initialize(nemc::jni::FakeJvmConfig{.window_width = 1280, .window_height = 720}).ok());
    EXPECT(thunks.Seal().ok());

    auto buf_res = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(buf_res.ok());
    const nemc::GuestAddr str_va = buf_res.value();
    const char* msg = "concurrent_nemc_string";
    EXPECT(arena.WriteBytes(str_va, msg, std::strlen(msg) + 1));

    // Verify dedicated GameActivity / AssetManager / Surface handles.
    const std::uint64_t act = jvm.CreateMainActivity();
    const std::uint64_t am = jvm.CreateAssetManager();
    const std::uint64_t surf = jvm.CreateSurface();
    const std::uint64_t cfg = jvm.CreateConfiguration();
    EXPECT(act != 0 && am != 0 && surf != 0 && cfg != 0);

    // Bridge AAssetManager_fromJava & ANativeWindow_fromSurface via ThunkTable.
    auto invoke_thunk = [&](const char* sym, std::uint64_t x0, std::uint64_t x1) -> std::uint64_t {
        const auto id = thunks.FindThunkId(sym);
        EXPECT(id != 0);
        nemc::thunk::GuestCpuState st{};
        st.x[0] = x0;
        st.x[1] = x1;
        EXPECT(thunks.Dispatch(id, st));
        return st.x[0];
    };
    EXPECT(invoke_thunk("AAssetManager_fromJava", jvm.jni_env_ptr(), am) != 0);
    EXPECT(invoke_thunk("ANativeWindow_fromSurface", jvm.jni_env_ptr(), surf) != 0);
    const auto astats = nemc::thunk::GetAssetManagerStats(thunks);
    EXPECT(astats.from_java_calls >= 1);

    // Verify GLES3 VAO object generation & eglGetProcAddress telemetry on headless backend.
    auto gfx = nemc::thunk::CreateHeadlessGraphicsBackend(1280, 720);
    std::uint32_t vao = 0;
    gfx->GlGenObjects(nemc::thunk::GlObjectKind::VertexArray, 1, &vao);
    EXPECT(vao != 0 && gfx->GlIsObject(nemc::thunk::GlObjectKind::VertexArray, vao));
    gfx->RecordEglProcAddressQuery(true);
    EXPECT(gfx->Stats().vaos_generated == 1 && gfx->Stats().egl_get_proc_address_hits == 1);

    // Hammer FastmemArena locked helpers & FakeJvm concurrently across 8 Host threads.
    std::vector<std::thread> workers;
    for (int t = 0; t < 8; ++t) {
        workers.emplace_back([&, t]() {
            for (int i = 0; i < 64; ++i) {
                EXPECT(arena.ReadCString(str_va) == msg);
                const std::string cname = "com/nemc/Worker_" + std::to_string(t) + "_" + std::to_string(i);
                const std::uint64_t cid = jvm.FindOrCreateClass(cname);
                EXPECT(cid != 0);
                const std::uint64_t sid = jvm.CreateString(cname);
                EXPECT(jvm.ReadStringHandle(sid) == cname);
                jvm.RecordNativeMethod(cname, "run", "()V", 0x10000ULL + static_cast<std::uint64_t>(t * 100 + i));
            }
        });
    }
    for (auto& w : workers) w.join();
    EXPECT(jvm.registered_natives().size() == 8 * 64);
    EXPECT(jvm.FindRegisteredNative("com/nemc/Worker_3_12", "run") == 0x10000ULL + 312ULL);
}

#ifdef NEMC_HAS_DYNARMIC

nemc::GuestAddr EmitCodePageM3(nemc::mem::FastmemArena& arena, const std::uint32_t* insns, std::size_t count) {
    auto reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(reg.ok());
    EXPECT(arena.WriteBytes(reg.value(), insns, count * sizeof(std::uint32_t)));
    EXPECT(arena.Protect(reg.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());
    return reg.value();
}

void TestDynarmicEightArgAbi() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    EXPECT(thunks.Seal().ok());
    auto tls = nemc::thunk::AllocateBionicTls(arena, nemc::kVirtualGuestTid);
    EXPECT(tls.ok());

    // Sum x0..x7 into x0 and return.
    const std::array<std::uint32_t, 8> code = {
        0x8B010000U, // add x0, x0, x1
        0x8B020000U, // add x0, x0, x2
        0x8B030000U, // add x0, x0, x3
        0x8B040000U, // add x0, x0, x4
        0x8B050000U, // add x0, x0, x5
        0x8B060000U, // add x0, x0, x6
        0x8B070000U, // add x0, x0, x7
        0xD65F03C0U, // ret
    };
    const nemc::GuestAddr code_va = EmitCodePageM3(arena, code.data(), code.size());
    auto stack = arena.AllocateRegion(0x10000, nemc::kPageSize64K, nemc::mem::Prot::RW);
    EXPECT(stack.ok());
    const nemc::GuestAddr stack_top = nemc::AlignDown(stack.value() + 0x10000 - 64, 16);

    nemc::jit::CpuBackendConfig cfg{};
    cfg.code_cache_bytes = 16ULL * 1024 * 1024;
    auto cpu = nemc::jit::CreateCpuBackend(cfg);
    EXPECT(cpu->Initialize(arena, thunks, cfg).ok());

    auto res = cpu->CallGuestFunction(code_va, stack_top, tls.value().tpidr_el0,
                                      1, 2, 4, 8, 16, 32, 64, 128);
    EXPECT(res.ok() && res.value() == 255ULL);
}

void TestDynarmicRealMultiThreadPthreadJoinAndAtomics() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(256ULL * 1024 * 1024).ok());

    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());

    auto main_tls = nemc::thunk::AllocateBionicTls(arena, nemc::kVirtualGuestTid);
    EXPECT(main_tls.ok());

    // Shared Guest memory layout (64-bit fields):
    //   +0x00: atomic_counter (incremented via ARM64 LDAXR/STLXR)
    //   +0x08: mutex_counter  (incremented under pthread_mutex_lock/unlock)
    //   +0x10: pthread_mutex_t storage (64 bytes)
    //   +0x50: worker0_arg { shared_base, id=1, lock_stub, unlock_stub, tid_out, canary_out }
    //   +0x90: worker1_arg { shared_base, id=2, lock_stub, unlock_stub, tid_out, canary_out }
    //   +0x100: tid_handle0, +0x108: tid_handle1, +0x110: retval0, +0x118: retval1
    auto shared_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(shared_reg.ok());
    const nemc::GuestAddr base = shared_reg.value();
    std::memset(arena.HostPtr(base), 0, 0x200);

    const nemc::GuestAddr lock_stub = thunks.FindStubAddr("pthread_mutex_lock");
    const nemc::GuestAddr unlock_stub = thunks.FindStubAddr("pthread_mutex_unlock");
    const nemc::GuestAddr create_stub = thunks.FindStubAddr("pthread_create");
    const nemc::GuestAddr join_stub = thunks.FindStubAddr("pthread_join");
    EXPECT(lock_stub != 0 && unlock_stub != 0 && create_stub != 0 && join_stub != 0);

    const nemc::GuestAddr arg0_va = base + 0x50;
    const nemc::GuestAddr arg1_va = base + 0x90;
    const std::array<std::uint64_t, 6> w0 = {base, 1ULL, lock_stub, unlock_stub, 0ULL, 0ULL};
    const std::array<std::uint64_t, 6> w1 = {base, 2ULL, lock_stub, unlock_stub, 0ULL, 0ULL};
    EXPECT(arena.WriteBytes(arg0_va, w0.data(), sizeof(w0)));
    EXPECT(arena.WriteBytes(arg1_va, w1.data(), sizeof(w1)));

    // ARM64 Guest worker(arg_va):
    //   1. Store SYS_gettid into arg[4], store [tpidr_el0 + 0x28] into arg[5]
    //   2. Loop 100x: LDAXR/ADD/STLXR on shared[0] AND pthread_mutex_lock/inc shared[1]/unlock
    //   3. Return arg[1] * 100 + 7
    const std::array<std::uint32_t, 36> worker_code = {
        0xA9BD7BFDU, // stp x29, x30, [sp, #-48]!
        0xA90153F3U, // stp x19, x20, [sp, #16]
        0xA9025BF5U, // stp x21, x22, [sp, #32]
        0xAA0003F3U, // mov x19, x0 (arg_va)
        0xF9400274U, // ldr x20, [x19, #0] (shared_base)
        0xD2801648U, // movz x8, #178 (SYS_gettid)
        0xD4000001U, // svc #0
        0xF9001260U, // str x0, [x19, #32] (tid_out)
        0xD53BD049U, // mrs x9, tpidr_el0
        0xF9401529U, // ldr x9, [x9, #0x28]
        0xF9001669U, // str x9, [x19, #40] (canary_out)
        0xD2800C95U, // movz x21, #100 (loop counter)
        // loop_top (idx 12):
        // atomic_retry (idx 12):
        0xC85FFE89U, // ldaxr x9, [x20]
        0x91000529U, // add x9, x9, #1
        0xC80AFE89U, // stlxr w10, x9, [x20]
        0x35FFFFAAU, // cbnz w10, atomic_retry (-3 insns)
        // mutex lock/inc/unlock:
        0x91004280U, // add x0, x20, #0x10 (mutex_va)
        0xF9400A69U, // ldr x9, [x19, #16] (lock_stub)
        0xD63F0120U, // blr x9
        0xF9400689U, // ldr x9, [x20, #8]
        0x91000529U, // add x9, x9, #1
        0xF9000689U, // str x9, [x20, #8]
        0x91004280U, // add x0, x20, #0x10 (mutex_va)
        0xF9400E69U, // ldr x9, [x19, #24] (unlock_stub)
        0xD63F0120U, // blr x9
        0xF10006B5U, // subs x21, x21, #1
        0x54FFFE41U, // b.ne loop_top (-14 insns)
        // return arg[1] * 100 + 7:
        0xF9400660U, // ldr x0, [x19, #8]
        0xD2800C89U, // movz x9, #100
        0x9B097C00U, // mul x0, x0, x9
        0x91001C00U, // add x0, x0, #7
        0xA9425BF5U, // ldp x21, x22, [sp, #32]
        0xA94153F3U, // ldp x19, x20, [sp, #16]
        0xA8C37BFDU, // ldp x29, x30, [sp], #48
        0xD65F03C0U, // ret
        0xD503201FU, // nop
    };
    const nemc::GuestAddr worker_va = EmitCodePageM3(arena, worker_code.data(), worker_code.size());

    // ARM64 Guest main(base, worker_va, create_stub, join_stub, arg0_va, arg1_va):
    //   spawns 2 workers with pthread_create and joins both with pthread_join, returning ret0 + ret1.
    const std::array<std::uint32_t, 34> main_code = {
        0xA9BC7BFDU, // stp x29, x30, [sp, #-64]!
        0xA90153F3U, // stp x19, x20, [sp, #16]
        0xA9025BF5U, // stp x21, x22, [sp, #32]
        0xA90363F7U, // stp x23, x24, [sp, #48]
        0xAA0003F3U, // mov x19, x0 (base)
        0xAA0103F4U, // mov x20, x1 (worker_va)
        0xAA0203F5U, // mov x21, x2 (create_stub)
        0xAA0303F6U, // mov x22, x3 (join_stub)
        0xAA0403F7U, // mov x23, x4 (arg0_va)
        0xAA0503F8U, // mov x24, x5 (arg1_va)
        // pthread_create(base+0x100, 0, worker_va, arg0_va)
        0x91040260U, // add x0, x19, #0x100
        0xD2800001U, // movz x1, #0
        0xAA1403E2U, // mov x2, x20
        0xAA1703E3U, // mov x3, x23
        0xD63F02A0U, // blr x21
        // pthread_create(base+0x108, 0, worker_va, arg1_va)
        0x91042260U, // add x0, x19, #0x108
        0xD2800001U, // movz x1, #0
        0xAA1403E2U, // mov x2, x20
        0xAA1803E3U, // mov x3, x24
        0xD63F02A0U, // blr x21
        // pthread_join(*(base+0x100), base+0x110)
        0xF9408260U, // ldr x0, [x19, #0x100]
        0x91044261U, // add x1, x19, #0x110
        0xD63F02C0U, // blr x22
        // pthread_join(*(base+0x108), base+0x118)
        0xF9408660U, // ldr x0, [x19, #0x108]
        0x91046261U, // add x1, x19, #0x118
        0xD63F02C0U, // blr x22
        // x0 = *(base+0x110) + *(base+0x118)
        0xF9408A60U, // ldr x0, [x19, #0x110]
        0xF9408E61U, // ldr x1, [x19, #0x118]
        0x8B010000U, // add x0, x0, x1
        0xA94363F7U, // ldp x23, x24, [sp, #48]
        0xA9425BF5U, // ldp x21, x22, [sp, #32]
        0xA94153F3U, // ldp x19, x20, [sp, #16]
        0xA8C47BFDU, // ldp x29, x30, [sp], #64
        0xD65F03C0U, // ret
    };
    const nemc::GuestAddr main_va = EmitCodePageM3(arena, main_code.data(), main_code.size());

    auto stack = arena.AllocateRegion(0x20000, nemc::kPageSize64K, nemc::mem::Prot::RW);
    EXPECT(stack.ok());
    const nemc::GuestAddr stack_top = nemc::AlignDown(stack.value() + 0x20000 - 64, 16);

    nemc::jit::CpuBackendConfig cfg{};
    cfg.code_cache_bytes = 16ULL * 1024 * 1024;
    auto cpu = nemc::jit::CreateCpuBackend(cfg);
    EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
    thunks.SetCallbackInvoker(cpu.get());
    thunks.SetThreadSpawner(cpu.get());

    auto res = cpu->CallGuestFunction(main_va, stack_top, main_tls.value().tpidr_el0,
                                      base, worker_va, create_stub, join_stub, arg0_va, arg1_va);
    EXPECT(res.ok());
    EXPECT(res.value() == (107ULL + 207ULL));

    std::uint64_t atomic_cnt = 0, mutex_cnt = 0;
    EXPECT(arena.ReadBytes(base + 0x00, &atomic_cnt, 8));
    EXPECT(arena.ReadBytes(base + 0x08, &mutex_cnt, 8));
    EXPECT(atomic_cnt == 200ULL);
    EXPECT(mutex_cnt == 200ULL);

    std::uint64_t tid0 = 0, tid1 = 0, can0 = 0, can1 = 0;
    EXPECT(arena.ReadBytes(arg0_va + 32, &tid0, 8));
    EXPECT(arena.ReadBytes(arg1_va + 32, &tid1, 8));
    EXPECT(arena.ReadBytes(arg0_va + 40, &can0, 8));
    EXPECT(arena.ReadBytes(arg1_va + 40, &can1, 8));
    EXPECT(tid0 != 0 && tid1 != 0 && tid0 != tid1 && tid0 != nemc::kVirtualGuestTid && tid1 != nemc::kVirtualGuestTid);
    EXPECT(can0 != 0 && can1 != 0);

    const auto tstats = cpu->ThreadStats();
    EXPECT(tstats.threads_spawned == 2 && tstats.threads_joined == 2 && tstats.threads_completed == 2);
}

#endif // NEMC_HAS_DYNARMIC

void TestFastmemEverExecAndMunmapGating() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());

    // 1. Pure-RW region + split -> DecommitRegion reports had_exec == false.
    auto rw_reg = arena.AllocateRegion(0x8000, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(rw_reg.ok() && !arena.HasEverExecOverlap(rw_reg.value(), 0x8000));
    EXPECT(arena.Protect(rw_reg.value() + 0x4000, 0x4000, nemc::mem::Prot::Read).ok());
    EXPECT(!arena.HasEverExecOverlap(rw_reg.value(), 0x8000));
    bool rw_had_exec = true;
    EXPECT(arena.DecommitRegion(rw_reg.value(), 0x8000, &rw_had_exec).ok() && !rw_had_exec);

    // 2. Mixed region: upper half RX -> RW -> split -> unmap; lower half stays pure RW.
    auto mix_reg = arena.AllocateRegion(0x8000, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(mix_reg.ok());
    const nemc::GuestAddr lo = mix_reg.value();
    const nemc::GuestAddr hi = lo + 0x4000;
    EXPECT(arena.Protect(hi, 0x4000, nemc::mem::Prot::RX).ok());
    EXPECT(!arena.HasEverExecOverlap(lo, 0x4000) && arena.HasEverExecOverlap(hi, 0x4000));
    EXPECT(arena.HasEverExecOverlap(lo, 0x8000));
    EXPECT(arena.Protect(hi, 0x4000, nemc::mem::Prot::RW).ok());
    EXPECT(!arena.HasEverExecOverlap(lo, 0x4000) && arena.HasEverExecOverlap(hi, 0x4000));
    EXPECT(arena.Protect(hi, 0x2000, nemc::mem::Prot::Read).ok());
    EXPECT(arena.HasEverExecOverlap(hi, 0x2000) && arena.HasEverExecOverlap(hi + 0x2000, 0x2000));
    bool lo_exec = true, hi_exec = false, repeat_exec = true;
    EXPECT(arena.DecommitRegion(lo, 0x4000, &lo_exec).ok() && !lo_exec);
    EXPECT(arena.DecommitRegion(hi, 0x4000, &hi_exec).ok() && hi_exec);
    EXPECT(arena.DecommitRegion(hi, 0x4000, &repeat_exec).ok() && !repeat_exec);

    // 3. Direct RX -> Prot::None -> DecommitRegion still reports had_exec == true.
    auto rx_reg = arena.AllocateRegion(0x4000, nemc::kPageSize16K, nemc::mem::Prot::RX);
    EXPECT(rx_reg.ok() && arena.HasEverExecOverlap(rx_reg.value(), 0x4000));
    EXPECT(arena.Protect(rx_reg.value(), 0x4000, nemc::mem::Prot::None).ok());
    EXPECT(arena.HasEverExecOverlap(rx_reg.value(), 0x4000));
    bool none_exec = false;
    EXPECT(arena.DecommitRegion(rx_reg.value(), 0x4000, &none_exec).ok() && none_exec);

    // 4. Verify bionic_mem.cpp munmap/mremap/MAP_FIXED only invalidate JIT cache when ever_exec == true.
    struct CountingSpawner final : nemc::IGuestThreadSpawner {
        std::atomic<std::uint32_t> invalidations{0};
        nemc::Result<nemc::GuestThreadInfo> SpawnThread(const nemc::GuestThreadSpawnRequest&) override {
            return nemc::Result<nemc::GuestThreadInfo>::Err("unused");
        }
        nemc::Result<std::uint64_t> JoinThread(std::uint64_t) override { return nemc::Result<std::uint64_t>::Err("unused"); }
        nemc::Result<void> DetachThread(std::uint64_t) override { return nemc::Result<void>::Ok(); }
        void ExitCurrentThread(std::uint64_t) noexcept override {}
        bool SetThreadName(std::uint64_t, std::string_view) override { return true; }
        std::string GetThreadName(std::uint64_t) const override { return {}; }
        std::uint64_t GetGuestTid(std::uint64_t) const noexcept override { return nemc::kVirtualGuestTid; }
        void RequestStopAllThreads() noexcept override {}
        void JoinAllThreads() noexcept override {}
        void InvalidateGuestCodeRange(nemc::GuestAddr, std::size_t) noexcept override {
            invalidations.fetch_add(1U, std::memory_order_relaxed);
        }
        bool IsStopRequested() const noexcept override { return false; }
        std::string LastWorkerError() const override { return {}; }
        nemc::GuestThreadStats ThreadStats() const noexcept override { return {}; }
    };
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    CountingSpawner spawner;
    thunks.SetThreadSpawner(&spawner);
    auto call = [&](const char* sym, std::uint64_t a0, std::uint64_t a1, std::uint64_t a2 = 0,
                    std::uint64_t a3 = 0, std::uint64_t a4 = ~0ULL, std::uint64_t a5 = 0) {
        nemc::thunk::GuestCpuState st{};
        st.x[0] = a0; st.x[1] = a1; st.x[2] = a2; st.x[3] = a3; st.x[4] = a4; st.x[5] = a5;
        EXPECT(thunks.Dispatch(thunks.FindThunkId(sym), st));
        return st.x[0];
    };
    constexpr std::uint64_t kProtRW = 0x3ULL, kProtRX = 0x5ULL, kMapAnon = 0x22ULL, kMapFixedAnon = 0x32ULL;
    const nemc::GuestAddr p_rw = call("mmap", 0, 0x4000, kProtRW, kMapAnon);
    EXPECT(p_rw != ~0ULL && spawner.invalidations.load() == 0U);
    EXPECT(call("mmap", p_rw, 0x4000, kProtRW, kMapFixedAnon) == p_rw && spawner.invalidations.load() == 0U);
    const nemc::GuestAddr p_remapped = call("mremap", p_rw, 0x4000, 0x8000, 1ULL);
    EXPECT(p_remapped != ~0ULL && spawner.invalidations.load() == 0U);
    EXPECT(call("munmap", p_remapped, 0x8000) == 0ULL && spawner.invalidations.load() == 0U);

    const nemc::GuestAddr p_code = call("mmap", 0, 0x4000, kProtRW, kMapAnon);
    EXPECT(p_code != ~0ULL && spawner.invalidations.load() == 0U);
    EXPECT(call("mprotect", p_code, 0x4000, kProtRX) == 0ULL && spawner.invalidations.load() == 1U);
    EXPECT(call("mprotect", p_code, 0x4000, kProtRW) == 0ULL && spawner.invalidations.load() == 1U);
    EXPECT(call("munmap", p_code, 0x4000) == 0ULL && spawner.invalidations.load() == 2U);

    // 5. W^X-downgraded RWX (PROT_READ|PROT_WRITE|PROT_EXEC) MUST mark ever_exec and invalidate on munmap.
    constexpr std::uint64_t kProtRWX = 0x7ULL;
    const nemc::GuestAddr p_rwx = call("mmap", 0, 0x4000, kProtRWX, kMapAnon);
    EXPECT(p_rwx != ~0ULL && arena.IsWritable(p_rwx, 0x4000) && arena.HasEverExecOverlap(p_rwx, 0x4000));
    EXPECT(spawner.invalidations.load() == 3U);
    EXPECT(call("munmap", p_rwx, 0x4000) == 0ULL && spawner.invalidations.load() == 4U);

    const nemc::GuestAddr p_rwx2 = call("mmap", 0, 0x4000, kProtRW, kMapAnon);
    EXPECT(p_rwx2 != ~0ULL && spawner.invalidations.load() == 4U);
    EXPECT(call("mprotect", p_rwx2, 0x4000, kProtRWX) == 0ULL && arena.HasEverExecOverlap(p_rwx2, 0x4000));
    EXPECT(spawner.invalidations.load() == 5U);
    EXPECT(call("munmap", p_rwx2, 0x4000) == 0ULL && spawner.invalidations.load() == 6U);
}

} // namespace

void RunM3LiveTests() {
    TestConcurrentFastmemAndFakeJvm();
    TestFastmemEverExecAndMunmapGating();
#ifdef NEMC_HAS_DYNARMIC
    TestDynarmicEightArgAbi();
    TestDynarmicRealMultiThreadPthreadJoinAndAtomics();
#endif
}
