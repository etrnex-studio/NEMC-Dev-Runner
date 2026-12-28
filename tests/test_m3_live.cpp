// SPDX-License-Identifier: Apache-2.0
// Milestone-3 tests for thread-safe Fastmem/FakeJvm, 8-arg ABI, and multi-threaded Dynarmic JIT.
// Exercises real pthread_create/pthread_join, shared ExclusiveMonitor LL/SC, LSE mutexes, and TLS.
// nemc-size-exempt: Cohesive M3 multi-threaded JIT, Fastmem W^X, and LSE pthread_mutex live test suite
#include "test_harness.hpp"
#include "nemc/byob/apk_asset_store.hpp"
#include "nemc/common/process_memory.hpp"
#include "nemc/elf/elf64.hpp"
#include "nemc/elf/linker.hpp"
#include "nemc/jit/cpu_backend.hpp"
#include "nemc/jni/fake_jvm.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/android_ndk_shim.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <array>
#include <atomic>
#include <cstring>
#include <filesystem>
#include <fstream>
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

void TestPthreadMutexLseTypesContentionAndCondHandoff() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(256ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());

    auto reg = arena.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize64K, nemc::mem::Prot::RW);
    auto tls_main = nemc::thunk::AllocateBionicTls(arena, 2001ULL);
    auto tls_other = nemc::thunk::AllocateBionicTls(arena, 2002ULL);
    EXPECT(reg.ok() && tls_main.ok() && tls_other.ok());
    const nemc::GuestAddr base = reg.value();
    std::memset(arena.HostPtr(base), 0, 0x2000);

    auto dispatch = [&](const char* sym, nemc::GuestAddr tp, std::uint64_t a0 = 0,
                        std::uint64_t a1 = 0, std::uint64_t a2 = 0) {
        nemc::thunk::GuestCpuState st{};
        st.tpidr_el0 = tp;
        st.x[0] = a0; st.x[1] = a1; st.x[2] = a2;
        EXPECT(thunks.Dispatch(thunks.FindThunkId(sym), st));
        return st.x[0];
    };
    const nemc::GuestAddr tp1 = tls_main.value().tpidr_el0;
    const nemc::GuestAddr tp2 = tls_other.value().tpidr_el0;

    // 1. Host-dispatched checks (covers non-Dynarmic & ASan builds):
    //    PTHREAD_MUTEX_INITIALIZER (zero-init), RECURSIVE, ERRORCHECK, and static 0x4000/0x8000.
    const nemc::GuestAddr mu_init_zero = base + 0x000;
    const nemc::GuestAddr mu_rec       = base + 0x040;
    const nemc::GuestAddr mu_err       = base + 0x080;
    const nemc::GuestAddr mu_stat_rec  = base + 0x0C0;
    const nemc::GuestAddr mu_stat_err  = base + 0x100;
    const nemc::GuestAddr attr_va      = base + 0x140;

    EXPECT(dispatch("pthread_mutex_lock", tp1, mu_init_zero) == 0ULL);
    EXPECT(dispatch("pthread_mutex_trylock", tp1, mu_init_zero) == 16ULL); // EBUSY
    EXPECT(dispatch("pthread_mutex_trylock", tp2, mu_init_zero) == 16ULL); // EBUSY
    EXPECT(dispatch("pthread_mutex_unlock", tp1, mu_init_zero) == 0ULL);

    // PTHREAD_MUTEX_RECURSIVE (type == 1)
    EXPECT(dispatch("pthread_mutexattr_init", tp1, attr_va) == 0ULL);
    EXPECT(dispatch("pthread_mutexattr_settype", tp1, attr_va, 1ULL) == 0ULL);
    EXPECT(dispatch("pthread_mutex_init", tp1, mu_rec, attr_va) == 0ULL);
    EXPECT(dispatch("pthread_mutex_lock", tp1, mu_rec) == 0ULL);
    EXPECT(dispatch("pthread_mutex_lock", tp1, mu_rec) == 0ULL);
    EXPECT(dispatch("pthread_mutex_trylock", tp1, mu_rec) == 0ULL);
    EXPECT(dispatch("pthread_mutex_trylock", tp2, mu_rec) == 16ULL);
    EXPECT(dispatch("pthread_mutex_unlock", tp1, mu_rec) == 0ULL);
    EXPECT(dispatch("pthread_mutex_unlock", tp1, mu_rec) == 0ULL);
    EXPECT(dispatch("pthread_mutex_trylock", tp2, mu_rec) == 16ULL); // still depth 1
    EXPECT(dispatch("pthread_mutex_unlock", tp1, mu_rec) == 0ULL);
    EXPECT(dispatch("pthread_mutex_trylock", tp2, mu_rec) == 0ULL);
    EXPECT(dispatch("pthread_mutex_unlock", tp2, mu_rec) == 0ULL);
    EXPECT(dispatch("pthread_mutex_destroy", tp1, mu_rec) == 0ULL);

    // PTHREAD_MUTEX_ERRORCHECK (type == 2)
    EXPECT(dispatch("pthread_mutexattr_settype", tp1, attr_va, 2ULL) == 0ULL);
    EXPECT(dispatch("pthread_mutex_init", tp1, mu_err, attr_va) == 0ULL);
    EXPECT(dispatch("pthread_mutex_unlock", tp1, mu_err) == 1ULL);  // EPERM on unlocked
    EXPECT(dispatch("pthread_mutex_lock", tp1, mu_err) == 0ULL);
    EXPECT(dispatch("pthread_mutex_lock", tp1, mu_err) == 35ULL);   // EDEADLK
    EXPECT(dispatch("pthread_mutex_trylock", tp1, mu_err) == 16ULL);// EBUSY
    EXPECT(dispatch("pthread_mutex_unlock", tp2, mu_err) == 1ULL);  // EPERM on non-owner
    EXPECT(dispatch("pthread_mutex_unlock", tp1, mu_err) == 0ULL);
    EXPECT(dispatch("pthread_mutex_unlock", tp1, mu_err) == 1ULL);  // EPERM on double-unlock
    EXPECT(dispatch("pthread_mutex_destroy", tp1, mu_err) == 0ULL);
    EXPECT(dispatch("pthread_mutexattr_destroy", tp1, attr_va) == 0ULL);

    // Static Bionic RECURSIVE (0x4000) & ERRORCHECK (0x8000) initializers.
    const std::uint32_t kStaticRec = 0x4000U, kStaticErr = 0x8000U;
    EXPECT(arena.WriteBytes(mu_stat_rec, &kStaticRec, 4));
    EXPECT(arena.WriteBytes(mu_stat_err, &kStaticErr, 4));
    EXPECT(dispatch("pthread_mutex_lock", tp1, mu_stat_rec) == 0ULL);
    EXPECT(dispatch("pthread_mutex_lock", tp1, mu_stat_rec) == 0ULL);
    EXPECT(dispatch("pthread_mutex_unlock", tp1, mu_stat_rec) == 0ULL);
    EXPECT(dispatch("pthread_mutex_unlock", tp1, mu_stat_rec) == 0ULL);
    EXPECT(dispatch("pthread_mutex_unlock", tp1, mu_stat_err) == 1ULL);  // EPERM before first lock
    EXPECT(dispatch("pthread_mutex_lock", tp1, mu_stat_err) == 0ULL);
    EXPECT(dispatch("pthread_mutex_lock", tp1, mu_stat_err) == 35ULL);   // EDEADLK
    EXPECT(dispatch("pthread_mutex_unlock", tp2, mu_stat_err) == 1ULL);  // EPERM
    EXPECT(dispatch("pthread_mutex_unlock", tp1, mu_stat_err) == 0ULL);

#ifdef NEMC_HAS_DYNARMIC
    nemc::jit::CpuBackendConfig cfg{};
    cfg.code_cache_bytes = 16ULL * 1024 * 1024;
    cfg.enable_fastmem = true;
    cfg.enable_fastmem_exclusive_access = true;
    cfg.enable_cycle_counting = false;
    cfg.call_timeout_ms = 5000;
    cfg.worker_timeout_ms = 10000;
    auto cpu = nemc::jit::CreateCpuBackend(cfg);
    EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
    thunks.SetCallbackInvoker(cpu.get());
    thunks.SetThreadSpawner(cpu.get());

    auto stack = arena.AllocateRegion(0x20000, nemc::kPageSize64K, nemc::mem::Prot::RW);
    EXPECT(stack.ok());
    const nemc::GuestAddr sp = nemc::AlignDown(stack.value() + 0x1F000ULL, 16ULL);
    auto call_arm64 = [&](const char* sym, nemc::GuestAddr tp, std::uint64_t a0 = 0,
                          std::uint64_t a1 = 0, std::uint64_t a2 = 0) {
        const nemc::GuestAddr fn = thunks.FindStubAddr(sym);
        EXPECT(fn != 0);
        auto r = cpu->CallGuestFunction(fn, sp, tp, a0, a1, a2);
        EXPECT(r.ok());
        return r.value();
    };

    // 2. Live ARM64 LSE fast-path checks: zero SVC traps on uncontended lock/trylock(EBUSY)/unlock.
    const nemc::GuestAddr live_norm = base + 0x200;
    const nemc::GuestAddr live_rec  = base + 0x240;
    const nemc::GuestAddr live_err  = base + 0x280;
    const nemc::GuestAddr live_attr = base + 0x2C0;

    // PTHREAD_MUTEX_INITIALIZER (zero-init): 0 traps!
    EXPECT(call_arm64("pthread_mutex_lock", tp1, live_norm) == 0ULL && cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(call_arm64("pthread_mutex_trylock", tp1, live_norm) == 16ULL && cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(call_arm64("pthread_mutex_trylock", tp2, live_norm) == 16ULL && cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(call_arm64("pthread_mutex_unlock", tp1, live_norm) == 0ULL && cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(call_arm64("pthread_mutex_trylock", tp2, live_norm) == 0ULL && cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(call_arm64("pthread_mutex_unlock", tp2, live_norm) == 0ULL && cpu->LastExecutionStats().thunk_calls == 0ULL);

    // Live RECURSIVE: depth 0->1 is 0-trap LSE, depth 1->2 traps & succeeds, final 1->0 is 0-trap LSE!
    EXPECT(call_arm64("pthread_mutexattr_init", tp1, live_attr) == 0ULL);
    EXPECT(call_arm64("pthread_mutexattr_settype", tp1, live_attr, 1ULL) == 0ULL);
    EXPECT(call_arm64("pthread_mutex_init", tp1, live_rec, live_attr) == 0ULL);
    EXPECT(call_arm64("pthread_mutex_lock", tp1, live_rec) == 0ULL && cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(call_arm64("pthread_mutex_lock", tp1, live_rec) == 0ULL && cpu->LastExecutionStats().thunk_calls >= 1ULL);
    EXPECT(call_arm64("pthread_mutex_trylock", tp1, live_rec) == 0ULL && cpu->LastExecutionStats().thunk_calls >= 1ULL);
    EXPECT(call_arm64("pthread_mutex_trylock", tp2, live_rec) == 16ULL && cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(call_arm64("pthread_mutex_unlock", tp1, live_rec) == 0ULL);
    EXPECT(call_arm64("pthread_mutex_unlock", tp1, live_rec) == 0ULL);
    EXPECT(call_arm64("pthread_mutex_unlock", tp1, live_rec) == 0ULL && cpu->LastExecutionStats().thunk_calls == 0ULL);

    // Live ERRORCHECK: uncontended lock/unlock is 0-trap LSE; self-relock -> EDEADLK; non-owner unlock -> EPERM!
    EXPECT(call_arm64("pthread_mutexattr_settype", tp1, live_attr, 2ULL) == 0ULL);
    EXPECT(call_arm64("pthread_mutex_init", tp1, live_err, live_attr) == 0ULL);
    EXPECT(call_arm64("pthread_mutex_lock", tp1, live_err) == 0ULL && cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(call_arm64("pthread_mutex_lock", tp1, live_err) == 35ULL && cpu->LastExecutionStats().thunk_calls >= 1ULL);
    EXPECT(call_arm64("pthread_mutex_trylock", tp1, live_err) == 16ULL && cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(call_arm64("pthread_mutex_unlock", tp2, live_err) == 1ULL && cpu->LastExecutionStats().thunk_calls >= 1ULL);
    EXPECT(call_arm64("pthread_mutex_unlock", tp1, live_err) == 0ULL && cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(call_arm64("pthread_mutex_unlock", tp1, live_err) == 1ULL && cpu->LastExecutionStats().thunk_calls >= 1ULL);

    // 3. 4-thread heavy contention stress on NORMAL mutex (4 * 2,000 = 8,000 exact increments).
    // Worker(x0 = cfg_va): {mu_va, counter_va, lock_va, unlock_va, iters}
    const std::array<std::uint32_t, 27> stress_worker = {
        0xA9BC7BFDU, // stp x29, x30, [sp, #-64]!
        0xA90153F3U, // stp x19, x20, [sp, #16]
        0xA9025BF5U, // stp x21, x22, [sp, #32]
        0xA90363F7U, // stp x23, x24, [sp, #48]
        0xF9400013U, // ldr x19, [x0, #0]  (mu_va)
        0xF9400414U, // ldr x20, [x0, #8]  (counter_va)
        0xF9400815U, // ldr x21, [x0, #16] (lock_va)
        0xF9400C16U, // ldr x22, [x0, #24] (unlock_va)
        0xF9401017U, // ldr x23, [x0, #32] (iters)
        // loop (idx 9):
        0xAA1303E0U, // mov x0, x19
        0xD63F02A0U, // blr x21 (lock)
        0xB50001A0U, // cbnz x0, fail (+13 -> idx 24)
        0xF9400281U, // ldr x1, [x20]
        0x91000421U, // add x1, x1, #1
        0xF9000281U, // str x1, [x20]
        0xAA1303E0U, // mov x0, x19
        0xD63F02C0U, // blr x22 (unlock)
        0xF10006F7U, // subs x23, x23, #1
        0x54FFFEE1U, // b.ne loop (-9 -> idx 9)
        0xD2800000U, // mov x0, #0
        0xA94363F7U, // epilog: ldp x23, x24, [sp, #48]
        0xA9425BF5U, // ldp x21, x22, [sp, #32]
        0xA94153F3U, // ldp x19, x20, [sp, #16]
        0xA8C47BFDU, // ldp x29, x30, [sp], #64
        0xD65F03C0U, // ret
        0xD2800020U, // fail (idx 25): mov x0, #1
        0x17FFFFFAU, // b epilog (-6 -> idx 20)
    };
    // Fix cbnz fail target: idx 11 -> idx 25 is +14 instructions (14 << 5 = 0x1C0 -> 0xB50001C0).
    auto fixed_stress = stress_worker;
    fixed_stress[11] = 0xB50001C0U;
    const nemc::GuestAddr stress_va = EmitCodePageM3(arena, fixed_stress.data(), fixed_stress.size());

    const nemc::GuestAddr c_mu = base + 0x400;
    const nemc::GuestAddr c_cnt = base + 0x440;
    const nemc::GuestAddr c_cfg = base + 0x480;
    constexpr std::uint64_t kItersPerThread = 2000ULL;
    const std::uint64_t cfg_words[5] = {
        c_mu, c_cnt, thunks.FindStubAddr("pthread_mutex_lock"),
        thunks.FindStubAddr("pthread_mutex_unlock"), kItersPerThread,
    };
    EXPECT(arena.WriteBytes(c_cfg, cfg_words, sizeof(cfg_words)));
    std::vector<std::uint64_t> handles;
    for (int i = 0; i < 4; ++i) {
        auto h = cpu->SpawnThread(nemc::GuestThreadSpawnRequest{
            .start_routine = stress_va, .arg = c_cfg, .stack_size = 512ULL * 1024,
        });
        EXPECT(h.ok());
        handles.push_back(h.value().thread_handle);
    }
    for (const auto h : handles) {
        auto jr = cpu->JoinThread(h);
        EXPECT(jr.ok() && jr.value() == 0ULL);
    }
    std::uint64_t final_cnt = 0;
    std::uint32_t final_mu_word = 99U;
    EXPECT(arena.ReadBytes(c_cnt, &final_cnt, 8) && final_cnt == 4ULL * kItersPerThread);
    EXPECT(arena.ReadBytes(c_mu, &final_mu_word, 4) && final_mu_word == 0U);

    // 4. Live ARM64 LSE mutex + pthread_cond_wait handoff across Guest worker & main thread.
    // Worker(x0 = h_cfg): {mu_va, cond_va, state_va, lock_va, unlock_va, wait_va}
    //   lock(mu); while (*state == 0) cond_wait(cond, mu); *state = 2; unlock(mu); return 0;
    const std::array<std::uint32_t, 28> cond_worker = {
        0xA9BB7BFDU, // stp x29, x30, [sp, #-80]!
        0xA90153F3U, // stp x19, x20, [sp, #16]
        0xA9025BF5U, // stp x21, x22, [sp, #32]
        0xA90363F7U, // stp x23, x24, [sp, #48]
        0xF9400013U, // ldr x19, [x0, #0]  (mu_va)
        0xF9400414U, // ldr x20, [x0, #8]  (cond_va)
        0xF9400815U, // ldr x21, [x0, #16] (state_va)
        0xF9400C16U, // ldr x22, [x0, #24] (lock_va)
        0xF9401017U, // ldr x23, [x0, #32] (unlock_va)
        0xF9401418U, // ldr x24, [x0, #40] (wait_va)
        0xAA1303E0U, // mov x0, x19
        0xD63F02C0U, // blr x22 (lock)
        // check_pred (idx 12):
        0xB94002A1U, // ldr w1, [x21]
        0x350000C1U, // cbnz w1, got_signal (+6 -> idx 19)
        0xAA1403E0U, // mov x0, x20 (cond_va)
        0xAA1303E1U, // mov x1, x19 (mu_va)
        0xD63F0300U, // blr x24 (pthread_cond_wait)
        0x17FFFFFBU, // b check_pred (-5 -> idx 12)
        0xD503201FU, // nop (idx 18)
        // got_signal (idx 19):
        0x52800041U, // movz w1, #2
        0xB90002A1U, // str w1, [x21]
        0xAA1303E0U, // mov x0, x19
        0xD63F02E0U, // blr x23 (unlock)
        0xD2800000U, // mov x0, #0
        0xA94363F7U, // ldp x23, x24, [sp, #48]
        0xA9425BF5U, // ldp x21, x22, [sp, #32]
        0xA94153F3U, // ldp x19, x20, [sp, #16]
        0xA8C57BFDU, // ldp x29, x30, [sp], #80
    };
    std::array<std::uint32_t, 29> cond_worker_ret{};
    std::memcpy(cond_worker_ret.data(), cond_worker.data(), sizeof(cond_worker));
    cond_worker_ret[28] = 0xD65F03C0U; // ret
    // Fix cbnz w1, got_signal: idx 13 -> idx 19 is +6 insns (6 << 5 = 0xC0 -> 0x350000C1). Exact!
    const nemc::GuestAddr cond_worker_va = EmitCodePageM3(arena, cond_worker_ret.data(), cond_worker_ret.size());

    const nemc::GuestAddr h_mu = base + 0x500;
    const nemc::GuestAddr h_cond = base + 0x540;
    const nemc::GuestAddr h_state = base + 0x580;
    const nemc::GuestAddr h_cfg = base + 0x5C0;
    const std::uint64_t h_words[6] = {
        h_mu, h_cond, h_state, thunks.FindStubAddr("pthread_mutex_lock"),
        thunks.FindStubAddr("pthread_mutex_unlock"), thunks.FindStubAddr("pthread_cond_wait"),
    };
    EXPECT(arena.WriteBytes(h_cfg, h_words, sizeof(h_words)));
    auto cw = cpu->SpawnThread(nemc::GuestThreadSpawnRequest{
        .start_routine = cond_worker_va, .arg = h_cfg, .stack_size = 512ULL * 1024,
    });
    EXPECT(cw.ok());
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
    EXPECT(call_arm64("pthread_mutex_lock", tp1, h_mu) == 0ULL);
    const std::uint32_t go_val = 1U;
    EXPECT(arena.WriteBytes(h_state, &go_val, 4));
    EXPECT(call_arm64("pthread_cond_signal", tp1, h_cond) == 0ULL);
    EXPECT(call_arm64("pthread_mutex_unlock", tp1, h_mu) == 0ULL);
    auto cjr = cpu->JoinThread(cw.value().thread_handle);
    EXPECT(cjr.ok() && cjr.value() == 0ULL);
    std::uint32_t final_state = 0U;
    EXPECT(arena.ReadBytes(h_state, &final_state, 4) && final_state == 2U);
#endif
}

void TestMadviseDontneedAndFreeSemanticsAndWsRelease() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(128ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());

    const auto madvise_id = thunks.FindThunkId("madvise");
    EXPECT(madvise_id != 0);
    auto call_madvise = [&](nemc::GuestAddr addr, std::uint64_t len, std::uint64_t advice) {
        nemc::thunk::GuestCpuState st{};
        st.x[0] = addr;
        st.x[1] = len;
        st.x[2] = advice;
        EXPECT(thunks.Dispatch(madvise_id, st) && st.x[0] == 0ULL);
    };

    // 1. MADV_DONTNEED (4): zeroes unaligned head/tail edges + full interior pages without touching neighbors.
    constexpr std::uint64_t kEdgeBytes = 32ULL * 1024;
    auto edge_reg = arena.AllocateRegion(kEdgeBytes, nemc::kPageSize64K, nemc::mem::Prot::RW);
    EXPECT(edge_reg.ok());
    const nemc::GuestAddr edge_va = edge_reg.value();
    auto* edge_ptr = arena.HostPtr(edge_va);
    EXPECT(edge_ptr != nullptr);
    std::memset(edge_ptr, 0xCC, static_cast<std::size_t>(kEdgeBytes));

    constexpr std::uint64_t kOff = 300ULL;
    constexpr std::uint64_t kLen = 12000ULL; // spans head partial page, full interior pages, tail partial page
    call_madvise(edge_va + kOff, kLen, 4ULL);
    for (std::size_t i = 0; i < static_cast<std::size_t>(kOff); ++i) EXPECT(edge_ptr[i] == 0xCCU);
    for (std::size_t i = static_cast<std::size_t>(kOff); i < static_cast<std::size_t>(kOff + kLen); ++i) {
        EXPECT(edge_ptr[i] == 0U);
    }
    for (std::size_t i = static_cast<std::size_t>(kOff + kLen); i < 16384U; ++i) EXPECT(edge_ptr[i] == 0xCCU);

    // Sub-page (< 4096 B) MADV_DONTNEED zeroes exact byte subrange.
    call_madvise(edge_va + 16384ULL + 128ULL, 512ULL, 4ULL);
    for (std::size_t i = 16384U; i < 16384U + 128U; ++i) EXPECT(edge_ptr[i] == 0xCCU);
    for (std::size_t i = 16384U + 128U; i < 16384U + 640U; ++i) EXPECT(edge_ptr[i] == 0U);
    for (std::size_t i = 16384U + 640U; i < 20480U; ++i) EXPECT(edge_ptr[i] == 0xCCU);

    // 2. MADV_FREE (8): does not corrupt unaligned head/tail edges and keeps mapping writable.
    std::memset(edge_ptr, 0xDD, static_cast<std::size_t>(kEdgeBytes));
    call_madvise(edge_va + 512ULL, 12288ULL, 8ULL);
    EXPECT(arena.IsWritable(edge_va, kEdgeBytes));
    for (std::size_t i = 0; i < 512U; ++i) EXPECT(edge_ptr[i] == 0xDDU);
    for (std::size_t i = 512U + 12288U; i < 16384U; ++i) EXPECT(edge_ptr[i] == 0xDDU);

    // 3. Large 24 MiB buffer Working Set drop verification for both MADV_DONTNEED and MADV_FREE.
    constexpr std::uint64_t kWsBytes = 24ULL * 1024 * 1024;
    auto ws_reg = arena.AllocateRegion(kWsBytes, nemc::kPageSize64K, nemc::mem::Prot::RW);
    EXPECT(ws_reg.ok());
    const nemc::GuestAddr ws_va = ws_reg.value();
    auto* ws_ptr = arena.HostPtr(ws_va);
    EXPECT(ws_ptr != nullptr);

    std::memset(ws_ptr, 0x5A, static_cast<std::size_t>(kWsBytes));
    const auto ws_touched_dn = nemc::QueryProcessMemoryUsage();
    call_madvise(ws_va, kWsBytes, 4ULL); // MADV_DONTNEED
    const auto ws_after_dn = nemc::QueryProcessMemoryUsage();
#ifdef _WIN32
    EXPECT(ws_touched_dn.working_set_mib - ws_after_dn.working_set_mib >= 12.0);
#else
    (void)ws_touched_dn;
    (void)ws_after_dn;
#endif
    EXPECT(ws_ptr[0] == 0U && ws_ptr[kWsBytes / 2] == 0U && ws_ptr[kWsBytes - 1] == 0U);

    std::memset(ws_ptr, 0x7B, static_cast<std::size_t>(kWsBytes));
    const auto ws_touched_free = nemc::QueryProcessMemoryUsage();
    call_madvise(ws_va, kWsBytes, 8ULL); // MADV_FREE
    const auto ws_after_free = nemc::QueryProcessMemoryUsage();
#ifdef _WIN32
    EXPECT(ws_touched_free.working_set_mib - ws_after_free.working_set_mib >= 12.0);
#else
    (void)ws_touched_free;
    (void)ws_after_free;
#endif
    EXPECT(arena.IsWritable(ws_va, kWsBytes));
}

void TestBionicHeapSlabDecommitReuseAndPostHudTrim() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(256ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());

    const auto malloc_id = thunks.FindThunkId("malloc");
    const auto free_id = thunks.FindThunkId("free");
    const auto usable_id = thunks.FindThunkId("malloc_usable_size");
    EXPECT(malloc_id != 0 && free_id != 0 && usable_id != 0);

    auto g_malloc = [&](std::uint64_t sz) -> nemc::GuestAddr {
        nemc::thunk::GuestCpuState st{};
        st.x[0] = sz;
        EXPECT(thunks.Dispatch(malloc_id, st));
        return st.x[0];
    };
    auto g_free = [&](nemc::GuestAddr p) {
        nemc::thunk::GuestCpuState st{};
        st.x[0] = p;
        EXPECT(thunks.Dispatch(free_id, st));
    };
    auto g_usable = [&](nemc::GuestAddr p) -> std::uint64_t {
        nemc::thunk::GuestCpuState st{};
        st.x[0] = p;
        EXPECT(thunks.Dispatch(usable_id, st));
        return st.x[0];
    };

    // 1. Sub-large (200 KiB < 256 KiB threshold) allocations force multiple shard slabs.
    //    Concurrently probe malloc_usable_size while freeing to verify zero faults on real MEM_DECOMMIT.
    std::vector<nemc::GuestAddr> slab_ptrs;
    for (int i = 0; i < 16; ++i) {
        const nemc::GuestAddr p = g_malloc(200ULL * 1024);
        EXPECT(p != 0 && g_usable(p) >= 200ULL * 1024);
        std::memset(arena.HostPtr(p), static_cast<int>(0x10 + i), 200ULL * 1024);
        slab_ptrs.push_back(p);
    }

    std::atomic<bool> stop_probe{false};
    std::thread prober([&]() {
        while (!stop_probe.load(std::memory_order_acquire)) {
            for (const nemc::GuestAddr p : slab_ptrs) {
                (void)g_usable(p);
            }
        }
    });
    for (const nemc::GuestAddr p : slab_ptrs) g_free(p);
    stop_probe.store(true, std::memory_order_release);
    prober.join();

    // At least one excess empty slab must be truly decommitted (not committed RW).
    std::size_t decommitted_before_trim = 0;
    for (const nemc::GuestAddr p : slab_ptrs) {
        if (!arena.IsCommitted(p, nemc::kPageSize4K)) ++decommitted_before_trim;
    }
    EXPECT(decommitted_before_trim > 0U);

    // 2. Reuse round-trip: re-allocating 200 KiB blocks re-commits decommitted slabs cleanly.
    std::vector<nemc::GuestAddr> reused_ptrs;
    for (int i = 0; i < 16; ++i) {
        const nemc::GuestAddr p = g_malloc(200ULL * 1024);
        EXPECT(p != 0 && arena.IsWritable(p, 200ULL * 1024));
        std::memset(arena.HostPtr(p), static_cast<int>(0x40 + i), 200ULL * 1024);
        reused_ptrs.push_back(p);
    }
    for (std::size_t i = 0; i < reused_ptrs.size(); ++i) {
        const auto* ptr = arena.HostPtr(reused_ptrs[i]);
        EXPECT(ptr != nullptr && ptr[0] == static_cast<std::uint8_t>(0x40 + i) &&
               ptr[200ULL * 1024 - 1] == static_cast<std::uint8_t>(0x40 + i));
    }
    for (const nemc::GuestAddr p : reused_ptrs) g_free(p);

    // 3. Large hot cache (36 x 2 MiB = 72 MiB fits within boot 128 MiB budget) + TrimBionicHeapAfterHud().
    std::vector<nemc::GuestAddr> large_ptrs;
    for (int i = 0; i < 36; ++i) {
        const nemc::GuestAddr p = g_malloc(2ULL * 1024 * 1024 - 64ULL);
        EXPECT(p != 0 && arena.IsWritable(p, 2ULL * 1024 * 1024 - 64ULL));
        std::memset(arena.HostPtr(p), static_cast<int>(0x80 + i), 2ULL * 1024 * 1024 - 64ULL);
        large_ptrs.push_back(p);
    }
    for (const nemc::GuestAddr p : large_ptrs) g_free(p);

    // Before post-HUD trim, all 36 x 2 MiB = 72 MiB spans stay hot in the 128 MiB boot cache.
    std::size_t hot_before = 0;
    for (const nemc::GuestAddr p : large_ptrs) {
        if (arena.IsCommitted(p, nemc::kPageSize4K)) ++hot_before;
    }
    EXPECT(hot_before == 36U);

    const auto mem_before_trim = nemc::QueryProcessMemoryUsage();
    nemc::thunk::TrimBionicHeapAfterHud(thunks);
    const auto mem_after_trim = nemc::QueryProcessMemoryUsage();

    // After post-HUD trim: hot_large_spans <= 64 MiB (at most 32 of 36 2 MiB spans stay committed),
    // and all idle empty shard slabs are decommitted.
    std::size_t hot_after = 0;
    for (const nemc::GuestAddr p : large_ptrs) {
        if (arena.IsCommitted(p, nemc::kPageSize4K)) ++hot_after;
    }
    EXPECT(hot_after <= 32U);
    for (const nemc::GuestAddr p : reused_ptrs) {
        EXPECT(!arena.IsCommitted(p, nemc::kPageSize4K));
    }
#ifdef _WIN32
    EXPECT(mem_before_trim.private_bytes_mib - mem_after_trim.private_bytes_mib >= 6.0);
#else
    (void)mem_before_trim;
    (void)mem_after_trim;
#endif

    // Post-HUD budget persists: freeing another 36 x 2 MiB keeps at most 32 spans (<= 64 MiB) hot.
    std::vector<nemc::GuestAddr> post_hud_large;
    for (int i = 0; i < 36; ++i) {
        const nemc::GuestAddr p = g_malloc(2ULL * 1024 * 1024 - 64ULL);
        EXPECT(p != 0 && arena.IsWritable(p, nemc::kPageSize4K));
        post_hud_large.push_back(p);
    }
    for (const nemc::GuestAddr p : post_hud_large) g_free(p);
    std::size_t post_hud_hot = 0;
    for (const nemc::GuestAddr p : post_hud_large) {
        if (arena.IsCommitted(p, nemc::kPageSize4K)) ++post_hud_hot;
    }
    EXPECT(post_hud_hot <= 32U);

    // Post-HUD slab re-allocation after full slab trim still works cleanly.
    const nemc::GuestAddr post_slab = g_malloc(200ULL * 1024);
    EXPECT(post_slab != 0 && arena.IsWritable(post_slab, 200ULL * 1024));
    std::memset(arena.HostPtr(post_slab), 0xEE, 200ULL * 1024);
    g_free(post_slab);
}

void TestFastmemVaReuseDiscardColdPagesAndFileBackedView() {
    // 1. Repeated alloc/decommit cycles must keep cursor_ (used_size) and mapping_count bounded.
    {
        nemc::mem::FastmemArena arena;
        EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());

        // Pin a base region so subsequent frees exercise free_va_spans_ (not only top-cursor shrink).
        auto anchor = arena.AllocateRegion(64ULL * 1024, nemc::kPageSize64K, nemc::mem::Prot::RW);
        EXPECT(anchor.ok());
        auto cap_guard = arena.AllocateRegion(64ULL * 1024, nemc::kPageSize64K, nemc::mem::Prot::RW);
        EXPECT(cap_guard.ok());

        // 256 x 1 MiB = 256 MiB total allocations inside a 64 MiB arena (impossible without VA reuse!).
        for (int i = 0; i < 128; ++i) {
            auto a = arena.AllocateRegion(1ULL * 1024 * 1024, nemc::kPageSize64K, nemc::mem::Prot::RW);
            auto b = arena.AllocateRegion(512ULL * 1024, nemc::kPageSize64K, nemc::mem::Prot::RW);
            EXPECT(a.ok() && b.ok());
            std::memset(arena.HostPtr(a.value()), static_cast<int>(i & 0xFF), 4096);
            std::memset(arena.HostPtr(b.value()), static_cast<int>((i + 1) & 0xFF), 4096);
            EXPECT(arena.DecommitRegion(a.value(), 1ULL * 1024 * 1024).ok());
            EXPECT(arena.DecommitRegion(b.value(), 512ULL * 1024).ok());
        }
        EXPECT(arena.mapping_count() <= 4U);
        EXPECT(arena.used_size() <= 8ULL * 1024 * 1024);

        // Verify partial-split decommit coalescing + middle-slot reuse.
        auto big = arena.AllocateRegion(2ULL * 1024 * 1024, nemc::kPageSize64K, nemc::mem::Prot::RW);
        auto top_pin = arena.AllocateRegion(64ULL * 1024, nemc::kPageSize64K, nemc::mem::Prot::RW);
        EXPECT(big.ok() && top_pin.ok());
        EXPECT(arena.DecommitRegion(big.value(), 1ULL * 1024 * 1024).ok());
        EXPECT(arena.DecommitRegion(big.value() + 1ULL * 1024 * 1024, 1ULL * 1024 * 1024).ok());
        auto reused = arena.AllocateRegion(2ULL * 1024 * 1024, nemc::kPageSize64K, nemc::mem::Prot::RW);
        EXPECT(reused.ok() && reused.value() == big.value());
        EXPECT(arena.DecommitRegion(reused.value(), 2ULL * 1024 * 1024).ok());
        EXPECT(arena.DecommitRegion(top_pin.value(), 64ULL * 1024).ok());
    }

    // 2. OsDiscardWritableRange (MADV_DONTNEED) must guarantee zero-fill even on non-resident
    //    Standby/Modified pages evicted by a prior MADV_FREE (DiscardPagesLazy) while keeping WS bounded.
    {
        nemc::mem::FastmemArena arena;
        EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
        constexpr std::uint64_t kBufBytes = 24ULL * 1024 * 1024;
        auto reg = arena.AllocateRegion(kBufBytes, nemc::kPageSize64K, nemc::mem::Prot::RW);
        EXPECT(reg.ok());
        auto* ptr = arena.HostPtr(reg.value());
        EXPECT(ptr != nullptr);
        std::memset(ptr, 0xAB, 64ULL * 1024);
        std::memset(ptr + kBufBytes / 2ULL, 0xAB, 64ULL * 1024);
        std::memset(ptr + kBufBytes - 64ULL * 1024, 0xAB, 64ULL * 1024);

        // Evict dirty pages out of the process Working Set (Valid == 0 on Windows) via MADV_FREE,
        // then run MADV_DONTNEED and verify strict zero-fill across every previously written page.
        EXPECT(arena.DiscardPagesLazy(reg.value(), kBufBytes).ok());
        const auto ws_before = nemc::QueryProcessMemoryUsage();
        EXPECT(arena.DiscardPages(reg.value(), kBufBytes).ok());
        const auto ws_after = nemc::QueryProcessMemoryUsage();
#ifdef _WIN32
        EXPECT(ws_after.working_set_mib - ws_before.working_set_mib < 4.0);
#else
        (void)ws_before;
        (void)ws_after;
#endif
        EXPECT(ptr[0] == 0U && ptr[64ULL * 1024 - 1U] == 0U);
        EXPECT(ptr[kBufBytes / 2ULL] == 0U && ptr[kBufBytes / 2ULL + 64ULL * 1024 - 1U] == 0U);
        EXPECT(ptr[kBufBytes - 64ULL * 1024] == 0U && ptr[kBufBytes - 1U] == 0U);
    }

    // 3. Win32 file-backed COW view + cross-boundary W^X Protect(RX).
#ifdef _WIN32
    {
        const auto tmp_path = std::filesystem::temp_directory_path() / "nemc_test_file_view_rx.bin";
        constexpr std::size_t kFileBytes = 1024U * 1024U; // 1 MiB
        {
            std::vector<std::uint8_t> buf(kFileBytes, 0x5AU);
            buf[0] = 0x7FU; buf[1] = 'E'; buf[2] = 'L'; buf[3] = 'F';
            buf[kFileBytes - 1U] = 0xA5U;
            std::ofstream ofs(tmp_path, std::ios::binary | std::ios::trunc);
            EXPECT(ofs.good());
            ofs.write(reinterpret_cast<const char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
            EXPECT(ofs.good());
        }

        nemc::mem::FastmemArena arena;
        EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
        // Allocate a tiny anonymous region first to verify adaptive initial private VAD leaves placeholder space.
        EXPECT(arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW).ok());

        constexpr std::uint64_t kViewBytes = 512ULL * 1024;
        constexpr std::uint64_t kTotalBytes = 640ULL * 1024; // 512 KiB file-backed + 128 KiB private tail
        auto fb = arena.AllocateFileBackedRegion(
            kTotalBytes, nemc::kPageSize64K, tmp_path, 0ULL, kViewBytes, nemc::mem::Prot::RW);
        EXPECT(fb.ok() && arena.file_backed_view_count() == 1U);
        const nemc::GuestAddr va = fb.value();
        std::uint8_t hdr4[4]{};
        EXPECT(arena.ReadBytes(va, hdr4, 4) && hdr4[0] == 0x7FU && hdr4[1] == 'E' && hdr4[2] == 'L' && hdr4[3] == 'F');

        // View starts strictly RX (W^X); verify single-page COW flip RW -> write -> RX across view/tail boundary!
        EXPECT(!arena.IsWritable(va + 0x1000, 4) && arena.HasEverExecOverlap(va, kViewBytes));
        const std::uint32_t patch[2] = {0xD4000001U, 0xD65F03C0U};
        EXPECT(arena.Protect(va + 0x1000, sizeof(patch), nemc::mem::Prot::RW).ok());
        EXPECT(arena.IsWritable(va + 0x1000, sizeof(patch)) && arena.WriteBytes(va + 0x1000, patch, sizeof(patch)));
        // Protect across the file-view/private-tail boundary to RX (W^X).
        EXPECT(arena.Protect(va, kViewBytes + nemc::kPageSize16K, nemc::mem::Prot::RX).ok());
        EXPECT(!arena.IsWritable(va, 4) && arena.HasEverExecOverlap(va, kViewBytes + nemc::kPageSize16K));
        std::uint32_t readback[2]{};
        EXPECT(arena.ReadBytes(va + 0x1000, readback, sizeof(readback)) &&
               readback[0] == patch[0] && readback[1] == patch[1]);
        arena.Shutdown();

        // Confirm on-disk file remained untouched (strict COW).
        std::ifstream ifs(tmp_path, std::ios::binary);
        ifs.seekg(0x1000);
        std::uint8_t disk_b = 0;
        ifs.read(reinterpret_cast<char*>(&disk_b), 1);
        EXPECT(disk_b == 0x5AU);
        ifs.close();
        std::error_code ec;
        std::filesystem::remove(tmp_path, ec);
    }
#endif
}

void TestSubSlabDecommitLobbyTrimEpochAndLazyMutex() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(256ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());

    const auto malloc_id = thunks.FindThunkId("malloc");
    const auto free_id = thunks.FindThunkId("free");
    const auto usable_id = thunks.FindThunkId("malloc_usable_size");
    const auto yield_id = thunks.FindThunkId("sched_yield");
    const auto minit_id = thunks.FindThunkId("pthread_mutex_init");
    const auto mlock_id = thunks.FindThunkId("pthread_mutex_lock");
    const auto mtrylock_id = thunks.FindThunkId("pthread_mutex_trylock");
    const auto munlock_id = thunks.FindThunkId("pthread_mutex_unlock");
    const auto mdestroy_id = thunks.FindThunkId("pthread_mutex_destroy");
    EXPECT(malloc_id != 0 && free_id != 0 && usable_id != 0 && yield_id != 0 &&
           minit_id != 0 && mlock_id != 0 && mtrylock_id != 0 && munlock_id != 0 && mdestroy_id != 0);

    auto g_malloc = [&](std::uint64_t sz, nemc::GuestAddr tp = 0) -> nemc::GuestAddr {
        nemc::thunk::GuestCpuState st{};
        st.tpidr_el0 = tp;
        st.x[0] = sz;
        EXPECT(thunks.Dispatch(malloc_id, st));
        return st.x[0];
    };
    auto g_free = [&](nemc::GuestAddr p, nemc::GuestAddr tp = 0) {
        nemc::thunk::GuestCpuState st{};
        st.tpidr_el0 = tp;
        st.x[0] = p;
        EXPECT(thunks.Dispatch(free_id, st));
    };
    auto g_usable = [&](nemc::GuestAddr p) -> std::uint64_t {
        nemc::thunk::GuestCpuState st{};
        st.x[0] = p;
        EXPECT(thunks.Dispatch(usable_id, st));
        return st.x[0];
    };

    // 1. Tight-slack 4097..32768 B rounding eliminates 2x internal fragmentation.
    const nemc::GuestAddr p4500 = g_malloc(4500);
    const nemc::GuestAddr p7000 = g_malloc(7000);
    const nemc::GuestAddr p9000 = g_malloc(9000);
    const nemc::GuestAddr p14000 = g_malloc(14000);
    const nemc::GuestAddr p18000 = g_malloc(18000);
    const nemc::GuestAddr p28000 = g_malloc(28000);
    EXPECT(g_usable(p4500) == 5120U && g_usable(p7000) == 8192U &&
           g_usable(p9000) == 10240U && g_usable(p14000) == 16384U &&
           g_usable(p18000) == 20480U && g_usable(p28000) == 32768U);
    for (nemc::GuestAddr p : {p4500, p7000, p9000, p14000, p18000, p28000}) g_free(p);

    // 2. Sub-slab interior 64 KiB decommit: Post-HUD trim MUST keep partially-occupied slab interior
    //    committed (zero HUD+0..8s hard-fault storm), while Lobby trim decommits interior 64 KiB pages!
    const nemc::GuestAddr anchor = g_malloc(64);
    const nemc::GuestAddr hole = g_malloc(200ULL * 1024);
    EXPECT(anchor != 0 && hole != 0);
    std::memset(arena.HostPtr(anchor), 0x33, 64);
    std::memset(arena.HostPtr(hole), 0x77, 200ULL * 1024);
    g_free(hole);
    const nemc::GuestAddr int_start = nemc::AlignUp(hole + 16ULL, nemc::kPageSize64K);
    nemc::thunk::TrimBionicHeapAfterHud(thunks);
    EXPECT(arena.IsCommitted(int_start, nemc::kPageSize4K));

    nemc::thunk::TrimBionicHeapForLobby(thunks);

    // Anchor must remain intact and committed while at least one interior 64 KiB page of `hole` is decommitted.
    std::uint8_t anchor_check[64]{};
    EXPECT(arena.ReadBytes(anchor, anchor_check, 64) && anchor_check[0] == 0x33U && anchor_check[63] == 0x33U);
    EXPECT(!arena.IsCommitted(int_start, nemc::kPageSize4K));

    // Re-allocating from the partially-decommitted slab recommits cleanly for both small split & large payload.
    const nemc::GuestAddr small_split = g_malloc(256);
    const nemc::GuestAddr big_reused = g_malloc(180ULL * 1024);
    EXPECT(small_split != 0 && big_reused != 0);
    EXPECT(arena.IsWritable(small_split, 256) && arena.IsWritable(big_reused, 180ULL * 1024));
    std::memset(arena.HostPtr(small_split), 0x55, 256);
    std::memset(arena.HostPtr(big_reused), 0x99, 180ULL * 1024);
    EXPECT(arena.HostPtr(big_reused)[0] == 0x99U && arena.HostPtr(big_reused)[180ULL * 1024 - 1U] == 0x99U);
    g_free(small_split);
    g_free(big_reused);
    g_free(anchor);

    // 3. Cross-thread GuestTlsHeapCache flush via tls_flush_epoch:
    //    TrimBionicHeapAfterHud MUST NOT bump tls_flush_epoch; TrimBionicHeapForLobby MUST bump it!
    nemc::thunk::RestoreBionicHeapForWorld(thunks);
    auto tls_worker_res = nemc::thunk::AllocateBionicTls(arena, 7777ULL);
    EXPECT(tls_worker_res.ok());
    const nemc::GuestAddr worker_tp = tls_worker_res.value().tpidr_el0;

    std::atomic<int> worker_phase{0};
    std::atomic<int> worker_ack{0};
    std::thread worker([&]() {
        std::vector<nemc::GuestAddr> cached_blocks;
        for (int i = 0; i < 8; ++i) {
            cached_blocks.push_back(g_malloc(8192, worker_tp));
            cached_blocks.push_back(g_malloc(16384, worker_tp));
        }
        for (nemc::GuestAddr p : cached_blocks) g_free(p, worker_tp);
        worker_ack.store(1, std::memory_order_release);
        while (worker_phase.load(std::memory_order_acquire) < 1) std::this_thread::yield();
        nemc::thunk::GuestCpuState yst{};
        yst.tpidr_el0 = worker_tp;
        EXPECT(thunks.Dispatch(yield_id, yst));
        worker_ack.store(2, std::memory_order_release);
        while (worker_phase.load(std::memory_order_acquire) < 2) std::this_thread::yield();
        EXPECT(thunks.Dispatch(yield_id, yst));
    });
    while (worker_ack.load(std::memory_order_acquire) < 1) std::this_thread::yield();

    // Confirm blocks are sitting in worker's GuestTlsHeapCache, and survive TrimBionicHeapAfterHud() + sched_yield!
    std::uint32_t cnt8k_before = 0, cnt16k_before = 0;
    EXPECT(arena.ReadBytes(worker_tp + 0x1200ULL + 46ULL * 4ULL, &cnt8k_before, 4));
    EXPECT(arena.ReadBytes(worker_tp + 0x1200ULL + 47ULL * 4ULL, &cnt16k_before, 4));
    EXPECT(cnt8k_before > 0U && cnt16k_before > 0U);

    nemc::thunk::TrimBionicHeapAfterHud(thunks);
    worker_phase.store(1, std::memory_order_release);
    while (worker_ack.load(std::memory_order_acquire) < 2) std::this_thread::yield();
    std::uint32_t cnt8k_after_hud = 0, cnt16k_after_hud = 0;
    EXPECT(arena.ReadBytes(worker_tp + 0x1200ULL + 46ULL * 4ULL, &cnt8k_after_hud, 4));
    EXPECT(arena.ReadBytes(worker_tp + 0x1200ULL + 47ULL * 4ULL, &cnt16k_after_hud, 4));
    EXPECT(cnt8k_after_hud == cnt8k_before && cnt16k_after_hud == cnt16k_before);

    // Large hot spans: 20 x 2 MiB = 40 MiB stay hot in World (64 MiB budget), then Lobby trim clamps to <= 16 MiB (<= 8 spans).
    std::vector<nemc::GuestAddr> world_large;
    for (int i = 0; i < 20; ++i) world_large.push_back(g_malloc(2ULL * 1024 * 1024 - 64ULL));
    for (nemc::GuestAddr p : world_large) g_free(p);
    std::size_t hot_in_world = 0;
    for (nemc::GuestAddr p : world_large) if (arena.IsCommitted(p, nemc::kPageSize4K)) ++hot_in_world;
    EXPECT(hot_in_world == 20U);

    nemc::thunk::TrimBionicHeapForLobby(thunks);
    std::size_t hot_in_lobby = 0;
    for (nemc::GuestAddr p : world_large) if (arena.IsCommitted(p, nemc::kPageSize4K)) ++hot_in_lobby;
    EXPECT(hot_in_lobby <= 8U);

    worker_phase.store(2, std::memory_order_release);
    worker.join();
    std::uint32_t cnt8k_after = 1, cnt16k_after = 1;
    EXPECT(arena.ReadBytes(worker_tp + 0x1200ULL + 46ULL * 4ULL, &cnt8k_after, 4));
    EXPECT(arena.ReadBytes(worker_tp + 0x1200ULL + 47ULL * 4ULL, &cnt16k_after, 4));
    EXPECT(cnt8k_after == 0U && cnt16k_after == 0U);

    // RestoreBionicHeapForWorld restores 64 MiB hot large budget.
    nemc::thunk::RestoreBionicHeapForWorld(thunks);
    std::vector<nemc::GuestAddr> world2_large;
    for (int i = 0; i < 20; ++i) world2_large.push_back(g_malloc(2ULL * 1024 * 1024 - 64ULL));
    for (nemc::GuestAddr p : world2_large) g_free(p);
    std::size_t hot_in_world2 = 0;
    for (nemc::GuestAddr p : world2_large) if (arena.IsCommitted(p, nemc::kPageSize4K)) ++hot_in_world2;
    EXPECT(hot_in_world2 == 20U);

    // 4. Lazy pthread_mutex_init: 0 host GuestMutex entries until actual contention/recursion.
    auto mu_mem = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    auto tls1 = nemc::thunk::AllocateBionicTls(arena, 8101ULL);
    auto tls2 = nemc::thunk::AllocateBionicTls(arena, 8102ULL);
    EXPECT(mu_mem.ok() && tls1.ok() && tls2.ok());
    EXPECT(nemc::thunk::GetBionicActiveMutexCount(thunks) == 0U);

    for (std::uint64_t i = 0; i < 64; ++i) {
        const nemc::GuestAddr mu_va = mu_mem.value() + i * 64ULL;
        nemc::thunk::GuestCpuState st{};
        st.tpidr_el0 = tls1.value().tpidr_el0;
        st.x[0] = mu_va; st.x[1] = 0;
        EXPECT(thunks.Dispatch(minit_id, st) && st.x[0] == 0ULL);
        st.x[0] = mu_va;
        EXPECT(thunks.Dispatch(mlock_id, st) && st.x[0] == 0ULL);
        st.tpidr_el0 = tls2.value().tpidr_el0;
        st.x[0] = mu_va;
        EXPECT(thunks.Dispatch(mtrylock_id, st) && st.x[0] == 16ULL); // EBUSY without allocating GuestMutex
        st.tpidr_el0 = tls1.value().tpidr_el0;
        st.x[0] = mu_va;
        EXPECT(thunks.Dispatch(munlock_id, st) && st.x[0] == 0ULL);
    }
    EXPECT(nemc::thunk::GetBionicActiveMutexCount(thunks) == 0U);

    // Trigger genuine contention on mutex #0 -> allocates host GuestMutex lazily, then destroy clears it.
    const nemc::GuestAddr hot_mu = mu_mem.value();
    {
        nemc::thunk::GuestCpuState l1{};
        l1.tpidr_el0 = tls1.value().tpidr_el0;
        l1.x[0] = hot_mu;
        EXPECT(thunks.Dispatch(mlock_id, l1) && l1.x[0] == 0ULL);
        std::atomic<bool> t2_acquired{false};
        std::thread contender([&]() {
            nemc::thunk::GuestCpuState l2{};
            l2.tpidr_el0 = tls2.value().tpidr_el0;
            l2.x[0] = hot_mu;
            EXPECT(thunks.Dispatch(mlock_id, l2) && l2.x[0] == 0ULL);
            t2_acquired.store(true, std::memory_order_release);
            l2.x[0] = hot_mu;
            EXPECT(thunks.Dispatch(munlock_id, l2) && l2.x[0] == 0ULL);
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
        EXPECT(nemc::thunk::GetBionicActiveMutexCount(thunks) == 1U);
        l1.x[0] = hot_mu;
        EXPECT(thunks.Dispatch(munlock_id, l1) && l1.x[0] == 0ULL);
        contender.join();
        EXPECT(t2_acquired.load(std::memory_order_acquire));
        nemc::thunk::GuestCpuState dst{};
        dst.x[0] = hot_mu;
        EXPECT(thunks.Dispatch(mdestroy_id, dst) && dst.x[0] == 0ULL);
        EXPECT(nemc::thunk::GetBionicActiveMutexCount(thunks) == 0U);
    }
}

void TestElfPostLinkExportTrimPreservesDlsymAndDladdr() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());

    nemc::elf::Linker linker(arena, thunks);
    auto make_img = [](const std::string& name, std::vector<nemc::elf::DynSymbol> syms) {
        nemc::elf::Elf64Image img{};
        img.filename = name;
        img.soname = name;
        img.machine = nemc::elf::kEmAArch64;
        img.min_vaddr = 0;
        img.max_vaddr = nemc::kPageSize16K;
        img.min_pt_load_align = nemc::kPageSize16K;
        img.raw_bytes.assign(nemc::kPageSize16K, 0U);
        img.phdrs.push_back(nemc::elf::ProgramHeader{
            .type = nemc::elf::kPtLoad,
            .flags = nemc::elf::kPfR | nemc::elf::kPfX,
            .offset = 0,
            .vaddr = 0,
            .paddr = 0,
            .filesz = nemc::kPageSize16K,
            .memsz = nemc::kPageSize16K,
            .align = nemc::kPageSize16K,
        });
        img.dynsyms = std::move(syms);
        return img;
    };

    auto m1 = linker.LoadImage(make_img("libmod1.so", {
        nemc::elf::DynSymbol{.name = "shared_sym", .bind = nemc::elf::kStbWeak, .type = 2, .shndx = 1, .value = 0x100, .size = 32},
        nemc::elf::DynSymbol{.name = "only_m1", .bind = nemc::elf::kStbGlobal, .type = 2, .shndx = 1, .value = 0x200, .size = 32},
    }));
    auto m2 = linker.LoadImage(make_img("libmod2.so", {
        nemc::elf::DynSymbol{.name = "shared_sym", .bind = nemc::elf::kStbGlobal, .type = 2, .shndx = 1, .value = 0x300, .size = 32},
        nemc::elf::DynSymbol{.name = "only_m2", .bind = nemc::elf::kStbWeak, .type = 2, .shndx = 1, .value = 0x400, .size = 32},
    }));
    EXPECT(m1.ok() && m2.ok());
    EXPECT(linker.LinkHashMapEntryCount() > 0U);

    // Trim link-only hash maps and verify global FindExportedSymbol, handle-scoped dlsym, and dladdr!
    linker.TrimPostLinkTables();
    EXPECT(linker.LinkHashMapEntryCount() == 0U);

    const nemc::GuestAddr exp_shared = m2.value().load_bias + 0x300ULL; // global beats weak
    const nemc::GuestAddr exp_m1_shared = m1.value().load_bias + 0x100ULL;
    const nemc::GuestAddr exp_only_m1 = m1.value().load_bias + 0x200ULL;
    const nemc::GuestAddr exp_only_m2 = m2.value().load_bias + 0x400ULL;
    EXPECT(linker.FindExportedSymbol("shared_sym") == exp_shared);
    EXPECT(linker.FindExportedSymbol("only_m1") == exp_only_m1);
    EXPECT(linker.FindExportedSymbol("only_m2") == exp_only_m2);
    EXPECT(linker.FindExportedSymbol("missing_sym") == 0ULL);

    // Verify dlopen + handle-scoped dlsym via Bionic thunks!
    auto scratch = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(scratch.ok());
    auto call_dl = [&](const char* fn, std::uint64_t a0, std::uint64_t a1 = 0) -> std::uint64_t {
        nemc::thunk::GuestCpuState st{};
        st.x[0] = a0; st.x[1] = a1;
        EXPECT(thunks.Dispatch(thunks.FindThunkId(fn), st));
        return st.x[0];
    };
    EXPECT(arena.WriteBytes(scratch.value(), "libmod1.so", 11));
    EXPECT(arena.WriteBytes(scratch.value() + 64, "shared_sym", 11));
    const nemc::GuestAddr h1 = call_dl("dlopen", scratch.value(), 0);
    EXPECT(h1 != 0ULL);
    EXPECT(call_dl("dlsym", h1, scratch.value() + 64) == exp_m1_shared);

    // Verify dladdr / ResolveAddressSymbol!
    const auto sym = linker.ResolveAddressSymbol(exp_only_m1 + 8ULL);
    EXPECT(sym.found && sym.module_name == "libmod1.so" && sym.symbol_name == "only_m1" && sym.symbol_offset == 8ULL);
}

} // namespace

void RunM3LiveTests() {
    TestConcurrentFastmemAndFakeJvm();
    TestFastmemEverExecAndMunmapGating();
    TestPthreadMutexLseTypesContentionAndCondHandoff();
    TestMadviseDontneedAndFreeSemanticsAndWsRelease();
    TestBionicHeapSlabDecommitReuseAndPostHudTrim();
    TestFastmemVaReuseDiscardColdPagesAndFileBackedView();
    TestSubSlabDecommitLobbyTrimEpochAndLazyMutex();
    TestElfPostLinkExportTrimPreservesDlsymAndDladdr();
#ifdef NEMC_HAS_DYNARMIC
    TestDynarmicEightArgAbi();
    TestDynarmicRealMultiThreadPthreadJoinAndAtomics();
#endif
}
