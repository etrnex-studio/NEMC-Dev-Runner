// SPDX-License-Identifier: Apache-2.0
// Tests crash P0/P1 fixes (OsDiscardWritableRange, heap slab recycling), GuestRwlock fast-paths,
// fair GIL sem_post handoff, per-stream stdio concurrency, and targeted EnoentCache invalidation.
#pragma once

#include "test_harness.hpp"
#include "nemc/jit/cpu_backend.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

namespace nemc::test_m12_crash_sync {

inline void TestOsDiscardWritableRangeConcurrentReaders() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(256ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());

    constexpr std::uint64_t kRegionBytes = 64ULL * 1024;
    auto reg = arena.AllocateRegion(kRegionBytes, nemc::kPageSize64K, nemc::mem::Prot::RW);
    EXPECT(reg.ok());
    const nemc::GuestAddr va = reg.value();
    auto* bytes = arena.HostPtr(va);
    EXPECT(bytes != nullptr);

    // 1. Sequential MADV_DONTNEED zero-fill semantics while preserving RW writability.
    std::memset(bytes, 0xA5, static_cast<std::size_t>(kRegionBytes));
    EXPECT(arena.DiscardPages(va, kRegionBytes).ok() && arena.IsWritable(va, kRegionBytes));
    for (std::size_t i = 0; i < static_cast<std::size_t>(kRegionBytes); i += 4096U) {
        EXPECT(bytes[i] == 0U && bytes[i + 4095U] == 0U);
    }

    // 2. Concurrent reader stress during repeated DiscardPages & madvise(MADV_DONTNEED=4): 0 faults!
    const auto madvise_id = thunks.FindThunkId("madvise");
    EXPECT(madvise_id != 0);
    std::atomic<bool> stop{false};
    std::atomic<std::uint64_t> reads_done{0};
    std::vector<std::thread> readers;
    for (int r = 0; r < 3; ++r) {
        readers.emplace_back([&, r]() {
            std::uint64_t sink = 0;
            while (!stop.load(std::memory_order_acquire)) {
                EXPECT(arena.IsWritable(va, kRegionBytes));
                for (std::uint64_t off = static_cast<std::uint64_t>(r) * 8ULL; off < kRegionBytes; off += 4096ULL) {
                    sink ^= std::atomic_ref<std::uint64_t>(*reinterpret_cast<std::uint64_t*>(va + off))
                                .load(std::memory_order_relaxed);
                }
                reads_done.fetch_add(1, std::memory_order_relaxed);
            }
            (void)sink;
        });
    }
    for (int iter = 0; iter < 120; ++iter) {
        for (std::uint64_t off = 0; off < kRegionBytes; off += 4096ULL) {
            std::atomic_ref<std::uint64_t>(*reinterpret_cast<std::uint64_t*>(va + off))
                .store(0x5A5A5A5A5A5A5A5AULL, std::memory_order_relaxed);
        }
        if ((iter & 1) == 0) {
            EXPECT(arena.DiscardPages(va, kRegionBytes).ok());
        } else {
            nemc::thunk::GuestCpuState st{};
            st.x[0] = va; st.x[1] = kRegionBytes; st.x[2] = 4ULL; // MADV_DONTNEED
            EXPECT(thunks.Dispatch(madvise_id, st) && st.x[0] == 0ULL);
        }
    }
    stop.store(true, std::memory_order_release);
    for (auto& th : readers) th.join();
    EXPECT(reads_done.load(std::memory_order_relaxed) > 0ULL && arena.DiscardPages(va, kRegionBytes).ok());
    for (std::size_t i = 0; i < static_cast<std::size_t>(kRegionBytes); i += 512U) EXPECT(bytes[i] == 0U);

    // 3. Concurrent recycled heap slab stress: unlocked malloc_usable_size readers never fault on slab recycle.
    const auto malloc_id = thunks.FindThunkId("malloc");
    const auto free_id = thunks.FindThunkId("free");
    const auto usable_id = thunks.FindThunkId("malloc_usable_size");
    EXPECT(malloc_id && free_id && usable_id);
    std::atomic<nemc::GuestAddr> probe_ptr{0};
    std::atomic<bool> heap_stop{false};
    std::thread prober([&]() {
        while (!heap_stop.load(std::memory_order_acquire)) {
            if (const nemc::GuestAddr p = probe_ptr.load(std::memory_order_acquire); p != 0) {
                nemc::thunk::GuestCpuState pst{};
                pst.x[0] = p;
                (void)thunks.Dispatch(usable_id, pst);
            }
        }
    });
    for (int round = 0; round < 6; ++round) {
        std::vector<nemc::GuestAddr> ptrs;
        for (int k = 0; k < 4; ++k) {
            nemc::thunk::GuestCpuState mst{};
            mst.x[0] = 300ULL * 1024ULL; // <512 KiB large threshold -> allocates multiple 1-2 MiB shard slabs
            EXPECT(thunks.Dispatch(malloc_id, mst) && mst.x[0] != 0);
            ptrs.push_back(mst.x[0]);
            probe_ptr.store(mst.x[0], std::memory_order_release);
        }
        for (nemc::GuestAddr p : ptrs) {
            nemc::thunk::GuestCpuState fst{};
            fst.x[0] = p;
            EXPECT(thunks.Dispatch(free_id, fst));
        }
    }
    heap_stop.store(true, std::memory_order_release);
    prober.join();
}

inline void TestGuestRwlockFastPathAndWriterPreference() {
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
    const nemc::GuestAddr rw_va = data.value() + 0x100ULL;

    const auto init_id = thunks.FindThunkId("pthread_rwlock_init");
    const auto rd_id = thunks.FindThunkId("pthread_rwlock_rdlock");
    const auto tryrd_id = thunks.FindThunkId("pthread_rwlock_tryrdlock");
    const auto wr_id = thunks.FindThunkId("pthread_rwlock_wrlock");
    const auto trywr_id = thunks.FindThunkId("pthread_rwlock_trywrlock");
    const auto unl_id = thunks.FindThunkId("pthread_rwlock_unlock");
    const auto dst_id = thunks.FindThunkId("pthread_rwlock_destroy");
    EXPECT(init_id && rd_id && tryrd_id && wr_id && trywr_id && unl_id && dst_id);

    auto call_rw = [&](nemc::ThunkId id, nemc::GuestAddr addr) -> std::uint64_t {
        nemc::thunk::GuestCpuState st{};
        st.tpidr_el0 = tls_va; st.x[0] = addr;
        EXPECT(thunks.Dispatch(id, st));
        return st.x[0];
    };
    auto read_word = [&]() -> std::uint32_t {
        return std::atomic_ref<std::uint32_t>(*reinterpret_cast<std::uint32_t*>(rw_va)).load(std::memory_order_acquire);
    };

    // 1. All-zero PTHREAD_RWLOCK_INITIALIZER (without calling pthread_rwlock_init) works immediately!
    const std::uint32_t zero = 0U;
    EXPECT(arena.WriteBytes(rw_va, &zero, 4));
    EXPECT(call_rw(rd_id, rw_va) == 0ULL && read_word() == 1U);
    EXPECT(call_rw(tryrd_id, rw_va) == 0ULL && read_word() == 2U && call_rw(trywr_id, rw_va) == 16ULL);
    EXPECT(call_rw(unl_id, rw_va) == 0ULL && read_word() == 1U);
    EXPECT(call_rw(unl_id, rw_va) == 0ULL && read_word() == 0U);
    EXPECT(call_rw(wr_id, rw_va) == 0ULL && read_word() == 0x40000000U);
    EXPECT(call_rw(tryrd_id, rw_va) == 16ULL && call_rw(trywr_id, rw_va) == 16ULL);
    EXPECT(call_rw(unl_id, rw_va) == 0ULL && read_word() == 0U);

    // 2. pthread_rwlock_init resets uninitialized garbage stack memory.
    const std::uint32_t garbage = 0xDEADBEEFU;
    EXPECT(arena.WriteBytes(rw_va, &garbage, 4) && call_rw(init_id, rw_va) == 0ULL && read_word() == 0U);

    // 3. Writer-preference test: queued writer blocks new readers and acquires BEFORE queued reader!
    EXPECT(call_rw(rd_id, rw_va) == 0ULL);
    std::atomic<int> order_seq{0}, writer_order{0}, reader2_order{0};
    std::thread writer_t([&]() {
        EXPECT(call_rw(wr_id, rw_va) == 0ULL);
        writer_order.store(order_seq.fetch_add(1, std::memory_order_acq_rel) + 1, std::memory_order_release);
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
        EXPECT(call_rw(unl_id, rw_va) == 0ULL);
    });
    for (int i = 0; i < 200 && (read_word() & 0x80000000U) == 0U; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    EXPECT((read_word() & 0x80000000U) != 0U && call_rw(tryrd_id, rw_va) == 16ULL);
    std::thread reader2_t([&]() {
        EXPECT(call_rw(rd_id, rw_va) == 0ULL);
        reader2_order.store(order_seq.fetch_add(1, std::memory_order_acq_rel) + 1, std::memory_order_release);
        EXPECT(call_rw(unl_id, rw_va) == 0ULL);
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
    EXPECT(call_rw(unl_id, rw_va) == 0ULL);
    writer_t.join(); reader2_t.join();
    EXPECT(writer_order.load() == 1 && reader2_order.load() == 2 && read_word() == 0U);

    // 4. Multi-threaded contention stress (4 readers + 2 writers): strict mutual exclusion & clean final state.
    std::uint64_t shared_a = 0, shared_b = 0;
    std::vector<std::thread> workers;
    for (int w = 0; w < 2; ++w) {
        workers.emplace_back([&]() {
            for (int i = 0; i < 400; ++i) {
                EXPECT(call_rw(wr_id, rw_va) == 0ULL);
                ++shared_a; shared_b = shared_a;
                EXPECT(call_rw(unl_id, rw_va) == 0ULL);
            }
        });
    }
    for (int r = 0; r < 4; ++r) {
        workers.emplace_back([&]() {
            for (int i = 0; i < 600; ++i) {
                EXPECT(call_rw(rd_id, rw_va) == 0ULL);
                EXPECT(shared_a == shared_b);
                EXPECT(call_rw(unl_id, rw_va) == 0ULL);
            }
        });
    }
    for (auto& th : workers) th.join();
    EXPECT(shared_a == 800ULL && shared_b == 800ULL && read_word() == 0U);

#ifdef NEMC_HAS_DYNARMIC
    // 5. Live ARM64 zero-SVC inline pthread_rwlock_* fast-path checks!
    auto cpu = nemc::jit::CreateCpuBackend({});
    nemc::jit::CpuBackendConfig cfg{};
    cfg.enable_cycle_counting = false;
    cfg.call_timeout_ms = 5000;
    EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
    auto stack = arena.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize64K, nemc::mem::Prot::RW);
    EXPECT(stack.ok());
    const nemc::GuestAddr sp = nemc::AlignDown(stack.value() + nemc::kPageSize64K - 64ULL, 16ULL);
    const nemc::GuestAddr rd_va = thunks.FindStubAddr("pthread_rwlock_rdlock");
    const nemc::GuestAddr tryrd_va = thunks.FindStubAddr("pthread_rwlock_tryrdlock");
    const nemc::GuestAddr wr_va = thunks.FindStubAddr("pthread_rwlock_wrlock");
    const nemc::GuestAddr trywr_va = thunks.FindStubAddr("pthread_rwlock_trywrlock");
    const nemc::GuestAddr unl_va = thunks.FindStubAddr("pthread_rwlock_unlock");
    EXPECT(rd_va && tryrd_va && wr_va && trywr_va && unl_va);

    const nemc::GuestAddr zrw_va = data.value() + 0x200ULL; // Zero-initialized PTHREAD_RWLOCK_INITIALIZER
    EXPECT(arena.WriteBytes(zrw_va, &zero, 4));
    auto check_zero_svc = [&](nemc::GuestAddr fn, nemc::GuestAddr arg, std::uint64_t expect_rc) {
        auto r = cpu->CallGuestFunction(fn, sp, tls_va, arg);
        EXPECT(r.ok() && r.value() == expect_rc && cpu->LastExecutionStats().thunk_calls == 0ULL);
    };
    check_zero_svc(rd_va, zrw_va, 0ULL);
    check_zero_svc(tryrd_va, zrw_va, 0ULL);
    check_zero_svc(trywr_va, zrw_va, 16ULL);
    check_zero_svc(unl_va, zrw_va, 0ULL);
    check_zero_svc(unl_va, zrw_va, 0ULL);
    check_zero_svc(wr_va, zrw_va, 0ULL);
    check_zero_svc(tryrd_va, zrw_va, 16ULL);
    check_zero_svc(trywr_va, zrw_va, 16ULL);
    check_zero_svc(unl_va, zrw_va, 0ULL);
    check_zero_svc(rd_va, 0ULL, 22ULL);
#endif
    EXPECT(call_rw(dst_id, rw_va) == 0ULL);
}

inline void TestFairSemPostGilConvoyHandoff() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(128ULL * 1024 * 1024).ok());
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

    const auto sem_init_id = thunks.FindThunkId("sem_init");
    const auto sem_wait_id = thunks.FindThunkId("sem_wait");
    const auto sem_post_id = thunks.FindThunkId("sem_post");
    const auto sem_getvalue_id = thunks.FindThunkId("sem_getvalue");
    EXPECT(sem_init_id && sem_wait_id && sem_post_id && sem_getvalue_id);

    auto call_sem = [&](nemc::ThunkId id, std::uint64_t a0, std::uint64_t a1 = 0, std::uint64_t a2 = 0) {
        nemc::thunk::GuestCpuState st{};
        st.tpidr_el0 = tls_va; st.x[0] = a0; st.x[1] = a1; st.x[2] = a2;
        EXPECT(thunks.Dispatch(id, st) && st.x[0] == 0ULL);
    };
    call_sem(sem_init_id, sem_va, 0, 1);

    // 2-thread GIL convoy test: hog loops tight acquire/release while render contends for 50 fair handoffs.
    std::atomic<bool> stop_hog{false};
    std::atomic<std::uint64_t> render_acquires{0}, max_render_wait_ms{0};
    std::thread hog([&]() {
        while (!stop_hog.load(std::memory_order_acquire)) {
            call_sem(sem_wait_id, sem_va);
            std::this_thread::yield();
            call_sem(sem_post_id, sem_va);
        }
    });
    std::thread render([&]() {
        for (int i = 0; i < 50; ++i) {
            const auto t0 = std::chrono::steady_clock::now();
            call_sem(sem_wait_id, sem_va);
            const auto ms = static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
            std::uint64_t prev = max_render_wait_ms.load(std::memory_order_relaxed);
            while (ms > prev && !max_render_wait_ms.compare_exchange_weak(prev, ms, std::memory_order_relaxed)) {}
            render_acquires.fetch_add(1, std::memory_order_relaxed);
            call_sem(sem_post_id, sem_va);
        }
    });
    render.join();
    stop_hog.store(true, std::memory_order_release);
    hog.join();

    call_sem(sem_getvalue_id, sem_va, sval_va);
    std::int32_t final_val = -1, final_waiters = -1;
    EXPECT(arena.ReadBytes(sval_va, &final_val, 4) && final_val == 1);
    EXPECT(arena.ReadBytes(sem_va + 8ULL, &final_waiters, 4) && final_waiters == 0);
    EXPECT(render_acquires.load() == 50ULL && max_render_wait_ms.load() < 500ULL);

    // Verify surplus sem_post while a waiter sleeps never orphans a handoff ticket.
    call_sem(sem_wait_id, sem_va);
    std::thread sleeper([&]() { call_sem(sem_wait_id, sem_va); });
    for (int i = 0; i < 200; ++i) {
        std::int32_t w = 0;
        if (arena.ReadBytes(sem_va + 8ULL, &w, 4) && w > 0) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    call_sem(sem_post_id, sem_va);
    call_sem(sem_post_id, sem_va);
    sleeper.join();
    call_sem(sem_getvalue_id, sem_va, sval_va);
    EXPECT(arena.ReadBytes(sval_va, &final_val, 4) && final_val == 1);
}

inline void TestPerStreamStdioConcurrencyAndTargetedEnoent() {
    const auto tmp_dir = std::filesystem::temp_directory_path() / "nemc_test_m12_stdio_enoent";
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
    struct Cleanup {
        std::filesystem::path p;
        ~Cleanup() { std::error_code e; std::filesystem::remove_all(p, e); }
    } cleanup{tmp_dir};

    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(128ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    nemc::thunk::SetBionicSandboxRoot(thunks, tmp_dir);
    EXPECT(thunks.Seal().ok());

    auto data = arena.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize64K, nemc::mem::Prot::RW);
    EXPECT(data.ok());
    const auto fopen_id = thunks.FindThunkId("fopen"), fclose_id = thunks.FindThunkId("fclose");
    const auto fwrite_id = thunks.FindThunkId("fwrite"), fread_id = thunks.FindThunkId("fread");
    const auto fseek_id = thunks.FindThunkId("fseek"), fgets_id = thunks.FindThunkId("fgets");
    const auto open_id = thunks.FindThunkId("open"), close_id = thunks.FindThunkId("close");
    const auto mkdir_id = thunks.FindThunkId("mkdir"), rename_id = thunks.FindThunkId("rename");
    const auto access_id = thunks.FindThunkId("access");
    EXPECT(fopen_id && fclose_id && fwrite_id && fread_id && fseek_id && fgets_id &&
           open_id && close_id && mkdir_id && rename_id && access_id);

    auto write_cstr = [&](std::uint64_t off, const char* s) -> nemc::GuestAddr {
        const nemc::GuestAddr va = data.value() + off;
        EXPECT(arena.WriteBytes(va, s, std::strlen(s) + 1));
        return va;
    };
    auto dispatch_r = [&](nemc::ThunkId id, std::uint64_t a0 = 0, std::uint64_t a1 = 0,
                          std::uint64_t a2 = 0, std::uint64_t a3 = 0) -> std::uint64_t {
        nemc::thunk::GuestCpuState st{};
        st.x[0] = a0; st.x[1] = a1; st.x[2] = a2; st.x[3] = a3;
        EXPECT(thunks.Dispatch(id, st));
        return st.x[0];
    };
    const nemc::GuestAddr mode_wbp = write_cstr(0x000ULL, "w+b");
    const nemc::GuestAddr mode_rb = write_cstr(0x010ULL, "rb");

    // 1. Per-stream concurrent stdio I/O across 2 independent disk streams + 1 virtual /proc stream.
    const nemc::GuestAddr fp_a = dispatch_r(fopen_id, write_cstr(0x100ULL, "stream_a.bin"), mode_wbp);
    const nemc::GuestAddr fp_b = dispatch_r(fopen_id, write_cstr(0x140ULL, "stream_b.bin"), mode_wbp);
    const nemc::GuestAddr path_cpu = write_cstr(0x180ULL, "/proc/cpuinfo");
    EXPECT(fp_a != 0 && fp_b != 0);

    auto run_stream = [&](nemc::GuestAddr fp, std::uint64_t buf_off, char tag) {
        const nemc::GuestAddr wbuf = data.value() + buf_off, rbuf = data.value() + buf_off + 0x200ULL;
        std::array<char, 128> payload{};
        payload.fill(tag);
        EXPECT(arena.WriteBytes(wbuf, payload.data(), payload.size()));
        for (int i = 0; i < 60; ++i) {
            EXPECT(dispatch_r(fseek_id, fp, 0, 0) == 0ULL);
            EXPECT(dispatch_r(fwrite_id, wbuf, 1, payload.size(), fp) == payload.size());
            EXPECT(dispatch_r(fseek_id, fp, 0, 0) == 0ULL);
            EXPECT(dispatch_r(fread_id, rbuf, 1, payload.size(), fp) == payload.size());
            std::array<char, 128> got{};
            EXPECT(arena.ReadBytes(rbuf, got.data(), got.size()) && got == payload);
        }
    };
    std::thread ta([&]() { run_stream(fp_a, 0x1000ULL, 'A'); });
    std::thread tb([&]() { run_stream(fp_b, 0x2000ULL, 'B'); });
    std::thread tv([&]() {
        const nemc::GuestAddr line_va = data.value() + 0x3000ULL;
        for (int i = 0; i < 30; ++i) {
            const nemc::GuestAddr vfp = dispatch_r(fopen_id, path_cpu, mode_rb);
            EXPECT(vfp != 0 && dispatch_r(fgets_id, line_va, 128, vfp) == line_va);
            EXPECT(dispatch_r(fclose_id, vfp) == 0ULL);
        }
    });
    ta.join(); tb.join(); tv.join();
    EXPECT(dispatch_r(fclose_id, fp_a) == 0ULL && dispatch_r(fclose_id, fp_b) == 0ULL);

    // 2. Targeted EnoentCache::Invalidate: create/mkdir/rename invalidate target without wiping unrelated entries!
    const nemc::GuestAddr p_keep = write_cstr(0x400ULL, "missing_keep.txt");
    const nemc::GuestAddr p_fopen = write_cstr(0x440ULL, "sub_f/created_fopen.txt");
    const nemc::GuestAddr p_open = write_cstr(0x480ULL, "created_open.txt");
    const nemc::GuestAddr p_dir = write_cstr(0x4C0ULL, "sub_mkdir");
    const nemc::GuestAddr p_ren = write_cstr(0x500ULL, "renamed_dst.txt");
    auto check_access = [&](nemc::GuestAddr pva) -> std::int64_t {
        return static_cast<std::int64_t>(dispatch_r(access_id, pva, 0));
    };
    EXPECT(check_access(p_keep) == -1 && check_access(p_fopen) == -1 &&
           check_access(p_open) == -1 && check_access(p_dir) == -1 && check_access(p_ren) == -1);

    // Create missing_keep.txt directly on host disk behind SandboxFs: ENOENT cache must still hide it!
    { std::ofstream ofs(tmp_dir / "missing_keep.txt", std::ios::binary); ofs << "cached"; }
    EXPECT(check_access(p_keep) == -1);

    // fopen(w+b), open(O_CREAT), mkdir, and rename must invalidate ONLY their targets (leaving p_keep cached!).
    const nemc::GuestAddr f_new = dispatch_r(fopen_id, p_fopen, mode_wbp);
    EXPECT(f_new != 0 && dispatch_r(fclose_id, f_new) == 0ULL);
    EXPECT(check_access(p_fopen) == 0 && check_access(p_keep) == -1);

    const auto fd = static_cast<std::int64_t>(dispatch_r(open_id, p_open, 0x42)); // O_CREAT | O_RDWR
    EXPECT(fd >= 0 && dispatch_r(close_id, static_cast<std::uint64_t>(fd)) == 0ULL);
    EXPECT(check_access(p_open) == 0 && check_access(p_keep) == -1);

    EXPECT(dispatch_r(mkdir_id, p_dir) == 0ULL);
    EXPECT(check_access(p_dir) == 0 && check_access(p_keep) == -1);

    EXPECT(dispatch_r(rename_id, p_open, p_ren) == 0ULL);
    EXPECT(check_access(p_ren) == 0 && check_access(p_keep) == -1);
}

} // namespace nemc::test_m12_crash_sync
