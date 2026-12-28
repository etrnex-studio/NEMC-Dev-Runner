// SPDX-License-Identifier: Apache-2.0
// Unit tests for ServerThread QoS classification, prctl(PR_SET_NAME/PR_GET_NAME) Fastmem bounds,
// and live ARM64 Direct-Linked Tier-1 IR safepoint promotion on ServerThread & concurrent workers.
#include "test_harness.hpp"
#include "test_server_jit_turbo.hpp"
#include "nemc/common/device_profile.hpp"
#include "nemc/common/host_thread_qos.hpp"
#include "nemc/jit/cpu_backend.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace {

class RecordingThreadSpawner final : public nemc::IGuestThreadSpawner {
public:
    nemc::Result<nemc::GuestThreadInfo> SpawnThread(const nemc::GuestThreadSpawnRequest&) override { return nemc::Result<nemc::GuestThreadInfo>::Err("unused"); }
    nemc::Result<std::uint64_t> JoinThread(std::uint64_t) override { return nemc::Result<std::uint64_t>::Err("unused"); }
    nemc::Result<void> DetachThread(std::uint64_t) override { return nemc::Result<void>::Err("unused"); }
    void ExitCurrentThread(std::uint64_t) noexcept override {}
    bool SetThreadName(std::uint64_t h, std::string_view n) override { names_[h] = std::string(n); ++set_calls_; return true; }
    std::string GetThreadName(std::uint64_t h) const override { auto it = names_.find(h); return (it != names_.end()) ? it->second : std::string{}; }
    std::uint64_t GetGuestTid(std::uint64_t) const noexcept override { return nemc::kVirtualGuestTid; }
    void RequestStopAllThreads() noexcept override {}
    void JoinAllThreads() noexcept override {}
    bool IsStopRequested() const noexcept override { return false; }
    std::string LastWorkerError() const override { return {}; }
    nemc::GuestThreadStats ThreadStats() const noexcept override { return {}; }
    [[nodiscard]] std::size_t set_calls() const noexcept { return set_calls_; }

private:
    std::unordered_map<std::uint64_t, std::string> names_;
    std::size_t set_calls_ = 0;
};

void TestServerThreadQosClassification() {
    for (const char* name : {
             "MC_SERVER", "mc_server", "ServerInstance Thread", "ServerInstance ",
             "---ServerInstanceThread---", "---ServerInstan", "serverinstance", "ServerInst",
             "Server thread", "ServerThread", "Server_Thread", "MCServer", "server"}) {
        EXPECT(nemc::IsServerThreadName(name));
        EXPECT(nemc::ClassifyGuestThreadTier(name) == nemc::ThreadQosTier::CriticalLatency);
    }
    for (const char* name : {
             "ServerListThread", "FileServer", "LinkServer", "ObserverThread",
             "FileObserver", "HttpServer", "LocalServerList", "WorkerPool-1", ""}) {
        EXPECT(!nemc::IsServerThreadName(name));
        EXPECT(nemc::ClassifyGuestThreadTier(name) == nemc::ThreadQosTier::NormalWorker);
    }
    EXPECT(nemc::ClassifyGuestThreadTier("RenderThread") == nemc::ThreadQosTier::CriticalLatency);
    EXPECT(nemc::ClassifyGuestThreadTier("FMOD mixer") == nemc::ThreadQosTier::BackgroundUtility);
    EXPECT(nemc::ClassifyGuestThreadTier("Persistence") == nemc::ThreadQosTier::BackgroundUtility);
}

void TestPersistentCacheQuotaAndV3SubdirInvariants() {
    // 1. Subdirectory version bump: jit_cache -> jit_cache/v3 (idempotent) + M5 defaults.
    const auto base = std::filesystem::path("cache") / "jit_cache";
    const auto v3 = nemc::jit::ResolvePersistentCacheDir(base);
    EXPECT(v3.filename() == "v3");
    EXPECT(nemc::jit::ResolvePersistentCacheDir(v3) == v3);
    EXPECT(nemc::jit::ResolvePersistentCacheDir({}).empty());

    constexpr std::size_t kMiB = 1024U * 1024U;
    const nemc::jit::CpuBackendConfig default_cfg{};
    EXPECT(default_cfg.shared_code_cache_bytes == 512ULL * kMiB);
    EXPECT(default_cfg.shared_region_bytes == 8ULL * kMiB);
    // Must exceed libminecraftpe.so's 4.5 GiB (0x1_2000_0000) mIsLowPhysicalMemoryDevice cutoff.
    EXPECT(nemc::DeviceProfile{}.total_memory_bytes == 8ULL * 1024 * 1024 * 1024);

    // 2. On-disk .a64c file count cap: <= min(24, (capacity_bytes / region_size) / 2).
    EXPECT(nemc::jit::ComputeSharedMaxPersistentFiles(384U * kMiB, 16U * kMiB) == 12U);
    EXPECT(nemc::jit::ComputeSharedMaxPersistentFiles(384U * kMiB, 8U * kMiB) == 24U);
    EXPECT(nemc::jit::ComputeSharedMaxPersistentFiles(768U * kMiB, 16U * kMiB) == 24U);
    EXPECT(nemc::jit::ComputeSharedMaxPersistentFiles(256U * kMiB, 16U * kMiB) == 8U);
    EXPECT(nemc::jit::ComputeSharedMaxPersistentFiles(64U * kMiB, 8U * kMiB) == 4U);

    // 3. Restore budget cap: <= 65% of capacity_bytes AND leaves live headroom.
    const auto budget_384 = nemc::jit::ComputeSharedRestoreBudgetBytes(384U * kMiB, 16U * kMiB, 3U);
    EXPECT(budget_384 <= (384U * kMiB * 65U) / 100U);
    EXPECT(384U * kMiB - budget_384 >= 128U * kMiB);

    const auto budget_768 = nemc::jit::ComputeSharedRestoreBudgetBytes(768U * kMiB, 16U * kMiB, 2U);
    EXPECT(budget_768 <= (768U * kMiB * 65U) / 100U);
    EXPECT(768U * kMiB - budget_768 >= 256U * kMiB);

    const auto budget_64 = nemc::jit::ComputeSharedRestoreBudgetBytes(64U * kMiB, 8U * kMiB, 2U);
    EXPECT(budget_64 <= (64U * kMiB * 65U) / 100U);
    EXPECT(64U * kMiB - budget_64 >= 16U * kMiB);

#ifdef NEMC_HAS_SHARED_CODE_CACHE
    // 4. Live check: legacy files in root jit_cache/ are isolated from jit_cache/v3/,
    //    and unsealed sparse regions (< 2 MiB && < 512 blocks) are not persisted on Flush.
    const auto tmp_dir = std::filesystem::temp_directory_path() / "nemc_jit_quota_v3_test";
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
    std::filesystem::create_directories(tmp_dir, ec);
    struct Cleanup {
        std::filesystem::path d;
        ~Cleanup() { std::error_code e; std::filesystem::remove_all(d, e); }
    } cleanup{tmp_dir};

    // Plant 30 dummy legacy .a64c files in root jit_cache/ (outside v3).
    for (int i = 0; i < 30; ++i) {
        std::ofstream ofs(tmp_dir / ("legacy_poison_" + std::to_string(i) + ".a64c"), std::ios::binary);
        ofs << "NOT_A_VALID_A64C";
    }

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
    cfg.shared_worker_count = 2;
    cfg.jit_cache_dir = tmp_dir;
    cfg.call_timeout_ms = 5000;
    cfg.worker_timeout_ms = 5000;

    auto cpu = nemc::jit::CreateCpuBackend(cfg);
    EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
    cpu->RestoreCodeCachePersistence();
    cpu->SetLoadingPhase(true);
    cpu->NotifyHudScreenReached();
    cpu->FlushCodeCachePersistence();

    const auto stats = cpu->GetSharedCacheStats();
    EXPECT(stats.enabled && stats.persistence_failures == 0U && stats.dropped_jobs == 0U);
    EXPECT(std::filesystem::is_directory(tmp_dir / "v3"));
    std::size_t v3_a64c_count = 0;
    for (const auto& entry : std::filesystem::directory_iterator(tmp_dir / "v3")) {
        if (entry.is_regular_file() && entry.path().extension() == ".a64c") ++v3_a64c_count;
    }
    EXPECT(v3_a64c_count == 0U);
#endif
}

void TestPrctlSetAndGetNameThunks() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());

    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());

    RecordingThreadSpawner spawner;
    thunks.SetThreadSpawner(&spawner);

    auto tls = nemc::thunk::AllocateBionicTls(arena, nemc::kVirtualGuestTid + 5);
    EXPECT(tls.ok());
    const nemc::GuestAddr tls_va = tls.value().tpidr_el0;

    auto buf = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(buf.ok());
    const nemc::GuestAddr name_va = buf.value();
    const nemc::GuestAddr out_va = buf.value() + 0x100;

    const auto prctl_id = thunks.FindThunkId("prctl");
    const auto syscall_id = thunks.FindThunkId("syscall");
    const auto errno_id = thunks.FindThunkId("__errno");
    EXPECT(prctl_id != 0 && syscall_id != 0 && errno_id != 0);

    auto read_errno = [&]() -> std::int32_t {
        nemc::thunk::GuestCpuState est{};
        est.tpidr_el0 = tls_va;
        EXPECT(thunks.Dispatch(errno_id, est));
        std::int32_t err = 0;
        EXPECT(arena.ReadBytes(est.x[0], &err, sizeof(err)));
        return err;
    };

    // 1. Direct prctl(PR_SET_NAME=15, "Server thread") -> spawner->SetThreadName.
    std::memcpy(arena.HostPtr(name_va), "Server thread", 14);
    nemc::thunk::GuestCpuState st{};
    st.tpidr_el0 = tls_va;
    st.x[0] = 15ULL; // PR_SET_NAME
    st.x[1] = name_va;
    EXPECT(thunks.Dispatch(prctl_id, st));
    EXPECT(st.x[0] == 0ULL);
    EXPECT(spawner.set_calls() == 1U);
    EXPECT(spawner.GetThreadName(tls_va) == "Server thread");

    // 2. Direct prctl(PR_GET_NAME=16, out_va) reads back the stored thread name.
    std::memset(arena.HostPtr(out_va), 0xCC, 16);
    st = {};
    st.tpidr_el0 = tls_va;
    st.x[0] = 16ULL; // PR_GET_NAME
    st.x[1] = out_va;
    EXPECT(thunks.Dispatch(prctl_id, st));
    EXPECT(st.x[0] == 0ULL);
    EXPECT(arena.ReadCString(out_va, 16) == "Server thread");

    // 3. Linux TASK_COMM_LEN (16 bytes) truncates safely at 15 chars + NUL.
    const char kLongName[] = "VeryLongServerThreadName123";
    std::memcpy(arena.HostPtr(name_va), kLongName, sizeof(kLongName));
    st = {};
    st.tpidr_el0 = tls_va;
    st.x[0] = 15ULL;
    st.x[1] = name_va;
    EXPECT(thunks.Dispatch(prctl_id, st));
    EXPECT(st.x[0] == 0ULL);
    EXPECT(spawner.GetThreadName(tls_va) == "VeryLongServerT");

    // 4. Out-of-bounds / null Guest pointer fails safely with EFAULT (14).
    st = {};
    st.tpidr_el0 = tls_va;
    st.x[0] = 15ULL;
    st.x[1] = 0ULL;
    EXPECT(thunks.Dispatch(prctl_id, st));
    EXPECT(st.x[0] == static_cast<std::uint64_t>(-1LL));
    EXPECT(read_errno() == 14);

    st = {};
    st.tpidr_el0 = tls_va;
    st.x[0] = 15ULL;
    st.x[1] = 0x1000ULL;
    EXPECT(thunks.Dispatch(prctl_id, st));
    EXPECT(st.x[0] == static_cast<std::uint64_t>(-1LL));
    EXPECT(read_errno() == 14);

    // 5. syscall(SYS_prctl=167, PR_SET_NAME=15, "MCServer") and PR_GET_NAME.
    std::memcpy(arena.HostPtr(name_va), "MCServer", 9);
    st = {};
    st.tpidr_el0 = tls_va;
    st.x[0] = 167ULL; // SYS_prctl
    st.x[1] = 15ULL;  // PR_SET_NAME
    st.x[2] = name_va;
    EXPECT(thunks.Dispatch(syscall_id, st));
    EXPECT(st.x[0] == 0ULL);
    EXPECT(spawner.GetThreadName(tls_va) == "MCServer");

    st = {};
    st.tpidr_el0 = tls_va;
    st.x[0] = 167ULL;
    st.x[1] = 16ULL; // PR_GET_NAME
    st.x[2] = out_va;
    EXPECT(thunks.Dispatch(syscall_id, st));
    EXPECT(st.x[0] == 0ULL);
    EXPECT(arena.ReadCString(out_va, 16) == "MCServer");

    thunks.SetThreadSpawner(nullptr);
}

void TestDirectIrPromotionAndBudget() {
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
    cfg.shared_worker_count = 2;
    cfg.worker_timeout_ms = 5000;

    auto cpu = nemc::jit::CreateCpuBackend(cfg);
    EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
    thunks.SetThreadSpawner(cpu.get());

    // Baseline SetThreadName / GetThreadName check (runs on both stub & Dynarmic presets).
    EXPECT(cpu->SetThreadName(0x123400ULL, "Server thread"));
    EXPECT(cpu->GetThreadName(0x123400ULL) == "Server thread");

#ifdef NEMC_HAS_DYNARMIC
    // Emit a live ARM64 worker routine that calls prctl(PR_SET_NAME, "MC_SERVER") via BLR,
    // triggering safepoint Direct-IR promotion, then executes a post-promotion summation loop.
    const nemc::GuestAddr prctl_stub = thunks.FindStubAddr("prctl");
    EXPECT(prctl_stub != 0);

    auto data_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(data_reg.ok());
    const nemc::GuestAddr name_va = data_reg.value();
    const nemc::GuestAddr arg_struct_va = data_reg.value() + 0x40;
    const nemc::GuestAddr gate_va = data_reg.value() + 0x80;
    const nemc::GuestAddr scratch_buf_va = data_reg.value() + 0x100;
    std::memcpy(arena.HostPtr(name_va), "MC_SERVER", 10);
    const std::uint64_t arg_words[2] = {prctl_stub, name_va};
    EXPECT(arena.WriteBytes(arg_struct_va, arg_words, sizeof(arg_words)));
    const std::uint32_t zero_flag = 0;
    EXPECT(arena.WriteBytes(gate_va, &zero_flag, sizeof(zero_flag)));
    const std::uint64_t seed_vals[4] = {10ULL, 20ULL, 30ULL, 40ULL};
    EXPECT(arena.WriteBytes(scratch_buf_va, seed_vals, sizeof(seed_vals)));

    auto code_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(code_reg.ok());
    const nemc::GuestAddr server_entry = code_reg.value();
    const nemc::GuestAddr spin_entry = code_reg.value() + 0x100;

    // Server routine (x0 = arg_struct_va):
    //   stp x29, x30, [sp, #-16]! ; mov x9, x0
    //   ldr x10, [x9, #0] (prctl_stub) ; ldr x1, [x9, #8] (name_va) ; mov x0, #15 ; blr x10
    //   mov x0, #0 ; mov x1, #100
    // loop: add x0, x0, x1 ; subs x1, x1, #1 ; b.ne loop
    //   ldp x29, x30, [sp], #16 ; ret
    const std::uint32_t server_code[] = {
        0xA9BF7BFDU, // stp x29, x30, [sp, #-16]!
        0xAA0003E9U, // mov x9, x0
        0xF940012AU, // ldr x10, [x9, #0]
        0xF9400521U, // ldr x1, [x9, #8]
        0xD28001E0U, // mov x0, #15 (PR_SET_NAME)
        0xD63F0140U, // blr x10
        0xD2800000U, // mov x0, #0
        0xD2800C81U, // mov x1, #100
        0x8B010000U, // add x0, x0, x1
        0xF1000421U, // subs x1, x1, #1
        0x54FFFFC1U, // b.ne -8 (loop)
        0xA8C17BFDU, // ldp x29, x30, [sp], #16
        0xD65F03C0U, // ret
    };
    EXPECT(arena.WriteBytes(server_entry, server_code, sizeof(server_code)));

    // Cross-thread naming test routine (x0 = gate_va): waits until *(u32*)x0 != 0, then returns 42.
    const std::uint32_t spin_code[] = {
        0xB9400001U, // ldr w1, [x0]
        0x34FFFFE1U, // cbz w1, -4
        0xD2800540U, // mov x0, #42
        0xD65F03C0U, // ret
    };
    EXPECT(arena.WriteBytes(spin_entry, spin_code, sizeof(spin_code)));
    EXPECT(arena.Protect(code_reg.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());

    auto server_spawn = cpu->SpawnThread(nemc::GuestThreadSpawnRequest{
        .start_routine = server_entry,
        .arg = arg_struct_va,
        .stack_size = 256ULL * 1024,
        .detached = false,
    });
    EXPECT(server_spawn.ok());
    auto server_join = cpu->JoinThread(server_spawn.value().thread_handle);
    EXPECT(server_join.ok());
    EXPECT(server_join.value() == 5050ULL); // sum(1..100) after Direct-IR safepoint swap

    // Spawn a worker, promote it cross-thread via SetThreadName("---ServerInstan"), release gate, join.
    auto cross_spawn = cpu->SpawnThread(nemc::GuestThreadSpawnRequest{
        .start_routine = spin_entry,
        .arg = gate_va,
        .stack_size = 256ULL * 1024,
        .detached = false,
    });
    EXPECT(cross_spawn.ok());
    EXPECT(cpu->SetThreadName(cross_spawn.value().thread_handle, "---ServerInstan"));
    EXPECT(cpu->GetThreadName(cross_spawn.value().thread_handle) == "---ServerInstan");
    std::this_thread::sleep_for(std::chrono::milliseconds(40));
    const std::uint32_t release_flag = 1;
    EXPECT(arena.WriteBytes(gate_va, &release_flag, sizeof(release_flag)));
    auto cross_join = cpu->JoinThread(cross_spawn.value().thread_handle);
    EXPECT(cross_join.ok() && cross_join.value() == 42ULL);

    // Direct-IR superblock + unlocked x64 passes stress test (main_state Direct-IR):
    // backward direct BL helper (tests non-contiguous block_ranges), base+disp32 memory loads/stores
    // (PrepareSharedMemoryAddresses), guarded forward branch (EmitSharedTraceCheck), and self-edge loop
    // (PrepareSharedLoop + PrepareSharedBranch native flags).
    auto super_code = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(super_code.ok());
    const nemc::GuestAddr helper_va = super_code.value();          // placed BEFORE entry -> backward BL!
    const nemc::GuestAddr super_entry = super_code.value() + 0x40; // 16 words ahead
    // helper(x0=buf): return buf[0] + buf[1] + buf[2] + buf[3] via base+disp32 loads.
    const std::uint32_t helper_insns[] = {
        0xF9400001U, // ldr x1, [x0, #0]
        0xF9400402U, // ldr x2, [x0, #8]
        0xF9400803U, // ldr x3, [x0, #16]
        0xF9400C04U, // ldr x4, [x0, #24]
        0x8B020021U, // add x1, x1, x2
        0x8B040063U, // add x3, x3, x4
        0x8B030020U, // add x0, x1, x3
        0xD65F03C0U, // ret
    };
    // super_entry(x0=buf, x1=iters): guarded forward CBZ, backward BL helper, and self-edge loop.
    const std::uint32_t super_insns[] = {
        0xA9BF7BFDU, 0x910003FDU, 0xB4000141U, // stp fp,lr,[sp,#-16]!; mov fp,sp; cbz x1,+40
        0xAA0103E9U, 0x97FFFFECU, 0xAA0003EAU, // mov x9,x1; bl helper_va (-20w); mov x10,x0
        0xD2800000U, 0x8B0A0000U, 0xF1000529U, // mov x0,#0; loop: add x0,x0,x10; subs x9,x9,#1
        0x54FFFFC1U, 0xA8C17BFDU, 0xD65F03C0U, // b.ne loop; ldp fp,lr,[sp],#16; ret
        0xD28000E0U, 0xA8C17BFDU, 0xD65F03C0U, // zero_exit: mov x0,#7; ldp fp,lr,[sp],#16; ret
    };
    EXPECT(arena.WriteBytes(helper_va, helper_insns, sizeof(helper_insns)));
    EXPECT(arena.WriteBytes(super_entry, super_insns, sizeof(super_insns)));
    EXPECT(arena.Protect(super_code.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());

    auto stack = arena.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize64K, nemc::mem::Prot::RW);
    auto tls = nemc::thunk::AllocateBionicTls(arena);
    EXPECT(stack.ok() && tls.ok());
    const nemc::GuestAddr sp = nemc::AlignDown(stack.value() + nemc::kPageSize64K - 64ULL, 16ULL);

    // Verify Direct-IR superblock + unlocked x64 passes (loading Translate vs post-HUD TranslateTrace)
    // and unconditional halt_reason check in cycle-counted self-edge loops (#544 Defect #7).
    nemc::jit::CpuBackendConfig direct_cfg{};
    direct_cfg.enable_cycle_counting = false;
    direct_cfg.enable_shared_code_cache = false;
    direct_cfg.call_timeout_ms = 5000;
    auto direct_cpu = nemc::jit::CreateCpuBackend(direct_cfg);
    EXPECT(direct_cpu->Initialize(arena, thunks, direct_cfg).ok());
    direct_cpu->SetLoadingPhase(true);
    auto r_loading = direct_cpu->CallGuestFunction(super_entry, sp, tls.value().tpidr_el0, scratch_buf_va, 25ULL);
    EXPECT(r_loading.ok() && r_loading.value() == 2500ULL);
    direct_cpu->NotifyHudScreenReached();
    auto r_nonzero = direct_cpu->CallGuestFunction(super_entry, sp, tls.value().tpidr_el0, scratch_buf_va, 50ULL);
    EXPECT(r_nonzero.ok() && r_nonzero.value() == 5000ULL);
    auto r_zero = direct_cpu->CallGuestFunction(super_entry, sp, tls.value().tpidr_el0, scratch_buf_va, 0ULL);
    EXPECT(r_zero.ok() && r_zero.value() == 7ULL);
    direct_cfg.enable_cycle_counting = true;
    direct_cfg.max_ticks_per_call = 100'000ULL;
    EXPECT(direct_cpu->Initialize(arena, thunks, direct_cfg).ok());
    auto r_counted = direct_cpu->CallGuestFunction(super_entry, sp, tls.value().tpidr_el0, scratch_buf_va, 30ULL);
    EXPECT(r_counted.ok() && r_counted.value() == 3000ULL);
    auto r_post_hud = cpu->CallGuestFunction(super_entry, sp, tls.value().tpidr_el0, scratch_buf_va, 12ULL);
    EXPECT(r_post_hud.ok() && r_post_hud.value() == 1200ULL);
#endif

    thunks.SetThreadSpawner(nullptr);
}

} // namespace

void RunServerJitTests() {
    TestServerThreadQosClassification();
    TestPersistentCacheQuotaAndV3SubdirInvariants();
    TestPrctlSetAndGetNameThunks();
    TestDirectIrPromotionAndBudget();
    nemc::test_jit_turbo::RunServerJitTurboTests();
}
