// SPDX-License-Identifier: Apache-2.0
// Private L3 internal state shared between dynarmic_backend.cpp and dynarmic_threads.cpp.
// Provides pooled Dynarmic::A64::Jit units, watchdog coordination, and worker tracking.
#pragma once

#include "jit/dynarmic/dynarmic_callbacks.hpp"
#include "jit/dynarmic/pool/direct_hot_prewarm.hpp"
#include "jit/dynarmic/pool/fault_report_writer.hpp"
#include "jit/dynarmic/pool/icache_invalidation.hpp"
#include "jit/dynarmic/pool/jit_watchdog.hpp"
#include "jit/dynarmic/pool/jit_worker_pool.hpp"
#include "jit/syscall/linux_syscall.hpp"
#include "nemc/jit/dynarmic_backend.hpp"

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#ifdef NEMC_HAS_DYNARMIC
#include <dynarmic/interface/A64/a64.h>
#include <dynarmic/interface/exclusive_monitor.h>
#ifdef NEMC_HAS_SHARED_CODE_CACHE
#include <dynarmic/interface/A64/shared_code_cache.h>
#endif
#endif

namespace nemc::jit {

inline constexpr std::size_t kMaxNestingDepth = 8;
inline constexpr std::size_t kMaxProcessorSlots = 128;
inline constexpr std::uint64_t kNestedStackGuardBytes = 128ULL;
inline constexpr std::size_t kSharedCacheWorkerCodeBytes = 64ULL * 1024 * 1024;
inline constexpr std::size_t kSharedCacheNestedCodeBytes = 8ULL * 1024 * 1024;
inline constexpr std::uint64_t kAdaptiveDirectIrCodeCacheBytes = 32ULL * 1024 * 1024;
inline constexpr std::size_t kPostHudSharedCacheTargetBytes = 288ULL * 1024 * 1024;
inline constexpr std::uint64_t kPostHudSharedCacheShrinkGraceMs = 5000ULL;
inline constexpr std::uint64_t kLobbyAdaptiveDemoteDelayMs = 3000ULL;

struct ThreadExecState {
    std::size_t processor_id = 0;
    std::uint64_t guest_tid = kVirtualGuestTid;
    std::uint64_t tpidr_el0 = 0;
    std::uint64_t tpidrro_el0 = 0;
    GuestAddr last_stack_top = 0;
    std::size_t active_depth = 0;
    std::atomic<bool> prefer_direct_ir{false};
    std::atomic<bool> deferred_primary_direct_ir{false};
    std::atomic<bool> is_server_thread{false};
    std::atomic<bool> is_compute_worker{false};
    std::atomic<bool> is_background_utility{false};
    std::atomic<bool> adaptive_direct_ir_slot{false};
    std::atomic<bool> promote_requested{false};
    std::atomic<bool> demote_to_shared_requested{false};
    std::atomic<bool> pending_post_hud_reopt{false};
    std::atomic<bool> initial_post_hud_reopt_done{false};
    std::atomic<bool> post_hud_active{false};
    std::atomic<bool> idle_drip_requested{false};
    std::atomic<bool> swap_self_driven{false};
    std::atomic<bool> stats_harvested{false};
    std::atomic<std::uint64_t> idle_drip_budget_us{500ULL};
    std::atomic<std::size_t> idle_prewarm_cursor{0U};
    std::atomic<std::uint64_t> stat_post_hud_compiled{0};
    std::atomic<std::uint64_t> stat_prewarmed_blocks{0};
    std::atomic<std::uint64_t> stat_full_clears{0};
    std::atomic<std::uint64_t> stat_burst_fast{0};
    std::atomic<std::uint64_t> stat_burst_promoted{0};
    std::atomic<bool> has_pending_burst_promotions{false};
    std::atomic<std::uint64_t> post_hud_start_ms{0};
    std::atomic<std::uint64_t> last_worker_drip_ms{0};
    std::atomic<std::uint64_t> last_cpu_sample_ms{0};
    std::atomic<std::uint64_t> last_thread_cpu_us{0};
    std::atomic<std::uint32_t> post_hud_active_samples{0};
    std::atomic<bool> trim_nested_slots_requested{false};
    std::atomic<bool> stop_requested{false};

#ifdef NEMC_HAS_DYNARMIC
    std::unique_ptr<PooledJitUnit> depth0_unit;
    struct JitSlot {
        std::unique_ptr<FastmemCallbacks> callbacks;
        std::unique_ptr<Dynarmic::A64::Jit> jit;
    };
    std::array<JitSlot, kMaxNestingDepth> nested_slots{};

    [[nodiscard]] Dynarmic::A64::Jit* ActiveJit(std::size_t depth) noexcept {
        if (depth == 0) return depth0_unit ? depth0_unit->jit.get() : nullptr;
        return (depth < kMaxNestingDepth) ? nested_slots[depth].jit.get() : nullptr;
    }

    [[nodiscard]] FastmemCallbacks* ActiveCallbacks(std::size_t depth) noexcept {
        if (depth == 0) return depth0_unit ? depth0_unit->callbacks.get() : nullptr;
        return (depth < kMaxNestingDepth) ? nested_slots[depth].callbacks.get() : nullptr;
    }
#endif

    void ReleaseNestedSlots() noexcept {
#ifdef NEMC_HAS_DYNARMIC
        for (auto& s : nested_slots) {
            s.jit.reset();
            s.callbacks.reset();
        }
#endif
    }

    void ReleaseAllJitSlots() noexcept {
#ifdef NEMC_HAS_DYNARMIC
        ReleaseNestedSlots();
        depth0_unit.reset();
#endif
    }

    void ResetForInit(std::size_t proc_id, std::uint64_t tid) noexcept {
        processor_id = proc_id;
        guest_tid = tid;
        prefer_direct_ir.store(false, std::memory_order_relaxed);
        deferred_primary_direct_ir.store(false, std::memory_order_relaxed);
        is_server_thread.store(false, std::memory_order_relaxed);
        is_compute_worker.store(false, std::memory_order_relaxed);
        is_background_utility.store(false, std::memory_order_relaxed);
        adaptive_direct_ir_slot.store(false, std::memory_order_relaxed);
        promote_requested.store(false, std::memory_order_release);
        demote_to_shared_requested.store(false, std::memory_order_release);
        pending_post_hud_reopt.store(false, std::memory_order_release);
        initial_post_hud_reopt_done.store(false, std::memory_order_release);
        post_hud_active.store(false, std::memory_order_release);
        idle_drip_requested.store(false, std::memory_order_release);
        swap_self_driven.store(false, std::memory_order_release);
        stats_harvested.store(false, std::memory_order_release);
        idle_drip_budget_us.store(500ULL, std::memory_order_release);
        idle_prewarm_cursor.store(0U, std::memory_order_release);
        last_worker_drip_ms.store(0ULL, std::memory_order_relaxed);
        last_cpu_sample_ms.store(0ULL, std::memory_order_relaxed);
        last_thread_cpu_us.store(0ULL, std::memory_order_relaxed);
        post_hud_active_samples.store(0U, std::memory_order_relaxed);
        trim_nested_slots_requested.store(false, std::memory_order_release);
        stop_requested.store(false, std::memory_order_release);
    }
};

struct RecycledStack {
    GuestAddr base = 0;
    std::uint64_t size = 0;
};

void CloseNativeQueryHandle(void* handle) noexcept;

struct ManagedGuestThread {
    ManagedGuestThread() = default;
    ~ManagedGuestThread() noexcept { CloseNativeQueryHandle(query_handle); }
    ManagedGuestThread(const ManagedGuestThread&) = delete;
    ManagedGuestThread& operator=(const ManagedGuestThread&) = delete;

    std::uint64_t handle = 0;
    std::uint64_t guest_tid = 0;
    GuestAddr stack_base = 0;
    std::uint64_t stack_size = 0;
    GuestAddr stack_top = 0;
    std::size_t processor_id = 0;
    bool detached = false;
    bool joined = false;
    bool finished = false;
    std::uint64_t retval = 0;
    std::string error_msg;
    std::mutex done_mu;
    std::condition_variable done_cv;
    std::thread worker;
    void* query_handle = nullptr;
    ThreadExecState exec{};
};

ThreadExecState*& CurrentThreadExecState() noexcept;

#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4324) // Intentional 64-byte cache-line padding for read-mostly atomics.
#endif
struct DynarmicBackend::Impl {
    mem::FastmemArena* arena = nullptr;
    thunk::ThunkTable* thunks = nullptr;
    bool veh_acquired = false;
    std::atomic<const IAddressSymbolizer*> symbolizer{nullptr};
    CpuBackendConfig cfg{};
    ExecutionPolicy active_policy = ExecutionPolicy::DynarmicX64;

    mutable std::mutex stats_mu;
    ExecutionStats last_stats{};

    ThreadExecState main_state{};
    bool pending_fp_args = false;
    std::array<float, 2> pending_s_args{0.0f, 0.0f};
    // Isolate read-mostly shutdown/phase flags on their own 64-byte cache line
    // to eliminate false sharing across 50-60 guest threads calling AddTicks/thunks.
    alignas(64) std::atomic<bool> global_stop{false};
    std::atomic<bool> loading_phase{false};
    std::atomic<bool> in_world_active{true};
    std::atomic<bool> adaptive_promotion_suppressed{false};
    alignas(64) std::atomic<bool> post_hud_reopt_dispatched{false};
    std::atomic<std::uint64_t> post_hud_reopt_count{0};
    std::atomic<GuestAddr> active_gl_tls{0};
    std::atomic<std::uint32_t> adaptive_direct_ir_count{0};
    std::atomic<std::uint64_t> last_adaptive_promote_ms{0};
    std::atomic<std::uint64_t> hud_reached_ms{0};
    std::atomic<std::uint64_t> lobby_exited_ms{0};
    std::atomic<std::uint64_t> lobby_demote_delay_ms{kLobbyAdaptiveDemoteDelayMs};
    std::atomic<bool> lobby_demotion_dispatched{false};
    std::atomic<bool> shared_cache_shrunk{false};
    std::atomic<std::uint64_t> render_prewarm_handoff_count{0};
    std::atomic<std::uint64_t> code_invalidation_epoch{0};
    std::atomic<bool> shutdown_persistence_disabled{false};
    std::size_t adaptive_sample_cursor = 0;
    mutable std::mutex exit_hook_mu;
    ICpuBackend::GuestThreadExitHook thread_exit_hook;
    DirectHotPrewarmState hot_prewarm;
    detail::FaultReportSink fault_report_sink;
    detail::CodeInvalidationSink code_invalidation_sink;

    mutable std::mutex threads_mu;
    std::vector<std::size_t> free_processor_ids;
    std::vector<RecycledStack> free_stacks;
    std::unordered_map<std::uint64_t, std::shared_ptr<ManagedGuestThread>> threads;
    std::unordered_map<std::uint64_t, std::string> thread_names;
    std::uint64_t next_guest_tid = kVirtualGuestTid + 1;
    GuestThreadStats thread_stats{};
    std::string last_worker_error;

    [[nodiscard]] bool HasSharedCodeCache() const noexcept {
#if defined(NEMC_HAS_DYNARMIC) && defined(NEMC_HAS_SHARED_CODE_CACHE)
        return shared_cache != nullptr;
#else
        return false;
#endif
    }

    bool ApplyThreadNameFlags(ThreadExecState& st, bool is_server, bool is_bg_util,
                              bool is_compute) noexcept {
        st.is_background_utility.store(is_bg_util, std::memory_order_relaxed);
        st.is_compute_worker.store(is_compute, std::memory_order_release);
        if (is_server) {
            st.is_server_thread.store(true, std::memory_order_relaxed);
            if (st.adaptive_direct_ir_slot.exchange(false, std::memory_order_acq_rel)) {
                adaptive_direct_ir_count.fetch_sub(1U, std::memory_order_acq_rel);
            }
            if (HasSharedCodeCache() && loading_phase.load(std::memory_order_acquire) &&
                !st.prefer_direct_ir.load(std::memory_order_acquire)) {
                st.deferred_primary_direct_ir.store(true, std::memory_order_release);
                return false;
            }
            st.deferred_primary_direct_ir.store(false, std::memory_order_release);
            st.promote_requested.store(true, std::memory_order_release);
            return true;
        }
        return false;
    }

    Result<std::uint64_t> DispatchStubOnly(GuestAddr entry_pc, GuestAddr stack_top,
                                           GuestAddr tpidr_el0, const std::array<std::uint64_t, 8>& args) {
        if (!arena->Contains(entry_pc, 4)) return Result<std::uint64_t>::Err("Guest entry PC outside FastmemArena");
        main_state.last_stack_top = AlignDown(stack_top, 16ULL);
        main_state.tpidr_el0 = tpidr_el0;
        std::uint32_t insn = 0;
        std::memcpy(&insn, arena->HostPtr(entry_pc), 4);
        const bool is_hlt = ((insn & 0xFFE0001FU) == thunk::ThunkTable::kArm64HltBase);
        const bool is_svc = ((insn & 0xFFE0001FU) == 0xD4000001U) && ((((insn >> 5) & 0xFFFFU) & 0x8000U) != 0U);
        if (!is_hlt && !is_svc) {
            return Result<std::uint64_t>::Err(
                "Live ARM64 instruction execution requires building with -DNEMC_ENABLE_DYNARMIC=ON");
        }
        const auto raw = static_cast<std::uint16_t>((insn >> 5) & 0xFFFFU);
        const auto id = static_cast<ThunkId>(is_svc ? (raw & 0x7FFFU) : raw);
        thunk::GuestCpuState st{};
        for (std::size_t i = 0; i < 8; ++i) st.x[i] = args[i];
        st.sp = main_state.last_stack_top; st.pc = entry_pc; st.tpidr_el0 = tpidr_el0;
        if (!thunks->Dispatch(id, st)) {
            return Result<std::uint64_t>::Err("Thunk dispatch trapped for #" + std::to_string(id));
        }
        { std::lock_guard<std::mutex> lk(stats_mu); last_stats = ExecutionStats{1, 1, 0, entry_pc + 4, true, {}}; }
        return Result<std::uint64_t>::Ok(st.x[0]);
    }

#ifdef NEMC_HAS_DYNARMIC
    GuestAddr sentinel_va = 0;
    std::unique_ptr<LinuxSyscallDispatcher> syscalls;
    std::unique_ptr<Dynarmic::ExclusiveMonitor> monitor;
#ifdef NEMC_HAS_SHARED_CODE_CACHE
    std::shared_ptr<Dynarmic::A64::SharedCodeCache> shared_cache;
    std::shared_ptr<std::atomic<bool>> arena_alive;
    bool persistence_flushed = false;
#endif
    JitWorkerPool jit_pool;
    JitWatchdog watchdog;

    struct RenderDirectIrPrewarmState {
        std::mutex mu;
        std::condition_variable done_cv;
        std::thread worker;
        std::atomic<bool> started{false};
        std::atomic<bool> running{false};
        std::atomic<bool> ready{false};
        std::atomic<bool> handoff_requested{false};
        std::atomic<bool> discard_requested{false};
        std::size_t target_processor_id = 0;
        std::uint64_t target_guest_tid = 0;
        std::size_t prewarm_cursor = 0;
        std::uint64_t prewarmed_blocks = 0;
        bool invalidate_all_pending = false;
        std::vector<std::pair<GuestAddr, std::size_t>> pending_invalidations;
        std::unique_ptr<PooledJitUnit> staged_unit;

        void Invalidate(GuestAddr addr, std::size_t len, bool all,
                        std::atomic<std::uint64_t>* epoch) noexcept {
            try {
                std::lock_guard<std::mutex> lk(mu);
                if (staged_unit && staged_unit->jit) {
                    if (all) staged_unit->jit->ClearCache();
                    else if (len > 0U) staged_unit->jit->InvalidateCacheRange(addr, len);
                } else if (running.load(std::memory_order_acquire)) {
                    if (all || pending_invalidations.size() >= 4096U) {
                        invalidate_all_pending = true;
                    } else if (len > 0U) {
                        pending_invalidations.emplace_back(addr, len);
                    }
                }
                if (epoch) epoch->fetch_add(1ULL, std::memory_order_seq_cst);
            } catch (...) {
                if (epoch) epoch->fetch_add(1ULL, std::memory_order_seq_cst);
            }
        }
    };
    RenderDirectIrPrewarmState render_prewarm;

    [[nodiscard]] std::unique_ptr<PooledJitUnit> CreatePooledUnit(std::size_t processor_id,
                                                                  bool is_worker,
                                                                  bool direct_ir = false,
                                                                  bool adaptive_direct_ir = false,
                                                                  bool is_render_thread = false);
    void EnsureSlot(ThreadExecState& state, std::size_t depth, bool is_worker);
    Result<std::uint64_t> ExecuteAtDepth(ThreadExecState& state,
                                         std::size_t depth,
                                         bool is_worker,
                                         GuestAddr entry_pc,
                                         GuestAddr stack_top,
                                         GuestAddr tls_addr,
                                         const std::array<std::uint64_t, 8>& args,
                                         std::uint64_t max_ticks,
                                         std::uint64_t timeout_ms,
                                         ExecutionStats* out_stats = nullptr);
#endif
};
#ifdef _MSC_VER
#pragma warning(pop)
#endif

} // namespace nemc::jit
