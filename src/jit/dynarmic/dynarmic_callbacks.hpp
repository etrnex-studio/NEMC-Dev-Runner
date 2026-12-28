// SPDX-License-Identifier: Apache-2.0
// Private L3 Dynarmic A64 UserCallbacks implementation backed by FastmemArena.
// Enforces W^X/committed bounds checks, atomic exclusive CAS, V0-V31 sync, HLT thunks, and SVC.
#pragma once
// nemc-size-exempt: Cohesive FastmemCallbacks interface and adaptive Direct-IR promotion policy helpers.

#include "nemc/common/host_thread_qos.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <string_view>
#include <thread>

namespace nemc::jit {

inline constexpr std::uint32_t kMinAdaptiveDirectIrThreads = 4U;
inline constexpr std::uint32_t kMaxAdaptiveDirectIrThreadsCeiling = 10U;
inline constexpr std::uint64_t kAdaptiveReclaimedSegmentsThreshold = 2ULL;
inline constexpr std::uint64_t kAdaptiveCompiledBlocksThreshold = 1024ULL;
inline constexpr std::uint64_t kAdaptiveCpuSampleIntervalMs = 100ULL;
inline constexpr std::uint64_t kAdaptiveCpuUtilThresholdPermille = 350ULL; // >= 35% real OS CPU
inline constexpr std::uint32_t kAdaptiveActiveSamplesThreshold = 5U;       // 5 x 100ms = 500ms sustained
inline constexpr std::uint64_t kAdaptivePromoteStaggerMs = 600ULL;
inline constexpr std::uint64_t kPostHudAdaptiveCooldownMs = 1500ULL;

[[nodiscard]] constexpr std::uint32_t ComputeAdaptiveDirectIrCap(std::uint32_t physical_cores) noexcept {
    if (physical_cores >= kMaxAdaptiveDirectIrThreadsCeiling) return kMaxAdaptiveDirectIrThreadsCeiling;
    const std::uint32_t target = physical_cores + 2U;
    if (target <= kMinAdaptiveDirectIrThreads) return kMinAdaptiveDirectIrThreads;
    if (target >= kMaxAdaptiveDirectIrThreadsCeiling) return kMaxAdaptiveDirectIrThreadsCeiling;
    return target;
}

[[nodiscard]] inline std::uint32_t ResolveAdaptiveDirectIrCap() noexcept {
    static const std::uint32_t cap = []() noexcept {
        const auto topo = QueryHostCpuTopology();
        std::uint32_t phys = static_cast<std::uint32_t>(topo.physical_cores);
        if (phys == 0U) {
            const std::uint32_t logical = static_cast<std::uint32_t>(std::thread::hardware_concurrency());
            phys = std::max<std::uint32_t>(1U, logical / 2U);
        }
        return ComputeAdaptiveDirectIrCap(phys);
    }();
    return cap;
}

[[nodiscard]] inline bool IsAdaptivePromoteStaggerReady(
    const std::atomic<std::uint64_t>& last_promo_ms,
    std::uint64_t now_ms,
    std::uint64_t stagger_ms = kAdaptivePromoteStaggerMs) noexcept {
    const std::uint64_t prev = last_promo_ms.load(std::memory_order_acquire);
    return prev == 0ULL || now_ms < prev || (now_ms - prev) >= stagger_ms;
}

[[nodiscard]] inline bool IsPostHudAdaptiveCooldownElapsed(
    const std::atomic<std::uint64_t>* hud_reached_ms,
    std::uint64_t now_ms,
    std::uint64_t cooldown_ms = kPostHudAdaptiveCooldownMs) noexcept {
    if (!hud_reached_ms) return true;
    const std::uint64_t hud = hud_reached_ms->load(std::memory_order_acquire);
    return hud == 0ULL || now_ms < hud || (now_ms - hud) >= cooldown_ms;
}

[[nodiscard]] inline bool IsComputeWorkerThreadName(std::string_view name) noexcept {
    auto contains_icase = [name](std::string_view needle) noexcept -> bool {
        if (needle.empty() || name.size() < needle.size()) return false;
        for (std::size_t i = 0; i + needle.size() <= name.size(); ++i) {
            bool ok = true;
            for (std::size_t j = 0; j < needle.size(); ++j) {
                auto a = static_cast<unsigned char>(name[i + j]);
                auto b = static_cast<unsigned char>(needle[j]);
                if (a >= 'A' && a <= 'Z') a = static_cast<unsigned char>(a - 'A' + 'a');
                if (b >= 'A' && b <= 'Z') b = static_cast<unsigned char>(b - 'A' + 'a');
                if (a != b) { ok = false; break; }
            }
            if (ok) return true;
        }
        return false;
    };
    return contains_icase("workerpool") || contains_icase("worker_pool") ||
           contains_icase("asyncworker") || contains_icase("chunk") ||
           contains_icase("terrain") || contains_icase("mesh") ||
           contains_icase("taskgroup");
}

[[nodiscard]] constexpr bool ShouldPromoteAdaptiveDirectIrWithCap(
    bool loading_phase,
    bool already_adaptive,
    std::uint32_t current_adaptive_count,
    std::uint32_t max_adaptive_threads,
    bool cache_stats_available,
    std::uint64_t baseline_reclaimed_segments,
    std::uint64_t compiled_blocks = 0ULL) noexcept {
    if (loading_phase || already_adaptive) return false;
    if (current_adaptive_count >= max_adaptive_threads) return false;
    if (!cache_stats_available) return false;
    return baseline_reclaimed_segments >= kAdaptiveReclaimedSegmentsThreshold ||
           compiled_blocks >= kAdaptiveCompiledBlocksThreshold;
}

[[nodiscard]] inline bool ShouldPromoteAdaptiveDirectIr(
    bool loading_phase,
    bool already_adaptive,
    std::uint32_t current_adaptive_count,
    bool cache_stats_available,
    std::uint64_t baseline_reclaimed_segments,
    std::uint64_t compiled_blocks = 0ULL) noexcept {
    return ShouldPromoteAdaptiveDirectIrWithCap(
        loading_phase, already_adaptive, current_adaptive_count, ResolveAdaptiveDirectIrCap(),
        cache_stats_available, baseline_reclaimed_segments, compiled_blocks);
}

[[nodiscard]] inline bool TryClaimAdaptiveDirectIrSlot(
    std::atomic<std::uint32_t>& budget,
    std::atomic<bool>& slot_flag,
    const std::atomic<bool>* loading_phase_flag,
    std::uint32_t cap = ResolveAdaptiveDirectIrCap(),
    const std::atomic<bool>* in_world_active_flag = nullptr,
    const std::atomic<bool>* adaptive_suppressed_flag = nullptr) noexcept {
    if (loading_phase_flag && loading_phase_flag->load(std::memory_order_acquire)) return false;
    if (in_world_active_flag && !in_world_active_flag->load(std::memory_order_acquire)) return false;
    if (adaptive_suppressed_flag && adaptive_suppressed_flag->load(std::memory_order_acquire)) return false;
    if (slot_flag.load(std::memory_order_acquire)) return false;
    std::uint32_t cur = budget.load(std::memory_order_relaxed);
    while (cur < cap) {
        if (loading_phase_flag && loading_phase_flag->load(std::memory_order_acquire)) return false;
        if (in_world_active_flag && !in_world_active_flag->load(std::memory_order_acquire)) return false;
        if (adaptive_suppressed_flag && adaptive_suppressed_flag->load(std::memory_order_acquire)) return false;
        if (budget.compare_exchange_weak(
                cur, cur + 1U, std::memory_order_acq_rel, std::memory_order_relaxed)) {
            if (!slot_flag.exchange(true, std::memory_order_acq_rel)) return true;
            budget.fetch_sub(1U, std::memory_order_acq_rel);
            return false;
        }
    }
    return false;
}

} // namespace nemc::jit

#ifdef NEMC_HAS_DYNARMIC

#include "jit/dynarmic/dynarmic_cas.hpp"
#include "jit/dynarmic/pool/icache_invalidation.hpp"
#include "jit/syscall/linux_syscall.hpp"
#include "nemc/common/symbolizer.hpp"
#include "nemc/common/types.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>

#include <dynarmic/interface/A64/a64.h>
#include <dynarmic/interface/A64/config.h>
#include <dynarmic/interface/halt_reason.h>

namespace nemc::thunk {
class IGraphicsBackend;
} // namespace nemc::thunk

namespace nemc::jit {

namespace detail {
class FaultReportSink;
} // namespace detail

class FastmemCallbacks final : public Dynarmic::A64::UserCallbacks {
public:
    FastmemCallbacks(mem::FastmemArena& arena,
                     thunk::ThunkTable& thunks,
                     LinuxSyscallDispatcher& syscalls,
                     GuestAddr sentinel_va,
                     std::uint64_t& tpidr_el0,
                     std::uint64_t& tpidrro_el0,
                     std::uint64_t guest_tid,
                     const std::atomic<bool>* global_stop,
                     const std::atomic<bool>* thread_stop,
                     const std::atomic<const IAddressSymbolizer*>* symbolizer,
                     bool trace_thunks,
                     GuestAddr gl_shadow_guest_va = 0,
                     std::atomic<GuestAddr>* active_gl_tls = nullptr,
                     const thunk::IGraphicsBackend* graphics_backend = nullptr,
                     detail::FaultReportSink* fault_sink = nullptr,
                     const detail::CodeInvalidationSink* code_invalidation_sink = nullptr);

    void BindJit(Dynarmic::A64::Jit* jit) noexcept { jit_ = jit; }
    void SetUsingSharedCache(bool v) noexcept { using_shared_cache_.store(v, std::memory_order_release); }
    [[nodiscard]] bool using_shared_cache() const noexcept { return using_shared_cache_.load(std::memory_order_acquire); }
    void RequestPromoteDirectIr() noexcept {
        if (!using_shared_cache()) return;
        promote_direct_ir_.store(true, std::memory_order_release);
        if (jit_) jit_->HaltExecution(Dynarmic::HaltReason::UserDefined3);
    }
    void MarkPromoteDirectIrByWatchdog() noexcept {
        promote_direct_ir_.store(true, std::memory_order_release);
    }
    void BindThreadPromotion(const std::atomic<bool>* external_promote,
                             std::atomic<std::uint32_t>* adaptive_budget,
                             std::atomic<bool>* adaptive_slot_flag,
                             const std::atomic<bool>* external_reopt = nullptr,
                             std::atomic<bool>* idle_drip_flag = nullptr,
                             const std::atomic<bool>* post_hud_flag = nullptr,
                             const std::atomic<std::size_t>* prewarm_cursor = nullptr,
                             std::size_t prewarm_total = 0U,
                             std::atomic<bool>* swap_self_driven = nullptr,
                             const std::atomic<bool>* loading_phase_flag = nullptr,
                             const std::atomic<bool>* background_utility_flag = nullptr,
                             std::atomic<std::uint64_t>* last_adaptive_promote_ms = nullptr,
                             std::atomic<bool>* deferred_primary_flag = nullptr,
                             const std::atomic<std::uint64_t>* hud_reached_ms = nullptr,
                             const std::atomic<bool>* in_world_active_flag = nullptr,
                             const std::atomic<bool>* external_demote = nullptr,
                             const std::atomic<bool>* adaptive_suppressed_flag = nullptr) noexcept {
        external_promote_ = external_promote; adaptive_budget_ = adaptive_budget;
        adaptive_slot_flag_ = adaptive_slot_flag; external_reopt_ = external_reopt;
        idle_drip_flag_ = idle_drip_flag; post_hud_flag_ = post_hud_flag;
        prewarm_cursor_ = prewarm_cursor;
        prewarm_total_ = (prewarm_cursor && prewarm_cursor->load(std::memory_order_relaxed) >= prewarm_total)
                             ? 0U : prewarm_total;
        swap_self_driven_ = swap_self_driven; loading_phase_flag_ = loading_phase_flag;
        background_utility_flag_ = background_utility_flag;
        last_adaptive_promote_ms_ = last_adaptive_promote_ms;
        deferred_primary_flag_ = deferred_primary_flag;
        hud_reached_ms_ = hud_reached_ms;
        in_world_active_flag_ = in_world_active_flag;
        external_demote_ = external_demote;
        adaptive_suppressed_flag_ = adaptive_suppressed_flag;
    }
    void SetPrewarmTotal(std::size_t prewarm_total) noexcept {
        prewarm_total_ = (prewarm_cursor_ && prewarm_cursor_->load(std::memory_order_relaxed) >= prewarm_total)
                             ? 0U : prewarm_total;
    }
    void DisableIdleDrip() noexcept { prewarm_total_ = 0U; }
    void TransferCallStateFrom(FastmemCallbacks& other) noexcept {
        other.icache_coalescer_.Flush(other.code_invalidation_sink_);
        guest_tid_ = other.guest_tid_;
        ticks_remaining_ = other.ticks_remaining_;
        ticks_executed_ = other.ticks_executed_;
        thunk_calls_ = other.thunk_calls_;
        svc_calls_ = other.svc_calls_;
        tick_check_counter_ = other.tick_check_counter_;
        has_deadline_ = other.has_deadline_;
        deadline_ = other.deadline_;
        returned_cleanly_ = other.returned_cleanly_;
        exited_via_svc_ = other.exited_via_svc_;
        thread_exited_ = other.thread_exited_;
        thread_exit_retval_ = other.thread_exit_retval_;
        svc_exit_code_ = other.svc_exit_code_;
        last_fault_va_ = other.last_fault_va_;
        fault_message_ = std::move(other.fault_message_);
        last_trapped_symbol_ = std::move(other.last_trapped_symbol_);
        cancelled_.store(other.cancelled_.load(std::memory_order_acquire), std::memory_order_release);
        timed_out_.store(other.timed_out_.load(std::memory_order_acquire), std::memory_order_release);
        promote_direct_ir_.store(false, std::memory_order_release);
        external_promote_ = other.external_promote_;
        external_reopt_ = other.external_reopt_;
        idle_drip_flag_ = other.idle_drip_flag_;
        post_hud_flag_ = other.post_hud_flag_;
        prewarm_cursor_ = other.prewarm_cursor_;
        prewarm_total_ = other.prewarm_total_;
        swap_self_driven_ = other.swap_self_driven_;
        last_idle_drip_ = other.last_idle_drip_;
        adaptive_budget_ = other.adaptive_budget_;
        adaptive_slot_flag_ = other.adaptive_slot_flag_;
        loading_phase_flag_ = other.loading_phase_flag_;
        background_utility_flag_ = other.background_utility_flag_;
        last_adaptive_promote_ms_ = other.last_adaptive_promote_ms_;
        deferred_primary_flag_ = other.deferred_primary_flag_;
        hud_reached_ms_ = other.hud_reached_ms_;
        in_world_active_flag_ = other.in_world_active_flag_;
        external_demote_ = other.external_demote_;
        adaptive_suppressed_flag_ = other.adaptive_suppressed_flag_;
        icache_coalescer_.Reset();
        other.BindThreadPromotion(nullptr, nullptr, nullptr, nullptr);
    }
    [[nodiscard]] bool ConsumePromoteDirectIr() noexcept {
        return promote_direct_ir_.exchange(false, std::memory_order_acq_rel);
    }
    void SetGuestTid(std::uint64_t tid) noexcept { guest_tid_ = tid; }
    void ResetCallState(std::uint64_t max_ticks, std::uint64_t timeout_ms = 0);
    void AccumulateChildStats(std::uint64_t ticks, std::uint64_t thunks, std::uint64_t svcs) noexcept;
    void MarkThreadExited(std::uint64_t retval) noexcept;
    void MarkCancelledByWatchdog() noexcept { cancelled_.store(true, std::memory_order_release); }
    void MarkTimedOutByWatchdog() noexcept { timed_out_.store(true, std::memory_order_release); }

    [[nodiscard]] bool HasAccess(Dynarmic::A64::VAddr vaddr,
                                 std::size_t size,
                                 mem::Prot required_prot) const noexcept;
    [[nodiscard]] bool IsCommitted(Dynarmic::A64::VAddr vaddr, std::size_t size) const noexcept;

    std::optional<std::uint32_t> MemoryReadCode(Dynarmic::A64::VAddr vaddr) override;

    std::uint8_t MemoryRead8(Dynarmic::A64::VAddr vaddr) override { return ReadVal<std::uint8_t>(vaddr); }
    std::uint16_t MemoryRead16(Dynarmic::A64::VAddr vaddr) override { return ReadVal<std::uint16_t>(vaddr); }
    std::uint32_t MemoryRead32(Dynarmic::A64::VAddr vaddr) override { return ReadVal<std::uint32_t>(vaddr); }
    std::uint64_t MemoryRead64(Dynarmic::A64::VAddr vaddr) override { return ReadVal<std::uint64_t>(vaddr); }
    Dynarmic::A64::Vector MemoryRead128(Dynarmic::A64::VAddr vaddr) override { return ReadVal<Dynarmic::A64::Vector>(vaddr); }

    void MemoryWrite8(Dynarmic::A64::VAddr vaddr, std::uint8_t value) override { WriteVal(vaddr, value); }
    void MemoryWrite16(Dynarmic::A64::VAddr vaddr, std::uint16_t value) override { WriteVal(vaddr, value); }
    void MemoryWrite32(Dynarmic::A64::VAddr vaddr, std::uint32_t value) override { WriteVal(vaddr, value); }
    void MemoryWrite64(Dynarmic::A64::VAddr vaddr, std::uint64_t value) override { WriteVal(vaddr, value); }
    void MemoryWrite128(Dynarmic::A64::VAddr vaddr, Dynarmic::A64::Vector value) override { WriteVal(vaddr, value); }

    bool MemoryWriteExclusive8(Dynarmic::A64::VAddr vaddr, std::uint8_t v, std::uint8_t e) override { return WriteExclusiveScalar(vaddr, v, e); }
    bool MemoryWriteExclusive16(Dynarmic::A64::VAddr vaddr, std::uint16_t v, std::uint16_t e) override { return WriteExclusiveScalar(vaddr, v, e); }
    bool MemoryWriteExclusive32(Dynarmic::A64::VAddr vaddr, std::uint32_t v, std::uint32_t e) override { return WriteExclusiveScalar(vaddr, v, e); }
    bool MemoryWriteExclusive64(Dynarmic::A64::VAddr vaddr, std::uint64_t v, std::uint64_t e) override { return WriteExclusiveScalar(vaddr, v, e); }
    bool MemoryWriteExclusive128(Dynarmic::A64::VAddr vaddr,
                                 Dynarmic::A64::Vector value,
                                 Dynarmic::A64::Vector expected) override;

    void InterpreterFallback(Dynarmic::A64::VAddr pc, std::size_t num_instructions) override;
    void CallSVC(std::uint32_t swinum) override;
    void ExceptionRaised(Dynarmic::A64::VAddr pc, Dynarmic::A64::Exception exception) override;
    void InstructionCacheOperationRaised(Dynarmic::A64::InstructionCacheOperation op,
                                         Dynarmic::A64::VAddr value) override;
    void InstructionSynchronizationBarrierRaised() override;

    void AddTicks(std::uint64_t ticks) override;
    std::uint64_t GetTicksRemaining() override { return ticks_remaining_; }
    std::uint64_t GetCNTPCT() override;

    [[nodiscard]] bool returned_cleanly() const noexcept { return returned_cleanly_; }
    [[nodiscard]] bool exited_via_svc() const noexcept { return exited_via_svc_; }
    [[nodiscard]] bool thread_exited() const noexcept { return thread_exited_; }
    [[nodiscard]] bool cancelled() const noexcept { return cancelled_.load(std::memory_order_acquire); }
    [[nodiscard]] bool timed_out() const noexcept { return timed_out_.load(std::memory_order_acquire); }
    [[nodiscard]] std::uint64_t thread_exit_retval() const noexcept { return thread_exit_retval_; }
    [[nodiscard]] std::uint64_t svc_exit_code() const noexcept { return svc_exit_code_; }
    [[nodiscard]] std::uint64_t ticks_remaining() const noexcept { return ticks_remaining_; }
    [[nodiscard]] std::uint64_t ticks_executed() const noexcept { return ticks_executed_; }
    [[nodiscard]] std::uint64_t thunk_calls() const noexcept { return thunk_calls_; }
    [[nodiscard]] std::uint64_t svc_calls() const noexcept { return svc_calls_; }
    [[nodiscard]] const std::string& fault_message() const noexcept { return fault_message_; }
    [[nodiscard]] const std::string& last_trapped_symbol() const noexcept { return last_trapped_symbol_; }

private:
    template <typename T>
    T ReadVal(Dynarmic::A64::VAddr vaddr) {
        if (!IsCommitted(vaddr, sizeof(T))) {
            ReportMemoryFault("read", sizeof(T), vaddr);
            return T{};
        }
        T val{};
        std::memcpy(&val, reinterpret_cast<const void*>(vaddr), sizeof(T));
        return val;
    }

    template <typename T>
    void WriteVal(Dynarmic::A64::VAddr vaddr, T value) {
        if (!HasAccess(vaddr, sizeof(T), mem::Prot::Write)) {
            ReportMemoryFault("write", sizeof(T), vaddr);
            return;
        }
        std::memcpy(reinterpret_cast<void*>(vaddr), &value, sizeof(T));
    }

    template <typename T>
    bool WriteExclusiveScalar(Dynarmic::A64::VAddr vaddr, T value, T expected) {
        if (!HasAccess(vaddr, sizeof(T), mem::Prot::Write)) {
            ReportMemoryFault("exclusive-write", sizeof(T), vaddr);
            return false;
        }
        return detail::AtomicCasScalar(vaddr, value, expected);
    }

    void CheckDirectIrPromotion() noexcept {
        if (!using_shared_cache() || !jit_ || promote_direct_ir_.load(std::memory_order_relaxed)) return;
        if (external_promote_ && external_promote_->load(std::memory_order_acquire)) {
            RequestPromoteDirectIr();
            return;
        }
        if (!adaptive_budget_ || !adaptive_slot_flag_) return;
        if (deferred_primary_flag_ && deferred_primary_flag_->load(std::memory_order_acquire)) return;
        if (background_utility_flag_ && background_utility_flag_->load(std::memory_order_relaxed)) return;
        if (in_world_active_flag_ && !in_world_active_flag_->load(std::memory_order_acquire)) return;
        if (adaptive_suppressed_flag_ && adaptive_suppressed_flag_->load(std::memory_order_acquire)) return;
        const bool in_loading = loading_phase_flag_ && loading_phase_flag_->load(std::memory_order_acquire);
        if (in_loading || adaptive_slot_flag_->load(std::memory_order_acquire)) return;
        const std::uint32_t max_adaptive = ResolveAdaptiveDirectIrCap();
        const std::uint32_t cur_snapshot = adaptive_budget_->load(std::memory_order_relaxed);
        if (cur_snapshot >= max_adaptive) return;
        const auto stats = jit_->GetCacheStatistics();
        if (!ShouldPromoteAdaptiveDirectIrWithCap(
                in_loading, false, cur_snapshot, max_adaptive, stats.available,
                stats.baseline_reclaimed_segments, stats.compiled_blocks)) {
            return;
        }
        const auto now_ms = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
        if (!IsPostHudAdaptiveCooldownElapsed(hud_reached_ms_, now_ms)) return;
        if (last_adaptive_promote_ms_ && !IsAdaptivePromoteStaggerReady(*last_adaptive_promote_ms_, now_ms)) return;
        if (TryClaimAdaptiveDirectIrSlot(*adaptive_budget_, *adaptive_slot_flag_, loading_phase_flag_,
                                         max_adaptive, in_world_active_flag_, adaptive_suppressed_flag_)) {
            if (last_adaptive_promote_ms_) last_adaptive_promote_ms_->store(now_ms, std::memory_order_release);
            RequestPromoteDirectIr();
        }
    }

    void MaybeTriggerDirectIrDrip(bool immediate_burst) noexcept {
        if (!idle_drip_flag_ || !post_hud_flag_ || !post_hud_flag_->load(std::memory_order_relaxed)) return;
        if (!immediate_burst && swap_self_driven_ && swap_self_driven_->load(std::memory_order_relaxed)) return;
        if (prewarm_total_ > 0U && prewarm_cursor_ &&
            prewarm_cursor_->load(std::memory_order_relaxed) >= prewarm_total_) {
            prewarm_total_ = 0U;
        }
        const bool need_burst =
#ifdef NEMC_HAS_SHARED_CODE_CACHE
            (jit_ && jit_->HasPendingBurstPromotions());
#else
            false;
#endif
        if (need_burst && immediate_burst) {
            last_idle_drip_ = std::chrono::steady_clock::now();
            idle_drip_flag_->store(true, std::memory_order_release);
            if (jit_) jit_->HaltExecution(Dynarmic::HaltReason::UserDefined4);
            return;
        }
        if (need_burst || prewarm_total_ > 0U) {
            const auto now = std::chrono::steady_clock::now();
            if (last_idle_drip_ == std::chrono::steady_clock::time_point{} ||
                now - last_idle_drip_ >= std::chrono::milliseconds(16)) {
                last_idle_drip_ = now;
                idle_drip_flag_->store(true, std::memory_order_release);
                if (jit_) jit_->HaltExecution(Dynarmic::HaltReason::UserDefined4);
            }
        }
    }

    void ReportMemoryFault(const char* op, std::size_t width, Dynarmic::A64::VAddr vaddr);
    void DispatchThunk(Dynarmic::A64::VAddr pc, ThunkId id, bool advance_pc);
    void HandleHltThunk(Dynarmic::A64::VAddr pc, ThunkId id);
    void UpdateGlShadowTls(bool bind) noexcept;
    void SnapshotThunkArgs(GuestAddr pc, thunk::GuestCpuState& st, bool include_fp, std::uint8_t arg_count) const;
    void SnapshotState(GuestAddr pc, thunk::GuestCpuState& st) const;
    void ApplyState(const thunk::GuestCpuState& st);
    void RecordFault(const std::string& msg,
                     Dynarmic::HaltReason hr = Dynarmic::HaltReason::UserDefined2);

    mem::FastmemArena& arena_;
    thunk::ThunkTable& thunks_;
    LinuxSyscallDispatcher& syscalls_;
    GuestAddr sentinel_va_ = 0;
    GuestAddr stub_pool_base_ = 0;
    GuestAddr stub_pool_end_ = 0;
    std::uint64_t& tpidr_el0_;
    std::uint64_t& tpidrro_el0_;
    std::uint64_t guest_tid_ = kVirtualGuestTid;
    const std::atomic<bool>* global_stop_ = nullptr;
    const std::atomic<bool>* thread_stop_ = nullptr;
    const std::atomic<const IAddressSymbolizer*>* symbolizer_ = nullptr;
    bool trace_thunks_ = false;
    GuestAddr gl_shadow_guest_va_ = 0;
    std::atomic<GuestAddr>* active_gl_tls_ = nullptr;
    const thunk::IGraphicsBackend* graphics_backend_ = nullptr;
    detail::FaultReportSink* fault_sink_ = nullptr;
    const detail::CodeInvalidationSink* code_invalidation_sink_ = nullptr;
    detail::IcacheInvalidationCoalescer icache_coalescer_{};
    ThunkId egl_make_current_id_ = 0;
    ThunkId egl_release_thread_id_ = 0;
    ThunkId egl_swap_buffers_id_ = 0;
    Dynarmic::A64::Jit* jit_ = nullptr;
    thunk::GuestCpuState scratch_state_{};

    std::uint64_t ticks_remaining_ = 0;
    std::uint64_t ticks_executed_ = 0;
    std::uint64_t thunk_calls_ = 0;
    std::uint64_t svc_calls_ = 0;
    std::uint32_t tick_check_counter_ = 0;
    bool has_deadline_ = false;
    std::chrono::steady_clock::time_point deadline_{};
    bool returned_cleanly_ = false;
    bool exited_via_svc_ = false;
    bool thread_exited_ = false;
    std::atomic<bool> using_shared_cache_{false};
    std::atomic<bool> promote_direct_ir_{false};
    const std::atomic<bool>* external_promote_ = nullptr;
    const std::atomic<bool>* external_reopt_ = nullptr;
    std::atomic<bool>* idle_drip_flag_ = nullptr;
    const std::atomic<bool>* post_hud_flag_ = nullptr;
    const std::atomic<std::size_t>* prewarm_cursor_ = nullptr;
    std::size_t prewarm_total_ = 0U;
    std::atomic<bool>* swap_self_driven_ = nullptr;
    std::chrono::steady_clock::time_point last_idle_drip_{};
    std::atomic<std::uint32_t>* adaptive_budget_ = nullptr;
    std::atomic<bool>* adaptive_slot_flag_ = nullptr;
    const std::atomic<bool>* loading_phase_flag_ = nullptr;
    const std::atomic<bool>* background_utility_flag_ = nullptr;
    std::atomic<std::uint64_t>* last_adaptive_promote_ms_ = nullptr;
    std::atomic<bool>* deferred_primary_flag_ = nullptr;
    const std::atomic<std::uint64_t>* hud_reached_ms_ = nullptr;
    const std::atomic<bool>* in_world_active_flag_ = nullptr;
    const std::atomic<bool>* external_demote_ = nullptr;
    const std::atomic<bool>* adaptive_suppressed_flag_ = nullptr;
    std::atomic<bool> cancelled_{false};
    std::atomic<bool> timed_out_{false};
    std::uint64_t thread_exit_retval_ = 0;
    std::uint64_t svc_exit_code_ = 0;
    GuestAddr last_fault_va_ = 0;
    std::string fault_message_;
    std::string last_trapped_symbol_;
};

} // namespace nemc::jit

#endif // NEMC_HAS_DYNARMIC
