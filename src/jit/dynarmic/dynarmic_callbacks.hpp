// SPDX-License-Identifier: Apache-2.0
// Private L3 Dynarmic A64 UserCallbacks implementation backed by FastmemArena.
// Enforces W^X/committed bounds checks, atomic exclusive CAS, V0-V31 sync, HLT thunks, and SVC.
#pragma once

#include <cstdint>

namespace nemc::jit {

inline constexpr std::uint32_t kMaxAdaptiveDirectIrThreads = 2U;
inline constexpr std::uint64_t kAdaptiveReclaimedSegmentsThreshold = 2ULL;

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
    void SetUsingSharedCache(bool v) noexcept { using_shared_cache_ = v; }
    [[nodiscard]] bool using_shared_cache() const noexcept { return using_shared_cache_; }
    void RequestPromoteDirectIr() noexcept {
        if (!using_shared_cache_) return;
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
                             std::atomic<bool>* swap_self_driven = nullptr) noexcept {
        external_promote_ = external_promote;
        adaptive_budget_ = adaptive_budget;
        adaptive_slot_flag_ = adaptive_slot_flag;
        external_reopt_ = external_reopt;
        idle_drip_flag_ = idle_drip_flag;
        post_hud_flag_ = post_hud_flag;
        prewarm_cursor_ = prewarm_cursor;
        prewarm_total_ = (prewarm_cursor && prewarm_cursor->load(std::memory_order_relaxed) >= prewarm_total)
                             ? 0U
                             : prewarm_total;
        swap_self_driven_ = swap_self_driven;
    }
    void DisableIdleDrip() noexcept { prewarm_total_ = 0U; }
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
        if (!using_shared_cache_ || !jit_ || promote_direct_ir_.load(std::memory_order_relaxed)) return;
        if (external_promote_ && external_promote_->load(std::memory_order_acquire)) {
            RequestPromoteDirectIr();
            return;
        }
        if (!adaptive_budget_ || !adaptive_slot_flag_ ||
            adaptive_slot_flag_->load(std::memory_order_acquire)) {
            return;
        }
        if (adaptive_budget_->load(std::memory_order_relaxed) >= kMaxAdaptiveDirectIrThreads) return;
        const auto stats = jit_->GetCacheStatistics();
        if (!stats.available || stats.baseline_reclaimed_segments < kAdaptiveReclaimedSegmentsThreshold) return;
        std::uint32_t cur = adaptive_budget_->load(std::memory_order_relaxed);
        while (cur < kMaxAdaptiveDirectIrThreads) {
            if (adaptive_budget_->compare_exchange_weak(
                    cur, cur + 1U, std::memory_order_acq_rel, std::memory_order_relaxed)) {
                adaptive_slot_flag_->store(true, std::memory_order_release);
                RequestPromoteDirectIr();
                return;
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
    bool using_shared_cache_ = false;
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
