// SPDX-License-Identifier: Apache-2.0
// Lock-free Win32 VEH observer and Dynarmic 0-offset 47-bit Fastmem configuration helpers.
// Observes Guest faults without locks/allocations and delegates recovery to Dynarmic SEH.
#pragma once

#include "nemc/jit/cpu_backend.hpp"
#include "nemc/mem/fastmem_arena.hpp"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>

#ifdef NEMC_HAS_DYNARMIC
#include <dynarmic/interface/A64/a64.h>
#include <dynarmic/interface/A64/config.h>
#include <dynarmic/interface/exclusive_monitor.h>
#include <dynarmic/interface/halt_reason.h>
#ifdef NEMC_HAS_SHARED_CODE_CACHE
#include <dynarmic/interface/A64/shared_code_cache.h>
#endif
#endif

#ifdef _WIN32
#include <windows.h>
#endif

namespace nemc::jit::detail {

inline std::uint32_t& CurrentJitVehDepth() noexcept {
    static thread_local std::uint32_t depth = 0;
    return depth;
}

class ScopedJitVehActive {
public:
    ScopedJitVehActive() noexcept { ++CurrentJitVehDepth(); }
    ~ScopedJitVehActive() noexcept { --CurrentJitVehDepth(); }
    ScopedJitVehActive(const ScopedJitVehActive&) = delete;
    ScopedJitVehActive& operator=(const ScopedJitVehActive&) = delete;
};

class FastmemVehRegistry {
public:
    static FastmemVehRegistry& Instance() noexcept {
        static FastmemVehRegistry instance;
        return instance;
    }

    void Acquire(const mem::FastmemArena* arena) noexcept {
        std::lock_guard<std::mutex> lk(install_mu_);
        active_arena_.store(arena, std::memory_order_release);
        ResetStatsLocked();
#ifdef _WIN32
        if (ref_count_ == 0 && veh_handle_ == nullptr) {
            veh_handle_ = ::AddVectoredExceptionHandler(1, &VehHandler);
        }
#endif
        ++ref_count_;
    }

    void Release(const mem::FastmemArena* expected_arena) noexcept {
        std::lock_guard<std::mutex> lk(install_mu_);
        const mem::FastmemArena* cur = expected_arena;
        active_arena_.compare_exchange_strong(cur, nullptr, std::memory_order_acq_rel);
        if (ref_count_ > 0) {
            --ref_count_;
        }
#ifdef _WIN32
        if (ref_count_ == 0 && veh_handle_ != nullptr) {
            ::RemoveVectoredExceptionHandler(veh_handle_);
            veh_handle_ = nullptr;
        }
#endif
    }

    [[nodiscard]] FastmemTelemetry Snapshot(bool direct_fastmem_enabled) const noexcept {
        return FastmemTelemetry{
            .direct_fastmem_enabled = direct_fastmem_enabled,
            .veh_faults_observed = total_faults_.load(std::memory_order_relaxed),
            .veh_arena_faults = arena_faults_.load(std::memory_order_relaxed),
            .veh_write_faults = write_faults_.load(std::memory_order_relaxed),
            .last_veh_fault_va = last_fault_va_.load(std::memory_order_relaxed),
        };
    }

private:
    FastmemVehRegistry() = default;

    void ResetStatsLocked() noexcept {
        total_faults_.store(0, std::memory_order_relaxed);
        arena_faults_.store(0, std::memory_order_relaxed);
        write_faults_.store(0, std::memory_order_relaxed);
        last_fault_va_.store(0, std::memory_order_relaxed);
        last_fault_rip_.store(0, std::memory_order_relaxed);
    }

#ifdef _WIN32
    // Strictly lock-free and allocation-free: never locks mutexes, allocates, or logs.
    // Always returns EXCEPTION_CONTINUE_SEARCH so Dynarmic's RtlAddFunctionTable SEH performs
    // exact register-preserving FakeCall redirection into FastmemCallbacks.
    static LONG CALLBACK VehHandler(PEXCEPTION_POINTERS info) noexcept {
        if (!info || !info->ExceptionRecord ||
            info->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        if (CurrentJitVehDepth() == 0) {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        auto& self = Instance();
        const auto* rec = info->ExceptionRecord;
        const bool is_write = (rec->NumberParameters >= 1) && (rec->ExceptionInformation[0] == 1);
        const GuestAddr fault_va =
            (rec->NumberParameters >= 2) ? static_cast<GuestAddr>(rec->ExceptionInformation[1]) : 0;
        const mem::FastmemArena* arena = self.active_arena_.load(std::memory_order_acquire);
        constexpr GuestAddr kLow47BitLimit = (1ULL << 47);
        const bool in_arena = (arena != nullptr) && arena->IsInReservedRange(fault_va);
        if (in_arena || fault_va < kLow47BitLimit) {
            self.total_faults_.fetch_add(1, std::memory_order_relaxed);
            if (in_arena) {
                self.arena_faults_.fetch_add(1, std::memory_order_relaxed);
            }
            if (is_write) {
                self.write_faults_.fetch_add(1, std::memory_order_relaxed);
            }
            self.last_fault_va_.store(fault_va, std::memory_order_relaxed);
            if (info->ContextRecord) {
                self.last_fault_rip_.store(info->ContextRecord->Rip, std::memory_order_relaxed);
            }
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }
#endif

    std::mutex install_mu_;
    std::size_t ref_count_ = 0;
    void* veh_handle_ = nullptr;
    std::atomic<const mem::FastmemArena*> active_arena_{nullptr};
    std::atomic<std::uint64_t> total_faults_{0};
    std::atomic<std::uint64_t> arena_faults_{0};
    std::atomic<std::uint64_t> write_faults_{0};
    std::atomic<GuestAddr> last_fault_va_{0};
    std::atomic<std::uint64_t> last_fault_rip_{0};
};

#ifdef NEMC_HAS_DYNARMIC
inline Dynarmic::A64::UserConfig BuildDynarmicUserConfig(
    const CpuBackendConfig& cfg,
    Dynarmic::A64::UserCallbacks* callbacks,
    std::size_t processor_id,
    Dynarmic::ExclusiveMonitor* monitor,
    std::uint64_t* tpidr_el0,
    const std::uint64_t* tpidrro_el0,
    std::size_t depth,
    bool is_worker
#ifdef NEMC_HAS_SHARED_CODE_CACHE
    , std::shared_ptr<Dynarmic::A64::SharedCodeCache> shared_cache = {}
    , bool direct_ir = false
    , bool enable_direct_burst_guard = true
#endif
) noexcept {
    Dynarmic::A64::UserConfig uc{};
    uc.callbacks = callbacks;
    uc.processor_id = processor_id;
    uc.global_monitor = monitor;
    uc.tpidr_el0 = tpidr_el0;
    uc.tpidrro_el0 = tpidrro_el0;

    if (cfg.enable_fastmem) {
        // 0-offset direct Fastmem (guest VA == host pointer).
        // 64-bit address-space mode eliminates per-access shift+branch; out-of-bounds VAs trap via HW #PF/#GP -> SEH.
        uc.fastmem_pointer = std::optional<std::uintptr_t>{0};
#ifdef NEMC_HAS_SHARED_CODE_CACHE
        uc.optimize_zero_base_fastmem = true;
#endif
        uc.fastmem_address_space_bits = 64;
        uc.silently_mirror_fastmem = false;
        // Arena has 0 VEH faults in steady operation; disabling fastmem recompilation unlocks
        // PrepareSharedMemoryAddresses (base+disp32 folding & cached SP/FP direct loads/stores).
        uc.recompile_on_fastmem_failure = false;
#if defined(__x86_64__) || defined(_M_X64)
        uc.fastmem_exclusive_access = cfg.enable_fastmem_exclusive_access;
#else
        uc.fastmem_exclusive_access = false;
#endif
        uc.recompile_on_exclusive_fastmem_failure = false;
    } else {
        uc.fastmem_pointer = std::nullopt;
        uc.fastmem_exclusive_access = false;
    }

    uc.enable_cycle_counting = cfg.enable_cycle_counting;
    uc.cntfrq_el0 = 1'000'000'000U; // 1 GHz matches GetCNTPCT() ns clock & inline steady_clock::now
    uc.wall_clock_cntpct = true;
    uc.hook_isb = true; // Flush coalesced IC IVAU ranges cleanly at architectural ISB boundary.
    // Keeping check_halt_on_memory_access=false enables Dynarmic's A64GetSetElimination + DCE pass.
    // Fault recovery still halts cleanly at block exit via HaltReason::MemoryAbort + VEH/SEH.
    uc.check_halt_on_memory_access = false;
#ifdef NEMC_HAS_SHARED_CODE_CACHE
    uc.memory_callbacks_preserve_state = true;
#endif
    uc.define_unpredictable_behaviour = true;
    uc.optimizations = Dynarmic::all_safe_optimizations;
    uc.unsafe_optimizations = false;
    if (cfg.enable_unsafe_fp_optimizations) {
        // Safe for ARM64 Bedrock + pointer-tagged V8: never unfuse FMA.
        uc.unsafe_optimizations = true;
        uc.optimizations |= Dynarmic::OptimizationFlag::Unsafe_InaccurateNaN |
                            Dynarmic::OptimizationFlag::Unsafe_ReducedErrorFP |
                            Dynarmic::OptimizationFlag::Unsafe_IgnoreStandardFPCRValue;
    }
    if (uc.fastmem_exclusive_access) {
        uc.unsafe_optimizations = true;
        uc.optimizations |= Dynarmic::OptimizationFlag::Unsafe_IgnoreGlobalMonitor;
    }

#ifdef NEMC_HAS_SHARED_CODE_CACHE
    if (shared_cache && !direct_ir) {
        uc.enable_baseline_hot_optimization = true;
        uc.shared_code_cache = std::move(shared_cache);
        uc.shared_cache_invalidation_managed = true;
        uc.code_cache_size = (depth == 0) ? (16ULL * 1024 * 1024) : (8ULL * 1024 * 1024);
        uc.baseline_cache_segment_size = (1ULL * 1024 * 1024);
        return uc;
    }
    // Direct-linked private Tier-1 IR mode (RenderThread/MC_SERVER & adaptive compute workers):
    // Detached from SharedCodeCache; Burst-Guard keeps mid-UI block compilations bounded.
    uc.enable_baseline_hot_optimization = false;
    uc.enable_direct_burst_guard = enable_direct_burst_guard;
#endif

    std::uint64_t cache_sz = std::clamp<std::uint64_t>(
        cfg.nested_code_cache_bytes, 8ULL * 1024 * 1024, 16ULL * 1024 * 1024);
    if (depth == 0) {
        if (is_worker) {
            cache_sz = std::clamp<std::uint64_t>(
                cfg.worker_code_cache_bytes, 16ULL * 1024 * 1024, 128ULL * 1024 * 1024);
        } else {
            cache_sz = std::clamp<std::uint64_t>(
                cfg.code_cache_bytes, 16ULL * 1024 * 1024, 128ULL * 1024 * 1024);
        }
    }
    uc.code_cache_size = static_cast<std::size_t>(cache_sz);
    return uc;
}

[[nodiscard]] inline std::unique_ptr<Dynarmic::A64::Jit> CreateDirectIrJitFromSlot(
    const Dynarmic::A64::Jit& old_jit,
    Dynarmic::A64::UserCallbacks* callbacks,
    const CpuBackendConfig& cfg,
    std::size_t processor_id,
    Dynarmic::ExclusiveMonitor* monitor,
    std::uint64_t* tpidr_el0,
    const std::uint64_t* tpidrro_el0,
    std::size_t depth,
    bool enable_direct_burst_guard = true) {
    const auto regs = old_jit.GetRegisters();
    const auto vecs = old_jit.GetVectors();
    const auto sp = old_jit.GetSP(), pc = old_jit.GetPC();
    const auto fpcr = old_jit.GetFpcr(), fpsr = old_jit.GetFpsr(), pstate = old_jit.GetPstate();
    const Dynarmic::A64::UserConfig uc = BuildDynarmicUserConfig(
        cfg, callbacks, processor_id, monitor, tpidr_el0, tpidrro_el0, depth, false
#ifdef NEMC_HAS_SHARED_CODE_CACHE
        , std::shared_ptr<Dynarmic::A64::SharedCodeCache>{}, true, enable_direct_burst_guard
#endif
    );
#ifndef NEMC_HAS_SHARED_CODE_CACHE
    (void)enable_direct_burst_guard;
#endif
    auto fresh = std::make_unique<Dynarmic::A64::Jit>(uc);
    fresh->Reset();
    fresh->ClearExclusiveState();
    fresh->ClearHalt(static_cast<Dynarmic::HaltReason>(0xFFFFFFFFU));
    fresh->SetRegisters(regs);
    fresh->SetVectors(vecs);
    fresh->SetSP(sp);
    fresh->SetPC(pc);
    fresh->SetFpcr(fpcr);
    fresh->SetFpsr(fpsr);
    fresh->SetPstate(pstate);
    return fresh;
}

inline void SwapSlotToDirectIrJit(std::unique_ptr<Dynarmic::A64::Jit>& slot_jit,
                                  Dynarmic::A64::UserCallbacks* callbacks,
                                  const CpuBackendConfig& cfg,
                                  std::size_t processor_id,
                                  Dynarmic::ExclusiveMonitor* monitor,
                                  std::uint64_t* tpidr_el0,
                                  const std::uint64_t* tpidrro_el0,
                                  std::size_t depth,
                                  std::mutex* swap_mu = nullptr,
                                  bool enable_direct_burst_guard = true) {
    if (!slot_jit) return;
    auto fresh = CreateDirectIrJitFromSlot(*slot_jit, callbacks, cfg, processor_id, monitor,
                                           tpidr_el0, tpidrro_el0, depth, enable_direct_burst_guard);
    std::unique_ptr<Dynarmic::A64::Jit> retired;
    if (swap_mu) {
        std::lock_guard<std::mutex> lk(*swap_mu);
        retired = std::move(slot_jit);
        slot_jit = std::move(fresh);
    } else {
        retired = std::move(slot_jit);
        slot_jit = std::move(fresh);
    }
}

#ifdef NEMC_HAS_SHARED_CODE_CACHE
[[nodiscard]] inline std::unique_ptr<Dynarmic::A64::Jit> SwapSlotToSharedCacheJit(
    std::unique_ptr<Dynarmic::A64::Jit>& slot_jit,
    Dynarmic::A64::UserCallbacks* callbacks,
    const CpuBackendConfig& cfg,
    std::size_t processor_id,
    Dynarmic::ExclusiveMonitor* monitor,
    std::uint64_t* tpidr_el0,
    const std::uint64_t* tpidrro_el0,
    std::size_t depth,
    const std::shared_ptr<Dynarmic::A64::SharedCodeCache>& shared_cache,
    std::size_t tier0_code_cache_bytes,
    std::mutex* swap_mu = nullptr) {
    if (!slot_jit || !shared_cache) return nullptr;
    const auto regs = slot_jit->GetRegisters();
    const auto vecs = slot_jit->GetVectors();
    const auto sp = slot_jit->GetSP(), pc = slot_jit->GetPC();
    const auto fpcr = slot_jit->GetFpcr(), fpsr = slot_jit->GetFpsr(), pstate = slot_jit->GetPstate();
    Dynarmic::A64::UserConfig uc = BuildDynarmicUserConfig(
        cfg, callbacks, processor_id, monitor, tpidr_el0, tpidrro_el0, depth, true,
        shared_cache, /*direct_ir=*/false, /*enable_direct_burst_guard=*/true);
    uc.code_cache_size = tier0_code_cache_bytes;
    auto fresh = std::make_unique<Dynarmic::A64::Jit>(uc);
    fresh->Reset();
    fresh->ClearExclusiveState();
    fresh->ClearHalt(static_cast<Dynarmic::HaltReason>(0xFFFFFFFFU));
    fresh->SetRegisters(regs);
    fresh->SetVectors(vecs);
    fresh->SetSP(sp);
    fresh->SetPC(pc);
    fresh->SetFpcr(fpcr);
    fresh->SetFpsr(fpsr);
    fresh->SetPstate(pstate);
    std::unique_ptr<Dynarmic::A64::Jit> retired;
    if (swap_mu) {
        std::lock_guard<std::mutex> lk(*swap_mu);
        retired = std::move(slot_jit);
        slot_jit = std::move(fresh);
    } else {
        retired = std::move(slot_jit);
        slot_jit = std::move(fresh);
    }
    return retired;
}
#endif
#endif

} // namespace nemc::jit::detail
