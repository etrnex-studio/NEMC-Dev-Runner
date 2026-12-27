// SPDX-License-Identifier: Apache-2.0
// Implements FastmemCallbacks for live Dynarmic A64 memory, atomic CAS, V0-V31 sync, and HLT/SVC.
// Enforces cooperative stop tokens and wall-clock watchdogs across multi-threaded Guest workers.
#include "jit/dynarmic/dynarmic_callbacks.hpp"
#include "jit/dynarmic/dynarmic_cas.hpp"
#include "jit/dynarmic/dynarmic_fastmem_veh.hpp"
#include "jit/dynarmic/dynarmic_fault_diag.hpp"
#include "jit/dynarmic/pool/fault_report_writer.hpp"
#include "nemc/common/host_thread_qos.hpp"
#include "nemc/common/log.hpp"
#include "nemc/thunk/gl_shadow_state.hpp"
#include "nemc/thunk/graphics_backend.hpp"

#ifdef NEMC_HAS_DYNARMIC

#include <algorithm>
#include <cstring>
#include <sstream>

namespace nemc::jit {

FastmemCallbacks::FastmemCallbacks(mem::FastmemArena& arena,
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
                                   GuestAddr gl_shadow_guest_va,
                                   std::atomic<GuestAddr>* active_gl_tls,
                                   const thunk::IGraphicsBackend* graphics_backend,
                                   detail::FaultReportSink* fault_sink,
                                   const detail::CodeInvalidationSink* code_invalidation_sink)
    : arena_(arena), thunks_(thunks), syscalls_(syscalls), sentinel_va_(sentinel_va),
      tpidr_el0_(tpidr_el0), tpidrro_el0_(tpidrro_el0), guest_tid_(guest_tid),
      global_stop_(global_stop), thread_stop_(thread_stop), symbolizer_(symbolizer),
      trace_thunks_(trace_thunks), gl_shadow_guest_va_(gl_shadow_guest_va),
      active_gl_tls_(active_gl_tls), graphics_backend_(graphics_backend), fault_sink_(fault_sink),
      code_invalidation_sink_(code_invalidation_sink),
      egl_make_current_id_(thunks_.FindThunkId("eglMakeCurrent")),
      egl_release_thread_id_(thunks_.FindThunkId("eglReleaseThread")),
      egl_swap_buffers_id_(thunks_.FindThunkId("eglSwapBuffers")) {
    if (thunks_.is_sealed()) {
        if (const auto* first = thunks_.Lookup(1); first && first->stub_addr != 0) {
            stub_pool_base_ = first->stub_addr;
            stub_pool_end_ = stub_pool_base_ +
                             static_cast<std::uint64_t>(thunks_.FunctionStubCount()) * thunk::ThunkTable::kStubStride;
        }
    }
}

void FastmemCallbacks::ResetCallState(std::uint64_t max_ticks, std::uint64_t timeout_ms) {
    ticks_remaining_ = max_ticks; ticks_executed_ = 0; thunk_calls_ = 0; svc_calls_ = 0; tick_check_counter_ = 0;
    has_deadline_ = (timeout_ms > 0);
    if (has_deadline_) deadline_ = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    returned_cleanly_ = false; exited_via_svc_ = false; thread_exited_ = false;
    promote_direct_ir_.store(false, std::memory_order_release);
    cancelled_.store(false, std::memory_order_release);
    timed_out_.store(false, std::memory_order_release);
    thread_exit_retval_ = 0; svc_exit_code_ = 0; last_fault_va_ = 0;
    icache_coalescer_.Reset();
    fault_message_.clear(); last_trapped_symbol_.clear();
}

void FastmemCallbacks::AccumulateChildStats(std::uint64_t ticks,
                                            std::uint64_t thunks,
                                            std::uint64_t svcs) noexcept {
    ticks_executed_ += ticks;
    thunk_calls_ += thunks;
    svc_calls_ += svcs;
    ticks_remaining_ = (ticks >= ticks_remaining_) ? 0 : (ticks_remaining_ - ticks);
}

void FastmemCallbacks::MarkThreadExited(std::uint64_t retval) noexcept {
    thread_exited_ = true;
    thread_exit_retval_ = retval;
    if (jit_) jit_->HaltExecution(Dynarmic::HaltReason::UserDefined1);
}

bool FastmemCallbacks::HasAccess(Dynarmic::A64::VAddr vaddr,
                                 std::size_t size,
                                 mem::Prot required_prot) const noexcept {
    if (size == 0) return false;
    if (mem::HasProt(required_prot, mem::Prot::Write)) {
        return arena_.IsWritable(vaddr, size);
    }
    return arena_.IsCommitted(vaddr, size);
}

bool FastmemCallbacks::IsCommitted(Dynarmic::A64::VAddr vaddr, std::size_t size) const noexcept {
    return HasAccess(vaddr, size, mem::Prot::Read);
}

std::optional<std::uint32_t> FastmemCallbacks::MemoryReadCode(Dynarmic::A64::VAddr vaddr) {
    if (!IsCommitted(vaddr, 4)) return std::nullopt;
    std::uint32_t insn = 0;
    std::memcpy(&insn, reinterpret_cast<const void*>(vaddr), 4);
    return insn;
}

bool FastmemCallbacks::MemoryWriteExclusive128(Dynarmic::A64::VAddr vaddr,
                                               Dynarmic::A64::Vector value,
                                               Dynarmic::A64::Vector expected) {
    if (!HasAccess(vaddr, sizeof(Dynarmic::A64::Vector), mem::Prot::Write)) {
        ReportMemoryFault("exclusive-write", sizeof(Dynarmic::A64::Vector), vaddr);
        return false;
    }
    return detail::AtomicCas128(vaddr, value, expected);
}

void FastmemCallbacks::InterpreterFallback(Dynarmic::A64::VAddr pc, std::size_t num_instructions) {
    if (!jit_) return;
    if (IsCommitted(pc, 4)) {
        std::uint32_t insn = 0;
        std::memcpy(&insn, reinterpret_cast<const void*>(pc), 4);
        if ((insn & 0xFFE0001FU) == thunk::ThunkTable::kArm64HltBase) {
            HandleHltThunk(pc, static_cast<ThunkId>((insn >> 5) & 0xFFFFU));
            return;
        }
    }
    std::ostringstream oss;
    const IAddressSymbolizer* sym = symbolizer_ ? symbolizer_->load(std::memory_order_acquire) : nullptr;
    oss << "Unsupported AArch64 instruction fallback (count=" << num_instructions << ")";
    if (IsCommitted(pc, 4)) {
        std::uint32_t insn = 0;
        std::memcpy(&insn, reinterpret_cast<const void*>(pc), 4);
        oss << " insn=0x" << std::hex << insn;
    }
    oss << " at " << detail::FormatFaultRegs(sym, pc, jit_->GetSP(), jit_->GetRegisters(), &arena_);
    RecordFault(oss.str());
}

void FastmemCallbacks::CallSVC(std::uint32_t swinum) {
    if (!jit_) return;
    if ((swinum & 0x8000U) != 0U) {
        DispatchThunk(0, static_cast<ThunkId>(swinum & 0x7FFFU), false);
        return;
    }
    ++svc_calls_;
    SnapshotState(jit_->GetPC(), scratch_state_);
    const SyscallOutcome res = syscalls_.Dispatch(swinum, scratch_state_, guest_tid_);
    ApplyState(scratch_state_);
    if (res.should_halt) {
        exited_via_svc_ = res.clean_exit;
        svc_exit_code_ = res.exit_code;
        if (!res.clean_exit) {
            RecordFault(res.note);
        } else {
            jit_->HaltExecution(Dynarmic::HaltReason::UserDefined1);
        }
    }
}

void FastmemCallbacks::ExceptionRaised(Dynarmic::A64::VAddr pc, Dynarmic::A64::Exception exception) {
    if (!jit_) return;
    using Dynarmic::A64::Exception;

    if (exception == Exception::UnallocatedEncoding || exception == Exception::Breakpoint) {
        if (pc == sentinel_va_ && sentinel_va_ != 0) {
            HandleHltThunk(pc, 0);
            return;
        }
        if (pc >= stub_pool_base_ && pc < stub_pool_end_ &&
            ((pc - stub_pool_base_) & (thunk::ThunkTable::kStubStride - 1ULL)) == 0ULL) {
            const auto id = static_cast<ThunkId>(((pc - stub_pool_base_) >> 3) + 1ULL);
            HandleHltThunk(pc, id);
            return;
        }
        if (IsCommitted(pc, 4)) {
            std::uint32_t insn = 0;
            std::memcpy(&insn, reinterpret_cast<const void*>(pc), 4);
            if ((insn & 0xFFE0001FU) == thunk::ThunkTable::kArm64HltBase) {
                HandleHltThunk(pc, static_cast<ThunkId>((insn >> 5) & 0xFFFFU));
                return;
            }
        }
    }

    if (exception == Exception::Yield || exception == Exception::WaitForEvent ||
        exception == Exception::WaitForInterrupt || exception == Exception::SendEvent ||
        exception == Exception::SendEventLocal) {
        return;
    }

    std::ostringstream oss;
    const IAddressSymbolizer* sym = symbolizer_ ? symbolizer_->load(std::memory_order_acquire) : nullptr;
    oss << "Guest exception " << detail::ExceptionName(exception);
    if (IsCommitted(pc, 4)) {
        std::uint32_t insn = 0;
        std::memcpy(&insn, reinterpret_cast<const void*>(pc), 4);
        oss << " insn=0x" << std::hex << insn;
    }
    oss << " at " << detail::FormatFaultRegs(sym, pc, jit_->GetSP(), jit_->GetRegisters(), &arena_);
    RecordFault(oss.str());
}

void FastmemCallbacks::InstructionCacheOperationRaised(Dynarmic::A64::InstructionCacheOperation op,
                                                       Dynarmic::A64::VAddr value) {
    icache_coalescer_.OnInstructionCacheOp(op, value, code_invalidation_sink_);
}

void FastmemCallbacks::InstructionSynchronizationBarrierRaised() {
    icache_coalescer_.Flush(code_invalidation_sink_);
}

void FastmemCallbacks::AddTicks(std::uint64_t ticks) {
    ticks_executed_ += ticks;
    ticks_remaining_ = (ticks >= ticks_remaining_) ? 0 : (ticks_remaining_ - ticks);
    if ((global_stop_ && global_stop_->load(std::memory_order_relaxed)) ||
        (thread_stop_ && thread_stop_->load(std::memory_order_relaxed))) {
        cancelled_.store(true, std::memory_order_release);
        ticks_remaining_ = 0;
        if (jit_) jit_->HaltExecution(Dynarmic::HaltReason::UserDefined2);
        return;
    }
    if ((++tick_check_counter_ & 0xFFFU) == 0U) {
        if (has_deadline_ && std::chrono::steady_clock::now() >= deadline_) {
            timed_out_.store(true, std::memory_order_release);
            ticks_remaining_ = 0;
            if (jit_) jit_->HaltExecution(Dynarmic::HaltReason::UserDefined2);
            return;
        }
        if (using_shared_cache_) CheckDirectIrPromotion();
        else if (external_reopt_ && external_reopt_->load(std::memory_order_acquire)) {
            if (jit_) jit_->HaltExecution(Dynarmic::HaltReason::UserDefined4);
        } else if (idle_drip_flag_ && post_hud_flag_ && post_hud_flag_->load(std::memory_order_relaxed)) {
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
    }
}

std::uint64_t FastmemCallbacks::GetCNTPCT() {
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
}

void FastmemCallbacks::ReportMemoryFault(const char* op, std::size_t width, Dynarmic::A64::VAddr vaddr) {
    last_fault_va_ = vaddr;
    std::ostringstream oss;
    oss << "Invalid guest memory " << op << " (" << width << "B) at VA=0x" << std::hex << vaddr;
    if (jit_) {
        const IAddressSymbolizer* sym = symbolizer_ ? symbolizer_->load(std::memory_order_acquire) : nullptr;
        oss << " from " << detail::FormatFaultRegs(sym, jit_->GetPC(), jit_->GetSP(), jit_->GetRegisters(), &arena_);
    }
    RecordFault(oss.str(), Dynarmic::HaltReason::MemoryAbort);
}

void FastmemCallbacks::HandleHltThunk(Dynarmic::A64::VAddr pc, ThunkId id) {
    DispatchThunk(pc, id, true);
}

void FastmemCallbacks::UpdateGlShadowTls(bool bind) noexcept {
    if (gl_shadow_guest_va_ == 0 || !active_gl_tls_) return;
    if (bind) {
        const GuestAddr prev = active_gl_tls_->exchange(tpidr_el0_, std::memory_order_acq_rel);
        if (prev != 0 && prev != tpidr_el0_ && arena_.IsWritable(prev + thunk::kGlShadowTlsOffset, 8)) {
            const std::uint64_t zero = 0;
            (void)arena_.WriteBytes(prev + thunk::kGlShadowTlsOffset, &zero, 8);
        }
        if (tpidr_el0_ != 0 && arena_.IsWritable(tpidr_el0_ + thunk::kGlShadowTlsOffset, 8)) {
            (void)arena_.WriteBytes(tpidr_el0_ + thunk::kGlShadowTlsOffset, &gl_shadow_guest_va_, 8);
        }
        (void)ApplyCurrentThreadQos(ThreadQosTier::CriticalLatency);
        RequestPromoteDirectIr();
    } else {
        GuestAddr expected = tpidr_el0_;
        if (active_gl_tls_->compare_exchange_strong(expected, 0ULL, std::memory_order_acq_rel)) {
            if (tpidr_el0_ != 0 && arena_.IsWritable(tpidr_el0_ + thunk::kGlShadowTlsOffset, 8)) {
                const std::uint64_t zero = 0;
                (void)arena_.WriteBytes(tpidr_el0_ + thunk::kGlShadowTlsOffset, &zero, 8);
            }
        }
    }
}

void FastmemCallbacks::DispatchThunk(Dynarmic::A64::VAddr pc, ThunkId id, bool advance_pc) {
    if (!fault_message_.empty()) { jit_->HaltExecution(Dynarmic::HaltReason::MemoryAbort); return; }
    if (id == 0) {
        icache_coalescer_.Flush(code_invalidation_sink_);
        returned_cleanly_ = true;
        jit_->HaltExecution(Dynarmic::HaltReason::UserDefined1);
        return;
    }
    ++thunk_calls_;
    if (using_shared_cache_) {
        if (external_promote_ && external_promote_->load(std::memory_order_relaxed)) RequestPromoteDirectIr();
        else if ((thunk_calls_ & 0xFFFU) == 0U) CheckDirectIrPromotion();
    } else if (external_reopt_ && external_reopt_->load(std::memory_order_relaxed)) {
        jit_->HaltExecution(Dynarmic::HaltReason::UserDefined4);
    } else if (id == egl_swap_buffers_id_ && id != 0) {
        if (swap_self_driven_) swap_self_driven_->store(true, std::memory_order_relaxed);
        if (idle_drip_flag_ && post_hud_flag_ && post_hud_flag_->load(std::memory_order_relaxed)) {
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
            if (need_burst) {
                idle_drip_flag_->store(true, std::memory_order_release);
                jit_->HaltExecution(Dynarmic::HaltReason::UserDefined4);
            } else if (prewarm_total_ > 0U) {
                const auto now = std::chrono::steady_clock::now();
                if (last_idle_drip_ == std::chrono::steady_clock::time_point{} ||
                    now - last_idle_drip_ >= std::chrono::milliseconds(16)) {
                    last_idle_drip_ = now;
                    idle_drip_flag_->store(true, std::memory_order_release);
                    jit_->HaltExecution(Dynarmic::HaltReason::UserDefined4);
                }
            }
        }
    }
    if (trace_thunks_) {
        if (const auto* desc = thunks_.Lookup(id)) log::Info("ThunkTrace", desc->library + "!" + desc->symbol);
    }
    const thunk::FastThunkSlot* slot = thunks_.LookupFastSlot(id);
    const bool uses_fp = slot ? slot->uses_fp : thunks_.ThunkUsesFp(id);
    const std::uint8_t arg_count = slot ? slot->arg_count : static_cast<std::uint8_t>(9);
    SnapshotThunkArgs(pc, scratch_state_, uses_fp, arg_count);
    const std::uint64_t orig_x1 = scratch_state_.x[1];
    const auto orig_v0 = uses_fp ? scratch_state_.v[0] : std::array<std::uint64_t, 2>{0, 0};
    const std::uint64_t orig_sp = scratch_state_.sp;
    const bool egl_bind_ctx = (id == egl_make_current_id_) && (scratch_state_.x[3] != 0ULL && scratch_state_.x[1] != 0ULL);
    bool ok = false;
    if (slot) {
        if (!slot->is_trap && slot->fn) { slot->fn(slot->user, scratch_state_); ok = true; }
    } else {
        ok = thunks_.Dispatch(id, scratch_state_);
    }
    if (id == egl_make_current_id_ && id != 0 && scratch_state_.x[0] != 0ULL) {
        if (egl_bind_ctx) {
            if (!graphics_backend_ || graphics_backend_->IsPrimaryLiveContextOnCurrentThread()) {
                UpdateGlShadowTls(true);
            }
        } else {
            UpdateGlShadowTls(false);
        }
    } else if (id == egl_release_thread_id_ && id != 0) {
        UpdateGlShadowTls(false);
    }
    jit_->SetRegister(0, scratch_state_.x[0]);
    if (scratch_state_.x[1] != orig_x1) jit_->SetRegister(1, scratch_state_.x[1]);
    if (uses_fp && scratch_state_.v[0] != orig_v0) jit_->SetVector(0, scratch_state_.v[0]);
    if (scratch_state_.sp != orig_sp) jit_->SetSP(scratch_state_.sp);
    tpidr_el0_ = scratch_state_.tpidr_el0;
    tpidrro_el0_ = scratch_state_.tpidr_el0;
    if (thread_exited_) return;
    if ((global_stop_ && global_stop_->load(std::memory_order_relaxed)) ||
        (thread_stop_ && thread_stop_->load(std::memory_order_relaxed))) {
        cancelled_.store(true, std::memory_order_release);
        ticks_remaining_ = 0;
        jit_->HaltExecution(Dynarmic::HaltReason::UserDefined2);
        return;
    }
    if (!ok) {
        const auto* desc = thunks_.Lookup(id);
        last_trapped_symbol_ = desc ? desc->symbol : ("#" + std::to_string(id));
        RecordFault("Unresolved thunk trap: " + last_trapped_symbol_);
        return;
    }
    if (advance_pc) jit_->SetPC(pc + 4);
}

void FastmemCallbacks::SnapshotThunkArgs(GuestAddr pc, thunk::GuestCpuState& st,
                                         bool include_fp, std::uint8_t arg_count) const {
    const std::size_t n = std::min<std::size_t>(arg_count, 9U);
    if (n > 0) {
#ifdef NEMC_HAS_SHARED_CODE_CACHE
        const auto regs = jit_->GetRegisterData();
        std::memcpy(st.x.data(), regs.data(), n * sizeof(std::uint64_t));
#else
        for (std::size_t i = 0; i < n; ++i) st.x[i] = jit_->GetRegister(i);
#endif
    }
    if (n < 2) st.x[1] = 0;
    if (include_fp) {
        for (std::size_t i = 0; i < 8; ++i) st.v[i] = jit_->GetVector(i);
    }
    st.sp = jit_->GetSP();
    st.pc = pc;
    st.tpidr_el0 = tpidr_el0_;
}

void FastmemCallbacks::SnapshotState(GuestAddr pc, thunk::GuestCpuState& st) const {
    st.x = jit_->GetRegisters();
    for (std::size_t i = 0; i < 8; ++i) st.v[i] = jit_->GetVector(i);
    st.sp = jit_->GetSP(); st.pc = pc; st.tpidr_el0 = tpidr_el0_;
}

void FastmemCallbacks::ApplyState(const thunk::GuestCpuState& st) {
    jit_->SetRegisters(st.x);
    for (std::size_t i = 0; i < 8; ++i) jit_->SetVector(i, st.v[i]);
    jit_->SetSP(st.sp); tpidr_el0_ = st.tpidr_el0; tpidrro_el0_ = st.tpidr_el0;
}

void FastmemCallbacks::RecordFault(const std::string& msg, Dynarmic::HaltReason hr) {
    if (fault_message_.empty()) {
        fault_message_ = msg;
        log::Warn("GuestFault", "TID=" + std::to_string(guest_tid_) + " " + msg);
        if (fault_sink_) {
            detail::FaultReportPayload report{};
            report.guest_tid = guest_tid_;
            report.thread_name = fault_sink_->ResolveThreadName(tpidr_el0_);
            report.fault_va = last_fault_va_;
            report.veh = detail::FastmemVehRegistry::Instance().Snapshot(fault_sink_->fastmem_enabled());
            report.message = msg;
            if (jit_ && msg.find("PC=") == std::string::npos) {
                const IAddressSymbolizer* sym = symbolizer_ ? symbolizer_->load(std::memory_order_acquire) : nullptr;
                report.regs_and_bt = detail::FormatFaultRegs(sym, jit_->GetPC(), jit_->GetSP(), jit_->GetRegisters(), &arena_);
            }
            (void)fault_sink_->WriteOnce(report);
        }
    }
    if (jit_) jit_->HaltExecution(hr);
}

} // namespace nemc::jit

#endif // NEMC_HAS_DYNARMIC
