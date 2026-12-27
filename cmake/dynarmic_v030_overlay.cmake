# SPDX-License-Identifier: Apache-2.0
# Dynarmic v0.3.0 x64 crash-fix, Adaptive Burst-Guard, and S1 Phase 1 overlay (idempotent):
# Hunk 16: Windows SEH RIP=0 & end() deref fixes + SharedCodeCache::DisableShutdownPersistence().
# Hunk 17: Post-HUD Adaptive Burst-Guard (2-insn counter on burst blocks only + selective promotion)
#          + real heat-ranked SnapshotHotLocations() (RSB + FDT/PIC + promotion + fan-in + early seq).
# Hunk 18: 2-Way Set-Associative FDT (512 KiB, 16k sets x 2 ways, 32 B/set).
# Hunk 19: Data-driven Per-Site 2-Way Bimorphic PIC + Site-Local Megamorphic jmp rax (W^X/SEH-safe).
# Hunk 20: Inline calibrated Invariant-TSC rdtsc for EmitA64GetCNTPCT + PrepareSharedDispatch unblock.
# Hunk 21: SharedCodeCache burst un-starvation (admission_limit=worker_count*1024 + dynamic NORMAL-ceiling EcoQoS relief).
# Hunk 22: Fast LDXR under Unsafe_IgnoreGlobalMonitor (skip unused Bucket hash/load + Tier-0 STXR parity).
# Hunk 23: Native ARMv8.1 LSE Atomics (CAS/CASB/CASH/CASP/SWP/LDADD/LDCLR/LDEOR/LDSET/LDSMAX/LDSMIN/LDUMAX/LDUMIN + ST* aliases).
# Hunk 24: Batch SharedCodeCache::RegisterIncoming() during Compile() into final publication lock.

function(nemc_apply_dynarmic_v030_overlay dynarmic_src_dir)
    # ---------- Hunk 16.1: Windows SEH RIP=0 & non-AV guard (applies to all Dynarmic x64 builds) ----------
    set(_ehw_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/exception_handler_windows.cpp")
    if(EXISTS "${_ehw_file}")
        file(READ "${_ehw_file}" _ehw_txt)
        string(REPLACE "\r\n" "\n" _ehw_norm "${_ehw_txt}")
        if(NOT _ehw_norm MATCHES "NEMC_OVERLAY_HUNK16_SEH_SAFE")
            set(_ehw_old [=[        code.align(16);
        const u8* exception_handler_with_cb = code.getCurr<u8*>();
        // Our 3rd argument is a PCONTEXT.

        // If not within our codeblock, ignore this exception.
        code.mov(code.rax, Safe::Negate(mcl::bit_cast<u64>(code.getCode())));
        code.add(code.rax, code.qword[code.ABI_PARAM3 + Xbyak::RegExp(offsetof(CONTEXT, Rip))]);
        code.cmp(code.rax, static_cast<u32>(code.GetTotalCodeSize()));
        code.ja(exception_handler_without_cb);

        code.sub(code.rsp, 8);
        code.mov(code.ABI_PARAM1, mcl::bit_cast<u64>(&cb));
        code.mov(code.ABI_PARAM2, code.ABI_PARAM3);
        code.CallLambda(
            [](const std::function<FakeCall(u64)>& cb_, PCONTEXT ctx) {
                FakeCall fc = cb_(ctx->Rip);

                if (fc.ret_rip) {
                    ctx->Rsp -= sizeof(u64);
                    *mcl::bit_cast<u64*>(ctx->Rsp) = fc.ret_rip;
                }
                ctx->Rip = fc.call_rip;
            });
        code.add(code.rsp, 8);
        code.mov(code.eax, static_cast<u32>(ExceptionContinueExecution));
        code.ret();]=])
            set(_ehw_new [=[        code.align(16);
        const u8* exception_handler_with_cb = code.getCurr<u8*>();
        // NEMC_OVERLAY_HUNK16_SEH_SAFE: ABI_PARAM1=PEXCEPTION_RECORD, ABI_PARAM3=PCONTEXT.
        // Only intercept live ACCESS_VIOLATION faults; never unwind-intercept or jump to RIP=0.
        code.cmp(code.dword[code.ABI_PARAM1 + Xbyak::RegExp(offsetof(EXCEPTION_RECORD, ExceptionCode))],
                 static_cast<u32>(EXCEPTION_ACCESS_VIOLATION));
        code.jne(exception_handler_without_cb);
        code.test(code.dword[code.ABI_PARAM1 + Xbyak::RegExp(offsetof(EXCEPTION_RECORD, ExceptionFlags))],
                  static_cast<u32>(0x66u));
        code.jnz(exception_handler_without_cb);

        // If not within our codeblock, ignore this exception.
        code.mov(code.rax, Safe::Negate(mcl::bit_cast<u64>(code.getCode())));
        code.add(code.rax, code.qword[code.ABI_PARAM3 + Xbyak::RegExp(offsetof(CONTEXT, Rip))]);
        code.cmp(code.rax, static_cast<u32>(code.GetTotalCodeSize()));
        code.jae(exception_handler_without_cb);

        code.sub(code.rsp, 40);
        code.mov(code.ABI_PARAM1, mcl::bit_cast<u64>(&cb));
        code.mov(code.ABI_PARAM2, code.ABI_PARAM3);
        code.CallLambda(
            [](const std::function<FakeCall(u64)>& cb_, PCONTEXT ctx) -> u32 {
                FakeCall fc = cb_(ctx->Rip);
                if (fc.call_rip == 0) {
                    return static_cast<u32>(ExceptionContinueSearch);
                }
                if (fc.ret_rip) {
                    ctx->Rsp -= sizeof(u64);
                    *mcl::bit_cast<u64*>(ctx->Rsp) = fc.ret_rip;
                }
                ctx->Rip = fc.call_rip;
                return static_cast<u32>(ExceptionContinueExecution);
            });
        code.add(code.rsp, 40);
        code.ret();]=])
            string(FIND "${_ehw_norm}" "${_ehw_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 16.1 anchor mismatch in ${_ehw_file}")
            endif()
            string(REPLACE "${_ehw_old}" "${_ehw_new}" _ehw_norm "${_ehw_norm}")
            file(WRITE "${_ehw_file}" "${_ehw_norm}")
            message(STATUS "[NEMC] Dynarmic overlay Hunk 16.1 applied: Windows SEH AV-only & RIP=0 guard")
        endif()
    endif()

    # ---------- Hunk 16.2: Never dereference fastmem_patch_info.end() in Release (NDEBUG) ----------
    set(_emem_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/emit_x64_memory.cpp.inc")
    if(EXISTS "${_emem_file}")
        file(READ "${_emem_file}" _emem_txt)
        string(REPLACE "\r\n" "\n" _emem_norm "${_emem_txt}")
        if(NOT _emem_norm MATCHES "NEMC_OVERLAY_HUNK16_END_SAFE")
            set(_emem_old [=[    if (iter == fastmem_patch_info.end()) {
        fmt::print("dynarmic: Segfault happened within JITted code at rip = {:016x}\n", rip_);
        fmt::print("Segfault wasn't at a fastmem patch location!\n");
        fmt::print("Now dumping code.......\n\n");
        Common::DumpDisassembledX64((void*)(rip_ & ~u64(0xFFF)), 0x1000);
        ASSERT_FALSE("iter != fastmem_patch_info.end()");
    }]=])
            set(_emem_new [=[    if (iter == fastmem_patch_info.end()) {
        // NEMC_OVERLAY_HUNK16_END_SAFE: return FakeCall{0,0} so SEH propagates ExceptionContinueSearch.
        fmt::print("dynarmic: Segfault happened within JITted code at rip = {:016x}\n", rip_);
        fmt::print("Segfault wasn't at a fastmem patch location!\n");
        return FakeCall{0, 0};
    }]=])
            string(FIND "${_emem_norm}" "${_emem_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 16.2 anchor mismatch in ${_emem_file}")
            endif()
            string(REPLACE "${_emem_old}" "${_emem_new}" _emem_norm "${_emem_norm}")
            file(WRITE "${_emem_file}" "${_emem_norm}")
            message(STATUS "[NEMC] Dynarmic overlay Hunk 16.2 applied: FastmemCallback safe end() return")
        endif()
    endif()

    # ---------- Hunk 22.1: Fast LDXR under Unsafe_IgnoreGlobalMonitor in emit_exclusive_memory_sharded.inc ----------
    set(_ems_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/emit_exclusive_memory_sharded.inc")
    if(EXISTS "${_ems_file}")
        file(READ "${_ems_file}" _ems_txt)
        string(REPLACE "\r\n" "\n" _ems_norm "${_ems_txt}")
        if(NOT _ems_norm MATCHES "NEMC_OVERLAY_HUNK22_FAST_LDXR" AND _ems_norm MATCHES "Relaxed bucket.epoch load for cross-tier parity")
            set(_ems_old [=[    if (ignore_monitor) {
        // Relaxed bucket.epoch load for cross-tier parity with Tier-0 DoExclusiveOperation.
        code.mov(tmp, vaddr);
        code.shr(tmp, ExclusiveMonitor::GRANULE_SHIFT);
        code.mov(tmp2, tmp);
        code.shr(tmp2, ExclusiveMonitor::BUCKET_SHIFT);
        code.xor_(tmp, tmp2);
        code.and_(tmp, ExclusiveMonitor::BUCKET_MASK);
        code.shl(tmp, 6);
        code.MovRuntimeAddress(tmp2, mcl::bit_cast<u64>(GetExclusiveMonitorBuckets(conf.global_monitor)),
                               BlockOfCode::RelocationKind::ExclusiveBuckets);
        code.add(tmp, tmp2);
        code.mov(tmp2, qword[tmp + offsetof(ExclusiveMonitor::Bucket, epoch)]);
        DYNARMIC_RUNTIME_RESERVATION(reservation);
        code.mov(qword[reservation + offsetof(ExclusiveMonitor::Reservation, epoch)], tmp2);
        code.mov(code.byte[r15 + offsetof(AxxJitState, exclusive_state)], u8(1));
        code.L(read_fault);
    } else {]=])
            set(_ems_new [=[    if (ignore_monitor) {
        // NEMC_OVERLAY_HUNK22_FAST_LDXR: Unsafe_IgnoreGlobalMonitor skips bucket epoch check on STXR,
        // so store sentinel 1 directly into Reservation::epoch (tmp2 already holds Reservation*).
        code.mov(qword[tmp2 + offsetof(ExclusiveMonitor::Reservation, epoch)], 1);
        code.mov(code.byte[r15 + offsetof(AxxJitState, exclusive_state)], u8(1));
        code.L(read_fault);
    } else {]=])
            string(FIND "${_ems_norm}" "${_ems_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 22.1 anchor mismatch in ${_ems_file}")
            endif()
            string(REPLACE "${_ems_old}" "${_ems_new}" _ems_norm "${_ems_norm}")
            file(WRITE "${_ems_file}" "${_ems_norm}")
            message(STATUS "[NEMC] Dynarmic overlay Hunk 22.1 applied: fast LDXR sentinel epoch under Unsafe_IgnoreGlobalMonitor")
        endif()
    endif()

    # ---------- Hunk 22.2: Tier-0 STXR parity with Hunk 22.1 sentinel epoch in a64_baseline_memory.cpp ----------
    set(_bm_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_baseline_memory.cpp")
    if(EXISTS "${_bm_file}")
        file(READ "${_bm_file}" _bm_txt)
        string(REPLACE "\r\n" "\n" _bm_norm "${_bm_txt}")
        if(NOT _bm_norm MATCHES "NEMC_OVERLAY_HUNK22_FAST_LDXR")
            set(_bm1_old [=[#include "dynarmic/interface/exclusive_monitor.h"
#include "dynarmic/interface/halt_reason.h"]=])
            set(_bm1_new [=[#include "dynarmic/interface/exclusive_monitor.h"
#if A2E_DYNARMIC_SHARDED_MONITOR && (defined(__x86_64__) || defined(_M_X64))
#include "dynarmic/backend/x64/exclusive_monitor_sharded_friend.inc"
#endif
#include "dynarmic/interface/halt_reason.h"]=])
            set(_bm2_old [=[    bool success;
    if (config.global_monitor) {
        success = config.global_monitor->DoExclusiveOperation<T>(config.processor_id, address,
            [&](T expected) { return CompareExchange(state, address, value, expected); });
    } else {]=])
            set(_bm2_new [=[    bool success;
    if (config.global_monitor) {
#if A2E_DYNARMIC_SHARDED_MONITOR && (defined(__x86_64__) || defined(_M_X64))
        // NEMC_OVERLAY_HUNK22_FAST_LDXR: match Tier-1 sentinel epoch=1 under Unsafe_IgnoreGlobalMonitor.
        if (config.HasOptimization(OptimizationFlag::Unsafe_IgnoreGlobalMonitor)) {
            auto* res = GetExclusiveMonitorReservation(config.global_monitor, config.processor_id);
            const auto expected_epoch = res->epoch.exchange(0, std::memory_order_relaxed);
            if (expected_epoch != 0 && res->address == address && res->bytes == sizeof(T) &&
                (address & (sizeof(T) - 1)) == 0) {
                T expected;
                std::memcpy(&expected, res->value.data(), sizeof(expected));
                success = CompareExchange(state, address, value, expected);
            } else {
                success = false;
            }
        } else
#endif
        {
            success = config.global_monitor->DoExclusiveOperation<T>(config.processor_id, address,
                [&](T expected) { return CompareExchange(state, address, value, expected); });
        }
    } else {]=])
            foreach(_idx RANGE 1 2)
                string(FIND "${_bm_norm}" "${_bm${_idx}_old}" _pos)
                if(_pos EQUAL -1)
                    message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 22.2.${_idx} anchor mismatch in ${_bm_file}")
                endif()
                string(REPLACE "${_bm${_idx}_old}" "${_bm${_idx}_new}" _bm_norm "${_bm_norm}")
            endforeach()
            file(WRITE "${_bm_file}" "${_bm_norm}")
            message(STATUS "[NEMC] Dynarmic overlay Hunk 22.2 applied: Tier-0 STXR parity under Unsafe_IgnoreGlobalMonitor")
        endif()
    endif()

    # ---------- Hunk 23: Native ARMv8.1 LSE Atomics (x86_64 host only; Tier-1/Direct-IR/SharedCodeCache + Tier-0 fastpath) ----------
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "AMD64|amd64|x86_64|x64|X64")
    # Hunk 23.1: IR opcodes (ir/opcodes.inc)
    set(_opc_file "${dynarmic_src_dir}/src/dynarmic/ir/opcodes.inc")
    if(EXISTS "${_opc_file}")
        file(READ "${_opc_file}" _opc_txt)
        string(REPLACE "\r\n" "\n" _opc_norm "${_opc_txt}")
        if(NOT _opc_norm MATCHES "AtomicRMW64")
            set(_opc_old "A64OPC(ExclusiveWriteMemory128,                             U32,            U64,            U64,            U128,           AccType         )")
            set(_opc_new [=[A64OPC(ExclusiveWriteMemory128,                             U32,            U64,            U64,            U128,           AccType         )
A64OPC(AtomicRMW8,                                          U8,             U64,            U64,            U8,             U8              )
A64OPC(AtomicRMW16,                                         U16,            U64,            U64,            U16,            U8              )
A64OPC(AtomicRMW32,                                         U32,            U64,            U64,            U32,            U8              )
A64OPC(AtomicRMW64,                                         U64,            U64,            U64,            U64,            U8              )
A64OPC(AtomicCAS8,                                          U8,             U64,            U64,            U8,             U8              )
A64OPC(AtomicCAS16,                                         U16,            U64,            U64,            U16,            U16             )
A64OPC(AtomicCAS32,                                         U32,            U64,            U64,            U32,            U32             )
A64OPC(AtomicCAS64,                                         U64,            U64,            U64,            U64,            U64             )
A64OPC(AtomicCAS128,                                        U128,           U64,            U64,            U128,           U128            )]=])
            string(FIND "${_opc_norm}" "${_opc_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 23.1 anchor mismatch in ${_opc_file}")
            endif()
            string(REPLACE "${_opc_old}" "${_opc_new}" _opc_norm "${_opc_norm}")
            file(WRITE "${_opc_file}" "${_opc_norm}")
            message(STATUS "[NEMC] Dynarmic overlay Hunk 23.1 applied: LSE IR opcodes in opcodes.inc")
        endif()
    endif()

    # Hunk 23.2: IR side-effect & memory predicates (ir/microinstruction.cpp)
    set(_mi_file "${dynarmic_src_dir}/src/dynarmic/ir/microinstruction.cpp")
    if(EXISTS "${_mi_file}")
        file(READ "${_mi_file}" _mi_txt)
        string(REPLACE "\r\n" "\n" _mi_norm "${_mi_txt}")
        if(NOT _mi_norm MATCHES "A64AtomicRMW64")
            set(_mi1_old [=[    case Opcode::A64ExclusiveReadMemory128:
        return true;]=])
            set(_mi1_new [=[    case Opcode::A64ExclusiveReadMemory128:
    case Opcode::A64AtomicRMW8:
    case Opcode::A64AtomicRMW16:
    case Opcode::A64AtomicRMW32:
    case Opcode::A64AtomicRMW64:
    case Opcode::A64AtomicCAS8:
    case Opcode::A64AtomicCAS16:
    case Opcode::A64AtomicCAS32:
    case Opcode::A64AtomicCAS64:
    case Opcode::A64AtomicCAS128:
        return true;]=])
            set(_mi2_old [=[    case Opcode::A64ExclusiveWriteMemory128:
        return true;]=])
            set(_mi2_new [=[    case Opcode::A64ExclusiveWriteMemory128:
    case Opcode::A64AtomicRMW8:
    case Opcode::A64AtomicRMW16:
    case Opcode::A64AtomicRMW32:
    case Opcode::A64AtomicRMW64:
    case Opcode::A64AtomicCAS8:
    case Opcode::A64AtomicCAS16:
    case Opcode::A64AtomicCAS32:
    case Opcode::A64AtomicCAS64:
    case Opcode::A64AtomicCAS128:
        return true;]=])
            foreach(_idx RANGE 1 2)
                string(FIND "${_mi_norm}" "${_mi${_idx}_old}" _pos)
                if(_pos EQUAL -1)
                    message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 23.2.${_idx} anchor mismatch in ${_mi_file}")
                endif()
                string(REPLACE "${_mi${_idx}_old}" "${_mi${_idx}_new}" _mi_norm "${_mi_norm}")
            endforeach()
            file(WRITE "${_mi_file}" "${_mi_norm}")
            message(STATUS "[NEMC] Dynarmic overlay Hunk 23.2 applied: LSE IR predicates in microinstruction.cpp")
        endif()
    endif()

    # Hunk 23.3: A64 IREmitter methods (frontend/A64/a64_ir_emitter.h & .cpp)
    set(_ireh_file "${dynarmic_src_dir}/src/dynarmic/frontend/A64/a64_ir_emitter.h")
    if(EXISTS "${_ireh_file}")
        file(READ "${_ireh_file}" _ireh_txt)
        string(REPLACE "\r\n" "\n" _ireh_norm "${_ireh_txt}")
        if(NOT _ireh_norm MATCHES "AtomicCAS128")
            set(_ireh_old "    IR::U32 ExclusiveWriteMemory128(const IR::U64& vaddr, const IR::U128& value, IR::AccType acc_type);")
            set(_ireh_new [=[    IR::U32 ExclusiveWriteMemory128(const IR::U64& vaddr, const IR::U128& value, IR::AccType acc_type);
    IR::U8 AtomicRMW8(const IR::U64& vaddr, const IR::U8& operand, u8 op_flags);
    IR::U16 AtomicRMW16(const IR::U64& vaddr, const IR::U16& operand, u8 op_flags);
    IR::U32 AtomicRMW32(const IR::U64& vaddr, const IR::U32& operand, u8 op_flags);
    IR::U64 AtomicRMW64(const IR::U64& vaddr, const IR::U64& operand, u8 op_flags);
    IR::U8 AtomicCAS8(const IR::U64& vaddr, const IR::U8& compare, const IR::U8& replacement);
    IR::U16 AtomicCAS16(const IR::U64& vaddr, const IR::U16& compare, const IR::U16& replacement);
    IR::U32 AtomicCAS32(const IR::U64& vaddr, const IR::U32& compare, const IR::U32& replacement);
    IR::U64 AtomicCAS64(const IR::U64& vaddr, const IR::U64& compare, const IR::U64& replacement);
    IR::U128 AtomicCAS128(const IR::U64& vaddr, const IR::U128& compare, const IR::U128& replacement);]=])
            string(FIND "${_ireh_norm}" "${_ireh_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 23.3.h anchor mismatch in ${_ireh_file}")
            endif()
            string(REPLACE "${_ireh_old}" "${_ireh_new}" _ireh_norm "${_ireh_norm}")
            file(WRITE "${_ireh_file}" "${_ireh_norm}")
        endif()
    endif()

    set(_irec_file "${dynarmic_src_dir}/src/dynarmic/frontend/A64/a64_ir_emitter.cpp")
    if(EXISTS "${_irec_file}")
        file(READ "${_irec_file}" _irec_txt)
        string(REPLACE "\r\n" "\n" _irec_norm "${_irec_txt}")
        if(NOT _irec_norm MATCHES "AtomicCAS128")
            set(_irec_old [=[IR::U32 IREmitter::ExclusiveWriteMemory128(const IR::U64& vaddr, const IR::U128& value, IR::AccType acc_type) {
    return Inst<IR::U32>(Opcode::A64ExclusiveWriteMemory128, ImmCurrentLocationDescriptor(), vaddr, value, IR::Value{acc_type});
}]=])
            set(_irec_new [=[IR::U32 IREmitter::ExclusiveWriteMemory128(const IR::U64& vaddr, const IR::U128& value, IR::AccType acc_type) {
    return Inst<IR::U32>(Opcode::A64ExclusiveWriteMemory128, ImmCurrentLocationDescriptor(), vaddr, value, IR::Value{acc_type});
}

IR::U8 IREmitter::AtomicRMW8(const IR::U64& vaddr, const IR::U8& operand, u8 op_flags) {
    return Inst<IR::U8>(Opcode::A64AtomicRMW8, ImmCurrentLocationDescriptor(), vaddr, operand, Imm8(op_flags));
}

IR::U16 IREmitter::AtomicRMW16(const IR::U64& vaddr, const IR::U16& operand, u8 op_flags) {
    return Inst<IR::U16>(Opcode::A64AtomicRMW16, ImmCurrentLocationDescriptor(), vaddr, operand, Imm8(op_flags));
}

IR::U32 IREmitter::AtomicRMW32(const IR::U64& vaddr, const IR::U32& operand, u8 op_flags) {
    return Inst<IR::U32>(Opcode::A64AtomicRMW32, ImmCurrentLocationDescriptor(), vaddr, operand, Imm8(op_flags));
}

IR::U64 IREmitter::AtomicRMW64(const IR::U64& vaddr, const IR::U64& operand, u8 op_flags) {
    return Inst<IR::U64>(Opcode::A64AtomicRMW64, ImmCurrentLocationDescriptor(), vaddr, operand, Imm8(op_flags));
}

IR::U8 IREmitter::AtomicCAS8(const IR::U64& vaddr, const IR::U8& compare, const IR::U8& replacement) {
    return Inst<IR::U8>(Opcode::A64AtomicCAS8, ImmCurrentLocationDescriptor(), vaddr, compare, replacement);
}

IR::U16 IREmitter::AtomicCAS16(const IR::U64& vaddr, const IR::U16& compare, const IR::U16& replacement) {
    return Inst<IR::U16>(Opcode::A64AtomicCAS16, ImmCurrentLocationDescriptor(), vaddr, compare, replacement);
}

IR::U32 IREmitter::AtomicCAS32(const IR::U64& vaddr, const IR::U32& compare, const IR::U32& replacement) {
    return Inst<IR::U32>(Opcode::A64AtomicCAS32, ImmCurrentLocationDescriptor(), vaddr, compare, replacement);
}

IR::U64 IREmitter::AtomicCAS64(const IR::U64& vaddr, const IR::U64& compare, const IR::U64& replacement) {
    return Inst<IR::U64>(Opcode::A64AtomicCAS64, ImmCurrentLocationDescriptor(), vaddr, compare, replacement);
}

IR::U128 IREmitter::AtomicCAS128(const IR::U64& vaddr, const IR::U128& compare, const IR::U128& replacement) {
    return Inst<IR::U128>(Opcode::A64AtomicCAS128, ImmCurrentLocationDescriptor(), vaddr, compare, replacement);
}]=])
            string(FIND "${_irec_norm}" "${_irec_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 23.3.cpp anchor mismatch in ${_irec_file}")
            endif()
            string(REPLACE "${_irec_old}" "${_irec_new}" _irec_norm "${_irec_norm}")
            file(WRITE "${_irec_file}" "${_irec_norm}")
            message(STATUS "[NEMC] Dynarmic overlay Hunk 23.3 applied: LSE A64 IREmitter helpers")
        endif()
    endif()

    # Hunk 23.4: Enable ARMv8.1 LSE decoder entries (frontend/A64/decoder/a64.inc)
    set(_dec_file "${dynarmic_src_dir}/src/dynarmic/frontend/A64/decoder/a64.inc")
    if(EXISTS "${_dec_file}")
        file(READ "${_dec_file}" _dec_txt)
        string(REPLACE "\r\n" "\n" _dec_norm "${_dec_txt}")
        if(NOT _dec_norm MATCHES "NEMC_OVERLAY_HUNK23_LSE_DECODE")
            set(_dec1_old [=[//INST(CASP,                   "CASP, CASPA, CASPAL, CASPL",                "0z0010000L1sssssp11111nnnnnttttt") // ARMv8.1
//INST(CASB,                   "CASB, CASAB, CASALB, CASLB",                "000010001L1sssssp11111nnnnnttttt") // ARMv8.1
//INST(CASH,                   "CASH, CASAH, CASALH, CASLH",                "010010001L1sssssp11111nnnnnttttt") // ARMv8.1
//INST(CAS,                    "CAS, CASA, CASAL, CASL",                    "1z0010001L1sssssp11111nnnnnttttt") // ARMv8.1]=])
            set(_dec1_new [=[// NEMC_OVERLAY_HUNK23_LSE_DECODE: ARMv8.1 LSE Compare-and-Swap & Atomic RMW
INST(CASP,                   "CASP, CASPA, CASPAL, CASPL",                "0z0010000L1sssssp11111nnnnnttttt") // ARMv8.1
INST(CASB,                   "CASB, CASAB, CASALB, CASLB",                "000010001L1sssssp11111nnnnnttttt") // ARMv8.1
INST(CASH,                   "CASH, CASAH, CASALH, CASLH",                "010010001L1sssssp11111nnnnnttttt") // ARMv8.1
INST(CAS,                    "CAS, CASA, CASAL, CASL",                    "1z0010001L1sssssp11111nnnnnttttt") // ARMv8.1]=])
            set(_dec2_old [=[//INST(LDADDB,                 "LDADDB, LDADDAB, LDADDALB, LDADDLB",        "00111000AR1sssss000000nnnnnttttt")
//INST(LDCLRB,                 "LDCLRB, LDCLRAB, LDCLRALB, LDCLRLB",        "00111000AR1sssss000100nnnnnttttt")
//INST(LDEORB,                 "LDEORB, LDEORAB, LDEORALB, LDEORLB",        "00111000AR1sssss001000nnnnnttttt")
//INST(LDSETB,                 "LDSETB, LDSETAB, LDSETALB, LDSETLB",        "00111000AR1sssss001100nnnnnttttt")
//INST(LDSMAXB,                "LDSMAXB, LDSMAXAB, LDSMAXALB, LDSMAXLB",    "00111000AR1sssss010000nnnnnttttt")
//INST(LDSMINB,                "LDSMINB, LDSMINAB, LDSMINALB, LDSMINLB",    "00111000AR1sssss010100nnnnnttttt")
//INST(LDUMAXB,                "LDUMAXB, LDUMAXAB, LDUMAXALB, LDUMAXLB",    "00111000AR1sssss011000nnnnnttttt")
//INST(LDUMINB,                "LDUMINB, LDUMINAB, LDUMINALB, LDUMINLB",    "00111000AR1sssss011100nnnnnttttt")
//INST(SWPB,                   "SWPB, SWPAB, SWPALB, SWPLB",                "00111000AR1sssss100000nnnnnttttt")
//INST(LDAPRB,                 "LDAPRB",                                    "0011100010111111110000nnnnnttttt")
//INST(LDADDH,                 "LDADDH, LDADDAH, LDADDALH, LDADDLH",        "01111000AR1sssss000000nnnnnttttt")
//INST(LDCLRH,                 "LDCLRH, LDCLRAH, LDCLRALH, LDCLRLH",        "01111000AR1sssss000100nnnnnttttt")
//INST(LDEORH,                 "LDEORH, LDEORAH, LDEORALH, LDEORLH",        "01111000AR1sssss001000nnnnnttttt")
//INST(LDSETH,                 "LDSETH, LDSETAH, LDSETALH, LDSETLH",        "01111000AR1sssss001100nnnnnttttt")
//INST(LDSMAXH,                "LDSMAXH, LDSMAXAH, LDSMAXALH, LDSMAXLH",    "01111000AR1sssss010000nnnnnttttt")
//INST(LDSMINH,                "LDSMINH, LDSMINAH, LDSMINALH, LDSMINLH",    "01111000AR1sssss010100nnnnnttttt")
//INST(LDUMAXH,                "LDUMAXH, LDUMAXAH, LDUMAXALH, LDUMAXLH",    "01111000AR1sssss011000nnnnnttttt")
//INST(LDUMINH,                "LDUMINH, LDUMINAH, LDUMINALH, LDUMINLH",    "01111000AR1sssss011100nnnnnttttt")
//INST(SWPH,                   "SWPH, SWPAH, SWPALH, SWPLH",                "01111000AR1sssss100000nnnnnttttt")
//INST(LDAPRH,                 "LDAPRH",                                    "0111100010111111110000nnnnnttttt")
//INST(LDADD,                  "LDADD, LDADDA, LDADDAL, LDADDL",            "1-111000AR1sssss000000nnnnnttttt")
//INST(LDCLR,                  "LDCLR, LDCLRA, LDCLRAL, LDCLRL",            "1-111000AR1sssss000100nnnnnttttt")
//INST(LDEOR,                  "LDEOR, LDEORA, LDEORAL, LDEORL",            "1-111000AR1sssss001000nnnnnttttt")
//INST(LDSET,                  "LDSET, LDSETA, LDSETAL, LDSETL",            "1-111000AR1sssss001100nnnnnttttt")
//INST(LDSMAX,                 "LDSMAX, LDSMAXA, LDSMAXAL, LDSMAXL",        "1-111000AR1sssss010000nnnnnttttt")
//INST(LDSMIN,                 "LDSMIN, LDSMINA, LDSMINAL, LDSMINL",        "1-111000AR1sssss010100nnnnnttttt")
//INST(LDUMAX,                 "LDUMAX, LDUMAXA, LDUMAXAL, LDUMAXL",        "1-111000AR1sssss011000nnnnnttttt")
//INST(LDUMIN,                 "LDUMIN, LDUMINA, LDUMINAL, LDUMINL",        "1-111000AR1sssss011100nnnnnttttt")
//INST(SWP,                    "SWP, SWPA, SWPAL, SWPL",                    "1-111000AR1sssss100000nnnnnttttt")]=])
            set(_dec2_new [=[INST(LDADDB,                 "LDADDB, LDADDAB, LDADDALB, LDADDLB",        "00111000AR1sssss000000nnnnnttttt")
INST(LDCLRB,                 "LDCLRB, LDCLRAB, LDCLRALB, LDCLRLB",        "00111000AR1sssss000100nnnnnttttt")
INST(LDEORB,                 "LDEORB, LDEORAB, LDEORALB, LDEORLB",        "00111000AR1sssss001000nnnnnttttt")
INST(LDSETB,                 "LDSETB, LDSETAB, LDSETALB, LDSETLB",        "00111000AR1sssss001100nnnnnttttt")
INST(LDSMAXB,                "LDSMAXB, LDSMAXAB, LDSMAXALB, LDSMAXLB",    "00111000AR1sssss010000nnnnnttttt")
INST(LDSMINB,                "LDSMINB, LDSMINAB, LDSMINALB, LDSMINLB",    "00111000AR1sssss010100nnnnnttttt")
INST(LDUMAXB,                "LDUMAXB, LDUMAXAB, LDUMAXALB, LDUMAXLB",    "00111000AR1sssss011000nnnnnttttt")
INST(LDUMINB,                "LDUMINB, LDUMINAB, LDUMINALB, LDUMINLB",    "00111000AR1sssss011100nnnnnttttt")
INST(SWPB,                   "SWPB, SWPAB, SWPALB, SWPLB",                "00111000AR1sssss100000nnnnnttttt")
//INST(LDAPRB,                 "LDAPRB",                                    "0011100010111111110000nnnnnttttt")
INST(LDADDH,                 "LDADDH, LDADDAH, LDADDALH, LDADDLH",        "01111000AR1sssss000000nnnnnttttt")
INST(LDCLRH,                 "LDCLRH, LDCLRAH, LDCLRALH, LDCLRLH",        "01111000AR1sssss000100nnnnnttttt")
INST(LDEORH,                 "LDEORH, LDEORAH, LDEORALH, LDEORLH",        "01111000AR1sssss001000nnnnnttttt")
INST(LDSETH,                 "LDSETH, LDSETAH, LDSETALH, LDSETLH",        "01111000AR1sssss001100nnnnnttttt")
INST(LDSMAXH,                "LDSMAXH, LDSMAXAH, LDSMAXALH, LDSMAXLH",    "01111000AR1sssss010000nnnnnttttt")
INST(LDSMINH,                "LDSMINH, LDSMINAH, LDSMINALH, LDSMINLH",    "01111000AR1sssss010100nnnnnttttt")
INST(LDUMAXH,                "LDUMAXH, LDUMAXAH, LDUMAXALH, LDUMAXLH",    "01111000AR1sssss011000nnnnnttttt")
INST(LDUMINH,                "LDUMINH, LDUMINAH, LDUMINALH, LDUMINLH",    "01111000AR1sssss011100nnnnnttttt")
INST(SWPH,                   "SWPH, SWPAH, SWPALH, SWPLH",                "01111000AR1sssss100000nnnnnttttt")
//INST(LDAPRH,                 "LDAPRH",                                    "0111100010111111110000nnnnnttttt")
INST(LDADD,                  "LDADD, LDADDA, LDADDAL, LDADDL",            "1z111000AR1sssss000000nnnnnttttt")
INST(LDCLR,                  "LDCLR, LDCLRA, LDCLRAL, LDCLRL",            "1z111000AR1sssss000100nnnnnttttt")
INST(LDEOR,                  "LDEOR, LDEORA, LDEORAL, LDEORL",            "1z111000AR1sssss001000nnnnnttttt")
INST(LDSET,                  "LDSET, LDSETA, LDSETAL, LDSETL",            "1z111000AR1sssss001100nnnnnttttt")
INST(LDSMAX,                 "LDSMAX, LDSMAXA, LDSMAXAL, LDSMAXL",        "1z111000AR1sssss010000nnnnnttttt")
INST(LDSMIN,                 "LDSMIN, LDSMINA, LDSMINAL, LDSMINL",        "1z111000AR1sssss010100nnnnnttttt")
INST(LDUMAX,                 "LDUMAX, LDUMAXA, LDUMAXAL, LDUMAXL",        "1z111000AR1sssss011000nnnnnttttt")
INST(LDUMIN,                 "LDUMIN, LDUMINA, LDUMINAL, LDUMINL",        "1z111000AR1sssss011100nnnnnttttt")
INST(SWP,                    "SWP, SWPA, SWPAL, SWPL",                    "1z111000AR1sssss100000nnnnnttttt")]=])
            foreach(_idx RANGE 1 2)
                string(FIND "${_dec_norm}" "${_dec${_idx}_old}" _pos)
                if(_pos EQUAL -1)
                    message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 23.4.${_idx} anchor mismatch in ${_dec_file}")
                endif()
                string(REPLACE "${_dec${_idx}_old}" "${_dec${_idx}_new}" _dec_norm "${_dec_norm}")
            endforeach()
            file(WRITE "${_dec_file}" "${_dec_norm}")
            message(STATUS "[NEMC] Dynarmic overlay Hunk 23.4 applied: ARMv8.1 LSE decoder table in a64.inc")
        endif()
    endif()

    # Hunk 23.5: Frontend A64 LSE translation (impl.h & load_store_exclusive.cpp)
    set(_imph_file "${dynarmic_src_dir}/src/dynarmic/frontend/A64/translate/impl/impl.h")
    if(EXISTS "${_imph_file}")
        file(READ "${_imph_file}" _imph_txt)
        string(REPLACE "\r\n" "\n" _imph_norm "${_imph_txt}")
        if(NOT _imph_norm MATCHES "bool LDADD\\(bool sz,")
            set(_imph_old [=[    bool LDADD(bool A, bool R, Reg Rs, Reg Rn, Reg Rt);
    bool LDCLR(bool A, bool R, Reg Rs, Reg Rn, Reg Rt);
    bool LDEOR(bool A, bool R, Reg Rs, Reg Rn, Reg Rt);
    bool LDSET(bool A, bool R, Reg Rs, Reg Rn, Reg Rt);
    bool LDSMAX(bool A, bool R, Reg Rs, Reg Rn, Reg Rt);
    bool LDSMIN(bool A, bool R, Reg Rs, Reg Rn, Reg Rt);
    bool LDUMAX(bool A, bool R, Reg Rs, Reg Rn, Reg Rt);
    bool LDUMIN(bool A, bool R, Reg Rs, Reg Rn, Reg Rt);
    bool SWP(bool A, bool R, Reg Rs, Reg Rn, Reg Rt);]=])
            set(_imph_new [=[    bool LDADD(bool sz, bool A, bool R, Reg Rs, Reg Rn, Reg Rt);
    bool LDCLR(bool sz, bool A, bool R, Reg Rs, Reg Rn, Reg Rt);
    bool LDEOR(bool sz, bool A, bool R, Reg Rs, Reg Rn, Reg Rt);
    bool LDSET(bool sz, bool A, bool R, Reg Rs, Reg Rn, Reg Rt);
    bool LDSMAX(bool sz, bool A, bool R, Reg Rs, Reg Rn, Reg Rt);
    bool LDSMIN(bool sz, bool A, bool R, Reg Rs, Reg Rn, Reg Rt);
    bool LDUMAX(bool sz, bool A, bool R, Reg Rs, Reg Rn, Reg Rt);
    bool LDUMIN(bool sz, bool A, bool R, Reg Rs, Reg Rn, Reg Rt);
    bool SWP(bool sz, bool A, bool R, Reg Rs, Reg Rn, Reg Rt);]=])
            string(FIND "${_imph_norm}" "${_imph_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 23.5.h anchor mismatch in ${_imph_file}")
            endif()
            string(REPLACE "${_imph_old}" "${_imph_new}" _imph_norm "${_imph_norm}")
            file(WRITE "${_imph_file}" "${_imph_norm}")
        endif()
    endif()

    set(_lse_file "${dynarmic_src_dir}/src/dynarmic/frontend/A64/translate/impl/load_store_exclusive.cpp")
    if(EXISTS "${_lse_file}")
        file(READ "${_lse_file}" _lse_txt)
        string(REPLACE "\r\n" "\n" _lse_norm "${_lse_txt}")
        if(NOT _lse_norm MATCHES "NEMC_OVERLAY_HUNK23_LSE_TRANSLATE_V2")
            if(_lse_norm MATCHES "NEMC_OVERLAY_HUNK23_LSE_TRANSLATE")
                string(REPLACE "// NEMC_OVERLAY_HUNK23_LSE_TRANSLATE: ARMv8.1 LSE CAS/CASP/SWP/LD* translation\nstatic IR::U64 AtomicAddress(TranslatorVisitor& v, Reg Rn) {\n    return Rn == Reg::SP ? v.SP(64) : v.X(64, Rn);\n}"
                               "// NEMC_OVERLAY_HUNK23_LSE_TRANSLATE_V2: ARMv8.1 LSE CAS/CASP/SWP/LD* translation\nstatic IR::U64 AtomicAddress(TranslatorVisitor& v, Reg Rn) {\n    if (Rn == Reg::SP) {\n        return v.SP(64);\n    }\n    return v.X(64, Rn);\n}"
                               _lse_norm "${_lse_norm}")
                file(WRITE "${_lse_file}" "${_lse_norm}")
                message(STATUS "[NEMC] Dynarmic overlay Hunk 23.5 upgraded to v2: AtomicAddress C2445 fix")
            else()
                set(_lse_old [=[bool TranslatorVisitor::LDAR(Imm<2> sz, Reg Rn, Reg Rt) {
    const size_t size = sz.ZeroExtend<size_t>();
    const bool L = 1;
    const bool o0 = 1;
    return OrderedSharedDecodeAndOperation(*this, size, L, o0, Rn, Rt);
}

}  // namespace Dynarmic::A64]=])
                set(_lse_new [=[bool TranslatorVisitor::LDAR(Imm<2> sz, Reg Rn, Reg Rt) {
    const size_t size = sz.ZeroExtend<size_t>();
    const bool L = 1;
    const bool o0 = 1;
    return OrderedSharedDecodeAndOperation(*this, size, L, o0, Rn, Rt);
}

// NEMC_OVERLAY_HUNK23_LSE_TRANSLATE_V2: ARMv8.1 LSE CAS/CASP/SWP/LD* translation
static IR::U64 AtomicAddress(TranslatorVisitor& v, Reg Rn) {
    if (Rn == Reg::SP) {
        return v.SP(64);
    }
    return v.X(64, Rn);
}

static bool AtomicCasScalar(TranslatorVisitor& v, size_t size, Reg Rs, Reg Rn, Reg Rt) {
    const IR::U64 address = AtomicAddress(v, Rn);
    switch (size) {
    case 0: {
        const IR::U8 old = v.ir.AtomicCAS8(address, v.X(8, Rs), v.X(8, Rt));
        v.X(32, Rs, v.ZeroExtend(old, 32));
        break;
    }
    case 1: {
        const IR::U16 old = v.ir.AtomicCAS16(address, v.X(16, Rs), v.X(16, Rt));
        v.X(32, Rs, v.ZeroExtend(old, 32));
        break;
    }
    case 2: {
        const IR::U32 old = v.ir.AtomicCAS32(address, v.X(32, Rs), v.X(32, Rt));
        v.X(32, Rs, old);
        break;
    }
    case 3: {
        const IR::U64 old = v.ir.AtomicCAS64(address, v.X(64, Rs), v.X(64, Rt));
        v.X(64, Rs, old);
        break;
    }
    default:
        UNREACHABLE();
    }
    return true;
}

static bool AtomicRmwOp(TranslatorVisitor& v, size_t size, u8 op_code, bool A, bool R, Reg Rs, Reg Rn, Reg Rt) {
    const IR::U64 address = AtomicAddress(v, Rn);
    const bool acquire = A && Rt != Reg::ZR;
    const u8 op_flags = static_cast<u8>((op_code << 2) | (acquire ? 2u : 0u) | (R ? 1u : 0u));
    switch (size) {
    case 0: {
        const IR::U8 old = v.ir.AtomicRMW8(address, v.X(8, Rs), op_flags);
        v.X(32, Rt, v.ZeroExtend(old, 32));
        break;
    }
    case 1: {
        const IR::U16 old = v.ir.AtomicRMW16(address, v.X(16, Rs), op_flags);
        v.X(32, Rt, v.ZeroExtend(old, 32));
        break;
    }
    case 2: {
        const IR::U32 old = v.ir.AtomicRMW32(address, v.X(32, Rs), op_flags);
        v.X(32, Rt, old);
        break;
    }
    case 3: {
        const IR::U64 old = v.ir.AtomicRMW64(address, v.X(64, Rs), op_flags);
        v.X(64, Rt, old);
        break;
    }
    default:
        UNREACHABLE();
    }
    return true;
}

bool TranslatorVisitor::CASP(bool sz, bool /*L*/, Reg Rs, bool /*o0*/, Reg Rn, Reg Rt) {
    if ((RegNumber(Rs) & 1u) != 0u || (RegNumber(Rt) & 1u) != 0u) {
        return UnallocatedEncoding();
    }
    const Reg Rs2 = static_cast<Reg>(RegNumber(Rs) + 1u);
    const Reg Rt2 = static_cast<Reg>(RegNumber(Rt) + 1u);
    const IR::U64 address = AtomicAddress(*this, Rn);
    if (!sz) {
        const IR::U64 cmp = ir.Pack2x32To1x64(X(32, Rs), X(32, Rs2));
        const IR::U64 rep = ir.Pack2x32To1x64(X(32, Rt), X(32, Rt2));
        const IR::U64 old = ir.AtomicCAS64(address, cmp, rep);
        X(32, Rs, ir.LeastSignificantWord(old));
        X(32, Rs2, ir.MostSignificantWord(old).result);
    } else {
        const IR::U128 cmp = ir.Pack2x64To1x128(X(64, Rs), X(64, Rs2));
        const IR::U128 rep = ir.Pack2x64To1x128(X(64, Rt), X(64, Rt2));
        const IR::U128 old = ir.AtomicCAS128(address, cmp, rep);
        X(64, Rs, ir.VectorGetElement(64, old, 0));
        X(64, Rs2, ir.VectorGetElement(64, old, 1));
    }
    return true;
}

bool TranslatorVisitor::CASB(bool /*L*/, Reg Rs, bool /*o0*/, Reg Rn, Reg Rt) { return AtomicCasScalar(*this, 0, Rs, Rn, Rt); }
bool TranslatorVisitor::CASH(bool /*L*/, Reg Rs, bool /*o0*/, Reg Rn, Reg Rt) { return AtomicCasScalar(*this, 1, Rs, Rn, Rt); }
bool TranslatorVisitor::CAS(bool sz, bool /*L*/, Reg Rs, bool /*o0*/, Reg Rn, Reg Rt) { return AtomicCasScalar(*this, sz ? 3 : 2, Rs, Rn, Rt); }

bool TranslatorVisitor::LDADDB(bool A, bool R, Reg Rs, Reg Rn, Reg Rt) { return AtomicRmwOp(*this, 0, 0, A, R, Rs, Rn, Rt); }
bool TranslatorVisitor::LDCLRB(bool A, bool R, Reg Rs, Reg Rn, Reg Rt) { return AtomicRmwOp(*this, 0, 1, A, R, Rs, Rn, Rt); }
bool TranslatorVisitor::LDEORB(bool A, bool R, Reg Rs, Reg Rn, Reg Rt) { return AtomicRmwOp(*this, 0, 2, A, R, Rs, Rn, Rt); }
bool TranslatorVisitor::LDSETB(bool A, bool R, Reg Rs, Reg Rn, Reg Rt) { return AtomicRmwOp(*this, 0, 3, A, R, Rs, Rn, Rt); }
bool TranslatorVisitor::LDSMAXB(bool A, bool R, Reg Rs, Reg Rn, Reg Rt) { return AtomicRmwOp(*this, 0, 4, A, R, Rs, Rn, Rt); }
bool TranslatorVisitor::LDSMINB(bool A, bool R, Reg Rs, Reg Rn, Reg Rt) { return AtomicRmwOp(*this, 0, 5, A, R, Rs, Rn, Rt); }
bool TranslatorVisitor::LDUMAXB(bool A, bool R, Reg Rs, Reg Rn, Reg Rt) { return AtomicRmwOp(*this, 0, 6, A, R, Rs, Rn, Rt); }
bool TranslatorVisitor::LDUMINB(bool A, bool R, Reg Rs, Reg Rn, Reg Rt) { return AtomicRmwOp(*this, 0, 7, A, R, Rs, Rn, Rt); }
bool TranslatorVisitor::SWPB(bool A, bool R, Reg Rs, Reg Rn, Reg Rt) { return AtomicRmwOp(*this, 0, 8, A, R, Rs, Rn, Rt); }

bool TranslatorVisitor::LDADDH(bool A, bool R, Reg Rs, Reg Rn, Reg Rt) { return AtomicRmwOp(*this, 1, 0, A, R, Rs, Rn, Rt); }
bool TranslatorVisitor::LDCLRH(bool A, bool R, Reg Rs, Reg Rn, Reg Rt) { return AtomicRmwOp(*this, 1, 1, A, R, Rs, Rn, Rt); }
bool TranslatorVisitor::LDEORH(bool A, bool R, Reg Rs, Reg Rn, Reg Rt) { return AtomicRmwOp(*this, 1, 2, A, R, Rs, Rn, Rt); }
bool TranslatorVisitor::LDSETH(bool A, bool R, Reg Rs, Reg Rn, Reg Rt) { return AtomicRmwOp(*this, 1, 3, A, R, Rs, Rn, Rt); }
bool TranslatorVisitor::LDSMAXH(bool A, bool R, Reg Rs, Reg Rn, Reg Rt) { return AtomicRmwOp(*this, 1, 4, A, R, Rs, Rn, Rt); }
bool TranslatorVisitor::LDSMINH(bool A, bool R, Reg Rs, Reg Rn, Reg Rt) { return AtomicRmwOp(*this, 1, 5, A, R, Rs, Rn, Rt); }
bool TranslatorVisitor::LDUMAXH(bool A, bool R, Reg Rs, Reg Rn, Reg Rt) { return AtomicRmwOp(*this, 1, 6, A, R, Rs, Rn, Rt); }
bool TranslatorVisitor::LDUMINH(bool A, bool R, Reg Rs, Reg Rn, Reg Rt) { return AtomicRmwOp(*this, 1, 7, A, R, Rs, Rn, Rt); }
bool TranslatorVisitor::SWPH(bool A, bool R, Reg Rs, Reg Rn, Reg Rt) { return AtomicRmwOp(*this, 1, 8, A, R, Rs, Rn, Rt); }

bool TranslatorVisitor::LDADD(bool sz, bool A, bool R, Reg Rs, Reg Rn, Reg Rt) { return AtomicRmwOp(*this, sz ? 3 : 2, 0, A, R, Rs, Rn, Rt); }
bool TranslatorVisitor::LDCLR(bool sz, bool A, bool R, Reg Rs, Reg Rn, Reg Rt) { return AtomicRmwOp(*this, sz ? 3 : 2, 1, A, R, Rs, Rn, Rt); }
bool TranslatorVisitor::LDEOR(bool sz, bool A, bool R, Reg Rs, Reg Rn, Reg Rt) { return AtomicRmwOp(*this, sz ? 3 : 2, 2, A, R, Rs, Rn, Rt); }
bool TranslatorVisitor::LDSET(bool sz, bool A, bool R, Reg Rs, Reg Rn, Reg Rt) { return AtomicRmwOp(*this, sz ? 3 : 2, 3, A, R, Rs, Rn, Rt); }
bool TranslatorVisitor::LDSMAX(bool sz, bool A, bool R, Reg Rs, Reg Rn, Reg Rt) { return AtomicRmwOp(*this, sz ? 3 : 2, 4, A, R, Rs, Rn, Rt); }
bool TranslatorVisitor::LDSMIN(bool sz, bool A, bool R, Reg Rs, Reg Rn, Reg Rt) { return AtomicRmwOp(*this, sz ? 3 : 2, 5, A, R, Rs, Rn, Rt); }
bool TranslatorVisitor::LDUMAX(bool sz, bool A, bool R, Reg Rs, Reg Rn, Reg Rt) { return AtomicRmwOp(*this, sz ? 3 : 2, 6, A, R, Rs, Rn, Rt); }
bool TranslatorVisitor::LDUMIN(bool sz, bool A, bool R, Reg Rs, Reg Rn, Reg Rt) { return AtomicRmwOp(*this, sz ? 3 : 2, 7, A, R, Rs, Rn, Rt); }
bool TranslatorVisitor::SWP(bool sz, bool A, bool R, Reg Rs, Reg Rn, Reg Rt) { return AtomicRmwOp(*this, sz ? 3 : 2, 8, A, R, Rs, Rn, Rt); }

}  // namespace Dynarmic::A64]=])
            string(FIND "${_lse_norm}" "${_lse_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 23.5.cpp anchor mismatch in ${_lse_file}")
            endif()
            string(REPLACE "${_lse_old}" "${_lse_new}" _lse_norm "${_lse_norm}")
            file(WRITE "${_lse_file}" "${_lse_norm}")
            message(STATUS "[NEMC] Dynarmic overlay Hunk 23.5 applied: ARMv8.1 LSE frontend translation (v2)")
            endif()
        endif()
    endif()

    # Hunk 23.6: Native x86-64 LSE atomic emitter (a64_emit_x64.h & a64_emit_x64_memory.cpp)
    set(_a64emh_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_emit_x64.h")
    if(EXISTS "${_a64emh_file}")
        file(READ "${_a64emh_file}" _a64emh_txt)
        string(REPLACE "\r\n" "\n" _a64emh_norm "${_a64emh_txt}")
        if(NOT _a64emh_norm MATCHES "EmitAtomicRMW")
            set(_a64emh_old "    template<std::size_t bitsize, auto callback>\n    void EmitExclusiveWriteMemoryInline(A64EmitContext& ctx, IR::Inst* inst);")
            set(_a64emh_new [=[    template<std::size_t bitsize, auto callback>
    void EmitExclusiveWriteMemoryInline(A64EmitContext& ctx, IR::Inst* inst);
    template<std::size_t bitsize>
    void EmitAtomicRMW(A64EmitContext& ctx, IR::Inst* inst);
    template<std::size_t bitsize>
    void EmitAtomicCAS(A64EmitContext& ctx, IR::Inst* inst);]=])
            string(FIND "${_a64emh_norm}" "${_a64emh_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 23.6.h anchor mismatch in ${_a64emh_file}")
            endif()
            string(REPLACE "${_a64emh_old}" "${_a64emh_new}" _a64emh_norm "${_a64emh_norm}")
            file(WRITE "${_a64emh_file}" "${_a64emh_norm}")
        endif()
    endif()

    set(_a64emc_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_emit_x64_memory.cpp")
    if(EXISTS "${_a64emc_file}")
        file(READ "${_a64emc_file}" _a64emc_txt)
        string(REPLACE "\r\n" "\n" _a64emc_norm "${_a64emc_txt}")
        if(NOT _a64emc_norm MATCHES "NEMC_OVERLAY_HUNK23_LSE_X64_V2")
            if(_a64emc_norm MATCHES "NEMC_OVERLAY_HUNK23_LSE_X64")
                string(REPLACE "// NEMC_OVERLAY_HUNK23_LSE_X64:" "// NEMC_OVERLAY_HUNK23_LSE_X64_V2:" _a64emc_norm "${_a64emc_norm}")
                string(REPLACE "inline bool LseMemoryAborted(const A64JitState* state) noexcept {"
                               "inline bool LseMemoryAborted(A64JitState* state) noexcept {" _a64emc_norm "${_a64emc_norm}")
                string(REPLACE "    const bool hw_supported = (bitsize != 128) || code.HasHostFeature(HostFeature::CMPXCHG16B);\n    const bool use_fastmem = hw_supported && fastmem_marker.has_value() && ignore_monitor && conf.fastmem_exclusive_access;\n    const bool use_page_table = hw_supported && !use_fastmem && (conf.page_table != nullptr) && ignore_monitor;"
                               "    const bool use_fastmem = fastmem_marker.has_value() && ignore_monitor && conf.fastmem_exclusive_access;\n    const bool use_page_table = !use_fastmem && (conf.page_table != nullptr) && ignore_monitor;"
                               _a64emc_norm "${_a64emc_norm}")
                file(WRITE "${_a64emc_file}" "${_a64emc_norm}")
                message(STATUS "[NEMC] Dynarmic overlay Hunk 23.6 upgraded to v2: LseMemoryAborted & CMPXCHG16B fixes")
            else()
            set(_a64emc1_old [=[#include <array>
#include <initializer_list>
#include <tuple>
#include <utility>]=])
            set(_a64emc1_new [=[#include <array>
#include <atomic>
#include <bit>
#include <initializer_list>
#include <tuple>
#include <type_traits>
#include <utility>]=])
            set(_a64emc2_old [=[#include "dynarmic/common/spin_lock_x64.h"
#include "dynarmic/common/x64_disassemble.h"
#include "dynarmic/interface/exclusive_monitor.h"]=])
            set(_a64emc2_new [=[#include "dynarmic/common/atomic.h"
#include "dynarmic/common/spin_lock_x64.h"
#include "dynarmic/common/x64_disassemble.h"
#include "dynarmic/interface/exclusive_monitor.h"
#include "dynarmic/interface/halt_reason.h"]=])
            set(_a64emc3_old [=[void A64EmitX64::EmitA64ExclusiveWriteMemory128(A64EmitContext& ctx, IR::Inst* inst) {
    if (conf.fastmem_exclusive_access) {
        EmitExclusiveWriteMemoryInline<128, &A64::UserCallbacks::MemoryWriteExclusive128>(ctx, inst);
    } else {
        EmitExclusiveWriteMemory<128, &A64::UserCallbacks::MemoryWriteExclusive128>(ctx, inst);
    }
}]=])
            set(_a64emc3_new [=[void A64EmitX64::EmitA64ExclusiveWriteMemory128(A64EmitContext& ctx, IR::Inst* inst) {
    if (conf.fastmem_exclusive_access) {
        EmitExclusiveWriteMemoryInline<128, &A64::UserCallbacks::MemoryWriteExclusive128>(ctx, inst);
    } else {
        EmitExclusiveWriteMemory<128, &A64::UserCallbacks::MemoryWriteExclusive128>(ctx, inst);
    }
}

// NEMC_OVERLAY_HUNK23_LSE_X64_V2: Native x86-64 ARMv8.1 LSE Atomics + Fastmem/PageTable/Callback safety.
namespace {

template<typename T>
T LseReadCallback(A64::UserCallbacks& cb, u64 vaddr) {
    if constexpr (std::is_same_v<T, u8>) return cb.MemoryRead8(vaddr);
    else if constexpr (std::is_same_v<T, u16>) return cb.MemoryRead16(vaddr);
    else if constexpr (std::is_same_v<T, u32>) return cb.MemoryRead32(vaddr);
    else if constexpr (std::is_same_v<T, u64>) return cb.MemoryRead64(vaddr);
    else return cb.MemoryRead128(vaddr);
}

template<typename T>
bool LseCasCallback(A64::UserCallbacks& cb, u64 vaddr, T desired, T expected) {
    if constexpr (std::is_same_v<T, u8>) return cb.MemoryWriteExclusive8(vaddr, desired, expected);
    else if constexpr (std::is_same_v<T, u16>) return cb.MemoryWriteExclusive16(vaddr, desired, expected);
    else if constexpr (std::is_same_v<T, u32>) return cb.MemoryWriteExclusive32(vaddr, desired, expected);
    else if constexpr (std::is_same_v<T, u64>) return cb.MemoryWriteExclusive64(vaddr, desired, expected);
    else return cb.MemoryWriteExclusive128(vaddr, desired, expected);
}

inline bool LseMemoryAborted(A64JitState* state) noexcept {
    return (Atomic::Load(&state->halt_reason) & static_cast<u32>(HaltReason::MemoryAbort)) != 0u;
}

template<typename T, typename ModifyFn>
T LseAtomicLoopFallback(A64JitState* state, u64 vaddr, ModifyFn&& modify) {
    const auto& config = *state->runtime_config;
    auto& cb = *config.callbacks;
    const bool use_monitor = config.global_monitor != nullptr &&
        !config.HasOptimization(OptimizationFlag::Unsafe_IgnoreGlobalMonitor);
    state->exclusive_state = 0;
    std::atomic_thread_fence(std::memory_order_seq_cst);
    for (;;) {
        if (LseMemoryAborted(state)) {
            return T{};
        }
        const T expected = use_monitor
            ? config.global_monitor->ReadAndMark<T>(config.processor_id, vaddr, [&] { return LseReadCallback<T>(cb, vaddr); })
            : LseReadCallback<T>(cb, vaddr);
        if (LseMemoryAborted(state)) {
            if (use_monitor) config.global_monitor->ClearProcessor(config.processor_id);
            return T{};
        }
        const T desired = modify(expected);
        const bool ok = use_monitor
            ? config.global_monitor->DoExclusiveOperation<T>(config.processor_id, vaddr,
                  [&](T saved) { return LseCasCallback<T>(cb, vaddr, desired, saved); })
            : LseCasCallback<T>(cb, vaddr, desired, expected);
        if (LseMemoryAborted(state)) {
            if (use_monitor) config.global_monitor->ClearProcessor(config.processor_id);
            return T{};
        }
        if (ok) {
            std::atomic_thread_fence(std::memory_order_seq_cst);
            return expected;
        }
    }
}

template<std::size_t bitsize>
mcl::unsigned_integer_of_size<bitsize> LseAtomicRMWFallback(A64JitState* state, u64 vaddr, u64 operand_raw, u32 op_flags) {
    using T = mcl::unsigned_integer_of_size<bitsize>;
    using S = std::make_signed_t<T>;
    const T operand = static_cast<T>(operand_raw);
    const u32 op = op_flags >> 2;
    return LseAtomicLoopFallback<T>(state, vaddr, [operand, op](T val) -> T {
        switch (op) {
        case 0: return static_cast<T>(val + operand);
        case 1: return static_cast<T>(val & ~operand);
        case 2: return static_cast<T>(val ^ operand);
        case 3: return static_cast<T>(val | operand);
        case 4: return std::bit_cast<S>(val) > std::bit_cast<S>(operand) ? val : operand;
        case 5: return std::bit_cast<S>(val) < std::bit_cast<S>(operand) ? val : operand;
        case 6: return val > operand ? val : operand;
        case 7: return val < operand ? val : operand;
        case 8: return operand;
        default: return val;
        }
    });
}

template<std::size_t bitsize>
mcl::unsigned_integer_of_size<bitsize> LseAtomicCASFallback(A64JitState* state, u64 vaddr, u64 cmp_raw, u64 rep_raw) {
    using T = mcl::unsigned_integer_of_size<bitsize>;
    const T cmp = static_cast<T>(cmp_raw);
    const T rep = static_cast<T>(rep_raw);
    return LseAtomicLoopFallback<T>(state, vaddr, [cmp, rep](T val) -> T {
        return val == cmp ? rep : val;
    });
}

void LseAtomicCAS128Fallback(A64JitState* state, u64 vaddr, A64::Vector* cmp_io, const A64::Vector* rep_ptr) {
    const A64::Vector cmp = *cmp_io;
    const A64::Vector rep = *rep_ptr;
    *cmp_io = LseAtomicLoopFallback<A64::Vector>(state, vaddr, [cmp, rep](A64::Vector val) -> A64::Vector {
        return val == cmp ? rep : val;
    });
}

}  // namespace

template<std::size_t bitsize>
void A64EmitX64::EmitAtomicRMW(A64EmitContext& ctx, IR::Inst* inst) {
    auto args = ctx.reg_alloc.GetArgumentInfo(inst);
    const u8 op_flags = args[3].GetImmediateU8();
    const u8 op = op_flags >> 2;
    const bool ignore_monitor = !conf.global_monitor || conf.HasOptimization(OptimizationFlag::Unsafe_IgnoreGlobalMonitor);
    const auto fastmem_marker = ShouldFastmem(ctx, inst);
    const bool use_fastmem = fastmem_marker.has_value() && ignore_monitor && conf.fastmem_exclusive_access;
    const bool use_page_table = !use_fastmem && (conf.page_table != nullptr) && ignore_monitor;

    if (!use_fastmem && !use_page_table) {
        EmitSharedLoopFlush();
        ctx.reg_alloc.HostCall(inst, {}, args[1], args[2]);
        EmitExclusiveAlignmentCheck(ctx, inst, code.ABI_PARAM2, bitsize);
        code.mov(code.ABI_PARAM1, r15);
        code.mov(code.ABI_PARAM4.cvt32(), u32(op_flags));
        code.CallFunction(&LseAtomicRMWFallback<bitsize>);
        code.ZeroExtendFrom(bitsize, code.ABI_RETURN);
        EmitCheckMemoryAbort(ctx, inst);
        return;
    }

    SharedLabel abort = GenSharedLabel(), end = GenSharedLabel();
    if (op == 0 || op == 8) {
        // Direct 1-instruction hardware atomic: LOCK XADD (LDADD) or XCHG (SWP).
        const Xbyak::Reg64 vaddr = ctx.reg_alloc.UseGpr(args[1]);
        const Xbyak::Reg64 res = ctx.reg_alloc.UseScratchGpr(args[2]);
        EmitExclusiveAlignmentCheck(ctx, inst, vaddr, bitsize);
        bool require_abort_handling = false;
        const auto dest_ptr = use_fastmem
            ? EmitFastmemVAddr(code, ctx, *abort, vaddr, require_abort_handling)
            : EmitVAddrLookup(code, ctx, bitsize, *abort, vaddr);
        const void* const fault_rip = code.getCurr();
        if (op == 0) {
            switch (bitsize) {
            case 8:  code.lock(); code.xadd(code.byte[dest_ptr], res.cvt8()); break;
            case 16: code.lock(); code.xadd(word[dest_ptr], res.cvt16()); break;
            case 32: code.lock(); code.xadd(dword[dest_ptr], res.cvt32()); break;
            case 64: code.lock(); code.xadd(qword[dest_ptr], res.cvt64()); break;
            default: UNREACHABLE();
            }
        } else {
            switch (bitsize) {
            case 8:  code.xchg(code.byte[dest_ptr], res.cvt8()); break;
            case 16: code.xchg(word[dest_ptr], res.cvt16()); break;
            case 32: code.xchg(dword[dest_ptr], res.cvt32()); break;
            case 64: code.xchg(qword[dest_ptr], res.cvt64()); break;
            default: UNREACHABLE();
            }
        }
        code.ZeroExtendFrom(bitsize, res);
        code.L(*end);
        ctx.reg_alloc.DefineValue(inst, res);
        ctx.deferred_emits.emplace_back([=, this, &ctx] {
            code.L(*abort);
            const void* const abort_entry = code.getCurr();
            code.sub(rsp, 8);
            ABI_PushCallerSaveRegistersAndAdjustStackExcept(code, HostLocRegIdx(res.getIdx()));
            code.sub(rsp, 32);
            code.mov(qword[rsp + ABI_SHADOW_SPACE + 0], vaddr);
            code.mov(qword[rsp + ABI_SHADOW_SPACE + 8], res);
            code.mov(code.ABI_PARAM1, r15);
            code.mov(code.ABI_PARAM2, qword[rsp + ABI_SHADOW_SPACE + 0]);
            code.mov(code.ABI_PARAM3, qword[rsp + ABI_SHADOW_SPACE + 8]);
            code.mov(code.ABI_PARAM4.cvt32(), u32(op_flags));
            code.CallFunction(&LseAtomicRMWFallback<bitsize>);
            code.add(rsp, 32);
            if (res.getIdx() != code.ABI_RETURN.getIdx()) {
                code.mov(res, code.ABI_RETURN);
            }
            code.ZeroExtendFrom(bitsize, res);
            ABI_PopCallerSaveRegistersAndAdjustStackExcept(code, HostLocRegIdx(res.getIdx()));
            code.add(rsp, 8);
            if (use_fastmem) {
                RegisterFastmemPatch(mcl::bit_cast<u64>(fault_rip), FastmemPatchInfo{
                    0, mcl::bit_cast<u64>(abort_entry), *fastmem_marker, conf.recompile_on_exclusive_fastmem_failure,
                });
            }
            EmitCheckMemoryAbort(ctx, inst, end.get());
            code.jmp(*end, code.T_NEAR);
        });
        return;
    }

    // Hardware LOCK CMPXCHG retry loop for LDCLR/LDEOR/LDSET/LDSMAX/LDSMIN/LDUMAX/LDUMIN.
    const Xbyak::Reg64 old_val = ctx.reg_alloc.ScratchGpr(HostLoc::RAX);
    const Xbyak::Reg64 vaddr = ctx.reg_alloc.UseGpr(args[1]);
    const Xbyak::Reg64 operand = ctx.reg_alloc.UseGpr(args[2]);
    const Xbyak::Reg64 desired = ctx.reg_alloc.ScratchGpr();
    EmitExclusiveAlignmentCheck(ctx, inst, vaddr, bitsize);
    bool require_abort_handling = false;
    const auto dest_ptr = use_fastmem
        ? EmitFastmemVAddr(code, ctx, *abort, vaddr, require_abort_handling)
        : EmitVAddrLookup(code, ctx, bitsize, *abort, vaddr);
    const void* const load_fault_rip = code.getCurr();
    switch (bitsize) {
    case 8:  code.movzx(eax, code.byte[dest_ptr]); break;
    case 16: code.movzx(eax, word[dest_ptr]); break;
    case 32: code.mov(eax, dword[dest_ptr]); break;
    case 64: code.mov(rax, qword[dest_ptr]); break;
    default: UNREACHABLE();
    }
    Xbyak::Label retry;
    code.L(retry);
    switch (op) {
    case 1: // LDCLR: old & ~operand
        if constexpr (bitsize == 64) { code.mov(desired, operand); code.not_(desired); code.and_(desired, rax); }
        else { code.mov(desired.cvt32(), operand.cvt32()); code.not_(desired.cvt32()); code.and_(desired.cvt32(), eax); }
        break;
    case 2: // LDEOR: old ^ operand
        if constexpr (bitsize == 64) { code.mov(desired, rax); code.xor_(desired, operand); }
        else { code.mov(desired.cvt32(), eax); code.xor_(desired.cvt32(), operand.cvt32()); }
        break;
    case 3: // LDSET: old | operand
        if constexpr (bitsize == 64) { code.mov(desired, rax); code.or_(desired, operand); }
        else { code.mov(desired.cvt32(), eax); code.or_(desired.cvt32(), operand.cvt32()); }
        break;
    case 4: case 5: case 6: case 7: { // LDSMAX / LDSMIN / LDUMAX / LDUMIN
        if constexpr (bitsize == 64) {
            code.mov(desired, rax);
            code.cmp(rax, operand);
            if (op == 4) code.cmovl(desired, operand);
            else if (op == 5) code.cmovg(desired, operand);
            else if (op == 6) code.cmovb(desired, operand);
            else code.cmova(desired, operand);
        } else {
            code.mov(desired.cvt32(), eax);
            if constexpr (bitsize == 8) code.cmp(al, operand.cvt8());
            else if constexpr (bitsize == 16) code.cmp(ax, operand.cvt16());
            else code.cmp(eax, operand.cvt32());
            if (op == 4) code.cmovl(desired.cvt32(), operand.cvt32());
            else if (op == 5) code.cmovg(desired.cvt32(), operand.cvt32());
            else if (op == 6) code.cmovb(desired.cvt32(), operand.cvt32());
            else code.cmova(desired.cvt32(), operand.cvt32());
        }
        break;
    }
    default:
        UNREACHABLE();
    }
    const void* const cmpxchg_fault_rip = code.getCurr();
    switch (bitsize) {
    case 8:  code.lock(); code.cmpxchg(code.byte[dest_ptr], desired.cvt8()); break;
    case 16: code.lock(); code.cmpxchg(word[dest_ptr], desired.cvt16()); break;
    case 32: code.lock(); code.cmpxchg(dword[dest_ptr], desired.cvt32()); break;
    case 64: code.lock(); code.cmpxchg(qword[dest_ptr], desired.cvt64()); break;
    default: UNREACHABLE();
    }
    code.jnz(retry);
    code.ZeroExtendFrom(bitsize, rax);
    code.L(*end);
    ctx.reg_alloc.DefineValue(inst, old_val);
    ctx.deferred_emits.emplace_back([=, this, &ctx] {
        code.L(*abort);
        const void* const abort_entry = code.getCurr();
        code.sub(rsp, 8);
        ABI_PushCallerSaveRegistersAndAdjustStackExcept(code, HostLoc::RAX);
        code.sub(rsp, 32);
        code.mov(qword[rsp + ABI_SHADOW_SPACE + 0], vaddr);
        code.mov(qword[rsp + ABI_SHADOW_SPACE + 8], operand);
        code.mov(code.ABI_PARAM1, r15);
        code.mov(code.ABI_PARAM2, qword[rsp + ABI_SHADOW_SPACE + 0]);
        code.mov(code.ABI_PARAM3, qword[rsp + ABI_SHADOW_SPACE + 8]);
        code.mov(code.ABI_PARAM4.cvt32(), u32(op_flags));
        code.CallFunction(&LseAtomicRMWFallback<bitsize>);
        code.add(rsp, 32);
        code.ZeroExtendFrom(bitsize, rax);
        ABI_PopCallerSaveRegistersAndAdjustStackExcept(code, HostLoc::RAX);
        code.add(rsp, 8);
        if (use_fastmem) {
            const FastmemPatchInfo patch{0, mcl::bit_cast<u64>(abort_entry), *fastmem_marker, conf.recompile_on_exclusive_fastmem_failure};
            RegisterFastmemPatch(mcl::bit_cast<u64>(load_fault_rip), patch);
            RegisterFastmemPatch(mcl::bit_cast<u64>(cmpxchg_fault_rip), patch);
        }
        EmitCheckMemoryAbort(ctx, inst, end.get());
        code.jmp(*end, code.T_NEAR);
    });
}

template<std::size_t bitsize>
void A64EmitX64::EmitAtomicCAS(A64EmitContext& ctx, IR::Inst* inst) {
    auto args = ctx.reg_alloc.GetArgumentInfo(inst);
    const bool ignore_monitor = !conf.global_monitor || conf.HasOptimization(OptimizationFlag::Unsafe_IgnoreGlobalMonitor);
    const auto fastmem_marker = ShouldFastmem(ctx, inst);
    const bool use_fastmem = fastmem_marker.has_value() && ignore_monitor && conf.fastmem_exclusive_access;
    const bool use_page_table = !use_fastmem && (conf.page_table != nullptr) && ignore_monitor;

    if constexpr (bitsize == 128) {
        if (!use_fastmem && !use_page_table) {
            EmitSharedLoopFlush();
            ctx.reg_alloc.Use(args[1], ABI_PARAM2);
            ctx.reg_alloc.Use(args[2], HostLoc::XMM1);
            ctx.reg_alloc.Use(args[3], HostLoc::XMM2);
            ctx.reg_alloc.EndOfAllocScope();
            ctx.reg_alloc.HostCall(nullptr);
            EmitExclusiveAlignmentCheck(ctx, inst, code.ABI_PARAM2, 128);
            ctx.reg_alloc.AllocStackSpace(32 + ABI_SHADOW_SPACE);
            code.mov(code.ABI_PARAM1, r15);
            code.lea(code.ABI_PARAM3, ptr[rsp + ABI_SHADOW_SPACE + 0]);
            code.lea(code.ABI_PARAM4, ptr[rsp + ABI_SHADOW_SPACE + 16]);
            code.movaps(xword[code.ABI_PARAM3], xmm1);
            code.movaps(xword[code.ABI_PARAM4], xmm2);
            code.CallFunction(&LseAtomicCAS128Fallback);
            code.movups(xmm1, xword[rsp + ABI_SHADOW_SPACE + 0]);
            ctx.reg_alloc.ReleaseStackSpace(32 + ABI_SHADOW_SPACE);
            ctx.reg_alloc.DefineValue(inst, xmm1);
            EmitCheckMemoryAbort(ctx, inst);
            return;
        }
        ctx.reg_alloc.ScratchGpr(HostLoc::RAX);
        ctx.reg_alloc.ScratchGpr(HostLoc::RBX);
        ctx.reg_alloc.ScratchGpr(HostLoc::RCX);
        ctx.reg_alloc.ScratchGpr(HostLoc::RDX);
        const Xbyak::Reg64 vaddr = ctx.reg_alloc.UseGpr(args[1]);
        const Xbyak::Xmm cmp_xmm = ctx.reg_alloc.UseXmm(args[2]);
        const Xbyak::Xmm rep_xmm = ctx.reg_alloc.UseXmm(args[3]);
        const Xbyak::Xmm res_xmm = ctx.reg_alloc.ScratchXmm();
        EmitExclusiveAlignmentCheck(ctx, inst, vaddr, 128);
        if (code.HasHostFeature(HostFeature::SSE41)) {
            code.movq(rax, cmp_xmm);
            code.pextrq(rdx, cmp_xmm, 1);
            code.movq(rbx, rep_xmm);
            code.pextrq(rcx, rep_xmm, 1);
        } else {
            code.movaps(xmm0, cmp_xmm);
            code.movq(rax, xmm0);
            code.punpckhqdq(xmm0, xmm0);
            code.movq(rdx, xmm0);
            code.movaps(xmm0, rep_xmm);
            code.movq(rbx, xmm0);
            code.punpckhqdq(xmm0, xmm0);
            code.movq(rcx, xmm0);
        }
        SharedLabel abort = GenSharedLabel(), end = GenSharedLabel();
        bool require_abort_handling = false;
        const auto dest_ptr = use_fastmem
            ? EmitFastmemVAddr(code, ctx, *abort, vaddr, require_abort_handling)
            : EmitVAddrLookup(code, ctx, 128, *abort, vaddr);
        const void* const fault_rip = code.getCurr();
        code.lock();
        code.cmpxchg16b(xword[dest_ptr]);
        if (code.HasHostFeature(HostFeature::SSE41)) {
            code.movq(res_xmm, rax);
            code.pinsrq(res_xmm, rdx, 1);
        } else {
            code.movq(res_xmm, rax);
            code.movq(xmm0, rdx);
            code.punpcklqdq(res_xmm, xmm0);
        }
        code.L(*end);
        ctx.reg_alloc.DefineValue(inst, res_xmm);
        ctx.deferred_emits.emplace_back([=, this, &ctx] {
            code.L(*abort);
            const void* const abort_entry = code.getCurr();
            code.sub(rsp, 8);
            ABI_PushCallerSaveRegistersAndAdjustStackExcept(code, HostLocXmmIdx(res_xmm.getIdx()));
            code.sub(rsp, 32);
            code.mov(qword[rsp + ABI_SHADOW_SPACE + 0], rax);
            code.mov(qword[rsp + ABI_SHADOW_SPACE + 8], rdx);
            code.mov(qword[rsp + ABI_SHADOW_SPACE + 16], rbx);
            code.mov(qword[rsp + ABI_SHADOW_SPACE + 24], rcx);
            code.mov(code.ABI_PARAM2, vaddr);
            code.mov(code.ABI_PARAM1, r15);
            code.lea(code.ABI_PARAM3, ptr[rsp + ABI_SHADOW_SPACE + 0]);
            code.lea(code.ABI_PARAM4, ptr[rsp + ABI_SHADOW_SPACE + 16]);
            code.CallFunction(&LseAtomicCAS128Fallback);
            code.movups(res_xmm, xword[rsp + ABI_SHADOW_SPACE + 0]);
            code.add(rsp, 32);
            ABI_PopCallerSaveRegistersAndAdjustStackExcept(code, HostLocXmmIdx(res_xmm.getIdx()));
            code.add(rsp, 8);
            if (use_fastmem) {
                RegisterFastmemPatch(mcl::bit_cast<u64>(fault_rip), FastmemPatchInfo{
                    0, mcl::bit_cast<u64>(abort_entry), *fastmem_marker, conf.recompile_on_exclusive_fastmem_failure,
                });
            }
            EmitCheckMemoryAbort(ctx, inst, end.get());
            code.jmp(*end, code.T_NEAR);
        });
        return;
    } else {
        if (!use_fastmem && !use_page_table) {
            EmitSharedLoopFlush();
            ctx.reg_alloc.HostCall(inst, {}, args[1], args[2], args[3]);
            EmitExclusiveAlignmentCheck(ctx, inst, code.ABI_PARAM2, bitsize);
            code.mov(code.ABI_PARAM1, r15);
            code.CallFunction(&LseAtomicCASFallback<bitsize>);
            code.ZeroExtendFrom(bitsize, code.ABI_RETURN);
            EmitCheckMemoryAbort(ctx, inst);
            return;
        }
        ctx.reg_alloc.UseScratch(args[2], HostLoc::RAX);
        const Xbyak::Reg64 vaddr = ctx.reg_alloc.UseGpr(args[1]);
        const Xbyak::Reg64 replacement = ctx.reg_alloc.UseGpr(args[3]);
        EmitExclusiveAlignmentCheck(ctx, inst, vaddr, bitsize);
        SharedLabel abort = GenSharedLabel(), end = GenSharedLabel();
        bool require_abort_handling = false;
        const auto dest_ptr = use_fastmem
            ? EmitFastmemVAddr(code, ctx, *abort, vaddr, require_abort_handling)
            : EmitVAddrLookup(code, ctx, bitsize, *abort, vaddr);
        const void* const fault_rip = code.getCurr();
        switch (bitsize) {
        case 8:  code.lock(); code.cmpxchg(code.byte[dest_ptr], replacement.cvt8()); break;
        case 16: code.lock(); code.cmpxchg(word[dest_ptr], replacement.cvt16()); break;
        case 32: code.lock(); code.cmpxchg(dword[dest_ptr], replacement.cvt32()); break;
        case 64: code.lock(); code.cmpxchg(qword[dest_ptr], replacement.cvt64()); break;
        default: UNREACHABLE();
        }
        code.ZeroExtendFrom(bitsize, rax);
        code.L(*end);
        ctx.reg_alloc.DefineValue(inst, rax);
        ctx.deferred_emits.emplace_back([=, this, &ctx] {
            code.L(*abort);
            const void* const abort_entry = code.getCurr();
            code.sub(rsp, 8);
            ABI_PushCallerSaveRegistersAndAdjustStackExcept(code, HostLoc::RAX);
            code.sub(rsp, 32);
            code.mov(qword[rsp + ABI_SHADOW_SPACE + 0], vaddr);
            code.mov(qword[rsp + ABI_SHADOW_SPACE + 8], rax);
            code.mov(qword[rsp + ABI_SHADOW_SPACE + 16], replacement);
            code.mov(code.ABI_PARAM1, r15);
            code.mov(code.ABI_PARAM2, qword[rsp + ABI_SHADOW_SPACE + 0]);
            code.mov(code.ABI_PARAM3, qword[rsp + ABI_SHADOW_SPACE + 8]);
            code.mov(code.ABI_PARAM4, qword[rsp + ABI_SHADOW_SPACE + 16]);
            code.CallFunction(&LseAtomicCASFallback<bitsize>);
            code.add(rsp, 32);
            code.ZeroExtendFrom(bitsize, rax);
            ABI_PopCallerSaveRegistersAndAdjustStackExcept(code, HostLoc::RAX);
            code.add(rsp, 8);
            if (use_fastmem) {
                RegisterFastmemPatch(mcl::bit_cast<u64>(fault_rip), FastmemPatchInfo{
                    0, mcl::bit_cast<u64>(abort_entry), *fastmem_marker, conf.recompile_on_exclusive_fastmem_failure,
                });
            }
            EmitCheckMemoryAbort(ctx, inst, end.get());
            code.jmp(*end, code.T_NEAR);
        });
    }
}

void A64EmitX64::EmitA64AtomicRMW8(A64EmitContext& ctx, IR::Inst* inst) { EmitAtomicRMW<8>(ctx, inst); }
void A64EmitX64::EmitA64AtomicRMW16(A64EmitContext& ctx, IR::Inst* inst) { EmitAtomicRMW<16>(ctx, inst); }
void A64EmitX64::EmitA64AtomicRMW32(A64EmitContext& ctx, IR::Inst* inst) { EmitAtomicRMW<32>(ctx, inst); }
void A64EmitX64::EmitA64AtomicRMW64(A64EmitContext& ctx, IR::Inst* inst) { EmitAtomicRMW<64>(ctx, inst); }
void A64EmitX64::EmitA64AtomicCAS8(A64EmitContext& ctx, IR::Inst* inst) { EmitAtomicCAS<8>(ctx, inst); }
void A64EmitX64::EmitA64AtomicCAS16(A64EmitContext& ctx, IR::Inst* inst) { EmitAtomicCAS<16>(ctx, inst); }
void A64EmitX64::EmitA64AtomicCAS32(A64EmitContext& ctx, IR::Inst* inst) { EmitAtomicCAS<32>(ctx, inst); }
void A64EmitX64::EmitA64AtomicCAS64(A64EmitContext& ctx, IR::Inst* inst) { EmitAtomicCAS<64>(ctx, inst); }
void A64EmitX64::EmitA64AtomicCAS128(A64EmitContext& ctx, IR::Inst* inst) { EmitAtomicCAS<128>(ctx, inst); }]=])
            foreach(_idx RANGE 1 3)
                string(FIND "${_a64emc_norm}" "${_a64emc${_idx}_old}" _pos)
                if(_pos EQUAL -1)
                    message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 23.6.${_idx} anchor mismatch in ${_a64emc_file}")
                endif()
                string(REPLACE "${_a64emc${_idx}_old}" "${_a64emc${_idx}_new}" _a64emc_norm "${_a64emc_norm}")
            endforeach()
            file(WRITE "${_a64emc_file}" "${_a64emc_norm}")
            message(STATUS "[NEMC] Dynarmic overlay Hunk 23.6 applied: native x86-64 ARMv8.1 LSE atomic emitter (v2)")
            endif()
        endif()
    endif()

    # Hunk 23.7: Tier-0 Baseline AtomicModify fastpath under Unsafe_IgnoreGlobalMonitor (a64_baseline_memory.cpp)
    if(EXISTS "${_bm_file}")
        file(READ "${_bm_file}" _bm_txt)
        string(REPLACE "\r\n" "\n" _bm_norm "${_bm_txt}")
        if(NOT _bm_norm MATCHES "NEMC_OVERLAY_HUNK23_BASELINE_LSE_FAST")
            set(_bm3_old [=[        const T expected = config.global_monitor
            ? config.global_monitor->ReadAndMark<T>(config.processor_id, address, [&] { return ReadValue<T>(state, address); })
            : ReadValue<T>(state, address);
        if (Aborted(state)) {
            ClearReservation(state);
            return false;
        }
        const T desired = modify(expected);
        const bool success = config.global_monitor
            ? config.global_monitor->DoExclusiveOperation<T>(config.processor_id, address,
                  [&](T saved) { return CompareExchange(state, address, desired, saved); })
            : CompareExchange(state, address, desired, expected);]=])
            set(_bm3_new [=[        // NEMC_OVERLAY_HUNK23_BASELINE_LSE_FAST: skip sharded monitor bucket locks under Unsafe_IgnoreGlobalMonitor.
        const bool use_monitor = config.global_monitor &&
            !config.HasOptimization(OptimizationFlag::Unsafe_IgnoreGlobalMonitor);
        const T expected = use_monitor
            ? config.global_monitor->ReadAndMark<T>(config.processor_id, address, [&] { return ReadValue<T>(state, address); })
            : ReadValue<T>(state, address);
        if (Aborted(state)) {
            ClearReservation(state);
            return false;
        }
        const T desired = modify(expected);
        const bool success = use_monitor
            ? config.global_monitor->DoExclusiveOperation<T>(config.processor_id, address,
                  [&](T saved) { return CompareExchange(state, address, desired, saved); })
            : CompareExchange(state, address, desired, expected);]=])
            string(FIND "${_bm_norm}" "${_bm3_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 23.7 anchor mismatch in ${_bm_file}")
            endif()
            string(REPLACE "${_bm3_old}" "${_bm3_new}" _bm_norm "${_bm_norm}")
            file(WRITE "${_bm_file}" "${_bm_norm}")
            message(STATUS "[NEMC] Dynarmic overlay Hunk 23.7 applied: Tier-0 LSE fastpath under Unsafe_IgnoreGlobalMonitor")
        endif()
    endif()
    endif() # x86_64 host guard for Hunk 23

    if(NOT NEMC_DYNARMIC_SHARED_CACHE)
        return()
    endif()
    if(NOT EXISTS "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_interface.cpp")
        return()
    endif()

    # ---------- Hunk 16.3: SharedCodeCache::DisableShutdownPersistence() ----------
    set(_sch_file "${dynarmic_src_dir}/src/dynarmic/interface/A64/shared_code_cache.h")
    if(EXISTS "${_sch_file}")
        file(READ "${_sch_file}" _sch_txt)
        string(REPLACE "\r\n" "\n" _sch_norm "${_sch_txt}")
        if(NOT _sch_norm MATCHES "DisableShutdownPersistence")
            set(_sch_old "    void FlushPersistence();")
            set(_sch_new "    void FlushPersistence();\n    void DisableShutdownPersistence() noexcept;")
            string(FIND "${_sch_norm}" "${_sch_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 16.3.h anchor mismatch in ${_sch_file}")
            endif()
            string(REPLACE "${_sch_old}" "${_sch_new}" _sch_norm "${_sch_norm}")
            file(WRITE "${_sch_file}" "${_sch_norm}")
        endif()
    endif()

    set(_scc_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_shared_code_cache.cpp")
    if(EXISTS "${_scc_file}")
        file(READ "${_scc_file}" _scc_txt)
        string(REPLACE "\r\n" "\n" _scc_norm "${_scc_txt}")
        if(NOT _scc_norm MATCHES "NEMC_OVERLAY_HUNK16_PERSIST_GATE")
            set(_scc1_old "        if (persistence_worker.joinable()) persistence_worker.join();\n        SavePersistent();")
            set(_scc1_new "        if (persistence_worker.joinable()) persistence_worker.join();\n        // NEMC_OVERLAY_HUNK16_PERSIST_GATE: skip shutdown persistence after unclean exit/fault.\n        if (save_on_destroy.load(std::memory_order_acquire))\n            SavePersistent();")
            set(_scc2_old "    std::atomic<bool> loading_phase{false};")
            set(_scc2_new "    std::atomic<bool> loading_phase{false};\n    std::atomic<bool> save_on_destroy{true};")
            set(_scc3_old "void SharedCodeCache::FlushPersistence() { impl->SavePersistent(); }")
            set(_scc3_new "void SharedCodeCache::FlushPersistence() { impl->SavePersistent(); }\nvoid SharedCodeCache::DisableShutdownPersistence() noexcept {\n    impl->save_on_destroy.store(false, std::memory_order_release);\n}")
            foreach(_idx RANGE 1 3)
                string(FIND "${_scc_norm}" "${_scc${_idx}_old}" _pos)
                if(_pos EQUAL -1)
                    message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 16.3.${_idx} anchor mismatch in ${_scc_file}")
                endif()
                string(REPLACE "${_scc${_idx}_old}" "${_scc${_idx}_new}" _scc_norm "${_scc_norm}")
            endforeach()
            file(WRITE "${_scc_file}" "${_scc_norm}")
            message(STATUS "[NEMC] Dynarmic overlay Hunk 16.3 applied: SharedCodeCache::DisableShutdownPersistence()")
        endif()
    endif()

    # ---------- Hunk 17.1: Public Jit Burst-Guard APIs & DirectTierStats in a64.h ----------
    set(_a64h_file "${dynarmic_src_dir}/src/dynarmic/interface/A64/a64.h")
    file(READ "${_a64h_file}" _a64h_txt)
    string(REPLACE "\r\n" "\n" _a64h_norm "${_a64h_txt}")
    if(NOT _a64h_norm MATCHES "PromoteHotBurstBlocks")
        set(_a64h1_old [=[    struct DirectTierStats {
        std::uint64_t post_hud_compiled_blocks = 0;
        std::uint64_t prewarmed_blocks = 0;
        std::uint64_t full_clears = 0;
    };]=])
        set(_a64h1_new [=[    struct DirectTierStats {
        std::uint64_t post_hud_compiled_blocks = 0;
        std::uint64_t prewarmed_blocks = 0;
        std::uint64_t full_clears = 0;
        std::uint64_t burst_fast_blocks = 0;
        std::uint64_t burst_promoted_blocks = 0;
    };]=])
        set(_a64h2_old "    DirectTierStats GetDirectTierStats() const;")
        set(_a64h2_new "    DirectTierStats GetDirectTierStats() const;\n    bool HasPendingBurstPromotions() const noexcept;\n    std::size_t PromoteHotBurstBlocks(std::uint64_t budget_us, std::uint64_t now_ms = 0);")
        foreach(_idx RANGE 1 2)
            string(FIND "${_a64h_norm}" "${_a64h${_idx}_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 17.1.${_idx} anchor mismatch in ${_a64h_file}")
            endif()
            string(REPLACE "${_a64h${_idx}_old}" "${_a64h${_idx}_new}" _a64h_norm "${_a64h_norm}")
        endforeach()
        file(WRITE "${_a64h_file}" "${_a64h_norm}")
        message(STATUS "[NEMC] Dynarmic overlay Hunk 17.1 applied: a64.h Burst-Guard promotion APIs")
    endif()

    # ---------- Hunk 17.2 + 20.1: burst_counters_ptr & calibrated TSC state in a64_baseline_state.inc ----------
    set(_bs_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_baseline_state.inc")
    file(READ "${_bs_file}" _bs_txt)
    string(REPLACE "\r\n" "\n" _bs_norm "${_bs_txt}")
    if(NOT _bs_norm MATCHES "burst_counters_ptr")
        set(_bs_old "    u64 baseline_unsupported_executions = 0;")
        set(_bs_new "    u64 baseline_unsupported_executions = 0;\n    u32* burst_counters_ptr = nullptr;\n    u64 tsc_base = 0;\n    u64 tsc_ns_base = 0;\n    u64 tsc_mult_q32 = 0;")
        string(FIND "${_bs_norm}" "${_bs_old}" _pos)
        if(_pos EQUAL -1)
            message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 17.2 anchor mismatch in ${_bs_file}")
        endif()
        string(REPLACE "${_bs_old}" "${_bs_new}" _bs_norm "${_bs_norm}")
        file(WRITE "${_bs_file}" "${_bs_norm}")
        message(STATUS "[NEMC] Dynarmic overlay Hunk 17.2 applied: burst_counters_ptr & calibrated TSC fields")
    endif()

    # ---------- Hunk 19.1: Safe invalid-location sentinel in a64_shared_state.inc ----------
    set(_ss_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_shared_state.inc")
    file(READ "${_ss_file}" _ss_txt)
    string(REPLACE "\r\n" "\n" _ss_norm "${_ss_txt}")
    if(NOT _ss_norm MATCHES "NEMC_OVERLAY_HUNK19_SENTINEL")
        set(_ss1_old "    struct SharedDispatchCacheEntry {\n        u64 location = 0;")
        set(_ss1_new "    struct SharedDispatchCacheEntry {\n        // NEMC_OVERLAY_HUNK19_SENTINEL: never collide with PC=0, FPCR=0 on empty PIC slot.\n        u64 location = 0xFFFF'FFFF'FFFF'FFFFull;")
        set(_ss2_old "        shared_dispatch_cache.fill({});")
        set(_ss2_new "        shared_dispatch_cache.fill(SharedDispatchCacheEntry{});")
        foreach(_idx RANGE 1 2)
            string(FIND "${_ss_norm}" "${_ss${_idx}_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 19.1.${_idx} anchor mismatch in ${_ss_file}")
            endif()
            string(REPLACE "${_ss${_idx}_old}" "${_ss${_idx}_new}" _ss_norm "${_ss_norm}")
        endforeach()
        file(WRITE "${_ss_file}" "${_ss_norm}")
        message(STATUS "[NEMC] Dynarmic overlay Hunk 19.1 applied: PIC invalid-location sentinel")
    endif()

    # ---------- Hunk 20.2: One-time Invariant-TSC calibration helper in a64_jitstate.h ----------
    set(_js_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_jitstate.h")
    file(READ "${_js_file}" _js_txt)
    string(REPLACE "\r\n" "\n" _js_norm "${_js_txt}")
    if(NOT _js_norm MATCHES "NEMC_OVERLAY_HUNK20_TSC_CAL_V2")
        if(_js_norm MATCHES "NEMC_OVERLAY_HUNK20_TSC_CAL")
            # Upgrade in-place from Hunk 20.2 v1 -> v2 (retry up to 3 attempts on OS preemption spike).
            set(_js_up_old [=[// NEMC_OVERLAY_HUNK20_TSC_CAL: One-time invariant-TSC calibration anchored to steady_clock::now().]=])
            set(_js_up_new [=[// NEMC_OVERLAY_HUNK20_TSC_CAL_V2: One-time invariant-TSC calibration anchored to steady_clock::now().]=])
            set(_js_up2_old [=[        const auto [tsc0, ns0] = sample();
        const auto spin_end = std::chrono::steady_clock::now() + std::chrono::milliseconds(5);
        while (std::chrono::steady_clock::now() < spin_end) {
            _mm_pause();
        }
        const auto [tsc1, ns1] = sample();
        if (tsc1 <= tsc0 || ns1 <= ns0) {
            return {};
        }
        const u64 dtsc = tsc1 - tsc0;
        const u64 dns = ns1 - ns0;
        if (dns == 0 || dns >= (u64{1} << 31)) {
            return {};
        }
        // Require TSC frequency within [500 MHz, 10 GHz].
        if (dtsc < (dns / 2) || dtsc > (dns * 10)) {
            return {};
        }
        const u64 mult_q32 = ((dns << 32) + (dtsc >> 1)) / dtsc;
        if (mult_q32 == 0) {
            return {};
        }
        return InvariantTscCalibration{true, tsc0, ns0, mult_q32};]=])
            set(_js_up2_new [=[        for (int attempt = 0; attempt < 3; ++attempt) {
            const auto [tsc0, ns0] = sample();
            const auto spin_end = std::chrono::steady_clock::now() + std::chrono::milliseconds(5);
            while (std::chrono::steady_clock::now() < spin_end) {
                _mm_pause();
            }
            const auto [tsc1, ns1] = sample();
            if (tsc1 <= tsc0 || ns1 <= ns0) continue;
            const u64 dtsc = tsc1 - tsc0;
            const u64 dns = ns1 - ns0;
            if (dns == 0 || dns >= (u64{1} << 31)) continue;
            // Require TSC frequency within [500 MHz, 10 GHz].
            if (dtsc < (dns / 2) || dtsc > (dns * 10)) continue;
            const u64 mult_q32 = ((dns << 32) + (dtsc >> 1)) / dtsc;
            if (mult_q32 == 0) continue;
            return InvariantTscCalibration{true, tsc0, ns0, mult_q32};
        }
        return {};]=])
            string(FIND "${_js_norm}" "${_js_up2_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 20.2.upgrade anchor mismatch in ${_js_file}")
            endif()
            string(REPLACE "${_js_up_old}" "${_js_up_new}" _js_norm "${_js_norm}")
            string(REPLACE "${_js_up2_old}" "${_js_up2_new}" _js_norm "${_js_norm}")
            file(WRITE "${_js_file}" "${_js_norm}")
            message(STATUS "[NEMC] Dynarmic overlay Hunk 20.2 upgraded to v2: 3-attempt TSC calibration retry")
        else()
            set(_js1_old "#include <atomic>")
            set(_js1_new [=[#include <atomic>
#include <chrono>
#include <utility>
#if defined(_MSC_VER)
#    include <intrin.h>
#elif defined(__x86_64__) || defined(__i386__)
#    include <cpuid.h>
#    include <x86intrin.h>
#endif]=])
            set(_js2_old "using CodePtr = const void*;")
            set(_js2_new [=[using CodePtr = const void*;

// NEMC_OVERLAY_HUNK20_TSC_CAL_V2: One-time invariant-TSC calibration anchored to steady_clock::now().
struct InvariantTscCalibration {
    bool valid = false;
    u64 tsc_base = 0;
    u64 tsc_ns_base = 0;
    u64 tsc_mult_q32 = 0;
};

inline const InvariantTscCalibration& GetInvariantTscCalibration() noexcept {
    static const InvariantTscCalibration cal = []() -> InvariantTscCalibration {
#if defined(_MSC_VER) || defined(__x86_64__) || defined(__i386__)
        u32 max_ext = 0;
        u32 ext_edx = 0;
#    if defined(_MSC_VER)
        int regs[4]{};
        __cpuid(regs, static_cast<int>(0x80000000u));
        max_ext = static_cast<u32>(regs[0]);
        if (max_ext >= 0x80000007u) {
            __cpuid(regs, static_cast<int>(0x80000007u));
            ext_edx = static_cast<u32>(regs[3]);
        }
#    else
        unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
        if (__get_cpuid(0x80000000u, &eax, &ebx, &ecx, &edx)) {
            max_ext = eax;
        }
        if (max_ext >= 0x80000007u && __get_cpuid(0x80000007u, &eax, &ebx, &ecx, &edx)) {
            ext_edx = edx;
        }
#    endif
        if (max_ext < 0x80000007u || (ext_edx & (1u << 8)) == 0u) {
            return {};
        }
        auto sample = []() -> std::pair<u64, u64> {
            u64 best_tsc = 0;
            u64 best_ns = 0;
            u64 best_span = ~u64{0};
            for (int k = 0; k < 3; ++k) {
                _mm_lfence();
                const u64 t0 = __rdtsc();
                const u64 ns = static_cast<u64>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                    std::chrono::steady_clock::now().time_since_epoch()).count());
                _mm_lfence();
                const u64 t1 = __rdtsc();
                const u64 span = (t1 >= t0) ? (t1 - t0) : ~u64{0};
                if (span < best_span) {
                    best_span = span;
                    best_tsc = t0 + (span >> 1);
                    best_ns = ns;
                }
            }
            return {best_tsc, best_ns};
        };
        for (int attempt = 0; attempt < 3; ++attempt) {
            const auto [tsc0, ns0] = sample();
            const auto spin_end = std::chrono::steady_clock::now() + std::chrono::milliseconds(5);
            while (std::chrono::steady_clock::now() < spin_end) {
                _mm_pause();
            }
            const auto [tsc1, ns1] = sample();
            if (tsc1 <= tsc0 || ns1 <= ns0) continue;
            const u64 dtsc = tsc1 - tsc0;
            const u64 dns = ns1 - ns0;
            if (dns == 0 || dns >= (u64{1} << 31)) continue;
            // Require TSC frequency within [500 MHz, 10 GHz].
            if (dtsc < (dns / 2) || dtsc > (dns * 10)) continue;
            const u64 mult_q32 = ((dns << 32) + (dtsc >> 1)) / dtsc;
            if (mult_q32 == 0) continue;
            return InvariantTscCalibration{true, tsc0, ns0, mult_q32};
        }
        return {};
#else
        return {};
#endif
    }();
    return cal;
}]=])
            foreach(_idx RANGE 1 2)
                string(FIND "${_js_norm}" "${_js${_idx}_old}" _pos)
                if(_pos EQUAL -1)
                    message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 20.2.${_idx} anchor mismatch in ${_js_file}")
                endif()
                string(REPLACE "${_js${_idx}_old}" "${_js${_idx}_new}" _js_norm "${_js_norm}")
            endforeach()
            file(WRITE "${_js_file}" "${_js_norm}")
            message(STATUS "[NEMC] Dynarmic overlay Hunk 20.2 applied: Invariant-TSC calibration helper (v2)")
        endif()
    endif()

    # ---------- Hunks 17.3 + 18.1 + 19.2: A64EmitX64 header updates in a64_emit_x64.h ----------
    set(_emh_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_emit_x64.h")
    file(READ "${_emh_file}" _emh_txt)
    string(REPLACE "\r\n" "\n" _emh_norm "${_emh_txt}")
    if(NOT _emh_norm MATCHES "NEMC_OVERLAY_HUNK18_2WAY_FDT")
        set(_emh1_old "    void SetDirectLoadingMode(bool loading) noexcept { direct_loading_mode = loading; }")
        set(_emh1_new [=[    void SetDirectLoadingMode(bool loading) noexcept { direct_loading_mode = loading; }
    void SetBurstCounterSlot(s32 slot) noexcept { burst_counter_slot = slot; }
    void UpdateFastDispatchEntry(IR::LocationDescriptor location, CodePtr new_ep);
    u32 GetPatchFanIn(u64 loc) const noexcept {
        const auto it = patch_information.find(IR::LocationDescriptor{loc});
        if (it == patch_information.end()) return 0u;
        const auto& pi = it->second;
        return static_cast<u32>(pi.jg.size() + pi.jz.size() + pi.jmp.size() + pi.mov_rcx.size());
    }
    void CollectFastDispatchLocations(tsl::robin_set<u64>& out) const {
        if (!fast_dispatch_table) return;
        for (size_t i = 0; i < fast_dispatch_table_set_count; ++i) {
            for (size_t w = 0; w < 2; ++w) {
                const u64 ld = fast_dispatch_table[i].ways[w].location_descriptor;
                if (ld != 0xFFFF'FFFF'FFFF'FFFFull && fast_dispatch_table[i].ways[w].code_ptr != nullptr) {
                    out.insert(ld);
                }
            }
        }
    }]=])
        set(_emh2_old "    bool direct_loading_mode = false;")
        set(_emh2_new "    bool direct_loading_mode = false;\n    s32 burst_counter_slot = -1;")
        set(_emh3_old [=[    struct FastDispatchEntry {
        u64 location_descriptor = 0xFFFF'FFFF'FFFF'FFFFull;
        const void* code_ptr = nullptr;
    };
    static_assert(sizeof(FastDispatchEntry) == 0x10);
    // NEMC_OVERLAY_HUNK10_FDT_L2: L2-friendly 512 KiB (0x8000, mask 0x7FFF0) for Direct-IR & Tier-0 depth-0, 256 KiB for nested depth>=1.
    static constexpr size_t ComputeFastDispatchTableSize(const A64::UserConfig& c) noexcept {
        if (c.code_cache_size <= 8u * 1024u * 1024u) return 0x4000u;
        return 0x8000u;
    }
    const size_t fast_dispatch_table_size;
    const u32 fast_dispatch_table_mask;
    // Shared emitters tail-dispatch through the executing thread's prelude and
    // therefore need no private 16 MiB dispatch table of their own.
    std::unique_ptr<FastDispatchEntry[]> fast_dispatch_table;]=])
        set(_emh3_new [=[    struct FastDispatchEntry {
        u64 location_descriptor = 0xFFFF'FFFF'FFFF'FFFFull;
        const void* code_ptr = nullptr;
    };
    static_assert(sizeof(FastDispatchEntry) == 0x10);
    // NEMC_OVERLAY_HUNK10_FDT_L2 NEMC_OVERLAY_HUNK18_2WAY_FDT: 2-way set-associative FDT (512 KiB = 16k sets x 2 ways, 32 B/set).
    struct FastDispatchSet {
        FastDispatchEntry ways[2];
    };
    static_assert(sizeof(FastDispatchSet) == 0x20);
    static constexpr size_t ComputeFastDispatchTableSize(const A64::UserConfig& c) noexcept {
        if (c.code_cache_size <= 8u * 1024u * 1024u) return 0x4000u;
        return 0x8000u;
    }
    const size_t fast_dispatch_table_set_count;
    const u32 fast_dispatch_table_mask;
    // Shared emitters tail-dispatch through the executing thread's prelude and
    // therefore need no private 16 MiB dispatch table of their own.
    std::unique_ptr<FastDispatchSet[]> fast_dispatch_table;]=])
        set(_emh4_old [=[    const void* terminal_handler_pop_rsb_hint_r11 = nullptr;
    const void* terminal_handler_fast_dispatch_hint_r11 = nullptr;
    FastDispatchEntry& (*fast_dispatch_table_lookup)(u64) = nullptr;]=])
        set(_emh4_new [=[    const void* terminal_handler_pop_rsb_hint_r11 = nullptr;
    const void* terminal_handler_fast_dispatch_hint_r11 = nullptr;
    const void* direct_pic_miss_resolve_r11 = nullptr;
    const void* direct_r11_halt_exit = nullptr;
    FastDispatchSet& (*fast_dispatch_table_lookup)(u64) = nullptr;]=])
        foreach(_idx RANGE 1 4)
            string(FIND "${_emh_norm}" "${_emh${_idx}_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 18.h.${_idx} anchor mismatch in ${_emh_file}")
            endif()
            string(REPLACE "${_emh${_idx}_old}" "${_emh${_idx}_new}" _emh_norm "${_emh_norm}")
        endforeach()
        file(WRITE "${_emh_file}" "${_emh_norm}")
        message(STATUS "[NEMC] Dynarmic overlay Hunk 17/18/19.h applied: a64_emit_x64.h 2-way FDT, PIC & Burst-Guard")
    endif()

    # ---------- Hunks 16.2b + 17.3b + 18.2 + 19.3 + 20.3: a64_emit_x64.cpp ----------
    set(_emc_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_emit_x64.cpp")
    file(READ "${_emc_file}" _emc_txt)
    string(REPLACE "\r\n" "\n" _emc_norm "${_emc_txt}")
    if(NOT _emc_norm MATCHES "NEMC_OVERLAY_V030_EMIT")
        set(_emc1_old [=[        , fast_dispatch_table_size(shared_optimized ? 0 : ComputeFastDispatchTableSize(conf))
        , fast_dispatch_table_mask(fast_dispatch_table_size ? static_cast<u32>((fast_dispatch_table_size - 1) * sizeof(FastDispatchEntry)) : 0u)
        , fast_dispatch_table(fast_dispatch_table_size ? std::make_unique<FastDispatchEntry[]>(fast_dispatch_table_size) : nullptr)]=])
        set(_emc1_new [=[        // NEMC_OVERLAY_V030_EMIT: 2-way set-associative FDT (same 512 KiB / 256 KiB footprint).
        , fast_dispatch_table_set_count(shared_optimized ? 0 : (ComputeFastDispatchTableSize(conf) / 2))
        , fast_dispatch_table_mask(fast_dispatch_table_set_count ? static_cast<u32>((fast_dispatch_table_set_count - 1) * sizeof(FastDispatchSet)) : 0u)
        , fast_dispatch_table(fast_dispatch_table_set_count ? std::make_unique<FastDispatchSet[]>(fast_dispatch_table_set_count) : nullptr)]=])

        set(_emc2_old "            || op == IR::Opcode::A64GetCNTPCT")
        set(_emc2_new "            || (op == IR::Opcode::A64GetCNTPCT && !(conf.wall_clock_cntpct && conf.cntfrq_el0 == 1'000'000'000u && GetInvariantTscCalibration().valid))")

        set(_emc3_old [=[    ASSERT_FALSE("Fault in shared JIT code is not a registered fastmem access: {:016x}", rip);
    return {};]=])
        set(_emc3_new [=[    fmt::print("dynarmic: Segfault in shared JIT code is not a registered fastmem access: {:016x}\n", rip);
    return FakeCall{0, 0};]=])

        set(_emc4_old [=[    const u8* const entrypoint = code.getCurr();
    EmitSharedLoopEntry();]=])
        set(_emc4_new [=[    const u8* const entrypoint = code.getCurr();
    if (!shared_optimized && direct_loading_mode && burst_counter_slot >= 0) {
        // NEMC_OVERLAY_HUNK17_BURST_COUNTER: 2-insn (~11B) counter ONLY on post-HUD burst blocks.
        // direct_loading_mode disables shared_loop_registers/flags, so RAX & RFLAGS are dead here.
        code.mov(rax, qword[r15 + offsetof(A64JitState, burst_counters_ptr)]);
        code.inc(dword[rax + static_cast<size_t>(burst_counter_slot) * sizeof(u32)]);
    }
    burst_counter_slot = -1;
    EmitSharedLoopEntry();]=])

        set(_emc5_old [=[void A64EmitX64::ClearFastDispatchTable() {
    if (fast_dispatch_table && conf.HasOptimization(OptimizationFlag::FastDispatch)) {
        std::fill_n(fast_dispatch_table.get(), fast_dispatch_table_size, FastDispatchEntry{});
    }
}]=])
        set(_emc5_new [=[void A64EmitX64::ClearFastDispatchTable() {
    if (fast_dispatch_table && conf.HasOptimization(OptimizationFlag::FastDispatch)) {
        std::fill_n(fast_dispatch_table.get(), fast_dispatch_table_set_count, FastDispatchSet{});
    }
}

void A64EmitX64::UpdateFastDispatchEntry(IR::LocationDescriptor location, CodePtr new_ep) {
    if (!fast_dispatch_table || !fast_dispatch_table_lookup ||
        !conf.HasOptimization(OptimizationFlag::FastDispatch)) {
        return;
    }
    auto& set = (*fast_dispatch_table_lookup)(location.Value());
    for (auto& way : set.ways) {
        if (way.location_descriptor == location.Value()) {
            way.code_ptr = new_ep;
        }
    }
}]=])

        set(_emc6_old [=[        code.cmp(rbx, qword[rbp + offsetof(FastDispatchEntry, location_descriptor)]);
        code.jne(fast_dispatch_cache_miss);
        code.jmp(ptr[rbp + offsetof(FastDispatchEntry, code_ptr)]);
        code.L(fast_dispatch_cache_miss);
        code.LookupBlock();
        Xbyak::Label shared_fill, dispatch;
        code.cmp(byte[r15 + offsetof(A64JitState, last_lookup_is_shared)], 0);
        code.jne(shared_fill, code.T_NEAR);
        code.mov(qword[rbp + offsetof(FastDispatchEntry, location_descriptor)], rbx);
        code.mov(ptr[rbp + offsetof(FastDispatchEntry, code_ptr)], rax);
        code.jmp(dispatch, code.T_NEAR);
        code.L(shared_fill);
        if (conf.shared_code_cache && conf.enable_baseline_hot_optimization)
            EmitSharedDispatchCacheFill(rax, rbx);
        code.L(dispatch);
        code.jmp(rax);
        PerfMapRegister(terminal_handler_fast_dispatch_hint, code.getCurr(), "a64_terminal_handler_fast_dispatch_hint");

        code.align();
        fast_dispatch_table_lookup = code.getCurr<FastDispatchEntry& (*)(u64)>();
        code.mov(code.ABI_PARAM2, reinterpret_cast<u64>(fast_dispatch_table.get()));
        if (code.HasHostFeature(HostFeature::SSE42)) {
            code.crc32(code.ABI_PARAM1, code.ABI_PARAM2);
        }
        code.and_(code.ABI_PARAM1.cvt32(), fast_dispatch_table_mask);
        code.lea(code.ABI_RETURN, code.ptr[code.ABI_PARAM2 + code.ABI_PARAM1]);
        code.ret();
        PerfMapRegister(fast_dispatch_table_lookup, code.getCurr(), "a64_fast_dispatch_table_lookup");

        code.align();
        terminal_handler_fast_dispatch_hint_r11 = code.getCurr<const void*>();
        code.cmp(dword[r15 + offsetof(A64JitState, halt_reason)], 0);
        code.jne(r11_halt_exit, code.T_NEAR);
        if (conf.enable_cycle_counting) {
            code.cmp(qword[rsp + ABI_SHADOW_SPACE + offsetof(StackLayout, cycles_remaining)], 0);
            code.jle(r11_halt_exit, code.T_NEAR);
        }
        code.mov(rcx, A64::LocationDescriptor::pc_mask);
        code.and_(rcx, r11);
        code.mov(ebx, dword[r15 + offsetof(A64JitState, fpcr)]);
        code.and_(ebx, A64::LocationDescriptor::fpcr_mask);
        code.shl(rbx, A64::LocationDescriptor::fpcr_shift);
        code.or_(rbx, rcx);
        code.L(rsb_cache_miss_r11);
        code.mov(r12, reinterpret_cast<u64>(fast_dispatch_table.get()));
        code.mov(rbp, rbx);
        if (code.HasHostFeature(HostFeature::SSE42)) {
            code.crc32(rbp, r12);
        }
        code.and_(ebp, fast_dispatch_table_mask);
        code.lea(rbp, ptr[r12 + rbp]);
        code.cmp(rbx, qword[rbp + offsetof(FastDispatchEntry, location_descriptor)]);
        code.jne(fast_dispatch_cache_miss_r11);
        code.jmp(ptr[rbp + offsetof(FastDispatchEntry, code_ptr)]);
        code.L(fast_dispatch_cache_miss_r11);
        code.mov(qword[r15 + offsetof(A64JitState, pc)], r11);
        code.jmp(fast_dispatch_cache_miss, code.T_NEAR);
        PerfMapRegister(terminal_handler_fast_dispatch_hint_r11, code.getCurr(), "a64_terminal_handler_fast_dispatch_hint_r11");]=])
        set(_emc6_new [=[        Xbyak::Label fdt_check_way1;
        code.cmp(rbx, qword[rbp + 0]);
        code.jne(fdt_check_way1, code.T_SHORT);
        code.jmp(ptr[rbp + 8]);
        code.L(fdt_check_way1);
        code.cmp(rbx, qword[rbp + 16]);
        code.jne(fast_dispatch_cache_miss);
        code.jmp(ptr[rbp + 24]);
        code.L(fast_dispatch_cache_miss);
        code.LookupBlock();
        Xbyak::Label shared_fill, dispatch;
        code.cmp(byte[r15 + offsetof(A64JitState, last_lookup_is_shared)], 0);
        code.jne(shared_fill, code.T_NEAR);
        // 2-way MRU shift: Way 0 -> Way 1, store (rbx, rax) into Way 0.
        code.mov(rcx, qword[rbp + 0]);
        code.mov(rdx, qword[rbp + 8]);
        code.mov(qword[rbp + 16], rcx);
        code.mov(qword[rbp + 24], rdx);
        code.mov(qword[rbp + 0], rbx);
        code.mov(ptr[rbp + 8], rax);
        code.jmp(dispatch, code.T_NEAR);
        code.L(shared_fill);
        if (conf.shared_code_cache && conf.enable_baseline_hot_optimization)
            EmitSharedDispatchCacheFill(rax, rbx);
        code.L(dispatch);
        code.jmp(rax);
        PerfMapRegister(terminal_handler_fast_dispatch_hint, code.getCurr(), "a64_terminal_handler_fast_dispatch_hint");

        code.align();
        fast_dispatch_table_lookup = code.getCurr<FastDispatchSet& (*)(u64)>();
        code.mov(code.ABI_PARAM2, reinterpret_cast<u64>(fast_dispatch_table.get()));
        if (code.HasHostFeature(HostFeature::SSE42)) {
            code.crc32(code.ABI_PARAM1, code.ABI_PARAM2);
        }
        code.and_(code.ABI_PARAM1.cvt32(), fast_dispatch_table_mask);
        code.lea(code.ABI_RETURN, code.ptr[code.ABI_PARAM2 + code.ABI_PARAM1]);
        code.ret();
        PerfMapRegister(fast_dispatch_table_lookup, code.getCurr(), "a64_fast_dispatch_table_lookup");

        code.align();
        terminal_handler_fast_dispatch_hint_r11 = code.getCurr<const void*>();
        code.cmp(dword[r15 + offsetof(A64JitState, halt_reason)], 0);
        code.jne(r11_halt_exit, code.T_NEAR);
        if (conf.enable_cycle_counting) {
            code.cmp(qword[rsp + ABI_SHADOW_SPACE + offsetof(StackLayout, cycles_remaining)], 0);
            code.jle(r11_halt_exit, code.T_NEAR);
        }
        code.mov(rcx, A64::LocationDescriptor::pc_mask);
        code.and_(rcx, r11);
        code.mov(ebx, dword[r15 + offsetof(A64JitState, fpcr)]);
        code.and_(ebx, A64::LocationDescriptor::fpcr_mask);
        code.shl(rbx, A64::LocationDescriptor::fpcr_shift);
        code.or_(rbx, rcx);
        code.L(rsb_cache_miss_r11);
        code.mov(r12, reinterpret_cast<u64>(fast_dispatch_table.get()));
        code.mov(rbp, rbx);
        if (code.HasHostFeature(HostFeature::SSE42)) {
            code.crc32(rbp, r12);
        }
        code.and_(ebp, fast_dispatch_table_mask);
        code.lea(rbp, ptr[r12 + rbp]);
        Xbyak::Label fdt_r11_check_way1;
        code.cmp(rbx, qword[rbp + 0]);
        code.jne(fdt_r11_check_way1, code.T_SHORT);
        code.jmp(ptr[rbp + 8]);
        code.L(fdt_r11_check_way1);
        code.cmp(rbx, qword[rbp + 16]);
        code.jne(fast_dispatch_cache_miss_r11);
        code.jmp(ptr[rbp + 24]);
        code.L(fast_dispatch_cache_miss_r11);
        code.mov(qword[r15 + offsetof(A64JitState, pc)], r11);
        code.jmp(fast_dispatch_cache_miss, code.T_NEAR);
        PerfMapRegister(terminal_handler_fast_dispatch_hint_r11, code.getCurr(), "a64_terminal_handler_fast_dispatch_hint_r11");

        // NEMC_OVERLAY_HUNK19_PIC_RESOLVE: Data-driven per-site PIC miss helper (W^X & ClearCache-safe).
        // Inputs: r11=guest PC, rbx=location_descriptor, r10=&shared_dispatch_cache[slot], [rsp]=ret to `jmp rax`.
        code.align();
        direct_pic_miss_resolve_r11 = code.getCurr<const void*>();
        code.mov(r12, reinterpret_cast<u64>(fast_dispatch_table.get()));
        code.mov(rbp, rbx);
        if (code.HasHostFeature(HostFeature::SSE42)) {
            code.crc32(rbp, r12);
        }
        code.and_(ebp, fast_dispatch_table_mask);
        code.lea(rbp, ptr[r12 + rbp]);
        Xbyak::Label pic_fdt_way1, pic_fdt_hit, pic_fdt_miss;
        code.cmp(rbx, qword[rbp + 0]);
        code.jne(pic_fdt_way1, code.T_SHORT);
        code.mov(rax, qword[rbp + 8]);
        code.jmp(pic_fdt_hit, code.T_SHORT);
        code.L(pic_fdt_way1);
        code.cmp(rbx, qword[rbp + 16]);
        code.jne(pic_fdt_miss, code.T_SHORT);
        code.mov(rax, qword[rbp + 24]);
        code.L(pic_fdt_hit);
        code.mov(ecx, dword[r10 + offsetof(A64JitState::SharedDispatchCacheEntry, replacement)]);
        code.xor_(dword[r10 + offsetof(A64JitState::SharedDispatchCacheEntry, replacement)],
                  u32(sizeof(A64JitState::SharedDispatchCacheEntry)));
        code.mov(qword[r10 + rcx + offsetof(A64JitState::SharedDispatchCacheEntry, location)], rbx);
        code.mov(qword[r10 + rcx + offsetof(A64JitState::SharedDispatchCacheEntry, entrypoint)], rax);
        code.ret();
        code.L(pic_fdt_miss);
        // Pop and discard JIT return address so RSP matches RunCode's Win64 aligned frame and
        // we never return into a JIT block that LookupBlock/ClearCache might invalidate.
        code.add(rsp, 8);
        code.mov(qword[r15 + offsetof(A64JitState, pc)], r11);
        code.jmp(fast_dispatch_cache_miss, code.T_NEAR);
        PerfMapRegister(direct_pic_miss_resolve_r11, code.getCurr(), "a64_direct_pic_miss_resolve_r11");]=])

        set(_emc7_old [=[    code.L(r11_halt_exit);
    code.mov(qword[r15 + offsetof(A64JitState, pc)], r11);]=])
        set(_emc7_new [=[    code.L(r11_halt_exit);
    direct_r11_halt_exit = code.getCurr<const void*>();
    code.mov(qword[r15 + offsetof(A64JitState, pc)], r11);]=])

        set(_emc8_old [=[void A64EmitX64::EmitA64GetCNTPCT(A64EmitContext& ctx, IR::Inst* inst) {
    ctx.reg_alloc.HostCall(inst);
    if (!conf.wall_clock_cntpct) {
        code.UpdateTicks();
    }
    GetUserCallback<&A64::UserCallbacks::GetCNTPCT>().EmitCall(code);
    EmitReloadCachedRegisters();
}]=])
        set(_emc8_new [=[void A64EmitX64::EmitA64GetCNTPCT(A64EmitContext& ctx, IR::Inst* inst) {
    if (conf.wall_clock_cntpct && conf.cntfrq_el0 == 1'000'000'000u && GetInvariantTscCalibration().valid) {
        // NEMC_OVERLAY_HUNK20_INLINE_RDTSC: calibrated invariant-TSC (~8-10ns vs ~60ns HostCall).
        const Xbyak::Reg64 lo = ctx.reg_alloc.ScratchGpr(HostLoc::RAX);
        const Xbyak::Reg64 hi = ctx.reg_alloc.ScratchGpr(HostLoc::RDX);
        const Xbyak::Reg64 zero = ctx.reg_alloc.ScratchGpr();
        code.rdtsc();
        code.shl(hi, 32);
        code.or_(lo, hi);
        code.xor_(zero.cvt32(), zero.cvt32());
        code.sub(lo, qword[r15 + offsetof(A64JitState, tsc_base)]);
        code.cmovb(lo, zero);
        code.mul(qword[r15 + offsetof(A64JitState, tsc_mult_q32)]);
        code.shrd(lo, hi, u8(32));
        code.add(lo, qword[r15 + offsetof(A64JitState, tsc_ns_base)]);
        ctx.reg_alloc.DefineValue(inst, lo);
        return;
    }
    ctx.reg_alloc.HostCall(inst);
    if (!conf.wall_clock_cntpct) {
        code.UpdateTicks();
    }
    GetUserCallback<&A64::UserCallbacks::GetCNTPCT>().EmitCall(code);
    EmitReloadCachedRegisters();
}]=])

        set(_emc9_old [=[    if (!conf.HasOptimization(OptimizationFlag::FastDispatch) || is_single_step) {
        EmitSharedPCFlush();
        code.ReturnFromRunCode();
        return;
    }

    code.jmp(shared_pc_in_r11 ? terminal_handler_fast_dispatch_hint_r11 : terminal_handler_fast_dispatch_hint);
}]=])
        set(_emc9_new [=[    if (!conf.HasOptimization(OptimizationFlag::FastDispatch) || is_single_step) {
        EmitSharedPCFlush();
        code.ReturnFromRunCode();
        return;
    }
    if (!direct_loading_mode && !conf.enable_baseline_hot_optimization &&
        !conf.recompile_on_fastmem_failure && direct_pic_miss_resolve_r11 && direct_r11_halt_exit) {
        EmitSharedLoopFlush();
        const u64 source = initial_location.Value();
        const auto slot = (((source >> 2) ^ (source >> 12) ^ (source >> 32))
            & (A64JitState::SharedDispatchCacheSize / 2 - 1)) * 2;
        const auto offset = offsetof(A64JitState, shared_dispatch_cache)
            + slot * sizeof(A64JitState::SharedDispatchCacheEntry);
        if (!shared_pc_in_r11) {
            code.mov(r11, qword[r15 + offsetof(A64JitState, pc)]);
        }
        code.cmp(dword[r15 + offsetof(A64JitState, halt_reason)], 0);
        code.jne(direct_r11_halt_exit);
        if (conf.enable_cycle_counting) {
            code.cmp(qword[rsp + ABI_SHADOW_SPACE + offsetof(StackLayout, cycles_remaining)], 0);
            code.jle(direct_r11_halt_exit);
        }
        code.mov(rbx, r11);
        code.shl(rbx, 8);
        code.shr(rbx, 8);
        if (shared_static_fpcr) {
            const u64 fpcr = initial_location.Value() &
                (u64(A64::LocationDescriptor::fpcr_mask) << A64::LocationDescriptor::fpcr_shift);
            if (fpcr != 0) {
                code.mov(rcx, fpcr);
                code.or_(rbx, rcx);
            }
        } else {
            code.mov(ecx, dword[r15 + offsetof(A64JitState, fpcr)]);
            code.and_(ecx, A64::LocationDescriptor::fpcr_mask);
            code.shl(rcx, A64::LocationDescriptor::fpcr_shift);
            code.or_(rbx, rcx);
        }
        Xbyak::Label check_way1, pic_miss;
        code.cmp(qword[r15 + offset + 0], rbx);
        code.jne(check_way1, code.T_SHORT);
        code.jmp(qword[r15 + offset + 8]);
        code.L(check_way1);
        code.cmp(qword[r15 + offset + 32], rbx);
        code.jne(pic_miss, code.T_SHORT);
        code.jmp(qword[r15 + offset + 40]);
        code.L(pic_miss);
        code.lea(r10, ptr[r15 + offset]);
        code.call(direct_pic_miss_resolve_r11);
        code.jmp(rax);
        return;
    }

    code.jmp(shared_pc_in_r11 ? terminal_handler_fast_dispatch_hint_r11 : terminal_handler_fast_dispatch_hint);
}]=])

        set(_emc10_old [=[    if (conf.HasOptimization(OptimizationFlag::FastDispatch)) {
        code.DisableWriting();
        (*fast_dispatch_table_lookup)(location.Value()) = {};
        code.EnableWriting();
    }]=])
        set(_emc10_new [=[    if (conf.HasOptimization(OptimizationFlag::FastDispatch)) {
        code.DisableWriting();
        auto& set = (*fast_dispatch_table_lookup)(location.Value());
        for (auto& way : set.ways) {
            if (way.location_descriptor == location.Value()) {
                way = {};
            }
        }
        code.EnableWriting();
    }]=])

        foreach(_idx RANGE 1 10)
            string(FIND "${_emc_norm}" "${_emc${_idx}_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 18/19/20.cpp.${_idx} anchor mismatch in ${_emc_file}")
            endif()
            string(REPLACE "${_emc${_idx}_old}" "${_emc${_idx}_new}" _emc_norm "${_emc_norm}")
        endforeach()
        file(WRITE "${_emc_file}" "${_emc_norm}")
        message(STATUS "[NEMC] Dynarmic overlay Hunks 16-20 applied to a64_emit_x64.cpp")
    endif()

    # ---------- Hunk 18.3: 2-Way FastDispatchSet eviction in a64_baseline_cache.inc ----------
    set(_bc_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_baseline_cache.inc")
    if(EXISTS "${_bc_file}")
        file(READ "${_bc_file}" _bc_txt)
        string(REPLACE "\r\n" "\n" _bc_norm "${_bc_txt}")
        if(NOT _bc_norm MATCHES "NEMC_OVERLAY_HUNK18_BASELINE_CACHE")
            set(_bc_old [=[            if (fast_dispatch_table_lookup) {
                auto& dispatch = (*fast_dispatch_table_lookup)(allocation.location);
                if (dispatch.code_ptr == entrypoint)
                    dispatch = {};
            }]=])
            set(_bc_new [=[            if (fast_dispatch_table_lookup) {
                // NEMC_OVERLAY_HUNK18_BASELINE_CACHE: clear matching way in 2-way FastDispatchSet.
                auto& set = (*fast_dispatch_table_lookup)(allocation.location);
                for (auto& way : set.ways) {
                    if (way.code_ptr == entrypoint)
                        way = {};
                }
            }]=])
            string(FIND "${_bc_norm}" "${_bc_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 18.3 anchor mismatch in ${_bc_file}")
            endif()
            string(REPLACE "${_bc_old}" "${_bc_new}" _bc_norm "${_bc_norm}")
            file(WRITE "${_bc_file}" "${_bc_norm}")
            message(STATUS "[NEMC] Dynarmic overlay Hunk 18.3 applied: a64_baseline_cache.inc 2-way FDT eviction")
        endif()
    endif()

    # ---------- Hunk 18.4: 2-Way FastDispatchSet lookup/fill in a64_baseline_emit.inc ----------
    set(_be_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_baseline_emit.inc")
    if(EXISTS "${_be_file}")
        file(READ "${_be_file}" _be_txt)
        string(REPLACE "\r\n" "\n" _be_norm "${_be_txt}")
        if(NOT _be_norm MATCHES "NEMC_OVERLAY_HUNK18_BASELINE_EMIT")
            set(_be1_old [=[        baseline_slot();
        code.cmp(code.qword[code.rdx + offsetof(FastDispatchEntry, location_descriptor)], code.rbp);
        code.jne(lookup, code.T_NEAR);
        code.jmp(code.qword[code.rdx + offsetof(FastDispatchEntry, code_ptr)]);]=])
            set(_be1_new [=[        // NEMC_OVERLAY_HUNK18_BASELINE_EMIT: 2-way FDT lookup in shared_indirect_lookup.
        baseline_slot();
        Xbyak::Label baseline_fdt_way1;
        code.cmp(code.qword[code.rdx + 0], code.rbp);
        code.jne(baseline_fdt_way1, code.T_SHORT);
        code.jmp(code.qword[code.rdx + 8]);
        code.L(baseline_fdt_way1);
        code.cmp(code.qword[code.rdx + 16], code.rbp);
        code.jne(lookup, code.T_NEAR);
        code.jmp(code.qword[code.rdx + 24]);]=])
            set(_be2_old [=[        baseline_slot();
        code.mov(code.qword[code.rdx + offsetof(FastDispatchEntry, location_descriptor)], code.rbp);
        code.mov(code.qword[code.rdx + offsetof(FastDispatchEntry, code_ptr)], code.rax);]=])
            set(_be2_new [=[        baseline_slot();
        code.mov(code.rcx, code.qword[code.rdx + 0]);
        code.mov(code.r12, code.qword[code.rdx + 8]);
        code.mov(code.qword[code.rdx + 16], code.rcx);
        code.mov(code.qword[code.rdx + 24], code.r12);
        code.mov(code.qword[code.rdx + 0], code.rbp);
        code.mov(code.qword[code.rdx + 8], code.rax);]=])
            foreach(_idx RANGE 1 2)
                string(FIND "${_be_norm}" "${_be${_idx}_old}" _pos)
                if(_pos EQUAL -1)
                    message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 18.4.${_idx} anchor mismatch in ${_be_file}")
                endif()
                string(REPLACE "${_be${_idx}_old}" "${_be${_idx}_new}" _be_norm "${_be_norm}")
            endforeach()
            file(WRITE "${_be_file}" "${_be_norm}")
            message(STATUS "[NEMC] Dynarmic overlay Hunk 18.4 applied: a64_baseline_emit.inc 2-way FDT lookup/fill")
        endif()
    endif()

    # ---------- Hunk 17.4 + 20.4: Adaptive Burst-Guard + Heat Meta + TSC state in a64_baseline_jit.inc ----------
    set(_bj_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_baseline_jit.inc")
    file(READ "${_bj_file}" _bj_txt)
    string(REPLACE "\r\n" "\n" _bj_norm "${_bj_txt}")
    if(NOT _bj_norm MATCHES "NEMC_OVERLAY_HUNK17_BURST_GUARD")
        set(_bj1_old [=[    std::unordered_map<u64, HotBlockSamples> hot_samples;
    std::unordered_map<u64, u32> direct_hot_pcs;
    u64 direct_post_hud_compiled = 0;
    u64 direct_prewarmed_blocks = 0;
    u32 hot_sample_sequence = 1;

    bool CompileDirectSuperblockForPrewarm(IR::LocationDescriptor target_location) {
        // NEMC_OVERLAY_HUNK12_PREWARM_HELPER: compile missing post-HUD Superblock without triggering ClearCache.
        const A64::LocationDescriptor direct_loc{target_location};
        constexpr size_t min_prewarm_headroom = 2u * 1024u * 1024u;
        if (block_of_code.SpaceRemaining() < min_prewarm_headroom)
            return false;
        block_of_code.EnsureMemoryCommitted(1u * 1024u * 1024u);
        std::vector<u64> trace_pcs;
        trace_pcs.reserve(64);
        const auto get_code = [this, &trace_pcs](u64 pc) {
            const auto word = conf.callbacks->MemoryReadCode(pc);
            if (word) trace_pcs.push_back(pc);
            return word;
        };
        IR::Block ir_block = A64::TranslateTrace(
            direct_loc, get_code,
            {conf.define_unpredictable_behaviour, conf.wall_clock_cntpct, conf.hook_hint_instructions},
            false,
            conf.HasOptimization(OptimizationFlag::GetSetElimination) && !conf.enable_cycle_counting);
        Optimization::PolyfillPass(ir_block, polyfill_options);
        Optimization::A64CallbackConfigPass(ir_block, conf);
        Optimization::NamingPass(ir_block);
        if (conf.HasOptimization(OptimizationFlag::GetSetElimination)) {
            Optimization::A64GetSetElimination(ir_block, conf.check_halt_on_memory_access, conf.memory_callbacks_preserve_state);
            Optimization::DeadCodeElimination(ir_block);
        }
        if (conf.HasOptimization(OptimizationFlag::ConstProp)) {
            Optimization::ConstantPropagation(ir_block);
            Optimization::DeadCodeElimination(ir_block);
        }
        if (conf.HasOptimization(OptimizationFlag::MiscIROpt)) {
            Optimization::A64MergeInterpretBlocksPass(ir_block, conf.callbacks);
        }
        Optimization::IdentityRemovalPass(ir_block);
#ifndef NDEBUG
        Optimization::VerificationPass(ir_block);
#endif
        emitter.SetDirectLoadingMode(false);
        if (!trace_pcs.empty()) emitter.SetPendingBlockRanges(trace_pcs);
        ++cache_statistics.compiled_blocks;
        ++direct_prewarmed_blocks;
        (void)emitter.Emit(ir_block);
        return true;
    }

    void InitializeBaselineState() {
        InitializeA64BaselineState(jit_state);]=])
        set(_bj1_new [=[    // NEMC_OVERLAY_HUNK17_BURST_GUARD: Post-HUD Adaptive Burst-Guard + Real Heat Metadata.
    struct DirectCompileMeta {
        u32 seq = 0;
        bool promoted = false;
    };
    struct BurstCandidate {
        u64 loc = 0;
        u64 created_epoch_ms = 0;
        u16 slot = 0;
    };
    static constexpr std::size_t kBurstCounterSlots = 4096u;
    static constexpr u64 kBurstWindowMs = 16u;
    static constexpr u64 kBurstCompileUsThreshold = 1500u;
    static constexpr u32 kBurstCompileCountThreshold = 16u;
    static constexpr u64 kBurstColdExpiryMs = 2000u;
    static constexpr u64 kBurstWarmupPhaseMs = 2000u;

    std::unordered_map<u64, HotBlockSamples> hot_samples;
    std::unordered_map<u64, DirectCompileMeta> direct_hot_pcs;
    u32 direct_compile_seq = 0;
    u64 direct_post_hud_compiled = 0;
    u64 direct_prewarmed_blocks = 0;
    u64 direct_burst_fast_blocks = 0;
    u64 direct_burst_promoted_blocks = 0;
    u32 hot_sample_sequence = 1;

    std::array<u32, kBurstCounterSlots> burst_counters{};
    std::vector<u16> burst_free_slots;
    std::vector<BurstCandidate> burst_candidates;
    bool burst_slots_initialized = false;
    std::atomic<bool> has_pending_burst_promotions{false};
    u64 burst_window_start_ms = 0;
    u64 burst_window_compile_us = 0;
    u32 burst_window_compile_count = 0;
    u64 post_hud_start_ms = 0;

    static u64 SteadyNowMs() noexcept {
        return static_cast<u64>(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
    }

    void ResetBurstGuardState(bool clear_hot_pcs) {
        burst_counters.fill(0u);
        burst_candidates.clear();
        burst_free_slots.clear();
        burst_free_slots.reserve(kBurstCounterSlots);
        for (std::size_t i = kBurstCounterSlots; i > 0; --i) {
            burst_free_slots.push_back(static_cast<u16>(i - 1));
        }
        burst_slots_initialized = true;
        has_pending_burst_promotions.store(false, std::memory_order_release);
        burst_window_start_ms = 0;
        burst_window_compile_us = 0;
        burst_window_compile_count = 0;
        if (clear_hot_pcs) {
            direct_hot_pcs.clear();
            direct_compile_seq = 0;
            post_hud_start_ms = SharedCodeCacheAccess::IsGlobalLoadingPhase() ? 0 : SteadyNowMs();
        }
    }

    CodePtr CompileDirectSuperblock(IR::LocationDescriptor target_location, bool count_as_prewarm) {
        const A64::LocationDescriptor direct_loc{target_location};
        constexpr size_t min_headroom = 2u * 1024u * 1024u;
        if (block_of_code.SpaceRemaining() < min_headroom)
            return nullptr;
        block_of_code.EnsureMemoryCommitted(1u * 1024u * 1024u);
        std::vector<u64> trace_pcs;
        trace_pcs.reserve(64);
        const auto get_code = [this, &trace_pcs](u64 pc) {
            const auto word = conf.callbacks->MemoryReadCode(pc);
            if (word) trace_pcs.push_back(pc);
            return word;
        };
        IR::Block ir_block = A64::TranslateTrace(
            direct_loc, get_code,
            {conf.define_unpredictable_behaviour, conf.wall_clock_cntpct, conf.hook_hint_instructions},
            false,
            conf.HasOptimization(OptimizationFlag::GetSetElimination) && !conf.enable_cycle_counting);
        Optimization::PolyfillPass(ir_block, polyfill_options);
        Optimization::A64CallbackConfigPass(ir_block, conf);
        Optimization::NamingPass(ir_block);
        if (conf.HasOptimization(OptimizationFlag::GetSetElimination)) {
            Optimization::A64GetSetElimination(ir_block, conf.check_halt_on_memory_access, conf.memory_callbacks_preserve_state);
            Optimization::DeadCodeElimination(ir_block);
        }
        if (conf.HasOptimization(OptimizationFlag::ConstProp)) {
            Optimization::ConstantPropagation(ir_block);
            Optimization::DeadCodeElimination(ir_block);
        }
        if (conf.HasOptimization(OptimizationFlag::MiscIROpt)) {
            Optimization::A64MergeInterpretBlocksPass(ir_block, conf.callbacks);
        }
        Optimization::IdentityRemovalPass(ir_block);
#ifndef NDEBUG
        Optimization::VerificationPass(ir_block);
#endif
        emitter.SetDirectLoadingMode(false);
        emitter.SetBurstCounterSlot(-1);
        if (!trace_pcs.empty()) emitter.SetPendingBlockRanges(trace_pcs);
        ++cache_statistics.compiled_blocks;
        if (count_as_prewarm) ++direct_prewarmed_blocks;
        return emitter.Emit(ir_block).entrypoint;
    }

    bool CompileDirectSuperblockForPrewarm(IR::LocationDescriptor target_location) {
        // NEMC_OVERLAY_HUNK12_PREWARM_HELPER: compile missing post-HUD Superblock without triggering ClearCache.
        return CompileDirectSuperblock(target_location, true) != nullptr;
    }

    void InitializeBaselineState() {
        InitializeA64BaselineState(jit_state);
        if (!burst_slots_initialized) {
            ResetBurstGuardState(false);
        }
        jit_state.burst_counters_ptr = burst_counters.data();
        const auto& tsc = GetInvariantTscCalibration();
        if (tsc.valid) {
            jit_state.tsc_base = tsc.tsc_base;
            jit_state.tsc_ns_base = tsc.tsc_ns_base;
            jit_state.tsc_mult_q32 = tsc.tsc_mult_q32;
        }]=])

        set(_bj2_old [=[            const bool in_loading = SharedCodeCacheAccess::IsGlobalLoadingPhase();
            std::vector<u64> trace_pcs;
            IR::Block ir_block = [&]() -> IR::Block {
                if (in_loading || direct_loc.SingleStepping()) {
                    const auto get_code = [this](u64 pc) { return conf.callbacks->MemoryReadCode(pc); };
                    return A64::Translate(
                        direct_loc, get_code,
                        {conf.define_unpredictable_behaviour, conf.wall_clock_cntpct, conf.hook_hint_instructions});
                }
                trace_pcs.reserve(64);
                const auto get_code = [this, &trace_pcs](u64 pc) {
                    const auto word = conf.callbacks->MemoryReadCode(pc);
                    if (word) trace_pcs.push_back(pc);
                    return word;
                };
                return A64::TranslateTrace(
                    direct_loc, get_code,
                    {conf.define_unpredictable_behaviour, conf.wall_clock_cntpct, conf.hook_hint_instructions},
                    false,
                    conf.HasOptimization(OptimizationFlag::GetSetElimination) && !conf.enable_cycle_counting);
            }();
            Optimization::PolyfillPass(ir_block, polyfill_options);
            Optimization::A64CallbackConfigPass(ir_block, conf);
            Optimization::NamingPass(ir_block);
            if (conf.HasOptimization(OptimizationFlag::GetSetElimination)) {
                Optimization::A64GetSetElimination(ir_block, conf.check_halt_on_memory_access, conf.memory_callbacks_preserve_state);
                Optimization::DeadCodeElimination(ir_block);
            }
            if (conf.HasOptimization(OptimizationFlag::ConstProp)) {
                Optimization::ConstantPropagation(ir_block);
                Optimization::DeadCodeElimination(ir_block);
            }
            if (conf.HasOptimization(OptimizationFlag::MiscIROpt)) {
                Optimization::A64MergeInterpretBlocksPass(ir_block, conf.callbacks);
            }
            Optimization::IdentityRemovalPass(ir_block);
#ifndef NDEBUG
            Optimization::VerificationPass(ir_block);
#endif
            emitter.SetDirectLoadingMode(in_loading);
            if (!trace_pcs.empty()) emitter.SetPendingBlockRanges(trace_pcs);
            ++cache_statistics.compiled_blocks;
            if (!in_loading && !direct_loc.SingleStepping()) {
                ++direct_post_hud_compiled;
                if (direct_hot_pcs.size() < 8192u || direct_hot_pcs.contains(current_location.Value())) {
                    auto& cnt = direct_hot_pcs[current_location.Value()];
                    if (cnt < std::numeric_limits<u32>::max()) ++cnt;
                }
            }
            return emitter.Emit(ir_block).entrypoint;]=])
        set(_bj2_new [=[            const bool in_loading = SharedCodeCacheAccess::IsGlobalLoadingPhase();
            const bool post_hud_normal_eligible = !in_loading && !direct_loc.SingleStepping();
            using Clock = std::chrono::steady_clock;
            Clock::time_point compile_started{};
            u64 now_ms = 0;
            bool in_burst = false;
            if (post_hud_normal_eligible) {
                compile_started = Clock::now();
                now_ms = static_cast<u64>(std::chrono::duration_cast<std::chrono::milliseconds>(
                    compile_started.time_since_epoch()).count());
                if (post_hud_start_ms == 0) post_hud_start_ms = now_ms;
                if (burst_window_start_ms == 0 || (now_ms >= burst_window_start_ms && (now_ms - burst_window_start_ms) >= kBurstWindowMs)) {
                    burst_window_start_ms = now_ms;
                    burst_window_compile_us = 0;
                    burst_window_compile_count = 0;
                }
                in_burst = (burst_window_compile_us >= kBurstCompileUsThreshold) ||
                           (burst_window_compile_count >= kBurstCompileCountThreshold);
            }
            const bool fast_chained = in_loading || direct_loc.SingleStepping() || in_burst;
            std::vector<u64> trace_pcs;
            IR::Block ir_block = [&]() -> IR::Block {
                if (fast_chained) {
                    const auto get_code = [this](u64 pc) { return conf.callbacks->MemoryReadCode(pc); };
                    return A64::Translate(
                        direct_loc, get_code,
                        {conf.define_unpredictable_behaviour, conf.wall_clock_cntpct, conf.hook_hint_instructions});
                }
                trace_pcs.reserve(64);
                const auto get_code = [this, &trace_pcs](u64 pc) {
                    const auto word = conf.callbacks->MemoryReadCode(pc);
                    if (word) trace_pcs.push_back(pc);
                    return word;
                };
                return A64::TranslateTrace(
                    direct_loc, get_code,
                    {conf.define_unpredictable_behaviour, conf.wall_clock_cntpct, conf.hook_hint_instructions},
                    false,
                    conf.HasOptimization(OptimizationFlag::GetSetElimination) && !conf.enable_cycle_counting);
            }();
            Optimization::PolyfillPass(ir_block, polyfill_options);
            Optimization::A64CallbackConfigPass(ir_block, conf);
            Optimization::NamingPass(ir_block);
            if (conf.HasOptimization(OptimizationFlag::GetSetElimination)) {
                Optimization::A64GetSetElimination(ir_block, conf.check_halt_on_memory_access, conf.memory_callbacks_preserve_state);
                Optimization::DeadCodeElimination(ir_block);
            }
            if (conf.HasOptimization(OptimizationFlag::ConstProp)) {
                Optimization::ConstantPropagation(ir_block);
                Optimization::DeadCodeElimination(ir_block);
            }
            if (conf.HasOptimization(OptimizationFlag::MiscIROpt)) {
                Optimization::A64MergeInterpretBlocksPass(ir_block, conf.callbacks);
            }
            Optimization::IdentityRemovalPass(ir_block);
#ifndef NDEBUG
            Optimization::VerificationPass(ir_block);
#endif
            s32 burst_slot = -1;
            if (post_hud_normal_eligible && in_burst) {
                ++direct_burst_fast_blocks;
                if (!burst_free_slots.empty()) {
                    const u16 s = burst_free_slots.back();
                    burst_free_slots.pop_back();
                    burst_counters[s] = 0u;
                    burst_candidates.push_back(BurstCandidate{current_location.Value(), now_ms, s});
                    has_pending_burst_promotions.store(true, std::memory_order_release);
                    burst_slot = static_cast<s32>(s);
                }
            }
            emitter.SetDirectLoadingMode(fast_chained);
            emitter.SetBurstCounterSlot(burst_slot);
            if (!trace_pcs.empty()) emitter.SetPendingBlockRanges(trace_pcs);
            ++cache_statistics.compiled_blocks;
            if (post_hud_normal_eligible) {
                ++direct_post_hud_compiled;
                if (direct_hot_pcs.size() < 32768u) {
                    auto [it, inserted] = direct_hot_pcs.emplace(
                        current_location.Value(), DirectCompileMeta{direct_compile_seq, false});
                    if (inserted) ++direct_compile_seq;
                }
            }
            const CodePtr ep = emitter.Emit(ir_block).entrypoint;
            if (post_hud_normal_eligible) {
                const auto elapsed_us = static_cast<u64>(std::chrono::duration_cast<std::chrono::microseconds>(
                    Clock::now() - compile_started).count());
                burst_window_compile_us += elapsed_us;
                ++burst_window_compile_count;
            }
            return ep;]=])

        foreach(_idx RANGE 1 2)
            string(FIND "${_bj_norm}" "${_bj${_idx}_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 17.4.${_idx} anchor mismatch in ${_bj_file}")
            endif()
            string(REPLACE "${_bj${_idx}_old}" "${_bj${_idx}_new}" _bj_norm "${_bj_norm}")
        endforeach()
        file(WRITE "${_bj_file}" "${_bj_norm}")
        message(STATUS "[NEMC] Dynarmic overlay Hunk 17.4 applied: Adaptive Burst-Guard + TSC state init")
    endif()

    # ---------- Hunks 17.5 + 19.4: PromoteHotBurstBlocks, Heat-Ranked SnapshotHotLocations, & Invalidation ----------
    set(_if_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_interface.cpp")
    file(READ "${_if_file}" _if_txt)
    string(REPLACE "\r\n" "\n" _if_norm "${_if_txt}")
    if(NOT _if_norm MATCHES "NEMC_OVERLAY_HUNK17_PROMOTE")
        set(_if1_old [=[    std::vector<std::pair<u64, u32>> SnapshotHotLocations() const {
        std::vector<std::pair<u64, u32>> out;
        out.reserve(direct_hot_pcs.size());
        for (const auto& [loc, count] : direct_hot_pcs) {
            out.emplace_back(loc, count);
        }
        return out;
    }

    Jit::DirectTierStats GetDirectTierStats() const {
        return Jit::DirectTierStats{
            .post_hud_compiled_blocks = direct_post_hud_compiled,
            .prewarmed_blocks = direct_prewarmed_blocks,
            .full_clears = cache_statistics.full_clears,
        };
    }]=])
        set(_if1_new [=[    // NEMC_OVERLAY_HUNK17_PROMOTE: Real heat-ranked SnapshotHotLocations + Selective Burst Promotion.
    std::vector<std::pair<u64, u32>> SnapshotHotLocations() const {
        tsl::robin_set<u64> rsb_locs;
        for (const u64 ld : jit_state.rsb_location_descriptors) {
            if (ld != 0xFFFF'FFFF'FFFF'FFFFull) rsb_locs.insert(ld);
        }
        tsl::robin_set<u64> fdt_pic_locs;
        emitter.CollectFastDispatchLocations(fdt_pic_locs);
        for (const auto& entry : jit_state.shared_dispatch_cache) {
            if (entry.entrypoint != nullptr && entry.location != 0xFFFF'FFFF'FFFF'FFFFull) {
                fdt_pic_locs.insert(entry.location);
            }
        }
        std::vector<std::pair<u64, u32>> out;
        out.reserve(direct_hot_pcs.size());
        for (const auto& [loc, meta] : direct_hot_pcs) {
            u32 score = 1u;
            if (rsb_locs.contains(loc)) score += 200u;
            if (fdt_pic_locs.contains(loc)) score += 120u;
            if (meta.promoted) score += 150u;
            score += std::min<u32>(emitter.GetPatchFanIn(loc) * 8u, 256u);
            if (meta.seq < 1536u) score += (1536u - meta.seq) / 16u;
            out.emplace_back(loc, score);
        }
        return out;
    }

    Jit::DirectTierStats GetDirectTierStats() const {
        return Jit::DirectTierStats{
            .post_hud_compiled_blocks = direct_post_hud_compiled,
            .prewarmed_blocks = direct_prewarmed_blocks,
            .full_clears = cache_statistics.full_clears,
            .burst_fast_blocks = direct_burst_fast_blocks,
            .burst_promoted_blocks = direct_burst_promoted_blocks,
        };
    }

    bool HasPendingBurstPromotions() const noexcept {
        return has_pending_burst_promotions.load(std::memory_order_relaxed);
    }

    std::size_t PromoteHotBurstBlocks(u64 budget_us, u64 now_ms) {
        if (is_executing || conf.enable_baseline_hot_optimization || burst_candidates.empty() || budget_us == 0)
            return 0;
        PerformRequestedCacheInvalidation(static_cast<HaltReason>(Atomic::Load(&jit_state.halt_reason)));
        if (burst_candidates.empty())
            return 0;
        using Clock = std::chrono::steady_clock;
        const auto started = Clock::now();
        if (now_ms == 0) now_ms = SteadyNowMs();
        const u32 min_hits = (post_hud_start_ms != 0 && now_ms >= post_hud_start_ms &&
                              (now_ms - post_hud_start_ms) < kBurstWarmupPhaseMs) ? 4u : 8u;

        std::vector<std::size_t> hot_indices;
        hot_indices.reserve(burst_candidates.size());
        std::vector<bool> remove_mask(burst_candidates.size(), false);
        for (std::size_t i = 0; i < burst_candidates.size(); ++i) {
            const auto& c = burst_candidates[i];
            const u32 hits = burst_counters[c.slot];
            if (hits >= min_hits) {
                hot_indices.push_back(i);
            } else if (hits < 4u && now_ms >= c.created_epoch_ms &&
                       (now_ms - c.created_epoch_ms) >= kBurstColdExpiryMs) {
                remove_mask[i] = true;
            }
        }
        std::sort(hot_indices.begin(), hot_indices.end(), [&](std::size_t a, std::size_t b) {
            return burst_counters[burst_candidates[a].slot] > burst_counters[burst_candidates[b].slot];
        });

        std::size_t promoted_now = 0;
        for (const std::size_t idx : hot_indices) {
            if (promoted_now > 0) {
                const auto elapsed = static_cast<u64>(std::chrono::duration_cast<std::chrono::microseconds>(
                    Clock::now() - started).count());
                if (elapsed >= budget_us) break;
            }
            const auto& c = burst_candidates[idx];
            const IR::LocationDescriptor desc{c.loc};
            const A64::LocationDescriptor a64_loc{desc};
            if (a64_loc.SingleStepping() || !conf.callbacks->MemoryReadCode(a64_loc.PC()).has_value()) {
                remove_mask[idx] = true;
                continue;
            }
            const CodePtr super_ep = CompileDirectSuperblock(desc, false);
            if (!super_ep) break;
            emitter.UpdateFastDispatchEntry(desc, super_ep);
            for (std::size_t r = 0; r < A64JitState::RSBSize; ++r) {
                if (jit_state.rsb_location_descriptors[r] == c.loc) {
                    jit_state.rsb_codeptrs[r] = reinterpret_cast<u64>(super_ep);
                }
            }
            if (auto it = direct_hot_pcs.find(c.loc); it != direct_hot_pcs.end()) {
                it->second.promoted = true;
            } else if (direct_hot_pcs.size() < 32768u) {
                auto& meta = direct_hot_pcs[c.loc];
                meta.seq = direct_compile_seq++;
                meta.promoted = true;
            }
            ++direct_burst_promoted_blocks;
            ++promoted_now;
            remove_mask[idx] = true;
        }

        std::size_t write_idx = 0;
        for (std::size_t i = 0; i < burst_candidates.size(); ++i) {
            if (remove_mask[i]) {
                const u16 s = burst_candidates[i].slot;
                burst_counters[s] = 0u;
                burst_free_slots.push_back(s);
            } else {
                if (write_idx != i) burst_candidates[write_idx] = burst_candidates[i];
                ++write_idx;
            }
        }
        burst_candidates.resize(write_idx);
        if (promoted_now > 0) {
            jit_state.ResetSharedDispatchHints();
        }
        has_pending_burst_promotions.store(!burst_candidates.empty(), std::memory_order_release);
        return promoted_now;
    }]=])

        set(_if2_old [=[            jit_state.ResetRSB();
            if (invalidate_entire_cache) {
                ++cache_statistics.full_clears;
                cache_statistics.full_cache_discarded_blocks += emitter.CachedBlockCount();
                block_of_code.ClearCache();
                emitter.ClearCache();
                emitter.ResetBaselineCache();
            } else {
                ++cache_statistics.range_invalidation_batches;
                const auto before = emitter.CachedBlockCount();
                emitter.InvalidateCacheRanges(invalid_cache_ranges);
                cache_statistics.range_invalidated_blocks += before - emitter.CachedBlockCount();
            }]=])
        set(_if2_new [=[            jit_state.ResetRSB();
            jit_state.ResetSharedDispatchHints();
            if (invalidate_entire_cache) {
                ++cache_statistics.full_clears;
                cache_statistics.full_cache_discarded_blocks += emitter.CachedBlockCount();
                block_of_code.ClearCache();
                emitter.ClearCache();
                emitter.ResetBaselineCache();
                ResetBurstGuardState(true);
            } else {
                ++cache_statistics.range_invalidation_batches;
                const auto before = emitter.CachedBlockCount();
                emitter.InvalidateCacheRanges(invalid_cache_ranges);
                cache_statistics.range_invalidated_blocks += before - emitter.CachedBlockCount();
                if (!burst_candidates.empty()) {
                    std::size_t write_idx = 0;
                    for (std::size_t i = 0; i < burst_candidates.size(); ++i) {
                        if (!emitter.GetBasicBlock(IR::LocationDescriptor{burst_candidates[i].loc}).has_value()) {
                            const u16 s = burst_candidates[i].slot;
                            burst_counters[s] = 0u;
                            burst_free_slots.push_back(s);
                        } else {
                            if (write_idx != i) burst_candidates[write_idx] = burst_candidates[i];
                            ++write_idx;
                        }
                    }
                    burst_candidates.resize(write_idx);
                    has_pending_burst_promotions.store(!burst_candidates.empty(), std::memory_order_release);
                }
            }]=])

        set(_if3_old [=[Jit::DirectTierStats Jit::GetDirectTierStats() const {
    return impl->GetDirectTierStats();
}]=])
        set(_if3_new [=[Jit::DirectTierStats Jit::GetDirectTierStats() const {
    return impl->GetDirectTierStats();
}

bool Jit::HasPendingBurstPromotions() const noexcept {
    return impl->HasPendingBurstPromotions();
}

std::size_t Jit::PromoteHotBurstBlocks(std::uint64_t budget_us, std::uint64_t now_ms) {
    return impl->PromoteHotBurstBlocks(budget_us, now_ms);
}]=])

        foreach(_idx RANGE 1 3)
            string(FIND "${_if_norm}" "${_if${_idx}_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 17.5.${_idx} anchor mismatch in ${_if_file}")
            endif()
            string(REPLACE "${_if${_idx}_old}" "${_if${_idx}_new}" _if_norm "${_if_norm}")
        endforeach()
        file(WRITE "${_if_file}" "${_if_norm}")
        message(STATUS "[NEMC] Dynarmic overlay Hunks 17/19 applied to a64_interface.cpp")
    endif()

    # ---------- Hunk 17.6: Preserve pending CacheInvalidation halt bit across ResetCallRegisters ----------
    file(READ "${_if_file}" _if_txt)
    string(REPLACE "\r\n" "\n" _if_norm "${_if_txt}")
    if(NOT _if_norm MATCHES "NEMC_OVERLAY_HUNK17_KEEP_INVALIDATION")
        set(_if_keep_old "        jit_state.asimd_MXCSR = 0x00009fc0;\n        jit_state.halt_reason = 0;\n        jit_state.exclusive_state = 0;")
        set(_if_keep_new "        jit_state.asimd_MXCSR = 0x00009fc0;\n        // NEMC_OVERLAY_HUNK17_KEEP_INVALIDATION: preserve pending cross-thread CacheInvalidation across call resets.\n        Atomic::And(&jit_state.halt_reason, static_cast<u32>(HaltReason::CacheInvalidation));\n        jit_state.exclusive_state = 0;")
        string(FIND "${_if_norm}" "${_if_keep_old}" _pos)
        if(_pos EQUAL -1)
            message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 17.6 anchor mismatch in ${_if_file}")
        endif()
        string(REPLACE "${_if_keep_old}" "${_if_keep_new}" _if_norm "${_if_norm}")
        file(WRITE "${_if_file}" "${_if_norm}")
        message(STATUS "[NEMC] Dynarmic overlay Hunk 17.6 applied: preserve CacheInvalidation in ResetCallRegisters")
    endif()

    # ---------- Hunk 17.7: Per-slot Direct-IR Burst-Guard toggle (off for compute workers) ----------
    set(_cfg_file "${dynarmic_src_dir}/src/dynarmic/interface/A64/config.h")
    if(EXISTS "${_cfg_file}")
        file(READ "${_cfg_file}" _cfg_txt)
        string(REPLACE "\r\n" "\n" _cfg_norm "${_cfg_txt}")
        if(NOT _cfg_norm MATCHES "enable_direct_burst_guard")
            set(_cfg_old "    bool enable_baseline_hot_optimization = true;")
            set(_cfg_new "    bool enable_baseline_hot_optimization = true;\n    bool enable_direct_burst_guard = true;")
            string(FIND "${_cfg_norm}" "${_cfg_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 17.7.h anchor mismatch in ${_cfg_file}")
            endif()
            string(REPLACE "${_cfg_old}" "${_cfg_new}" _cfg_norm "${_cfg_norm}")
            file(WRITE "${_cfg_file}" "${_cfg_norm}")
            message(STATUS "[NEMC] Dynarmic overlay Hunk 17.7.h applied: UserConfig::enable_direct_burst_guard")
        endif()
    endif()
    file(READ "${_bj_file}" _bj_txt)
    string(REPLACE "\r\n" "\n" _bj_norm "${_bj_txt}")
    if(NOT _bj_norm MATCHES "NEMC_OVERLAY_HUNK17_BURST_GUARD_TOGGLE")
        set(_bj_bg1_old "            if (post_hud_normal_eligible) {\n                compile_started = Clock::now();")
        set(_bj_bg1_new "            // NEMC_OVERLAY_HUNK17_BURST_GUARD_TOGGLE: allow compute workers to bypass Burst-Guard.\n            if (post_hud_normal_eligible && conf.enable_direct_burst_guard) {\n                compile_started = Clock::now();")
        set(_bj_bg2_old "            if (post_hud_normal_eligible) {\n                const auto elapsed_us = static_cast<u64>(std::chrono::duration_cast<std::chrono::microseconds>(")
        set(_bj_bg2_new "            if (post_hud_normal_eligible && conf.enable_direct_burst_guard) {\n                const auto elapsed_us = static_cast<u64>(std::chrono::duration_cast<std::chrono::microseconds>(")
        foreach(_idx RANGE 1 2)
            string(FIND "${_bj_norm}" "${_bj_bg${_idx}_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 17.7.${_idx} anchor mismatch in ${_bj_file}")
            endif()
            string(REPLACE "${_bj_bg${_idx}_old}" "${_bj_bg${_idx}_new}" _bj_norm "${_bj_norm}")
        endforeach()
        file(WRITE "${_bj_file}" "${_bj_norm}")
        message(STATUS "[NEMC] Dynarmic overlay Hunk 17.7 applied: per-slot Direct-IR Burst-Guard toggle")
    endif()

    # ---------- Hunk 21: Un-starve SharedCodeCache under UI/texture compile bursts ----------
    # 1) Raise admission_limit from worker_count * 256 to worker_count * 1024 (capped by max_pending_jobs).
    # 2) Dynamic NORMAL-ceiling EcoQoS relief: post-HUD stays BELOW_NORMAL + EcoQoS in steady state (0 syscalls);
    #    ONLY while pending.size() > 64, lift up to 1..2 workers temporarily to THREAD_PRIORITY_NORMAL (non-EcoQoS)
    #    and immediately drop back to BELOW_NORMAL + EcoQoS once pending.size() <= 16.
    if(EXISTS "${_scc_file}")
        file(READ "${_scc_file}" _scc_txt)
        string(REPLACE "\r\n" "\n" _scc_norm "${_scc_txt}")
        if(NOT _scc_norm MATCHES "NEMC_OVERLAY_HUNK21_SHARED_STARVE")
            set(_h21_1_old [=[    void Worker(std::size_t worker) {
        ApplySharedWorkerPriority(nullptr, !loading_phase.load(std::memory_order_acquire));
        struct Publication {]=])
            set(_h21_1_new [=[    void Worker(std::size_t worker) {
        {
            std::lock_guard lock(mutex);
            const std::size_t relief_count = (config.worker_count >= 3u) ? 2u : 1u;
            const bool want_bg = !loading_phase.load(std::memory_order_acquire) &&
                !(burst_relief_active && worker < relief_count);
            ApplySharedWorkerPriority(nullptr, want_bg);
            if (worker < worker_is_background.size())
                worker_is_background[worker] = want_bg;
        }
        struct Publication {]=])

            set(_h21_2_old [=[                for (;;) {
                    if (stopping)
                        return;
                    reclamation = TakeRetiredRegion();
                    if (reclamation.region || !queue.empty())
                        break;]=])
            set(_h21_2_new [=[                for (;;) {
                    if (stopping)
                        return;
                    if (burst_relief_active && pending.size() <= kBurstReliefLowWater)
                        UpdateWorkerBurstReliefLocked();
                    reclamation = TakeRetiredRegion();
                    if (reclamation.region || !queue.empty())
                        break;]=])

            set(_h21_3_old [=[                if (region->retire_requested && !region->retired) {
                    region->sealed = true;
                    for (auto*& ptr : active)
                        if (ptr == region) ptr = nullptr;
                    Retire(*region);
                }
            }
        }
    }]=])
            set(_h21_3_new [=[                if (burst_relief_active && pending.size() <= kBurstReliefLowWater)
                    UpdateWorkerBurstReliefLocked();
                if (region->retire_requested && !region->retired) {
                    region->sealed = true;
                    for (auto*& ptr : active)
                        if (ptr == region) ptr = nullptr;
                    Retire(*region);
                }
            }
        }
    }]=])

            set(_h21_4_old [=[        for (const auto& job : queue)
            pending.erase(job.snapshot.location);
        statistics.discarded_jobs += queue.size();
        queue.clear();
        rejected.clear();]=])
            set(_h21_4_new [=[        for (const auto& job : queue)
            pending.erase(job.snapshot.location);
        statistics.discarded_jobs += queue.size();
        queue.clear();
        rejected.clear();
        if (burst_relief_active && pending.size() <= kBurstReliefLowWater)
            UpdateWorkerBurstReliefLocked();]=])

            set(_h21_5_old [=[    void SetLoadingPhase(bool loading) noexcept {
        loading_phase.store(loading, std::memory_order_release);
        g_nemc_loading_phase.store(loading, std::memory_order_release);
        std::lock_guard lock(mutex);
        for (auto& w : workers) {
            if (w.joinable()) ApplySharedWorkerPriority(w.native_handle(), !loading);
        }
    }]=])
            set(_h21_5_new [=[    static constexpr std::size_t kBurstReliefHighWater = 64u;
    static constexpr std::size_t kBurstReliefLowWater = 16u;
    // NEMC_OVERLAY_HUNK21_SHARED_STARVE: Dynamic NORMAL-ceiling EcoQoS relief on UI/resource bursts.
    void UpdateWorkerBurstReliefLocked() noexcept {
        if (loading_phase.load(std::memory_order_acquire))
            return;
        const std::size_t qsize = pending.size();
        if (!burst_relief_active) {
            if (qsize <= kBurstReliefHighWater)
                return;
            burst_relief_active = true;
            const std::size_t relief_count = std::min<std::size_t>(
                workers.size(), (config.worker_count >= 3u) ? 2u : 1u);
            for (std::size_t i = 0; i < relief_count && i < worker_is_background.size(); ++i) {
                if (workers[i].joinable() && worker_is_background[i]) {
#ifdef _WIN32
                    ApplySharedWorkerPriority(workers[i].native_handle(), false);
#endif
                    worker_is_background[i] = false;
                }
            }
        } else {
            if (qsize > kBurstReliefLowWater)
                return;
            burst_relief_active = false;
            for (std::size_t i = 0; i < workers.size() && i < worker_is_background.size(); ++i) {
                if (workers[i].joinable() && !worker_is_background[i]) {
#ifdef _WIN32
                    ApplySharedWorkerPriority(workers[i].native_handle(), true);
#endif
                    worker_is_background[i] = true;
                }
            }
        }
    }
    void SetLoadingPhase(bool loading) noexcept {
        loading_phase.store(loading, std::memory_order_release);
        g_nemc_loading_phase.store(loading, std::memory_order_release);
        std::lock_guard lock(mutex);
        burst_relief_active = false;
        const bool bg = !loading;
        for (std::size_t i = 0; i < workers.size(); ++i) {
            if (workers[i].joinable()) {
                ApplySharedWorkerPriority(workers[i].native_handle(), bg);
                if (i < worker_is_background.size())
                    worker_is_background[i] = bg;
            }
        }
    }]=])

            set(_h21_6_old "    std::atomic<bool> save_on_destroy{true};")
            set(_h21_6_new "    std::atomic<bool> save_on_destroy{true};\n    bool burst_relief_active = false;\n    std::array<bool, 4> worker_is_background{true, true, true, true};")

            set(_h21_7_old [=[    const auto admission_limit = std::min(self.config.max_pending_jobs, self.config.worker_count * std::size_t{256});
    if (self.pending.size() >= admission_limit) {
        ++self.statistics.dropped_jobs;
        return false;
    }
    try {
        self.pending.emplace(job.location, job.revision);
        self.queue.push_back({std::move(job), std::chrono::steady_clock::now()});
    } catch (...) {
        self.pending.erase(job.location);
        ++self.statistics.dropped_jobs;
        return false;
    }
    ++self.statistics.queued_jobs;
    self.statistics.pending_high_water = std::max(self.statistics.pending_high_water,
        static_cast<std::uint64_t>(self.pending.size()));
    lock.unlock();]=])
            set(_h21_7_new [=[    // NEMC_OVERLAY_HUNK21_ADMISSION: Deepen queue ceiling to worker_count*1024 (capped by max_pending_jobs).
    const auto admission_limit = std::min(self.config.max_pending_jobs, self.config.worker_count * std::size_t{1024});
    if (self.pending.size() >= admission_limit) {
        ++self.statistics.dropped_jobs;
        return false;
    }
    try {
        self.pending.emplace(job.location, job.revision);
        self.queue.push_back({std::move(job), std::chrono::steady_clock::now()});
    } catch (...) {
        self.pending.erase(job.location);
        ++self.statistics.dropped_jobs;
        return false;
    }
    ++self.statistics.queued_jobs;
    self.statistics.pending_high_water = std::max(self.statistics.pending_high_water,
        static_cast<std::uint64_t>(self.pending.size()));
    if (!self.burst_relief_active && self.pending.size() > SharedCodeCache::Impl::kBurstReliefHighWater)
        self.UpdateWorkerBurstReliefLocked();
    lock.unlock();]=])

            foreach(_idx RANGE 1 7)
                string(FIND "${_scc_norm}" "${_h21_${_idx}_old}" _pos)
                if(_pos EQUAL -1)
                    message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 21.${_idx} anchor mismatch in ${_scc_file}")
                endif()
                string(REPLACE "${_h21_${_idx}_old}" "${_h21_${_idx}_new}" _scc_norm "${_scc_norm}")
            endforeach()
            file(WRITE "${_scc_file}" "${_scc_norm}")
            message(STATUS "[NEMC] Dynarmic overlay Hunk 21 applied: SharedCodeCache admission=1024*W & dynamic NORMAL-ceiling EcoQoS relief")
        elseif(_scc_norm MATCHES "self\\.pending\\.size\\(\\) > Impl::kBurstReliefHighWater")
            string(REPLACE "self.pending.size() > Impl::kBurstReliefHighWater"
                           "self.pending.size() > SharedCodeCache::Impl::kBurstReliefHighWater"
                           _scc_norm "${_scc_norm}")
            file(WRITE "${_scc_file}" "${_scc_norm}")
            message(STATUS "[NEMC] Dynarmic overlay Hunk 21 updated: qualify SharedCodeCache::Impl::kBurstReliefHighWater")
        endif()
    endif()

    # ---------- Hunk 24: Batch SharedCodeCache::RegisterIncoming() during Compile() into final publication lock ----------
    if(EXISTS "${_scc_file}")
        file(READ "${_scc_file}" _scc_txt)
        string(REPLACE "\r\n" "\n" _scc_norm "${_scc_txt}")
        if(NOT _scc_norm MATCHES "NEMC_OVERLAY_HUNK24_BATCH_INCOMING_V2")
            if(_scc_norm MATCHES "NEMC_OVERLAY_HUNK24_BATCH_INCOMING")
                string(REPLACE "// NEMC_OVERLAY_HUNK24_BATCH_INCOMING:" "// NEMC_OVERLAY_HUNK24_BATCH_INCOMING_V2:" _scc_norm "${_scc_norm}")
                set(_h24_up_old [=[                            region->records.push_back(std::move(result));
                            try {
                                for (const auto& range : published->guest_ranges)
                                    published_ranges.Add(range.first, range.last, RangeKey(range));
                                if (!completed.emplace(publication.location, published).second)
                                    throw std::logic_error("duplicate shared translation publication");
                            } catch (...) {
                                // Remove uses no allocation. A partial index
                                // insertion or failed completed-map allocation
                                // cannot leave pointers into a freed vector.
                                for (const auto& range : published->guest_ranges)
                                    published_ranges.Remove(RangeKey(range));
                                region->records.pop_back();
                                throw;
                            }
                            // Merge staged outgoing link cells for this block under the publication lock.
                            for (std::size_t li = publication.link_begin; li < publication.link_end; ++li) {
                                const auto& staged = region->pending_links[li];
                                RegisterIncomingLocked(*region, staged.location, staged.cell, staged.fallback);
                            }]=])
                set(_h24_up_new [=[                            // Merge staged outgoing link cells before publishing so OOM cannot orphan completed/published_ranges.
                            for (std::size_t li = publication.link_begin; li < publication.link_end; ++li) {
                                const auto& staged = region->pending_links[li];
                                RegisterIncomingLocked(*region, staged.location, staged.cell, staged.fallback);
                            }
                            region->records.push_back(std::move(result));
                            try {
                                for (const auto& range : published->guest_ranges)
                                    published_ranges.Add(range.first, range.last, RangeKey(range));
                                if (!completed.emplace(publication.location, published).second)
                                    throw std::logic_error("duplicate shared translation publication");
                            } catch (...) {
                                // Remove uses no allocation. A partial index
                                // insertion or failed completed-map allocation
                                // cannot leave pointers into a freed vector.
                                for (const auto& range : published->guest_ranges)
                                    published_ranges.Remove(RangeKey(range));
                                region->records.pop_back();
                                throw;
                            }]=])
                string(FIND "${_scc_norm}" "${_h24_up_old}" _pos)
                if(_pos EQUAL -1)
                    message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 24.upgrade anchor mismatch in ${_scc_file}")
                endif()
                string(REPLACE "${_h24_up_old}" "${_h24_up_new}" _scc_norm "${_scc_norm}")
                file(WRITE "${_scc_file}" "${_scc_norm}")
                message(STATUS "[NEMC] Dynarmic overlay Hunk 24 upgraded to v2: OOM-safe staged link merge ordering")
            else()
            set(_h24_1_old [=[    std::deque<IncomingLink> links;
    bool sealed = false;]=])
            set(_h24_1_new [=[    // NEMC_OVERLAY_HUNK24_BATCH_INCOMING_V2: stage outgoing links during lock-free Compile() and commit under publication lock.
    struct PendingIncomingLink {
        std::uint64_t location = 0;
        std::atomic<const void*>* cell = nullptr;
        const void* fallback = nullptr;
    };
    std::deque<IncomingLink> links;
    std::vector<PendingIncomingLink> pending_links;
    bool sealed = false;]=])

            set(_h24_2_old [=[            source->emitter.SetSharedLinkResolver([this, source](u64 location, std::atomic<const void*>* cell, const void* fallback) {
                RegisterIncoming(*source, location, cell, fallback);
            });]=])
            set(_h24_2_new [=[            source->emitter.SetSharedLinkResolver([source](u64 location, std::atomic<const void*>* cell, const void* fallback) {
                source->pending_links.push_back({location, cell, fallback});
            });]=])

            set(_h24_3_old [=[        struct Publication {
            std::uint64_t location = 0;
            std::uint64_t revision = 0;
            std::unique_ptr<SharedPublishedBlock> block;
            bool retry = false;
        };]=])
            set(_h24_3_new [=[        struct Publication {
            std::uint64_t location = 0;
            std::uint64_t revision = 0;
            std::unique_ptr<SharedPublishedBlock> block;
            std::size_t link_begin = 0;
            std::size_t link_end = 0;
            bool retry = false;
        };]=])

            set(_h24_4_old [=[                publication.location = job.location;
                publication.revision = job.revision;
                const auto compile_started = std::chrono::steady_clock::now();
                try {
                    publication.block = Compile(*region, job);
                } catch (...) {
                    publication.retry = true;
                    emission_failed = true;
                }]=])
            set(_h24_4_new [=[                publication.location = job.location;
                publication.revision = job.revision;
                publication.link_begin = region->pending_links.size();
                const auto compile_started = std::chrono::steady_clock::now();
                try {
                    publication.block = Compile(*region, job);
                } catch (...) {
                    publication.retry = true;
                    emission_failed = true;
                }
                publication.link_end = region->pending_links.size();]=])

            set(_h24_5_old [=[                if (stopping)
                    return;
                for (std::size_t i = 0; i < count; ++i) {]=])
            set(_h24_5_new [=[                if (stopping) {
                    region->pending_links.clear();
                    return;
                }
                for (std::size_t i = 0; i < count; ++i) {]=])

            set(_h24_6_old [=[                            region->records.push_back(std::move(result));]=])
            set(_h24_6_new [=[                            // Merge staged outgoing link cells before publishing so OOM cannot orphan completed/published_ranges.
                            for (std::size_t li = publication.link_begin; li < publication.link_end; ++li) {
                                const auto& staged = region->pending_links[li];
                                RegisterIncomingLocked(*region, staged.location, staged.cell, staged.fallback);
                            }
                            region->records.push_back(std::move(result));]=])

            set(_h24_7_old [=[                if (burst_relief_active && pending.size() <= kBurstReliefLowWater)
                    UpdateWorkerBurstReliefLocked();
                if (region->retire_requested && !region->retired) {]=])
            set(_h24_7_new [=[                region->pending_links.clear();
                if (burst_relief_active && pending.size() <= kBurstReliefLowWater)
                    UpdateWorkerBurstReliefLocked();
                if (region->retire_requested && !region->retired) {]=])

            foreach(_idx RANGE 1 7)
                string(FIND "${_scc_norm}" "${_h24_${_idx}_old}" _pos)
                if(_pos EQUAL -1)
                    message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 24.${_idx} anchor mismatch in ${_scc_file}")
                endif()
                string(REPLACE "${_h24_${_idx}_old}" "${_h24_${_idx}_new}" _scc_norm "${_scc_norm}")
            endforeach()
            file(WRITE "${_scc_file}" "${_scc_norm}")
            message(STATUS "[NEMC] Dynarmic overlay Hunk 24 applied: batched SharedCodeCache::RegisterIncoming() into publication lock (v2)")
            endif()
        endif()
    endif()
endfunction()
