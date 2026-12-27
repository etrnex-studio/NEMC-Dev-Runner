# SPDX-License-Identifier: Apache-2.0
# Surgical Dynarmic x64 compiler overlay with strict anchor verification:
# RSB=64, SVC LinkBlock, direct B/BL trace, T_NEAR, lock-free CAS, Direct-IR superblocks + x64 passes
# (PrepareSharedDispatch/Loop/Branch/MemoryAddresses + L2-sized 512 KiB fast_dispatch_table),
# fast promotion, bounded persistence (sparse skip + file cap + 65% restore cap + eager parallel bulk restore),
# and boot-only NORMAL -> post-HUD EcoQoS worker priority transitions.

include("${CMAKE_CURRENT_LIST_DIR}/dynarmic_v020_overlay.cmake")
include("${CMAKE_CURRENT_LIST_DIR}/dynarmic_v030_overlay.cmake")

function(nemc_apply_dynarmic_overlay dynarmic_src_dir)
    if(NOT EXISTS "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_jitstate.h")
        return()
    endif()

    # Hunk 1: Expand A64 Return Stack Buffer from 8/32 -> 64 entries.
    set(_js_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_jitstate.h")
    file(READ "${_js_file}" _js_txt)
    if(_js_txt MATCHES "static constexpr size_t RSBSize = 8;")
        string(REPLACE "static constexpr size_t RSBSize = 8;"
                       "static constexpr size_t RSBSize = 64;" _js_txt "${_js_txt}")
        file(WRITE "${_js_file}" "${_js_txt}")
        message(STATUS "[NEMC] Dynarmic overlay Hunk 1 applied: A64JitState::RSBSize 8 -> 64")
    elseif(_js_txt MATCHES "static constexpr size_t RSBSize = 32;")
        string(REPLACE "static constexpr size_t RSBSize = 32;"
                       "static constexpr size_t RSBSize = 64;" _js_txt "${_js_txt}")
        file(WRITE "${_js_file}" "${_js_txt}")
        message(STATUS "[NEMC] Dynarmic overlay Hunk 1 upgraded: A64JitState::RSBSize 32 -> 64")
    elseif(NOT _js_txt MATCHES "static constexpr size_t RSBSize = 64;")
        message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 1 anchor mismatch in ${_js_file}")
    endif()

    if(NOT NEMC_DYNARMIC_SHARED_CACHE)
        nemc_apply_dynarmic_v030_overlay("${dynarmic_src_dir}")
        return()
    endif()

    # Hunk 2: Direct CheckHalt{LinkBlock(PC+4)} for high-bit SVC #(0x8000|id) thunk stubs.
    set(_svc_file "${dynarmic_src_dir}/src/dynarmic/frontend/A64/translate/impl/a64_exception_generating.cpp")
    file(READ "${_svc_file}" _svc_txt)
    set(_svc_old "bool TranslatorVisitor::SVC(Imm<16> imm16) {\n    ir.PushRSB(ir.current_location->AdvancePC(4));\n    ir.SetPC(ir.GuestAddress(ir.current_location->PC() + 4));\n    ir.CallSupervisor(imm16.ZeroExtend());\n    ir.SetTerm(IR::Term::CheckHalt{IR::Term::PopRSBHint{}});\n    return false;\n}")
    set(_svc_new "bool TranslatorVisitor::SVC(Imm<16> imm16) {\n    const u32 swi = imm16.ZeroExtend();\n    if ((swi & 0x8000U) != 0U) {\n        ir.SetPC(ir.GuestAddress(ir.current_location->PC() + 4));\n        ir.CallSupervisor(swi);\n        ir.SetTerm(IR::Term::CheckHalt{IR::Term::LinkBlock{ir.current_location->AdvancePC(4)}});\n        return false;\n    }\n    ir.PushRSB(ir.current_location->AdvancePC(4));\n    ir.SetPC(ir.GuestAddress(ir.current_location->PC() + 4));\n    ir.CallSupervisor(swi);\n    ir.SetTerm(IR::Term::CheckHalt{IR::Term::PopRSBHint{}});\n    return false;\n}")
    string(REPLACE "\r\n" "\n" _svc_norm "${_svc_txt}")
    if(NOT _svc_norm MATCHES "swi & 0x8000U")
        string(FIND "${_svc_norm}" "${_svc_old}" _svc_pos)
        if(_svc_pos EQUAL -1)
            message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 2 anchor mismatch in ${_svc_file}")
        endif()
        string(REPLACE "${_svc_old}" "${_svc_new}" _svc_norm "${_svc_norm}")
        file(WRITE "${_svc_file}" "${_svc_norm}")
        message(STATUS "[NEMC] Dynarmic overlay Hunk 2 applied: SVC #(0x8000|id) CheckHalt{LinkBlock(PC+4)}")
    endif()

    # Hunk 3: Allow guarded traces in TranslateTrace to continue through direct B/BL branches.
    set(_tr_file "${dynarmic_src_dir}/src/dynarmic/frontend/A64/translate/a64_translate.cpp")
    file(READ "${_tr_file}" _tr_txt)
    set(_tr_old "if (guard_count && ((!branch && !condition) || guard_count == 4))")
    set(_tr_new "if (guard_count && ((!branch && !condition && !direct) || guard_count == 4))")
    if(NOT _tr_txt MATCHES "&& !direct\\) \\|\\| guard_count == 4")
        string(FIND "${_tr_txt}" "${_tr_old}" _tr_pos)
        if(_tr_pos EQUAL -1)
            message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 3 anchor mismatch in ${_tr_file}")
        endif()
        string(REPLACE "${_tr_old}" "${_tr_new}" _tr_txt "${_tr_txt}")
        file(WRITE "${_tr_file}" "${_tr_txt}")
        message(STATUS "[NEMC] Dynarmic overlay Hunk 3 applied: guarded direct B/BL continuation")
    endif()

    # Hunk 4: Use T_NEAR for return_to_caller in BlockOfCode::GenRunCode + M2 memory diet
    # (PRELUDE_COMMIT_SIZE 16 -> 1 MiB, Tier-0/nested CONSTANT_POOL_SIZE 2 MiB -> 256 KiB).
    set(_boc_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/block_of_code.cpp")
    file(READ "${_boc_file}" _boc_txt)
    set(_boc_old "    jne(return_to_caller);\n    if (cb.enable_cycle_counting) {\n        cmp(qword[rsp + ABI_SHADOW_SPACE + offsetof(StackLayout, cycles_remaining)], 0);\n        jng(return_to_caller);\n    }")
    set(_boc_new "    jne(return_to_caller, T_NEAR);\n    if (cb.enable_cycle_counting) {\n        cmp(qword[rsp + ABI_SHADOW_SPACE + offsetof(StackLayout, cycles_remaining)], 0);\n        jng(return_to_caller, T_NEAR);\n    }")
    string(REPLACE "\r\n" "\n" _boc_norm "${_boc_txt}")
    set(_boc_dirty FALSE)
    if(NOT _boc_norm MATCHES "jne\\(return_to_caller, T_NEAR\\);")
        string(FIND "${_boc_norm}" "${_boc_old}" _boc_pos)
        if(_boc_pos EQUAL -1)
            message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 4 anchor mismatch in ${_boc_file}")
        endif()
        string(REPLACE "${_boc_old}" "${_boc_new}" _boc_norm "${_boc_norm}")
        set(_boc_dirty TRUE)
        message(STATUS "[NEMC] Dynarmic overlay Hunk 4 applied: GenRunCode return_to_caller T_NEAR")
    endif()
    if(NOT _boc_norm MATCHES "constexpr size_t PRELUDE_COMMIT_SIZE = 1 \\* 1024 \\* 1024;")
        set(_boc_m2_1_old "constexpr size_t PRELUDE_COMMIT_SIZE = 16 * 1024 * 1024;")
        set(_boc_m2_1_new "constexpr size_t PRELUDE_COMMIT_SIZE = 1 * 1024 * 1024;")
        string(FIND "${_boc_norm}" "${_boc_m2_1_old}" _pos)
        if(_pos EQUAL -1)
            message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 4.M2.1 anchor mismatch in ${_boc_file}")
        endif()
        string(REPLACE "${_boc_m2_1_old}" "${_boc_m2_1_new}" _boc_norm "${_boc_norm}")
        set(_boc_dirty TRUE)
    endif()
    if(NOT _boc_norm MATCHES "total_code_size <= 16 \\* 1024 \\* 1024")
        set(_boc_m2_2_old ", constant_pool(*this, concurrent_append_ ? 256 * 1024 : CONSTANT_POOL_SIZE)")
        set(_boc_m2_2_new ", constant_pool(*this, (concurrent_append_ || total_code_size <= 16 * 1024 * 1024) ? 256 * 1024 : CONSTANT_POOL_SIZE)")
        string(FIND "${_boc_norm}" "${_boc_m2_2_old}" _pos)
        if(_pos EQUAL -1)
            message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 4.M2.2 anchor mismatch in ${_boc_file}")
        endif()
        string(REPLACE "${_boc_m2_2_old}" "${_boc_m2_2_new}" _boc_norm "${_boc_norm}")
        set(_boc_dirty TRUE)
    endif()
    if(_boc_dirty)
        file(WRITE "${_boc_file}" "${_boc_norm}")
        message(STATUS "[NEMC] Dynarmic overlay Hunk 4 (M2) applied: PRELUDE_COMMIT=1MiB & Tier-0 ConstantPool=256KiB")
    endif()

    # Hunk 5: Honor OptimizationFlag::Unsafe_IgnoreGlobalMonitor in sharded inline exclusive CAS
    # (lock-free per-thread reservation + relaxed bucket.epoch load + hardware lock cmpxchg).
    set(_ex_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/emit_exclusive_memory_sharded.inc")
    if(EXISTS "${_ex_file}")
        file(READ "${_ex_file}" _ex_txt)
        string(REPLACE "\r\n" "\n" _ex_norm "${_ex_txt}")
        if(NOT _ex_norm MATCHES "Relaxed bucket.epoch load for cross-tier parity" AND NOT _ex_norm MATCHES "NEMC_OVERLAY_HUNK22_FAST_LDXR")
            set(_ex1_old "    EmitExclusiveAlignmentCheck(ctx, inst, vaddr, bitsize);\n    EmitExclusiveLock(code, conf, vaddr, tmp, tmp2.cvt32());")
            set(_ex1_new "    const bool ignore_monitor = conf.HasOptimization(OptimizationFlag::Unsafe_IgnoreGlobalMonitor);\n    EmitExclusiveAlignmentCheck(ctx, inst, vaddr, bitsize);\n    if (!ignore_monitor) EmitExclusiveLock(code, conf, vaddr, tmp, tmp2.cvt32());")
            set(_ex2_old "    // Re-use tmp2 after saving the guest value, without clobbering that value.\n    code.mov(tmp2, qword[tmp + offsetof(ExclusiveMonitor::Bucket, epoch)]);\n    DYNARMIC_RUNTIME_RESERVATION(reservation);\n    code.mov(qword[reservation + offsetof(ExclusiveMonitor::Reservation, epoch)], tmp2);\n    code.mov(code.byte[r15 + offsetof(AxxJitState, exclusive_state)], u8(1));\n    code.L(read_fault);\n    EmitExclusiveUnlock(code, tmp, tmp2.cvt32());")
            set(_ex2_new "    if (ignore_monitor) {\n        // Relaxed bucket.epoch load for cross-tier parity with Tier-0 DoExclusiveOperation.\n        code.mov(tmp, vaddr);\n        code.shr(tmp, ExclusiveMonitor::GRANULE_SHIFT);\n        code.mov(tmp2, tmp);\n        code.shr(tmp2, ExclusiveMonitor::BUCKET_SHIFT);\n        code.xor_(tmp, tmp2);\n        code.and_(tmp, ExclusiveMonitor::BUCKET_MASK);\n        code.shl(tmp, 6);\n        code.MovRuntimeAddress(tmp2, mcl::bit_cast<u64>(GetExclusiveMonitorBuckets(conf.global_monitor)),\n                               BlockOfCode::RelocationKind::ExclusiveBuckets);\n        code.add(tmp, tmp2);\n        code.mov(tmp2, qword[tmp + offsetof(ExclusiveMonitor::Bucket, epoch)]);\n        DYNARMIC_RUNTIME_RESERVATION(reservation);\n        code.mov(qword[reservation + offsetof(ExclusiveMonitor::Reservation, epoch)], tmp2);\n        code.mov(code.byte[r15 + offsetof(AxxJitState, exclusive_state)], u8(1));\n        code.L(read_fault);\n    } else {\n        code.mov(tmp2, qword[tmp + offsetof(ExclusiveMonitor::Bucket, epoch)]);\n        DYNARMIC_RUNTIME_RESERVATION(reservation);\n        code.mov(qword[reservation + offsetof(ExclusiveMonitor::Reservation, epoch)], tmp2);\n        code.mov(code.byte[r15 + offsetof(AxxJitState, exclusive_state)], u8(1));\n        code.L(read_fault);\n        EmitExclusiveUnlock(code, tmp, tmp2.cvt32());\n    }")
            set(_ex3_old "    EmitExclusiveAlignmentCheck(ctx, inst, vaddr, bitsize);\n    EmitExclusiveLock(code, conf, vaddr, tmp, eax);")
            set(_ex3_new "    const bool ignore_monitor = conf.HasOptimization(OptimizationFlag::Unsafe_IgnoreGlobalMonitor);\n    EmitExclusiveAlignmentCheck(ctx, inst, vaddr, bitsize);\n    if (!ignore_monitor) EmitExclusiveLock(code, conf, vaddr, tmp, eax);")
            set(_ex4_old "    code.cmp(rax, qword[tmp + offsetof(ExclusiveMonitor::Bucket, epoch)]);\n    code.jne(*end, code.T_NEAR);\n\n    EmitExclusiveBumpEpoch(code, conf, tmp);")
            set(_ex4_new "    if (!ignore_monitor) {\n        code.cmp(rax, qword[tmp + offsetof(ExclusiveMonitor::Bucket, epoch)]);\n        code.jne(*end, code.T_NEAR);\n        EmitExclusiveBumpEpoch(code, conf, tmp);\n    }")
            set(_ex5_old "    code.L(*end);\n\n    EmitExclusiveUnlock(code, tmp, eax);")
            set(_ex5_new "    code.L(*end);\n\n    if (!ignore_monitor) EmitExclusiveUnlock(code, tmp, eax);")
            foreach(_idx RANGE 1 5)
                string(FIND "${_ex_norm}" "${_ex${_idx}_old}" _pos)
                if(_pos EQUAL -1)
                    message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 5.${_idx} anchor mismatch in ${_ex_file}")
                endif()
                string(REPLACE "${_ex${_idx}_old}" "${_ex${_idx}_new}" _ex_norm "${_ex_norm}")
            endforeach()
            file(WRITE "${_ex_file}" "${_ex_norm}")
            message(STATUS "[NEMC] Dynarmic overlay Hunk 5 applied: lock-free sharded CAS + relaxed epoch")
        endif()
    endif()

    # Hunk 6 (v3): Pure private Direct-IR (detached from SharedCodeCache, zero SeedFromDirectIr).
    # Fast single-block A64::Translate during loading_phase; post-HUD TranslateTrace(constant_branches=false)
    # + unlocked x64 passes (PrepareSharedLoop/Branch/MemoryAddresses).
    set(_bj_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_baseline_jit.inc")
    if(EXISTS "${_bj_file}")
        file(READ "${_bj_file}" _bj_txt)
        string(REPLACE "\r\n" "\n" _bj_norm "${_bj_txt}")
        if(NOT _bj_norm MATCHES "NEMC_OVERLAY_HUNK6_V3")
            set(_bj6_v2 [=[    CodePtr GetBlock(IR::LocationDescriptor current_location) {
        if (!conf.enable_baseline_hot_optimization) {
            // Direct-IR superblock + P2 warm lookup: private Tier-1 TranslateTrace + unlocked x64 passes,
            // with loading-phase warm SharedCodeCache hits and non-blocking cold persistence seeding.
            if (shared_reader)
                RefreshSharedCacheReader();
            jit_state.last_lookup_is_shared = 0;
            if (const auto cached = emitter.GetBasicBlock(current_location))
                return cached->entrypoint;
            const A64::LocationDescriptor direct_loc{current_location};
            if (shared_reader && !direct_loc.SingleStepping() &&
                SharedCodeCacheAccess::IsLoadingPhase(*conf.shared_code_cache)) {
                if (const auto optimized = SharedCodeCacheAccess::Lookup(*conf.shared_code_cache, current_location.Value())) {
                    jit_state.last_lookup_is_shared = 1;
                    ++cache_statistics.shared_cache_hits;
                    return optimized;
                }
                if (SharedCodeCacheAccess::HasPersistence(*conf.shared_code_cache)) {
                    SharedCodeSnapshot snapshot;
                    snapshot.location = current_location.Value();
                    snapshot.revision = SharedCodeCacheAccess::Revision(*conf.shared_code_cache);
                    SharedCodeCacheAccess::Capture(snapshot, *conf.callbacks);
                    (void)SharedCodeCacheAccess::SeedFromDirectIr(*conf.shared_code_cache, std::move(snapshot));
                }
            }
            constexpr size_t min_remaining = 1 * 1024 * 1024;
            if (block_of_code.SpaceRemaining() < min_remaining) {
                invalidate_entire_cache = true;
                PerformRequestedCacheInvalidation(HaltReason::CacheInvalidation);
            }
            block_of_code.EnsureMemoryCommitted(min_remaining);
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
                conf.HasOptimization(OptimizationFlag::GetSetElimination) && conf.HasOptimization(OptimizationFlag::ConstProp),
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
            emitter.SetPendingBlockRanges(trace_pcs);
            ++cache_statistics.compiled_blocks;
            return emitter.Emit(ir_block).entrypoint;
        }
        // Every caller is outside shared native code, with return addresses]=])
            set(_bj6_v1 [=[    CodePtr GetBlock(IR::LocationDescriptor current_location) {
        if (!conf.enable_baseline_hot_optimization) {
            // Direct-linked Tier-1 IR path (no Tier-0 baseline or shared generation checks).
            if (const auto cached = emitter.GetBasicBlock(current_location))
                return cached->entrypoint;
            constexpr size_t min_remaining = 1 * 1024 * 1024;
            if (block_of_code.SpaceRemaining() < min_remaining) {
                invalidate_entire_cache = true;
                PerformRequestedCacheInvalidation(HaltReason::CacheInvalidation);
            }
            block_of_code.EnsureMemoryCommitted(min_remaining);
            const auto get_code = [this](u64 pc) { return conf.callbacks->MemoryReadCode(pc); };
            IR::Block ir_block = A64::Translate(A64::LocationDescriptor{current_location}, get_code,
                                                {conf.define_unpredictable_behaviour, conf.wall_clock_cntpct, conf.hook_hint_instructions});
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
            ++cache_statistics.compiled_blocks;
            return emitter.Emit(ir_block).entrypoint;
        }
        // Every caller is outside shared native code, with return addresses]=])
            set(_bj6_up [=[    CodePtr GetBlock(IR::LocationDescriptor current_location) {
        // Every caller is outside shared native code, with return addresses]=])
            set(_bj6_new [=[    CodePtr GetBlock(IR::LocationDescriptor current_location) {
        if (!conf.enable_baseline_hot_optimization) {
            // NEMC_OVERLAY_HUNK6_V3: Pure private Direct-IR (detached from SharedCodeCache).
            // Fast single-block Translate during loading; TranslateTrace(constant_branches=false) post-HUD.
            jit_state.last_lookup_is_shared = 0;
            if (const auto cached = emitter.GetBasicBlock(current_location))
                return cached->entrypoint;
            const A64::LocationDescriptor direct_loc{current_location};
            constexpr size_t min_remaining = 1 * 1024 * 1024;
            if (block_of_code.SpaceRemaining() < min_remaining) {
                invalidate_entire_cache = true;
                PerformRequestedCacheInvalidation(HaltReason::CacheInvalidation);
            }
            block_of_code.EnsureMemoryCommitted(min_remaining);
            const bool in_loading = SharedCodeCacheAccess::IsGlobalLoadingPhase();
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
            return emitter.Emit(ir_block).entrypoint;
        }
        // Every caller is outside shared native code, with return addresses]=])
            string(FIND "${_bj_norm}" "${_bj6_v2}" _bj6_v2_pos)
            if(NOT _bj6_v2_pos EQUAL -1)
                string(REPLACE "${_bj6_v2}" "${_bj6_new}" _bj_norm "${_bj_norm}")
            else()
                string(FIND "${_bj_norm}" "${_bj6_v1}" _bj6_v1_pos)
                if(NOT _bj6_v1_pos EQUAL -1)
                    string(REPLACE "${_bj6_v1}" "${_bj6_new}" _bj_norm "${_bj_norm}")
                else()
                    string(FIND "${_bj_norm}" "${_bj6_up}" _bj6_up_pos)
                    if(_bj6_up_pos EQUAL -1)
                        message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 6 anchor mismatch in ${_bj_file}")
                    endif()
                    string(REPLACE "${_bj6_up}" "${_bj6_new}" _bj_norm "${_bj_norm}")
                endif()
            endif()
            file(WRITE "${_bj_file}" "${_bj_norm}")
            message(STATUS "[NEMC] Dynarmic overlay Hunk 6 (v3) applied: Pure Direct-IR + fast loading Translate + constant_branches=false")
        endif()

        # Hunk 7: Accelerate Tier-0 -> Tier-1 hot promotion, preserve hot_samples across segment wraps,
        # and avoid redundant RestoreForLocation calls on already-compiled Tier-0 baseline blocks.
        if(NOT _bj_norm MATCHES "baseline_hot_countdown = 16 \\+ \\(hot_sample_sequence >> 28\\)")
            set(_bj7_1_old "            jit_state.baseline_hot_countdown = 64 + (hot_sample_sequence >> 26);")
            set(_bj7_1_new "            jit_state.baseline_hot_countdown = 16 + (hot_sample_sequence >> 28);")
            set(_bj7_2_old "            if (SharedCodeCacheAccess::RestoreForLocation(*conf.shared_code_cache, current_location.Value())) {")
            set(_bj7_2_new "            if (!emitter.GetBasicBlock(current_location) &&\n                SharedCodeCacheAccess::RestoreForLocation(*conf.shared_code_cache, current_location.Value())) {")
            set(_bj7_3_old "                auto& heat = hot_samples[current_location.Value()];\n                if (heat.observations == 0)\n                    heat.first_observation = now;\n                if (heat.observations != std::numeric_limits<u32>::max())\n                    ++heat.observations;\n                // Repetition within a microsecond-long one-shot invocation\n                // is poor evidence for asynchronous compilation: the worker\n                // usually finishes after that code has stopped executing.\n                // Require repeated observations spanning time, then retry\n                // with backoff if publication/capacity is not ready yet.\n                if (heat.observations >= 2 && now >= heat.next_request &&\n                    now - heat.first_observation >= std::chrono::microseconds(50)) {")
            set(_bj7_3_new "                if (hot_samples.size() >= 65536u && !hot_samples.contains(current_location.Value()))\n                    hot_samples.clear();\n                auto& heat = hot_samples[current_location.Value()];\n                if (heat.observations == 0)\n                    heat.first_observation = now;\n                if (heat.observations != std::numeric_limits<u32>::max())\n                    ++heat.observations;\n                if (heat.observations >= 2 && now >= heat.next_request) {")
            set(_bj7_4_old "            jit_state.ResetRSB();\n            for (const auto key : reclaimed.evicted_locations)\n                hot_samples.erase(key);\n            cache_statistics.baseline_reclaimed_blocks += reclaimed.reclaimed_blocks;")
            set(_bj7_4_new "            jit_state.ResetRSB();\n            if (hot_samples.size() > 65536u)\n                hot_samples.clear();\n            cache_statistics.baseline_reclaimed_blocks += reclaimed.reclaimed_blocks;")
            foreach(_idx RANGE 1 4)
                string(FIND "${_bj_norm}" "${_bj7_${_idx}_old}" _pos)
                if(_pos EQUAL -1)
                    message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 7.${_idx} anchor mismatch in ${_bj_file}")
                endif()
                string(REPLACE "${_bj7_${_idx}_old}" "${_bj7_${_idx}_new}" _bj_norm "${_bj_norm}")
            endforeach()
            file(WRITE "${_bj_file}" "${_bj_norm}")
            message(STATUS "[NEMC] Dynarmic overlay Hunk 7 applied: fast Tier-1 promotion & hot_samples preservation")
        endif()
    endif()

    # Hunk 11: Add staged 1-VirtualProtect bulk region import on BlockOfCode and
    # 1-read bulk payload/block parsing + file-count eviction on Persistent.
    set(_boch_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/block_of_code.h")
    if(EXISTS "${_boch_file}")
        file(READ "${_boch_file}" _boch_txt)
        string(REPLACE "\r\n" "\n" _boch_norm "${_boch_txt}")
        if(NOT _boch_norm MATCHES "ImportPersistentBlockStaged")
            set(_boch_old "    void ImportPersistentBlock(std::size_t offset, std::span<const u8> body);")
            set(_boch_new "    void ImportPersistentBlock(std::size_t offset, std::span<const u8> body);\n    void ImportPersistentBlockStaged(std::size_t offset, std::span<const u8> body);\n    void SealPersistentBody();")
            string(FIND "${_boch_norm}" "${_boch_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 11.1 anchor mismatch in ${_boch_file}")
            endif()
            string(REPLACE "${_boch_old}" "${_boch_new}" _boch_norm "${_boch_norm}")
            file(WRITE "${_boch_file}" "${_boch_norm}")
        endif()
    endif()

    if(EXISTS "${_boc_file}")
        file(READ "${_boc_file}" _boc_txt)
        string(REPLACE "\r\n" "\n" _boc_norm "${_boc_txt}")
        if(NOT _boc_norm MATCHES "BlockOfCode::ImportPersistentBlockStaged")
            set(_boc11_old [=[#ifdef _WIN32
    if (!FlushInstructionCache(GetCurrentProcess(), base + offset, body.size()))
        throw std::runtime_error("Persistent A64 instruction cache flush failed");
#else
    __builtin___clear_cache(reinterpret_cast<char*>(base + offset),
                            reinterpret_cast<char*>(base + offset + body.size()));
#endif
}]=])
            set(_boc11_new [=[#ifdef _WIN32
    if (!FlushInstructionCache(GetCurrentProcess(), base + offset, body.size()))
        throw std::runtime_error("Persistent A64 instruction cache flush failed");
#else
    __builtin___clear_cache(reinterpret_cast<char*>(base + offset),
                            reinterpret_cast<char*>(base + offset + body.size()));
#endif
}

void BlockOfCode::ImportPersistentBlockStaged(std::size_t offset, std::span<const u8> body) {
    if (!concurrent_append || !persistent_body_end || body.empty() || offset < PreludeSize() ||
        offset > persistent_body_end || body.size() > persistent_body_end - offset)
        throw std::invalid_argument("Persistent A64 staged block is outside the reserved body");
    auto* base = const_cast<u8*>(getCode());
    std::memcpy(base + offset, body.data(), body.size());
}

void BlockOfCode::SealPersistentBody() {
    if (!concurrent_append || !persistent_body_end || persistent_body_end <= PreludeSize())
        return;
    const auto page_size = CodePageSize();
    const auto first_page = PreludeSize() / page_size;
    const auto last_page = (persistent_body_end - 1) / page_size;
    auto* base = const_cast<u8*>(getCode());
    const std::size_t range_begin = first_page * page_size;
    const std::size_t range_size = (last_page - first_page + 1) * page_size;
#ifdef _WIN32
    DWORD ignored = 0;
    if (!VirtualProtect(base + range_begin, range_size, PAGE_EXECUTE_READ, &ignored))
        throw std::runtime_error("Persistent A64 bulk region sealing failed");
    if (!FlushInstructionCache(GetCurrentProcess(), base + PreludeSize(), persistent_body_end - PreludeSize()))
        throw std::runtime_error("Persistent A64 bulk instruction cache flush failed");
#else
    if (mprotect(base + range_begin, range_size, PROT_READ | PROT_EXEC) != 0)
        throw std::runtime_error("Persistent A64 bulk region sealing failed");
    __builtin___clear_cache(reinterpret_cast<char*>(base + PreludeSize()),
                            reinterpret_cast<char*>(base + persistent_body_end));
#endif
    for (auto page = first_page; page <= last_page && page < persistent_executable_pages.size(); ++page)
        persistent_executable_pages[page] = true;
}]=])
            string(FIND "${_boc_norm}" "${_boc11_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 11.2 anchor mismatch in ${_boc_file}")
            endif()
            string(REPLACE "${_boc11_old}" "${_boc11_new}" _boc_norm "${_boc_norm}")
            file(WRITE "${_boc_file}" "${_boc_norm}")
        endif()
    endif()

    set(_pch_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_persistent_cache.h")
    if(EXISTS "${_pch_file}")
        file(READ "${_pch_file}" _pch_txt)
        string(REPLACE "\r\n" "\n" _pch_norm "${_pch_txt}")
        if(NOT _pch_norm MATCHES "TrimFileCount")
            set(_pch_old "BlockRecord ReadBlock(const Index& index, std::size_t ordinal);\nvoid Write(const std::filesystem::path& path, const Region& region);\nvoid Trim(const std::filesystem::path& directory, std::uint64_t maximum_bytes);")
            set(_pch_new "std::vector<std::uint8_t> ReadPayload(const Index& index);\nBlockRecord ParseBlock(const Index& index, std::size_t ordinal, std::span<const std::uint8_t> bytes);\nBlockRecord ReadBlock(const Index& index, std::size_t ordinal);\nvoid Write(const std::filesystem::path& path, const Region& region);\nvoid Trim(const std::filesystem::path& directory, std::uint64_t maximum_bytes);\nvoid TrimFileCount(const std::filesystem::path& directory, std::size_t max_files);")
            string(FIND "${_pch_norm}" "${_pch_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 11.3 anchor mismatch in ${_pch_file}")
            endif()
            string(REPLACE "${_pch_old}" "${_pch_new}" _pch_norm "${_pch_norm}")
            file(WRITE "${_pch_file}" "${_pch_norm}")
        endif()
    endif()

    set(_pcc_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_persistent_cache.cpp")
    if(EXISTS "${_pcc_file}")
        file(READ "${_pcc_file}" _pcc_txt)
        string(REPLACE "\r\n" "\n" _pcc_norm "${_pcc_txt}")
        if(NOT _pcc_norm MATCHES "void TrimFileCount")
            set(_pcc1_old [=[BlockRecord ReadBlock(const Index& index, std::size_t ordinal) {
    if (!index.file || ordinal >= index.blocks.size()) throw std::runtime_error("Invalid A64 cache block ordinal");
    const auto& indexed = index.blocks[ordinal];
    const auto bytes = index.file->Read(indexed.record_offset, indexed.record_size);
    if (Hash(bytes) != indexed.record_checksum) throw std::runtime_error("Damaged A64 cache block record");]=])
            set(_pcc1_new [=[std::vector<std::uint8_t> ReadPayload(const Index& index) {
    if (!index.file || index.data_file_offset > index.file_size)
        throw std::runtime_error("A64 cache file is not open");
    return index.file->Read(index.data_file_offset, index.file_size - index.data_file_offset);
}

BlockRecord ReadBlock(const Index& index, std::size_t ordinal) {
    if (!index.file || ordinal >= index.blocks.size()) throw std::runtime_error("Invalid A64 cache block ordinal");
    const auto& indexed = index.blocks[ordinal];
    const auto bytes = index.file->Read(indexed.record_offset, indexed.record_size);
    return ParseBlock(index, ordinal, bytes);
}

BlockRecord ParseBlock(const Index& index, std::size_t ordinal, std::span<const std::uint8_t> bytes) {
    if (ordinal >= index.blocks.size()) throw std::runtime_error("Invalid A64 cache block ordinal");
    const auto& indexed = index.blocks[ordinal];
    if (bytes.size() != indexed.record_size || Hash(bytes) != indexed.record_checksum)
        throw std::runtime_error("Damaged A64 cache block record");]=])
            set(_pcc2_old [=[    for (const auto& file : files) {
        if (total <= maximum_bytes) break;
#ifdef _WIN32
        if (Remove(file.path)) total -= file.size;
#else
        std::error_code error;
        if (std::filesystem::remove(file.path, error)) total -= file.size;
#endif
    }
}
} // namespace Dynarmic::A64::Persistent]=])
            set(_pcc2_new [=[    for (const auto& file : files) {
        if (total <= maximum_bytes) break;
#ifdef _WIN32
        if (Remove(file.path)) total -= file.size;
#else
        std::error_code error;
        if (std::filesystem::remove(file.path, error)) total -= file.size;
#endif
    }
}

void TrimFileCount(const std::filesystem::path& directory, std::size_t max_files) {
    struct Entry { std::filesystem::path path; std::uint64_t size; std::filesystem::file_time_type time; };
    std::vector<Entry> files;
    std::error_code ec;
    if (!std::filesystem::is_directory(directory, ec)) return;
    for (const auto& file : std::filesystem::directory_iterator(directory, ec)) {
        if (!file.is_regular_file() || file.path().extension() != ".a64c") continue;
        std::error_code f_ec;
        const auto sz = file.file_size(f_ec);
        const auto tm = file.last_write_time(f_ec);
        if (!f_ec) files.push_back({file.path(), sz, tm});
    }
    if (files.size() <= max_files) return;
    constexpr std::uint64_t kHealthyMinBytes = 2ULL * 1024ULL * 1024ULL;
    std::sort(files.begin(), files.end(), [](const Entry& a, const Entry& b) {
        const bool a_healthy = (a.size >= kHealthyMinBytes);
        const bool b_healthy = (b.size >= kHealthyMinBytes);
        if (a_healthy != b_healthy) return !a_healthy;
        if (a.time != b.time) return a.time < b.time;
        return a.size < b.size;
    });
    const std::size_t to_remove = files.size() - max_files;
    for (std::size_t i = 0; i < to_remove; ++i) {
#ifdef _WIN32
        (void)Remove(files[i].path);
#else
        std::error_code rem_ec;
        (void)std::filesystem::remove(files[i].path, rem_ec);
#endif
    }
}
} // namespace Dynarmic::A64::Persistent]=])
            foreach(_idx RANGE 1 2)
                string(FIND "${_pcc_norm}" "${_pcc${_idx}_old}" _pos)
                if(_pos EQUAL -1)
                    message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 11.4.${_idx} anchor mismatch in ${_pcc_file}")
                endif()
                string(REPLACE "${_pcc${_idx}_old}" "${_pcc${_idx}_new}" _pcc_norm "${_pcc_norm}")
            endforeach()
            file(WRITE "${_pcc_file}" "${_pcc_norm}")
            message(STATUS "[NEMC] Dynarmic overlay Hunk 11 applied: bulk staged persistent import & file-count trim")
        endif()
    endif()

    # Hunk 8 (v3): Sparse unsealed skip, <=24 file cap, <=65% restore cap, eager 2-thread EcoQoS restore,
    # post-restore index release (M5), and duplicate SharedRegion race fix (#544 Defect #6).
    set(_pc_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_persistent_cache.inc")
    if(EXISTS "${_pc_file}")
        file(READ "${_pc_file}" _pc_txt)
        string(REPLACE "\r\n" "\n" _pc_norm "${_pc_txt}")
        if(NOT _pc_norm MATCHES "NEMC_OVERLAY_HUNK8_V3")
            if(_pc_norm MATCHES "NEMC_OVERLAY_HUNK8_V2")
                # Upgrade in-place from Hunk 8 v2 -> v3
                string(REPLACE "NEMC_OVERLAY_HUNK8_V2" "NEMC_OVERLAY_HUNK8_V3" _pc_norm "${_pc_norm}")
                set(_pc_u1_old "        if (restored_files.contains(filename) || restoring_files.contains(filename)) return false;")
                set(_pc_u1_new "        if (restored_files.contains(filename) || restoring_files.contains(filename) || persistent_pending.contains(filename)) return false;")
                set(_pc_u2_old "        if (staged_records.empty()) {\n            fully_done = !had_missing_image;\n            return false;\n        }")
                set(_pc_u2_new "        if (staged_records.empty()) {\n            if (had_missing_image) eager_had_missing_image.store(true, std::memory_order_release);\n            fully_done = !had_missing_image;\n            return false;\n        }")
                set(_pc_u3_old "        fully_done = !had_missing_image;\n        return true;")
                set(_pc_u3_new "        if (had_missing_image) eager_had_missing_image.store(true, std::memory_order_release);\n        fully_done = true;\n        return true;")
                set(_pc_u4_old [=[void SharedCodeCache::Impl::StartEagerRestore() {
    if (persistent_index_files.empty()) return;
    std::lock_guard lock(mutex);
    if (stopping || !restore_workers.empty()) return;
    next_eager_file.store(0, std::memory_order_release);
    const std::size_t thread_count = std::min<std::size_t>(4U, persistent_index_files.size());
    restore_workers.reserve(thread_count);
    for (std::size_t i = 0; i < thread_count; ++i) {
        restore_workers.emplace_back([this] {
            ApplySharedWorkerPriority(nullptr, !loading_phase.load(std::memory_order_acquire));
            for (;;) {
                {
                    std::lock_guard lk(mutex);
                    if (stopping || statistics.allocated_bytes + config.region_size > MaxRestoreBytesLocked())
                        return;
                }
                const std::size_t ordinal = next_eager_file.fetch_add(1U, std::memory_order_acq_rel);
                if (ordinal >= persistent_index_files.size()) return;
                (void)RestorePersistentFile(ordinal);
            }
        });
    }
}]=])
                set(_pc_u4_new [=[void SharedCodeCache::Impl::ReleasePersistentIndex() {
    if (eager_had_missing_image.load(std::memory_order_acquire)) return;
    persistent_index_nonempty.store(false, std::memory_order_release);
    std::unique_lock loc_lock(persistent_locations_mu);
    std::lock_guard io(persistence_io);
    std::lock_guard lock(mutex);
    persistent_locations.clear();
    persistent_locations.rehash(0);
    persistent_index_files.clear();
    persistent_index_files.shrink_to_fit();
    persistent_pending.clear();
    persistent_misses.clear();
}

void SharedCodeCache::Impl::StartEagerRestore() {
    if (persistent_index_files.empty()) return;
    std::lock_guard lock(mutex);
    if (stopping || !restore_workers.empty()) return;
    next_eager_file.store(0, std::memory_order_release);
    eager_had_missing_image.store(false, std::memory_order_release);
    const std::size_t thread_count = std::min<std::size_t>(2U, persistent_index_files.size());
    eager_restore_active.store(thread_count, std::memory_order_release);
    restore_workers.reserve(thread_count);
    for (std::size_t i = 0; i < thread_count; ++i) {
        restore_workers.emplace_back([this] {
            ApplySharedWorkerBackgroundPriority();
            SCOPE_EXIT {
                if (eager_restore_active.fetch_sub(1U, std::memory_order_acq_rel) == 1U) {
                    bool is_stopping = false;
                    { std::lock_guard lk(mutex); is_stopping = stopping; }
                    if (!is_stopping) ReleasePersistentIndex();
                }
            };
            for (;;) {
                {
                    std::lock_guard lk(mutex);
                    if (stopping || statistics.allocated_bytes + config.region_size > MaxRestoreBytesLocked())
                        return;
                }
                const std::size_t ordinal = next_eager_file.fetch_add(1U, std::memory_order_acq_rel);
                if (ordinal >= persistent_index_files.size()) return;
                (void)RestorePersistentFile(ordinal);
            }
        });
    }
}]=])
                set(_pc_u5_old "        const std::size_t idx_threads = std::min<std::size_t>(4U, candidates.size());")
                set(_pc_u5_new "        const std::size_t idx_threads = std::min<std::size_t>(2U, candidates.size());")
                set(_pc_u6_old "        const auto& file = persistent_index_files.at(file_ordinal);")
                set(_pc_u6_new "        if (file_ordinal >= persistent_index_files.size()) return;\n        const auto& file = persistent_index_files[file_ordinal];")
                set(_pc_u7_old "                    if (statistics.allocated_bytes + config.region_size > MaxRestoreBytesLocked()) return;\n                    statistics.allocated_bytes += config.region_size; charged = true;")
                set(_pc_u7_new "                    const bool already_resident = std::any_of(regions.begin(), regions.end(), [&](const auto& candidate) {\n                        return candidate->persistent_file == filename && !candidate->retired && !candidate->retire_requested;\n                    });\n                    if (already_resident) { retired = true; }\n                    else {\n                        if (statistics.allocated_bytes + config.region_size > MaxRestoreBytesLocked()) return;\n                        statistics.allocated_bytes += config.region_size; charged = true;\n                    }")
                set(_pc_u8_old "        persistent_index_files = std::move(files);\n        persistent_locations = std::move(locations);")
                set(_pc_u8_new "        persistent_index_files = std::move(files);\n        {\n            std::unique_lock loc_lock(persistent_locations_mu);\n            persistent_locations = std::move(locations);\n        }")
                set(_pc_u9_old "        persistent_index_nonempty.store(!persistent_locations.empty(), std::memory_order_release);")
                set(_pc_u9_new "        persistent_index_nonempty.store(!persistent_index_files.empty(), std::memory_order_release);")
                foreach(_idx RANGE 1 9)
                    string(FIND "${_pc_norm}" "${_pc_u${_idx}_old}" _pos)
                    if(_pos EQUAL -1)
                        message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 8.upgrade.${_idx} anchor mismatch in ${_pc_file}")
                    endif()
                    string(REPLACE "${_pc_u${_idx}_old}" "${_pc_u${_idx}_new}" _pc_norm "${_pc_norm}")
                endforeach()
                file(WRITE "${_pc_file}" "${_pc_norm}")
                message(STATUS "[NEMC] Dynarmic overlay Hunk 8 upgraded v2 -> v3: #544 Defect #6 fix + 2-thread EcoQoS restore + index release")
            else()
                # Clean upstream or v1 -> v3
                set(_pc1_v1 [=[                    if (region->restored || region->retired || region->building || region->records.empty() ||
                        region->saved_records == region->records.size() ||
                        visited.contains(reinterpret_cast<std::uintptr_t>(region.get())) ||
                        (!force && !region->sealed && started - region->last_checkpoint < std::chrono::seconds(60)))
                        continue;]=])
                set(_pc1_up [=[                    if (region->restored || region->retired || region->building || region->records.empty() ||
                        region->saved_records == region->records.size() ||
                        visited.contains(reinterpret_cast<std::uintptr_t>(region.get())) ||
                        (!force && !region->sealed && started - region->last_checkpoint < std::chrono::seconds(5)))
                        continue;]=])
                set(_pc1_new [=[                    // NEMC_OVERLAY_HUNK8_V3: skip unsealed sparse regions below fill threshold.
                    if (region->restored || region->retired || region->building || region->records.empty() ||
                        region->saved_records == region->records.size() ||
                        visited.contains(reinterpret_cast<std::uintptr_t>(region.get())) ||
                        (!force && !region->sealed && started - region->last_checkpoint < std::chrono::seconds(60)))
                        continue;
                    const std::size_t region_body = (region->code.getSize() > region->code.PreludeSize())
                        ? (region->code.getSize() - region->code.PreludeSize()) : std::size_t{0};
                    if (!region->sealed && region_body < (2U * 1024U * 1024U) && region->records.size() < 512U) {
                        visited.insert(reinterpret_cast<std::uintptr_t>(region.get()));
                        continue;
                    }]=])
                string(FIND "${_pc_norm}" "${_pc1_v1}" _pos)
                if(NOT _pos EQUAL -1)
                    string(REPLACE "${_pc1_v1}" "${_pc1_new}" _pc_norm "${_pc_norm}")
                else()
                    string(FIND "${_pc_norm}" "${_pc1_up}" _pos)
                    if(_pos EQUAL -1)
                        message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 8.1 anchor mismatch in ${_pc_file}")
                    endif()
                    string(REPLACE "${_pc1_up}" "${_pc1_new}" _pc_norm "${_pc_norm}")
                endif()

                set(_pc2_old "            Persistent::Trim(config.persistent_directory, config.persistent_capacity_bytes);")
                set(_pc2_new "            Persistent::Trim(config.persistent_directory, config.persistent_capacity_bytes);\n            Persistent::TrimFileCount(config.persistent_directory, MaxPersistentFileCount());")
                string(FIND "${_pc_norm}" "${_pc2_old}" _pos)
                if(_pos EQUAL -1)
                    message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 8.2 anchor mismatch in ${_pc_file}")
                endif()
                string(REPLACE "${_pc2_old}" "${_pc2_new}" _pc_norm "${_pc_norm}")

                set(_pc3_v1 "void SharedCodeCache::Impl::PersistenceWorker() {\n    ApplySharedWorkerBackgroundPriority();\n    for (;;) {\n        std::unique_lock lock(mutex);\n        changed.wait_for(lock, std::chrono::milliseconds(1000), [&] { return stopping || persistence_requested; });")
                set(_pc3_up "void SharedCodeCache::Impl::PersistenceWorker() {\n    for (;;) {\n        std::unique_lock lock(mutex);\n        changed.wait_for(lock, std::chrono::milliseconds(250), [&] { return stopping || persistence_requested; });")
                string(FIND "${_pc_norm}" "${_pc3_v1}" _pos)
                if(_pos EQUAL -1)
                    string(FIND "${_pc_norm}" "${_pc3_up}" _pos)
                    if(_pos EQUAL -1)
                        message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 8.3 anchor mismatch in ${_pc_file}")
                    endif()
                    string(REPLACE "${_pc3_up}" "${_pc3_v1}" _pc_norm "${_pc_norm}")
                endif()

                set(_pc4_old [=[void SharedCodeCache::Impl::LoadPersistent() {
    if (config.persistent_directory.empty() || persistent_index_ready.load(std::memory_order_acquire)) return;
    const auto started = std::chrono::steady_clock::now();
    try {
        std::lock_guard io(persistence_io);
        if (persistent_index_ready.load(std::memory_order_relaxed)) return;
        u64 contract;
        {
            std::lock_guard lock(mutex);
            if (!compile_config || stopping || compile_config->very_verbose_debugging_output) return;
            contract = PersistentContract();
        }
        std::vector<PersistentIndexFile> files;
        std::unordered_map<std::string, std::vector<PersistentIndexLocation>> locations;
        u64 index_bytes = 0, failures = 0;
        std::error_code error;
        if (std::filesystem::is_directory(config.persistent_directory, error)) {
            for (const auto& file : std::filesystem::directory_iterator(config.persistent_directory)) {
                if (!file.is_regular_file() || file.path().extension() != ".a64c") continue;
                try {
                    auto index = Persistent::ReadIndex(file.path(), config.region_size * 8 + 16 * 1024 * 1024);
                    index_bytes += index.read_bytes;
                    if (index.runtime_identity != Persistent::RuntimeIdentity() || index.contract != contract ||
                        index.capacity != config.region_size) continue;
                    const auto ordinal = files.size();
                    for (std::size_t block = 0; block < index.blocks.size(); ++block) {
                        const auto& location = index.blocks[block].location;
                        locations[index.images.at(location.image)].push_back({location.offset, location.flags, ordinal, block});
                    }
                    files.push_back({file.path().filename().string(), std::move(index)});
                } catch (...) { ++failures; }
            }
        }
        for (auto& [image, entries] : locations) {
            std::sort(entries.begin(), entries.end(), [](const auto& left, const auto& right) {
                return std::tie(left.offset, left.flags, left.file) < std::tie(right.offset, right.flags, right.file);
            });
        }
        persistent_index_files = std::move(files);
        persistent_locations = std::move(locations);
        {
            std::lock_guard lock(mutex);
            statistics.index_files += persistent_index_files.size();
            statistics.index_bytes += index_bytes;
            statistics.persistence_failures += failures;
            statistics.restore_nanoseconds += std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now() - started).count();
        }
        persistent_index_nonempty.store(!persistent_locations.empty(), std::memory_order_release);
        persistent_index_ready.store(true, std::memory_order_release);
    } catch (...) {
        std::lock_guard lock(mutex); ++statistics.persistence_failures;
    }
}]=])
                set(_pc4_new [=[std::size_t SharedCodeCache::Impl::MaxRestoreBytesLocked() const noexcept {
    const std::size_t cap_pct = (config.capacity_bytes * 65U) / 100U;
    const std::size_t reserve = (config.capacity_bytes >= 512U * 1024U * 1024U)
        ? (256U * 1024U * 1024U)
        : (config.region_size * std::max<std::size_t>(2U, config.worker_count));
    const std::size_t headroom_cap = (config.capacity_bytes > reserve) ? (config.capacity_bytes - reserve) : std::size_t{0};
    return std::min(cap_pct, headroom_cap);
}

std::size_t SharedCodeCache::Impl::MaxPersistentFileCount() const noexcept {
    const std::size_t region_slots = std::max<std::size_t>(2U, config.capacity_bytes / config.region_size);
    return std::clamp<std::size_t>(region_slots / 2U, std::size_t{1}, std::size_t{24});
}

bool SharedCodeCache::Impl::RestorePersistentFile(std::size_t file_ordinal) {
    if (config.persistent_directory.empty() || file_ordinal >= persistent_index_files.size()) return false;
    const auto started = std::chrono::steady_clock::now();
    const auto& file = persistent_index_files[file_ordinal];
    const auto& filename = file.filename;
    const auto& saved = file.saved;
    {
        std::lock_guard io(persistence_io);
        if (restored_files.contains(filename) || restoring_files.contains(filename) || persistent_pending.contains(filename)) return false;
        restoring_files.insert(filename);
    }
    bool fully_done = false;
    SCOPE_EXIT {
        std::lock_guard io(persistence_io);
        restoring_files.erase(filename);
        if (fully_done) {
            restored_files.insert(filename);
            persistent_pending.erase(filename);
        }
    };
    std::list<std::unique_ptr<SharedRegion>> created;
    bool charged = false;
    SCOPE_EXIT {
        created.clear();
        if (charged) {
            std::lock_guard lock(mutex);
            statistics.allocated_bytes -= config.region_size;
            changed.notify_all();
        }
    };
    try {
        UserConfig conf;
        u64 start_revision = 0;
        std::vector<std::optional<PersistentImage>> bindings(saved.images.size());
        {
            std::lock_guard lock(mutex);
            if (!compile_config || stopping || compile_config->very_verbose_debugging_output) return false;
            if (statistics.allocated_bytes + config.region_size > MaxRestoreBytesLocked()) return false;
            start_revision = revision.load(std::memory_order_acquire);
            for (std::size_t i = 0; i < saved.images.size(); ++i) {
                const auto image = persistent_image_index.find(saved.images[i]);
                if (image != persistent_image_index.end())
                    bindings[i] = persistent_images[image->second];
            }
            statistics.allocated_bytes += config.region_size;
            charged = true;
            conf = *compile_config;
        }
        std::vector<Persistent::HostImage> hosts;
        hosts.reserve(saved.hosts.size());
        for (const auto& host : saved.hosts) hosts.push_back(Persistent::ResolveHostImage(host));
        const auto resolve = [&](const Persistent::Reference& ref, bool location) {
            if (ref.image >= bindings.size()) throw std::runtime_error("Invalid persistent A64 image reference");
            const auto& image = bindings[ref.image];
            if (!image) throw MissingPersistentImage{};
            const auto address = image->address + ref.offset;
            if (!location && ref.flags) throw std::runtime_error("Invalid persistent A64 address flags");
            return location ? (address & LocationDescriptor::pc_mask) | ref.flags : address;
        };
        const auto payload_bytes = Persistent::ReadPayload(saved);
        if (saved.data_size > payload_bytes.size()) throw std::runtime_error("Truncated A64 cache payload");
        const auto data_span = std::span<const std::uint8_t>(payload_bytes.data(), static_cast<std::size_t>(saved.data_size));
        if (Persistent::Hash(data_span) != saved.data_checksum)
            throw std::runtime_error("Damaged A64 cache shared data");
        created.push_back(std::make_unique<SharedRegion>(conf, config.region_size));
        auto* region = created.front().get();
        if (region->code.HostFeatures() != saved.features || region->code.PreludeSize() != saved.prelude ||
            region->code.PersistentDataOffset() != saved.data_offset)
            throw std::runtime_error("Persistent A64 prelude contract differs");
        region->code.InitializePersistentBody(data_span, saved.body_end);
        region->sealed = true;
        region->restored = true;
        region->persistent_file = filename;
        const auto base = reinterpret_cast<u64>(region->code.getCode());
        std::vector<std::unique_ptr<SharedPublishedBlock>> staged_records;
        staged_records.reserve(saved.blocks.size());
        std::vector<std::pair<u64, Persistent::Link>> staged_links;
        std::vector<A64EmitX64::PersistentFault> staged_faults;
        std::unordered_set<u64> used_cells;
        bool had_missing_image = false;
        for (std::size_t block_ordinal = 0; block_ordinal < saved.blocks.size(); ++block_ordinal) {
            if ((block_ordinal & 63U) == 0U) {
                std::lock_guard lock(mutex);
                if (stopping || start_revision != revision.load(std::memory_order_acquire)) return false;
            }
            const auto& indexed = saved.blocks[block_ordinal];
            if (indexed.record_offset < saved.data_file_offset ||
                indexed.record_offset - saved.data_file_offset > payload_bytes.size() ||
                indexed.record_size > payload_bytes.size() - (indexed.record_offset - saved.data_file_offset))
                throw std::runtime_error("Invalid A64 cache block slice");
            const auto rec_span = std::span<const std::uint8_t>(
                payload_bytes.data() + (indexed.record_offset - saved.data_file_offset),
                static_cast<std::size_t>(indexed.record_size));
            try {
                auto parsed = Persistent::ParseBlock(saved, block_ordinal, rec_span);
                const auto& block = parsed.block;
                auto record = std::make_unique<SharedPublishedBlock>();
                record->location = resolve(block.location, true);
                record->host_size = block.size;
                bool words_match = true;
                for (const auto& word : block.words) {
                    const auto address = resolve(word.address, false);
                    const auto& image = *bindings.at(word.address.image);
                    if (image.size < 4 || address < image.address || address - image.address > image.size - 4 ||
                        image.read_code(address) != word.instruction) {
                        words_match = false;
                        break;
                    }
                    record->source_words.emplace_back(address, word.instruction);
                }
                if (!words_match) continue;
                std::vector<std::pair<u64, Persistent::Link>> block_links;
                block_links.reserve(parsed.links.size());
                for (const auto& link : parsed.links) {
                    if (!used_cells.insert(link.cell).second)
                        throw std::runtime_error("Duplicate persistent A64 link cell");
                    block_links.emplace_back(resolve(link.location, true), link);
                }
                for (const auto& relocation : parsed.relocations) {
                    u64 value = 0;
                    switch (static_cast<BlockOfCode::RelocationKind>(relocation.kind)) {
                    case BlockOfCode::RelocationKind::HostAddress: {
                        const auto& host = hosts.at(relocation.target.image);
                        if (relocation.target.flags || relocation.target.offset >= host.size)
                            throw std::runtime_error("Invalid persistent A64 helper offset");
                        value = host.base + relocation.target.offset;
                        break;
                    }
                    case BlockOfCode::RelocationKind::GuestAddress:
                    case BlockOfCode::RelocationKind::GuestPC:
                        value = resolve(relocation.target, false);
                        break;
                    case BlockOfCode::RelocationKind::GuestLocation:
                        value = resolve(relocation.target, true);
                        break;
                    case BlockOfCode::RelocationKind::GlobalMonitor:
                        value = reinterpret_cast<u64>(conf.global_monitor);
                        break;
                    case BlockOfCode::RelocationKind::ExclusiveBuckets:
#if A2E_DYNARMIC_SHARDED_MONITOR
                        value = reinterpret_cast<u64>(GetExclusiveMonitorBuckets(conf.global_monitor));
                        break;
#else
                        throw std::runtime_error("Persistent A64 monitor contract is unavailable");
#endif
                    default:
                        throw std::runtime_error("Unknown persistent A64 relocation");
                    }
                    std::memcpy(parsed.body.data() + relocation.offset - block.entry, &value, sizeof(value));
                }
                for (const auto& [pc, word] : record->source_words) {
                    (void)word;
                    if (!record->guest_ranges.empty() && record->guest_ranges.back().last + 1 == pc)
                        record->guest_ranges.back().last = pc + 3;
                    else
                        record->guest_ranges.push_back({pc, pc + 3});
                }
                if (record->guest_ranges.size() > SharedPublishedBlock::maximum_guest_ranges)
                    throw std::runtime_error("Persistent A64 block has too many ranges");
                record->guest_start = record->guest_ranges.front().first;
                record->guest_end = record->guest_ranges.back().last;
                record->entrypoint = reinterpret_cast<const void*>(base + block.entry);
                for (auto& range : record->guest_ranges) range.owner = record.get();
                region->code.ImportPersistentBlockStaged(block.entry, parsed.body);
                for (const auto& fault : parsed.faults)
                    staged_faults.push_back({fault.rip, fault.resume, fault.callback});
                for (auto& link : block_links) staged_links.push_back(std::move(link));
                staged_records.push_back(std::move(record));
            } catch (const MissingPersistentImage&) {
                had_missing_image = true;
            }
        }
        if (staged_records.empty()) {
            if (had_missing_image) eager_had_missing_image.store(true, std::memory_order_release);
            fully_done = !had_missing_image;
            return false;
        }
        region->code.SealPersistentBody();
        {
            std::lock_guard lock(mutex);
            if (stopping || start_revision != revision.load(std::memory_order_acquire)) return false;
            region->emitter.RestorePersistentFaults(staged_faults);
            for (const auto& [target, link] : staged_links) {
                auto* cell = reinterpret_cast<std::atomic<const void*>*>(base + link.cell);
                const auto* fallback = reinterpret_cast<const void*>(base + link.fallback);
                std::construct_at(cell, fallback);
                RegisterIncomingLocked(*region, target, cell, fallback);
            }
            region->records = std::move(staged_records);
            for (const auto& record : region->records) {
                const auto* published = record.get();
                if (!completed.contains(published->location)) {
                    for (const auto& range : published->guest_ranges)
                        published_ranges.Add(range.first, range.last, RangeKey(range));
                    completed.emplace(published->location, published);
                    PublishIndex(published);
                    UpdateIncoming(published->location, published->entrypoint);
                    ++statistics.restored_blocks;
                }
            }
            statistics.live_blocks = completed.size();
            ++statistics.restored_regions;
            ++statistics.payload_files;
            statistics.payload_bytes += payload_bytes.size();
            const auto elapsed = static_cast<u64>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now() - started).count());
            statistics.restore_nanoseconds += elapsed;
            statistics.restore_max_nanoseconds = std::max(statistics.restore_max_nanoseconds, elapsed);
            regions.splice(regions.end(), created);
            charged = false;
        }
        if (had_missing_image) eager_had_missing_image.store(true, std::memory_order_release);
        fully_done = true;
        return true;
    } catch (...) {
        std::lock_guard lock(mutex);
        ++statistics.persistence_failures;
        fully_done = true;
        return false;
    }
}

void SharedCodeCache::Impl::ReleasePersistentIndex() {
    if (eager_had_missing_image.load(std::memory_order_acquire)) return;
    persistent_index_nonempty.store(false, std::memory_order_release);
    std::unique_lock loc_lock(persistent_locations_mu);
    std::lock_guard io(persistence_io);
    std::lock_guard lock(mutex);
    persistent_locations.clear();
    persistent_locations.rehash(0);
    persistent_index_files.clear();
    persistent_index_files.shrink_to_fit();
    persistent_pending.clear();
    persistent_misses.clear();
}

void SharedCodeCache::Impl::StartEagerRestore() {
    if (persistent_index_files.empty()) return;
    std::lock_guard lock(mutex);
    if (stopping || !restore_workers.empty()) return;
    next_eager_file.store(0, std::memory_order_release);
    eager_had_missing_image.store(false, std::memory_order_release);
    const std::size_t thread_count = std::min<std::size_t>(2U, persistent_index_files.size());
    eager_restore_active.store(thread_count, std::memory_order_release);
    restore_workers.reserve(thread_count);
    for (std::size_t i = 0; i < thread_count; ++i) {
        restore_workers.emplace_back([this] {
            ApplySharedWorkerBackgroundPriority();
            SCOPE_EXIT {
                if (eager_restore_active.fetch_sub(1U, std::memory_order_acq_rel) == 1U) {
                    bool is_stopping = false;
                    { std::lock_guard lk(mutex); is_stopping = stopping; }
                    if (!is_stopping) ReleasePersistentIndex();
                }
            };
            for (;;) {
                {
                    std::lock_guard lk(mutex);
                    if (stopping || statistics.allocated_bytes + config.region_size > MaxRestoreBytesLocked())
                        return;
                }
                const std::size_t ordinal = next_eager_file.fetch_add(1U, std::memory_order_acq_rel);
                if (ordinal >= persistent_index_files.size()) return;
                (void)RestorePersistentFile(ordinal);
            }
        });
    }
}

void SharedCodeCache::Impl::LoadPersistent() {
    if (config.persistent_directory.empty() || persistent_index_ready.load(std::memory_order_acquire)) return;
    const auto started = std::chrono::steady_clock::now();
    try {
        std::lock_guard io(persistence_io);
        if (persistent_index_ready.load(std::memory_order_relaxed)) return;
        u64 contract;
        std::size_t max_index_files = 1U;
        {
            std::lock_guard lock(mutex);
            if (!compile_config || stopping || compile_config->very_verbose_debugging_output) return;
            contract = PersistentContract();
            max_index_files = std::max<std::size_t>(1U, MaxRestoreBytesLocked() / config.region_size);
        }
        struct CandidateFile {
            std::filesystem::path path;
            std::uint64_t size = 0;
            std::filesystem::file_time_type mtime{};
        };
        std::vector<CandidateFile> candidates;
        std::error_code error;
        if (std::filesystem::is_directory(config.persistent_directory, error)) {
            for (const auto& file : std::filesystem::directory_iterator(config.persistent_directory, error)) {
                if (!file.is_regular_file() || file.path().extension() != ".a64c") continue;
                std::error_code f_ec;
                const auto sz = file.file_size(f_ec);
                const auto tm = file.last_write_time(f_ec);
                if (!f_ec) candidates.push_back({file.path(), sz, tm});
            }
        }
        constexpr std::uint64_t kHealthyMinBytes = 2ULL * 1024ULL * 1024ULL;
        std::sort(candidates.begin(), candidates.end(), [](const CandidateFile& a, const CandidateFile& b) {
            const bool a_healthy = (a.size >= kHealthyMinBytes);
            const bool b_healthy = (b.size >= kHealthyMinBytes);
            if (a_healthy != b_healthy) return a_healthy;
            if (a.mtime != b.mtime) return a.mtime > b.mtime;
            return a.size > b.size;
        });
        if (candidates.size() > max_index_files) candidates.resize(max_index_files);
        std::vector<std::optional<PersistentIndexFile>> loaded(candidates.size());
        std::atomic<std::size_t> next_idx{0};
        std::atomic<u64> index_bytes{0}, failures{0};
        const std::size_t idx_threads = std::min<std::size_t>(2U, candidates.size());
        const auto run_index = [&] {
            for (;;) {
                const std::size_t i = next_idx.fetch_add(1U, std::memory_order_acq_rel);
                if (i >= candidates.size()) return;
                try {
                    auto index = Persistent::ReadIndex(candidates[i].path, config.region_size * 8 + 16 * 1024 * 1024);
                    index_bytes.fetch_add(index.read_bytes, std::memory_order_relaxed);
                    if (index.runtime_identity != Persistent::RuntimeIdentity() || index.contract != contract ||
                        index.capacity != config.region_size) continue;
                    loaded[i] = PersistentIndexFile{candidates[i].path.filename().string(), std::move(index)};
                } catch (...) { failures.fetch_add(1U, std::memory_order_relaxed); }
            }
        };
        if (idx_threads <= 1U) {
            run_index();
        } else {
            std::vector<std::thread> idx_workers;
            idx_workers.reserve(idx_threads);
            for (std::size_t t = 0; t < idx_threads; ++t) idx_workers.emplace_back(run_index);
            for (auto& w : idx_workers) w.join();
        }
        std::vector<PersistentIndexFile> files;
        std::unordered_map<std::string, std::vector<PersistentIndexLocation>> locations;
        files.reserve(candidates.size());
        for (auto& item : loaded) {
            if (!item) continue;
            const auto ordinal = files.size();
            for (std::size_t block = 0; block < item->saved.blocks.size(); ++block) {
                const auto& location = item->saved.blocks[block].location;
                locations[item->saved.images.at(location.image)].push_back({location.offset, location.flags, ordinal, block});
            }
            files.push_back(std::move(*item));
        }
        for (auto& [image, entries] : locations) {
            std::sort(entries.begin(), entries.end(), [](const auto& left, const auto& right) {
                return std::tie(left.offset, left.flags, left.file) < std::tie(right.offset, right.flags, right.file);
            });
        }
        persistent_index_files = std::move(files);
        {
            std::unique_lock loc_lock(persistent_locations_mu);
            persistent_locations = std::move(locations);
        }
        {
            std::lock_guard lock(mutex);
            statistics.index_files += persistent_index_files.size();
            statistics.index_bytes += index_bytes.load(std::memory_order_relaxed);
            statistics.persistence_failures += failures.load(std::memory_order_relaxed);
            statistics.restore_nanoseconds += std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now() - started).count();
        }
        persistent_index_nonempty.store(!persistent_index_files.empty(), std::memory_order_release);
        persistent_index_ready.store(true, std::memory_order_release);
        StartEagerRestore();
    } catch (...) {
        std::lock_guard lock(mutex); ++statistics.persistence_failures;
    }
}]=])
                string(FIND "${_pc_norm}" "${_pc4_old}" _pos)
                if(_pos EQUAL -1)
                    message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 8.4 anchor mismatch in ${_pc_file}")
                endif()
                string(REPLACE "${_pc4_old}" "${_pc4_new}" _pc_norm "${_pc_norm}")

                set(_pc5_old "        const auto& file = persistent_index_files.at(file_ordinal);")
                set(_pc5_new "        if (file_ordinal >= persistent_index_files.size()) return;\n        const auto& file = persistent_index_files[file_ordinal];")
                set(_pc6_old "        if (restored_files.contains(filename)) return;")
                set(_pc6_new "        if (restored_files.contains(filename) || restoring_files.contains(filename)) return;")
                set(_pc7_old "                    if (statistics.allocated_bytes + config.region_size > config.capacity_bytes) return;\n                    statistics.allocated_bytes += config.region_size; charged = true;")
                set(_pc7_new "                    const bool already_resident = std::any_of(regions.begin(), regions.end(), [&](const auto& candidate) {\n                        return candidate->persistent_file == filename && !candidate->retired && !candidate->retire_requested;\n                    });\n                    if (already_resident) { retired = true; }\n                    else {\n                        if (statistics.allocated_bytes + config.region_size > MaxRestoreBytesLocked()) return;\n                        statistics.allocated_bytes += config.region_size; charged = true;\n                    }")
                foreach(_idx RANGE 5 7)
                    string(FIND "${_pc_norm}" "${_pc${_idx}_old}" _pos)
                    if(_pos EQUAL -1)
                        message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 8.${_idx} anchor mismatch in ${_pc_file}")
                    endif()
                    string(REPLACE "${_pc${_idx}_old}" "${_pc${_idx}_new}" _pc_norm "${_pc_norm}")
                endforeach()
                file(WRITE "${_pc_file}" "${_pc_norm}")
                message(STATUS "[NEMC] Dynarmic overlay Hunk 8 (v3) applied: #544 Defect #6 fix + 2-thread EcoQoS restore + index release")
            endif()
        endif()
    endif()

    # Hunk 9 (v3): Always-EcoQoS background workers (no NORMAL promotion!), global atomic loading_phase
    # for Direct-IR fast loading, REMOVE SeedFromDirectIr/IsLoadingPhase/HasPersistence,
    # race-free shared_mutex around persistent_locations for post-restore release, and admission_limit=worker*256.
    set(_sch_pub "${dynarmic_src_dir}/src/dynarmic/interface/A64/shared_code_cache.h")
    if(EXISTS "${_sch_pub}")
        file(READ "${_sch_pub}" _sch_txt)
        string(REPLACE "\r\n" "\n" _sch_norm "${_sch_txt}")
        if(NOT _sch_norm MATCHES "SetGlobalLoadingPhase")
            set(_sch_v2 "    void RestorePersistence();\n    void FlushPersistence();\n    void SetLoadingPhase(bool loading) noexcept;")
            set(_sch_up "    void RestorePersistence();\n    void FlushPersistence();")
            set(_sch_new "    void RestorePersistence();\n    void FlushPersistence();\n    void SetLoadingPhase(bool loading) noexcept;\n    static void SetGlobalLoadingPhase(bool loading) noexcept;")
            string(FIND "${_sch_norm}" "${_sch_v2}" _pos)
            if(NOT _pos EQUAL -1)
                string(REPLACE "${_sch_v2}" "${_sch_new}" _sch_norm "${_sch_norm}")
            else()
                string(FIND "${_sch_norm}" "${_sch_up}" _pos)
                if(_pos EQUAL -1)
                    message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 9.pub anchor mismatch in ${_sch_pub}")
                endif()
                string(REPLACE "${_sch_up}" "${_sch_new}" _sch_norm "${_sch_norm}")
            endif()
            file(WRITE "${_sch_pub}" "${_sch_norm}")
        endif()
        if(NOT _sch_norm MATCHES "WorkerThreadPriority")
            set(_sch_v4_old "    static void SetGlobalLoadingPhase(bool loading) noexcept;")
            set(_sch_v4_new "    static void SetGlobalLoadingPhase(bool loading) noexcept;\n    [[nodiscard]] bool IsLoadingPhase() const noexcept;\n    [[nodiscard]] std::size_t WorkerCount() const noexcept;\n    [[nodiscard]] int WorkerThreadPriority() const noexcept;")
            string(FIND "${_sch_norm}" "${_sch_v4_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 9.pub.v4 anchor mismatch in ${_sch_pub}")
            endif()
            string(REPLACE "${_sch_v4_old}" "${_sch_v4_new}" _sch_norm "${_sch_norm}")
            file(WRITE "${_sch_pub}" "${_sch_norm}")
        endif()
    endif()

    set(_sch_int "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_shared_code_cache.h")
    if(EXISTS "${_sch_int}")
        file(READ "${_sch_int}" _schi_txt)
        string(REPLACE "\r\n" "\n" _schi_norm "${_schi_txt}")
        if(NOT _schi_norm MATCHES "IsGlobalLoadingPhase")
            set(_schi_v2 "    static bool Request(SharedCodeCache&, SharedCodeSnapshot);\n    static bool IsLoadingPhase(const SharedCodeCache&) noexcept;\n    static bool HasPersistence(const SharedCodeCache&) noexcept;\n    static bool SeedFromDirectIr(SharedCodeCache&, SharedCodeSnapshot);")
            set(_schi_up "    static bool Request(SharedCodeCache&, SharedCodeSnapshot);")
            set(_schi_new "    static bool Request(SharedCodeCache&, SharedCodeSnapshot);\n    static bool IsGlobalLoadingPhase() noexcept;")
            string(FIND "${_schi_norm}" "${_schi_v2}" _pos)
            if(NOT _pos EQUAL -1)
                string(REPLACE "${_schi_v2}" "${_schi_new}" _schi_norm "${_schi_norm}")
            else()
                string(FIND "${_schi_norm}" "${_schi_up}" _pos)
                if(_pos EQUAL -1)
                    message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 9.int anchor mismatch in ${_sch_int}")
                endif()
                string(REPLACE "${_schi_up}" "${_schi_new}" _schi_norm "${_schi_norm}")
            endif()
            file(WRITE "${_sch_int}" "${_schi_norm}")
        endif()
    endif()

    set(_sc_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_shared_code_cache.cpp")
    if(EXISTS "${_sc_file}")
        file(READ "${_sc_file}" _sc_txt)
        string(REPLACE "\r\n" "\n" _sc_norm "${_sc_txt}")
        if(NOT _sc_norm MATCHES "NEMC_OVERLAY_HUNK9_V[34]")
            if(NOT _sc_norm MATCHES "#include <shared_mutex>")
                string(REPLACE "#include <mutex>" "#include <mutex>\n#include <shared_mutex>" _sc_norm "${_sc_norm}")
            endif()
            if(_sc_norm MATCHES "NEMC_OVERLAY_HUNK9_V2")
                # Upgrade in-place from Hunk 9 v2 -> v3
                set(_sc_u1_old [=[// NEMC_OVERLAY_HUNK9_V2: dynamic loading-phase priority control.
void ApplySharedWorkerPriority(void* native_handle, bool background) noexcept {
#ifdef _WIN32
    HANDLE h = native_handle ? static_cast<HANDLE>(native_handle) : ::GetCurrentThread();
    THREAD_POWER_THROTTLING_STATE throttle{};
    throttle.Version = THREAD_POWER_THROTTLING_CURRENT_VERSION;
    throttle.ControlMask = THREAD_POWER_THROTTLING_EXECUTION_SPEED;
    if (background) {
        (void)::SetThreadPriority(h, THREAD_PRIORITY_BELOW_NORMAL);
        throttle.StateMask = THREAD_POWER_THROTTLING_EXECUTION_SPEED;
    } else {
        (void)::SetThreadPriority(h, THREAD_PRIORITY_NORMAL);
        throttle.StateMask = 0;
    }
    (void)::SetThreadInformation(h, ThreadPowerThrottling, &throttle, sizeof(throttle));
#else
    (void)native_handle; (void)background;
#endif
}

void ApplySharedWorkerBackgroundPriority() noexcept {
    ApplySharedWorkerPriority(nullptr, true);
}]=])
                set(_sc_u1_new [=[// NEMC_OVERLAY_HUNK9_V3: always-EcoQoS background workers + global loading phase atomic.
std::atomic<bool> g_nemc_loading_phase{false};

void ApplySharedWorkerBackgroundPriority() noexcept {
#ifdef _WIN32
    HANDLE h = ::GetCurrentThread();
    THREAD_POWER_THROTTLING_STATE throttle{};
    throttle.Version = THREAD_POWER_THROTTLING_CURRENT_VERSION;
    throttle.ControlMask = THREAD_POWER_THROTTLING_EXECUTION_SPEED;
    throttle.StateMask = THREAD_POWER_THROTTLING_EXECUTION_SPEED;
    (void)::SetThreadPriority(h, THREAD_PRIORITY_BELOW_NORMAL);
    (void)::SetThreadInformation(h, ThreadPowerThrottling, &throttle, sizeof(throttle));
#endif
}]=])
                set(_sc_u2_old "    void Worker(std::size_t worker) {\n        ApplySharedWorkerPriority(nullptr, !loading_phase.load(std::memory_order_acquire));\n        struct Publication {")
                set(_sc_u2_new "    void Worker(std::size_t worker) {\n        ApplySharedWorkerBackgroundPriority();\n        struct Publication {")
                set(_sc_u3_old [=[    bool RestorePersistentFile(std::size_t file);
    void StartEagerRestore();
    void SetLoadingPhase(bool loading) noexcept {
        loading_phase.store(loading, std::memory_order_release);
        std::lock_guard lock(mutex);
        for (auto& w : workers) {
            if (w.joinable()) ApplySharedWorkerPriority(w.native_handle(), !loading);
        }
    }
    void RestorePersistentBlock(std::size_t file, std::size_t block);
    void PersistenceWorker();
    std::atomic<bool> loading_phase{true};
    std::atomic<std::size_t> next_eager_file{0};
    std::unordered_set<std::string> restoring_files;
    std::vector<std::thread> restore_workers;]=])
                set(_sc_u3_new [=[    bool RestorePersistentFile(std::size_t file);
    void ReleasePersistentIndex();
    void StartEagerRestore();
    void SetLoadingPhase(bool loading) noexcept {
        loading_phase.store(loading, std::memory_order_release);
        g_nemc_loading_phase.store(loading, std::memory_order_release);
    }
    void RestorePersistentBlock(std::size_t file, std::size_t block);
    void PersistenceWorker();
    std::atomic<bool> loading_phase{false};
    std::atomic<std::size_t> next_eager_file{0};
    std::atomic<std::size_t> eager_restore_active{0};
    std::atomic<bool> eager_had_missing_image{false};
    std::unordered_set<std::string> restoring_files;
    std::vector<std::thread> restore_workers;
    mutable std::shared_mutex persistent_locations_mu;]=])
                set(_sc_u4_old [=[void SharedCodeCache::SetLoadingPhase(bool loading) noexcept { impl->SetLoadingPhase(loading); }

bool SharedCodeCacheAccess::IsLoadingPhase(const SharedCodeCache& cache) noexcept {
    return cache.impl->loading_phase.load(std::memory_order_acquire);
}
bool SharedCodeCacheAccess::HasPersistence(const SharedCodeCache& cache) noexcept {
    return !cache.impl->config.persistent_directory.empty();
}
bool SharedCodeCacheAccess::SeedFromDirectIr(SharedCodeCache& cache, SharedCodeSnapshot job) {
    auto& self = *cache.impl;
    std::unique_lock lock(self.mutex, std::try_to_lock);
    if (!lock.owns_lock() || self.stopping) return false;
    if (job.revision != self.revision.load(std::memory_order_acquire)) return false;
    if (self.completed.contains(job.location) || self.pending.contains(job.location) || self.rejected.contains(job.location))
        return false;
    const auto admission_limit = std::min(self.config.max_pending_jobs, self.config.worker_count * std::size_t{256});
    const std::size_t seed_budget = (self.config.capacity_bytes * 75U) / 100U;
    if (self.pending.size() >= (admission_limit / 2U) ||
        self.statistics.allocated_bytes + self.config.region_size > seed_budget)
        return false;
    try {
        self.pending.emplace(job.location, job.revision);
        self.queue.push_back({std::move(job), std::chrono::steady_clock::now()});
    } catch (...) {
        self.pending.erase(job.location);
        return false;
    }
    ++self.statistics.queued_jobs;
    lock.unlock();
    self.changed.notify_one();
    return true;
}]=])
                set(_sc_u4_new [=[void SharedCodeCache::SetLoadingPhase(bool loading) noexcept { impl->SetLoadingPhase(loading); }
void SharedCodeCache::SetGlobalLoadingPhase(bool loading) noexcept {
    g_nemc_loading_phase.store(loading, std::memory_order_release);
}
bool SharedCodeCacheAccess::IsGlobalLoadingPhase() noexcept {
    return g_nemc_loading_phase.load(std::memory_order_acquire);
}]=])
                set(_sc_u5_old [=[        // The index is immutable after its release publication. Binding a
        // guest address needs no payload read and no per-block rebased map.
        const auto found = self.persistent_locations.find(identity);
        if (found == self.persistent_locations.end()) { record_miss(); return false; }
        const auto& entries = found->second;
        auto candidate = std::lower_bound(entries.begin(), entries.end(), std::pair{offset, flags},
            [](const auto& entry, const auto& key) { return std::pair{entry.offset, entry.flags} < key; });
        if (candidate == entries.end() || candidate->offset != offset || candidate->flags != flags) {
            record_miss();
            return false;
        }
        auto previous_file = std::numeric_limits<std::size_t>::max();
        for (; candidate != entries.end() && candidate->offset == offset && candidate->flags == flags; ++candidate) {
            if (candidate->file == previous_file) continue;
            previous_file = candidate->file;
            self.RestorePersistentBlock(candidate->file, candidate->block);
            std::lock_guard lock(self.mutex);
            if (self.completed.contains(location)) return true;
        }
        record_miss();]=])
                set(_sc_u5_new [=[        std::vector<std::pair<std::size_t, std::size_t>> targets;
        {
            std::shared_lock loc_lock(self.persistent_locations_mu);
            const auto found = self.persistent_locations.find(identity);
            if (found != self.persistent_locations.end()) {
                const auto& entries = found->second;
                auto candidate = std::lower_bound(entries.begin(), entries.end(), std::pair{offset, flags},
                    [](const auto& entry, const auto& key) { return std::pair{entry.offset, entry.flags} < key; });
                auto previous_file = std::numeric_limits<std::size_t>::max();
                for (; candidate != entries.end() && candidate->offset == offset && candidate->flags == flags; ++candidate) {
                    if (candidate->file == previous_file) continue;
                    previous_file = candidate->file;
                    targets.emplace_back(candidate->file, candidate->block);
                }
            }
        }
        if (targets.empty()) {
            record_miss();
            return false;
        }
        for (const auto& [file_ord, block_ord] : targets) {
            self.RestorePersistentBlock(file_ord, block_ord);
            std::lock_guard lock(self.mutex);
            if (self.completed.contains(location)) return true;
        }
        record_miss();]=])
                foreach(_idx RANGE 1 5)
                    string(FIND "${_sc_norm}" "${_sc_u${_idx}_old}" _pos)
                    if(_pos EQUAL -1)
                        message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 9.upgrade.${_idx} anchor mismatch in ${_sc_file}")
                    endif()
                    string(REPLACE "${_sc_u${_idx}_old}" "${_sc_u${_idx}_new}" _sc_norm "${_sc_norm}")
                endforeach()
                file(WRITE "${_sc_file}" "${_sc_norm}")
                message(STATUS "[NEMC] Dynarmic overlay Hunk 9 upgraded v2 -> v3: always-EcoQoS workers, removed SeedFromDirectIr, shared_mutex index release")
            else()
                # Clean upstream or v1 -> v3
                set(_sc1_v1 [=[void ApplySharedWorkerBackgroundPriority() noexcept {
#ifdef _WIN32
    (void)::SetThreadPriority(::GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    THREAD_POWER_THROTTLING_STATE throttle{};
    throttle.Version = THREAD_POWER_THROTTLING_CURRENT_VERSION;
    throttle.ControlMask = THREAD_POWER_THROTTLING_EXECUTION_SPEED;
    throttle.StateMask = THREAD_POWER_THROTTLING_EXECUTION_SPEED;
    (void)::SetThreadInformation(::GetCurrentThread(), ThreadPowerThrottling, &throttle, sizeof(throttle));
#endif
}]=])
                set(_sc1_up [=[#include "dynarmic/interface/exclusive_monitor.h"

namespace Dynarmic::A64 {
using namespace Backend::X64;
namespace {]=])
                set(_sc1_new_v1 [=[// NEMC_OVERLAY_HUNK9_V3: always-EcoQoS background workers + global loading phase atomic.
std::atomic<bool> g_nemc_loading_phase{false};

void ApplySharedWorkerBackgroundPriority() noexcept {
#ifdef _WIN32
    HANDLE h = ::GetCurrentThread();
    THREAD_POWER_THROTTLING_STATE throttle{};
    throttle.Version = THREAD_POWER_THROTTLING_CURRENT_VERSION;
    throttle.ControlMask = THREAD_POWER_THROTTLING_EXECUTION_SPEED;
    throttle.StateMask = THREAD_POWER_THROTTLING_EXECUTION_SPEED;
    (void)::SetThreadPriority(h, THREAD_PRIORITY_BELOW_NORMAL);
    (void)::SetThreadInformation(h, ThreadPowerThrottling, &throttle, sizeof(throttle));
#endif
}]=])
                set(_sc1_new_up [=[#include "dynarmic/interface/exclusive_monitor.h"
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace Dynarmic::A64 {
using namespace Backend::X64;
namespace {

// NEMC_OVERLAY_HUNK9_V3: always-EcoQoS background workers + global loading phase atomic.
std::atomic<bool> g_nemc_loading_phase{false};

void ApplySharedWorkerBackgroundPriority() noexcept {
#ifdef _WIN32
    HANDLE h = ::GetCurrentThread();
    THREAD_POWER_THROTTLING_STATE throttle{};
    throttle.Version = THREAD_POWER_THROTTLING_CURRENT_VERSION;
    throttle.ControlMask = THREAD_POWER_THROTTLING_EXECUTION_SPEED;
    throttle.StateMask = THREAD_POWER_THROTTLING_EXECUTION_SPEED;
    (void)::SetThreadPriority(h, THREAD_PRIORITY_BELOW_NORMAL);
    (void)::SetThreadInformation(h, ThreadPowerThrottling, &throttle, sizeof(throttle));
#endif
}]=])
                string(FIND "${_sc_norm}" "${_sc1_v1}" _pos)
                if(NOT _pos EQUAL -1)
                    string(REPLACE "${_sc1_v1}" "${_sc1_new_v1}" _sc_norm "${_sc_norm}")
                else()
                    string(FIND "${_sc_norm}" "${_sc1_up}" _pos)
                    if(_pos EQUAL -1)
                        message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 9.1 anchor mismatch in ${_sc_file}")
                    endif()
                    string(REPLACE "${_sc1_up}" "${_sc1_new_up}" _sc_norm "${_sc_norm}")
                endif()

                set(_sc2_v1 "    void Worker(std::size_t worker) {\n        ApplySharedWorkerBackgroundPriority();\n        struct Publication {")
                set(_sc2_up "    void Worker(std::size_t worker) {\n        struct Publication {")
                string(FIND "${_sc_norm}" "${_sc2_v1}" _pos)
                if(_pos EQUAL -1)
                    string(FIND "${_sc_norm}" "${_sc2_up}" _pos)
                    if(_pos EQUAL -1)
                        message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 9.2 anchor mismatch in ${_sc_file}")
                    endif()
                    string(REPLACE "${_sc2_up}" "${_sc2_v1}" _sc_norm "${_sc_norm}")
                endif()

                set(_sc3_old "        for (auto& worker : workers)\n            worker.join();\n        if (persistence_worker.joinable()) persistence_worker.join();")
                set(_sc3_new "        std::vector<std::thread> to_join_restore;\n        { std::lock_guard lock(mutex); to_join_restore.swap(restore_workers); }\n        for (auto& rw : to_join_restore)\n            if (rw.joinable()) rw.join();\n        for (auto& worker : workers)\n            worker.join();\n        if (persistence_worker.joinable()) persistence_worker.join();")
                string(FIND "${_sc_norm}" "${_sc3_old}" _pos)
                if(_pos EQUAL -1)
                    message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 9.3 anchor mismatch in ${_sc_file}")
                endif()
                string(REPLACE "${_sc3_old}" "${_sc3_new}" _sc_norm "${_sc_norm}")

                set(_sc4_old "    void RestorePersistentBlock(std::size_t file, std::size_t block);\n    void PersistenceWorker();")
                set(_sc4_new "    std::size_t MaxRestoreBytesLocked() const noexcept;\n    std::size_t MaxPersistentFileCount() const noexcept;\n    bool RestorePersistentFile(std::size_t file);\n    void ReleasePersistentIndex();\n    void StartEagerRestore();\n    void SetLoadingPhase(bool loading) noexcept {\n        loading_phase.store(loading, std::memory_order_release);\n        g_nemc_loading_phase.store(loading, std::memory_order_release);\n    }\n    void RestorePersistentBlock(std::size_t file, std::size_t block);\n    void PersistenceWorker();\n    std::atomic<bool> loading_phase{false};\n    std::atomic<std::size_t> next_eager_file{0};\n    std::atomic<std::size_t> eager_restore_active{0};\n    std::atomic<bool> eager_had_missing_image{false};\n    std::unordered_set<std::string> restoring_files;\n    std::vector<std::thread> restore_workers;\n    mutable std::shared_mutex persistent_locations_mu;")
                string(FIND "${_sc_norm}" "${_sc4_old}" _pos)
                if(_pos EQUAL -1)
                    message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 9.4 anchor mismatch in ${_sc_file}")
                endif()
                string(REPLACE "${_sc4_old}" "${_sc4_new}" _sc_norm "${_sc_norm}")

                set(_sc5_old "void SharedCodeCache::RestorePersistence() { impl->LoadPersistent(); }\nvoid SharedCodeCache::FlushPersistence() { impl->SavePersistent(); }")
                set(_sc5_new "void SharedCodeCache::RestorePersistence() { impl->LoadPersistent(); }\nvoid SharedCodeCache::FlushPersistence() { impl->SavePersistent(); }\nvoid SharedCodeCache::SetLoadingPhase(bool loading) noexcept { impl->SetLoadingPhase(loading); }\nvoid SharedCodeCache::SetGlobalLoadingPhase(bool loading) noexcept {\n    g_nemc_loading_phase.store(loading, std::memory_order_release);\n}\nbool SharedCodeCacheAccess::IsGlobalLoadingPhase() noexcept {\n    return g_nemc_loading_phase.load(std::memory_order_acquire);\n}")
                string(FIND "${_sc_norm}" "${_sc5_old}" _pos)
                if(_pos EQUAL -1)
                    message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 9.5 anchor mismatch in ${_sc_file}")
                endif()
                string(REPLACE "${_sc5_old}" "${_sc5_new}" _sc_norm "${_sc_norm}")

                if(NOT _sc_norm MATCHES "std::shared_lock loc_lock")
                    set(_sc6_old "bool SharedCodeCacheAccess::RestoreForLocation(SharedCodeCache& cache, std::uint64_t location) {\n    auto& self = *cache.impl;\n    try {\n        self.LoadPersistent();\n        if (!self.persistent_index_nonempty.load(std::memory_order_acquire)) return false;\n        const auto pc = LocationDescriptor{IR::LocationDescriptor{location}}.PC();\n        const auto flags = location & ~LocationDescriptor::pc_mask;\n        std::string identity;\n        u64 offset, epoch, allocated;\n        std::size_t image_count;\n        {\n            std::lock_guard lock(self.mutex);\n            if (self.stopping) return false;\n            if (self.completed.contains(location)) return true;\n            image_count = self.persistent_images.size();\n            epoch = self.generation.load(std::memory_order_relaxed);\n            allocated = self.statistics.allocated_bytes;\n            const auto missed = self.persistent_misses.find(location);\n            if (missed != self.persistent_misses.end() && missed->second == std::tuple{image_count, epoch, allocated}) return false;\n            if (self.persistent_image_order.size() != image_count) {\n                self.persistent_image_order.clear();\n                self.persistent_image_order.reserve(image_count);\n                for (std::size_t i = 0; i < image_count; ++i) self.persistent_image_order.push_back(i);\n                std::sort(self.persistent_image_order.begin(), self.persistent_image_order.end(), [&](auto left, auto right) {\n                    return self.persistent_images[left].address < self.persistent_images[right].address;\n                });\n            }\n            auto image = std::upper_bound(self.persistent_image_order.begin(), self.persistent_image_order.end(), pc,\n                [&](u64 address, auto candidate) { return address < self.persistent_images[candidate].address; });\n            if (image == self.persistent_image_order.begin()) return false;\n            const auto& registered = self.persistent_images[*std::prev(image)];\n            if (pc - registered.address >= registered.size) return false;\n            identity = registered.identity; offset = pc - registered.address;\n        }\n        // The index is immutable after its release publication. Binding a\n        // guest address needs no payload read and no per-block rebased map.\n        const auto found = self.persistent_locations.find(identity);\n        if (found == self.persistent_locations.end()) return false;\n        const auto& entries = found->second;\n        auto candidate = std::lower_bound(entries.begin(), entries.end(), std::pair{offset, flags},\n            [](const auto& entry, const auto& key) { return std::pair{entry.offset, entry.flags} < key; });\n        if (candidate == entries.end() || candidate->offset != offset || candidate->flags != flags) return false;\n        auto previous_file = std::numeric_limits<std::size_t>::max();\n        for (; candidate != entries.end() && candidate->offset == offset && candidate->flags == flags; ++candidate) {\n            if (candidate->file == previous_file) continue;\n            previous_file = candidate->file;\n            self.RestorePersistentBlock(candidate->file, candidate->block);\n            std::lock_guard lock(self.mutex);\n            if (self.completed.contains(location)) return true;\n        }\n        {\n            std::lock_guard lock(self.mutex);\n            // Missing images, invalidation and retirement can make an earlier\n            // miss retryable. Do not repeat a full file validation each time a\n            // baseline block executes while the relevant state is unchanged.\n            if (image_count == self.persistent_images.size() && epoch == self.generation.load(std::memory_order_relaxed) &&\n                allocated == self.statistics.allocated_bytes) {\n                if (self.persistent_misses.size() >= self.config.max_pending_jobs) self.persistent_misses.clear();\n                self.persistent_misses[location] = {image_count, epoch, allocated};\n            }\n        }")
                    set(_sc6_new "bool SharedCodeCacheAccess::RestoreForLocation(SharedCodeCache& cache, std::uint64_t location) {\n    auto& self = *cache.impl;\n    try {\n        if (!self.persistent_index_ready.load(std::memory_order_acquire))\n            self.LoadPersistent();\n        if (!self.persistent_index_nonempty.load(std::memory_order_acquire)) return false;\n        const auto pc = LocationDescriptor{IR::LocationDescriptor{location}}.PC();\n        const auto flags = location & ~LocationDescriptor::pc_mask;\n        std::string identity;\n        u64 offset, epoch, allocated;\n        std::size_t image_count;\n        {\n            std::unique_lock lock(self.mutex, std::try_to_lock);\n            if (!lock.owns_lock() || self.stopping) return false;\n            if (self.completed.contains(location)) return true;\n            image_count = self.persistent_images.size();\n            if (image_count == 0) return false;\n            epoch = self.generation.load(std::memory_order_relaxed);\n            allocated = self.statistics.allocated_bytes;\n            const auto missed = self.persistent_misses.find(location);\n            if (missed != self.persistent_misses.end() && missed->second == std::tuple{image_count, epoch, allocated}) return false;\n            if (self.persistent_image_order.size() != image_count) {\n                self.persistent_image_order.clear();\n                self.persistent_image_order.reserve(image_count);\n                for (std::size_t i = 0; i < image_count; ++i) self.persistent_image_order.push_back(i);\n                std::sort(self.persistent_image_order.begin(), self.persistent_image_order.end(), [&](auto left, auto right) {\n                    return self.persistent_images[left].address < self.persistent_images[right].address;\n                });\n            }\n            auto image = std::upper_bound(self.persistent_image_order.begin(), self.persistent_image_order.end(), pc,\n                [&](u64 address, auto candidate) { return address < self.persistent_images[candidate].address; });\n            if (image == self.persistent_image_order.begin()) {\n                if (self.persistent_misses.size() >= self.config.max_pending_jobs) self.persistent_misses.clear();\n                self.persistent_misses[location] = {image_count, epoch, allocated};\n                return false;\n            }\n            const auto& registered = self.persistent_images[*std::prev(image)];\n            if (pc - registered.address >= registered.size) {\n                if (self.persistent_misses.size() >= self.config.max_pending_jobs) self.persistent_misses.clear();\n                self.persistent_misses[location] = {image_count, epoch, allocated};\n                return false;\n            }\n            identity = registered.identity; offset = pc - registered.address;\n        }\n        const auto record_miss = [&] {\n            std::unique_lock lock(self.mutex, std::try_to_lock);\n            if (!lock.owns_lock()) return;\n            if (image_count == self.persistent_images.size() && epoch == self.generation.load(std::memory_order_relaxed) &&\n                allocated == self.statistics.allocated_bytes) {\n                if (self.persistent_misses.size() >= self.config.max_pending_jobs) self.persistent_misses.clear();\n                self.persistent_misses[location] = {image_count, epoch, allocated};\n            }\n        };\n        std::vector<std::pair<std::size_t, std::size_t>> targets;\n        {\n            std::shared_lock loc_lock(self.persistent_locations_mu);\n            const auto found = self.persistent_locations.find(identity);\n            if (found != self.persistent_locations.end()) {\n                const auto& entries = found->second;\n                auto candidate = std::lower_bound(entries.begin(), entries.end(), std::pair{offset, flags},\n                    [](const auto& entry, const auto& key) { return std::pair{entry.offset, entry.flags} < key; });\n                auto previous_file = std::numeric_limits<std::size_t>::max();\n                for (; candidate != entries.end() && candidate->offset == offset && candidate->flags == flags; ++candidate) {\n                    if (candidate->file == previous_file) continue;\n                    previous_file = candidate->file;\n                    targets.emplace_back(candidate->file, candidate->block);\n                }\n            }\n        }\n        if (targets.empty()) {\n            record_miss();\n            return false;\n        }\n        for (const auto& [file_ord, block_ord] : targets) {\n            self.RestorePersistentBlock(file_ord, block_ord);\n            std::lock_guard lock(self.mutex);\n            if (self.completed.contains(location)) return true;\n        }\n        record_miss();")
                    string(FIND "${_sc_norm}" "${_sc6_old}" _pos)
                    if(_pos EQUAL -1)
                        message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 9.6 anchor mismatch in ${_sc_file}")
                    endif()
                    string(REPLACE "${_sc6_old}" "${_sc6_new}" _sc_norm "${_sc_norm}")
                endif()

                if(_sc_norm MATCHES "worker_count \\* std::size_t\\{32\\}")
                    string(REPLACE "self.config.worker_count * std::size_t{32}"
                                   "self.config.worker_count * std::size_t{256}" _sc_norm "${_sc_norm}")
                endif()

                file(WRITE "${_sc_file}" "${_sc_norm}")
                message(STATUS "[NEMC] Dynarmic overlay Hunk 9 (v3) applied: always-EcoQoS workers & global loading phase")
            endif()
        endif()
        # Hunk 9 (v4): Boot-only NORMAL (non-EcoQoS) compiler workers during loading_phase,
        # stepping down to BELOW_NORMAL + EcoQoS on SetLoadingPhase(false), plus telemetry getters.
        if(NOT _sc_norm MATCHES "NEMC_OVERLAY_HUNK9_V4")
            set(_sc_v4_1_old [=[// NEMC_OVERLAY_HUNK9_V3: always-EcoQoS background workers + global loading phase atomic.
std::atomic<bool> g_nemc_loading_phase{false};

void ApplySharedWorkerBackgroundPriority() noexcept {
#ifdef _WIN32
    HANDLE h = ::GetCurrentThread();
    THREAD_POWER_THROTTLING_STATE throttle{};
    throttle.Version = THREAD_POWER_THROTTLING_CURRENT_VERSION;
    throttle.ControlMask = THREAD_POWER_THROTTLING_EXECUTION_SPEED;
    throttle.StateMask = THREAD_POWER_THROTTLING_EXECUTION_SPEED;
    (void)::SetThreadPriority(h, THREAD_PRIORITY_BELOW_NORMAL);
    (void)::SetThreadInformation(h, ThreadPowerThrottling, &throttle, sizeof(throttle));
#endif
}]=])
            set(_sc_v4_1_new [=[// NEMC_OVERLAY_HUNK9_V4: boot-only NORMAL (non-EcoQoS) workers during loading_phase,
// stepping down to BELOW_NORMAL + EcoQoS on SetLoadingPhase(false) + global loading phase atomic.
std::atomic<bool> g_nemc_loading_phase{false};

void ApplySharedWorkerPriority(void* native_handle, bool background) noexcept {
#ifdef _WIN32
    HANDLE h = native_handle ? static_cast<HANDLE>(native_handle) : ::GetCurrentThread();
    THREAD_POWER_THROTTLING_STATE throttle{};
    throttle.Version = THREAD_POWER_THROTTLING_CURRENT_VERSION;
    throttle.ControlMask = THREAD_POWER_THROTTLING_EXECUTION_SPEED;
    if (background) {
        (void)::SetThreadPriority(h, THREAD_PRIORITY_BELOW_NORMAL);
        throttle.StateMask = THREAD_POWER_THROTTLING_EXECUTION_SPEED;
    } else {
        (void)::SetThreadPriority(h, THREAD_PRIORITY_NORMAL);
        throttle.StateMask = 0;
    }
    (void)::SetThreadInformation(h, ThreadPowerThrottling, &throttle, sizeof(throttle));
#else
    (void)native_handle; (void)background;
#endif
}

void ApplySharedWorkerBackgroundPriority() noexcept {
    ApplySharedWorkerPriority(nullptr, true);
}]=])
            set(_sc_v4_2_old "    void Worker(std::size_t worker) {\n        ApplySharedWorkerBackgroundPriority();\n        struct Publication {")
            set(_sc_v4_2_new "    void Worker(std::size_t worker) {\n        ApplySharedWorkerPriority(nullptr, !loading_phase.load(std::memory_order_acquire));\n        struct Publication {")
            set(_sc_v4_3_old [=[    void SetLoadingPhase(bool loading) noexcept {
        loading_phase.store(loading, std::memory_order_release);
        g_nemc_loading_phase.store(loading, std::memory_order_release);
    }]=])
            set(_sc_v4_3_new [=[    void SetLoadingPhase(bool loading) noexcept {
        loading_phase.store(loading, std::memory_order_release);
        g_nemc_loading_phase.store(loading, std::memory_order_release);
        std::lock_guard lock(mutex);
        for (auto& w : workers) {
            if (w.joinable()) ApplySharedWorkerPriority(w.native_handle(), !loading);
        }
    }
    int WorkerThreadPriority() noexcept {
#ifdef _WIN32
        std::lock_guard lock(mutex);
        if (!workers.empty() && workers.front().joinable()) {
            const int prio = ::GetThreadPriority(static_cast<HANDLE>(workers.front().native_handle()));
            if (prio != THREAD_PRIORITY_ERROR_RETURN) return prio;
        }
#endif
        return 0;
    }]=])
            set(_sc_v4_4_old [=[void SharedCodeCache::SetGlobalLoadingPhase(bool loading) noexcept {
    g_nemc_loading_phase.store(loading, std::memory_order_release);
}]=])
            set(_sc_v4_4_new [=[void SharedCodeCache::SetGlobalLoadingPhase(bool loading) noexcept {
    g_nemc_loading_phase.store(loading, std::memory_order_release);
}
bool SharedCodeCache::IsLoadingPhase() const noexcept {
    return impl->loading_phase.load(std::memory_order_acquire);
}
std::size_t SharedCodeCache::WorkerCount() const noexcept {
    return impl->config.worker_count;
}
int SharedCodeCache::WorkerThreadPriority() const noexcept {
    return impl->WorkerThreadPriority();
}]=])
            foreach(_idx RANGE 1 4)
                string(FIND "${_sc_norm}" "${_sc_v4_${_idx}_old}" _pos)
                if(_pos EQUAL -1)
                    message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 9.v4.${_idx} anchor mismatch in ${_sc_file}")
                endif()
                string(REPLACE "${_sc_v4_${_idx}_old}" "${_sc_v4_${_idx}_new}" _sc_norm "${_sc_norm}")
            endforeach()
            file(WRITE "${_sc_file}" "${_sc_norm}")
            message(STATUS "[NEMC] Dynarmic overlay Hunk 9 (v4) applied: boot NORMAL -> post-HUD EcoQoS workers")
        endif()
    endif()

    # Hunk 10 (v3): Pure Direct-IR x64 passes (gated off during loading_phase), M1 per-tier fast_dispatch_table
    # sizing (16 MiB Direct-IR / 1 MiB Tier-0 / 256 KiB nested), and #544 Defect #7 unconditional halt_reason check.
    # Also cleanly reverts any previous v2 Direct-IR SharedCodeCache attachment in a64_interface/a64_baseline_emit.
    set(_if_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_interface.cpp")
    if(EXISTS "${_if_file}")
        file(READ "${_if_file}" _if_txt)
        string(REPLACE "\r\n" "\n" _if_norm "${_if_txt}")
        if(_if_norm MATCHES "NEMC_OVERLAY_HUNK10_IF")
            set(_if_v2 "        // NEMC_OVERLAY_HUNK10_IF: allow Direct-IR to attach SharedCodeCache for loading-phase warm hits.\n        if (conf.shared_code_cache)\n            shared_reader = SharedCodeCacheAccess::Attach(*conf.shared_code_cache, conf);")
            set(_if_up "        if (conf.shared_code_cache && conf.enable_baseline_hot_optimization)\n            shared_reader = SharedCodeCacheAccess::Attach(*conf.shared_code_cache, conf);")
            string(REPLACE "${_if_v2}" "${_if_up}" _if_norm "${_if_norm}")
            file(WRITE "${_if_file}" "${_if_norm}")
            message(STATUS "[NEMC] Dynarmic overlay Hunk 10.1 reverted: Direct-IR detached from SharedCodeCache")
        endif()
    endif()

    set(_be_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_baseline_emit.inc")
    if(EXISTS "${_be_file}")
        file(READ "${_be_file}" _be_txt)
        string(REPLACE "\r\n" "\n" _be_norm "${_be_txt}")
        if(_be_norm MATCHES "NEMC_OVERLAY_HUNK10_BE")
            set(_be_v2 "    // NEMC_OVERLAY_HUNK10_BE: allow Direct-IR shared hits to dispatch through baseline_return.\n    if (!shared_optimized && conf.shared_code_cache) {")
            set(_be_up "    if (!shared_optimized && conf.shared_code_cache && conf.enable_baseline_hot_optimization) {")
            string(REPLACE "${_be_v2}" "${_be_up}" _be_norm "${_be_norm}")
            file(WRITE "${_be_file}" "${_be_norm}")
            message(STATUS "[NEMC] Dynarmic overlay Hunk 10.2 reverted: baseline_return shared check Tier-0 only")
        endif()
    endif()

    set(_sl_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_shared_loop.inc")
    if(EXISTS "${_sl_file}")
        file(READ "${_sl_file}" _sl_txt)
        string(REPLACE "\r\n" "\n" _sl_norm "${_sl_txt}")
        if(NOT _sl_norm MATCHES "NEMC_OVERLAY_HUNK10_LOOP_V3")
            set(_sl_v2 "    // NEMC_OVERLAY_HUNK10_LOOP: unlock loop register/flag pinning on Direct-IR.\n    if (conf.very_verbose_debugging_output ||\n        A64::LocationDescriptor{block.Location()}.SingleStepping())\n        return;")
            set(_sl_up "    if (!shared_optimized || conf.very_verbose_debugging_output ||\n        A64::LocationDescriptor{block.Location()}.SingleStepping())\n        return;")
            set(_sl_new "    // NEMC_OVERLAY_HUNK10_LOOP_V3: unlock loop pinning on post-HUD Direct-IR.\n    if ((!shared_optimized && direct_loading_mode) || conf.very_verbose_debugging_output ||\n        A64::LocationDescriptor{block.Location()}.SingleStepping())\n        return;")
            string(FIND "${_sl_norm}" "${_sl_v2}" _pos)
            if(NOT _pos EQUAL -1)
                string(REPLACE "${_sl_v2}" "${_sl_new}" _sl_norm "${_sl_norm}")
            else()
                string(FIND "${_sl_norm}" "${_sl_up}" _pos)
                if(_pos EQUAL -1)
                    message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 10.3 anchor mismatch in ${_sl_file}")
                endif()
                string(REPLACE "${_sl_up}" "${_sl_new}" _sl_norm "${_sl_norm}")
            endif()
            file(WRITE "${_sl_file}" "${_sl_norm}")
        endif()
    endif()

    set(_ma_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_memory_address.inc")
    if(EXISTS "${_ma_file}")
        file(READ "${_ma_file}" _ma_txt)
        string(REPLACE "\r\n" "\n" _ma_norm "${_ma_txt}")
        if(NOT _ma_norm MATCHES "NEMC_OVERLAY_HUNK10_MEM_V3")
            set(_ma_v2 "    // NEMC_OVERLAY_HUNK10_MEM: unlock base+disp32 & cached SP/FP folding on Direct-IR.\n    if (conf.very_verbose_debugging_output ||\n        !conf.optimize_zero_base_fastmem")
            set(_ma_up "    if (!shared_optimized || conf.very_verbose_debugging_output ||\n        !conf.optimize_zero_base_fastmem")
            set(_ma_new "    // NEMC_OVERLAY_HUNK10_MEM_V3: unlock base+disp32 & cached SP/FP folding on post-HUD Direct-IR.\n    if ((!shared_optimized && direct_loading_mode) || conf.very_verbose_debugging_output ||\n        !conf.optimize_zero_base_fastmem")
            string(FIND "${_ma_norm}" "${_ma_v2}" _pos)
            if(NOT _pos EQUAL -1)
                string(REPLACE "${_ma_v2}" "${_ma_new}" _ma_norm "${_ma_norm}")
            else()
                string(FIND "${_ma_norm}" "${_ma_up}" _pos)
                if(_pos EQUAL -1)
                    message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 10.4 anchor mismatch in ${_ma_file}")
                endif()
                string(REPLACE "${_ma_up}" "${_ma_new}" _ma_norm "${_ma_norm}")
            endif()
            file(WRITE "${_ma_file}" "${_ma_norm}")
        endif()
    endif()

    set(_emh_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_emit_x64.h")
    if(EXISTS "${_emh_file}")
        file(READ "${_emh_file}" _emh_txt)
        string(REPLACE "\r\n" "\n" _emh_norm "${_emh_txt}")
        set(_emh_dirty FALSE)
        if(NOT _emh_norm MATCHES "SetDirectLoadingMode")
            set(_emh1_v2 "    BlockDescriptor Emit(IR::Block& block);\n    void SetPendingBlockRanges(const std::vector<u64>& pcs);")
            set(_emh1_up "    BlockDescriptor Emit(IR::Block& block);")
            set(_emh1_new "    BlockDescriptor Emit(IR::Block& block);\n    void SetPendingBlockRanges(const std::vector<u64>& pcs);\n    void SetDirectLoadingMode(bool loading) noexcept { direct_loading_mode = loading; }")
            string(FIND "${_emh_norm}" "${_emh1_v2}" _pos)
            if(NOT _pos EQUAL -1)
                string(REPLACE "${_emh1_v2}" "${_emh1_new}" _emh_norm "${_emh_norm}")
            else()
                string(FIND "${_emh_norm}" "${_emh1_up}" _pos)
                if(_pos EQUAL -1)
                    message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 10.5.1 anchor mismatch in ${_emh_file}")
                endif()
                string(REPLACE "${_emh1_up}" "${_emh1_new}" _emh_norm "${_emh_norm}")
            endif()
            set(_emh2_v2 "    BlockRangeInformation<u64> block_ranges;\n    std::vector<std::pair<u64, u64>> pending_block_ranges;")
            set(_emh2_up "    BlockRangeInformation<u64> block_ranges;")
            set(_emh2_new "    BlockRangeInformation<u64> block_ranges;\n    std::vector<std::pair<u64, u64>> pending_block_ranges;\n    bool direct_loading_mode = false;")
            string(FIND "${_emh_norm}" "${_emh2_v2}" _pos)
            if(NOT _pos EQUAL -1)
                string(REPLACE "${_emh2_v2}" "${_emh2_new}" _emh_norm "${_emh_norm}")
            else()
                string(FIND "${_emh_norm}" "${_emh2_up}" _pos)
                if(_pos EQUAL -1)
                    message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 10.5.2 anchor mismatch in ${_emh_file}")
                endif()
                string(REPLACE "${_emh2_up}" "${_emh2_new}" _emh_norm "${_emh_norm}")
            endif()
            set(_emh_dirty TRUE)
        endif()
        if(NOT _emh_norm MATCHES "ComputeFastDispatchTableSize")
            set(_emh_m1_old "    static constexpr u64 fast_dispatch_table_mask = 0xFFFFF0;\n    static constexpr size_t fast_dispatch_table_size = 0x100000;")
            set(_emh_m1_new "    // NEMC_OVERLAY_HUNK10_FDT_L2: L2-friendly 512 KiB (0x8000, mask 0x7FFF0) for Direct-IR & Tier-0 depth-0, 256 KiB for nested depth>=1.\n    static constexpr size_t ComputeFastDispatchTableSize(const A64::UserConfig& c) noexcept {\n        if (c.code_cache_size <= 8u * 1024u * 1024u) return 0x4000u;\n        return 0x8000u;\n    }\n    const size_t fast_dispatch_table_size;\n    const u32 fast_dispatch_table_mask;")
            string(FIND "${_emh_norm}" "${_emh_m1_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 10.5.M1 anchor mismatch in ${_emh_file}")
            endif()
            string(REPLACE "${_emh_m1_old}" "${_emh_m1_new}" _emh_norm "${_emh_norm}")
            set(_emh_dirty TRUE)
        elseif(NOT _emh_norm MATCHES "NEMC_OVERLAY_HUNK10_FDT_L2")
            set(_emh_fdt_old "    // M1 memory diet: 16 MiB for Direct-IR depth-0, 1 MiB for Tier-0 workers, 256 KiB for nested depth>=1.\n    static constexpr size_t ComputeFastDispatchTableSize(const A64::UserConfig& c) noexcept {\n        if (c.code_cache_size <= 8u * 1024u * 1024u) return 0x4000u;\n        if (c.enable_baseline_hot_optimization) return 0x10000u;\n        return 0x100000u;\n    }")
            set(_emh_fdt_new "    // NEMC_OVERLAY_HUNK10_FDT_L2: L2-friendly 512 KiB (0x8000, mask 0x7FFF0) for Direct-IR & Tier-0 depth-0, 256 KiB for nested depth>=1.\n    static constexpr size_t ComputeFastDispatchTableSize(const A64::UserConfig& c) noexcept {\n        if (c.code_cache_size <= 8u * 1024u * 1024u) return 0x4000u;\n        return 0x8000u;\n    }")
            string(FIND "${_emh_norm}" "${_emh_fdt_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 10.5.FDT_L2 anchor mismatch in ${_emh_file}")
            endif()
            string(REPLACE "${_emh_fdt_old}" "${_emh_fdt_new}" _emh_norm "${_emh_norm}")
            set(_emh_dirty TRUE)
        endif()
        if(NOT _emh_norm MATCHES "terminal_handler_fast_dispatch_hint_r11")
            set(_emh_r11_old "    const void* terminal_handler_pop_rsb_hint = nullptr;\n    const void* terminal_handler_fast_dispatch_hint = nullptr;")
            set(_emh_r11_new "    const void* terminal_handler_pop_rsb_hint = nullptr;\n    const void* terminal_handler_fast_dispatch_hint = nullptr;\n    const void* terminal_handler_pop_rsb_hint_r11 = nullptr;\n    const void* terminal_handler_fast_dispatch_hint_r11 = nullptr;")
            string(FIND "${_emh_norm}" "${_emh_r11_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 10.5.R11 anchor mismatch in ${_emh_file}")
            endif()
            string(REPLACE "${_emh_r11_old}" "${_emh_r11_new}" _emh_norm "${_emh_norm}")
            set(_emh_dirty TRUE)
        endif()
        if(_emh_dirty)
            file(WRITE "${_emh_file}" "${_emh_norm}")
        endif()
    endif()

    set(_emc_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_emit_x64.cpp")
    if(EXISTS "${_emc_file}")
        file(READ "${_emc_file}" _emc_txt)
        string(REPLACE "\r\n" "\n" _emc_norm "${_emc_txt}")
        if(NOT _emc_norm MATCHES "NEMC_OVERLAY_HUNK10_EMIT_V[34]")
            # M1 ctor initializer (applies cleanly to both upstream and v2)
            if(NOT _emc_norm MATCHES "ComputeFastDispatchTableSize\\(conf\\)")
                set(_emc_m1_old "        , fast_dispatch_table(shared_optimized ? nullptr : std::make_unique<FastDispatchEntry[]>(fast_dispatch_table_size))")
                set(_emc_m1_new "        , fast_dispatch_table_size(shared_optimized ? 0 : ComputeFastDispatchTableSize(conf))\n        , fast_dispatch_table_mask(fast_dispatch_table_size ? static_cast<u32>((fast_dispatch_table_size - 1) * sizeof(FastDispatchEntry)) : 0u)\n        , fast_dispatch_table(fast_dispatch_table_size ? std::make_unique<FastDispatchEntry[]>(fast_dispatch_table_size) : nullptr)")
                string(FIND "${_emc_norm}" "${_emc_m1_old}" _pos)
                if(_pos EQUAL -1)
                    message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 10.6.M1 anchor mismatch in ${_emc_file}")
                endif()
                string(REPLACE "${_emc_m1_old}" "${_emc_m1_new}" _emc_norm "${_emc_norm}")
            endif()
            if(_emc_norm MATCHES "NEMC_OVERLAY_HUNK10_EMIT")
                # Upgrade in-place from Hunk 10 v2 -> v3
                set(_emc_u1_old "    // NEMC_OVERLAY_HUNK10_EMIT: unlock native-flag/check-bit branch selection on Direct-IR.\n    if (conf.enable_cycle_counting || conf.very_verbose_debugging_output)\n        return;")
                set(_emc_u1_new "    // NEMC_OVERLAY_HUNK10_EMIT_V3: unlock native-flag/check-bit branch selection on post-HUD Direct-IR.\n    if ((!shared_optimized && direct_loading_mode) || conf.enable_cycle_counting || conf.very_verbose_debugging_output)\n        return;")
                set(_emc_u2_old "        if (conf.shared_code_cache)\n            EmitSharedDispatchCacheFill(rax, rbx);")
                set(_emc_u2_new "        if (conf.shared_code_cache && conf.enable_baseline_hot_optimization)\n            EmitSharedDispatchCacheFill(rax, rbx);")
                set(_emc_u3_old [=[            Xbyak::Label loop_exit;
            if (conf.enable_cycle_counting) {
                code.cmp(qword[rsp + ABI_SHADOW_SPACE + offsetof(StackLayout, cycles_remaining)], 0);
                code.jle(loop_exit, code.T_NEAR);
            } else {
                code.cmp(dword[r15 + offsetof(A64JitState, halt_reason)], 0);
                code.jne(loop_exit, code.T_NEAR);
            }]=])
                set(_emc_u3_new [=[            Xbyak::Label loop_exit;
            code.cmp(dword[r15 + offsetof(A64JitState, halt_reason)], 0);
            code.jne(loop_exit, code.T_NEAR);
            if (conf.enable_cycle_counting) {
                code.cmp(qword[rsp + ABI_SHADOW_SPACE + offsetof(StackLayout, cycles_remaining)], 0);
                code.jle(loop_exit, code.T_NEAR);
            }]=])
                foreach(_idx RANGE 1 3)
                    string(FIND "${_emc_norm}" "${_emc_u${_idx}_old}" _pos)
                    if(_pos EQUAL -1)
                        message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 10.6.upgrade.${_idx} anchor mismatch in ${_emc_file}")
                    endif()
                    string(REPLACE "${_emc_u${_idx}_old}" "${_emc_u${_idx}_new}" _emc_norm "${_emc_norm}")
                endforeach()
                file(WRITE "${_emc_file}" "${_emc_norm}")
                message(STATUS "[NEMC] Dynarmic overlay Hunk 10 upgraded v2 -> v3: M1 fast_dispatch_table + #544 Defect #7 + Direct-IR loading gate")
            else()
                # Clean upstream -> v3
                set(_emc1_old "    if (!shared_optimized || conf.enable_cycle_counting || conf.very_verbose_debugging_output)\n        return;")
                set(_emc1_new "    // NEMC_OVERLAY_HUNK10_EMIT_V3: unlock native-flag/check-bit branch selection on post-HUD Direct-IR.\n    if ((!shared_optimized && direct_loading_mode) || conf.enable_cycle_counting || conf.very_verbose_debugging_output)\n        return;")
                set(_emc2_old "    const u8* const entrypoint = code.getCurr();\n    if (shared_optimized)\n        EmitSharedLoopEntry();")
                set(_emc2_new "    const u8* const entrypoint = code.getCurr();\n    EmitSharedLoopEntry();")
                set(_emc3_old [=[    const A64::LocationDescriptor end_location{block.EndLocation()};

    const auto range = boost::icl::discrete_interval<u64>::closed(descriptor.PC(), end_location.PC() - 1);
    block_ranges.AddRange(range, descriptor);]=])
                set(_emc3_new [=[    if (!pending_block_ranges.empty()) {
        for (const auto& [first, last] : pending_block_ranges) {
            if (last >= first) {
                block_ranges.AddRange(boost::icl::discrete_interval<u64>::closed(first, last), descriptor);
            }
        }
        pending_block_ranges.clear();
    } else {
        const A64::LocationDescriptor end_location{block.EndLocation()};
        const u64 range_end = (end_location.PC() > descriptor.PC()) ? (end_location.PC() - 1) : (descriptor.PC() + 3);
        const auto range = boost::icl::discrete_interval<u64>::closed(descriptor.PC(), range_end);
        block_ranges.AddRange(range, descriptor);
    }]=])
                set(_emc4_old "    ASSERT(shared_optimized && !conf.enable_cycle_counting);")
                set(_emc4_new "    ASSERT(!conf.enable_cycle_counting);")
                set(_emc5_old [=[    ctx.deferred_emits.emplace_back([this, exit, target, initial = ctx.Location(), single_step = ctx.IsSingleStep()] {
        code.L(*exit);
        // The continuation's PC and retained-register metadata do not apply
        // to this edge. All architectural state is eager at the guard.
        EmitSharedLink(target, initial, single_step, SharedLinkState::EagerGuard);
    });]=])
                set(_emc5_new [=[    ctx.deferred_emits.emplace_back([this, exit, target, initial = ctx.Location(), single_step = ctx.IsSingleStep()] {
        code.L(*exit);
        // The continuation's PC and retained-register metadata do not apply
        // to this edge. All architectural state is eager at the guard.
        if (shared_optimized) {
            EmitSharedLink(target, initial, single_step, SharedLinkState::EagerGuard);
        } else {
            EmitTerminalImpl(IR::Term::LinkBlock{target}, initial, single_step);
        }
    });]=])
                set(_emc6_old [=[void A64EmitX64::EmitTerminalImpl(IR::Term::LinkBlock terminal, IR::LocationDescriptor initial_location, bool is_single_step) {
    if (shared_optimized) {
        EmitSharedLink(terminal.next, initial_location, is_single_step);
        return;
    }
    if (!conf.HasOptimization(OptimizationFlag::BlockLinking) || is_single_step) {]=])
                set(_emc6_new [=[void A64EmitX64::SetPendingBlockRanges(const std::vector<u64>& pcs) {
    pending_block_ranges.clear();
    if (pcs.empty()) return;
    std::vector<u64> sorted = pcs;
    std::sort(sorted.begin(), sorted.end());
    sorted.erase(std::unique(sorted.begin(), sorted.end()), sorted.end());
    for (const u64 pc : sorted) {
        if (!pending_block_ranges.empty() && pending_block_ranges.back().second + 1 == pc) {
            pending_block_ranges.back().second = pc + 3;
        } else {
            pending_block_ranges.emplace_back(pc, pc + 3);
        }
    }
}

void A64EmitX64::EmitTerminalImpl(IR::Term::LinkBlock terminal, IR::LocationDescriptor initial_location, bool is_single_step) {
    if (shared_optimized) {
        EmitSharedLink(terminal.next, initial_location, is_single_step);
        return;
    }
    const bool has_loop_state = shared_loop_flags ||
        std::any_of(shared_loop_registers.begin(), shared_loop_registers.end(),
                    [](const auto& r) { return r.has_value(); });
    if (has_loop_state) {
        if (terminal.next == initial_location && !is_single_step &&
            conf.HasOptimization(OptimizationFlag::BlockLinking)) {
            Xbyak::Label loop_exit;
            code.cmp(dword[r15 + offsetof(A64JitState, halt_reason)], 0);
            code.jne(loop_exit, code.T_NEAR);
            if (conf.enable_cycle_counting) {
                code.cmp(qword[rsp + ABI_SHADOW_SPACE + offsetof(StackLayout, cycles_remaining)], 0);
                code.jle(loop_exit, code.T_NEAR);
            }
            ASSERT(shared_block_entrypoint);
            code.jmp(shared_block_entrypoint);
            code.L(loop_exit);
            EmitSharedLoopFlush();
            code.mov(rax, A64::LocationDescriptor{terminal.next}.PC());
            code.mov(qword[r15 + offsetof(A64JitState, pc)], rax);
            code.ForceReturnFromRunCode();
            return;
        }
        EmitSharedLoopFlush();
    }
    if (!conf.HasOptimization(OptimizationFlag::BlockLinking) || is_single_step) {]=])
                set(_emc7_old [=[void A64EmitX64::EmitTerminalImpl(IR::Term::LinkBlockFast terminal, IR::LocationDescriptor initial_location, bool is_single_step) {
    if (shared_optimized) {
        EmitSharedLink(terminal.next, initial_location, is_single_step);
        return;
    }
    if (!conf.HasOptimization(OptimizationFlag::BlockLinking) || is_single_step) {]=])
                set(_emc7_new [=[void A64EmitX64::EmitTerminalImpl(IR::Term::LinkBlockFast terminal, IR::LocationDescriptor initial_location, bool is_single_step) {
    if (shared_optimized) {
        EmitSharedLink(terminal.next, initial_location, is_single_step);
        return;
    }
    const bool has_loop_state = shared_loop_flags ||
        std::any_of(shared_loop_registers.begin(), shared_loop_registers.end(),
                    [](const auto& r) { return r.has_value(); });
    if (has_loop_state) {
        if (terminal.next == initial_location && !is_single_step &&
            conf.HasOptimization(OptimizationFlag::BlockLinking)) {
            Xbyak::Label loop_exit;
            code.cmp(dword[r15 + offsetof(A64JitState, halt_reason)], 0);
            code.jne(loop_exit, code.T_NEAR);
            if (conf.enable_cycle_counting) {
                code.cmp(qword[rsp + ABI_SHADOW_SPACE + offsetof(StackLayout, cycles_remaining)], 0);
                code.jle(loop_exit, code.T_NEAR);
            }
            ASSERT(shared_block_entrypoint);
            code.jmp(shared_block_entrypoint);
            code.L(loop_exit);
            EmitSharedLoopFlush();
            code.mov(rax, A64::LocationDescriptor{terminal.next}.PC());
            code.mov(qword[r15 + offsetof(A64JitState, pc)], rax);
            code.ForceReturnFromRunCode();
            return;
        }
        EmitSharedLoopFlush();
    }
    if (!conf.HasOptimization(OptimizationFlag::BlockLinking) || is_single_step) {]=])
                foreach(_idx RANGE 1 7)
                    string(FIND "${_emc_norm}" "${_emc${_idx}_old}" _pos)
                    if(_pos EQUAL -1)
                        message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 10.6.${_idx} anchor mismatch in ${_emc_file}")
                    endif()
                    string(REPLACE "${_emc${_idx}_old}" "${_emc${_idx}_new}" _emc_norm "${_emc_norm}")
                endforeach()
                file(WRITE "${_emc_file}" "${_emc_norm}")
                message(STATUS "[NEMC] Dynarmic overlay Hunk 10 (v3) applied: M1 fast_dispatch_table + #544 Defect #7 + Direct-IR loading gate")
            endif()
        endif()
        # Hunk 10 (v4): Unlock PrepareSharedDispatch (constant ADR/BR static LinkBlock + r11 PC caching)
        # on post-HUD Direct-IR with dedicated r11 prelude terminal handlers.
        if(NOT _emc_norm MATCHES "NEMC_OVERLAY_HUNK10_EMIT_V4")
            set(_emc_v4_1_old [=[    shared_static_fpcr = shared_optimized;
    const auto terminal = block.GetTerminal();
    const bool constant_terminal = boost::get<IR::Term::FastDispatchHint>(&terminal) != nullptr;
    if (!shared_optimized)
        return;]=])
            set(_emc_v4_1_new [=[    shared_static_fpcr = shared_optimized || !direct_loading_mode;
    const auto terminal = block.GetTerminal();
    const bool constant_terminal = boost::get<IR::Term::FastDispatchHint>(&terminal) != nullptr;
    // NEMC_OVERLAY_HUNK10_EMIT_V4: unlock PrepareSharedDispatch (constant ADR/BR static link + r11 PC caching) on post-HUD Direct-IR.
    if ((!shared_optimized && direct_loading_mode) || A64::LocationDescriptor{block.Location()}.SingleStepping())
        return;]=])
            set(_emc_v4_2_old "    Xbyak::Label fast_dispatch_cache_miss, rsb_cache_miss;")
            set(_emc_v4_2_new "    Xbyak::Label fast_dispatch_cache_miss, rsb_cache_miss;\n    Xbyak::Label fast_dispatch_cache_miss_r11, rsb_cache_miss_r11, r11_halt_exit, r11_return_exit;")
            set(_emc_v4_3_old [=[        code.ret();
        PerfMapRegister(fast_dispatch_table_lookup, code.getCurr(), "a64_fast_dispatch_table_lookup");

    }
}]=])
            set(_emc_v4_3_new [=[        code.ret();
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
        PerfMapRegister(terminal_handler_fast_dispatch_hint_r11, code.getCurr(), "a64_terminal_handler_fast_dispatch_hint_r11");
    }

    code.align();
    terminal_handler_pop_rsb_hint_r11 = code.getCurr<const void*>();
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
    code.mov(eax, dword[r15 + offsetof(A64JitState, rsb_ptr)]);
    code.sub(eax, 1);
    code.and_(eax, u32(A64JitState::RSBPtrMask));
    code.mov(dword[r15 + offsetof(A64JitState, rsb_ptr)], eax);
    code.cmp(rbx, qword[r15 + offsetof(A64JitState, rsb_location_descriptors) + rax * sizeof(u64)]);
    if (conf.HasOptimization(OptimizationFlag::FastDispatch)) {
        code.jne(rsb_cache_miss_r11, code.T_NEAR);
    } else {
        code.jne(r11_return_exit, code.T_NEAR);
    }
    code.mov(rax, qword[r15 + offsetof(A64JitState, rsb_codeptrs) + rax * sizeof(u64)]);
    code.mov(rdx, reinterpret_cast<u64>(code.GetReturnFromRunCodeAddress()));
    code.cmp(rax, rdx);
    code.je(r11_return_exit, code.T_NEAR);
    code.jmp(rax);
    code.L(r11_halt_exit);
    code.mov(qword[r15 + offsetof(A64JitState, pc)], r11);
    code.ForceReturnFromRunCode();
    code.L(r11_return_exit);
    code.mov(qword[r15 + offsetof(A64JitState, pc)], r11);
    code.ReturnFromRunCode();
    PerfMapRegister(terminal_handler_pop_rsb_hint_r11, code.getCurr(), "a64_terminal_handler_pop_rsb_hint_r11");
}]=])
            set(_emc_v4_4_old [=[void A64EmitX64::EmitTerminalImpl(IR::Term::PopRSBHint, IR::LocationDescriptor initial_location, bool is_single_step) {
    if (shared_optimized) {
        EmitSharedReturn(initial_location, is_single_step);
        return;
    }
    if (!conf.HasOptimization(OptimizationFlag::ReturnStackBuffer) || is_single_step) {
        code.ReturnFromRunCode();
        return;
    }

    code.jmp(terminal_handler_pop_rsb_hint);
}

void A64EmitX64::EmitTerminalImpl(IR::Term::FastDispatchHint, IR::LocationDescriptor initial_location, bool is_single_step) {
    if (shared_optimized) {
        if (shared_static_dispatch)
            EmitSharedLink(*shared_static_dispatch, initial_location, is_single_step);
        else
            EmitSharedIndirect(initial_location, is_single_step);
        return;
    }
    if (!conf.HasOptimization(OptimizationFlag::FastDispatch) || is_single_step) {
        code.ReturnFromRunCode();
        return;
    }

    code.jmp(terminal_handler_fast_dispatch_hint);
}]=])
            set(_emc_v4_4_new [=[void A64EmitX64::EmitTerminalImpl(IR::Term::PopRSBHint, IR::LocationDescriptor initial_location, bool is_single_step) {
    if (shared_optimized) {
        EmitSharedReturn(initial_location, is_single_step);
        return;
    }
    if (!conf.HasOptimization(OptimizationFlag::ReturnStackBuffer) || is_single_step) {
        EmitSharedPCFlush();
        code.ReturnFromRunCode();
        return;
    }

    code.jmp(shared_pc_in_r11 ? terminal_handler_pop_rsb_hint_r11 : terminal_handler_pop_rsb_hint);
}

void A64EmitX64::EmitTerminalImpl(IR::Term::FastDispatchHint, IR::LocationDescriptor initial_location, bool is_single_step) {
    if (shared_optimized) {
        if (shared_static_dispatch)
            EmitSharedLink(*shared_static_dispatch, initial_location, is_single_step);
        else
            EmitSharedIndirect(initial_location, is_single_step);
        return;
    }
    if (shared_static_dispatch) {
        EmitTerminalImpl(IR::Term::LinkBlock{*shared_static_dispatch}, initial_location, is_single_step);
        return;
    }
    if (!conf.HasOptimization(OptimizationFlag::FastDispatch) || is_single_step) {
        EmitSharedPCFlush();
        code.ReturnFromRunCode();
        return;
    }

    code.jmp(shared_pc_in_r11 ? terminal_handler_fast_dispatch_hint_r11 : terminal_handler_fast_dispatch_hint);
}]=])
            foreach(_idx RANGE 1 4)
                string(FIND "${_emc_norm}" "${_emc_v4_${_idx}_old}" _pos)
                if(_pos EQUAL -1)
                    message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 10.6.v4.${_idx} anchor mismatch in ${_emc_file}")
                endif()
                string(REPLACE "${_emc_v4_${_idx}_old}" "${_emc_v4_${_idx}_new}" _emc_norm "${_emc_norm}")
            endforeach()
            file(WRITE "${_emc_file}" "${_emc_norm}")
            message(STATUS "[NEMC] Dynarmic overlay Hunk 10 (v4) applied: Direct-IR PrepareSharedDispatch + r11 PC caching + L2 512KiB FDT")
        endif()
    endif()

    nemc_apply_dynarmic_v020_overlay("${dynarmic_src_dir}")
    nemc_apply_dynarmic_v030_overlay("${dynarmic_src_dir}")
endfunction()
