# SPDX-License-Identifier: Apache-2.0
# Pack B+C Dynarmic v0.2.0 x64 compiler overlay (strict anchor verification, fully idempotent):
# Hunk 12 (J-A3 + J-B1b): Lightweight ResetCallRegisters (<1 KiB), PrewarmHotBlocks (O(1) skip),
#   SnapshotHotLocations (post-HUD Direct-IR hot PCs), DirectTierStats, and RegisterBlock overwrite fix.
# Hunk 14 (J-A5): Reusable flat vectors in PrepareSharedMemoryAddresses / PrepareSharedBranch / Emit.
# Hunk 15 (J-A2): jit_cache/v3 shutdown write coalescing (mid-run sealed-only; blocking restore preserved).

function(nemc_apply_dynarmic_v020_overlay dynarmic_src_dir)
    if(NOT NEMC_DYNARMIC_SHARED_CACHE)
        return()
    endif()
    if(NOT EXISTS "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_interface.cpp")
        return()
    endif()

    # ---------- Hunk 12.1: Public Jit APIs (ResetCallRegisters, PrewarmHotBlocks, DirectTierStats) ----------
    set(_a64h_file "${dynarmic_src_dir}/src/dynarmic/interface/A64/a64.h")
    file(READ "${_a64h_file}" _a64h_txt)
    string(REPLACE "\r\n" "\n" _a64h_norm "${_a64h_txt}")
    if(NOT _a64h_norm MATCHES "DirectTierStats")
        if(NOT _a64h_norm MATCHES "#include <utility>")
            string(REPLACE "#include <vector>" "#include <utility>\n#include <vector>" _a64h_norm "${_a64h_norm}")
        endif()
        set(_a64h_old "    /**\n     * Reset CPU state to state at startup. Does not clear code cache.\n     * Cannot be called from a callback.\n     */\n    void Reset();")
        set(_a64h_new "    struct DirectTierStats {\n        std::uint64_t post_hud_compiled_blocks = 0;\n        std::uint64_t prewarmed_blocks = 0;\n        std::uint64_t full_clears = 0;\n    };\n\n    /**\n     * Reset CPU state to state at startup. Does not clear code cache.\n     * Cannot be called from a callback.\n     */\n    void Reset();\n\n    /**\n     * Lightweight per-call register reset (<1 KiB): clears GPRs/SP/PC/NZCV/SIMD/FPCR/halt/exclusive\n     * while preserving RSB, fast_dispatch_table, shared dispatch hints, and baseline_hot_countdown.\n     */\n    void ResetCallRegisters();\n\n    std::size_t PrewarmHotBlocks(std::span<const std::uint64_t> locations, std::uint64_t budget_us);\n    std::vector<std::pair<std::uint64_t, std::uint32_t>> SnapshotHotLocations() const;\n    DirectTierStats GetDirectTierStats() const;")
        string(FIND "${_a64h_norm}" "${_a64h_old}" _pos)
        if(_pos EQUAL -1)
            message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 12.1 anchor mismatch in ${_a64h_file}")
        endif()
        string(REPLACE "${_a64h_old}" "${_a64h_new}" _a64h_norm "${_a64h_norm}")
        file(WRITE "${_a64h_file}" "${_a64h_norm}")
        message(STATUS "[NEMC] Dynarmic overlay Hunk 12.1 applied: a64.h ResetCallRegisters & PrewarmHotBlocks APIs")
    endif()

    # ---------- Hunk 12.2: EmitX64::RegisterBlock overwrite fix ----------
    set(_ex64_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/emit_x64.cpp")
    file(READ "${_ex64_file}" _ex64_txt)
    string(REPLACE "\r\n" "\n" _ex64_norm "${_ex64_txt}")
    if(NOT _ex64_norm MATCHES "NEMC_OVERLAY_HUNK12_OVERWRITE")
        set(_ex64_old "    BlockDescriptor block_desc{entrypoint, size};\n    block_descriptors.insert({IR::LocationDescriptor{descriptor.Value()}, block_desc});\n    return block_desc;")
        set(_ex64_new "    // NEMC_OVERLAY_HUNK12_OVERWRITE: overwrite existing descriptor on re-emission.\n    BlockDescriptor block_desc{entrypoint, size};\n    block_descriptors[IR::LocationDescriptor{descriptor.Value()}] = block_desc;\n    return block_desc;")
        string(FIND "${_ex64_norm}" "${_ex64_old}" _pos)
        if(_pos EQUAL -1)
            message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 12.2 anchor mismatch in ${_ex64_file}")
        endif()
        string(REPLACE "${_ex64_old}" "${_ex64_new}" _ex64_norm "${_ex64_norm}")
        file(WRITE "${_ex64_file}" "${_ex64_norm}")
        message(STATUS "[NEMC] Dynarmic overlay Hunk 12.2 applied: EmitX64::RegisterBlock overwrite fix")
    endif()

    # ---------- Hunk 12.3: Post-HUD Direct-IR hot PC tracking & Prewarm helper in a64_baseline_jit.inc ----------
    # Preserves v0.1.0 Hunk 6 v3 (in_loading -> fast single-block A64::Translate, post-HUD -> TranslateTrace + PrepareShared*).
    set(_bj_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_baseline_jit.inc")
    file(READ "${_bj_file}" _bj_txt)
    string(REPLACE "\r\n" "\n" _bj_norm "${_bj_txt}")
    if(NOT _bj_norm MATCHES "NEMC_OVERLAY_HUNK12_PREWARM_HELPER")
        set(_bj1_old [=[    std::unordered_map<u64, HotBlockSamples> hot_samples;
    u32 hot_sample_sequence = 1;]=])
        set(_bj1_new [=[    std::unordered_map<u64, HotBlockSamples> hot_samples;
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
    }]=])
        set(_bj2_old "            emitter.SetDirectLoadingMode(in_loading);\n            if (!trace_pcs.empty()) emitter.SetPendingBlockRanges(trace_pcs);\n            ++cache_statistics.compiled_blocks;\n            return emitter.Emit(ir_block).entrypoint;")
        set(_bj2_new "            emitter.SetDirectLoadingMode(in_loading);\n            if (!trace_pcs.empty()) emitter.SetPendingBlockRanges(trace_pcs);\n            ++cache_statistics.compiled_blocks;\n            if (!in_loading && !direct_loc.SingleStepping()) {\n                ++direct_post_hud_compiled;\n                if (direct_hot_pcs.size() < 8192u || direct_hot_pcs.contains(current_location.Value())) {\n                    auto& cnt = direct_hot_pcs[current_location.Value()];\n                    if (cnt < std::numeric_limits<u32>::max()) ++cnt;\n                }\n            }\n            return emitter.Emit(ir_block).entrypoint;")
        foreach(_idx RANGE 1 2)
            string(FIND "${_bj_norm}" "${_bj${_idx}_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 12.3.${_idx} anchor mismatch in ${_bj_file}")
            endif()
            string(REPLACE "${_bj${_idx}_old}" "${_bj${_idx}_new}" _bj_norm "${_bj_norm}")
        endforeach()
        file(WRITE "${_bj_file}" "${_bj_norm}")
        message(STATUS "[NEMC] Dynarmic overlay Hunk 12.3 applied: post-HUD Direct-IR hot PC capture & prewarm helper")
    endif()

    # ---------- Hunk 12.4: Implement ResetCallRegisters + PrewarmHotBlocks + DirectTierStats in a64_interface.cpp ----------
    set(_if_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_interface.cpp")
    file(READ "${_if_file}" _if_txt)
    string(REPLACE "\r\n" "\n" _if_norm "${_if_txt}")
    if(NOT _if_norm MATCHES "void ResetCallRegisters\\(\\)")
        set(_if1_old [=[    void Reset() {
        ASSERT(!is_executing);
        jit_state = {};
        InitializeBaselineState();
    }]=])
        set(_if1_new [=[    void Reset() {
        ASSERT(!is_executing);
        jit_state = {};
        InitializeBaselineState();
    }

    void ResetCallRegisters() {
        ASSERT(!is_executing);
        // J-A3: <1 KiB register-only reset; preserves RSB, FDT, shared_dispatch_cache (256 KiB),
        // shared_rsb_*, shared_observed_generation, runtime_* pointers, and baseline_hot_countdown.
        jit_state.reg.fill(0);
        jit_state.sp = 0;
        jit_state.pc = 0;
        jit_state.cpsr_nzcv = 0;
        jit_state.vec.fill(0);
        jit_state.guest_MXCSR = 0x00001f80;
        jit_state.asimd_MXCSR = 0x00009fc0;
        jit_state.halt_reason = 0;
        jit_state.exclusive_state = 0;
        jit_state.fpsr_exc = 0;
        jit_state.fpsr_qc = 0;
        jit_state.fpcr = 0;
        jit_state.baseline_hot_sample = 0;
        jit_state.last_lookup_is_shared = 0;
        jit_state.baseline_exclusive_address = 0;
        jit_state.baseline_exclusive_value.fill(0);
        jit_state.baseline_exclusive_size = 0;
        jit_state.baseline_memory_phase = 0;
        if (jit_state.baseline_hot_countdown == 0) {
            jit_state.baseline_hot_countdown = 16u;
        }
    }

    std::size_t PrewarmHotBlocks(std::span<const u64> locations, u64 budget_us) {
        if (is_executing || conf.enable_baseline_hot_optimization || locations.empty() || budget_us == 0)
            return 0;
        // Flush any pending post-HUD ClearCache before prewarming so ClearCache never wipes prewarmed blocks.
        PerformRequestedCacheInvalidation(static_cast<HaltReason>(Atomic::Load(&jit_state.halt_reason)));
        using Clock = std::chrono::steady_clock;
        const auto started = Clock::now();
        std::size_t consumed = 0;
        std::size_t compiled_now = 0;
        for (const u64 raw_loc : locations) {
            const IR::LocationDescriptor desc{raw_loc};
            // Fast O(1) skip of already-compiled blocks without consuming compile budget or halting frames.
            if (emitter.GetBasicBlock(desc).has_value()) {
                ++consumed;
                continue;
            }
            if (compiled_now > 0) {
                const auto elapsed = static_cast<u64>(std::chrono::duration_cast<std::chrono::microseconds>(
                    Clock::now() - started).count());
                if (elapsed >= budget_us)
                    break;
            }
            ++consumed;
            const A64::LocationDescriptor a64_loc{desc};
            if (a64_loc.SingleStepping() || !conf.callbacks->MemoryReadCode(a64_loc.PC()).has_value())
                continue;
            if (!CompileDirectSuperblockForPrewarm(desc))
                break;
            ++compiled_now;
        }
        return consumed;
    }

    std::vector<std::pair<u64, u32>> SnapshotHotLocations() const {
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
        set(_if2_old "void Jit::Reset() {\n    impl->Reset();\n}")
        set(_if2_new [=[void Jit::Reset() {
    impl->Reset();
}

void Jit::ResetCallRegisters() {
    impl->ResetCallRegisters();
}

std::size_t Jit::PrewarmHotBlocks(std::span<const std::uint64_t> locations, std::uint64_t budget_us) {
    return impl->PrewarmHotBlocks(locations, budget_us);
}

std::vector<std::pair<std::uint64_t, std::uint32_t>> Jit::SnapshotHotLocations() const {
    return impl->SnapshotHotLocations();
}

Jit::DirectTierStats Jit::GetDirectTierStats() const {
    return impl->GetDirectTierStats();
}]=])
        foreach(_idx RANGE 1 2)
            string(FIND "${_if_norm}" "${_if${_idx}_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 12.4.${_idx} anchor mismatch in ${_if_file}")
            endif()
            string(REPLACE "${_if${_idx}_old}" "${_if${_idx}_new}" _if_norm "${_if_norm}")
        endforeach()
        file(WRITE "${_if_file}" "${_if_norm}")
        message(STATUS "[NEMC] Dynarmic overlay Hunk 12.4 applied: a64_interface.cpp ResetCallRegisters & PrewarmHotBlocks")
    endif()

    # ---------- Hunk 14 (J-A5): Reusable FlatPtrMap/FlatPtrSet & scratch buffers in PrepareShared* ----------
    set(_emh_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_emit_x64.h")
    file(READ "${_emh_file}" _emh_txt)
    string(REPLACE "\r\n" "\n" _emh_norm "${_emh_txt}")
    if(NOT _emh_norm MATCHES "NEMC_OVERLAY_HUNK14_FLAT")
        set(_emh1_old [=[    // Single-use base+disp32 addresses fold into fastmem operands. SP/X29 values
    // used only by memory can share their stable cached host register.
    tsl::robin_map<const IR::Inst*, s32> shared_memory_addresses;
    tsl::robin_map<const IR::Inst*, HostLoc> shared_memory_cached_values;
    tsl::robin_map<const IR::Inst*, HostLoc> shared_memory_cached_accesses;]=])
        set(_emh1_new [=[    // NEMC_OVERLAY_HUNK14_FLAT (J-A5): Reusable zero-alloc flat containers for PrepareShared* hot paths.
    template<typename K, typename V>
    struct FlatPtrMap {
        std::vector<std::pair<K, V>> entries;
        void clear() noexcept { entries.clear(); }
        bool empty() const noexcept { return entries.empty(); }
        auto begin() noexcept { return entries.begin(); }
        auto end() noexcept { return entries.end(); }
        auto begin() const noexcept { return entries.begin(); }
        auto end() const noexcept { return entries.end(); }
        auto find(K key) const noexcept {
            for (auto it = entries.begin(); it != entries.end(); ++it) {
                if (it->first == key) return it;
            }
            return entries.end();
        }
        bool contains(K key) const noexcept { return find(key) != entries.end(); }
        void emplace(K key, V value) {
            for (auto& kv : entries) {
                if (kv.first == key) { kv.second = std::move(value); return; }
            }
            entries.emplace_back(key, std::move(value));
        }
    };
    template<typename K>
    struct FlatPtrSet {
        std::vector<K> entries;
        void clear() noexcept { entries.clear(); }
        bool empty() const noexcept { return entries.empty(); }
        bool contains(K key) const noexcept {
            for (K v : entries) {
                if (v == key) return true;
            }
            return false;
        }
        void insert(K key) {
            if (!contains(key)) entries.push_back(key);
        }
    };
    struct CachedBaseConsumers {
        const IR::Inst* base = nullptr;
        std::vector<const IR::Inst*> consumers;
    };
    FlatPtrMap<const IR::Inst*, s32> shared_memory_addresses;
    FlatPtrMap<const IR::Inst*, HostLoc> shared_memory_cached_values;
    FlatPtrMap<const IR::Inst*, HostLoc> shared_memory_cached_accesses;
    FlatPtrSet<const IR::Inst*> scratch_ordinary_memory;
    std::vector<CachedBaseConsumers> scratch_cached_bases;
    std::vector<HostLoc> scratch_gpr_order;]=])
        set(_emh2_old "    std::set<const IR::Inst*> shared_native_flag_guards;")
        set(_emh2_new "    FlatPtrSet<const IR::Inst*> shared_native_flag_guards;")
        foreach(_idx RANGE 1 2)
            string(FIND "${_emh_norm}" "${_emh${_idx}_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 14.h.${_idx} anchor mismatch in ${_emh_file}")
            endif()
            string(REPLACE "${_emh${_idx}_old}" "${_emh${_idx}_new}" _emh_norm "${_emh_norm}")
        endforeach()
        file(WRITE "${_emh_file}" "${_emh_norm}")
        message(STATUS "[NEMC] Dynarmic overlay Hunk 14.h applied: a64_emit_x64.h FlatPtr containers")
    endif()

    set(_ma_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_memory_address.inc")
    file(READ "${_ma_file}" _ma_txt)
    string(REPLACE "\r\n" "\n" _ma_norm "${_ma_txt}")
    if(NOT _ma_norm MATCHES "NEMC_OVERLAY_HUNK14_BRACED")
        set(_ma1_old "    std::map<const IR::Inst*, std::vector<const IR::Inst*>> cached_consumers;\n    std::set<const IR::Inst*> ordinary_memory;")
        set(_ma1_new "    scratch_ordinary_memory.clear();\n    for (auto& entry : scratch_cached_bases) entry.consumers.clear();\n    std::size_t active_cached_bases = 0;\n    auto& ordinary_memory = scratch_ordinary_memory;")
        set(_ma2_old "            cached_consumers[base].push_back(&memory);")
        set(_ma2_new [=[        {
            // NEMC_OVERLAY_HUNK14_BRACED
            CachedBaseConsumers* slot = nullptr;
            for (std::size_t idx = 0; idx < active_cached_bases; ++idx) {
                if (scratch_cached_bases[idx].base == base) { slot = &scratch_cached_bases[idx]; break; }
            }
            if (!slot) {
                if (active_cached_bases < scratch_cached_bases.size()) {
                    slot = &scratch_cached_bases[active_cached_bases++];
                    slot->base = base;
                    slot->consumers.clear();
                } else {
                    scratch_cached_bases.push_back(CachedBaseConsumers{base, {}});
                    slot = &scratch_cached_bases.back();
                    ++active_cached_bases;
                }
            }
            slot->consumers.push_back(&memory);
        }]=])
        set(_ma3_old "    for (const auto& [base, consumers] : cached_consumers) {")
        set(_ma3_new "    for (std::size_t cb_idx = 0; cb_idx < active_cached_bases; ++cb_idx) {\n        const auto* base = scratch_cached_bases[cb_idx].base;\n        const auto& consumers = scratch_cached_bases[cb_idx].consumers;")
        foreach(_idx RANGE 1 3)
            string(FIND "${_ma_norm}" "${_ma${_idx}_old}" _pos)
            if(_pos EQUAL -1)
                message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 14.ma.${_idx} anchor mismatch in ${_ma_file}")
            endif()
            string(REPLACE "${_ma${_idx}_old}" "${_ma${_idx}_new}" _ma_norm "${_ma_norm}")
        endforeach()
        file(WRITE "${_ma_file}" "${_ma_norm}")
        message(STATUS "[NEMC] Dynarmic overlay Hunk 14.ma applied: PrepareSharedMemoryAddresses flat scratch buffers")
    endif()

    set(_emc_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_emit_x64.cpp")
    file(READ "${_emc_file}" _emc_txt)
    string(REPLACE "\r\n" "\n" _emc_norm "${_emc_txt}")
    if(NOT _emc_norm MATCHES "scratch_gpr_order\\.assign")
        set(_emc1_old [=[    std::vector<HostLoc> gpr_order = [this] {
        std::vector<HostLoc> gprs{any_gpr};
        if (conf.page_table || UseCachedSP()) {
            gprs.erase(std::find(gprs.begin(), gprs.end(), HostLoc::R14));
        }
        if (UseCachedFP() || (conf.fastmem_pointer && (*conf.fastmem_pointer != 0 || !conf.optimize_zero_base_fastmem))) {
            gprs.erase(std::find(gprs.begin(), gprs.end(), HostLoc::R13));
        }
        return gprs;
    }();

    PrepareSharedLoop(block, gpr_order);
    PrepareSharedBranch(block);
    PrepareSharedMemoryAddresses(block);
    RegAlloc reg_alloc{code, std::move(gpr_order), any_xmm};]=])
        set(_emc1_new [=[    scratch_gpr_order.assign(any_gpr.begin(), any_gpr.end());
    if (conf.page_table || UseCachedSP()) {
        scratch_gpr_order.erase(std::find(scratch_gpr_order.begin(), scratch_gpr_order.end(), HostLoc::R14));
    }
    if (UseCachedFP() || (conf.fastmem_pointer && (*conf.fastmem_pointer != 0 || !conf.optimize_zero_base_fastmem))) {
        scratch_gpr_order.erase(std::find(scratch_gpr_order.begin(), scratch_gpr_order.end(), HostLoc::R13));
    }
    PrepareSharedLoop(block, scratch_gpr_order);
    PrepareSharedBranch(block);
    PrepareSharedMemoryAddresses(block);
    std::vector<HostLoc> gpr_order_copy(scratch_gpr_order.begin(), scratch_gpr_order.end());
    RegAlloc reg_alloc{code, std::move(gpr_order_copy), any_xmm};]=])
        string(FIND "${_emc_norm}" "${_emc1_old}" _pos)
        if(_pos EQUAL -1)
            message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 14.cpp anchor mismatch in ${_emc_file}")
        endif()
        string(REPLACE "${_emc1_old}" "${_emc1_new}" _emc_norm "${_emc_norm}")
        file(WRITE "${_emc_file}" "${_emc_norm}")
        message(STATUS "[NEMC] Dynarmic overlay Hunk 14.cpp applied: reusable scratch_gpr_order in Emit")
    endif()

    # ---------- Hunk 15 (J-A2): jit_cache/v3 Shutdown Write Coalescing (blocking restore preserved) ----------
    set(_pc_file "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_persistent_cache.inc")
    file(READ "${_pc_file}" _pc_txt)
    string(REPLACE "\r\n" "\n" _pc_norm "${_pc_txt}")
    if(NOT _pc_norm MATCHES "NEMC_OVERLAY_HUNK15_JA2")
        set(_pc1_old [=[                    // NEMC_OVERLAY_HUNK8_V3: skip unsealed sparse regions below fill threshold.
                    if (region->restored || region->retired || region->building || region->records.empty() ||
                        region->saved_records == region->records.size() ||
                        visited.contains(reinterpret_cast<std::uintptr_t>(region.get())) ||
                        (!force && !region->sealed && started - region->last_checkpoint < std::chrono::seconds(60)))
                        continue;]=])
        set(_pc1_new [=[                    // NEMC_OVERLAY_HUNK8_V3 NEMC_OVERLAY_HUNK15_JA2: coalesce unsealed writes at shutdown (force=true); mid-run only persist sealed regions.
                    if (region->restored || region->retired || region->building || region->records.empty() ||
                        region->saved_records == region->records.size() ||
                        visited.contains(reinterpret_cast<std::uintptr_t>(region.get())) ||
                        (!force && !region->sealed))
                        continue;]=])
        string(FIND "${_pc_norm}" "${_pc1_old}" _pos)
        if(_pos EQUAL -1)
            message(FATAL_ERROR "[NEMC] Dynarmic overlay Hunk 15 anchor mismatch in ${_pc_file}")
        endif()
        string(REPLACE "${_pc1_old}" "${_pc1_new}" _pc_norm "${_pc_norm}")
        file(WRITE "${_pc_file}" "${_pc_norm}")
        message(STATUS "[NEMC] Dynarmic overlay Hunk 15 applied: jit_cache/v3 shutdown write coalescing")
    endif()
endfunction()
