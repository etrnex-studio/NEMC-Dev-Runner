// SPDX-License-Identifier: Apache-2.0
// Zero-trap native AArch64 TLS, C++ ABI guard, pthread_once, identity, and hardware FP math routines.
#pragma once

#include "nemc/common/types.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/thunk_table.hpp"
#include "thunk/arm64_inline/arm64_asm.hpp"

#include <chrono>
#include <cstdint>

namespace nemc::thunk::arm64_inline {

inline constexpr std::uint64_t kTlsInlineKeysOffset = 0x200ULL;
inline constexpr std::uint32_t kTlsInlineKeyCount   = 256U;

inline void RegisterInlineTlsAndMath(ThunkTable& t) {
    auto emit_const = [&](const char* sym, std::uint16_t val) {
        Arm64Emitter e;
        e.MovzX(0, val);
        e.Ret();
        (void)t.RegisterInlineArm64(sym, "libc.so", e.Code());
    };

    // Constant identity/system getters (zero traps; 32-bit MOVZ/MOVK W0 for host PID > 65535).
    {
        const std::uint32_t pid = HostProcessId();
        Arm64Emitter e;
        e.MovzW(0, static_cast<std::uint16_t>(pid & 0xFFFFU), 0);
        e.MovkW(0, static_cast<std::uint16_t>((pid >> 16U) & 0xFFFFU), 1);
        e.Ret();
        (void)t.RegisterInlineArm64("getpid", "libc.so", e.Code());
    }
    emit_const("getppid", 1);
    emit_const("getpagesize", static_cast<std::uint16_t>(kPageSize4K));
    const GuestAddr uid_va = [&] {
        Arm64Emitter e; e.MovzX(0, 10000); e.Ret();
        return t.RegisterInlineArm64("getuid", "libc.so", e.Code());
    }();
    for (const char* s : {"geteuid", "getgid", "getegid"}) (void)t.RegisterInlineAlias(s, "libc.so", uid_va);

    // pthread_equal(x0, x1) -> (x0 == x1) ? 1 : 0.
    {
        Arm64Emitter e;
        e.CmpXReg(0, 1);
        e.CsetX(0, Cond::EQ);
        e.Ret();
        (void)t.RegisterInlineArm64("pthread_equal", "libc.so", e.Code());
    }

    // pthread_self() -> tpidr_el0 (slow fallback only if tpidr_el0 == 0).
    if (const ThunkId slow_id = t.FindThunkId("pthread_self"); slow_id != 0) {
        Arm64Emitter e;
        Label slow;
        e.MrsTpidrEl0(0);
        e.CbzX(0, slow);
        e.Ret();
        e.Bind(slow);
        e.SvcThunk(slow_id);
        e.Ret();
        (void)t.RegisterInlineArm64("pthread_self", "libc.so", e.Code());
    }

    // gettid() -> *(uint64_t*)(tpidr_el0 + kTlsSlotTidValueOffset).
    if (const ThunkId slow_id = t.FindThunkId("gettid"); slow_id != 0) {
        Arm64Emitter e;
        Label slow;
        e.MrsTpidrEl0(0);
        e.CbzX(0, slow);
        e.LdrXImm(0, 0, static_cast<std::uint32_t>(kTlsSlotTidValueOffset));
        e.CbzX(0, slow);
        e.Ret();
        e.Bind(slow);
        e.SvcThunk(slow_id);
        e.Ret();
        (void)t.RegisterInlineArm64("gettid", "libc.so", e.Code());
    }

    // pthread_gettid_np(handle) -> fast-path when handle == 0 or handle == tpidr_el0.
    if (const ThunkId slow_id = t.FindThunkId("pthread_gettid_np"); slow_id != 0) {
        Arm64Emitter e;
        Label use_self, slow;
        e.MrsTpidrEl0(1);
        e.CbzX(1, slow);
        e.CbzX(0, use_self);
        e.CmpXReg(0, 1);
        e.BCond(Cond::NE, slow);
        e.Bind(use_self);
        e.LdrXImm(0, 1, static_cast<std::uint32_t>(kTlsSlotTidValueOffset));
        e.CbzX(0, slow);
        e.Ret();
        e.Bind(slow);
        e.SvcThunk(slow_id);
        e.Ret();
        (void)t.RegisterInlineArm64("pthread_gettid_np", "libc.so", e.Code());
    }

    // __errno() / __get_h_errno() -> tpidr_el0 + slot offset.
    auto emit_tls_addr = [&](const char* sym, std::uint64_t slot_off) {
        if (const ThunkId slow_id = t.FindThunkId(sym); slow_id != 0) {
            Arm64Emitter e;
            Label slow;
            e.MrsTpidrEl0(0);
            e.CbzX(0, slow);
            e.AddXImm(0, 0, static_cast<std::uint32_t>(slot_off));
            e.Ret();
            e.Bind(slow);
            e.SvcThunk(slow_id);
            e.Ret();
            (void)t.RegisterInlineArm64(sym, "libc.so", e.Code());
        }
    };
    emit_tls_addr("__errno", kTlsSlotErrnoOffset);
    emit_tls_addr("__get_h_errno", kTlsSlotHErrnoOffset);

    // __cxa_guard_acquire(guard_ptr): zero-trap fast-path when byte 0 bit 0 is set.
    if (const ThunkId slow_id = t.FindThunkId("__cxa_guard_acquire"); slow_id != 0) {
        Arm64Emitter e;
        Label ret_zero, slow;
        e.CbzX(0, ret_zero);
        e.LdarbW(1, 0);
        e.Tbz(1, 0, slow);
        e.Bind(ret_zero);
        e.MovX(0, 31);
        e.Ret();
        e.Bind(slow);
        e.SvcThunk(slow_id);
        e.Ret();
        (void)t.RegisterInlineArm64("__cxa_guard_acquire", "libc.so", e.Code());
    }

    // pthread_once(ctrl_ptr, init_fn): zero-trap fast-path when *(int32_t*)ctrl == 2.
    if (const ThunkId slow_id = t.FindThunkId("pthread_once"); slow_id != 0) {
        Arm64Emitter e;
        Label slow;
        e.CbzX(0, slow);
        e.LdarW(2, 0);
        e.CmpWImm(2, 2);
        e.BCond(Cond::NE, slow);
        e.MovX(0, 31);
        e.Ret();
        e.Bind(slow);
        e.SvcThunk(slow_id);
        e.Ret();
        (void)t.RegisterInlineArm64("pthread_once", "libc.so", e.Code());
    }

    // pthread_getspecific(key): direct O(1) load from tpidr_el0 + 0x200 + key * 8 for key < 256.
    if (const ThunkId slow_id = t.FindThunkId("pthread_getspecific"); slow_id != 0) {
        Arm64Emitter e;
        Label slow;
        e.CmpXImm(0, kTlsInlineKeyCount);
        e.BCond(Cond::HS, slow);
        e.MrsTpidrEl0(1);
        e.CbzX(1, slow);
        e.AddXImm(1, 1, static_cast<std::uint32_t>(kTlsInlineKeysOffset));
        e.LdrXRegLsl3(0, 1, 0);
        e.Ret();
        e.Bind(slow);
        e.SvcThunk(slow_id);
        e.Ret();
        (void)t.RegisterInlineArm64("pthread_getspecific", "libc.so", e.Code());
    }

    // clock_gettime(clk_id, timespec*): zero-trap fast-path for monotonic clocks via CNTPCT_EL0.
    if (const ThunkId slow_id = t.FindThunkId("clock_gettime"); slow_id != 0) {
        Arm64Emitter e;
        Label mono, slow;
        e.CbzX(1, slow);
        e.CmpWImm(0, 1); e.BCond(Cond::EQ, mono); // CLOCK_MONOTONIC
        e.CmpWImm(0, 4); e.BCond(Cond::EQ, mono); // CLOCK_MONOTONIC_RAW
        e.CmpWImm(0, 6); e.BCond(Cond::EQ, mono); // CLOCK_MONOTONIC_COARSE
        e.CmpWImm(0, 7); e.BCond(Cond::NE, slow); // CLOCK_BOOTTIME
        e.Bind(mono);
        e.MrsCntpctEl0(2);                        // GetCNTPCT() -> steady_clock ns
        e.MovzX(3, 0xCA00U, 0);
        e.MovkX(3, 0x3B9AU, 1);                   // 1,000,000,000
        e.UdivX(4, 2, 3);                         // tv_sec
        e.MsubX(5, 4, 3, 2);                      // tv_nsec
        e.StpXImm(4, 5, 1);
        e.MovX(0, 31);
        e.Ret();
        e.Bind(slow);
        e.SvcThunk(slow_id);
        e.Ret();
        (void)t.RegisterInlineArm64("clock_gettime", "libc.so", e.Code());
    }

    // libc++_shared.so steady_clock::now() -> 2-insn CNTPCT_EL0 ns; system_clock::now() -> host us.
    {
        Arm64Emitter e;
        e.MrsCntpctEl0(0);
        e.Ret();
        (void)t.RegisterInlineArm64("_ZNSt6__ndk16chrono12steady_clock3nowEv", "libc++_shared.so", e.Code());
    }
    (void)t.RegisterFast(
        "_ZNSt6__ndk16chrono12system_clock3nowEv", "libc++_shared.so",
        [](void*, GuestCpuState& st) {
            const auto us = std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            st.x[0] = static_cast<std::uint64_t>(us);
        },
        nullptr, false, 0);

    // 1-instruction hardware FP math (zero HLT traps, compiled to x64 SSE/AVX directly).
    auto emit_fp1 = [&](const char* dsym, const char* fsym, std::uint32_t op) {
        { Arm64Emitter e; e.FpUnary(true, op, 0, 0); e.Ret(); (void)t.RegisterInlineArm64(dsym, "libm.so", e.Code()); }
        { Arm64Emitter e; e.FpUnary(false, op, 0, 0); e.Ret(); (void)t.RegisterInlineArm64(fsym, "libm.so", e.Code()); }
    };
    emit_fp1("fabs", "fabsf", 1);           // FABS
    emit_fp1("sqrt", "sqrtf", 3);           // FSQRT
    emit_fp1("ceil", "ceilf", 9);           // FRINTP
    emit_fp1("floor", "floorf", 10);        // FRINTM
    emit_fp1("trunc", "truncf", 11);        // FRINTZ
    emit_fp1("round", "roundf", 12);        // FRINTA
    emit_fp1("rint", "rintf", 14);          // FRINTX
    emit_fp1("nearbyint", "nearbyintf", 15); // FRINTI

    { Arm64Emitter e; e.Fmadd(true, 0, 0, 1, 2); e.Ret(); (void)t.RegisterInlineArm64("fma", "libm.so", e.Code()); }
    { Arm64Emitter e; e.Fmadd(false, 0, 0, 1, 2); e.Ret(); (void)t.RegisterInlineArm64("fmaf", "libm.so", e.Code()); }
    { Arm64Emitter e; e.Fminnm(true, 0, 0, 1); e.Ret(); (void)t.RegisterInlineArm64("fmin", "libm.so", e.Code()); }
    { Arm64Emitter e; e.Fminnm(false, 0, 0, 1); e.Ret(); (void)t.RegisterInlineArm64("fminf", "libm.so", e.Code()); }
    { Arm64Emitter e; e.Fmaxnm(true, 0, 0, 1); e.Ret(); (void)t.RegisterInlineArm64("fmax", "libm.so", e.Code()); }
    { Arm64Emitter e; e.Fmaxnm(false, 0, 0, 1); e.Ret(); (void)t.RegisterInlineArm64("fmaxf", "libm.so", e.Code()); }

    // copysign(d0, d1) & copysignf(s0, s1): inject sign bit of arg1 into arg0.
    {
        Arm64Emitter e;
        e.FmovXFromD(0, 0);
        e.FmovXFromD(1, 1);
        e.LsrXImm(1, 1, 63);
        e.BfiX(0, 1, 63, 1);
        e.FmovDFromX(0, 0);
        e.Ret();
        (void)t.RegisterInlineArm64("copysign", "libm.so", e.Code());
    }
    {
        Arm64Emitter e;
        e.FmovWFromS(0, 0);
        e.FmovWFromS(1, 1);
        e.LsrWImm(1, 1, 31);
        e.BfiW(0, 1, 31, 1);
        e.FmovSFromW(0, 0);
        e.Ret();
        (void)t.RegisterInlineArm64("copysignf", "libm.so", e.Code());
    }

    // fmod(d0, d1) & fmodf(s0, s1): exact IEEE-754 fast-path via FDIV + FRINTZ + FMSUB;
    // falls back to slow SVC libm thunk on NaN, Inf, zero divisor, or sign/range mismatch.
    auto emit_fmod = [&](const char* sym, bool is_double) {
        const ThunkId slow_id = t.FindThunkId(sym);
        if (slow_id == 0) return;
        Arm64Emitter e;
        Label slow;
        e.Fdiv(is_double, 2, 0, 1);
        e.FpUnary(is_double, 11, 2, 2); // FRINTZ (trunc)
        e.Fmsub(is_double, 2, 2, 1, 0); // r = x - trunc(x / y) * y
        if (is_double) {
            e.FmovXFromD(0, 0);
            e.FmovXFromD(1, 2);
            e.EorXReg(0, 0, 1);
            e.Tbnz(0, 63, slow);
        } else {
            e.FmovWFromS(0, 0);
            e.FmovWFromS(1, 2);
            e.EorWReg(0, 0, 1);
            e.Tbnz(0, 31, slow);
        }
        e.FpUnary(is_double, 1, 3, 2);  // |r|
        e.FpUnary(is_double, 1, 4, 1);  // |y|
        e.Fcmp(is_double, 3, 4);        // strictly ordered |r| < |y| => Cond::MI
        e.BCond(Cond::PL, slow);        // |r| >= |y| or unordered (NaN/Inf/0) => slow
        e.FpUnary(is_double, 0, 0, 2);  // FMOV result into d0/s0
        e.Ret();
        e.Bind(slow);
        e.SvcThunk(slow_id);
        e.Ret();
        (void)t.RegisterInlineArm64(sym, "libm.so", e.Code());
    };
    emit_fmod("fmod", true);
    emit_fmod("fmodf", false);
}

} // namespace nemc::thunk::arm64_inline
