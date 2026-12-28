// SPDX-License-Identifier: Apache-2.0
// Zero-trap 64-bit/128-bit NEON AArch64 memory operations (memcpy/memmove/memset/memcmp/memchr).
#pragma once

#include "nemc/thunk/thunk_table.hpp"
#include "thunk/arm64_inline/arm64_asm.hpp"

#include <cstdint>

namespace nemc::thunk::arm64_inline {

// Buffers < 512 B stay on the zero-trap inline AArch64 fast-path; buffers >= 512 B branch
// to dedicated host <cstring> SVC thunks for native SIMD/AVX2/ERMS throughput.
inline constexpr std::uint32_t kLargeMemHostThreshold = 512U;

inline GuestAddr EmitCopyRoutine(ThunkTable& t, const char* symbol, ThunkId host_id) {
    Arm64Emitter e;
    Label done, host_large, fwd_loop32, fwd_chk16, fwd_chk8, fwd_chk4, fwd_tail, fwd_b1;
    Label bwd, bwd_loop32, bwd_chk8, bwd_loop8, bwd_tail, bwd_b1;

    e.CbzX(2, done);
    e.CbzX(0, done);
    e.CbzX(1, done);
    e.CmpXReg(0, 1);
    e.BCond(Cond::EQ, done);
    if (host_id != 0) {
        e.CmpXImm(2, kLargeMemHostThreshold);
        e.BCond(Cond::HS, host_large);
    }
    e.SubXReg(3, 0, 1);
    e.CmpXReg(3, 2);
    e.BCond(Cond::LO, bwd);

    // Forward copy: X3=dst, X4=src, X2=n.
    e.MovX(3, 0);
    e.MovX(4, 1);
    e.CmpXImm(2, 32);
    e.BCond(Cond::LO, fwd_chk16);
    e.Bind(fwd_loop32);
    e.LdpQPost(0, 1, 4, 32);
    e.StpQPost(0, 1, 3, 32);
    e.SubXImm(2, 2, 32);
    e.CmpXImm(2, 32);
    e.BCond(Cond::HS, fwd_loop32);
    e.Bind(fwd_chk16);
    e.CmpXImm(2, 16);
    e.BCond(Cond::LO, fwd_chk8);
    e.LdrQPost(0, 4, 16);
    e.StrQPost(0, 3, 16);
    e.SubXImm(2, 2, 16);
    e.Bind(fwd_chk8);
    e.CmpXImm(2, 8);
    e.BCond(Cond::LO, fwd_chk4);
    e.LdrXPost(5, 4, 8);
    e.StrXPost(5, 3, 8);
    e.SubXImm(2, 2, 8);
    e.Bind(fwd_chk4);
    e.CmpXImm(2, 4);
    e.BCond(Cond::LO, fwd_tail);
    e.LdrWPost(5, 4, 4);
    e.StrWPost(5, 3, 4);
    e.SubXImm(2, 2, 4);
    e.Bind(fwd_tail);
    e.CbzX(2, done);
    e.Bind(fwd_b1);
    e.LdrbPost(5, 4, 1);
    e.StrbPost(5, 3, 1);
    e.SubsXImm(2, 2, 1);
    e.BCond(Cond::NE, fwd_b1);
    e.Bind(done);
    e.Ret();

    // Backward overlap-safe copy: X3=dst+n, X4=src+n, X2=n.
    e.Bind(bwd);
    e.AddXReg(3, 0, 2);
    e.AddXReg(4, 1, 2);
    e.CmpXImm(2, 32);
    e.BCond(Cond::LO, bwd_chk8);
    e.Bind(bwd_loop32);
    e.LdpQPre(0, 1, 4, -32);
    e.StpQPre(0, 1, 3, -32);
    e.SubXImm(2, 2, 32);
    e.CmpXImm(2, 32);
    e.BCond(Cond::HS, bwd_loop32);
    e.Bind(bwd_chk8);
    e.CmpXImm(2, 8);
    e.BCond(Cond::LO, bwd_tail);
    e.Bind(bwd_loop8);
    e.LdrXPre(5, 4, -8);
    e.StrXPre(5, 3, -8);
    e.SubXImm(2, 2, 8);
    e.CmpXImm(2, 8);
    e.BCond(Cond::HS, bwd_loop8);
    e.Bind(bwd_tail);
    e.CbzX(2, done);
    e.Bind(bwd_b1);
    e.LdrbPre(5, 4, -1);
    e.StrbPre(5, 3, -1);
    e.SubsXImm(2, 2, 1);
    e.BCond(Cond::NE, bwd_b1);
    e.Ret();

    if (host_id != 0) {
        e.Bind(host_large);
        e.SvcThunk(host_id);
        e.Ret();
    }
    return t.RegisterInlineArm64(symbol, "libc.so", e.Code());
}

inline void EmitMemmove(ThunkTable& t, bool enable_host_large = true) {
    const ThunkId host_memmove_id = enable_host_large ? t.FindThunkId("__nemc_host_memmove") : 0;
    const ThunkId host_memcpy_id = enable_host_large ? t.FindThunkId("__nemc_host_memcpy") : 0;
    const GuestAddr memmove_va = EmitCopyRoutine(t, "memmove", host_memmove_id);
    (void)t.RegisterInlineAlias("__memmove_chk", "libc.so", memmove_va);
    if (host_memcpy_id != 0 && host_memcpy_id != host_memmove_id) {
        const GuestAddr memcpy_va = EmitCopyRoutine(t, "memcpy", host_memcpy_id);
        (void)t.RegisterInlineAlias("__memcpy_chk", "libc.so", memcpy_va);
    } else {
        (void)t.RegisterInlineAlias("memcpy", "libc.so", memmove_va);
        (void)t.RegisterInlineAlias("__memcpy_chk", "libc.so", memmove_va);
    }
}

inline void EmitMemset(ThunkTable& t, bool enable_host_large = true) {
    const ThunkId host_id = enable_host_large ? t.FindThunkId("__nemc_host_memset") : 0;
    Arm64Emitter e;
    Label done, host_large, loop32, chk16, chk8, chk4, tail, b1;

    e.CbzX(2, done);
    e.CbzX(0, done);
    if (host_id != 0) {
        e.CmpXImm(2, kLargeMemHostThreshold);
        e.BCond(Cond::HS, host_large);
    }
    e.MovX(3, 0);
    e.UxtbW(4, 1);
    e.MovImm64Repeat16(5, 0x0101U);
    e.MulX(4, 4, 5);
    e.CmpXImm(2, 32);
    e.BCond(Cond::LO, chk16);
    e.Dup16BFromW(0, 1);
    e.Bind(loop32);
    e.StpQPost(0, 0, 3, 32);
    e.SubXImm(2, 2, 32);
    e.CmpXImm(2, 32);
    e.BCond(Cond::HS, loop32);
    e.Bind(chk16);
    e.CmpXImm(2, 16);
    e.BCond(Cond::LO, chk8);
    e.StpXPost(4, 4, 3, 16);
    e.SubXImm(2, 2, 16);
    e.Bind(chk8);
    e.CmpXImm(2, 8);
    e.BCond(Cond::LO, chk4);
    e.StrXPost(4, 3, 8);
    e.SubXImm(2, 2, 8);
    e.Bind(chk4);
    e.CmpXImm(2, 4);
    e.BCond(Cond::LO, tail);
    e.StrWPost(4, 3, 4);
    e.SubXImm(2, 2, 4);
    e.Bind(tail);
    e.CbzX(2, done);
    e.Bind(b1);
    e.StrbPost(4, 3, 1);
    e.SubsXImm(2, 2, 1);
    e.BCond(Cond::NE, b1);
    e.Bind(done);
    e.Ret();
    if (host_id != 0) {
        e.Bind(host_large);
        e.SvcThunk(host_id);
        e.Ret();
    }

    const GuestAddr va = t.RegisterInlineArm64("memset", "libc.so", e.Code());
    (void)t.RegisterInlineAlias("__memset_chk", "libc.so", va);
}

inline void EmitMemcmpAndMemchr(ThunkTable& t, bool enable_host_large = true) {
    // memcmp(x0=a, x1=b, x2=n) — < 512B inline SWAR, >= 512B host std::memcmp SVC.
    {
        const ThunkId host_id = enable_host_large ? t.FindThunkId("__nemc_host_memcmp") : 0;
        Arm64Emitter e;
        Label eq_zero, host_large, loop8, tail_chk, loop1, diff8, diff1;
        e.CbzX(2, eq_zero);
        e.CmpXReg(0, 1);
        e.BCond(Cond::EQ, eq_zero);
        e.CbzX(0, eq_zero);
        e.CbzX(1, eq_zero);
        if (host_id != 0) {
            e.CmpXImm(2, kLargeMemHostThreshold);
            e.BCond(Cond::HS, host_large);
        }
        e.CmpXImm(2, 8);
        e.BCond(Cond::LO, loop1);
        e.Bind(loop8);
        e.LdrXPost(3, 0, 8);
        e.LdrXPost(4, 1, 8);
        e.CmpXReg(3, 4);
        e.BCond(Cond::NE, diff8);
        e.SubXImm(2, 2, 8);
        e.CmpXImm(2, 8);
        e.BCond(Cond::HS, loop8);
        e.Bind(tail_chk);
        e.CbzX(2, eq_zero);
        e.Bind(loop1);
        e.LdrbPost(3, 0, 1);
        e.LdrbPost(4, 1, 1);
        e.SubsWReg(5, 3, 4);
        e.BCond(Cond::NE, diff1);
        e.SubsXImm(2, 2, 1);
        e.BCond(Cond::NE, loop1);
        e.Bind(eq_zero);
        e.MovX(0, 31);
        e.Ret();
        e.Bind(diff8);
        e.EorXReg(5, 3, 4);
        e.RbitX(5, 5);
        e.ClzX(5, 5);
        e.LsrXImm(5, 5, 3);
        e.LslXImm(5, 5, 3);
        e.LsrXReg(3, 3, 5);
        e.LsrXReg(4, 4, 5);
        e.UxtbW(3, 3);
        e.UxtbW(4, 4);
        e.SubsWReg(5, 3, 4);
        e.Bind(diff1);
        e.SxtwX(0, 5);
        e.Ret();
        if (host_id != 0) {
            e.Bind(host_large);
            e.SvcThunk(host_id);
            e.Ret();
        }
        (void)t.RegisterInlineArm64("memcmp", "libc.so", e.Code());
    }

    // memchr(x0=s, x1=c, x2=n) — SWAR 8-byte scan, strictly bounded to [s, s+n).
    {
        Arm64Emitter e;
        Label not_found, found, loop8, hit8, tail_chk, loop1;
        e.CbzX(2, not_found);
        e.CbzX(0, not_found);
        e.UxtbW(1, 1);
        e.CmpXImm(2, 8);
        e.BCond(Cond::LO, loop1);
        e.MovImm64Repeat16(3, 0x0101U);
        e.MovImm64Repeat16(4, 0x8080U);
        e.MulX(6, 1, 3);
        e.Bind(loop8);
        e.LdrXImm(5, 0, 0);
        e.EorXReg(5, 5, 6);
        e.SubXReg(7, 5, 3);
        e.BicXReg(7, 7, 5);
        e.AndXReg(7, 7, 4);
        e.CbnzX(7, hit8);
        e.AddXImm(0, 0, 8);
        e.SubXImm(2, 2, 8);
        e.CmpXImm(2, 8);
        e.BCond(Cond::HS, loop8);
        e.Bind(tail_chk);
        e.CbzX(2, not_found);
        e.Bind(loop1);
        e.LdrbImm(5, 0, 0);
        e.CmpWReg(5, 1);
        e.BCond(Cond::EQ, found);
        e.AddXImm(0, 0, 1);
        e.SubsXImm(2, 2, 1);
        e.BCond(Cond::NE, loop1);
        e.Bind(not_found);
        e.MovX(0, 31);
        e.Bind(found);
        e.Ret();
        e.Bind(hit8);
        e.RbitX(7, 7);
        e.ClzX(7, 7);
        e.AddXReg(0, 0, 7, 3);
        e.Ret();
        (void)t.RegisterInlineArm64("memchr", "libc.so", e.Code());
    }
}

inline void RegisterInlineMem(ThunkTable& t, bool enable_host_large = true) {
    EmitMemmove(t, enable_host_large);
    EmitMemset(t, enable_host_large);
    EmitMemcmpAndMemchr(t, enable_host_large);
}

} // namespace nemc::thunk::arm64_inline
