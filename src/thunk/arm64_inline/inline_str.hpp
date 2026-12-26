// SPDX-License-Identifier: Apache-2.0
// Zero-trap guard-page-safe aligned 8-byte SWAR AArch64 C string routines.
#pragma once

#include "nemc/thunk/thunk_table.hpp"
#include "thunk/arm64_inline/arm64_asm.hpp"

#include <cstdint>

namespace nemc::thunk::arm64_inline {

inline void RegisterInlineStr(ThunkTable& t) {
    // strlen(x0=s) / __strlen_chk — aligned 8-byte SWAR NUL scan.
    {
        Arm64Emitter e;
        Label ret_zero, align_loop, aligned_prep, loop8, found8, done;
        e.CbzX(0, ret_zero);
        e.MovX(1, 0);
        e.Bind(align_loop);
        e.TstXImm7(1);
        e.BCond(Cond::EQ, aligned_prep);
        e.LdrbImm(2, 1, 0);
        e.CbzW(2, done);
        e.AddXImm(1, 1, 1);
        e.B(align_loop);
        e.Bind(aligned_prep);
        e.MovImm64Repeat16(3, 0x0101U);
        e.MovImm64Repeat16(4, 0x8080U);
        e.Bind(loop8);
        e.LdrXImm(2, 1, 0);
        e.SubXReg(5, 2, 3);
        e.BicXReg(5, 5, 2);
        e.AndXReg(5, 5, 4);
        e.CbnzX(5, found8);
        e.AddXImm(1, 1, 8);
        e.B(loop8);
        e.Bind(found8);
        e.RbitX(5, 5);
        e.ClzX(5, 5);
        e.AddXReg(1, 1, 5, 3);
        e.Bind(done);
        e.SubXReg(0, 1, 0);
        e.Ret();
        e.Bind(ret_zero);
        e.MovX(0, 31);
        e.Ret();
        const GuestAddr va = t.RegisterInlineArm64("strlen", "libc.so", e.Code());
        (void)t.RegisterInlineAlias("__strlen_chk", "libc.so", va);
    }

    // strnlen(x0=s, x1=maxlen) — bounded aligned 8-byte SWAR NUL scan.
    {
        Arm64Emitter e;
        Label ret_zero, align_loop, aligned_prep, loop8, found8, tail_loop, done;
        e.CbzX(0, ret_zero);
        e.CbzX(1, ret_zero);
        e.MovX(2, 0);
        e.MovX(3, 1);
        e.Bind(align_loop);
        e.CbzX(3, done);
        e.TstXImm7(2);
        e.BCond(Cond::EQ, aligned_prep);
        e.LdrbImm(4, 2, 0);
        e.CbzW(4, done);
        e.AddXImm(2, 2, 1);
        e.SubXImm(3, 3, 1);
        e.B(align_loop);
        e.Bind(aligned_prep);
        e.CmpXImm(3, 8);
        e.BCond(Cond::LO, tail_loop);
        e.MovImm64Repeat16(5, 0x0101U);
        e.MovImm64Repeat16(6, 0x8080U);
        e.Bind(loop8);
        e.LdrXImm(4, 2, 0);
        e.SubXReg(7, 4, 5);
        e.BicXReg(7, 7, 4);
        e.AndXReg(7, 7, 6);
        e.CbnzX(7, found8);
        e.AddXImm(2, 2, 8);
        e.SubXImm(3, 3, 8);
        e.CmpXImm(3, 8);
        e.BCond(Cond::HS, loop8);
        e.Bind(tail_loop);
        e.CbzX(3, done);
        e.LdrbImm(4, 2, 0);
        e.CbzW(4, done);
        e.AddXImm(2, 2, 1);
        e.SubsXImm(3, 3, 1);
        e.BCond(Cond::NE, tail_loop);
        e.B(done);
        e.Bind(found8);
        e.RbitX(7, 7);
        e.ClzX(7, 7);
        e.AddXReg(2, 2, 7, 3);
        e.Bind(done);
        e.SubXReg(0, 2, 0);
        e.Ret();
        e.Bind(ret_zero);
        e.MovX(0, 31);
        e.Ret();
        (void)t.RegisterInlineArm64("strnlen", "libc.so", e.Code());
    }

    // strcmp(x0=a, x1=b) — 8-byte SWAR fast-path when aligned, exact unsigned-byte diff on mismatch.
    {
        Arm64Emitter e;
        Label eq_zero, loop8, byte_loop, diff;
        e.CmpXReg(0, 1);
        e.BCond(Cond::EQ, eq_zero);
        e.CbzX(0, eq_zero);
        e.CbzX(1, eq_zero);
        e.OrrXReg(2, 0, 1);
        e.TstXImm7(2);
        e.BCond(Cond::NE, byte_loop);
        e.MovImm64Repeat16(4, 0x0101U);
        e.MovImm64Repeat16(5, 0x8080U);
        e.Bind(loop8);
        e.LdrXImm(2, 0, 0);
        e.LdrXImm(3, 1, 0);
        e.CmpXReg(2, 3);
        e.BCond(Cond::NE, byte_loop);
        e.SubXReg(6, 2, 4);
        e.BicXReg(6, 6, 2);
        e.TstXReg(6, 5);
        e.BCond(Cond::NE, eq_zero);
        e.AddXImm(0, 0, 8);
        e.AddXImm(1, 1, 8);
        e.B(loop8);
        e.Bind(byte_loop);
        e.LdrbPost(2, 0, 1);
        e.LdrbPost(3, 1, 1);
        e.SubsWReg(6, 2, 3);
        e.BCond(Cond::NE, diff);
        e.CbnzW(2, byte_loop);
        e.Bind(eq_zero);
        e.MovX(0, 31);
        e.Ret();
        e.Bind(diff);
        e.SxtwX(0, 6);
        e.Ret();
        (void)t.RegisterInlineArm64("strcmp", "libc.so", e.Code());
    }

    // strncmp(x0=a, x1=b, x2=n).
    {
        Arm64Emitter e;
        Label eq_zero, loop8, byte_chk, byte_loop, diff;
        e.CbzX(2, eq_zero);
        e.CmpXReg(0, 1);
        e.BCond(Cond::EQ, eq_zero);
        e.CbzX(0, eq_zero);
        e.CbzX(1, eq_zero);
        e.OrrXReg(3, 0, 1);
        e.TstXImm7(3);
        e.BCond(Cond::NE, byte_loop);
        e.CmpXImm(2, 8);
        e.BCond(Cond::LO, byte_loop);
        e.MovImm64Repeat16(5, 0x0101U);
        e.MovImm64Repeat16(6, 0x8080U);
        e.Bind(loop8);
        e.LdrXImm(3, 0, 0);
        e.LdrXImm(4, 1, 0);
        e.CmpXReg(3, 4);
        e.BCond(Cond::NE, byte_loop);
        e.SubXReg(7, 3, 5);
        e.BicXReg(7, 7, 3);
        e.TstXReg(7, 6);
        e.BCond(Cond::NE, eq_zero);
        e.AddXImm(0, 0, 8);
        e.AddXImm(1, 1, 8);
        e.SubXImm(2, 2, 8);
        e.CmpXImm(2, 8);
        e.BCond(Cond::HS, loop8);
        e.Bind(byte_chk);
        e.CbzX(2, eq_zero);
        e.Bind(byte_loop);
        e.LdrbPost(3, 0, 1);
        e.LdrbPost(4, 1, 1);
        e.SubsWReg(7, 3, 4);
        e.BCond(Cond::NE, diff);
        e.CbzW(3, eq_zero);
        e.SubsXImm(2, 2, 1);
        e.BCond(Cond::NE, byte_loop);
        e.Bind(eq_zero);
        e.MovX(0, 31);
        e.Ret();
        e.Bind(diff);
        e.SxtwX(0, 7);
        e.Ret();
        (void)t.RegisterInlineArm64("strncmp", "libc.so", e.Code());
    }

    // strcpy(x0=dst, x1=src) / __strcpy_chk & strchr(x0=s, x1=c) / __strchr_chk.
    {
        Arm64Emitter e;
        Label done, align_loop, loop8, fast8, tail;
        e.CbzX(0, done);
        e.CbzX(1, done);
        e.MovX(2, 0);
        e.Bind(align_loop);
        e.TstXImm7(1);
        e.BCond(Cond::EQ, loop8);
        e.LdrbPost(3, 1, 1);
        e.StrbPost(3, 2, 1);
        e.CbnzW(3, align_loop);
        e.Ret();
        e.Bind(loop8);
        e.MovImm64Repeat16(4, 0x0101U);
        e.MovImm64Repeat16(5, 0x8080U);
        e.Bind(fast8);
        e.LdrXImm(3, 1, 0);
        e.SubXReg(6, 3, 4);
        e.BicXReg(6, 6, 3);
        e.TstXReg(6, 5);
        e.BCond(Cond::NE, tail);
        e.StrXPost(3, 2, 8);
        e.AddXImm(1, 1, 8);
        e.B(fast8);
        e.Bind(tail);
        e.LdrbPost(3, 1, 1);
        e.StrbPost(3, 2, 1);
        e.CbnzW(3, tail);
        e.Bind(done);
        e.Ret();
        const GuestAddr va = t.RegisterInlineArm64("strcpy", "libc.so", e.Code());
        (void)t.RegisterInlineAlias("__strcpy_chk", "libc.so", va);
    }

    {
        Arm64Emitter e;
        Label ret_zero, found, align_loop, aligned_prep, loop8, tail_loop;
        e.CbzX(0, ret_zero);
        e.UxtbW(1, 1);
        e.Bind(align_loop);
        e.TstXImm7(0);
        e.BCond(Cond::EQ, aligned_prep);
        e.LdrbImm(2, 0, 0);
        e.CmpWReg(2, 1);
        e.BCond(Cond::EQ, found);
        e.CbzW(2, ret_zero);
        e.AddXImm(0, 0, 1);
        e.B(align_loop);
        e.Bind(aligned_prep);
        e.MovImm64Repeat16(3, 0x0101U);
        e.MovImm64Repeat16(4, 0x8080U);
        e.MulX(5, 1, 3);
        e.Bind(loop8);
        e.LdrXImm(2, 0, 0);
        e.SubXReg(6, 2, 3);
        e.BicXReg(6, 6, 2);
        e.EorXReg(7, 2, 5);
        e.SubXReg(8, 7, 3);
        e.BicXReg(8, 8, 7);
        e.OrrXReg(6, 6, 8);
        e.TstXReg(6, 4);
        e.BCond(Cond::NE, tail_loop);
        e.AddXImm(0, 0, 8);
        e.B(loop8);
        e.Bind(tail_loop);
        e.LdrbImm(2, 0, 0);
        e.CmpWReg(2, 1);
        e.BCond(Cond::EQ, found);
        e.CbzW(2, ret_zero);
        e.AddXImm(0, 0, 1);
        e.B(tail_loop);
        e.Bind(ret_zero);
        e.MovX(0, 31);
        e.Bind(found);
        e.Ret();
        const GuestAddr va = t.RegisterInlineArm64("strchr", "libc.so", e.Code());
        (void)t.RegisterInlineAlias("__strchr_chk", "libc.so", va);
    }
}

} // namespace nemc::thunk::arm64_inline
