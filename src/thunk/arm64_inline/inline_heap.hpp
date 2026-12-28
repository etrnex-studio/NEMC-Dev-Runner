// SPDX-License-Identifier: Apache-2.0
// Zero-trap Guest TLS small+medium bin malloc/calloc/realloc/free/posix_memalign fast-path (<=32 KiB).
// Anchored inside the 16 KiB tpidr_el0 page (heads[49] @ +0x1000, counts[49] @ +0x1200).
#pragma once

#include "nemc/thunk/thunk_table.hpp"
#include "thunk/arm64_inline/arm64_asm.hpp"

#include <cstdint>

namespace nemc::thunk::arm64_inline {

inline constexpr std::uint64_t kTlsHeapHeadsOffset     = 0x1000ULL;
inline constexpr std::uint64_t kTlsHeapCountsOffset    = 0x1200ULL;
inline constexpr std::uint32_t kTlsHeapSmallBins       = 32U; // 16..512B (16B steps)
inline constexpr std::uint32_t kTlsHeapMedTotalBins    = 46U; // + 768..4096B (256B steps)
inline constexpr std::uint32_t kTlsHeapTotalBins       = 49U; // + 8 KiB, 16 KiB, 32 KiB
inline constexpr std::uint32_t kTlsHeapSmallMaxBin     = 48U;
inline constexpr std::uint32_t kTlsHeapMedMaxBin       = 12U;
inline constexpr std::uint32_t kTlsHeapLargeMed8kMax   = 16U; // 128 KiB max
inline constexpr std::uint32_t kTlsHeapLargeMed16kMax  = 12U; // 192 KiB max
inline constexpr std::uint32_t kTlsHeapLargeMed32kMax  = 8U;  // 256 KiB max (total 4-32K <= 576 KiB/thread)

inline void EmitClassifyAllocBin(Arm64Emitter& e,
                                 std::uint32_t size_reg,
                                 std::uint32_t cls_reg,
                                 Label& check_head,
                                 Label& slow) {
    Label try_med, try_lmed, bin_8k, bin_16k;
    e.MovX(cls_reg, 31); // cls = 0 when size == 0
    e.CbzX(size_reg, check_head);
    e.SubXImm(cls_reg, size_reg, 1);
    e.CmpXImm(cls_reg, 512);
    e.BCond(Cond::HS, try_med);
    e.LsrXImm(cls_reg, cls_reg, 4);
    e.B(check_head);
    e.Bind(try_med);
    e.CmpXImm(cls_reg, 1, true); // >= 4096 -> check tight-slack 8/16/32 KiB bins
    e.BCond(Cond::HS, try_lmed);
    e.LsrXImm(cls_reg, cls_reg, 8);
    e.AddXImm(cls_reg, cls_reg, 30); // cls = 32..45
    e.B(check_head);
    e.Bind(try_lmed);
    // Tight-slack thresholds matching RoundUpLargeMedSize (units of 2 KiB via >> 11):
    //   2 (4097..6144), 4..5 (8193..12288), 8..11 (16385..24576) -> slow (slab direct, <=25% waste)
    //   3 (6145..8192) -> bin 46 (8 KiB); 6..7 (12289..16384) -> bin 47 (16 KiB);
    //   12..15 (24577..32768) -> bin 48 (32 KiB); >= 16 (>32768) -> slow.
    e.LsrXImm(cls_reg, cls_reg, 11);
    e.CmpXImm(cls_reg, 3);
    e.BCond(Cond::LO, slow);
    e.BCond(Cond::EQ, bin_8k);
    e.CmpXImm(cls_reg, 6);
    e.BCond(Cond::LO, slow);
    e.CmpXImm(cls_reg, 8);
    e.BCond(Cond::LO, bin_16k);
    e.CmpXImm(cls_reg, 12);
    e.BCond(Cond::LO, slow);
    e.CmpXImm(cls_reg, 16);
    e.BCond(Cond::HS, slow);
    e.MovzX(cls_reg, 48);
    e.B(check_head);
    e.Bind(bin_8k);
    e.MovzX(cls_reg, 46);
    e.B(check_head);
    e.Bind(bin_16k);
    e.MovzX(cls_reg, 47);
}

inline void RegisterInlineHeap(ThunkTable& t) {
    // malloc / _Znwm / _Znam: 0 atomics, 0 SVC traps on hit (<=512B + 768..4096B + 8/16/32 KiB).
    if (const ThunkId slow_id = t.FindThunkId("malloc"); slow_id != 0) {
        Arm64Emitter e;
        Label check_head, slow;
        e.MrsTpidrEl0(1);
        e.CbzX(1, slow);
        EmitClassifyAllocBin(e, 0, 2, check_head, slow);
        e.Bind(check_head);
        e.AddXImm(3, 1, 1, true); // X3 = tpidr_el0 + 0x1000 (&heads[0])
        e.LdrXRegLsl3(4, 3, 2);   // X4 = heads[cls]
        e.CbzX(4, slow);
        e.LdrXImm(5, 4, 0);       // X5 = *(uint64_t*)ptr (next)
        e.StrXRegLsl3(5, 3, 2);   // heads[cls] = next
        e.AddXImm(6, 3, 0x200U);  // X6 = tpidr_el0 + 0x1200 (&counts[0])
        e.LdrWRegLsl2(5, 6, 2);   // W5 = counts[cls]
        e.SubWImm(5, 5, 1);
        e.StrWRegLsl2(5, 6, 2);   // counts[cls] = cnt - 1
        e.LdurW(5, 4, -28);       // hdr->flags
        e.AndWClearBit1(5, 5);    // clear kFlagCached (bit 1)
        e.SturW(5, 4, -28);
        e.MovX(0, 4);
        e.Ret();
        e.Bind(slow);
        e.SvcThunk(slow_id);
        e.Ret();
        const GuestAddr va = t.RegisterInlineArm64("malloc", "libc.so", e.Code());
        for (const char* alias : {"_Znwm", "_Znam"}) (void)t.RegisterInlineAlias(alias, "libc++_shared.so", va);
    }

    // calloc(X0 = nmemb, X1 = size): zero-trap TLS pop + 16B zero-fill for total <= 4096B.
    if (const ThunkId slow_id = t.FindThunkId("calloc"); slow_id != 0) {
        Arm64Emitter e;
        Label try_med, check_head, zero_loop, slow;
        e.CmpXImm(0, 1, true);    // reject nmemb > 4096 (overflow-free mul)
        e.BCond(Cond::HI, slow);
        e.CmpXImm(1, 1, true);    // reject size > 4096
        e.BCond(Cond::HI, slow);
        e.MulX(2, 0, 1);          // X2 = total bytes
        e.CmpXImm(2, 1, true);    // total > 4096 -> slow
        e.BCond(Cond::HI, slow);
        e.MrsTpidrEl0(3);
        e.CbzX(3, slow);
        e.MovX(4, 31);            // cls = 0 when total == 0
        e.CbzX(2, check_head);
        e.SubXImm(4, 2, 1);
        e.CmpXImm(4, 512);
        e.BCond(Cond::HS, try_med);
        e.LsrXImm(4, 4, 4);
        e.B(check_head);
        e.Bind(try_med);
        e.LsrXImm(4, 4, 8);
        e.AddXImm(4, 4, 30);
        e.CmpXImm(4, kTlsHeapMedTotalBins);
        e.BCond(Cond::HS, slow);
        e.Bind(check_head);
        e.AddXImm(5, 3, 1, true); // X5 = &heads[0]
        e.LdrXRegLsl3(6, 5, 4);   // X6 = ptr
        e.CbzX(6, slow);
        e.LdrXImm(7, 6, 0);
        e.StrXRegLsl3(7, 5, 4);
        e.AddXImm(8, 5, 0x200U);  // X8 = &counts[0]
        e.LdrWRegLsl2(7, 8, 4);
        e.SubWImm(7, 7, 1);
        e.StrWRegLsl2(7, 8, 4);
        e.LdurW(7, 6, -28);
        e.AndWClearBit1(7, 7);
        e.SturW(7, 6, -28);
        e.LdurX(7, 6, -24);       // X7 = hdr->size (always non-zero 16B multiple)
        e.MovX(8, 6);
        e.Bind(zero_loop);
        e.StpXPost(31, 31, 8, 16);
        e.SubsXImm(7, 7, 16);
        e.BCond(Cond::HI, zero_loop);
        e.MovX(0, 6);
        e.Ret();
        e.Bind(slow);
        e.SvcThunk(slow_id);
        e.Ret();
        (void)t.RegisterInlineArm64("calloc", "libc.so", e.Code());
    }

    // realloc(X0 = ptr, X1 = new_size): zero-trap in-place fit for small/medium blocks (hdr->size >= new_size).
    if (const ThunkId slow_id = t.FindThunkId("realloc"); slow_id != 0) {
        Arm64Emitter e;
        Label slow;
        e.CbzX(0, slow);
        e.CbzX(1, slow);
        e.CmpXImm(0, 16, true);   // reject bogus tiny pointers < 0x10000
        e.BCond(Cond::LO, slow);
        e.TstXImm15(0);           // must be 16-byte aligned
        e.BCond(Cond::NE, slow);
        e.LdurW(2, 0, -32);       // hdr->magic
        e.MovzW(3, 0x4D43U, 0);
        e.MovkW(3, 0x4E45U, 1);   // 0x4E454D43
        e.CmpWReg(2, 3);
        e.BCond(Cond::NE, slow);
        e.LdurW(2, 0, -28);       // hdr->flags
        e.TstWImm7(2);            // reject kFlagFree(1) | kFlagCached(2) | kFlagLarge(4)
        e.BCond(Cond::NE, slow);
        e.LdurX(3, 0, -24);       // hdr->size
        e.CmpXReg(3, 1);
        e.BCond(Cond::LO, slow);  // need expansion -> slow
        e.Ret();                  // fits in-place; X0 is already ptr!
        e.Bind(slow);
        e.SvcThunk(slow_id);
        e.Ret();
        (void)t.RegisterInlineArm64("realloc", "libc.so", e.Code());
    }

    // free / _ZdlPv / _ZdaPv / _ZdlPvm / _ZdaPvm: 0 SVC traps on hit (<=512B + 768..4096B + 8/16/32 KiB).
    if (const ThunkId slow_id = t.FindThunkId("free"); slow_id != 0) {
        Arm64Emitter e;
        Label try_med, try_lmed, try_16k, try_32k, check_cap, done, slow_clrex, slow;
        e.CbzX(0, done);
        e.CmpXImm(0, 16, true);   // reject tiny bogus pointers < 0x10000
        e.BCond(Cond::LO, slow);
        e.TstXImm15(0);           // must be 16-byte aligned
        e.BCond(Cond::NE, slow);
        e.MrsTpidrEl0(1);
        e.CbzX(1, slow);
        e.LdurW(2, 0, -32);       // hdr->magic
        e.MovzW(3, 0x4D43U, 0);
        e.MovkW(3, 0x4E45U, 1);   // 0x4E454D43
        e.CmpWReg(2, 3);
        e.BCond(Cond::NE, slow);
        e.LdurW(2, 0, -28);       // hdr->flags
        e.TstWImm7(2);            // reject kFlagFree(1) | kFlagCached(2) | kFlagLarge(4)
        e.BCond(Cond::NE, slow);
        e.LdurX(3, 0, -24);       // hdr->size
        e.CbzX(3, slow);
        e.TstXImm15(3);
        e.BCond(Cond::NE, slow);
        e.SubXImm(4, 3, 1);
        e.CmpXImm(4, 512);
        e.BCond(Cond::HS, try_med);
        e.LsrXImm(4, 4, 4);       // cls = 0..31
        e.MovzW(9, static_cast<std::uint16_t>(kTlsHeapSmallMaxBin));
        e.B(check_cap);
        e.Bind(try_med);
        e.CmpXImm(3, 1, true);    // > 4096 -> check exact 8/16/32 KiB
        e.BCond(Cond::HI, try_lmed);
        e.TstXImm255(3);          // medium blocks must be exact 256B multiples (768..4096)
        e.BCond(Cond::NE, slow);
        e.LsrXImm(4, 4, 8);
        e.AddXImm(4, 4, 30);      // cls = 32..45
        e.MovzW(9, static_cast<std::uint16_t>(kTlsHeapMedMaxBin));
        e.B(check_cap);
        e.Bind(try_lmed);
        e.CmpXImm(3, 2, true);    // exact 8192 B
        e.BCond(Cond::NE, try_16k);
        e.MovzX(4, 46);
        e.MovzW(9, static_cast<std::uint16_t>(kTlsHeapLargeMed8kMax));
        e.B(check_cap);
        e.Bind(try_16k);
        e.CmpXImm(3, 4, true);    // exact 16384 B
        e.BCond(Cond::NE, try_32k);
        e.MovzX(4, 47);
        e.MovzW(9, static_cast<std::uint16_t>(kTlsHeapLargeMed16kMax));
        e.B(check_cap);
        e.Bind(try_32k);
        e.CmpXImm(3, 8, true);    // exact 32768 B
        e.BCond(Cond::NE, slow);
        e.MovzX(4, 48);
        e.MovzW(9, static_cast<std::uint16_t>(kTlsHeapLargeMed32kMax));
        e.Bind(check_cap);
        e.AddXImm(7, 1, 1, true); // X7 = tpidr_el0 + 0x1000 (&heads[0])
        e.AddXImm(6, 7, 0x200U);  // X6 = tpidr_el0 + 0x1200 (&counts[0])
        e.LdrWRegLsl2(5, 6, 4);   // W5 = counts[cls]
        e.CmpWReg(5, 9);
        e.BCond(Cond::HS, slow);
        // Atomically claim kFlagCached via ldaxr/stlxr; fall back to slow path on contention/double-free.
        e.SubXImm(10, 0, 28);     // X10 = &hdr->flags (4-byte aligned)
        e.LdaxrW(2, 10);
        e.TstWImm7(2);            // re-check kFlagFree | kFlagCached | kFlagLarge
        e.BCond(Cond::NE, slow_clrex);
        e.OrrWBit1(11, 2);        // set kFlagCached (bit 1)
        e.StlxrW(12, 11, 10);
        e.CbnzW(12, slow);
        e.LdrXRegLsl3(8, 7, 4);   // old_head = heads[cls]
        e.StrXImm(8, 0, 0);       // *(uint64_t*)ptr = old_head
        e.StrXRegLsl3(0, 7, 4);   // heads[cls] = ptr
        e.AddWImm(5, 5, 1);
        e.StrWRegLsl2(5, 6, 4);   // counts[cls] = cnt + 1
        e.Bind(done);
        e.MovX(0, 31);
        e.Ret();
        e.Bind(slow_clrex);
        e.Clrex();
        e.Bind(slow);
        e.SvcThunk(slow_id);
        e.Ret();
        const GuestAddr va = t.RegisterInlineArm64("free", "libc.so", e.Code());
        for (const char* alias : {"_ZdlPv", "_ZdaPv", "_ZdlPvm", "_ZdaPvm"}) (void)t.RegisterInlineAlias(alias, "libc++_shared.so", va);
    }

    // posix_memalign(x0=memptr, x1=align, x2=size): zero-trap fast-path for align in {8,16}, size <= 32 KiB.
    if (const ThunkId slow_id = t.FindThunkId("posix_memalign"); slow_id != 0) {
        Arm64Emitter e;
        Label align_ok, check_head, slow;
        e.CbzX(0, slow);
        e.CmpXImm(1, 16);
        e.BCond(Cond::EQ, align_ok);
        e.CmpXImm(1, 8);
        e.BCond(Cond::NE, slow);
        e.Bind(align_ok);
        e.MrsTpidrEl0(3);
        e.CbzX(3, slow);
        EmitClassifyAllocBin(e, 2, 4, check_head, slow);
        e.Bind(check_head);
        e.AddXImm(5, 3, 1, true); // X5 = &heads[0]
        e.LdrXRegLsl3(6, 5, 4);   // X6 = heads[cls]
        e.CbzX(6, slow);
        e.LdrXImm(7, 6, 0);
        e.StrXRegLsl3(7, 5, 4);
        e.AddXImm(8, 5, 0x200U);  // X8 = &counts[0]
        e.LdrWRegLsl2(7, 8, 4);
        e.SubWImm(7, 7, 1);
        e.StrWRegLsl2(7, 8, 4);
        e.LdurW(7, 6, -28);
        e.AndWClearBit1(7, 7);
        e.SturW(7, 6, -28);
        e.StrXImm(6, 0, 0);
        e.MovX(0, 31);
        e.Ret();
        e.Bind(slow);
        e.SvcThunk(slow_id);
        e.Ret();
        (void)t.RegisterInlineArm64("posix_memalign", "libc.so", e.Code());
    }

    // strdup(X0 = src): zero-trap SWAR strlen + Guest TLS magazine pop + 8B copy (<=4 KiB).
    if (const ThunkId slow_id = t.FindThunkId("strdup"); slow_id != 0) {
        Arm64Emitter e;
        Label align_loop, aligned_prep, loop8, found8, len_done;
        Label try_med, check_head, copy8, copy1_chk, copy1, copy_done, slow;
        e.CmpXImm(0, 16, true);   // reject NULL and bogus pointers < 0x10000
        e.BCond(Cond::LO, slow);
        e.MrsTpidrEl0(1);
        e.CbzX(1, slow);
        // Step 1: guard-page-safe aligned 8-byte SWAR NUL scan (X0 remains src).
        e.MovX(2, 0);
        e.Bind(align_loop);
        e.TstXImm7(2);
        e.BCond(Cond::EQ, aligned_prep);
        e.LdrbImm(3, 2, 0);
        e.CbzW(3, len_done);
        e.AddXImm(2, 2, 1);
        e.B(align_loop);
        e.Bind(aligned_prep);
        e.MovImm64Repeat16(4, 0x0101U);
        e.MovImm64Repeat16(5, 0x8080U);
        e.Bind(loop8);
        e.LdrXImm(3, 2, 0);
        e.SubXReg(6, 3, 4);
        e.BicXReg(6, 6, 3);
        e.AndXReg(6, 6, 5);
        e.CbnzX(6, found8);
        e.AddXImm(2, 2, 8);
        e.B(loop8);
        e.Bind(found8);
        e.RbitX(6, 6);
        e.ClzX(6, 6);
        e.AddXReg(2, 2, 6, 3);
        e.Bind(len_done);
        e.SubXReg(7, 2, 0);       // X7 = len == (len + 1) - 1
        e.AddXImm(8, 7, 1);       // X8 = total = len + 1
        // Step 2: pop total-byte bin from Guest TLS magazine (small <=512B + medium <=4096B).
        e.CmpXImm(7, 512);
        e.BCond(Cond::HS, try_med);
        e.LsrXImm(2, 7, 4);       // cls = 0..31
        e.B(check_head);
        e.Bind(try_med);
        e.LsrXImm(2, 7, 8);
        e.AddXImm(2, 2, 30);      // cls = 32..45
        e.CmpXImm(2, kTlsHeapMedTotalBins);
        e.BCond(Cond::HS, slow);
        e.Bind(check_head);
        e.AddXImm(3, 1, 1, true); // X3 = tpidr_el0 + 0x1000 (&heads[0])
        e.LdrXRegLsl3(4, 3, 2);   // X4 = heads[cls]
        e.CbzX(4, slow);
        e.LdrXImm(5, 4, 0);       // X5 = next
        e.StrXRegLsl3(5, 3, 2);   // heads[cls] = next
        e.AddXImm(6, 3, 0x200U);  // X6 = tpidr_el0 + 0x1200 (&counts[0])
        e.LdrWRegLsl2(5, 6, 2);   // W5 = counts[cls]
        e.SubWImm(5, 5, 1);
        e.StrWRegLsl2(5, 6, 2);   // counts[cls] = cnt - 1
        e.LdurW(5, 4, -28);       // hdr->flags
        e.AndWClearBit1(5, 5);    // clear kFlagCached (bit 1)
        e.SturW(5, 4, -28);
        // Step 3: copy len + 1 bytes inline and return dst (X4).
        e.MovX(9, 4);
        e.MovX(10, 0);
        e.CmpXImm(8, 8);
        e.BCond(Cond::LO, copy1_chk);
        e.Bind(copy8);
        e.LdrXPost(11, 10, 8);
        e.StrXPost(11, 9, 8);
        e.SubXImm(8, 8, 8);
        e.CmpXImm(8, 8);
        e.BCond(Cond::HS, copy8);
        e.Bind(copy1_chk);
        e.CbzX(8, copy_done);
        e.Bind(copy1);
        e.LdrbPost(11, 10, 1);
        e.StrbPost(11, 9, 1);
        e.SubsXImm(8, 8, 1);
        e.BCond(Cond::NE, copy1);
        e.Bind(copy_done);
        e.MovX(0, 4);
        e.Ret();
        e.Bind(slow);
        e.SvcThunk(slow_id);
        e.Ret();
        (void)t.RegisterInlineArm64("strdup", "libc.so", e.Code());
    }
}

} // namespace nemc::thunk::arm64_inline
