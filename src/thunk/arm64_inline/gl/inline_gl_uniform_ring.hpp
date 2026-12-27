// SPDX-License-Identifier: Apache-2.0
// Lock-free PIC ARM64 inline GL uniform command-ring producers (zero SVC until draw/program switch).
#pragma once

#include "nemc/thunk/gl_shadow_state.hpp"
#include "nemc/thunk/thunk_table.hpp"
#include "thunk/arm64_inline/arm64_asm.hpp"

#include <cstdint>

namespace nemc::thunk::arm64_inline::detail {

inline void EmitUniformRingPrelude(Arm64Emitter& e, Label& slow, Label& elide_neg) {
    e.MrsTpidrEl0(9);
    e.CbzX(9, slow);
    e.LdrXImm(9, 9, kGlShadowTlsOffset);
    e.CbzX(9, slow);
    // GLES3 spec: location == -1 is a silent no-op; elide without even consuming a ring slot.
    e.AddWImm(10, 0, 1);
    e.CbzW(10, elide_neg);
    e.LdrWImm(10, 9, static_cast<std::uint32_t>(kGlShadowOffRingCount));
    e.CmpWImm(10, kGlShadowRingCapacity);
    e.BCond(Cond::HS, slow);
    e.MovzX(12, static_cast<std::uint16_t>(sizeof(GlUniformRingEntry)));
    e.MulX(12, 10, 12);
    e.AddXImm(11, 9, static_cast<std::uint32_t>(kGlShadowOffUniformRing));
    e.AddXReg(11, 11, 12);
}

inline void EmitUniformRingCommitAndTail(Arm64Emitter& e,
                                         Label& slow,
                                         Label& elide_neg,
                                         GlUniformRingOp op,
                                         bool has_transpose_w2,
                                         bool has_count_w1,
                                         ThunkId slow_id) {
    e.MovzW(12, static_cast<std::uint16_t>(op));
    e.StrbImm(12, 11, 0);
    if (has_transpose_w2) {
        e.UxtbW(15, 2);
        e.CmpWImm(15, 0);
        e.CsetW(12, Cond::NE);
        e.StrbImm(12, 11, 1);
    } else {
        e.StrbImm(31, 11, 1);
    }
    e.StrbImm(has_count_w1 ? 1U : 31U, 11, 2);
    e.StrbImm(31, 11, 3);
    e.StrWImm(0, 11, 4);
    e.AddWImm(10, 10, 1);
    e.StrWImm(10, 9, static_cast<std::uint32_t>(kGlShadowOffRingCount));
    e.LdrXImm(13, 9, static_cast<std::uint32_t>(kGlShadowOffElidedUniformQueued));
    e.AddXImm(13, 13, 1);
    e.StrXImm(13, 9, static_cast<std::uint32_t>(kGlShadowOffElidedUniformQueued));
    e.Ret();

    e.Bind(elide_neg);
    e.LdrXImm(10, 9, static_cast<std::uint32_t>(kGlShadowOffElidedTotal));
    e.AddXImm(10, 10, 1);
    e.StrXImm(10, 9, static_cast<std::uint32_t>(kGlShadowOffElidedTotal));
    e.LdrXImm(13, 9, static_cast<std::uint32_t>(kGlShadowOffElidedUniformQueued));
    e.AddXImm(13, 13, 1);
    e.StrXImm(13, 9, static_cast<std::uint32_t>(kGlShadowOffElidedUniformQueued));
    e.Ret();

    e.Bind(slow);
    e.SvcThunk(slow_id);
    e.Ret();
}

inline void EmitInlineUniformIntRegs(ThunkTable& t, const char* sym, GlUniformRingOp op, std::uint32_t comps) {
    const ThunkId slow_id = t.FindThunkId(sym);
    if (slow_id == 0) return;
    Arm64Emitter e;
    Label slow, elide_neg;
    EmitUniformRingPrelude(e, slow, elide_neg);
    for (std::uint32_t i = 0; i < comps; ++i) e.StrWImm(1U + i, 11, 0x10U + i * 4U);
    EmitUniformRingCommitAndTail(e, slow, elide_neg, op, false, false, slow_id);
    (void)t.RegisterInlineArm64(sym, "libGLESv2.so", e.Code());
}

inline void EmitInlineUniformFloatRegs(ThunkTable& t, const char* sym, GlUniformRingOp op, std::uint32_t comps) {
    const ThunkId slow_id = t.FindThunkId(sym);
    if (slow_id == 0) return;
    Arm64Emitter e;
    Label slow, elide_neg;
    EmitUniformRingPrelude(e, slow, elide_neg);
    for (std::uint32_t i = 0; i < comps; ++i) {
        e.FmovWFromS(14, i);
        e.StrWImm(14, 11, 0x10U + i * 4U);
    }
    EmitUniformRingCommitAndTail(e, slow, elide_neg, op, false, false, slow_id);
    (void)t.RegisterInlineArm64(sym, "libGLESv2.so", e.Code());
}

inline void EmitInlineUniformVecPtr(ThunkTable& t, const char* sym, GlUniformRingOp op, std::uint32_t comps) {
    const ThunkId slow_id = t.FindThunkId(sym);
    if (slow_id == 0) return;
    Arm64Emitter e;
    Label slow, elide_neg, copy_loop;
    e.CmpWImm(1, 1);
    e.BCond(Cond::LT, slow);
    e.CmpWImm(1, 16U / comps);
    e.BCond(Cond::GT, slow);
    e.CmpXImm(2, 16, true); // reject null or bogus pointers < 0x10000
    e.BCond(Cond::LO, slow);
    EmitUniformRingPrelude(e, slow, elide_neg);
    e.MovW(13, 1); // zero-extend w1 (count in [1..16/comps]) into x13
    if (comps == 2U) {
        e.LslXImm(13, 13, 1);
    } else if (comps == 3U) {
        e.MovzX(12, 3);
        e.MulX(13, 13, 12);
    } else if (comps == 4U) {
        e.LslXImm(13, 13, 2);
    }
    e.MovX(12, 2);
    e.AddXImm(15, 11, 0x10U);
    e.Bind(copy_loop);
    e.LdrWPost(14, 12, 4);
    e.StrWPost(14, 15, 4);
    e.SubsXImm(13, 13, 1);
    e.BCond(Cond::NE, copy_loop);
    EmitUniformRingCommitAndTail(e, slow, elide_neg, op, false, true, slow_id);
    (void)t.RegisterInlineArm64(sym, "libGLESv2.so", e.Code());
}

inline void EmitInlineUniformMatPtr(ThunkTable& t, const char* sym, GlUniformRingOp op, std::uint32_t words) {
    const ThunkId slow_id = t.FindThunkId(sym);
    if (slow_id == 0) return;
    Arm64Emitter e;
    Label slow, elide_neg;
    e.CmpWImm(1, 1);
    e.BCond(Cond::NE, slow);
    e.CmpXImm(3, 16, true);
    e.BCond(Cond::LO, slow);
    EmitUniformRingPrelude(e, slow, elide_neg);
    std::uint32_t w = 0;
    for (; w + 2U <= words; w += 2U) {
        e.LdrXImm(14, 3, w * 4U);
        e.StrXImm(14, 11, 0x10U + w * 4U);
    }
    for (; w < words; ++w) {
        e.LdrWImm(14, 3, w * 4U);
        e.StrWImm(14, 11, 0x10U + w * 4U);
    }
    EmitUniformRingCommitAndTail(e, slow, elide_neg, op, true, false, slow_id);
    (void)t.RegisterInlineArm64(sym, "libGLESv2.so", e.Code());
}

inline void RegisterInlineGlUniformRing(ThunkTable& t) {
    EmitInlineUniformIntRegs(t, "glUniform1i", kGlUniformOp1i, 1);
    EmitInlineUniformIntRegs(t, "glUniform2i", kGlUniformOp2i, 2);
    EmitInlineUniformIntRegs(t, "glUniform3i", kGlUniformOp3i, 3);
    EmitInlineUniformIntRegs(t, "glUniform4i", kGlUniformOp4i, 4);
    EmitInlineUniformIntRegs(t, "glUniform1ui", kGlUniformOp1ui, 1);
    EmitInlineUniformIntRegs(t, "glUniform2ui", kGlUniformOp2ui, 2);
    EmitInlineUniformIntRegs(t, "glUniform3ui", kGlUniformOp3ui, 3);
    EmitInlineUniformIntRegs(t, "glUniform4ui", kGlUniformOp4ui, 4);
    EmitInlineUniformFloatRegs(t, "glUniform1f", kGlUniformOp1f, 1);
    EmitInlineUniformFloatRegs(t, "glUniform2f", kGlUniformOp2f, 2);
    EmitInlineUniformFloatRegs(t, "glUniform3f", kGlUniformOp3f, 3);
    EmitInlineUniformFloatRegs(t, "glUniform4f", kGlUniformOp4f, 4);
    EmitInlineUniformVecPtr(t, "glUniform1iv", kGlUniformOp1i, 1);
    EmitInlineUniformVecPtr(t, "glUniform2iv", kGlUniformOp2i, 2);
    EmitInlineUniformVecPtr(t, "glUniform3iv", kGlUniformOp3i, 3);
    EmitInlineUniformVecPtr(t, "glUniform4iv", kGlUniformOp4i, 4);
    EmitInlineUniformVecPtr(t, "glUniform1fv", kGlUniformOp1f, 1);
    EmitInlineUniformVecPtr(t, "glUniform2fv", kGlUniformOp2f, 2);
    EmitInlineUniformVecPtr(t, "glUniform3fv", kGlUniformOp3f, 3);
    EmitInlineUniformVecPtr(t, "glUniform4fv", kGlUniformOp4f, 4);
    EmitInlineUniformVecPtr(t, "glUniform1uiv", kGlUniformOp1ui, 1);
    EmitInlineUniformVecPtr(t, "glUniform2uiv", kGlUniformOp2ui, 2);
    EmitInlineUniformVecPtr(t, "glUniform3uiv", kGlUniformOp3ui, 3);
    EmitInlineUniformVecPtr(t, "glUniform4uiv", kGlUniformOp4ui, 4);
    EmitInlineUniformMatPtr(t, "glUniformMatrix2fv", kGlUniformOpMat2, 4);
    EmitInlineUniformMatPtr(t, "glUniformMatrix3fv", kGlUniformOpMat3, 9);
    EmitInlineUniformMatPtr(t, "glUniformMatrix4fv", kGlUniformOpMat4, 16);
}

} // namespace nemc::thunk::arm64_inline::detail
