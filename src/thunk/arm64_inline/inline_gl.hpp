// SPDX-License-Identifier: Apache-2.0
// Position-independent ARM64 inline GL state-shadow elision & uniform ring via tpidr_el0 + 0x180.
#pragma once

#include "nemc/thunk/gl_shadow_state.hpp"
#include "nemc/thunk/thunk_table.hpp"
#include "thunk/arm64_inline/arm64_asm.hpp"
#include "thunk/arm64_inline/gl/inline_gl_uniform_ring.hpp"

#include <array>
#include <cstdint>
#include <utility>

namespace nemc::thunk::arm64_inline {

namespace detail {

inline void EmitLoadGlShadow(Arm64Emitter& e, Label& slow) {
    e.MrsTpidrEl0(9);
    e.CbzX(9, slow);
    e.LdrXImm(9, 9, kGlShadowTlsOffset);
    e.CbzX(9, slow);
}

inline void EmitGlElideRet(Arm64Emitter& e, std::size_t specific_counter_off) {
    e.LdrXImm(10, 9, static_cast<std::uint32_t>(kGlShadowOffElidedTotal));
    e.AddXImm(10, 10, 1);
    e.StrXImm(10, 9, static_cast<std::uint32_t>(kGlShadowOffElidedTotal));
    e.LdrXImm(11, 9, static_cast<std::uint32_t>(specific_counter_off));
    e.AddXImm(11, 11, 1);
    e.StrXImm(11, 9, static_cast<std::uint32_t>(specific_counter_off));
    e.Ret();
}

inline void EmitGlSlowTail(Arm64Emitter& e, Label& slow, ThunkId slow_id) {
    e.Bind(slow);
    e.SvcThunk(slow_id);
    e.Ret();
}

inline void EmitGlSingleU32(ThunkTable& t, const char* sym, std::uint32_t valid_bit,
                            std::size_t field_off, std::size_t counter_off) {
    const ThunkId slow_id = t.FindThunkId(sym);
    if (slow_id == 0) return;
    Arm64Emitter e;
    Label slow;
    EmitLoadGlShadow(e, slow);
    e.LdrWImm(10, 9, static_cast<std::uint32_t>(kGlShadowOffValidFlags));
    e.Tbz(10, valid_bit, slow);
    e.LdrWImm(11, 9, static_cast<std::uint32_t>(field_off));
    e.CmpWReg(11, 0);
    e.BCond(Cond::NE, slow);
    EmitGlElideRet(e, counter_off);
    EmitGlSlowTail(e, slow, slow_id);
    (void)t.RegisterInlineArm64(sym, "libGLESv2.so", e.Code());
}

inline void EmitGlViewportOrScissor(ThunkTable& t, const char* sym, std::uint32_t valid_bit,
                                    std::size_t rect_off, std::size_t counter_off) {
    const ThunkId slow_id = t.FindThunkId(sym);
    if (slow_id == 0) return;
    Arm64Emitter e;
    Label slow;
    EmitLoadGlShadow(e, slow);
    e.LdrWImm(10, 9, static_cast<std::uint32_t>(kGlShadowOffViewportDirty));
    e.CbnzW(10, slow);
    e.LdrWImm(10, 9, static_cast<std::uint32_t>(kGlShadowOffValidFlags));
    e.Tbz(10, valid_bit, slow);
    for (std::uint32_t i = 0; i < 4U; ++i) {
        e.LdrWImm(11, 9, static_cast<std::uint32_t>(rect_off + i * 4U));
        e.CmpWReg(11, i);
        e.BCond(Cond::NE, slow);
    }
    EmitGlElideRet(e, counter_off);
    EmitGlSlowTail(e, slow, slow_id);
    (void)t.RegisterInlineArm64(sym, "libGLESv2.so", e.Code());
}

inline void EmitGlEnableOrDisable(ThunkTable& t, const char* sym, bool want_enabled) {
    const ThunkId slow_id = t.FindThunkId(sym);
    if (slow_id == 0) return;
    static constexpr std::array<std::pair<std::uint16_t, std::uint16_t>, 11> kCapTable = {{
        {0x0BE2U, static_cast<std::uint16_t>(kGlShadowCapBlendBit)},
        {0x0B44U, static_cast<std::uint16_t>(kGlShadowCapCullFaceBit)},
        {0x0B71U, static_cast<std::uint16_t>(kGlShadowCapDepthTestBit)},
        {0x0C11U, static_cast<std::uint16_t>(kGlShadowCapScissorTestBit)},
        {0x0B90U, static_cast<std::uint16_t>(kGlShadowCapStencilTestBit)},
        {0x0BD0U, static_cast<std::uint16_t>(kGlShadowCapDitherBit)},
        {0x8037U, static_cast<std::uint16_t>(kGlShadowCapPolyOffsetFillBit)},
        {0x809EU, static_cast<std::uint16_t>(kGlShadowCapSampleAlphaCovBit)},
        {0x80A0U, static_cast<std::uint16_t>(kGlShadowCapSampleCovBit)},
        {0x8C89U, static_cast<std::uint16_t>(kGlShadowCapRasterDiscardBit)},
        {0x8D69U, static_cast<std::uint16_t>(kGlShadowCapPrimRestartBit)},
    }};
    Arm64Emitter e;
    Label slow, check_bits;
    std::array<Label, 11> hit_labels{};
    EmitLoadGlShadow(e, slow);
    for (std::size_t i = 0; i < kCapTable.size(); ++i) {
        e.MovzW(11, kCapTable[i].first);
        e.CmpWReg(0, 11);
        e.BCond(Cond::EQ, hit_labels[i]);
    }
    e.B(slow);
    for (std::size_t i = 0; i < kCapTable.size(); ++i) {
        e.Bind(hit_labels[i]);
        e.MovzX(10, kCapTable[i].second);
        if (i + 1U < kCapTable.size()) e.B(check_bits);
    }
    e.Bind(check_bits);
    e.LdrXImm(11, 9, static_cast<std::uint32_t>(kGlShadowOffCapBitsValid));
    e.LsrXReg(11, 11, 10);
    e.Tbz(11, 0, slow);
    e.LdrXImm(12, 9, static_cast<std::uint32_t>(kGlShadowOffCapBitsState));
    e.LsrXReg(12, 12, 10);
    if (want_enabled) e.Tbz(12, 0, slow); else e.Tbnz(12, 0, slow);
    EmitGlElideRet(e, kGlShadowOffElidedEnableDisable);
    EmitGlSlowTail(e, slow, slow_id);
    (void)t.RegisterInlineArm64(sym, "libGLESv2.so", e.Code());
}

inline void EmitGlAttribEnableOrDisable(ThunkTable& t, const char* sym, bool want_enabled) {
    const ThunkId slow_id = t.FindThunkId(sym);
    if (slow_id == 0) return;
    Arm64Emitter e;
    Label slow;
    EmitLoadGlShadow(e, slow);
    e.CmpWImm(0, kGlShadowMaxAttribs);
    e.BCond(Cond::HS, slow);
    e.LdrWImm(10, 9, static_cast<std::uint32_t>(kGlShadowOffAttribEnableValid));
    e.LsrWReg(10, 10, 0);
    e.Tbz(10, 0, slow);
    e.LdrWImm(11, 9, static_cast<std::uint32_t>(kGlShadowOffAttribEnableState));
    e.LsrWReg(11, 11, 0);
    if (want_enabled) e.Tbz(11, 0, slow); else e.Tbnz(11, 0, slow);
    EmitGlElideRet(e, kGlShadowOffElidedAttrib);
    EmitGlSlowTail(e, slow, slow_id);
    (void)t.RegisterInlineArm64(sym, "libGLESv2.so", e.Code());
}

inline void RegisterInlineGlRasterAndAttribs(ThunkTable& t) {
    // glBlendFunc(s, d) / glBlendFuncSeparate(sr, dr, sa, da)
    if (const ThunkId slow_id = t.FindThunkId("glBlendFunc"); slow_id != 0) {
        Arm64Emitter e;
        Label slow;
        EmitLoadGlShadow(e, slow);
        e.LdrWImm(10, 9, static_cast<std::uint32_t>(kGlShadowOffValidFlags));
        e.Tbz(10, 6, slow);
        for (std::uint32_t i = 0; i < 4U; ++i) {
            e.LdrWImm(11, 9, static_cast<std::uint32_t>(kGlShadowOffBlendFunc + i * 4U));
            e.CmpWReg(11, i & 1U);
            e.BCond(Cond::NE, slow);
        }
        EmitGlElideRet(e, kGlShadowOffElidedRaster);
        EmitGlSlowTail(e, slow, slow_id);
        (void)t.RegisterInlineArm64("glBlendFunc", "libGLESv2.so", e.Code());
    }
    if (const ThunkId slow_id = t.FindThunkId("glBlendFuncSeparate"); slow_id != 0) {
        Arm64Emitter e;
        Label slow;
        EmitLoadGlShadow(e, slow);
        e.LdrWImm(10, 9, static_cast<std::uint32_t>(kGlShadowOffValidFlags));
        e.Tbz(10, 6, slow);
        for (std::uint32_t i = 0; i < 4U; ++i) {
            e.LdrWImm(11, 9, static_cast<std::uint32_t>(kGlShadowOffBlendFunc + i * 4U));
            e.CmpWReg(11, i);
            e.BCond(Cond::NE, slow);
        }
        EmitGlElideRet(e, kGlShadowOffElidedRaster);
        EmitGlSlowTail(e, slow, slow_id);
        (void)t.RegisterInlineArm64("glBlendFuncSeparate", "libGLESv2.so", e.Code());
    }
    // glBlendEquation(m) / glBlendEquationSeparate(mr, ma)
    if (const ThunkId slow_id = t.FindThunkId("glBlendEquation"); slow_id != 0) {
        Arm64Emitter e;
        Label slow;
        EmitLoadGlShadow(e, slow);
        e.LdrWImm(10, 9, static_cast<std::uint32_t>(kGlShadowOffValidFlags));
        e.Tbz(10, 7, slow);
        e.LdrWImm(11, 9, static_cast<std::uint32_t>(kGlShadowOffBlendEq));
        e.CmpWReg(11, 0);
        e.BCond(Cond::NE, slow);
        e.LdrWImm(11, 9, static_cast<std::uint32_t>(kGlShadowOffBlendEq + 4U));
        e.CmpWReg(11, 0);
        e.BCond(Cond::NE, slow);
        EmitGlElideRet(e, kGlShadowOffElidedRaster);
        EmitGlSlowTail(e, slow, slow_id);
        (void)t.RegisterInlineArm64("glBlendEquation", "libGLESv2.so", e.Code());
    }
    if (const ThunkId slow_id = t.FindThunkId("glBlendEquationSeparate"); slow_id != 0) {
        Arm64Emitter e;
        Label slow;
        EmitLoadGlShadow(e, slow);
        e.LdrWImm(10, 9, static_cast<std::uint32_t>(kGlShadowOffValidFlags));
        e.Tbz(10, 7, slow);
        e.LdrWImm(11, 9, static_cast<std::uint32_t>(kGlShadowOffBlendEq));
        e.CmpWReg(11, 0);
        e.BCond(Cond::NE, slow);
        e.LdrWImm(11, 9, static_cast<std::uint32_t>(kGlShadowOffBlendEq + 4U));
        e.CmpWReg(11, 1);
        e.BCond(Cond::NE, slow);
        EmitGlElideRet(e, kGlShadowOffElidedRaster);
        EmitGlSlowTail(e, slow, slow_id);
        (void)t.RegisterInlineArm64("glBlendEquationSeparate", "libGLESv2.so", e.Code());
    }
    // glDepthMask(flag) & glColorMask(r, g, b, a)
    if (const ThunkId slow_id = t.FindThunkId("glDepthMask"); slow_id != 0) {
        Arm64Emitter e;
        Label slow;
        EmitLoadGlShadow(e, slow);
        e.LdrWImm(10, 9, static_cast<std::uint32_t>(kGlShadowOffValidFlags));
        e.Tbz(10, 8, slow);
        e.UxtbW(15, 0);
        e.CmpWImm(15, 0);
        e.CsetW(11, Cond::NE);
        e.LdrWImm(12, 9, static_cast<std::uint32_t>(kGlShadowOffDepthMask));
        e.CmpWReg(11, 12);
        e.BCond(Cond::NE, slow);
        EmitGlElideRet(e, kGlShadowOffElidedRaster);
        EmitGlSlowTail(e, slow, slow_id);
        (void)t.RegisterInlineArm64("glDepthMask", "libGLESv2.so", e.Code());
    }
    if (const ThunkId slow_id = t.FindThunkId("glColorMask"); slow_id != 0) {
        Arm64Emitter e;
        Label slow;
        EmitLoadGlShadow(e, slow);
        e.LdrWImm(10, 9, static_cast<std::uint32_t>(kGlShadowOffValidFlags));
        e.Tbz(10, 10, slow);
        e.UxtbW(15, 0); e.CmpWImm(15, 0); e.CsetW(11, Cond::NE);
        e.UxtbW(15, 1); e.CmpWImm(15, 0); e.CsetW(12, Cond::NE); e.OrrWReg(11, 11, 12, 1);
        e.UxtbW(15, 2); e.CmpWImm(15, 0); e.CsetW(12, Cond::NE); e.OrrWReg(11, 11, 12, 2);
        e.UxtbW(15, 3); e.CmpWImm(15, 0); e.CsetW(12, Cond::NE); e.OrrWReg(11, 11, 12, 3);
        e.LdrWImm(12, 9, static_cast<std::uint32_t>(kGlShadowOffColorMask));
        e.CmpWReg(11, 12);
        e.BCond(Cond::NE, slow);
        EmitGlElideRet(e, kGlShadowOffElidedRaster);
        EmitGlSlowTail(e, slow, slow_id);
        (void)t.RegisterInlineArm64("glColorMask", "libGLESv2.so", e.Code());
    }
    EmitGlSingleU32(t, "glDepthFunc", 9U, kGlShadowOffDepthFunc, kGlShadowOffElidedRaster);
    EmitGlSingleU32(t, "glCullFace", 11U, kGlShadowOffCullFace, kGlShadowOffElidedRaster);
    EmitGlSingleU32(t, "glFrontFace", 12U, kGlShadowOffFrontFace, kGlShadowOffElidedRaster);

    EmitGlAttribEnableOrDisable(t, "glEnableVertexAttribArray", true);
    EmitGlAttribEnableOrDisable(t, "glDisableVertexAttribArray", false);

    // glVertexAttribPointer(W0=idx, W1=size, W2=type, W3=norm, W4=stride, X5=ptr)
    if (const ThunkId slow_id = t.FindThunkId("glVertexAttribPointer"); slow_id != 0) {
        Arm64Emitter e;
        Label slow;
        EmitLoadGlShadow(e, slow);
        e.CmpWImm(0, kGlShadowMaxAttribs);
        e.BCond(Cond::HS, slow);
        e.LdrWImm(10, 9, static_cast<std::uint32_t>(kGlShadowOffValidFlags));
        e.Tbz(10, 1, slow); // require known bound GL_ARRAY_BUFFER
        e.LdrWImm(11, 9, static_cast<std::uint32_t>(kGlShadowOffBoundArrayBuf));
        e.CbzW(11, slow);   // never elide client-side vertex pointers
        e.LdrWImm(10, 9, static_cast<std::uint32_t>(kGlShadowOffAttribPtrValid));
        e.LsrWReg(10, 10, 0);
        e.Tbz(10, 0, slow);
        e.MovW(13, 0);
        e.LslXImm(13, 13, 5);
        e.AddXImm(12, 9, static_cast<std::uint32_t>(kGlShadowOffAttribPtrs));
        e.AddXReg(12, 12, 13);
        e.LdrWImm(14, 12, 0x00); e.CmpWReg(14, 11); e.BCond(Cond::NE, slow);
        e.LdrWImm(14, 12, 0x04); e.CmpWReg(14, 1);  e.BCond(Cond::NE, slow);
        e.LdrWImm(14, 12, 0x08); e.CmpWReg(14, 2);  e.BCond(Cond::NE, slow);
        e.UxtbW(15, 3); e.CmpWImm(15, 0); e.CsetW(15, Cond::NE);
        e.LdrWImm(14, 12, 0x0C); e.CmpWReg(14, 15); e.BCond(Cond::NE, slow);
        e.LdrWImm(14, 12, 0x10); e.CmpWReg(14, 4);  e.BCond(Cond::NE, slow);
        e.LdrXImm(14, 12, 0x18); e.CmpXReg(14, 5);  e.BCond(Cond::NE, slow);
        EmitGlElideRet(e, kGlShadowOffElidedAttrib);
        EmitGlSlowTail(e, slow, slow_id);
        (void)t.RegisterInlineArm64("glVertexAttribPointer", "libGLESv2.so", e.Code());
    }
    // glVertexAttribDivisor(W0=idx, W1=divisor)
    if (const ThunkId slow_id = t.FindThunkId("glVertexAttribDivisor"); slow_id != 0) {
        Arm64Emitter e;
        Label slow;
        EmitLoadGlShadow(e, slow);
        e.CmpWImm(0, kGlShadowMaxAttribs);
        e.BCond(Cond::HS, slow);
        e.LdrWImm(10, 9, static_cast<std::uint32_t>(kGlShadowOffAttribDivisorValid));
        e.LsrWReg(10, 10, 0);
        e.Tbz(10, 0, slow);
        e.MovW(13, 0);
        e.LslXImm(13, 13, 5);
        e.AddXImm(12, 9, static_cast<std::uint32_t>(kGlShadowOffAttribPtrs));
        e.AddXReg(12, 12, 13);
        e.LdrWImm(14, 12, 0x14);
        e.CmpWReg(14, 1);
        e.BCond(Cond::NE, slow);
        EmitGlElideRet(e, kGlShadowOffElidedAttrib);
        EmitGlSlowTail(e, slow, slow_id);
        (void)t.RegisterInlineArm64("glVertexAttribDivisor", "libGLESv2.so", e.Code());
    }
}

} // namespace detail

inline void RegisterInlineGl(ThunkTable& t) {
    detail::EmitGlSingleU32(t, "glActiveTexture", 0U, kGlShadowOffActiveTexEnum, kGlShadowOffElidedActiveTex);
    detail::EmitGlSingleU32(t, "glUseProgram", 3U, kGlShadowOffCurrentProgram, kGlShadowOffElidedUseProgram);
    detail::EmitGlSingleU32(t, "glBindVertexArray", 14U, kGlShadowOffBoundVao, kGlShadowOffElidedFboVao);
    detail::EmitGlSingleU32(t, "glBindVertexArrayOES", 14U, kGlShadowOffBoundVao, kGlShadowOffElidedFboVao);

    // glBindTexture(W0 = target, W1 = texture)
    if (const ThunkId slow_id = t.FindThunkId("glBindTexture"); slow_id != 0) {
        Arm64Emitter e;
        Label slow;
        detail::EmitLoadGlShadow(e, slow);
        e.MovzW(10, 0x0DE1U); // GL_TEXTURE_2D
        e.CmpWReg(0, 10);
        e.BCond(Cond::NE, slow);
        e.LdrWImm(11, 9, static_cast<std::uint32_t>(kGlShadowOffActiveTexUnit));
        e.CmpWImm(11, kGlShadowMaxTexUnits);
        e.BCond(Cond::HS, slow);
        e.LdrWImm(12, 9, static_cast<std::uint32_t>(kGlShadowOffBoundTex2DValid));
        e.LsrWReg(12, 12, 11);
        e.Tbz(12, 0, slow);
        e.AddXImm(13, 9, static_cast<std::uint32_t>(kGlShadowOffBoundTex2D));
        e.LdrWRegLsl2(14, 13, 11);
        e.CmpWReg(14, 1);
        e.BCond(Cond::NE, slow);
        detail::EmitGlElideRet(e, kGlShadowOffElidedBindTex);
        detail::EmitGlSlowTail(e, slow, slow_id);
        (void)t.RegisterInlineArm64("glBindTexture", "libGLESv2.so", e.Code());
    }

    // glBindSampler(W0 = unit, W1 = sampler)
    if (const ThunkId slow_id = t.FindThunkId("glBindSampler"); slow_id != 0) {
        Arm64Emitter e;
        Label slow;
        detail::EmitLoadGlShadow(e, slow);
        e.CmpWImm(0, kGlShadowMaxTexUnits);
        e.BCond(Cond::HS, slow);
        e.LdrWImm(11, 9, static_cast<std::uint32_t>(kGlShadowOffBoundSamplerValid));
        e.LsrWReg(11, 11, 0);
        e.Tbz(11, 0, slow);
        e.AddXImm(12, 9, static_cast<std::uint32_t>(kGlShadowOffBoundSampler));
        e.MovW(10, 0); // Zero-extend W0 -> X10 so dirty upper X0[63:32] never reads OOB.
        e.LdrWRegLsl2(13, 12, 10);
        e.CmpWReg(13, 1);
        e.BCond(Cond::NE, slow);
        detail::EmitGlElideRet(e, kGlShadowOffElidedSampler);
        detail::EmitGlSlowTail(e, slow, slow_id);
        (void)t.RegisterInlineArm64("glBindSampler", "libGLESv2.so", e.Code());
    }

    // glBindBuffer(W0 = target, W1 = buffer): ARRAY, ELEMENT_ARRAY, and UNIFORM.
    if (const ThunkId slow_id = t.FindThunkId("glBindBuffer"); slow_id != 0) {
        Arm64Emitter e;
        Label check_elem, check_ubo, elide, slow;
        detail::EmitLoadGlShadow(e, slow);
        e.LdrWImm(10, 9, static_cast<std::uint32_t>(kGlShadowOffValidFlags));
        e.MovzW(11, 0x8892U); // GL_ARRAY_BUFFER
        e.CmpWReg(0, 11); e.BCond(Cond::NE, check_elem);
        e.Tbz(10, 1, slow);
        e.LdrWImm(12, 9, static_cast<std::uint32_t>(kGlShadowOffBoundArrayBuf));
        e.CmpWReg(12, 1); e.BCond(Cond::NE, slow); e.B(elide);
        e.Bind(check_elem);
        e.MovzW(11, 0x8893U); // GL_ELEMENT_ARRAY_BUFFER
        e.CmpWReg(0, 11); e.BCond(Cond::NE, check_ubo);
        e.Tbz(10, 2, slow);
        e.LdrWImm(12, 9, static_cast<std::uint32_t>(kGlShadowOffBoundElemBuf));
        e.CmpWReg(12, 1); e.BCond(Cond::NE, slow); e.B(elide);
        e.Bind(check_ubo);
        e.MovzW(11, 0x8A11U); // GL_UNIFORM_BUFFER
        e.CmpWReg(0, 11); e.BCond(Cond::NE, slow);
        e.Tbz(10, 13, slow);
        e.LdrWImm(12, 9, static_cast<std::uint32_t>(kGlShadowOffBoundUniformBuf));
        e.CmpWReg(12, 1); e.BCond(Cond::NE, slow);
        e.Bind(elide);
        detail::EmitGlElideRet(e, kGlShadowOffElidedBindBuf);
        detail::EmitGlSlowTail(e, slow, slow_id);
        (void)t.RegisterInlineArm64("glBindBuffer", "libGLESv2.so", e.Code());
    }

    // glBindFramebuffer(W0 = target, W1 = fbo)
    if (const ThunkId slow_id = t.FindThunkId("glBindFramebuffer"); slow_id != 0) {
        Arm64Emitter e;
        Label check_draw, check_read, elide, slow;
        detail::EmitLoadGlShadow(e, slow);
        e.LdrWImm(10, 9, static_cast<std::uint32_t>(kGlShadowOffValidFlags));
        e.MovzW(11, 0x8D40U); // GL_FRAMEBUFFER
        e.CmpWReg(0, 11); e.BCond(Cond::NE, check_draw);
        e.Tbz(10, 15, slow); e.Tbz(10, 16, slow);
        e.LdrWImm(12, 9, static_cast<std::uint32_t>(kGlShadowOffBoundDrawFbo));
        e.CmpWReg(12, 1); e.BCond(Cond::NE, slow);
        e.LdrWImm(12, 9, static_cast<std::uint32_t>(kGlShadowOffBoundReadFbo));
        e.CmpWReg(12, 1); e.BCond(Cond::NE, slow); e.B(elide);
        e.Bind(check_draw);
        e.MovzW(11, 0x8CA9U); // GL_DRAW_FRAMEBUFFER
        e.CmpWReg(0, 11); e.BCond(Cond::NE, check_read);
        e.Tbz(10, 15, slow);
        e.LdrWImm(12, 9, static_cast<std::uint32_t>(kGlShadowOffBoundDrawFbo));
        e.CmpWReg(12, 1); e.BCond(Cond::NE, slow); e.B(elide);
        e.Bind(check_read);
        e.MovzW(11, 0x8CA8U); // GL_READ_FRAMEBUFFER
        e.CmpWReg(0, 11); e.BCond(Cond::NE, slow);
        e.Tbz(10, 16, slow);
        e.LdrWImm(12, 9, static_cast<std::uint32_t>(kGlShadowOffBoundReadFbo));
        e.CmpWReg(12, 1); e.BCond(Cond::NE, slow);
        e.Bind(elide);
        detail::EmitGlElideRet(e, kGlShadowOffElidedFboVao);
        detail::EmitGlSlowTail(e, slow, slow_id);
        (void)t.RegisterInlineArm64("glBindFramebuffer", "libGLESv2.so", e.Code());
    }

    detail::EmitGlViewportOrScissor(t, "glViewport", 4U, kGlShadowOffViewport, kGlShadowOffElidedViewport);
    detail::EmitGlViewportOrScissor(t, "glScissor", 5U, kGlShadowOffScissor, kGlShadowOffElidedScissor);
    detail::EmitGlEnableOrDisable(t, "glEnable", true);
    detail::EmitGlEnableOrDisable(t, "glDisable", false);
    detail::RegisterInlineGlRasterAndAttribs(t);
    detail::RegisterInlineGlUniformRing(t);
}

} // namespace nemc::thunk::arm64_inline
