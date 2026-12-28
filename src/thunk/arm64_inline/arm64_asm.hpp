// SPDX-License-Identifier: Apache-2.0
// Minimal bit-exact ARMv8-A AArch64 emitter with Label branch patching for zero-trap thunks.
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace nemc::thunk::arm64_inline {

enum class Cond : std::uint32_t {
    EQ = 0, NE = 1, HS = 2, LO = 3, MI = 4, PL = 5,
    HI = 8, LS = 9, GE = 10, LT = 11, GT = 12, LE = 13,
};

struct Label {
    std::int32_t bound_index = -1;
    struct Fixup {
        std::size_t insn_index = 0;
        enum class Kind : std::uint8_t { B26, Cond19, Test14 } kind = Kind::B26;
    };
    std::vector<Fixup> fixups;
};

class Arm64Emitter {
public:
    void Reserve(std::size_t n) { code_.reserve(n); }
    [[nodiscard]] std::span<const std::uint32_t> Code() const noexcept { return code_; }

    void Emit(std::uint32_t insn) { code_.push_back(insn); }

    void Bind(Label& lbl) {
        lbl.bound_index = static_cast<std::int32_t>(code_.size());
        for (const auto& f : lbl.fixups) Patch(f, lbl.bound_index);
        lbl.fixups.clear();
    }

    // Control flow & traps.
    void Ret() { Emit(0xD65F03C0U); }
    void Hlt(std::uint16_t imm16) { Emit(0xD4400000U | (static_cast<std::uint32_t>(imm16) << 5)); }
    void Svc(std::uint16_t imm16) { Emit(0xD4000001U | (static_cast<std::uint32_t>(imm16) << 5)); }
    void SvcThunk(std::uint16_t id) { Svc(static_cast<std::uint16_t>(0x8000U | (id & 0x7FFFU))); }
    void Clrex() { Emit(0xD5033F5FU); }
    void DmbIsh() { Emit(0xD5033BBFU); }

    void B(Label& lbl) { EmitBranch(0x14000000U, lbl, Label::Fixup::Kind::B26); }
    void BCond(Cond c, Label& lbl) {
        EmitBranch(0x54000000U | static_cast<std::uint32_t>(c), lbl, Label::Fixup::Kind::Cond19);
    }
    void CbzX(std::uint32_t rt, Label& lbl) { EmitBranch(0xB4000000U | rt, lbl, Label::Fixup::Kind::Cond19); }
    void CbnzX(std::uint32_t rt, Label& lbl) { EmitBranch(0xB5000000U | rt, lbl, Label::Fixup::Kind::Cond19); }
    void CbzW(std::uint32_t rt, Label& lbl) { EmitBranch(0x34000000U | rt, lbl, Label::Fixup::Kind::Cond19); }
    void CbnzW(std::uint32_t rt, Label& lbl) { EmitBranch(0x35000000U | rt, lbl, Label::Fixup::Kind::Cond19); }
    void Tbz(std::uint32_t rt, std::uint32_t bit, Label& lbl) {
        EmitBranch(((bit >> 5) << 31) | 0x36000000U | ((bit & 31U) << 19) | rt, lbl, Label::Fixup::Kind::Test14);
    }
    void Tbnz(std::uint32_t rt, std::uint32_t bit, Label& lbl) {
        EmitBranch(((bit >> 5) << 31) | 0x37000000U | ((bit & 31U) << 19) | rt, lbl, Label::Fixup::Kind::Test14);
    }

    // System register.
    void MrsTpidrEl0(std::uint32_t rt) { Emit(0xD53BD040U | rt); }
    void MrsCntpctEl0(std::uint32_t rt) { Emit(0xD53BE020U | rt); }

    // Moves & immediates.
    void MovzX(std::uint32_t rd, std::uint16_t imm, std::uint32_t shift16 = 0) {
        Emit(0xD2800000U | ((shift16 & 3U) << 21) | (static_cast<std::uint32_t>(imm) << 5) | rd);
    }
    void MovkX(std::uint32_t rd, std::uint16_t imm, std::uint32_t shift16) {
        Emit(0xF2800000U | ((shift16 & 3U) << 21) | (static_cast<std::uint32_t>(imm) << 5) | rd);
    }
    void MovzW(std::uint32_t rd, std::uint16_t imm, std::uint32_t shift16 = 0) {
        Emit(0x52800000U | ((shift16 & 1U) << 21) | (static_cast<std::uint32_t>(imm) << 5) | rd);
    }
    void MovkW(std::uint32_t rd, std::uint16_t imm, std::uint32_t shift16) {
        Emit(0x72800000U | ((shift16 & 1U) << 21) | (static_cast<std::uint32_t>(imm) << 5) | rd);
    }
    void MovX(std::uint32_t rd, std::uint32_t rm) { Emit(0xAA0003E0U | (rm << 16) | rd); }
    void MovW(std::uint32_t rd, std::uint32_t rm) { Emit(0x2A0003E0U | (rm << 16) | rd); }
    void MovImm64Repeat16(std::uint32_t rd, std::uint16_t pattern) {
        MovzX(rd, pattern, 0);
        MovkX(rd, pattern, 1);
        MovkX(rd, pattern, 2);
        MovkX(rd, pattern, 3);
    }

    // Arithmetic & compare.
    void AddXImm(std::uint32_t rd, std::uint32_t rn, std::uint32_t imm12, bool shift12 = false) {
        Emit(0x91000000U | (shift12 ? (1U << 22) : 0U) | ((imm12 & 0xFFFU) << 10) | (rn << 5) | rd);
    }
    void AddWImm(std::uint32_t rd, std::uint32_t rn, std::uint32_t imm12) {
        Emit(0x11000000U | ((imm12 & 0xFFFU) << 10) | (rn << 5) | rd);
    }
    void SubWImm(std::uint32_t rd, std::uint32_t rn, std::uint32_t imm12) {
        Emit(0x51000000U | ((imm12 & 0xFFFU) << 10) | (rn << 5) | rd);
    }
    void SubXImm(std::uint32_t rd, std::uint32_t rn, std::uint32_t imm12) {
        Emit(0xD1000000U | ((imm12 & 0xFFFU) << 10) | (rn << 5) | rd);
    }
    void SubsXImm(std::uint32_t rd, std::uint32_t rn, std::uint32_t imm12) {
        Emit(0xF1000000U | ((imm12 & 0xFFFU) << 10) | (rn << 5) | rd);
    }
    void CmpXImm(std::uint32_t rn, std::uint32_t imm12, bool shift12 = false) {
        Emit(0xF100001FU | (shift12 ? (1U << 22) : 0U) | ((imm12 & 0xFFFU) << 10) | (rn << 5));
    }
    void CmpWImm(std::uint32_t rn, std::uint32_t imm12) {
        Emit(0x71000000U | ((imm12 & 0xFFFU) << 10) | (rn << 5) | 31U);
    }
    void AddXReg(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm, std::uint32_t lsr = 0) {
        const std::uint32_t sh = (lsr > 0) ? (1U << 22) : 0U;
        Emit(0x8B000000U | sh | (rm << 16) | ((lsr & 63U) << 10) | (rn << 5) | rd);
    }
    void SubXReg(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm) {
        Emit(0xCB000000U | (rm << 16) | (rn << 5) | rd);
    }
    void SubsWReg(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm) {
        Emit(0x6B000000U | (rm << 16) | (rn << 5) | rd);
    }
    void CmpXReg(std::uint32_t rn, std::uint32_t rm) { Emit(0xEB00001FU | (rm << 16) | (rn << 5)); }
    void CmpWReg(std::uint32_t rn, std::uint32_t rm) { Emit(0x6B00001FU | (rm << 16) | (rn << 5)); }
    void CsetX(std::uint32_t rd, Cond c) {
        Emit(0x9A9F07E0U | (((static_cast<std::uint32_t>(c) ^ 1U) & 0xFU) << 12) | rd);
    }
    void CsetW(std::uint32_t rd, Cond c) {
        Emit(0x1A9F07E0U | (((static_cast<std::uint32_t>(c) ^ 1U) & 0xFU) << 12) | rd);
    }

    // Bitwise, shifts, multiply, bit-manipulation.
    void AndXReg(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm) { Emit(0x8A000000U | (rm << 16) | (rn << 5) | rd); }
    void BicXReg(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm) { Emit(0x8A200000U | (rm << 16) | (rn << 5) | rd); }
    void OrrXReg(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm) { Emit(0xAA000000U | (rm << 16) | (rn << 5) | rd); }
    void OrrWReg(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm, std::uint32_t lsl = 0) {
        Emit(0x2A000000U | (rm << 16) | ((lsl & 31U) << 10) | (rn << 5) | rd);
    }
    void EorXReg(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm) { Emit(0xCA000000U | (rm << 16) | (rn << 5) | rd); }
    void EorWReg(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm) { Emit(0x4A000000U | (rm << 16) | (rn << 5) | rd); }
    void TstXReg(std::uint32_t rn, std::uint32_t rm) { Emit(0xEA00001FU | (rm << 16) | (rn << 5)); }
    void TstXImm7(std::uint32_t rn) { Emit(0xF240081FU | (rn << 5)); }
    void TstXImm15(std::uint32_t rn) { Emit(0xF2400C1FU | (rn << 5)); }
    void TstXImm255(std::uint32_t rn) { Emit(0xF2401C1FU | (rn << 5)); }
    void TstWImm7(std::uint32_t rn) { Emit(0x7200081FU | (rn << 5)); }
    void AndWClearBit1(std::uint32_t rd, std::uint32_t rn) { Emit(0x121E7800U | (rn << 5) | rd); }
    void OrrWBit1(std::uint32_t rd, std::uint32_t rn) { Emit(0x321F0000U | (rn << 5) | rd); }
    void AndW30Bits(std::uint32_t rd, std::uint32_t rn) { Emit(0x12007400U | (rn << 5) | rd); }
    void AndW31Bits(std::uint32_t rd, std::uint32_t rn) { Emit(0x12007800U | (rn << 5) | rd); }
    void OrrWBit30(std::uint32_t rd, std::uint32_t rn) { Emit(0x32020000U | (rn << 5) | rd); }
    void UxtbW(std::uint32_t rd, std::uint32_t rn) { Emit(0x53001C00U | (rn << 5) | rd); }
    void SxtwX(std::uint32_t rd, std::uint32_t rn) { Emit(0x93407C00U | (rn << 5) | rd); }
    void LsrXImm(std::uint32_t rd, std::uint32_t rn, std::uint32_t sh) {
        Emit(0xD340FC00U | ((sh & 63U) << 16) | (rn << 5) | rd);
    }
    void LsrWImm(std::uint32_t rd, std::uint32_t rn, std::uint32_t sh) {
        Emit(0x53007C00U | ((sh & 31U) << 16) | (rn << 5) | rd);
    }
    void LslXImm(std::uint32_t rd, std::uint32_t rn, std::uint32_t sh) {
        Emit(0xD3400000U | (((64U - sh) & 63U) << 16) | (((63U - sh) & 63U) << 10) | (rn << 5) | rd);
    }
    void LsrXReg(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm) {
        Emit(0x9AC02400U | (rm << 16) | (rn << 5) | rd);
    }
    void LsrWReg(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm) {
        Emit(0x1AC02400U | (rm << 16) | (rn << 5) | rd);
    }
    void BfiX(std::uint32_t rd, std::uint32_t rn, std::uint32_t lsb, std::uint32_t width) {
        Emit(0xB3400000U | (((64U - lsb) & 63U) << 16) | (((width - 1U) & 63U) << 10) | (rn << 5) | rd);
    }
    void BfiW(std::uint32_t rd, std::uint32_t rn, std::uint32_t lsb, std::uint32_t width) {
        Emit(0x33000000U | (((32U - lsb) & 31U) << 16) | (((width - 1U) & 31U) << 10) | (rn << 5) | rd);
    }
    void MulX(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm) { Emit(0x9B007C00U | (rm << 16) | (rn << 5) | rd); }
    void UdivX(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm) { Emit(0x9AC00800U | (rm << 16) | (rn << 5) | rd); }
    void MsubX(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm, std::uint32_t ra) {
        Emit(0x9B008000U | (rm << 16) | (ra << 10) | (rn << 5) | rd);
    }
    void StpXImm(std::uint32_t r1, std::uint32_t r2, std::uint32_t rn) {
        Emit(0xA9000000U | (r2 << 10) | (rn << 5) | r1);
    }
    void RbitX(std::uint32_t rd, std::uint32_t rn) { Emit(0xDAC00000U | (rn << 5) | rd); }
    void ClzX(std::uint32_t rd, std::uint32_t rn) { Emit(0xDAC01000U | (rn << 5) | rd); }

    // Memory loads/stores.
    void LdrXImm(std::uint32_t rt, std::uint32_t rn, std::uint32_t off = 0) {
        Emit(0xF9400000U | (((off >> 3) & 0xFFFU) << 10) | (rn << 5) | rt);
    }
    void StrXImm(std::uint32_t rt, std::uint32_t rn, std::uint32_t off = 0) {
        Emit(0xF9000000U | (((off >> 3) & 0xFFFU) << 10) | (rn << 5) | rt);
    }
    void LdrXRegLsl3(std::uint32_t rt, std::uint32_t rn, std::uint32_t rm) {
        Emit(0xF8607800U | (rm << 16) | (rn << 5) | rt);
    }
    void StrXRegLsl3(std::uint32_t rt, std::uint32_t rn, std::uint32_t rm) {
        Emit(0xF8207800U | (rm << 16) | (rn << 5) | rt);
    }
    void LdrWRegLsl2(std::uint32_t rt, std::uint32_t rn, std::uint32_t rm) {
        Emit(0xB8607800U | (rm << 16) | (rn << 5) | rt);
    }
    void StrWRegLsl2(std::uint32_t rt, std::uint32_t rn, std::uint32_t rm) {
        Emit(0xB8207800U | (rm << 16) | (rn << 5) | rt);
    }
    void LdurW(std::uint32_t rt, std::uint32_t rn, std::int32_t simm9) {
        Emit(0xB8400000U | ((static_cast<std::uint32_t>(simm9) & 0x1FFU) << 12) | (rn << 5) | rt);
    }
    void SturW(std::uint32_t rt, std::uint32_t rn, std::int32_t simm9) {
        Emit(0xB8000000U | ((static_cast<std::uint32_t>(simm9) & 0x1FFU) << 12) | (rn << 5) | rt);
    }
    void LdurX(std::uint32_t rt, std::uint32_t rn, std::int32_t simm9) {
        Emit(0xF8400000U | ((static_cast<std::uint32_t>(simm9) & 0x1FFU) << 12) | (rn << 5) | rt);
    }
    void LdrWImm(std::uint32_t rt, std::uint32_t rn, std::uint32_t off = 0) {
        Emit(0xB9400000U | (((off >> 2) & 0xFFFU) << 10) | (rn << 5) | rt);
    }
    void StrWImm(std::uint32_t rt, std::uint32_t rn, std::uint32_t off = 0) {
        Emit(0xB9000000U | (((off >> 2) & 0xFFFU) << 10) | (rn << 5) | rt);
    }
    void LdrbImm(std::uint32_t rt, std::uint32_t rn, std::uint32_t off = 0) {
        Emit(0x39400000U | ((off & 0xFFFU) << 10) | (rn << 5) | rt);
    }
    void StrbImm(std::uint32_t rt, std::uint32_t rn, std::uint32_t off = 0) {
        Emit(0x39000000U | ((off & 0xFFFU) << 10) | (rn << 5) | rt);
    }
    void LdrXPost(std::uint32_t rt, std::uint32_t rn, std::int32_t simm9) {
        Emit(0xF8400400U | ((static_cast<std::uint32_t>(simm9) & 0x1FFU) << 12) | (rn << 5) | rt);
    }
    void StrXPost(std::uint32_t rt, std::uint32_t rn, std::int32_t simm9) {
        Emit(0xF8000400U | ((static_cast<std::uint32_t>(simm9) & 0x1FFU) << 12) | (rn << 5) | rt);
    }
    void LdrXPre(std::uint32_t rt, std::uint32_t rn, std::int32_t simm9) {
        Emit(0xF8400C00U | ((static_cast<std::uint32_t>(simm9) & 0x1FFU) << 12) | (rn << 5) | rt);
    }
    void StrXPre(std::uint32_t rt, std::uint32_t rn, std::int32_t simm9) {
        Emit(0xF8000C00U | ((static_cast<std::uint32_t>(simm9) & 0x1FFU) << 12) | (rn << 5) | rt);
    }
    void LdrWPost(std::uint32_t rt, std::uint32_t rn, std::int32_t simm9) {
        Emit(0xB8400400U | ((static_cast<std::uint32_t>(simm9) & 0x1FFU) << 12) | (rn << 5) | rt);
    }
    void StrWPost(std::uint32_t rt, std::uint32_t rn, std::int32_t simm9) {
        Emit(0xB8000400U | ((static_cast<std::uint32_t>(simm9) & 0x1FFU) << 12) | (rn << 5) | rt);
    }
    void LdrbPost(std::uint32_t rt, std::uint32_t rn, std::int32_t simm9) {
        Emit(0x38400400U | ((static_cast<std::uint32_t>(simm9) & 0x1FFU) << 12) | (rn << 5) | rt);
    }
    void StrbPost(std::uint32_t rt, std::uint32_t rn, std::int32_t simm9) {
        Emit(0x38000400U | ((static_cast<std::uint32_t>(simm9) & 0x1FFU) << 12) | (rn << 5) | rt);
    }
    void LdrbPre(std::uint32_t rt, std::uint32_t rn, std::int32_t simm9) {
        Emit(0x38400C00U | ((static_cast<std::uint32_t>(simm9) & 0x1FFU) << 12) | (rn << 5) | rt);
    }
    void StrbPre(std::uint32_t rt, std::uint32_t rn, std::int32_t simm9) {
        Emit(0x38000C00U | ((static_cast<std::uint32_t>(simm9) & 0x1FFU) << 12) | (rn << 5) | rt);
    }

    // 128-bit NEON load/store & DUP.
    void LdrQPost(std::uint32_t qt, std::uint32_t rn, std::int32_t simm9) {
        Emit(0x3CC00400U | ((static_cast<std::uint32_t>(simm9) & 0x1FFU) << 12) | (rn << 5) | qt);
    }
    void StrQPost(std::uint32_t qt, std::uint32_t rn, std::int32_t simm9) {
        Emit(0x3C800400U | ((static_cast<std::uint32_t>(simm9) & 0x1FFU) << 12) | (rn << 5) | qt);
    }
    void LdpQPost(std::uint32_t q1, std::uint32_t q2, std::uint32_t rn, std::int32_t off_bytes) {
        Emit(0xACC00000U | ((static_cast<std::uint32_t>(off_bytes >> 4) & 0x7FU) << 15) | (q2 << 10) | (rn << 5) | q1);
    }
    void StpQPost(std::uint32_t q1, std::uint32_t q2, std::uint32_t rn, std::int32_t off_bytes) {
        Emit(0xAC800000U | ((static_cast<std::uint32_t>(off_bytes >> 4) & 0x7FU) << 15) | (q2 << 10) | (rn << 5) | q1);
    }
    void LdpQPre(std::uint32_t q1, std::uint32_t q2, std::uint32_t rn, std::int32_t off_bytes) {
        Emit(0xADC00000U | ((static_cast<std::uint32_t>(off_bytes >> 4) & 0x7FU) << 15) | (q2 << 10) | (rn << 5) | q1);
    }
    void StpQPre(std::uint32_t q1, std::uint32_t q2, std::uint32_t rn, std::int32_t off_bytes) {
        Emit(0xAD800000U | ((static_cast<std::uint32_t>(off_bytes >> 4) & 0x7FU) << 15) | (q2 << 10) | (rn << 5) | q1);
    }
    void StpXPost(std::uint32_t r1, std::uint32_t r2, std::uint32_t rn, std::int32_t off_bytes) {
        Emit(0xA8800000U | ((static_cast<std::uint32_t>(off_bytes >> 3) & 0x7FU) << 15) | (r2 << 10) | (rn << 5) | r1);
    }
    void Dup16BFromW(std::uint32_t vd, std::uint32_t rn) { Emit(0x4E010C00U | (rn << 5) | vd); }

    // ARMv8.0 LL/SC & acquire/release atomics.
    void LdarbW(std::uint32_t rt, std::uint32_t rn) { Emit(0x08DFFC00U | (rn << 5) | rt); }
    void LdarW(std::uint32_t rt, std::uint32_t rn) { Emit(0x88DFFC00U | (rn << 5) | rt); }
    void LdaxrW(std::uint32_t rt, std::uint32_t rn) { Emit(0x885FFC00U | (rn << 5) | rt); }
    void LdxrW(std::uint32_t rt, std::uint32_t rn) { Emit(0x885F7C00U | (rn << 5) | rt); }
    void StxrW(std::uint32_t rs, std::uint32_t rt, std::uint32_t rn) { Emit(0x88007C00U | (rs << 16) | (rn << 5) | rt); }
    void StlxrW(std::uint32_t rs, std::uint32_t rt, std::uint32_t rn) { Emit(0x8800FC00U | (rs << 16) | (rn << 5) | rt); }

    // ARMv8.1 LSE 32-bit Compare-and-Swap: if ([Xn] == Ws) [Xn] = Wt; Ws = old [Xn].
    void CasW(std::uint32_t rs, std::uint32_t rt, std::uint32_t rn) {
        Emit(0x88A07C00U | (rs << 16) | (rn << 5) | rt);
    }
    void CasaW(std::uint32_t rs, std::uint32_t rt, std::uint32_t rn) {
        Emit(0x88E07C00U | (rs << 16) | (rn << 5) | rt);
    }
    void CaslW(std::uint32_t rs, std::uint32_t rt, std::uint32_t rn) {
        Emit(0x88A0FC00U | (rs << 16) | (rn << 5) | rt);
    }
    void CasalW(std::uint32_t rs, std::uint32_t rt, std::uint32_t rn) {
        Emit(0x88E0FC00U | (rs << 16) | (rn << 5) | rt);
    }

    // Scalar FP math.
    void FpUnary(bool is_double, std::uint32_t op, std::uint32_t rd, std::uint32_t rn) {
        Emit(0x1E204000U | (is_double ? 0x00400000U : 0U) | (op << 15) | (rn << 5) | rd);
    }
    void Fmaxnm(bool is_double, std::uint32_t rd, std::uint32_t rn, std::uint32_t rm) {
        Emit(0x1E206800U | (is_double ? 0x00400000U : 0U) | (rm << 16) | (rn << 5) | rd);
    }
    void Fminnm(bool is_double, std::uint32_t rd, std::uint32_t rn, std::uint32_t rm) {
        Emit(0x1E207800U | (is_double ? 0x00400000U : 0U) | (rm << 16) | (rn << 5) | rd);
    }
    void Fmadd(bool is_double, std::uint32_t rd, std::uint32_t rn, std::uint32_t rm, std::uint32_t ra) {
        Emit(0x1F000000U | (is_double ? 0x00400000U : 0U) | (rm << 16) | (ra << 10) | (rn << 5) | rd);
    }
    void Fmsub(bool is_double, std::uint32_t rd, std::uint32_t rn, std::uint32_t rm, std::uint32_t ra) {
        Emit(0x1F008000U | (is_double ? 0x00400000U : 0U) | (rm << 16) | (ra << 10) | (rn << 5) | rd);
    }
    void Fdiv(bool is_double, std::uint32_t rd, std::uint32_t rn, std::uint32_t rm) {
        Emit(0x1E201800U | (is_double ? 0x00400000U : 0U) | (rm << 16) | (rn << 5) | rd);
    }
    void Fcmp(bool is_double, std::uint32_t rn, std::uint32_t rm) {
        Emit(0x1E202000U | (is_double ? 0x00400000U : 0U) | (rm << 16) | (rn << 5));
    }
    void FmovXFromD(std::uint32_t rd, std::uint32_t rn) { Emit(0x9E660000U | (rn << 5) | rd); }
    void FmovDFromX(std::uint32_t rd, std::uint32_t rn) { Emit(0x9E670000U | (rn << 5) | rd); }
    void FmovWFromS(std::uint32_t rd, std::uint32_t rn) { Emit(0x1E260000U | (rn << 5) | rd); }
    void FmovSFromW(std::uint32_t rd, std::uint32_t rn) { Emit(0x1E270000U | (rn << 5) | rd); }

private:
    void EmitBranch(std::uint32_t base, Label& lbl, Label::Fixup::Kind kind) {
        const std::size_t idx = code_.size();
        code_.push_back(base);
        const Label::Fixup f{idx, kind};
        if (lbl.bound_index >= 0) Patch(f, lbl.bound_index);
        else lbl.fixups.push_back(f);
    }

    void Patch(const Label::Fixup& f, std::int32_t target_idx) {
        const std::int32_t delta = target_idx - static_cast<std::int32_t>(f.insn_index);
        if (f.kind == Label::Fixup::Kind::B26) {
            code_[f.insn_index] |= (static_cast<std::uint32_t>(delta) & 0x03FFFFFFU);
        } else if (f.kind == Label::Fixup::Kind::Cond19) {
            code_[f.insn_index] |= ((static_cast<std::uint32_t>(delta) & 0x7FFFFU) << 5);
        } else {
            code_[f.insn_index] |= ((static_cast<std::uint32_t>(delta) & 0x3FFFU) << 5);
        }
    }

    std::vector<std::uint32_t> code_;
};

} // namespace nemc::thunk::arm64_inline
