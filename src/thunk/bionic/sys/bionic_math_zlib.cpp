// SPDX-License-Identifier: Apache-2.0
// Implements zero-overhead AAPCS64 FP libm fast thunks (via GuestCpuState::v) and libz shims.
#include "thunk/bionic/bionic_internal.hpp"
#include "thunk/bionic/sys/bionic_zlib_stream.hpp"
#include "thunk/bionic/sys/zlib/bionic_crc32c.hpp"

#include <cmath>
#include <cstring>

namespace nemc::thunk::bionic {

namespace {

void FastLdexp(void*, GuestCpuState& st) {
    st.SetD(0, std::ldexp(st.GetD(0), static_cast<int>(st.x[0])));
}

void FastLdexpf(void*, GuestCpuState& st) {
    st.SetS(0, std::ldexp(st.GetS(0), static_cast<int>(st.x[0])));
}

void FastScalbn(void*, GuestCpuState& st) {
    st.SetD(0, std::scalbn(st.GetD(0), static_cast<int>(st.x[0])));
}

void FastIlogbf(void*, GuestCpuState& st) {
    st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(std::ilogb(st.GetS(0))));
}

void FastFrexp(void* user, GuestCpuState& st) {
    auto* ctx = static_cast<BionicContext*>(user);
    int exp = 0;
    st.SetD(0, std::frexp(st.GetD(0), &exp));
    const std::int32_t e32 = static_cast<std::int32_t>(exp);
    (void)ctx->WriteGuestBytes(st.x[0], &e32, sizeof(e32));
}

void FastFrexpf(void* user, GuestCpuState& st) {
    auto* ctx = static_cast<BionicContext*>(user);
    int exp = 0;
    st.SetS(0, std::frexp(st.GetS(0), &exp));
    const std::int32_t e32 = static_cast<std::int32_t>(exp);
    (void)ctx->WriteGuestBytes(st.x[0], &e32, sizeof(e32));
}

void FastModf(void* user, GuestCpuState& st) {
    auto* ctx = static_cast<BionicContext*>(user);
    double iptr = 0.0;
    st.SetD(0, std::modf(st.GetD(0), &iptr));
    (void)ctx->WriteGuestBytes(st.x[0], &iptr, sizeof(iptr));
}

void FastModff(void* user, GuestCpuState& st) {
    auto* ctx = static_cast<BionicContext*>(user);
    float iptr = 0.0f;
    st.SetS(0, std::modf(st.GetS(0), &iptr));
    (void)ctx->WriteGuestBytes(st.x[0], &iptr, sizeof(iptr));
}

void FastSincos(void* user, GuestCpuState& st) {
    auto* ctx = static_cast<BionicContext*>(user);
    const double x = st.GetD(0);
    const double s = std::sin(x);
    const double c = std::cos(x);
    (void)ctx->WriteGuestBytes(st.x[0], &s, sizeof(s));
    (void)ctx->WriteGuestBytes(st.x[1], &c, sizeof(c));
}

void FastSincosf(void* user, GuestCpuState& st) {
    auto* ctx = static_cast<BionicContext*>(user);
    const float x = st.GetS(0);
    const float s = std::sin(x);
    const float c = std::cos(x);
    (void)ctx->WriteGuestBytes(st.x[0], &s, sizeof(s));
    (void)ctx->WriteGuestBytes(st.x[1], &c, sizeof(c));
}

} // namespace

void RegisterBionicMathZlibSubmodule(const std::shared_ptr<BionicContext>& ctx) {
    auto& t = ctx->thunks;

#define NEMC_REG_D1(sym, fn)                                                                       \
    (void)t.RegisterFast(                                                                          \
        sym, "libm.so",                                                                            \
        [](void*, GuestCpuState& st) { st.SetD(0, std::fn(st.GetD(0))); }, nullptr, true, 0)
#define NEMC_REG_F1(sym, fn)                                                                       \
    (void)t.RegisterFast(                                                                          \
        sym, "libm.so",                                                                            \
        [](void*, GuestCpuState& st) { st.SetS(0, std::fn(st.GetS(0))); }, nullptr, true, 0)
#define NEMC_REG_D2(sym, fn)                                                                       \
    (void)t.RegisterFast(                                                                          \
        sym, "libm.so",                                                                            \
        [](void*, GuestCpuState& st) { st.SetD(0, std::fn(st.GetD(0), st.GetD(1))); }, nullptr,    \
        true, 0)
#define NEMC_REG_F2(sym, fn)                                                                       \
    (void)t.RegisterFast(                                                                          \
        sym, "libm.so",                                                                            \
        [](void*, GuestCpuState& st) { st.SetS(0, std::fn(st.GetS(0), st.GetS(1))); }, nullptr,    \
        true, 0)

    // 1-arg double -> double (D0 -> D0, 0 GPR args).
    NEMC_REG_D1("acos", acos);     NEMC_REG_D1("acosh", acosh);   NEMC_REG_D1("asin", asin);
    NEMC_REG_D1("asinh", asinh);   NEMC_REG_D1("atan", atan);     NEMC_REG_D1("atanh", atanh);
    NEMC_REG_D1("cbrt", cbrt);     NEMC_REG_D1("ceil", ceil);     NEMC_REG_D1("cos", cos);
    NEMC_REG_D1("cosh", cosh);     NEMC_REG_D1("exp", exp);       NEMC_REG_D1("exp2", exp2);
    NEMC_REG_D1("expm1", expm1);   NEMC_REG_D1("fabs", fabs);     NEMC_REG_D1("floor", floor);
    NEMC_REG_D1("log", log);       NEMC_REG_D1("log10", log10);   NEMC_REG_D1("log2", log2);
    NEMC_REG_D1("log1p", log1p);   NEMC_REG_D1("rint", rint);     NEMC_REG_D1("round", round);
    NEMC_REG_D1("sin", sin);       NEMC_REG_D1("sinh", sinh);     NEMC_REG_D1("sqrt", sqrt);
    NEMC_REG_D1("tan", tan);       NEMC_REG_D1("tanh", tanh);     NEMC_REG_D1("trunc", trunc);

    // 1-arg float -> float (S0 -> S0, 0 GPR args).
    NEMC_REG_F1("acosf", acos);    NEMC_REG_F1("asinf", asin);    NEMC_REG_F1("atanf", atan);
    NEMC_REG_F1("cbrtf", cbrt);    NEMC_REG_F1("ceilf", ceil);    NEMC_REG_F1("cosf", cos);
    NEMC_REG_F1("coshf", cosh);    NEMC_REG_F1("expf", exp);      NEMC_REG_F1("exp2f", exp2);
    NEMC_REG_F1("fabsf", fabs);    NEMC_REG_F1("floorf", floor);  NEMC_REG_F1("logf", log);
    NEMC_REG_F1("log10f", log10);  NEMC_REG_F1("log2f", log2);    NEMC_REG_F1("rintf", rint);
    NEMC_REG_F1("roundf", round);  NEMC_REG_F1("sinf", sin);      NEMC_REG_F1("sinhf", sinh);
    NEMC_REG_F1("sqrtf", sqrt);    NEMC_REG_F1("tanf", tan);      NEMC_REG_F1("tanhf", tanh);
    NEMC_REG_F1("truncf", trunc);

    // 2-arg double -> double (D0, D1 -> D0, 0 GPR args).
    NEMC_REG_D2("atan2", atan2);         NEMC_REG_D2("copysign", copysign);
    NEMC_REG_D2("fmod", fmod);           NEMC_REG_D2("hypot", hypot);
    NEMC_REG_D2("nextafter", nextafter); NEMC_REG_D2("pow", pow);

    // 2-arg float -> float (S0, S1 -> S0, 0 GPR args).
    NEMC_REG_F2("atan2f", atan2);         NEMC_REG_F2("copysignf", copysign);
    NEMC_REG_F2("fmodf", fmod);           NEMC_REG_F2("hypotf", hypot);
    NEMC_REG_F2("nextafterf", nextafter); NEMC_REG_F2("powf", pow);

#undef NEMC_REG_F2
#undef NEMC_REG_D2
#undef NEMC_REG_F1
#undef NEMC_REG_D1

    // Mixed integer/pointer libm functions with exact GPR arg counts.
    (void)t.RegisterFast("ldexp", "libm.so", &FastLdexp, nullptr, true, 1);
    (void)t.RegisterFast("ldexpf", "libm.so", &FastLdexpf, nullptr, true, 1);
    (void)t.RegisterFast("scalbn", "libm.so", &FastScalbn, nullptr, true, 1);
    (void)t.RegisterFast("ilogbf", "libm.so", &FastIlogbf, nullptr, true, 0);
    (void)t.RegisterFast("frexp", "libm.so", &FastFrexp, ctx.get(), true, 1);
    (void)t.RegisterFast("frexpf", "libm.so", &FastFrexpf, ctx.get(), true, 1);
    (void)t.RegisterFast("modf", "libm.so", &FastModf, ctx.get(), true, 1);
    (void)t.RegisterFast("modff", "libm.so", &FastModff, ctx.get(), true, 1);
    (void)t.RegisterFast("sincos", "libm.so", &FastSincos, ctx.get(), true, 2);
    (void)t.RegisterFast("sincosf", "libm.so", &FastSincosf, ctx.get(), true, 2);
    // Keep one owning shared_ptr<BionicContext> binding so ctx stays alive for raw user pointers.
    (void)t.Register("nan", "libm.so", [ctx](GuestCpuState& st) {
        const std::string tag = ctx->ReadGuestCString(st.x[0], 64);
        st.SetD(0, std::nan(tag.c_str()));
    }, true, 1);

    zlib_detail::RegisterZlibThunks(ctx);
    zlib_detail::RegisterCrc32cThunks(ctx);
}

} // namespace nemc::thunk::bionic
