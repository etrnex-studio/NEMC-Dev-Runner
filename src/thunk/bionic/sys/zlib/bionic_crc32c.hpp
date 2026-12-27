// SPDX-License-Identifier: Apache-2.0
// Native x64 SSE4.2 hardware CRC32C (Castagnoli) with runtime CPUID check and scalar fallback.
#pragma once

#include "thunk/bionic/bionic_internal.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

#if defined(_M_X64) || defined(__x86_64__)
#include <nmmintrin.h>
#if defined(_MSC_VER)
#include <intrin.h>
#else
#include <cpuid.h>
#endif
#endif

namespace nemc::thunk::bionic::zlib_detail {

// Exact Castagnoli (CRC-32C, reflected polynomial 0x82F63B78) slice-by-8 portable fallback.
inline std::uint32_t ComputeCrc32cScalar(std::uint32_t init_crc,
                                         const std::uint8_t* data,
                                         std::size_t len) noexcept {
    static const auto kT = []() {
        std::array<std::array<std::uint32_t, 256>, 8> t{};
        for (std::uint32_t i = 0; i < 256; ++i) {
            std::uint32_t c = i;
            for (int k = 0; k < 8; ++k) c = (c & 1U) ? (0x82F63B78U ^ (c >> 1)) : (c >> 1);
            t[0][i] = c;
        }
        for (int s = 1; s < 8; ++s) {
            for (std::uint32_t i = 0; i < 256; ++i) {
                t[s][i] = (t[s - 1][i] >> 8) ^ t[0][t[s - 1][i] & 0xFFU];
            }
        }
        return t;
    }();
    if (!data || len == 0) return init_crc;
    std::uint32_t crc = init_crc ^ 0xFFFFFFFFU;
    std::size_t i = 0;
    for (; i + 8U <= len; i += 8U) {
        std::uint32_t lo = 0;
        std::uint32_t hi = 0;
        std::memcpy(&lo, data + i, 4);
        std::memcpy(&hi, data + i + 4, 4);
        lo ^= crc;
        crc = kT[7][lo & 0xFFU] ^ kT[6][(lo >> 8) & 0xFFU] ^
              kT[5][(lo >> 16) & 0xFFU] ^ kT[4][lo >> 24] ^
              kT[3][hi & 0xFFU] ^ kT[2][(hi >> 8) & 0xFFU] ^
              kT[1][(hi >> 16) & 0xFFU] ^ kT[0][hi >> 24];
    }
    for (; i < len; ++i) crc = kT[0][(crc ^ data[i]) & 0xFFU] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFU;
}

#if defined(_M_X64) || defined(__x86_64__)
inline bool HostSupportsSse42Crc32c() noexcept {
    static const bool kSupported = []() noexcept -> bool {
#if defined(_MSC_VER)
        int info[4]{0, 0, 0, 0};
        __cpuid(info, 1);
        return (info[2] & (1 << 20)) != 0;
#else
        unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
        return (__get_cpuid(1, &eax, &ebx, &ecx, &edx) != 0) && ((ecx & (1U << 20)) != 0U);
#endif
    }();
    return kSupported;
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("sse4.2")))
#endif
inline std::uint32_t ComputeCrc32cSse42(std::uint32_t init_crc,
                                        const std::uint8_t* data,
                                        std::size_t len) noexcept {
    if (!data || len == 0) return init_crc;
    std::uint64_t crc = static_cast<std::uint64_t>(init_crc ^ 0xFFFFFFFFU);
    std::size_t i = 0;
    while (i < len && ((reinterpret_cast<std::uintptr_t>(data + i) & 7U) != 0U)) {
        crc = _mm_crc32_u8(static_cast<std::uint32_t>(crc), data[i++]);
    }
    for (; i + 32U <= len; i += 32U) {
        std::uint64_t w0 = 0, w1 = 0, w2 = 0, w3 = 0;
        std::memcpy(&w0, data + i, 8);
        std::memcpy(&w1, data + i + 8U, 8);
        std::memcpy(&w2, data + i + 16U, 8);
        std::memcpy(&w3, data + i + 24U, 8);
        crc = _mm_crc32_u64(crc, w0);
        crc = _mm_crc32_u64(crc, w1);
        crc = _mm_crc32_u64(crc, w2);
        crc = _mm_crc32_u64(crc, w3);
    }
    for (; i + 8U <= len; i += 8U) {
        std::uint64_t w = 0;
        std::memcpy(&w, data + i, 8);
        crc = _mm_crc32_u64(crc, w);
    }
    if (i + 4U <= len) {
        std::uint32_t w = 0;
        std::memcpy(&w, data + i, 4);
        crc = _mm_crc32_u32(static_cast<std::uint32_t>(crc), w);
        i += 4U;
    }
    while (i < len) {
        crc = _mm_crc32_u8(static_cast<std::uint32_t>(crc), data[i++]);
    }
    return static_cast<std::uint32_t>(crc) ^ 0xFFFFFFFFU;
}
#endif

inline std::uint32_t ComputeCrc32c(std::uint32_t init_crc,
                                   const std::uint8_t* data,
                                   std::size_t len) noexcept {
    if (!data || len == 0) return init_crc;
#if defined(_M_X64) || defined(__x86_64__)
    if (HostSupportsSse42Crc32c()) return ComputeCrc32cSse42(init_crc, data, len);
#endif
    return ComputeCrc32cScalar(init_crc, data, len);
}

inline void FastCrc32cExtend(void* user, GuestCpuState& st) noexcept {
    const std::uint32_t init = static_cast<std::uint32_t>(st.x[0]);
    const GuestAddr va = st.x[1];
    const std::size_t len = static_cast<std::size_t>(st.x[2]);
    if (len == 0 || va == 0) {
        st.x[0] = init;
        return;
    }
    const auto* ctx = static_cast<const BionicContext*>(user);
    if (!ctx->arena.Contains(va, len)) {
        st.x[0] = init;
        return;
    }
    st.x[0] = ComputeCrc32c(init, ctx->arena.HostPtr(va), len);
}

inline void FastCrc32cExtendScalar(void* user, GuestCpuState& st) noexcept {
    const std::uint32_t init = static_cast<std::uint32_t>(st.x[0]);
    const GuestAddr va = st.x[1];
    const std::size_t len = static_cast<std::size_t>(st.x[2]);
    if (len == 0 || va == 0) {
        st.x[0] = init;
        return;
    }
    const auto* ctx = static_cast<const BionicContext*>(user);
    if (!ctx->arena.Contains(va, len)) {
        st.x[0] = init;
        return;
    }
    st.x[0] = ComputeCrc32cScalar(init, ctx->arena.HostPtr(va), len);
}

inline void FastCrc32cValue(void* user, GuestCpuState& st) noexcept {
    const GuestAddr va = st.x[0];
    const std::size_t len = static_cast<std::size_t>(st.x[1]);
    if (len == 0 || va == 0) {
        st.x[0] = 0;
        return;
    }
    const auto* ctx = static_cast<const BionicContext*>(user);
    if (!ctx->arena.Contains(va, len)) {
        st.x[0] = 0;
        return;
    }
    st.x[0] = ComputeCrc32c(0U, ctx->arena.HostPtr(va), len);
}

inline void RegisterCrc32cThunks(const std::shared_ptr<BionicContext>& ctx) {
    auto& t = ctx->thunks;
    // Verified pure-C/scalar ARM64 exports from libminecraftpe.so (zero C++ STL structs).
    (void)t.RegisterFast("_ZN7leveldb6crc32c6ExtendEjPKcm", "libminecraftpe.so",
                         &FastCrc32cExtend, ctx.get(), false, 3);
    (void)t.RegisterFast("_ZN6crc32c6ExtendEjPKhm", "libminecraftpe.so",
                         &FastCrc32cExtend, ctx.get(), false, 3);
    (void)t.RegisterFast("_ZN6crc32c11ExtendArm64EjPKhm", "libminecraftpe.so",
                         &FastCrc32cExtend, ctx.get(), false, 3);
    (void)t.RegisterFast("_ZN6crc32c14ExtendPortableEjPKhm", "libminecraftpe.so",
                         &FastCrc32cExtendScalar, ctx.get(), false, 3);
    (void)t.RegisterFast("crc32c_extend", "libminecraftpe.so",
                         &FastCrc32cExtend, ctx.get(), false, 3);
    (void)t.RegisterFast("crc32c_value", "libminecraftpe.so",
                         &FastCrc32cValue, ctx.get(), false, 2);
}

} // namespace nemc::thunk::bionic::zlib_detail
