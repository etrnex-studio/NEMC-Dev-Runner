// SPDX-License-Identifier: Apache-2.0
// Registers GLES3 3D compressed texture, rectangular matrix, integer attrib & buffer-copy thunks.
#pragma once

#include "thunk/graphics/thunks/gles_thunk_state.hpp"

#include <cstdint>
#include <memory>

namespace nemc::thunk::graphics::detail {

inline void RegisterGles3dTerrainThunks(const std::shared_ptr<GraphicsThunkState>& gs) {
    auto& t = gs->thunks;

    auto reg_mat_rect = [&](const char* sym, std::int32_t cols, std::int32_t rows) {
        (void)t.Register(sym, "libGLESv2.so", [gs, cols, rows](GuestCpuState& st) {
            gs->FlushUniformRing(st);
            const std::int32_t count = static_cast<std::int32_t>(st.x[1]);
            const std::size_t bytes = (count > 0)
                ? static_cast<std::size_t>(count) * static_cast<std::size_t>(cols * rows) * 4ULL : 0ULL;
            if (bytes == 0 || !gs->arena.Contains(st.x[3], bytes)) return;
            gs->backend->GlUniformMatrixRectFv(
                cols, rows, static_cast<std::int32_t>(st.x[0]), count, (st.x[2] & 0xFFU) != 0,
                reinterpret_cast<const float*>(gs->arena.HostPtr(st.x[3])));
        }, false, 4);
    };
    reg_mat_rect("glUniformMatrix2x3fv", 2, 3);
    reg_mat_rect("glUniformMatrix3x2fv", 3, 2);
    reg_mat_rect("glUniformMatrix2x4fv", 2, 4);
    reg_mat_rect("glUniformMatrix4x2fv", 4, 2);
    reg_mat_rect("glUniformMatrix3x4fv", 3, 4);
    reg_mat_rect("glUniformMatrix4x3fv", 4, 3);

    (void)t.Register("glGetFragDataLocation", "libGLESv2.so", [gs](GuestCpuState& st) {
        char name_buf[512];
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(
            gs->backend->GlGetFragDataLocation(static_cast<std::uint32_t>(st.x[0]),
                                               gs->ReadCStringView(st.x[1], name_buf, sizeof(name_buf)))));
    }, false, 2);

    (void)t.Register("glVertexAttribI4i", "libGLESv2.so", [gs](GuestCpuState& st) {
        gs->backend->GlVertexAttribI4i(
            static_cast<std::uint32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1]),
            static_cast<std::int32_t>(st.x[2]), static_cast<std::int32_t>(st.x[3]),
            static_cast<std::int32_t>(st.x[4]));
    }, false, 5);
    (void)t.Register("glVertexAttribI4iv", "libGLESv2.so", [gs](GuestCpuState& st) {
        std::int32_t v[4]{};
        if (st.x[1] != 0 && gs->arena.ReadBytes(st.x[1], v, 16)) {
            gs->backend->GlVertexAttribI4i(static_cast<std::uint32_t>(st.x[0]), v[0], v[1], v[2], v[3]);
        }
    }, false, 2);
    (void)t.Register("glVertexAttribI4ui", "libGLESv2.so", [gs](GuestCpuState& st) {
        gs->backend->GlVertexAttribI4ui(
            static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1]),
            static_cast<std::uint32_t>(st.x[2]), static_cast<std::uint32_t>(st.x[3]),
            static_cast<std::uint32_t>(st.x[4]));
    }, false, 5);
    (void)t.Register("glVertexAttribI4uiv", "libGLESv2.so", [gs](GuestCpuState& st) {
        std::uint32_t v[4]{};
        if (st.x[1] != 0 && gs->arena.ReadBytes(st.x[1], v, 16)) {
            gs->backend->GlVertexAttribI4ui(static_cast<std::uint32_t>(st.x[0]), v[0], v[1], v[2], v[3]);
        }
    }, false, 2);

    (void)t.Register("glSamplerParameterfv", "libGLESv2.so", [gs](GuestCpuState& st) {
        if (st.x[2] != 0 && gs->arena.Contains(st.x[2], 4)) {
            gs->backend->GlSamplerParameterfv(static_cast<std::uint32_t>(st.x[0]),
                                              static_cast<std::uint32_t>(st.x[1]),
                                              reinterpret_cast<const float*>(gs->arena.HostPtr(st.x[2])));
        }
    }, false, 3);
    (void)t.Register("glSamplerParameteriv", "libGLESv2.so", [gs](GuestCpuState& st) {
        if (st.x[2] != 0 && gs->arena.Contains(st.x[2], 4)) {
            gs->backend->GlSamplerParameteriv(static_cast<std::uint32_t>(st.x[0]),
                                              static_cast<std::uint32_t>(st.x[1]),
                                              reinterpret_cast<const std::int32_t*>(gs->arena.HostPtr(st.x[2])));
        }
    }, false, 3);

    (void)t.Register("glCopyTexSubImage3D", "libGLESv2.so", [gs](GuestCpuState& st) {
        std::uint64_t h = 0;
        (void)gs->arena.ReadBytes(st.sp, &h, 8);
        gs->backend->GlCopyTexSubImage3D(
            static_cast<std::uint32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1]),
            static_cast<std::int32_t>(st.x[2]), static_cast<std::int32_t>(st.x[3]),
            static_cast<std::int32_t>(st.x[4]), static_cast<std::int32_t>(st.x[5]),
            static_cast<std::int32_t>(st.x[6]), static_cast<std::int32_t>(st.x[7]),
            static_cast<std::int32_t>(h));
    }, false, 8);

    (void)t.Register("glCompressedTexImage3D", "libGLESv2.so", [gs](GuestCpuState& st) {
        const std::int32_t isz = static_cast<std::int32_t>(st.x[7]);
        GuestAddr data_va = 0;
        (void)gs->arena.ReadBytes(st.sp, &data_va, 8);
        const void* ptr = gs->backend->GlHasUnpackBufferBound()
            ? reinterpret_cast<const void*>(static_cast<std::uintptr_t>(data_va))
            : ((data_va != 0 && isz > 0 && gs->arena.Contains(data_va, static_cast<std::size_t>(isz)))
                   ? static_cast<const void*>(gs->arena.HostPtr(data_va)) : nullptr);
        gs->backend->GlCompressedTexImage3D(
            static_cast<std::uint32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1]),
            static_cast<std::uint32_t>(st.x[2]), static_cast<std::int32_t>(st.x[3]),
            static_cast<std::int32_t>(st.x[4]), static_cast<std::int32_t>(st.x[5]),
            static_cast<std::int32_t>(st.x[6]), isz, ptr);
    }, false, 8);

    (void)t.Register("glCompressedTexSubImage3D", "libGLESv2.so", [gs](GuestCpuState& st) {
        std::uint64_t fmt = 0, isz_raw = 0, data_va = 0;
        (void)gs->arena.ReadBytes(st.sp, &fmt, 8);
        (void)gs->arena.ReadBytes(st.sp + 8, &isz_raw, 8);
        (void)gs->arena.ReadBytes(st.sp + 16, &data_va, 8);
        const std::int32_t isz = static_cast<std::int32_t>(isz_raw);
        const void* ptr = gs->backend->GlHasUnpackBufferBound()
            ? reinterpret_cast<const void*>(static_cast<std::uintptr_t>(data_va))
            : ((data_va != 0 && isz > 0 && gs->arena.Contains(data_va, static_cast<std::size_t>(isz)))
                   ? static_cast<const void*>(gs->arena.HostPtr(data_va)) : nullptr);
        gs->backend->GlCompressedTexSubImage3D(
            static_cast<std::uint32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1]),
            static_cast<std::int32_t>(st.x[2]), static_cast<std::int32_t>(st.x[3]),
            static_cast<std::int32_t>(st.x[4]), static_cast<std::int32_t>(st.x[5]),
            static_cast<std::int32_t>(st.x[6]), static_cast<std::int32_t>(st.x[7]),
            static_cast<std::uint32_t>(fmt), isz, ptr);
    }, false, 8);

    (void)t.Register("glCopyBufferSubData", "libGLESv2.so", [gs](GuestCpuState& st) {
        gs->backend->GlCopyBufferSubData(
            static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1]),
            static_cast<std::int64_t>(st.x[2]), static_cast<std::int64_t>(st.x[3]),
            static_cast<std::int64_t>(st.x[4]));
    }, false, 5);

    auto reg_va_fv = [&](const char* sym, std::size_t comps) {
        (void)t.Register(sym, "libGLESv2.so", [gs, comps](GuestCpuState& st) {
            float v[4]{0.0f, 0.0f, 0.0f, 1.0f};
            if (st.x[1] != 0 && gs->arena.ReadBytes(st.x[1], v, comps * 4ULL)) {
                gs->backend->GlVertexAttrib4f(static_cast<std::uint32_t>(st.x[0]), v[0], v[1], v[2], v[3]);
            }
        }, false, 2);
    };
    reg_va_fv("glVertexAttrib1fv", 1);
    reg_va_fv("glVertexAttrib2fv", 2);
    reg_va_fv("glVertexAttrib3fv", 3);
}

} // namespace nemc::thunk::graphics::detail
