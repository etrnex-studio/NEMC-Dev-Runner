// SPDX-License-Identifier: Apache-2.0
// Registers extended bgfx/GLES3 thunks (compressed tex, samplers, sync, stencil, reflection, FBO).
#pragma once

#include "thunk/graphics/thunks/gles_thunk_state.hpp"

#include <algorithm>
#include <cstdint>
#include <memory>
#include <vector>

namespace nemc::thunk::graphics::detail {

inline void RegisterGlesExtThunks(const std::shared_ptr<GraphicsThunkState>& gs) {
    auto& t = gs->thunks;

    // Capability, precision & program reflection queries.
    (void)t.Register("glGetInternalformativ", "libGLESv2.so", [gs](GuestCpuState& st) {
        const std::int32_t bs = std::clamp<std::int32_t>(static_cast<std::int32_t>(st.x[3]), 0, 64);
        if (bs <= 0 || st.x[4] == 0) return;
        std::int32_t vals[64]{};
        gs->backend->GlGetInternalformativ(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1]),
                                           static_cast<std::uint32_t>(st.x[2]), bs, vals);
        (void)gs->arena.WriteBytes(st.x[4], vals, static_cast<std::size_t>(bs) * 4ULL);
    }, false, 5);
    (void)t.Register("glGetIntegeri_v", "libGLESv2.so", [gs](GuestCpuState& st) {
        std::int32_t vals[4]{};
        const std::size_t n = gs->backend->GlGetIntegerv(static_cast<std::uint32_t>(st.x[0]), vals, 4);
        if (n > 0 && st.x[2] != 0) (void)gs->arena.WriteBytes(st.x[2], vals, 4);
    }, false, 3);
    (void)t.Register("glGetInteger64v", "libGLESv2.so", [gs](GuestCpuState& st) {
        std::int32_t iv[4]{};
        const std::size_t n = gs->backend->GlGetIntegerv(static_cast<std::uint32_t>(st.x[0]), iv, 4);
        if (n > 0 && st.x[1] != 0) {
            std::int64_t out[4]{};
            for (std::size_t i = 0; i < n; ++i) out[i] = iv[i];
            (void)gs->arena.WriteBytes(st.x[1], out, n * 8ULL);
        }
    }, false, 2);
    auto reg_active = [&](const char* sym, bool is_uniform) {
        (void)t.Register(sym, "libGLESv2.so", [gs, is_uniform](GuestCpuState& st) {
            const std::int32_t bs = std::clamp<std::int32_t>(static_cast<std::int32_t>(st.x[2]), 0, 4096);
            std::vector<char> name_buf(static_cast<std::size_t>(std::max<std::int32_t>(bs, 1)), '\0');
            std::int32_t len = 0, sz = 1;
            std::uint32_t ty = 0x8B52U;
            if (is_uniform) {
                gs->backend->GlGetActiveUniform(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1]),
                                                bs, &len, &sz, &ty, name_buf.data());
            } else {
                gs->backend->GlGetActiveAttrib(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1]),
                                               bs, &len, &sz, &ty, name_buf.data());
            }
            if (st.x[3] != 0) (void)gs->arena.WriteBytes(st.x[3], &len, 4);
            if (st.x[4] != 0) (void)gs->arena.WriteBytes(st.x[4], &sz, 4);
            if (st.x[5] != 0) (void)gs->arena.WriteBytes(st.x[5], &ty, 4);
            if (st.x[6] != 0 && bs > 0) {
                (void)gs->arena.WriteBytes(st.x[6], name_buf.data(), static_cast<std::size_t>(std::min<std::int32_t>(len + 1, bs)));
            }
        }, false, 7);
    };
    reg_active("glGetActiveUniform", true);
    reg_active("glGetActiveAttrib", false);

    // GLES3 Uniform Buffer Objects (UBO).
    (void)t.Register("glGetUniformBlockIndex", "libGLESv2.so", [gs](GuestCpuState& st) {
        char name_buf[512];
        st.x[0] = gs->backend->GlGetUniformBlockIndex(static_cast<std::uint32_t>(st.x[0]),
                                                      gs->ReadCStringView(st.x[1], name_buf, sizeof(name_buf)));
    }, false, 2);
    (void)t.Register("glUniformBlockBinding", "libGLESv2.so", [gs](GuestCpuState& st) {
        gs->backend->GlUniformBlockBinding(static_cast<std::uint32_t>(st.x[0]),
                                           static_cast<std::uint32_t>(st.x[1]),
                                           static_cast<std::uint32_t>(st.x[2]));
    }, false, 3);
    (void)t.Register("glBindBufferBase", "libGLESv2.so", [gs](GuestCpuState& st) {
        gs->backend->GlBindBufferBase(static_cast<std::uint32_t>(st.x[0]),
                                      static_cast<std::uint32_t>(st.x[1]),
                                      static_cast<std::uint32_t>(st.x[2]));
    }, false, 3);
    (void)t.Register("glBindBufferRange", "libGLESv2.so", [gs](GuestCpuState& st) {
        gs->backend->GlBindBufferRange(static_cast<std::uint32_t>(st.x[0]),
                                       static_cast<std::uint32_t>(st.x[1]),
                                       static_cast<std::uint32_t>(st.x[2]),
                                       static_cast<std::int64_t>(st.x[3]),
                                       static_cast<std::int64_t>(st.x[4]));
    }, false, 5);
    (void)t.Register("glGetActiveUniformBlockiv", "libGLESv2.so", [gs](GuestCpuState& st) {
        std::int32_t v = 0;
        gs->backend->GlGetActiveUniformBlockiv(static_cast<std::uint32_t>(st.x[0]),
                                               static_cast<std::uint32_t>(st.x[1]),
                                               static_cast<std::uint32_t>(st.x[2]), &v);
        if (st.x[3] != 0) (void)gs->arena.WriteBytes(st.x[3], &v, 4);
    }, false, 4);
    (void)t.Register("glGetActiveUniformBlockName", "libGLESv2.so", [gs](GuestCpuState& st) {
        const std::int32_t bs = std::clamp<std::int32_t>(static_cast<std::int32_t>(st.x[2]), 0, 4096);
        std::vector<char> name_buf(static_cast<std::size_t>(std::max<std::int32_t>(bs, 1)), '\0');
        std::int32_t len = 0;
        gs->backend->GlGetActiveUniformBlockName(static_cast<std::uint32_t>(st.x[0]),
                                                 static_cast<std::uint32_t>(st.x[1]),
                                                 bs, &len, name_buf.data());
        if (st.x[3] != 0) (void)gs->arena.WriteBytes(st.x[3], &len, 4);
        if (st.x[4] != 0 && bs > 0) {
            (void)gs->arena.WriteBytes(st.x[4], name_buf.data(), static_cast<std::size_t>(std::min<std::int32_t>(len + 1, bs)));
        }
    }, false, 5);

    // Stencil, polygon offset, blend color & depth range.
    (void)t.Register("glDepthRangef", "libGLESv2.so", [gs](GuestCpuState& st) { gs->backend->GlDepthRangef(st.GetS(0), st.GetS(1)); }, true, 0);
    (void)t.Register("glBlendColor", "libGLESv2.so", [gs](GuestCpuState& st) { gs->backend->GlBlendColor(st.GetS(0), st.GetS(1), st.GetS(2), st.GetS(3)); }, true, 0);
    (void)t.Register("glPolygonOffset", "libGLESv2.so", [gs](GuestCpuState& st) { gs->backend->GlPolygonOffset(st.GetS(0), st.GetS(1)); }, true, 0);
    (void)t.Register("glStencilFunc", "libGLESv2.so", [gs](GuestCpuState& st) {
        gs->backend->GlStencilFunc(static_cast<std::uint32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1]), static_cast<std::uint32_t>(st.x[2]));
    }, false, 3);
    (void)t.Register("glStencilFuncSeparate", "libGLESv2.so", [gs](GuestCpuState& st) {
        gs->backend->GlStencilFuncSeparate(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1]),
                                           static_cast<std::int32_t>(st.x[2]), static_cast<std::uint32_t>(st.x[3]));
    }, false, 4);
    (void)t.Register("glStencilOp", "libGLESv2.so", [gs](GuestCpuState& st) {
        gs->backend->GlStencilOp(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1]), static_cast<std::uint32_t>(st.x[2]));
    }, false, 3);
    (void)t.Register("glStencilOpSeparate", "libGLESv2.so", [gs](GuestCpuState& st) {
        gs->backend->GlStencilOpSeparate(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1]),
                                         static_cast<std::uint32_t>(st.x[2]), static_cast<std::uint32_t>(st.x[3]));
    }, false, 4);
    (void)t.Register("glStencilMask", "libGLESv2.so", [gs](GuestCpuState& st) { gs->backend->GlStencilMask(static_cast<std::uint32_t>(st.x[0])); }, false, 1);
    (void)t.Register("glStencilMaskSeparate", "libGLESv2.so", [gs](GuestCpuState& st) {
        gs->backend->GlStencilMaskSeparate(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1]));
    }, false, 2);

    // Compressed textures, immutable storage, readbacks & FBO operations.
    (void)t.Register("glCompressedTexImage2D", "libGLESv2.so", [gs](GuestCpuState& st) {
        const std::int32_t isz = static_cast<std::int32_t>(st.x[6]);
        const void* ptr = gs->backend->GlHasUnpackBufferBound()
            ? reinterpret_cast<const void*>(static_cast<std::uintptr_t>(st.x[7]))
            : ((st.x[7] != 0 && isz > 0 && gs->arena.Contains(st.x[7], static_cast<std::size_t>(isz)))
                   ? static_cast<const void*>(gs->arena.HostPtr(st.x[7])) : nullptr);
        gs->backend->GlCompressedTexImage2D(static_cast<std::uint32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1]),
                                            static_cast<std::uint32_t>(st.x[2]), static_cast<std::int32_t>(st.x[3]),
                                            static_cast<std::int32_t>(st.x[4]), static_cast<std::int32_t>(st.x[5]), isz, ptr);
    }, false, 8);
    (void)t.Register("glCompressedTexSubImage2D", "libGLESv2.so", [gs](GuestCpuState& st) {
        const std::int32_t isz = static_cast<std::int32_t>(st.x[7]);
        GuestAddr data_va = 0;
        (void)gs->arena.ReadBytes(st.sp, &data_va, 8);
        const void* ptr = gs->backend->GlHasUnpackBufferBound()
            ? reinterpret_cast<const void*>(static_cast<std::uintptr_t>(data_va))
            : ((data_va != 0 && isz > 0 && gs->arena.Contains(data_va, static_cast<std::size_t>(isz)))
                   ? static_cast<const void*>(gs->arena.HostPtr(data_va)) : nullptr);
        gs->backend->GlCompressedTexSubImage2D(static_cast<std::uint32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1]),
                                               static_cast<std::int32_t>(st.x[2]), static_cast<std::int32_t>(st.x[3]),
                                               static_cast<std::int32_t>(st.x[4]), static_cast<std::int32_t>(st.x[5]),
                                               static_cast<std::uint32_t>(st.x[6]), isz, ptr);
    }, false, 8);
    (void)t.Register("glTexStorage2D", "libGLESv2.so", [gs](GuestCpuState& st) {
        gs->backend->GlTexStorage2D(static_cast<std::uint32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1]),
                                    static_cast<std::uint32_t>(st.x[2]), static_cast<std::int32_t>(st.x[3]),
                                    static_cast<std::int32_t>(st.x[4]));
    }, false, 5);
    (void)t.Register("glTexStorage3D", "libGLESv2.so", [gs](GuestCpuState& st) {
        gs->backend->GlTexStorage3D(static_cast<std::uint32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1]),
                                    static_cast<std::uint32_t>(st.x[2]), static_cast<std::int32_t>(st.x[3]),
                                    static_cast<std::int32_t>(st.x[4]), static_cast<std::int32_t>(st.x[5]));
    }, false, 6);
    (void)t.Register("glTexImage3D", "libGLESv2.so", [gs](GuestCpuState& st) {
        std::uint64_t ty = 0, px_va = 0;
        (void)gs->arena.ReadBytes(st.sp, &ty, 8);
        (void)gs->arena.ReadBytes(st.sp + 8, &px_va, 8);
        const void* px = gs->backend->GlHasUnpackBufferBound()
            ? reinterpret_cast<const void*>(static_cast<std::uintptr_t>(px_va))
            : ((px_va != 0 && gs->arena.Contains(px_va, 1)) ? static_cast<const void*>(gs->arena.HostPtr(px_va)) : nullptr);
        gs->backend->GlTexImage3D(static_cast<std::uint32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1]),
                                  static_cast<std::int32_t>(st.x[2]), static_cast<std::int32_t>(st.x[3]),
                                  static_cast<std::int32_t>(st.x[4]), static_cast<std::int32_t>(st.x[5]),
                                  static_cast<std::int32_t>(st.x[6]), static_cast<std::uint32_t>(st.x[7]),
                                  static_cast<std::uint32_t>(ty), px);
    }, false, 8);
    (void)t.Register("glTexSubImage3D", "libGLESv2.so", [gs](GuestCpuState& st) {
        std::uint64_t fmt = 0, ty = 0, px_va = 0;
        (void)gs->arena.ReadBytes(st.sp, &fmt, 8);
        (void)gs->arena.ReadBytes(st.sp + 8, &ty, 8);
        (void)gs->arena.ReadBytes(st.sp + 16, &px_va, 8);
        const void* px = gs->backend->GlHasUnpackBufferBound()
            ? reinterpret_cast<const void*>(static_cast<std::uintptr_t>(px_va))
            : ((px_va != 0 && gs->arena.Contains(px_va, 1)) ? static_cast<const void*>(gs->arena.HostPtr(px_va)) : nullptr);
        gs->backend->GlTexSubImage3D(static_cast<std::uint32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1]),
                                     static_cast<std::int32_t>(st.x[2]), static_cast<std::int32_t>(st.x[3]),
                                     static_cast<std::int32_t>(st.x[4]), static_cast<std::int32_t>(st.x[5]),
                                     static_cast<std::int32_t>(st.x[6]), static_cast<std::int32_t>(st.x[7]),
                                     static_cast<std::uint32_t>(fmt), static_cast<std::uint32_t>(ty), px);
    }, false, 8);
    (void)t.Register("glFramebufferTextureLayer", "libGLESv2.so", [gs](GuestCpuState& st) {
        gs->backend->GlFramebufferTextureLayer(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1]),
                                               static_cast<std::uint32_t>(st.x[2]), static_cast<std::int32_t>(st.x[3]),
                                               static_cast<std::int32_t>(st.x[4]));
    }, false, 5);
    (void)t.Register("glLineWidth", "libGLESv2.so", [gs](GuestCpuState& st) { gs->backend->GlLineWidth(st.GetS(0)); }, true, 0);
    (void)t.Register("glVertexAttrib1f", "libGLESv2.so", [gs](GuestCpuState& st) { gs->backend->GlVertexAttrib4f(static_cast<std::uint32_t>(st.x[0]), st.GetS(0), 0.0f, 0.0f, 1.0f); }, true, 1);
    (void)t.Register("glVertexAttrib2f", "libGLESv2.so", [gs](GuestCpuState& st) { gs->backend->GlVertexAttrib4f(static_cast<std::uint32_t>(st.x[0]), st.GetS(0), st.GetS(1), 0.0f, 1.0f); }, true, 1);
    (void)t.Register("glVertexAttrib3f", "libGLESv2.so", [gs](GuestCpuState& st) { gs->backend->GlVertexAttrib4f(static_cast<std::uint32_t>(st.x[0]), st.GetS(0), st.GetS(1), st.GetS(2), 1.0f); }, true, 1);
    (void)t.Register("glVertexAttrib4f", "libGLESv2.so", [gs](GuestCpuState& st) { gs->backend->GlVertexAttrib4f(static_cast<std::uint32_t>(st.x[0]), st.GetS(0), st.GetS(1), st.GetS(2), st.GetS(3)); }, true, 1);
    (void)t.Register("glVertexAttrib4fv", "libGLESv2.so", [gs](GuestCpuState& st) {
        float v[4]{0.0f, 0.0f, 0.0f, 1.0f};
        if (st.x[1] != 0 && gs->arena.ReadBytes(st.x[1], v, 16)) gs->backend->GlVertexAttrib4f(static_cast<std::uint32_t>(st.x[0]), v[0], v[1], v[2], v[3]);
    }, false, 2);
    (void)t.Register("glReadPixels", "libGLESv2.so", [gs](GuestCpuState& st) {
        const std::int32_t w = static_cast<std::int32_t>(st.x[2]), h = static_cast<std::int32_t>(st.x[3]);
        const std::size_t bytes = (w > 0 && h > 0) ? static_cast<std::size_t>(w) * static_cast<std::size_t>(h) * 4ULL : 0ULL;
        void* px = (st.x[6] != 0 && bytes > 0 && gs->arena.Contains(st.x[6], bytes))
            ? static_cast<void*>(gs->arena.HostPtr(st.x[6])) : nullptr;
        gs->backend->GlReadPixels(static_cast<std::int32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1]), w, h,
                                  static_cast<std::uint32_t>(st.x[4]), static_cast<std::uint32_t>(st.x[5]), px, px ? bytes : 0ULL);
    }, false, 7);
    (void)t.Register("glDrawBuffers", "libGLESv2.so", [gs](GuestCpuState& st) {
        const std::int32_t n = std::clamp<std::int32_t>(static_cast<std::int32_t>(st.x[0]), 0, 16);
        if (n <= 0 || st.x[1] == 0) return;
        std::uint32_t bufs[16]{};
        if (gs->arena.ReadBytes(st.x[1], bufs, static_cast<std::size_t>(n) * 4ULL)) gs->backend->GlDrawBuffers(n, bufs);
    }, false, 2);
    (void)t.Register("glReadBuffer", "libGLESv2.so", [gs](GuestCpuState& st) { gs->backend->GlReadBuffer(static_cast<std::uint32_t>(st.x[0])); }, false, 1);
    (void)t.Register("glRenderbufferStorageMultisample", "libGLESv2.so", [gs](GuestCpuState& st) {
        gs->backend->GlRenderbufferStorageMultisample(static_cast<std::uint32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1]),
                                                      static_cast<std::uint32_t>(st.x[2]), static_cast<std::int32_t>(st.x[3]),
                                                      static_cast<std::int32_t>(st.x[4]));
    }, false, 5);
    (void)t.Register("glBlitFramebuffer", "libGLESv2.so", [gs](GuestCpuState& st) {
        std::uint64_t mask = 0, filter = 0;
        (void)gs->arena.ReadBytes(st.sp, &mask, 8);
        (void)gs->arena.ReadBytes(st.sp + 8, &filter, 8);
        gs->backend->GlBlitFramebuffer(static_cast<std::int32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1]),
                                       static_cast<std::int32_t>(st.x[2]), static_cast<std::int32_t>(st.x[3]),
                                       static_cast<std::int32_t>(st.x[4]), static_cast<std::int32_t>(st.x[5]),
                                       static_cast<std::int32_t>(st.x[6]), static_cast<std::int32_t>(st.x[7]),
                                       static_cast<std::uint32_t>(mask), static_cast<std::uint32_t>(filter));
    }, false, 8);

    // Unsigned uniforms, clear buffers & ranged draws.
    auto reg_ui = [&](const char* sym, std::int32_t comps) {
        (void)t.Register(sym, "libGLESv2.so", [gs, comps](GuestCpuState& st) {
            gs->FlushUniformRing(st);
            const std::uint32_t v[4] = {static_cast<std::uint32_t>(st.x[1]), static_cast<std::uint32_t>(st.x[2]),
                                        static_cast<std::uint32_t>(st.x[3]), static_cast<std::uint32_t>(st.x[4])};
            gs->backend->GlUniformUiv(comps, static_cast<std::int32_t>(st.x[0]), 1, v);
        }, false, static_cast<std::uint8_t>(comps + 1));
    };
    auto reg_uiv = [&](const char* sym, std::int32_t comps) {
        (void)t.Register(sym, "libGLESv2.so", [gs, comps](GuestCpuState& st) {
            gs->FlushUniformRing(st);
            const std::int32_t count = static_cast<std::int32_t>(st.x[1]);
            const std::size_t bytes = (count > 0) ? static_cast<std::size_t>(count) * static_cast<std::size_t>(comps) * 4ULL : 0ULL;
            if (bytes == 0 || !gs->arena.Contains(st.x[2], bytes)) return;
            gs->backend->GlUniformUiv(comps, static_cast<std::int32_t>(st.x[0]), count,
                                      reinterpret_cast<const std::uint32_t*>(gs->arena.HostPtr(st.x[2])));
        }, false, 3);
    };
    reg_ui("glUniform1ui", 1); reg_ui("glUniform2ui", 2); reg_ui("glUniform3ui", 3); reg_ui("glUniform4ui", 4);
    reg_uiv("glUniform1uiv", 1); reg_uiv("glUniform2uiv", 2); reg_uiv("glUniform3uiv", 3); reg_uiv("glUniform4uiv", 4);

    auto reg_cbuf = [&](const char* sym, std::uint8_t kind) {
        (void)t.Register(sym, "libGLESv2.so", [gs, kind](GuestCpuState& st) {
            const void* ptr = (st.x[2] != 0 && gs->arena.Contains(st.x[2], 16)) ? gs->arena.HostPtr(st.x[2]) : nullptr;
            gs->backend->GlClearBuffer(static_cast<std::uint32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1]), kind, ptr, 0.0f, 0);
        }, false, 3);
    };
    reg_cbuf("glClearBufferfv", 0); reg_cbuf("glClearBufferiv", 1); reg_cbuf("glClearBufferuiv", 2);
    (void)t.Register("glClearBufferfi", "libGLESv2.so", [gs](GuestCpuState& st) {
        gs->backend->GlClearBuffer(static_cast<std::uint32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1]), 3,
                                   nullptr, st.GetS(0), static_cast<std::int32_t>(st.x[2]));
    }, true, 3);
    (void)t.RegisterFast("glDrawRangeElements", "libGLESv2.so", [](void* u, GuestCpuState& st) {
        auto* g = static_cast<GraphicsThunkState*>(u);
        g->FlushUniformRing(st);
        g->backend->GlDrawRangeElements(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1]),
                                        static_cast<std::uint32_t>(st.x[2]), static_cast<std::int32_t>(st.x[3]),
                                        static_cast<std::uint32_t>(st.x[4]), static_cast<std::uintptr_t>(st.x[5]));
    }, gs.get(), false, 6);

    // Samplers, queries & fence sync objects.
    auto reg_gen_del_is = [&](GlObjectKind kind, const char* gen, const char* del, const char* is_fn) {
        (void)t.Register(gen, "libGLESv2.so", [gs, kind](GuestCpuState& st) {
            const std::int32_t n = static_cast<std::int32_t>(st.x[0]);
            if (n <= 0 || n > 4096 || st.x[1] == 0) return;
            std::uint32_t stack_ids[16]{};
            std::vector<std::uint32_t> heap_ids;
            std::uint32_t* ptr = stack_ids;
            if (n > 16) { heap_ids.resize(static_cast<std::size_t>(n)); ptr = heap_ids.data(); }
            gs->backend->GlGenObjects(kind, n, ptr);
            (void)gs->arena.WriteBytes(st.x[1], ptr, static_cast<std::size_t>(n) * 4ULL);
        }, false, 2);
        (void)t.Register(del, "libGLESv2.so", [gs, kind](GuestCpuState& st) {
            const std::int32_t n = static_cast<std::int32_t>(st.x[0]);
            if (n <= 0 || n > 4096 || st.x[1] == 0) return;
            std::uint32_t stack_ids[16]{};
            std::vector<std::uint32_t> heap_ids;
            std::uint32_t* ptr = stack_ids;
            if (n > 16) { heap_ids.resize(static_cast<std::size_t>(n)); ptr = heap_ids.data(); }
            if (gs->arena.ReadBytes(st.x[1], ptr, static_cast<std::size_t>(n) * 4ULL)) gs->backend->GlDeleteObjects(kind, n, ptr);
        }, false, 2);
        (void)t.Register(is_fn, "libGLESv2.so", [gs, kind](GuestCpuState& st) {
            st.x[0] = gs->backend->GlIsObject(kind, static_cast<std::uint32_t>(st.x[0])) ? 1ULL : 0ULL;
        }, false, 1);
    };
    reg_gen_del_is(GlObjectKind::Sampler, "glGenSamplers", "glDeleteSamplers", "glIsSampler");
    reg_gen_del_is(GlObjectKind::Query, "glGenQueries", "glDeleteQueries", "glIsQuery");
    (void)t.RegisterFast("glBindSampler", "libGLESv2.so", [](void* u, GuestCpuState& st) {
        static_cast<GraphicsThunkState*>(u)->backend->GlBindSampler(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1]));
    }, gs.get(), false, 2);
    (void)t.Register("glSamplerParameteri", "libGLESv2.so", [gs](GuestCpuState& st) {
        gs->backend->GlSamplerParameteri(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1]), static_cast<std::int32_t>(st.x[2]));
    }, false, 3);
    (void)t.Register("glSamplerParameterf", "libGLESv2.so", [gs](GuestCpuState& st) {
        gs->backend->GlSamplerParameterf(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1]), st.GetS(0));
    }, true, 2);

    (void)t.Register("glFenceSync", "libGLESv2.so", [gs](GuestCpuState& st) {
        st.x[0] = gs->backend->GlFenceSync(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1]));
    }, false, 2);
    (void)t.Register("glDeleteSync", "libGLESv2.so", [gs](GuestCpuState& st) { gs->backend->GlDeleteSync(st.x[0]); }, false, 1);
    (void)t.Register("glClientWaitSync", "libGLESv2.so", [gs](GuestCpuState& st) {
        st.x[0] = gs->backend->GlClientWaitSync(st.x[0], static_cast<std::uint32_t>(st.x[1]), st.x[2]);
    }, false, 3);
    (void)t.Register("glWaitSync", "libGLESv2.so", [gs](GuestCpuState& st) {
        gs->backend->GlWaitSync(st.x[0], static_cast<std::uint32_t>(st.x[1]), st.x[2]);
    }, false, 3);
    (void)t.Register("glIsSync", "libGLESv2.so", [gs](GuestCpuState& st) { st.x[0] = gs->backend->GlIsSync(st.x[0]) ? 1ULL : 0ULL; }, false, 1);
    (void)t.Register("glGetSynciv", "libGLESv2.so", [gs](GuestCpuState& st) {
        const std::int32_t bs = std::clamp<std::int32_t>(static_cast<std::int32_t>(st.x[2]), 0, 16);
        std::int32_t vals[16]{};
        std::int32_t len = 0;
        gs->backend->GlGetSynciv(st.x[0], static_cast<std::uint32_t>(st.x[1]), bs, &len, vals);
        if (st.x[3] != 0) (void)gs->arena.WriteBytes(st.x[3], &len, 4);
        if (st.x[4] != 0 && len > 0) (void)gs->arena.WriteBytes(st.x[4], vals, static_cast<std::size_t>(std::min(len, bs)) * 4ULL);
    }, false, 5);
}

} // namespace nemc::thunk::graphics::detail
