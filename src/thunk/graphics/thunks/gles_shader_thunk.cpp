// SPDX-License-Identifier: Apache-2.0
// Implements flat RegisterFast GLES3 shader, program, uniform, buffer, texture & FBO thunks.
#include "thunk/graphics/cache/graphics_cache_verify.hpp"
#include "thunk/graphics/thunks/gles_thunk_state.hpp"

#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>

namespace nemc::thunk::graphics::detail {

namespace {

inline GraphicsThunkState* Gs(void* u) noexcept { return static_cast<GraphicsThunkState*>(u); }

void FastGlUseProgram(void* u, GuestCpuState& st) {
    auto* g = Gs(u); g->FlushUniformRing(st);
    g->backend->GlUseProgram(static_cast<std::uint32_t>(st.x[0]));
}
void FastGlLinkProgram(void* u, GuestCpuState& st) {
    auto* g = Gs(u); g->FlushUniformRing(st);
    g->backend->GlLinkProgram(static_cast<std::uint32_t>(st.x[0]));
}
void FastGlDeleteProgram(void* u, GuestCpuState& st) {
    auto* g = Gs(u); g->FlushUniformRing(st);
    g->backend->GlDeleteProgram(static_cast<std::uint32_t>(st.x[0]));
}
void FastGlUniform1i(void* u, GuestCpuState& st) {
    auto* g = Gs(u); g->FlushUniformRing(st);
    g->backend->GlUniform1i(static_cast<std::int32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1]));
}
template <std::int32_t C>
void FastGlUniformIRegs(void* u, GuestCpuState& st) {
    auto* g = Gs(u); g->FlushUniformRing(st);
    const std::int32_t v[4] = {static_cast<std::int32_t>(st.x[1]), static_cast<std::int32_t>(st.x[2]),
                               static_cast<std::int32_t>(st.x[3]), static_cast<std::int32_t>(st.x[4])};
    g->backend->GlUniformIv(C, static_cast<std::int32_t>(st.x[0]), 1, v);
}
void FastGlUniform1f(void* u, GuestCpuState& st) { auto* g = Gs(u); g->FlushUniformRing(st); g->backend->GlUniform1f(static_cast<std::int32_t>(st.x[0]), st.GetS(0)); }
void FastGlUniform2f(void* u, GuestCpuState& st) { auto* g = Gs(u); g->FlushUniformRing(st); g->backend->GlUniform2f(static_cast<std::int32_t>(st.x[0]), st.GetS(0), st.GetS(1)); }
void FastGlUniform3f(void* u, GuestCpuState& st) { auto* g = Gs(u); g->FlushUniformRing(st); g->backend->GlUniform3f(static_cast<std::int32_t>(st.x[0]), st.GetS(0), st.GetS(1), st.GetS(2)); }
void FastGlUniform4f(void* u, GuestCpuState& st) { auto* g = Gs(u); g->FlushUniformRing(st); g->backend->GlUniform4f(static_cast<std::int32_t>(st.x[0]), st.GetS(0), st.GetS(1), st.GetS(2), st.GetS(3)); }
template <std::int32_t C>
void FastGlUniformIv(void* u, GuestCpuState& st) {
    auto* g = Gs(u); g->FlushUniformRing(st);
    const std::int32_t n = static_cast<std::int32_t>(st.x[1]);
    const std::size_t bytes = (n > 0) ? static_cast<std::size_t>(n) * static_cast<std::size_t>(C) * 4ULL : 0ULL;
    if (bytes == 0 || !g->arena.Contains(st.x[2], bytes)) return;
    g->backend->GlUniformIv(C, static_cast<std::int32_t>(st.x[0]), n, reinterpret_cast<const std::int32_t*>(g->arena.HostPtr(st.x[2])));
}
template <std::int32_t C>
void FastGlUniformFv(void* u, GuestCpuState& st) {
    auto* g = Gs(u); g->FlushUniformRing(st);
    const std::int32_t n = static_cast<std::int32_t>(st.x[1]);
    const std::size_t bytes = (n > 0) ? static_cast<std::size_t>(n) * static_cast<std::size_t>(C) * 4ULL : 0ULL;
    if (bytes == 0 || !g->arena.Contains(st.x[2], bytes)) return;
    g->backend->GlUniformFv(C, static_cast<std::int32_t>(st.x[0]), n, reinterpret_cast<const float*>(g->arena.HostPtr(st.x[2])));
}
template <std::int32_t D>
void FastGlUniformMat(void* u, GuestCpuState& st) {
    auto* g = Gs(u); g->FlushUniformRing(st);
    const std::int32_t n = static_cast<std::int32_t>(st.x[1]);
    const std::size_t bytes = (n > 0) ? static_cast<std::size_t>(n) * static_cast<std::size_t>(D * D) * 4ULL : 0ULL;
    if (bytes == 0 || !g->arena.Contains(st.x[3], bytes)) return;
    g->backend->GlUniformMatrixFv(D, static_cast<std::int32_t>(st.x[0]), n, (st.x[2] & 0xFFU) != 0,
                                  reinterpret_cast<const float*>(g->arena.HostPtr(st.x[3])));
}
template <GlObjectKind K>
void FastGlBindObj(void* u, GuestCpuState& st) {
    const std::uint32_t tgt = (K == GlObjectKind::VertexArray) ? 0U : static_cast<std::uint32_t>(st.x[0]);
    const std::uint32_t id = (K == GlObjectKind::VertexArray) ? static_cast<std::uint32_t>(st.x[0]) : static_cast<std::uint32_t>(st.x[1]);
    Gs(u)->backend->GlBindObject(K, tgt, id);
}
void FastGlBufferData(void* u, GuestCpuState& st) {
    auto* g = Gs(u);
    const std::int64_t sz = static_cast<std::int64_t>(st.x[1]);
    const void* ptr = (st.x[2] != 0 && sz > 0 && g->arena.Contains(st.x[2], static_cast<std::size_t>(sz)))
        ? static_cast<const void*>(g->arena.HostPtr(st.x[2])) : nullptr;
    g->backend->GlBufferData(static_cast<std::uint32_t>(st.x[0]), sz, ptr, static_cast<std::uint32_t>(st.x[3]));
}
void FastGlBufferSubData(void* u, GuestCpuState& st) {
    auto* g = Gs(u);
    const std::int64_t sz = static_cast<std::int64_t>(st.x[2]);
    const void* ptr = (st.x[3] != 0 && sz > 0 && g->arena.Contains(st.x[3], static_cast<std::size_t>(sz)))
        ? static_cast<const void*>(g->arena.HostPtr(st.x[3])) : nullptr;
    g->backend->GlBufferSubData(static_cast<std::uint32_t>(st.x[0]), static_cast<std::int64_t>(st.x[1]), sz, ptr);
}
void FastGlActiveTexture(void* u, GuestCpuState& st) { Gs(u)->backend->GlActiveTexture(static_cast<std::uint32_t>(st.x[0])); }
void FastGlTexParameteri(void* u, GuestCpuState& st) { Gs(u)->backend->GlTexParameteri(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1]), static_cast<std::int32_t>(st.x[2])); }
void FastGlTexParameterf(void* u, GuestCpuState& st) { Gs(u)->backend->GlTexParameterf(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1]), st.GetS(0)); }
void FastGlGenerateMipmap(void* u, GuestCpuState& st) { Gs(u)->backend->GlGenerateMipmap(static_cast<std::uint32_t>(st.x[0])); }
void FastGlGetUniformLocation(void* u, GuestCpuState& st) {
    auto* g = Gs(u); char nb[512];
    st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(g->backend->GlGetUniformLocation(static_cast<std::uint32_t>(st.x[0]), g->ReadCStringView(st.x[1], nb, sizeof(nb)))));
}
void FastGlGetAttribLocation(void* u, GuestCpuState& st) {
    auto* g = Gs(u); char nb[512];
    st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(g->backend->GlGetAttribLocation(static_cast<std::uint32_t>(st.x[0]), g->ReadCStringView(st.x[1], nb, sizeof(nb)))));
}

void RegisterShaderAndProgramThunks(const std::shared_ptr<GraphicsThunkState>& gs) {
    auto& t = gs->thunks;
    void* u = gs.get();
    (void)t.Register("glCreateShader", "libGLESv2.so", [gs](GuestCpuState& st) { st.x[0] = gs->backend->GlCreateShader(static_cast<std::uint32_t>(st.x[0])); }, false, 1);
    (void)t.Register("glDeleteShader", "libGLESv2.so", [gs](GuestCpuState& st) { gs->backend->GlDeleteShader(static_cast<std::uint32_t>(st.x[0])); }, false, 1);
    (void)t.Register("glIsShader", "libGLESv2.so", [gs](GuestCpuState& st) { st.x[0] = gs->backend->GlIsShader(static_cast<std::uint32_t>(st.x[0])) ? 1ULL : 0ULL; }, false, 1);
    (void)t.Register("glShaderSource", "libGLESv2.so", [gs](GuestCpuState& st) {
        const std::uint32_t shader = static_cast<std::uint32_t>(st.x[0]);
        const std::int32_t count = std::min<std::int32_t>(std::max<std::int32_t>(0, static_cast<std::int32_t>(st.x[1])), 256);
        const GuestAddr strings_va = st.x[2], lengths_va = st.x[3];
        std::string combined;
        for (std::int32_t i = 0; i < count && strings_va != 0; ++i) {
            GuestAddr sptr = 0;
            if (!gs->arena.ReadBytes(strings_va + static_cast<std::uint64_t>(i) * 8ULL, &sptr, 8) || sptr == 0) continue;
            std::int32_t len = -1;
            if (lengths_va != 0) (void)gs->arena.ReadBytes(lengths_va + static_cast<std::uint64_t>(i) * 4ULL, &len, 4);
            if (len < 0) combined += gs->arena.ReadCString(sptr, 262144);
            else if (len > 0 && len <= 262144 && gs->arena.Contains(sptr, static_cast<std::size_t>(len))) {
                const std::size_t off = combined.size();
                combined.resize(off + static_cast<std::size_t>(len));
                (void)gs->arena.ReadBytes(sptr, combined.data() + off, static_cast<std::size_t>(len));
            }
        }
        gs->backend->GlShaderSource(shader, combined);
    }, false, 4);
    (void)t.Register("glCompileShader", "libGLESv2.so", [gs](GuestCpuState& st) { gs->backend->GlCompileShader(static_cast<std::uint32_t>(st.x[0])); }, false, 1);
    (void)t.Register("glGetShaderiv", "libGLESv2.so", [gs](GuestCpuState& st) {
        std::int32_t v = 0;
        gs->backend->GlGetShaderiv(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1]), &v);
        if (st.x[2] != 0) (void)gs->arena.WriteBytes(st.x[2], &v, 4);
    }, false, 3);
    (void)t.Register("glGetShaderInfoLog", "libGLESv2.so", [gs](GuestCpuState& st) {
        const std::int32_t max_len = std::clamp<std::int32_t>(static_cast<std::int32_t>(st.x[1]), 0, 65536);
        std::vector<char> buf(static_cast<std::size_t>(std::max<std::int32_t>(max_len, 1)), '\0');
        std::int32_t out_len = 0;
        gs->backend->GlGetShaderInfoLog(static_cast<std::uint32_t>(st.x[0]), buf.data(), max_len, &out_len);
        if (st.x[2] != 0) (void)gs->arena.WriteBytes(st.x[2], &out_len, 4);
        if (st.x[3] != 0 && max_len > 0) (void)gs->arena.WriteBytes(st.x[3], buf.data(), static_cast<std::size_t>(std::min<std::int32_t>(out_len + 1, max_len)));
    }, false, 4);
    (void)t.Register("glGetShaderPrecisionFormat", "libGLESv2.so", [gs](GuestCpuState& st) {
        std::int32_t range[2]{}, prec = 0;
        gs->backend->GlGetShaderPrecisionFormat(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1]), range, &prec);
        if (st.x[2] != 0) (void)gs->arena.WriteBytes(st.x[2], range, sizeof(range));
        if (st.x[3] != 0) (void)gs->arena.WriteBytes(st.x[3], &prec, 4);
    }, false, 4);
    (void)t.Register("glCreateProgram", "libGLESv2.so", [gs](GuestCpuState& st) { st.x[0] = gs->backend->GlCreateProgram(); }, false, 0);
    (void)t.RegisterFast("glDeleteProgram", "libGLESv2.so", &FastGlDeleteProgram, u, false, 1);
    (void)t.Register("glIsProgram", "libGLESv2.so", [gs](GuestCpuState& st) { st.x[0] = gs->backend->GlIsProgram(static_cast<std::uint32_t>(st.x[0])) ? 1ULL : 0ULL; }, false, 1);
    (void)t.Register("glAttachShader", "libGLESv2.so", [gs](GuestCpuState& st) { gs->backend->GlAttachShader(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1])); }, false, 2);
    (void)t.Register("glDetachShader", "libGLESv2.so", [gs](GuestCpuState& st) { gs->backend->GlDetachShader(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1])); }, false, 2);
    (void)t.Register("glBindAttribLocation", "libGLESv2.so", [gs](GuestCpuState& st) {
        char nb[512];
        gs->backend->GlBindAttribLocation(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1]), gs->ReadCStringView(st.x[2], nb, sizeof(nb)));
    }, false, 3);
    (void)t.RegisterFast("glLinkProgram", "libGLESv2.so", &FastGlLinkProgram, u, false, 1);
    (void)t.RegisterFast("glUseProgram", "libGLESv2.so", &FastGlUseProgram, u, false, 1);
    (void)t.Register("glGetProgramiv", "libGLESv2.so", [gs](GuestCpuState& st) {
        std::int32_t v = 0;
        gs->backend->GlGetProgramiv(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1]), &v);
        if (st.x[2] != 0) (void)gs->arena.WriteBytes(st.x[2], &v, 4);
    }, false, 3);
    (void)t.Register("glGetProgramInfoLog", "libGLESv2.so", [gs](GuestCpuState& st) {
        const std::int32_t max_len = std::clamp<std::int32_t>(static_cast<std::int32_t>(st.x[1]), 0, 65536);
        std::vector<char> buf(static_cast<std::size_t>(std::max<std::int32_t>(max_len, 1)), '\0');
        std::int32_t out_len = 0;
        gs->backend->GlGetProgramInfoLog(static_cast<std::uint32_t>(st.x[0]), buf.data(), max_len, &out_len);
        if (st.x[2] != 0) (void)gs->arena.WriteBytes(st.x[2], &out_len, 4);
        if (st.x[3] != 0 && max_len > 0) (void)gs->arena.WriteBytes(st.x[3], buf.data(), static_cast<std::size_t>(std::min<std::int32_t>(out_len + 1, max_len)));
    }, false, 4);
    (void)t.RegisterFast("glGetUniformLocation", "libGLESv2.so", &FastGlGetUniformLocation, u, false, 2);
    (void)t.RegisterFast("glGetAttribLocation", "libGLESv2.so", &FastGlGetAttribLocation, u, false, 2);
}

void RegisterUniformThunks(const std::shared_ptr<GraphicsThunkState>& gs) {
    auto& t = gs->thunks;
    void* u = gs.get();
    (void)t.RegisterFast("glUniform1i", "libGLESv2.so", &FastGlUniform1i, u, false, 2);
    (void)t.RegisterFast("glUniform2i", "libGLESv2.so", &FastGlUniformIRegs<2>, u, false, 3);
    (void)t.RegisterFast("glUniform3i", "libGLESv2.so", &FastGlUniformIRegs<3>, u, false, 4);
    (void)t.RegisterFast("glUniform4i", "libGLESv2.so", &FastGlUniformIRegs<4>, u, false, 5);
    (void)t.RegisterFast("glUniform1f", "libGLESv2.so", &FastGlUniform1f, u, true, 1);
    (void)t.RegisterFast("glUniform2f", "libGLESv2.so", &FastGlUniform2f, u, true, 1);
    (void)t.RegisterFast("glUniform3f", "libGLESv2.so", &FastGlUniform3f, u, true, 1);
    (void)t.RegisterFast("glUniform4f", "libGLESv2.so", &FastGlUniform4f, u, true, 1);
    (void)t.RegisterFast("glUniform1iv", "libGLESv2.so", &FastGlUniformIv<1>, u, false, 3);
    (void)t.RegisterFast("glUniform2iv", "libGLESv2.so", &FastGlUniformIv<2>, u, false, 3);
    (void)t.RegisterFast("glUniform3iv", "libGLESv2.so", &FastGlUniformIv<3>, u, false, 3);
    (void)t.RegisterFast("glUniform4iv", "libGLESv2.so", &FastGlUniformIv<4>, u, false, 3);
    (void)t.RegisterFast("glUniform1fv", "libGLESv2.so", &FastGlUniformFv<1>, u, false, 3);
    (void)t.RegisterFast("glUniform2fv", "libGLESv2.so", &FastGlUniformFv<2>, u, false, 3);
    (void)t.RegisterFast("glUniform3fv", "libGLESv2.so", &FastGlUniformFv<3>, u, false, 3);
    (void)t.RegisterFast("glUniform4fv", "libGLESv2.so", &FastGlUniformFv<4>, u, false, 3);
    (void)t.RegisterFast("glUniformMatrix2fv", "libGLESv2.so", &FastGlUniformMat<2>, u, false, 4);
    (void)t.RegisterFast("glUniformMatrix3fv", "libGLESv2.so", &FastGlUniformMat<3>, u, false, 4);
    (void)t.RegisterFast("glUniformMatrix4fv", "libGLESv2.so", &FastGlUniformMat<4>, u, false, 4);
}

void RegisterResourceObjectThunks(const std::shared_ptr<GraphicsThunkState>& gs) {
    auto& t = gs->thunks;
    void* u = gs.get();
    auto reg_obj = [&](GlObjectKind kind, const char* gen, const char* del, const char* is_fn) {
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
    reg_obj(GlObjectKind::Buffer, "glGenBuffers", "glDeleteBuffers", "glIsBuffer");
    reg_obj(GlObjectKind::Texture, "glGenTextures", "glDeleteTextures", "glIsTexture");
    reg_obj(GlObjectKind::Framebuffer, "glGenFramebuffers", "glDeleteFramebuffers", "glIsFramebuffer");
    reg_obj(GlObjectKind::Renderbuffer, "glGenRenderbuffers", "glDeleteRenderbuffers", "glIsRenderbuffer");
    reg_obj(GlObjectKind::VertexArray, "glGenVertexArrays", "glDeleteVertexArrays", "glIsVertexArray");
    reg_obj(GlObjectKind::VertexArray, "glGenVertexArraysOES", "glDeleteVertexArraysOES", "glIsVertexArrayOES");
    (void)t.RegisterFast("glBindBuffer", "libGLESv2.so", &FastGlBindObj<GlObjectKind::Buffer>, u, false, 2);
    (void)t.RegisterFast("glBindTexture", "libGLESv2.so", &FastGlBindObj<GlObjectKind::Texture>, u, false, 2);
    (void)t.RegisterFast("glBindFramebuffer", "libGLESv2.so", &FastGlBindObj<GlObjectKind::Framebuffer>, u, false, 2);
    (void)t.RegisterFast("glBindRenderbuffer", "libGLESv2.so", &FastGlBindObj<GlObjectKind::Renderbuffer>, u, false, 2);
    (void)t.RegisterFast("glBindVertexArray", "libGLESv2.so", &FastGlBindObj<GlObjectKind::VertexArray>, u, false, 1);
    (void)t.RegisterFast("glBindVertexArrayOES", "libGLESv2.so", &FastGlBindObj<GlObjectKind::VertexArray>, u, false, 1);
    (void)t.RegisterFast("glBufferData", "libGLESv2.so", &FastGlBufferData, u, false, 4);
    (void)t.RegisterFast("glBufferSubData", "libGLESv2.so", &FastGlBufferSubData, u, false, 4);
    (void)t.RegisterFast("glActiveTexture", "libGLESv2.so", &FastGlActiveTexture, u, false, 1);
    (void)t.Register("glTexImage2D", "libGLESv2.so", [gs](GuestCpuState& st) {
        GuestAddr pixels_va = 0; (void)gs->arena.ReadBytes(st.sp, &pixels_va, 8);
        const void* px = gs->backend->GlHasUnpackBufferBound()
            ? reinterpret_cast<const void*>(static_cast<std::uintptr_t>(pixels_va))
            : ((pixels_va != 0 && gs->arena.Contains(pixels_va, 1)) ? static_cast<const void*>(gs->arena.HostPtr(pixels_va)) : nullptr);
        gs->backend->GlTexImage2D(static_cast<std::uint32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1]), static_cast<std::int32_t>(st.x[2]), static_cast<std::int32_t>(st.x[3]), static_cast<std::int32_t>(st.x[4]), static_cast<std::int32_t>(st.x[5]), static_cast<std::uint32_t>(st.x[6]), static_cast<std::uint32_t>(st.x[7]), px);
    }, false, 8);
    (void)t.Register("glTexSubImage2D", "libGLESv2.so", [gs](GuestCpuState& st) {
        GuestAddr pixels_va = 0; (void)gs->arena.ReadBytes(st.sp, &pixels_va, 8);
        const void* px = gs->backend->GlHasUnpackBufferBound()
            ? reinterpret_cast<const void*>(static_cast<std::uintptr_t>(pixels_va))
            : ((pixels_va != 0 && gs->arena.Contains(pixels_va, 1)) ? static_cast<const void*>(gs->arena.HostPtr(pixels_va)) : nullptr);
        gs->backend->GlTexSubImage2D(static_cast<std::uint32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1]), static_cast<std::int32_t>(st.x[2]), static_cast<std::int32_t>(st.x[3]), static_cast<std::int32_t>(st.x[4]), static_cast<std::int32_t>(st.x[5]), static_cast<std::uint32_t>(st.x[6]), static_cast<std::uint32_t>(st.x[7]), px);
    }, false, 8);
    (void)t.RegisterFast("glTexParameteri", "libGLESv2.so", &FastGlTexParameteri, u, false, 3);
    (void)t.RegisterFast("glTexParameterf", "libGLESv2.so", &FastGlTexParameterf, u, true, 2);
    (void)t.Register("glTexParameterfv", "libGLESv2.so", [gs](GuestCpuState& st) { if (st.x[2] != 0 && gs->arena.Contains(st.x[2], 4)) gs->backend->GlTexParameterfv(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1]), reinterpret_cast<const float*>(gs->arena.HostPtr(st.x[2]))); }, false, 3);
    (void)t.Register("glTexParameteriv", "libGLESv2.so", [gs](GuestCpuState& st) { if (st.x[2] != 0 && gs->arena.Contains(st.x[2], 4)) gs->backend->GlTexParameteriv(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1]), reinterpret_cast<const std::int32_t*>(gs->arena.HostPtr(st.x[2]))); }, false, 3);
    (void)t.Register("glCopyTexImage2D", "libGLESv2.so", [gs](GuestCpuState& st) { gs->backend->GlCopyTexImage2D(static_cast<std::uint32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1]), static_cast<std::uint32_t>(st.x[2]), static_cast<std::int32_t>(st.x[3]), static_cast<std::int32_t>(st.x[4]), static_cast<std::int32_t>(st.x[5]), static_cast<std::int32_t>(st.x[6]), static_cast<std::int32_t>(st.x[7])); }, false, 8);
    (void)t.Register("glCopyTexSubImage2D", "libGLESv2.so", [gs](GuestCpuState& st) { gs->backend->GlCopyTexSubImage2D(static_cast<std::uint32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1]), static_cast<std::int32_t>(st.x[2]), static_cast<std::int32_t>(st.x[3]), static_cast<std::int32_t>(st.x[4]), static_cast<std::int32_t>(st.x[5]), static_cast<std::int32_t>(st.x[6]), static_cast<std::int32_t>(st.x[7])); }, false, 8);
    (void)t.RegisterFast("glGenerateMipmap", "libGLESv2.so", &FastGlGenerateMipmap, u, false, 1);
    (void)t.Register("glFramebufferTexture2D", "libGLESv2.so", [gs](GuestCpuState& st) { gs->backend->GlFramebufferTexture2D(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1]), static_cast<std::uint32_t>(st.x[2]), static_cast<std::uint32_t>(st.x[3]), static_cast<std::int32_t>(st.x[4])); }, false, 5);
    (void)t.Register("glFramebufferRenderbuffer", "libGLESv2.so", [gs](GuestCpuState& st) { gs->backend->GlFramebufferRenderbuffer(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1]), static_cast<std::uint32_t>(st.x[2]), static_cast<std::uint32_t>(st.x[3])); }, false, 4);
    (void)t.Register("glRenderbufferStorage", "libGLESv2.so", [gs](GuestCpuState& st) { gs->backend->GlRenderbufferStorage(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1]), static_cast<std::int32_t>(st.x[2]), static_cast<std::int32_t>(st.x[3])); }, false, 4);
    (void)t.Register("glCheckFramebufferStatus", "libGLESv2.so", [gs](GuestCpuState& st) { st.x[0] = gs->backend->GlCheckFramebufferStatus(static_cast<std::uint32_t>(st.x[0])); }, false, 1);
}

} // namespace

void RegisterGlesShaderThunks(const std::shared_ptr<GraphicsThunkState>& gs) {
    RegisterShaderAndProgramThunks(gs);
    RegisterUniformThunks(gs);
    RegisterResourceObjectThunks(gs);
}

} // namespace nemc::thunk::graphics::detail

namespace nemc::thunk {

bool EncodeAndVerifyRgba8ToBc7(std::int32_t width, std::int32_t height,
                               const std::uint8_t* rgba8, std::vector<std::uint8_t>& out_bc7,
                               Bc7EncodeMetrics* out_metrics) {
    return graphics::detail::VerifyEncodeRgba8ToBc7(width, height, rgba8, out_bc7, out_metrics);
}

bool EncodeAndVerifyRgba8ToBc7Fast(std::int32_t width, std::int32_t height,
                                   const std::uint8_t* rgba8, std::vector<std::uint8_t>& out_bc7,
                                   Bc7EncodeMetrics* out_metrics) {
    return graphics::detail::VerifyEncodeRgba8ToBc7Fast(width, height, rgba8, out_bc7, out_metrics);
}

bool AstcDiskCacheV2StoreAsyncAndFlush(const std::filesystem::path& cache_dir,
                                      std::uint64_t h1, std::uint64_t h2,
                                      std::uint32_t astc_ifmt, std::int32_t width,
                                      std::int32_t height, std::int32_t image_size,
                                      const std::vector<std::uint8_t>& rgba8) {
    return graphics::detail::VerifyAstcDiskCacheV2Store(cache_dir, h1, h2, astc_ifmt, width, height, image_size, rgba8);
}

bool AstcDiskCacheV2LoadMapped(const std::filesystem::path& cache_dir,
                               std::uint64_t h1, std::uint64_t h2,
                               std::uint32_t astc_ifmt, std::int32_t width,
                               std::int32_t height, std::int32_t image_size,
                               std::vector<std::uint8_t>& out_bc7,
                               std::uint32_t& out_host_gl_fmt,
                               bool& out_used_mmap) {
    return graphics::detail::VerifyAstcDiskCacheV2Load(cache_dir, h1, h2, astc_ifmt, width, height, image_size,
                                                       out_bc7, out_host_gl_fmt, out_used_mmap);
}

bool ShaderBinaryCacheAsyncStoreAndFlush(const std::filesystem::path& cache_dir,
                                         std::string_view key, std::uint32_t binary_format,
                                         const std::vector<std::uint8_t>& payload,
                                         std::size_t duplicate_enqueues) {
    return graphics::detail::VerifyShaderBinaryCacheStore(cache_dir, key, binary_format, payload, duplicate_enqueues);
}

bool ShaderBinaryCacheBulkStoreBackpressure(const std::filesystem::path& cache_dir,
                                            std::size_t entry_count,
                                            std::size_t& out_verified_on_disk) {
    return graphics::detail::VerifyShaderBinaryCacheBulkBackpressure(cache_dir, entry_count, out_verified_on_disk);
}

bool ShaderBinaryCachePreloadAndLoad(const std::filesystem::path& cache_dir,
                                     std::string_view key, std::uint32_t& out_format,
                                     std::vector<std::uint8_t>& out_payload,
                                     std::size_t& out_ram_count) {
    return graphics::detail::VerifyShaderBinaryCachePreload(cache_dir, key, out_format, out_payload, out_ram_count);
}

bool ShaderRecipeCacheSave(const std::filesystem::path& file_path,
                           const std::vector<ShaderRecipeRecord>& recipes) {
    return graphics::detail::VerifyShaderRecipeSave(file_path, recipes);
}

bool ShaderRecipeCacheLoad(const std::filesystem::path& file_path,
                           std::vector<ShaderRecipeRecord>& out_recipes) {
    return graphics::detail::VerifyShaderRecipeLoad(file_path, out_recipes);
}

bool VerifyDeferredShaderStatusAndAstcTexLock() {
    return graphics::detail::VerifyDeferredShaderStatusAndAstcTexLock();
}

bool VerifyFrameIntervalSpikeTelemetry() {
    return graphics::detail::VerifyFrameIntervalSpikeTelemetry();
}

bool VerifyShaderBinaryCachePreloadSkipStat(const std::filesystem::path& cache_dir) {
    return graphics::detail::VerifyShaderBinaryCachePreloadSkipStat(cache_dir);
}

} // namespace nemc::thunk
