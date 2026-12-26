// SPDX-License-Identifier: Apache-2.0
// Pre-registers all GLES2/GLES3/OES/EXT symbols before Seal() and wires flat RegisterFast draw thunks.
#include "thunk/graphics/thunks/gles_thunk_state.hpp"

#include <cstdint>
#include <memory>

namespace nemc::thunk::graphics::detail {

namespace {

inline GraphicsThunkState* Gs(void* u) noexcept { return static_cast<GraphicsThunkState*>(u); }

void FastNoopZero(void*, GuestCpuState& st) { st.x[0] = 0; }
void FastGlGetError(void* u, GuestCpuState& st) { auto* g = Gs(u); g->FlushUniformRing(st); st.x[0] = g->backend->GlGetError(); }
void FastGlGetString(void* u, GuestCpuState& st) { auto* g = Gs(u); st.x[0] = g->InternGuestString(g->backend->GlGetString(static_cast<std::uint32_t>(st.x[0]))); }
void FastGlGetStringi(void* u, GuestCpuState& st) { auto* g = Gs(u); st.x[0] = g->InternGuestString(g->backend->GlGetStringi(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1]))); }
void FastGlGetIntegerv(void* u, GuestCpuState& st) { auto* g = Gs(u); std::int32_t v[64]{}; const std::size_t n = g->backend->GlGetIntegerv(static_cast<std::uint32_t>(st.x[0]), v, 64); if (n > 0 && st.x[1] != 0) (void)g->arena.WriteBytes(st.x[1], v, n * 4); }
void FastGlGetFloatv(void* u, GuestCpuState& st) { auto* g = Gs(u); float v[4]{}; const std::size_t n = g->backend->GlGetFloatv(static_cast<std::uint32_t>(st.x[0]), v, 4); if (n > 0 && st.x[1] != 0) (void)g->arena.WriteBytes(st.x[1], v, n * 4); }
void FastGlGetBooleanv(void* u, GuestCpuState& st) { auto* g = Gs(u); std::uint8_t v[4]{}; const std::size_t n = g->backend->GlGetBooleanv(static_cast<std::uint32_t>(st.x[0]), v, 4); if (n > 0 && st.x[1] != 0) (void)g->arena.WriteBytes(st.x[1], v, n); }
void FastGlViewport(void* u, GuestCpuState& st) { Gs(u)->backend->GlViewport(static_cast<std::int32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1]), static_cast<std::int32_t>(st.x[2]), static_cast<std::int32_t>(st.x[3])); }
void FastGlScissor(void* u, GuestCpuState& st) { Gs(u)->backend->GlScissor(static_cast<std::int32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1]), static_cast<std::int32_t>(st.x[2]), static_cast<std::int32_t>(st.x[3])); }
void FastGlClearColor(void* u, GuestCpuState& st) { Gs(u)->backend->GlClearColor(st.GetS(0), st.GetS(1), st.GetS(2), st.GetS(3)); }
void FastGlClearDepthf(void* u, GuestCpuState& st) { Gs(u)->backend->GlClearDepthf(st.GetS(0)); }
void FastGlClearStencil(void* u, GuestCpuState& st) { Gs(u)->backend->GlClearStencil(static_cast<std::int32_t>(st.x[0])); }
void FastGlColorMask(void* u, GuestCpuState& st) { Gs(u)->backend->GlColorMask((st.x[0] & 0xFFU) != 0, (st.x[1] & 0xFFU) != 0, (st.x[2] & 0xFFU) != 0, (st.x[3] & 0xFFU) != 0); }
void FastGlDepthMask(void* u, GuestCpuState& st) { Gs(u)->backend->GlDepthMask((st.x[0] & 0xFFU) != 0); }
void FastGlEnable(void* u, GuestCpuState& st) { Gs(u)->backend->GlEnable(static_cast<std::uint32_t>(st.x[0])); }
void FastGlDisable(void* u, GuestCpuState& st) { Gs(u)->backend->GlDisable(static_cast<std::uint32_t>(st.x[0])); }
void FastGlIsEnabled(void* u, GuestCpuState& st) { st.x[0] = Gs(u)->backend->GlIsEnabled(static_cast<std::uint32_t>(st.x[0])) ? 1ULL : 0ULL; }
void FastGlBlendFunc(void* u, GuestCpuState& st) { Gs(u)->backend->GlBlendFunc(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1])); }
void FastGlBlendFuncSeparate(void* u, GuestCpuState& st) { Gs(u)->backend->GlBlendFuncSeparate(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1]), static_cast<std::uint32_t>(st.x[2]), static_cast<std::uint32_t>(st.x[3])); }
void FastGlBlendEquation(void* u, GuestCpuState& st) { Gs(u)->backend->GlBlendEquation(static_cast<std::uint32_t>(st.x[0])); }
void FastGlBlendEquationSeparate(void* u, GuestCpuState& st) { Gs(u)->backend->GlBlendEquationSeparate(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1])); }
void FastGlDepthFunc(void* u, GuestCpuState& st) { Gs(u)->backend->GlDepthFunc(static_cast<std::uint32_t>(st.x[0])); }
void FastGlCullFace(void* u, GuestCpuState& st) { Gs(u)->backend->GlCullFace(static_cast<std::uint32_t>(st.x[0])); }
void FastGlFrontFace(void* u, GuestCpuState& st) { Gs(u)->backend->GlFrontFace(static_cast<std::uint32_t>(st.x[0])); }
void FastGlPixelStorei(void* u, GuestCpuState& st) { Gs(u)->backend->GlPixelStorei(static_cast<std::uint32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1])); }
void FastGlVertexAttribPointer(void* u, GuestCpuState& st) { Gs(u)->backend->GlVertexAttribPointer(static_cast<std::uint32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1]), static_cast<std::uint32_t>(st.x[2]), (st.x[3] & 0xFFU) != 0, static_cast<std::int32_t>(st.x[4]), static_cast<std::uintptr_t>(st.x[5])); }
void FastGlVertexAttribIPointer(void* u, GuestCpuState& st) { Gs(u)->backend->GlVertexAttribIPointer(static_cast<std::uint32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1]), static_cast<std::uint32_t>(st.x[2]), static_cast<std::int32_t>(st.x[3]), static_cast<std::uintptr_t>(st.x[4])); }
void FastGlEnableVertexAttribArray(void* u, GuestCpuState& st) { Gs(u)->backend->GlEnableVertexAttribArray(static_cast<std::uint32_t>(st.x[0])); }
void FastGlDisableVertexAttribArray(void* u, GuestCpuState& st) { Gs(u)->backend->GlDisableVertexAttribArray(static_cast<std::uint32_t>(st.x[0])); }
void FastGlVertexAttribDivisor(void* u, GuestCpuState& st) { Gs(u)->backend->GlVertexAttribDivisor(static_cast<std::uint32_t>(st.x[0]), static_cast<std::uint32_t>(st.x[1])); }
void FastGlClear(void* u, GuestCpuState& st) { Gs(u)->backend->GlClear(static_cast<std::uint32_t>(st.x[0])); }
void FastGlDrawArrays(void* u, GuestCpuState& st) { auto* g = Gs(u); g->FlushUniformRing(st); g->backend->GlDrawArrays(static_cast<std::uint32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1]), static_cast<std::int32_t>(st.x[2])); }
void FastGlDrawArraysInstanced(void* u, GuestCpuState& st) { auto* g = Gs(u); g->FlushUniformRing(st); g->backend->GlDrawArraysInstanced(static_cast<std::uint32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1]), static_cast<std::int32_t>(st.x[2]), static_cast<std::int32_t>(st.x[3])); }
void FastGlDrawElements(void* u, GuestCpuState& st) { auto* g = Gs(u); g->FlushUniformRing(st); g->backend->GlDrawElements(static_cast<std::uint32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1]), static_cast<std::uint32_t>(st.x[2]), static_cast<std::uintptr_t>(st.x[3])); }
void FastGlDrawElementsInstanced(void* u, GuestCpuState& st) { auto* g = Gs(u); g->FlushUniformRing(st); g->backend->GlDrawElementsInstanced(static_cast<std::uint32_t>(st.x[0]), static_cast<std::int32_t>(st.x[1]), static_cast<std::uint32_t>(st.x[2]), static_cast<std::uintptr_t>(st.x[3]), static_cast<std::int32_t>(st.x[4])); }
void FastGlFlush(void* u, GuestCpuState& st) { auto* g = Gs(u); g->FlushUniformRing(st); g->backend->GlFlush(); }
void FastGlFinish(void* u, GuestCpuState& st) { auto* g = Gs(u); g->FlushUniformRing(st); g->backend->GlFinish(); }

} // namespace

void RegisterGlesDrawThunks(const std::shared_ptr<GraphicsThunkState>& gs) {
    auto& t = gs->thunks;
    void* u = gs.get();
    static constexpr const char* kAllGles[] = {
        "glActiveTexture", "glAttachShader", "glBindAttribLocation", "glBindBuffer", "glBindFramebuffer",
        "glBindRenderbuffer", "glBindTexture", "glBlendColor", "glBlendEquation", "glBlendEquationSeparate",
        "glBlendFunc", "glBlendFuncSeparate", "glBufferData", "glBufferSubData", "glCheckFramebufferStatus",
        "glClear", "glClearColor", "glClearDepthf", "glClearStencil", "glColorMask", "glCompileShader",
        "glCompressedTexImage2D", "glCompressedTexSubImage2D", "glCopyTexImage2D", "glCopyTexSubImage2D",
        "glCreateProgram", "glCreateShader", "glCullFace", "glDeleteBuffers", "glDeleteFramebuffers",
        "glDeleteProgram", "glDeleteRenderbuffers", "glDeleteShader", "glDeleteTextures", "glDepthFunc",
        "glDepthMask", "glDepthRangef", "glDetachShader", "glDisable", "glDisableVertexAttribArray",
        "glDrawArrays", "glDrawElements", "glEnable", "glEnableVertexAttribArray", "glFinish", "glFlush",
        "glFramebufferRenderbuffer", "glFramebufferTexture2D", "glFrontFace", "glGenBuffers",
        "glGenerateMipmap", "glGenFramebuffers", "glGenRenderbuffers", "glGenTextures", "glGetActiveAttrib",
        "glGetActiveUniform", "glGetAttachedShaders", "glGetAttribLocation", "glGetBooleanv",
        "glGetBufferParameteriv", "glGetError", "glGetFloatv", "glGetFramebufferAttachmentParameteriv",
        "glGetIntegerv", "glGetProgramiv", "glGetProgramInfoLog", "glGetRenderbufferParameteriv",
        "glGetShaderiv", "glGetShaderInfoLog", "glGetShaderPrecisionFormat", "glGetShaderSource",
        "glGetString", "glGetStringi", "glGetTexParameterfv", "glGetTexParameteriv", "glGetUniformfv",
        "glGetUniformiv", "glGetUniformLocation", "glGetVertexAttribfv", "glGetVertexAttribiv",
        "glGetVertexAttribPointerv", "glHint", "glIsBuffer", "glIsEnabled", "glIsFramebuffer",
        "glIsProgram", "glIsRenderbuffer", "glIsShader", "glIsTexture", "glLineWidth", "glLinkProgram",
        "glPixelStorei", "glPolygonOffset", "glReadPixels", "glReleaseShaderCompiler",
        "glRenderbufferStorage", "glSampleCoverage", "glScissor", "glShaderBinary", "glShaderSource",
        "glStencilFunc", "glStencilFuncSeparate", "glStencilMask", "glStencilMaskSeparate", "glStencilOp",
        "glStencilOpSeparate", "glTexImage2D", "glTexParameterf", "glTexParameterfv", "glTexParameteri",
        "glTexParameteriv", "glTexSubImage2D", "glUniform1f", "glUniform1fv", "glUniform1i", "glUniform1iv",
        "glUniform2f", "glUniform2fv", "glUniform2i", "glUniform2iv", "glUniform3f", "glUniform3fv",
        "glUniform3i", "glUniform3iv", "glUniform4f", "glUniform4fv", "glUniform4i", "glUniform4iv",
        "glUniformMatrix2fv", "glUniformMatrix3fv", "glUniformMatrix4fv",
        "glUniformMatrix2x3fv", "glUniformMatrix3x2fv", "glUniformMatrix2x4fv",
        "glUniformMatrix4x2fv", "glUniformMatrix3x4fv", "glUniformMatrix4x3fv",
        "glUseProgram", "glValidateProgram",
        "glVertexAttrib1f", "glVertexAttrib1fv", "glVertexAttrib2f", "glVertexAttrib2fv", "glVertexAttrib3f",
        "glVertexAttrib3fv", "glVertexAttrib4f", "glVertexAttrib4fv", "glVertexAttribPointer", "glViewport",
        "glGenVertexArrays", "glDeleteVertexArrays", "glBindVertexArray", "glIsVertexArray",
        "glGenVertexArraysOES", "glDeleteVertexArraysOES", "glBindVertexArrayOES", "glIsVertexArrayOES",
        "glDrawArraysInstanced", "glDrawElementsInstanced", "glDrawRangeElements", "glVertexAttribDivisor",
        "glDrawBuffers", "glReadBuffer", "glBlitFramebuffer", "glRenderbufferStorageMultisample",
        "glInvalidateFramebuffer", "glInvalidateSubFramebuffer", "glDiscardFramebufferEXT",
        "glMapBufferRange", "glUnmapBuffer", "glFlushMappedBufferRange", "glCopyBufferSubData",
        "glTexStorage2D", "glTexStorage3D", "glTexImage3D", "glTexSubImage3D", "glCopyTexSubImage3D",
        "glCompressedTexImage3D", "glCompressedTexSubImage3D", "glGetInternalformativ",
        "glFenceSync", "glDeleteSync", "glClientWaitSync", "glWaitSync", "glIsSync", "glGetSynciv",
        "glGetUniformBlockIndex", "glUniformBlockBinding", "glBindBufferBase", "glBindBufferRange",
        "glGetActiveUniformBlockiv", "glGetActiveUniformBlockName", "glGetUniformIndices",
        "glGetActiveUniformsiv", "glClearBufferfv", "glClearBufferiv", "glClearBufferuiv", "glClearBufferfi",
        "glGenQueries", "glDeleteQueries", "glIsQuery", "glBeginQuery", "glEndQuery",
        "glGetQueryiv", "glGetQueryObjectuiv",
        "glGenSamplers", "glDeleteSamplers", "glIsSampler", "glBindSampler",
        "glSamplerParameteri", "glSamplerParameterf", "glSamplerParameterfv", "glSamplerParameteriv",
        "glGetSamplerParameterfv", "glGetSamplerParameteriv",
        "glGetProgramBinary", "glProgramBinary", "glProgramParameteri", "glFramebufferTextureLayer",
        "glGetFragDataLocation", "glVertexAttribIPointer",
        "glVertexAttribI4i", "glVertexAttribI4iv", "glVertexAttribI4ui", "glVertexAttribI4uiv",
        "glUniform1ui", "glUniform2ui", "glUniform3ui", "glUniform4ui",
        "glUniform1uiv", "glUniform2uiv", "glUniform3uiv", "glUniform4uiv", "glGetUniformuiv",
        "glGetIntegeri_v", "glGetInteger64v", "glGetInteger64i_v",
        "glGetBufferParameteri64v", "glGetBufferPointerv", "glGetVertexAttribIiv", "glGetVertexAttribIuiv",
        "glGenTransformFeedbacks", "glDeleteTransformFeedbacks", "glBindTransformFeedback",
        "glIsTransformFeedback", "glBeginTransformFeedback", "glEndTransformFeedback",
        "glPauseTransformFeedback", "glResumeTransformFeedback",
        "glTransformFeedbackVaryings", "glGetTransformFeedbackVarying",
        "glDebugMessageCallback", "glDebugMessageCallbackKHR", "glDebugMessageControl", "glDebugMessageInsert",
        "glGetDebugMessageLog", "glPushDebugGroup", "glPopDebugGroup", "glObjectLabel", "glGetObjectLabel",
        "glObjectPtrLabel", "glGetObjectPtrLabel", "glGetPointerv",
        "glPushGroupMarkerEXT", "glPopGroupMarkerEXT", "glInsertEventMarkerEXT",
        "eglPresentationTimeANDROID",
    };
    for (const char* s : kAllGles) (void)t.RegisterFast(s, "libGLESv2.so", &FastNoopZero, nullptr, false, 0);

    (void)t.RegisterFast("glGetError", "libGLESv2.so", &FastGlGetError, u, false, 0);
    (void)t.RegisterFast("glGetString", "libGLESv2.so", &FastGlGetString, u, false, 1);
    (void)t.RegisterFast("glGetStringi", "libGLESv2.so", &FastGlGetStringi, u, false, 2);
    (void)t.RegisterFast("glGetIntegerv", "libGLESv2.so", &FastGlGetIntegerv, u, false, 2);
    (void)t.RegisterFast("glGetFloatv", "libGLESv2.so", &FastGlGetFloatv, u, false, 2);
    (void)t.RegisterFast("glGetBooleanv", "libGLESv2.so", &FastGlGetBooleanv, u, false, 2);
    (void)t.RegisterFast("glViewport", "libGLESv2.so", &FastGlViewport, u, false, 4);
    (void)t.RegisterFast("glScissor", "libGLESv2.so", &FastGlScissor, u, false, 4);
    (void)t.RegisterFast("glClearColor", "libGLESv2.so", &FastGlClearColor, u, true, 0);
    (void)t.RegisterFast("glClearDepthf", "libGLESv2.so", &FastGlClearDepthf, u, true, 0);
    (void)t.RegisterFast("glClearStencil", "libGLESv2.so", &FastGlClearStencil, u, false, 1);
    (void)t.RegisterFast("glColorMask", "libGLESv2.so", &FastGlColorMask, u, false, 4);
    (void)t.RegisterFast("glDepthMask", "libGLESv2.so", &FastGlDepthMask, u, false, 1);
    (void)t.RegisterFast("glEnable", "libGLESv2.so", &FastGlEnable, u, false, 1);
    (void)t.RegisterFast("glDisable", "libGLESv2.so", &FastGlDisable, u, false, 1);
    (void)t.RegisterFast("glIsEnabled", "libGLESv2.so", &FastGlIsEnabled, u, false, 1);
    (void)t.RegisterFast("glBlendFunc", "libGLESv2.so", &FastGlBlendFunc, u, false, 2);
    (void)t.RegisterFast("glBlendFuncSeparate", "libGLESv2.so", &FastGlBlendFuncSeparate, u, false, 4);
    (void)t.RegisterFast("glBlendEquation", "libGLESv2.so", &FastGlBlendEquation, u, false, 1);
    (void)t.RegisterFast("glBlendEquationSeparate", "libGLESv2.so", &FastGlBlendEquationSeparate, u, false, 2);
    (void)t.RegisterFast("glDepthFunc", "libGLESv2.so", &FastGlDepthFunc, u, false, 1);
    (void)t.RegisterFast("glCullFace", "libGLESv2.so", &FastGlCullFace, u, false, 1);
    (void)t.RegisterFast("glFrontFace", "libGLESv2.so", &FastGlFrontFace, u, false, 1);
    (void)t.RegisterFast("glPixelStorei", "libGLESv2.so", &FastGlPixelStorei, u, false, 2);
    (void)t.RegisterFast("glVertexAttribPointer", "libGLESv2.so", &FastGlVertexAttribPointer, u, false, 6);
    (void)t.RegisterFast("glVertexAttribIPointer", "libGLESv2.so", &FastGlVertexAttribIPointer, u, false, 5);
    (void)t.RegisterFast("glEnableVertexAttribArray", "libGLESv2.so", &FastGlEnableVertexAttribArray, u, false, 1);
    (void)t.RegisterFast("glDisableVertexAttribArray", "libGLESv2.so", &FastGlDisableVertexAttribArray, u, false, 1);
    (void)t.RegisterFast("glVertexAttribDivisor", "libGLESv2.so", &FastGlVertexAttribDivisor, u, false, 2);
    (void)t.RegisterFast("glClear", "libGLESv2.so", &FastGlClear, u, false, 1);
    (void)t.RegisterFast("glDrawArrays", "libGLESv2.so", &FastGlDrawArrays, u, false, 3);
    (void)t.RegisterFast("glDrawArraysInstanced", "libGLESv2.so", &FastGlDrawArraysInstanced, u, false, 4);
    (void)t.RegisterFast("glDrawElements", "libGLESv2.so", &FastGlDrawElements, u, false, 4);
    (void)t.RegisterFast("glDrawElementsInstanced", "libGLESv2.so", &FastGlDrawElementsInstanced, u, false, 5);
    (void)t.RegisterFast("glFlush", "libGLESv2.so", &FastGlFlush, u, false, 0);
    (void)t.RegisterFast("glFinish", "libGLESv2.so", &FastGlFinish, u, false, 0);
}

} // namespace nemc::thunk::graphics::detail
