// SPDX-License-Identifier: Apache-2.0
// Extended GLES3 / OpenGL 3.3+ function pointers (samplers, sync, compressed textures, stencil, FBO blit).
#pragma once

#ifdef _WIN32

#include <windows.h>

#include <cstdint>
#include <cstring>

namespace nemc::thunk::graphics::detail {

struct Win32GlesExtProcs {
    void (__stdcall* glGetShaderPrecisionFormat)(std::uint32_t, std::uint32_t, std::int32_t*, std::int32_t*) = nullptr;
    void (__stdcall* glGetInternalformativ)(std::uint32_t, std::uint32_t, std::uint32_t, std::int32_t, std::int32_t*) = nullptr;
    void (__stdcall* glGetActiveUniform)(std::uint32_t, std::uint32_t, std::int32_t, std::int32_t*, std::int32_t*, std::uint32_t*, char*) = nullptr;
    void (__stdcall* glGetActiveAttrib)(std::uint32_t, std::uint32_t, std::int32_t, std::int32_t*, std::int32_t*, std::uint32_t*, char*) = nullptr;
    std::uint32_t (__stdcall* glGetUniformBlockIndex)(std::uint32_t, const char*) = nullptr;
    void (__stdcall* glUniformBlockBinding)(std::uint32_t, std::uint32_t, std::uint32_t) = nullptr;
    void (__stdcall* glBindBufferBase)(std::uint32_t, std::uint32_t, std::uint32_t) = nullptr;
    void (__stdcall* glBindBufferRange)(std::uint32_t, std::uint32_t, std::uint32_t, std::intptr_t, std::intptr_t) = nullptr;
    void (__stdcall* glGetActiveUniformBlockiv)(std::uint32_t, std::uint32_t, std::uint32_t, std::int32_t*) = nullptr;
    void (__stdcall* glGetActiveUniformBlockName)(std::uint32_t, std::uint32_t, std::int32_t, std::int32_t*, char*) = nullptr;
    void (__stdcall* glDepthRangef)(float, float) = nullptr;
    void (__stdcall* glBlendColor)(float, float, float, float) = nullptr;
    void (__stdcall* glStencilFunc)(std::uint32_t, std::int32_t, std::uint32_t) = nullptr;
    void (__stdcall* glStencilFuncSeparate)(std::uint32_t, std::uint32_t, std::int32_t, std::uint32_t) = nullptr;
    void (__stdcall* glStencilOp)(std::uint32_t, std::uint32_t, std::uint32_t) = nullptr;
    void (__stdcall* glStencilOpSeparate)(std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t) = nullptr;
    void (__stdcall* glStencilMask)(std::uint32_t) = nullptr;
    void (__stdcall* glStencilMaskSeparate)(std::uint32_t, std::uint32_t) = nullptr;
    void (__stdcall* glPolygonOffset)(float, float) = nullptr;
    void (__stdcall* glUniform1uiv)(std::int32_t, std::int32_t, const std::uint32_t*) = nullptr;
    void (__stdcall* glUniform2uiv)(std::int32_t, std::int32_t, const std::uint32_t*) = nullptr;
    void (__stdcall* glUniform3uiv)(std::int32_t, std::int32_t, const std::uint32_t*) = nullptr;
    void (__stdcall* glUniform4uiv)(std::int32_t, std::int32_t, const std::uint32_t*) = nullptr;
    void (__stdcall* glUniformMatrix2x3fv)(std::int32_t, std::int32_t, std::uint8_t, const float*) = nullptr;
    void (__stdcall* glUniformMatrix3x2fv)(std::int32_t, std::int32_t, std::uint8_t, const float*) = nullptr;
    void (__stdcall* glUniformMatrix2x4fv)(std::int32_t, std::int32_t, std::uint8_t, const float*) = nullptr;
    void (__stdcall* glUniformMatrix4x2fv)(std::int32_t, std::int32_t, std::uint8_t, const float*) = nullptr;
    void (__stdcall* glUniformMatrix3x4fv)(std::int32_t, std::int32_t, std::uint8_t, const float*) = nullptr;
    void (__stdcall* glUniformMatrix4x3fv)(std::int32_t, std::int32_t, std::uint8_t, const float*) = nullptr;
    std::int32_t (__stdcall* glGetFragDataLocation)(std::uint32_t, const char*) = nullptr;
    void (__stdcall* glCompressedTexImage2D)(std::uint32_t, std::int32_t, std::uint32_t, std::int32_t, std::int32_t,
                                             std::int32_t, std::int32_t, const void*) = nullptr;
    void (__stdcall* glCompressedTexSubImage2D)(std::uint32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t,
                                                std::int32_t, std::uint32_t, std::int32_t, const void*) = nullptr;
    void (__stdcall* glTexStorage2D)(std::uint32_t, std::int32_t, std::uint32_t, std::int32_t, std::int32_t) = nullptr;
    void (__stdcall* glTexParameterfv)(std::uint32_t, std::uint32_t, const float*) = nullptr;
    void (__stdcall* glTexParameteriv)(std::uint32_t, std::uint32_t, const std::int32_t*) = nullptr;
    void (__stdcall* glCopyTexImage2D)(std::uint32_t, std::int32_t, std::uint32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t) = nullptr;
    void (__stdcall* glCopyTexSubImage2D)(std::uint32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t) = nullptr;
    void (__stdcall* glTexImage3D)(std::uint32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::uint32_t, std::uint32_t, const void*) = nullptr;
    void (__stdcall* glTexSubImage3D)(std::uint32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::uint32_t, std::uint32_t, const void*) = nullptr;
    void (__stdcall* glTexStorage3D)(std::uint32_t, std::int32_t, std::uint32_t, std::int32_t, std::int32_t, std::int32_t) = nullptr;
    void (__stdcall* glCompressedTexImage3D)(std::uint32_t, std::int32_t, std::uint32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, const void*) = nullptr;
    void (__stdcall* glCompressedTexSubImage3D)(std::uint32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::uint32_t, std::int32_t, const void*) = nullptr;
    void (__stdcall* glCopyBufferSubData)(std::uint32_t, std::uint32_t, std::intptr_t, std::intptr_t, std::intptr_t) = nullptr;
    void (__stdcall* glCopyTexSubImage3D)(std::uint32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t) = nullptr;
    void (__stdcall* glSamplerParameterfv)(std::uint32_t, std::uint32_t, const float*) = nullptr;
    void (__stdcall* glSamplerParameteriv)(std::uint32_t, std::uint32_t, const std::int32_t*) = nullptr;
    void (__stdcall* glVertexAttribI4i)(std::uint32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t) = nullptr;
    void (__stdcall* glVertexAttribI4ui)(std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t) = nullptr;
    void (__stdcall* glFramebufferTextureLayer)(std::uint32_t, std::uint32_t, std::uint32_t, std::int32_t, std::int32_t) = nullptr;
    void (__stdcall* glLineWidth)(float) = nullptr;
    void (__stdcall* glVertexAttrib4f)(std::uint32_t, float, float, float, float) = nullptr;
    void (__stdcall* glGenSamplers)(std::int32_t, std::uint32_t*) = nullptr;
    void (__stdcall* glDeleteSamplers)(std::int32_t, const std::uint32_t*) = nullptr;
    std::uint8_t (__stdcall* glIsSampler)(std::uint32_t) = nullptr;
    void (__stdcall* glBindSampler)(std::uint32_t, std::uint32_t) = nullptr;
    void (__stdcall* glSamplerParameteri)(std::uint32_t, std::uint32_t, std::int32_t) = nullptr;
    void (__stdcall* glSamplerParameterf)(std::uint32_t, std::uint32_t, float) = nullptr;
    void (__stdcall* glGenQueries)(std::int32_t, std::uint32_t*) = nullptr;
    void (__stdcall* glDeleteQueries)(std::int32_t, const std::uint32_t*) = nullptr;
    std::uint8_t (__stdcall* glIsQuery)(std::uint32_t) = nullptr;
    void (__stdcall* glRenderbufferStorageMultisample)(std::uint32_t, std::int32_t, std::uint32_t, std::int32_t, std::int32_t) = nullptr;
    void (__stdcall* glDrawBuffers)(std::int32_t, const std::uint32_t*) = nullptr;
    void (__stdcall* glReadBuffer)(std::uint32_t) = nullptr;
    void (__stdcall* glBlitFramebuffer)(std::int32_t, std::int32_t, std::int32_t, std::int32_t,
                                        std::int32_t, std::int32_t, std::int32_t, std::int32_t,
                                        std::uint32_t, std::uint32_t) = nullptr;
    void (__stdcall* glReadPixels)(std::int32_t, std::int32_t, std::int32_t, std::int32_t,
                                   std::uint32_t, std::uint32_t, void*) = nullptr;
    void (__stdcall* glClearBufferfv)(std::uint32_t, std::int32_t, const float*) = nullptr;
    void (__stdcall* glClearBufferiv)(std::uint32_t, std::int32_t, const std::int32_t*) = nullptr;
    void (__stdcall* glClearBufferuiv)(std::uint32_t, std::int32_t, const std::uint32_t*) = nullptr;
    void (__stdcall* glClearBufferfi)(std::uint32_t, std::int32_t, float, std::int32_t) = nullptr;
    void (__stdcall* glDrawRangeElements)(std::uint32_t, std::uint32_t, std::uint32_t, std::int32_t, std::uint32_t, const void*) = nullptr;
    void* (__stdcall* glFenceSync)(std::uint32_t, std::uint32_t) = nullptr;
    void (__stdcall* glDeleteSync)(void*) = nullptr;
    std::uint32_t (__stdcall* glClientWaitSync)(void*, std::uint32_t, std::uint64_t) = nullptr;
    void (__stdcall* glWaitSync)(void*, std::uint32_t, std::uint64_t) = nullptr;
    std::uint8_t (__stdcall* glIsSync)(void*) = nullptr;
    void (__stdcall* glGetSynciv)(void*, std::uint32_t, std::int32_t, std::int32_t*, std::int32_t*) = nullptr;
    void (__stdcall* glGetProgramBinary)(std::uint32_t, std::int32_t, std::int32_t*, std::uint32_t*, void*) = nullptr;
    void (__stdcall* glProgramBinary)(std::uint32_t, std::uint32_t, const void*, std::int32_t) = nullptr;
    void (__stdcall* glProgramParameteri)(std::uint32_t, std::uint32_t, std::int32_t) = nullptr;
    void (__stdcall* glBufferStorage)(std::uint32_t, std::intptr_t, const void*, std::uint32_t) = nullptr;
    void* (__stdcall* glMapBufferRange)(std::uint32_t, std::intptr_t, std::intptr_t, std::uint32_t) = nullptr;
    std::uint8_t (__stdcall* glUnmapBuffer)(std::uint32_t) = nullptr;
    void (__stdcall* glMaxShaderCompilerThreadsARB)(std::uint32_t) = nullptr;
    void (__stdcall* glGetTexLevelParameteriv)(std::uint32_t, std::int32_t, std::uint32_t, std::int32_t*) = nullptr;
    void (__stdcall* glGetTexImage)(std::uint32_t, std::int32_t, std::uint32_t, std::uint32_t, void*) = nullptr;

    template <typename Lookup>
    void ResolveExt(Lookup&& lookup) noexcept {
        auto bind = [&](auto& slot, const char* name) noexcept {
            const FARPROC raw = lookup(name);
            static_assert(sizeof(slot) == sizeof(FARPROC), "Function pointer size mismatch");
            std::memcpy(&slot, &raw, sizeof(slot));
        };
        bind(glGetShaderPrecisionFormat, "glGetShaderPrecisionFormat");
        bind(glGetInternalformativ, "glGetInternalformativ");
        bind(glGetActiveUniform, "glGetActiveUniform");
        bind(glGetActiveAttrib, "glGetActiveAttrib");
        bind(glGetUniformBlockIndex, "glGetUniformBlockIndex");
        bind(glUniformBlockBinding, "glUniformBlockBinding");
        bind(glBindBufferBase, "glBindBufferBase");
        bind(glBindBufferRange, "glBindBufferRange");
        bind(glGetActiveUniformBlockiv, "glGetActiveUniformBlockiv");
        bind(glGetActiveUniformBlockName, "glGetActiveUniformBlockName");
        bind(glDepthRangef, "glDepthRangef");
        bind(glBlendColor, "glBlendColor");
        bind(glStencilFunc, "glStencilFunc");
        bind(glStencilFuncSeparate, "glStencilFuncSeparate");
        bind(glStencilOp, "glStencilOp");
        bind(glStencilOpSeparate, "glStencilOpSeparate");
        bind(glStencilMask, "glStencilMask");
        bind(glStencilMaskSeparate, "glStencilMaskSeparate");
        bind(glPolygonOffset, "glPolygonOffset");
        bind(glUniform1uiv, "glUniform1uiv");
        bind(glUniform2uiv, "glUniform2uiv");
        bind(glUniform3uiv, "glUniform3uiv");
        bind(glUniform4uiv, "glUniform4uiv");
        bind(glUniformMatrix2x3fv, "glUniformMatrix2x3fv");
        bind(glUniformMatrix3x2fv, "glUniformMatrix3x2fv");
        bind(glUniformMatrix2x4fv, "glUniformMatrix2x4fv");
        bind(glUniformMatrix4x2fv, "glUniformMatrix4x2fv");
        bind(glUniformMatrix3x4fv, "glUniformMatrix3x4fv");
        bind(glUniformMatrix4x3fv, "glUniformMatrix4x3fv");
        bind(glGetFragDataLocation, "glGetFragDataLocation");
        bind(glCompressedTexImage2D, "glCompressedTexImage2D");
        bind(glCompressedTexSubImage2D, "glCompressedTexSubImage2D");
        bind(glTexStorage2D, "glTexStorage2D");
        bind(glTexParameterfv, "glTexParameterfv");
        bind(glTexParameteriv, "glTexParameteriv");
        bind(glCopyTexImage2D, "glCopyTexImage2D");
        bind(glCopyTexSubImage2D, "glCopyTexSubImage2D");
        bind(glTexImage3D, "glTexImage3D");
        bind(glTexSubImage3D, "glTexSubImage3D");
        bind(glTexStorage3D, "glTexStorage3D");
        bind(glCompressedTexImage3D, "glCompressedTexImage3D");
        bind(glCompressedTexSubImage3D, "glCompressedTexSubImage3D");
        bind(glCopyBufferSubData, "glCopyBufferSubData");
        bind(glCopyTexSubImage3D, "glCopyTexSubImage3D");
        bind(glSamplerParameterfv, "glSamplerParameterfv");
        bind(glSamplerParameteriv, "glSamplerParameteriv");
        bind(glVertexAttribI4i, "glVertexAttribI4i");
        bind(glVertexAttribI4ui, "glVertexAttribI4ui");
        bind(glFramebufferTextureLayer, "glFramebufferTextureLayer");
        bind(glLineWidth, "glLineWidth");
        bind(glVertexAttrib4f, "glVertexAttrib4f");
        bind(glGenSamplers, "glGenSamplers");
        bind(glDeleteSamplers, "glDeleteSamplers");
        bind(glIsSampler, "glIsSampler");
        bind(glBindSampler, "glBindSampler");
        bind(glSamplerParameteri, "glSamplerParameteri");
        bind(glSamplerParameterf, "glSamplerParameterf");
        bind(glGenQueries, "glGenQueries");
        bind(glDeleteQueries, "glDeleteQueries");
        bind(glIsQuery, "glIsQuery");
        bind(glRenderbufferStorageMultisample, "glRenderbufferStorageMultisample");
        bind(glDrawBuffers, "glDrawBuffers");
        bind(glReadBuffer, "glReadBuffer");
        bind(glBlitFramebuffer, "glBlitFramebuffer");
        bind(glReadPixels, "glReadPixels");
        bind(glClearBufferfv, "glClearBufferfv");
        bind(glClearBufferiv, "glClearBufferiv");
        bind(glClearBufferuiv, "glClearBufferuiv");
        bind(glClearBufferfi, "glClearBufferfi");
        bind(glDrawRangeElements, "glDrawRangeElements");
        bind(glFenceSync, "glFenceSync");
        bind(glDeleteSync, "glDeleteSync");
        bind(glClientWaitSync, "glClientWaitSync");
        bind(glWaitSync, "glWaitSync");
        bind(glIsSync, "glIsSync");
        bind(glGetSynciv, "glGetSynciv");
        bind(glGetProgramBinary, "glGetProgramBinary");
        if (!glGetProgramBinary) bind(glGetProgramBinary, "glGetProgramBinaryOES");
        bind(glProgramBinary, "glProgramBinary");
        if (!glProgramBinary) bind(glProgramBinary, "glProgramBinaryOES");
        bind(glProgramParameteri, "glProgramParameteri");
        if (!glProgramParameteri) bind(glProgramParameteri, "glProgramParameteriEXT");
        bind(glBufferStorage, "glBufferStorage");
        if (!glBufferStorage) bind(glBufferStorage, "glBufferStorageEXT");
        bind(glMapBufferRange, "glMapBufferRange");
        bind(glUnmapBuffer, "glUnmapBuffer");
        bind(glMaxShaderCompilerThreadsARB, "glMaxShaderCompilerThreadsARB");
        if (!glMaxShaderCompilerThreadsARB) bind(glMaxShaderCompilerThreadsARB, "glMaxShaderCompilerThreadsKHR");
        bind(glGetTexLevelParameteriv, "glGetTexLevelParameteriv");
        bind(glGetTexImage, "glGetTexImage");
    }
};

} // namespace nemc::thunk::graphics::detail

#endif // _WIN32
