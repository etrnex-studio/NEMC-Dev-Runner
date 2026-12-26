// SPDX-License-Identifier: Apache-2.0
// Dynamic GLES3 / OpenGL 3.3+ function table resolver for ANGLE (libGLESv2.dll) or WGL.
#pragma once

#ifdef _WIN32

#include "thunk/graphics/win32/gl/win32_gles_forwarder_ext.hpp"

#include <windows.h>

#include <cstdint>
#include <cstring>

namespace nemc::thunk::graphics::detail {

struct Win32GlesForwarder {
    bool loaded = false;
    Win32GlesExtProcs ext;

    // Queries & state
    std::uint32_t (__stdcall* glGetError)() = nullptr;
    const unsigned char* (__stdcall* glGetString)(std::uint32_t) = nullptr;
    const unsigned char* (__stdcall* glGetStringi)(std::uint32_t, std::uint32_t) = nullptr;
    void (__stdcall* glGetIntegerv)(std::uint32_t, std::int32_t*) = nullptr;
    void (__stdcall* glGetFloatv)(std::uint32_t, float*) = nullptr;
    void (__stdcall* glGetBooleanv)(std::uint32_t, std::uint8_t*) = nullptr;
    void (__stdcall* glViewport)(std::int32_t, std::int32_t, std::int32_t, std::int32_t) = nullptr;
    void (__stdcall* glScissor)(std::int32_t, std::int32_t, std::int32_t, std::int32_t) = nullptr;
    void (__stdcall* glClearColor)(float, float, float, float) = nullptr;
    void (__stdcall* glClearDepthf)(float) = nullptr;
    void (__stdcall* glClearDepth)(double) = nullptr;
    void (__stdcall* glClearStencil)(std::int32_t) = nullptr;
    void (__stdcall* glColorMask)(std::uint8_t, std::uint8_t, std::uint8_t, std::uint8_t) = nullptr;
    void (__stdcall* glDepthMask)(std::uint8_t) = nullptr;
    void (__stdcall* glEnable)(std::uint32_t) = nullptr;
    void (__stdcall* glDisable)(std::uint32_t) = nullptr;
    std::uint8_t (__stdcall* glIsEnabled)(std::uint32_t) = nullptr;
    void (__stdcall* glBlendFunc)(std::uint32_t, std::uint32_t) = nullptr;
    void (__stdcall* glBlendFuncSeparate)(std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t) = nullptr;
    void (__stdcall* glBlendEquation)(std::uint32_t) = nullptr;
    void (__stdcall* glBlendEquationSeparate)(std::uint32_t, std::uint32_t) = nullptr;
    void (__stdcall* glDepthFunc)(std::uint32_t) = nullptr;
    void (__stdcall* glCullFace)(std::uint32_t) = nullptr;
    void (__stdcall* glFrontFace)(std::uint32_t) = nullptr;
    void (__stdcall* glPixelStorei)(std::uint32_t, std::int32_t) = nullptr;

    // Shaders & programs
    std::uint32_t (__stdcall* glCreateShader)(std::uint32_t) = nullptr;
    void (__stdcall* glDeleteShader)(std::uint32_t) = nullptr;
    std::uint8_t (__stdcall* glIsShader)(std::uint32_t) = nullptr;
    void (__stdcall* glShaderSource)(std::uint32_t, std::int32_t, const char* const*, const std::int32_t*) = nullptr;
    void (__stdcall* glCompileShader)(std::uint32_t) = nullptr;
    void (__stdcall* glGetShaderiv)(std::uint32_t, std::uint32_t, std::int32_t*) = nullptr;
    void (__stdcall* glGetShaderInfoLog)(std::uint32_t, std::int32_t, std::int32_t*, char*) = nullptr;
    std::uint32_t (__stdcall* glCreateProgram)() = nullptr;
    void (__stdcall* glDeleteProgram)(std::uint32_t) = nullptr;
    std::uint8_t (__stdcall* glIsProgram)(std::uint32_t) = nullptr;
    void (__stdcall* glAttachShader)(std::uint32_t, std::uint32_t) = nullptr;
    void (__stdcall* glDetachShader)(std::uint32_t, std::uint32_t) = nullptr;
    void (__stdcall* glBindAttribLocation)(std::uint32_t, std::uint32_t, const char*) = nullptr;
    void (__stdcall* glLinkProgram)(std::uint32_t) = nullptr;
    void (__stdcall* glUseProgram)(std::uint32_t) = nullptr;
    void (__stdcall* glGetProgramiv)(std::uint32_t, std::uint32_t, std::int32_t*) = nullptr;
    void (__stdcall* glGetProgramInfoLog)(std::uint32_t, std::int32_t, std::int32_t*, char*) = nullptr;
    std::int32_t (__stdcall* glGetUniformLocation)(std::uint32_t, const char*) = nullptr;
    std::int32_t (__stdcall* glGetAttribLocation)(std::uint32_t, const char*) = nullptr;

    // Uniforms
    void (__stdcall* glUniform1i)(std::int32_t, std::int32_t) = nullptr;
    void (__stdcall* glUniform1f)(std::int32_t, float) = nullptr;
    void (__stdcall* glUniform2f)(std::int32_t, float, float) = nullptr;
    void (__stdcall* glUniform3f)(std::int32_t, float, float, float) = nullptr;
    void (__stdcall* glUniform4f)(std::int32_t, float, float, float, float) = nullptr;
    void (__stdcall* glUniform1iv)(std::int32_t, std::int32_t, const std::int32_t*) = nullptr;
    void (__stdcall* glUniform2iv)(std::int32_t, std::int32_t, const std::int32_t*) = nullptr;
    void (__stdcall* glUniform3iv)(std::int32_t, std::int32_t, const std::int32_t*) = nullptr;
    void (__stdcall* glUniform4iv)(std::int32_t, std::int32_t, const std::int32_t*) = nullptr;
    void (__stdcall* glUniform1fv)(std::int32_t, std::int32_t, const float*) = nullptr;
    void (__stdcall* glUniform2fv)(std::int32_t, std::int32_t, const float*) = nullptr;
    void (__stdcall* glUniform3fv)(std::int32_t, std::int32_t, const float*) = nullptr;
    void (__stdcall* glUniform4fv)(std::int32_t, std::int32_t, const float*) = nullptr;
    void (__stdcall* glUniformMatrix2fv)(std::int32_t, std::int32_t, std::uint8_t, const float*) = nullptr;
    void (__stdcall* glUniformMatrix3fv)(std::int32_t, std::int32_t, std::uint8_t, const float*) = nullptr;
    void (__stdcall* glUniformMatrix4fv)(std::int32_t, std::int32_t, std::uint8_t, const float*) = nullptr;

    // Buffers, textures, framebuffers, renderbuffers & VAOs
    void (__stdcall* glGenBuffers)(std::int32_t, std::uint32_t*) = nullptr;
    void (__stdcall* glDeleteBuffers)(std::int32_t, const std::uint32_t*) = nullptr;
    std::uint8_t (__stdcall* glIsBuffer)(std::uint32_t) = nullptr;
    void (__stdcall* glBindBuffer)(std::uint32_t, std::uint32_t) = nullptr;
    void (__stdcall* glBufferData)(std::uint32_t, std::intptr_t, const void*, std::uint32_t) = nullptr;
    void (__stdcall* glBufferSubData)(std::uint32_t, std::intptr_t, std::intptr_t, const void*) = nullptr;
    void (__stdcall* glGenTextures)(std::int32_t, std::uint32_t*) = nullptr;
    void (__stdcall* glDeleteTextures)(std::int32_t, const std::uint32_t*) = nullptr;
    std::uint8_t (__stdcall* glIsTexture)(std::uint32_t) = nullptr;
    void (__stdcall* glBindTexture)(std::uint32_t, std::uint32_t) = nullptr;
    void (__stdcall* glActiveTexture)(std::uint32_t) = nullptr;
    void (__stdcall* glTexImage2D)(std::uint32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t,
                                   std::int32_t, std::uint32_t, std::uint32_t, const void*) = nullptr;
    void (__stdcall* glTexSubImage2D)(std::uint32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t,
                                      std::int32_t, std::uint32_t, std::uint32_t, const void*) = nullptr;
    void (__stdcall* glTexParameteri)(std::uint32_t, std::uint32_t, std::int32_t) = nullptr;
    void (__stdcall* glTexParameterf)(std::uint32_t, std::uint32_t, float) = nullptr;
    void (__stdcall* glGenerateMipmap)(std::uint32_t) = nullptr;
    void (__stdcall* glGenFramebuffers)(std::int32_t, std::uint32_t*) = nullptr;
    void (__stdcall* glDeleteFramebuffers)(std::int32_t, const std::uint32_t*) = nullptr;
    std::uint8_t (__stdcall* glIsFramebuffer)(std::uint32_t) = nullptr;
    void (__stdcall* glBindFramebuffer)(std::uint32_t, std::uint32_t) = nullptr;
    void (__stdcall* glFramebufferTexture2D)(std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t, std::int32_t) = nullptr;
    void (__stdcall* glFramebufferRenderbuffer)(std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t) = nullptr;
    std::uint32_t (__stdcall* glCheckFramebufferStatus)(std::uint32_t) = nullptr;
    void (__stdcall* glGenRenderbuffers)(std::int32_t, std::uint32_t*) = nullptr;
    void (__stdcall* glDeleteRenderbuffers)(std::int32_t, const std::uint32_t*) = nullptr;
    std::uint8_t (__stdcall* glIsRenderbuffer)(std::uint32_t) = nullptr;
    void (__stdcall* glBindRenderbuffer)(std::uint32_t, std::uint32_t) = nullptr;
    void (__stdcall* glRenderbufferStorage)(std::uint32_t, std::uint32_t, std::int32_t, std::int32_t) = nullptr;
    void (__stdcall* glGenVertexArrays)(std::int32_t, std::uint32_t*) = nullptr;
    void (__stdcall* glDeleteVertexArrays)(std::int32_t, const std::uint32_t*) = nullptr;
    std::uint8_t (__stdcall* glIsVertexArray)(std::uint32_t) = nullptr;
    void (__stdcall* glBindVertexArray)(std::uint32_t) = nullptr;

    // Vertex attribs & draws
    void (__stdcall* glVertexAttribPointer)(std::uint32_t, std::int32_t, std::uint32_t, std::uint8_t, std::int32_t, const void*) = nullptr;
    void (__stdcall* glVertexAttribIPointer)(std::uint32_t, std::int32_t, std::uint32_t, std::int32_t, const void*) = nullptr;
    void (__stdcall* glEnableVertexAttribArray)(std::uint32_t) = nullptr;
    void (__stdcall* glDisableVertexAttribArray)(std::uint32_t) = nullptr;
    void (__stdcall* glVertexAttribDivisor)(std::uint32_t, std::uint32_t) = nullptr;
    void (__stdcall* glClear)(std::uint32_t) = nullptr;
    void (__stdcall* glDrawArrays)(std::uint32_t, std::int32_t, std::int32_t) = nullptr;
    void (__stdcall* glDrawElements)(std::uint32_t, std::int32_t, std::uint32_t, const void*) = nullptr;
    void (__stdcall* glDrawArraysInstanced)(std::uint32_t, std::int32_t, std::int32_t, std::int32_t) = nullptr;
    void (__stdcall* glDrawElementsInstanced)(std::uint32_t, std::int32_t, std::uint32_t, const void*, std::int32_t) = nullptr;
    void (__stdcall* glFlush)() = nullptr;
    void (__stdcall* glFinish)() = nullptr;

    void LoadFromAngle(HMODULE gles_mod) noexcept {
        if (!gles_mod) return;
        ResolveAll([gles_mod](const char* name) noexcept -> FARPROC {
            return ::GetProcAddress(gles_mod, name);
        });
    }

    void LoadFromWgl(HMODULE gl_mod, PROC (__stdcall* wgl_get_proc)(const char*)) noexcept {
        if (!gl_mod) return;
        ResolveAll([gl_mod, wgl_get_proc](const char* name) noexcept -> FARPROC {
            if (wgl_get_proc) {
                const PROC p = wgl_get_proc(name);
                const auto bits = reinterpret_cast<std::uintptr_t>(p);
                if (bits > 3 && bits != static_cast<std::uintptr_t>(-1)) {
                    return reinterpret_cast<FARPROC>(p);
                }
            }
            return ::GetProcAddress(gl_mod, name);
        });
    }

private:
    template <typename Fn, typename Lookup>
    static void Bind(Fn& slot, Lookup&& lookup, const char* name) noexcept {
        const FARPROC raw = lookup(name);
        static_assert(sizeof(Fn) == sizeof(FARPROC), "Function pointer size mismatch");
        std::memcpy(&slot, &raw, sizeof(Fn));
    }

    template <typename Lookup>
    void ResolveAll(Lookup&& lookup) noexcept {
        Bind(glGetError, lookup, "glGetError");
        Bind(glGetString, lookup, "glGetString");
        Bind(glGetStringi, lookup, "glGetStringi");
        Bind(glGetIntegerv, lookup, "glGetIntegerv");
        Bind(glGetFloatv, lookup, "glGetFloatv");
        Bind(glGetBooleanv, lookup, "glGetBooleanv");
        Bind(glViewport, lookup, "glViewport");
        Bind(glScissor, lookup, "glScissor");
        Bind(glClearColor, lookup, "glClearColor");
        Bind(glClearDepthf, lookup, "glClearDepthf");
        Bind(glClearDepth, lookup, "glClearDepth");
        Bind(glClearStencil, lookup, "glClearStencil");
        Bind(glColorMask, lookup, "glColorMask");
        Bind(glDepthMask, lookup, "glDepthMask");
        Bind(glEnable, lookup, "glEnable");
        Bind(glDisable, lookup, "glDisable");
        Bind(glIsEnabled, lookup, "glIsEnabled");
        Bind(glBlendFunc, lookup, "glBlendFunc");
        Bind(glBlendFuncSeparate, lookup, "glBlendFuncSeparate");
        Bind(glBlendEquation, lookup, "glBlendEquation");
        Bind(glBlendEquationSeparate, lookup, "glBlendEquationSeparate");
        Bind(glDepthFunc, lookup, "glDepthFunc");
        Bind(glCullFace, lookup, "glCullFace");
        Bind(glFrontFace, lookup, "glFrontFace");
        Bind(glPixelStorei, lookup, "glPixelStorei");
        Bind(glCreateShader, lookup, "glCreateShader");
        Bind(glDeleteShader, lookup, "glDeleteShader");
        Bind(glIsShader, lookup, "glIsShader");
        Bind(glShaderSource, lookup, "glShaderSource");
        Bind(glCompileShader, lookup, "glCompileShader");
        Bind(glGetShaderiv, lookup, "glGetShaderiv");
        Bind(glGetShaderInfoLog, lookup, "glGetShaderInfoLog");
        Bind(glCreateProgram, lookup, "glCreateProgram");
        Bind(glDeleteProgram, lookup, "glDeleteProgram");
        Bind(glIsProgram, lookup, "glIsProgram");
        Bind(glAttachShader, lookup, "glAttachShader");
        Bind(glDetachShader, lookup, "glDetachShader");
        Bind(glBindAttribLocation, lookup, "glBindAttribLocation");
        Bind(glLinkProgram, lookup, "glLinkProgram");
        Bind(glUseProgram, lookup, "glUseProgram");
        Bind(glGetProgramiv, lookup, "glGetProgramiv");
        Bind(glGetProgramInfoLog, lookup, "glGetProgramInfoLog");
        Bind(glGetUniformLocation, lookup, "glGetUniformLocation");
        Bind(glGetAttribLocation, lookup, "glGetAttribLocation");
        Bind(glUniform1i, lookup, "glUniform1i");
        Bind(glUniform1f, lookup, "glUniform1f");
        Bind(glUniform2f, lookup, "glUniform2f");
        Bind(glUniform3f, lookup, "glUniform3f");
        Bind(glUniform4f, lookup, "glUniform4f");
        Bind(glUniform1iv, lookup, "glUniform1iv");
        Bind(glUniform2iv, lookup, "glUniform2iv");
        Bind(glUniform3iv, lookup, "glUniform3iv");
        Bind(glUniform4iv, lookup, "glUniform4iv");
        Bind(glUniform1fv, lookup, "glUniform1fv");
        Bind(glUniform2fv, lookup, "glUniform2fv");
        Bind(glUniform3fv, lookup, "glUniform3fv");
        Bind(glUniform4fv, lookup, "glUniform4fv");
        Bind(glUniformMatrix2fv, lookup, "glUniformMatrix2fv");
        Bind(glUniformMatrix3fv, lookup, "glUniformMatrix3fv");
        Bind(glUniformMatrix4fv, lookup, "glUniformMatrix4fv");
        Bind(glGenBuffers, lookup, "glGenBuffers");
        Bind(glDeleteBuffers, lookup, "glDeleteBuffers");
        Bind(glIsBuffer, lookup, "glIsBuffer");
        Bind(glBindBuffer, lookup, "glBindBuffer");
        Bind(glBufferData, lookup, "glBufferData");
        Bind(glBufferSubData, lookup, "glBufferSubData");
        Bind(glGenTextures, lookup, "glGenTextures");
        Bind(glDeleteTextures, lookup, "glDeleteTextures");
        Bind(glIsTexture, lookup, "glIsTexture");
        Bind(glBindTexture, lookup, "glBindTexture");
        Bind(glActiveTexture, lookup, "glActiveTexture");
        Bind(glTexImage2D, lookup, "glTexImage2D");
        Bind(glTexSubImage2D, lookup, "glTexSubImage2D");
        Bind(glTexParameteri, lookup, "glTexParameteri");
        Bind(glTexParameterf, lookup, "glTexParameterf");
        Bind(glGenerateMipmap, lookup, "glGenerateMipmap");
        Bind(glGenFramebuffers, lookup, "glGenFramebuffers");
        Bind(glDeleteFramebuffers, lookup, "glDeleteFramebuffers");
        Bind(glIsFramebuffer, lookup, "glIsFramebuffer");
        Bind(glBindFramebuffer, lookup, "glBindFramebuffer");
        Bind(glFramebufferTexture2D, lookup, "glFramebufferTexture2D");
        Bind(glFramebufferRenderbuffer, lookup, "glFramebufferRenderbuffer");
        Bind(glCheckFramebufferStatus, lookup, "glCheckFramebufferStatus");
        Bind(glGenRenderbuffers, lookup, "glGenRenderbuffers");
        Bind(glDeleteRenderbuffers, lookup, "glDeleteRenderbuffers");
        Bind(glIsRenderbuffer, lookup, "glIsRenderbuffer");
        Bind(glBindRenderbuffer, lookup, "glBindRenderbuffer");
        Bind(glRenderbufferStorage, lookup, "glRenderbufferStorage");
        Bind(glGenVertexArrays, lookup, "glGenVertexArrays");
        Bind(glDeleteVertexArrays, lookup, "glDeleteVertexArrays");
        Bind(glIsVertexArray, lookup, "glIsVertexArray");
        Bind(glBindVertexArray, lookup, "glBindVertexArray");
        Bind(glVertexAttribPointer, lookup, "glVertexAttribPointer");
        Bind(glVertexAttribIPointer, lookup, "glVertexAttribIPointer");
        Bind(glEnableVertexAttribArray, lookup, "glEnableVertexAttribArray");
        Bind(glDisableVertexAttribArray, lookup, "glDisableVertexAttribArray");
        Bind(glVertexAttribDivisor, lookup, "glVertexAttribDivisor");
        Bind(glClear, lookup, "glClear");
        Bind(glDrawArrays, lookup, "glDrawArrays");
        Bind(glDrawElements, lookup, "glDrawElements");
        Bind(glDrawArraysInstanced, lookup, "glDrawArraysInstanced");
        Bind(glDrawElementsInstanced, lookup, "glDrawElementsInstanced");
        Bind(glFlush, lookup, "glFlush");
        Bind(glFinish, lookup, "glFinish");
        ext.ResolveExt(lookup);
        loaded = (glClear != nullptr && glDrawArrays != nullptr);
    }
};

} // namespace nemc::thunk::graphics::detail

#endif // _WIN32
