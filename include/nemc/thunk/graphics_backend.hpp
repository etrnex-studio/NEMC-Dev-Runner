// SPDX-License-Identifier: Apache-2.0
// Modular stateful EGL/GLESv2/GLESv3 graphics backend interface (headless or live Win32 desktop).
// Isolated in L2:thunk so no higher layer or platform GUI dependency leaks into thunks.
#pragma once

#include "nemc/common/input_event.hpp"
#include "nemc/thunk/gl_shadow_state.hpp"
#include "nemc/thunk/graphics_types.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace nemc::thunk {

class IGraphicsBackend {
public:
    virtual ~IGraphicsBackend() = default;

    [[nodiscard]] virtual std::string BackendName() const = 0;
    [[nodiscard]] virtual std::uint32_t WindowWidth() const noexcept = 0;
    [[nodiscard]] virtual std::uint32_t WindowHeight() const noexcept = 0;
    virtual void SetWindowSize(std::uint32_t width, std::uint32_t height) noexcept = 0;
    virtual void SetWindowTitle(std::string_view) {}
    virtual void SetCaptureEnabled(bool) noexcept {}
    [[nodiscard]] virtual bool IsCaptureEnabled() const noexcept { return false; }
    virtual void RequestSingleFrameCapture() noexcept {}
    virtual void SetShaderCacheDir(const std::filesystem::path&) {}
    virtual void SetPrewarmShadersBlocking(bool) noexcept {}
    virtual void TriggerBackgroundShaderPrewarm() {}
    virtual void SetPointerCapture(bool) noexcept {}
    [[nodiscard]] virtual bool IsPointerCaptured() const noexcept { return false; }
    virtual void SetTextInputActive(bool) noexcept {}
    [[nodiscard]] virtual bool IsTextInputActive() const noexcept { return false; }
    virtual void SetLoadingSwapPacing(bool) noexcept {}
    virtual void SetLobbySwapPacing(bool, int = 120) noexcept {}
    virtual void NotifyHudScreenReached() noexcept {}
    virtual void SetUiFontMipmapsEnabled(bool) noexcept {}
    virtual void BindGlShadowState(GlShadowState*) noexcept {}
    [[nodiscard]] virtual bool IsPrimaryLiveContextOnCurrentThread() const noexcept { return false; }
    virtual std::size_t ReadRecentSwapIntervalsUs(std::vector<std::uint64_t>&) const { return 0; }
    [[nodiscard]] virtual GraphicsStats Stats() const noexcept = 0;
    [[nodiscard]] virtual bool PollEvents() noexcept { return true; }
    [[nodiscard]] virtual bool IsWindowOpen() const noexcept { return false; }
    virtual std::size_t DrainInputEvents(std::vector<DesktopInputEvent>&) noexcept { return 0; }
    // Copies the latest captured framebuffer as top-down RGBA8888 (row 0 = top, 4*w*h bytes).
    [[nodiscard]] virtual bool ReadFramebufferRgba(std::uint32_t&, std::uint32_t&, std::vector<std::uint8_t>&) const { return false; }
    virtual void RecordEglProcAddressQuery(bool hit) noexcept = 0;

    // EGL stateful surface/context/display API.
    [[nodiscard]] virtual std::uint64_t EglGetDisplay(std::uint64_t native_display) = 0;
    [[nodiscard]] virtual bool EglInitialize(std::uint64_t display, std::int32_t* major, std::int32_t* minor) = 0;
    [[nodiscard]] virtual bool EglTerminate(std::uint64_t display) = 0;
    [[nodiscard]] virtual std::uint32_t EglGetError() noexcept = 0;
    [[nodiscard]] virtual const char* EglQueryString(std::uint64_t display, std::int32_t name) const noexcept = 0;
    [[nodiscard]] virtual bool EglChooseConfig(std::uint64_t display,
                                               const std::int32_t* attrib_list,
                                               std::uint64_t* configs,
                                               std::int32_t config_size,
                                               std::int32_t* num_config) = 0;
    [[nodiscard]] virtual bool EglGetConfigs(std::uint64_t display,
                                             std::uint64_t* configs,
                                             std::int32_t config_size,
                                             std::int32_t* num_config) = 0;
    [[nodiscard]] virtual bool EglGetConfigAttrib(std::uint64_t display,
                                                  std::uint64_t config,
                                                  std::int32_t attribute,
                                                  std::int32_t* value) const noexcept = 0;
    [[nodiscard]] virtual std::uint64_t EglCreateWindowSurface(std::uint64_t display,
                                                               std::uint64_t config,
                                                               std::uint64_t native_window) = 0;
    [[nodiscard]] virtual std::uint64_t EglCreatePbufferSurface(std::uint64_t display,
                                                                std::uint64_t config,
                                                                const std::int32_t* attrib_list) = 0;
    [[nodiscard]] virtual bool EglDestroySurface(std::uint64_t display, std::uint64_t surface) = 0;
    [[nodiscard]] virtual bool EglQuerySurface(std::uint64_t display,
                                               std::uint64_t surface,
                                               std::int32_t attribute,
                                               std::int32_t* value) const noexcept = 0;
    [[nodiscard]] virtual std::uint64_t EglCreateContext(std::uint64_t display,
                                                         std::uint64_t config,
                                                         std::uint64_t share_ctx,
                                                         const std::int32_t* attrib_list) = 0;
    [[nodiscard]] virtual bool EglDestroyContext(std::uint64_t display, std::uint64_t context) = 0;
    [[nodiscard]] virtual bool EglQueryContext(std::uint64_t display,
                                               std::uint64_t context,
                                               std::int32_t attribute,
                                               std::int32_t* value) const noexcept = 0;
    [[nodiscard]] virtual bool EglMakeCurrent(std::uint64_t display,
                                              std::uint64_t draw_surface,
                                              std::uint64_t read_surface,
                                              std::uint64_t context) = 0;
    [[nodiscard]] virtual bool EglReleaseThread() noexcept = 0;
    [[nodiscard]] virtual std::uint64_t EglGetCurrentDisplay() const noexcept = 0;
    [[nodiscard]] virtual std::uint64_t EglGetCurrentContext() const noexcept = 0;
    [[nodiscard]] virtual std::uint64_t EglGetCurrentSurface(std::int32_t readdraw) const noexcept = 0;
    [[nodiscard]] virtual bool EglSwapBuffers(std::uint64_t display, std::uint64_t surface) = 0;
    [[nodiscard]] virtual bool EglSwapInterval(std::uint64_t display, std::int32_t interval) = 0;

    // GLESv2 / ES 3.0 queries & rasterizer state.
    [[nodiscard]] virtual std::uint32_t GlGetError() noexcept = 0;
    [[nodiscard]] virtual const char* GlGetString(std::uint32_t name) const noexcept = 0;
    [[nodiscard]] virtual const char* GlGetStringi(std::uint32_t name, std::uint32_t index) const noexcept = 0;
    virtual std::size_t GlGetIntegerv(std::uint32_t pname, std::int32_t* out, std::size_t cap) const noexcept = 0;
    virtual std::size_t GlGetFloatv(std::uint32_t pname, float* out, std::size_t cap) const noexcept = 0;
    virtual std::size_t GlGetBooleanv(std::uint32_t pname, std::uint8_t* out, std::size_t cap) const noexcept = 0;
    virtual void GlGetShaderPrecisionFormat(std::uint32_t shader_type, std::uint32_t precision_type,
                                            std::int32_t* range, std::int32_t* precision) const noexcept = 0;
    virtual void GlGetInternalformativ(std::uint32_t target, std::uint32_t internal_fmt, std::uint32_t pname,
                                       std::int32_t buf_size, std::int32_t* params) const noexcept = 0;
    virtual void GlViewport(std::int32_t x, std::int32_t y, std::int32_t w, std::int32_t h) noexcept = 0;
    virtual void GlScissor(std::int32_t x, std::int32_t y, std::int32_t w, std::int32_t h) noexcept = 0;
    virtual void GlClearColor(float r, float g, float b, float a) noexcept = 0;
    virtual void GlClearDepthf(float d) noexcept = 0;
    virtual void GlClearStencil(std::int32_t s) noexcept = 0;
    virtual void GlColorMask(bool r, bool g, bool b, bool a) noexcept = 0;
    virtual void GlDepthMask(bool flag) noexcept = 0;
    virtual void GlDepthRangef(float near_val, float far_val) noexcept = 0;
    virtual void GlBlendColor(float r, float g, float b, float a) noexcept = 0;
    virtual void GlEnable(std::uint32_t cap) noexcept = 0;
    virtual void GlDisable(std::uint32_t cap) noexcept = 0;
    [[nodiscard]] virtual bool GlIsEnabled(std::uint32_t cap) const noexcept = 0;
    virtual void GlBlendFunc(std::uint32_t sfactor, std::uint32_t dfactor) noexcept = 0;
    virtual void GlBlendFuncSeparate(std::uint32_t src_rgb, std::uint32_t dst_rgb,
                                     std::uint32_t src_a, std::uint32_t dst_a) noexcept = 0;
    virtual void GlBlendEquation(std::uint32_t mode) noexcept = 0;
    virtual void GlBlendEquationSeparate(std::uint32_t mode_rgb, std::uint32_t mode_alpha) noexcept = 0;
    virtual void GlDepthFunc(std::uint32_t func) noexcept = 0;
    virtual void GlCullFace(std::uint32_t mode) noexcept = 0;
    virtual void GlFrontFace(std::uint32_t mode) noexcept = 0;
    virtual void GlStencilFunc(std::uint32_t func, std::int32_t ref, std::uint32_t mask) noexcept = 0;
    virtual void GlStencilFuncSeparate(std::uint32_t face, std::uint32_t func, std::int32_t ref, std::uint32_t mask) noexcept = 0;
    virtual void GlStencilOp(std::uint32_t fail, std::uint32_t zfail, std::uint32_t zpass) noexcept = 0;
    virtual void GlStencilOpSeparate(std::uint32_t face, std::uint32_t fail, std::uint32_t zfail, std::uint32_t zpass) noexcept = 0;
    virtual void GlStencilMask(std::uint32_t mask) noexcept = 0;
    virtual void GlStencilMaskSeparate(std::uint32_t face, std::uint32_t mask) noexcept = 0;
    virtual void GlPolygonOffset(float factor, float units) noexcept = 0;
    virtual void GlPixelStorei(std::uint32_t pname, std::int32_t param) noexcept = 0;

    // Shaders, programs & uniforms.
    [[nodiscard]] virtual std::uint32_t GlCreateShader(std::uint32_t shader_type) = 0;
    virtual void GlDeleteShader(std::uint32_t shader) = 0;
    [[nodiscard]] virtual bool GlIsShader(std::uint32_t shader) const noexcept = 0;
    virtual void GlShaderSource(std::uint32_t shader, std::string_view source) = 0;
    virtual void GlCompileShader(std::uint32_t shader) = 0;
    virtual void GlGetShaderiv(std::uint32_t shader, std::uint32_t pname, std::int32_t* params) const noexcept = 0;
    virtual void GlGetShaderInfoLog(std::uint32_t shader, char* out, std::int32_t max_len, std::int32_t* length) const noexcept = 0;

    [[nodiscard]] virtual std::uint32_t GlCreateProgram() = 0;
    virtual void GlDeleteProgram(std::uint32_t program) = 0;
    [[nodiscard]] virtual bool GlIsProgram(std::uint32_t program) const noexcept = 0;
    virtual void GlAttachShader(std::uint32_t program, std::uint32_t shader) = 0;
    virtual void GlDetachShader(std::uint32_t program, std::uint32_t shader) = 0;
    virtual void GlBindAttribLocation(std::uint32_t program, std::uint32_t index, std::string_view name) = 0;
    virtual void GlLinkProgram(std::uint32_t program) = 0;
    virtual void GlUseProgram(std::uint32_t program) = 0;
    virtual void GlGetProgramiv(std::uint32_t program, std::uint32_t pname, std::int32_t* params) const noexcept = 0;
    virtual void GlGetProgramInfoLog(std::uint32_t program, char* out, std::int32_t max_len, std::int32_t* length) const noexcept = 0;
    virtual void GlGetActiveUniform(std::uint32_t program, std::uint32_t index, std::int32_t buf_size,
                                    std::int32_t* length, std::int32_t* size, std::uint32_t* type, char* name) const noexcept = 0;
    virtual void GlGetActiveAttrib(std::uint32_t program, std::uint32_t index, std::int32_t buf_size,
                                   std::int32_t* length, std::int32_t* size, std::uint32_t* type, char* name) const noexcept = 0;
    [[nodiscard]] virtual std::int32_t GlGetUniformLocation(std::uint32_t program, std::string_view name) = 0;
    [[nodiscard]] virtual std::int32_t GlGetAttribLocation(std::uint32_t program, std::string_view name) = 0;
    [[nodiscard]] virtual std::uint32_t GlGetUniformBlockIndex(std::uint32_t program, std::string_view name) = 0;
    virtual void GlUniformBlockBinding(std::uint32_t program, std::uint32_t block_index, std::uint32_t binding) noexcept = 0;
    virtual void GlBindBufferBase(std::uint32_t target, std::uint32_t index, std::uint32_t buffer) noexcept = 0;
    virtual void GlBindBufferRange(std::uint32_t target, std::uint32_t index, std::uint32_t buffer,
                                   std::int64_t offset, std::int64_t size) noexcept = 0;
    virtual void GlGetActiveUniformBlockiv(std::uint32_t program, std::uint32_t block_index,
                                           std::uint32_t pname, std::int32_t* params) const noexcept = 0;
    virtual void GlGetActiveUniformBlockName(std::uint32_t program, std::uint32_t block_index, std::int32_t buf_size,
                                             std::int32_t* length, char* name) const noexcept = 0;

    virtual void GlUniform1i(std::int32_t loc, std::int32_t v0) noexcept = 0;
    virtual void GlUniform1f(std::int32_t loc, float v0) noexcept = 0;
    virtual void GlUniform2f(std::int32_t loc, float v0, float v1) noexcept = 0;
    virtual void GlUniform3f(std::int32_t loc, float v0, float v1, float v2) noexcept = 0;
    virtual void GlUniform4f(std::int32_t loc, float v0, float v1, float v2, float v3) noexcept = 0;
    virtual void GlUniformIv(std::int32_t comps, std::int32_t loc, std::int32_t count, const std::int32_t* vals) noexcept = 0;
    virtual void GlUniformUiv(std::int32_t comps, std::int32_t loc, std::int32_t count, const std::uint32_t* vals) noexcept = 0;
    virtual void GlUniformFv(std::int32_t comps, std::int32_t loc, std::int32_t count, const float* vals) noexcept = 0;
    virtual void GlUniformMatrixFv(std::int32_t dim, std::int32_t loc, std::int32_t count,
                                   bool transpose, const float* vals) noexcept = 0;
    virtual void GlUniformMatrixRectFv(std::int32_t, std::int32_t, std::int32_t, std::int32_t, bool, const float*) noexcept {}
    [[nodiscard]] virtual std::int32_t GlGetFragDataLocation(std::uint32_t, std::string_view) const noexcept { return 0; }

    // Buffers, textures, framebuffers, renderbuffers, samplers & VAOs.
    virtual void GlGenObjects(GlObjectKind kind, std::int32_t n, std::uint32_t* ids) = 0;
    virtual void GlDeleteObjects(GlObjectKind kind, std::int32_t n, const std::uint32_t* ids) = 0;
    [[nodiscard]] virtual bool GlIsObject(GlObjectKind kind, std::uint32_t id) const noexcept = 0;
    virtual void GlBindObject(GlObjectKind kind, std::uint32_t target, std::uint32_t id) = 0;
    virtual void GlBufferData(std::uint32_t target, std::int64_t size, const void* data, std::uint32_t usage) = 0;
    virtual void GlBufferSubData(std::uint32_t target, std::int64_t offset, std::int64_t size, const void* data) = 0;
    virtual void GlActiveTexture(std::uint32_t texture) noexcept = 0;
    virtual void GlTexImage2D(std::uint32_t target, std::int32_t level, std::int32_t internal_fmt,
                              std::int32_t w, std::int32_t h, std::int32_t border,
                              std::uint32_t fmt, std::uint32_t type, const void* pixels) = 0;
    virtual void GlTexSubImage2D(std::uint32_t target, std::int32_t level,
                                 std::int32_t xoff, std::int32_t yoff, std::int32_t w, std::int32_t h,
                                 std::uint32_t fmt, std::uint32_t type, const void* pixels) = 0;
    virtual void GlCompressedTexImage2D(std::uint32_t target, std::int32_t level, std::uint32_t internal_fmt,
                                        std::int32_t w, std::int32_t h, std::int32_t border,
                                        std::int32_t image_size, const void* data) = 0;
    virtual void GlCompressedTexSubImage2D(std::uint32_t target, std::int32_t level, std::int32_t xoff, std::int32_t yoff,
                                           std::int32_t w, std::int32_t h, std::uint32_t fmt,
                                           std::int32_t image_size, const void* data) = 0;
    virtual void GlTexStorage2D(std::uint32_t target, std::int32_t levels, std::uint32_t internal_fmt,
                                std::int32_t w, std::int32_t h) = 0;
    virtual void GlTexParameteri(std::uint32_t target, std::uint32_t pname, std::int32_t param) noexcept = 0;
    virtual void GlTexParameterf(std::uint32_t target, std::uint32_t pname, float param) noexcept = 0;
    virtual void GlTexParameterfv(std::uint32_t, std::uint32_t, const float*) noexcept {}
    virtual void GlTexParameteriv(std::uint32_t, std::uint32_t, const std::int32_t*) noexcept {}
    virtual void GlCopyTexImage2D(std::uint32_t, std::int32_t, std::uint32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t) noexcept {}
    virtual void GlCopyTexSubImage2D(std::uint32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t) noexcept {}
    virtual void GlTexImage3D(std::uint32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::uint32_t, std::uint32_t, const void*) {}
    virtual void GlTexSubImage3D(std::uint32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::uint32_t, std::uint32_t, const void*) {}
    virtual void GlTexStorage3D(std::uint32_t, std::int32_t, std::uint32_t, std::int32_t, std::int32_t, std::int32_t) {}
    virtual void GlCompressedTexImage3D(std::uint32_t, std::int32_t, std::uint32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, const void*) {}
    virtual void GlCompressedTexSubImage3D(std::uint32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::uint32_t, std::int32_t, const void*) {}
    virtual void GlCopyBufferSubData(std::uint32_t, std::uint32_t, std::int64_t, std::int64_t, std::int64_t) noexcept {}
    virtual void GlCopyTexSubImage3D(std::uint32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t) noexcept {}
    virtual void GlSamplerParameterfv(std::uint32_t, std::uint32_t, const float*) noexcept {}
    virtual void GlSamplerParameteriv(std::uint32_t, std::uint32_t, const std::int32_t*) noexcept {}
    virtual void GlVertexAttribI4i(std::uint32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t) noexcept {}
    virtual void GlVertexAttribI4ui(std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t) noexcept {}
    virtual void GlFramebufferTextureLayer(std::uint32_t, std::uint32_t, std::uint32_t, std::int32_t, std::int32_t) noexcept {}
    virtual void GlLineWidth(float) noexcept {}
    virtual void GlVertexAttrib4f(std::uint32_t, float, float, float, float) noexcept {}
    [[nodiscard]] virtual bool GlHasUnpackBufferBound() const noexcept { return false; }
    virtual void GlGenerateMipmap(std::uint32_t target) noexcept = 0;
    virtual void GlBindSampler(std::uint32_t unit, std::uint32_t sampler) noexcept = 0;
    virtual void GlSamplerParameteri(std::uint32_t sampler, std::uint32_t pname, std::int32_t param) noexcept = 0;
    virtual void GlSamplerParameterf(std::uint32_t sampler, std::uint32_t pname, float param) noexcept = 0;
    virtual void GlFramebufferTexture2D(std::uint32_t target, std::uint32_t attachment,
                                        std::uint32_t textarget, std::uint32_t texture, std::int32_t level) noexcept = 0;
    virtual void GlFramebufferRenderbuffer(std::uint32_t target, std::uint32_t attachment,
                                           std::uint32_t rbtarget, std::uint32_t renderbuffer) noexcept = 0;
    virtual void GlRenderbufferStorage(std::uint32_t target, std::uint32_t internal_fmt,
                                       std::int32_t w, std::int32_t h) noexcept = 0;
    virtual void GlRenderbufferStorageMultisample(std::uint32_t target, std::int32_t samples, std::uint32_t internal_fmt,
                                                  std::int32_t w, std::int32_t h) noexcept = 0;
    [[nodiscard]] virtual std::uint32_t GlCheckFramebufferStatus(std::uint32_t target) const noexcept = 0;
    virtual void GlDrawBuffers(std::int32_t n, const std::uint32_t* bufs) noexcept = 0;
    virtual void GlReadBuffer(std::uint32_t src) noexcept = 0;
    virtual void GlBlitFramebuffer(std::int32_t sx0, std::int32_t sy0, std::int32_t sx1, std::int32_t sy1,
                                   std::int32_t dx0, std::int32_t dy0, std::int32_t dx1, std::int32_t dy1,
                                   std::uint32_t mask, std::uint32_t filter) noexcept = 0;
    virtual void GlReadPixels(std::int32_t x, std::int32_t y, std::int32_t w, std::int32_t h,
                              std::uint32_t fmt, std::uint32_t type, void* pixels, std::size_t buf_bytes) noexcept = 0;

    // Vertex attributes, clear, draw & sync.
    virtual void GlVertexAttribPointer(std::uint32_t index, std::int32_t size, std::uint32_t type,
                                       bool normalized, std::int32_t stride, std::uintptr_t ptr_or_offset) noexcept = 0;
    virtual void GlVertexAttribIPointer(std::uint32_t index, std::int32_t size, std::uint32_t type,
                                        std::int32_t stride, std::uintptr_t ptr_or_offset) noexcept = 0;
    virtual void GlEnableVertexAttribArray(std::uint32_t index) noexcept = 0;
    virtual void GlDisableVertexAttribArray(std::uint32_t index) noexcept = 0;
    virtual void GlVertexAttribDivisor(std::uint32_t index, std::uint32_t divisor) noexcept = 0;
    virtual void GlClear(std::uint32_t mask) noexcept = 0;
    virtual void GlClearBuffer(std::uint32_t buffer, std::int32_t drawbuffer, std::uint8_t kind,
                               const void* values, float depth, std::int32_t stencil) noexcept = 0;
    virtual void GlDrawArrays(std::uint32_t mode, std::int32_t first, std::int32_t count) noexcept = 0;
    virtual void GlDrawElements(std::uint32_t mode, std::int32_t count, std::uint32_t type,
                                std::uintptr_t indices = 0) noexcept = 0;
    virtual void GlDrawRangeElements(std::uint32_t mode, std::uint32_t start, std::uint32_t end,
                                     std::int32_t count, std::uint32_t type, std::uintptr_t indices) noexcept = 0;
    virtual void GlDrawArraysInstanced(std::uint32_t mode, std::int32_t first, std::int32_t count,
                                       std::int32_t instance_count) noexcept = 0;
    virtual void GlDrawElementsInstanced(std::uint32_t mode, std::int32_t count, std::uint32_t type,
                                         std::uintptr_t indices, std::int32_t instance_count) noexcept = 0;
    [[nodiscard]] virtual std::uint64_t GlFenceSync(std::uint32_t condition, std::uint32_t flags) = 0;
    virtual void GlDeleteSync(std::uint64_t sync) = 0;
    [[nodiscard]] virtual std::uint32_t GlClientWaitSync(std::uint64_t sync, std::uint32_t flags, std::uint64_t timeout_ns) noexcept = 0;
    virtual void GlWaitSync(std::uint64_t sync, std::uint32_t flags, std::uint64_t timeout_ns) noexcept = 0;
    [[nodiscard]] virtual bool GlIsSync(std::uint64_t sync) const noexcept = 0;
    virtual void GlGetSynciv(std::uint64_t sync, std::uint32_t pname, std::int32_t buf_size,
                             std::int32_t* length, std::int32_t* values) const noexcept = 0;
    virtual void GlFlush() noexcept = 0;
    virtual void GlFinish() noexcept = 0;
};

[[nodiscard]] std::unique_ptr<IGraphicsBackend> CreateHeadlessGraphicsBackend(
    std::uint32_t width = 1280,
    std::uint32_t height = 720);

// Creates a live desktop window backend (Win32 HWND + dynamic ANGLE libEGL/libGLESv2 or WGL fallback),
// falling back gracefully to HeadlessGLES3 if no interactive desktop or GPU context is available.
[[nodiscard]] std::unique_ptr<IGraphicsBackend> CreateDesktopGraphicsBackend(
    std::uint32_t width = 1280,
    std::uint32_t height = 720,
    std::string_view title = "NEMC-Dev-Runner");

// Releases all cached software-decoded ASTC RGBA8 textures from host RAM (retains compact BC7 LRU).
void ClearAstcRgbaLruCache() noexcept;

// Public cache & BC7 diagnostics/verification entrypoints (cross-platform, L2:thunk).
struct Bc7EncodeMetrics {
    std::size_t bc7_bytes = 0;
    double psnr_rgb_db = 0.0;
    double psnr_rgba_db = 0.0;
    std::uint32_t max_abs_err = 0;
};

[[nodiscard]] bool EncodeAndVerifyRgba8ToBc7(std::int32_t width,
                                             std::int32_t height,
                                             const std::uint8_t* rgba8,
                                             std::vector<std::uint8_t>& out_bc7,
                                             Bc7EncodeMetrics* out_metrics = nullptr);

[[nodiscard]] bool EncodeAndVerifyRgba8ToBc7Fast(std::int32_t width,
                                                 std::int32_t height,
                                                 const std::uint8_t* rgba8,
                                                 std::vector<std::uint8_t>& out_bc7,
                                                 Bc7EncodeMetrics* out_metrics = nullptr);

[[nodiscard]] bool AstcDiskCacheV2StoreAsyncAndFlush(const std::filesystem::path& cache_dir,
                                                     std::uint64_t h1,
                                                     std::uint64_t h2,
                                                     std::uint32_t astc_ifmt,
                                                     std::int32_t width,
                                                     std::int32_t height,
                                                     std::int32_t image_size,
                                                     const std::vector<std::uint8_t>& rgba8);

[[nodiscard]] bool AstcDiskCacheV2LoadMapped(const std::filesystem::path& cache_dir,
                                             std::uint64_t h1,
                                             std::uint64_t h2,
                                             std::uint32_t astc_ifmt,
                                             std::int32_t width,
                                             std::int32_t height,
                                             std::int32_t image_size,
                                             std::vector<std::uint8_t>& out_bc7,
                                             std::uint32_t& out_host_gl_fmt,
                                             bool& out_used_mmap);

[[nodiscard]] bool ShaderBinaryCacheAsyncStoreAndFlush(const std::filesystem::path& cache_dir,
                                                       std::string_view key,
                                                       std::uint32_t binary_format,
                                                       const std::vector<std::uint8_t>& payload,
                                                       std::size_t duplicate_enqueues = 1);

[[nodiscard]] bool ShaderBinaryCacheBulkStoreBackpressure(const std::filesystem::path& cache_dir,
                                                          std::size_t entry_count,
                                                          std::size_t& out_verified_on_disk);

[[nodiscard]] bool ShaderBinaryCachePreloadAndLoad(const std::filesystem::path& cache_dir,
                                                   std::string_view key,
                                                   std::uint32_t& out_format,
                                                   std::vector<std::uint8_t>& out_payload,
                                                   std::size_t& out_ram_count);

struct ShaderRecipeRecord {
    std::vector<std::pair<std::uint32_t, std::string>> stages;
    std::vector<std::pair<std::uint32_t, std::string>> attribs;
};

[[nodiscard]] bool ShaderRecipeCacheSave(const std::filesystem::path& file_path,
                                         const std::vector<ShaderRecipeRecord>& recipes);
[[nodiscard]] bool ShaderRecipeCacheLoad(const std::filesystem::path& file_path,
                                         std::vector<ShaderRecipeRecord>& out_recipes);

[[nodiscard]] bool VerifyDeferredShaderStatusAndAstcTexLock();
[[nodiscard]] bool VerifyFrameIntervalSpikeTelemetry();
[[nodiscard]] bool VerifyShaderBinaryCachePreloadSkipStat(const std::filesystem::path& cache_dir);

} // namespace nemc::thunk
