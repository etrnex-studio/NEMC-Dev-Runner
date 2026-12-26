// SPDX-License-Identifier: Apache-2.0
// Implements modular libEGL.so ARM64 HLT thunks and wires GLESv2/GLESv3 shader & draw thunks.
#include "thunk/graphics/thunks/egl_gles_thunk.hpp"
#include "thunk/graphics/thunks/gles_3d_thunk.hpp"
#include "thunk/graphics/thunks/gles_ext_thunk.hpp"
#include "thunk/graphics/thunks/gles_thunk_state.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>
#include <memory>
#include <string>
#include <vector>

namespace nemc::thunk::graphics {

namespace {

void RegisterEglThunks(const std::shared_ptr<detail::GraphicsThunkState>& gs) {
    auto& t = gs->thunks;
    (void)t.Register("eglGetDisplay", "libEGL.so", [gs](GuestCpuState& st) {
        st.x[0] = gs->backend->EglGetDisplay(st.x[0]);
    }, false, 1);
    (void)t.Register("eglInitialize", "libEGL.so", [gs](GuestCpuState& st) {
        std::int32_t maj = 0, min = 0;
        const bool ok = gs->backend->EglInitialize(st.x[0], &maj, &min);
        if (ok && st.x[1] != 0) (void)gs->arena.WriteBytes(st.x[1], &maj, 4);
        if (ok && st.x[2] != 0) (void)gs->arena.WriteBytes(st.x[2], &min, 4);
        st.x[0] = ok ? 1ULL : 0ULL;
    }, false, 3);
    (void)t.Register("eglTerminate", "libEGL.so", [gs](GuestCpuState& st) {
        gs->FlushUniformRing(st);
        gs->InvalidateShadowCache();
        st.x[0] = gs->backend->EglTerminate(st.x[0]) ? 1ULL : 0ULL;
    }, false, 1);
    (void)t.Register("eglGetError", "libEGL.so", [gs](GuestCpuState& st) { st.x[0] = gs->backend->EglGetError(); }, false, 0);
    (void)t.Register("eglQueryString", "libEGL.so", [gs](GuestCpuState& st) {
        st.x[0] = gs->InternGuestString(gs->backend->EglQueryString(st.x[0], static_cast<std::int32_t>(st.x[1])));
    }, false, 2);
    (void)t.Register("eglGetProcAddress", "libEGL.so", [gs](GuestCpuState& st) {
        const std::string name = gs->arena.ReadCString(st.x[0], 256);
        GuestAddr stub = name.empty() ? 0ULL : gs->thunks.FindStubAddr(name);
        if (stub == 0 && name.size() > 3) {
            for (const std::string_view suffix : {"EXT", "OES", "KHR", "ARB", "ANGLE"}) {
                if (name.size() > suffix.size() && name.ends_with(suffix)) {
                    stub = gs->thunks.FindStubAddr(name.substr(0, name.size() - suffix.size()));
                    if (stub != 0) break;
                }
            }
        }
        gs->backend->RecordEglProcAddressQuery(stub != 0);
        if (!name.empty() && stub == 0) {
            log::Debug("EGL", "eglGetProcAddress miss: " + name);
        }
        st.x[0] = stub;
    }, false, 1);
    (void)t.Register("eglChooseConfig", "libEGL.so", [gs](GuestCpuState& st) {
        const auto attribs = gs->ReadAttribList(st.x[1]);
        const std::int32_t cap = std::min<std::int32_t>(std::max<std::int32_t>(0, static_cast<std::int32_t>(st.x[3])), 64);
        std::vector<std::uint64_t> cfgs(static_cast<std::size_t>(cap));
        std::int32_t num = 0;
        const bool ok = gs->backend->EglChooseConfig(st.x[0], attribs.empty() ? nullptr : attribs.data(),
                                                     cap > 0 ? cfgs.data() : nullptr, cap, &num);
        if (ok && st.x[2] != 0 && num > 0) {
            (void)gs->arena.WriteBytes(st.x[2], cfgs.data(), static_cast<std::size_t>(num) * 8ULL);
        }
        if (ok && st.x[4] != 0) (void)gs->arena.WriteBytes(st.x[4], &num, 4);
        st.x[0] = ok ? 1ULL : 0ULL;
    }, false, 5);
    (void)t.Register("eglGetConfigs", "libEGL.so", [gs](GuestCpuState& st) {
        const std::int32_t cap = std::min<std::int32_t>(std::max<std::int32_t>(0, static_cast<std::int32_t>(st.x[2])), 64);
        std::vector<std::uint64_t> cfgs(static_cast<std::size_t>(cap));
        std::int32_t num = 0;
        const bool ok = gs->backend->EglGetConfigs(st.x[0], cap > 0 ? cfgs.data() : nullptr, cap, &num);
        if (ok && st.x[1] != 0 && num > 0) {
            (void)gs->arena.WriteBytes(st.x[1], cfgs.data(), static_cast<std::size_t>(num) * 8ULL);
        }
        if (ok && st.x[3] != 0) (void)gs->arena.WriteBytes(st.x[3], &num, 4);
        st.x[0] = ok ? 1ULL : 0ULL;
    }, false, 4);
    (void)t.Register("eglGetConfigAttrib", "libEGL.so", [gs](GuestCpuState& st) {
        std::int32_t val = 0;
        const bool ok = gs->backend->EglGetConfigAttrib(st.x[0], st.x[1], static_cast<std::int32_t>(st.x[2]), &val);
        if (ok && st.x[3] != 0) (void)gs->arena.WriteBytes(st.x[3], &val, 4);
        st.x[0] = ok ? 1ULL : 0ULL;
    }, false, 4);
    (void)t.Register("eglCreateWindowSurface", "libEGL.so", [gs](GuestCpuState& st) {
        st.x[0] = gs->backend->EglCreateWindowSurface(st.x[0], st.x[1], st.x[2]);
    }, false, 3);
    (void)t.Register("eglCreatePbufferSurface", "libEGL.so", [gs](GuestCpuState& st) {
        const auto attribs = gs->ReadAttribList(st.x[2]);
        st.x[0] = gs->backend->EglCreatePbufferSurface(st.x[0], st.x[1], attribs.empty() ? nullptr : attribs.data());
    }, false, 3);
    (void)t.Register("eglDestroySurface", "libEGL.so", [gs](GuestCpuState& st) {
        st.x[0] = gs->backend->EglDestroySurface(st.x[0], st.x[1]) ? 1ULL : 0ULL;
    }, false, 2);
    (void)t.Register("eglQuerySurface", "libEGL.so", [gs](GuestCpuState& st) {
        std::int32_t val = 0;
        const bool ok = gs->backend->EglQuerySurface(st.x[0], st.x[1], static_cast<std::int32_t>(st.x[2]), &val);
        if (ok && st.x[3] != 0) (void)gs->arena.WriteBytes(st.x[3], &val, 4);
        st.x[0] = ok ? 1ULL : 0ULL;
    }, false, 4);
    (void)t.Register("eglCreateContext", "libEGL.so", [gs](GuestCpuState& st) {
        const auto attribs = gs->ReadAttribList(st.x[3]);
        st.x[0] = gs->backend->EglCreateContext(st.x[0], st.x[1], st.x[2], attribs.empty() ? nullptr : attribs.data());
    }, false, 4);
    (void)t.Register("eglDestroyContext", "libEGL.so", [gs](GuestCpuState& st) {
        gs->FlushUniformRing(st);
        gs->InvalidateShadowCache();
        st.x[0] = gs->backend->EglDestroyContext(st.x[0], st.x[1]) ? 1ULL : 0ULL;
    }, false, 2);
    (void)t.Register("eglQueryContext", "libEGL.so", [gs](GuestCpuState& st) {
        std::int32_t val = 0;
        const bool ok = gs->backend->EglQueryContext(st.x[0], st.x[1], static_cast<std::int32_t>(st.x[2]), &val);
        if (ok && st.x[3] != 0) (void)gs->arena.WriteBytes(st.x[3], &val, 4);
        st.x[0] = ok ? 1ULL : 0ULL;
    }, false, 4);
    (void)t.Register("eglMakeCurrent", "libEGL.so", [gs](GuestCpuState& st) {
        gs->FlushUniformRing(st);
        gs->InvalidateShadowCache();
        st.x[0] = gs->backend->EglMakeCurrent(st.x[0], st.x[1], st.x[2], st.x[3]) ? 1ULL : 0ULL;
    }, false, 4);
    (void)t.Register("eglGetCurrentDisplay", "libEGL.so", [gs](GuestCpuState& st) { st.x[0] = gs->backend->EglGetCurrentDisplay(); }, false, 0);
    (void)t.Register("eglGetCurrentContext", "libEGL.so", [gs](GuestCpuState& st) { st.x[0] = gs->backend->EglGetCurrentContext(); }, false, 0);
    (void)t.Register("eglGetCurrentSurface", "libEGL.so", [gs](GuestCpuState& st) {
        st.x[0] = gs->backend->EglGetCurrentSurface(static_cast<std::int32_t>(st.x[0]));
    }, false, 1);
    (void)t.RegisterFast("eglSwapBuffers", "libEGL.so", [](void* u, GuestCpuState& st) {
        auto* g = static_cast<detail::GraphicsThunkState*>(u);
        g->FlushUniformRing(st);
        st.x[0] = g->backend->EglSwapBuffers(st.x[0], st.x[1]) ? 1ULL : 0ULL;
    }, gs.get(), false, 2);
    (void)t.Register("eglSwapInterval", "libEGL.so", [gs](GuestCpuState& st) {
        st.x[0] = gs->backend->EglSwapInterval(st.x[0], static_cast<std::int32_t>(st.x[1])) ? 1ULL : 0ULL;
    }, false, 2);
    (void)t.Register("eglBindAPI", "libEGL.so", [](GuestCpuState& st) { st.x[0] = 1; }, false, 0);
    (void)t.Register("eglQueryAPI", "libEGL.so", [](GuestCpuState& st) { st.x[0] = 0x30A0ULL; }, false, 0);
    (void)t.Register("eglReleaseThread", "libEGL.so", [gs](GuestCpuState& st) {
        gs->FlushUniformRing(st);
        gs->InvalidateShadowCache();
        st.x[0] = gs->backend->EglReleaseThread() ? 1ULL : 0ULL;
    }, false, 0);
    (void)t.Register("eglWaitClient", "libEGL.so", [](GuestCpuState& st) { st.x[0] = 1; }, false, 0);
    (void)t.Register("eglWaitGL", "libEGL.so", [](GuestCpuState& st) { st.x[0] = 1; }, false, 0);
    (void)t.Register("eglWaitNative", "libEGL.so", [](GuestCpuState& st) { st.x[0] = 1; }, false, 0);
}

} // namespace

void RegisterGraphicsShims(ThunkTable& thunks, const AndroidShimConfig& cfg) {
    auto gs = std::make_shared<detail::GraphicsThunkState>(thunks, cfg);
    RegisterEglThunks(gs);
    detail::RegisterGlesDrawThunks(gs);
    detail::RegisterGlesShaderThunks(gs);
    detail::RegisterGlesExtThunks(gs);
    detail::RegisterGles3dTerrainThunks(gs);
}

} // namespace nemc::thunk::graphics
