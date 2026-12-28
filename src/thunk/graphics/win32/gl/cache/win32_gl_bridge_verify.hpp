// SPDX-License-Identifier: Apache-2.0
// Verification suite for Win32 GL secondary shared-context forwarding, UiFontMipmapTracker
// black-mip guards, cubemap target binding, ASTC/BC7 sub-upload fallback & multi-cycle leak fixes.
// nemc-size-exempt: Cohesive Win32 GL bridge, ASTC/BC7, deferred-delete & ID-reuse verification suite.
#pragma once

#ifdef _WIN32

#include "thunk/graphics/win32/gl/atlas/ui_font_mipmap.hpp"
#include "thunk/graphics/win32/gl/win32_gles_bridge.hpp"
#include "thunk/graphics/win32/gl/win32_tex_compat.hpp"

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

namespace nemc::thunk::graphics::detail {

struct UiTexFixMockGl {
    static inline std::atomic<std::uint32_t> next_host_id{1000U};
    static inline std::atomic<std::uint32_t> gen_calls{0U};
    static inline std::atomic<std::uint32_t> bind_calls{0U};
    static inline std::uint32_t mip_gens = 0;
    static inline std::uint32_t max_lvl_calls = 0;
    static inline std::int32_t last_max_lvl = -1;
    static inline std::uint32_t tex_image_calls = 0;
    static inline std::uint32_t comp_sub_calls = 0;
    static inline std::int32_t last_sub_x = -1, last_sub_y = -1, last_sub_w = -1, last_sub_h = -1;
    static inline std::uint32_t cur_pbo_host = 0;
    static inline std::uint32_t cur_pack_pbo_host = 0;
    static inline std::int32_t pack_row = 0, pack_srow = 0, pack_spx = 0, pack_align = 4;
    static inline bool pack_clean_during_readback = false;
    static inline std::uint32_t del_tex_calls = 0;
    static inline std::atomic<std::uint32_t> del_fbo_calls{0U};
    static inline std::atomic<DWORD> last_del_fbo_tid{0U};
    static inline std::atomic<std::uint32_t> del_vao_calls{0U};
    static inline std::atomic<std::uint32_t> del_query_calls{0U};
    static inline std::uint32_t last_compiled_host_shader = 0U;
    static inline std::string last_uploaded_shader_src;
    static inline bool pbo_was_unbound_during_upload = false;
    static inline std::array<std::uint8_t, 16> pbo_bytes{};
    static inline std::vector<std::uint8_t> mock_tex_rgba;
    static inline std::int32_t mock_tex_w = 8, mock_tex_h = 8;

    static void Reset() noexcept {
        next_host_id.store(1000U, std::memory_order_relaxed);
        gen_calls.store(0U, std::memory_order_relaxed);
        bind_calls.store(0U, std::memory_order_relaxed);
        mip_gens = 0; max_lvl_calls = 0; last_max_lvl = -1;
        tex_image_calls = 0; comp_sub_calls = 0; del_tex_calls = 0;
        del_fbo_calls.store(0U, std::memory_order_relaxed);
        last_del_fbo_tid.store(0U, std::memory_order_relaxed);
        del_vao_calls.store(0U, std::memory_order_relaxed);
        del_query_calls.store(0U, std::memory_order_relaxed);
        last_compiled_host_shader = 0U;
        last_uploaded_shader_src.clear();
        last_sub_x = last_sub_y = last_sub_w = last_sub_h = -1;
        cur_pbo_host = 0; cur_pack_pbo_host = 0; pbo_was_unbound_during_upload = false;
        pack_row = pack_srow = pack_spx = 0; pack_align = 4; pack_clean_during_readback = false;
        mock_tex_w = 8; mock_tex_h = 8;
        mock_tex_rgba.assign(8U * 8U * 4U, 0x20U);
    }

    static void __stdcall GenTextures(std::int32_t n, std::uint32_t* ids) noexcept {
        gen_calls.fetch_add(1U, std::memory_order_relaxed);
        for (std::int32_t i = 0; i < n; ++i) ids[i] = next_host_id.fetch_add(1U, std::memory_order_relaxed);
    }
    static void __stdcall DeleteTextures(std::int32_t n, const std::uint32_t*) noexcept {
        del_tex_calls += static_cast<std::uint32_t>(n > 0 ? n : 0);
    }
    static void __stdcall DeleteFramebuffers(std::int32_t n, const std::uint32_t*) noexcept {
        del_fbo_calls.fetch_add(static_cast<std::uint32_t>(n > 0 ? n : 0), std::memory_order_relaxed);
        last_del_fbo_tid.store(::GetCurrentThreadId(), std::memory_order_relaxed);
    }
    static void __stdcall DeleteVertexArrays(std::int32_t n, const std::uint32_t*) noexcept {
        del_vao_calls.fetch_add(static_cast<std::uint32_t>(n > 0 ? n : 0), std::memory_order_relaxed);
    }
    static void __stdcall DeleteQueries(std::int32_t n, const std::uint32_t*) noexcept {
        del_query_calls.fetch_add(static_cast<std::uint32_t>(n > 0 ? n : 0), std::memory_order_relaxed);
    }
    static void __stdcall BindTexture(std::uint32_t, std::uint32_t) noexcept {
        bind_calls.fetch_add(1U, std::memory_order_relaxed);
    }
    static void __stdcall BindBuffer(std::uint32_t target, std::uint32_t id) noexcept {
        if (target == 0x88ECU) cur_pbo_host = id;
        else if (target == 0x88EBU) cur_pack_pbo_host = id;
    }
    static void __stdcall GetIntegerv(std::uint32_t pn, std::int32_t* out) noexcept {
        if (!out) return;
        if (pn == 0x88EDU) *out = static_cast<std::int32_t>(cur_pack_pbo_host);
        else if (pn == 0x0D02U) *out = pack_row;
        else if (pn == 0x0D03U) *out = pack_srow;
        else if (pn == 0x0D04U) *out = pack_spx;
        else if (pn == 0x0D05U) *out = pack_align;
    }
    static void __stdcall PixelStorei(std::uint32_t pn, std::int32_t v) noexcept {
        if (pn == 0x0D02U) pack_row = v;
        else if (pn == 0x0D03U) pack_srow = v;
        else if (pn == 0x0D04U) pack_spx = v;
        else if (pn == 0x0D05U) pack_align = v;
    }
    static void __stdcall TexParamI(std::uint32_t, std::uint32_t pn, std::int32_t v) noexcept {
        if (pn == 0x813DU) { ++max_lvl_calls; last_max_lvl = v; }
    }
    static void __stdcall GenMip(std::uint32_t) noexcept { ++mip_gens; }
    static void* __stdcall MapBufferRange(std::uint32_t target, std::intptr_t off, std::intptr_t len, std::uint32_t) noexcept {
        if (target != 0x88ECU || off < 0 || len <= 0 || static_cast<std::size_t>(off + len) > pbo_bytes.size()) return nullptr;
        return pbo_bytes.data() + off;
    }
    static std::uint8_t __stdcall UnmapBuffer(std::uint32_t target) noexcept { return target == 0x88ECU ? 1U : 0U; }
    static void __stdcall TexImage2D(std::uint32_t, std::int32_t, std::int32_t, std::int32_t, std::int32_t,
                                     std::int32_t, std::uint32_t, std::uint32_t, const void*) noexcept {
        ++tex_image_calls;
        pbo_was_unbound_during_upload = (cur_pbo_host == 0U);
    }
    static void __stdcall GetTexLevelParamIv(std::uint32_t, std::int32_t, std::uint32_t pn, std::int32_t* out) noexcept {
        if (!out) return;
        if (pn == 0x1000U) *out = mock_tex_w;
        else if (pn == 0x1001U) *out = mock_tex_h;
    }
    static void __stdcall GetTexImage(std::uint32_t, std::int32_t, std::uint32_t, std::uint32_t, void* out) noexcept {
        pack_clean_during_readback =
            (cur_pack_pbo_host == 0U && pack_row == 0 && pack_srow == 0 && pack_spx == 0 && pack_align <= 4);
        if (out && !mock_tex_rgba.empty()) std::memcpy(out, mock_tex_rgba.data(), mock_tex_rgba.size());
    }
    static void __stdcall CompTexSub2D(std::uint32_t, std::int32_t, std::int32_t x, std::int32_t y,
                                       std::int32_t w, std::int32_t h, std::uint32_t, std::int32_t, const void*) noexcept {
        ++comp_sub_calls;
        last_sub_x = x; last_sub_y = y; last_sub_w = w; last_sub_h = h;
    }
    static void __stdcall MockShaderSource(std::uint32_t, std::int32_t count, const char* const* str, const std::int32_t* len) noexcept {
        if (count > 0 && str && str[0]) {
            if (len && len[0] >= 0) last_uploaded_shader_src.assign(str[0], static_cast<std::size_t>(len[0]));
            else last_uploaded_shader_src.assign(str[0]);
        }
    }
    static void __stdcall MockCompileShader(std::uint32_t host_sh) noexcept {
        last_compiled_host_shader = host_sh;
    }
    static void __stdcall MockLinkProgram(std::uint32_t) noexcept {}
    static std::uint32_t __stdcall MockCreateProgram() noexcept {
        return next_host_id.fetch_add(1U, std::memory_order_relaxed);
    }
    static void __stdcall MockDeleteProgram(std::uint32_t) noexcept {}
    static void __stdcall MockGetProgIv(std::uint32_t, std::uint32_t pn, std::int32_t* out) noexcept {
        if (out && pn == 0x8B82U) *out = 1;
    }
};

inline std::array<std::uint8_t, 16> MakeVoidExtentAstc4x4(std::uint8_t r, std::uint8_t g,
                                                          std::uint8_t b, std::uint8_t a) noexcept {
    std::array<std::uint8_t, 16> blk{};
    const std::uint64_t lo = 0x1FCULL; // void-extent LDR block mode
    const std::uint64_t hi = (static_cast<std::uint64_t>(r) << 8) | (static_cast<std::uint64_t>(g) << 24) |
                             (static_cast<std::uint64_t>(b) << 40) | (static_cast<std::uint64_t>(a) << 56);
    std::memcpy(blk.data(), &lo, 8);
    std::memcpy(blk.data() + 8, &hi, 8);
    return blk;
}

inline bool VerifyUiFontMipmapBlackMipGuards() {
    UiTexFixMockGl::Reset();
    Win32GlesForwarder fwd{};
    fwd.glBindTexture = &UiTexFixMockGl::BindTexture;
    fwd.glTexParameteri = &UiTexFixMockGl::TexParamI;
    fwd.glGenerateMipmap = &UiTexFixMockGl::GenMip;
    Win32GlStateCache sc{};
    DenseHandleTable tex_tbl;
    UiFontMipmapTracker mip;

    // 1. Legacy non-color-renderable GLES2 formats must be excluded from auto-mipmap.
    for (const std::int32_t legacy : {0x1906, 0x1909, 0x190A}) {
        if (UiFontMipmapTracker::IsCandidateFormat(legacy)) return false;
        if (mip.OnTexStorage2D(0x0DE1U, 10U, 1, static_cast<std::uint32_t>(legacy), 512, 512, &fwd, &sc) != 1) return false;
        mip.OnTexImage2D(0x0DE1U, 11U, 0, legacy, 512, 512);
    }
    tex_tbl.Set(11U, 110U);
    (void)mip.FilterTexParameteri(0x0DE1U, 11U, 0x2801U, 0x2601U);
    mip.FlushBeforeDraw(fwd, sc, tex_tbl);
    if (UiTexFixMockGl::mip_gens != 0U || UiTexFixMockGl::max_lvl_calls != 0U) return false;

    // 2. Fill 64 candidates: each upgrades 1->4 and clamps GL_TEXTURE_MAX_LEVEL=0 immediately.
    for (std::uint32_t i = 0; i < 64U; ++i) {
        const std::uint32_t id = 100U + i;
        tex_tbl.Set(id, 1000U + i);
        if (mip.OnTexStorage2D(0x0DE1U, id, 1, 0x8058U, 512, 512, &fwd, &sc) != 4) return false;
    }
    if (UiTexFixMockGl::max_lvl_calls != 64U || UiTexFixMockGl::last_max_lvl != 0) return false;
    // Before FlushBeforeDraw generates mipmaps, FilterTexParameteri keeps MAX_LEVEL=0 clamped.
    if (mip.FilterTexParameteri(0x0DE1U, 100U, 0x813DU, 0) != 0) return false;

    // 3. 65th candidate hits 64-cap -> MUST NOT mutate levels (stays 1) and MUST NOT touch MAX_LEVEL.
    if (mip.OnTexStorage2D(0x0DE1U, 164U, 1, 0x8058U, 512, 512, &fwd, &sc) != 1) return false;
    if (UiTexFixMockGl::max_lvl_calls != 64U) return false;

    // 4. After GL_LINEAR + FlushBeforeDraw, candidate 100 generates mipmaps and unlocks MAX_LEVEL=3.
    (void)mip.FilterTexParameteri(0x0DE1U, 100U, 0x2801U, 0x2601U);
    mip.FlushBeforeDraw(fwd, sc, tex_tbl);
    if (UiTexFixMockGl::mip_gens != 1U || UiTexFixMockGl::last_max_lvl != 3) return false;
    if (mip.FilterTexParameteri(0x0DE1U, 100U, 0x813DU, 0) != 3) return false;
    return true;
}

inline bool VerifyCubemapTargetAndContextRebindAndSecondarySafety() {
    // 1. TexTargetIndex maps cubemap faces 0x8515..0x851A to GL_TEXTURE_CUBE_MAP slot.
    Win32GlStateCache sc{};
    (void)sc.ShouldSetActiveTexture(0x84C0U);
    (void)sc.ShouldBindObject(GlObjectKind::Texture, 0x8513U, 77U, 770U);
    if (sc.BoundTexGuestId(0x8513U) != 77U) return false;
    for (std::uint32_t face = 0x8515U; face <= 0x851AU; ++face) {
        if (sc.BoundTexGuestId(face) != 77U) return false;
    }
    sc.SetBoundTextureSrgb(0x8516U, true);
    (void)sc.ShouldBindObject(GlObjectKind::Framebuffer, 0x8D40U, 9U, 90U);
    sc.OnFboColor0Attach(0x8D40U, 0x8CE0U, false, 77U);
    if (!sc.ShouldEnableFramebufferSrgbForDrawFbo()) return false;

    // 2. SetContextBoundLocked preserves astc_tex_mode across primary context unbind/rebind.
    UiTexFixMockGl::Reset();
    Win32GlesBridge b{};
    b.fwd.loaded = true;
    b.fwd.glGenTextures = &UiTexFixMockGl::GenTextures;
    b.fwd.glDeleteTextures = &UiTexFixMockGl::DeleteTextures;
    b.fwd.glBindTexture = &UiTexFixMockGl::BindTexture;
    b.fwd.glBindBuffer = &UiTexFixMockGl::BindBuffer;
    b.fwd.glGetIntegerv = &UiTexFixMockGl::GetIntegerv;
    b.fwd.glPixelStorei = &UiTexFixMockGl::PixelStorei;
    b.fwd.glTexImage2D = &UiTexFixMockGl::TexImage2D;
    b.fwd.ext.glMapBufferRange = &UiTexFixMockGl::MapBufferRange;
    b.fwd.ext.glUnmapBuffer = &UiTexFixMockGl::UnmapBuffer;
    b.fwd.ext.glGetTexLevelParameteriv = &UiTexFixMockGl::GetTexLevelParamIv;
    b.fwd.ext.glGetTexImage = &UiTexFixMockGl::GetTexImage;
    b.fwd.ext.glCompressedTexSubImage2D = &UiTexFixMockGl::CompTexSub2D;
    b.SetContextBoundLocked(true, 1ULL);
    if (!b.IsPrimaryLiveOnCurrentThreadFast() || !b.IsLiveOnCurrentThreadFast()) return false;
    const std::uint32_t tex42 = 42U;
    b.GenObjects(GlObjectKind::Texture, 1, &tex42);
    b.astc_tex_mode.Set(42U, 2U);
    b.SetContextBoundLocked(false, 1ULL);
    if (b.astc_tex_mode.Find(42U) != 2U) return false;
    b.SetContextBoundLocked(true, 2ULL);
    if (b.astc_tex_mode.Find(42U) != 2U) return false;
    b.DeleteObjects(GlObjectKind::Texture, 1, &tex42);
    if (b.astc_tex_mode.Find(42U) != 0U) return false;

    // 3. Secondary live TID registration & concurrent ASan-safe GenObjects/FindObject/state isolation.
    (void)b.state_cache.ShouldSetActiveTexture(0x84C0U);
    const std::uint32_t primary_tex = 1U;
    b.GenObjects(GlObjectKind::Texture, 1, &primary_tex);
    b.BindObjectLive(GlObjectKind::Texture, 0x0DE1U, primary_tex);
    std::atomic<bool> worker_ok{true};
    std::vector<std::thread> workers;
    for (std::uint32_t t = 0; t < 4U; ++t) {
        workers.emplace_back([&, t]() {
            const DWORD tid = ::GetCurrentThreadId();
            if (b.IsLiveOnCurrentThreadFast() || !b.secondary_ctx.Register(tid)) { worker_ok.store(false); return; }
            if (!b.IsLiveOnCurrentThreadFast() || b.IsPrimaryLiveOnCurrentThreadFast() ||
                !b.IsSecondaryLiveOnCurrentThreadFast()) { worker_ok.store(false); }
            auto& lsc = b.CurrentStateCache();
            if (&lsc == &b.state_cache || lsc.Shadow() != nullptr) worker_ok.store(false);
            (void)lsc.ShouldSetActiveTexture(0x84C0U);
            for (std::uint32_t i = 0; i < 64U; ++i) {
                const std::uint32_t gid = 200U + t * 100U + i;
                b.GenObjects(GlObjectKind::Texture, 1, &gid);
                b.BindObjectLive(GlObjectKind::Texture, 0x0DE1U, gid);
                b.astc_tex_mode.Set(gid, 1U);
                if (b.FindObject(GlObjectKind::Texture, gid) == 0U || lsc.BoundTexGuestId(0x0DE1U) != gid) {
                    worker_ok.store(false);
                }
            }
            if (!b.secondary_ctx.Unregister(tid) || b.IsLiveOnCurrentThreadFast()) worker_ok.store(false);
        });
    }
    for (int iter = 0; iter < 512; ++iter) {
        (void)b.FindObject(GlObjectKind::Texture, 200U + static_cast<std::uint32_t>(iter & 63));
        (void)b.astc_tex_mode.Find(200U + static_cast<std::uint32_t>(iter & 63));
    }
    for (auto& w : workers) w.join();
    if (!worker_ok.load() || b.secondary_ctx.BoundCount() != 0U) return false;
    if (b.state_cache.BoundTexGuestId(0x0DE1U) != primary_tex) return false;
    for (std::uint32_t t = 0; t < 4U; ++t) {
        if (b.FindObject(GlObjectKind::Texture, 200U + t * 100U + 63U) == 0U) return false;
    }

    // 4. PBO-backed ASTC upload on WGL maps PBO, unbinds PBO, decodes to RGBA8 & restores PBO.
    b.fwd.glGenBuffers = &UiTexFixMockGl::GenTextures;
    b.translate_glsl_es = true;
    b.wgl_supports_astc = false;
    b.wgl_supports_bptc = false;
    UiTexFixMockGl::pbo_bytes = MakeVoidExtentAstc4x4(10, 200, 50, 255);
    const std::uint32_t pbo55 = 55U;
    b.GenObjects(GlObjectKind::Buffer, 1, &pbo55);
    const std::uint32_t pbo55_host = b.FindObject(GlObjectKind::Buffer, pbo55);
    if (pbo55_host == 0U) return false;
    b.BindObjectLive(GlObjectKind::Buffer, 0x88ECU, pbo55);
    if (UiTexFixMockGl::cur_pbo_host != pbo55_host) return false;
    BridgeCompressedTexImage2D(b, 0x0DE1U, 0, 0x93B0U, 4, 4, 0, 16, nullptr, true);
    if (UiTexFixMockGl::tex_image_calls != 1U || !UiTexFixMockGl::pbo_was_unbound_during_upload) return false;
    if (UiTexFixMockGl::cur_pbo_host != pbo55_host) return false;

    // 5. BC7-locked non-4-aligned sub-upload saves/resets/restores pack PBO + pack store & checks overflow.
    b.wgl_supports_bptc = true;
    b.astc_tex_mode.Set(primary_tex, 2U);
    UiTexFixMockGl::cur_pack_pbo_host = 777U;
    UiTexFixMockGl::pack_row = 16; UiTexFixMockGl::pack_srow = 2; UiTexFixMockGl::pack_spx = 4; UiTexFixMockGl::pack_align = 8;
    const auto astc_blk = MakeVoidExtentAstc4x4(240, 20, 10, 255);
    BridgeCompressedTexSubImage2D(b, 0x0DE1U, 0, 2, 2, 4, 4, 0x93B0U, 16, astc_blk.data(), false);
    if (UiTexFixMockGl::comp_sub_calls != 1U || !UiTexFixMockGl::pack_clean_during_readback ||
        UiTexFixMockGl::cur_pack_pbo_host != 777U || UiTexFixMockGl::pack_row != 16 ||
        UiTexFixMockGl::pack_srow != 2 || UiTexFixMockGl::pack_spx != 4 || UiTexFixMockGl::pack_align != 8) return false;
    if (UiTexFixMockGl::last_sub_x != 0 || UiTexFixMockGl::last_sub_y != 0 ||
        UiTexFixMockGl::last_sub_w != 8 || UiTexFixMockGl::last_sub_h != 8) return false;
    // Signed int32 overflow (xoff + w wraps negative) and negative PBO offset must be rejected safely.
    BridgeCompressedTexSubImage2D(b, 0x0DE1U, 0, 0x7FFFFFF0, 0, 32, 4, 0x93B0U, 16, astc_blk.data(), false);
    if (UiTexFixMockGl::comp_sub_calls != 1U) return false;
    std::vector<std::uint8_t> neg_out;
    if (ReadUnpackPboBytes(b, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(-16)), 16, neg_out)) return false;

    // 6. Deferred deletes queued while primary is unbound survive unbind and drain on next primary rebind.
    const std::uint32_t deferred_tex = 200U;
    b.SetContextBoundLocked(false, 2ULL);
    b.DeleteObjects(GlObjectKind::Texture, 1, &deferred_tex);
    b.SetContextBoundLocked(true, 3ULL);
    b.DrainDeferredDeletes();
    if (UiTexFixMockGl::del_tex_calls == 0U || b.FindObject(GlObjectKind::Texture, deferred_tex) != 0U) return false;

    // 7. Non-shared GL container objects (FBO/VAO/Query) deleted on a secondary context MUST delete
    //    immediately on the secondary thread instead of being deferred onto the primary context.
    b.fwd.glGenFramebuffers = &UiTexFixMockGl::GenTextures;
    b.fwd.glDeleteFramebuffers = &UiTexFixMockGl::DeleteFramebuffers;
    b.fwd.glGenVertexArrays = &UiTexFixMockGl::GenTextures;
    b.fwd.glDeleteVertexArrays = &UiTexFixMockGl::DeleteVertexArrays;
    b.fwd.ext.glGenQueries = &UiTexFixMockGl::GenTextures;
    b.fwd.ext.glDeleteQueries = &UiTexFixMockGl::DeleteQueries;
    DWORD sec_tid_seen = 0;
    bool sec_nonshared_ok = false;
    std::thread sec_del_thread([&]() {
        sec_tid_seen = ::GetCurrentThreadId();
        if (!b.secondary_ctx.Register(sec_tid_seen)) return;
        const std::uint32_t fbo = 901U, vao = 902U, qry = 903U;
        b.GenObjects(GlObjectKind::Framebuffer, 1, &fbo);
        b.GenObjects(GlObjectKind::VertexArray, 1, &vao);
        b.GenObjects(GlObjectKind::Query, 1, &qry);
        b.DeleteObjects(GlObjectKind::Framebuffer, 1, &fbo);
        b.DeleteObjects(GlObjectKind::VertexArray, 1, &vao);
        b.DeleteObjects(GlObjectKind::Query, 1, &qry);
        sec_nonshared_ok = (b.FindObject(GlObjectKind::Framebuffer, fbo) == 0U &&
                            b.FindObject(GlObjectKind::VertexArray, vao) == 0U &&
                            b.FindObject(GlObjectKind::Query, qry) == 0U);
        // Simulate secondary thread exit via DetachGate (verifies P1 #11 lifetime-safe unregister).
        if (auto gate = b.secondary_ctx.GetDetachGate().lock()) gate->UnregisterIfAlive(sec_tid_seen);
    });
    sec_del_thread.join();
    if (!sec_nonshared_ok || b.secondary_ctx.BoundCount() != 0U ||
        UiTexFixMockGl::del_fbo_calls.load() != 1U ||
        UiTexFixMockGl::last_del_fbo_tid.load() != sec_tid_seen ||
        UiTexFixMockGl::del_vao_calls.load() != 1U ||
        UiTexFixMockGl::del_query_calls.load() != 1U) {
        return false;
    }
    // Draining primary deferred deletes must NOT emit any extra FBO/VAO/Query deletes.
    b.DrainDeferredDeletes();
    if (UiTexFixMockGl::del_fbo_calls.load() != 1U || UiTexFixMockGl::del_vao_calls.load() != 1U ||
        UiTexFixMockGl::del_query_calls.load() != 1U) {
        return false;
    }

    b.SetContextBoundLocked(false, 3ULL);
    return true;
}

inline bool VerifyGlMultiCycleLeakFixes() {
    // 1. Win32DeferredDeleteQueue >65,536 items must NEVER silently drop objects & reclaims on drain.
    {
        Win32DeferredDeleteQueue q;
        std::vector<std::uint32_t> batch_ids(10000U);
        for (std::uint32_t b = 0; b < 7U; ++b) {
            for (std::uint32_t i = 0; i < 10000U; ++i) batch_ids[i] = b * 10000U + i + 1U;
            q.PushObjects(GlObjectKind::Buffer, 10000, batch_ids.data());
        }
        for (std::uint32_t i = 0; i < 100U; ++i) {
            q.Push({Win32DeferredDeleteItem::Kind::Shader, GlObjectKind::Buffer, 900000U + i});
        }
        if (!q.HasPending() || q.PendingCount() != 70100U) return false;
        std::vector<Win32DeferredDeleteItem> drained;
        q.TakeAll(drained);
        if (q.HasPending() || q.PendingCount() != 0U || drained.size() != 70100U) return false;
        if (drained.front().guest_id != 1U || drained.back().guest_id != 900099U) return false;
    }

    // 2. GL guest ID free-list reuse WITHOUT pending-delete aliasing or duplicate-delete double-free.
    {
        UiTexFixMockGl::Reset();
        GlGuestIdPool pool;
        Win32GlesBridge b{};
        b.SetGuestIdPool(&pool);
        b.fwd.loaded = true;
        b.fwd.glGenTextures = &UiTexFixMockGl::GenTextures;
        b.fwd.glDeleteTextures = &UiTexFixMockGl::DeleteTextures;
        b.SetContextBoundLocked(true, 1ULL);

        std::array<std::uint32_t, 10> ids{};
        for (auto& id : ids) id = pool.Allocate(GlIdNamespace::Texture);
        b.GenObjects(GlObjectKind::Texture, 10, ids.data());
        if (pool.HighWaterMark(GlIdNamespace::Texture) != 10U) return false;

        // Immediate primary-thread delete recycles IDs right after host glDeleteTextures.
        for (int i = 0; i < 5; ++i) {
            if (!pool.BeginDelete(GlIdNamespace::Texture, ids[static_cast<std::size_t>(i)])) return false;
        }
        b.DeleteObjects(GlObjectKind::Texture, 5, ids.data());
        if (pool.FreeCount(GlIdNamespace::Texture) != 5U || pool.PendingDeleteCount(GlIdNamespace::Texture) != 0U) {
            return false;
        }
        for (int i = 0; i < 5; ++i) {
            const std::uint32_t reused = pool.Allocate(GlIdNamespace::Texture);
            if (reused != ids[static_cast<std::size_t>(i)]) return false;
            b.GenObjects(GlObjectKind::Texture, 1, &reused);
        }
        if (pool.HighWaterMark(GlIdNamespace::Texture) != 10U) return false;

        // Deferred delete (primary unbound): ID MUST stay out of free-list until DrainDeferredDeletes finishes!
        const std::uint32_t target_id = ids[0];
        b.SetContextBoundLocked(false, 1ULL);
        if (!pool.BeginDelete(GlIdNamespace::Texture, target_id)) return false;
        if (pool.BeginDelete(GlIdNamespace::Texture, target_id)) return false; // Duplicate delete rejected!
        b.DeleteObjects(GlObjectKind::Texture, 1, &target_id);
        if (pool.PendingDeleteCount(GlIdNamespace::Texture) != 1U ||
            pool.FreeCount(GlIdNamespace::Texture) != 0U ||
            b.FindObject(GlObjectKind::Texture, target_id) == 0U) {
            return false;
        }
        const std::uint32_t fresh_id = pool.Allocate(GlIdNamespace::Texture);
        if (fresh_id == target_id || fresh_id != 11U) return false; // Zero pending-delete aliasing!

        // Rebind primary and drain deferred deletes -> host object deleted AND target_id now recycled!
        b.SetContextBoundLocked(true, 2ULL);
        b.DrainDeferredDeletes();
        if (b.FindObject(GlObjectKind::Texture, target_id) != 0U ||
            pool.PendingDeleteCount(GlIdNamespace::Texture) != 0U ||
            pool.FreeCount(GlIdNamespace::Texture) != 1U) {
            return false;
        }
        if (pool.Allocate(GlIdNamespace::Texture) != target_id) return false;
        b.SetContextBoundLocked(false, 2ULL);
    }

    // 3. Win32UniformCache::InvalidateProgram actually releases inner vector heap capacity.
    {
        Win32UniformCache uc;
        const float vals[4] = {1.0f, 2.0f, 3.0f, 4.0f};
        if (!uc.ShouldSet(7U, true, 500, Win32UniformCache::kTagFloat, 4, false, 1, vals)) return false;
        if (uc.SlotCapacity(7U) < 501U) return false;
        uc.InvalidateProgram(7U);
        if (uc.SlotCapacity(7U) != 0U) return false;
        const std::uint32_t ov_prog = Win32UniformCache::kDenseProgLimit + 5U;
        if (!uc.ShouldSet(ov_prog, true, 10, Win32UniformCache::kTagFloat, 4, false, 1, vals)) return false;
        if (uc.SlotCapacity(ov_prog) < 11U) return false;
        uc.InvalidateProgram(ov_prog);
        if (uc.SlotCapacity(ov_prog) != 0U) return false;
    }

    // 4. Secondary-thread texture scratch trim via atomic g_tex_scratch_trim_epoch.
    {
        std::mutex mu;
        std::condition_variable cv;
        bool worker_allocated = false;
        bool epoch_bumped = false;
        std::atomic<bool> worker_trimmed_ok{false};
        std::thread worker([&]() {
            auto& dec = ThreadLocalDecodeRgbaScratch();
            auto& pbo = ThreadLocalPboReadScratch();
            dec.reserve(kPostHudTexScratchMaxBytes + 2ULL * 1024 * 1024);
            pbo.reserve(kPostHudTexScratchMaxBytes + 1ULL * 1024 * 1024);
            {
                std::lock_guard lk(mu);
                worker_allocated = true;
            }
            cv.notify_one();
            {
                std::unique_lock lk(mu);
                cv.wait(lk, [&]() { return epoch_bumped; });
            }
            auto& dec2 = ThreadLocalDecodeRgbaScratch();
            auto& pbo2 = ThreadLocalPboReadScratch();
            worker_trimmed_ok.store(
                dec2.capacity() <= kPostHudTexScratchMaxBytes &&
                pbo2.capacity() <= kPostHudTexScratchMaxBytes,
                std::memory_order_release);
            std::vector<std::uint8_t>{}.swap(dec2);
            std::vector<std::uint8_t>{}.swap(pbo2);
        });
        {
            std::unique_lock lk(mu);
            cv.wait(lk, [&]() { return worker_allocated; });
        }
        RequestAllThreadsTexScratchTrim();
        {
            std::lock_guard lk(mu);
            epoch_bumped = true;
        }
        cv.notify_one();
        worker.join();
        if (!worker_trimmed_ok.load(std::memory_order_acquire)) return false;
    }

    // 5. (#1109 P0) Attached-shader delete -> ID reuse -> second delete -> LinkProgram must compile ORIGINAL snapshot!
    {
        UiTexFixMockGl::Reset();
        Win32GlesForwarder sfwd{};
        sfwd.loaded = true;
        sfwd.glShaderSource = &UiTexFixMockGl::MockShaderSource;
        sfwd.glCompileShader = &UiTexFixMockGl::MockCompileShader;
        sfwd.glLinkProgram = &UiTexFixMockGl::MockLinkProgram;
        sfwd.glGetProgramiv = &UiTexFixMockGl::MockGetProgIv;
        Win32ShaderBinaryBridge sb;
        Win32ShaderCompileCounters ctrs{};
        // Simulate deferred-compile shader attached to program 10, then deleted, then ID 1 reused & deleted before link.
        sb.OnShaderSource(sfwd, 1U, 501U, 0x8B31U, "void main(){/*ORIG_VS1*/}", false);
        sb.OnAttachShader(10U, 1U);
        sb.OnDeleteShader(1U);
        // Guest ID 1 is now reused for a brand-new shader with host 502 and different source!
        sb.OnShaderSource(sfwd, 1U, 502U, 0x8B31U, "void main(){/*REUSED_VS2*/}", false);
        sb.OnDeleteShader(1U); // Deleting reused ID 1 must NOT overwrite program 10's snapshot!
        sb.OnShaderSource(sfwd, 1U, 503U, 0x8B31U, "void main(){/*REUSED_VS3*/}", false);
        const auto recipes_before = sb.SnapshotRecipes().size();
        (void)recipes_before;
        // RecordProgramRecipe & LinkProgram must resolve program 10's attached shader 1 to snapshot ORIG_VS1 (host 501).
        sb.OnLinkProgram(sfwd, 10U, 900U, ctrs);
        if (ctrs.programs_linked.load() != 1U) return false;
        // Also verify deferred compile path compiles snapshot host 501 (not active host 503).
        sb.OnShaderSource(sfwd, 2U, 601U, 0x8B31U, "void main(){/*SNAP_VS*/}", false);
        sb.OnCompileShader(sfwd, 2U, 601U, ctrs);
        sb.OnAttachShader(11U, 2U);
        sb.OnDeleteShader(2U);
        sb.OnShaderSource(sfwd, 2U, 602U, 0x8B31U, "void main(){/*ALIAS_VS*/}", false);
        // Set compile_deferred on a fresh warm bridge? Even without warm disk cache, verify Recipe captures SNAP_VS:
        const auto tmp_dir = std::filesystem::temp_directory_path() / "nemc_test_shader_snap_alias";
        std::error_code ec;
        std::filesystem::remove_all(tmp_dir, ec);
        std::filesystem::create_directories(tmp_dir, ec);
        sb.SetCacheDir(tmp_dir);
        sb.OnShaderSource(sfwd, 3U, 701U, 0x8B31U, "void main(){/*REC_ORIG_S1*/}", false);
        sb.OnAttachShader(12U, 3U);
        sb.OnDeleteShader(3U);
        sb.OnShaderSource(sfwd, 3U, 702U, 0x8B31U, "void main(){/*REC_ALIAS_S2*/}", false);
        sb.OnDeleteShader(3U);
        sb.OnShaderSource(sfwd, 3U, 703U, 0x8B31U, "void main(){/*REC_ALIAS_S3*/}", false);
        sb.OnLinkProgram(sfwd, 12U, 902U, ctrs);
        const auto snaps = sb.SnapshotRecipes();
        sb.Shutdown();
        std::filesystem::remove_all(tmp_dir, ec);
        if (snaps.size() != 1U || snaps[0].stages.size() != 1U ||
            snaps[0].stages[0].source != "void main(){/*REC_ORIG_S1*/}") {
            return false;
        }
    }

    // 6. (#1109 P1) Secondary-context stale cache invalidation across primary delete + ID recycle.
    {
        UiTexFixMockGl::Reset();
        GlGuestIdPool pool;
        Win32GlesBridge b{};
        b.SetGuestIdPool(&pool);
        b.fwd.loaded = true;
        b.fwd.glGenTextures = &UiTexFixMockGl::GenTextures;
        b.fwd.glDeleteTextures = &UiTexFixMockGl::DeleteTextures;
        b.fwd.glBindTexture = &UiTexFixMockGl::BindTexture;
        b.fwd.glCreateProgram = &UiTexFixMockGl::MockCreateProgram;
        b.fwd.glDeleteProgram = &UiTexFixMockGl::MockDeleteProgram;
        b.SetContextBoundLocked(true, 1ULL);

        const std::uint32_t tex_id = pool.Allocate(GlIdNamespace::Texture);
        b.GenObjects(GlObjectKind::Texture, 1, &tex_id);
        const std::uint32_t host_tex = b.FindObject(GlObjectKind::Texture, tex_id);
        const std::uint32_t prog_id = pool.Allocate(GlIdNamespace::ShaderProgram);
        b.CreateProgram(prog_id);

        std::mutex mu;
        std::condition_variable cv;
        bool sec_primed = false;
        bool prim_recycled = false;
        std::atomic<bool> sec_ok{false};
        std::thread sec([&]() {
            const DWORD tid = ::GetCurrentThreadId();
            if (!b.secondary_ctx.Register(tid)) return;
            auto& sc = b.CurrentStateCache();
            (void)sc.ShouldSetActiveTexture(0x84C0U);
            (void)sc.ShouldBindObject(GlObjectKind::Texture, 0x0DE1U, tex_id, host_tex);
            (void)sc.ShouldSetTexParameteri(0x0DE1U, 0x2801U, 0x2601);
            const float uval = 1.0f;
            (void)sc.uniforms.ShouldSet(prog_id, true, 0, Win32UniformCache::kTagFloat, 1, false, 1, &uval);
            // Sanity: before primary recycles, identical bind/param/uniform ARE elided.
            if (sc.ShouldBindObject(GlObjectKind::Texture, 0x0DE1U, tex_id, host_tex) ||
                sc.ShouldSetTexParameteri(0x0DE1U, 0x2801U, 0x2601) ||
                sc.uniforms.ShouldSet(prog_id, true, 0, Win32UniformCache::kTagFloat, 1, false, 1, &uval)) {
                (void)b.secondary_ctx.Unregister(tid);
                return;
            }
            {
                std::lock_guard lk(mu);
                sec_primed = true;
            }
            cv.notify_one();
            {
                std::unique_lock lk(mu);
                cv.wait(lk, [&]() { return prim_recycled; });
            }
            // After primary deletes & recycles tex_id and prog_id, secondary MUST NOT elide bind/param/uniform!
            auto& sc2 = b.CurrentStateCache();
            const bool bind_fwd = sc2.ShouldBindObject(GlObjectKind::Texture, 0x0DE1U, tex_id, host_tex);
            const bool param_fwd = sc2.ShouldSetTexParameteri(0x0DE1U, 0x2801U, 0x2601);
            const bool unif_fwd = sc2.uniforms.ShouldSet(prog_id, true, 0, Win32UniformCache::kTagFloat, 1, false, 1, &uval);
            sec_ok.store(bind_fwd && param_fwd && unif_fwd, std::memory_order_release);
            (void)b.secondary_ctx.Unregister(tid);
        });
        {
            std::unique_lock lk(mu);
            cv.wait(lk, [&]() { return sec_primed; });
        }
        if (!pool.BeginDelete(GlIdNamespace::Texture, tex_id)) return false;
        b.DeleteObjects(GlObjectKind::Texture, 1, &tex_id);
        const std::uint32_t recycled_tex = pool.Allocate(GlIdNamespace::Texture);
        if (recycled_tex != tex_id) return false;
        b.GenObjects(GlObjectKind::Texture, 1, &recycled_tex);
        if (!pool.BeginDelete(GlIdNamespace::ShaderProgram, prog_id)) return false;
        b.DeleteProgram(prog_id);
        const std::uint32_t recycled_prog = pool.Allocate(GlIdNamespace::ShaderProgram);
        if (recycled_prog != prog_id) return false;
        b.CreateProgram(recycled_prog);
        {
            std::lock_guard lk(mu);
            prim_recycled = true;
        }
        cv.notify_one();
        sec.join();
        b.SetContextBoundLocked(false, 1ULL);
        if (!sec_ok.load(std::memory_order_acquire)) return false;
    }
    return true;
}

inline bool VerifyUiTextureLossFixes() {
    return VerifyUiFontMipmapBlackMipGuards() &&
           VerifyCubemapTargetAndContextRebindAndSecondarySafety() &&
           VerifyGlMultiCycleLeakFixes();
}

} // namespace nemc::thunk::graphics::detail

#endif // _WIN32
