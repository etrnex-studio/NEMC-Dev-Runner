// SPDX-License-Identifier: Apache-2.0
// Fixed-layout 4 KiB POD GL state shadow & lock-free uniform ring shared by Host and Guest ARM64.
// Anchored per-thread at tpidr_el0 + kGlShadowTlsOffset (non-zero on RenderThread only).
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <type_traits>

namespace nemc::thunk {

inline constexpr std::uint32_t kGlShadowMagic = 0x474C5348U; // 'GLSH'
inline constexpr std::uint32_t kGlShadowVersion = 2U;
inline constexpr std::uint32_t kGlShadowTlsOffset = 0x180U;
inline constexpr std::uint32_t kGlShadowMaxTexUnits = 32U;
inline constexpr std::uint32_t kGlShadowMaxAttribs = 16U;
inline constexpr std::uint32_t kGlShadowRingCapacity = 32U;
inline constexpr std::uint32_t kGlShadowInvalidTexUnit = 0xFFFFFFFFU;

// Bitmasks for GlShadowState::valid_flags (host single-writer on RenderThread).
inline constexpr std::uint32_t kGlShadowValidActiveTex   = 1U << 0;
inline constexpr std::uint32_t kGlShadowValidArrayBuf    = 1U << 1;
inline constexpr std::uint32_t kGlShadowValidElemBuf     = 1U << 2;
inline constexpr std::uint32_t kGlShadowValidProgram     = 1U << 3;
inline constexpr std::uint32_t kGlShadowValidViewport    = 1U << 4;
inline constexpr std::uint32_t kGlShadowValidScissor     = 1U << 5;
inline constexpr std::uint32_t kGlShadowValidBlendFunc   = 1U << 6;
inline constexpr std::uint32_t kGlShadowValidBlendEq     = 1U << 7;
inline constexpr std::uint32_t kGlShadowValidDepthMask   = 1U << 8;
inline constexpr std::uint32_t kGlShadowValidDepthFunc   = 1U << 9;
inline constexpr std::uint32_t kGlShadowValidColorMask   = 1U << 10;
inline constexpr std::uint32_t kGlShadowValidCullFace    = 1U << 11;
inline constexpr std::uint32_t kGlShadowValidFrontFace   = 1U << 12;
inline constexpr std::uint32_t kGlShadowValidUniformBuf  = 1U << 13;
inline constexpr std::uint32_t kGlShadowValidVao         = 1U << 14;
inline constexpr std::uint32_t kGlShadowValidDrawFbo     = 1U << 15;
inline constexpr std::uint32_t kGlShadowValidReadFbo     = 1U << 16;

// Stable bit positions in GlShadowState::cap_bits_valid / cap_bits_state.
inline constexpr std::uint32_t kGlShadowCapBlendBit = 0U;          // 0x0BE2 GL_BLEND
inline constexpr std::uint32_t kGlShadowCapCullFaceBit = 1U;       // 0x0B44 GL_CULL_FACE
inline constexpr std::uint32_t kGlShadowCapDepthTestBit = 2U;      // 0x0B71 GL_DEPTH_TEST
inline constexpr std::uint32_t kGlShadowCapScissorTestBit = 3U;    // 0x0C11 GL_SCISSOR_TEST
inline constexpr std::uint32_t kGlShadowCapStencilTestBit = 4U;    // 0x0B90 GL_STENCIL_TEST
inline constexpr std::uint32_t kGlShadowCapDitherBit = 5U;         // 0x0BD0 GL_DITHER
inline constexpr std::uint32_t kGlShadowCapPolyOffsetFillBit = 6U; // 0x8037 GL_POLYGON_OFFSET_FILL
inline constexpr std::uint32_t kGlShadowCapSampleAlphaCovBit = 7U; // 0x809E GL_SAMPLE_ALPHA_TO_COVERAGE
inline constexpr std::uint32_t kGlShadowCapSampleCovBit = 8U;      // 0x80A0 GL_SAMPLE_COVERAGE
inline constexpr std::uint32_t kGlShadowCapRasterDiscardBit = 9U;  // 0x8C89 GL_RASTERIZER_DISCARD
inline constexpr std::uint32_t kGlShadowCapPrimRestartBit = 10U;   // 0x8D69 GL_PRIMITIVE_RESTART_FIXED_INDEX

// Opcodes for lock-free Guest->Host uniform ring entries (scalars, small vec arrays, mat2/3/4).
enum GlUniformRingOp : std::uint8_t {
    kGlUniformOpNone = 0,
    kGlUniformOp1i = 1, kGlUniformOp2i = 2, kGlUniformOp3i = 3, kGlUniformOp4i = 4,
    kGlUniformOp1f = 5, kGlUniformOp2f = 6, kGlUniformOp3f = 7, kGlUniformOp4f = 8,
    kGlUniformOp1ui = 9, kGlUniformOp2ui = 10, kGlUniformOp3ui = 11, kGlUniformOp4ui = 12,
    kGlUniformOpMat2 = 13, kGlUniformOpMat3 = 14, kGlUniformOpMat4 = 15,
};

struct GlAttribPtrShadow {
    std::uint32_t array_buf;  // +0x00 guest GL_ARRAY_BUFFER latched by glVertexAttribPointer
    std::int32_t size;        // +0x04
    std::uint32_t type;       // +0x08
    std::uint32_t norm_kind;  // +0x0C (0=float unnorm, 1=float norm, 2=integer)
    std::int32_t stride;      // +0x10
    std::uint32_t divisor;    // +0x14
    std::uint64_t pointer;    // +0x18
};
static_assert(sizeof(GlAttribPtrShadow) == 32U, "GlAttribPtrShadow must be 32B");

struct GlUniformRingEntry {
    std::uint8_t op;          // +0x00 GlUniformRingOp
    std::uint8_t transpose;   // +0x01
    std::uint16_t count;      // +0x02 element count (0 treated as 1; vec arrays up to 16/comps)
    std::int32_t location;    // +0x04
    std::uint64_t pad1;       // +0x08
    std::uint32_t words[16];  // +0x10 (64B payload: scalars, vec arrays, or mat2/3/4)
};
static_assert(sizeof(GlUniformRingEntry) == 80U, "GlUniformRingEntry must be 80B");
static_assert(offsetof(GlUniformRingEntry, count) == 2U, "GlUniformRingEntry::count must be at +2");

[[nodiscard]] constexpr std::uint64_t GlShadowCapMask(std::uint32_t cap) noexcept {
    switch (cap) {
        case 0x0BE2U: return 1ULL << kGlShadowCapBlendBit;
        case 0x0B44U: return 1ULL << kGlShadowCapCullFaceBit;
        case 0x0B71U: return 1ULL << kGlShadowCapDepthTestBit;
        case 0x0C11U: return 1ULL << kGlShadowCapScissorTestBit;
        case 0x0B90U: return 1ULL << kGlShadowCapStencilTestBit;
        case 0x0BD0U: return 1ULL << kGlShadowCapDitherBit;
        case 0x8037U: return 1ULL << kGlShadowCapPolyOffsetFillBit;
        case 0x809EU: return 1ULL << kGlShadowCapSampleAlphaCovBit;
        case 0x80A0U: return 1ULL << kGlShadowCapSampleCovBit;
        case 0x8C89U: return 1ULL << kGlShadowCapRasterDiscardBit;
        case 0x8D69U: return 1ULL << kGlShadowCapPrimRestartBit;
        default: return 0ULL;
    }
}

struct alignas(4096) GlShadowState {
    std::uint32_t magic;
    std::uint32_t version;
    std::uint32_t valid_flags;
    std::uint32_t bound_tex_2d_valid;
    std::uint32_t active_tex_unit;
    std::uint32_t active_tex_enum;
    std::uint32_t bound_array_buf;
    std::uint32_t bound_elem_buf;
    std::uint32_t current_program;
    std::uint32_t viewport_dirty;
    std::int32_t viewport[4];
    std::int32_t scissor[4];
    std::uint64_t cap_bits_valid;
    std::uint64_t cap_bits_state;
    std::uint32_t reserved_hdr[2];
    std::uint32_t bound_tex_2d[kGlShadowMaxTexUnits];
    std::uint32_t reserved_mid[8];
    std::uint64_t elided_total;
    std::uint64_t elided_active_texture;
    std::uint64_t elided_bind_texture;
    std::uint64_t elided_bind_buffer;
    std::uint64_t elided_viewport;
    std::uint64_t elided_scissor;
    std::uint64_t elided_enable_disable;
    std::uint64_t elided_use_program;
    // Expanded rasterizer, VAO/FBO/sampler & lock-free uniform ring state (0x140..0xFFF).
    std::uint32_t blend_func[4];
    std::uint32_t blend_eq[2];
    std::uint32_t depth_func;
    std::uint32_t cull_face;
    std::uint32_t front_face;
    std::uint32_t depth_mask;
    std::uint32_t color_mask;
    std::uint32_t bound_uniform_buf;
    std::uint32_t bound_vao;
    std::uint32_t bound_draw_fbo;
    std::uint32_t bound_read_fbo;
    std::uint32_t bound_sampler_valid;
    std::uint32_t bound_sampler[kGlShadowMaxTexUnits];
    std::uint32_t attrib_enable_valid;
    std::uint32_t attrib_enable_state;
    std::uint32_t attrib_ptr_valid;
    std::uint32_t attrib_divisor_valid;
    std::uint32_t ring_count;
    std::uint32_t ring_pad;
    std::uint64_t elided_raster;
    std::uint64_t elided_attrib;
    std::uint64_t elided_sampler;
    std::uint64_t elided_fbo_vao;
    std::uint64_t elided_uniform_queued;
    std::uint64_t ring_flushes;
    std::uint32_t reserved_ext[14];
    GlAttribPtrShadow attrib_ptrs[kGlShadowMaxAttribs];
    std::uint8_t reserved_pre_ring[384];
    GlUniformRingEntry uniform_ring[kGlShadowRingCapacity];

    void Init() noexcept {
        std::memset(this, 0, sizeof(*this));
        magic = kGlShadowMagic;
        version = kGlShadowVersion;
        active_tex_unit = kGlShadowInvalidTexUnit;
    }

    void ResetState() noexcept {
        valid_flags = 0; bound_tex_2d_valid = 0; bound_sampler_valid = 0;
        active_tex_unit = kGlShadowInvalidTexUnit; active_tex_enum = 0;
        bound_array_buf = bound_elem_buf = bound_uniform_buf = 0;
        bound_vao = bound_draw_fbo = bound_read_fbo = current_program = 0;
        std::atomic_ref<std::uint32_t>(viewport_dirty).store(0U, std::memory_order_release);
        std::memset(viewport, 0, sizeof(viewport)); std::memset(scissor, 0, sizeof(scissor));
        cap_bits_valid = cap_bits_state = 0;
        std::memset(bound_tex_2d, 0, sizeof(bound_tex_2d));
        std::memset(bound_sampler, 0, sizeof(bound_sampler));
        attrib_enable_valid = attrib_enable_state = attrib_ptr_valid = attrib_divisor_valid = 0;
        ring_count = 0;
    }

    void SetActiveTexture(std::uint32_t tex_enum) noexcept {
        if (tex_enum >= 0x84C0U && tex_enum < 0x84C0U + kGlShadowMaxTexUnits) {
            active_tex_unit = tex_enum - 0x84C0U; active_tex_enum = tex_enum; valid_flags |= kGlShadowValidActiveTex;
        } else {
            active_tex_unit = kGlShadowInvalidTexUnit; active_tex_enum = 0; valid_flags &= ~kGlShadowValidActiveTex;
        }
    }
    void SetBoundTex2D(std::uint32_t unit, std::uint32_t guest_id) noexcept {
        if (unit < kGlShadowMaxTexUnits) { bound_tex_2d[unit] = guest_id; bound_tex_2d_valid |= (1U << unit); }
    }
    void InvalidateTexture(std::uint32_t guest_id) noexcept {
        if (guest_id == 0 || bound_tex_2d_valid == 0) return;
        std::uint32_t mask = bound_tex_2d_valid;
        for (std::uint32_t u = 0; u < kGlShadowMaxTexUnits; ++u) {
            if ((mask & (1U << u)) != 0 && bound_tex_2d[u] == guest_id) { mask &= ~(1U << u); bound_tex_2d[u] = 0; }
        }
        bound_tex_2d_valid = mask;
    }
    void SetBoundSampler(std::uint32_t unit, std::uint32_t guest_id) noexcept {
        if (unit < kGlShadowMaxTexUnits) { bound_sampler[unit] = guest_id; bound_sampler_valid |= (1U << unit); }
    }
    void InvalidateSampler(std::uint32_t guest_id) noexcept {
        if (guest_id == 0 || bound_sampler_valid == 0) return;
        std::uint32_t mask = bound_sampler_valid;
        for (std::uint32_t u = 0; u < kGlShadowMaxTexUnits; ++u) {
            if ((mask & (1U << u)) != 0 && bound_sampler[u] == guest_id) { mask &= ~(1U << u); bound_sampler[u] = 0; }
        }
        bound_sampler_valid = mask;
    }
    void SetBoundArrayBuf(std::uint32_t id) noexcept { bound_array_buf = id; valid_flags |= kGlShadowValidArrayBuf; }
    void SetBoundElemBuf(std::uint32_t id) noexcept { bound_elem_buf = id; valid_flags |= kGlShadowValidElemBuf; }
    void SetBoundUniformBuf(std::uint32_t id) noexcept { bound_uniform_buf = id; valid_flags |= kGlShadowValidUniformBuf; }
    void InvalidateElemBuf() noexcept { valid_flags &= ~kGlShadowValidElemBuf; }
    void InvalidateUniformBuf() noexcept { valid_flags &= ~kGlShadowValidUniformBuf; }
    void InvalidateVaoAttribs() noexcept {
        attrib_enable_valid = attrib_enable_state = attrib_ptr_valid = attrib_divisor_valid = 0;
    }
    void SetBoundVao(std::uint32_t id) noexcept { bound_vao = id; valid_flags |= kGlShadowValidVao; InvalidateElemBuf(); InvalidateVaoAttribs(); }
    void InvalidateVao(std::uint32_t id) noexcept {
        if ((valid_flags & kGlShadowValidVao) != 0 && bound_vao == id) { valid_flags &= ~kGlShadowValidVao; InvalidateElemBuf(); InvalidateVaoAttribs(); }
    }
    void SetBoundFbo(std::uint32_t target, std::uint32_t id) noexcept {
        if (target == 0x8CA8U) { bound_read_fbo = id; valid_flags |= kGlShadowValidReadFbo; }
        else if (target == 0x8CA9U) { bound_draw_fbo = id; valid_flags |= kGlShadowValidDrawFbo; }
        else { bound_draw_fbo = bound_read_fbo = id; valid_flags |= (kGlShadowValidDrawFbo | kGlShadowValidReadFbo); }
    }
    void InvalidateFbo(std::uint32_t id) noexcept {
        if ((valid_flags & kGlShadowValidDrawFbo) != 0 && bound_draw_fbo == id) valid_flags &= ~kGlShadowValidDrawFbo;
        if ((valid_flags & kGlShadowValidReadFbo) != 0 && bound_read_fbo == id) valid_flags &= ~kGlShadowValidReadFbo;
    }
    void InvalidateBuffer(std::uint32_t guest_id) noexcept {
        if (guest_id == 0) return;
        if ((valid_flags & kGlShadowValidArrayBuf) != 0 && bound_array_buf == guest_id) valid_flags &= ~kGlShadowValidArrayBuf;
        if ((valid_flags & kGlShadowValidElemBuf) != 0 && bound_elem_buf == guest_id) valid_flags &= ~kGlShadowValidElemBuf;
        if ((valid_flags & kGlShadowValidUniformBuf) != 0 && bound_uniform_buf == guest_id) valid_flags &= ~kGlShadowValidUniformBuf;
        for (std::uint32_t i = 0; i < kGlShadowMaxAttribs; ++i) {
            if ((attrib_ptr_valid & (1U << i)) != 0 && attrib_ptrs[i].array_buf == guest_id) attrib_ptr_valid &= ~(1U << i);
        }
    }
    void SetCurrentProgram(std::uint32_t id) noexcept { current_program = id; valid_flags |= kGlShadowValidProgram; }
    void InvalidateProgram(std::uint32_t id) noexcept { if ((valid_flags & kGlShadowValidProgram) != 0 && current_program == id) valid_flags &= ~kGlShadowValidProgram; }
    void SetViewport(std::int32_t x, std::int32_t y, std::int32_t w, std::int32_t h) noexcept {
        viewport[0] = x; viewport[1] = y; viewport[2] = w; viewport[3] = h; valid_flags |= kGlShadowValidViewport;
    }
    void SetScissor(std::int32_t x, std::int32_t y, std::int32_t w, std::int32_t h) noexcept {
        scissor[0] = x; scissor[1] = y; scissor[2] = w; scissor[3] = h; valid_flags |= kGlShadowValidScissor;
    }
    void InvalidateViewportAndScissor() noexcept {
        valid_flags &= ~(kGlShadowValidViewport | kGlShadowValidScissor);
        std::atomic_ref<std::uint32_t>(viewport_dirty).store(0U, std::memory_order_release);
    }
    void MarkViewportDirtyAtomic() noexcept { std::atomic_ref<std::uint32_t>(viewport_dirty).store(1U, std::memory_order_release); }
    void SetCap(std::uint32_t cap, bool enabled) noexcept {
        const std::uint64_t mask = GlShadowCapMask(cap);
        if (mask == 0) return;
        cap_bits_valid |= mask;
        if (enabled) cap_bits_state |= mask; else cap_bits_state &= ~mask;
    }
    void SetBlendFunc(std::uint32_t sr, std::uint32_t dr, std::uint32_t sa, std::uint32_t da) noexcept {
        blend_func[0] = sr; blend_func[1] = dr; blend_func[2] = sa; blend_func[3] = da; valid_flags |= kGlShadowValidBlendFunc;
    }
    void SetBlendEq(std::uint32_t mr, std::uint32_t ma) noexcept { blend_eq[0] = mr; blend_eq[1] = ma; valid_flags |= kGlShadowValidBlendEq; }
    void SetDepthMask(bool f) noexcept { depth_mask = f ? 1U : 0U; valid_flags |= kGlShadowValidDepthMask; }
    void SetDepthFunc(std::uint32_t f) noexcept { depth_func = f; valid_flags |= kGlShadowValidDepthFunc; }
    void SetColorMask(bool r, bool g, bool b, bool a) noexcept {
        color_mask = (r ? 1U : 0U) | (g ? 2U : 0U) | (b ? 4U : 0U) | (a ? 8U : 0U); valid_flags |= kGlShadowValidColorMask;
    }
    void SetCullFace(std::uint32_t m) noexcept { cull_face = m; valid_flags |= kGlShadowValidCullFace; }
    void SetFrontFace(std::uint32_t m) noexcept { front_face = m; valid_flags |= kGlShadowValidFrontFace; }
    void SetAttribEnabled(std::uint32_t idx, bool en) noexcept {
        if (idx >= kGlShadowMaxAttribs) return;
        const std::uint32_t bit = 1U << idx;
        attrib_enable_valid |= bit;
        if (en) attrib_enable_state |= bit; else attrib_enable_state &= ~bit;
    }
    void SetAttribPointer(std::uint32_t idx, std::uint32_t array_buf, std::int32_t sz, std::uint32_t ty,
                          std::uint32_t norm_kind, std::int32_t stride, std::uint64_t ptr) noexcept {
        if (idx >= kGlShadowMaxAttribs) return;
        auto& s = attrib_ptrs[idx];
        s.array_buf = array_buf; s.size = sz; s.type = ty; s.norm_kind = norm_kind; s.stride = stride; s.pointer = ptr;
        attrib_ptr_valid |= (1U << idx);
    }
    void SetAttribDivisor(std::uint32_t idx, std::uint32_t div) noexcept {
        if (idx >= kGlShadowMaxAttribs) return;
        attrib_ptrs[idx].divisor = div; attrib_divisor_valid |= (1U << idx);
    }
    [[nodiscard]] std::uint64_t ReadElidedTotalAtomic() noexcept {
        return std::atomic_ref<std::uint64_t>(elided_total).load(std::memory_order_relaxed);
    }
};

// Fixed ABI offsets consumed directly by ARM64 inline GL fast-path emitters.
inline constexpr std::size_t kGlShadowOffMagic               = 0x000;
inline constexpr std::size_t kGlShadowOffVersion             = 0x004;
inline constexpr std::size_t kGlShadowOffValidFlags          = 0x008;
inline constexpr std::size_t kGlShadowOffBoundTex2DValid     = 0x00C;
inline constexpr std::size_t kGlShadowOffActiveTexUnit       = 0x010;
inline constexpr std::size_t kGlShadowOffActiveTexEnum       = 0x014;
inline constexpr std::size_t kGlShadowOffBoundArrayBuf       = 0x018;
inline constexpr std::size_t kGlShadowOffBoundElemBuf        = 0x01C;
inline constexpr std::size_t kGlShadowOffCurrentProgram      = 0x020;
inline constexpr std::size_t kGlShadowOffViewportDirty       = 0x024;
inline constexpr std::size_t kGlShadowOffViewport            = 0x028;
inline constexpr std::size_t kGlShadowOffScissor             = 0x038;
inline constexpr std::size_t kGlShadowOffCapBitsValid        = 0x048;
inline constexpr std::size_t kGlShadowOffCapBitsState        = 0x050;
inline constexpr std::size_t kGlShadowOffBoundTex2D          = 0x060;
inline constexpr std::size_t kGlShadowOffElidedTotal         = 0x100;
inline constexpr std::size_t kGlShadowOffElidedActiveTex     = 0x108;
inline constexpr std::size_t kGlShadowOffElidedBindTex       = 0x110;
inline constexpr std::size_t kGlShadowOffElidedBindBuf       = 0x118;
inline constexpr std::size_t kGlShadowOffElidedViewport      = 0x120;
inline constexpr std::size_t kGlShadowOffElidedScissor       = 0x128;
inline constexpr std::size_t kGlShadowOffElidedEnableDisable = 0x130;
inline constexpr std::size_t kGlShadowOffElidedUseProgram    = 0x138;
inline constexpr std::size_t kGlShadowOffBlendFunc           = 0x140;
inline constexpr std::size_t kGlShadowOffBlendEq             = 0x150;
inline constexpr std::size_t kGlShadowOffDepthFunc           = 0x158;
inline constexpr std::size_t kGlShadowOffCullFace            = 0x15C;
inline constexpr std::size_t kGlShadowOffFrontFace           = 0x160;
inline constexpr std::size_t kGlShadowOffDepthMask           = 0x164;
inline constexpr std::size_t kGlShadowOffColorMask           = 0x168;
inline constexpr std::size_t kGlShadowOffBoundUniformBuf     = 0x16C;
inline constexpr std::size_t kGlShadowOffBoundVao            = 0x170;
inline constexpr std::size_t kGlShadowOffBoundDrawFbo        = 0x174;
inline constexpr std::size_t kGlShadowOffBoundReadFbo        = 0x178;
inline constexpr std::size_t kGlShadowOffBoundSamplerValid   = 0x17C;
inline constexpr std::size_t kGlShadowOffBoundSampler        = 0x180;
inline constexpr std::size_t kGlShadowOffAttribEnableValid   = 0x200;
inline constexpr std::size_t kGlShadowOffAttribEnableState   = 0x204;
inline constexpr std::size_t kGlShadowOffAttribPtrValid      = 0x208;
inline constexpr std::size_t kGlShadowOffAttribDivisorValid  = 0x20C;
inline constexpr std::size_t kGlShadowOffRingCount           = 0x210;
inline constexpr std::size_t kGlShadowOffElidedRaster        = 0x218;
inline constexpr std::size_t kGlShadowOffElidedAttrib        = 0x220;
inline constexpr std::size_t kGlShadowOffElidedSampler       = 0x228;
inline constexpr std::size_t kGlShadowOffElidedFboVao        = 0x230;
inline constexpr std::size_t kGlShadowOffElidedUniformQueued = 0x238;
inline constexpr std::size_t kGlShadowOffAttribPtrs          = 0x280;
inline constexpr std::size_t kGlShadowOffUniformRing         = 0x600;

static_assert(std::is_standard_layout_v<GlShadowState>, "GlShadowState must be standard-layout");
static_assert(std::is_trivially_copyable_v<GlShadowState>, "GlShadowState must be trivially copyable");
static_assert(sizeof(GlShadowState) == 4096U, "GlShadowState must be exactly 4 KiB");
static_assert(alignof(GlShadowState) == 4096U, "GlShadowState must be 4 KiB aligned");
static_assert(offsetof(GlShadowState, valid_flags) == kGlShadowOffValidFlags);
static_assert(offsetof(GlShadowState, bound_tex_2d) == kGlShadowOffBoundTex2D);
static_assert(offsetof(GlShadowState, elided_total) == kGlShadowOffElidedTotal);
static_assert(offsetof(GlShadowState, elided_use_program) == kGlShadowOffElidedUseProgram);
static_assert(offsetof(GlShadowState, blend_func) == kGlShadowOffBlendFunc);
static_assert(offsetof(GlShadowState, blend_eq) == kGlShadowOffBlendEq);
static_assert(offsetof(GlShadowState, depth_func) == kGlShadowOffDepthFunc);
static_assert(offsetof(GlShadowState, cull_face) == kGlShadowOffCullFace);
static_assert(offsetof(GlShadowState, front_face) == kGlShadowOffFrontFace);
static_assert(offsetof(GlShadowState, depth_mask) == kGlShadowOffDepthMask);
static_assert(offsetof(GlShadowState, color_mask) == kGlShadowOffColorMask);
static_assert(offsetof(GlShadowState, bound_uniform_buf) == kGlShadowOffBoundUniformBuf);
static_assert(offsetof(GlShadowState, bound_vao) == kGlShadowOffBoundVao);
static_assert(offsetof(GlShadowState, bound_draw_fbo) == kGlShadowOffBoundDrawFbo);
static_assert(offsetof(GlShadowState, bound_read_fbo) == kGlShadowOffBoundReadFbo);
static_assert(offsetof(GlShadowState, bound_sampler_valid) == kGlShadowOffBoundSamplerValid);
static_assert(offsetof(GlShadowState, bound_sampler) == kGlShadowOffBoundSampler);
static_assert(offsetof(GlShadowState, attrib_enable_valid) == kGlShadowOffAttribEnableValid);
static_assert(offsetof(GlShadowState, attrib_enable_state) == kGlShadowOffAttribEnableState);
static_assert(offsetof(GlShadowState, attrib_ptr_valid) == kGlShadowOffAttribPtrValid);
static_assert(offsetof(GlShadowState, attrib_divisor_valid) == kGlShadowOffAttribDivisorValid);
static_assert(offsetof(GlShadowState, ring_count) == kGlShadowOffRingCount);
static_assert(offsetof(GlShadowState, elided_raster) == kGlShadowOffElidedRaster);
static_assert(offsetof(GlShadowState, elided_attrib) == kGlShadowOffElidedAttrib);
static_assert(offsetof(GlShadowState, elided_sampler) == kGlShadowOffElidedSampler);
static_assert(offsetof(GlShadowState, elided_fbo_vao) == kGlShadowOffElidedFboVao);
static_assert(offsetof(GlShadowState, elided_uniform_queued) == kGlShadowOffElidedUniformQueued);
static_assert(offsetof(GlShadowState, attrib_ptrs) == kGlShadowOffAttribPtrs);
static_assert(offsetof(GlShadowState, uniform_ring) == kGlShadowOffUniformRing);

} // namespace nemc::thunk
