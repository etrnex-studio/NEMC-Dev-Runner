// SPDX-License-Identifier: Apache-2.0
// Tests 0-offset Fastmem + Win32 VEH fault recovery, GLSL ES->GL33, reflection, and BMP capture.
// Verifies host survives invalid Guest reads & RO writes cleanly with symbolized fault diagnostics.
#include "test_harness.hpp"
#include "nemc/jit/cpu_backend.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/runtime/engine.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/glsl_translator.hpp"
#include "nemc/thunk/graphics_backend.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <set>
#include <string>
#include <vector>

namespace {

class SyntheticSymbolizer final : public nemc::IAddressSymbolizer {
public:
    explicit SyntheticSymbolizer(nemc::GuestAddr base) : base_(base) {}
    [[nodiscard]] nemc::ResolvedSymbol ResolveAddressSymbol(nemc::GuestAddr va) const override {
        if (va >= base_ && va < base_ + 0x4000ULL) {
            return nemc::ResolvedSymbol{
                .found = true,
                .module_name = "test_fastmem.so",
                .rva = va - base_,
                .symbol_name = "fault_probe_fn",
                .symbol_offset = va - base_,
            };
        }
        return {};
    }

private:
    nemc::GuestAddr base_ = 0;
};

void TestLockFreeArenaBoundsAndDirectFastmem() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    const nemc::GuestAddr base = arena.ReservedBase();
    const nemc::GuestAddr end = arena.ReservedEnd();
    EXPECT(base != 0 && end > base);
    EXPECT(arena.IsInReservedRange(base));
    EXPECT(arena.IsInReservedRange(end - 1));
    EXPECT(!arena.IsInReservedRange(0));
    EXPECT(!arena.IsInReservedRange(end));

    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());

    auto tls = nemc::thunk::AllocateBionicTls(arena);
    EXPECT(tls.ok());
    auto stack = arena.AllocateRegion(0x10000, nemc::kPageSize64K, nemc::mem::Prot::RW);
    EXPECT(stack.ok());
#ifdef NEMC_HAS_DYNARMIC
    const nemc::GuestAddr sp = nemc::AlignDown(stack.value() + 0x10000 - 64ULL, 16ULL);
#endif

    auto data_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(data_reg.ok());
    auto uncommitted_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::None);
    EXPECT(uncommitted_reg.ok());
    EXPECT(arena.IsInReservedRange(uncommitted_reg.value()));
    EXPECT(!arena.IsCommitted(uncommitted_reg.value(), 8));

    auto code_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(code_reg.ok());
    const nemc::GuestAddr fn_rw = code_reg.value();
    const nemc::GuestAddr fn_read = code_reg.value() + 0x40;
    const nemc::GuestAddr fn_write = code_reg.value() + 0x80;

    // fn_rw(x0 = buf, x1 = val): *buf = val; x2 = *buf; x2 += 42; *(buf+8) = x2; return x2;
    const std::uint32_t code_rw[] = {
        0xF9000001U, // str x1, [x0]
        0xF9400002U, // ldr x2, [x0]
        0x9100A842U, // add x2, x2, #42
        0xF9000402U, // str x2, [x0, #8]
        0xAA0203E0U, // mov x0, x2
        0xD65F03C0U, // ret
    };
    // fn_read(x0 = ptr): return *(uint64_t*)ptr;
    const std::uint32_t code_read[] = {
        0xF9400000U, // ldr x0, [x0]
        0xD65F03C0U, // ret
    };
    // fn_write(x0 = ptr, x1 = val): *(uint64_t*)ptr = val; return 0;
    const std::uint32_t code_write[] = {
        0xF9000001U, // str x1, [x0]
        0xD2800000U, // mov x0, #0
        0xD65F03C0U, // ret
    };
    EXPECT(arena.WriteBytes(fn_rw, code_rw, sizeof(code_rw)));
    EXPECT(arena.WriteBytes(fn_read, code_read, sizeof(code_read)));
    EXPECT(arena.WriteBytes(fn_write, code_write, sizeof(code_write)));
    EXPECT(arena.Protect(code_reg.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());

#ifdef NEMC_HAS_DYNARMIC
    SyntheticSymbolizer sym(code_reg.value());

    // 1. Direct 0-offset Fastmem live execution + VEH recovery on uncommitted read & RO write.
    {
        nemc::jit::CpuBackendConfig cfg{};
        cfg.enable_fastmem = true;
        auto cpu = nemc::jit::CreateCpuBackend(cfg);
        EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
        cpu->SetAddressSymbolizer(&sym);
        EXPECT(cpu->GetFastmemTelemetry().direct_fastmem_enabled);

        const std::uint64_t magic = 0x1122334455667700ULL;
        auto ok_res = cpu->CallGuestFunction(fn_rw, sp, tls.value().tpidr_el0, data_reg.value(), magic);
        EXPECT(ok_res.ok() && ok_res.value() == magic + 42ULL);
        std::uint64_t stored = 0;
        EXPECT(arena.ReadBytes(data_reg.value() + 8, &stored, 8) && stored == magic + 42ULL);
        EXPECT(cpu->GetFastmemTelemetry().veh_faults_observed == 0);

        // Fault 1: Read from uncommitted Prot::None page inside FastmemArena.
        auto r_uncommitted = cpu->CallGuestFunction(fn_read, sp, tls.value().tpidr_el0, uncommitted_reg.value());
        EXPECT(!r_uncommitted.ok());
        EXPECT(r_uncommitted.error().find("Invalid guest memory read") != std::string::npos);
        EXPECT(r_uncommitted.error().find("test_fastmem.so") != std::string::npos);
        const auto t1 = cpu->GetFastmemTelemetry();
        EXPECT(t1.veh_faults_observed >= 1 && t1.veh_arena_faults >= 1);

        // Fault 2: Read from high non-47-bit address (silently_mirror_fastmem == false).
        auto r_high = cpu->CallGuestFunction(fn_read, sp, tls.value().tpidr_el0, 0xFFFF000000001000ULL);
        EXPECT(!r_high.ok());
        EXPECT(r_high.error().find("Invalid guest memory read") != std::string::npos);

        // Fault 3: Write to RX (read-only) code page -> hardware AV caught cleanly, code intact.
        auto w_ro = cpu->CallGuestFunction(fn_write, sp, tls.value().tpidr_el0, code_reg.value(), 0xDEADULL);
        EXPECT(!w_ro.ok());
        EXPECT(w_ro.error().find("Invalid guest memory write") != std::string::npos);
        const auto t2 = cpu->GetFastmemTelemetry();
        EXPECT(t2.veh_write_faults >= 1);
        std::uint32_t first_insn = 0;
        EXPECT(arena.ReadBytes(fn_rw, &first_insn, 4) && first_insn == code_rw[0]);
    }

    // 2. Checked-callbacks fallback (--no-fastmem) produces identical result.
    {
        nemc::jit::CpuBackendConfig cfg{};
        cfg.enable_fastmem = false;
        auto cpu = nemc::jit::CreateCpuBackend(cfg);
        EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
        EXPECT(!cpu->GetFastmemTelemetry().direct_fastmem_enabled);
        const std::uint64_t magic = 0xCAFEBABE00000000ULL;
        auto ok_res = cpu->CallGuestFunction(fn_rw, sp, tls.value().tpidr_el0, data_reg.value(), magic);
        EXPECT(ok_res.ok() && ok_res.value() == magic + 42ULL);
    }
#endif
}

void TestGlslEsToDesktop330Translation() {
    const std::string es3_vert =
        "#version 300 es\n"
        "precision highp float;\n"
        "layout(location = 0) in vec3 a_pos;\n"
        "uniform mediump mat4 u_mvp;\n"
        "out lowp vec2 v_uv;\n"
        "void main() { v_uv = a_pos.xy; gl_Position = u_mvp * vec4(a_pos, 1.0); }\n";
    const std::string gl33_vert =
        nemc::thunk::TranslateGlslEsToDesktop330(es3_vert, nemc::thunk::kGlVertexShader);
    EXPECT(gl33_vert.find("#version 330 core") != std::string::npos);
    EXPECT(gl33_vert.find("#version 300 es") == std::string::npos);
    EXPECT(gl33_vert.find("precision ") == std::string::npos);
    EXPECT(gl33_vert.find("layout(location = 0)") != std::string::npos);

    const std::string es1_frag =
        "#version 100\n"
        "precision mediump float;\n"
        "varying vec2 v_uv;\n"
        "uniform sampler2D s_tex;\n"
        "void main() { gl_FragColor = texture2D(s_tex, v_uv); }\n";
    const std::string gl33_frag =
        nemc::thunk::TranslateGlslEsToDesktop330(es1_frag, nemc::thunk::kGlFragmentShader);
    EXPECT(gl33_frag.find("#version 330 core") != std::string::npos);
    EXPECT(gl33_frag.find("in vec2 v_uv;") != std::string::npos);
    EXPECT(gl33_frag.find("texture(") != std::string::npos);

    const std::string desktop_src =
        "#version 330 core\n"
        "out vec4 o_col;\n"
        "void main() { o_col = vec4(1.0); }\n";
    EXPECT(nemc::thunk::TranslateGlslEsToDesktop330(desktop_src, nemc::thunk::kGlFragmentShader) == desktop_src);
}

void TestHeadlessUniformReflectionAndBmpCapture() {
    auto gfx = nemc::thunk::CreateHeadlessGraphicsBackend(64, 32);
    const std::uint64_t dpy = gfx->EglGetDisplay(0);
    std::int32_t maj = 0, min = 0;
    EXPECT(gfx->EglInitialize(dpy, &maj, &min));
    const std::uint64_t surf = gfx->EglCreateWindowSurface(dpy, 1, 1);
    const std::uint64_t ctx = gfx->EglCreateContext(dpy, 1, 0, nullptr);
    EXPECT(gfx->EglMakeCurrent(dpy, surf, surf, ctx));

    const std::uint32_t vs = gfx->GlCreateShader(nemc::thunk::kGlVertexShader);
    const std::uint32_t fs = gfx->GlCreateShader(nemc::thunk::kGlFragmentShader);
    gfx->GlShaderSource(vs,
        "#version 300 es\n"
        "uniform mat4 u_mvp;\n"
        "in vec3 a_pos;\n"
        "void main() { gl_Position = u_mvp * vec4(a_pos, 1.0); }\n");
    gfx->GlShaderSource(fs,
        "#version 300 es\n"
        "precision mediump float;\n"
        "uniform vec4 u_tint;\n"
        "uniform sampler2D s_tex;\n"
        "out vec4 o_col;\n"
        "void main() { o_col = u_tint * texture(s_tex, vec2(0.0)); }\n");
    gfx->GlCompileShader(vs);
    gfx->GlCompileShader(fs);

    const std::uint32_t prg = gfx->GlCreateProgram();
    gfx->GlAttachShader(prg, vs);
    gfx->GlAttachShader(prg, fs);
    gfx->GlLinkProgram(prg);

    std::int32_t active_uniforms = 0;
    gfx->GlGetProgramiv(prg, 0x8B86U /* GL_ACTIVE_UNIFORMS */, &active_uniforms);
    EXPECT(active_uniforms >= 3);

    std::set<std::string> names;
    for (std::int32_t i = 0; i < active_uniforms; ++i) {
        char name_buf[64]{};
        std::int32_t len = 0, size = 0;
        std::uint32_t type = 0;
        gfx->GlGetActiveUniform(prg, static_cast<std::uint32_t>(i), sizeof(name_buf), &len, &size, &type, name_buf);
        if (len > 0) names.insert(std::string(name_buf, static_cast<std::size_t>(len)));
    }
    EXPECT(names.count("u_mvp") == 1 && names.count("u_tint") == 1 && names.count("s_tex") == 1);

    // HeadlessGLES3 has no rasterizer and must honestly report no captured framebuffer.
    std::uint32_t fb_w = 0, fb_h = 0;
    std::vector<std::uint8_t> rgba;
    EXPECT(!gfx->ReadFramebufferRgba(fb_w, fb_h, rgba));

    // Verify BMP24 encoder, BGR byte layout, non-black ratio, and distinct color count.
    constexpr std::uint32_t kW = 64, kH = 32;
    std::vector<std::uint8_t> synth(static_cast<std::size_t>(kW) * kH * 4ULL, 0U);
    for (std::uint32_t y = 0; y < kH; ++y) {
        for (std::uint32_t x = 0; x < kW; ++x) {
            const std::size_t idx = (static_cast<std::size_t>(y) * kW + x) * 4ULL;
            if (x < kW / 2) {
                synth[idx + 0] = static_cast<std::uint8_t>(64 + (x % 4) * 32);
                synth[idx + 1] = 128;
                synth[idx + 2] = 200;
                synth[idx + 3] = 255;
            } else {
                synth[idx + 3] = 255; // Pure black half (R=G=B=0)
            }
        }
    }

    const auto tmp_bmp = std::filesystem::temp_directory_path() / "nemc_test_m6_capture.bmp";
    struct Cleanup {
        std::filesystem::path p;
        ~Cleanup() { std::error_code ec; std::filesystem::remove(p, ec); }
    } cleanup{tmp_bmp};

    auto save_res = nemc::runtime::SaveRgbaToBmp24(tmp_bmp, kW, kH, synth);
    EXPECT(save_res.ok());
    EXPECT(save_res.value().non_black_ratio > 0.49 && save_res.value().non_black_ratio < 0.51);
    EXPECT(save_res.value().distinct_colors == 5); // 4 colored stripes + black

    std::ifstream ifs(tmp_bmp, std::ios::binary);
    EXPECT(ifs.good());
    char sig[2]{};
    ifs.read(sig, 2);
    EXPECT(sig[0] == 'B' && sig[1] == 'M');
    EXPECT(std::filesystem::file_size(tmp_bmp) == 54ULL + static_cast<std::uint64_t>(kW) * 3ULL * kH);
}

} // namespace

void RunM6LiveTests() {
    TestLockFreeArenaBoundsAndDirectFastmem();
    TestGlslEsToDesktop330Translation();
    TestHeadlessUniformReflectionAndBmpCapture();
}
