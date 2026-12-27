// SPDX-License-Identifier: Apache-2.0
// Core unit tests covering Fastmem W^X, ELF64 linking, FakeJVM, ApkAssetStore, and EGL/GLESv2.
// Uses synthetic in-memory fixtures and cleans up temporary test archives automatically.
#include "test_fixtures.hpp"
#include "test_harness.hpp"
#include "nemc/byob/apk_asset_store.hpp"
#include "nemc/byob/apk_extractor.hpp"
#include "nemc/elf/elf64.hpp"
#include "nemc/elf/linker.hpp"
#include "nemc/jit/cpu_backend.hpp"
#include "nemc/jni/fake_jvm.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/android_ndk_shim.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/graphics_backend.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>

namespace {

void TestFastmemWxAnd47Bit() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    EXPECT(arena.base() != 0);
    EXPECT((arena.base() + arena.reserved_size()) <= (1ULL << 47));
    EXPECT(!arena.Contains(arena.base(), std::numeric_limits<std::uint64_t>::max()));

    auto bad = arena.AllocateRegion(0x4000, 0x4000, nemc::mem::Prot::RW | nemc::mem::Prot::Exec);
    EXPECT(!bad.ok());

    auto reg = arena.AllocateRegion(0x4000, 0x10000, nemc::mem::Prot::RW);
    EXPECT(reg.ok());
    EXPECT((reg.value() & 0xFFFFULL) == 0);
    EXPECT(arena.IsCommitted(reg.value(), 0x4000));
    EXPECT(arena.IsWritable(reg.value(), 0x4000));
    auto* p = arena.HostPtr(reg.value());
    EXPECT(p != nullptr);
    p[0] = 0xAB;
    EXPECT(arena.Protect(reg.value(), 0x4000, nemc::mem::Prot::RX).ok());
    EXPECT(arena.IsCommitted(reg.value(), 0x4000));
    EXPECT(!arena.IsWritable(reg.value(), 0x4000));
    EXPECT(p[0] == 0xAB);
}

void TestLinkerThunkAndFakeJvm() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(128ULL * 1024 * 1024).ok());

    auto graphics = nemc::thunk::CreateHeadlessGraphicsBackend(1920, 1080);
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    nemc::thunk::RegisterAndroidAndGraphicsShims(thunks, nemc::thunk::AndroidShimConfig{
        .extracted_assets_dir = {},
        .asset_provider = nullptr,
        .graphics_backend = graphics.get(),
        .window_width = 1920,
        .window_height = 1080,
    });

    auto tls = nemc::thunk::AllocateBionicTls(arena);
    EXPECT(tls.ok());
    std::uint64_t canary = 0;
    std::memcpy(&canary, arena.HostPtr(tls.value().tpidr_el0 + 0x28), 8);
    EXPECT(canary == tls.value().stack_guard && canary != 0);

    nemc::jni::FakeJvm jvm(arena, thunks);
    EXPECT(jvm.Initialize().ok());
    EXPECT(jvm.java_vm_ptr() != 0 && jvm.jni_env_ptr() != 0);

    auto img = nemc::elf::ParseElf64("synthetic.so", nemc::test_fixtures::BuildSyntheticArm64Elf());
    EXPECT(img.ok());
    EXPECT(img.value().pass_16kb_align);

    nemc::elf::Linker linker(arena, thunks);
    auto mod = linker.LoadImage(img.value());
    EXPECT(mod.ok());
    EXPECT(mod.value().jni_onload_addr == mod.value().load_bias + 0x4000);
    EXPECT(mod.value().relocations_applied == 2);
    EXPECT(mod.value().thunked_symbols == 1);
    EXPECT(mod.value().unresolved_strong_symbols.empty());

    EXPECT(thunks.Seal().ok());
    EXPECT(thunks.is_sealed());

    std::uint64_t plt_val = 0;
    std::memcpy(&plt_val, arena.HostPtr(mod.value().load_bias + 0x5008), 8);
    EXPECT(plt_val == thunks.FindStubAddr("ANativeWindow_getWidth"));

    auto cpu = nemc::jit::CreateCpuBackend({});
    EXPECT(cpu->Initialize(arena, thunks, {}).ok());
    auto stack = arena.AllocateRegion(0x10000, nemc::kPageSize64K, nemc::mem::Prot::RW);
    EXPECT(stack.ok());
    const nemc::GuestAddr stack_top = nemc::AlignDown(stack.value() + 0x10000 - 64, 16);
    auto width_res = cpu->CallGuestFunction(plt_val, stack_top, tls.value().tpidr_el0);
    EXPECT(width_res.ok() && width_res.value() == 1920);
}

void TestCrc32AndApkAssetManager() {
    const char* s = "123456789";
    const auto crc = nemc::byob::ApkExtractor::ComputeCrc32(reinterpret_cast<const std::uint8_t*>(s), 9);
    EXPECT(crc == 0xCBF43926U);

    const auto tmp_zip = std::filesystem::temp_directory_path() / "nemc_test_assets_m2.zip";
    struct Cleanup {
        std::filesystem::path p;
        ~Cleanup() { std::error_code ec; std::filesystem::remove(p, ec); }
    } cleanup{tmp_zip};

    const auto zip_bytes = nemc::test_fixtures::BuildSyntheticStoredZip({
        {"assets/hello.txt", "HelloNEMC!"},
        {"assets/sub/config.json", "{\"ok\":true}"},
    });
    {
        std::ofstream ofs(tmp_zip, std::ios::binary);
        ofs.write(reinterpret_cast<const char*>(zip_bytes.data()), static_cast<std::streamsize>(zip_bytes.size()));
    }

    nemc::byob::ApkAssetStore store;
    EXPECT(store.Open(tmp_zip).ok());
    EXPECT(store.HasAsset("hello.txt"));
    EXPECT(store.GetAssetSize("hello.txt").value_or(0) == 10);
    auto read_res = store.ReadAsset("sub/config.json");
    EXPECT(read_res.ok() && std::string(read_res.value().begin(), read_res.value().end()) == "{\"ok\":true}");

    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterAndroidAndGraphicsShims(thunks, nemc::thunk::AndroidShimConfig{
        .asset_provider = &store,
    });
    auto buf_reg = arena.AllocateRegion(0x4000, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(buf_reg.ok());
    const nemc::GuestAddr path_va = buf_reg.value();
    const nemc::GuestAddr out_va = buf_reg.value() + 0x100;
    std::memcpy(arena.HostPtr(path_va), "hello.txt", 10);

    auto call_thunk = [&](const char* name, std::uint64_t x0, std::uint64_t x1 = 0, std::uint64_t x2 = 0) {
        const auto id = thunks.FindThunkId(name);
        EXPECT(id != 0);
        nemc::thunk::GuestCpuState st{};
        st.x[0] = x0; st.x[1] = x1; st.x[2] = x2;
        EXPECT(thunks.Dispatch(id, st));
        return st.x[0];
    };

    const std::uint64_t asset = call_thunk("AAssetManager_open", 0x1000, path_va, 0);
    EXPECT(asset != 0);
    EXPECT(call_thunk("AAsset_getLength", asset) == 10);
    EXPECT(call_thunk("AAsset_read", asset, out_va, 10) == 10);
    EXPECT(std::memcmp(arena.HostPtr(out_va), "HelloNEMC!", 10) == 0);
    (void)call_thunk("AAsset_close", asset);
}

void TestStatefulGraphicsBackend() {
    auto gfx = nemc::thunk::CreateHeadlessGraphicsBackend(1280, 720);
    const std::uint64_t dpy = gfx->EglGetDisplay(0);
    EXPECT(dpy != 0);
    std::int32_t maj = 0, min = 0;
    EXPECT(gfx->EglInitialize(dpy, &maj, &min) && maj >= 1);
    const std::uint64_t ctx = gfx->EglCreateContext(dpy, 1, 0, nullptr);
    const std::uint64_t surf = gfx->EglCreateWindowSurface(dpy, 1, 1);
    EXPECT(ctx != 0 && surf != 0);
    EXPECT(gfx->EglMakeCurrent(dpy, surf, surf, ctx));
    EXPECT(gfx->EglGetCurrentContext() == ctx);
    EXPECT(gfx->GlGetString(0x1F02U) != nullptr);
    const std::uint32_t sh = gfx->GlCreateShader(0x8B31U);
    const std::uint32_t prg = gfx->GlCreateProgram();
    EXPECT(sh != 0 && prg != 0 && gfx->GlIsShader(sh) && gfx->GlIsProgram(prg));
    gfx->GlAttachShader(prg, sh);
    gfx->GlLinkProgram(prg);
    gfx->GlUseProgram(prg);
    std::uint32_t vbo = 0;
    gfx->GlGenObjects(nemc::thunk::GlObjectKind::Buffer, 1, &vbo);
    EXPECT(vbo != 0);
    gfx->GlDrawArrays(0x0004U, 0, 3);
    EXPECT(gfx->EglSwapBuffers(dpy, surf));
    const auto stats = gfx->Stats();
    EXPECT(stats.egl_init_calls == 1 && stats.egl_swap_buffers_calls == 1 && stats.gl_draw_calls == 1);
}

} // namespace

int main() {
    try {
        TestFastmemWxAnd47Bit();
        TestLinkerThunkAndFakeJvm();
        TestCrc32AndApkAssetManager();
        TestStatefulGraphicsBackend();
        RunM2LiveArm64Tests();
        RunM3LiveTests();
        RunM4LiveTests();
        RunM5LiveTests();
        RunM6LiveTests();
        RunM7LiveTests();
        RunM8LiveTests();
        RunM9LiveTests();
        RunM10LiveTests();
        RunM11LiveTests();
        RunM11LobbyTests();
        RunM11IoZlibTests();
        RunM12Tier1Tests();
        RunM12Tier2Tests();
        RunM13StorageTests();
        RunM13FontTests();
        RunM13LobbyStabilityTests();
        RunM13InputWorldTests();
        RunM13CliTests();
        RunImeTextboxTests();
        RunNetBionicTests();
        RunUxInputCliTests();
        RunServerJitTests();
        RunModMountTests();
        RunAudioAAudioTests();
        RunArm64LseAtomicsTests();
#ifdef NEMC_HAS_DYNARMIC
        std::cout << "[PASS] All NEMC-Dev-Runner core + live Dynarmic ARM64 JIT tests passed!\n";
#else
        std::cout << "[PASS] All NEMC-Dev-Runner core unit tests passed!\n";
#endif
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "[FAIL] " << e.what() << "\n";
        return 1;
    }
}
