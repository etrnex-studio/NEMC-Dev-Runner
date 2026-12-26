// SPDX-License-Identifier: Apache-2.0
// Milestone-4 tests for ELF address symbolizer, GLES3 thunk roundtrip, input dispatch, and JNI.
// Covers symbolized Guest fault diagnostics, AGDK GameActivity input ABI, and getLogoStep fix.
#include "test_fixtures.hpp"
#include "test_harness.hpp"
#include "nemc/common/input_event.hpp"
#include "nemc/common/symbolizer.hpp"
#include "nemc/elf/elf64.hpp"
#include "nemc/elf/linker.hpp"
#include "nemc/jit/cpu_backend.hpp"
#include "nemc/jni/fake_jvm.hpp"
#include "nemc/jni/main_activity_bridge.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/android_ndk_shim.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/graphics_backend.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <array>
#include <bit>
#include <cstring>
#include <string>
#include <vector>

namespace {

nemc::thunk::GuestCpuState InvokeThunkByName(nemc::mem::FastmemArena& arena,
                                             nemc::thunk::ThunkTable& thunks,
                                             const char* sym,
                                             std::uint64_t x0 = 0,
                                             std::uint64_t x1 = 0,
                                             std::uint64_t x2 = 0,
                                             std::uint64_t x3 = 0,
                                             std::uint64_t x4 = 0,
                                             std::uint64_t x5 = 0,
                                             std::uint64_t x6 = 0,
                                             std::uint64_t x7 = 0,
                                             nemc::GuestAddr sp = 0) {
    (void)arena;
    const auto id = thunks.FindThunkId(sym);
    EXPECT(id != 0);
    nemc::thunk::GuestCpuState st{};
    st.x[0] = x0; st.x[1] = x1; st.x[2] = x2; st.x[3] = x3;
    st.x[4] = x4; st.x[5] = x5; st.x[6] = x6; st.x[7] = x7;
    st.sp = sp;
    EXPECT(thunks.Dispatch(id, st));
    return st;
}

nemc::thunk::GuestCpuState InvokeJniSlot(nemc::mem::FastmemArena& arena,
                                         nemc::thunk::ThunkTable& thunks,
                                         nemc::GuestAddr jni_env_ptr,
                                         std::size_t slot_idx,
                                         std::uint64_t a1 = 0,
                                         std::uint64_t a2 = 0,
                                         std::uint64_t a3 = 0) {
    nemc::GuestAddr vtable_va = 0;
    EXPECT(arena.ReadBytes(jni_env_ptr, &vtable_va, 8));
    nemc::GuestAddr fn_va = 0;
    EXPECT(arena.ReadBytes(vtable_va + slot_idx * 8ULL, &fn_va, 8));
    std::uint32_t insn = 0;
    EXPECT(arena.ReadBytes(fn_va, &insn, 4));
    const auto id = DecodeStubThunkId(insn);
    nemc::thunk::GuestCpuState st{};
    st.x[0] = jni_env_ptr;
    st.x[1] = a1;
    st.x[2] = a2;
    st.x[3] = a3;
    EXPECT(thunks.Dispatch(id, st));
    return st;
}

void TestElfSymbolizerAndFaultDiagnostics() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(128ULL * 1024 * 1024).ok());

    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    nemc::thunk::RegisterAndroidAndGraphicsShims(thunks, nemc::thunk::AndroidShimConfig{});

    auto img = nemc::elf::ParseElf64("synthetic.so", nemc::test_fixtures::BuildSyntheticArm64Elf());
    EXPECT(img.ok());

    nemc::elf::Linker linker(arena, thunks);
    auto mod = linker.LoadImage(img.value());
    EXPECT(mod.ok());
    EXPECT(thunks.Seal().ok());

    const auto exact = linker.ResolveAddressSymbol(mod.value().jni_onload_addr);
    EXPECT(exact.found);
    EXPECT(exact.module_name == "synthetic.so");
    EXPECT(exact.rva == 0x4000ULL);
    EXPECT(exact.symbol_name == "JNI_OnLoad");
    EXPECT(exact.symbol_offset == 0ULL);

    const auto offset = linker.ResolveAddressSymbol(mod.value().jni_onload_addr + 8ULL);
    EXPECT(offset.found && offset.symbol_name == "JNI_OnLoad" && offset.symbol_offset == 8ULL);

    const nemc::GuestAddr stub_va = thunks.FindStubAddr("ANativeWindow_getWidth");
    const auto thunk_sym = linker.ResolveAddressSymbol(stub_va);
    EXPECT(thunk_sym.found && thunk_sym.symbol_name == "ANativeWindow_getWidth");

    const std::string formatted = nemc::FormatResolvedSymbol(mod.value().jni_onload_addr + 8ULL, offset);
    EXPECT(formatted.find("synthetic.so+0x4008") != std::string::npos);
    EXPECT(formatted.find("JNI_OnLoad+0x8") != std::string::npos);

#ifdef NEMC_HAS_DYNARMIC
    // Overwrite a fresh RX page inside a second synthetic module or run a fault against linker symbolizer.
    auto code_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(code_reg.ok());
    const std::array<std::uint32_t, 3> fault_code = {
        0xD2800000U, // movz x0, #0
        0xF9400C01U, // ldr x1, [x0, #0x18] -> controlled invalid read at VA=0x18
        0xD65F03C0U, // ret
    };
    EXPECT(arena.WriteBytes(code_reg.value(), fault_code.data(), sizeof(fault_code)));
    EXPECT(arena.Protect(code_reg.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());

    auto stack = arena.AllocateRegion(0x10000, nemc::kPageSize64K, nemc::mem::Prot::RW);
    auto tls = nemc::thunk::AllocateBionicTls(arena, nemc::kVirtualGuestTid);
    EXPECT(stack.ok() && tls.ok());

    nemc::jit::CpuBackendConfig cfg{};
    cfg.code_cache_bytes = 16ULL * 1024 * 1024;
    auto cpu = nemc::jit::CreateCpuBackend(cfg);
    EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
    cpu->SetAddressSymbolizer(&linker);

    const nemc::GuestAddr stack_top = nemc::AlignDown(stack.value() + 0x10000 - 64, 16);
    auto res = cpu->CallGuestFunction(code_reg.value(), stack_top, tls.value().tpidr_el0, 0x11, 0x22);
    EXPECT(!res.ok());
    EXPECT(res.error().find("VA=0x18") != std::string::npos);
    EXPECT(res.error().find("X0=0x") != std::string::npos);
    EXPECT(res.error().find("LR=0x") != std::string::npos);
    EXPECT(res.error().find("SP=0x") != std::string::npos);
#endif
}

void TestGles3FullPipelineThunks() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());

    auto gfx = nemc::thunk::CreateHeadlessGraphicsBackend(1280, 720);
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterAndroidAndGraphicsShims(thunks, nemc::thunk::AndroidShimConfig{
        .graphics_backend = gfx.get(),
        .window_width = 1280,
        .window_height = 720,
    });
    EXPECT(thunks.Seal().ok());

    auto scratch = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(scratch.ok());
    const nemc::GuestAddr base = scratch.value();

    const char* vs_src = "#version 300 es\nvoid main(){gl_Position=vec4(0.0);}\n";
    const nemc::GuestAddr src_va = base + 0x100;
    const nemc::GuestAddr ptr_arr_va = base + 0x200;
    const nemc::GuestAddr out_va = base + 0x240;
    const nemc::GuestAddr name_va = base + 0x280;
    const nemc::GuestAddr data_va = base + 0x300;
    const nemc::GuestAddr sp_va = base + 0x1000;
    EXPECT(arena.WriteBytes(src_va, vs_src, std::strlen(vs_src) + 1));
    EXPECT(arena.WriteBytes(ptr_arr_va, &src_va, 8));
    EXPECT(arena.WriteBytes(name_va, "u_mvp", 6));

    // Shader compile & program link roundtrip.
    const std::uint64_t sh = InvokeThunkByName(arena, thunks, "glCreateShader", 0x8B31U).x[0];
    EXPECT(sh != 0);
    (void)InvokeThunkByName(arena, thunks, "glShaderSource", sh, 1, ptr_arr_va, 0);
    (void)InvokeThunkByName(arena, thunks, "glCompileShader", sh);
    (void)InvokeThunkByName(arena, thunks, "glGetShaderiv", sh, 0x8B81U, out_va);
    std::int32_t compile_ok = 0;
    EXPECT(arena.ReadBytes(out_va, &compile_ok, 4) && compile_ok == 1);

    const std::uint64_t prg = InvokeThunkByName(arena, thunks, "glCreateProgram").x[0];
    EXPECT(prg != 0);
    (void)InvokeThunkByName(arena, thunks, "glAttachShader", prg, sh);
    (void)InvokeThunkByName(arena, thunks, "glLinkProgram", prg);
    (void)InvokeThunkByName(arena, thunks, "glGetProgramiv", prg, 0x8B82U, out_va);
    std::int32_t link_ok = 0;
    EXPECT(arena.ReadBytes(out_va, &link_ok, 4) && link_ok == 1);

    (void)InvokeThunkByName(arena, thunks, "glUseProgram", prg);
    const auto uloc = static_cast<std::int32_t>(
        InvokeThunkByName(arena, thunks, "glGetUniformLocation", prg, name_va).x[0]);
    EXPECT(uloc >= 0);
    (void)InvokeThunkByName(arena, thunks, "glUniform1i", static_cast<std::uint64_t>(uloc), 1);

    // Buffer, Texture, VAO & Draw roundtrip.
    (void)InvokeThunkByName(arena, thunks, "glGenBuffers", 1, out_va);
    std::uint32_t vbo = 0;
    EXPECT(arena.ReadBytes(out_va, &vbo, 4) && vbo != 0);
    (void)InvokeThunkByName(arena, thunks, "glBindBuffer", 0x8892U, vbo);
    (void)InvokeThunkByName(arena, thunks, "glBufferData", 0x8892U, 64, data_va, 0x88E4U);

    (void)InvokeThunkByName(arena, thunks, "glGenTextures", 1, out_va);
    std::uint32_t tex = 0;
    EXPECT(arena.ReadBytes(out_va, &tex, 4) && tex != 0);
    (void)InvokeThunkByName(arena, thunks, "glBindTexture", 0x0DE1U, tex);
    EXPECT(arena.WriteBytes(sp_va, &data_va, 8)); // 9th arg (pixels) on AAPCS64 stack
    (void)InvokeThunkByName(arena, thunks, "glTexImage2D",
                            0x0DE1U, 0, 0x1908U, 4, 4, 0, 0x1908U, 0x1401U, sp_va);

    (void)InvokeThunkByName(arena, thunks, "glGenVertexArrays", 1, out_va);
    std::uint32_t vao = 0;
    EXPECT(arena.ReadBytes(out_va, &vao, 4) && vao != 0);
    (void)InvokeThunkByName(arena, thunks, "glBindVertexArray", vao);

    (void)InvokeThunkByName(arena, thunks, "glDrawArrays", 0x0004U, 0, 3);
    (void)InvokeThunkByName(arena, thunks, "glDrawElements", 0x0004U, 6, 0x1403U, 0);

    const auto stats = gfx->Stats();
    EXPECT(stats.shaders_created >= 1 && stats.shaders_compiled >= 1);
    EXPECT(stats.programs_created >= 1 && stats.programs_linked >= 1);
    EXPECT(stats.buffers_generated >= 1 && stats.buffer_uploads >= 1 && stats.buffer_bytes_uploaded >= 64);
    EXPECT(stats.textures_generated >= 1 && stats.texture_uploads >= 1);
    EXPECT(stats.vaos_generated >= 1 && stats.uniform_updates >= 1 && stats.gl_draw_calls >= 2);
}

void TestDesktopInputDispatchAndLogoStepRegression() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());

    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::jni::FakeJvm jvm(arena, thunks);
    EXPECT(jvm.Initialize(nemc::jni::FakeJvmConfig{.window_width = 1280, .window_height = 720}).ok());
    EXPECT(thunks.Seal().ok());

    auto str_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(str_reg.ok());
    const nemc::GuestAddr env = jvm.jni_env_ptr();
    const std::uint64_t act = jvm.CreateMainActivity();

    auto call_prim = [&](std::uint64_t obj, const char* name, const char* sig) -> nemc::thunk::GuestCpuState {
        const nemc::GuestAddr nva = str_reg.value();
        const nemc::GuestAddr sva = str_reg.value() + 0x100;
        EXPECT(arena.WriteBytes(nva, name, std::strlen(name) + 1));
        EXPECT(arena.WriteBytes(sva, sig, std::strlen(sig) + 1));
        const std::uint64_t cls = InvokeJniSlot(arena, thunks, env, 31, obj).x[0];
        const std::uint64_t mid = InvokeJniSlot(arena, thunks, env, 33, cls, nva, sva).x[0];
        EXPECT(mid != 0);
        return InvokeJniSlot(arena, thunks, env, 49, obj, mid); // CallIntMethod
    };

    // Regression test for M3 VA=0x18 upstream root cause: MainActivity.getLogoStep()I must be non-zero
    // so android_main proceeds to MinecraftGame::init instead of stalling until APP_CMD_TERM_WINDOW.
    EXPECT(call_prim(act, "getLogoStep", "()I").x[0] == 3ULL);
    EXPECT(call_prim(act, "isAppStateActive", "()Z").x[0] == 1ULL);
    EXPECT(call_prim(act, "getScreenWidth", "()I").x[0] == 1280ULL);
    EXPECT(call_prim(act, "getScreenHeight", "()I").x[0] == 720ULL);
    EXPECT(call_prim(act, "getDisplayWidth", "()I").x[0] == 1280ULL);
    EXPECT(call_prim(act, "getDisplayHeight", "()I").x[0] == 720ULL);
    EXPECT(call_prim(act, "getNumCores", "()I").x[0] >= 4ULL);
    EXPECT(call_prim(act, "getFreeMemory", "()J").x[0] > 0ULL);
    EXPECT(call_prim(act, "hasWriteExternalStoragePermission", "()Z").x[0] == 1ULL);

    // DesktopInputEvent -> GameActivity bridge & MotionEvent/KeyEvent JNI getters.
    jvm.RecordNativeMethod("com/google/androidgamesdk/GameActivity", "onTouchEventNative",
                           "(JLandroid/view/MotionEvent;IIIIIJJIIIIIIFF)Z", 0x500010ULL);
    jvm.RecordNativeMethod("com/google/androidgamesdk/GameActivity", "onKeyDownNative",
                           "(JLandroid/view/KeyEvent;)Z", 0x500020ULL);
    jvm.RecordNativeMethod("com/google/androidgamesdk/GameActivity", "onKeyUpNative",
                           "(JLandroid/view/KeyEvent;)Z", 0x500030ULL);
    jvm.RecordNativeMethod("com/google/androidgamesdk/GameActivity", "onSurfaceChangedNative",
                           "(JLandroid/view/Surface;III)V", 0x500040ULL);

    nemc::jni::MainActivityBridge bridge(jvm);
    nemc::jni::GameActivitySession session{};
    session.activity_obj = act;
    session.surface_obj = jvm.CreateSurface();
    session.native_handle = 0xCAFE0001ULL;
    bridge.ResolveRegisteredNatives(session);
    EXPECT(session.on_touch_event_native == 0x500010ULL);
    EXPECT(session.on_key_down_native == 0x500020ULL);
    EXPECT(session.on_key_up_native == 0x500030ULL);

    nemc::DesktopInputEvent key_ev{};
    key_ev.kind = nemc::DesktopInputKind::KeyDown;
    key_ev.key_code = 51; // AKEYCODE_W
    key_ev.scan_code = 17;
    key_ev.meta_state = nemc::kAndroidMetaShiftOn;
    auto key_call = bridge.PrepareInputDispatch(session, key_ev);
    EXPECT(key_call.fn_ptr == 0x500020ULL && key_call.temp_jni_ref != 0);
    EXPECT(call_prim(key_call.temp_jni_ref, "getKeyCode", "()I").x[0] == 51ULL);
    EXPECT(call_prim(key_call.temp_jni_ref, "getScanCode", "()I").x[0] == 17ULL);
    EXPECT(call_prim(key_call.temp_jni_ref, "getMetaState", "()I").x[0] == nemc::kAndroidMetaShiftOn);
    jvm.DeleteLocalRef(key_call.temp_jni_ref);

    nemc::DesktopInputEvent touch_ev{};
    touch_ev.kind = nemc::DesktopInputKind::PointerDown;
    touch_ev.pointer_id = 0;
    touch_ev.x = 320.5f;
    touch_ev.y = 240.25f;
    touch_ev.button_mask = nemc::kPointerButtonPrimary;
    touch_ev.timestamp_ns = 123'000'000LL;
    auto touch_call = bridge.PrepareInputDispatch(session, touch_ev);
    EXPECT(touch_call.fn_ptr == 0x500010ULL && touch_call.stack_args.size() == 9);
    EXPECT(touch_call.x_args[3] == touch_call.temp_jni_ref);
    EXPECT(call_prim(touch_call.temp_jni_ref, "getX", "()F").GetS(0) == 320.5f);
    EXPECT(call_prim(touch_call.temp_jni_ref, "getY", "()F").GetS(0) == 240.25f);
    EXPECT(call_prim(touch_call.temp_jni_ref, "getButtonState", "()I").x[0] == nemc::kPointerButtonPrimary);
    jvm.DeleteLocalRef(touch_call.temp_jni_ref);

    nemc::DesktopInputEvent resize_ev{};
    resize_ev.kind = nemc::DesktopInputKind::WindowResize;
    resize_ev.width = 1600;
    resize_ev.height = 900;
    auto resize_call = bridge.PrepareInputDispatch(session, resize_ev);
    EXPECT(resize_call.fn_ptr == 0x500040ULL && resize_call.x_args[5] == 1600ULL && resize_call.x_args[6] == 900ULL);
}

} // namespace

void RunM4LiveTests() {
    TestElfSymbolizerAndFaultDiagnostics();
    TestGles3FullPipelineThunks();
    TestDesktopInputDispatchAndLogoStepRegression();
}
