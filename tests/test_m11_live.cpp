// SPDX-License-Identifier: Apache-2.0
// Tests M11 zero-trap native ARM64 Bionic/math/TLS/mutex/malloc fast-paths, SVC thunk dispatch,
// TouchEmulation/NativeKbMouse MotionEvent ABI (AAPCS64 va_list), and --ca-cert mounting.
#include "test_harness.hpp"
#include "nemc/common/input_event.hpp"
#include "nemc/common/mock_proxy_config.hpp"
#include "nemc/jit/cpu_backend.hpp"
#include "nemc/jni/fake_jvm.hpp"
#include "nemc/jni/main_activity_bridge.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>

namespace {

nemc::thunk::GuestCpuState CallJni(nemc::mem::FastmemArena& arena, nemc::thunk::ThunkTable& thunks,
                                   nemc::GuestAddr env, std::size_t slot, std::uint64_t a1 = 0,
                                   std::uint64_t a2 = 0, std::uint64_t a3 = 0, std::uint64_t a4 = 0) {
    nemc::GuestAddr vtable = 0, fn = 0;
    EXPECT(arena.ReadBytes(env, &vtable, 8) && arena.ReadBytes(vtable + slot * 8ULL, &fn, 8));
    std::uint32_t insn = 0;
    EXPECT(arena.ReadBytes(fn, &insn, 4));
    nemc::thunk::GuestCpuState st{};
    st.x[0] = env; st.x[1] = a1; st.x[2] = a2; st.x[3] = a3; st.x[4] = a4;
    EXPECT(thunks.Dispatch(DecodeStubThunkId(insn), st));
    return st;
}

void TestTouchEmulationAndVaListMotionEventAbi() {
    EXPECT(nemc::ParseInputMode("native").value() == nemc::InputMode::NativeKbMouse &&
           nemc::ParseInputMode("touch").value() == nemc::InputMode::TouchEmulation &&
           !nemc::ParseInputMode("gamepad").ok());

    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::jni::FakeJvm jvm(arena, thunks);
    EXPECT(jvm.Initialize(nemc::jni::FakeJvmConfig{.input_mode = nemc::InputMode::TouchEmulation}).ok());
    EXPECT(thunks.Seal().ok());

    auto scratch = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(scratch.ok());
    const nemc::GuestAddr env = jvm.jni_env_ptr();
    const std::uint64_t act = jvm.CreateMainActivity();
    const std::uint64_t act_cls = jvm.FindOrCreateClass("com/mojang/minecraftpe/MainActivity");
    const std::uint64_t me_cls = jvm.FindOrCreateClass("android/view/MotionEvent");

    auto mid = [&](std::uint64_t cls, const char* nm, const char* sig) {
        EXPECT(arena.WriteBytes(scratch.value(), nm, std::strlen(nm) + 1) &&
               arena.WriteBytes(scratch.value() + 64, sig, std::strlen(sig) + 1));
        return CallJni(arena, thunks, env, 33, cls, scratch.value(), scratch.value() + 64).x[0];
    };
    const auto hwkb_mid = mid(act_cls, "hasHardwareKeyboard", "()Z");
    const auto get_src = mid(me_cls, "getSource", "()I");
    const auto get_tool = mid(me_cls, "getToolType", "(I)I");
    const auto get_btn = mid(me_cls, "getButtonState", "()I");
    const auto get_abtn = mid(me_cls, "getActionButton", "()I");
    const auto get_down = mid(me_cls, "getDownTime", "()J");
    const auto get_axis = mid(me_cls, "getAxisValue", "(II)F");

    // In TouchEmulation, hasHardwareKeyboard() returns 0; in NativeKbMouse it returns 1.
    EXPECT(CallJni(arena, thunks, env, 37, act, hwkb_mid).x[0] == 0ULL);
    jvm.SetInputMode(nemc::InputMode::NativeKbMouse);
    EXPECT(CallJni(arena, thunks, env, 37, act, hwkb_mid).x[0] == 1ULL);
    jvm.SetInputMode(nemc::InputMode::TouchEmulation);

    // Helper invoking CallFloatMethodV (JNI slot 56) with a genuine AAPCS64 va_list in Guest memory.
    auto call_axis_va = [&](std::uint64_t me_ref, std::int32_t axis, std::int32_t ptr_idx) -> float {
        const nemc::GuestAddr gr_area = scratch.value() + 0x200;
        const nemc::GuestAddr va_list_va = scratch.value() + 0x300;
        const std::uint64_t regs[2] = {static_cast<std::uint64_t>(axis), static_cast<std::uint64_t>(ptr_idx)};
        EXPECT(arena.WriteBytes(gr_area, regs, sizeof(regs)));
        struct Aapcs64VaList {
            std::uint64_t stack = 0;
            std::uint64_t gr_top = 0;
            std::uint64_t vr_top = 0;
            std::int32_t gr_offs = 0;
            std::int32_t vr_offs = 0;
        } vl{0, gr_area + 16ULL, 0, -16, 0};
        EXPECT(arena.WriteBytes(va_list_va, &vl, sizeof(vl)));
        return CallJni(arena, thunks, env, 56, me_ref, get_axis, va_list_va).GetS(0);
    };

    nemc::jni::MainActivityBridge bridge(jvm);
    bridge.SetInputMode(nemc::InputMode::TouchEmulation);
    nemc::jni::GameActivitySession sess{};
    sess.activity_obj = act; sess.native_handle = 0x5555ULL; sess.on_touch_event_native = 0x7777ULL;

    // Hover move, scroll wheel, RMB press, and orphan PointerUp must be dropped in TouchEmulation.
    EXPECT(bridge.PrepareInputDispatch(sess, {.kind = nemc::DesktopInputKind::PointerMove, .x = 200.0f, .y = 300.0f}).fn_ptr == 0);
    EXPECT(bridge.PrepareInputDispatch(sess, {.kind = nemc::DesktopInputKind::PointerWheel, .wheel_y = 1.0f}).fn_ptr == 0);
    EXPECT(bridge.PrepareInputDispatch(sess, {.kind = nemc::DesktopInputKind::PointerDown, .button_mask = nemc::kPointerButtonSecondary, .action_button = nemc::kPointerButtonSecondary}).fn_ptr == 0);
    EXPECT(bridge.PrepareInputDispatch(sess, {.kind = nemc::DesktopInputKind::PointerUp, .action_button = nemc::kPointerButtonPrimary}).fn_ptr == 0);

    // Valid primary touch sequence: DOWN(0) -> MOVE(2) -> UP(1) with strict touchscreen fields.
    auto down = bridge.PrepareInputDispatch(sess, {
        .kind = nemc::DesktopInputKind::PointerDown, .timestamp_ns = 100'000'000LL,
        .x = 640.5f, .y = 360.25f, .button_mask = nemc::kPointerButtonPrimary,
        .action_button = nemc::kPointerButtonPrimary});
    EXPECT(down.fn_ptr == sess.on_touch_event_native && down.has_fp_args &&
           down.s_args[0] == 1.0f && down.s_args[1] == 1.0f &&
           down.x_args[7] == nemc::kAndroidSourceTouchscreen &&
           down.stack_args[0] == static_cast<std::uint64_t>(nemc::kAndroidMotionActionDown) &&
           down.stack_args[5] == 0ULL && down.stack_args[6] == 0ULL);
    EXPECT(CallJni(arena, thunks, env, 49, down.temp_jni_ref, get_src).x[0] == nemc::kAndroidSourceTouchscreen &&
           CallJni(arena, thunks, env, 49, down.temp_jni_ref, get_tool, 0ULL).x[0] == 1ULL &&
           CallJni(arena, thunks, env, 49, down.temp_jni_ref, get_btn).x[0] == 0ULL &&
           CallJni(arena, thunks, env, 49, down.temp_jni_ref, get_abtn).x[0] == 0ULL);
    EXPECT(std::fabs(call_axis_va(down.temp_jni_ref, 0, 0) - 640.5f) < 0.01f &&
           std::fabs(call_axis_va(down.temp_jni_ref, 1, 0) - 360.25f) < 0.01f &&
           std::fabs(call_axis_va(down.temp_jni_ref, 2, 0) - 1.0f) < 0.01f);
    jvm.DeleteLocalRef(down.temp_jni_ref);

    auto move = bridge.PrepareInputDispatch(sess, {
        .kind = nemc::DesktopInputKind::PointerMove, .timestamp_ns = 116'000'000LL,
        .x = 700.0f, .y = 390.0f, .button_mask = nemc::kPointerButtonPrimary});
    EXPECT(move.fn_ptr == sess.on_touch_event_native &&
           move.stack_args[0] == static_cast<std::uint64_t>(nemc::kAndroidMotionActionMove) &&
           move.stack_args[2] == 100ULL &&
           CallJni(arena, thunks, env, 52, move.temp_jni_ref, get_down).x[0] == 100ULL &&
           std::fabs(call_axis_va(move.temp_jni_ref, 0, 0) - 700.0f) < 0.01f &&
           std::fabs(call_axis_va(move.temp_jni_ref, 1, 0) - 390.0f) < 0.01f);
    jvm.DeleteLocalRef(move.temp_jni_ref);

    auto up = bridge.PrepareInputDispatch(sess, {
        .kind = nemc::DesktopInputKind::PointerUp, .timestamp_ns = 132'000'000LL,
        .x = 700.0f, .y = 390.0f, .button_mask = 0, .action_button = nemc::kPointerButtonPrimary});
    EXPECT(up.fn_ptr == sess.on_touch_event_native && !sess.touch_down_active &&
           up.stack_args[0] == static_cast<std::uint64_t>(nemc::kAndroidMotionActionUp) &&
           up.stack_args[5] == 0ULL && up.stack_args[6] == 0ULL &&
           CallJni(arena, thunks, env, 49, up.temp_jni_ref, get_src).x[0] == nemc::kAndroidSourceTouchscreen &&
           CallJni(arena, thunks, env, 49, up.temp_jni_ref, get_tool, 0ULL).x[0] == 1ULL);
    jvm.DeleteLocalRef(up.temp_jni_ref);

    // NativeKbMouse relative look via AAPCS64 va_list CallFloatMethodV.
    bridge.SetInputMode(nemc::InputMode::NativeKbMouse);
    auto rel = bridge.PrepareInputDispatch(sess, {
        .kind = nemc::DesktopInputKind::PointerMove, .dx = -18.5f, .dy = 7.25f, .is_relative = true});
    EXPECT(rel.fn_ptr == sess.on_touch_event_native && rel.x_args[7] == nemc::kAndroidSourceMouseRelative &&
           std::fabs(call_axis_va(rel.temp_jni_ref, 0, 0) + 18.5f) < 0.01f &&
           std::fabs(call_axis_va(rel.temp_jni_ref, 1, 0) - 7.25f) < 0.01f &&
           std::fabs(call_axis_va(rel.temp_jni_ref, 27, 0) + 18.5f) < 0.01f &&
           std::fabs(call_axis_va(rel.temp_jni_ref, 28, 0) - 7.25f) < 0.01f);
    jvm.DeleteLocalRef(rel.temp_jni_ref);
}

void TestMockCaCertSandboxMount() {
    const auto pem_path = std::filesystem::temp_directory_path() / "nemc_test_m11_ca.pem";
    struct Cleanup {
        std::filesystem::path p;
        ~Cleanup() { std::error_code ec; std::filesystem::remove(p, ec); }
    } cleanup{pem_path};
    const std::string pem_body = "-----BEGIN CERTIFICATE-----\nTUVNQzExVEVTVC1DQQ==\n-----END CERTIFICATE-----\n";
    { std::ofstream ofs(pem_path, std::ios::binary); ofs << pem_body; }

    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    nemc::thunk::SetBionicMockCaCertPath(thunks, pem_path);
    EXPECT(thunks.Seal().ok());

    auto buf = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(buf.ok());
    const char* env_key = "SSL_CERT_FILE";
    EXPECT(arena.WriteBytes(buf.value(), env_key, std::strlen(env_key) + 1));
    nemc::thunk::GuestCpuState st{};
    st.x[0] = buf.value();
    EXPECT(thunks.Dispatch(thunks.FindThunkId("getenv"), st) && st.x[0] != 0);
    const std::string cert_guest_path = arena.ReadCString(st.x[0], 256);
    EXPECT(cert_guest_path == "/system/etc/security/cacerts/nemc-mock-ca.pem");

    // Verify Guest open() + read() reads the virtual mounted CA PEM.
    nemc::thunk::GuestCpuState open_st{};
    open_st.x[0] = st.x[0]; open_st.x[1] = 0; // O_RDONLY
    EXPECT(thunks.Dispatch(thunks.FindThunkId("open"), open_st));
    const auto fd = static_cast<std::int64_t>(open_st.x[0]);
    EXPECT(fd >= 3);
    nemc::thunk::GuestCpuState rd_st{};
    rd_st.x[0] = static_cast<std::uint64_t>(fd); rd_st.x[1] = buf.value() + 0x200; rd_st.x[2] = 256;
    EXPECT(thunks.Dispatch(thunks.FindThunkId("read"), rd_st));
    EXPECT(rd_st.x[0] == pem_body.size());
    std::string read_back(pem_body.size(), '\0');
    EXPECT(arena.ReadBytes(buf.value() + 0x200, read_back.data(), read_back.size()) && read_back == pem_body);
    nemc::thunk::GuestCpuState cl_st{}; cl_st.x[0] = static_cast<std::uint64_t>(fd);
    EXPECT(thunks.Dispatch(thunks.FindThunkId("close"), cl_st));
}

#ifdef NEMC_HAS_DYNARMIC
void TestLiveZeroTrapArm64FastPaths() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(256ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.InlineSymbolCount() >= 25U);
    EXPECT(thunks.Seal().ok());

    auto cpu = nemc::jit::CreateCpuBackend({});
    nemc::jit::CpuBackendConfig cfg{};
    cfg.enable_fastmem = true;
    cfg.enable_fastmem_exclusive_access = true;
    EXPECT(cpu->Initialize(arena, thunks, cfg).ok());

    auto stack = arena.AllocateRegion(0x20000, nemc::kPageSize64K, nemc::mem::Prot::RW);
    auto scratch = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    auto tls = nemc::thunk::AllocateBionicTls(arena, 4242ULL);
    EXPECT(stack.ok() && scratch.ok() && tls.ok());
    const nemc::GuestAddr sp = nemc::AlignDown(stack.value() + 0x1F000ULL, 16ULL);
    const nemc::GuestAddr tp = tls.value().tpidr_el0;

    auto call0 = [&](const char* sym, std::uint64_t x0 = 0, std::uint64_t x1 = 0, std::uint64_t x2 = 0) {
        const nemc::GuestAddr fn = thunks.FindStubAddr(sym);
        EXPECT(fn != 0);
        auto r = cpu->CallGuestFunction(fn, sp, tp, x0, x1, x2);
        EXPECT(r.ok());
        return r.value();
    };

    // 1. Memory & string inline zero-trap routines (thunk_calls == 0).
    const nemc::GuestAddr a = scratch.value() + 0x100;
    const nemc::GuestAddr b = scratch.value() + 0x200;
    const std::string payload = "NEMC-M11-ZeroTrap-FastPath-Payload-0123456789ABCDEF!";
    EXPECT(arena.WriteBytes(a, payload.data(), payload.size() + 1));
    EXPECT(call0("memcpy", b, a, payload.size() + 1) == b && cpu->LastExecutionStats().thunk_calls == 0);
    EXPECT(call0("memcmp", a, b, payload.size() + 1) == 0 && cpu->LastExecutionStats().thunk_calls == 0);
    EXPECT(call0("strlen", b) == payload.size() && cpu->LastExecutionStats().thunk_calls == 0);
    EXPECT(call0("strnlen", b, 16) == 16 && cpu->LastExecutionStats().thunk_calls == 0);
    EXPECT(call0("strcmp", a, b) == 0 && cpu->LastExecutionStats().thunk_calls == 0);
    EXPECT(call0("strncmp", a, b, 10) == 0 && cpu->LastExecutionStats().thunk_calls == 0);
    EXPECT(call0("memchr", b, static_cast<std::uint64_t>('Z'), payload.size()) == b + 9 &&
           cpu->LastExecutionStats().thunk_calls == 0);
    EXPECT(call0("strchr", b, static_cast<std::uint64_t>('!')) == b + payload.size() - 1 &&
           cpu->LastExecutionStats().thunk_calls == 0);
    // Overlapping memmove (forward & backward).
    EXPECT(call0("memmove", b + 5, b, 20) == b + 5 && cpu->LastExecutionStats().thunk_calls == 0);
    char check_buf[24]{};
    EXPECT(arena.ReadBytes(b + 5, check_buf, 20) && std::memcmp(check_buf, payload.data(), 20) == 0);
    EXPECT(call0("memset", b, 0x5A, 64) == b && cpu->LastExecutionStats().thunk_calls == 0);
    EXPECT(arena.ReadBytes(b, check_buf, 8) && static_cast<unsigned char>(check_buf[7]) == 0x5A);
    EXPECT(call0("strcpy", b, a) == b && cpu->LastExecutionStats().thunk_calls == 0);
    EXPECT(arena.ReadCString(b, 128) == payload);

    // 2. TLS, guards & pthread_getspecific zero-trap fast-paths.
    EXPECT(call0("pthread_self") == tp && cpu->LastExecutionStats().thunk_calls == 0);
    EXPECT(call0("pthread_equal", tp, tp) == 1 && cpu->LastExecutionStats().thunk_calls == 0);
    EXPECT(call0("pthread_gettid_np", tp) == 4242ULL && cpu->LastExecutionStats().thunk_calls == 0);
    EXPECT(call0("__errno") == tp + nemc::thunk::kTlsSlotErrnoOffset && cpu->LastExecutionStats().thunk_calls == 0);
    const nemc::GuestAddr guard_va = scratch.value() + 0x400;
    const std::uint64_t initialized_guard = 1ULL;
    EXPECT(arena.WriteBytes(guard_va, &initialized_guard, 8));
    EXPECT(call0("__cxa_guard_acquire", guard_va) == 0 && cpu->LastExecutionStats().thunk_calls == 0);

    // 3. Uncontended atomic CAS pthread_mutex_lock / trylock / unlock + zero-waiter cond_broadcast.
    const nemc::GuestAddr mu_va = scratch.value() + 0x500;
    const nemc::GuestAddr cond_va = scratch.value() + 0x540;
    const nemc::GuestAddr ts_va = scratch.value() + 0x580;
    EXPECT(call0("pthread_mutex_lock", mu_va) == 0 && cpu->LastExecutionStats().thunk_calls == 0);
    EXPECT(call0("pthread_mutex_trylock", mu_va) == 16ULL && cpu->LastExecutionStats().thunk_calls == 0);
    EXPECT(call0("pthread_mutex_unlock", mu_va) == 0 && cpu->LastExecutionStats().thunk_calls == 0);
    EXPECT(call0("pthread_cond_broadcast", cond_va) == 0 && cpu->LastExecutionStats().thunk_calls == 0);
    EXPECT(call0("clock_gettime", 1ULL, ts_va) == 0 && cpu->LastExecutionStats().thunk_calls == 0);
    std::int64_t ts[2]{0, 0};
    EXPECT(arena.ReadBytes(ts_va, ts, sizeof(ts)) && (ts[0] > 0 || ts[1] > 0));

    // 4. Guest TLS small-bin malloc/posix_memalign/free fast-path (zero HLT/SVC traps on cached reuse).
    const nemc::GuestAddr p1 = call0("malloc", 64);
    EXPECT(p1 != 0 && (p1 & 15ULL) == 0);
    (void)call0("free", p1);
    EXPECT(cpu->LastExecutionStats().thunk_calls == 0);
    const nemc::GuestAddr out_ptr_va = scratch.value() + 0x5C0;
    EXPECT(call0("posix_memalign", out_ptr_va, 16ULL, 64ULL) == 0 && cpu->LastExecutionStats().thunk_calls == 0);
    nemc::GuestAddr p2 = 0;
    EXPECT(arena.ReadBytes(out_ptr_va, &p2, 8) && p2 == p1);
    (void)call0("free", p2);
    // Medium-bin TLS malloc/free (513..2048 B) zero-trap cached reuse.
    const nemc::GuestAddr m1 = call0("malloc", 1000);
    EXPECT(m1 != 0 && (m1 & 15ULL) == 0);
    (void)call0("free", m1);
    EXPECT(cpu->LastExecutionStats().thunk_calls == 0);
    const nemc::GuestAddr m2 = call0("malloc", 1000);
    EXPECT(m2 == m1 && cpu->LastExecutionStats().thunk_calls == 0);
    (void)call0("free", m2);
    nemc::thunk::FlushBionicThreadHeapCache(thunks, tp);

    // 5. Hardware FP math inline zero-trap + SetPendingFloatArgs verification.
    auto fp_code = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(fp_code.ok());
    // Clean AAPCS64 trampoline saving x19/x30:
    const std::array<std::uint32_t, 8> fp_call = {
        0xA9BF7BF3U, // stp x19, x30, [sp, #-16]!
        0xAA0103F3U, // mov x19, x1
        0xFD400260U, // ldr d0, [x19]
        0xFD400661U, // ldr d1, [x19, #8]
        0xD63F0000U, // blr x0
        0xFD000A60U, // str d0, [x19, #16]
        0xA8C17BF3U, // ldp x19, x30, [sp], #16
        0xD65F03C0U, // ret
    };
    // Float arg capture snippet at +0x40: str s0,[x0]; str s1,[x0,#4]; ret
    const std::array<std::uint32_t, 3> s_cap = {0xBD000000U, 0xBD000401U, 0xD65F03C0U};
    EXPECT(arena.WriteBytes(fp_code.value(), fp_call.data(), sizeof(fp_call)) &&
           arena.WriteBytes(fp_code.value() + 0x40, s_cap.data(), sizeof(s_cap)) &&
           arena.Protect(fp_code.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());

    const nemc::GuestAddr fp_buf = scratch.value() + 0x600;
    auto run_fp = [&](const char* sym, double a0, double a1) -> double {
        const double in[2] = {a0, a1};
        EXPECT(arena.WriteBytes(fp_buf, in, sizeof(in)));
        auto r = cpu->CallGuestFunction(fp_code.value(), sp, tp, thunks.FindStubAddr(sym), fp_buf);
        EXPECT(r.ok() && cpu->LastExecutionStats().thunk_calls == 0);
        double out = 0.0;
        EXPECT(arena.ReadBytes(fp_buf + 16, &out, sizeof(out)));
        return out;
    };
    EXPECT(std::fabs(run_fp("sqrt", 144.0, 0.0) - 12.0) < 1e-9);
    EXPECT(std::fabs(run_fp("fabs", -9.5, 0.0) - 9.5) < 1e-9);
    EXPECT(std::fabs(run_fp("floor", 3.7, 0.0) - 3.0) < 1e-9);
    EXPECT(std::fabs(run_fp("ceil", 3.2, 0.0) - 4.0) < 1e-9);
    EXPECT(std::fabs(run_fp("fmax", -2.0, 7.5) - 7.5) < 1e-9);
    EXPECT(std::fabs(run_fp("fmin", -2.0, 7.5) + 2.0) < 1e-9);

    cpu->SetPendingFloatArgs(1.25f, 2.5f);
    EXPECT(cpu->CallGuestFunction(fp_code.value() + 0x40, sp, tp, fp_buf + 64).ok());
    float got_s[2]{};
    EXPECT(arena.ReadBytes(fp_buf + 64, got_s, sizeof(got_s)) &&
           std::fabs(got_s[0] - 1.25f) < 1e-5f && std::fabs(got_s[1] - 2.5f) < 1e-5f);
}
#endif

} // namespace

void RunM11LiveTests() {
    TestTouchEmulationAndVaListMotionEventAbi();
    TestMockCaCertSandboxMount();
#ifdef NEMC_HAS_DYNARMIC
    TestLiveZeroTrapArm64FastPaths();
#endif
}
