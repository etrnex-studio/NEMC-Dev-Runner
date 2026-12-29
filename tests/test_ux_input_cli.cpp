// SPDX-License-Identifier: Apache-2.0
// Unit tests for CLI routing, --plain-py/--safaia, dynamic core scaling, fast libm/fmod,
// window titles, Host-authoritative Alt/Cocos overlay input state, and Python script staging.
#include "test_harness.hpp"
// nemc-size-exempt: Cohesive CLI routing, input context, script staging, and fast libm unit test suite.
#include "nemc/byob/apk_asset_store.hpp"
#include "nemc/common/device_profile.hpp"
#include "nemc/common/host_thread_qos.hpp"
#include "nemc/common/input_event.hpp"
#include "nemc/common/launch_mode.hpp"
#include "nemc/common/runtime_paths.hpp"
#include "nemc/jit/cpu_backend.hpp"
#include "nemc/jni/fake_jvm.hpp"
#include "nemc/jni/main_activity_bridge.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/runtime/cli_options.hpp"
#include "nemc/runtime/engine.hpp"
#include "nemc/runtime/input_context.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <cmath>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <limits>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace {

using nemc::LaunchMode;
using nemc::runtime::CliCommand;
using nemc::runtime::ParseCliArgs;

std::string ReadFileText(const std::filesystem::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

void TestDirectDefaultAndSmartCliModes() {
    auto ok = [](const std::vector<std::string_view>& a) { auto r = ParseCliArgs(a); EXPECT(r.ok()); return r.value(); };
    const auto bare = ok({"nemc-dev-runner", "dev.apk"});
    EXPECT(bare.command == CliCommand::Run && bare.options.launch_mode == LaunchMode::Direct &&
           !bare.options.hide_launcher_update_ui && !bare.options.hide_dev_watermark);
    const auto direct_expl = ok({"nemc-dev-runner", "dev.apk", "--mode", "direct"});
    EXPECT(direct_expl.options.launch_mode == LaunchMode::Direct && !direct_expl.options.hide_launcher_update_ui);
    EXPECT(!ParseCliArgs({"nemc-dev-runner", "dev.apk", "--mode", "official"}).ok());
    const auto w = ok({"nemc-dev-runner", "dev.apk", "--world", "sandbox"});
    EXPECT(w.options.launch_mode == LaunchMode::SkipLobby && w.options.hide_launcher_update_ui && w.options.world_id == "sandbox");
    EXPECT(ok({"nemc-dev-runner", "dev.apk", "--world"}).options.launch_mode == LaunchMode::SkipLobby);
    const auto nw = ok({"nemc-dev-runner", "dev.apk", "--new-world", "slot_a"});
    EXPECT(nw.options.launch_mode == LaunchMode::SkipLobby && nw.options.world_id.empty());
    const auto dw = ok({"nemc-dev-runner", "dev.apk", "--mode", "direct", "--world", "s"});
    EXPECT(dw.options.launch_mode == LaunchMode::Direct && !dw.options.hide_launcher_update_ui);
    const auto sl = ok({"nemc-dev-runner", "dev.apk", "--skip-lobby"});
    EXPECT(sl.options.launch_mode == LaunchMode::SkipLobby && sl.options.hide_launcher_update_ui && !sl.options.offline_cocos_gui &&
           !nemc::runtime::ShouldBootstrapOfflineCocosGui(LaunchMode::SkipLobby, sl.options.offline_cocos_gui));
    const auto sl_ui = ok({"nemc-dev-runner", "dev.apk", "--skip-lobby", "--ingame-ui"});
    EXPECT(sl_ui.options.offline_cocos_gui &&
           nemc::runtime::ShouldBootstrapOfflineCocosGui(LaunchMode::SkipLobby, sl_ui.options.offline_cocos_gui));
    EXPECT(!ParseCliArgs({"nemc-dev-runner", "dev.apk", "--skip-lobby", "--no-ingame-ui"}).ok());
    const auto sl_show = ok({"nemc-dev-runner", "dev.apk", "--skip-lobby", "--show-update-ui"});
    EXPECT(sl_show.options.launch_mode == LaunchMode::SkipLobby && !sl_show.options.hide_launcher_update_ui);
    const auto nw_d = ok({"nemc-dev-runner", "dev.apk", "--no-watermark"});
    EXPECT(nw_d.options.launch_mode == LaunchMode::Direct && nw_d.options.hide_dev_watermark);
    const auto nw_p = ok({"nemc-dev-runner", "dev.apk", "--proxy", "--no-watermark"});
    EXPECT(nw_p.options.launch_mode == LaunchMode::Proxy && nw_p.options.hide_dev_watermark && !nw_p.options.hide_launcher_update_ui);
}

void TestMinimalistWindowTitleFormatting() {
    using nemc::runtime::FormatInitialWindowTitle;
    using nemc::runtime::FormatLiveWindowTitle;
    EXPECT(FormatInitialWindowTitle(1280, 720) == "NEMC-Dev-Runner | 1280x720 | Loading..." &&
           FormatLiveWindowTitle(0.0, 1280, 720, false) == "NEMC-Dev-Runner | 1280x720 | Loading..." &&
           FormatLiveWindowTitle(301.6, 1280, 720, true) == "NEMC-Dev-Runner | 302 FPS | 1280x720" &&
           FormatLiveWindowTitle(119.4, 1920, 1080, true) == "NEMC-Dev-Runner | 119 FPS | 1920x1080");
    const std::string steady = FormatLiveWindowTitle(60.0, 1280, 720, true);
    EXPECT(steady.find("p95") == std::string::npos && steady.find("InGame") == std::string::npos &&
           steady.find("WGL") == std::string::npos);
}

void TestHostAuthoritativeAltAndEditKeySwallow() {
    using namespace nemc::runtime;
    using S = InputContextState;

    InputContextController ctrl(nemc::InputMode::NativeKbMouse);
    // Lobby (!in_game) stays FreeTouchPointer so clicking Lobby Play never sets 0x14d748d4 latch.
    ctrl.SyncRuntimeContext(false, false, 500'000LL);
    EXPECT(ctrl.CurrentState() == S::FreeTouchPointer && !ctrl.ShouldCapturePointer() &&
           ctrl.PointerDispatchMode() == nemc::InputMode::TouchEmulation &&
           ctrl.HardwareKeyboardMode() == nemc::InputMode::NativeKbMouse &&
           ctrl.TitleModeBadge() == "[Lobby Touch]");

    ctrl.SyncRuntimeContext(true, true, 1'000'000LL, "hud_screen", false);
    EXPECT(ctrl.CurrentState() == S::Captured3DLook && ctrl.ShouldCapturePointer() &&
           ctrl.TitleModeBadge() == "[KB+Mouse | Alt切触控]");

    // Cocos modal over hud_screen or ESC Pause hybrid overlay stays FreeDesktopMouse (NEVER FreeTouchPointer).
    ctrl.SyncRuntimeContext(true, true, 1'200'000LL, "hud_screen", true);
    EXPECT(ctrl.CurrentState() == S::FreeDesktopMouse && !ctrl.ShouldCapturePointer() &&
           ctrl.PointerDispatchMode() == nemc::InputMode::NativeKbMouse);
    ctrl.SyncRuntimeContext(true, false, 1'400'000LL, "pause_screen", true);
    EXPECT(ctrl.CurrentState() == S::FreeDesktopMouse && ctrl.PointerDispatchMode() == nemc::InputMode::NativeKbMouse);
    ctrl.SyncRuntimeContext(true, true, 1'600'000LL, "hud_screen", false);
    EXPECT(ctrl.CurrentState() == S::Captured3DLook);

    nemc::DesktopInputEvent alt_down{.kind = nemc::DesktopInputKind::KeyDown, .key_code = kAndroidKeyCodeAltLeft};
    nemc::DesktopInputEvent alt_up{.kind = nemc::DesktopInputKind::KeyUp, .key_code = kAndroidKeyCodeAltLeft};
    nemc::DesktopInputEvent esc_down{.kind = nemc::DesktopInputKind::KeyDown, .key_code = kAndroidKeyCodeEscape};
    nemc::DesktopInputEvent key_w{.kind = nemc::DesktopInputKind::KeyDown, .key_code = 51};
    EXPECT(ctrl.ShouldSwallowGuestKeyEvent(alt_down) && ctrl.ShouldSwallowGuestKeyEvent(alt_up) &&
           !ctrl.ShouldSwallowGuestKeyEvent(key_w));

    // Alt toggle -> FreeTouchPointer; Esc unconditionally clears Alt even when cocos_overlay_active==true.
    ctrl.ObserveInputEvent(alt_down, 2'000'000LL);
    EXPECT(ctrl.alt_simulate_touch_active() && !ctrl.ShouldCapturePointer() &&
           ctrl.PointerDispatchMode() == nemc::InputMode::TouchEmulation &&
           ctrl.TitleModeBadge() == "[Touch | Alt回鼠标]");
    ctrl.SyncRuntimeContext(true, false, 2'200'000LL, "pause_screen", true);
    ctrl.ObserveInputEvent(esc_down, 2'400'000LL);
    EXPECT(!ctrl.alt_simulate_touch_active() && ctrl.CurrentState() == S::FreeDesktopMouse);

    // WindowFocus lost and non-HUD -> HUD lockCursor() both clear Alt cleanly.
    ctrl.ObserveInputEvent(alt_down, 2'600'000LL);
    EXPECT(ctrl.alt_simulate_touch_active());
    ctrl.ObserveInputEvent({.kind = nemc::DesktopInputKind::WindowFocus, .focused = false}, 2'800'000LL);
    EXPECT(!ctrl.alt_simulate_touch_active());
    ctrl.SyncRuntimeContext(true, false, 3'000'000LL, "inventory_screen", false);
    ctrl.ObserveInputEvent(alt_down, 4'000'000LL);
    ctrl.SyncRuntimeContext(true, true, 5'000'000LL, "hud_screen", false);
    EXPECT(!ctrl.alt_simulate_touch_active() && ctrl.CurrentState() == S::Captured3DLook);

    // F8 override + EditKeyMask.
    ctrl.SyncRuntimeContext(false, false, 6'000'000LL);
    EXPECT(!ctrl.ShouldSwallowGuestKeyEvent(alt_down));
    ctrl.SyncRuntimeContext(true, true, 7'000'000LL, "hud_screen");
    EXPECT(ctrl.CycleOverrideMode() == InputOverrideMode::ForceTouch && !ctrl.ShouldSwallowGuestKeyEvent(alt_down));
    EXPECT(ctrl.CycleOverrideMode() == InputOverrideMode::ForceMouse && ctrl.CurrentState() == S::Captured3DLook);
    EditKeyMask mask{};
    EXPECT(!ConsumeEditKey(mask, 51));
    MarkEditKey(mask, 51);
    EXPECT(ConsumeEditKey(mask, 51) && !ConsumeEditKey(mask, 51) && IsPrintableEditKey(51, 0) &&
           !IsPrintableEditKey(51, nemc::kAndroidMetaAltOn) && !IsPrintableEditKey(kAndroidKeyCodeEscape, 0));
}

void TestHybridMouseProtocolAndFlush() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::jni::FakeJvm jvm(arena, thunks);
    EXPECT(jvm.Initialize(nemc::jni::FakeJvmConfig{.input_mode = nemc::InputMode::NativeKbMouse}).ok() && thunks.Seal().ok());

    auto scratch = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(scratch.ok());
    const nemc::GuestAddr env = jvm.jni_env_ptr();
    auto call_jni = [&](std::size_t slot, std::uint64_t a1, std::uint64_t a2, std::uint64_t a3 = 0) {
        nemc::GuestAddr vt = 0, fn = 0;
        std::uint32_t insn = 0;
        EXPECT(arena.ReadBytes(env, &vt, 8) && arena.ReadBytes(vt + slot * 8ULL, &fn, 8) && arena.ReadBytes(fn, &insn, 4));
        nemc::thunk::GuestCpuState st{};
        st.x[0] = env; st.x[1] = a1; st.x[2] = a2; st.x[3] = a3;
        EXPECT(thunks.Dispatch(DecodeStubThunkId(insn), st));
        return st;
    };
    const std::uint64_t me_cls = jvm.FindOrCreateClass("android/view/MotionEvent");
    auto me_mid = [&](const char* nm, const char* sig) {
        EXPECT(arena.WriteBytes(scratch.value(), nm, std::strlen(nm) + 1) &&
               arena.WriteBytes(scratch.value() + 64, sig, std::strlen(sig) + 1));
        return call_jni(33, me_cls, scratch.value(), scratch.value() + 64).x[0];
    };
    const auto mid_src = me_mid("getSource", "()I"), mid_tool = me_mid("getToolType", "(I)I");
    const auto mid_act = me_mid("getAction", "()I"), mid_btn = me_mid("getButtonState", "()I");
    const auto mid_act_btn = me_mid("getActionButton", "()I"), mid_axis = me_mid("getAxisValue", "(I)F");

    nemc::jni::MainActivityBridge bridge(jvm);
    nemc::jni::GameActivitySession sess{};
    sess.activity_obj = jvm.CreateMainActivity();
    sess.native_handle = 0xCAFEULL;
    sess.on_touch_event_native = 0xBEEFULL;
    auto check = [&](const nemc::DesktopInputEvent& ev, std::uint32_t src, std::int32_t act,
                     std::uint64_t tool, std::uint64_t btn, std::uint64_t act_btn, float* vscroll = nullptr) {
        auto c = bridge.PrepareInputDispatch(sess, ev);
        const auto uact = static_cast<std::uint64_t>(act);
        EXPECT(c.fn_ptr == sess.on_touch_event_native && c.x_args[7] == src && c.stack_args[0] == uact &&
               c.stack_args[5] == act_btn && c.stack_args[6] == btn);
        EXPECT(call_jni(49, c.temp_jni_ref, mid_src).x[0] == src &&
               call_jni(49, c.temp_jni_ref, mid_tool, 0).x[0] == tool &&
               call_jni(49, c.temp_jni_ref, mid_act).x[0] == uact &&
               call_jni(49, c.temp_jni_ref, mid_btn).x[0] == btn &&
               call_jni(49, c.temp_jni_ref, mid_act_btn).x[0] == act_btn);
        if (vscroll) *vscroll = call_jni(55, c.temp_jni_ref, mid_axis, 9ULL).GetS(0);
        jvm.DeleteLocalRef(c.temp_jni_ref);
    };

    // 1. FreeDesktopMouse: hover, wheel, MMB/Back/Forward side buttons & zero-btn purity -> 0x2002.
    check({.kind = nemc::DesktopInputKind::PointerMove, .x = 400.0f, .y = 300.0f},
          nemc::kAndroidSourceMouse, nemc::kAndroidMotionActionHoverMove, 3ULL, 0ULL, 0ULL);
    float vs = 0.0f;
    check({.kind = nemc::DesktopInputKind::PointerWheel, .x = 400.0f, .y = 300.0f, .wheel_y = -1.0f},
          nemc::kAndroidSourceMouse, nemc::kAndroidMotionActionScroll, 3ULL, 0ULL, 0ULL, &vs);
    EXPECT(std::fabs(vs + 1.0f) < 0.01f);
    check({.kind = nemc::DesktopInputKind::PointerDown, .x = 10.0f, .y = 20.0f},
          nemc::kAndroidSourceMouse, nemc::kAndroidMotionActionDown, 3ULL, 0ULL, 0ULL);
    for (const std::uint32_t btn : {nemc::kPointerButtonMiddle, nemc::kPointerButtonBack, nemc::kPointerButtonForward}) {
        check({.kind = nemc::DesktopInputKind::PointerDown, .button_mask = btn, .action_button = btn},
              nemc::kAndroidSourceMouse, nemc::kAndroidMotionActionDown, 3ULL, btn, btn);
        check({.kind = nemc::DesktopInputKind::PointerUp, .button_mask = 0, .action_button = btn},
              nemc::kAndroidSourceMouse, nemc::kAndroidMotionActionUp, 3ULL, 0ULL, btn);
    }
    check({.kind = nemc::DesktopInputKind::PointerDown, .button_mask = nemc::kPointerButtonBack,
           .action_button = nemc::kPointerButtonBack, .is_relative = true},
          nemc::kAndroidSourceMouseRelative, nemc::kAndroidMotionActionDown, 3ULL,
          nemc::kPointerButtonBack, nemc::kPointerButtonBack);
    check({.kind = nemc::DesktopInputKind::PointerUp, .button_mask = 0,
           .action_button = nemc::kPointerButtonBack, .is_relative = true},
          nemc::kAndroidSourceMouseRelative, nemc::kAndroidMotionActionUp, 3ULL, 0ULL, nemc::kPointerButtonBack);

    // 2. Numpad / CapsLock / Insert / NumLock VK -> Android AKEYCODE translation & host JNI metrics.
    for (std::uint32_t d = 0; d <= 9U; ++d) {
        EXPECT(nemc::TranslateWin32VkToAndroidKeyCode(0x60U + d) == 144 + static_cast<std::int32_t>(d));
    }
    EXPECT(nemc::TranslateWin32VkToAndroidKeyCode(0x6FU) == 154 && nemc::TranslateWin32VkToAndroidKeyCode(0x6AU) == 155 &&
           nemc::TranslateWin32VkToAndroidKeyCode(0x6DU) == 156 && nemc::TranslateWin32VkToAndroidKeyCode(0x6BU) == 157 &&
           nemc::TranslateWin32VkToAndroidKeyCode(0x6EU) == 158 && nemc::TranslateWin32VkToAndroidKeyCode(0x14U) == 115 &&
           nemc::TranslateWin32VkToAndroidKeyCode(0x2DU) == 124 && nemc::TranslateWin32VkToAndroidKeyCode(0x90U) == 143);
    const auto act_cls = jvm.FindOrCreateClass("com/mojang/minecraftpe/MainActivity");
    auto act_mid = [&](const char* nm, const char* sig) {
        EXPECT(arena.WriteBytes(scratch.value(), nm, std::strlen(nm) + 1) &&
               arena.WriteBytes(scratch.value() + 64, sig, std::strlen(sig) + 1));
        return call_jni(33, act_cls, scratch.value(), scratch.value() + 64).x[0];
    };
    const float hz = call_jni(55, sess.activity_obj, act_mid("getRefreshRate", "()F")).GetS(0);
    const auto dl_ns = call_jni(52, sess.activity_obj, act_mid("getPresentationDeadlineNanos", "()J")).x[0];
    const auto tz_h = call_jni(34, sess.activity_obj, act_mid("getTimeZone", "()Ljava/lang/String;")).x[0];
    const auto tz_str = jvm.ReadStringHandle(tz_h);
    const auto tz_off = static_cast<std::int32_t>(call_jni(49, sess.activity_obj, act_mid("getTimezoneOffset", "()I")).x[0]);
    EXPECT(hz >= 30.0f && hz <= 360.0f && dl_ns >= 2'500'000ULL && dl_ns <= 34'000'000ULL &&
           (tz_str == "UTC" || tz_str.rfind("GMT", 0) == 0) && tz_off >= -840 && tz_off <= 720);
    jvm.DeleteLocalRef(tz_h);

    // 3. Captured -> Free flush while LMB held emits SOURCE_MOUSE_RELATIVE ACTION_UP with buttonState=0.
    check({.kind = nemc::DesktopInputKind::PointerDown, .button_mask = nemc::kPointerButtonPrimary,
           .action_button = nemc::kPointerButtonPrimary, .is_relative = true},
          nemc::kAndroidSourceMouseRelative, nemc::kAndroidMotionActionDown, 3ULL, nemc::kPointerButtonPrimary, nemc::kPointerButtonPrimary);
    check({.kind = nemc::DesktopInputKind::PointerMove, .x = 50.0f, .y = 60.0f,
           .button_mask = nemc::kPointerButtonPrimary, .is_relative = false},
          nemc::kAndroidSourceMouseRelative, nemc::kAndroidMotionActionUp, 3ULL, 0ULL, nemc::kPointerButtonPrimary);

    // 4. Mouse -> Touch flush while RMB held emits SOURCE_MOUSE ACTION_UP buttonState=0; Touch ignores side buttons.
    check({.kind = nemc::DesktopInputKind::PointerDown, .x = 80.0f, .y = 90.0f,
           .button_mask = nemc::kPointerButtonSecondary, .action_button = nemc::kPointerButtonSecondary},
          nemc::kAndroidSourceMouse, nemc::kAndroidMotionActionDown, 3ULL, nemc::kPointerButtonSecondary, nemc::kPointerButtonSecondary);
    bridge.SetInputMode(nemc::InputMode::TouchEmulation);
    check({.kind = nemc::DesktopInputKind::PointerDown, .x = 85.0f, .y = 95.0f,
           .button_mask = nemc::kPointerButtonPrimary, .action_button = nemc::kPointerButtonPrimary},
          nemc::kAndroidSourceMouse, nemc::kAndroidMotionActionUp, 3ULL, 0ULL, nemc::kPointerButtonSecondary);
    EXPECT(bridge.PrepareInputDispatch(sess, {.kind = nemc::DesktopInputKind::PointerDown,
           .button_mask = nemc::kPointerButtonForward, .action_button = nemc::kPointerButtonForward}).fn_ptr == 0);

    // 5. Touch -> Mouse flush while finger down emits SOURCE_TOUCHSCREEN ACTION_CANCEL(3), then resumes hover.
    check({.kind = nemc::DesktopInputKind::PointerDown, .x = 120.0f, .y = 140.0f,
           .button_mask = nemc::kPointerButtonPrimary, .action_button = nemc::kPointerButtonPrimary},
          nemc::kAndroidSourceTouchscreen, nemc::kAndroidMotionActionDown, 1ULL, 0ULL, 0ULL);
    bridge.SetInputMode(nemc::InputMode::NativeKbMouse);
    sess.touch_down_active = false;
    check({.kind = nemc::DesktopInputKind::PointerDown, .x = 130.0f, .y = 150.0f,
           .button_mask = nemc::kPointerButtonPrimary, .action_button = nemc::kPointerButtonPrimary},
          nemc::kAndroidSourceTouchscreen, nemc::kAndroidMotionActionCancel, 1ULL, 0ULL, 0ULL);
    check({.kind = nemc::DesktopInputKind::PointerMove, .x = 135.0f, .y = 155.0f},
          nemc::kAndroidSourceMouse, nemc::kAndroidMotionActionHoverMove, 3ULL, 0ULL, 0ULL);
}

void TestOfflineBattleUiAndRuntimeHookScripts() {
    const auto tmp_dir = std::filesystem::temp_directory_path() / "nemc_test_ux_input_cli";
    struct Cleanup { std::filesystem::path d; ~Cleanup() { std::error_code ec; std::filesystem::remove_all(d, ec); } } cleanup{tmp_dir};
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
    const auto paths = nemc::RuntimePaths::FromUserdataRoot(tmp_dir / "profile", tmp_dir);
    auto has = [](const std::string& s, std::string_view k) { return s.find(k) != std::string::npos; };
    const std::string esrc = ReadFileText(nemc::runtime::StageEnterWorldScript("DevMap", nemc::WorldType::Flat, paths, true, true, "DevMap"));
    EXPECT(has(esrc, "get_login_uid") && has(esrc, "USER_INFO_WATER_MARK") &&
           has(esrc, "_nemc_hide_wm = False") && has(esrc, "_nemc_q2_slim_offline_net"));
    const auto pos_st = esrc.find("'server-time'"), pos_lo = esrc.find("'127.0.0.1'");
    EXPECT(has(esrc, "'drpf'") && pos_st != std::string::npos && pos_lo != std::string::npos && pos_st < pos_lo &&
           has(esrc, "'setting.json'") && has(esrc, "_nemc_notify_safaia_play_world") && has(esrc, "on_play_world") &&
           has(esrc, "is_in_single_game = True") && has(esrc, "switch_to_battle()") && has(esrc, "set_ui_visible(False)"));
    const std::string enw = ReadFileText(nemc::runtime::StageEnterWorldScript("DevMap", nemc::WorldType::Flat, paths, true, true, "DevMap", {}, {}, true));
    EXPECT(has(enw, "_nemc_hide_wm = True") && has(enw, "hide_gui(_uic.USER_INFO_WATER_MARK)"));
    const std::string hdef = ReadFileText(nemc::runtime::StageRuntimeHookScript(paths, false));
    EXPECT(!has(hdef, "DeviceInputManager") && !has(hdef, "switch_game_mouse_mode") &&
           !has(hdef, "SetCocosUIHasFocus") && !has(hdef, "SWALLOW") && !has(hdef, "destroy_gui") &&
           has(hdef, "ingame_ui_stack") && has(hdef, "cocos_overlay") && has(hdef, "CommonToast") &&
           has(hdef, "'Toast'") && has(hdef, "'WaterMark'") && has(hdef, "'CommonUserInfo'") &&
           has(hdef, "is_valid") && has(hdef, "isVisible") && has(hdef, "'hide_gui'") &&
           has(hdef, "'close_all_ingame_ui_stack'") && has(hdef, "'set_ui_visible'") &&
           !has(hdef, "mWaterMark") && !has(hdef, "waterMarkNode"));
    const std::string hnw = ReadFileText(nemc::runtime::StageRuntimeHookScript(paths, true));
    EXPECT(has(hnw, "mWaterMark = False") && has(hnw, "waterMarkNode") &&
           has(hnw, "SetScreenVisible(False)") && has(hnw, "UiInitFinished"));

    // 4. Plain-.py loader script staging: decoupled reflection hooks, zero foreign sentinels, LAN Safaia hint.
    EXPECT(nemc::runtime::StagePlainPyLoaderScript(paths, false, "", 0).empty());
    const std::string psrc = ReadFileText(nemc::runtime::StagePlainPyLoaderScript(paths, true, "", 0, false));
    EXPECT(has(psrc, "class _DevPlainPyModuleLoader") && has(psrc, "class _DevPlainPyImporter") &&
           has(psrc, "sys.path_hooks.insert(0, _DevPlainPyImporter)") && has(psrc, "_candidate_dirs") &&
           has(psrc, "sys.module_paths[self._fp] = self._fp") && has(psrc, "_mi(self._norm)") &&
           has(psrc, "LoadMoblieAddonPy(mod_main_path_list, 'InitServer')") && !has(psrc, "'InitClient'") &&
           has(psrc, "from mod.client.plugin.generalSetting import generalSettingsClientSystem") &&
           has(psrc, "_getItemId") && has(psrc, "DetectMcpName") && has(psrc, "GetIIDByMcp") &&
           has(psrc, "sys._getframe(1)") && has(psrc, "_nemc_iid_cache") && !has(psrc, "traceback.extract_stack") &&
           has(psrc, "extra_info.json") && has(psrc, "(\\d+)_") &&
           has(psrc, "LoadClientAddonScripts") && has(psrc, "_nemc_detect_plain_item_id") &&
           has(psrc, "._orig = _orig") && !has(psrc, "_hasCocos = False") &&
           !has(psrc, "_nemc_plain_py_patched") && !has(psrc, "_nemc_plain_py_patch_ver") && !has(psrc, "MCSSafaia"));
    const std::string lan_sf = ReadFileText(nemc::runtime::StagePlainPyLoaderScript(paths, false, "192.168.1.50", 26600, false));
    EXPECT(has(lan_sf, "MCSSafaia") && has(lan_sf, "'192.168.1.50', 26600") && !has(lan_sf, "_DevPlainPyImporter"));

    const std::string osrc = ReadFileText(nemc::runtime::StagePlainPyLoaderScript(paths, true, "127.0.0.1", 26600, true));
    EXPECT(has(osrc, "self._hasCocos = False") && has(osrc, "self._RegisterProxy()") &&
           has(osrc, "'UiInitFinished', self, self._RegisterUI") && has(osrc, "SettingInst") &&
           has(osrc, "_notifyUIRefresh") && !has(osrc, "B_COCOS_ENABLED = False") &&
           has(osrc, "PauseScreenMgr") && has(osrc, "_createPauseScreenNode") &&
           has(osrc, "mComponentBtnPath") && has(osrc, "mComponentBtnPaddingPath") &&
           has(osrc, "_ctrl.SetVisible(False)") && !has(psrc, "PauseScreenMgr") &&
           has(osrc, "from safaia.editor_safaia_client.mcs_safaia import MCSSafaia") &&
           has(osrc, "import MCSSafaia") && has(osrc, "'127.0.0.1', 26600") &&
           has(osrc, "_inst.ip = _sf_ip") && has(osrc, "_inst.port = _sf_port") &&
           has(osrc, "_inst.server_accept_flag = True"));
    const std::string lsrc = ReadFileText(nemc::runtime::StageEnterWorldScript("DevMap", nemc::WorldType::Flat, paths));
    EXPECT(!has(lsrc, "_nemc_q2_bootstrap") && !has(lsrc, "_uim.init()"));
    const std::string msrc = ReadFileText(nemc::runtime::StagePlainPyLoaderScript(paths, false, "", 0, true));
    EXPECT(has(msrc, "self._hasCocos = False") && has(msrc, "PauseScreenMgr") && !has(msrc, "_DevPlainPyImporter"));

    // M3 AssetStore default 192 MiB boot LRU + TrimAfterHud() -> kPostHudCacheMaxBytes.
    nemc::byob::ApkAssetStore asset_store;
    EXPECT(asset_store.cache_max_bytes() == 192ULL * 1024 * 1024);
    asset_store.TrimAfterHud();
    EXPECT(asset_store.cache_max_bytes() == nemc::byob::ApkAssetStore::kPostHudCacheMaxBytes);
}

void TestPlainPyAndSafaiaCliFlags() {
    auto p1 = ParseCliArgs({"nemc-dev-runner", "dev.apk", "--plain-py"});
    EXPECT(p1.ok() && p1.value().options.plain_py_loader && !p1.value().options.enable_safaia_loopback);
    EXPECT(!ParseCliArgs({"nemc-dev-runner", "dev.apk", "--plain-py-loader"}).ok() &&
           !ParseCliArgs({"nemc-dev-runner", "dev.apk", "--plain-redirect"}).ok());
    auto s_bare = ParseCliArgs({"nemc-dev-runner", "dev.apk", "--skip-lobby", "--safaia"});
    EXPECT(s_bare.ok() && s_bare.value().options.launch_mode == LaunchMode::SkipLobby &&
           s_bare.value().options.enable_safaia_loopback && s_bare.value().options.safaia_target.empty());
    auto s_lo = ParseCliArgs({"nemc-dev-runner", "dev.apk", "--world", "dev_flat", "--safaia", "127.0.0.1:26600"});
    EXPECT(s_lo.ok() && s_lo.value().options.launch_mode == LaunchMode::SkipLobby &&
           s_lo.value().options.enable_safaia_loopback && s_lo.value().options.safaia_host == "127.0.0.1" &&
           s_lo.value().options.safaia_port == 26600U && s_lo.value().options.safaia_target == "127.0.0.1:26600");
    auto s_v6 = ParseCliArgs({"nemc-dev-runner", "dev.apk", "--safaia", "[::1]:26601"});
    EXPECT(s_v6.ok() && s_v6.value().options.safaia_host == "::1" && s_v6.value().options.safaia_port == 26601U);
    for (const char* bad : {"192.168.1.20:26600", "8.8.8.8:26600", "127.254.0.1:26600",
                            "api.netease.com:26600", "127.0.0.1", "http://127.0.0.1:26600"}) {
        EXPECT(!ParseCliArgs({"nemc-dev-runner", "dev.apk", "--safaia", bad}).ok());
    }
    auto s_lan = ParseCliArgs({"nemc-dev-runner", "dev.apk", "--safaia", "192.168.1.20:26600", "--allow-lan"});
    EXPECT(s_lan.ok() && s_lan.value().options.safaia_allow_lan && s_lan.value().options.safaia_port == 26600U);
    auto ni_def = ParseCliArgs({"nemc-dev-runner", "dev.apk"});
    auto ni_off = ParseCliArgs({"nemc-dev-runner", "dev.apk", "--no-native-interpose"});
    auto ni_ld = ParseCliArgs({"nemc-dev-runner", "load", "dev.apk", "--no-native-interpose"});
    auto ni_bp = ParseCliArgs({"nemc-dev-runner", "boot-probe", "dev.apk", "--no-native-interpose"});
    EXPECT(ni_def.ok() && ni_def.value().options.enable_native_interpose &&
           ni_off.ok() && !ni_off.value().options.enable_native_interpose &&
           ni_ld.ok() && !ni_ld.value().options.enable_native_interpose &&
           ni_bp.ok() && !ni_bp.value().options.enable_native_interpose);
}

void TestDynamicCoreScalingAndFastLibm() {
    EXPECT(nemc::ClampGuestCpuCoresForHost(0U) == 4U && nemc::ClampGuestCpuCoresForHost(2U) == 4U &&
           nemc::ClampGuestCpuCoresForHost(6U) == 6U && nemc::ClampGuestCpuCoresForHost(10U) == 10U &&
           nemc::ClampGuestCpuCoresForHost(12U) == 12U && nemc::ClampGuestCpuCoresForHost(64U) == 12U &&
           nemc::SelectGuestCpuCoresForTopology(2U, 4U) == 4U && nemc::SelectGuestCpuCoresForTopology(4U, 8U) == 6U &&
           nemc::SelectGuestCpuCoresForTopology(6U, 12U) == 8U && nemc::SelectGuestCpuCoresForTopology(8U, 16U) == 10U &&
           nemc::SelectGuestCpuCoresForTopology(12U, 24U) == 12U && nemc::SelectGuestCpuCoresForTopology(16U, 32U) == 12U);
    const std::uint32_t detected = nemc::DetectOptimalGuestCoreCount();
    EXPECT(detected >= nemc::kMinDynamicGuestCores && detected <= nemc::kMaxDynamicGuestCores);
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());
    auto check_fast = [&](const char* sym, double x, double y, double expected) {
        const auto id = thunks.FindThunkId(sym);
        const auto* slot = thunks.LookupFastSlot(id);
        EXPECT(id != 0 && slot != nullptr && slot->fn != nullptr && slot->uses_fp && slot->arg_count == 0);
        nemc::thunk::GuestCpuState st{};
        st.SetD(0, x); st.SetD(1, y);
        slot->fn(slot->user, st);
        EXPECT(std::fabs(st.GetD(0) - expected) < 1e-12);
    };
    check_fast("sin", 1.25, 0.0, std::sin(1.25)); check_fast("cos", 1.25, 0.0, std::cos(1.25));
    check_fast("exp", 0.5, 0.0, std::exp(0.5));   check_fast("log", 2.5, 0.0, std::log(2.5));
    check_fast("atan2", 1.5, -2.0, std::atan2(1.5, -2.0)); check_fast("pow", 2.5, 3.0, std::pow(2.5, 3.0));
    check_fast("fmod", 1000.75, 16.0, std::fmod(1000.75, 16.0));
    EXPECT(thunks.FindStubAddr("fmod") != thunks.FindHltStubAddr("fmod") &&
           thunks.FindStubAddr("fmodf") != thunks.FindHltStubAddr("fmodf"));

#ifdef NEMC_HAS_DYNARMIC
    // Verify native inline ARM64 fmod/fmodf bit-exactness on live Dynarmic JIT (normal + edge cases).
    auto tls = nemc::thunk::AllocateBionicTls(arena);
    auto stack = arena.AllocateRegion(0x10000, nemc::kPageSize64K, nemc::mem::Prot::RW);
    auto code = arena.AllocateRegion(0x4000, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(tls.ok() && stack.ok() && code.ok());
    const std::uint32_t caller_d[] = {
        0x9E670000U, 0x9E670021U, 0xA9BF7BFDU, 0xD63F0040U, 0xA8C17BFDU, 0x9E660000U, 0xD65F03C0U,
    };
    EXPECT(arena.WriteBytes(code.value(), caller_d, sizeof(caller_d)) &&
           arena.Protect(code.value(), 0x4000, nemc::mem::Prot::RX).ok());
    auto cpu = nemc::jit::CreateCpuBackend({});
    EXPECT(cpu->Initialize(arena, thunks, {}).ok());
    const nemc::GuestAddr sp = nemc::AlignDown(stack.value() + 0x10000 - 64, 16);
    const nemc::GuestAddr fmod_va = thunks.FindStubAddr("fmod");
    auto call_fmod = [&](double x, double y) -> double {
        std::uint64_t bx = 0, by = 0;
        std::memcpy(&bx, &x, 8); std::memcpy(&by, &y, 8);
        auto r = cpu->CallGuestFunction(code.value(), sp, tls.value().tpidr_el0, bx, by, fmod_va);
        EXPECT(r.ok());
        double out = 0.0;
        std::memcpy(&out, &r.value(), 8);
        return out;
    };
    for (const auto& [x, y] : std::initializer_list<std::pair<double, double>>{
             {1000.75, 16.0}, {-10.5, 3.0}, {10.5, -3.0}, {-2.0, 1.0}, {0.25, 1.0}}) {
        const double got = call_fmod(x, y), exp = std::fmod(x, y);
        std::uint64_t ba = 0, bb = 0;
        std::memcpy(&ba, &got, 8); std::memcpy(&bb, &exp, 8);
        EXPECT(ba == bb);
    }
    EXPECT(std::isnan(call_fmod(5.0, 0.0)) && std::isnan(call_fmod(std::numeric_limits<double>::quiet_NaN(), 1.0)));
#endif
}

} // namespace

void TestTracyCliFlagsAndThreadQos() {
    auto ok = [](const std::vector<std::string_view>& a) {
        auto r = ParseCliArgs(a);
        EXPECT(r.ok());
        return r.value();
    };
    const auto def = ok({"nemc-dev-runner", "dev.apk"});
    EXPECT(!def.options.tracy.enabled && def.options.tracy.bind_host == "127.0.0.1" &&
           def.options.tracy.port == 8086U && !def.options.tracy.allow_lan);

    const auto bare = ok({"nemc-dev-runner", "dev.apk", "--tracy"});
    EXPECT(bare.options.tracy.enabled && bare.options.tracy.bind_host == "127.0.0.1" &&
           bare.options.tracy.port == 8086U && !bare.options.tracy.allow_lan);

    const auto p_sp = ok({"nemc-dev-runner", "dev.apk", "--tracy", "9000"});
    const auto p_eq = ok({"nemc-dev-runner", "dev.apk", "--tracy=9000"});
    EXPECT(p_sp.options.tracy.enabled && p_sp.options.tracy.bind_host == "127.0.0.1" &&
           p_sp.options.tracy.port == 9000U && !p_sp.options.tracy.allow_lan);
    EXPECT(p_eq.options.tracy.enabled && p_eq.options.tracy.bind_host == "127.0.0.1" &&
           p_eq.options.tracy.port == 9000U && !p_eq.options.tracy.allow_lan);

    const auto any4 = ok({"nemc-dev-runner", "dev.apk", "--tracy", "0.0.0.0:8086"});
    const auto any4_eq = ok({"nemc-dev-runner", "dev.apk", "--tracy=0.0.0.0:8086"});
    EXPECT(any4.options.tracy.bind_host == "0.0.0.0" && any4.options.tracy.port == 8086U && any4.options.tracy.allow_lan);
    EXPECT(any4_eq.options.tracy.bind_host == "0.0.0.0" && any4_eq.options.tracy.allow_lan);

    const auto lan_ip = ok({"nemc-dev-runner", "dev.apk", "--tracy", "192.168.1.5"});
    EXPECT(lan_ip.options.tracy.bind_host == "192.168.1.5" && lan_ip.options.tracy.port == 8086U &&
           lan_ip.options.tracy.allow_lan && lan_ip.options.tracy.IsConcreteLanIp());

    const auto lan_kw = ok({"nemc-dev-runner", "dev.apk", "--tracy", "lan"});
    EXPECT(lan_kw.options.tracy.bind_host == "0.0.0.0" && lan_kw.options.tracy.port == 8086U && lan_kw.options.tracy.allow_lan);

    const auto v6_lo = ok({"nemc-dev-runner", "dev.apk", "--tracy", "[::1]:8086"});
    EXPECT(v6_lo.options.tracy.bind_host == "::1" && v6_lo.options.tracy.port == 8086U && !v6_lo.options.tracy.allow_lan);

    const auto v6_any = ok({"nemc-dev-runner", "dev.apk", "--tracy", "[::]:8086"});
    EXPECT(v6_any.options.tracy.bind_host == "::" && v6_any.options.tracy.port == 8086U && v6_any.options.tracy.allow_lan);

    const auto v6_ula = ok({"nemc-dev-runner", "dev.apk", "--tracy", "[fd00::1]:9000"});
    EXPECT(v6_ula.options.tracy.bind_host == "fd00::1" && v6_ula.options.tracy.port == 9000U && v6_ula.options.tracy.allow_lan);

    // Bare --tracy MUST NOT swallow positional .apk path or following flags!
    const auto lead_apk = ok({"nemc-dev-runner", "--tracy", "foo.apk"});
    EXPECT(lead_apk.command == CliCommand::Run && lead_apk.options.apk_path == "foo.apk" &&
           lead_apk.options.tracy.enabled && lead_apk.options.tracy.bind_host == "127.0.0.1" &&
           lead_apk.options.tracy.port == 8086U && !lead_apk.options.tracy.allow_lan);
    const auto run_lead_apk = ok({"nemc-dev-runner", "run", "--tracy", "foo.apk"});
    EXPECT(run_lead_apk.options.apk_path == "foo.apk" && run_lead_apk.options.tracy.enabled);
    const auto before_flag = ok({"nemc-dev-runner", "dev.apk", "--tracy", "--world", "dev_flat"});
    EXPECT(before_flag.options.tracy.enabled && before_flag.options.enter_world_name == "dev_flat");

    // Reject public IPs, out-of-range ports, and malformed specs.
    for (const char* bad : {"8.8.8.8:8086", "8.8.8.8", "[2001:db8::1]:8086", "80", "1023", "65517", "65530",
                            "0.0.0.0:80", "0.0.0.0:65530", "127.254.0.1:8086"}) {
        EXPECT(!ParseCliArgs({"nemc-dev-runner", "dev.apk", "--tracy", bad}).ok());
    }
    EXPECT(!ParseCliArgs({"nemc-dev-runner", "dev.apk", "--tracy="}).ok());
    EXPECT(!ParseCliArgs({"nemc-dev-runner", "dev.apk", "--tracy=foo.apk"}).ok());

    // Tracy guest worker threads classify as BackgroundUtility QoS.
    EXPECT(nemc::ClassifyGuestThreadTier("Tracy Profiler") == nemc::ThreadQosTier::BackgroundUtility);
    EXPECT(nemc::ClassifyGuestThreadTier("Tracy DXT1") == nemc::ThreadQosTier::BackgroundUtility);
}

void RunUxInputCliTests() {
    TestDirectDefaultAndSmartCliModes();
    TestMinimalistWindowTitleFormatting();
    TestHostAuthoritativeAltAndEditKeySwallow();
    TestHybridMouseProtocolAndFlush();
    TestOfflineBattleUiAndRuntimeHookScripts();
    TestPlainPyAndSafaiaCliFlags();
    TestTracyCliFlagsAndThreadQos();
    TestDynamicCoreScalingAndFastLibm();
}
