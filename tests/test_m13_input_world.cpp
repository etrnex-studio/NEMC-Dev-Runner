// SPDX-License-Identifier: Apache-2.0
// Tests 3-state input context machine, native Alt simulate-touch sync, F8 override, Q1 launcher
// dismissal gates, Q2 offline gui_2d bootstrap ordering, and Q5b --world script generation.
#include "test_harness.hpp"
#include "nemc/common/input_event.hpp"
#include "nemc/common/launch_mode.hpp"
#include "nemc/common/runtime_paths.hpp"
#include "nemc/jni/fake_jvm.hpp"
#include "nemc/jni/main_activity_bridge.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/runtime/engine.hpp"
#include "nemc/runtime/input_context.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>

namespace {

std::string ReadAllText(const std::filesystem::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

void TestThreeStateInputAndAltTransitions() {
    using namespace nemc::runtime;

    InputContextController ctrl(nemc::InputMode::NativeKbMouse);
    EXPECT(ctrl.override_mode() == InputOverrideMode::Auto);

    // 1. Out-of-game (Cocos2d Lobby / first-time control popup): State C FreeTouchPointer + live HW keyboard.
    ctrl.SyncRuntimeContext(/*in_game=*/false, /*cursor_lock=*/false, 1'000'000LL);
    EXPECT(ctrl.CurrentState() == InputContextState::FreeTouchPointer);
    EXPECT(!ctrl.ShouldCapturePointer());
    EXPECT(ctrl.PointerDispatchMode() == nemc::InputMode::TouchEmulation);
    EXPECT(ctrl.HardwareKeyboardMode() == nemc::InputMode::NativeKbMouse);
    EXPECT(ctrl.TitleModeBadge() == "[CocosUI Touch]");

    // 2. In-game 3D look (lockCursor == true): State A Captured3DLook.
    ctrl.SyncRuntimeContext(true, true, 10'000'000LL, "hud_screen");
    EXPECT(ctrl.CurrentState() == InputContextState::Captured3DLook);
    EXPECT(ctrl.ShouldCapturePointer());
    EXPECT(ctrl.PointerDispatchMode() == nemc::InputMode::NativeKbMouse);
    EXPECT(ctrl.HardwareKeyboardMode() == nemc::InputMode::NativeKbMouse);
    EXPECT(ctrl.TitleModeBadge() == "[KB+Mouse | Alt切触控]");

    // 3. Vanilla menu (unlockCursor WITHOUT Alt): State B FreeDesktopMouse.
    ctrl.SyncRuntimeContext(true, false, 20'000'000LL, "inventory_screen");
    EXPECT(ctrl.CurrentState() == InputContextState::FreeDesktopMouse);
    EXPECT(!ctrl.ShouldCapturePointer());
    EXPECT(ctrl.PointerDispatchMode() == nemc::InputMode::NativeKbMouse);
    EXPECT(!ctrl.alt_simulate_touch_active());

    // 4. Back to 3D look -> tap Alt (KEYCODE_ALT_LEFT=57) immediately toggles State C (Host-authoritative)!
    ctrl.SyncRuntimeContext(true, true, 30'000'000LL, "hud_screen");
    EXPECT(ctrl.CurrentState() == InputContextState::Captured3DLook);

    nemc::DesktopInputEvent alt_down{};
    alt_down.kind = nemc::DesktopInputKind::KeyDown;
    alt_down.key_code = kAndroidKeyCodeAltLeft;
    alt_down.repeat_count = 0;
    ctrl.ObserveInputEvent(alt_down, 40'000'000LL);
    EXPECT(ctrl.alt_simulate_touch_active());
    EXPECT(ctrl.CurrentState() == InputContextState::FreeTouchPointer);
    EXPECT(!ctrl.ShouldCapturePointer());
    EXPECT(ctrl.PointerDispatchMode() == nemc::InputMode::TouchEmulation);
    EXPECT(ctrl.HardwareKeyboardMode() == nemc::InputMode::NativeKbMouse);
    EXPECT(ctrl.TitleModeBadge() == "[Touch | Alt回视角]");

    // Spurious Guest lockCursor() while staying on hud_screen must NOT cancel Host Alt touch.
    ctrl.SyncRuntimeContext(true, false, 65'000'000LL, "hud_screen");
    ctrl.SyncRuntimeContext(true, true, 70'000'000LL, "hud_screen");
    EXPECT(ctrl.alt_simulate_touch_active());
    EXPECT(!ctrl.ShouldCapturePointer());

    // Auto-repeated Alt KeyDown must not flicker state.
    nemc::DesktopInputEvent alt_rep = alt_down;
    alt_rep.repeat_count = 1;
    ctrl.ObserveInputEvent(alt_rep, 80'000'000LL);
    EXPECT(ctrl.alt_simulate_touch_active());

    // Second Alt tap returns immediately to State A Captured3DLook.
    ctrl.ObserveInputEvent(alt_down, 100'000'000LL);
    EXPECT(!ctrl.alt_simulate_touch_active());
    ctrl.SyncRuntimeContext(true, true, 120'000'000LL, "hud_screen");
    EXPECT(ctrl.CurrentState() == InputContextState::Captured3DLook);
    EXPECT(ctrl.ShouldCapturePointer());

    // 5. Alt ON -> Esc key or Vanilla top_screen transition resets to State B FreeDesktopMouse.
    nemc::DesktopInputEvent alt_r_down = alt_down;
    alt_r_down.key_code = kAndroidKeyCodeAltRight;
    ctrl.ObserveInputEvent(alt_r_down, 200'000'000LL);
    ctrl.SyncRuntimeContext(true, false, 220'000'000LL, "hud_screen");
    EXPECT(ctrl.alt_simulate_touch_active());

    nemc::DesktopInputEvent esc_down{};
    esc_down.kind = nemc::DesktopInputKind::KeyDown;
    esc_down.key_code = kAndroidKeyCodeEscape;
    ctrl.ObserveInputEvent(esc_down, 250'000'000LL);
    EXPECT(!ctrl.alt_simulate_touch_active());
    EXPECT(ctrl.CurrentState() == InputContextState::FreeDesktopMouse);

    // 6. Anti-trap: Alt+Tab (WindowFocus lost) clears Host Alt touch mode cleanly.
    ctrl.SyncRuntimeContext(true, true, 300'000'000LL, "hud_screen");
    ctrl.ObserveInputEvent(alt_down, 310'000'000LL);
    EXPECT(ctrl.alt_simulate_touch_active());
    nemc::DesktopInputEvent focus_lost{};
    focus_lost.kind = nemc::DesktopInputKind::WindowFocus;
    focus_lost.focused = false;
    ctrl.ObserveInputEvent(focus_lost, 315'000'000LL);
    ctrl.SyncRuntimeContext(true, false, 320'000'000LL, "hud_screen");
    EXPECT(!ctrl.alt_simulate_touch_active() && ctrl.CurrentState() == InputContextState::FreeDesktopMouse);

    // 7. Cocos2d in-game modal (e.g. novice guide) forces FreeTouchPointer over both 3D look and Esc mouse.
    ctrl.SyncRuntimeContext(true, true, 400'000'000LL, "hud_screen", /*cocos_overlay_active=*/true);
    EXPECT(ctrl.CurrentState() == InputContextState::FreeTouchPointer);
    EXPECT(!ctrl.ShouldCapturePointer());
    EXPECT(ctrl.PointerDispatchMode() == nemc::InputMode::TouchEmulation);
    ctrl.SyncRuntimeContext(true, false, 420'000'000LL, "pause_screen", /*cocos_overlay_active=*/true);
    EXPECT(ctrl.CurrentState() == InputContextState::FreeTouchPointer);
    ctrl.SyncRuntimeContext(true, true, 440'000'000LL, "hud_screen", /*cocos_overlay_active=*/false);
    EXPECT(ctrl.CurrentState() == InputContextState::Captured3DLook);

    // 7. F8 manual override cycle: Auto -> ForceTouch -> ForceMouse -> Auto.
    EXPECT(ctrl.CycleOverrideMode() == InputOverrideMode::ForceTouch);
    EXPECT(ctrl.CurrentState() == InputContextState::FreeTouchPointer);
    EXPECT(ctrl.HardwareKeyboardMode() == nemc::InputMode::TouchEmulation);
    EXPECT(ctrl.TitleModeBadge() == "[Force Touch | F8]");

    ctrl.SyncRuntimeContext(false, false, 900'000'000LL);
    EXPECT(ctrl.CycleOverrideMode() == InputOverrideMode::ForceMouse);
    EXPECT(ctrl.CurrentState() == InputContextState::FreeDesktopMouse);
    EXPECT(ctrl.HardwareKeyboardMode() == nemc::InputMode::NativeKbMouse);
    EXPECT(ctrl.TitleModeBadge() == "[Force Mouse | F8]");

    EXPECT(ctrl.CycleOverrideMode() == InputOverrideMode::Auto);
    EXPECT(ctrl.CurrentState() == InputContextState::FreeTouchPointer);
    EXPECT(ctrl.TitleModeBadge() == "[CocosUI Touch]");
}

void TestFreeTouchPointerDispatchesTouchWhileKeepingKeyboardLive() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::jni::FakeJvm jvm(arena, thunks);
    EXPECT(jvm.Initialize(nemc::jni::FakeJvmConfig{.input_mode = nemc::InputMode::NativeKbMouse}).ok());
    EXPECT(thunks.Seal().ok());

    nemc::runtime::InputContextController ctrl(nemc::InputMode::NativeKbMouse);
    ctrl.SyncRuntimeContext(/*in_game=*/false, /*cursor_lock=*/false, 1'000'000LL);

    nemc::jni::MainActivityBridge bridge(jvm);
    bridge.SetInputMode(ctrl.PointerDispatchMode());
    jvm.SetInputMode(ctrl.HardwareKeyboardMode());

    nemc::jni::GameActivitySession sess{};
    sess.activity_obj = jvm.CreateMainActivity();
    sess.native_handle = 0x4444ULL;
    sess.on_touch_event_native = 0x8888ULL;
    sess.on_key_down_native = 0x9999ULL;

    // LMB click in Lobby/Alt touch mode emits SOURCE_TOUCHSCREEN (0x1002) with buttonState=0.
    auto click = bridge.PrepareInputDispatch(sess, {
        .kind = nemc::DesktopInputKind::PointerDown,
        .timestamp_ns = 50'000'000LL,
        .x = 320.0f,
        .y = 240.0f,
        .button_mask = nemc::kPointerButtonPrimary,
        .action_button = nemc::kPointerButtonPrimary,
    });
    EXPECT(click.fn_ptr == sess.on_touch_event_native);
    EXPECT(click.x_args[7] == nemc::kAndroidSourceTouchscreen);
    EXPECT(click.stack_args[5] == 0ULL && click.stack_args[6] == 0ULL);
    jvm.DeleteLocalRef(click.temp_jni_ref);

    // Keyboard (WASD/Alt) remains 100% live and FakeJvm keeps hardware keyboard mode active.
    EXPECT(jvm.input_mode() == nemc::InputMode::NativeKbMouse);
    auto key_w = bridge.PrepareInputDispatch(sess, {
        .kind = nemc::DesktopInputKind::KeyDown,
        .timestamp_ns = 55'000'000LL,
        .key_code = 51, // KEYCODE_W
    });
    EXPECT(key_w.fn_ptr == sess.on_key_down_native && key_w.temp_jni_ref != 0);
    jvm.DeleteLocalRef(key_w.temp_jni_ref);
}

void TestQ1GatesQ2OrderingAndWorldIdScriptGeneration() {
    using namespace nemc::runtime;

    // Q1 & Q2 launch-mode / opt-out hard gates.
    EXPECT(ShouldDismissLauncherUpdateUi(nemc::LaunchMode::SkipLobby, true));
    EXPECT(!ShouldDismissLauncherUpdateUi(nemc::LaunchMode::SkipLobby, false));
    EXPECT(!ShouldDismissLauncherUpdateUi(nemc::LaunchMode::Proxy, true));
    EXPECT(ShouldBootstrapOfflineCocosGui(nemc::LaunchMode::SkipLobby, true));
    EXPECT(!ShouldBootstrapOfflineCocosGui(nemc::LaunchMode::SkipLobby, false));
    EXPECT(!ShouldBootstrapOfflineCocosGui(nemc::LaunchMode::Proxy, true));

    const auto tmp_dir = std::filesystem::temp_directory_path() / "nemc_test_m13_input_world";
    struct Cleanup {
        std::filesystem::path d;
        ~Cleanup() { std::error_code ec; std::filesystem::remove_all(d, ec); }
    } cleanup{tmp_dir};
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);

    nemc::RuntimePaths paths = nemc::RuntimePaths::FromUserdataRoot(tmp_dir / "profile", tmp_dir);

    // 1. Q1 standalone dismiss script: exact 4 blocks, top-level engine_notify_handler_auto, BaseScene safe.
    const auto dismiss_py = StageDismissLauncherUpdateUiScript(paths);
    EXPECT(!dismiss_py.empty() && std::filesystem::exists(dismiss_py));
    const std::string dsrc = ReadAllText(dismiss_py);
    EXPECT(dsrc.find("MUI.EnableRenderLoadingScreen(False)") != std::string::npos);
    EXPECT(dsrc.find("_ll.show_patch_loading_ui = lambda") != std::string::npos);
    EXPECT(dsrc.find("_ll.show_tip_window = lambda") != std::string::npos);
    EXPECT(dsrc.find("patch_tip_window") != std::string::npos);
    EXPECT(dsrc.find("_nemc_q1_start_wrapped") != std::string::npos);
    EXPECT(dsrc.find("import engine_notify_handler_auto as _enha") != std::string::npos);
    EXPECT(dsrc.find("framework.engine_notify_handler_auto") == std::string::npos);
    EXPECT(dsrc.find("_nemc_q1_tip_wrapped") != std::string::npos);
    EXPECT(dsrc.find("_nemc_q1_fail_wrapped") != std::string::npos);
    EXPECT(dsrc.find("ev_login_stage_fail") != std::string::npos);
    EXPECT(dsrc.find("on_click_retry_login_fail") != std::string::npos);
    EXPECT(dsrc.find("not getattr(_mod, 'launch_finished', False)") != std::string::npos);
    EXPECT(dsrc.find("BaseScene") == std::string::npos);

    // 2. Q2 + Q5b full enter-world script: verify strict ordering & --world save re-entry.
    const auto enter_py = StageEnterWorldScript(
        "MyDevWorld", nemc::WorldType::Flat, paths,
        /*hide_launcher_update_ui=*/true, /*offline_cocos_gui=*/true, "existing_save_42");
    EXPECT(!enter_py.empty() && std::filesystem::exists(enter_py));
    const std::string esrc = ReadAllText(enter_py);

    const auto pos_q1_wrap = esrc.find("_nemc_q1_start_wrapped");
    const auto pos_q2_wrap = esrc.find("_nemc_q2_start_wrapped");
    const auto pos_init_player = esrc.find("InitOfflinePlayer('10001', 'DevPlayer')");
    const auto pos_offline_start = esrc.find("set_offline_start('1')");
    const auto pos_switch_idle = esrc.find("switch_to_idle = lambda self, auto_login=False: None");
    const auto pos_ui_init = esrc.find("_uim.init()");
    const auto pos_launch_fin = esrc.find("_ll.launch_finished = True");

    EXPECT(pos_q1_wrap != std::string::npos && pos_q2_wrap != std::string::npos && pos_q1_wrap < pos_q2_wrap);
    EXPECT(pos_init_player != std::string::npos && pos_offline_start != std::string::npos &&
           pos_switch_idle != std::string::npos && pos_ui_init != std::string::npos &&
           pos_launch_fin != std::string::npos);
    EXPECT(pos_init_player < pos_offline_start);
    EXPECT(pos_offline_start < pos_switch_idle);
    EXPECT(pos_switch_idle < pos_ui_init);
    EXPECT(pos_ui_init < pos_launch_fin);

    // Q5b --world lookup scans sharing/minecraftWorlds (with level.dat + levelname.txt) BEFORE can_play_world.
    const auto pos_sharing = esrc.find("/storage/emulated/0/Android/data/com.netease.x19/files/sharing/minecraftWorlds");
    const auto pos_level_dat = esrc.find("'level.dat'");
    const auto pos_can_play = esrc.find("world.can_play_world(matched_id)");
    EXPECT(esrc.find("target_wid = 'existing_save_42'") != std::string::npos);
    EXPECT(pos_sharing != std::string::npos && pos_level_dat != std::string::npos &&
           pos_can_play != std::string::npos && pos_sharing < pos_can_play);
    EXPECT(esrc.find("levelname.txt") != std::string::npos);
    EXPECT(esrc.find("world.can_play_world(target)") == std::string::npos);

    // 3. Default lightweight skip-lobby (offline_cocos_gui=false) & --show-update-ui omit Q1 & Q2 cleanly.
    const auto bare_py = StageEnterWorldScript(
        "BareWorld", nemc::WorldType::Infinite, paths,
        /*hide_launcher_update_ui=*/false, /*offline_cocos_gui=*/false, "",
        {"rp_pack_aaa"}, {"bp_pack_bbb", "bp_pack_ccc"});
    const std::string bsrc = ReadAllText(bare_py);
    EXPECT(bsrc.find("_nemc_q1_tip_wrapped") == std::string::npos);
    EXPECT(bsrc.find("_nemc_q2_bootstrap") == std::string::npos);
    EXPECT(bsrc.find("is_flat = False") != std::string::npos);
    // Exact world.play_world arg order: (lid, name, rp_names, bp_names, pinfo, None, misc_info, None).
    EXPECT(bsrc.find("rp_names = ['rp_pack_aaa']") != std::string::npos);
    EXPECT(bsrc.find("bp_names = ['bp_pack_bbb', 'bp_pack_ccc']") != std::string::npos);
    EXPECT(bsrc.find("base = [lid, name, rp_names, bp_names, pinfo, None, {'multiplayer_game_type': 0}, None]") != std::string::npos);
    // Dev defaults applied via world.set_world_info only after world.create_world (never on re-entry).
    const auto pos_create = bsrc.find("_call_create(world.create_world, lid)");
    const auto pos_set_info = bsrc.find("world.set_world_info(lid,");
    const auto pos_reenter = bsrc.find("reenter=True");
    EXPECT(pos_create != std::string::npos && pos_set_info != std::string::npos &&
           pos_reenter != std::string::npos && pos_reenter < pos_create && pos_create < pos_set_info);
    EXPECT(bsrc.find("'keep_inventory': True") != std::string::npos);

    // 4. ForceMouse override keeps ShouldCapturePointer() true across bare Alt KeyDown.
    InputContextController fm_ctrl(nemc::InputMode::NativeKbMouse);
    fm_ctrl.SyncRuntimeContext(true, true, 500'000'000LL, "hud_screen", false);
    EXPECT(fm_ctrl.CycleOverrideMode() == InputOverrideMode::ForceTouch);
    EXPECT(fm_ctrl.CycleOverrideMode() == InputOverrideMode::ForceMouse);
    EXPECT(fm_ctrl.ShouldCapturePointer());
    nemc::DesktopInputEvent alt_ev{.kind = nemc::DesktopInputKind::KeyDown, .key_code = kAndroidKeyCodeAltLeft};
    fm_ctrl.ObserveInputEvent(alt_ev, 510'000'000LL);
    EXPECT(fm_ctrl.ShouldCapturePointer() && !fm_ctrl.ShouldSwallowGuestKeyEvent(alt_ev));

    // 4. Guest Python execfile virtual paths must never contain Windows drive letters or backslashes.
    const std::string v_stage = nemc::RuntimePaths::GuestPyScriptStagePath();
    const std::string v_out = nemc::RuntimePaths::GuestPyScriptOutputPath();
    EXPECT(v_stage.rfind("/data/user/0/com.netease.x19/files/", 0) == 0 &&
           v_stage.find(':') == std::string::npos && v_stage.find('\\') == std::string::npos);
    EXPECT(v_out.rfind("/data/user/0/com.netease.x19/files/", 0) == 0 &&
           v_out.find(':') == std::string::npos && v_out.find('\\') == std::string::npos);
}

} // namespace

void RunM13InputWorldTests() {
    TestThreeStateInputAndAltTransitions();
    TestFreeTouchPointerDispatchesTouchWhileKeepingKeyboardLive();
    TestQ1GatesQ2OrderingAndWorldIdScriptGeneration();
}
