// SPDX-License-Identifier: Apache-2.0
// Resolves real libminecraftpe.so AGDK GameActivity and MainActivity JNI lifecycle entry points.
#include "nemc/jni/main_activity_bridge.hpp"

#include <array>
#include <mutex>
#include <system_error>

namespace nemc::jni {

namespace {

struct SessionPointerState {
    const MainActivityBridge* bridge = nullptr;
    const GameActivitySession* session = nullptr;
    std::uint64_t native_handle = 0;
    std::uint32_t mouse_buttons_down = 0;
    bool last_was_touch = false;
    bool last_is_relative = false;
    bool touch_down_tracked = false;
    float last_x = 0.0f;
    float last_y = 0.0f;
};

enum class ProtocolFlushAction : std::uint8_t {
    None = 0,
    FlushMouseButtonsUp = 1, // Synthetic SOURCE_MOUSE(_RELATIVE) ACTION_UP buttonState=0
    FlushTouchCancel = 2,    // Synthetic SOURCE_TOUCHSCREEN ACTION_CANCEL (3)
};

[[nodiscard]] ProtocolFlushAction ComputeProtocolTransitionFlush(
    const SessionPointerState& prev,
    bool next_touch,
    const DesktopInputEvent& next_ev,
    bool session_touch_active) noexcept {
    if (next_touch && prev.mouse_buttons_down != 0) {
        return ProtocolFlushAction::FlushMouseButtonsUp;
    }
    if (!next_touch && (prev.touch_down_tracked || session_touch_active)) {
        return ProtocolFlushAction::FlushTouchCancel;
    }
    if (!prev.last_was_touch && !next_touch && prev.mouse_buttons_down != 0 &&
        next_ev.is_relative != prev.last_is_relative &&
        next_ev.kind == DesktopInputKind::PointerMove && next_ev.button_mask != 0) {
        return ProtocolFlushAction::FlushMouseButtonsUp;
    }
    return ProtocolFlushAction::None;
}

constexpr std::size_t kMaxTrackedSessions = 16;
std::mutex g_session_ptr_mu;
std::array<SessionPointerState, kMaxTrackedSessions> g_session_ptr_states{};
std::size_t g_next_evict_slot = 0;

void ResetBridgePointerStates(const MainActivityBridge* bridge,
                              const GameActivitySession* session = nullptr) noexcept {
    std::lock_guard<std::mutex> lk(g_session_ptr_mu);
    for (auto& st : g_session_ptr_states) {
        if (st.bridge == bridge && (session == nullptr || st.session == session)) {
            st = SessionPointerState{};
        }
    }
}

SessionPointerState& AcquirePointerStateLocked(const MainActivityBridge* bridge,
                                               const GameActivitySession& s) noexcept {
    for (auto& st : g_session_ptr_states) {
        if (st.bridge == bridge && st.session == &s) {
            if (st.native_handle != s.native_handle) {
                st = SessionPointerState{};
                st.bridge = bridge;
                st.session = &s;
                st.native_handle = s.native_handle;
            }
            return st;
        }
    }
    for (auto& st : g_session_ptr_states) {
        if (st.bridge == nullptr) {
            st = SessionPointerState{};
            st.bridge = bridge;
            st.session = &s;
            st.native_handle = s.native_handle;
            return st;
        }
    }
    auto& st = g_session_ptr_states[g_next_evict_slot++ % kMaxTrackedSessions];
    st = SessionPointerState{};
    st.bridge = bridge;
    st.session = &s;
    st.native_handle = s.native_handle;
    return st;
}

} // namespace

MainActivityBridge::MainActivityBridge(FakeJvm& jvm) : jvm_(jvm) {
    ResetBridgePointerStates(this);
}

MainActivityBootPlan MainActivityBridge::InspectBootPlan(const elf::Linker& linker) const {
    MainActivityBootPlan plan{};
    for (const auto& mod : linker.modules()) {
        plan.total_init_constructors += mod.init_array_addrs.size();
        if (mod.name == "libminecraftpe.so") {
            plan.jni_onload = mod.jni_onload_addr;
            for (const auto& exp : mod.java_exports) {
                if (exp.rfind("Java_com_mojang_minecraftpe_MainActivity_", 0) == 0) {
                    ++plan.total_main_activity_exports;
                }
            }
        } else if (mod.name == "libfmod.so") {
            plan.fmod_jni_onload = mod.jni_onload_addr;
        } else if (mod.name == "libPlayFabMultiplayer.so") {
            plan.playfab_jni_onload = mod.jni_onload_addr;
        }
    }

    plan.game_activity_init = linker.FindExportedSymbol(
        "Java_com_google_androidgamesdk_GameActivity_initializeNativeCode");
    plan.native_launch_command = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_MainActivity_nativeLaunchCommand");
    plan.native_custom_command = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_MainActivity_nativeCustomCommand");
    plan.native_js_call = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_MainActivity_nativeJsCall");
    plan.native_is_in_game = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_MainActivity_nativeIsInGame");
    plan.native_get_python_stack = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_MainActivity_nativeGetPythonMainThreadStack");
    plan.native_on_destroy = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_MainActivity_nativeOnDestroy");
    plan.native_shutdown = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_MainActivity_nativeShutdown");
    plan.native_is_engine_ready = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_MainActivity_nativeIsEngineReady");
    plan.native_get_engine_version = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_MainActivity_nativeGetEngineVersion");
    plan.native_get_game_sem_ver = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_MainActivity_nativeGetGameSemVerString");
    plan.native_resize = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_MainActivity_nativeResize");
    plan.native_set_textbox_text = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_MainActivity_nativeSetTextboxText");
    plan.native_return_key_pressed = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_MainActivity_nativeReturnKeyPressed");
    plan.native_backspace_pressed = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_MainActivity_nativeBackSpacePressed");
    plan.native_back_pressed = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_MainActivity_nativeBackPressed");
    plan.on_rngl_surface_init = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_MainActivity_onRNGLSurfaceInit");
    plan.on_rngl_surface_created = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_MainActivity_onRNGLSurfaceCreated");
    plan.on_rngl_surface_changed = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_MainActivity_onRNGLSurfaceChanged");
    plan.on_rngl_surface_enable = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_MainActivity_onRNGLSurfaceEnable");
    plan.on_rngl_surface_destroyed = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_MainActivity_onRNGLSurfaceDestroyed");
    plan.on_rngl_surface_release = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_MainActivity_onRNGLSurfaceRelease");
    plan.cocos_font_register_class = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_CocosUIMTextFont_nativeRegisterClass");
    plan.cocos_font_init_bitmap_dc = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_CocosUIMTextFont_nativeInitBitmapDC");
    plan.cocos_kb_register_class = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_CocosUIKeyboard_NativeRegisterClass");
    plan.cocos_kb_on_text_changed = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_CocosUIKeyboard_OnTextChanged");
    plan.cocos_kb_on_input_finish = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_CocosUIKeyboard_OnInputFinish");
    plan.cocos_kb_on_height_changed = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_CocosUIKeyboard_OnHeightChanged");
    plan.sdk_finish_init = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_SdkCallback_nativeFinishInit");
    plan.sdk_login_done = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_SdkCallback_nativeLoginDone");
    plan.sdk_protocol_finish = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_SdkCallback_nativeProtocolFinish");
    plan.sdk_extend_func_call = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_SdkCallback_nativeExtendFuncCall");
    plan.http_on_request_completed = linker.FindExportedSymbol(
        "Java_com_xbox_httpclient_HttpClientRequest_OnRequestCompleted");
    plan.http_on_request_failed = linker.FindExportedSymbol(
        "Java_com_xbox_httpclient_HttpClientRequest_OnRequestFailed");
    plan.http_native_read = linker.FindExportedSymbol(
        "Java_com_xbox_httpclient_HttpClientRequestBody_00024NativeInputStream_nativeRead");
    plan.http_native_write = linker.FindExportedSymbol(
        "Java_com_xbox_httpclient_HttpClientResponse_00024NativeOutputStream_nativeWrite");
    plan.native_create_login_scene = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_MainActivity_nativeCreateLoginScene");
    plan.native_get_login_stage = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_MainActivity_nativeGetLoginStage");
    plan.native_get_login_token = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_MainActivity_nativeGetLoginToken");
    plan.network_monitor_update_status = linker.FindExportedSymbol(
        "Java_com_mojang_minecraftpe_NetworkMonitor_nativeUpdateNetworkStatus");
    return plan;
}

GameActivitySession MainActivityBridge::PrepareSession(const RuntimePaths& paths) const {
    paths.EnsureDirectories();
    ResetBridgePointerStates(this);

    GameActivitySession s{};
    s.activity_obj = jvm_.CreateMainActivity();
    s.asset_manager_obj = jvm_.CreateAssetManager();
    s.surface_obj = jvm_.CreateSurface();
    s.config_obj = jvm_.CreateConfiguration();
    s.internal_dir_str = jvm_.CreateString(std::string(kGuestInternalDir));
    s.obb_dir_str = jvm_.CreateString(std::string(kGuestObbDir));
    s.external_dir_str = jvm_.CreateString(std::string(kGuestExternalDir));
    return s;
}

void MainActivityBridge::ResolveRegisteredNatives(GameActivitySession& s) const {
    ResetBridgePointerStates(this, &s);
    constexpr std::string_view kCls = "com/google/androidgamesdk/GameActivity";
    s.on_start_native = jvm_.FindRegisteredNative(kCls, "onStartNative");
    s.on_resume_native = jvm_.FindRegisteredNative(kCls, "onResumeNative");
    s.on_surface_created_native = jvm_.FindRegisteredNative(kCls, "onSurfaceCreatedNative");
    s.on_surface_changed_native = jvm_.FindRegisteredNative(kCls, "onSurfaceChangedNative");
    s.on_surface_redraw_native = jvm_.FindRegisteredNative(kCls, "onSurfaceRedrawNeededNative");
    s.on_window_focus_native = jvm_.FindRegisteredNative(kCls, "onWindowFocusChangedNative");
    s.on_pause_native = jvm_.FindRegisteredNative(kCls, "onPauseNative");
    s.on_surface_destroyed_native = jvm_.FindRegisteredNative(kCls, "onSurfaceDestroyedNative");
    s.on_stop_native = jvm_.FindRegisteredNative(kCls, "onStopNative");
    s.terminate_native = jvm_.FindRegisteredNative(kCls, "terminateNativeCode");
    s.on_touch_event_native = jvm_.FindRegisteredNative(kCls, "onTouchEventNative");
    s.on_key_down_native = jvm_.FindRegisteredNative(kCls, "onKeyDownNative");
    s.on_key_up_native = jvm_.FindRegisteredNative(kCls, "onKeyUpNative");
    s.on_text_input_native = jvm_.FindRegisteredNative(kCls, "onTextInputEventNative");
}

InputDispatchCall MainActivityBridge::PrepareInputDispatch(GameActivitySession& s,
                                                           const DesktopInputEvent& ev) const {
    InputDispatchCall call{};
    const GuestAddr env = jvm_.jni_env_ptr();
    switch (ev.kind) {
        case DesktopInputKind::CloseRequested:
            call.label = "Window.CloseRequested";
            call.close_requested = true;
            return call;
        case DesktopInputKind::ToggleInputMode:
            call.label = "Input.ToggleMode";
            return call;
        case DesktopInputKind::TextChar:
            call.label = "Input.TextChar";
            return call;
        case DesktopInputKind::WindowResize:
            call.label = "GameActivity.onSurfaceChangedNative(resize)";
            call.fn_ptr = s.on_surface_changed_native;
            call.x_args = {env, s.activity_obj, s.native_handle, s.surface_obj, 1ULL, ev.width, ev.height, 0ULL};
            return call;
        case DesktopInputKind::WindowFocus:
            if (!ev.focused) {
                s.touch_down_active = false;
                std::lock_guard<std::mutex> lk(g_session_ptr_mu);
                auto& pst = AcquirePointerStateLocked(this, s);
                pst.touch_down_tracked = false;
                pst.mouse_buttons_down = 0;
            }
            call.label = "GameActivity.onWindowFocusChangedNative";
            call.fn_ptr = s.on_window_focus_native;
            call.x_args = {env, s.activity_obj, s.native_handle, ev.focused ? 1ULL : 0ULL, 0ULL, 0ULL, 0ULL, 0ULL};
            return call;
        case DesktopInputKind::KeyDown:
        case DesktopInputKind::KeyUp: {
            const bool is_up = (ev.kind == DesktopInputKind::KeyUp);
            call.label = is_up ? "GameActivity.onKeyUpNative" : "GameActivity.onKeyDownNative";
            call.fn_ptr = is_up ? s.on_key_up_native : s.on_key_down_native;
            if (call.fn_ptr != 0) {
                call.temp_jni_ref = jvm_.CreateKeyEvent(ev);
                call.x_args = {env, s.activity_obj, s.native_handle, call.temp_jni_ref, 0ULL, 0ULL, 0ULL, 0ULL};
            }
            return call;
        }
        case DesktopInputKind::PointerDown:
        case DesktopInputKind::PointerMove:
        case DesktopInputKind::PointerUp:
        case DesktopInputKind::PointerWheel: {
            call.label = "GameActivity.onTouchEventNative";
            call.fn_ptr = s.on_touch_event_native;
            if (call.fn_ptr == 0) return call;

            DesktopInputEvent eff = ev;
            const bool touch_mode = (input_mode_ == InputMode::TouchEmulation);
            const std::int64_t ev_ms = eff.timestamp_ns / 1'000'000LL;
            auto emit_motion = [&](const DesktopInputEvent& mev, bool as_touch, std::int32_t action,
                                   std::uint64_t source, std::uint64_t action_button,
                                   std::uint64_t button_state) {
                const std::int64_t down_ms = (s.last_pointer_down_ms > 0) ? s.last_pointer_down_ms : ev_ms;
                call.temp_jni_ref = jvm_.CreateMotionEvent(mev, as_touch, down_ms);
                // AGDK signature: (JMotionEvent;IIIIIJJIIIIIIFF)Z -> x0..x7 + s0..s1 + 9 AAPCS64 stack slots.
                call.x_args = {env, s.activity_obj, s.native_handle, call.temp_jni_ref, 1ULL, 0ULL, 1ULL, source};
                call.s_args = {1.0f, 1.0f};
                call.has_fp_args = true;
                call.stack_args = {
                    static_cast<std::uint64_t>(static_cast<std::int64_t>(action)),
                    static_cast<std::uint64_t>(ev_ms),
                    static_cast<std::uint64_t>(down_ms),
                    0ULL,
                    static_cast<std::uint64_t>(mev.meta_state),
                    action_button,
                    button_state,
                    0ULL,
                    0ULL,
                };
            };

            std::lock_guard<std::mutex> lk(g_session_ptr_mu);
            auto& pst = AcquirePointerStateLocked(this, s);
            const auto flush = ComputeProtocolTransitionFlush(pst, touch_mode, eff, s.touch_down_active);
            if (flush == ProtocolFlushAction::FlushMouseButtonsUp) {
                const std::uint32_t stuck = pst.mouse_buttons_down;
                const bool was_rel = pst.last_is_relative;
                pst.mouse_buttons_down = 0;
                pst.last_was_touch = touch_mode;
                pst.last_is_relative = !touch_mode && eff.is_relative;
                DesktopInputEvent flush_ev{};
                flush_ev.kind = DesktopInputKind::PointerUp;
                flush_ev.timestamp_ns = eff.timestamp_ns;
                flush_ev.x = pst.last_x;
                flush_ev.y = pst.last_y;
                flush_ev.button_mask = 0;
                flush_ev.action_button = stuck;
                flush_ev.is_relative = was_rel;
                flush_ev.meta_state = eff.meta_state;
                const std::uint64_t src = was_rel ? kAndroidSourceMouseRelative : kAndroidSourceMouse;
                emit_motion(flush_ev, false, kAndroidMotionActionUp, src, stuck, 0ULL);
                return call;
            }
            if (flush == ProtocolFlushAction::FlushTouchCancel) {
                s.touch_down_active = false;
                pst.touch_down_tracked = false;
                pst.last_was_touch = false;
                DesktopInputEvent cancel_ev{};
                cancel_ev.kind = DesktopInputKind::PointerUp;
                cancel_ev.pointer_id = -1; // Sentinel mapped to ACTION_CANCEL in CreateMotionEvent.
                cancel_ev.timestamp_ns = eff.timestamp_ns;
                cancel_ev.x = pst.last_x;
                cancel_ev.y = pst.last_y;
                cancel_ev.meta_state = eff.meta_state;
                emit_motion(cancel_ev, true, kAndroidMotionActionCancel, kAndroidSourceTouchscreen, 0ULL, 0ULL);
                return call;
            }

            if (touch_mode) {
                if (eff.kind == DesktopInputKind::PointerWheel) {
                    call.fn_ptr = 0;
                    return call;
                }
                if (eff.kind == DesktopInputKind::PointerDown) {
                    const bool primary = ((eff.action_button & kPointerButtonPrimary) != 0) ||
                                         (eff.action_button == 0 && (eff.button_mask & kPointerButtonPrimary) != 0);
                    if (!primary || s.touch_down_active) {
                        call.fn_ptr = 0;
                        return call;
                    }
                    s.touch_down_active = true;
                    s.last_pointer_down_ms = ev_ms;
                    pst.touch_down_tracked = true;
                } else if (eff.kind == DesktopInputKind::PointerMove) {
                    if (!s.touch_down_active || (eff.button_mask & kPointerButtonPrimary) == 0) {
                        call.fn_ptr = 0;
                        return call;
                    }
                } else if (eff.kind == DesktopInputKind::PointerUp) {
                    const bool primary = ((eff.action_button & kPointerButtonPrimary) != 0) ||
                                         (eff.action_button == 0 && eff.button_mask == 0);
                    if (!s.touch_down_active || !primary) {
                        call.fn_ptr = 0;
                        return call;
                    }
                    s.touch_down_active = false;
                    pst.touch_down_tracked = false;
                }
                pst.last_was_touch = true;
                pst.last_is_relative = false;
                pst.last_x = eff.x;
                pst.last_y = eff.y;
                eff.is_relative = false;
                eff.pointer_id = 0;
                eff.button_mask = 0;
                eff.action_button = 0;
                eff.dx = 0.0f;
                eff.dy = 0.0f;
                eff.wheel_x = 0.0f;
                eff.wheel_y = 0.0f;
                std::int32_t action = kAndroidMotionActionMove;
                if (eff.kind == DesktopInputKind::PointerDown) action = kAndroidMotionActionDown;
                else if (eff.kind == DesktopInputKind::PointerUp) action = kAndroidMotionActionUp;
                emit_motion(eff, true, action, kAndroidSourceTouchscreen, 0ULL, 0ULL);
                return call;
            }

            if (eff.kind == DesktopInputKind::PointerDown || s.last_pointer_down_ms == 0) {
                s.last_pointer_down_ms = ev_ms;
            }

            std::int32_t action = kAndroidMotionActionMove;
            if (eff.kind == DesktopInputKind::PointerDown) action = kAndroidMotionActionDown;
            else if (eff.kind == DesktopInputKind::PointerUp) action = kAndroidMotionActionUp;
            else if (eff.kind == DesktopInputKind::PointerWheel) action = kAndroidMotionActionScroll;
            else if (!eff.is_relative && eff.button_mask == 0) action = kAndroidMotionActionHoverMove;

            const std::uint64_t source = eff.is_relative
                ? static_cast<std::uint64_t>(kAndroidSourceMouseRelative)
                : static_cast<std::uint64_t>(kAndroidSourceMouse);
            const std::uint64_t action_button = (eff.action_button != 0) ? eff.action_button : eff.button_mask;
            const std::uint64_t button_state = static_cast<std::uint64_t>(eff.button_mask);
            pst.mouse_buttons_down = eff.button_mask;
            pst.last_was_touch = false;
            pst.last_is_relative = eff.is_relative;
            pst.last_x = eff.x;
            pst.last_y = eff.y;
            emit_motion(eff, false, action, source, action_button, button_state);
            return call;
        }
    }
    return call;
}

} // namespace nemc::jni
