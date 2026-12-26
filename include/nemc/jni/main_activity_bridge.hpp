// SPDX-License-Identifier: Apache-2.0
// Inspects and orchestrates real AGDK GameActivity and MainActivity JNI lifecycle bindings.
#pragma once

#include "nemc/common/input_event.hpp"
#include "nemc/common/runtime_paths.hpp"
#include "nemc/common/types.hpp"
#include "nemc/elf/linker.hpp"
#include "nemc/jni/fake_jvm.hpp"
#include "nemc/jni/lobby_bridge.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace nemc::jni {

struct MainActivityBootPlan {
    GuestAddr jni_onload = 0;
    GuestAddr fmod_jni_onload = 0;
    GuestAddr playfab_jni_onload = 0;
    GuestAddr game_activity_init = 0;
    GuestAddr native_launch_command = 0;
    GuestAddr native_custom_command = 0;
    GuestAddr native_js_call = 0;
    GuestAddr native_is_in_game = 0;
    GuestAddr native_get_python_stack = 0;
    GuestAddr native_on_destroy = 0;
    GuestAddr native_shutdown = 0;
    GuestAddr native_is_engine_ready = 0;
    GuestAddr native_get_engine_version = 0;
    GuestAddr native_get_game_sem_ver = 0;
    GuestAddr native_resize = 0;
    GuestAddr native_set_textbox_text = 0;
    GuestAddr native_return_key_pressed = 0;
    GuestAddr native_backspace_pressed = 0;
    GuestAddr native_back_pressed = 0;
    GuestAddr on_rngl_surface_init = 0;
    GuestAddr on_rngl_surface_created = 0;
    GuestAddr on_rngl_surface_changed = 0;
    GuestAddr on_rngl_surface_enable = 0;
    GuestAddr on_rngl_surface_destroyed = 0;
    GuestAddr on_rngl_surface_release = 0;
    GuestAddr cocos_font_register_class = 0;
    GuestAddr cocos_font_init_bitmap_dc = 0;
    GuestAddr cocos_kb_register_class = 0;
    GuestAddr cocos_kb_on_text_changed = 0;
    GuestAddr cocos_kb_on_input_finish = 0;
    GuestAddr cocos_kb_on_height_changed = 0;
    GuestAddr sdk_finish_init = 0;
    GuestAddr sdk_login_done = 0;
    GuestAddr sdk_protocol_finish = 0;
    GuestAddr sdk_extend_func_call = 0;
    GuestAddr http_on_request_completed = 0;
    GuestAddr http_on_request_failed = 0;
    GuestAddr http_native_read = 0;
    GuestAddr http_native_write = 0;
    GuestAddr native_create_login_scene = 0;
    GuestAddr native_get_login_stage = 0;
    GuestAddr native_get_login_token = 0;
    GuestAddr network_monitor_update_status = 0;
    std::size_t total_main_activity_exports = 0;
    std::size_t total_init_constructors = 0;
};

struct GameActivitySession {
    std::uint64_t activity_obj = 0;
    std::uint64_t asset_manager_obj = 0;
    std::uint64_t surface_obj = 0;
    std::uint64_t config_obj = 0;
    std::uint64_t internal_dir_str = 0;
    std::uint64_t obb_dir_str = 0;
    std::uint64_t external_dir_str = 0;
    std::uint64_t native_handle = 0;

    GuestAddr on_start_native = 0;
    GuestAddr on_resume_native = 0;
    GuestAddr on_surface_created_native = 0;
    GuestAddr on_surface_changed_native = 0;
    GuestAddr on_surface_redraw_native = 0;
    GuestAddr on_window_focus_native = 0;
    GuestAddr on_pause_native = 0;
    GuestAddr on_surface_destroyed_native = 0;
    GuestAddr on_stop_native = 0;
    GuestAddr terminate_native = 0;
    GuestAddr on_touch_event_native = 0;
    GuestAddr on_key_down_native = 0;
    GuestAddr on_key_up_native = 0;
    GuestAddr on_text_input_native = 0;
    std::int64_t last_pointer_down_ms = 0;
    bool touch_down_active = false;
};

struct InputDispatchCall {
    std::string label;
    GuestAddr fn_ptr = 0;
    std::array<std::uint64_t, 8> x_args{};
    std::array<float, 2> s_args{0.0f, 0.0f};
    bool has_fp_args = false;
    std::vector<std::uint64_t> stack_args;
    std::uint64_t temp_jni_ref = 0;
    bool close_requested = false;
};

// Phase-1 Game-Core-First AGDK GameActivity + MainActivity lifecycle bridge.
class MainActivityBridge {
public:
    explicit MainActivityBridge(FakeJvm& jvm);

    [[nodiscard]] MainActivityBootPlan InspectBootPlan(const elf::Linker& linker) const;
    [[nodiscard]] GameActivitySession PrepareSession(const RuntimePaths& paths) const;
    void ResolveRegisteredNatives(GameActivitySession& session) const;
    [[nodiscard]] InputDispatchCall PrepareInputDispatch(GameActivitySession& session,
                                                         const DesktopInputEvent& ev) const;
    void SetInputMode(InputMode mode) noexcept { input_mode_ = mode; }
    [[nodiscard]] InputMode input_mode() const noexcept { return input_mode_; }
    InputMode ToggleInputMode() noexcept {
        input_mode_ = (input_mode_ == InputMode::NativeKbMouse)
                          ? InputMode::TouchEmulation
                          : InputMode::NativeKbMouse;
        return input_mode_;
    }
    void AttachLauncherBridge(ILauncherBridge* launcher) noexcept {
        launcher_ = launcher;
        jvm_.SetLauncherBridge(launcher);
    }

private:
    FakeJvm& jvm_;
    ILauncherBridge* launcher_ = nullptr;
    InputMode input_mode_ = InputMode::NativeKbMouse;
};

} // namespace nemc::jni
