// SPDX-License-Identifier: Apache-2.0
// Private L4 helpers for JS/Python script dispatch, Bedrock top_screen progress, and capture timing.
// Keeps engine_run.cpp and run_helpers.hpp modular and strictly below the 350-line scale budget.
#pragma once

#include "nemc/common/atomic_file.hpp"
#include "nemc/common/json_mini.hpp"
#include "nemc/common/log.hpp"
#include "nemc/jni/fake_jvm.hpp"
#include "nemc/jni/main_activity_bridge.hpp"
#include "nemc/runtime/engine.hpp"
#include "nemc/runtime/input_context.hpp"
#include "nemc/thunk/graphics_backend.hpp"
#include "runtime/scripts/plain_py_loader.hpp"
#include "runtime/scripts/runtime_hooks.hpp"
#include "runtime/world_entry.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace nemc::runtime::detail {

// Translates a staged file under internal_dir to a pure Android POSIX virtual path for Guest Python.
inline std::string ToGuestInternalVirtualPath(const std::filesystem::path& host_path,
                                              const RuntimePaths& paths) {
    std::error_code ec;
    const auto canon_file = RuntimePaths::Canonicalize(host_path);
    const auto canon_base = RuntimePaths::Canonicalize(paths.internal_dir);
    const auto rel = std::filesystem::relative(canon_file, canon_base, ec);
    if (!ec && !rel.empty()) {
        const std::string rel_s = HostPathToGenericUtf8(rel);
        if (rel_s != "." && rel_s.rfind("..", 0) != 0) {
            return RuntimePaths::GuestInternalPathFor(rel_s);
        }
    }
    return RuntimePaths::GuestInternalPathFor(HostPathToGenericUtf8(host_path.filename()));
}

inline std::string BuildPythonEvalJson(std::string_view expr) {
    return "{\"module_name\":\"__builtin__\",\"func_name\":\"eval\",\"args\":[\"" +
           JsonEscapeString(expr) + "\"],\"use_instance\":false}";
}

inline std::string BuildPythonExecFileJson(const std::filesystem::path& py_path,
                                           const RuntimePaths& paths) {
    std::error_code ec;
    const auto staged = paths.PyScriptStagePath();
    const auto out_file = paths.PyScriptOutputPath();
    std::filesystem::create_directories(paths.internal_dir, ec);
    std::filesystem::remove(out_file, ec);
    if (RuntimePaths::Canonicalize(py_path) != RuntimePaths::Canonicalize(staged)) {
        std::filesystem::copy_file(py_path, staged, std::filesystem::copy_options::overwrite_existing, ec);
    }
    const std::string v_script = RuntimePaths::GuestPyScriptStagePath();
    const std::string v_out = RuntimePaths::GuestPyScriptOutputPath();
    return "{\"module_name\":\"__builtin__\",\"func_name\":\"execfile\",\"args\":[\"" +
           JsonEscapeString(v_script) + "\",{\"CODE_PATH\":\"" + JsonEscapeString(v_script) +
           "\",\"OUT_PATH\":\"" + JsonEscapeString(v_out) + "\"}],\"use_instance\":false}";
}

inline std::string BuildDirectPythonExecFileJson(const std::filesystem::path& script_path,
                                                 const RuntimePaths& paths) {
    const std::string v_script = ToGuestInternalVirtualPath(script_path, paths);
    return "{\"module_name\":\"__builtin__\",\"func_name\":\"execfile\",\"args\":[\"" +
           JsonEscapeString(v_script) + "\",{}],\"use_instance\":false}";
}

inline std::filesystem::path StagePostInGameRevealScript(const RuntimePaths& paths) {
    return WriteStagedScript(paths, "nemc_reveal_world.py", [](std::ostream& ofs) {
        ofs << "import traceback\nlog = []\n";
        AppendDismissLauncherUpdateUiPy(ofs);
        ofs << "try:\n    import MUI, _gui\n    log.append('cocos_ready=' + repr(MUI.QueryCocosReady()) + ' top=' + repr(_gui.get_top_screen()))\n"
            << "except Exception as e:\n    log.append('diag_err=' + repr(e))\n"
            << "try:\n    if 'OUT_PATH' in globals() and OUT_PATH:\n        with open(OUT_PATH, 'wb') as f: f.write('\\n'.join(log) + '\\n')\nexcept Exception: pass\n";
    });
}

struct JsRetrySlot {
    std::uint64_t cb_handle = 0;
    int attempts = 0;
    bool done = false;
    std::chrono::steady_clock::time_point last_attempt_tp{};
};

struct DismissUpdateUiState {
    JsRetrySlot dismiss_slot{};
    JsRetrySlot hook_slot{};
    JsRetrySlot plain_py_slot{};
};

struct WorldProgressTracker {
    bool post_ingame_reveal_sent = false;
    bool hud_reveal_sent = false;
    bool ingame_hooks_refreshed = false;
    std::chrono::steady_clock::time_point hud_reached_tp{};
};

inline bool EnqueuePostInGameReveal(const RuntimePaths& runtime_paths, const jni::MainActivityBootPlan& plan,
                                    const jni::GameActivitySession& session, jni::FakeJvm& jvm, GuestAddr env) {
    const auto reveal_script = StagePostInGameRevealScript(runtime_paths);
    if (reveal_script.empty()) return false;
    jvm.EnqueueTickAction(jni::GuestTickAction{
        .label = "MainActivity.nativeJsCall(reveal_world)", .fn_ptr = plan.native_js_call,
        .x0 = env, .x1 = session.activity_obj,
        .x2 = jvm.CreateString(BuildPythonExecFileJson(reveal_script, runtime_paths)),
        .x3 = jvm.CreateJsCallback(),
    });
    return true;
}

template <typename StageFn>
inline void MaybeDispatchDirectScriptSlot(
    JsRetrySlot& slot, const char* label, StageFn&& stage_fn, const RuntimePaths& runtime_paths,
    const jni::MainActivityBootPlan& plan, const jni::GameActivitySession& session,
    jni::FakeJvm& jvm, GuestAddr env, std::chrono::steady_clock::time_point now) {
    if (slot.done) return;
    const auto cb = (slot.cb_handle != 0) ? jvm.ReadJsCallbackResult(slot.cb_handle) : jni::JsCallbackResult{};
    if (cb.invoked && !cb.rejected) { slot.done = true; return; }
    const bool retry = (slot.attempts == 0) ||
                       (cb.invoked && cb.rejected && cb.code == -1 && slot.attempts < 40 &&
                        now - slot.last_attempt_tp >= std::chrono::milliseconds(150));
    if (!retry) return;
    const auto script = stage_fn();
    if (script.empty()) return;
    slot.cb_handle = jvm.CreateJsCallback();
    jvm.EnqueueTickAction(jni::GuestTickAction{
        .label = label, .fn_ptr = plan.native_js_call, .x0 = env, .x1 = session.activity_obj,
        .x2 = jvm.CreateString(BuildDirectPythonExecFileJson(script, runtime_paths)), .x3 = slot.cb_handle,
    });
    ++slot.attempts;
    slot.last_attempt_tp = now;
}

inline void MaybeDispatchJsAndLaunchCommands(
    const EngineOptions& run_opts, const RuntimePaths& runtime_paths,
    const jni::MainActivityBootPlan& plan, const jni::GameActivitySession& session,
    jni::FakeJvm& jvm, GuestAddr env, RunSummary& summary,
    std::uint64_t& js_cb_handle, int& js_call_attempts,
    std::chrono::steady_clock::time_point engine_ready_tp,
    std::chrono::steady_clock::time_point& last_js_attempt_tp,
    DismissUpdateUiState& dismiss_ui, bool& launch_cmd_invoked,
    const std::vector<std::string>& mounted_resource_packs = {},
    const std::vector<std::string>& mounted_behavior_packs = {},
    const WorldCreationConfig& world_config = {}) {
    const auto now = std::chrono::steady_clock::now();
    const bool enter_world_req = !run_opts.enter_world_name.empty() || !run_opts.world_id.empty();
    const bool hide_update_ui = ShouldDismissLauncherUpdateUi(run_opts.launch_mode, run_opts.hide_launcher_update_ui);
    const bool offline_gui = ShouldBootstrapOfflineCocosGui(run_opts.launch_mode, run_opts.offline_cocos_gui);
    const bool offline_mod_settings = (run_opts.launch_mode == LaunchMode::SkipLobby);
    const bool ready_for_py = jvm.HasRuntimeMsgToken("mtl_level") ||
                              (now - engine_ready_tp >= std::chrono::milliseconds(150));

    const auto eff_safaia = ResolveEffectiveSafaiaTarget(
        run_opts.launch_mode, run_opts.mock_proxy, run_opts.safaia_host, run_opts.safaia_port);
    const bool want_plain_py = run_opts.plain_py_loader || offline_mod_settings ||
                               (!eff_safaia.host.empty() && eff_safaia.port != 0U);
    if (summary.engine_ready && plan.native_js_call != 0 && ready_for_py) {
        if (want_plain_py) {
            MaybeDispatchDirectScriptSlot(
                dismiss_ui.plain_py_slot, "MainActivity.nativeJsCall(plain_py_loader)",
                [&]() {
                    return StagePlainPyLoaderScript(
                        runtime_paths, run_opts.plain_py_loader, eff_safaia.host,
                        eff_safaia.port, offline_mod_settings);
                },
                runtime_paths, plan, session, jvm, env, now);
        }
        if (hide_update_ui && !enter_world_req) {
            MaybeDispatchDirectScriptSlot(
                dismiss_ui.dismiss_slot, "MainActivity.nativeJsCall(dismiss_update_ui)",
                [&]() { return StageDismissLauncherUpdateUiScript(runtime_paths); },
                runtime_paths, plan, session, jvm, env, now);
        }
        MaybeDispatchDirectScriptSlot(
            dismiss_ui.hook_slot, "MainActivity.nativeJsCall(runtime_hooks)",
            [&]() { return StageRuntimeHookScript(runtime_paths, run_opts.hide_dev_watermark); },
            runtime_paths, plan, session, jvm, env, now);
    }

    const bool plain_py_settled = !want_plain_py || dismiss_ui.plain_py_slot.done ||
                                  dismiss_ui.plain_py_slot.attempts >= 10;
    const bool has_js_req = !run_opts.py_eval_expr.empty() || !run_opts.py_script_path.empty() ||
                            !run_opts.js_call_json.empty() || (enter_world_req && plain_py_settled);
    if (summary.engine_ready && plan.native_js_call != 0 && has_js_req && ready_for_py) {
        const auto cur_cb = (js_cb_handle != 0) ? jvm.ReadJsCallbackResult(js_cb_handle) : jni::JsCallbackResult{};
        const bool should_retry = (js_call_attempts == 0) ||
                                  (cur_cb.invoked && cur_cb.rejected && cur_cb.code == -1 && js_call_attempts < 40 &&
                                   now - last_js_attempt_tp >= std::chrono::milliseconds(150));
        if (should_retry) {
            std::string payload = run_opts.js_call_json;
            if (payload.empty() && !run_opts.py_eval_expr.empty()) {
                payload = BuildPythonEvalJson(run_opts.py_eval_expr);
            } else if (payload.empty() && !run_opts.py_script_path.empty()) {
                payload = BuildPythonExecFileJson(run_opts.py_script_path, runtime_paths);
            } else if (payload.empty() && enter_world_req) {
                const auto script = StageEnterWorldScript(
                    run_opts.enter_world_name, run_opts.world_type, runtime_paths,
                    hide_update_ui, offline_gui, run_opts.world_id,
                    mounted_resource_packs, mounted_behavior_packs, run_opts.hide_dev_watermark,
                    world_config);
                if (!script.empty()) payload = BuildPythonExecFileJson(script, runtime_paths);
            }
            if (!payload.empty()) {
                js_cb_handle = jvm.CreateJsCallback();
                jvm.EnqueueTickAction(jni::GuestTickAction{
                    .label = "MainActivity.nativeJsCall", .fn_ptr = plan.native_js_call,
                    .x0 = env, .x1 = session.activity_obj, .x2 = jvm.CreateString(payload), .x3 = js_cb_handle,
                });
                summary.js_call_invoked = true;
                ++js_call_attempts;
                last_js_attempt_tp = now;
            }
        }
    }

    if (summary.engine_ready && !launch_cmd_invoked && !run_opts.launch_command.empty() &&
        plan.native_launch_command != 0) {
        jvm.EnqueueTickAction(jni::GuestTickAction{
            .label = "MainActivity.nativeLaunchCommand", .fn_ptr = plan.native_launch_command,
            .x0 = env, .x1 = session.activity_obj, .x2 = jvm.CreateString(run_opts.launch_command),
        });
        launch_cmd_invoked = true;
    }
}

inline void UpdateWorldProgressAndCapture(
    const EngineOptions& run_opts, const RuntimePaths& runtime_paths,
    const jni::MainActivityBootPlan& plan, const jni::GameActivitySession& session,
    jni::FakeJvm& jvm, thunk::IGraphicsBackend* graphics, GuestAddr env,
    std::chrono::steady_clock::time_point run_wall_start,
    std::chrono::steady_clock::time_point in_game_tp,
    WorldProgressTracker& tracker, RunSummary& summary) {
    const auto now = std::chrono::steady_clock::now();
    const bool enter_world_req = !run_opts.enter_world_name.empty() || !run_opts.world_id.empty();
    const bool allow_reveal = (run_opts.launch_mode == LaunchMode::SkipLobby) && enter_world_req;
    if (summary.engine_ready) {
        if (const std::string cur = jvm.LastTopScreen(); !cur.empty()) summary.top_screen = cur;
    }
    if (summary.is_in_game) {
        if (!tracker.ingame_hooks_refreshed && plan.native_js_call != 0) {
            if (const auto hook_py = StageRuntimeHookScript(runtime_paths, run_opts.hide_dev_watermark); !hook_py.empty()) {
                jvm.EnqueueTickAction(jni::GuestTickAction{
                    .label = "MainActivity.nativeJsCall(ingame_hooks)", .fn_ptr = plan.native_js_call,
                    .x0 = env, .x1 = session.activity_obj,
                    .x2 = jvm.CreateString(BuildDirectPythonExecFileJson(hook_py, runtime_paths)),
                    .x3 = jvm.CreateJsCallback(),
                });
                tracker.ingame_hooks_refreshed = true;
            }
            const bool offline_mod_settings = (run_opts.launch_mode == LaunchMode::SkipLobby);
            const auto eff_safaia = ResolveEffectiveSafaiaTarget(
                run_opts.launch_mode, run_opts.mock_proxy, run_opts.safaia_host, run_opts.safaia_port);
            const bool want_plain_py = run_opts.plain_py_loader || offline_mod_settings ||
                                       (!eff_safaia.host.empty() && eff_safaia.port != 0U);
            if (want_plain_py) {
                if (const auto py_ldr = StagePlainPyLoaderScript(
                        runtime_paths, run_opts.plain_py_loader, eff_safaia.host,
                        eff_safaia.port, offline_mod_settings);
                    !py_ldr.empty()) {
                    jvm.EnqueueTickAction(jni::GuestTickAction{
                        .label = "MainActivity.nativeJsCall(ingame_plain_py)", .fn_ptr = plan.native_js_call,
                        .x0 = env, .x1 = session.activity_obj,
                        .x2 = jvm.CreateString(BuildDirectPythonExecFileJson(py_ldr, runtime_paths)),
                        .x3 = jvm.CreateJsCallback(),
                    });
                }
            }
        }
        if (!summary.reached_hud_screen && summary.top_screen == "hud_screen") {
            summary.reached_hud_screen = true;
            tracker.hud_reached_tp = now;
            summary.time_to_in_world_ms = static_cast<std::uint64_t>(std::max<std::int64_t>(
                1, std::chrono::duration_cast<std::chrono::milliseconds>(tracker.hud_reached_tp - run_wall_start).count()));
            log::Info("Run", "Reached 3D World HUD (hud_screen) in " + std::to_string(summary.time_to_in_world_ms) + " ms");
        }
        if (!tracker.post_ingame_reveal_sent && allow_reveal && plan.native_js_call != 0 &&
            now - in_game_tp >= std::chrono::milliseconds(4000)) {
            tracker.post_ingame_reveal_sent = EnqueuePostInGameReveal(runtime_paths, plan, session, jvm, env);
        }
        if (summary.reached_hud_screen && !tracker.hud_reveal_sent && allow_reveal && plan.native_js_call != 0) {
            tracker.hud_reveal_sent = EnqueuePostInGameReveal(runtime_paths, plan, session, jvm, env);
        }
    } else {
        tracker.ingame_hooks_refreshed = false;
    }
    if (summary.screenshot_requested && graphics) {
        const bool hud_settled = summary.reached_hud_screen &&
            (now - tracker.hud_reached_tp >= std::chrono::milliseconds(1500));
        if ((!enter_world_req && (summary.frames_pumped % 250ULL) == 0ULL) ||
            (enter_world_req && hud_settled && (summary.frames_pumped % 60ULL) == 0ULL)) {
            graphics->RequestSingleFrameCapture();
        }
    }
}

} // namespace nemc::runtime::detail
