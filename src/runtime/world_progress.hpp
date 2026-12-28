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

inline constexpr auto kJsBridgeFallbackDelay = std::chrono::milliseconds(2500);
inline constexpr auto kJsBridgeSignalRetryInterval = std::chrono::milliseconds(25);
inline constexpr auto kJsBridgeFallbackRetryBase = std::chrono::milliseconds(500);
inline constexpr auto kJsBridgeFallbackRetryMax = std::chrono::milliseconds(1000);
inline constexpr auto kJsBridgeMaxRetryWindow = std::chrono::milliseconds(12000);
inline constexpr auto kJsBridgeProbeFallbackWindow = std::chrono::milliseconds(2000);

inline bool HasJsBridgeReadySignal(const jni::FakeJvm& jvm) {
    return jvm.HasRuntimeMsgToken("mtl_level") ||
           jvm.HasRuntimeMsgToken("setLoginStage") ||
           jvm.HasRuntimeMsgToken("login_stage") ||
           jvm.HasRuntimeMsgToken("showLoginView") ||
           !jvm.LastTopScreen().empty();
}

inline std::chrono::milliseconds ComputeJsBridgeRetryInterval(bool ready_signal, int attempts) noexcept {
    if (ready_signal) return kJsBridgeSignalRetryInterval;
    return (attempts <= 1) ? kJsBridgeFallbackRetryBase : kJsBridgeFallbackRetryMax;
}

struct JsRetrySlot {
    std::uint64_t cb_handle = 0;
    int attempts = 0;
    bool done = false;
    bool dispatched_after_signal = false;
    std::filesystem::path staged_script;
    std::chrono::steady_clock::time_point first_attempt_tp{};
    std::chrono::steady_clock::time_point last_attempt_tp{};
};

struct DismissUpdateUiState {
    JsRetrySlot dismiss_slot{};
    JsRetrySlot hook_slot{};
    JsRetrySlot plain_py_slot{};
    bool js_dispatched_after_signal = false;
    std::filesystem::path enter_world_script;
    std::chrono::steady_clock::time_point first_js_attempt_tp{};
};

enum class WorldLifecycleAction : std::uint8_t { None = 0, WorldLoadingStarted, WorldExitedToLobby };

struct WorldLifecycleState {
    bool was_in_game = false;
    bool has_completed_prior_world = false;
    bool loading_started_for_world = false;
    bool saving_suppression_active = false;
    std::uint32_t world_entries = 0;

    [[nodiscard]] static bool IsWorldLoadingScreen(std::string_view s) noexcept { return s == "world_loading_progress_screen"; }
    [[nodiscard]] static bool IsWorldSavingScreen(std::string_view s) noexcept {
        return s.find("world_saving_progress_screen") != std::string_view::npos ||
               s.find("saving") != std::string_view::npos;
    }
    [[nodiscard]] bool UpdateSavingSuppression(bool in_game, std::string_view screen) noexcept {
        if (!in_game) return (saving_suppression_active = false);
        if (IsWorldSavingScreen(screen)) saving_suppression_active = true;
        else if (saving_suppression_active && screen == "hud_screen") saving_suppression_active = false;
        return saving_suppression_active;
    }

    [[nodiscard]] WorldLifecycleAction OnTick(bool is_in_game, std::string_view top_screen) noexcept {
        if (was_in_game && !is_in_game) {
            was_in_game = false; has_completed_prior_world = true;
            loading_started_for_world = false; saving_suppression_active = false;
            return WorldLifecycleAction::WorldExitedToLobby;
        }
        if (!was_in_game && is_in_game) {
            was_in_game = true; ++world_entries;
            if (!loading_started_for_world) {
                loading_started_for_world = true; saving_suppression_active = false;
                return WorldLifecycleAction::WorldLoadingStarted;
            }
            return WorldLifecycleAction::None;
        }
        if (!is_in_game && has_completed_prior_world && !loading_started_for_world &&
            IsWorldLoadingScreen(top_screen)) {
            loading_started_for_world = true; saving_suppression_active = false;
            return WorldLifecycleAction::WorldLoadingStarted;
        }
        return WorldLifecycleAction::None;
    }
};

struct WorldProgressTracker {
    bool post_ingame_reveal_sent = false;
    bool hud_reveal_sent = false;
    bool ingame_hooks_refreshed = false;
    std::chrono::steady_clock::time_point hud_reached_tp{};

    void ResetForLobby() noexcept {
        post_ingame_reveal_sent = false; hud_reveal_sent = false;
        ingame_hooks_refreshed = false; hud_reached_tp = {};
    }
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
    jni::FakeJvm& jvm, GuestAddr env, bool ready_signal,
    std::chrono::steady_clock::time_point now) {
    if (slot.done) return;
    const auto cb = (slot.cb_handle != 0) ? jvm.ReadJsCallbackResult(slot.cb_handle) : jni::JsCallbackResult{};
    if (cb.invoked && !cb.rejected) {
        jvm.ReleaseJsCallback(slot.cb_handle);
        slot.cb_handle = 0;
        slot.done = true;
        return;
    }
    const bool within_window = (slot.attempts == 0) ||
                               (slot.attempts < 500 && (now - slot.first_attempt_tp) < kJsBridgeMaxRetryWindow);
    const bool signal_wakeup = ready_signal && !slot.dispatched_after_signal;
    const auto retry_interval = ComputeJsBridgeRetryInterval(ready_signal, slot.attempts);
    const bool retry = (slot.attempts == 0) ||
                       (cb.invoked && cb.rejected && cb.code == -1 && within_window &&
                        (signal_wakeup || now - slot.last_attempt_tp >= retry_interval));
    if (!retry) return;
    if (slot.staged_script.empty()) slot.staged_script = stage_fn();
    if (slot.staged_script.empty()) return;
    if (slot.cb_handle != 0) jvm.ReleaseJsCallback(slot.cb_handle);
    slot.cb_handle = jvm.CreateJsCallback();
    jvm.EnqueueTickAction(jni::GuestTickAction{
        .label = label, .fn_ptr = plan.native_js_call, .x0 = env, .x1 = session.activity_obj,
        .x2 = jvm.CreateString(BuildDirectPythonExecFileJson(slot.staged_script, runtime_paths)),
        .x3 = slot.cb_handle,
    });
    if (slot.attempts == 0) slot.first_attempt_tp = now;
    ++slot.attempts;
    if (ready_signal) slot.dispatched_after_signal = true;
    slot.last_attempt_tp = now;
}

inline void MaybeDispatchJsAndLaunchCommandsAt(
    const EngineOptions& run_opts, const RuntimePaths& runtime_paths,
    const jni::MainActivityBootPlan& plan, const jni::GameActivitySession& session,
    jni::FakeJvm& jvm, GuestAddr env, RunSummary& summary,
    std::uint64_t& js_cb_handle, int& js_call_attempts,
    std::chrono::steady_clock::time_point engine_ready_tp,
    std::chrono::steady_clock::time_point& last_js_attempt_tp,
    DismissUpdateUiState& dismiss_ui, bool& launch_cmd_invoked,
    std::chrono::steady_clock::time_point now,
    const std::vector<std::string>& mounted_resource_packs = {},
    const std::vector<std::string>& mounted_behavior_packs = {},
    const WorldCreationConfig& world_config = {}) {
    const bool enter_world_req = !run_opts.enter_world_name.empty() || !run_opts.world_id.empty();
    const bool hide_update_ui = ShouldDismissLauncherUpdateUi(run_opts.launch_mode, run_opts.hide_launcher_update_ui);
    const bool offline_gui = ShouldBootstrapOfflineCocosGui(run_opts.launch_mode, run_opts.offline_cocos_gui);
    const bool offline_mod_settings = (run_opts.launch_mode == LaunchMode::SkipLobby);
    const bool ready_signal = HasJsBridgeReadySignal(jvm);
    const bool ready_for_py = ready_signal || (now - engine_ready_tp >= kJsBridgeFallbackDelay);

    const auto eff_safaia = ResolveEffectiveSafaiaTarget(
        run_opts.launch_mode, run_opts.mock_proxy, run_opts.safaia_host, run_opts.safaia_port);
    const bool want_plain_py = run_opts.plain_py_loader || offline_mod_settings ||
                               (!eff_safaia.host.empty() && eff_safaia.port != 0U);
    auto slot_settled = [&](const JsRetrySlot& s) {
        if (s.done) return true;
        if (s.attempts == 0) return false;
        const auto cb = (s.cb_handle != 0) ? jvm.ReadJsCallbackResult(s.cb_handle) : jni::JsCallbackResult{};
        if (cb.invoked && !cb.rejected) return true;
        if (cb.invoked && cb.rejected && cb.code == -1) {
            return (now - s.first_attempt_tp) >= kJsBridgeMaxRetryWindow;
        }
        return (now - s.first_attempt_tp) >= kJsBridgeProbeFallbackWindow;
    };
    // Gate JsBridge dispatch on the real guest Python readiness signal (mtl_level / login / top_screen)
    // with a clean safety fallback timer and single-slot probe gating to prevent parallel reject storms.
    if (summary.engine_ready && plan.native_js_call != 0 && ready_for_py) {
        if (want_plain_py) {
            MaybeDispatchDirectScriptSlot(
                dismiss_ui.plain_py_slot, "MainActivity.nativeJsCall(plain_py_loader)",
                [&]() {
                    return StagePlainPyLoaderScript(
                        runtime_paths, run_opts.plain_py_loader, eff_safaia.host,
                        eff_safaia.port, offline_mod_settings);
                },
                runtime_paths, plan, session, jvm, env, ready_signal, now);
        }
        const bool primary_settled = !want_plain_py || slot_settled(dismiss_ui.plain_py_slot);
        if (primary_settled) {
            MaybeDispatchDirectScriptSlot(
                dismiss_ui.hook_slot, "MainActivity.nativeJsCall(runtime_hooks)",
                [&]() { return StageRuntimeHookScript(runtime_paths, run_opts.hide_dev_watermark); },
                runtime_paths, plan, session, jvm, env, ready_signal, now);
            if (hide_update_ui && !enter_world_req && slot_settled(dismiss_ui.hook_slot)) {
                MaybeDispatchDirectScriptSlot(
                    dismiss_ui.dismiss_slot, "MainActivity.nativeJsCall(dismiss_update_ui)",
                    [&]() { return StageDismissLauncherUpdateUiScript(runtime_paths); },
                    runtime_paths, plan, session, jvm, env, ready_signal, now);
            }
        }
    }

    const bool bridge_settled = want_plain_py ? slot_settled(dismiss_ui.plain_py_slot)
                                              : slot_settled(dismiss_ui.hook_slot);
    const bool has_js_req = !run_opts.py_eval_expr.empty() || !run_opts.py_script_path.empty() ||
                            !run_opts.js_call_json.empty() || (enter_world_req && bridge_settled);
    if (summary.engine_ready && plan.native_js_call != 0 && has_js_req && ready_for_py) {
        const auto cur_cb = (js_cb_handle != 0) ? jvm.ReadJsCallbackResult(js_cb_handle) : jni::JsCallbackResult{};
        const bool within_js_window = (js_call_attempts == 0) ||
            (js_call_attempts < 500 && (now - dismiss_ui.first_js_attempt_tp) < kJsBridgeMaxRetryWindow);
        const bool js_signal_wakeup = ready_signal && !dismiss_ui.js_dispatched_after_signal;
        const auto js_retry_interval = ComputeJsBridgeRetryInterval(ready_signal, js_call_attempts);
        const bool should_retry = (js_call_attempts == 0) ||
                                  (cur_cb.invoked && cur_cb.rejected && cur_cb.code == -1 && within_js_window &&
                                   (js_signal_wakeup || now - last_js_attempt_tp >= js_retry_interval));
        if (should_retry) {
            std::string payload = run_opts.js_call_json;
            if (payload.empty() && !run_opts.py_eval_expr.empty()) {
                payload = BuildPythonEvalJson(run_opts.py_eval_expr);
            } else if (payload.empty() && !run_opts.py_script_path.empty()) {
                payload = BuildPythonExecFileJson(run_opts.py_script_path, runtime_paths);
            } else if (payload.empty() && enter_world_req) {
                if (dismiss_ui.enter_world_script.empty()) {
                    dismiss_ui.enter_world_script = StageEnterWorldScript(
                        run_opts.enter_world_name, run_opts.world_type, runtime_paths,
                        hide_update_ui, offline_gui, run_opts.world_id,
                        mounted_resource_packs, mounted_behavior_packs, run_opts.hide_dev_watermark,
                        world_config);
                }
                if (!dismiss_ui.enter_world_script.empty()) {
                    payload = BuildPythonExecFileJson(dismiss_ui.enter_world_script, runtime_paths);
                }
            }
            if (!payload.empty()) {
                if (js_cb_handle != 0) jvm.ReleaseJsCallback(js_cb_handle);
                js_cb_handle = jvm.CreateJsCallback();
                jvm.EnqueueTickAction(jni::GuestTickAction{
                    .label = "MainActivity.nativeJsCall", .fn_ptr = plan.native_js_call,
                    .x0 = env, .x1 = session.activity_obj, .x2 = jvm.CreateString(payload), .x3 = js_cb_handle,
                });
                summary.js_call_invoked = true;
                if (js_call_attempts == 0) dismiss_ui.first_js_attempt_tp = now;
                ++js_call_attempts;
                if (ready_signal) dismiss_ui.js_dispatched_after_signal = true;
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
    MaybeDispatchJsAndLaunchCommandsAt(
        run_opts, runtime_paths, plan, session, jvm, env, summary,
        js_cb_handle, js_call_attempts, engine_ready_tp, last_js_attempt_tp,
        dismiss_ui, launch_cmd_invoked, std::chrono::steady_clock::now(),
        mounted_resource_packs, mounted_behavior_packs, world_config);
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
            if (summary.time_to_in_world_ms == 0) {
                summary.time_to_in_world_ms = static_cast<std::uint64_t>(std::max<std::int64_t>(
                    1, std::chrono::duration_cast<std::chrono::milliseconds>(tracker.hud_reached_tp - run_wall_start).count()));
            }
            const auto world_load_ms = static_cast<std::uint64_t>(std::max<std::int64_t>(
                1, std::chrono::duration_cast<std::chrono::milliseconds>(tracker.hud_reached_tp - in_game_tp).count()));
            log::Info("Run", "Reached 3D World HUD (hud_screen) (initial=" + std::to_string(summary.time_to_in_world_ms) +
                                 " ms, world_load=" + std::to_string(world_load_ms) + " ms)");
        }
        if (!summary.reached_hud_screen && !tracker.post_ingame_reveal_sent && allow_reveal &&
            plan.native_js_call != 0 && now - in_game_tp >= std::chrono::milliseconds(4000)) {
            tracker.post_ingame_reveal_sent = EnqueuePostInGameReveal(runtime_paths, plan, session, jvm, env);
        }
        if (summary.reached_hud_screen && !tracker.hud_reveal_sent && allow_reveal && plan.native_js_call != 0) {
            if (!tracker.post_ingame_reveal_sent) {
                tracker.hud_reveal_sent = EnqueuePostInGameReveal(runtime_paths, plan, session, jvm, env);
                tracker.post_ingame_reveal_sent = tracker.hud_reveal_sent;
            } else {
                tracker.hud_reveal_sent = true;
            }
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
