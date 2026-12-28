// SPDX-License-Identifier: Apache-2.0
// Implements RuntimeEngine::Run driving real AGDK GameActivity & MainActivity lifecycle.
// Coordinates multi-threaded android_main, 3-state input/Alt capture, lobby pacing, and multi-world trim.
// nemc-size-exempt: Cohesive RuntimeEngine::Run AGDK GameActivity loop, input pump, and multi-world lifecycle.
#include "nemc/runtime/engine.hpp"
#include "nemc/common/host_thread_qos.hpp"
#include "nemc/common/input_event.hpp"
#include "nemc/common/log.hpp"
#include "nemc/runtime/input_context.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "runtime/cocos_lifecycle.hpp"
#include "runtime/run_helpers.hpp"
#include "runtime/world_progress.hpp"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <sstream>
#include <thread>
#include <vector>

namespace nemc::runtime {

namespace {

std::string HexVal(std::uint64_t v) {
    std::ostringstream oss;
    oss << "0x" << std::hex << v;
    return oss.str();
}

} // namespace

Result<FramebufferCaptureInfo> SaveRgbaToBmp24(
    const std::filesystem::path& path, std::uint32_t width, std::uint32_t height,
    const std::vector<std::uint8_t>& rgba) {
    const auto metrics = detail::AnalyzeRgbaFramebuffer(width, height, rgba);
    auto wr = detail::WriteBmp24FromRgba(path, width, height, rgba, false);
    if (!wr) return Result<FramebufferCaptureInfo>::Err(wr.error());
    return Result<FramebufferCaptureInfo>::Ok(FramebufferCaptureInfo{
        metrics.width, metrics.height, metrics.total_pixels,
        metrics.non_black_pixels, metrics.non_black_ratio, metrics.distinct_colors});
}

std::filesystem::path StageEnterWorldScript(std::string_view world_name,
                                            WorldType world_type,
                                            const RuntimePaths& paths,
                                            bool hide_launcher_update_ui,
                                            bool offline_cocos_gui,
                                            std::string_view world_id,
                                            const std::vector<std::string>& resource_pack_names,
                                            const std::vector<std::string>& behavior_pack_names,
                                            bool hide_dev_watermark,
                                            const WorldCreationConfig& world_config) {
    return detail::StageEnterWorldScript(
        world_name, world_type, paths, hide_launcher_update_ui, offline_cocos_gui, world_id,
        resource_pack_names, behavior_pack_names, hide_dev_watermark, world_config);
}

std::filesystem::path StagePostInGameRevealScript(const RuntimePaths& paths) {
    return detail::StagePostInGameRevealScript(paths);
}

std::filesystem::path StageRuntimeHookScript(const RuntimePaths& paths, bool hide_dev_watermark) {
    return detail::StageRuntimeHookScript(paths, hide_dev_watermark);
}

Result<RunSummary> RuntimeEngine::Run(const EngineOptions& opts) {
    if (auto valid = ValidateLaunchMode(opts.launch_mode, opts.mock_proxy); !valid) {
        return Result<RunSummary>::Err(valid.error());
    }
    EngineOptions run_opts = opts;
    ScopedHighResTimer high_res_timer;
    (void)ApplyCurrentThreadQos(ThreadQosTier::CriticalLatency);
    const bool unbounded_interactive = (run_opts.windowed && run_opts.timeout_ms == 0);
    if (run_opts.jit_cfg.max_ticks_per_call < 100'000'000ULL) {
        run_opts.jit_cfg.max_ticks_per_call = 100'000'000ULL;
    }
    constexpr std::uint64_t kMaxPositiveWorkerTicks = 1'000'000'000'000ULL;
    run_opts.jit_cfg.enable_cycle_counting = run_opts.enable_cycle_counting_in_run;
    run_opts.jit_cfg.worker_max_ticks = kMaxPositiveWorkerTicks;
    if (unbounded_interactive) {
        run_opts.jit_cfg.worker_timeout_ms = 0;
        run_opts.jit_cfg.call_timeout_ms = 5000ULL;
    } else if (run_opts.timeout_ms > 0) {
        run_opts.jit_cfg.worker_timeout_ms = ComputeWorkerTimeoutMs(run_opts.timeout_ms);
        run_opts.jit_cfg.call_timeout_ms = std::min<std::uint64_t>(run_opts.timeout_ms, 5000ULL);
    }

    auto boot_res = RunBootProbeInternal(run_opts);
    if (!boot_res) return Result<RunSummary>::Err(boot_res.error());

    RunSummary summary{};
    summary.boot = std::move(boot_res.value());
    summary.launch_mode = run_opts.launch_mode;
    summary.world_type = run_opts.world_type;
    if (run_opts.launch_mode == LaunchMode::Proxy) {
        summary.proxy_url = run_opts.mock_proxy.BaseUrl();
    }
    summary.enter_world_requested = !run_opts.enter_world_name.empty() || !run_opts.world_id.empty();
    summary.screenshot_requested = !run_opts.screenshot_path.empty();
    const std::uint64_t boot_ticks_before_run = summary.boot.total_ticks;
    const std::uint64_t boot_thunks_before_run = summary.boot.total_thunk_calls;
    const auto run_wall_start = std::chrono::steady_clock::now();
    const auto run_fs_start = std::filesystem::file_time_type::clock::now();
    std::uint64_t js_cb_handle = 0;

    constexpr int kLoadingSwapPacingFps = 240; // 4.2 ms swap pacing during boot/loading (avoids 30 FPS boot floor while capping empty-frame spin).
    int active_swap_cap_fps = 0;
    if (cpu_) cpu_->SetLoadingPhase(true);
    if (graphics_) {
        graphics_->SetCaptureEnabled(false);
        graphics_->SetTextInputActive(false);
        graphics_->SetPointerCapture(false);
        graphics_->SetLoadingSwapPacing(false);
        active_swap_cap_fps = run_opts.windowed ? kLoadingSwapPacingFps : 0;
        graphics_->SetLobbySwapPacing(active_swap_cap_fps > 0, active_swap_cap_fps);
    }
    const auto finalize_telemetry = [&]() {
        CancelAndJoinHudCleanupThread();
        detail::FinalizeRunTelemetry(
            summary, graphics_.get(), cpu_.get(), thunks_.get(), asset_store_.get(), jvm_.get(),
            lobby_bridge_.get(),
            js_cb_handle, boot_ticks_before_run, boot_thunks_before_run, run_wall_start,
            runtime_paths_.cache_root, run_fs_start);
    };

    if (!summary.boot.live_jit_enabled || !summary.boot.first_stop_reason.empty()) {
        summary.run_stop_reason = summary.boot.first_stop_reason;
        finalize_telemetry();
        return Result<RunSummary>::Ok(std::move(summary));
    }

    const auto& plan = summary.boot.load.boot_plan;
    const GuestAddr stack_top = summary.boot.guest_stack_top;
    const GuestAddr tls = summary.boot.load.main_thread_tls;
    const GuestAddr env = jvm_->jni_env_ptr();

    if (plan.game_activity_init == 0) {
        summary.run_stop_reason = "GameActivity_initializeNativeCode export not found in libminecraftpe.so";
        finalize_telemetry();
        return Result<RunSummary>::Ok(std::move(summary));
    }

    InputContextController input_ctx(run_opts.input_mode);
    jni::MainActivityBridge bridge(*jvm_);
    bridge.SetInputMode(input_ctx.PointerDispatchMode());
    jvm_->SetInputMode(input_ctx.HardwareKeyboardMode());
    if (lobby_bridge_) bridge.AttachLauncherBridge(lobby_bridge_.get());
    jni::GameActivitySession session = bridge.PrepareSession(runtime_paths_);

    auto invoke_step = [&](const std::string& label, GuestAddr fn,
                           std::uint64_t a0, std::uint64_t a1 = 0, std::uint64_t a2 = 0,
                           std::uint64_t a3 = 0, std::uint64_t a4 = 0, std::uint64_t a5 = 0,
                           std::uint64_t a6 = 0, std::uint64_t a7 = 0) -> Result<std::uint64_t> {
        auto r = cpu_->CallGuestFunction(fn, stack_top, tls, a0, a1, a2, a3, a4, a5, a6, a7);
        const auto st = cpu_->LastExecutionStats();
        summary.boot.total_ticks += st.executed_ticks;
        summary.boot.total_thunk_calls += st.thunk_calls;
        summary.boot.total_svc_calls += st.svc_calls;
        if (r) {
            ++summary.lifecycle_steps_completed;
            const std::string ev = label + " OK -> " + HexVal(r.value()) +
                                   " (ticks=" + std::to_string(st.executed_ticks) + ")";
            summary.lifecycle_events.push_back(ev);
            log::Info("Run", ev);
        } else {
            const std::string ev = label + " STOP: " + r.error();
            summary.lifecycle_events.push_back(ev);
            log::Warn("Run", ev);
            if (summary.run_stop_reason.empty()) summary.run_stop_reason = ev;
        }
        return r;
    };

    summary.game_activity_init_attempted = true;
    auto init_res = invoke_step(
        "GameActivity.initializeNativeCode", plan.game_activity_init,
        env, session.activity_obj, session.internal_dir_str, session.obb_dir_str,
        session.external_dir_str, session.asset_manager_obj, 0ULL, session.config_obj);
    if (!init_res || init_res.value() == 0) {
        if (summary.run_stop_reason.empty()) {
            summary.run_stop_reason = "GameActivity.initializeNativeCode returned null handle";
        }
        finalize_telemetry();
        return Result<RunSummary>::Ok(std::move(summary));
    }

    summary.game_activity_init_succeeded = true;
    summary.game_activity_handle = init_res.value();
    session.native_handle = init_res.value();
    bridge.ResolveRegisteredNatives(session);

    detail::CocosLifecycleState cocos_state{};
    detail::RegisterCocosUiClasses(
        run_opts, plan, *jvm_, *cpu_, stack_top, tls, env, cocos_state, summary, linker_.get());

    const std::uint32_t win_w = run_opts.window_width > 0 ? run_opts.window_width : 1280;
    const std::uint32_t win_h = run_opts.window_height > 0 ? run_opts.window_height : 720;

    bool ok = cpu_->LastWorkerError().empty();
    auto step_ok = [&](const char* lbl, GuestAddr fn, std::uint64_t a2 = 0,
                       std::uint64_t a3 = 0, std::uint64_t a4 = 0, std::uint64_t a5 = 0, std::uint64_t a6 = 0) {
        if (!ok || fn == 0) return;
        ok = invoke_step(lbl, fn, env, session.activity_obj, a2, a3, a4, a5, a6).ok() &&
             cpu_->LastWorkerError().empty();
    };
    step_ok("GameActivity.onStartNative", session.on_start_native, session.native_handle);
    step_ok("GameActivity.onResumeNative", session.on_resume_native, session.native_handle);
    step_ok("GameActivity.onSurfaceCreatedNative", session.on_surface_created_native, session.native_handle, session.surface_obj);
    step_ok("GameActivity.onSurfaceChangedNative", session.on_surface_changed_native, session.native_handle, session.surface_obj, 1ULL, win_w, win_h);
    step_ok("MainActivity.nativeResize", plan.native_resize, win_w, win_h);
    step_ok("GameActivity.onSurfaceRedrawNeededNative", session.on_surface_redraw_native, session.native_handle, session.surface_obj);
    step_ok("GameActivity.onWindowFocusChangedNative(true)", session.on_window_focus_native, session.native_handle, 1ULL);

    if (plan.native_get_engine_version != 0) {
        if (auto r = invoke_step("MainActivity.nativeGetEngineVersion", plan.native_get_engine_version,
                                 env, session.activity_obj); r && r.value() != 0) {
            summary.engine_version = jvm_->ReadStringHandle(r.value());
        }
    }
    if (plan.native_get_game_sem_ver != 0) {
        if (auto r = invoke_step("MainActivity.nativeGetGameSemVerString", plan.native_get_game_sem_ver,
                                 env, session.activity_obj); r && r.value() != 0) {
            summary.game_sem_ver = jvm_->ReadStringHandle(r.value());
        }
    }

    const auto start_tp = std::chrono::steady_clock::now();
    const bool has_deadline = !unbounded_interactive;
    const auto deadline = start_tp + std::chrono::milliseconds(run_opts.timeout_ms > 0 ? run_opts.timeout_ms : 3000ULL);
    const std::uint32_t target_frames = run_opts.max_frames;
    std::vector<DesktopInputEvent> pending_inputs;
    bool close_requested = false;
    bool launch_cmd_invoked = false;
    bool last_pointer_capture = false;
    bool last_text_input_active = false;
    bool hud_jit_notified = false;
    bool has_ever_entered_world = false;
    bool adaptive_promo_suppressed = false;
    EditKeyMask consumed_edit_keys{};
    int js_call_attempts = 0;
    detail::DismissUpdateUiState dismiss_update_ui{};
    detail::WorldProgressTracker world_tracker{};
    detail::WorldLifecycleState world_lifecycle{};
    auto engine_ready_tp = start_tp;
    auto in_game_tp = start_tp;
    auto last_js_attempt_tp = start_tp;
    auto last_title_tp = start_tp;
    auto last_prewarm_tp = start_tp;
    std::uint64_t last_title_swaps = 0;

    while (ok && !close_requested && (!has_deadline || std::chrono::steady_clock::now() < deadline) &&
           !cpu_->IsStopRequested()) {
        if (target_frames > 0 && summary.frames_pumped >= target_frames) break;
        const std::uint64_t prev_dispatched = summary.input_events_dispatched;
        input_ctx.SyncRuntimeContext(
            summary.is_in_game, jvm_->IsCursorLockRequested(), detail::SteadyNowNs(),
            summary.top_screen, jvm_->IsCocosIngameOverlayActive());
        if (graphics_) {
            if (run_opts.windowed && (!graphics_->PollEvents() || !graphics_->IsWindowOpen())) {
                summary.interactive_closed_by_user = true;
                break;
            }
            detail::InputPumpContext inp{
                arena_, *thunks_, *graphics_, *jvm_, bridge, input_ctx, plan, cocos_state,
                session, *cpu_, stack_top, tls, env, summary,
                run_opts.windowed, last_pointer_capture, last_text_input_active, consumed_edit_keys};
            detail::SyncBridgeInputModes(inp);
            if (!detail::DrainAndDispatchInputs(inp, pending_inputs, close_requested)) {
                ok = false;
                break;
            }
            if (close_requested) break;
            detail::SyncBridgeInputModes(inp);
        }
        detail::DrainPendingCocosMainThreadCallbacks(*jvm_, *cpu_, stack_top, tls);
        ++summary.frames_pumped;
        if (plan.native_is_engine_ready != 0 && !summary.engine_ready) {
            if (auto r = cpu_->CallGuestFunction(plan.native_is_engine_ready, stack_top, tls,
                                                 env, session.activity_obj); r && r.value() != 0) {
                summary.engine_ready = true;
                engine_ready_tp = std::chrono::steady_clock::now();
                summary.time_to_engine_ready_ms = static_cast<std::uint64_t>(std::max<std::int64_t>(
                    1, std::chrono::duration_cast<std::chrono::milliseconds>(
                           engine_ready_tp - run_wall_start).count()));
                log::Info("Run", "Engine Ready in " + std::to_string(summary.time_to_engine_ready_ms) + " ms");
                const std::uint32_t cur_w = graphics_ ? graphics_->WindowWidth() : win_w;
                const std::uint32_t cur_h = graphics_ ? graphics_->WindowHeight() : win_h;
                detail::TryActivateCocosRnglSurface(
                    run_opts, plan, session, *jvm_, *cpu_, stack_top, tls, env,
                    cur_w, cur_h, cocos_state, summary);
                if (lobby_bridge_) lobby_bridge_->OnGameCoreReady();
            }
        }
        detail::MaybeDispatchJsAndLaunchCommands(
            run_opts, runtime_paths_, plan, session, *jvm_, env, summary,
            js_cb_handle, js_call_attempts, engine_ready_tp, last_js_attempt_tp,
            dismiss_update_ui, launch_cmd_invoked,
            mounted_resource_packs_, mounted_behavior_packs_, active_world_config_);
        if (summary.engine_ready && plan.native_is_in_game != 0 && (summary.frames_pumped % 20ULL) == 0ULL) {
            if (auto r = cpu_->CallGuestFunction(plan.native_is_in_game, stack_top, tls,
                                                 env, session.activity_obj); r) {
                const bool now_in_game = (r.value() != 0);
                if (now_in_game && !summary.is_in_game) {
                    in_game_tp = std::chrono::steady_clock::now();
                    log::Info("Run", "Entered Game (nativeIsInGame() == true)");
                }
                summary.is_in_game = now_in_game;
            }
        }
        if (summary.engine_ready) {
            if (const std::string cur = jvm_->LastTopScreen(); !cur.empty()) summary.top_screen = cur;
        }
        const auto lifecycle_action = world_lifecycle.OnTick(summary.is_in_game, summary.top_screen);
        if (lifecycle_action == detail::WorldLifecycleAction::WorldLoadingStarted) {
            has_ever_entered_world = true;
            adaptive_promo_suppressed = false;
            CancelAndJoinHudCleanupThread();
            if (cpu_) cpu_->NotifyWorldLoadingStarted();
            if (thunks_) thunk::RestoreBionicHeapForWorld(*thunks_);
        } else if (lifecycle_action == detail::WorldLifecycleAction::WorldExitedToLobby) {
            log::Info("Run", "Exited Game to Lobby (nativeIsInGame() == false); scheduling 3s lobby trim");
            jvm_->SetCocosIngameOverlayActive(false);
            has_ever_entered_world = true;
            adaptive_promo_suppressed = false;
            hud_jit_notified = false;
            summary.reached_hud_screen = false;
            if (summary.top_screen == "hud_screen" ||
                detail::WorldLifecycleState::IsWorldSavingScreen(summary.top_screen)) {
                jvm_->ClearLastTopScreenIf(summary.top_screen);
                summary.top_screen.clear();
            }
            world_tracker.ResetForLobby();
            if (cpu_) cpu_->NotifyWorldExitedToLobby();
            // Schedule a cancellable EcoQoS Lobby Cleanup ~3s after leaving world (after Level destruction).
            LaunchCleanupTask(
                std::chrono::milliseconds(3000),
                [th = thunks_.get(), gfx = graphics_.get(), store = asset_store_.get()]() noexcept {
                    if (th) thunk::TrimBionicHeapForLobby(*th);
                    if (gfx) gfx->NotifyHudScreenReached();
                    if (store) store->TrimAfterHud();
                });
        }
        const bool want_saving_suppress =
            world_lifecycle.UpdateSavingSuppression(summary.is_in_game, summary.top_screen);
        if (want_saving_suppress != adaptive_promo_suppressed) {
            adaptive_promo_suppressed = want_saving_suppress;
            if (cpu_) cpu_->SetAdaptivePromotionSuppressed(want_saving_suppress);
            log::Info("Run", want_saving_suppress
                ? ("World saving screen (" + summary.top_screen + "); suppressing adaptive JIT promotions")
                : "Returned to hud_screen after saving screen; re-enabling adaptive JIT promotions");
        }
        detail::UpdateWorldProgressAndCapture(
            run_opts, runtime_paths_, plan, session, *jvm_, graphics_.get(), env,
            run_wall_start, in_game_tp, world_tracker, summary);
        if (summary.is_in_game && summary.reached_hud_screen && !hud_jit_notified) {
            hud_jit_notified = true;
            has_ever_entered_world = true;
            if (cpu_) cpu_->NotifyHudScreenReached();
            if (graphics_ && active_swap_cap_fps != 0) {
                graphics_->SetLobbySwapPacing(false, 0);
                active_swap_cap_fps = 0;
            }
            last_prewarm_tp = std::chrono::steady_clock::now();
            // Offload heavy post-HUD cleanup (shader recipes/ASTC/APK LRU/Bionic heap)
            // to a bounded EcoQoS background thread cleanly joined before any new cleanup or teardown.
            LaunchCleanupTask(
                std::chrono::milliseconds(0),
                [gfx = graphics_.get(), store = asset_store_.get(), th = thunks_.get()]() noexcept {
                    if (gfx) gfx->NotifyHudScreenReached();
                    if (store) store->TrimAfterHud();
                    if (th) thunk::TrimBionicHeapAfterHud(*th);
                });
        }
        if ((hud_jit_notified || has_ever_entered_world) && cpu_) {
            const auto now_tp = std::chrono::steady_clock::now();
            if (now_tp - last_prewarm_tp >= std::chrono::milliseconds(50)) {
                cpu_->TickIdlePrewarm(500ULL);
                last_prewarm_tp = now_tp;
            }
        }
        if (run_opts.windowed && graphics_) {
            const bool want_lobby_pacing =
                !summary.is_in_game &&
                (summary.cocos_surface_active || (summary.engine_ready && !summary.enter_world_requested));
            const bool want_loading_pacing = !summary.reached_hud_screen && !want_lobby_pacing;
            const int want_cap_fps = want_lobby_pacing
                ? run_opts.lobby_fps_cap
                : (want_loading_pacing ? kLoadingSwapPacingFps : 0);
            if (want_cap_fps != active_swap_cap_fps) {
                graphics_->SetLobbySwapPacing(want_cap_fps > 0, want_cap_fps);
                active_swap_cap_fps = want_cap_fps;
            }
            detail::MaybeUpdateLiveWindowTitle(
                *graphics_, summary.engine_ready, last_title_tp, last_title_swaps);
        }
        const int sleep_ms = run_opts.windowed
            ? ((summary.input_events_dispatched > prev_dispatched) ? 1 : 4)
            : 20;
        std::this_thread::sleep_for(std::chrono::milliseconds(sleep_ms));
    }

    const auto run_wall_end = std::chrono::steady_clock::now();
    summary.run_elapsed_ms = static_cast<std::uint64_t>(std::max<std::int64_t>(
        1, std::chrono::duration_cast<std::chrono::milliseconds>(run_wall_end - run_wall_start).count()));

    if (summary.screenshot_requested && graphics_) {
        const bool active = ok && !close_requested && !summary.interactive_closed_by_user &&
                            !cpu_->IsStopRequested() && (!run_opts.windowed || graphics_->IsWindowOpen());
        detail::CaptureScreenshotOnDemand(*graphics_, run_opts.screenshot_path, active, summary);
    }

    if (ok && !cpu_->IsStopRequested()) {
        // Bound graceful Activity teardown so a guest wait inside onPause/onSurfaceDestroyed/onStop
        // can never hang the process after the user closes the desktop window.
        std::mutex td_mu;
        std::condition_variable td_cv;
        bool td_done = false;
        struct TeardownGuardScope {
            std::mutex& mu;
            std::condition_variable& cv;
            bool& done;
            std::thread worker;
            ~TeardownGuardScope() {
                {
                    std::lock_guard lk(mu);
                    done = true;
                }
                cv.notify_all();
                if (worker.joinable()) worker.join();
            }
        } td_scope{td_mu, td_cv, td_done, std::thread([&]() {
            try {
                std::unique_lock lk(td_mu);
                if (!td_cv.wait_for(lk, std::chrono::milliseconds(2000), [&]() { return td_done; })) {
                    log::Warn("Run", "Graceful Activity teardown exceeded 2000 ms; forcing guest stop");
                    if (lobby_bridge_) lobby_bridge_->RequestShutdown();
                    if (cpu_) cpu_->RequestStopAllThreads();
                    if (thunks_) {
                        thunk::StopAllAndroidAudio(*thunks_);
                        thunk::WakeAllAndroidLoopers(*thunks_);
                        thunk::WakeAllBionicSync(*thunks_);
                    }
                }
            } catch (...) {}
        })};
        detail::TeardownGameActivityLifecycle(plan, session, *cpu_, stack_top, tls, env, cocos_state);
    }

    finalize_telemetry();
    return Result<RunSummary>::Ok(std::move(summary));
}

} // namespace nemc::runtime
