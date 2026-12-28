// SPDX-License-Identifier: Apache-2.0
// Private L4 helpers for runtime telemetry, minimalist window title, BMP capture, and input/IME pump.
#pragma once

#include "nemc/common/atomic_file.hpp"
#include "nemc/common/input_event.hpp"
#include "nemc/common/log.hpp"
#include "nemc/jni/main_activity_bridge.hpp"
#include "nemc/runtime/engine.hpp"
#include "nemc/runtime/input_context.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "runtime/bmp_writer.hpp"
#include "runtime/cocos_lifecycle.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <iomanip>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <vector>

namespace nemc::runtime::detail {

inline std::int64_t SteadyNowNs() noexcept {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

inline void ComputeRunPerfTelemetry(RunSummary& summary, std::uint64_t boot_ticks_before_run,
                                    std::uint64_t boot_thunks_before_run) noexcept {
    const double elapsed_sec = static_cast<double>(std::max<std::uint64_t>(1ULL, summary.run_elapsed_ms)) / 1000.0;
    const std::uint64_t main_run_ticks = (summary.boot.total_ticks >= boot_ticks_before_run)
                                             ? (summary.boot.total_ticks - boot_ticks_before_run) : 0ULL;
    const std::uint64_t main_run_thunks = (summary.boot.total_thunk_calls >= boot_thunks_before_run)
                                              ? (summary.boot.total_thunk_calls - boot_thunks_before_run) : 0ULL;
    summary.ticks_per_sec = static_cast<double>(main_run_ticks + summary.thread_stats.total_worker_ticks) / elapsed_sec;
    summary.thunks_per_sec = static_cast<double>(main_run_thunks + summary.thread_stats.total_worker_thunks) / elapsed_sec;
    summary.p95_frame_ms = summary.graphics_stats.p95_frame_ms;
    summary.p99_frame_ms = summary.graphics_stats.p99_frame_ms;
    summary.max_frame_ms = summary.graphics_stats.max_frame_ms;
    summary.spikes_gt_16ms = summary.graphics_stats.spikes_gt_16ms;
    summary.spikes_gt_50ms = summary.graphics_stats.spikes_gt_50ms;
    summary.spikes_gt_200ms = summary.graphics_stats.spikes_gt_200ms;
    if (summary.graphics_stats.egl_swap_buffers_calls > 0) {
        summary.avg_fps = static_cast<double>(summary.graphics_stats.egl_swap_buffers_calls) / elapsed_sec;
    } else if (summary.graphics_stats.avg_frame_ms > 0.0) {
        summary.avg_fps = 1000.0 / summary.graphics_stats.avg_frame_ms;
    }
}

inline void WriteFallbackRunCrashReport(const std::filesystem::path& cache_root,
                                        const RunSummary& summary,
                                        std::filesystem::file_time_type run_fs_start) noexcept {
    if (cache_root.empty() || summary.run_stop_reason.empty() || summary.interactive_closed_by_user) {
        return;
    }
    try {
        const std::filesystem::path dst = cache_root / "last_crash_report.txt";
        std::error_code ec;
        const auto mtime = std::filesystem::last_write_time(dst, ec);
        if (!ec && mtime >= run_fs_start) return;

        const auto now = std::chrono::system_clock::now();
        const std::time_t tt = std::chrono::system_clock::to_time_t(now);
        std::tm utc{};
#ifdef _WIN32
        (void)::gmtime_s(&utc, &tt);
#else
        (void)::gmtime_r(&tt, &utc);
#endif
        std::ostringstream oss;
        oss << "timestamp_utc=" << std::put_time(&utc, "%Y-%m-%dT%H:%M:%SZ") << "\n"
            << "source=runtime_run_stop\n"
            << "run_stop_reason=" << summary.run_stop_reason << "\n"
            << "engine_ready=" << (summary.engine_ready ? 1 : 0)
            << " is_in_game=" << (summary.is_in_game ? 1 : 0)
            << " reached_hud_screen=" << (summary.reached_hud_screen ? 1 : 0) << "\n"
            << "top_screen=" << (summary.top_screen.empty() ? "<none>" : summary.top_screen) << "\n"
            << "elapsed_ms=" << summary.run_elapsed_ms << "\n"
            << "veh_faults=" << summary.fastmem_telemetry.veh_faults_observed
            << " (arena=" << summary.fastmem_telemetry.veh_arena_faults
            << ", write=" << summary.fastmem_telemetry.veh_write_faults
            << ", last_va=0x" << std::hex << summary.fastmem_telemetry.last_veh_fault_va << std::dec << ")\n"
            << "threads_spawned=" << summary.thread_stats.threads_spawned
            << " (completed=" << summary.thread_stats.threads_completed
            << ", detached_on_shutdown=" << summary.thread_stats.threads_detached_on_shutdown << ")\n";
        if (auto wr = AtomicWriteFile(dst, oss.str()); wr) {
            log::Info("Run", "Wrote crash report: " + HostPathToGenericUtf8(dst));
        } else {
            log::Warn("Run", "Failed to write last_crash_report.txt: " + wr.error());
        }
    } catch (...) {}
}

inline void FinalizeRunTelemetry(
    RunSummary& summary, thunk::IGraphicsBackend* graphics, jit::ICpuBackend* cpu,
    thunk::ThunkTable* thunks, byob::ApkAssetStore* asset_store, jni::FakeJvm* jvm,
    LobbyMockBridge* lobby_bridge,
    std::uint64_t js_cb_handle, std::uint64_t boot_ticks_before_run,
    std::uint64_t boot_thunks_before_run, std::chrono::steady_clock::time_point run_wall_start,
    const std::filesystem::path& cache_root, std::filesystem::file_time_type run_fs_start) {
    thunk::GraphicsStats pre_stop_gfx_stats{};
    if (graphics) {
        pre_stop_gfx_stats = graphics->Stats();
        graphics->SetTextInputActive(false);
        graphics->SetPointerCapture(false);
        graphics->SetLoadingSwapPacing(false);
        graphics->SetLobbySwapPacing(false, 0);
    }
    summary.process_memory = QueryProcessMemoryUsage();
    if (summary.run_elapsed_ms == 0) {
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - run_wall_start);
        summary.run_elapsed_ms = static_cast<std::uint64_t>(std::max<std::int64_t>(1, elapsed.count()));
    }
    if (lobby_bridge) lobby_bridge->RequestShutdown();
    if (cpu) {
        const std::string werr = cpu->LastWorkerError();
        if (!werr.empty() && summary.run_stop_reason.empty()) summary.run_stop_reason = werr;
        cpu->RequestStopAllThreads();
    }
    if (thunks) {
        thunk::StopAllAndroidAudio(*thunks);
        thunk::WakeAllAndroidLoopers(*thunks);
        thunk::WakeAllBionicSync(*thunks);
        summary.asset_stats = thunk::GetAssetManagerStats(*thunks);
    }
    if (asset_store) {
        summary.asset_lru_hits = asset_store->cache_hits();
        summary.asset_lru_misses = asset_store->cache_misses();
    }
    if (cpu) {
        cpu->JoinAllThreads();
        cpu->FlushCodeCachePersistence();
        summary.thread_stats = cpu->ThreadStats();
        summary.fastmem_telemetry = cpu->GetFastmemTelemetry();
        summary.shared_jit_stats = cpu->GetSharedCacheStats();
    }
    if (graphics) {
        summary.graphics_stats = graphics->Stats();
        if (summary.graphics_stats.avg_frame_ms == 0.0 && pre_stop_gfx_stats.avg_frame_ms > 0.0) {
            summary.graphics_stats.avg_frame_ms = pre_stop_gfx_stats.avg_frame_ms;
            summary.graphics_stats.p95_frame_ms = pre_stop_gfx_stats.p95_frame_ms;
        }
    }
    if (jvm) {
        if (js_cb_handle != 0) summary.js_call_result = jvm->ReadJsCallbackResult(js_cb_handle);
        const auto cstats = jvm->GetCocosStats();
        summary.cocos_font_bitmaps_rendered = cstats.font_bitmaps_rendered;
        summary.cocos_keyboard_events_sent = cstats.keyboard_events_sent;
        summary.lobby_stats = jvm->GetLobbyStats();
        summary.proxy_login_ok = summary.lobby_stats.login_completed;
        summary.jni_stats = jvm->stats();
        summary.registered_natives = jvm->registered_natives();
    }
    ComputeRunPerfTelemetry(summary, boot_ticks_before_run, boot_thunks_before_run);
    WriteFallbackRunCrashReport(cache_root, summary, run_fs_start);
}

inline void CaptureScreenshotOnDemand(thunk::IGraphicsBackend& gfx,
                                      const std::filesystem::path& screenshot_path,
                                      bool window_still_active, RunSummary& summary) {
    if (window_still_active) {
        const std::uint64_t before_cap = gfx.Stats().frames_captured;
        gfx.RequestSingleFrameCapture();
        const auto cap_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(2000);
        while (std::chrono::steady_clock::now() < cap_deadline && gfx.Stats().frames_captured <= before_cap &&
               gfx.PollEvents() && gfx.IsWindowOpen()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    }

    std::uint32_t fb_w = 0, fb_h = 0;
    std::vector<std::uint8_t> fb_rgba;
    if (gfx.ReadFramebufferRgba(fb_w, fb_h, fb_rgba) && fb_w > 0 && fb_h > 0) {
        const auto m = AnalyzeRgbaFramebuffer(fb_w, fb_h, fb_rgba);
        auto wr = WriteBmp24FromRgba(screenshot_path, fb_w, fb_h, fb_rgba, false);
        if (wr) {
            summary.screenshot_saved = true; summary.screenshot_width = m.width; summary.screenshot_height = m.height;
            summary.screenshot_non_black_ratio = m.non_black_ratio; summary.screenshot_distinct_colors = m.distinct_colors;
            log::Info("Screenshot", "Saved " + std::to_string(fb_w) + "x" + std::to_string(fb_h) +
                                        " BMP -> " + HostPathToUtf8(screenshot_path));
        } else { summary.screenshot_error = wr.error(); log::Warn("Screenshot", wr.error()); }
    } else {
        summary.screenshot_error = "No rendered framebuffer snapshot available from graphics backend";
        log::Warn("Screenshot", summary.screenshot_error);
    }
}

struct InputPumpContext {
    mem::FastmemArena& arena;
    thunk::ThunkTable& thunks;
    thunk::IGraphicsBackend& graphics;
    jni::FakeJvm& jvm;
    jni::MainActivityBridge& bridge;
    InputContextController& input_ctx;
    const jni::MainActivityBootPlan& plan;
    const CocosLifecycleState& cocos_state;
    jni::GameActivitySession& session;
    jit::ICpuBackend& cpu;
    GuestAddr stack_top;
    GuestAddr tls;
    GuestAddr env;
    RunSummary& summary;
    bool windowed;
    bool& last_pointer_capture;
    bool& last_text_input_active;
    EditKeyMask& consumed_edit_keys;
};

inline void SyncBridgeInputModes(InputPumpContext& ctx) noexcept {
    const InputMode ptr_mode = ctx.input_ctx.PointerDispatchMode();
    if (ctx.bridge.input_mode() != ptr_mode) {
        ctx.bridge.SetInputMode(ptr_mode);
        ctx.session.touch_down_active = false;
    }
    const InputMode kb_mode = ctx.input_ctx.HardwareKeyboardMode();
    if (ctx.jvm.input_mode() != kb_mode) ctx.jvm.SetInputMode(kb_mode);
    const bool editing = ctx.jvm.IsTextEditingActive();
    if (editing != ctx.last_text_input_active) {
        ctx.graphics.SetTextInputActive(editing);
        ctx.last_text_input_active = editing;
    }
    if (ctx.windowed) {
        const bool want_capture = !editing && ctx.input_ctx.ShouldCapturePointer();
        if (want_capture != ctx.last_pointer_capture) {
            ctx.graphics.SetPointerCapture(want_capture);
            ctx.last_pointer_capture = want_capture;
        }
    }
}

inline void ApplyBedrockTextEditResult(InputPumpContext& ctx, const jni::BedrockTextEditResult& edit) {
    if (edit.sync_text && ctx.plan.native_set_textbox_text != 0) {
        const std::uint64_t jstr = ctx.jvm.CreateString(edit.text_utf8);
        const auto sel_s = static_cast<std::uint64_t>(static_cast<std::uint32_t>(edit.selection_start));
        const auto sel_e = static_cast<std::uint64_t>(static_cast<std::uint32_t>(edit.selection_end));
        (void)ctx.cpu.CallGuestFunction(ctx.plan.native_set_textbox_text, ctx.stack_top, ctx.tls,
                                        ctx.env, ctx.session.activity_obj, jstr, sel_s, sel_e);
        ctx.jvm.DeleteLocalRef(jstr);
        ++ctx.summary.input_events_dispatched;
    }
    if (edit.send_return && ctx.plan.native_return_key_pressed != 0) {
        (void)ctx.cpu.CallGuestFunction(ctx.plan.native_return_key_pressed, ctx.stack_top, ctx.tls,
                                        ctx.env, ctx.session.activity_obj);
        ++ctx.summary.input_events_dispatched;
    }
    if (edit.send_backspace && ctx.plan.native_backspace_pressed != 0) {
        (void)ctx.cpu.CallGuestFunction(ctx.plan.native_backspace_pressed, ctx.stack_top, ctx.tls,
                                        ctx.env, ctx.session.activity_obj);
        ++ctx.summary.input_events_dispatched;
    }
}

inline bool TryHandleActiveTextBoxKeyDown(InputPumpContext& ctx, const DesktopInputEvent& ev) {
    if (ctx.jvm.IsCocosTextEditingActive()) {
        if (ctx.jvm.HandleDesktopKeyForCocosKeyboard(ev, /*allow_ascii_fallback=*/false)) {
            MarkEditKey(ctx.consumed_edit_keys, ev.key_code);
            ++ctx.summary.input_events_dispatched;
            return true;
        }
        if (IsPrintableEditKey(ev.key_code, ev.meta_state)) {
            MarkEditKey(ctx.consumed_edit_keys, ev.key_code);
            return true;
        }
        return false;
    }
    if (!ctx.jvm.IsBedrockTextEditingActive()) return false;
    const auto edit = ctx.jvm.HandleDesktopKeyForBedrockTextBox(ev);
    ApplyBedrockTextEditResult(ctx, edit);
    if (edit.consumed) {
        MarkEditKey(ctx.consumed_edit_keys, ev.key_code);
        return true;
    }
    return false;
}

inline bool DrainAndDispatchInputs(InputPumpContext& ctx,
                                   std::vector<DesktopInputEvent>& pending_inputs,
                                   bool& close_requested) {
    pending_inputs.clear();
    if (ctx.graphics.DrainInputEvents(pending_inputs) == 0) return true;

    std::vector<DesktopInputEvent> coalesced;
    coalesced.reserve(pending_inputs.size());
    for (const auto& ev : pending_inputs) {
        if (!coalesced.empty()) {
            auto& prev = coalesced.back();
            if (ev.kind == DesktopInputKind::WindowResize && prev.kind == DesktopInputKind::WindowResize) {
                prev = ev; continue;
            }
            if (ev.kind == DesktopInputKind::PointerMove && prev.kind == DesktopInputKind::PointerMove &&
                ev.is_relative == prev.is_relative && ev.button_mask == prev.button_mask) {
                if (ev.is_relative) { prev.dx += ev.dx; prev.dy += ev.dy; prev.timestamp_ns = ev.timestamp_ns; }
                else { prev = ev; }
                continue;
            }
        }
        coalesced.push_back(ev);
    }

    for (const auto& ev : coalesced) {
        if (ev.kind == DesktopInputKind::ToggleInputMode) {
            (void)ctx.input_ctx.CycleOverrideMode();
            ctx.session.touch_down_active = false;
            SyncBridgeInputModes(ctx);
            log::Info("Input", "Input override switched to " + std::string(ctx.input_ctx.TitleModeBadge()));
            continue;
        }
        if (ev.kind == DesktopInputKind::WindowResize && ev.width > 0 && ev.height > 0) {
            thunk::SetAndroidWindowSize(ctx.thunks, ev.width, ev.height);
            ctx.graphics.SetWindowSize(ev.width, ev.height);
            ctx.jvm.SetScreenSize(ev.width, ev.height);
        }
        if (ev.kind == DesktopInputKind::TextChar) {
            if (ctx.jvm.IsCocosTextEditingActive()) {
                if (ctx.jvm.HandleDesktopTextCharForCocosKeyboard(ev.unicode_char)) {
                    ++ctx.summary.input_events_dispatched;
                }
            } else if (ctx.jvm.IsBedrockTextEditingActive()) {
                ApplyBedrockTextEditResult(ctx, ctx.jvm.HandleDesktopTextCharForBedrockTextBox(ev.unicode_char));
            }
            SyncBridgeInputModes(ctx);
            continue;
        }
        if (ev.kind == DesktopInputKind::KeyUp && ConsumeEditKey(ctx.consumed_edit_keys, ev.key_code)) {
            continue;
        }
        if (ev.kind == DesktopInputKind::KeyDown && TryHandleActiveTextBoxKeyDown(ctx, ev)) {
            SyncBridgeInputModes(ctx);
            continue;
        }
        ctx.input_ctx.ObserveInputEvent(ev, (ev.timestamp_ns != 0) ? ev.timestamp_ns : SteadyNowNs());
        if (ev.kind == DesktopInputKind::KeyDown && IsAltKeyCode(ev.key_code) &&
            ctx.input_ctx.ShouldCapturePointer()) {
            ctx.last_pointer_capture = false;
        }
        SyncBridgeInputModes(ctx);
        if (ctx.input_ctx.ShouldSwallowGuestKeyEvent(ev)) continue;

        auto call = ctx.bridge.PrepareInputDispatch(ctx.session, ev);
        if (call.close_requested) {
            ctx.summary.interactive_closed_by_user = true;
            close_requested = true;
            return true;
        }
        bool step_ok = true;
        if (call.fn_ptr != 0) {
            GuestAddr call_sp = ctx.stack_top;
            if (!call.stack_args.empty()) {
                const std::uint64_t bytes = call.stack_args.size() * sizeof(std::uint64_t);
                call_sp = AlignDown(ctx.stack_top - bytes, 16ULL);
                (void)ctx.arena.WriteBytes(call_sp, call.stack_args.data(), static_cast<std::size_t>(bytes));
            }
            if (call.has_fp_args) ctx.cpu.SetPendingFloatArgs(call.s_args[0], call.s_args[1]);
            auto r = ctx.cpu.CallGuestFunction(call.fn_ptr, call_sp, ctx.tls,
                call.x_args[0], call.x_args[1], call.x_args[2], call.x_args[3],
                call.x_args[4], call.x_args[5], call.x_args[6], call.x_args[7]);
            const auto st = ctx.cpu.LastExecutionStats();
            ctx.summary.boot.total_ticks += st.executed_ticks;
            ctx.summary.boot.total_thunk_calls += st.thunk_calls;
            ctx.summary.boot.total_svc_calls += st.svc_calls;
            if (r) { ++ctx.summary.input_events_dispatched; }
            else if (ctx.summary.run_stop_reason.empty()) { ctx.summary.run_stop_reason = call.label + " STOP: " + r.error(); step_ok = false; }
        }
        if (call.temp_jni_ref != 0) ctx.jvm.DeleteLocalRef(call.temp_jni_ref);
        ctx.input_ctx.SyncRuntimeContext(ctx.summary.is_in_game, ctx.jvm.IsCursorLockRequested(),
                                         SteadyNowNs(), ctx.summary.top_screen, ctx.jvm.IsCocosIngameOverlayActive());
        SyncBridgeInputModes(ctx);
        if (step_ok && ev.kind == DesktopInputKind::WindowResize && ev.width > 0 && ev.height > 0) {
            if (ctx.plan.native_resize != 0) (void)ctx.cpu.CallGuestFunction(ctx.plan.native_resize, ctx.stack_top, ctx.tls, ctx.env, ctx.session.activity_obj, ev.width, ev.height);
            ResizeCocosRnglSurface(ctx.plan, ctx.session, ctx.cpu, ctx.stack_top, ctx.tls, ctx.env, ev.width, ev.height, ctx.cocos_state);
            if (ctx.session.on_surface_redraw_native != 0) (void)ctx.cpu.CallGuestFunction(ctx.session.on_surface_redraw_native, ctx.stack_top, ctx.tls, ctx.env, ctx.session.activity_obj, ctx.session.native_handle, ctx.session.surface_obj);
        }
        if (!step_ok) return false;
    }
    return true;
}

inline void MaybeUpdateLiveWindowTitle(thunk::IGraphicsBackend& gfx, bool engine_ready,
                                       std::chrono::steady_clock::time_point& last_tp,
                                       std::uint64_t& last_swaps) {
    const auto now = std::chrono::steady_clock::now();
    const auto dt_ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - last_tp).count();
    if (dt_ms < 500) return;
    const auto gst = gfx.Stats();
    const double fps = static_cast<double>(gst.egl_swap_buffers_calls - last_swaps) *
                       1000.0 / static_cast<double>(dt_ms);
    gfx.SetWindowTitle(FormatLiveWindowTitle(fps, gfx.WindowWidth(), gfx.WindowHeight(), engine_ready));
    last_swaps = gst.egl_swap_buffers_calls;
    last_tp = now;
}

} // namespace nemc::runtime::detail
