// SPDX-License-Identifier: Apache-2.0
// Private L5 CLI usage and summary formatting helpers for nemc-dev-runner.
#pragma once

#include "nemc/common/atomic_file.hpp"
#include "nemc/runtime/engine.hpp"

#include <iomanip>
#include <iostream>

namespace nemc::app {

inline void PrintUsage() {
    std::cout
        << "NEMC-Dev-Runner v0.3.2 (Apache-2.0, BYOB Open-Source Runtime)\n\n"
        << "Quick Start (defaults to interactive 1280x720 window until closed):\n"
        << "  nemc-dev-runner <dev.apk>                       Direct launch (unmodified official client)\n"
        << "  nemc-dev-runner <dev.apk> --world dev_flat      Offline fast world entry (auto skip-lobby)\n"
        << "  nemc-dev-runner <dev.apk> --mod <dir>           Load local mod pack(s) offline (auto plain-py & world)\n"
        << "  nemc-dev-runner <dev.apk> --proxy               Local proxy lobby (127.0.0.1:18888, Fail-Closed)\n"
        << "  nemc-dev-runner <dev.apk> --skip-lobby          Offline Fail-Closed mode (skip lobby)\n"
        << "  nemc-dev-runner <dev.apk> --headless            Headless CI smoke run (3 frames / 8000 ms)\n\n"
        << "Subcommands:\n"
        << "  nemc-dev-runner [run] <dev.apk> [options]       Run live GameActivity (default subcommand)\n"
        << "  nemc-dev-runner inspect <dev.apk>               Inspect APK compliance & 9-lib closure\n"
        << "  nemc-dev-runner load <dev.apk> [storage opts]   Dry-load 9-lib Fastmem/RELA/Thunk check\n"
        << "  nemc-dev-runner boot-probe <dev.apk> [opts]     Run DT_INIT_ARRAY & JNI_OnLoad probe\n"
        << "  nemc-dev-runner --help | -h                     Show this help message\n\n"
        << "Common Options:\n"
        << "  Mode & Proxy:\n"
        << "    --mode <direct|proxy|skip-lobby>              Explicit launch mode (default: direct)\n"
        << "    --proxy [host:port]                           Local HTTP proxy (default: 127.0.0.1:18888; auto proxy mode)\n"
        << "    --ca-cert <path.pem>                          Proxy CA cert (else env NEMC_CA_CERT / auto /ca.crt)\n"
        << "    --allow-lan                                   Allow RFC 1918 LAN IP for --proxy / --safaia\n"
        << "    --skip-lobby                                  Shorthand for --mode skip-lobby (strictly offline)\n"
        << "  World Entry:\n"
        << "    --world [name_or_id]                          Auto re-enter matching save, or create new (auto skip-lobby)\n"
        << "    --new-world [name]                            Force creating a fresh world instead of re-entering\n"
        << "    --world-type <flat|infinite>                  World generator for new saves (default: flat)\n"
        << "    --world-config <file|json>                    JSON/JSONC file or inline JSON object for world creation\n"
        << "  Dev & Behavior Toggles:\n"
        << "    --mod <path>                                  Mount local mod pack dir read-only (repeatable; auto plain-py)\n"
        << "    --plain-py                                    Load plain .py behavior packs natively on 1st world entry\n"
        << "    --safaia [host:port]                          Enable loopback MCSSafaia IPC (optional target override)\n"
        << "    --tracy [port|addr[:port]|lan]                Expose native Tracy profiler (default 127.0.0.1:8086; protocol 83)\n"
        << "    --no-watermark                                Suppress dev launcher watermark (default: vanilla ON)\n"
        << "    --ingame-ui                                   Opt in to offline Cocos2d gui_2d in-game UI in skip-lobby\n"
        << "    --no-audio                                    Silent audio mode (skip decoding audio assets)\n"
        << "    --no-font-mipmaps                             Disable dynamic UI font atlas mipmaps\n"
        << "    --no-jit-cache                                Disable persistent JIT disk cache\n"
        << "    --prewarm-shaders                             Pre-compile cached shader recipes before gameplay (blocking)\n"
        << "    --show-update-ui                              Keep launcher update/retry dialog in skip-lobby mode\n"
        << "  Window & Storage:\n"
        << "    --window | --headless                         Interactive window (default) vs headless CI (3f/8000ms)\n"
        << "    --width N  --height N                         Window size (default: 1280x720)\n"
        << "    --input-mode <native|touch>                   Initial desktop input mode (default: native)\n"
        << "    --lobby-fps-cap N                             Lobby FPS cap (default: 120, 0 = uncapped)\n"
        << "    --cache <dir>                                 Shared cache dir (default: ./cache)\n"
        << "    --data-dir <dir> | --profile <name> | --ephemeral  Isolated writable profile (mutually exclusive)\n"
        << "    --help | -h                                   Show this help message\n\n"
        << "Debug / Internal Options:\n"
        << "    --max-frames N  --timeout-ms N                Override limits (0 = unlimited in --window)\n"
        << "    --screenshot <path.bmp>                       Capture framebuffer BMP snapshot\n"
        << "    --device-seed <str>                           Deterministic sandbox device identity override\n"
        << "    --cocos-surface <auto|on|off>                 CocosUI RNGL surface mode (default: auto)\n"
        << "    --jit-cache <dir>                             Custom shared JIT disk cache directory\n"
        << "    --no-native-interpose                         Disable native x64 host interposition (pure guest fallback)\n"
        << "    --no-shared-jit  --no-fastmem  --cycle-counting\n"
        << "    --py-eval <expr>  --py-script <file.py>  --js-call <json>  --launch-command <cmd>\n"
        << "    --trace-thunks  --debug\n";
}

inline void PrintLoadSummary(const nemc::runtime::DryLoadSummary& s) {
    std::cout << "\n=== Dry-Load Verification Summary ===\n"
              << "Cache Dir:              " << nemc::HostPathToUtf8(s.extraction.cache_dir) << "\n"
              << "Core Modules Loaded:    " << s.link_report.modules.size() << "\n"
              << "Total Fastmem Mapped:   " << std::fixed << std::setprecision(2)
              << (static_cast<double>(s.link_report.total_mapped_bytes) / (1024.0 * 1024.0)) << " MiB\n"
              << "Total RELA Applied:     " << s.link_report.total_relocations << "\n"
              << "Host Thunks Bound:      " << s.link_report.total_thunk_bindings
              << " (pool=" << s.registered_thunks << ")\n"
              << "Unresolved Strong Syms: " << s.link_report.total_unresolved_strong << "\n"
              << "Indexed APK Assets:     " << s.indexed_apk_assets << " files ("
              << (static_cast<double>(s.indexed_apk_asset_bytes) / (1024.0 * 1024.0)) << " MiB)\n"
              << "Main Thread tpidr_el0:  0x" << std::hex << s.main_thread_tls << "\n"
              << "libminecraftpe JNI_OnLoad: 0x" << s.boot_plan.jni_onload << "\n"
              << "GameActivity initNative:   0x" << s.boot_plan.game_activity_init << "\n"
              << "MainActivity Exports:   " << std::dec << s.boot_plan.total_main_activity_exports << "\n"
              << "Total DT_INIT_ARRAY:    " << s.boot_plan.total_init_constructors << " ctors\n"
              << "CPU Backend:            " << s.jit_backend_name
              << " (fastmem=" << (s.direct_fastmem_enabled ? "0-offset-direct" : "checked-callbacks") << ")\n"
              << "Graphics Backend:       " << s.graphics_backend_name << "\n";
}

inline void PrintBootProbeDetails(const nemc::runtime::BootProbeSummary& p) {
    std::cout << "\n=== Live ARM64 9-Module Boot Probe Summary ===\n"
              << "Live JIT Enabled:       " << (p.live_jit_enabled ? "YES" : "NO") << "\n"
              << "Guest Stack (4 MiB):    0x" << std::hex << p.guest_stack_base
              << " .. 0x" << p.guest_stack_top << std::dec << "\n"
              << "Modules Completed:      " << p.modules_completed << " / " << p.load.link_report.modules.size() << "\n"
              << "DT_INIT_ARRAY Probed:   " << p.ctors_succeeded << " / " << p.ctors_attempted << " succeeded\n"
              << "RegisterNatives Count:  " << p.registered_natives.size()
              << " (FindClass=" << p.jni_stats.find_class_calls
              << ", GetMethodID=" << p.jni_stats.method_id_lookups << ")\n"
              << "Total Executed Ticks:   " << p.total_ticks
              << " (thunks=" << p.total_thunk_calls << ", svcs=" << p.total_svc_calls << ")\n";
    for (const auto& mr : p.module_results) {
        std::cout << "  [" << (mr.stop_reason.empty() ? "OK  " : "STOP") << "] " << mr.name
                  << " ctors=" << mr.ctors_succeeded << "/" << mr.ctors_total;
        if (mr.jni_onload_attempted) {
            std::cout << " JNI_OnLoad=" << (mr.jni_onload_succeeded ? "OK" : "STOP");
        }
        std::cout << " ticks=" << mr.ticks << " thunks=" << mr.thunk_calls << "\n";
    }
    if (!p.first_stop_reason.empty()) std::cout << "First Stop / Gap:       " << p.first_stop_reason << "\n";
}

inline void PrintRunSummary(const nemc::runtime::RunSummary& r) {
    PrintLoadSummary(r.boot.load);
    PrintBootProbeDetails(r.boot);

    std::cout << "\n=== Live GameActivity / MainActivity Run Summary ===\n"
              << "GameActivity Init:      "
              << (r.game_activity_init_attempted ? (r.game_activity_init_succeeded ? "OK" : "STOPPED") : "SKIPPED");
    if (r.game_activity_init_succeeded) {
        std::cout << " (handle=0x" << std::hex << r.game_activity_handle << std::dec << ")";
    }
    std::cout << "\nLifecycle Steps OK:     " << r.lifecycle_steps_completed
              << " (frames=" << r.frames_pumped << ")\n"
              << "Engine Ready:           " << (r.engine_ready ? "YES" : "NO");
    if (r.engine_ready) std::cout << " (time_to_engine_ready_ms=" << r.time_to_engine_ready_ms << " ms)";
    std::cout << "\nIn Game:                " << (r.is_in_game ? "YES" : "NO")
              << " (hud_screen=" << (r.reached_hud_screen ? "YES" : "NO");
    if (r.reached_hud_screen) std::cout << ", time_to_in_world_ms=" << r.time_to_in_world_ms << " ms";
    if (!r.top_screen.empty()) std::cout << ", top_screen=" << r.top_screen;
    std::cout << ", launch_mode=" << nemc::LaunchModeName(r.launch_mode)
              << ", world_type=" << nemc::WorldTypeName(r.world_type)
              << ", cocos_surface=" << (r.cocos_surface_active ? "ACTIVE" : "INACTIVE")
              << ", font_bitmaps=" << r.cocos_font_bitmaps_rendered
              << ", kb_events=" << r.cocos_keyboard_events_sent << ")\n";
    if (r.launch_mode == nemc::LaunchMode::Proxy) {
        std::cout << "Proxy Lobby Bridge:     proxy=" << r.proxy_url
                  << ", login_ok=" << (r.proxy_login_ok ? "YES" : "NO")
                  << ", unisdk_init=" << r.lobby_stats.unisdk_init_calls
                  << ", unisdk_login=" << r.lobby_stats.unisdk_login_calls
                  << ", sdk_cbs=" << r.lobby_stats.callbacks_enqueued
                  << ", http_reqs=" << r.lobby_stats.http_requests_succeeded << "/"
                  << r.lobby_stats.http_requests_executed << "\n";
    }
    std::cout << "Engine / Game Version:  " << (r.engine_version.empty() ? "<unset>" : r.engine_version)
              << " / " << (r.game_sem_ver.empty() ? "<unset>" : r.game_sem_ver) << "\n"
              << "RegisterNatives Total:  " << r.registered_natives.size()
              << " (FindClass=" << r.jni_stats.find_class_calls
              << ", GetMethodID=" << r.jni_stats.method_id_lookups
              << ", Calls=" << r.jni_stats.method_invocations << ")\n"
              << "Guest Threads Spawned:  " << r.thread_stats.threads_spawned
              << " (completed=" << r.thread_stats.threads_completed
              << ", joined=" << r.thread_stats.threads_joined
              << ", detached_on_shutdown=" << r.thread_stats.threads_detached_on_shutdown
              << ", jit_pool_hits=" << r.thread_stats.jit_pool_hits
              << ", misses=" << r.thread_stats.jit_pool_misses
              << ", worker_thunks=" << r.thread_stats.total_worker_thunks << ")\n";
    const double mtps = r.ticks_per_sec / 1'000'000.0;
    const double mthps = r.thunks_per_sec / 1'000'000.0;
    const double avg_fms = r.graphics_stats.avg_frame_ms;
    const double steady_fps = (avg_fms > 0.0) ? (1000.0 / avg_fms) : 0.0;
    std::cout << "JIT Throughput:         fastmem="
              << (r.fastmem_telemetry.direct_fastmem_enabled ? "0-offset-direct" : "checked-callbacks")
              << ", elapsed=" << r.run_elapsed_ms << " ms, ticks=" << std::fixed << std::setprecision(2)
              << mtps << " M/s, thunks=" << mthps << " M/s, avg_fps=" << r.avg_fps
              << ", steady_fps=" << steady_fps << ", avg_frame_ms=" << avg_fms
              << ", p95_frame_ms=" << r.p95_frame_ms << ", vehFaults=" << r.fastmem_telemetry.veh_faults_observed << "\n"
              << "Frame Spikes:           p99_frame_ms=" << r.p99_frame_ms
              << ", max_frame_ms=" << r.max_frame_ms
              << ", >16ms=" << r.spikes_gt_16ms
              << ", >50ms=" << r.spikes_gt_50ms
              << ", >200ms=" << r.spikes_gt_200ms << "\n";
    if (r.shared_jit_stats.enabled) {
        const double alloc_mib = static_cast<double>(r.shared_jit_stats.allocated_bytes) / (1024.0 * 1024.0);
        const double ret_mib = static_cast<double>(r.shared_jit_stats.retired_bytes) / (1024.0 * 1024.0);
        std::cout << "Shared JIT Cache:       compiled=" << r.shared_jit_stats.compiled_blocks
                  << ", live=" << r.shared_jit_stats.live_blocks
                  << ", restored=" << r.shared_jit_stats.restored_blocks
                  << ", alloc=" << alloc_mib << " MiB, retired=" << ret_mib
                  << " MiB, dropped=" << r.shared_jit_stats.dropped_jobs
                  << ", persisted_regions=" << r.shared_jit_stats.persisted_regions << "\n";
    }
    std::cout << "Process Memory:         working_set=" << r.process_memory.working_set_mib
              << " MiB, peak_working_set=" << r.process_memory.peak_working_set_mib
              << " MiB, private_bytes=" << r.process_memory.private_bytes_mib << " MiB\n"
              << "AAssetManager Telemetry: opens=" << r.asset_stats.open_calls
              << " (hits=" << r.asset_stats.open_hits << ", misses=" << r.asset_stats.open_misses << ")"
              << ", reads=" << r.asset_stats.read_calls << " (" << r.asset_stats.bytes_read << " B)"
              << ", lru=" << r.asset_lru_hits << "h/" << r.asset_lru_misses << "m\n"
              << "EGL/GLES Telemetry:     eglGPA=" << r.graphics_stats.egl_get_proc_address_hits << "/"
              << r.graphics_stats.egl_get_proc_address_calls
              << ", swaps=" << r.graphics_stats.egl_swap_buffers_calls
              << ", draws=" << r.graphics_stats.gl_draw_calls
              << ", shaders=" << r.graphics_stats.gpu_shaders_compiled << "/" << r.graphics_stats.shaders_created
              << "(fail=" << r.graphics_stats.gpu_shaders_failed << ")"
              << ", programs=" << r.graphics_stats.gpu_programs_linked << "/" << r.graphics_stats.programs_created
              << "(fail=" << r.graphics_stats.gpu_programs_failed
              << ", cache=" << r.graphics_stats.gpu_program_cache_hits << "h/"
              << r.graphics_stats.gpu_program_cache_misses << "m)"
              << ", glElided=" << r.graphics_stats.redundant_gl_calls_elided
              << ", liveFwd=" << r.graphics_stats.live_forwarded_calls << "\n"
              << "Desktop Input Events:   dispatched=" << r.input_events_dispatched
              << ", captured=" << r.graphics_stats.input_events_captured
              << ", closedByUser=" << (r.interactive_closed_by_user ? "YES" : "NO") << "\n";
    if (r.js_call_invoked) {
        std::cout << "Python/JS Bridge:       invoked=YES, cb_invoked="
                  << (r.js_call_result.invoked ? "YES" : "NO")
                  << ", rejected=" << (r.js_call_result.rejected ? "YES" : "NO")
                  << ", code=" << r.js_call_result.code << "\n";
    }
    if (r.screenshot_requested) {
        std::cout << "Screenshot Capture:     ";
        if (r.screenshot_saved) {
            std::cout << "SAVED (" << r.screenshot_width << "x" << r.screenshot_height
                      << ", non_black=" << std::fixed << std::setprecision(2)
                      << (r.screenshot_non_black_ratio * 100.0) << "%, distinct_colors="
                      << r.screenshot_distinct_colors << ")\n";
        } else {
            std::cout << "FAILED (" << r.screenshot_error << ")\n";
        }
    }
    if (!r.run_stop_reason.empty()) std::cout << "Run Stop / Gap:         " << r.run_stop_reason << "\n";
}

} // namespace nemc::app
