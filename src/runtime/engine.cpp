// SPDX-License-Identifier: Apache-2.0
// Implements RuntimeEngine load pipeline and full 9-module live ARM64 boot probe.
// Wires ApkAssetStore, IGraphicsBackend, W^X ThunkTable::Seal(), callbacks, and thread spawner.
// nemc-size-exempt: Cohesive RuntimeEngine P0 parallel load pipeline, boot probe, and script seams.
#include "nemc/runtime/engine.hpp"
#include "runtime/profile_staging.hpp"
#include "runtime/scripts/plain_py_loader.hpp"
#include "runtime/world_entry.hpp"
#include "runtime/world_progress.hpp"
#include "nemc/common/host_thread_qos.hpp"
#include "nemc/common/log.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/gl_shadow_state.hpp"

#include <chrono>
#include <cstring>
#include <sstream>
#include <system_error>
#include <thread>

namespace nemc::runtime {

namespace {

constexpr std::uint64_t kGuestStackBytes = 4ULL * 1024 * 1024;
thread_local bool g_defer_jit_restore_for_boot_probe = false;

struct ScopedDeferJitRestore {
    bool prev = false;
    explicit ScopedDeferJitRestore(bool v) noexcept : prev(g_defer_jit_restore_for_boot_probe) {
        g_defer_jit_restore_for_boot_probe = v;
    }
    ~ScopedDeferJitRestore() noexcept { g_defer_jit_restore_for_boot_probe = prev; }
};

struct ScopedThreadJoin {
    std::thread& t;
    ~ScopedThreadJoin() noexcept {
        if (t.joinable()) t.join();
    }
};

std::string HexAddr(GuestAddr addr) {
    std::ostringstream oss;
    oss << "0x" << std::hex << addr;
    return oss.str();
}

Result<void> ValidateProfileOptionsFast(const EngineOptions& opts) {
    const int mode_count = (!opts.data_dir.empty() ? 1 : 0) +
                           (!opts.profile_name.empty() ? 1 : 0) +
                           (opts.ephemeral_profile ? 1 : 0);
    if (mode_count > 1) {
        return Result<void>::Err("Options --data-dir, --profile, and --ephemeral are mutually exclusive");
    }
    if (!opts.profile_name.empty() &&
        (opts.profile_name.find("..") != std::string::npos ||
         opts.profile_name.find('/') != std::string::npos ||
         opts.profile_name.find('\\') != std::string::npos)) {
        return Result<void>::Err("Invalid --profile name (must not contain path separators or '..')");
    }
    return Result<void>::Ok();
}

} // namespace

RuntimeEngine::~RuntimeEngine() {
    ResetState();
}

void RuntimeEngine::CleanupEphemeralProfileOnly() noexcept {
    if (!ephemeral_profile_dir_.empty()) {
        std::error_code ec;
        std::filesystem::remove_all(ToExtendedHostPath(ephemeral_profile_dir_), ec);
        ephemeral_profile_dir_.clear();
    }
}

void RuntimeEngine::JoinHudCleanupThread() noexcept {
    if (hud_cleanup_thread_.joinable()) {
        try { hud_cleanup_thread_.join(); } catch (...) {}
    }
}

void RuntimeEngine::CancelAndJoinHudCleanupThread() noexcept {
    {
        std::lock_guard<std::mutex> lk(cleanup_mu_);
        cleanup_cancel_requested_ = true;
    }
    cleanup_cv_.notify_all();
    JoinHudCleanupThread();
}

void RuntimeEngine::LaunchCleanupTask(std::chrono::milliseconds delay, std::function<void()> task) noexcept {
    CancelAndJoinHudCleanupThread();
    {
        std::lock_guard<std::mutex> lk(cleanup_mu_);
        cleanup_cancel_requested_ = false;
    }
    auto shared_fn = std::make_shared<std::function<void()>>(std::move(task));
    try {
        hud_cleanup_thread_ = std::thread([this, delay, shared_fn]() noexcept {
            (void)ApplyCurrentThreadQos(ThreadQosTier::BackgroundUtility);
            if (delay.count() > 0) {
                std::unique_lock<std::mutex> lk(cleanup_mu_);
                if (cleanup_cv_.wait_for(lk, delay, [this]() { return cleanup_cancel_requested_; })) {
                    return;
                }
            }
            try {
                if (shared_fn && *shared_fn) (*shared_fn)();
            } catch (...) {}
        });
    } catch (...) {
        if (delay.count() == 0) {
            try {
                if (shared_fn && *shared_fn) (*shared_fn)();
            } catch (...) {}
        }
    }
}

void RuntimeEngine::ResetState() noexcept {
    CancelAndJoinHudCleanupThread();
    if (lobby_bridge_) lobby_bridge_->RequestShutdown();
    if (asset_store_) {
        asset_store_->StopBackgroundPrewarm();
        asset_store_->StopPgoRecording();
        try {
            if (!asset_store_->pgo_saved_at_hud() && !asset_store_->pgo_manifest_path().empty() &&
                asset_store_->pgo_recorded_count() >= 32U) {
                std::error_code ec;
                if (!std::filesystem::exists(ToExtendedHostPath(asset_store_->pgo_manifest_path()), ec) && !ec) {
                    (void)asset_store_->SavePgoManifest();
                }
            }
        } catch (...) {}
    }
    if (cpu_) cpu_->RequestStopAllThreads();
    if (thunks_) {
        thunk::StopAllAndroidAudio(*thunks_);
        thunk::WakeAllAndroidLoopers(*thunks_);
        thunk::WakeAllBionicSync(*thunks_);
    }
    if (cpu_) {
        cpu_->JoinAllThreads();
        cpu_->SetThreadExitHook(nullptr);
    }
    if (thunks_) {
        thunk::StopAllAndroidAudio(*thunks_);
        thunks_->SetCallbackInvoker(nullptr);
        thunks_->SetThreadSpawner(nullptr);
    }
    cpu_.reset();
    linker_.reset();
    if (jvm_) jvm_->SetLauncherBridge(nullptr);
    lobby_bridge_.reset();
    jvm_.reset();
    thunks_.reset();
    if (graphics_) graphics_->BindGlShadowState(nullptr);
    graphics_.reset();
    font_rasterizer_.reset();
    asset_store_.reset();
    mounted_resource_packs_.clear();
    mounted_behavior_packs_.clear();
    active_world_config_ = WorldCreationConfig{};
    gl_shadow_va_ = 0;
    arena_.Shutdown();
    CleanupEphemeralProfileOnly();
}

Result<DryLoadSummary> RuntimeEngine::PrepareAndLoad(const EngineOptions& opts) {
    ResetState();
    if (auto prof_ok = ValidateProfileOptionsFast(opts); !prof_ok) return Result<DryLoadSummary>::Err(prof_ok.error());
    auto mod_mounts = detail::PrepareLocalModMounts(opts.mod_paths);
    if (!mod_mounts) return Result<DryLoadSummary>::Err(mod_mounts.error());
    mounted_resource_packs_ = std::move(mod_mounts.value().resource_pack_names);
    mounted_behavior_packs_ = std::move(mod_mounts.value().behavior_pack_names);
    active_world_config_ = opts.world_config;
    if (!opts.world_config_spec.empty()) {
        auto parsed_wc = LoadWorldCreationConfig(opts.world_config_spec);
        for (const auto& warn : parsed_wc.warnings) log::Warn("WorldConfig", warn);
        active_world_config_ = std::move(parsed_wc.config);
    }
    Result<MockProxyConfig> guarded_proxy = Result<MockProxyConfig>::Ok(opts.mock_proxy);
    if (opts.launch_mode == LaunchMode::Proxy) {
        guarded_proxy = GuardMockEndpoint(opts.mock_proxy);
        if (!guarded_proxy) return Result<DryLoadSummary>::Err(guarded_proxy.error());
    }

    // Stage 1: Overlap APK ZIP index + 9-lib extraction + PGO AssetPrewarmPool kickoff + ELF64 preload
    //          on a background thread while the UI thread preserves strict Win32 HWND/WGL affinity.
    struct Stage1ApkOutput {
        Result<byob::ExtractionResult> ext_res = Result<byob::ExtractionResult>::Err("APK extraction not started");
        Result<RuntimePaths> paths_res = Result<RuntimePaths>::Err("Profile resolution not started");
        Result<elf::PreloadedElfClosure> elf_res = Result<elf::PreloadedElfClosure>::Err("ELF preload not started");
        std::filesystem::path ephemeral_dir;
        std::unique_ptr<byob::ApkAssetStore> asset_store;
        std::string fatal_err;
    } stage1;

    // Declared BEFORE stage1_join so unwinding joins stage1_thread first, then cleans up any uncommitted ephemeral dir.
    struct Stage1EphemeralGuard {
        std::filesystem::path& path;
        ~Stage1EphemeralGuard() noexcept {
            if (!path.empty()) {
                std::error_code ec;
                std::filesystem::remove_all(ToExtendedHostPath(path), ec);
                path.clear();
            }
        }
    } stage1_ephemeral_guard{stage1.ephemeral_dir};

    auto run_stage1_apk_and_elf = [&]() noexcept {
        try {
            auto zip_res = byob::ApkExtractor::ReadZipIndex(opts.apk_path);
            if (!zip_res) { stage1.fatal_err = zip_res.error(); return; }
            stage1.ext_res = byob::ApkExtractor::ExtractPhase1CoreLibs(zip_res.value(), opts.cache_dir);
            if (!stage1.ext_res) { stage1.fatal_err = stage1.ext_res.error(); return; }
            stage1.paths_res = detail::ResolveRuntimeProfile(opts, stage1.ext_res.value().cache_dir, stage1.ephemeral_dir);
            if (!stage1.paths_res) { stage1.fatal_err = stage1.paths_res.error(); return; }
            stage1.paths_res.value().EnsureDirectories();

            stage1.asset_store = std::make_unique<byob::ApkAssetStore>();
            stage1.asset_store->SetPgoManifestPath(stage1.paths_res.value().apk_cache_dir / "boot_assets_pgo.txt");
            if (auto open_res = stage1.asset_store->Open(std::move(zip_res.value()), /*auto_prewarm=*/false); !open_res) {
                log::Warn("Runtime", "ApkAssetStore open failed (continuing without APK assets): " + open_res.error());
            } else {
                stage1.asset_store->SetSilentAudio(opts.silent_audio);
                stage1.asset_store->StartBackgroundPrewarm();
                detail::StageSharedVanillaMcp(*stage1.asset_store, stage1.paths_res.value());
            }
            stage1.elf_res = elf::Linker::PreloadWithDependencies(stage1.ext_res.value().lib_dir, "libminecraftpe.so");
            if (!stage1.elf_res) stage1.fatal_err = stage1.elf_res.error();
        } catch (const std::exception& e) {
            try { stage1.fatal_err = std::string("P0 background preload exception: ") + e.what(); } catch (...) {}
        } catch (...) {
            try { stage1.fatal_err = "Unknown exception during P0 background preload"; } catch (...) {}
        }
    };

    std::thread stage1_thread;
    ScopedThreadJoin stage1_join{stage1_thread};
    try {
        stage1_thread = std::thread(run_stage1_apk_and_elf);
    } catch (...) {
        run_stage1_apk_and_elf();
    }

    // UI thread: FastmemArena + Win32 HWND/WGL + ThunkTable + Bionic base shims + TLS (zero shared state with Stage 1).
    if (auto mem_res = arena_.Initialize(opts.fastmem_reserve_bytes); !mem_res) return Result<DryLoadSummary>::Err(mem_res.error());

    const std::uint32_t win_w = opts.window_width > 0 ? opts.window_width : 1280;
    const std::uint32_t win_h = opts.window_height > 0 ? opts.window_height : 720;
    font_rasterizer_ = thunk::CreateHostFontRasterizer();
    graphics_ = opts.windowed
        ? thunk::CreateDesktopGraphicsBackend(win_w, win_h, FormatInitialWindowTitle(win_w, win_h))
        : thunk::CreateHeadlessGraphicsBackend(win_w, win_h);
    graphics_->SetUiFontMipmapsEnabled(opts.ui_font_mipmaps);
    if (auto sh = arena_.AllocateRegion(kPageSize16K, kPageSize16K, mem::Prot::RW); sh) {
        gl_shadow_va_ = sh.value();
        auto* gl_sh = reinterpret_cast<thunk::GlShadowState*>(arena_.HostPtr(gl_shadow_va_));
        gl_sh->Init();
        graphics_->BindGlShadowState(gl_sh);
    }
    thunks_ = std::make_unique<thunk::ThunkTable>(arena_);
    if (auto th_res = thunks_->Initialize(); !th_res) return Result<DryLoadSummary>::Err(th_res.error());
    thunk::RegisterBionicShims(*thunks_);
    thunk::SetBionicNetMode(*thunks_, opts.launch_mode);
    thunk::SetBionicTracyConfig(*thunks_, opts.tracy);
    if (opts.enable_safaia_loopback || !opts.safaia_host.empty()) {
        thunk::SetBionicSafaiaTarget(
            *thunks_, opts.safaia_host, opts.safaia_port, opts.enable_safaia_loopback, opts.safaia_allow_lan);
    }
    auto tls_res = thunk::AllocateBionicTls(arena_, kVirtualGuestTid);
    if (!tls_res) return Result<DryLoadSummary>::Err(tls_res.error());

    // Join Stage 1 worker and commit outputs before wiring paths, shims, and FakeJvm.
    if (stage1_thread.joinable()) stage1_thread.join();
    if (!stage1.ephemeral_dir.empty()) {
        ephemeral_profile_dir_ = std::move(stage1.ephemeral_dir);
        stage1.ephemeral_dir.clear();
    }
    if (stage1.asset_store) asset_store_ = std::move(stage1.asset_store);
    if (!stage1.fatal_err.empty()) return Result<DryLoadSummary>::Err(stage1.fatal_err);
    if (!stage1.ext_res) return Result<DryLoadSummary>::Err(stage1.ext_res.error());
    if (!stage1.paths_res) return Result<DryLoadSummary>::Err(stage1.paths_res.error());
    if (!stage1.elf_res) return Result<DryLoadSummary>::Err(stage1.elf_res.error());
    runtime_paths_ = std::move(stage1.paths_res.value());

    graphics_->SetShaderCacheDir(runtime_paths_.shader_cache_dir);
    graphics_->SetPrewarmShadersBlocking(opts.prewarm_shaders);
    graphics_->TriggerBackgroundShaderPrewarm();

    const std::string dev_seed = detail::ResolveEffectiveDeviceSeed(opts, runtime_paths_);
    device_profile_ = DeviceProfile::DeriveDeterministic(dev_seed, win_w, win_h, DetectOptimalGuestCoreCount());
    thunk::SetBionicDeviceProfile(*thunks_, device_profile_);
    thunk::SetBionicReportedCores(*thunks_, device_profile_.cpu_cores);
    if (opts.launch_mode == LaunchMode::Proxy) {
        thunk::SetBionicMockProxyConfig(*thunks_, guarded_proxy.value());
        if (!opts.ca_cert_path.empty()) {
            thunk::SetBionicMockCaCertPath(*thunks_, opts.ca_cert_path);
        } else if (auto fetched = TryFetchLocalMockCaCert(
                       guarded_proxy.value(), runtime_paths_.app_cache_dir / "mock_proxy_ca.crt"); fetched) {
            thunk::SetBionicMockCaCertPath(*thunks_, fetched.value());
        } else {
            log::Warn("Runtime", "Proxy CA cert auto-fetch skipped (" + fetched.error() +
                                     "); pass --ca-cert or NEMC_CA_CERT for HTTPS");
        }
    } else if (opts.launch_mode == LaunchMode::Direct) {
        const auto ca_pem = runtime_paths_.app_cache_dir / "windows_root_ca.pem";
        if (auto exported = thunk::ExportWindowsRootCaBundle(ca_pem); exported && exported.value() > 0) {
            thunk::SetBionicMockCaCertPath(*thunks_, ca_pem);
        } else if (!exported) {
            log::Warn("Runtime", "Direct mode root CA export skipped: " + exported.error());
        }
    }
    thunk::RegisterAndroidAndGraphicsShims(*thunks_, thunk::AndroidShimConfig{
        .paths = runtime_paths_, .extracted_assets_dir = runtime_paths_.assets_dir,
        .user_data_dir = runtime_paths_.userdata_root,
        .asset_provider = (asset_store_ && asset_store_->is_open()) ? asset_store_.get() : nullptr,
        .graphics_backend = graphics_.get(), .window_width = win_w, .window_height = win_h,
        .audio_silent_sink = opts.silent_audio || !opts.windowed,
    });
    if (!mod_mounts.value().mounts.empty()) thunk::SetBionicVirtualMounts(*thunks_, std::move(mod_mounts.value().mounts));

    const bool cocos_enabled = (opts.cocos_surface_mode != CocosSurfaceMode::Off);
    jvm_ = std::make_unique<jni::FakeJvm>(arena_, *thunks_);
    if (auto jvm_res = jvm_->Initialize(jni::FakeJvmConfig{
            .paths = runtime_paths_, .device_profile = device_profile_,
            .window_width = win_w, .window_height = win_h,
            .cocos_enabled = cocos_enabled, .enable_win32_clipboard = opts.windowed,
            .input_mode = opts.input_mode, .font_rasterizer = font_rasterizer_.get(),
        }); !jvm_res) return Result<DryLoadSummary>::Err(jvm_res.error());

    // Stage 2: Overlap SharedCodeCache + DynarmicBackend::Initialize() on a background thread with
    //          Linker::LoadPreloaded() (9-lib mapping + parallel 1.09M RELA) + ThunkTable::Seal() + BootPlan.
    jit::CpuBackendConfig effective_jit_cfg = opts.jit_cfg;
    effective_jit_cfg.enable_fastmem = opts.enable_direct_fastmem && opts.jit_cfg.enable_fastmem;
    effective_jit_cfg.gl_shadow_guest_va = gl_shadow_va_;
    effective_jit_cfg.graphics_backend = graphics_.get();
    if (!opts.enable_jit_disk_cache) effective_jit_cfg.jit_cache_dir.clear();
    else if (effective_jit_cfg.jit_cache_dir.empty()) effective_jit_cfg.jit_cache_dir = runtime_paths_.jit_cache_dir;
    if (effective_jit_cfg.crash_report_dir.empty()) effective_jit_cfg.crash_report_dir = runtime_paths_.cache_root;
    cpu_ = jit::CreateCpuBackend(effective_jit_cfg);

    auto cpu_init_res = Result<void>::Err("CPU backend init not started");
    std::thread cpu_init_thread;
    ScopedThreadJoin cpu_init_join{cpu_init_thread};
    try {
        cpu_init_thread = std::thread([&]() noexcept {
            try {
                cpu_init_res = cpu_->Initialize(arena_, *thunks_, effective_jit_cfg);
            } catch (const std::exception& e) {
                try { cpu_init_res = Result<void>::Err(std::string("CPU init exception: ") + e.what()); } catch (...) {}
            } catch (...) {
                try { cpu_init_res = Result<void>::Err("Unknown exception during CPU init"); } catch (...) {}
            }
        });
    } catch (...) {
        cpu_init_res = cpu_->Initialize(arena_, *thunks_, effective_jit_cfg);
    }

    linker_ = std::make_unique<elf::Linker>(arena_, *thunks_);
    linker_->SetNativeInterposeEnabled(opts.enable_native_interpose);
    auto link_res = linker_->LoadPreloaded(std::move(stage1.elf_res.value()));
    if (!link_res) return Result<DryLoadSummary>::Err(link_res.error());
    if (auto seal_res = thunks_->Seal(); !seal_res) {
        return Result<DryLoadSummary>::Err("Failed to W^X-seal ThunkTable: " + seal_res.error());
    }

    jni::MainActivityBridge bridge(*jvm_);
    const auto boot_plan = bridge.InspectBootPlan(*linker_);
    jvm_->SetCocosNativeCallbacks(jni::CocosNativeCallbacks{
        .font_register_class = boot_plan.cocos_font_register_class, .font_init_bitmap_dc = boot_plan.cocos_font_init_bitmap_dc,
        .kb_register_class = boot_plan.cocos_kb_register_class, .kb_on_text_changed = boot_plan.cocos_kb_on_text_changed,
        .kb_on_input_finish = boot_plan.cocos_kb_on_input_finish, .kb_on_height_changed = boot_plan.cocos_kb_on_height_changed,
    });
    jvm_->SetLobbyNativeCallbacks(jni::LobbyNativeCallbacks{
        .sdk_finish_init = boot_plan.sdk_finish_init, .sdk_login_done = boot_plan.sdk_login_done,
        .sdk_protocol_finish = boot_plan.sdk_protocol_finish, .sdk_extend_func_call = boot_plan.sdk_extend_func_call,
        .http_on_request_completed = boot_plan.http_on_request_completed, .http_on_request_failed = boot_plan.http_on_request_failed,
        .http_native_read = boot_plan.http_native_read, .http_native_write = boot_plan.http_native_write,
        .network_monitor_update_status = boot_plan.network_monitor_update_status,
    });
    if (opts.launch_mode == LaunchMode::Proxy) {
        lobby_bridge_ = std::make_unique<LobbyMockBridge>(opts.mock_proxy, device_profile_, jvm_.get());
        jvm_->SetLauncherBridge(lobby_bridge_.get());
    } else if (opts.launch_mode == LaunchMode::Direct) {
        lobby_bridge_ = LobbyMockBridge::CreateDirect(device_profile_, jvm_.get());
        jvm_->SetLauncherBridge(lobby_bridge_.get());
    }

    if (cpu_init_thread.joinable()) cpu_init_thread.join();
    if (!cpu_init_res) return Result<DryLoadSummary>::Err(cpu_init_res.error());

    cpu_->SetAddressSymbolizer(linker_.get());
    cpu_->SetThreadExitHook([th = thunks_.get()](GuestAddr tpidr_el0) noexcept {
        if (th) jni::FakeJvm::CleanupThreadExitForTable(*th, tpidr_el0);
    });
    thunks_->SetCallbackInvoker(cpu_.get());
    thunks_->SetThreadSpawner(cpu_.get());
    if (!effective_jit_cfg.jit_cache_dir.empty()) {
        for (const auto& mod : linker_->modules()) {
            cpu_->RegisterCodeImage(mod.name + ":" + std::to_string(mod.mapped_size),
                                    mod.base_addr, static_cast<std::size_t>(mod.mapped_size));
        }
        if (const GuestAddr mc = thunks_->FindStubAddr("memcpy"); mc != 0) {
            const GuestAddr ib = AlignDown(mc, kPageSize16K);
            if (arena_.Contains(ib, thunk::ThunkTable::kInlinePoolBytes)) {
                cpu_->RegisterCodeImage("nemc_inline_pool:" + std::to_string(thunks_->InlineSymbolCount()),
                                        ib, static_cast<std::size_t>(thunk::ThunkTable::kInlinePoolBytes));
            }
        }
        if (const auto* f = thunks_->Lookup(1); f && f->stub_addr != 0) {
            const auto sz = static_cast<std::size_t>(thunks_->FunctionStubCount() * thunk::ThunkTable::kStubStride);
            cpu_->RegisterCodeImage("nemc_stub_pool:" + std::to_string(thunks_->FunctionStubCount()), f->stub_addr, sz);
        }
        if (!g_defer_jit_restore_for_boot_probe) {
            cpu_->RestoreCodeCachePersistence();
        }
    }

    DryLoadSummary summary{};
    summary.extraction = std::move(stage1.ext_res.value()); summary.link_report = std::move(link_res.value());
    summary.boot_plan = boot_plan; summary.jit_backend_name = cpu_->Name();
    summary.direct_fastmem_enabled = cpu_->GetFastmemTelemetry().direct_fastmem_enabled;
    summary.graphics_backend_name = graphics_->BackendName(); summary.main_thread_tls = tls_res.value().tpidr_el0;
    summary.registered_thunks = thunks_->RegisteredCount();
    summary.indexed_apk_assets = asset_store_ ? asset_store_->asset_count() : 0U;
    summary.indexed_apk_asset_bytes = asset_store_ ? asset_store_->total_asset_bytes() : 0ULL;
    return Result<DryLoadSummary>::Ok(std::move(summary));
}

Result<BootProbeSummary> RuntimeEngine::RunBootProbeInternal(const EngineOptions& opts) {
    Result<DryLoadSummary> load_res = Result<DryLoadSummary>::Err("Load not started");
    {
        ScopedDeferJitRestore defer_restore(opts.enable_jit_disk_cache);
        load_res = PrepareAndLoad(opts);
    }
    if (!load_res) return Result<BootProbeSummary>::Err(load_res.error());

    auto stack_res = arena_.AllocateRegion(kGuestStackBytes, kPageSize64K, mem::Prot::RW);
    if (!stack_res) return Result<BootProbeSummary>::Err("Failed to allocate Guest stack: " + stack_res.error());

    BootProbeSummary probe{};
    probe.load = std::move(load_res.value());
    probe.guest_stack_base = stack_res.value();
    probe.guest_stack_top = AlignDown(probe.guest_stack_base + kGuestStackBytes - 64ULL, 16ULL);
    probe.live_jit_enabled = cpu_->SupportsLiveExecution();

    // Stage 3: Overlap SharedCodeCache .a64c index scan & StartEagerRestore() kickoff with
    //          2,548 DT_INIT_ARRAY constructors + JNI_OnLoad (~715 ms head start before GameActivity init).
    std::thread jit_restore_thread;
    ScopedThreadJoin jit_restore_join{jit_restore_thread};
    if (opts.enable_jit_disk_cache && cpu_) {
        try {
            jit_restore_thread = std::thread([cpu_ptr = cpu_.get()]() noexcept {
                try { cpu_ptr->RestoreCodeCachePersistence(); } catch (...) {}
            });
        } catch (...) {
            cpu_->RestoreCodeCachePersistence();
        }
    }

    if (!probe.live_jit_enabled) {
        probe.first_stop_reason =
            "CPU backend does not support live ARM64 execution (rebuild with NEMC_ENABLE_DYNARMIC=ON)";
        probe.probe_events.push_back(probe.first_stop_reason);
        return Result<BootProbeSummary>::Ok(std::move(probe));
    }

    auto accum_stats = [&](ModuleProbeResult& mr) {
        const auto stats = cpu_->LastExecutionStats();
        mr.ticks += stats.executed_ticks; mr.thunk_calls += stats.thunk_calls; mr.svc_calls += stats.svc_calls;
        probe.total_ticks += stats.executed_ticks; probe.total_thunk_calls += stats.thunk_calls;
        probe.total_svc_calls += stats.svc_calls;
    };

    bool stopped = false;
    for (const auto& mod : linker_->modules()) {
        if (stopped) break;
        ModuleProbeResult mr{};
        mr.name = mod.name;
        mr.ctors_total = mod.init_array_addrs.size();

        if (mod.init_addr != 0) {
            mr.init_attempted = true;
            auto res = cpu_->CallGuestFunction(mod.init_addr, probe.guest_stack_top, probe.load.main_thread_tls);
            accum_stats(mr);
            if (res) { mr.init_succeeded = true; } else {
                mr.stop_reason = mod.name + " DT_INIT " + HexAddr(mod.init_addr) + ": " + res.error();
                probe.first_stop_reason = mr.stop_reason;
                probe.probe_events.push_back("INIT STOP " + mr.stop_reason);
                log::Warn("BootProbe", mr.stop_reason); stopped = true;
            }
        }
        std::size_t idx = 0;
        for (const GuestAddr ctor : mod.init_array_addrs) {
            if (stopped || (opts.max_ctors_per_module > 0 && idx >= opts.max_ctors_per_module)) break;
            if (ctor == 0 || ctor == ~0ULL) continue;
            ++idx; ++mr.ctors_attempted; ++probe.ctors_attempted;
            auto res = cpu_->CallGuestFunction(ctor, probe.guest_stack_top, probe.load.main_thread_tls);
            accum_stats(mr);
            if (res) { ++mr.ctors_succeeded; ++probe.ctors_succeeded; } else {
                mr.stop_reason = mod.name + " ctor[" + std::to_string(idx - 1) + "/" +
                                 std::to_string(mod.init_array_addrs.size()) + "] " + HexAddr(ctor) + ": " + res.error();
                probe.first_stop_reason = mr.stop_reason;
                probe.probe_events.push_back("CTOR STOP " + mr.stop_reason);
                log::Warn("BootProbe", mr.stop_reason); stopped = true; break;
            }
        }
        if (!stopped && mod.jni_onload_addr != 0) {
            mr.jni_onload_attempted = true;
            auto res = cpu_->CallGuestFunction(mod.jni_onload_addr, probe.guest_stack_top,
                                               probe.load.main_thread_tls, jvm_->java_vm_ptr());
            accum_stats(mr);
            if (res) {
                mr.jni_onload_succeeded = true; mr.jni_onload_return = res.value();
                if (mod.name == "libfmod.so") { probe.fmod_jni_attempted = true; probe.fmod_jni_succeeded = true; probe.fmod_jni_return = res.value(); }
                else if (mod.name == "libminecraftpe.so") { probe.minecraft_jni_attempted = true; probe.minecraft_jni_succeeded = true; probe.minecraft_jni_return = res.value(); }
                const std::string ev = "JNI_OnLoad OK " + mod.name + " -> " + HexAddr(res.value());
                probe.probe_events.push_back(ev); log::Info("BootProbe", ev);
            } else {
                if (mod.name == "libfmod.so") probe.fmod_jni_attempted = true;
                if (mod.name == "libminecraftpe.so") probe.minecraft_jni_attempted = true;
                mr.stop_reason = mod.name + " JNI_OnLoad " + HexAddr(mod.jni_onload_addr) + ": " + res.error();
                probe.first_stop_reason = mr.stop_reason;
                probe.probe_events.push_back("JNI_OnLoad STOP " + mr.stop_reason);
                log::Warn("BootProbe", mr.stop_reason); stopped = true;
            }
        }

        if (!stopped) {
            ++probe.modules_completed;
            const std::string ev = "MODULE OK " + mod.name + " (" + std::to_string(mr.ctors_succeeded) +
                                   "/" + std::to_string(mr.ctors_attempted) + " ctors, ticks=" +
                                   std::to_string(mr.ticks) + ", thunks=" + std::to_string(mr.thunk_calls) + ")";
            probe.probe_events.push_back(ev);
            log::Info("BootProbe", ev);
        }
        probe.module_results.push_back(std::move(mr));
    }

    if (jit_restore_thread.joinable()) jit_restore_thread.join();
    probe.registered_natives = jvm_->registered_natives();
    probe.jni_stats = jvm_->stats();
    probe.graphics_stats = graphics_->Stats();
    return Result<BootProbeSummary>::Ok(std::move(probe));
}

Result<BootProbeSummary> RuntimeEngine::BootProbe(const EngineOptions& opts) {
    return RunBootProbeInternal(opts);
}

std::filesystem::path StageDismissLauncherUpdateUiScript(const RuntimePaths& paths) {
    return detail::StageDismissLauncherUpdateUiScript(paths);
}

std::filesystem::path StagePlainPyLoaderScript(const RuntimePaths& paths,
                                               bool enable_plain_py_loader,
                                               std::string_view safaia_host,
                                               std::uint16_t safaia_port,
                                               bool offline_mod_settings) {
    return detail::StagePlainPyLoaderScript(
        paths, enable_plain_py_loader, safaia_host, safaia_port, offline_mod_settings);
}

// Unit-test seam exercising private world_progress.hpp JsBridge ready-signal & fallback gate.
bool ExerciseJsBridgeReadinessForTest(const std::filesystem::path& temp_root, std::string& out_error) {
    auto fail = [&](const char* msg) { out_error = msg; return false; };
    mem::FastmemArena arena;
    if (!arena.Initialize(64ULL * 1024 * 1024)) return fail("arena init failed");
    thunk::ThunkTable thunks(arena);
    if (!thunks.Initialize()) return fail("thunk init failed");
    const auto paths = RuntimePaths::FromUserdataRoot(temp_root / "prof", temp_root / "cache");
    paths.EnsureDirectories();
    jni::FakeJvm jvm(arena, thunks);
    if (!jvm.Initialize(jni::FakeJvmConfig{.paths = paths})) return fail("jvm init failed");
    if (!thunks.Seal()) return fail("thunk seal failed");

    auto scratch = arena.AllocateRegion(kPageSize16K, kPageSize16K, mem::Prot::RW);
    if (!scratch) return fail("scratch alloc failed");
    const GuestAddr b = scratch.value();
    const GuestAddr env = jvm.jni_env_ptr();
    const std::uint64_t act = jvm.CreateMainActivity();
    const std::uint64_t act_cls = jvm.FindOrCreateClass("com/mojang/minecraftpe/MainActivity");
    const std::uint64_t cb_cls = jvm.FindOrCreateClass("com/facebook/react/bridge/Callback");
    auto call_jni = [&](std::size_t slot, std::uint64_t x1, std::uint64_t x2 = 0, std::uint64_t x3 = 0, std::uint64_t x4 = 0) {
        GuestAddr vt = 0, fn = 0;
        (void)arena.ReadBytes(env, &vt, 8);
        (void)arena.ReadBytes(vt + slot * 8ULL, &fn, 8);
        std::uint32_t insn = 0;
        (void)arena.ReadBytes(fn, &insn, 4);
        thunk::GuestCpuState st{};
        st.x[0] = env; st.x[1] = x1; st.x[2] = x2; st.x[3] = x3; st.x[4] = x4;
        (void)thunks.Dispatch(static_cast<ThunkId>((insn >> 5) & 0x7FFFU), st);
        return st.x[0];
    };
    auto mid = [&](std::uint64_t cls, const char* nm, const char* sg) {
        (void)arena.WriteBytes(b + 0x100, nm, std::strlen(nm) + 1);
        (void)arena.WriteBytes(b + 0x200, sg, std::strlen(sg) + 1);
        return call_jni(33, cls, b + 0x100, b + 0x200);
    };
    const std::uint64_t set_msg_mid = mid(act_cls, "setRuntimeMsg", "(Ljava/lang/String;)V");
    const std::uint64_t res_mid = mid(cb_cls, "Result", "(ILjava/lang/String;)V");
    const std::uint64_t rej_mid = mid(cb_cls, "Reject", "(I)V");

    EngineOptions opts{};
    opts.launch_mode = LaunchMode::SkipLobby;
    opts.enter_world_name = "TestWorld";
    jni::MainActivityBootPlan plan{};
    plan.native_js_call = 0x12340000ULL;
    jni::GameActivitySession sess{};
    sess.activity_obj = act;

    // Scenario A: No ready signal -> zero dispatches before 2500 ms fallback, then fallback fires at 2500 ms
    // with gentle backoff (500 ms) on Reject(-1), and immediate bypass the instant mtl_level arrives.
    const auto t0 = std::chrono::steady_clock::now();
    static_assert(detail::kJsBridgeFallbackDelay == std::chrono::milliseconds(2500));
    constexpr int fallback_ms = static_cast<int>(detail::kJsBridgeFallbackDelay.count());
    RunSummary sum{};
    sum.engine_ready = true;
    std::uint64_t js_cb = 0;
    int js_attempts = 0;
    auto last_js_tp = t0;
    detail::DismissUpdateUiState ui{};
    bool launch_inv = false;
    auto step = [&](int ms) {
        detail::MaybeDispatchJsAndLaunchCommandsAt(
            opts, paths, plan, sess, jvm, env, sum, js_cb, js_attempts, t0, last_js_tp, ui, launch_inv,
            t0 + std::chrono::milliseconds(ms));
    };
    step(16); step(100); step(500); step(1500); step(fallback_ms - 1);
    if (ui.plain_py_slot.attempts != 0 || ui.hook_slot.attempts != 0 || js_attempts != 0) {
        return fail("dispatched before ready signal or 2500ms fallback");
    }
    step(fallback_ms);
    if (ui.plain_py_slot.attempts != 1 || ui.hook_slot.attempts != 0 || js_attempts != 0) {
        return fail("fallback probe did not fire single primary slot at 2500ms");
    }
    // Simulate Reject(-1): secondary slots stay gated and 16ms/200ms retries are suppressed by 500ms backoff.
    (void)call_jni(61, ui.plain_py_slot.cb_handle, rej_mid, static_cast<std::uint64_t>(-1LL));
    step(fallback_ms + 16); step(fallback_ms + 200); step(fallback_ms + 499);
    if (ui.plain_py_slot.attempts != 1 || ui.hook_slot.attempts != 0 || js_attempts != 0) {
        return fail("fallback backoff failed to suppress rapid -1 retry storm");
    }
    step(fallback_ms + 500);
    if (ui.plain_py_slot.attempts != 2 || ui.hook_slot.attempts != 0 || js_attempts != 0) {
        return fail("second fallback probe did not fire after 500ms backoff");
    }
    // Reject(-1) again, then emit real guest mtl_level signal 10ms later -> MUST bypass backoff immediately!
    (void)call_jni(61, ui.plain_py_slot.cb_handle, rej_mid, static_cast<std::uint64_t>(-1LL));
    (void)call_jni(61, act, set_msg_mid, jvm.CreateString("{\"mtl_level\":\"2\"}"));
    if (!detail::HasJsBridgeReadySignal(jvm)) return fail("HasJsBridgeReadySignal false after mtl_level");
    step(fallback_ms + 510);
    if (ui.plain_py_slot.attempts != 3) return fail("mtl_level did not bypass fallback backoff immediately");
    // Simulate Callback.Result(0) -> hook_slot and enter_world immediately dispatch on next tick!
    (void)call_jni(61, ui.plain_py_slot.cb_handle, res_mid, 0ULL, jvm.CreateString("{\"ret\":null}"));
    step(fallback_ms + 514);
    if (!ui.plain_py_slot.done || ui.hook_slot.attempts != 1 || js_attempts != 1 || !sum.js_call_invoked) {
        return fail("secondary hook/world-enter slots did not dispatch immediately after probe Result(0)");
    }

    // Scenario B: Real mtl_level signal arrives early (t0 + 20ms) -> 0 rejects, immediate dispatch!
    RunSummary sum2{};
    sum2.engine_ready = true;
    std::uint64_t js_cb2 = 0;
    int js_attempts2 = 0;
    auto last_js_tp2 = t0;
    detail::DismissUpdateUiState ui2{};
    bool launch_inv2 = false;
    detail::MaybeDispatchJsAndLaunchCommandsAt(
        opts, paths, plan, sess, jvm, env, sum2, js_cb2, js_attempts2, t0, last_js_tp2, ui2, launch_inv2,
        t0 + std::chrono::milliseconds(20));
    if (ui2.plain_py_slot.attempts != 1 || !ui2.plain_py_slot.dispatched_after_signal) {
        return fail("immediate dispatch on ready signal failed");
    }
    return true;
}

// Unit-test seam exercising multi-world Lobby exit/re-entry lifecycle state transitions.
bool ExerciseWorldLobbyLifecycleForTest(const std::filesystem::path& temp_root, std::string& out_error) {
    auto fail = [&](const char* msg) { out_error = msg; return false; };
    mem::FastmemArena arena;
    if (!arena.Initialize(64ULL * 1024 * 1024)) return fail("arena init failed");
    thunk::ThunkTable thunks(arena);
    if (!thunks.Initialize()) return fail("thunk init failed");
    const auto paths = RuntimePaths::FromUserdataRoot(temp_root / "prof_lc", temp_root / "cache_lc");
    paths.EnsureDirectories();
    jni::FakeJvm jvm(arena, thunks);
    if (!jvm.Initialize(jni::FakeJvmConfig{.paths = paths})) return fail("jvm init failed");
    if (!thunks.Seal()) return fail("thunk seal failed");

    auto scratch = arena.AllocateRegion(kPageSize16K, kPageSize16K, mem::Prot::RW);
    if (!scratch) return fail("scratch alloc failed");
    const GuestAddr env = jvm.jni_env_ptr();
    const std::uint64_t act = jvm.CreateMainActivity();
    const std::uint64_t act_cls = jvm.FindOrCreateClass("com/mojang/minecraftpe/MainActivity");
    (void)arena.WriteBytes(scratch.value(), "setRuntimeMsg", 14);
    (void)arena.WriteBytes(scratch.value() + 64, "(Ljava/lang/String;)V", 22);
    auto call_jni = [&](std::size_t slot, std::uint64_t x1, std::uint64_t x2, std::uint64_t x3 = 0) {
        GuestAddr vt = 0, fn = 0;
        (void)arena.ReadBytes(env, &vt, 8);
        (void)arena.ReadBytes(vt + slot * 8ULL, &fn, 8);
        std::uint32_t insn = 0;
        (void)arena.ReadBytes(fn, &insn, 4);
        thunk::GuestCpuState st{};
        st.x[0] = env; st.x[1] = x1; st.x[2] = x2; st.x[3] = x3;
        (void)thunks.Dispatch(static_cast<ThunkId>((insn >> 5) & 0x7FFFU), st);
        return st.x[0];
    };
    const std::uint64_t set_msg_mid = call_jni(33, act_cls, scratch.value(), scratch.value() + 64);
    auto set_screen = [&](const char* screen) {
        (void)call_jni(61, act, set_msg_mid, jvm.CreateString(std::string("{\"top_screen\":\"") + screen + "\"}"));
    };

    EngineOptions opts{};
    jni::MainActivityBootPlan plan{};
    jni::GameActivitySession sess{};
    sess.activity_obj = act;
    RunSummary sum{};
    sum.engine_ready = true;
    detail::WorldProgressTracker tracker{};
    detail::WorldLifecycleState lc{};
    bool hud_notified = false;
    bool has_ever_entered_world = false;
    bool saving_suppressed = false;
    int world_load_events = 0, lobby_exit_events = 0, hud_notify_events = 0;
    const auto t0 = std::chrono::steady_clock::now();

    auto tick = [&](bool in_game) {
        sum.is_in_game = in_game;
        if (const std::string cur = jvm.LastTopScreen(); !cur.empty()) sum.top_screen = cur;
        const auto act_lc = lc.OnTick(sum.is_in_game, sum.top_screen);
        if (act_lc == detail::WorldLifecycleAction::WorldLoadingStarted) {
            ++world_load_events;
            has_ever_entered_world = true;
            saving_suppressed = false;
        } else if (act_lc == detail::WorldLifecycleAction::WorldExitedToLobby) {
            ++lobby_exit_events;
            has_ever_entered_world = true;
            saving_suppressed = false;
            hud_notified = false;
            sum.reached_hud_screen = false;
            if (sum.top_screen == "hud_screen" ||
                detail::WorldLifecycleState::IsWorldSavingScreen(sum.top_screen)) {
                jvm.ClearLastTopScreenIf(sum.top_screen);
                sum.top_screen.clear();
            }
            tracker.ResetForLobby();
        }
        saving_suppressed = lc.UpdateSavingSuppression(sum.is_in_game, sum.top_screen);
        detail::UpdateWorldProgressAndCapture(opts, paths, plan, sess, jvm, nullptr, env, t0, t0, tracker, sum);
        if (sum.is_in_game && sum.reached_hud_screen && !hud_notified) {
            hud_notified = true;
            has_ever_entered_world = true;
            ++hud_notify_events;
        }
    };

    // Boot Lobby -> World #1 -> HUD #1
    set_screen("start_screen");
    tick(false);
    if (world_load_events != 0 || lobby_exit_events != 0 || hud_notify_events != 0 || has_ever_entered_world) {
        return fail("unexpected lobby event");
    }
    set_screen("world_loading_progress_screen");
    tick(true);
    if (world_load_events != 1 || hud_notify_events != 0 || !has_ever_entered_world || saving_suppressed) {
        return fail("world #1 loading event mismatch");
    }
    set_screen("hud_screen");
    tick(true);
    if (!sum.reached_hud_screen || hud_notify_events != 1 || sum.time_to_in_world_ms == 0 || saving_suppressed) {
        return fail("world #1 HUD failed");
    }

    // Save & Quit screen suppresses adaptive promotions; cancelling back to hud_screen re-enables them!
    set_screen("world_saving_progress_screen");
    tick(true);
    if (!saving_suppressed) return fail("world_saving_progress_screen did not suppress adaptive promotions");
    set_screen("hud_screen");
    tick(true);
    if (saving_suppressed) return fail("returning to hud_screen did not clear saving suppression");
    set_screen("world_saving_progress_screen");
    tick(true);
    if (!saving_suppressed) return fail("second saving screen did not suppress adaptive promotions");

    // Exit World #1 -> Lobby: clears stale saving/hud screen, resets hud_notified while keeping has_ever_entered_world!
    tick(false);
    if (lobby_exit_events != 1 || sum.reached_hud_screen || hud_notified || !has_ever_entered_world ||
        saving_suppressed || !jvm.LastTopScreen().empty()) {
        return fail("world #1 lobby exit reset failed");
    }

    // Re-enter World #2 via world_loading_progress_screen BEFORE nativeIsInGame flips true -> fires WorldLoadingStarted once!
    set_screen("world_loading_progress_screen");
    tick(false);
    if (world_load_events != 2) return fail("world #2 early world_loading_progress_screen trigger failed");
    tick(true);
    if (world_load_events != 2 || sum.reached_hud_screen) return fail("world #2 duplicate load trigger or premature HUD");
    set_screen("hud_screen");
    tick(true);
    if (!sum.reached_hud_screen || hud_notify_events != 2) return fail("world #2 HUD failed");

    // Exit World #2 -> Lobby -> World #3 directly via is_in_game false->true -> HUD #3
    set_screen("start_screen");
    tick(false);
    if (lobby_exit_events != 2 || sum.reached_hud_screen || hud_notified) return fail("world #2 lobby exit reset failed");
    tick(true);
    if (world_load_events != 3 || sum.reached_hud_screen) return fail("world #3 direct load trigger failed");
    set_screen("hud_screen");
    tick(true);
    if (!sum.reached_hud_screen || hud_notify_events != 3 || lc.world_entries != 3U) return fail("world #3 HUD failed");
    return true;
}

} // namespace nemc::runtime
