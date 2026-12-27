// SPDX-License-Identifier: Apache-2.0
// Implements RuntimeEngine load pipeline and full 9-module live ARM64 boot probe.
// Wires ApkAssetStore, IGraphicsBackend, W^X ThunkTable::Seal(), callbacks, and thread spawner.
#include "nemc/runtime/engine.hpp"
#include "runtime/profile_staging.hpp"
#include "runtime/scripts/plain_py_loader.hpp"
#include "runtime/world_entry.hpp"
#include "nemc/common/log.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/gl_shadow_state.hpp"

#include <sstream>
#include <system_error>

namespace nemc::runtime {

namespace {

constexpr std::uint64_t kGuestStackBytes = 4ULL * 1024 * 1024;

std::string HexAddr(GuestAddr addr) {
    std::ostringstream oss;
    oss << "0x" << std::hex << addr;
    return oss.str();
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

void RuntimeEngine::ResetState() noexcept {
    if (lobby_bridge_) lobby_bridge_->RequestShutdown();
    if (asset_store_) asset_store_->StopBackgroundPrewarm();
    if (cpu_) cpu_->RequestStopAllThreads();
    if (thunks_) {
        thunk::StopAllAndroidAudio(*thunks_);
        thunk::WakeAllAndroidLoopers(*thunks_);
        thunk::WakeAllBionicSync(*thunks_);
    }
    if (cpu_) cpu_->JoinAllThreads();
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
    auto mod_mounts = detail::PrepareLocalModMounts(opts.mod_paths);
    if (!mod_mounts) return Result<DryLoadSummary>::Err(mod_mounts.error());
    mounted_resource_packs_ = std::move(mod_mounts.value().resource_pack_names);
    mounted_behavior_packs_ = std::move(mod_mounts.value().behavior_pack_names);
    active_world_config_ = opts.world_config;
    if (!opts.world_config_spec.empty()) {
        auto parsed_wc = LoadWorldCreationConfig(opts.world_config_spec);
        for (const auto& warn : parsed_wc.warnings) {
            log::Warn("WorldConfig", warn);
        }
        active_world_config_ = std::move(parsed_wc.config);
    }

    // 1. BYOB extract core 9 libraries into shared APK cache bucket and resolve isolated profile paths.
    auto ext_res = byob::ApkExtractor::ExtractPhase1CoreLibs(opts.apk_path, opts.cache_dir);
    if (!ext_res) return Result<DryLoadSummary>::Err(ext_res.error());

    auto paths_res = detail::ResolveRuntimeProfile(opts, ext_res.value().cache_dir, ephemeral_profile_dir_);
    if (!paths_res) return Result<DryLoadSummary>::Err(paths_res.error());
    runtime_paths_ = std::move(paths_res.value());
    runtime_paths_.EnsureDirectories();

    // 2. Index APK assets/ on demand without extracting 2.5 GiB to disk; hardlink shared vanilla.mcp.
    asset_store_ = std::make_unique<byob::ApkAssetStore>();
    if (auto open_res = asset_store_->Open(opts.apk_path); !open_res) {
        log::Warn("Runtime", "ApkAssetStore open failed (continuing without APK assets): " + open_res.error());
    } else {
        asset_store_->SetSilentAudio(opts.silent_audio); asset_store_->StartBackgroundPrewarm();
        detail::StageSharedVanillaMcp(*asset_store_, runtime_paths_);
    }

    // 3. Reserve 0-offset 47-bit FastmemArena.
    if (auto mem_res = arena_.Initialize(opts.fastmem_reserve_bytes); !mem_res) return Result<DryLoadSummary>::Err(mem_res.error());

    // 4. Initialize ThunkTable and register Bionic + Android NDK + modular EGL/GLESv2 shims.
    const std::uint32_t win_w = opts.window_width > 0 ? opts.window_width : 1280;
    const std::uint32_t win_h = opts.window_height > 0 ? opts.window_height : 720;
    const std::string dev_seed = detail::ResolveEffectiveDeviceSeed(opts, runtime_paths_);
    device_profile_ = DeviceProfile::DeriveDeterministic(dev_seed, win_w, win_h, DetectOptimalGuestCoreCount());
    font_rasterizer_ = thunk::CreateHostFontRasterizer();
    graphics_ = opts.windowed
        ? thunk::CreateDesktopGraphicsBackend(win_w, win_h, FormatInitialWindowTitle(win_w, win_h))
        : thunk::CreateHeadlessGraphicsBackend(win_w, win_h);
    graphics_->SetShaderCacheDir(runtime_paths_.shader_cache_dir);
    graphics_->SetPrewarmShadersBlocking(opts.prewarm_shaders);
    graphics_->TriggerBackgroundShaderPrewarm();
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
    thunk::SetBionicDeviceProfile(*thunks_, device_profile_);
    thunk::SetBionicReportedCores(*thunks_, device_profile_.cpu_cores);
    thunk::SetBionicNetMode(*thunks_, opts.launch_mode);
    if (opts.enable_safaia_loopback || !opts.safaia_host.empty()) {
        thunk::SetBionicSafaiaTarget(
            *thunks_, opts.safaia_host, opts.safaia_port, opts.enable_safaia_loopback, opts.safaia_allow_lan);
    }
    if (opts.launch_mode == LaunchMode::Proxy) {
        auto guarded = GuardMockEndpoint(opts.mock_proxy);
        if (!guarded) return Result<DryLoadSummary>::Err(guarded.error());
        thunk::SetBionicMockProxyConfig(*thunks_, guarded.value());
        if (!opts.ca_cert_path.empty()) {
            thunk::SetBionicMockCaCertPath(*thunks_, opts.ca_cert_path);
        } else if (auto fetched = TryFetchLocalMockCaCert(
                       guarded.value(), runtime_paths_.app_cache_dir / "mock_proxy_ca.crt"); fetched) {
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
        .asset_provider = asset_store_->is_open() ? asset_store_.get() : nullptr,
        .graphics_backend = graphics_.get(), .window_width = win_w, .window_height = win_h,
        .audio_silent_sink = opts.silent_audio || !opts.windowed,
    });
    if (!mod_mounts.value().mounts.empty()) thunk::SetBionicVirtualMounts(*thunks_, std::move(mod_mounts.value().mounts));

    // 5. Allocate Bionic ARM64 TLS block (tpidr_el0 stack canary +0x28, TID +0x20, errno +0x10/+0x30).
    auto tls_res = thunk::AllocateBionicTls(arena_, kVirtualGuestTid);
    if (!tls_res) return Result<DryLoadSummary>::Err(tls_res.error());

    // 6. Initialize Fake JVM & 233-slot JNIEnv vtable.
    const bool cocos_enabled = (opts.cocos_surface_mode != CocosSurfaceMode::Off);
    jvm_ = std::make_unique<jni::FakeJvm>(arena_, *thunks_);
    if (auto jvm_res = jvm_->Initialize(jni::FakeJvmConfig{
            .paths = runtime_paths_, .device_profile = device_profile_,
            .window_width = win_w, .window_height = win_h,
            .cocos_enabled = cocos_enabled, .enable_win32_clipboard = opts.windowed,
            .input_mode = opts.input_mode, .font_rasterizer = font_rasterizer_.get(),
        }); !jvm_res) return Result<DryLoadSummary>::Err(jvm_res.error());

    // 7. Topologically load all 9 core ARM64 ELF64 libraries, apply RELA/RELR & bind Host Thunks.
    linker_ = std::make_unique<elf::Linker>(arena_, *thunks_);
    auto link_res = linker_->LoadWithDependencies(ext_res.value().lib_dir, "libminecraftpe.so");
    if (!link_res) return Result<DryLoadSummary>::Err(link_res.error());

    // 8. Seal ThunkTable stub pool W^X (RW -> RX) before any Guest instruction execution.
    if (auto seal_res = thunks_->Seal(); !seal_res) return Result<DryLoadSummary>::Err("Failed to W^X-seal ThunkTable: " + seal_res.error());

    // 9. Inspect MainActivity / GameActivity JNI boot plan and bind CocosUI callbacks.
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

    // 10. Initialize CPU Execution Backend and wire callbacks + Guest thread spawner into ThunkTable.
    jit::CpuBackendConfig effective_jit_cfg = opts.jit_cfg;
    effective_jit_cfg.enable_fastmem = opts.enable_direct_fastmem && opts.jit_cfg.enable_fastmem;
    effective_jit_cfg.gl_shadow_guest_va = gl_shadow_va_;
    effective_jit_cfg.graphics_backend = graphics_.get();
    if (!opts.enable_jit_disk_cache) effective_jit_cfg.jit_cache_dir.clear();
    else if (effective_jit_cfg.jit_cache_dir.empty()) effective_jit_cfg.jit_cache_dir = runtime_paths_.jit_cache_dir;
    if (effective_jit_cfg.crash_report_dir.empty()) effective_jit_cfg.crash_report_dir = runtime_paths_.cache_root;
    cpu_ = jit::CreateCpuBackend(effective_jit_cfg);
    if (auto cpu_res = cpu_->Initialize(arena_, *thunks_, effective_jit_cfg); !cpu_res) return Result<DryLoadSummary>::Err(cpu_res.error());
    cpu_->SetAddressSymbolizer(linker_.get());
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
        cpu_->RestoreCodeCachePersistence();
    }

    DryLoadSummary summary{};
    summary.extraction = std::move(ext_res.value()); summary.link_report = std::move(link_res.value());
    summary.boot_plan = boot_plan; summary.jit_backend_name = cpu_->Name();
    summary.direct_fastmem_enabled = cpu_->GetFastmemTelemetry().direct_fastmem_enabled;
    summary.graphics_backend_name = graphics_->BackendName(); summary.main_thread_tls = tls_res.value().tpidr_el0;
    summary.registered_thunks = thunks_->RegisteredCount(); summary.indexed_apk_assets = asset_store_->asset_count();
    summary.indexed_apk_asset_bytes = asset_store_->total_asset_bytes();
    return Result<DryLoadSummary>::Ok(std::move(summary));
}

Result<BootProbeSummary> RuntimeEngine::RunBootProbeInternal(const EngineOptions& opts) {
    auto load_res = PrepareAndLoad(opts);
    if (!load_res) return Result<BootProbeSummary>::Err(load_res.error());

    auto stack_res = arena_.AllocateRegion(kGuestStackBytes, kPageSize64K, mem::Prot::RW);
    if (!stack_res) return Result<BootProbeSummary>::Err("Failed to allocate Guest stack: " + stack_res.error());

    BootProbeSummary probe{};
    probe.load = std::move(load_res.value());
    probe.guest_stack_base = stack_res.value();
    probe.guest_stack_top = AlignDown(probe.guest_stack_base + kGuestStackBytes - 64ULL, 16ULL);
    probe.live_jit_enabled = cpu_->SupportsLiveExecution();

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

} // namespace nemc::runtime
