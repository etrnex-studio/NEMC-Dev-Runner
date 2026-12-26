// SPDX-License-Identifier: Apache-2.0
// Unit tests for CLI routing, --plain-py/--safaia, dynamic core scaling, fast libm/fmod,
// window titles, Host-authoritative Alt/Cocos overlay input state, and Python script staging.
#include "test_harness.hpp"
#include "nemc/byob/apk_asset_store.hpp"
#include "nemc/common/device_profile.hpp"
#include "nemc/common/input_event.hpp"
#include "nemc/common/launch_mode.hpp"
#include "nemc/common/runtime_paths.hpp"
#include "nemc/jit/cpu_backend.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/runtime/cli_options.hpp"
#include "nemc/runtime/engine.hpp"
#include "nemc/runtime/input_context.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <cmath>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <sstream>
#include <string>

namespace {

using nemc::LaunchMode;
using nemc::runtime::CliCommand;
using nemc::runtime::ParseCliArgs;

std::string ReadFileText(const std::filesystem::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

void TestDirectDefaultAndSmartCliModes() {
    // 1. Bare APK defaults to Direct (official OS passthrough), vanilla update UI & watermark intact.
    auto bare = ParseCliArgs({"nemc-dev-runner", "dev.apk"});
    EXPECT(bare.ok() && bare.value().command == CliCommand::Run);
    EXPECT(bare.value().options.launch_mode == LaunchMode::Direct);
    EXPECT(!bare.value().options.hide_launcher_update_ui);
    EXPECT(!bare.value().options.hide_dev_watermark);

    // 2. Explicit --mode direct; legacy aliases rejected cleanly.
    auto direct_expl = ParseCliArgs({"nemc-dev-runner", "dev.apk", "--mode", "direct"});
    EXPECT(direct_expl.ok() && direct_expl.value().options.launch_mode == LaunchMode::Direct);
    EXPECT(!direct_expl.value().options.hide_launcher_update_ui);
    EXPECT(!ParseCliArgs({"nemc-dev-runner", "dev.apk", "--mode", "official"}).ok());

    // 3. --world / --new-world auto-select SkipLobby when mode unset.
    auto w = ParseCliArgs({"nemc-dev-runner", "dev.apk", "--world", "sandbox"});
    EXPECT(w.ok() && w.value().options.launch_mode == LaunchMode::SkipLobby);
    EXPECT(w.value().options.hide_launcher_update_ui);
    EXPECT(w.value().options.world_id == "sandbox");

    auto wb = ParseCliArgs({"nemc-dev-runner", "dev.apk", "--world"});
    EXPECT(wb.ok() && wb.value().options.launch_mode == LaunchMode::SkipLobby);

    auto nw = ParseCliArgs({"nemc-dev-runner", "dev.apk", "--new-world", "slot_a"});
    EXPECT(nw.ok() && nw.value().options.launch_mode == LaunchMode::SkipLobby);
    EXPECT(nw.value().options.world_id.empty());

    // 4. Explicit --mode direct is NOT overridden by --world.
    auto direct_world = ParseCliArgs({"nemc-dev-runner", "dev.apk", "--mode", "direct", "--world", "s"});
    EXPECT(direct_world.ok() && direct_world.value().options.launch_mode == LaunchMode::Direct);
    EXPECT(!direct_world.value().options.hide_launcher_update_ui);

    // 5. --skip-lobby selects lightweight SkipLobby (offline_cocos_gui=false); --ingame-ui opts in.
    auto sl = ParseCliArgs({"nemc-dev-runner", "dev.apk", "--skip-lobby"});
    EXPECT(sl.ok() && sl.value().options.launch_mode == LaunchMode::SkipLobby);
    EXPECT(sl.value().options.hide_launcher_update_ui);
    EXPECT(!sl.value().options.offline_cocos_gui);
    EXPECT(!nemc::runtime::ShouldBootstrapOfflineCocosGui(LaunchMode::SkipLobby, sl.value().options.offline_cocos_gui));

    auto sl_ui = ParseCliArgs({"nemc-dev-runner", "dev.apk", "--skip-lobby", "--ingame-ui"});
    EXPECT(sl_ui.ok() && sl_ui.value().options.offline_cocos_gui);
    EXPECT(nemc::runtime::ShouldBootstrapOfflineCocosGui(LaunchMode::SkipLobby, sl_ui.value().options.offline_cocos_gui));
    EXPECT(!ParseCliArgs({"nemc-dev-runner", "dev.apk", "--skip-lobby", "--no-ingame-ui"}).ok());

    auto sl_show = ParseCliArgs({"nemc-dev-runner", "dev.apk", "--skip-lobby", "--show-update-ui"});
    EXPECT(sl_show.ok() && sl_show.value().options.launch_mode == LaunchMode::SkipLobby);
    EXPECT(!sl_show.value().options.hide_launcher_update_ui);

    // 6. --no-watermark opts into watermark suppression across any launch mode.
    auto nw_direct = ParseCliArgs({"nemc-dev-runner", "dev.apk", "--no-watermark"});
    EXPECT(nw_direct.ok() && nw_direct.value().options.launch_mode == LaunchMode::Direct);
    EXPECT(nw_direct.value().options.hide_dev_watermark);

    auto nw_proxy = ParseCliArgs({"nemc-dev-runner", "dev.apk", "--proxy", "--no-watermark"});
    EXPECT(nw_proxy.ok() && nw_proxy.value().options.launch_mode == LaunchMode::Proxy);
    EXPECT(nw_proxy.value().options.hide_dev_watermark);
    EXPECT(!nw_proxy.value().options.hide_launcher_update_ui);
}

void TestMinimalistWindowTitleFormatting() {
    using nemc::runtime::FormatInitialWindowTitle;
    using nemc::runtime::FormatLiveWindowTitle;

    EXPECT(FormatInitialWindowTitle(1280, 720) == "NEMC-Dev-Runner | 1280x720 | Loading...");
    EXPECT(FormatLiveWindowTitle(0.0, 1280, 720, false) == "NEMC-Dev-Runner | 1280x720 | Loading...");
    EXPECT(FormatLiveWindowTitle(301.6, 1280, 720, true) == "NEMC-Dev-Runner | 302 FPS | 1280x720");
    EXPECT(FormatLiveWindowTitle(119.4, 1920, 1080, true) == "NEMC-Dev-Runner | 119 FPS | 1920x1080");
    const std::string steady = FormatLiveWindowTitle(60.0, 1280, 720, true);
    EXPECT(steady.find("p95") == std::string::npos);
    EXPECT(steady.find("InGame") == std::string::npos);
    EXPECT(steady.find("WGL") == std::string::npos);
}

void TestHostAuthoritativeAltAndEditKeySwallow() {
    using namespace nemc::runtime;

    InputContextController ctrl(nemc::InputMode::NativeKbMouse);
    ctrl.SyncRuntimeContext(true, true, 1'000'000LL, "hud_screen", false);

    nemc::DesktopInputEvent alt_down{.kind = nemc::DesktopInputKind::KeyDown, .key_code = kAndroidKeyCodeAltLeft};
    nemc::DesktopInputEvent alt_up{.kind = nemc::DesktopInputKind::KeyUp, .key_code = kAndroidKeyCodeAltLeft};
    nemc::DesktopInputEvent key_w{.kind = nemc::DesktopInputKind::KeyDown, .key_code = 51};

    // Bare Alt is swallowed in Auto in-game mode so Guest's internal XOR latch never drifts.
    EXPECT(ctrl.ShouldSwallowGuestKeyEvent(alt_down));
    EXPECT(ctrl.ShouldSwallowGuestKeyEvent(alt_up));
    EXPECT(!ctrl.ShouldSwallowGuestKeyEvent(key_w));

    // Immediate toggle without Guest unlockCursor().
    ctrl.ObserveInputEvent(alt_down, 2'000'000LL);
    EXPECT(ctrl.alt_simulate_touch_active());
    EXPECT(!ctrl.ShouldCapturePointer());
    EXPECT(ctrl.PointerDispatchMode() == nemc::InputMode::TouchEmulation);

    // Non-HUD menu exit + lockCursor() resets Alt cleanly back to 3D look.
    ctrl.SyncRuntimeContext(true, false, 3'000'000LL, "inventory_screen", false);
    EXPECT(!ctrl.alt_simulate_touch_active());
    ctrl.ObserveInputEvent(alt_down, 4'000'000LL);
    EXPECT(ctrl.alt_simulate_touch_active());
    ctrl.SyncRuntimeContext(true, true, 5'000'000LL, "hud_screen", false);
    EXPECT(!ctrl.alt_simulate_touch_active());
    EXPECT(ctrl.CurrentState() == InputContextState::Captured3DLook);

    // Out-of-game or F8 override does not swallow Alt.
    ctrl.SyncRuntimeContext(false, false, 6'000'000LL);
    EXPECT(!ctrl.ShouldSwallowGuestKeyEvent(alt_down));
    ctrl.SyncRuntimeContext(true, true, 7'000'000LL, "hud_screen");
    EXPECT(ctrl.CycleOverrideMode() == InputOverrideMode::ForceTouch);
    EXPECT(!ctrl.ShouldSwallowGuestKeyEvent(alt_down));

    // Edit key mask tracks consumed KeyDown/KeyUp pairs cleanly.
    EditKeyMask mask{};
    EXPECT(!ConsumeEditKey(mask, 51));
    MarkEditKey(mask, 51);
    EXPECT(ConsumeEditKey(mask, 51));
    EXPECT(!ConsumeEditKey(mask, 51));
    EXPECT(IsPrintableEditKey(51, 0));
    EXPECT(!IsPrintableEditKey(51, nemc::kAndroidMetaAltOn));
    EXPECT(!IsPrintableEditKey(kAndroidKeyCodeEscape, 0));
}

void TestOfflineBattleUiAndRuntimeHookScripts() {
    const auto tmp_dir = std::filesystem::temp_directory_path() / "nemc_test_ux_input_cli";
    struct Cleanup {
        std::filesystem::path d;
        ~Cleanup() { std::error_code ec; std::filesystem::remove_all(d, ec); }
    } cleanup{tmp_dir};
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);

    const auto paths = nemc::RuntimePaths::FromUserdataRoot(tmp_dir / "profile", tmp_dir);

    // 1. Offline skip-lobby enter-world script sets battle state, single-game info, and UID fallback.
    const auto enter_py = nemc::runtime::StageEnterWorldScript(
        "DevMap", nemc::WorldType::Flat, paths, true, true, "DevMap");
    const std::string esrc = ReadFileText(enter_py);
    EXPECT(esrc.find("get_login_uid") != std::string::npos);
    EXPECT(esrc.find("USER_INFO_WATER_MARK") != std::string::npos);
    EXPECT(esrc.find("_nemc_hide_wm = False") != std::string::npos);
    EXPECT(esrc.find("_nemc_q2_slim_offline_net") != std::string::npos);
    const auto pos_st = esrc.find("'server-time'");
    const auto pos_lo = esrc.find("'127.0.0.1'");
    EXPECT(esrc.find("'drpf'") != std::string::npos && pos_st != std::string::npos && pos_lo != std::string::npos && pos_st < pos_lo);
    EXPECT(esrc.find("'setting.json'") != std::string::npos);
    EXPECT(esrc.find("_nemc_notify_safaia_play_world") != std::string::npos);
    EXPECT(esrc.find("on_play_world") != std::string::npos);
    EXPECT(esrc.find("is_in_single_game = True") != std::string::npos);
    EXPECT(esrc.find("switch_to_battle()") != std::string::npos);
    EXPECT(esrc.find("set_ui_visible(False)") != std::string::npos);

    const auto enter_nowm = nemc::runtime::StageEnterWorldScript(
        "DevMap", nemc::WorldType::Flat, paths, true, true, "DevMap", {}, {}, /*hide_dev_watermark=*/true);
    const std::string enw = ReadFileText(enter_nowm);
    EXPECT(enw.find("_nemc_hide_wm = True") != std::string::npos && enw.find("hide_gui(_uic.USER_INFO_WATER_MARK)") != std::string::npos);

    // 2. Default runtime hook script filters passive toasts, checks visible/is_valid, hooks hide_gui,
    //    clears _nemc_ov['mouse'] on empty modal stack, and never sets SetCocosUIHasFocus(True).
    const auto hook_default = nemc::runtime::StageRuntimeHookScript(paths, /*hide_dev_watermark=*/false);
    const std::string hdef = ReadFileText(hook_default);
    EXPECT(hdef.find("DeviceInputManager") != std::string::npos && hdef.find("switch_game_mouse_mode") != std::string::npos);
    EXPECT(hdef.find("ingame_ui_stack") != std::string::npos && hdef.find("cocos_overlay") != std::string::npos);
    EXPECT(hdef.find("CommonToast") != std::string::npos && hdef.find("'Toast'") != std::string::npos);
    EXPECT(hdef.find("'WaterMark'") != std::string::npos && hdef.find("'CommonUserInfo'") != std::string::npos);
    EXPECT(hdef.find("SWALLOW") == std::string::npos);
    EXPECT(hdef.find("is_valid") != std::string::npos && hdef.find("isVisible") != std::string::npos);
    EXPECT(hdef.find("'hide_gui'") != std::string::npos && hdef.find("'close_all_ingame_ui_stack'") != std::string::npos);
    EXPECT(hdef.find("'set_ui_visible'") != std::string::npos && hdef.find("destroy_gui") == std::string::npos);
    EXPECT(hdef.find("_nemc_ov['mouse'] = False") != std::string::npos);
    EXPECT(hdef.find("SetCocosUIHasFocus(False)") != std::string::npos && hdef.find("SetCocosUIHasFocus(True)") == std::string::npos);
    EXPECT(hdef.find("mWaterMark") == std::string::npos && hdef.find("waterMarkNode") == std::string::npos);

    // 3. Opt-in --no-watermark script adds zero-binary-patch ClientApp watermark suppression.
    const auto hook_nowm = nemc::runtime::StageRuntimeHookScript(paths, /*hide_dev_watermark=*/true);
    const std::string hnw = ReadFileText(hook_nowm);
    EXPECT(hnw.find("mWaterMark = False") != std::string::npos && hnw.find("waterMarkNode") != std::string::npos);
    EXPECT(hnw.find("SetScreenVisible(False)") != std::string::npos && hnw.find("UiInitFinished") != std::string::npos);

    // 4. Plain-.py loader script staging: stateless loader, nested subpkg, InitServer-only, offline/proxy settings.
    EXPECT(nemc::runtime::StagePlainPyLoaderScript(paths, false, "", 0).empty());
    const auto plain_proxy = nemc::runtime::StagePlainPyLoaderScript(paths, true, "", 0, /*offline_mod_settings=*/false);
    const std::string psrc = ReadFileText(plain_proxy);
    EXPECT(psrc.find("class _DevPlainPyModuleLoader") != std::string::npos && psrc.find("class _DevPlainPyImporter") != std::string::npos);
    EXPECT(psrc.find("sys.path_hooks.insert(0, _DevPlainPyImporter)") != std::string::npos && psrc.find("_candidate_dirs") != std::string::npos);
    EXPECT(psrc.find("sys.module_paths[self._fp] = self._fp") != std::string::npos && psrc.find("_mi(self._norm)") != std::string::npos);
    EXPECT(psrc.find("LoadMoblieAddonPy(mod_main_path_list, 'InitServer')") != std::string::npos);
    EXPECT(psrc.find("'InitClient'") == std::string::npos);
    EXPECT(psrc.find("from mod.client.plugin.generalSetting import generalSettingsClientSystem") != std::string::npos);
    EXPECT(psrc.find("_getItemId") != std::string::npos && psrc.find("DetectMcpName") != std::string::npos);
    EXPECT(psrc.find("GetIIDByMcp") != std::string::npos && psrc.find("_hasCocos = False") == std::string::npos);
    EXPECT(psrc.find("sys._nemc_plain_py_patched = True") != std::string::npos);
    EXPECT(psrc.find("sys._nemc_plain_py_patch_ver = 4") != std::string::npos);
    EXPECT(psrc.find("MCSSafaia") == std::string::npos);

    const auto plain_offline = nemc::runtime::StagePlainPyLoaderScript(paths, true, "127.0.0.1", 26600, /*offline_mod_settings=*/true);
    const std::string osrc = ReadFileText(plain_offline);
    EXPECT(osrc.find("self._hasCocos = False") != std::string::npos && osrc.find("self._RegisterProxy()") != std::string::npos);
    EXPECT(osrc.find("'UiInitFinished', self, self._RegisterUI") != std::string::npos);
    EXPECT(osrc.find("SettingInst") != std::string::npos && osrc.find("_notifyUIRefresh") != std::string::npos);
    EXPECT(osrc.find("B_COCOS_ENABLED = False") == std::string::npos);
    EXPECT(osrc.find("PauseScreenMgr") != std::string::npos && osrc.find("_createPauseScreenNode") != std::string::npos);
    EXPECT(osrc.find("mComponentBtnPath") != std::string::npos && osrc.find("mComponentBtnPaddingPath") != std::string::npos);
    EXPECT(osrc.find("_ctrl.SetVisible(False)") != std::string::npos && psrc.find("PauseScreenMgr") == std::string::npos);
    EXPECT(osrc.find("from safaia.editor_safaia_client.mcs_safaia import MCSSafaia") != std::string::npos);
    EXPECT(osrc.find("import MCSSafaia") != std::string::npos && osrc.find("'127.0.0.1', 26600") != std::string::npos);
    EXPECT(osrc.find("_inst.ip = _sf_ip") != std::string::npos && osrc.find("_inst.port = _sf_port") != std::string::npos);
    EXPECT(osrc.find("_inst.server_accept_flag = True") != std::string::npos);
    // Default lightweight StageEnterWorldScript omits gui_2d bootstrap; offline Mod Settings still runs standalone.
    const auto enter_light = nemc::runtime::StageEnterWorldScript("DevMap", nemc::WorldType::Flat, paths);
    const std::string lsrc = ReadFileText(enter_light);
    EXPECT(lsrc.find("_nemc_q2_bootstrap") == std::string::npos && lsrc.find("_uim.init()") == std::string::npos);
    const auto mod_settings_only = nemc::runtime::StagePlainPyLoaderScript(paths, false, "", 0, /*offline_mod_settings=*/true);
    const std::string msrc = ReadFileText(mod_settings_only);
    EXPECT(msrc.find("self._hasCocos = False") != std::string::npos && msrc.find("PauseScreenMgr") != std::string::npos);
    EXPECT(msrc.find("_DevPlainPyImporter") == std::string::npos);

    // M3 AssetStore default 256 MiB boot LRU + TrimAfterHud() -> 16 MiB.
    nemc::byob::ApkAssetStore asset_store;
    EXPECT(asset_store.cache_max_bytes() == 256ULL * 1024 * 1024);
    asset_store.TrimAfterHud();
    EXPECT(asset_store.cache_max_bytes() == 16ULL * 1024 * 1024);
}

void TestPlainPyAndSafaiaCliFlags() {
    auto p1 = ParseCliArgs({"nemc-dev-runner", "dev.apk", "--plain-py"});
    EXPECT(p1.ok() && p1.value().options.plain_py_loader && !p1.value().options.enable_safaia_loopback);
    EXPECT(!ParseCliArgs({"nemc-dev-runner", "dev.apk", "--plain-py-loader"}).ok());
    EXPECT(!ParseCliArgs({"nemc-dev-runner", "dev.apk", "--plain-redirect"}).ok());

    auto s_bare = ParseCliArgs({"nemc-dev-runner", "dev.apk", "--skip-lobby", "--safaia"});
    EXPECT(s_bare.ok() && s_bare.value().options.launch_mode == LaunchMode::SkipLobby);
    EXPECT(s_bare.value().options.enable_safaia_loopback && s_bare.value().options.safaia_target.empty());

    auto s_lo = ParseCliArgs({"nemc-dev-runner", "dev.apk", "--world", "dev_flat", "--safaia", "127.0.0.1:26600"});
    EXPECT(s_lo.ok() && s_lo.value().options.launch_mode == LaunchMode::SkipLobby);
    EXPECT(s_lo.value().options.enable_safaia_loopback);
    EXPECT(s_lo.value().options.safaia_host == "127.0.0.1" && s_lo.value().options.safaia_port == 26600U);
    EXPECT(s_lo.value().options.safaia_target == "127.0.0.1:26600");

    auto s_v6 = ParseCliArgs({"nemc-dev-runner", "dev.apk", "--safaia", "[::1]:26601"});
    EXPECT(s_v6.ok() && s_v6.value().options.safaia_host == "::1" && s_v6.value().options.safaia_port == 26601U);

    // Fail-Closed validation: LAN blocked by default, allowed with --allow-lan; public/malformed blocked.
    EXPECT(!ParseCliArgs({"nemc-dev-runner", "dev.apk", "--safaia", "192.168.1.20:26600"}).ok());
    auto s_lan = ParseCliArgs({"nemc-dev-runner", "dev.apk", "--safaia", "192.168.1.20:26600", "--allow-lan"});
    EXPECT(s_lan.ok() && s_lan.value().options.safaia_allow_lan && s_lan.value().options.safaia_port == 26600U);
    EXPECT(!ParseCliArgs({"nemc-dev-runner", "dev.apk", "--safaia", "8.8.8.8:26600"}).ok());
    EXPECT(!ParseCliArgs({"nemc-dev-runner", "dev.apk", "--safaia", "127.254.0.1:26600"}).ok());
    EXPECT(!ParseCliArgs({"nemc-dev-runner", "dev.apk", "--safaia", "api.netease.com:26600"}).ok());
    EXPECT(!ParseCliArgs({"nemc-dev-runner", "dev.apk", "--safaia", "127.0.0.1"}).ok());
    EXPECT(!ParseCliArgs({"nemc-dev-runner", "dev.apk", "--safaia", "http://127.0.0.1:26600"}).ok());
}

void TestDynamicCoreScalingAndFastLibm() {
    EXPECT(nemc::ClampGuestCpuCoresForHost(0U) == 6U && nemc::ClampGuestCpuCoresForHost(2U) == 6U);
    EXPECT(nemc::ClampGuestCpuCoresForHost(6U) == 6U && nemc::ClampGuestCpuCoresForHost(7U) == 7U);
    EXPECT(nemc::ClampGuestCpuCoresForHost(8U) == 8U && nemc::ClampGuestCpuCoresForHost(10U) == 8U &&
           nemc::ClampGuestCpuCoresForHost(12U) == 8U && nemc::ClampGuestCpuCoresForHost(64U) == 8U);
    EXPECT(nemc::SelectGuestCpuCoresForTopology(4U, 8U) == 6U);
    EXPECT(nemc::SelectGuestCpuCoresForTopology(6U, 12U) == 8U);
    EXPECT(nemc::SelectGuestCpuCoresForTopology(8U, 16U) == 8U);
    const std::uint32_t detected = nemc::DetectOptimalGuestCoreCount();
    EXPECT(detected >= nemc::kMinDynamicGuestCores && detected <= nemc::kMaxDynamicGuestCores);

    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());

    auto check_fast_d1 = [&](const char* sym, double x, double expected) {
        const auto id = thunks.FindThunkId(sym);
        EXPECT(id != 0);
        const auto* slot = thunks.LookupFastSlot(id);
        EXPECT(slot != nullptr && slot->fn != nullptr && slot->uses_fp && slot->arg_count == 0);
        nemc::thunk::GuestCpuState st{};
        st.SetD(0, x);
        slot->fn(slot->user, st);
        EXPECT(std::fabs(st.GetD(0) - expected) < 1e-12);
    };
    auto check_fast_d2 = [&](const char* sym, double x, double y, double expected) {
        const auto id = thunks.FindThunkId(sym);
        EXPECT(id != 0);
        const auto* slot = thunks.LookupFastSlot(id);
        EXPECT(slot != nullptr && slot->fn != nullptr && slot->uses_fp && slot->arg_count == 0);
        nemc::thunk::GuestCpuState st{};
        st.SetD(0, x); st.SetD(1, y);
        slot->fn(slot->user, st);
        EXPECT(std::fabs(st.GetD(0) - expected) < 1e-12);
    };
    check_fast_d1("sin", 1.25, std::sin(1.25));
    check_fast_d1("cos", 1.25, std::cos(1.25));
    check_fast_d1("exp", 0.5, std::exp(0.5));
    check_fast_d1("log", 2.5, std::log(2.5));
    check_fast_d2("atan2", 1.5, -2.0, std::atan2(1.5, -2.0));
    check_fast_d2("pow", 2.5, 3.0, std::pow(2.5, 3.0));
    check_fast_d2("fmod", 1000.75, 16.0, std::fmod(1000.75, 16.0));
    EXPECT(thunks.FindStubAddr("fmod") != thunks.FindHltStubAddr("fmod"));
    EXPECT(thunks.FindStubAddr("fmodf") != thunks.FindHltStubAddr("fmodf"));

#ifdef NEMC_HAS_DYNARMIC
    // Verify native inline ARM64 fmod/fmodf bit-exactness on live Dynarmic JIT (normal + edge cases).
    auto tls = nemc::thunk::AllocateBionicTls(arena);
    auto stack = arena.AllocateRegion(0x10000, nemc::kPageSize64K, nemc::mem::Prot::RW);
    auto code = arena.AllocateRegion(0x4000, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(tls.ok() && stack.ok() && code.ok());
    const std::uint32_t caller_d[] = {
        0x9E670000U, // FMOV D0, X0
        0x9E670021U, // FMOV D1, X1
        0xA9BF7BFDU, // STP X29, X30, [SP, #-16]!
        0xD63F0040U, // BLR X2
        0xA8C17BFDU, // LDP X29, X30, [SP], #16
        0x9E660000U, // FMOV X0, D0
        0xD65F03C0U, // RET
    };
    EXPECT(arena.WriteBytes(code.value(), caller_d, sizeof(caller_d)));
    EXPECT(arena.Protect(code.value(), 0x4000, nemc::mem::Prot::RX).ok());
    auto cpu = nemc::jit::CreateCpuBackend({});
    EXPECT(cpu->Initialize(arena, thunks, {}).ok());
    const nemc::GuestAddr sp = nemc::AlignDown(stack.value() + 0x10000 - 64, 16);
    const nemc::GuestAddr fmod_va = thunks.FindStubAddr("fmod");
    auto call_fmod = [&](double x, double y) -> double {
        std::uint64_t bx = 0, by = 0;
        std::memcpy(&bx, &x, 8); std::memcpy(&by, &y, 8);
        auto r = cpu->CallGuestFunction(code.value(), sp, tls.value().tpidr_el0, bx, by, fmod_va);
        EXPECT(r.ok());
        double out = 0.0;
        std::memcpy(&out, &r.value(), 8);
        return out;
    };
    auto eq_bits = [](double a, double b) {
        std::uint64_t ba = 0, bb = 0;
        std::memcpy(&ba, &a, 8); std::memcpy(&bb, &b, 8);
        return ba == bb;
    };
    EXPECT(eq_bits(call_fmod(1000.75, 16.0), std::fmod(1000.75, 16.0)));
    EXPECT(eq_bits(call_fmod(-10.5, 3.0), std::fmod(-10.5, 3.0)));
    EXPECT(eq_bits(call_fmod(10.5, -3.0), std::fmod(10.5, -3.0)));
    EXPECT(eq_bits(call_fmod(-2.0, 1.0), std::fmod(-2.0, 1.0))); // preserves -0.0 via slow fallback
    EXPECT(eq_bits(call_fmod(0.25, 1.0), std::fmod(0.25, 1.0)));
    EXPECT(std::isnan(call_fmod(5.0, 0.0)));
    EXPECT(std::isnan(call_fmod(std::numeric_limits<double>::quiet_NaN(), 1.0)));
#endif
}

} // namespace

void RunUxInputCliTests() {
    TestDirectDefaultAndSmartCliModes();
    TestMinimalistWindowTitleFormatting();
    TestHostAuthoritativeAltAndEditKeySwallow();
    TestOfflineBattleUiAndRuntimeHookScripts();
    TestPlainPyAndSafaiaCliFlags();
    TestDynamicCoreScalingAndFastLibm();
}
