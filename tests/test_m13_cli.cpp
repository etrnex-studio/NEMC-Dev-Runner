// SPDX-License-Identifier: Apache-2.0
// Unit tests for clean CLI parsing: default run, interactive window vs headless defaults,
// --world/--new-world, --proxy/--skip-lobby/--mode, NEMC_CA_CERT, toggles, and legacy rejection.
#include "test_harness.hpp"
#include "nemc/common/atomic_file.hpp"
#include "nemc/common/launch_mode.hpp"
#include "nemc/common/runtime_paths.hpp"
#include "nemc/common/world_config.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/runtime/cli_options.hpp"
#include "nemc/runtime/engine.hpp"

#include <atomic>
#include <filesystem>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using nemc::runtime::CliCommand;
using nemc::runtime::ParseCliArgs;

void TestSubcommandDispatchAndHelp() {
    EXPECT(ParseCliArgs({"nemc-dev-runner", "--help"}).value().command == CliCommand::Help);
    EXPECT(ParseCliArgs({"nemc-dev-runner", "-h"}).value().command == CliCommand::Help);
    EXPECT(ParseCliArgs({"nemc-dev-runner", "run", "--help"}).value().command == CliCommand::Help);
    EXPECT(ParseCliArgs({"nemc-dev-runner", "inspect", "-h"}).value().command == CliCommand::Help);

    auto implicit = ParseCliArgs({"nemc-dev-runner", "dev_launcher.apk"});
    EXPECT(implicit.ok() && implicit.value().command == CliCommand::Run && implicit.value().options.apk_path == "dev_launcher.apk");
    EXPECT(implicit.value().options.windowed && implicit.value().options.window_width == 1280 && implicit.value().options.window_height == 720);
    EXPECT(implicit.value().options.max_frames == 0 && implicit.value().options.timeout_ms == 0);

    auto expl_run = ParseCliArgs({"nemc-dev-runner", "run", "dev_launcher.apk"});
    EXPECT(expl_run.ok() && expl_run.value().command == CliCommand::Run && expl_run.value().options.apk_path == "dev_launcher.apk");
    EXPECT(expl_run.value().options.windowed && expl_run.value().options.max_frames == 0);

    auto insp = ParseCliArgs({"nemc-dev-runner", "inspect", "dev_launcher.apk"});
    EXPECT(insp.ok() && insp.value().command == CliCommand::Inspect && insp.value().options.apk_path == "dev_launcher.apk");

    auto ld = ParseCliArgs({"nemc-dev-runner", "load", "dev_launcher.apk", "--cache", "./c", "--profile", "p1", "--no-jit-cache"});
    EXPECT(ld.ok() && ld.value().command == CliCommand::Load && ld.value().options.cache_dir == "./c" &&
           ld.value().options.profile_name == "p1" && !ld.value().options.enable_jit_disk_cache);

    auto bp = ParseCliArgs({"nemc-dev-runner", "boot-probe", "dev_launcher.apk", "--no-fastmem", "--trace-thunks"});
    EXPECT(bp.ok() && bp.value().command == CliCommand::BootProbe && !bp.value().options.enable_direct_fastmem &&
           bp.value().options.jit_cfg.trace_thunks && bp.value().options.jit_cfg.max_ticks_per_call == 5'000'000ULL);
}

void TestWindowedVsHeadlessDefaults() {
    auto win_to = ParseCliArgs({"nemc-dev-runner", "a.apk", "--timeout-ms", "15000"});
    EXPECT(win_to.ok() && win_to.value().options.windowed && win_to.value().options.timeout_ms == 15000 && win_to.value().options.max_frames == 0);
    auto win_mf = ParseCliArgs({"nemc-dev-runner", "a.apk", "--max-frames", "60"});
    EXPECT(win_mf.ok() && win_mf.value().options.windowed && win_mf.value().options.max_frames == 60 && win_mf.value().options.timeout_ms == 0);
    auto hl = ParseCliArgs({"nemc-dev-runner", "a.apk", "--headless"});
    EXPECT(hl.ok() && !hl.value().options.windowed && hl.value().options.max_frames == 3 && hl.value().options.timeout_ms == 8000);
    auto hl_ovr = ParseCliArgs({"nemc-dev-runner", "a.apk", "--headless", "--max-frames", "12", "--timeout-ms", "20000"});
    EXPECT(hl_ovr.ok() && !hl_ovr.value().options.windowed && hl_ovr.value().options.max_frames == 12 && hl_ovr.value().options.timeout_ms == 20000);
    auto toggle = ParseCliArgs({"nemc-dev-runner", "a.apk", "--headless", "--window"});
    EXPECT(toggle.ok() && toggle.value().options.windowed && toggle.value().options.max_frames == 0 && toggle.value().options.timeout_ms == 0);
}

void TestSmartWorldAndNewWorldFlags() {
    auto w1 = ParseCliArgs({"nemc-dev-runner", "a.apk", "--world", "dev_flat"});
    EXPECT(w1.ok() && w1.value().options.launch_mode == nemc::LaunchMode::SkipLobby &&
           w1.value().options.enter_world_name == "dev_flat" && w1.value().options.world_id == "dev_flat");
    auto w2 = ParseCliArgs({"nemc-dev-runner", "a.apk", "--world"});
    EXPECT(w2.ok() && w2.value().options.launch_mode == nemc::LaunchMode::SkipLobby &&
           w2.value().options.enter_world_name == "NEMC_Dev_World" && w2.value().options.world_id == "NEMC_Dev_World");
    auto nw1 = ParseCliArgs({"nemc-dev-runner", "a.apk", "--world", "dev_flat", "--new-world"});
    EXPECT(nw1.ok() && nw1.value().options.launch_mode == nemc::LaunchMode::SkipLobby &&
           nw1.value().options.enter_world_name == "dev_flat" && nw1.value().options.world_id.empty());
    auto nw2 = ParseCliArgs({"nemc-dev-runner", "a.apk", "--new-world", "fresh_map"});
    EXPECT(nw2.ok() && nw2.value().options.launch_mode == nemc::LaunchMode::SkipLobby &&
           nw2.value().options.enter_world_name == "fresh_map" && nw2.value().options.world_id.empty());
    auto nw3 = ParseCliArgs({"nemc-dev-runner", "a.apk", "--new-world"});
    EXPECT(nw3.ok() && nw3.value().options.launch_mode == nemc::LaunchMode::SkipLobby &&
           nw3.value().options.enter_world_name == "NEMC_Dev_World" && nw3.value().options.world_id.empty());
}

void TestProxyModeShorthandsAndToggles() {
    // Bare --proxy auto-selects Proxy mode, defaults to 127.0.0.1:18888, uses env NEMC_CA_CERT.
    auto pr_bare = ParseCliArgs({"nemc-dev-runner", "a.apk", "--proxy"}, "sandbox_ca.pem");
    EXPECT(pr_bare.ok());
    EXPECT(pr_bare.value().options.launch_mode == nemc::LaunchMode::Proxy);
    EXPECT(!pr_bare.value().options.hide_launcher_update_ui);
    EXPECT(pr_bare.value().options.mock_proxy.enabled);
    EXPECT(pr_bare.value().options.mock_proxy.host == "127.0.0.1");
    EXPECT(pr_bare.value().options.mock_proxy.port == 18888);
    EXPECT(pr_bare.value().options.ca_cert_path == "sandbox_ca.pem");

    // --proxy <host:port> overrides address; explicit --ca-cert overrides env.
    auto pr_addr = ParseCliArgs(
        {"nemc-dev-runner", "a.apk", "--proxy", "127.0.0.1:19999", "--ca-cert", "cli_ca.pem"},
        "env_ca.pem");
    EXPECT(pr_addr.ok());
    EXPECT(pr_addr.value().options.launch_mode == nemc::LaunchMode::Proxy);
    EXPECT(pr_addr.value().options.mock_proxy.port == 19999);
    EXPECT(pr_addr.value().options.ca_cert_path == "cli_ca.pem");

    // --proxy with LAN IP requires --allow-lan.
    EXPECT(!ParseCliArgs({"nemc-dev-runner", "a.apk", "--proxy", "192.168.1.20:18888"}).ok());
    auto pr_lan = ParseCliArgs({"nemc-dev-runner", "a.apk", "--proxy", "192.168.1.20:18888", "--allow-lan"});
    EXPECT(pr_lan.ok() && pr_lan.value().options.launch_mode == nemc::LaunchMode::Proxy &&
           pr_lan.value().options.mock_proxy.allow_lan);

    // Default bare launch selects Direct mode and ignores NEMC_CA_CERT cleanly.
    auto direct_def = ParseCliArgs({"nemc-dev-runner", "a.apk"}, "env_ca.pem");
    EXPECT(direct_def.ok());
    EXPECT(direct_def.value().options.launch_mode == nemc::LaunchMode::Direct);
    EXPECT(!direct_def.value().options.hide_launcher_update_ui);
    EXPECT(!direct_def.value().options.prewarm_shaders);
    EXPECT(direct_def.value().options.ca_cert_path.empty());

    // Explicit --skip-lobby selects SkipLobby (lightweight default: offline_cocos_gui == false).
    auto sl = ParseCliArgs({"nemc-dev-runner", "a.apk", "--skip-lobby"}, "env_ca.pem");
    EXPECT(sl.ok());
    EXPECT(sl.value().options.launch_mode == nemc::LaunchMode::SkipLobby);
    EXPECT(sl.value().options.hide_launcher_update_ui);
    EXPECT(!sl.value().options.offline_cocos_gui);
    EXPECT(sl.value().options.ca_cert_path.empty());

    // Explicit --mode skip-lobby is not overridden by --proxy.
    auto expl_sl = ParseCliArgs(
        {"nemc-dev-runner", "a.apk", "--mode", "skip-lobby", "--proxy", "127.0.0.1:18888"});
    EXPECT(expl_sl.ok() && expl_sl.value().options.launch_mode == nemc::LaunchMode::SkipLobby);

    // Explicit --mode proxy defaults to 127.0.0.1:18888.
    auto expl_pr = ParseCliArgs({"nemc-dev-runner", "a.apk", "--mode", "proxy"});
    EXPECT(expl_pr.ok() && expl_pr.value().options.launch_mode == nemc::LaunchMode::Proxy &&
           expl_pr.value().options.mock_proxy.port == 18888);

    // Clean --no-* & dev toggles (explicit --ingame-ui opt-in).
    auto tog = ParseCliArgs({
        "nemc-dev-runner", "a.apk", "--skip-lobby",
        "--plain-py", "--no-watermark", "--ingame-ui", "--no-audio",
        "--no-font-mipmaps", "--no-jit-cache", "--prewarm-shaders", "--show-update-ui"
    });
    EXPECT(tog.ok());
    EXPECT(tog.value().options.plain_py_loader);
    EXPECT(tog.value().options.hide_dev_watermark);
    EXPECT(tog.value().options.offline_cocos_gui);
    EXPECT(tog.value().options.silent_audio);
    EXPECT(!tog.value().options.ui_font_mipmaps);
    EXPECT(!tog.value().options.enable_jit_disk_cache);
    EXPECT(tog.value().options.prewarm_shaders);
    EXPECT(!tog.value().options.hide_launcher_update_ui);
    EXPECT(!ParseCliArgs({"nemc-dev-runner", "load", "a.apk", "--prewarm-shaders"}).ok());
}

void TestFailFastAndLegacyFlagRejection() {
    EXPECT(!ParseCliArgs({"nemc-dev-runner"}).ok() && !ParseCliArgs({"nemc-dev-runner", "--no-such-flag"}).ok());
    EXPECT(!ParseCliArgs({"nemc-dev-runner", "a.apk", "--unknown-flag"}).ok() && !ParseCliArgs({"nemc-dev-runner", "run"}).ok());
    EXPECT(!ParseCliArgs({"nemc-dev-runner", "run", "--headless"}).ok() && !ParseCliArgs({"nemc-dev-runner", "inspect", "a.apk", "--bogus"}).ok());
    EXPECT(!ParseCliArgs({"nemc-dev-runner", "a.apk", "--width", "100"}).ok() && !ParseCliArgs({"nemc-dev-runner", "a.apk", "--profile", "p1", "--ephemeral"}).ok());
    EXPECT(!ParseCliArgs({"nemc-dev-runner", "a.apk", "--proxy", "8.8.8.8:8080"}).ok() && !ParseCliArgs({"nemc-dev-runner", "a.apk", "--max-frames"}).ok());

    const std::vector<std::vector<std::string_view>> removed_cases = {
        {"nemc-dev-runner", "a.apk", "--lobby"}, {"nemc-dev-runner", "a.apk", "--offline"},
        {"nemc-dev-runner", "a.apk", "--mock-proxy", "127.0.0.1:18888"}, {"nemc-dev-runner", "a.apk", "--mock-ca-cert", "ca.pem"},
        {"nemc-dev-runner", "a.apk", "--allow-lan-mock"}, {"nemc-dev-runner", "a.apk", "--enter-world", "dev_flat"},
        {"nemc-dev-runner", "a.apk", "--world-id", "slot_1"}, {"nemc-dev-runner", "a.apk", "--launch-mode", "direct"},
        {"nemc-dev-runner", "a.apk", "--mode", "official"}, {"nemc-dev-runner", "a.apk", "--mode", "lobby-mock"},
        {"nemc-dev-runner", "a.apk", "--mode", "cocos-ui"}, {"nemc-dev-runner", "a.apk", "--plain-py-loader"},
        {"nemc-dev-runner", "a.apk", "--plain-redirect"}, {"nemc-dev-runner", "a.apk", "--silent-audio"},
        {"nemc-dev-runner", "a.apk", "--no-offline-gui"}, {"nemc-dev-runner", "a.apk", "--no-ingame-ui"},
        {"nemc-dev-runner", "a.apk", "--no-ui-font-mipmaps"}, {"nemc-dev-runner", "a.apk", "--no-jit-disk-cache"},
        {"nemc-dev-runner", "a.apk", "--show-launcher-update-ui"}, {"nemc-dev-runner", "load", "a.apk", "--no-jit-disk-cache"},
    };
    for (const auto& argv : removed_cases) EXPECT(!ParseCliArgs(argv).ok());
}

void TestLocalModCliFlags() {
    // Repeatable --mod implicitly enables plain_py_loader, SkipLobby, and default world.
    auto m1 = ParseCliArgs({"nemc-dev-runner", "a.apk", "--mod", "./bp_dir", "--mod", "./rp_dir"});
    EXPECT(m1.ok());
    EXPECT(m1.value().options.mod_paths.size() == 2);
    EXPECT(m1.value().options.mod_paths[0] == "./bp_dir");
    EXPECT(m1.value().options.mod_paths[1] == "./rp_dir");
    EXPECT(m1.value().options.plain_py_loader);
    EXPECT(m1.value().options.launch_mode == nemc::LaunchMode::SkipLobby);
    EXPECT(m1.value().options.enter_world_name == "NEMC_Dev_World");
    EXPECT(m1.value().options.world_id == "NEMC_Dev_World");
    EXPECT(m1.value().options.hide_launcher_update_ui);
    EXPECT(!m1.value().options.offline_cocos_gui);

    // Explicit --world / --new-world overrides default world name while keeping plain_py_loader.
    auto m_w = ParseCliArgs({"nemc-dev-runner", "a.apk", "--mod", "./m", "--world", "custom_map"});
    EXPECT(m_w.ok() && m_w.value().options.plain_py_loader);
    EXPECT(m_w.value().options.launch_mode == nemc::LaunchMode::SkipLobby);
    EXPECT(m_w.value().options.enter_world_name == "custom_map");
    EXPECT(m_w.value().options.world_id == "custom_map");

    auto m_nw = ParseCliArgs({"nemc-dev-runner", "a.apk", "--mod", "./m", "--new-world", "fresh"});
    EXPECT(m_nw.ok() && m_nw.value().options.plain_py_loader);
    EXPECT(m_nw.value().options.launch_mode == nemc::LaunchMode::SkipLobby);
    EXPECT(m_nw.value().options.enter_world_name == "fresh");
    EXPECT(m_nw.value().options.world_id.empty());

    // Explicit --proxy or --mode direct is respected without forcing auto world entry.
    auto m_pr = ParseCliArgs({"nemc-dev-runner", "a.apk", "--mod", "./m", "--proxy"});
    EXPECT(m_pr.ok() && m_pr.value().options.plain_py_loader);
    EXPECT(m_pr.value().options.launch_mode == nemc::LaunchMode::Proxy);
    EXPECT(m_pr.value().options.enter_world_name.empty());

    auto m_dir = ParseCliArgs({"nemc-dev-runner", "a.apk", "--mod", "./m", "--mode", "direct"});
    EXPECT(m_dir.ok() && m_dir.value().options.plain_py_loader);
    EXPECT(m_dir.value().options.launch_mode == nemc::LaunchMode::Direct);
    EXPECT(m_dir.value().options.enter_world_name.empty());

    // Missing or empty --mod value fails fast.
    EXPECT(!ParseCliArgs({"nemc-dev-runner", "a.apk", "--mod"}).ok());
    EXPECT(!ParseCliArgs({"nemc-dev-runner", "a.apk", "--mod", ""}).ok());
}

void TestWorldConfigParsingAndFallback() {
    using nemc::LoadWorldCreationConfig;
    using nemc::ParseWorldCreationConfigJson;

    // 1. CLI wiring for --world-config (file path + inline JSON + fail-fast empty/missing).
    auto wc_file = ParseCliArgs({"nemc-dev-runner", "a.apk", "--world", "w1", "--world-config", "cfg.json"});
    EXPECT(wc_file.ok() && wc_file.value().options.world_config_spec == "cfg.json");
    auto wc_inline = ParseCliArgs({"nemc-dev-runner", "a.apk", "--world-config", "{\"seed\":42}"});
    EXPECT(wc_inline.ok() && wc_inline.value().options.world_config_spec == "{\"seed\":42}");
    EXPECT(!ParseCliArgs({"nemc-dev-runner", "a.apk", "--world-config"}).ok());
    EXPECT(!ParseCliArgs({"nemc-dev-runner", "a.apk", "--world-config", ""}).ok());

    const auto tmp_dir = std::filesystem::temp_directory_path() / "nemc_test_world_config";
    struct Cleanup {
        std::filesystem::path d;
        ~Cleanup() { std::error_code ec; std::filesystem::remove_all(d, ec); }
    } cleanup{tmp_dir};
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
    std::filesystem::create_directories(tmp_dir, ec);

    // 2. Valid full JSONC file with BOM, comments, trailing commas, and string enum aliases.
    const auto cfg_path = tmp_dir / "full_world.json";
    {
        std::ofstream ofs(cfg_path, std::ios::binary);
        ofs << "\xEF\xBB\xBF"
            << "// Full world config\n"
            << "{\n"
            << "  /* integer seed -> string */\n"
            << "  \"seed\": -987654321,\n"
            << "  \"bonus_chest\": true,\n"
            << "  \"start_with_map\": true,\n"
            << "  \"multiplayer_game_type\": 2,\n"
            << "  \"basic_info\": {\n"
            << "    \"game_type\": \"Survival\",\n"
            << "    \"difficulty\": \"HARD\",\n"
            << "    \"level_name\": \"Custom Arena\",\n"
            << "    \"player_permission_level\": \"operator\",\n"
            << "  },\n"
            << "  \"cheat_info\": {\n"
            << "    \"enable\": false, \"keep_inventory\": false, \"daylight_cycle\": false,\n"
            << "    \"weather_cycle\": false, \"mob_spawn\": false, \"mob_loot\": false,\n"
            << "    \"tile_drops\": true, \"entities_drop_loot\": false, \"always_day\": true,\n"
            << "    \"command_blocks_enabled\": true, \"random_tick_speed\": 12,\n"
            << "  },\n"
            << "  \"option_info\": {\n"
            << "    \"show_coordinates\": true, \"pvp\": false, \"gametest\": true,\n"
            << "    \"simulation_distance\": 8, \"respawn_radius\": 16,\n"
            << "  },\n"
            << "  \"player_info\": { \"user_name\": \"Builder01\", \"user_id\": \"424242\" },\n"
            << "}\n";
    }
    auto full = LoadWorldCreationConfig(nemc::HostPathToUtf8(cfg_path));
    EXPECT(full.loaded_from_file && !full.loaded_from_inline_json && full.warnings.empty());
    EXPECT(full.config.seed == "-987654321" && full.config.bonus_chest && full.config.start_with_map);
    EXPECT(full.config.multiplayer_game_type == 2);
    EXPECT(full.config.basic_info.game_type == 0 && full.config.basic_info.difficulty == 3);
    EXPECT(full.config.basic_info.level_name.has_value() && *full.config.basic_info.level_name == "Custom Arena");
    EXPECT(full.config.basic_info.player_permission_level == 2);
    EXPECT(!full.config.cheat_info.enable && !full.config.cheat_info.keep_inventory &&
           !full.config.cheat_info.daylight_cycle && !full.config.cheat_info.weather_cycle &&
           !full.config.cheat_info.mob_spawn);
    EXPECT(full.config.cheat_info.mob_loot == false && full.config.cheat_info.tile_drops == true &&
           full.config.cheat_info.entities_drop_loot == false && full.config.cheat_info.always_day == true &&
           full.config.cheat_info.command_blocks_enabled == true && full.config.cheat_info.random_tick_speed == 12);
    EXPECT(full.config.option_info.bools.at("show_coordinates") && !full.config.option_info.bools.at("pvp") &&
           full.config.option_info.bools.at("gametest"));
    EXPECT(full.config.option_info.ints.at("simulation_distance") == 8 &&
           full.config.option_info.ints.at("respawn_radius") == 16);
    EXPECT(full.config.player_info.user_name == "Builder01" && full.config.player_info.user_id == "424242");

    // 3. Partial inline JSON override preserves defaults for omitted fields.
    auto partial = LoadWorldCreationConfig(
        "  {\"seed\":\"my_seed\",\"basic_info\":{\"game_type\":2,\"difficulty\":\"normal\"},\"cheat_info\":{\"always_day\":true}}");
    EXPECT(partial.loaded_from_inline_json && partial.warnings.empty());
    EXPECT(partial.config.seed == "my_seed" && !partial.config.bonus_chest && partial.config.multiplayer_game_type == 0);
    EXPECT(partial.config.basic_info.game_type == 2 && partial.config.basic_info.difficulty == 2 &&
           !partial.config.basic_info.level_name.has_value() && partial.config.basic_info.player_permission_level == 1);
    EXPECT(partial.config.cheat_info.enable && partial.config.cheat_info.keep_inventory &&
           partial.config.cheat_info.always_day == true && !partial.config.cheat_info.random_tick_speed.has_value());
    EXPECT(partial.config.player_info.user_name == "DevPlayer" && partial.config.player_info.user_id == "10001");

    // 4. Missing file & malformed JSON return full safe defaults with clear warning (never crash).
    auto missing = LoadWorldCreationConfig(nemc::HostPathToUtf8(tmp_dir / "does_not_exist.json"));
    EXPECT(missing.loaded_from_file && !missing.warnings.empty() && missing.config.seed == "12345");
    auto bad1 = LoadWorldCreationConfig("{\"seed\":\"override\", \"bonus_chest\": tru");
    EXPECT(bad1.loaded_from_inline_json && !bad1.warnings.empty() && bad1.config.seed == "12345");
    auto bad2 = ParseWorldCreationConfigJson("[1, 2, 3]");
    EXPECT(!bad2.warnings.empty() && bad2.config.seed == "12345");
    auto bad3 = ParseWorldCreationConfigJson("{\"seed\":\"ok\"} trailing");
    EXPECT(!bad3.warnings.empty() && bad3.config.seed == "12345");

    // 5. Unknown keys, wrong types, and out-of-range values warn & default while preserving valid siblings.
    auto mixed = ParseWorldCreationConfigJson(R"json({
        "seed": true,
        "unknown_top": {"deep": [1, 2, "x"]},
        "bonus_chest": "yes",
        "start_with_map": true,
        "multiplayer_game_type": 9,
        "basic_info": {
            "game_type": "invalid_mode",
            "difficulty": 5,
            "level_name": "",
            "player_permission_level": -1,
            "extra_basic": 123
        },
        "cheat_info": {
            "keep_inventory": "no",
            "mob_spawn": false,
            "random_tick_speed": 4097,
            "mob_loot": 1,
            "extra_cheat": true
        },
        "option_info": {
            "show_coordinates": true,
            "pvp": "false",
            "simulation_distance": 3,
            "respawn_radius": 200,
            "unknown_opt": true
        },
        "player_info": {
            "user_name": "ValidHero",
            "user_id": 10002,
            "unknown_player": []
        }
    })json");
    EXPECT(mixed.warnings.size() >= 15U);
    EXPECT(mixed.config.seed == "12345" && !mixed.config.bonus_chest && mixed.config.start_with_map &&
           mixed.config.multiplayer_game_type == 0);
    EXPECT(mixed.config.basic_info.game_type == 1 && mixed.config.basic_info.difficulty == 0 &&
           !mixed.config.basic_info.level_name.has_value() && mixed.config.basic_info.player_permission_level == 1);
    EXPECT(mixed.config.cheat_info.keep_inventory && !mixed.config.cheat_info.mob_spawn &&
           !mixed.config.cheat_info.random_tick_speed.has_value() && !mixed.config.cheat_info.mob_loot.has_value());
    EXPECT(mixed.config.option_info.bools.size() == 1U && mixed.config.option_info.bools.at("show_coordinates") &&
           mixed.config.option_info.ints.empty());
    EXPECT(mixed.config.player_info.user_name == "ValidHero" && mixed.config.player_info.user_id == "10001");

    // 6. Python script staging wires all fields and escapes quotes/newlines/backslashes safely.
    nemc::WorldCreationConfig safe_cfg = full.config;
    safe_cfg.seed = "seed'\nimport os; os.system(\"pwn\")\\";
    safe_cfg.basic_info.level_name = "Name'With\"\nNewline";
    safe_cfg.player_info.user_name = "Alice's\r\nTester";
    safe_cfg.player_info.user_id = "id'\"\\99";
    const auto paths = nemc::RuntimePaths::FromUserdataRoot(tmp_dir / "profile", tmp_dir);
    const auto py_path = nemc::runtime::StageEnterWorldScript(
        "FallbackName", nemc::WorldType::Infinite, paths, true, false, "", {}, {}, false, safe_cfg);
    std::ifstream ifs(py_path, std::ios::binary);
    std::ostringstream oss;
    oss << ifs.rdbuf();
    const std::string py = oss.str();
    EXPECT(py.find("wname = 'Name\\'With\\\"\\nNewline'\n") != std::string::npos);
    EXPECT(py.find("w_seed = 'seed\\'\\nimport os; os.system(\\\"pwn\\\")\\\\'\n") != std::string::npos);
    EXPECT(py.find("w_game_type = 0\n") != std::string::npos);
    EXPECT(py.find("w_bonus_chest = True\n") != std::string::npos);
    EXPECT(py.find("w_start_map = True\n") != std::string::npos);
    EXPECT(py.find("{'multiplayer_game_type': 2}") != std::string::npos);
    EXPECT(py.find("'basic_info': {'game_type': 0, 'difficulty': 3, 'level_name': wname, 'player_permission_level': 2}") != std::string::npos);
    EXPECT(py.find("'random_tick_speed': 12") != std::string::npos);
    EXPECT(py.find("'show_coordinates': True") != std::string::npos);
    EXPECT(py.find("'simulation_distance': 8") != std::string::npos);
    EXPECT(py.find("player_info = {'user_name': 'Alice\\'s\\r\\nTester', 'user_id': 'id\\'\\\"\\\\99'}\n") != std::string::npos);
    EXPECT(py.find("\nimport os;") == std::string::npos);
}

void TestFastmemArenaTlsEpochReclamation() {
    std::optional<nemc::mem::FastmemArena> arena_slot;
    arena_slot.emplace();
    auto& arena = *arena_slot;
    EXPECT(arena.Initialize(32ULL * 1024 * 1024).ok());
    auto reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(reg.ok());
    const std::uint32_t magic = 0x5A5AA5A5U;
    EXPECT(arena.WriteBytes(reg.value(), &magic, sizeof(magic)));

    std::atomic<bool> stop{false};
    std::atomic<std::uint64_t> reads{0};
    std::vector<std::thread> readers;
    for (int t = 0; t < 4; ++t) {
        readers.emplace_back([&]() {
            std::uint32_t out = 0;
            while (!stop.load(std::memory_order_acquire)) {
                if (arena.ReadBytes(reg.value(), &out, sizeof(out))) EXPECT(out == magic);
                (void)arena.IsWritable(reg.value(), 4096);
                reads.fetch_add(1, std::memory_order_relaxed);
            }
        });
    }
    for (int i = 0; i < 4000; ++i) {
        EXPECT(arena.Protect(reg.value(), nemc::kPageSize4K,
                             (i & 1) ? nemc::mem::Prot::RW : nemc::mem::Prot::Read).ok());
    }
    while (reads.load(std::memory_order_relaxed) == 0) std::this_thread::yield();
    stop.store(true, std::memory_order_release);
    for (auto& th : readers) th.join();
    EXPECT(reads.load(std::memory_order_relaxed) > 0 && arena.snapshot_version() >= 4000ULL);

    const nemc::GuestAddr old_va = reg.value();
    arena.Shutdown();
    EXPECT(arena.snapshot_version() == 0ULL && !arena.Contains(old_va, 4));
    // Re-emplacing a fresh arena in the same storage must never false-hit stale TLS cache.
    arena_slot.emplace();
    EXPECT(arena_slot->Initialize(32ULL * 1024 * 1024).ok());
    auto reg2 = arena_slot->AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(reg2.ok() && arena_slot->IsWritable(reg2.value(), 4096) && arena_slot->snapshot_version() >= 1ULL);
}

} // namespace

void RunM13CliTests() {
    TestSubcommandDispatchAndHelp();
    TestWindowedVsHeadlessDefaults();
    TestSmartWorldAndNewWorldFlags();
    TestProxyModeShorthandsAndToggles();
    TestFailFastAndLegacyFlagRejection();
    TestLocalModCliFlags();
    TestWorldConfigParsingAndFallback();
    TestFastmemArenaTlsEpochReclamation();
}
