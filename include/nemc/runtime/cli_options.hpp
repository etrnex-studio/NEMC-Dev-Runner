// SPDX-License-Identifier: Apache-2.0
// Pure L4 CLI argument parser supporting ergonomic defaults, shorthands, and strict validation.
// Returns ParsedCliCommand without mutating global log state so unit tests stay deterministic.
#pragma once

#include "nemc/common/atomic_file.hpp"
#include "nemc/common/launch_mode.hpp"
#include "nemc/common/mock_proxy_config.hpp"
#include "nemc/common/tracy_config.hpp"
#include "nemc/common/types.hpp"
#include "nemc/runtime/engine.hpp"

#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace nemc::runtime {

enum class CliCommand : std::uint8_t {
    Help = 0,
    Inspect = 1,
    Load = 2,
    BootProbe = 3,
    Run = 4,
};

struct ParsedCliCommand {
    CliCommand command = CliCommand::Help;
    EngineOptions options{};
    bool debug_logging = false;
};

namespace detail {

[[nodiscard]] inline bool ParseUint64Strict(std::string_view s, std::uint64_t& out) noexcept {
    if (s.empty() || s[0] < '0' || s[0] > '9') return false;
    std::uint64_t v = 0;
    const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v, 10);
    if (ec != std::errc{} || ptr != s.data() + s.size()) return false;
    out = v;
    return true;
}

[[nodiscard]] inline bool IsHelpFlag(std::string_view arg) noexcept {
    return arg == "--help" || arg == "-h";
}

[[nodiscard]] inline Result<void> ValidateProfileFlags(const EngineOptions& opts) {
    const int n = (!opts.data_dir.empty() ? 1 : 0) +
                  (!opts.profile_name.empty() ? 1 : 0) +
                  (opts.ephemeral_profile ? 1 : 0);
    if (n > 1) {
        return Result<void>::Err("--data-dir, --profile, and --ephemeral are mutually exclusive");
    }
    return Result<void>::Ok();
}

[[nodiscard]] inline Result<ParsedCliCommand> ParseStorageSubcommand(
    CliCommand cmd, const std::vector<std::string_view>& args,
    std::size_t flags_start, bool allow_boot_flags) {
    ParsedCliCommand out{};
    out.command = cmd;
    out.options.apk_path = Utf8ToHostPath(args[2]);
    if (cmd == CliCommand::BootProbe) {
        out.options.jit_cfg.max_ticks_per_call = 5'000'000ULL;
    }

    for (std::size_t i = flags_start; i < args.size(); ++i) {
        const std::string_view arg = args[i];
        if (IsHelpFlag(arg)) {
            out.command = CliCommand::Help;
            return Result<ParsedCliCommand>::Ok(std::move(out));
        }
        auto need_val = [&](std::string_view flag) -> Result<std::string_view> {
            if (i + 1 >= args.size()) return Result<std::string_view>::Err("Missing value for " + std::string(flag));
            return Result<std::string_view>::Ok(args[++i]);
        };
        if (arg == "--cache") {
            auto v = need_val(arg); if (!v) return Result<ParsedCliCommand>::Err(v.error());
            out.options.cache_dir = Utf8ToHostPath(v.value());
        } else if (arg == "--data-dir") {
            auto v = need_val(arg); if (!v) return Result<ParsedCliCommand>::Err(v.error());
            out.options.data_dir = Utf8ToHostPath(v.value());
        } else if (arg == "--profile") {
            auto v = need_val(arg); if (!v) return Result<ParsedCliCommand>::Err(v.error());
            out.options.profile_name = std::string(v.value());
        } else if (arg == "--ephemeral") {
            out.options.ephemeral_profile = true;
        } else if (arg == "--no-jit-cache") {
            out.options.enable_jit_disk_cache = false;
        } else if (arg == "--no-native-interpose") {
            out.options.enable_native_interpose = false;
        } else if (allow_boot_flags && arg == "--trace-thunks") {
            out.options.jit_cfg.trace_thunks = true;
        } else if (allow_boot_flags && arg == "--no-fastmem") {
            out.options.enable_direct_fastmem = false;
            out.options.jit_cfg.enable_fastmem = false;
        } else if (arg == "--debug") {
            out.debug_logging = true;
        } else {
            return Result<ParsedCliCommand>::Err("Unknown flag: " + std::string(arg));
        }
    }
    if (auto v = ValidateProfileFlags(out.options); !v) return Result<ParsedCliCommand>::Err(v.error());
    return Result<ParsedCliCommand>::Ok(std::move(out));
}

[[nodiscard]] inline Result<ParsedCliCommand> ParseRunSubcommand(
    std::string_view apk_path, const std::vector<std::string_view>& args,
    std::size_t flags_start, std::string_view env_ca_cert) {
    ParsedCliCommand out{};
    out.command = CliCommand::Run;
    auto& opts = out.options;
    opts.apk_path = Utf8ToHostPath(apk_path);
    opts.windowed = true;

    bool max_frames_explicit = false;
    bool timeout_explicit = false;
    bool launch_mode_explicit = false;
    bool show_update_ui = false;
    bool new_world = false;
    bool proxy_requested = false;
    std::string raw_proxy;
    std::string raw_safaia;
    bool allow_lan = false;

    for (std::size_t i = flags_start; i < args.size(); ++i) {
        const std::string_view arg = args[i];
        if (IsHelpFlag(arg)) {
            out.command = CliCommand::Help;
            return Result<ParsedCliCommand>::Ok(std::move(out));
        }
        auto need_val = [&]() -> Result<std::string_view> {
            if (i + 1 >= args.size()) return Result<std::string_view>::Err("Missing value for " + std::string(arg));
            return Result<std::string_view>::Ok(args[++i]);
        };
        if (arg == "--cache") { auto v = need_val(); if (!v) return Result<ParsedCliCommand>::Err(v.error()); opts.cache_dir = Utf8ToHostPath(v.value()); }
        else if (arg == "--data-dir") { auto v = need_val(); if (!v) return Result<ParsedCliCommand>::Err(v.error()); opts.data_dir = Utf8ToHostPath(v.value()); }
        else if (arg == "--profile") { auto v = need_val(); if (!v) return Result<ParsedCliCommand>::Err(v.error()); opts.profile_name = std::string(v.value()); }
        else if (arg == "--ephemeral") opts.ephemeral_profile = true;
        else if (arg == "--no-jit-cache") opts.enable_jit_disk_cache = false;
        else if (arg == "--prewarm-shaders") opts.prewarm_shaders = true;
        else if (arg == "--no-font-mipmaps") opts.ui_font_mipmaps = false;
        else if (arg == "--ingame-ui") opts.offline_cocos_gui = true;
        else if (arg == "--no-watermark") opts.hide_dev_watermark = true;
        else if (arg == "--plain-py") opts.plain_py_loader = true;
        else if (arg == "--mod") {
            auto v = need_val(); if (!v) return Result<ParsedCliCommand>::Err(v.error());
            if (v.value().empty()) return Result<ParsedCliCommand>::Err("Empty path for --mod");
            opts.mod_paths.push_back(Utf8ToHostPath(v.value()));
        } else if (arg == "--safaia") {
            opts.enable_safaia_loopback = true;
            if (i + 1 < args.size() && !args[i + 1].empty() && args[i + 1][0] != '-') raw_safaia = std::string(args[++i]);
        } else if (arg == "--tracy" || arg.starts_with("--tracy=")) {
            std::string_view spec;
            if (arg.starts_with("--tracy=")) {
                spec = arg.substr(8U);
                if (spec.empty()) return Result<ParsedCliCommand>::Err("Empty value for --tracy=");
            } else if (i + 1 < args.size() && IsLikelyTracySpecToken(args[i + 1])) {
                spec = args[++i];
            }
            auto tc = ParseTracySpec(spec);
            if (!tc) return Result<ParsedCliCommand>::Err(tc.error());
            opts.tracy = std::move(tc.value());
        } else if (arg == "--lobby-fps-cap") {
            auto v = need_val(); std::uint64_t cap = 0;
            if (!v || !ParseUint64Strict(v.value(), cap) || cap > 1000ULL) {
                return Result<ParsedCliCommand>::Err("Invalid --lobby-fps-cap (expected 0..1000)");
            }
            opts.lobby_fps_cap = static_cast<int>(cap);
        } else if (arg == "--mode") {
            auto v = need_val(); if (!v) return Result<ParsedCliCommand>::Err(v.error());
            auto lm = ParseLaunchMode(v.value());
            if (!lm) return Result<ParsedCliCommand>::Err(lm.error());
            opts.launch_mode = lm.value();
            launch_mode_explicit = true;
        } else if (arg == "--skip-lobby") {
            opts.launch_mode = LaunchMode::SkipLobby;
            launch_mode_explicit = true;
        } else if (arg == "--proxy") {
            proxy_requested = true;
            if (i + 1 < args.size() && !args[i + 1].empty() && args[i + 1][0] != '-') raw_proxy = std::string(args[++i]);
            else raw_proxy.clear();
        } else if (arg == "--ca-cert") {
            auto v = need_val(); if (!v) return Result<ParsedCliCommand>::Err(v.error());
            opts.ca_cert_path = Utf8ToHostPath(v.value());
        } else if (arg == "--allow-lan") { allow_lan = true;
        } else if (arg == "--cocos-surface") {
            auto v = need_val(); if (!v) return Result<ParsedCliCommand>::Err(v.error());
            auto cs = ParseCocosSurfaceMode(v.value()); if (!cs) return Result<ParsedCliCommand>::Err(cs.error());
            opts.cocos_surface_mode = cs.value();
        } else if (arg == "--world-type") {
            auto v = need_val(); if (!v) return Result<ParsedCliCommand>::Err(v.error());
            auto wt = ParseWorldType(v.value()); if (!wt) return Result<ParsedCliCommand>::Err(wt.error());
            opts.world_type = wt.value();
        } else if (arg == "--world-config") {
            auto v = need_val(); if (!v) return Result<ParsedCliCommand>::Err(v.error());
            if (v.value().empty()) return Result<ParsedCliCommand>::Err("Empty value for --world-config");
            opts.world_config_spec = std::string(v.value());
        } else if (arg == "--input-mode") {
            auto v = need_val(); if (!v) return Result<ParsedCliCommand>::Err(v.error());
            auto im = ParseInputMode(v.value()); if (!im) return Result<ParsedCliCommand>::Err(im.error());
            opts.input_mode = im.value();
        } else if (arg == "--width") {
            auto v = need_val(); std::uint64_t w = 0;
            if (!v || !ParseUint64Strict(v.value(), w) || w < 320ULL || w > 7680ULL) {
                return Result<ParsedCliCommand>::Err("Invalid --width (expected 320..7680)");
            }
            opts.window_width = static_cast<std::uint32_t>(w);
        } else if (arg == "--height") {
            auto v = need_val(); std::uint64_t h = 0;
            if (!v || !ParseUint64Strict(v.value(), h) || h < 240ULL || h > 4320ULL) {
                return Result<ParsedCliCommand>::Err("Invalid --height (expected 240..4320)");
            }
            opts.window_height = static_cast<std::uint32_t>(h);
        } else if (arg == "--device-seed") {
            auto v = need_val(); if (!v) return Result<ParsedCliCommand>::Err(v.error());
            opts.device_seed = std::string(v.value());
        } else if (arg == "--world") {
            opts.enter_world_name = (i + 1 < args.size() && !args[i + 1].empty() && args[i + 1][0] != '-')
                                        ? std::string(args[++i]) : std::string("NEMC_Dev_World");
        } else if (arg == "--new-world") {
            new_world = true;
            if (i + 1 < args.size() && !args[i + 1].empty() && args[i + 1][0] != '-') {
                opts.enter_world_name = std::string(args[++i]);
            } else if (opts.enter_world_name.empty()) {
                opts.enter_world_name = "NEMC_Dev_World";
            }
        } else if (arg == "--window") opts.windowed = true;
        else if (arg == "--headless") opts.windowed = false;
        else if (arg == "--no-fastmem") { opts.enable_direct_fastmem = false; opts.jit_cfg.enable_fastmem = false; }
        else if (arg == "--no-shared-jit") opts.jit_cfg.enable_shared_code_cache = false;
        else if (arg == "--no-native-interpose") opts.enable_native_interpose = false;
        else if (arg == "--jit-cache") { auto v = need_val(); if (!v) return Result<ParsedCliCommand>::Err(v.error()); opts.jit_cfg.jit_cache_dir = Utf8ToHostPath(v.value()); }
        else if (arg == "--no-audio") opts.silent_audio = true;
        else if (arg == "--show-update-ui") show_update_ui = true;
        else if (arg == "--cycle-counting") opts.enable_cycle_counting_in_run = true;
        else if (arg == "--screenshot") { auto v = need_val(); if (!v) return Result<ParsedCliCommand>::Err(v.error()); opts.screenshot_path = Utf8ToHostPath(v.value()); }
        else if (arg == "--py-eval") { auto v = need_val(); if (!v) return Result<ParsedCliCommand>::Err(v.error()); opts.py_eval_expr = std::string(v.value()); }
        else if (arg == "--py-script") { auto v = need_val(); if (!v) return Result<ParsedCliCommand>::Err(v.error()); opts.py_script_path = Utf8ToHostPath(v.value()); }
        else if (arg == "--js-call") { auto v = need_val(); if (!v) return Result<ParsedCliCommand>::Err(v.error()); opts.js_call_json = std::string(v.value()); }
        else if (arg == "--launch-command") { auto v = need_val(); if (!v) return Result<ParsedCliCommand>::Err(v.error()); opts.launch_command = std::string(v.value()); }
        else if (arg == "--trace-thunks") opts.jit_cfg.trace_thunks = true;
        else if (arg == "--debug") out.debug_logging = true;
        else if (arg == "--max-frames") {
            auto v = need_val(); std::uint64_t mf = 0;
            if (!v || !ParseUint64Strict(v.value(), mf) || mf > 0xFFFFFFFFULL) return Result<ParsedCliCommand>::Err("Invalid --max-frames");
            opts.max_frames = static_cast<std::uint32_t>(mf);
            max_frames_explicit = true;
        } else if (arg == "--timeout-ms") {
            auto v = need_val(); std::uint64_t tm = 0;
            if (!v || !ParseUint64Strict(v.value(), tm)) return Result<ParsedCliCommand>::Err("Invalid --timeout-ms");
            opts.timeout_ms = tm;
            timeout_explicit = true;
        } else if (opts.apk_path.empty() && !arg.empty() && arg[0] != '-') {
            opts.apk_path = Utf8ToHostPath(arg);
        } else {
            return Result<ParsedCliCommand>::Err("Unknown flag: " + std::string(arg));
        }
    }

    if (opts.apk_path.empty()) return Result<ParsedCliCommand>::Err("Missing APK path");
    if (auto v = ValidateProfileFlags(opts); !v) return Result<ParsedCliCommand>::Err(v.error());
    if (!opts.mod_paths.empty()) {
        opts.plain_py_loader = true;
        if (!launch_mode_explicit && !proxy_requested && opts.enter_world_name.empty() && !new_world) {
            opts.launch_mode = LaunchMode::SkipLobby;
            opts.enter_world_name = "NEMC_Dev_World";
        }
    }
    const bool wants_direct_world = !opts.enter_world_name.empty();
    if (!launch_mode_explicit) {
        if (proxy_requested) opts.launch_mode = LaunchMode::Proxy;
        else if (wants_direct_world) opts.launch_mode = LaunchMode::SkipLobby;
        else opts.launch_mode = LaunchMode::Direct;
    }
    opts.hide_launcher_update_ui = (opts.launch_mode == LaunchMode::SkipLobby) && !show_update_ui;
    if (opts.launch_mode == LaunchMode::Proxy && opts.ca_cert_path.empty() && !env_ca_cert.empty()) {
        opts.ca_cert_path = Utf8ToHostPath(env_ca_cert);
    }
    if (opts.launch_mode == LaunchMode::Proxy || proxy_requested) {
        const std::string addr = raw_proxy.empty()
            ? (std::string(kDefaultMockProxyHost) + ":" + std::to_string(kDefaultMockProxyPort))
            : raw_proxy;
        auto mp = ParseMockProxyAddress(addr, allow_lan);
        if (!mp) return Result<ParsedCliCommand>::Err(mp.error());
        opts.mock_proxy = mp.value();
    }
    if (auto valid = ValidateLaunchMode(opts.launch_mode, opts.mock_proxy); !valid) {
        return Result<ParsedCliCommand>::Err(valid.error());
    }
    if (!raw_safaia.empty()) {
        const bool bad_fmt = raw_safaia.find("://") != std::string::npos || raw_safaia.rfind(':') == std::string::npos ||
                             (raw_safaia.front() == '[' && raw_safaia.find("]:") == std::string::npos);
        if (bad_fmt) return Result<ParsedCliCommand>::Err("Invalid --safaia target (expected <host:port>)");
        auto sf = ParseMockProxyAddress(raw_safaia, allow_lan);
        if (!sf) return Result<ParsedCliCommand>::Err(sf.error());
        if (sf.value().host.rfind("127.254.", 0) == 0) {
            return Result<ParsedCliCommand>::Err("Invalid --safaia target: reserved tunnel subnet 127.254.0.0/16 is blocked");
        }
        opts.safaia_host = sf.value().host; opts.safaia_port = sf.value().port;
        opts.safaia_target = sf.value().HostPort(); opts.safaia_allow_lan = allow_lan;
    } else if (opts.enable_safaia_loopback) {
        opts.safaia_allow_lan = allow_lan;
    }
    if (!opts.enter_world_name.empty() && !new_world && opts.world_id.empty()) {
        opts.world_id = opts.enter_world_name;
    }
    if (!max_frames_explicit) opts.max_frames = opts.windowed ? 0U : 3U;
    if (!timeout_explicit) opts.timeout_ms = opts.windowed ? 0ULL : 8000ULL;
    return Result<ParsedCliCommand>::Ok(std::move(out));
}

} // namespace detail

[[nodiscard]] inline std::string ReadEnvCaCert() {
#ifdef _WIN32
    const wchar_t* wraw = ::_wgetenv(L"NEMC_CA_CERT");
    if (wraw == nullptr || wraw[0] == L'\0') return {};
    return HostPathToUtf8(std::filesystem::path(wraw));
#else
    const char* raw = std::getenv("NEMC_CA_CERT");
    return (raw != nullptr && raw[0] != '\0') ? std::string(raw) : std::string{};
#endif
}

[[nodiscard]] inline Result<ParsedCliCommand> ParseCliArgs(
    const std::vector<std::string_view>& args, std::string_view env_ca_cert = {}) {
    if (args.size() < 2) return Result<ParsedCliCommand>::Err("Missing APK path or subcommand");
    const std::string_view first = args[1];
    if (detail::IsHelpFlag(first)) return Result<ParsedCliCommand>::Ok(ParsedCliCommand{.command = CliCommand::Help});
    if (first.empty()) return Result<ParsedCliCommand>::Err("Empty APK path");
    if (first == "inspect" || first == "load" || first == "boot-probe" || first == "run") {
        if (args.size() < 3) {
            return Result<ParsedCliCommand>::Err("Missing APK path for subcommand '" + std::string(first) + "'");
        }
        if (detail::IsHelpFlag(args[2])) return Result<ParsedCliCommand>::Ok(ParsedCliCommand{.command = CliCommand::Help});
        if (first == "run") {
            if (args[2] == "--tracy" || args[2].starts_with("--tracy=")) {
                return detail::ParseRunSubcommand({}, args, 2, env_ca_cert);
            }
            if (args[2].empty() || args[2][0] == '-') {
                return Result<ParsedCliCommand>::Err("Missing APK path before flag: " + std::string(args[2]));
            }
            return detail::ParseRunSubcommand(args[2], args, 3, env_ca_cert);
        }
        if (args[2].empty() || args[2][0] == '-') {
            return Result<ParsedCliCommand>::Err("Missing APK path before flag: " + std::string(args[2]));
        }
        if (first == "inspect") {
            ParsedCliCommand out{};
            out.command = CliCommand::Inspect;
            out.options.apk_path = Utf8ToHostPath(args[2]);
            for (std::size_t i = 3; i < args.size(); ++i) {
                if (detail::IsHelpFlag(args[i])) { out.command = CliCommand::Help; return Result<ParsedCliCommand>::Ok(std::move(out)); }
                if (args[i] == "--debug") out.debug_logging = true;
                else return Result<ParsedCliCommand>::Err("Unknown flag: " + std::string(args[i]));
            }
            return Result<ParsedCliCommand>::Ok(std::move(out));
        }
        if (first == "load") return detail::ParseStorageSubcommand(CliCommand::Load, args, 3, false);
        return detail::ParseStorageSubcommand(CliCommand::BootProbe, args, 3, true);
    }
    if (first == "--tracy" || first.starts_with("--tracy=")) {
        return detail::ParseRunSubcommand({}, args, 1, env_ca_cert);
    }
    if (first[0] == '-') return Result<ParsedCliCommand>::Err("Unknown flag: " + std::string(first));
    return detail::ParseRunSubcommand(first, args, 2, env_ca_cert);
}

[[nodiscard]] inline Result<ParsedCliCommand> ParseCliArgs(
    int argc, const char* const* argv, std::string_view env_ca_cert) {
    std::vector<std::string_view> args;
    if (argc > 0 && argv != nullptr) {
        args.reserve(static_cast<std::size_t>(argc));
        for (int i = 0; i < argc; ++i) {
            args.emplace_back(argv[i] ? argv[i] : "");
        }
    }
    return ParseCliArgs(args, env_ca_cert);
}

} // namespace nemc::runtime
