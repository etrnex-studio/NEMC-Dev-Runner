// SPDX-License-Identifier: Apache-2.0
// L5 CLI entrypoint supporting default run, inspect, load, and boot-probe subcommands.
// Uses only public L0..L4 headers and returns non-zero exit codes on fatal or flag errors.
#include "app/cli_print.hpp"
#include "app/crash_dump_win32.hpp"
#include "nemc/byob/apk_extractor.hpp"
#include "nemc/common/atomic_file.hpp"
#include "nemc/common/log.hpp"
#include "nemc/common/runtime_paths.hpp"
#include "nemc/runtime/cli_options.hpp"
#include "nemc/runtime/engine.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>
#ifdef _WIN32
#include <windows.h>
#include <shellapi.h>
#endif

namespace {

using nemc::app::PrintBootProbeDetails;
using nemc::app::PrintLoadSummary;
using nemc::app::PrintRunSummary;
using nemc::app::PrintUsage;

#ifdef _WIN32
void IgnoreCrtInvalidParameter(const wchar_t*, const wchar_t*, const wchar_t*,
                               unsigned int, std::uintptr_t) noexcept {}

std::string WideToUtf8(const wchar_t* wide) {
    if (!wide || wide[0] == L'\0') return {};
    const int needed = ::WideCharToMultiByte(CP_UTF8, 0, wide, -1, nullptr, 0, nullptr, nullptr);
    if (needed <= 1) return {};
    std::string out(static_cast<std::size_t>(needed - 1), '\0');
    (void)::WideCharToMultiByte(CP_UTF8, 0, wide, -1, out.data(), needed, nullptr, nullptr);
    return out;
}

bool CollectWindowsUtf8Args(std::vector<std::string>& storage) {
    int wargc = 0;
    wchar_t** wargv = ::CommandLineToArgvW(::GetCommandLineW(), &wargc);
    if (!wargv || wargc <= 0) {
        if (wargv) ::LocalFree(wargv);
        return false;
    }
    storage.clear();
    storage.reserve(static_cast<std::size_t>(wargc));
    for (int i = 0; i < wargc; ++i) {
        storage.push_back(WideToUtf8(wargv[i]));
    }
    ::LocalFree(wargv);
    return true;
}
#endif

int CmdInspect(const std::filesystem::path& apk) {
    auto res = nemc::byob::ApkExtractor::Inspect(apk);
    if (!res) { nemc::log::Error("CLI", res.error()); return 1; }
    const auto& info = res.value();
    std::cout << "=== BYOB APK Inspection ===\n"
              << "APK:                    " << nemc::HostPathToUtf8(info.apk_path) << "\n"
              << "Total ZIP entries:      " << info.total_entries << "\n"
              << "AndroidManifest.xml:    " << (info.has_manifest ? "YES" : "NO") << "\n"
              << "Signature Cert:         " << (info.has_signature_cert ? "YES" : "NO") << "\n"
              << "ARM64 libminecraftpe:   " << (info.has_arm64_libminecraftpe ? "YES" : "NO") << "\n"
              << "Assets:                 " << info.asset_file_count << " files ("
              << std::fixed << std::setprecision(2)
              << (static_cast<double>(info.asset_total_bytes) / (1024.0 * 1024.0)) << " MiB)\n"
              << "ARM64 .so count:        " << info.arm64_libs.size() << "\n";
    return info.has_arm64_libminecraftpe ? 0 : 2;
}

std::filesystem::path ResolveCrashCacheDir(const nemc::runtime::EngineOptions& opts) {
    return nemc::RuntimePaths::Canonicalize(
        opts.cache_dir.empty() ? std::filesystem::path("./cache") : opts.cache_dir);
}

int CmdLoad(const nemc::runtime::EngineOptions& opts) {
    nemc::app::InstallHostCrashHandler(ResolveCrashCacheDir(opts));
    nemc::runtime::RuntimeEngine engine;
    auto res = engine.PrepareAndLoad(opts);
    if (!res) { nemc::log::Error("CLI", res.error()); return 1; }
    PrintLoadSummary(res.value());
    return 0;
}

int CmdBootProbe(const nemc::runtime::EngineOptions& opts) {
    nemc::app::InstallHostCrashHandler(ResolveCrashCacheDir(opts));
    nemc::runtime::RuntimeEngine engine;
    auto res = engine.BootProbe(opts);
    if (!res) { nemc::log::Error("CLI", res.error()); return 1; }
    PrintLoadSummary(res.value().load);
    PrintBootProbeDetails(res.value());
    return 0;
}

int CmdRun(const nemc::runtime::EngineOptions& opts) {
    nemc::app::InstallHostCrashHandler(ResolveCrashCacheDir(opts));
#ifdef _WIN32
    if (opts.windowed) {
        using SetDpiCtxFn = BOOL(WINAPI*)(DPI_AWARENESS_CONTEXT);
        if (HMODULE u32 = ::GetModuleHandleW(L"user32.dll")) {
            if (auto fn = reinterpret_cast<SetDpiCtxFn>(::GetProcAddress(u32, "SetProcessDpiAwarenessContext"))) {
                (void)fn(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
            }
        }
    }
#endif
    nemc::runtime::RuntimeEngine engine;
    auto res = engine.Run(opts);
    if (!res) { nemc::log::Error("CLI", res.error()); return 1; }
    PrintRunSummary(res.value());
    const int exit_code = (!res.value().run_stop_reason.empty() && !res.value().interactive_closed_by_user) ? 1 : 0;
    if (res.value().thread_stats.threads_detached_on_shutdown > 0) {
        // Avoid tearing down FastmemArena / Bionic sync tables underneath detached guest threads
        // or hanging on Windows DLL/WGL loader locks during process exit.
        std::cout.flush();
        std::cerr.flush();
        std::fflush(nullptr);
        engine.CleanupEphemeralProfileOnly();
#ifdef _WIN32
        ::TerminateProcess(::GetCurrentProcess(), static_cast<UINT>(exit_code));
#else
        std::_Exit(exit_code);
#endif
    }
    return exit_code;
}

} // namespace

int main(int argc, char** argv) {
    const std::string env_ca = nemc::runtime::ReadEnvCaCert();
#ifdef _WIN32
    ::_set_invalid_parameter_handler(&IgnoreCrtInvalidParameter);
    std::vector<std::string> utf8_args;
    std::vector<std::string_view> utf8_views;
    nemc::Result<nemc::runtime::ParsedCliCommand> parsed =
        nemc::Result<nemc::runtime::ParsedCliCommand>::Err("Unparsed CLI");
    if (CollectWindowsUtf8Args(utf8_args)) {
        utf8_views.reserve(utf8_args.size());
        for (const auto& s : utf8_args) utf8_views.emplace_back(s);
        parsed = nemc::runtime::ParseCliArgs(utf8_views, env_ca);
    } else {
        parsed = nemc::runtime::ParseCliArgs(argc, argv, env_ca);
    }
#else
    auto parsed = nemc::runtime::ParseCliArgs(argc, argv, env_ca);
#endif
    if (!parsed) {
        nemc::log::Error("CLI", parsed.error());
        PrintUsage();
        return 2;
    }
    const auto& cmd = parsed.value();
    if (cmd.debug_logging) {
        nemc::log::SetLevel(nemc::log::Level::Debug);
    }
    switch (cmd.command) {
        case nemc::runtime::CliCommand::Help:
            PrintUsage();
            return 0;
        case nemc::runtime::CliCommand::Inspect:
            return CmdInspect(cmd.options.apk_path);
        case nemc::runtime::CliCommand::Load:
            return CmdLoad(cmd.options);
        case nemc::runtime::CliCommand::BootProbe:
            return CmdBootProbe(cmd.options);
        case nemc::runtime::CliCommand::Run:
            return CmdRun(cmd.options);
    }
    PrintUsage();
    return 2;
}
