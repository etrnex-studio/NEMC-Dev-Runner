// SPDX-License-Identifier: Apache-2.0
// L0 launch-mode, world-type selection, validation, and bounded worker-timeout headroom helpers.
// Supports default OS-passthrough direct mode, Fail-Closed proxy mode, and offline skip-lobby mode.
#pragma once

#include "nemc/common/mock_proxy_config.hpp"
#include "nemc/common/types.hpp"

#include <cstdint>
#include <string>
#include <string_view>

namespace nemc {

enum class LaunchMode : std::uint8_t {
    Direct = 0,    // Default: standard OS network passthrough for unmodified official APK.
    SkipLobby = 1, // Offline Fail-Closed in-process CocosUI + embedded Python local world entry.
    Proxy = 2,     // Decoupled local/LAN --proxy lobby bridge (Fail-Closed).
};

enum class CocosSurfaceMode : std::uint8_t {
    Auto = 0, // Enable and wake CocosUI RNGL surface automatically after Engine Ready.
    On = 1,   // Explicitly enable CocosUI RNGL surface.
    Off = 2,  // Disable CocosUI RNGL surface (checkIsCocosEnabled returns false).
};

enum class WorldType : std::uint8_t {
    Flat = 0,     // Fast flat dev world for rapid iteration (default).
    Infinite = 1, // Full procedural infinite terrain generation.
};

inline constexpr std::uint64_t kWorkerTimeoutHeadroomMs = 3000ULL;

[[nodiscard]] inline const char* LaunchModeName(LaunchMode mode) noexcept {
    switch (mode) {
        case LaunchMode::Direct:    return "direct";
        case LaunchMode::SkipLobby: return "skip-lobby";
        case LaunchMode::Proxy:     return "proxy";
    }
    return "direct";
}

[[nodiscard]] inline Result<LaunchMode> ParseLaunchMode(std::string_view raw) {
    if (raw.empty() || raw == "direct") {
        return Result<LaunchMode>::Ok(LaunchMode::Direct);
    }
    if (raw == "skip-lobby") return Result<LaunchMode>::Ok(LaunchMode::SkipLobby);
    if (raw == "proxy") return Result<LaunchMode>::Ok(LaunchMode::Proxy);
    return Result<LaunchMode>::Err(
        "Unknown --mode '" + std::string(raw) +
        "' (expected 'direct' [default], 'proxy', or 'skip-lobby')");
}

[[nodiscard]] inline const char* CocosSurfaceModeName(CocosSurfaceMode mode) noexcept {
    switch (mode) {
        case CocosSurfaceMode::Auto: return "auto";
        case CocosSurfaceMode::On:   return "on";
        case CocosSurfaceMode::Off:  return "off";
    }
    return "auto";
}

[[nodiscard]] inline Result<CocosSurfaceMode> ParseCocosSurfaceMode(std::string_view raw) {
    if (raw.empty() || raw == "auto") return Result<CocosSurfaceMode>::Ok(CocosSurfaceMode::Auto);
    if (raw == "on") return Result<CocosSurfaceMode>::Ok(CocosSurfaceMode::On);
    if (raw == "off") return Result<CocosSurfaceMode>::Ok(CocosSurfaceMode::Off);
    return Result<CocosSurfaceMode>::Err(
        "Unknown --cocos-surface '" + std::string(raw) + "' (expected 'auto', 'on', or 'off')");
}

[[nodiscard]] inline const char* WorldTypeName(WorldType wt) noexcept {
    switch (wt) {
        case WorldType::Flat:     return "flat";
        case WorldType::Infinite: return "infinite";
    }
    return "flat";
}

[[nodiscard]] inline Result<WorldType> ParseWorldType(std::string_view raw) {
    if (raw.empty() || raw == "flat") return Result<WorldType>::Ok(WorldType::Flat);
    if (raw == "infinite") return Result<WorldType>::Ok(WorldType::Infinite);
    return Result<WorldType>::Err(
        "Unknown --world-type '" + std::string(raw) + "' (expected 'flat' [default] or 'infinite')");
}

[[nodiscard]] inline Result<void> ValidateLaunchMode(LaunchMode mode) {
    if (mode == LaunchMode::Direct || mode == LaunchMode::SkipLobby) {
        return Result<void>::Ok();
    }
    return Result<void>::Err(
        "--mode proxy requires a validated local --proxy [host:port] "
        "(see docs/architecture/launch-modes-and-cocos-ui.md); use --mode direct or skip-lobby.");
}

[[nodiscard]] inline Result<void> ValidateLaunchMode(LaunchMode mode, const MockProxyConfig& proxy) {
    if (mode == LaunchMode::Direct || mode == LaunchMode::SkipLobby) {
        return Result<void>::Ok();
    }
    return ValidateMockProxyConfig(proxy);
}

[[nodiscard]] inline constexpr std::uint64_t ComputeWorkerTimeoutMs(std::uint64_t run_timeout_ms) noexcept {
    return (run_timeout_ms == 0) ? 0ULL : (run_timeout_ms + kWorkerTimeoutHeadroomMs);
}

} // namespace nemc
