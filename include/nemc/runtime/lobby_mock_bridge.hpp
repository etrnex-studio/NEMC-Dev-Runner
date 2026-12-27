// SPDX-License-Identifier: Apache-2.0
// L4 launcher HTTP bridge for Direct OS passthrough and Fail-Closed local --proxy mode.
// Uses standard RFC 7230 HTTP/1.1 or direct WinHTTP without third-party proxy coupling.
#pragma once

#include "nemc/common/device_profile.hpp"
#include "nemc/common/launch_mode.hpp"
#include "nemc/common/mock_proxy_config.hpp"
#include "nemc/common/types.hpp"
#include "nemc/jni/fake_jvm.hpp"
#include "nemc/jni/lobby_bridge.hpp"

#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>

namespace nemc::runtime {

namespace detail { struct HttpCancelState; }

// Enforces Fail-Closed validation on MockProxyConfig before opening any local socket.
[[nodiscard]] Result<MockProxyConfig> GuardMockEndpoint(const MockProxyConfig& cfg);

// Fetches public /ca.crt from a validated local/LAN mock proxy into dest_path (rejects private keys).
[[nodiscard]] Result<std::filesystem::path> TryFetchLocalMockCaCert(
    const MockProxyConfig& cfg,
    const std::filesystem::path& dest_path,
    std::uint32_t timeout_ms = 5000);

struct LocalHttpResponse {
    int status_code = 0;
    std::string body;
};

class LobbyMockBridge final : public jni::ILauncherBridge {
public:
    LobbyMockBridge(MockProxyConfig proxy_cfg,
                    DeviceProfile profile,
                    jni::FakeJvm* jvm = nullptr,
                    std::uint32_t timeout_ms = 15000);

    LobbyMockBridge(LaunchMode mode,
                    MockProxyConfig proxy_cfg,
                    DeviceProfile profile,
                    jni::FakeJvm* jvm = nullptr,
                    std::uint32_t timeout_ms = 15000);
    ~LobbyMockBridge() override;

    // Immediately aborts any in-flight HTTP requests and rejects new ones during shutdown.
    void RequestShutdown() noexcept;

    [[nodiscard]] static std::unique_ptr<LobbyMockBridge> CreateDirect(
        DeviceProfile profile,
        jni::FakeJvm* jvm = nullptr,
        std::uint32_t timeout_ms = 15000);

    [[nodiscard]] std::string Name() const override;
    void OnGameCoreReady() override;
    [[nodiscard]] Result<jni::LobbySdkSession> PerformGuestLogin() override;
    [[nodiscard]] std::string HandleExtendFunc(std::string_view req_json) override;
    [[nodiscard]] Result<jni::HttpResponseData> ExecuteHttpRequest(const jni::HttpRequestSpec& req) override;

    [[nodiscard]] jni::LobbySdkSession LastSession() const;
    [[nodiscard]] LaunchMode launch_mode() const noexcept { return mode_; }
    [[nodiscard]] const MockProxyConfig& proxy_config() const noexcept { return proxy_cfg_; }

private:
    LaunchMode mode_ = LaunchMode::Proxy;
    MockProxyConfig proxy_cfg_;
    DeviceProfile profile_;
    jni::FakeJvm* jvm_ = nullptr;
    std::uint32_t timeout_ms_ = 15000;
    mutable std::mutex mu_;
    jni::LobbySdkSession last_session_{};
    std::shared_ptr<detail::HttpCancelState> cancel_;
};

} // namespace nemc::runtime
