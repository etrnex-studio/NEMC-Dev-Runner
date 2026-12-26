// SPDX-License-Identifier: Apache-2.0
// L0 generic local HTTP mock-proxy configuration and Fail-Closed endpoint security guard.
// Decoupled from any specific mock server; blocks public IPs and official production domains.
#pragma once

#include "nemc/common/types.hpp"

#include <cstdint>
#include <string>
#include <string_view>

namespace nemc {

inline constexpr std::uint16_t kDefaultMockProxyPort = 18888;
inline constexpr const char* kDefaultMockProxyHost = "127.0.0.1";

struct MockProxyConfig {
    bool enabled = false;
    std::string scheme = "http";
    std::string host = kDefaultMockProxyHost;
    std::uint16_t port = kDefaultMockProxyPort;
    bool allow_lan = false;

    [[nodiscard]] std::string HostPort() const;
    [[nodiscard]] std::string BaseUrl() const;
};

// Parses "<host:port>" or "http://<host:port>" (including "[::1]:port") and validates Fail-Closed.
[[nodiscard]] Result<MockProxyConfig> ParseMockProxyAddress(std::string_view raw,
                                                            bool allow_lan = false);

// Fail-Closed security check: allows loopback (and RFC 1918 LAN IPs when allow_lan=true),
// unconditionally rejects public IPs, unknown domains, and official production domains.
[[nodiscard]] Result<void> ValidateMockProxyConfig(const MockProxyConfig& cfg);

} // namespace nemc
