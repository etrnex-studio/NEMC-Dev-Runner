// SPDX-License-Identifier: Apache-2.0
// Implements Fail-Closed parsing and validation for generic local --proxy endpoints.
// Unconditionally blocks public IPs, arbitrary DNS hosts, and official NetEase/Mojang domains.
#include "nemc/common/mock_proxy_config.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <string>

namespace nemc {

namespace {

std::string ToLowerTrim(std::string_view s) {
    std::size_t begin = 0;
    while (begin < s.size() && std::isspace(static_cast<unsigned char>(s[begin]))) ++begin;
    std::size_t end = s.size();
    while (end > begin && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    std::string out;
    out.reserve(end - begin);
    for (std::size_t i = begin; i < end; ++i) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(s[i]))));
    }
    return out;
}

bool MatchesDomainSuffix(std::string_view host, std::string_view domain) noexcept {
    if (host == domain) return true;
    if (host.size() > domain.size() + 1U &&
        host.ends_with(domain) &&
        host[host.size() - domain.size() - 1U] == '.') {
        return true;
    }
    return false;
}

bool IsOfficialOrBannedDomain(std::string_view lower_host) noexcept {
    static constexpr std::array<std::string_view, 6> kBanned = {
        "163.com",
        "netease.com",
        "16163.com",
        "minecraft.net",
        "mojang.com",
        "xboxlive.com",
    };
    for (const auto d : kBanned) {
        if (MatchesDomainSuffix(lower_host, d)) return true;
    }
    return false;
}

bool ParseIpv4(std::string_view host, std::array<std::uint8_t, 4>& octets) noexcept {
    std::size_t pos = 0;
    for (std::size_t i = 0; i < 4U; ++i) {
        const std::size_t dot = (i < 3U) ? host.find('.', pos) : host.size();
        if (dot == std::string_view::npos || dot <= pos) return false;
        const std::string_view seg = host.substr(pos, dot - pos);
        if (seg.size() > 3U || (seg.size() > 1U && seg[0] == '0')) return false;
        unsigned val = 0;
        const auto [ptr, ec] = std::from_chars(seg.data(), seg.data() + seg.size(), val);
        if (ec != std::errc{} || ptr != seg.data() + seg.size() || val > 255U) return false;
        octets[i] = static_cast<std::uint8_t>(val);
        pos = dot + 1U;
    }
    return pos == host.size() + 1U;
}

bool IsLoopbackIpv6(std::string_view lower_host) noexcept {
    return lower_host == "::1" || lower_host == "0:0:0:0:0:0:0:1";
}

bool IsRfc1918OrLinkLocalIpv4(const std::array<std::uint8_t, 4>& ip) noexcept {
    if (ip[0] == 10U) return true;                                       // 10.0.0.0/8
    if (ip[0] == 172U && ip[1] >= 16U && ip[1] <= 31U) return true;      // 172.16.0.0/12
    if (ip[0] == 192U && ip[1] == 168U) return true;                     // 192.168.0.0/16
    if (ip[0] == 169U && ip[1] == 254U) return true;                     // 169.254.0.0/16
    return false;
}

} // namespace

std::string MockProxyConfig::HostPort() const {
    if (host.find(':') != std::string::npos && !host.empty() && host.front() != '[') {
        return "[" + host + "]:" + std::to_string(port);
    }
    return host + ":" + std::to_string(port);
}

std::string MockProxyConfig::BaseUrl() const {
    return scheme + "://" + HostPort();
}

Result<MockProxyConfig> ParseMockProxyAddress(std::string_view raw, bool allow_lan) {
    std::string text = ToLowerTrim(raw);
    if (text.empty()) {
        return Result<MockProxyConfig>::Err("--proxy address must not be empty");
    }

    MockProxyConfig cfg{};
    cfg.enabled = true;
    cfg.allow_lan = allow_lan;

    if (const auto scheme_sep = text.find("://"); scheme_sep != std::string::npos) {
        cfg.scheme = text.substr(0, scheme_sep);
        text = text.substr(scheme_sep + 3U);
    } else {
        cfg.scheme = "http";
    }

    if (text.find('@') != std::string::npos || text.find('?') != std::string::npos ||
        text.find('#') != std::string::npos) {
        return Result<MockProxyConfig>::Err("--proxy must not contain userinfo, query, or fragment");
    }

    // Strip optional trailing slash only; reject non-root paths to keep endpoint unambiguous.
    if (const auto slash = text.find('/'); slash != std::string::npos) {
        if (slash + 1U != text.size()) {
            return Result<MockProxyConfig>::Err("--proxy must be <host:port> without a URL path");
        }
        text.resize(slash);
    }

    std::string port_str;
    if (!text.empty() && text.front() == '[') {
        const auto close_br = text.find(']');
        if (close_br == std::string::npos) {
            return Result<MockProxyConfig>::Err("Invalid IPv6 bracket syntax in --proxy");
        }
        cfg.host = text.substr(1U, close_br - 1U);
        if (close_br + 1U < text.size()) {
            if (text[close_br + 1U] != ':') {
                return Result<MockProxyConfig>::Err("Expected ':port' after IPv6 host in --proxy");
            }
            port_str = text.substr(close_br + 2U);
        }
    } else {
        const auto colon = text.rfind(':');
        if (colon == std::string::npos) {
            cfg.host = text;
        } else if (text.find(':') != colon) {
            return Result<MockProxyConfig>::Err("IPv6 addresses in --proxy must use [host]:port syntax");
        } else {
            cfg.host = text.substr(0, colon);
            port_str = text.substr(colon + 1U);
        }
    }

    if (port_str.empty()) {
        cfg.port = kDefaultMockProxyPort;
    } else {
        unsigned parsed_port = 0;
        const auto [ptr, ec] = std::from_chars(port_str.data(), port_str.data() + port_str.size(), parsed_port);
        if (ec != std::errc{} || ptr != port_str.data() + port_str.size() ||
            parsed_port == 0U || parsed_port > 65535U) {
            return Result<MockProxyConfig>::Err("Invalid TCP port in --proxy: '" + port_str + "'");
        }
        cfg.port = static_cast<std::uint16_t>(parsed_port);
    }

    if (auto valid = ValidateMockProxyConfig(cfg); !valid) {
        return Result<MockProxyConfig>::Err(valid.error());
    }
    return Result<MockProxyConfig>::Ok(std::move(cfg));
}

Result<void> ValidateMockProxyConfig(const MockProxyConfig& cfg) {
    if (!cfg.enabled) {
        return Result<void>::Err(
            "--mode proxy requires an enabled local --proxy [host:port] "
            "(see docs/architecture/launch-modes-and-cocos-ui.md)");
    }
    const std::string scheme = ToLowerTrim(cfg.scheme);
    if (scheme != "http") {
        return Result<void>::Err(
            "Mock proxy rejected (Fail-Closed): only plain local 'http://' scheme is allowed, got '" +
            cfg.scheme + "'");
    }
    if (cfg.port == 0U) {
        return Result<void>::Err("Mock proxy rejected (Fail-Closed): port must be in 1..65535");
    }

    std::string host = ToLowerTrim(cfg.host);
    if (host.size() >= 2U && host.front() == '[' && host.back() == ']') {
        host = host.substr(1U, host.size() - 2U);
    }
    if (host.empty()) {
        return Result<void>::Err("Mock proxy rejected (Fail-Closed): host is empty");
    }
    for (const char c : host) {
        if (std::isspace(static_cast<unsigned char>(c)) || c == '/' || c == '\\' || c == '@') {
            return Result<void>::Err("Mock proxy rejected (Fail-Closed): illegal character in host");
        }
    }
    if (IsOfficialOrBannedDomain(host)) {
        return Result<void>::Err(
            "Mock proxy rejected (Fail-Closed): official/production domain '" + host +
            "' is unconditionally blocked");
    }
    if (host == "localhost" || IsLoopbackIpv6(host)) {
        return Result<void>::Ok();
    }

    std::array<std::uint8_t, 4> ip{};
    if (ParseIpv4(host, ip)) {
        if (ip[0] == 127U) {
            return Result<void>::Ok();
        }
        if (IsRfc1918OrLinkLocalIpv4(ip)) {
            if (cfg.allow_lan) return Result<void>::Ok();
            return Result<void>::Err(
                "Proxy rejected (Fail-Closed): RFC 1918 LAN IP '" + host +
                "' requires explicit --allow-lan");
        }
        return Result<void>::Err(
            "Mock proxy rejected (Fail-Closed): public/non-local IPv4 '" + host + "' is blocked");
    }

    return Result<void>::Err(
        "Proxy rejected (Fail-Closed): non-loopback host '" + host +
        "' is blocked (only localhost, 127.0.0.0/8, ::1, or --allow-lan RFC 1918 IPv4 allowed)");
}

} // namespace nemc
