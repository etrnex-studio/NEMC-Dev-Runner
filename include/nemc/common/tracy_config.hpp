// SPDX-License-Identifier: Apache-2.0
// L0 Tracy Profiler configuration, CLI spec parser, and Fail-Closed host/port validation.
// Restricts bind targets strictly to loopback or private LAN/wildcard addresses and ports 1024..65516.
#pragma once

#include "nemc/common/types.hpp"

#include <array>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <string>
#include <string_view>

namespace nemc {

inline constexpr std::uint16_t kDefaultTracyPort = 8086U;
inline constexpr std::uint16_t kMinTracyPort = 1024U;
inline constexpr std::uint16_t kMaxTracyPort = 65516U;
inline constexpr std::uint16_t kTracyPortSpan = 20U;
inline constexpr std::uint16_t kTracyBroadcastPort = 8086U;

struct TracyConfig {
    bool enabled = false;
    std::string bind_host = "127.0.0.1";
    std::uint16_t port = kDefaultTracyPort;
    bool allow_lan = false;

    [[nodiscard]] bool IsIpv6Bind() const noexcept {
        return bind_host.find(':') != std::string::npos;
    }

    [[nodiscard]] bool IsWildcardBind() const noexcept {
        return bind_host == "0.0.0.0" || bind_host == "::";
    }

    [[nodiscard]] bool IsConcreteLanIp() const noexcept {
        return allow_lan && !bind_host.empty() && !IsWildcardBind() &&
               bind_host != "127.0.0.1" && bind_host != "::1";
    }

    [[nodiscard]] bool IsPortInWindow(std::uint16_t candidate) const noexcept {
        return enabled && port >= kMinTracyPort && port <= kMaxTracyPort &&
               candidate >= port &&
               static_cast<std::uint32_t>(candidate) < static_cast<std::uint32_t>(port) + kTracyPortSpan;
    }
};

[[nodiscard]] inline constexpr bool IsDefaultTracyPort(std::uint16_t candidate) noexcept {
    return candidate >= kDefaultTracyPort &&
           static_cast<std::uint32_t>(candidate) < static_cast<std::uint32_t>(kDefaultTracyPort) + kTracyPortSpan;
}

namespace tracy_detail {

[[nodiscard]] inline std::string ToLowerTrimAscii(std::string_view s) {
    std::size_t b = 0;
    while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    std::size_t e = s.size();
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1U]))) --e;
    std::string out;
    out.reserve(e - b);
    for (std::size_t i = b; i < e; ++i) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(s[i]))));
    }
    return out;
}

[[nodiscard]] inline bool ParseStrictIpv4(std::string_view host, std::array<std::uint8_t, 4>& out) noexcept {
    std::size_t pos = 0;
    for (std::size_t i = 0; i < 4U; ++i) {
        const std::size_t dot = (i < 3U) ? host.find('.', pos) : host.size();
        if (dot == std::string_view::npos || dot <= pos) return false;
        const std::string_view seg = host.substr(pos, dot - pos);
        if (seg.size() > 3U || (seg.size() > 1U && seg[0] == '0')) return false;
        unsigned val = 0;
        const auto [ptr, ec] = std::from_chars(seg.data(), seg.data() + seg.size(), val, 10);
        if (ec != std::errc{} || ptr != seg.data() + seg.size() || val > 255U) return false;
        out[i] = static_cast<std::uint8_t>(val);
        pos = dot + 1U;
    }
    return pos == host.size() + 1U;
}

[[nodiscard]] inline bool ParseStrictIpv6(std::string_view text, std::array<std::uint8_t, 16>& out) noexcept {
    if (text.size() < 2U || text.size() > 39U) return false;
    std::array<std::uint16_t, 8> head{};
    std::array<std::uint16_t, 8> tail{};
    std::size_t head_n = 0;
    std::size_t tail_n = 0;
    bool seen_compress = false;
    std::size_t pos = 0;

    if (text.starts_with("::")) {
        seen_compress = true;
        pos = 2U;
        if (pos == text.size()) {
            out.fill(0U);
            return true;
        }
    } else if (text.front() == ':') {
        return false;
    }

    while (pos < text.size()) {
        std::size_t end = pos;
        std::uint32_t val = 0;
        std::size_t digits = 0;
        while (end < text.size() && text[end] != ':') {
            const char c = text[end];
            std::uint32_t nib = 0;
            if (c >= '0' && c <= '9') nib = static_cast<std::uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') nib = static_cast<std::uint32_t>(10 + (c - 'a'));
            else if (c >= 'A' && c <= 'F') nib = static_cast<std::uint32_t>(10 + (c - 'A'));
            else return false;
            val = (val << 4U) | nib;
            ++digits;
            ++end;
            if (digits > 4U) return false;
        }
        if (digits == 0U) return false;
        if (!seen_compress) {
            if (head_n >= 8U) return false;
            head[head_n++] = static_cast<std::uint16_t>(val);
        } else {
            if (tail_n >= 8U) return false;
            tail[tail_n++] = static_cast<std::uint16_t>(val);
        }
        if (end == text.size()) break;
        if (end + 1U < text.size() && text[end + 1U] == ':') {
            if (seen_compress) return false;
            seen_compress = true;
            pos = end + 2U;
            if (pos == text.size()) break;
        } else {
            pos = end + 1U;
            if (pos == text.size()) return false;
        }
    }

    if (seen_compress) {
        if (head_n + tail_n >= 8U) return false;
    } else if (head_n != 8U) {
        return false;
    }

    out.fill(0U);
    for (std::size_t i = 0; i < head_n; ++i) {
        out[i * 2U] = static_cast<std::uint8_t>((head[i] >> 8U) & 0xFFU);
        out[i * 2U + 1U] = static_cast<std::uint8_t>(head[i] & 0xFFU);
    }
    const std::size_t tail_start = 8U - tail_n;
    for (std::size_t i = 0; i < tail_n; ++i) {
        out[(tail_start + i) * 2U] = static_cast<std::uint8_t>((tail[i] >> 8U) & 0xFFU);
        out[(tail_start + i) * 2U + 1U] = static_cast<std::uint8_t>(tail[i] & 0xFFU);
    }
    return true;
}

[[nodiscard]] inline bool IsPrivateLanIpv4(const std::array<std::uint8_t, 4>& ip) noexcept {
    if (ip[0] == 10U) return true;
    if (ip[0] == 172U && ip[1] >= 16U && ip[1] <= 31U) return true;
    if (ip[0] == 192U && ip[1] == 168U) return true;
    if (ip[0] == 169U && ip[1] == 254U) return true;
    return false;
}

[[nodiscard]] inline bool IsIpv6LoopbackBytes(const std::array<std::uint8_t, 16>& ip) noexcept {
    for (std::size_t i = 0; i < 15U; ++i) {
        if (ip[i] != 0U) return false;
    }
    return ip[15] == 1U;
}

[[nodiscard]] inline bool IsIpv6ZeroBytes(const std::array<std::uint8_t, 16>& ip) noexcept {
    for (const std::uint8_t b : ip) {
        if (b != 0U) return false;
    }
    return true;
}

[[nodiscard]] inline bool IsIpv6UlaBytes(const std::array<std::uint8_t, 16>& ip) noexcept {
    return (ip[0] & 0xFEU) == 0xFCU;
}

[[nodiscard]] inline bool IsAllAsciiDigits(std::string_view s) noexcept {
    if (s.empty()) return false;
    for (const char c : s) {
        if (c < '0' || c > '9') return false;
    }
    return true;
}

[[nodiscard]] inline bool EndsWithApkIgnoreCase(std::string_view s) noexcept {
    if (s.size() < 4U) return false;
    const std::string_view tail = s.substr(s.size() - 4U);
    return tail[0] == '.' &&
           std::tolower(static_cast<unsigned char>(tail[1])) == 'a' &&
           std::tolower(static_cast<unsigned char>(tail[2])) == 'p' &&
           std::tolower(static_cast<unsigned char>(tail[3])) == 'k';
}

} // namespace tracy_detail

// Heuristic used after bare `--tracy` to avoid swallowing a positional `.apk` path or `--flag`.
[[nodiscard]] inline bool IsLikelyTracySpecToken(std::string_view token) noexcept {
    if (token.empty() || token[0] == '-') return false;
    if (tracy_detail::EndsWithApkIgnoreCase(token)) return false;
    if (token.find('/') != std::string_view::npos || token.find('\\') != std::string_view::npos) return false;
    if (tracy_detail::IsAllAsciiDigits(token)) return true;
    if (token.front() == '[') return true;
    if (token.find(':') != std::string_view::npos) return true;
    const std::string lower = tracy_detail::ToLowerTrimAscii(token);
    if (lower == "lan" || lower == "localhost") return true;
    bool has_dot = false;
    for (const char c : lower) {
        if (c == '.') { has_dot = true; continue; }
        if (c < '0' || c > '9') return false;
    }
    return has_dot;
}

[[nodiscard]] inline Result<void> ValidateTracyConfig(const TracyConfig& cfg) {
    if (!cfg.enabled) return Result<void>::Ok();
    if (cfg.port < kMinTracyPort || cfg.port > kMaxTracyPort) {
        return Result<void>::Err(
            "Invalid --tracy port " + std::to_string(cfg.port) + " (expected 1024..65516)");
    }
    const std::string host = tracy_detail::ToLowerTrimAscii(cfg.bind_host);
    if (host.empty() || host == "127.0.0.1" || host == "localhost" || host == "::1") {
        return Result<void>::Ok();
    }
    if (host == "0.0.0.0" || host == "::") {
        if (!cfg.allow_lan) {
            return Result<void>::Err("Invalid --tracy config: wildcard bind requires allow_lan");
        }
        return Result<void>::Ok();
    }
    std::array<std::uint8_t, 4> ip4{};
    if (tracy_detail::ParseStrictIpv4(host, ip4)) {
        if (ip4 == std::array<std::uint8_t, 4>{127U, 0U, 0U, 1U}) return Result<void>::Ok();
        if (tracy_detail::IsPrivateLanIpv4(ip4)) {
            if (!cfg.allow_lan) {
                return Result<void>::Err("Invalid --tracy config: LAN bind requires allow_lan");
            }
            return Result<void>::Ok();
        }
        return Result<void>::Err(
            "Invalid --tracy bind host '" + host + "': public or non-LAN IPv4 is not allowed");
    }
    std::array<std::uint8_t, 16> ip6{};
    if (tracy_detail::ParseStrictIpv6(host, ip6)) {
        if (tracy_detail::IsIpv6LoopbackBytes(ip6)) return Result<void>::Ok();
        if (tracy_detail::IsIpv6ZeroBytes(ip6) || tracy_detail::IsIpv6UlaBytes(ip6)) {
            if (!cfg.allow_lan) {
                return Result<void>::Err("Invalid --tracy config: IPv6 LAN/wildcard bind requires allow_lan");
            }
            return Result<void>::Ok();
        }
        return Result<void>::Err(
            "Invalid --tracy bind host '" + host + "': public or non-ULA IPv6 is not allowed");
    }
    return Result<void>::Err("Invalid --tracy bind host '" + host + "'");
}

// Parses optional `--tracy` argument: empty, `<port>`, `lan[:port]`, `<addr>[:port]`, or `[<ipv6>][:port]`.
[[nodiscard]] inline Result<TracyConfig> ParseTracySpec(std::string_view raw) {
    TracyConfig cfg{};
    cfg.enabled = true;
    cfg.bind_host = "127.0.0.1";
    cfg.port = kDefaultTracyPort;
    cfg.allow_lan = false;

    const std::string text = tracy_detail::ToLowerTrimAscii(raw);
    if (text.empty()) return Result<TracyConfig>::Ok(std::move(cfg));

    if (text.find("://") != std::string::npos || text.find('/') != std::string::npos ||
        text.find('\\') != std::string::npos || text.find('@') != std::string::npos ||
        text.find('?') != std::string::npos || text.find('#') != std::string::npos) {
        return Result<TracyConfig>::Err("Invalid --tracy value '" + std::string(raw) + "'");
    }
    for (const char c : text) {
        if (std::isspace(static_cast<unsigned char>(c))) {
            return Result<TracyConfig>::Err("Invalid --tracy value '" + std::string(raw) + "'");
        }
    }

    std::string host_part;
    std::string port_part;
    bool bracketed_v6 = false;
    if (text.front() == '[') {
        const std::size_t close_br = text.find(']');
        if (close_br == std::string::npos || close_br <= 1U) {
            return Result<TracyConfig>::Err("Invalid IPv6 bracket syntax in --tracy: '" + std::string(raw) + "'");
        }
        host_part = text.substr(1U, close_br - 1U);
        bracketed_v6 = true;
        if (close_br + 1U < text.size()) {
            if (text[close_br + 1U] != ':' || close_br + 2U >= text.size()) {
                return Result<TracyConfig>::Err("Expected ':port' after IPv6 host in --tracy: '" + std::string(raw) + "'");
            }
            port_part = text.substr(close_br + 2U);
        }
    } else if (const std::size_t first_colon = text.find(':'); first_colon != std::string::npos) {
        const std::size_t last_colon = text.rfind(':');
        if (first_colon != last_colon) {
            host_part = text; // Bare IPv6 address without port (e.g. ::1, ::, fd00::1).
        } else {
            host_part = text.substr(0, first_colon);
            port_part = text.substr(first_colon + 1U);
            if (host_part.empty() || port_part.empty()) {
                return Result<TracyConfig>::Err("Invalid --tracy addr:port syntax: '" + std::string(raw) + "'");
            }
        }
    } else if (tracy_detail::IsAllAsciiDigits(text)) {
        port_part = text;
    } else {
        host_part = text;
    }

    if (!port_part.empty()) {
        unsigned parsed_port = 0;
        const auto [ptr, ec] = std::from_chars(port_part.data(), port_part.data() + port_part.size(), parsed_port, 10);
        if (ec != std::errc{} || ptr != port_part.data() + port_part.size() ||
            parsed_port < kMinTracyPort || parsed_port > kMaxTracyPort) {
            return Result<TracyConfig>::Err(
                "Invalid --tracy port '" + port_part + "' (expected 1024..65516)");
        }
        cfg.port = static_cast<std::uint16_t>(parsed_port);
    }

    if (host_part.empty() || (!bracketed_v6 && (host_part == "127.0.0.1" || host_part == "localhost"))) {
        cfg.bind_host = "127.0.0.1";
        cfg.allow_lan = false;
    } else if (!bracketed_v6 && (host_part == "lan" || host_part == "0.0.0.0")) {
        cfg.bind_host = "0.0.0.0";
        cfg.allow_lan = true;
    } else {
        std::array<std::uint8_t, 4> ip4{};
        std::array<std::uint8_t, 16> ip6{};
        if (!bracketed_v6 && tracy_detail::ParseStrictIpv4(host_part, ip4)) {
            if (ip4 == std::array<std::uint8_t, 4>{127U, 0U, 0U, 1U}) {
                cfg.bind_host = "127.0.0.1";
                cfg.allow_lan = false;
            } else if (tracy_detail::IsPrivateLanIpv4(ip4)) {
                cfg.bind_host = host_part;
                cfg.allow_lan = true;
            } else {
                return Result<TracyConfig>::Err(
                    "Invalid --tracy bind host '" + host_part + "': public or non-LAN IPv4 is not allowed");
            }
        } else if (tracy_detail::ParseStrictIpv6(host_part, ip6)) {
            if (tracy_detail::IsIpv6LoopbackBytes(ip6)) {
                cfg.bind_host = "::1";
                cfg.allow_lan = false;
            } else if (tracy_detail::IsIpv6ZeroBytes(ip6)) {
                cfg.bind_host = "::";
                cfg.allow_lan = true;
            } else if (tracy_detail::IsIpv6UlaBytes(ip6)) {
                cfg.bind_host = host_part;
                cfg.allow_lan = true;
            } else {
                return Result<TracyConfig>::Err(
                    "Invalid --tracy bind host '" + host_part + "': public or non-ULA IPv6 is not allowed");
            }
        } else {
            return Result<TracyConfig>::Err("Invalid --tracy bind host '" + host_part + "'");
        }
    }

    if (auto v = ValidateTracyConfig(cfg); !v) return Result<TracyConfig>::Err(v.error());
    return Result<TracyConfig>::Ok(std::move(cfg));
}

} // namespace nemc
