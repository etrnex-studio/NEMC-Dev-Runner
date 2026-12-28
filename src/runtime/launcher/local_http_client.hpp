// SPDX-License-Identifier: Apache-2.0
// Private L4 minimal RFC 7230 HTTP/1.1 forward-proxy client over WinSock2 / POSIX TCP sockets.
// Strictly connects only to pre-validated local MockProxyConfig endpoints; zero GPL dependencies.
#pragma once

#include "nemc/common/mock_proxy_config.hpp"
#include "nemc/common/types.hpp"
#include "nemc/jni/lobby_bridge.hpp"
#include "nemc/runtime/lobby_mock_bridge.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

namespace nemc::runtime::detail {

inline void EnsureSocketRuntimeInit() noexcept {
#ifdef _WIN32
    static const bool initialized = []() {
        WSADATA wsa{};
        return ::WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
    }();
    (void)initialized;
#endif
}

inline std::string ToLowerAscii(std::string_view s) {
    std::string out(s);
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

inline std::string TrimAscii(std::string_view s) {
    std::size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) ++a;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) --b;
    return std::string(s.substr(a, b - a));
}

inline std::vector<std::uint8_t> DecodeChunkedBytes(std::string_view raw) {
    std::vector<std::uint8_t> out;
    std::size_t pos = 0;
    while (pos < raw.size()) {
        const auto crlf = raw.find("\r\n", pos);
        if (crlf == std::string_view::npos) break;
        const std::string hex_str(raw.substr(pos, crlf - pos));
        const std::size_t chunk_sz = static_cast<std::size_t>(std::strtoull(hex_str.c_str(), nullptr, 16));
        pos = crlf + 2U;
        if (chunk_sz == 0U || pos + chunk_sz > raw.size()) break;
        out.insert(out.end(),
                   reinterpret_cast<const std::uint8_t*>(raw.data() + pos),
                   reinterpret_cast<const std::uint8_t*>(raw.data() + pos + chunk_sz));
        pos += chunk_sz;
        if (pos + 2U <= raw.size() && raw[pos] == '\r' && raw[pos + 1U] == '\n') pos += 2U;
    }
    return out;
}

struct ParsedHttpUrl {
    std::string host;
    std::uint16_t port = 0;
    std::string host_header;
    std::string path_and_query = "/";
};

inline bool ParseHttpUrl(std::string_view raw_url, ParsedHttpUrl& out) {
    std::string_view s = raw_url;
    if (const auto sep = s.find("://"); sep != std::string_view::npos) {
        s = s.substr(sep + 3U);
    }
    const auto slash = s.find('/');
    const std::string_view authority = (slash == std::string_view::npos) ? s : s.substr(0, slash);
    if (authority.empty()) return false;
    out.host_header = std::string(authority);
    out.path_and_query = (slash == std::string_view::npos) ? "/" : std::string(s.substr(slash));
    if (authority.front() == '[') {
        const auto rb = authority.find(']');
        if (rb == std::string_view::npos) return false;
        out.host = std::string(authority.substr(1, rb - 1));
        if (rb + 2 < authority.size() && authority[rb + 1] == ':') {
            out.port = static_cast<std::uint16_t>(std::atoi(std::string(authority.substr(rb + 2)).c_str()));
        }
    } else if (const auto col = authority.rfind(':'); col != std::string_view::npos) {
        out.host = std::string(authority.substr(0, col));
        out.port = static_cast<std::uint16_t>(std::atoi(std::string(authority.substr(col + 1)).c_str()));
    } else {
        out.host = std::string(authority);
    }
    return !out.host.empty();
}

struct HttpCancelState {
    std::atomic<bool> cancelled{false};
    std::mutex mu;
    std::uint64_t next_id = 1;
    std::unordered_map<std::uint64_t, std::function<void()>> aborters;

    [[nodiscard]] bool IsCancelled() const noexcept {
        return cancelled.load(std::memory_order_seq_cst);
    }

    std::uint64_t RegisterAborter(std::function<void()> fn) {
        std::lock_guard lk(mu);
        if (cancelled.load(std::memory_order_seq_cst)) {
            if (fn) fn();
            return 0;
        }
        const std::uint64_t id = next_id++;
        aborters.emplace(id, std::move(fn));
        return id;
    }

    void UnregisterAborter(std::uint64_t id) noexcept {
        if (id == 0) return;
        std::lock_guard lk(mu);
        aborters.erase(id);
    }

    void CancelAll() noexcept {
        cancelled.store(true, std::memory_order_seq_cst);
        std::unordered_map<std::uint64_t, std::function<void()>> local;
        {
            std::lock_guard lk(mu);
            local.swap(aborters);
        }
        for (auto& [id, fn] : local) {
            if (fn) fn();
        }
    }
};

inline Result<jni::HttpResponseData> ExecuteProxiedHttpRequest(const MockProxyConfig& proxy,
                                                               const jni::HttpRequestSpec& spec,
                                                               std::uint32_t timeout_ms = 15000,
                                                               std::shared_ptr<HttpCancelState> cancel = {}) {
    if (cancel && cancel->IsCancelled()) {
        return Result<jni::HttpResponseData>::Err("HTTP request cancelled by runtime shutdown");
    }
    if (auto valid = GuardMockEndpoint(proxy); !valid) {
        return Result<jni::HttpResponseData>::Err(valid.error());
    }
    ParsedHttpUrl parsed{};
    if (!ParseHttpUrl(spec.url, parsed)) {
        return Result<jni::HttpResponseData>::Err("Invalid HTTP URL: " + spec.url);
    }
    EnsureSocketRuntimeInit();

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    const std::string port_str = std::to_string(proxy.port);
    addrinfo* addrs = nullptr;
    if (::getaddrinfo(proxy.host.c_str(), port_str.c_str(), &hints, &addrs) != 0 || !addrs) {
        return Result<jni::HttpResponseData>::Err("Failed to resolve local mock proxy " + proxy.HostPort());
    }

#ifdef _WIN32
    using SockFd = SOCKET;
    constexpr SockFd kInvalidSock = INVALID_SOCKET;
    auto shutdown_sock_raw = [](SockFd s) noexcept {
        if (s != INVALID_SOCKET) (void)::shutdown(s, SD_BOTH);
    };
    auto close_sock_raw = [](SockFd s) noexcept {
        if (s != INVALID_SOCKET) {
            (void)::shutdown(s, SD_BOTH);
            ::closesocket(s);
        }
    };
#else
    using SockFd = int;
    constexpr SockFd kInvalidSock = -1;
    auto shutdown_sock_raw = [](SockFd s) noexcept {
        if (s >= 0) (void)::shutdown(s, SHUT_RDWR);
    };
    auto close_sock_raw = [](SockFd s) noexcept {
        if (s >= 0) {
            (void)::shutdown(s, SHUT_RDWR);
            ::close(s);
        }
    };
#endif

    // Cancel aborter only invokes shutdown(SD_BOTH/SHUT_RDWR) under mu (never closesocket) so blocking
    // I/O unblocks safely without closing/reusing the descriptor out from under the owning thread.
    struct SockAbortState {
        static constexpr SockFd Invalid() noexcept {
#ifdef _WIN32
            return INVALID_SOCKET;
#else
            return -1;
#endif
        }
        std::mutex mu;
        SockFd sock = Invalid();
        bool aborted = false;
        void (*shutdown_fn)(SockFd) noexcept = nullptr;
        void (*close_fn)(SockFd) noexcept = nullptr;

        void SetActive(SockFd s) noexcept {
            std::lock_guard lk(mu);
            sock = s;
            if (aborted && sock != Invalid() && shutdown_fn) shutdown_fn(sock);
        }
        void AbortOnly() noexcept {
            std::lock_guard lk(mu);
            aborted = true;
            if (sock != Invalid() && shutdown_fn) shutdown_fn(sock);
        }
        void CloseOwned() noexcept {
            SockFd to_close = Invalid();
            {
                std::lock_guard lk(mu);
                to_close = sock;
                sock = Invalid();
            }
            if (to_close != Invalid() && close_fn) close_fn(to_close);
        }
    };

    auto sock_state = std::make_shared<SockAbortState>();
    sock_state->shutdown_fn = shutdown_sock_raw;
    sock_state->close_fn = close_sock_raw;
    auto close_active = [&]() noexcept { sock_state->CloseOwned(); };
    const std::uint64_t abort_id = cancel
        ? cancel->RegisterAborter([sock_state]() noexcept { sock_state->AbortOnly(); })
        : 0ULL;
    struct AbortGuard {
        std::shared_ptr<HttpCancelState> c;
        std::uint64_t id = 0;
        std::shared_ptr<SockAbortState> state;
        ~AbortGuard() {
            if (c && id != 0) c->UnregisterAborter(id);
            if (state) state->CloseOwned();
        }
    } abort_guard{cancel, abort_id, sock_state};

    if (cancel && cancel->IsCancelled()) {
        ::freeaddrinfo(addrs);
        return Result<jni::HttpResponseData>::Err("HTTP request cancelled by runtime shutdown");
    }

    SockFd sock = kInvalidSock;
    for (addrinfo* p = addrs; p != nullptr; p = p->ai_next) {
        if (cancel && cancel->IsCancelled()) break;
        sock = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (sock == kInvalidSock) continue;
#ifdef _WIN32
        const DWORD tv = static_cast<DWORD>(timeout_ms);
        ::setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
        ::setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
#else
        timeval tv{};
        tv.tv_sec = static_cast<long>(timeout_ms / 1000U);
        tv.tv_usec = static_cast<long>((timeout_ms % 1000U) * 1000U);
        ::setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        ::setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
        sock_state->SetActive(sock);
        if (cancel && cancel->IsCancelled()) { close_active(); sock = kInvalidSock; break; }
        if (::connect(sock, p->ai_addr, static_cast<int>(p->ai_addrlen)) == 0) break;
        close_active();
        sock = kInvalidSock;
    }
    ::freeaddrinfo(addrs);
    if (sock == kInvalidSock || (cancel && cancel->IsCancelled())) {
        close_active();
        return Result<jni::HttpResponseData>::Err("Unable to connect to local mock proxy at " + proxy.BaseUrl());
    }

    const std::string lower_host = ToLowerAscii(parsed.host);
    const std::string lower_proxy = ToLowerAscii(proxy.host);
    const bool proxy_is_loopback = (lower_proxy == "127.0.0.1" || lower_proxy == "localhost" || lower_proxy == "::1");
    const bool target_is_proxy = (parsed.port == proxy.port) &&
        (lower_host == lower_proxy || (proxy_is_loopback && (lower_host == "127.0.0.1" || lower_host == "localhost")));

    const std::string method = spec.method.empty() ? "GET" : spec.method;
    std::string req;
    req.reserve(512U + spec.body.size());
    req.append(method).push_back(' ');
    if (target_is_proxy) {
        req.append(parsed.path_and_query);
    } else {
        req.append("http://").append(parsed.host_header).append(parsed.path_and_query);
    }
    req.append(" HTTP/1.1\r\nHost: ").append(parsed.host_header).append("\r\n");

    bool has_ua = false, has_ct = false;
    for (const auto& [k, v] : spec.headers) {
        const std::string lk = ToLowerAscii(k);
        if (lk == "host" || lk == "content-length" || lk == "connection" || lk == "accept-encoding") continue;
        if (lk == "user-agent") has_ua = true;
        if (lk == "content-type") has_ct = true;
        req.append(k).append(": ").append(v).append("\r\n");
    }
    if (!has_ua) req.append("User-Agent: NEMC-Dev-Runner/0.1\r\n");
    if (!has_ct && !spec.content_type.empty()) {
        req.append("Content-Type: ").append(spec.content_type).append("\r\n");
    }
    if (!spec.body.empty() || method == "POST" || method == "PUT") {
        req.append("Content-Length: ").append(std::to_string(spec.body.size())).append("\r\n");
    }
    req.append("Connection: close\r\n\r\n");
    if (!spec.body.empty()) {
        req.append(reinterpret_cast<const char*>(spec.body.data()), spec.body.size());
    }

    std::size_t total_sent = 0;
    while (total_sent < req.size()) {
        if (cancel && cancel->IsCancelled()) {
            close_active();
            return Result<jni::HttpResponseData>::Err("HTTP request cancelled by runtime shutdown");
        }
        const int n = ::send(sock, req.data() + total_sent, static_cast<int>(req.size() - total_sent), 0);
        if (n <= 0) {
            close_active();
            return Result<jni::HttpResponseData>::Err("Failed sending HTTP request to " + proxy.BaseUrl());
        }
        total_sent += static_cast<std::size_t>(n);
    }

    std::string raw_resp;
    char buf[4096];
    constexpr std::size_t kMaxRespBytes = 64U * 1024U * 1024U;
    while (raw_resp.size() < kMaxRespBytes) {
        if (cancel && cancel->IsCancelled()) break;
        const int n = ::recv(sock, buf, sizeof(buf), 0);
        if (n <= 0) break;
        raw_resp.append(buf, static_cast<std::size_t>(n));
    }
    close_active();
    if (cancel && cancel->IsCancelled()) {
        return Result<jni::HttpResponseData>::Err("HTTP request cancelled by runtime shutdown");
    }

    const auto hdr_end = raw_resp.find("\r\n\r\n");
    if (hdr_end == std::string::npos) {
        return Result<jni::HttpResponseData>::Err("Malformed HTTP response from " + proxy.BaseUrl());
    }
    const std::string_view hdr_block(raw_resp.data(), hdr_end);
    const std::string_view body_view(raw_resp.data() + hdr_end + 4U, raw_resp.size() - hdr_end - 4U);
    const auto line_end = hdr_block.find("\r\n");
    const std::string_view status_line = (line_end == std::string_view::npos) ? hdr_block : hdr_block.substr(0, line_end);
    const auto sp1 = status_line.find(' ');
    if (sp1 == std::string_view::npos) {
        return Result<jni::HttpResponseData>::Err("Missing HTTP status line from " + proxy.BaseUrl());
    }

    jni::HttpResponseData out{};
    out.status_code = std::atoi(std::string(status_line.substr(sp1 + 1U)).c_str());
    bool chunked = false;
    if (line_end != std::string_view::npos) {
        std::size_t pos = line_end + 2U;
        while (pos < hdr_block.size()) {
            const auto next = hdr_block.find("\r\n", pos);
            const std::string_view line = (next == std::string_view::npos)
                ? hdr_block.substr(pos) : hdr_block.substr(pos, next - pos);
            if (const auto col = line.find(':'); col != std::string_view::npos) {
                std::string k = TrimAscii(line.substr(0, col));
                std::string v = TrimAscii(line.substr(col + 1U));
                if (ToLowerAscii(k) == "transfer-encoding" && ToLowerAscii(v).find("chunked") != std::string::npos) {
                    chunked = true;
                }
                out.headers.emplace_back(std::move(k), std::move(v));
            }
            if (next == std::string_view::npos) break;
            pos = next + 2U;
        }
    }
    if (chunked) {
        out.body = DecodeChunkedBytes(body_view);
    } else {
        out.body.assign(reinterpret_cast<const std::uint8_t*>(body_view.data()),
                        reinterpret_cast<const std::uint8_t*>(body_view.data() + body_view.size()));
    }
    return Result<jni::HttpResponseData>::Ok(std::move(out));
}

inline Result<LocalHttpResponse> SendProxiedHttpRequest(const MockProxyConfig& proxy,
                                                        std::string_view method,
                                                        std::string_view target_host,
                                                        std::string_view target_path,
                                                        std::string_view body = {},
                                                        std::string_view content_type = "application/json",
                                                        std::uint32_t timeout_ms = 15000,
                                                        std::shared_ptr<HttpCancelState> cancel = {}) {
    jni::HttpRequestSpec spec{};
    spec.method = std::string(method);
    spec.url = "http://" + std::string(target_host);
    if (target_path.empty() || target_path.front() != '/') spec.url.push_back('/');
    spec.url.append(target_path);
    spec.content_type = std::string(content_type);
    spec.headers.emplace_back("Accept", "application/json");
    spec.body.assign(reinterpret_cast<const std::uint8_t*>(body.data()),
                     reinterpret_cast<const std::uint8_t*>(body.data() + body.size()));
    auto res = ExecuteProxiedHttpRequest(proxy, spec, timeout_ms, std::move(cancel));
    if (!res) return Result<LocalHttpResponse>::Err(res.error());
    return Result<LocalHttpResponse>::Ok(LocalHttpResponse{
        .status_code = res.value().status_code,
        .body = std::string(reinterpret_cast<const char*>(res.value().body.data()), res.value().body.size()),
    });
}

} // namespace nemc::runtime::detail
