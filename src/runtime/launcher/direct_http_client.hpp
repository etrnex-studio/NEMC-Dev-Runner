// SPDX-License-Identifier: Apache-2.0
// Private L4 direct OS HTTP/HTTPS client via WinHTTP using Windows system CA store without proxy.
// Invoked strictly in LaunchMode::Direct; never used by Fail-Closed proxy or offline skip-lobby.
#pragma once

#include "nemc/common/types.hpp"
#include "nemc/common/utf_codec.hpp"
#include "nemc/jni/lobby_bridge.hpp"
#include "runtime/launcher/local_http_client.hpp"

#include <algorithm>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#include <winhttp.h>
#ifdef _MSC_VER
#pragma comment(lib, "winhttp.lib")
#endif
#endif

namespace nemc::runtime::detail {

#ifdef _WIN32
struct ScopedWinHttpHandle {
    HINTERNET h = nullptr;
    ScopedWinHttpHandle() = default;
    explicit ScopedWinHttpHandle(HINTERNET handle) noexcept : h(handle) {}
    ~ScopedWinHttpHandle() { if (h) ::WinHttpCloseHandle(h); }
    ScopedWinHttpHandle(const ScopedWinHttpHandle&) = delete;
    ScopedWinHttpHandle& operator=(const ScopedWinHttpHandle&) = delete;
    explicit operator bool() const noexcept { return h != nullptr; }
};

inline Result<jni::HttpResponseData> ExecuteDirectOsHttpRequest(const jni::HttpRequestSpec& spec,
                                                                std::uint32_t timeout_ms = 15000,
                                                                std::shared_ptr<HttpCancelState> cancel = {}) {
    if (cancel && cancel->IsCancelled()) {
        return Result<jni::HttpResponseData>::Err("Direct HTTP request cancelled by runtime shutdown");
    }
    if (spec.url.empty()) return Result<jni::HttpResponseData>::Err("Direct HTTP URL is empty");
    const std::wstring wurl = Utf8ToWide(spec.url);
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    uc.dwSchemeLength = static_cast<DWORD>(-1);
    uc.dwHostNameLength = static_cast<DWORD>(-1);
    uc.dwUrlPathLength = static_cast<DWORD>(-1);
    uc.dwExtraInfoLength = static_cast<DWORD>(-1);
    if (!::WinHttpCrackUrl(wurl.c_str(), static_cast<DWORD>(wurl.size()), 0, &uc) ||
        uc.dwHostNameLength == 0 ||
        (uc.nScheme != INTERNET_SCHEME_HTTP && uc.nScheme != INTERNET_SCHEME_HTTPS)) {
        return Result<jni::HttpResponseData>::Err("Invalid HTTP/HTTPS URL: " + spec.url);
    }

    const bool is_https = (uc.nScheme == INTERNET_SCHEME_HTTPS);
    const std::wstring host(uc.lpszHostName, uc.dwHostNameLength);
    std::wstring path;
    if (uc.dwUrlPathLength > 0) path.assign(uc.lpszUrlPath, uc.dwUrlPathLength);
    else path = L"/";
    if (uc.dwExtraInfoLength > 0) path.append(uc.lpszExtraInfo, uc.dwExtraInfoLength);

    ScopedWinHttpHandle session(::WinHttpOpen(
        L"NEMC-Dev-Runner/0.1", WINHTTP_ACCESS_TYPE_NO_PROXY,
        WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0));
    if (!session) {
        return Result<jni::HttpResponseData>::Err("WinHttpOpen failed: " + std::to_string(::GetLastError()));
    }
    const int to = static_cast<int>(timeout_ms > 0 ? timeout_ms : 15000U);
    (void)::WinHttpSetTimeouts(session.h, to, to, to, to);

    ScopedWinHttpHandle conn(::WinHttpConnect(session.h, host.c_str(), uc.nPort, 0));
    if (!conn) {
        return Result<jni::HttpResponseData>::Err("WinHttpConnect failed: " + std::to_string(::GetLastError()));
    }

    const std::wstring method = Utf8ToWide(spec.method.empty() ? "GET" : spec.method);
    const DWORD flags = is_https ? WINHTTP_FLAG_SECURE : 0U;
    HINTERNET raw_req = ::WinHttpOpenRequest(
        conn.h, method.c_str(), path.c_str(), nullptr,
        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!raw_req) {
        return Result<jni::HttpResponseData>::Err("WinHttpOpenRequest failed: " + std::to_string(::GetLastError()));
    }
    // Synchronize WinHttpCloseHandle with parent conn/session teardown so cancel never races parent close.
    struct WinHttpReqHolder {
        std::mutex close_mu;
        HINTERNET handle = nullptr;
        explicit WinHttpReqHolder(HINTERNET h) noexcept : handle(h) {}
        void CloseOnce() noexcept {
            std::lock_guard lk(close_mu);
            if (handle) {
                HINTERNET h = handle;
                handle = nullptr;
                ::WinHttpCloseHandle(h);
            }
        }
    };
    auto req_holder = std::make_shared<WinHttpReqHolder>(raw_req);
    const std::uint64_t abort_id = cancel
        ? cancel->RegisterAborter([req_holder]() noexcept { req_holder->CloseOnce(); })
        : 0ULL;
    struct ReqCleanup {
        std::shared_ptr<HttpCancelState> c;
        std::uint64_t id = 0;
        std::shared_ptr<WinHttpReqHolder> holder;
        ~ReqCleanup() {
            if (c && id != 0) c->UnregisterAborter(id);
            if (holder) holder->CloseOnce();
        }
    } req_cleanup{cancel, abort_id, req_holder};
    if (cancel && cancel->IsCancelled()) {
        return Result<jni::HttpResponseData>::Err("Direct HTTP request cancelled by runtime shutdown");
    }

    bool has_ct = false;
    std::string hdrs;
    for (const auto& [k, v] : spec.headers) {
        const std::string lk = ToLowerAscii(k);
        if (lk == "host" || lk == "content-length" || lk == "connection") continue;
        if (lk == "content-type") has_ct = true;
        hdrs.append(k).append(": ").append(v).append("\r\n");
    }
    if (!has_ct && !spec.content_type.empty()) {
        hdrs.append("Content-Type: ").append(spec.content_type).append("\r\n");
    }
    if (!hdrs.empty()) {
        const std::wstring whdrs = Utf8ToWide(hdrs);
        if (cancel && cancel->IsCancelled()) {
            return Result<jni::HttpResponseData>::Err("Direct HTTP request cancelled by runtime shutdown");
        }
        (void)::WinHttpAddRequestHeaders(
            raw_req, whdrs.c_str(), static_cast<DWORD>(whdrs.size()), WINHTTP_ADDREQ_FLAG_ADD);
    }

    void* body_ptr = spec.body.empty() ? WINHTTP_NO_REQUEST_DATA
                                       : const_cast<std::uint8_t*>(spec.body.data());
    const DWORD body_len = static_cast<DWORD>(spec.body.size());
    if (cancel && cancel->IsCancelled()) {
        return Result<jni::HttpResponseData>::Err("Direct HTTP request cancelled by runtime shutdown");
    }
    if (!::WinHttpSendRequest(raw_req, WINHTTP_NO_ADDITIONAL_HEADERS, 0, body_ptr, body_len, body_len, 0) ||
        (cancel && cancel->IsCancelled()) ||
        !::WinHttpReceiveResponse(raw_req, nullptr)) {
        if (cancel && cancel->IsCancelled()) {
            return Result<jni::HttpResponseData>::Err("Direct HTTP request cancelled by runtime shutdown");
        }
        return Result<jni::HttpResponseData>::Err(
            "Direct WinHTTP request failed (err=" + std::to_string(::GetLastError()) + "): " + spec.url);
    }

    jni::HttpResponseData out{};
    DWORD status_code = 0;
    DWORD status_sz = sizeof(status_code);
    if (!(cancel && cancel->IsCancelled()) &&
        ::WinHttpQueryHeaders(raw_req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                              WINHTTP_HEADER_NAME_BY_INDEX, &status_code, &status_sz, WINHTTP_NO_HEADER_INDEX)) {
        out.status_code = static_cast<int>(status_code);
    }

    DWORD raw_hdr_bytes = 0;
    if (!(cancel && cancel->IsCancelled())) {
        (void)::WinHttpQueryHeaders(raw_req, WINHTTP_QUERY_RAW_HEADERS_CRLF,
                                    WINHTTP_HEADER_NAME_BY_INDEX, nullptr, &raw_hdr_bytes, WINHTTP_NO_HEADER_INDEX);
    }
    if (!(cancel && cancel->IsCancelled()) && raw_hdr_bytes > 0 && raw_hdr_bytes <= 256U * 1024U) {
        std::wstring raw_hdrs(raw_hdr_bytes / sizeof(wchar_t), L'\0');
        if (::WinHttpQueryHeaders(raw_req, WINHTTP_QUERY_RAW_HEADERS_CRLF,
                                  WINHTTP_HEADER_NAME_BY_INDEX, raw_hdrs.data(), &raw_hdr_bytes,
                                  WINHTTP_NO_HEADER_INDEX)) {
            const std::string utf8_hdrs = WideToUtf8(raw_hdrs);
            std::size_t pos = 0;
            const auto first_eol = utf8_hdrs.find("\r\n");
            if (first_eol != std::string::npos) pos = first_eol + 2U;
            while (pos < utf8_hdrs.size()) {
                const auto next = utf8_hdrs.find("\r\n", pos);
                const std::string_view line = (next == std::string::npos)
                    ? std::string_view(utf8_hdrs).substr(pos)
                    : std::string_view(utf8_hdrs).substr(pos, next - pos);
                if (const auto col = line.find(':'); col != std::string_view::npos) {
                    out.headers.emplace_back(TrimAscii(line.substr(0, col)), TrimAscii(line.substr(col + 1U)));
                }
                if (next == std::string::npos) break;
                pos = next + 2U;
            }
        }
    }

    constexpr std::size_t kMaxRespBytes = 64U * 1024U * 1024U;
    while (out.body.size() < kMaxRespBytes) {
        if (cancel && cancel->IsCancelled()) {
            return Result<jni::HttpResponseData>::Err("Direct HTTP request cancelled by runtime shutdown");
        }
        DWORD avail = 0;
        if (!::WinHttpQueryDataAvailable(raw_req, &avail) || avail == 0) break;
        if (cancel && cancel->IsCancelled()) {
            return Result<jni::HttpResponseData>::Err("Direct HTTP request cancelled by runtime shutdown");
        }
        const std::size_t to_read = std::min<std::size_t>(avail, kMaxRespBytes - out.body.size());
        const std::size_t prev = out.body.size();
        out.body.resize(prev + to_read);
        DWORD got = 0;
        if (!::WinHttpReadData(raw_req, out.body.data() + prev, static_cast<DWORD>(to_read), &got) || got == 0) {
            out.body.resize(prev);
            break;
        }
        out.body.resize(prev + got);
    }
    if (cancel && cancel->IsCancelled()) {
        return Result<jni::HttpResponseData>::Err("Direct HTTP request cancelled by runtime shutdown");
    }
    return Result<jni::HttpResponseData>::Ok(std::move(out));
}
#else
inline Result<jni::HttpResponseData> ExecuteDirectOsHttpRequest(const jni::HttpRequestSpec& spec,
                                                                std::uint32_t timeout_ms = 15000,
                                                                std::shared_ptr<HttpCancelState> cancel = {}) {
    (void)spec; (void)timeout_ms; (void)cancel;
    return Result<jni::HttpResponseData>::Err("Direct WinHTTP client requires Windows");
}
#endif

} // namespace nemc::runtime::detail
