// SPDX-License-Identifier: Apache-2.0
// Private L4 direct OS HTTP/HTTPS client via WinHTTP using Windows system CA store without proxy.
// Invoked strictly in LaunchMode::Direct; never used by Fail-Closed proxy or offline skip-lobby.
#pragma once

#include "nemc/common/types.hpp"
#include "nemc/common/utf_codec.hpp"
#include "nemc/jni/lobby_bridge.hpp"
#include "runtime/launcher/local_http_client.hpp"

#include <algorithm>
#include <atomic>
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
        WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, WINHTTP_FLAG_ASYNC));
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

    // Async WinHTTP context: cancel aborter only signals cancel_evt; the owning thread is the sole
    // caller of WinHttpCloseHandle and waits for HANDLE_CLOSING (refcounted to avoid any callback UAF).
    struct WinHttpAsyncCtx {
        std::atomic<std::uint32_t> refs{1};
        HANDLE op_done_evt = nullptr;
        HANDLE cancel_evt = nullptr;
        HANDLE closing_evt = nullptr;
        std::atomic<DWORD> last_status{0};
        std::atomic<DWORD> bytes_avail{0};
        std::atomic<DWORD> bytes_read{0};
        std::atomic<DWORD> async_error{0};
        std::vector<std::uint8_t> req_body;
        std::vector<std::uint8_t> read_chunk;

        WinHttpAsyncCtx() noexcept
            : op_done_evt(::CreateEventW(nullptr, FALSE, FALSE, nullptr)),
              cancel_evt(::CreateEventW(nullptr, TRUE, FALSE, nullptr)),
              closing_evt(::CreateEventW(nullptr, TRUE, FALSE, nullptr)) {}
        ~WinHttpAsyncCtx() noexcept {
            if (op_done_evt) ::CloseHandle(op_done_evt);
            if (cancel_evt) ::CloseHandle(cancel_evt);
            if (closing_evt) ::CloseHandle(closing_evt);
        }
        void AddRef() noexcept { refs.fetch_add(1U, std::memory_order_relaxed); }
        void Release() noexcept { if (refs.fetch_sub(1U, std::memory_order_acq_rel) == 1U) delete this; }
        [[nodiscard]] bool EventsValid() const noexcept {
            return op_done_evt != nullptr && cancel_evt != nullptr && closing_evt != nullptr;
        }
        static void CALLBACK StatusCallback(HINTERNET, DWORD_PTR dw_ctx, DWORD status,
                                            LPVOID info, DWORD info_len) noexcept {
            auto* self = reinterpret_cast<WinHttpAsyncCtx*>(dw_ctx);
            if (!self) return;
            switch (status) {
                case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE:
                case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE:
                    self->last_status.store(status, std::memory_order_release);
                    ::SetEvent(self->op_done_evt);
                    break;
                case WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE:
                    self->bytes_avail.store(
                        (info && info_len >= sizeof(DWORD)) ? *reinterpret_cast<const DWORD*>(info) : 0U,
                        std::memory_order_release);
                    self->last_status.store(status, std::memory_order_release);
                    ::SetEvent(self->op_done_evt);
                    break;
                case WINHTTP_CALLBACK_STATUS_READ_COMPLETE:
                    self->bytes_read.store(info_len, std::memory_order_release);
                    self->last_status.store(status, std::memory_order_release);
                    ::SetEvent(self->op_done_evt);
                    break;
                case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR:
                    if (info) {
                        self->async_error.store(
                            reinterpret_cast<const WINHTTP_ASYNC_RESULT*>(info)->dwError,
                            std::memory_order_release);
                    }
                    self->last_status.store(status, std::memory_order_release);
                    ::SetEvent(self->op_done_evt);
                    break;
                case WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING:
                    ::SetEvent(self->closing_evt);
                    self->Release();
                    break;
                default:
                    break;
            }
        }
    };

    auto* ctx = new WinHttpAsyncCtx();
    struct ReqCleanup {
        std::shared_ptr<HttpCancelState> c;
        std::uint64_t id = 0;
        HINTERNET req = nullptr;
        WinHttpAsyncCtx* ctx = nullptr;
        bool callback_installed = false;
        ~ReqCleanup() {
            if (c && id != 0) c->UnregisterAborter(id);
            if (req) {
                ::WinHttpCloseHandle(req);
                if (callback_installed && ctx) (void)::WaitForSingleObject(ctx->closing_evt, 2000U);
            }
            if (ctx) ctx->Release();
        }
    } req_cleanup{cancel, 0ULL, raw_req, ctx, false};

    if (!ctx->EventsValid()) {
        return Result<jni::HttpResponseData>::Err("WinHTTP async event creation failed");
    }
    ctx->req_body = spec.body;

    DWORD_PTR ctx_val = reinterpret_cast<DWORD_PTR>(ctx);
    if (!::WinHttpSetOption(raw_req, WINHTTP_OPTION_CONTEXT_VALUE, &ctx_val, sizeof(ctx_val))) {
        return Result<jni::HttpResponseData>::Err("WinHttpSetOption failed: " + std::to_string(::GetLastError()));
    }
    ctx->AddRef(); // Ref owned by WinHTTP until WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING.
    if (::WinHttpSetStatusCallback(
            raw_req, &WinHttpAsyncCtx::StatusCallback,
            WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS | WINHTTP_CALLBACK_FLAG_HANDLES, 0) == WINHTTP_INVALID_STATUS_CALLBACK) {
        ctx->Release();
        return Result<jni::HttpResponseData>::Err("WinHttpSetStatusCallback failed: " + std::to_string(::GetLastError()));
    }
    req_cleanup.callback_installed = true;

    if (cancel) {
        ctx->AddRef();
        std::shared_ptr<WinHttpAsyncCtx> abort_ref(ctx, [](WinHttpAsyncCtx* p) noexcept { if (p) p->Release(); });
        req_cleanup.id = cancel->RegisterAborter([abort_ref]() noexcept { ::SetEvent(abort_ref->cancel_evt); });
    }
    if (cancel && cancel->IsCancelled()) {
        return Result<jni::HttpResponseData>::Err("Direct HTTP request cancelled by runtime shutdown");
    }

    const DWORD wait_ms = static_cast<DWORD>(std::min<std::uint64_t>(static_cast<std::uint64_t>(to) + 5000ULL, 120000ULL));
    auto wait_op = [&](DWORD expected) noexcept -> bool {
        HANDLE waits[2] = {ctx->op_done_evt, ctx->cancel_evt};
        const DWORD w = ::WaitForMultipleObjects(2U, waits, FALSE, wait_ms);
        return w == WAIT_OBJECT_0 && ctx->last_status.load(std::memory_order_acquire) == expected;
    };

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

    void* body_ptr = ctx->req_body.empty() ? WINHTTP_NO_REQUEST_DATA : ctx->req_body.data();
    const DWORD body_len = static_cast<DWORD>(ctx->req_body.size());
    if (cancel && cancel->IsCancelled()) {
        return Result<jni::HttpResponseData>::Err("Direct HTTP request cancelled by runtime shutdown");
    }
    ::ResetEvent(ctx->op_done_evt);
    if (!::WinHttpSendRequest(raw_req, WINHTTP_NO_ADDITIONAL_HEADERS, 0, body_ptr, body_len, body_len, ctx_val) ||
        !wait_op(WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE)) {
        if (cancel && cancel->IsCancelled()) {
            return Result<jni::HttpResponseData>::Err("Direct HTTP request cancelled by runtime shutdown");
        }
        const DWORD err = ctx->async_error.load(std::memory_order_acquire);
        return Result<jni::HttpResponseData>::Err(
            "Direct WinHTTP request failed (err=" + std::to_string(err != 0 ? err : ::GetLastError()) + "): " + spec.url);
    }
    ::ResetEvent(ctx->op_done_evt);
    if (!::WinHttpReceiveResponse(raw_req, nullptr) ||
        !wait_op(WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE)) {
        if (cancel && cancel->IsCancelled()) {
            return Result<jni::HttpResponseData>::Err("Direct HTTP request cancelled by runtime shutdown");
        }
        const DWORD err = ctx->async_error.load(std::memory_order_acquire);
        return Result<jni::HttpResponseData>::Err(
            "Direct WinHTTP response failed (err=" + std::to_string(err != 0 ? err : ::GetLastError()) + "): " + spec.url);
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
    constexpr std::size_t kReadChunkCap = 64U * 1024U;
    while (out.body.size() < kMaxRespBytes) {
        if (cancel && cancel->IsCancelled()) {
            return Result<jni::HttpResponseData>::Err("Direct HTTP request cancelled by runtime shutdown");
        }
        ::ResetEvent(ctx->op_done_evt);
        if (!::WinHttpQueryDataAvailable(raw_req, nullptr) ||
            !wait_op(WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE)) {
            break;
        }
        const DWORD avail = ctx->bytes_avail.load(std::memory_order_acquire);
        if (avail == 0) break;
        const std::size_t to_read = std::min<std::size_t>({
            static_cast<std::size_t>(avail), kMaxRespBytes - out.body.size(), kReadChunkCap});
        if (ctx->read_chunk.size() < to_read) ctx->read_chunk.resize(to_read);
        ::ResetEvent(ctx->op_done_evt);
        if (!::WinHttpReadData(raw_req, ctx->read_chunk.data(), static_cast<DWORD>(to_read), nullptr) ||
            !wait_op(WINHTTP_CALLBACK_STATUS_READ_COMPLETE)) {
            break;
        }
        const DWORD got = ctx->bytes_read.load(std::memory_order_acquire);
        if (got == 0) break;
        out.body.insert(out.body.end(), ctx->read_chunk.data(), ctx->read_chunk.data() + got);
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
