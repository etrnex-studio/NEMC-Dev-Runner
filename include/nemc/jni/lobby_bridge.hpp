// SPDX-License-Identifier: Apache-2.0
// L3 decoupled launcher/lobby bridge seam and UniSDK/SdkCallback data contracts.
// Contains zero network dependencies; L4 runtime/launcher supplies the concrete proxy bridge.
#pragma once

#include "nemc/common/types.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace nemc::jni {

struct HttpRequestSpec {
    std::string method = "GET";
    std::string url;
    std::string content_type;
    std::vector<std::pair<std::string, std::string>> headers;
    std::vector<std::uint8_t> body;
};

struct HttpResponseData {
    int status_code = 0;
    std::vector<std::pair<std::string, std::string>> headers;
    std::vector<std::uint8_t> body;
};

struct LobbySdkSession {
    std::string device_id;
    std::string urs_device_id;
    std::string mpay_device_key;
    std::string entity_id;
    std::string mpay_token;
    std::string aid;
    std::string sdkuid;
    std::string unisdk_login_json;
    std::string sead;
    std::string core_server_url;
    std::string web_server_url;
    std::string api_gateway_url;
    std::string cdn_url;
    bool login_succeeded = false;
    std::string error_message;
};

struct LobbyNativeCallbacks {
    GuestAddr sdk_finish_init = 0;
    GuestAddr sdk_login_done = 0;
    GuestAddr sdk_protocol_finish = 0;
    GuestAddr sdk_extend_func_call = 0;
    GuestAddr http_on_request_completed = 0;
    GuestAddr http_on_request_failed = 0;
    GuestAddr http_native_read = 0;
    GuestAddr http_native_write = 0;
    GuestAddr network_monitor_update_status = 0;
};

struct LobbyJniStats {
    std::uint64_t unisdk_init_calls = 0;
    std::uint64_t unisdk_login_calls = 0;
    std::uint64_t prop_reads = 0;
    std::uint64_t prop_writes = 0;
    std::uint64_t extend_func_calls = 0;
    std::uint64_t callbacks_enqueued = 0;
    std::uint64_t http_requests_executed = 0;
    std::uint64_t http_requests_succeeded = 0;
    std::uint64_t http_requests_failed = 0;
    bool login_completed = false;
};

// Phase-2 decoupled seam: allows L4 runtime/launcher to plug in a generic local mock proxy
// bridge without leaking WinHTTP/sockets or third-party mock internals into L3:jni.
class ILauncherBridge {
public:
    virtual ~ILauncherBridge() = default;
    [[nodiscard]] virtual std::string Name() const = 0;
    virtual void OnGameCoreReady() = 0;
    [[nodiscard]] virtual Result<LobbySdkSession> PerformGuestLogin() {
        return Result<LobbySdkSession>::Err("ILauncherBridge::PerformGuestLogin not implemented");
    }
    [[nodiscard]] virtual std::string HandleExtendFunc(std::string_view req_json) {
        (void)req_json;
        return "{\"code\":0}";
    }
    [[nodiscard]] virtual Result<HttpResponseData> ExecuteHttpRequest(const HttpRequestSpec& req) {
        (void)req;
        return Result<HttpResponseData>::Err("ILauncherBridge::ExecuteHttpRequest not implemented");
    }
};

} // namespace nemc::jni
