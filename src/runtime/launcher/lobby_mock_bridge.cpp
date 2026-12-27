// SPDX-License-Identifier: Apache-2.0
// Implements Direct WinHTTP passthrough, local mock-proxy guest login, and /ca.crt discovery.
// Strictly enforces 3-mode network boundaries with zero third-party proxy coupling.
#include "nemc/runtime/lobby_mock_bridge.hpp"
#include "nemc/common/atomic_file.hpp"
#include "nemc/common/json_mini.hpp"
#include "nemc/common/log.hpp"
#include "runtime/launcher/direct_http_client.hpp"
#include "runtime/launcher/local_http_client.hpp"

#include <cctype>
#include <string>
#include <string_view>

namespace nemc::runtime {

namespace {

// Extracts a JSON string or primitive value for `"key": ...` (handles escaped quotes).
std::string ExtractJsonField(std::string_view json, std::string_view key) {
    const std::string pattern = "\"" + std::string(key) + "\"";
    std::size_t pos = 0;
    while ((pos = json.find(pattern, pos)) != std::string_view::npos) {
        pos += pattern.size();
        while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos]))) ++pos;
        if (pos >= json.size() || json[pos] != ':') continue;
        ++pos;
        while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos]))) ++pos;
        if (pos >= json.size()) return {};
        if (json[pos] == '"') {
            ++pos;
            std::string val;
            while (pos < json.size()) {
                const char c = json[pos++];
                if (c == '\\' && pos < json.size()) {
                    const char esc = json[pos++];
                    if (esc == 'n') val.push_back('\n');
                    else if (esc == 'r') val.push_back('\r');
                    else if (esc == 't') val.push_back('\t');
                    else val.push_back(esc);
                    continue;
                }
                if (c == '"') break;
                val.push_back(c);
            }
            return val;
        }
        // Numeric / boolean literal
        std::size_t end = pos;
        while (end < json.size() && json[end] != ',' && json[end] != '}' &&
               json[end] != ']' && !std::isspace(static_cast<unsigned char>(json[end]))) {
            ++end;
        }
        return std::string(json.substr(pos, end - pos));
    }
    return {};
}

std::string RedactToken(std::string_view tok) {
    if (tok.size() <= 8U) return "<redacted>";
    return std::string(tok.substr(0, 4)) + "..." + std::string(tok.substr(tok.size() - 4));
}

} // namespace

Result<std::filesystem::path> TryFetchLocalMockCaCert(const MockProxyConfig& cfg,
                                                      const std::filesystem::path& dest_path,
                                                      std::uint32_t timeout_ms) {
    auto guarded = GuardMockEndpoint(cfg);
    if (!guarded) {
        log::Warn("LobbyMock", "Skipped /ca.crt auto-discovery: " + guarded.error());
        return Result<std::filesystem::path>::Err(guarded.error());
    }
    if (dest_path.empty()) {
        return Result<std::filesystem::path>::Err("Destination path for mock CA cert is empty");
    }
    const MockProxyConfig& proxy = guarded.value();
    jni::HttpRequestSpec spec{};
    spec.method = "GET";
    spec.url = proxy.BaseUrl() + "/ca.crt";
    auto res = detail::ExecuteProxiedHttpRequest(proxy, spec, timeout_ms > 0 ? timeout_ms : 5000U);
    if (!res) {
        log::Warn("Proxy", "Could not fetch public /ca.crt from " + proxy.BaseUrl() +
                               " (" + res.error() + "); HTTPS proxy calls may fail unless --ca-cert is provided");
        return Result<std::filesystem::path>::Err(res.error());
    }
    if (res.value().status_code != 200 || res.value().body.empty() || res.value().body.size() > 1024U * 1024U) {
        const std::string msg = "Mock proxy /ca.crt returned HTTP " + std::to_string(res.value().status_code) +
                                " (size=" + std::to_string(res.value().body.size()) + ")";
        log::Warn("Proxy", msg + "; pass --ca-cert if HTTPS verification is needed");
        return Result<std::filesystem::path>::Err(msg);
    }
    const std::string pem(reinterpret_cast<const char*>(res.value().body.data()), res.value().body.size());
    if (pem.find("-----BEGIN CERTIFICATE-----") == std::string::npos ||
        pem.find("PRIVATE KEY") != std::string::npos) {
        const std::string msg = "Rejected /ca.crt response from " + proxy.BaseUrl() +
                                " (must contain public PEM certificate without private key)";
        log::Warn("LobbyMock", msg);
        return Result<std::filesystem::path>::Err(msg);
    }
    if (auto wr = AtomicWriteFile(dest_path, pem); !wr) {
        log::Warn("LobbyMock", "Failed to save fetched /ca.crt to " + HostPathToUtf8(dest_path) + ": " + wr.error());
        return Result<std::filesystem::path>::Err(wr.error());
    }
    log::Info("LobbyMock", "Auto-discovered public mock CA certificate from " + proxy.BaseUrl() +
                               "/ca.crt -> " + HostPathToUtf8(dest_path));
    return Result<std::filesystem::path>::Ok(dest_path);
}

LobbyMockBridge::LobbyMockBridge(MockProxyConfig proxy_cfg,
                                 DeviceProfile profile,
                                 jni::FakeJvm* jvm,
                                 std::uint32_t timeout_ms)
    : LobbyMockBridge(LaunchMode::Proxy, std::move(proxy_cfg), std::move(profile), jvm, timeout_ms) {}

LobbyMockBridge::LobbyMockBridge(LaunchMode mode,
                                 MockProxyConfig proxy_cfg,
                                 DeviceProfile profile,
                                 jni::FakeJvm* jvm,
                                 std::uint32_t timeout_ms)
    : mode_(mode),
      proxy_cfg_(std::move(proxy_cfg)),
      profile_(std::move(profile)),
      jvm_(jvm),
      timeout_ms_(timeout_ms > 0 ? timeout_ms : 15000U),
      cancel_(std::make_shared<detail::HttpCancelState>()) {}

LobbyMockBridge::~LobbyMockBridge() {
    RequestShutdown();
}

void LobbyMockBridge::RequestShutdown() noexcept {
    if (cancel_) cancel_->CancelAll();
}

std::unique_ptr<LobbyMockBridge> LobbyMockBridge::CreateDirect(DeviceProfile profile,
                                                               jni::FakeJvm* jvm,
                                                               std::uint32_t timeout_ms) {
    return std::make_unique<LobbyMockBridge>(
        LaunchMode::Direct, MockProxyConfig{}, std::move(profile), jvm, timeout_ms);
}

std::string LobbyMockBridge::Name() const {
    if (mode_ == LaunchMode::Direct) return "direct";
    if (mode_ == LaunchMode::SkipLobby) return "skip-lobby:offline";
    return "proxy:" + proxy_cfg_.HostPort();
}

void LobbyMockBridge::OnGameCoreReady() {
    if (mode_ == LaunchMode::Direct) {
        if (jvm_) {
            const GuestAddr nm_fn = jvm_->FindRegisteredNative(
                "com/mojang/minecraftpe/NetworkMonitor", "nativeUpdateNetworkStatus");
            if (nm_fn != 0) {
                const std::uint64_t nm_cls = jvm_->FindOrCreateClass("com/mojang/minecraftpe/NetworkMonitor");
                jvm_->EnqueueTickAction(jni::GuestTickAction{
                    .label = "NetworkMonitor.nativeUpdateNetworkStatus(wifi)",
                    .fn_ptr = nm_fn,
                    .x0 = jvm_->jni_env_ptr(),
                    .x1 = nm_cls,
                    .x2 = 0ULL,
                    .x3 = 1ULL,
                    .x4 = 0ULL,
                });
                log::Info("Direct", "Enqueued NetworkMonitor.nativeUpdateNetworkStatus(0, 1, 0) on Engine Ready");
            }
        }
        return;
    }
    if (mode_ != LaunchMode::Proxy) return;
    auto res = PerformGuestLogin();
    if (!res) {
        log::Warn("LobbyMock", "Local mock-proxy handshake skipped/failed (" +
                                   proxy_cfg_.BaseUrl() + "): " + res.error());
        return;
    }
    if (jvm_) {
        jvm_->ApplyLobbySession(res.value());
    }
    log::Info("LobbyMock", "Guest mock session ready via " + proxy_cfg_.BaseUrl() +
                               " (entity_id=" + res.value().entity_id +
                               ", sdkuid=" + res.value().sdkuid +
                               ", token=" + RedactToken(res.value().mpay_token) + ")");
}

Result<jni::LobbySdkSession> LobbyMockBridge::PerformGuestLogin() {
    if (mode_ != LaunchMode::Proxy) {
        if (mode_ == LaunchMode::Direct) {
            return Result<jni::LobbySdkSession>::Err(
                "Official Android mpay/UniSDK Java login UI is unavailable without an Android ART runtime; "
                "use --skip-lobby/--world for local play or --proxy with a local mock proxy");
        }
        return Result<jni::LobbySdkSession>::Err(
            "Guest login is unavailable in offline skip-lobby mode");
    }
    auto guarded = GuardMockEndpoint(proxy_cfg_);
    if (!guarded) return Result<jni::LobbySdkSession>::Err(guarded.error());
    const MockProxyConfig& proxy = guarded.value();

    jni::LobbySdkSession sess{};
    sess.device_id = profile_.device_id;
    sess.urs_device_id = profile_.urs_device_id;
    sess.mpay_device_key = profile_.mpay_device_key_hex32;

    // Step 1: Discover local serverlist routes via RFC 7230 forward proxy (non-fatal).
    if (auto sl = detail::SendProxiedHttpRequest(
            proxy, "GET", "g79.update.netease.com", "/serverlist/adr_release.0.17.json",
            {}, "application/json", timeout_ms_, cancel_); sl && sl.value().status_code == 200) {
        sess.core_server_url = ExtractJsonField(sl.value().body, "CoreServerUrl");
        sess.web_server_url = ExtractJsonField(sl.value().body, "WebServerUrl");
        sess.api_gateway_url = ExtractJsonField(sl.value().body, "ApiGatewayUrl");
        sess.cdn_url = ExtractJsonField(sl.value().body, "CdnUrl");
    }

    // Step 2: Query mpay guest config (non-fatal).
    (void)detail::SendProxiedHttpRequest(
        proxy, "GET", "service.mkey.163.com", "/mpay/games/x19/config",
        {}, "application/json", timeout_ms_, cancel_);

    // Step 3: Bind deterministic sandbox device to local mock proxy.
    const std::string dev_body =
        "{\"device_id\":\"" + JsonEscapeString(profile_.device_id) +
        "\",\"udid\":\"" + JsonEscapeString(profile_.device_id) +
        "\",\"model\":\"" + JsonEscapeString(profile_.model) +
        "\",\"brand\":\"" + JsonEscapeString(profile_.brand) +
        "\",\"os_ver\":\"" + JsonEscapeString(profile_.os_release) + "\"}";
    auto dev_res = detail::SendProxiedHttpRequest(
        proxy, "POST", "service.mkey.163.com", "/mpay/games/x19/devices",
        dev_body, "application/json", timeout_ms_, cancel_);
    if (!dev_res) {
        return Result<jni::LobbySdkSession>::Err(dev_res.error());
    }
    if (dev_res.value().status_code < 200 || dev_res.value().status_code >= 300) {
        return Result<jni::LobbySdkSession>::Err(
            "Mock proxy /mpay/games/x19/devices returned HTTP " +
            std::to_string(dev_res.value().status_code));
    }
    if (const auto id = ExtractJsonField(dev_res.value().body, "id"); !id.empty()) {
        sess.device_id = id;
    }
    if (const auto key = ExtractJsonField(dev_res.value().body, "key"); key.size() == 32U) {
        sess.mpay_device_key = key;
    }
    if (const auto urs = ExtractJsonField(dev_res.value().body, "urs_device_id"); !urs.empty()) {
        sess.urs_device_id = urs;
    }

    // Step 4: Create/resume local mock guest user bound to device_id.
    const std::string user_path = "/mpay/games/x19/devices/" + sess.device_id + "/users";
    auto usr_res = detail::SendProxiedHttpRequest(
        proxy, "POST", "service.mkey.163.com", user_path,
        "{\"login_type\":2}", "application/json", timeout_ms_, cancel_);
    if (!usr_res) return Result<jni::LobbySdkSession>::Err(usr_res.error());
    if (usr_res.value().status_code < 200 || usr_res.value().status_code >= 300) {
        return Result<jni::LobbySdkSession>::Err(
            "Mock proxy " + user_path + " returned HTTP " +
            std::to_string(usr_res.value().status_code));
    }
    sess.entity_id = ExtractJsonField(usr_res.value().body, "id");
    sess.mpay_token = ExtractJsonField(usr_res.value().body, "token");

    // Step 5: Exchange guest credentials for UniSDK sauth JSON via mock proxy.
    const std::string sauth_body =
        "{\"platform\":\"ad\",\"app_channel\":\"" + JsonEscapeString(profile_.app_channel) +
        "\",\"device_id\":\"" + JsonEscapeString(sess.device_id) +
        "\",\"uid\":\"" + JsonEscapeString(sess.entity_id) +
        "\",\"sessionid\":\"" + JsonEscapeString(sess.mpay_token) + "\"}";
    auto sauth_res = detail::SendProxiedHttpRequest(
        proxy, "POST", "mgbsdktest.matrix.netease.com", "/x19/sdk/uni_sauth",
        sauth_body, "application/json", timeout_ms_, cancel_);
    if (sauth_res && sauth_res.value().status_code >= 200 && sauth_res.value().status_code < 300) {
        sess.aid = ExtractJsonField(sauth_res.value().body, "aid");
        sess.sdkuid = ExtractJsonField(sauth_res.value().body, "sdkuid");
        sess.unisdk_login_json = ExtractJsonField(sauth_res.value().body, "unisdk_login_json");
    }

    // Step 6: Optional core pre-flight /pe-authentication verification.
    const std::string auth_body =
        "{\"udid\":\"" + JsonEscapeString(sess.device_id) +
        "\",\"device_id\":\"" + JsonEscapeString(sess.device_id) +
        "\",\"sdkuid\":\"" + JsonEscapeString(sess.sdkuid.empty() ? sess.entity_id : sess.sdkuid) +
        "\",\"sauth_json\":\"" + JsonEscapeString(sess.unisdk_login_json) + "\"}";
    if (auto core_res = detail::SendProxiedHttpRequest(
            proxy, "POST", "g79expr1core.nie.netease.com", "/pe-authentication",
            auth_body, "application/json", timeout_ms_, cancel_);
        core_res && core_res.value().status_code >= 200 && core_res.value().status_code < 300) {
        if (const auto eid = ExtractJsonField(core_res.value().body, "entity_id"); !eid.empty()) {
            sess.entity_id = eid;
        }
        if (const auto tok = ExtractJsonField(core_res.value().body, "token"); !tok.empty()) {
            sess.mpay_token = tok;
        }
        if (const auto sead = ExtractJsonField(core_res.value().body, "sead"); !sead.empty()) {
            sess.sead = sead;
        }
        if (const auto ujson = ExtractJsonField(core_res.value().body, "unisdk_login_json"); !ujson.empty()) {
            sess.unisdk_login_json = ujson;
        }
    }

    if (sess.entity_id.empty() && sess.sdkuid.empty()) {
        return Result<jni::LobbySdkSession>::Err(
            "Mock proxy login returned neither entity_id nor sdkuid");
    }
    if (sess.sdkuid.empty()) sess.sdkuid = sess.entity_id;
    if (sess.aid.empty()) sess.aid = sess.entity_id;
    sess.login_succeeded = true;

    {
        std::lock_guard<std::mutex> lk(mu_);
        last_session_ = sess;
    }
    return Result<jni::LobbySdkSession>::Ok(std::move(sess));
}

std::string LobbyMockBridge::HandleExtendFunc(std::string_view req_json) {
    const std::string method_id = ExtractJsonField(req_json, "methodId");
    if (mode_ == LaunchMode::Direct) {
        return "{\"code\":0,\"respCode\":0,\"result\":0,\"methodId\":\"" + JsonEscapeString(method_id) + "\"}";
    }
    jni::LobbySdkSession snap = LastSession();
    return "{\"code\":0,\"respCode\":0,\"result\":0,\"methodId\":\"" + JsonEscapeString(method_id) +
           "\",\"uid\":\"" + JsonEscapeString(snap.entity_id) +
           "\",\"aid\":\"" + JsonEscapeString(snap.aid) +
           "\",\"device_id\":\"" + JsonEscapeString(snap.device_id.empty() ? profile_.device_id : snap.device_id) +
           "\",\"channel\":\"" + JsonEscapeString(profile_.app_channel) +
           "\",\"score\":95,\"score_range\":5}";
}

Result<jni::HttpResponseData> LobbyMockBridge::ExecuteHttpRequest(const jni::HttpRequestSpec& req) {
    if (mode_ == LaunchMode::Direct) {
        return detail::ExecuteDirectOsHttpRequest(req, timeout_ms_, cancel_);
    }
    if (mode_ == LaunchMode::SkipLobby) {
        return Result<jni::HttpResponseData>::Err("HTTP requests are blocked in offline skip-lobby mode");
    }
    return detail::ExecuteProxiedHttpRequest(proxy_cfg_, req, timeout_ms_, cancel_);
}

jni::LobbySdkSession LobbyMockBridge::LastSession() const {
    std::lock_guard<std::mutex> lk(mu_);
    return last_session_;
}

} // namespace nemc::runtime
