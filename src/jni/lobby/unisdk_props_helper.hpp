// SPDX-License-Identifier: Apache-2.0
// Private L3 UniSDK ConstProp key-aliasing and SAUTH_JSON/SAUTH_STR formatting helpers.
// Matches Android DEX SdkBase key normalization with zero host network dependencies.
#pragma once

#include "nemc/common/device_profile.hpp"
#include "nemc/common/json_mini.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>

namespace nemc::jni::detail {

inline constexpr const char* kLocalAimJson =
    "{\"aim\":\"127.0.0.1\",\"country\":\"CN\",\"code\":200,\"tz\":\"+0800\","
    "\"tzid\":\"Asia/Shanghai\",\"operator\":\"\",\"celluar_ip\":\"\","
    "\"is_vpn_enabled\":false,\"ipv4\":\"127.0.0.1\",\"iso_code\":\"CN\",\"code_2\":\"CN\"}";

// Mirrors UniSDK SdkBase.b(String) canonical property key normalization.
inline std::string NormalizeUnisdkPropKey(std::string_view raw) {
    if (raw == "UID") return "UIN";
    if (raw == "FULL_UID") return "FULL_UIN";
    if (raw == "CURRENCY") return "currency";
    if (raw == "RATE") return "rate";
    if (raw == "APP_DATA") return "app_data";
    if (raw == "USERINFO_REGION_ID") return "region_id";
    if (raw == "USERINFO_REGION_NAME") return "region_name";
    if (raw == "JF_CLIENT_KEY") return "JF_LOG_KEY";
    if (raw == "X_LBS_TOKEN") return "X-LBS-TOKEN";
    if (raw == "MODE_HAS_CC_RECORD") return "FEATURE_HAS_CCRECORD";
    if (raw.rfind("MODE_", 0) == 0) return "FEATURE_" + std::string(raw.substr(5));
    if (raw.rfind("NT_", 0) == 0) return std::string(raw.substr(3));
    return std::string(raw);
}

inline bool IsSupportedUnisdkFeature(std::string_view raw_feature) noexcept {
    const std::string key = NormalizeUnisdkPropKey(raw_feature);
    return key == "FEATURE_HAS_MANAGER" || key == "FEATURE_HAS_GUEST" ||
           key == "FEATURE_HAS_GUEST_BIND" || key == "FEATURE_EXIT_VIEW" ||
           key == "FEATURE_HAS_SHARE" || key == "FEATURE_HAS_FRIEND" ||
           key == "FEATURE_HAS_CONVERSATION" || key == "FEATURE_HAS_VERIFYMOBILE" ||
           key == "FEATURE_HAS_LOGOUT";
}

inline std::string BuildRawSauthJson(std::string_view channel,
                                     std::string_view uid,
                                     std::string_view sdkuid,
                                     std::string_view token,
                                     std::string_view device_id,
                                     std::string_view login_sn) {
    const std::string ch = JsonEscapeString(channel.empty() ? "netease" : channel);
    const std::string u = JsonEscapeString(uid);
    const std::string su = JsonEscapeString(sdkuid.empty() ? uid : sdkuid);
    const std::string tok = JsonEscapeString(token);
    const std::string dev = JsonEscapeString(device_id);
    const std::string sn = JsonEscapeString(login_sn);
    return "{\"gameid\":\"x19\",\"app_channel\":\"" + ch + "\",\"login_channel\":\"" + ch +
           "\",\"platform\":\"ad\",\"uid\":\"" + u + "\",\"sdkuid\":\"" + su +
           "\",\"sessionid\":\"" + tok + "\",\"udid\":\"" + dev + "\",\"deviceid\":\"" + dev +
           "\",\"sdk_version\":\"3.3.1\",\"is_unisdk_guest\":1,\"ip\":\"127.0.0.1\""
           ",\"source_app_channel\":\"\",\"source_platform\":\"\",\"client_login_sn\":\"" + sn +
           "\",\"aim_info\":\"" + JsonEscapeString(kLocalAimJson) + "\"}";
}

inline std::string BuildSauthQueryStr(std::string_view channel,
                                      std::string_view uin,
                                      std::string_view token,
                                      std::string_view device_id,
                                      std::string_view login_sn) {
    const std::string ch(channel.empty() ? "netease" : channel);
    const std::string full_user = std::string(uin) + "@ad." + ch + ".win.163.com";
    return "gameid=x19&login_channel=" + ch + "&app_channel=" + ch +
           "&platform=ad&username=" + full_user + "&udid=" + std::string(device_id) +
           "&sessionid=" + std::string(token) + "&sdk_version=3.3.1&ip=127.0.0.1"
           "&is_unisdk_guest=1&client_login_sn=" + std::string(login_sn) +
           "&source_app_channel=&source_platform=";
}

inline void PopulateDefaultUnisdkProps(std::unordered_map<std::string, std::string>& props,
                                       const DeviceProfile& dp,
                                       std::uint32_t win_w,
                                       std::uint32_t win_h) {
    auto setp = [&](std::string_view k, std::string v) {
        props[NormalizeUnisdkPropKey(k)] = std::move(v);
    };
    setp("JF_GAMEID", "x19");
    setp("APP_CHANNEL", dp.app_channel);
    setp("LOGIN_CHANNEL", dp.app_channel);
    setp("UDID", dp.device_id);
    setp("DEVICE_ID", dp.device_id);
    setp("UNISDK_DEVICE_ID", dp.device_id);
    setp("URS_DEVICE_ID", dp.urs_device_id);
    setp("LOCAL_IP", "127.0.0.1");
    setp("CURRENCY", "CNY");
    setp("UNISDK_GUEST_LOGIN_STATE", "1");
    setp("UNISDK_HAS_LOCAL_GUEST_ACCOUNT", "1");
    setp("LOGIN_TYPE", "2");
    setp("LOGIN_STAT", "0");
    setp("REAL_NAME_VERIFIED", "2");
    setp("VERIFY_TYPE", "0");
    setp("EB", "0");
    setp("UNISDK_JF_GAS3", "1");
    setp("WELCOME_WINDOW_TYPE", "1");
    setp("NT_COMPACT_URL_TYPE", "1");
    setp("FIRST_LOGIN_REGION", "CN");
    setp("ENGINE_VERSION", "3.11.0");
    setp("CLIENT_LOGIN_SN", dp.uuid_v4);
    setp("JF_AIM_INFO", kLocalAimJson);
    setp("JF_AIM_INFO_2", kLocalAimJson);
    setp("SDC_LOG_OS_NAME", "android");
    setp("SDC_LOG_OS_VER", dp.os_release);
    setp("SDC_LOG_UDID", dp.device_id);
    setp("SDC_LOG_APP_CHANNEL", dp.app_channel);
    setp("SDC_LOG_CPU_CORE", std::to_string(dp.cpu_cores));
    setp("SDC_LOG_DEVICE_WIDTH", std::to_string(win_w));
    setp("SDC_LOG_DEVICE_HEIGHT", std::to_string(win_h));
    setp("SAUTH_JSON", BuildRawSauthJson(dp.app_channel, "", "", "", dp.device_id, dp.uuid_v4));
}

} // namespace nemc::jni::detail
