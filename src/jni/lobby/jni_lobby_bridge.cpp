// SPDX-License-Identifier: Apache-2.0
// Implements L3 FakeJvm UniSDK/Mpay JNI property store and SdkCallback tick-queue handoff.
// Strictly decoupled from host networking; uses constexpr sorted tables for JNI method dispatch.
#include "jni/jvm/fake_jvm_internal.hpp"
#include "jni/lobby/unisdk_props_helper.hpp"
#include "nemc/common/log.hpp"

#include <array>
#include <cstdlib>
#include <string_view>

namespace nemc::jni {

namespace {

enum class LobbyObjAction : std::uint8_t {
    GetPropStr,
    GetSysProp,
    ConstStr,
    AppChannel,
    DeviceId,
    PackageName,
    SdkUid,
    SauthJson,
    SignMd5,
    AimInfo,
};

struct LobbyObjEntry {
    std::string_view name;
    LobbyObjAction action;
    std::string_view literal = {};
};

constexpr std::array<LobbyObjEntry, 24> kLobbyObjTable = {{
    {"GetAuthTypeName",   LobbyObjAction::ConstStr, "guest"},
    {"GetMyPackageName",  LobbyObjAction::PackageName},
    {"getAimInfo",        LobbyObjAction::AimInfo},
    {"getAppChannel",     LobbyObjAction::AppChannel},
    {"getChannel",        LobbyObjAction::AppChannel},
    {"getFirstDeviceId",  LobbyObjAction::DeviceId},
    {"getIMEI",           LobbyObjAction::DeviceId},
    {"getPackageSignMd5", LobbyObjAction::SignMd5},
    {"getPayChannel",     LobbyObjAction::AppChannel},
    {"getProp",           LobbyObjAction::GetSysProp},
    {"getPropStr",        LobbyObjAction::GetPropStr},
    {"getSAuthJson",      LobbyObjAction::SauthJson},
    {"getSauthJson",      LobbyObjAction::SauthJson},
    {"getSdkUID",         LobbyObjAction::SdkUid},
    {"getSdkUid",         LobbyObjAction::SdkUid},
    {"getSdkVersion",     LobbyObjAction::ConstStr, "3.3.1"},
    {"getSignMd5",        LobbyObjAction::SignMd5},
    {"getUDID",           LobbyObjAction::DeviceId},
    {"getUdid",           LobbyObjAction::DeviceId},
    {"getUnisdkProp",     LobbyObjAction::GetPropStr},
    {"getUnisdkVer",      LobbyObjAction::ConstStr, "3.3.1"},
    {"ntGetChannel",      LobbyObjAction::AppChannel},
    {"ntGetPropStr",      LobbyObjAction::GetPropStr},
    {"ntGetSdkUid",       LobbyObjAction::SdkUid},
}};
static_assert(IsSortedDispatchTable(kLobbyObjTable), "kLobbyObjTable must stay sorted");

enum class LobbyPrimAction : std::uint8_t {
    Init,
    Login,
    SetPropStrOr4Arg,
    SetPropStr,
    SetPropInt,
    GetPropInt,
    ExtendFunc,
    HasFeature,
    HasLogin,
    ConstU64,
    SetLoginMeta,
};

struct LobbyPrimEntry {
    std::string_view name;
    LobbyPrimAction action;
    std::uint64_t imm_u64 = 0;
};

constexpr std::array<LobbyPrimEntry, 28> kLobbyPrimTable = {{
    {"doLogin",              LobbyPrimAction::Login},
    {"extendFunc",           LobbyPrimAction::ExtendFunc},
    {"gameLoginSuccess",     LobbyPrimAction::SetLoginMeta},
    {"getPropInt",           LobbyPrimAction::GetPropInt},
    {"guestLogin",           LobbyPrimAction::Login},
    {"hasFeature",           LobbyPrimAction::HasFeature},
    {"hasGuestLogined",      LobbyPrimAction::ConstU64, 1ULL},
    {"hasLogin",             LobbyPrimAction::HasLogin},
    {"isLogin",              LobbyPrimAction::HasLogin},
    {"isOnWifi",             LobbyPrimAction::ConstU64, 1ULL},
    {"isSpecialChannel",     LobbyPrimAction::ConstU64, 0ULL},
    {"ntExtendFunc",         LobbyPrimAction::ExtendFunc},
    {"ntGetPropInt",         LobbyPrimAction::GetPropInt},
    {"ntHasLogin",           LobbyPrimAction::HasLogin},
    {"ntInit",               LobbyPrimAction::Init},
    {"ntLogin",              LobbyPrimAction::Login},
    {"ntSetPropInt",         LobbyPrimAction::SetPropInt},
    {"ntSetPropStr",         LobbyPrimAction::SetPropStr},
    {"setLoginInformation",  LobbyPrimAction::SetLoginMeta},
    {"setLoginUid",          LobbyPrimAction::SetLoginMeta},
    {"setPropInt",           LobbyPrimAction::SetPropInt},
    {"setPropStr",           LobbyPrimAction::SetPropStr},
    {"setSdkUid",            LobbyPrimAction::SetLoginMeta},
    {"setUnisdkProp",        LobbyPrimAction::SetPropStrOr4Arg},
    {"setUnisdkUserInfo",    LobbyPrimAction::SetLoginMeta},
    {"shouldShowUnisdkUser", LobbyPrimAction::ConstU64, 1ULL},
    {"unisdkInit",           LobbyPrimAction::Init},
    {"unisdkLogin",          LobbyPrimAction::Login},
}};
static_assert(IsSortedDispatchTable(kLobbyPrimTable), "kLobbyPrimTable must stay sorted");

} // namespace

void FakeJvm::SetLauncherBridge(ILauncherBridge* bridge) noexcept {
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->launcher_bridge = bridge;
}

void FakeJvm::SetLobbyNativeCallbacks(const LobbyNativeCallbacks& cbs) {
    {
        std::lock_guard<std::mutex> lock(impl_->mu);
        impl_->lobby_cbs = cbs;
    }
    if (cbs.network_monitor_update_status != 0 &&
        FindRegisteredNative("com/mojang/minecraftpe/NetworkMonitor", "nativeUpdateNetworkStatus") == 0) {
        RecordNativeMethod("com/mojang/minecraftpe/NetworkMonitor", "nativeUpdateNetworkStatus",
                           "(ZZZ)V", cbs.network_monitor_update_status);
    }
}

void FakeJvm::ApplyLobbySession(const LobbySdkSession& session) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->ApplyLobbySessionLocked(session);
}

LobbyJniStats FakeJvm::GetLobbyStats() const noexcept {
    std::lock_guard<std::mutex> lock(impl_->mu);
    return impl_->lobby_stats;
}

std::string FakeJvm::GetUnisdkProp(std::string_view key) const {
    std::lock_guard<std::mutex> lock(impl_->mu);
    const std::string norm = detail::NormalizeUnisdkPropKey(key);
    if (auto it = impl_->unisdk_props.find(norm); it != impl_->unisdk_props.end()) {
        return it->second;
    }
    return {};
}

void FakeJvm::Impl::InitDefaultUnisdkPropsLocked() {
    detail::PopulateDefaultUnisdkProps(unisdk_props, cfg.device_profile, cfg.window_width, cfg.window_height);
}

void FakeJvm::Impl::EnqueueSdkCallbackLocked(const char* label,
                                             GuestAddr fn_ptr,
                                             std::string_view tag,
                                             std::int32_t code,
                                             std::string_view extra) {
    if (fn_ptr == 0) return;
    const std::uint64_t sdk_cls = FindOrCreateClassLocked("com/mojang/minecraftpe/SdkCallback");
    const std::uint64_t jtag = CreateStringLocked(std::string(tag));
    const std::uint64_t jextra = CreateStringLocked(std::string(extra));
    PushTickActionLocked(GuestTickAction{
        .label = label,
        .fn_ptr = fn_ptr,
        .x0 = jni_env_ptr,
        .x1 = sdk_cls,
        .x2 = jtag,
        .x3 = static_cast<std::uint64_t>(static_cast<std::int64_t>(code)),
        .x4 = jextra,
    });
    ++lobby_stats.callbacks_enqueued;
}

void FakeJvm::Impl::ApplyLobbySessionLocked(const LobbySdkSession& s) {
    auto setp = [&](std::string_view k, std::string v) {
        unisdk_props[detail::NormalizeUnisdkPropKey(k)] = std::move(v);
    };
    const auto& dp = cfg.device_profile;
    const std::string eff_dev = s.device_id.empty() ? dp.device_id : s.device_id;
    const std::string eff_uin = !s.sdkuid.empty() ? s.sdkuid : s.entity_id;
    const std::string eff_uid = !s.entity_id.empty() ? s.entity_id : eff_uin;
    const std::string ch = dp.app_channel.empty() ? "netease" : dp.app_channel;

    setp("DEVICE_ID", eff_dev);
    setp("UDID", eff_dev);
    setp("UNISDK_DEVICE_ID", eff_dev);
    if (!s.urs_device_id.empty()) setp("URS_DEVICE_ID", s.urs_device_id);
    if (!eff_uin.empty()) {
        setp("UIN", eff_uin);
        setp("SDKUID", eff_uin);
        setp("WEB_UID", eff_uin);
        setp("FULL_UIN", eff_uin + "@ad." + ch + ".win.163.com");
    }
    if (!eff_uid.empty()) setp("USERINFO_UID", eff_uid);
    if (!s.aid.empty()) setp("USERINFO_AID", s.aid);
    setp("USR_NAME", "DevPlayer");
    if (!s.mpay_token.empty()) {
        setp("SESSION", s.mpay_token);
        setp("WEB_SESSION", s.mpay_token);
        setp("UNISDK_JF_ACCESS_TOKEN", s.mpay_token);
        setp("UNISDK_JF_GAS_TOKEN", s.mpay_token);
    }
    if (!s.unisdk_login_json.empty()) setp("UNISDK_LOGIN_JSON", s.unisdk_login_json);
    setp("SAUTH_JSON", detail::BuildRawSauthJson(ch, eff_uid, eff_uin, s.mpay_token, eff_dev, dp.uuid_v4));
    setp("SAUTH_STR", detail::BuildSauthQueryStr(ch, eff_uin, s.mpay_token, eff_dev, dp.uuid_v4));
    if (!s.sead.empty()) setp("SEAD", s.sead);
    setp("UNISDK_GUEST_LOGIN_STATE", "1");
    setp("UNISDK_HAS_LOCAL_GUEST_ACCOUNT", "1");
    setp("LOGIN_TYPE", "2");
    setp("REAL_NAME_VERIFIED", "2");
    setp("VERIFY_TYPE", "0");
    setp("EB", "0");
    if (s.login_succeeded) {
        setp("LOGIN_STAT", "1");
        lobby_session_ready = true;
        lobby_stats.login_completed = true;
        // Mark WiFi active (isEthernet=0, isWifi=1, isOther=0) only for validated proxy
        // sessions so PrePlayWorld::get_network_enable() passes while offline stays Fail-Closed.
        if (lobby_cbs.network_monitor_update_status != 0) {
            const std::uint64_t nm_cls = FindOrCreateClassLocked("com/mojang/minecraftpe/NetworkMonitor");
            PushTickActionLocked(GuestTickAction{
                .label = "NetworkMonitor.nativeUpdateNetworkStatus(wifi)",
                .fn_ptr = lobby_cbs.network_monitor_update_status,
                .x0 = jni_env_ptr,
                .x1 = nm_cls,
                .x2 = 0ULL,
                .x3 = 1ULL,
                .x4 = 0ULL,
            });
            ++lobby_stats.callbacks_enqueued;
        }
        // Fire only nativeFinishInit on Engine Ready; defer nativeLoginDone until LoginStateMachine
        // reaches ShowLoginView/GuestLogin (Stages 10-12) so Stage 2 (ReqServerlistStage) runs first.
        EnqueueSdkCallbackLocked("SdkCallback.nativeFinishInit", lobby_cbs.sdk_finish_init,
                                 "OnFinishInit", 0, "");
    }
}

void FakeJvm::Impl::TryTriggerDeferredLoginDoneLocked() {
    if (!lobby_session_ready || login_done_dispatched) return;
    login_done_dispatched = true;
    if (lobby_cbs.sdk_protocol_finish != 0) {
        const std::uint64_t sdk_cls = FindOrCreateClassLocked("com/mojang/minecraftpe/SdkCallback");
        PushTickActionLocked(GuestTickAction{
            .label = "SdkCallback.nativeProtocolFinish(1)",
            .fn_ptr = lobby_cbs.sdk_protocol_finish,
            .x0 = jni_env_ptr,
            .x1 = sdk_cls,
            .x2 = 1ULL,
        });
        ++lobby_stats.callbacks_enqueued;
    }
    EnqueueSdkCallbackLocked("SdkCallback.nativeLoginDone", lobby_cbs.sdk_login_done,
                             "OnLoginDone", 0, "");
}

bool FakeJvm::Impl::TryHandleLobbyObjectCallLocked(const JniMemberRecord& m,
                                                   const thunk::GuestCpuState& st,
                                                   JniCallStyle style,
                                                   std::size_t first_reg,
                                                   const std::string& ret_cls,
                                                   std::uint64_t& out_obj) {
    if (ret_cls != "java/lang/String") return false;
    const auto* entry = FindDispatchEntry(kLobbyObjTable, m.name);
    if (!entry) return false;

    switch (entry->action) {
        case LobbyObjAction::GetPropStr: {
            const auto args = ReadJniArgsLocked(st, style, first_reg, 2);
            const std::string key = detail::NormalizeUnisdkPropKey(ExtractFirstStringArgLocked(args[0]));
            ++lobby_stats.prop_reads;
            std::string val;
            if (auto it = unisdk_props.find(key); it != unisdk_props.end()) val = it->second;
            else if (args.size() > 1) val = ExtractFirstStringArgLocked(args[1]);
            out_obj = CreateStringLocked(val);
            return true;
        }
        case LobbyObjAction::GetSysProp: {
            const auto args = ReadJniArgsLocked(st, style, first_reg, 1);
            out_obj = CreateStringLocked(cfg.device_profile.LookupSystemProperty(ExtractFirstStringArgLocked(args[0])));
            return true;
        }
        case LobbyObjAction::ConstStr:    out_obj = CreateStringLocked(std::string(entry->literal)); return true;
        case LobbyObjAction::AppChannel:  out_obj = CreateStringLocked(cfg.device_profile.app_channel); return true;
        case LobbyObjAction::DeviceId:    out_obj = CreateStringLocked(cfg.device_profile.device_id); return true;
        case LobbyObjAction::PackageName: out_obj = CreateStringLocked(cfg.device_profile.package_name); return true;
        case LobbyObjAction::SdkUid: {
            std::string uid = unisdk_props["SDKUID"];
            if (uid.empty()) uid = unisdk_props["UIN"];
            out_obj = CreateStringLocked(uid);
            return true;
        }
        case LobbyObjAction::SauthJson:   out_obj = CreateStringLocked(unisdk_props["SAUTH_JSON"]); return true;
        case LobbyObjAction::SignMd5:     out_obj = CreateStringLocked(cfg.device_profile.mpay_device_key_hex32); return true;
        case LobbyObjAction::AimInfo:     out_obj = CreateStringLocked(unisdk_props["JF_AIM_INFO"]); return true;
    }
    return false;
}

bool FakeJvm::Impl::TryHandleLobbyPrimCallLocked(const JniMemberRecord& m,
                                                 thunk::GuestCpuState& st,
                                                 JniCallStyle style,
                                                 std::size_t first_reg,
                                                 PendingLobbyAction& out_action) {
    const auto* entry = FindDispatchEntry(kLobbyPrimTable, m.name);
    if (!entry) return false;

    switch (entry->action) {
        case LobbyPrimAction::Init:
            ++lobby_stats.unisdk_init_calls;
            EnqueueSdkCallbackLocked("SdkCallback.nativeFinishInit", lobby_cbs.sdk_finish_init,
                                     "OnFinishInit", 0, "");
            st.x[0] = 1;
            return true;
        case LobbyPrimAction::Login:
            ++lobby_stats.unisdk_login_calls;
            if (lobby_session_ready || lobby_stats.login_completed) {
                TryTriggerDeferredLoginDoneLocked();
            } else if (launcher_bridge != nullptr) {
                out_action.kind = PendingLobbyAction::Kind::Login;
                out_action.bridge = launcher_bridge;
            }
            st.x[0] = 1;
            return true;
        case LobbyPrimAction::SetPropStrOr4Arg:
            if (m.sig.find("Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;I") != std::string::npos) {
                // Exact DEX signature: (sdkUid, aid, access_token, hostid)V
                const auto args = ReadJniArgsLocked(st, style, first_reg, 4);
                const std::string suid = ExtractFirstStringArgLocked(args[0]);
                const std::string aid = ExtractFirstStringArgLocked(args[1]);
                const std::string tok = ExtractFirstStringArgLocked(args[2]);
                if (!suid.empty()) {
                    unisdk_props["UIN"] = suid;
                    unisdk_props["SDKUID"] = suid;
                }
                if (!aid.empty()) unisdk_props["USERINFO_AID"] = aid;
                if (!tok.empty()) unisdk_props["SESSION"] = tok;
                unisdk_props["USERINFO_HOSTID"] = std::to_string(static_cast<std::int32_t>(args[3]));
                ++lobby_stats.prop_writes;
                st.x[0] = 0;
                return true;
            }
            [[fallthrough]];
        case LobbyPrimAction::SetPropStr: {
            const auto args = ReadJniArgsLocked(st, style, first_reg, 2);
            const std::string key = detail::NormalizeUnisdkPropKey(ExtractFirstStringArgLocked(args[0]));
            const std::string val = ExtractFirstStringArgLocked(args[1]);
            if (!key.empty()) {
                unisdk_props[key] = val;
                ++lobby_stats.prop_writes;
            }
            st.x[0] = 0;
            return true;
        }
        case LobbyPrimAction::SetPropInt: {
            const auto args = ReadJniArgsLocked(st, style, first_reg, 2);
            const std::string key = detail::NormalizeUnisdkPropKey(ExtractFirstStringArgLocked(args[0]));
            if (!key.empty()) {
                unisdk_props[key] = std::to_string(static_cast<std::int64_t>(args[1]));
                ++lobby_stats.prop_writes;
            }
            st.x[0] = 0;
            return true;
        }
        case LobbyPrimAction::GetPropInt: {
            const auto args = ReadJniArgsLocked(st, style, first_reg, 2);
            const std::string key = detail::NormalizeUnisdkPropKey(ExtractFirstStringArgLocked(args[0]));
            ++lobby_stats.prop_reads;
            if (auto it = unisdk_props.find(key); it != unisdk_props.end() && !it->second.empty()) {
                st.x[0] = static_cast<std::uint64_t>(std::strtoll(it->second.c_str(), nullptr, 10));
            } else {
                st.x[0] = args[1];
            }
            return true;
        }
        case LobbyPrimAction::ExtendFunc: {
            const auto args = ReadJniArgsLocked(st, style, first_reg, 1);
            ++lobby_stats.extend_func_calls;
            if (launcher_bridge != nullptr) {
                out_action.kind = PendingLobbyAction::Kind::ExtendFunc;
                out_action.bridge = launcher_bridge;
                out_action.payload = ExtractFirstStringArgLocked(args[0]);
            }
            st.x[0] = 0;
            return true;
        }
        case LobbyPrimAction::HasFeature: {
            const auto args = ReadJniArgsLocked(st, style, first_reg, 1);
            st.x[0] = detail::IsSupportedUnisdkFeature(ExtractFirstStringArgLocked(args[0])) ? 1ULL : 0ULL;
            return true;
        }
        case LobbyPrimAction::HasLogin:
            st.x[0] = lobby_stats.login_completed ? 1ULL : 0ULL;
            return true;
        case LobbyPrimAction::ConstU64:
            st.x[0] = entry->imm_u64;
            return true;
        case LobbyPrimAction::SetLoginMeta: {
            const auto args = ReadJniArgsLocked(st, style, first_reg, 1);
            const std::string val = ExtractFirstStringArgLocked(args[0]);
            if (!val.empty() && m.name == "setLoginUid") unisdk_props["USERINFO_UID"] = val;
            if (!val.empty() && m.name == "setSdkUid") unisdk_props["SDKUID"] = val;
            st.x[0] = 0;
            return true;
        }
    }
    return false;
}

void FakeJvm::Impl::ExecutePendingLobbyAction(const PendingLobbyAction& act) {
    if (!act.bridge) return;
    if (act.kind == PendingLobbyAction::Kind::Login) {
        const bool is_direct = (act.bridge->Name() == "direct");
        auto res = act.bridge->PerformGuestLogin();
        std::lock_guard<std::mutex> lock(mu);
        if (res) {
            ApplyLobbySessionLocked(res.value());
            TryTriggerDeferredLoginDoneLocked();
        } else {
            log::Warn("LobbyBridge", std::string(is_direct ? "unisdkLogin() in direct mode: " : "PerformGuestLogin failed: ") + res.error());
            EnqueueSdkCallbackLocked(is_direct ? "SdkCallback.nativeLoginDone(direct-no-art)" : "SdkCallback.nativeLoginDone(err)",
                                     lobby_cbs.sdk_login_done, "OnLoginDone", -1, res.error());
        }
    } else if (act.kind == PendingLobbyAction::Kind::ExtendFunc) {
        const std::string resp = act.bridge->HandleExtendFunc(act.payload);
        std::lock_guard<std::mutex> lock(mu);
        if (lobby_cbs.sdk_extend_func_call != 0) {
            const std::uint64_t sdk_cls = FindOrCreateClassLocked("com/mojang/minecraftpe/SdkCallback");
            const std::uint64_t jresp = CreateStringLocked(resp);
            PushTickActionLocked(GuestTickAction{
                .label = "SdkCallback.nativeExtendFuncCall",
                .fn_ptr = lobby_cbs.sdk_extend_func_call,
                .x0 = jni_env_ptr,
                .x1 = sdk_cls,
                .x2 = jresp,
            });
            ++lobby_stats.callbacks_enqueued;
        }
    }
}

} // namespace nemc::jni
