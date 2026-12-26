// SPDX-License-Identifier: Apache-2.0
// Zero-bloat graceful CCLive and CocosWebView JNI stubs for FakeJvm (private L3 helper).
#pragma once

#include "jni/jvm/fake_jvm_internal.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>
#include <cstdint>
#include <string>
#include <string_view>

namespace nemc::jni {

namespace detail {

inline std::string CompactCocosLogSnippet(std::string_view src) {
    constexpr std::size_t kMaxLen = 160U;
    std::string out;
    out.reserve(std::min(src.size(), kMaxLen));
    for (char c : src) {
        if (out.size() >= kMaxLen) break;
        out.push_back((c == '\r' || c == '\n' || c == '\t') ? ' ' : c);
    }
    return out;
}

} // namespace detail

inline bool FakeJvm::Impl::TryHandleCocosMediaObjectCallLocked(std::string_view cls,
                                                               const JniMemberRecord& m,
                                                               std::string_view ret_cls,
                                                               std::uint64_t& out_obj) {
    if (m.name == "getInstance" &&
        (cls == "com/mojang/minecraftpe/CCLive" || ret_cls == "com/mojang/minecraftpe/CCLive")) {
        if (cocos_cclive_handle == 0) {
            cocos_cclive_handle = CreateObjectLocked("com/mojang/minecraftpe/CCLive");
        }
        out_obj = cocos_cclive_handle;
        return true;
    }
    if ((m.name == "getInstance" || m.name == "createWebView") &&
        (cls == "com/mojang/minecraftpe/CocosWebView" || ret_cls == "com/mojang/minecraftpe/CocosWebView")) {
        if (cocos_webview_handle == 0) {
            cocos_webview_handle = CreateObjectLocked("com/mojang/minecraftpe/CocosWebView");
        }
        out_obj = cocos_webview_handle;
        return true;
    }
    return false;
}

inline bool FakeJvm::Impl::TryHandleCocosMediaPrimCallLocked(std::string_view cls,
                                                             const JniMemberRecord& m,
                                                             thunk::GuestCpuState& st,
                                                             JniCallStyle style,
                                                             std::size_t first_reg) {
    // Graceful CCLive stub: declines video decode and schedules deferred android:error:-1
    // so VideoManager._on_video_end() restores BGM focus and executes _end_callback.
    if (cls == "com/mojang/minecraftpe/CCLive" ||
        m.name == "StartLiveWithLocalVideo" || m.name == "StartLive" ||
        m.name == "IsSupportHardDec" || m.name == "CloseLive") {
        if (m.name == "StartLiveWithLocalVideo" || m.name == "StartLive") {
            ++cocos_stats.cclive_start_calls;
            if (!cclive_logged_once) {
                cclive_logged_once = true;
                log::Debug("CocosUI", "CCLive." + m.name + " disabled by design; scheduling android:error:-1");
            }
            if (cocos_cclive_on_notify != 0) {
                const std::uint64_t live_cls = FindOrCreateClassLocked("com/mojang/minecraftpe/CCLive");
                const std::uint64_t msg_jstr = CreateStringLocked("android:error:-1");
                if (auto sit = objects.find(msg_jstr); sit != objects.end()) {
                    sit->second.ref_kind = JniRefKind::Global;
                }
                PushCocosCallbackLocked(GuestTickAction{
                    .label = "CCLive.OnNotify(android:error:-1)",
                    .fn_ptr = cocos_cclive_on_notify,
                    .x0 = jni_env_ptr,
                    .x1 = live_cls,
                    .x2 = msg_jstr,
                    .cleanup_ref = msg_jstr,
                });
            }
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return true;
        }
        if (m.name == "GetDuration" || m.name == "GetCurrentPosition") {
            st.SetD(0, 0.0);
            st.SetS(0, 0.0f);
            st.x[0] = 0ULL;
            return true;
        }
        st.x[0] = 0ULL;
        return true;
    }

    // Graceful CocosWebView stub: logs URL/HTML at Debug and triggers clean finish callback.
    if (cls == "com/mojang/minecraftpe/CocosWebView" ||
        m.name == "createWebView" || m.name == "removeWebView" ||
        m.name == "loadURL" || m.name == "loadUrl" || m.name == "loadHTMLString") {
        if (m.name == "createWebView") {
            st.x[0] = static_cast<std::uint64_t>(++next_webview_id);
            return true;
        }
        if (m.name == "loadURL" || m.name == "loadUrl" || m.name == "loadHTMLString" ||
            m.name == "loadData" || m.name == "loadFile") {
            ++cocos_stats.webview_load_calls;
            const auto args = ReadJniArgsLocked(st, style, first_reg, 3);
            const bool has_int_id = m.sig.rfind("(I", 0) == 0;
            const std::uint64_t view_idx = has_int_id ? args[0] : 0ULL;
            const std::string target = ExtractFirstStringArgLocked(has_int_id ? args[1] : args[0]);
            log::Debug("CocosUI", "CocosWebView." + m.name + " (stubbed): " + detail::CompactCocosLogSnippet(target));
            if (cocos_webview_did_finish != 0) {
                const std::uint64_t wv_cls = FindOrCreateClassLocked("com/mojang/minecraftpe/CocosWebView");
                const std::uint64_t url_jstr = CreateStringLocked(target);
                if (auto sit = objects.find(url_jstr); sit != objects.end()) {
                    sit->second.ref_kind = JniRefKind::Global;
                }
                PushCocosCallbackLocked(GuestTickAction{
                    .label = "CocosWebView.didFinishLoading",
                    .fn_ptr = cocos_webview_did_finish,
                    .x0 = jni_env_ptr,
                    .x1 = wv_cls,
                    .x2 = view_idx,
                    .x3 = url_jstr,
                    .cleanup_ref = url_jstr,
                });
            }
            st.x[0] = 0ULL;
            return true;
        }
        st.x[0] = 0ULL;
        return true;
    }
    return false;
}

} // namespace nemc::jni
