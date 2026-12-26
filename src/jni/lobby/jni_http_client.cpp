// SPDX-License-Identifier: Apache-2.0
// Implements L3 FakeJvm JNI bridge for libHttpClient.Android.so (com/xbox/httpclient/*).
// Delegates all network I/O to L4 ILauncherBridge outside mutex locks (strict Fail-Closed).
#include "jni/jvm/fake_jvm_internal.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>
#include <cstring>

namespace nemc::jni {

namespace {

bool ContainsIgnoreCaseAscii(std::string_view haystack, std::string_view needle) noexcept {
    if (needle.empty() || needle.size() > haystack.size()) return false;
    auto lower = [](char c) noexcept -> char {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
    };
    for (std::size_t i = 0; i + needle.size() <= haystack.size(); ++i) {
        bool match = true;
        for (std::size_t j = 0; j < needle.size(); ++j) {
            if (lower(haystack[i + j]) != lower(needle[j])) { match = false; break; }
        }
        if (match) return true;
    }
    return false;
}

bool IsKnownOfflineTelemetryUrl(std::string_view url) noexcept {
    return ContainsIgnoreCaseAscii(url, "drpf-g79") ||
           ContainsIgnoreCaseAscii(url, "setting.json") ||
           ContainsIgnoreCaseAscii(url, "/server-time");
}

std::uint64_t ResolveStableHttpKeyLocked(std::unordered_map<std::uint64_t, JniObjectRecord>& objects,
                                         std::uint64_t obj_id,
                                         const char* field_name,
                                         std::uint64_t& next_http_id,
                                         bool create_if_missing) {
    auto oit = objects.find(obj_id);
    if (oit == objects.end()) return obj_id;
    auto& fields = oit->second.fields;
    if (auto fit = fields.find(field_name); fit != fields.end() && fit->second != 0) {
        return fit->second;
    }
    if (!create_if_missing) return obj_id;
    const std::uint64_t key = next_http_id++;
    fields[field_name] = key;
    return key;
}

} // namespace

bool FakeJvm::Impl::TryHandleHttpClientObjectCallLocked(std::uint64_t receiver_id,
                                                        const JniMemberRecord& m,
                                                        const thunk::GuestCpuState& st,
                                                        JniCallStyle style,
                                                        std::size_t first_reg,
                                                        std::uint64_t& out_obj) {
    const std::string& nm = m.name;
    if (nm == "createClientRequest") {
        out_obj = CreateObjectLocked("com/xbox/httpclient/HttpClientRequest", {}, JniRefKind::Local);
        (void)ResolveStableHttpKeyLocked(objects, out_obj, "__http_req_id", next_http_id, true);
        return true;
    }
    if (nm == "getHeaderNameAtIndex" || nm == "getHeaderValueAtIndex") {
        const std::uint64_t key = ResolveStableHttpKeyLocked(objects, receiver_id, "__http_resp_id", next_http_id, false);
        const auto rit = http_responses.find(key);
        if (rit == http_responses.end()) return false;
        const auto args = ReadJniArgsLocked(st, style, first_reg, 1);
        const auto idx = static_cast<std::size_t>(static_cast<std::uint32_t>(args[0]));
        std::string val;
        if (idx < rit->second.headers.size()) {
            val = (nm == "getHeaderNameAtIndex") ? rit->second.headers[idx].first
                                                 : rit->second.headers[idx].second;
        }
        out_obj = CreateStringLocked(val);
        return true;
    }
    return false;
}

bool FakeJvm::Impl::TryHandleHttpClientPrimCallLocked(std::uint64_t receiver_id,
                                                      const JniMemberRecord& m,
                                                      thunk::GuestCpuState& st,
                                                      JniCallStyle style,
                                                      std::size_t first_reg,
                                                      PendingHttpAction& out_action) {
    const std::string& nm = m.name;
    if (nm == "setHttpUrl") {
        const auto args = ReadJniArgsLocked(st, style, first_reg, 1);
        const std::uint64_t key = ResolveStableHttpKeyLocked(objects, receiver_id, "__http_req_id", next_http_id, true);
        http_requests[key].url = ExtractFirstStringArgLocked(args[0]);
        st.x[0] = 0;
        return true;
    }
    if (nm == "setHttpHeader") {
        const auto args = ReadJniArgsLocked(st, style, first_reg, 2);
        const std::string k = ExtractFirstStringArgLocked(args[0]);
        const std::string v = ExtractFirstStringArgLocked(args[1]);
        const std::uint64_t key = ResolveStableHttpKeyLocked(objects, receiver_id, "__http_req_id", next_http_id, true);
        if (!k.empty()) http_requests[key].headers.emplace_back(k, v);
        st.x[0] = 0;
        return true;
    }
    if (nm == "setHttpMethodAndBody") {
        // Signature: (Ljava/lang/String;JLjava/lang/String;J)V
        const auto args = ReadJniArgsLocked(st, style, first_reg, 4);
        const std::uint64_t key = ResolveStableHttpKeyLocked(objects, receiver_id, "__http_req_id", next_http_id, true);
        auto& req = http_requests[key];
        req.method = ExtractFirstStringArgLocked(args[0]);
        if (req.method.empty()) req.method = "GET";
        req.call_handle = args[1];
        req.content_type = ExtractFirstStringArgLocked(args[2]);
        req.content_length = static_cast<std::int64_t>(args[3]);
        st.x[0] = 0;
        return true;
    }
    if (nm == "doRequestAsync") {
        const auto args = ReadJniArgsLocked(st, style, first_reg, 1);
        const std::uint64_t call_handle = args[0];
        const std::uint64_t key = ResolveStableHttpKeyLocked(objects, receiver_id, "__http_req_id", next_http_id, true);
        auto& req = http_requests[key];
        out_action.kind = PendingHttpAction::Kind::ExecuteRequest;
        out_action.obj_id = receiver_id;
        out_action.call_handle = (call_handle != 0) ? call_handle : req.call_handle;
        out_action.content_length = req.content_length;
        out_action.bridge = launcher_bridge;
        out_action.spec.method = req.method.empty() ? "GET" : req.method;
        out_action.spec.url = req.url;
        out_action.spec.content_type = req.content_type;
        out_action.spec.headers = req.headers;
        http_requests.erase(key);
        st.x[0] = 0;
        return true;
    }
    const std::uint64_t rkey = ResolveStableHttpKeyLocked(objects, receiver_id, "__http_resp_id", next_http_id, false);
    if (nm == "getResponseCode") {
        if (const auto rit = http_responses.find(rkey); rit != http_responses.end()) {
            st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(rit->second.status_code));
            return true;
        }
    }
    if (nm == "getNumHeaders") {
        if (const auto rit = http_responses.find(rkey); rit != http_responses.end()) {
            st.x[0] = rit->second.headers.size();
            return true;
        }
    }
    if (nm == "getResponseBodyBytes") {
        if (const auto rit = http_responses.find(rkey); rit != http_responses.end()) {
            out_action.kind = PendingHttpAction::Kind::WriteResponseBody;
            out_action.obj_id = receiver_id;
            out_action.call_handle = rit->second.call_handle;
            out_action.response_body = rit->second.body;
            st.x[0] = 0;
            return true;
        }
    }
    return false;
}

void FakeJvm::Impl::ExecutePendingHttpAction(const PendingHttpAction& act) {
    auto* inv = thunks.callback_invoker();
    if (act.kind == PendingHttpAction::Kind::WriteResponseBody) {
        GuestAddr write_fn = 0;
        {
            std::lock_guard<std::mutex> lk(mu);
            write_fn = lobby_cbs.http_native_write;
        }
        if (write_fn == 0 || !inv || act.response_body.empty()) return;
        constexpr std::size_t kChunkBytes = 65536U;
        std::size_t off = 0;
        while (off < act.response_body.size()) {
            const std::size_t n = std::min(kChunkBytes, act.response_body.size() - off);
            std::uint64_t arr = 0;
            {
                std::lock_guard<std::mutex> lk(mu);
                arr = CreateArrayLocked(JniObjKind::ByteArray, static_cast<std::uint32_t>(n), 1);
                if (arr != 0) {
                    objects[arr].ref_kind = JniRefKind::Global;
                    (void)arena.WriteBytes(objects[arr].guest_data, act.response_body.data() + off, n);
                }
            }
            if (arr == 0) break;
            (void)inv->InvokeGuestCallbackEx(write_fn, {
                jni_env_ptr, act.obj_id, act.call_handle, arr, 0ULL, static_cast<std::uint64_t>(n), 0ULL, 0ULL,
            });
            {
                std::lock_guard<std::mutex> lk(mu);
                DeleteRefLocked(arr);
            }
            off += n;
        }
        return;
    }

    if (act.kind != PendingHttpAction::Kind::ExecuteRequest) return;

    HttpRequestSpec spec = act.spec;
    GuestAddr read_fn = 0, ok_fn = 0, fail_fn = 0;
    {
        std::lock_guard<std::mutex> lk(mu);
        read_fn = lobby_cbs.http_native_read;
        ok_fn = lobby_cbs.http_on_request_completed;
        fail_fn = lobby_cbs.http_on_request_failed;
        ++lobby_stats.http_requests_executed;
    }

    // Pull binary request body from libHttpClient NativeInputStream when content_length > 0 (skip if offline).
    if (act.bridge != nullptr && act.content_length > 0 && act.content_length <= 8LL * 1024 * 1024 && read_fn != 0 && inv) {
        const auto total = static_cast<std::size_t>(act.content_length);
        std::uint64_t arr = 0;
        {
            std::lock_guard<std::mutex> lk(mu);
            arr = CreateArrayLocked(JniObjKind::ByteArray, static_cast<std::uint32_t>(total), 1);
            if (arr != 0) objects[arr].ref_kind = JniRefKind::Global;
        }
        if (arr != 0) {
            auto rd = inv->InvokeGuestCallbackEx(read_fn, {
                jni_env_ptr, act.obj_id, act.call_handle, 0ULL, arr, 0ULL, static_cast<std::uint64_t>(total), 0ULL,
            });
            std::lock_guard<std::mutex> lk(mu);
            if (rd) {
                const auto got = static_cast<std::int64_t>(static_cast<std::int32_t>(rd.value()));
                if (got > 0) {
                    const std::size_t copy_n = std::min<std::size_t>(total, static_cast<std::size_t>(got));
                    spec.body.resize(copy_n);
                    (void)arena.ReadBytes(objects[arr].guest_data, spec.body.data(), copy_n);
                }
            }
            DeleteRefLocked(arr);
        }
    }

    Result<HttpResponseData> res = act.bridge
        ? act.bridge->ExecuteHttpRequest(spec)
        : Result<HttpResponseData>::Err("HTTP requests blocked (Fail-Closed: no validated --proxy)");

    if (res) {
        const int status_code = res.value().status_code;
        std::uint64_t resp_obj = 0;
        std::uint64_t resp_key = 0;
        {
            std::lock_guard<std::mutex> lk(mu);
            ++lobby_stats.http_requests_succeeded;
            resp_obj = CreateObjectLocked("com/xbox/httpclient/HttpClientResponse", {}, JniRefKind::Global);
            resp_key = ResolveStableHttpKeyLocked(objects, resp_obj, "__http_resp_id", next_http_id, true);
            http_responses[resp_key] = HttpResponseRecord{
                .status_code = status_code,
                .call_handle = act.call_handle,
                .headers = std::move(res.value().headers),
                .body = std::move(res.value().body),
            };
        }
        log::Info("HttpClient", spec.method + " " + spec.url + " -> HTTP " + std::to_string(status_code));
        if (ok_fn != 0 && inv) {
            (void)inv->InvokeGuestCallbackEx(ok_fn, {
                jni_env_ptr, act.obj_id, act.call_handle, resp_obj, 0ULL, 0ULL, 0ULL, 0ULL,
            });
        }
        {
            std::lock_guard<std::mutex> lk(mu);
            http_responses.erase(resp_key);
            DeleteRefLocked(resp_obj);
        }
    } else {
        std::uint64_t err_str = 0, empty_str = 0;
        {
            std::lock_guard<std::mutex> lk(mu);
            ++lobby_stats.http_requests_failed;
            err_str = CreateStringLocked(res.error());
            empty_str = CreateStringLocked({});
            if (err_str != 0) objects[err_str].ref_kind = JniRefKind::Global;
            if (empty_str != 0) objects[empty_str].ref_kind = JniRefKind::Global;
        }
        if (act.bridge == nullptr && IsKnownOfflineTelemetryUrl(spec.url)) {
            log::Debug("HttpClient", spec.method + " " + spec.url + " offline fast-fail: " + res.error());
        } else {
            log::Warn("HttpClient", spec.method + " " + spec.url + " FAILED: " + res.error());
        }
        if (fail_fn != 0 && inv) {
            (void)inv->InvokeGuestCallbackEx(fail_fn, {
                jni_env_ptr, act.obj_id, act.call_handle, err_str, empty_str, empty_str, 0ULL, 0ULL,
            });
        }
        {
            std::lock_guard<std::mutex> lk(mu);
            DeleteRefLocked(err_str);
            DeleteRefLocked(empty_str);
        }
    }
}

} // namespace nemc::jni
