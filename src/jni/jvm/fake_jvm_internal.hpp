// SPDX-License-Identifier: Apache-2.0
// Private L3 JNI internal state shared across fake_jvm.cpp and jni_env_*.cpp.
#pragma once

#include "nemc/jni/fake_jvm.hpp"
#include "nemc/thunk/textbox_state.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace nemc::jni {

namespace detail {
class SharedPrefsStore;
} // namespace detail

template <typename Entry, std::size_t N>
constexpr bool IsSortedDispatchTable(const std::array<Entry, N>& tbl) noexcept {
    for (std::size_t i = 1; i < N; ++i) {
        if (!(tbl[i - 1].name < tbl[i].name)) return false;
    }
    return true;
}

template <typename Entry, std::size_t N>
[[nodiscard]] inline const Entry* FindDispatchEntry(const std::array<Entry, N>& tbl,
                                                    std::string_view key) noexcept {
    const auto it = std::lower_bound(
        tbl.begin(), tbl.end(), key,
        [](const Entry& e, std::string_view k) noexcept { return e.name < k; });
    return (it != tbl.end() && it->name == key) ? &(*it) : nullptr;
}

inline constexpr std::size_t kInvokeInterfaceSlots = 8;
inline constexpr std::size_t kJniNativeInterfaceSlots = 233;
inline constexpr std::uint64_t kJniHeapChunkBytes = 1024ULL * 1024ULL;
inline constexpr std::size_t kMinGuestBufClass = 32U;
inline constexpr std::size_t kLargeGuestBufThreshold = 64U * 1024U;
inline constexpr std::size_t kGuestBufSizeClasses = 12U; // 32B .. 64 KiB

[[nodiscard]] inline std::uint64_t ElapsedMsSinceProcessStart() noexcept {
    static const auto t0 = std::chrono::steady_clock::now();
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count());
}

enum class JniObjKind : std::uint8_t {
    Class = 1,
    Object = 2,
    String = 3,
    ByteArray = 4,
    PrimitiveArray = 5,
    DirectBuffer = 6,
};

enum class JniRefKind : std::uint8_t {
    Local = 1,
    Global = 2,
    WeakGlobal = 3,
};

enum class JniCallStyle : std::uint8_t {
    Direct = 0,
    VaList = 1,
    Array = 2,
};

struct JniObjectRecord {
    std::uint64_t id = 0;
    JniObjKind kind = JniObjKind::Object;
    JniRefKind ref_kind = JniRefKind::Local;
    std::uint64_t class_id = 0;
    std::uint32_t ref_count = 1;
    std::string text;
    std::string algorithm;
    std::uint64_t linked_handle = 0;
    std::vector<std::uint8_t> bytes_payload;
    GuestAddr guest_data = 0;
    std::uint64_t byte_length = 0;
    std::size_t guest_alloc_size = 0;
    std::uint32_t element_count = 0;
    std::uint32_t element_size = 1;
    GuestAddr utf16_data = 0;
    std::uint32_t utf16_len = 0;
    std::size_t utf16_alloc_size = 0;
    std::unordered_map<std::string, std::uint64_t> fields;
};

struct JniMemberKey {
    std::uint64_t class_id = 0;
    std::string name;
    std::string sig;
    bool is_static = false;
    bool is_field = false;

    bool operator==(const JniMemberKey& other) const = default;
};

struct JniMemberKeyHash {
    std::size_t operator()(const JniMemberKey& k) const noexcept {
        std::size_t h = std::hash<std::uint64_t>{}(k.class_id);
        h ^= std::hash<std::string>{}(k.name) + 0x9e3779b9U + (h << 6) + (h >> 2);
        h ^= std::hash<std::string>{}(k.sig) + 0x9e3779b9U + (h << 6) + (h >> 2);
        h ^= (static_cast<std::size_t>(k.is_static) << 1) | static_cast<std::size_t>(k.is_field);
        return h;
    }
};

struct JniMemberRecord {
    std::uint64_t id = 0;
    std::uint64_t class_id = 0;
    std::string name;
    std::string sig;
    bool is_static = false;
    bool is_field = false;
};

struct PendingCocosFontTask {
    bool pending = false;
    std::uint32_t codepoint = 0;
    std::int32_t font_size = 24;
    std::string direct_text;
};

struct PendingLobbyAction {
    enum class Kind : std::uint8_t { None = 0, Login = 1, ExtendFunc = 2 };
    Kind kind = Kind::None;
    ILauncherBridge* bridge = nullptr;
    std::string payload;
};

struct HttpRequestRecord {
    std::string method = "GET";
    std::string url;
    std::string content_type;
    std::int64_t content_length = 0;
    std::uint64_t call_handle = 0;
    std::vector<std::pair<std::string, std::string>> headers;
};

struct HttpResponseRecord {
    int status_code = 0;
    std::uint64_t call_handle = 0;
    std::vector<std::pair<std::string, std::string>> headers;
    std::vector<std::uint8_t> body;
};

struct PendingHttpAction {
    enum class Kind : std::uint8_t { None = 0, ExecuteRequest = 1, WriteResponseBody = 2 };
    Kind kind = Kind::None;
    std::uint64_t obj_id = 0;
    std::uint64_t call_handle = 0;
    std::int64_t content_length = 0;
    ILauncherBridge* bridge = nullptr;
    HttpRequestSpec spec{};
    std::vector<std::uint8_t> response_body;
};

struct PendingFmodAudioAction {
    enum class Kind : std::uint8_t { None = 0, Open = 1, WriteI16 = 2, Close = 3 };
    Kind kind = Kind::None;
    std::uint64_t receiver_id = 0;
    std::uint64_t stream_id = 0;
    std::uint64_t prev_stream_id = 0;
    std::int32_t sample_rate = 48000;
    std::int32_t channels = 2;
    std::uint32_t frame_count = 0;
    std::vector<std::int16_t> samples;
};

struct GuestBufRef {
    std::size_t alloc_size = 0;
    std::uint32_t ref_count = 0;
};

struct JniThreadLocalState {
    std::uint64_t pending_exception = 0;
    std::vector<std::vector<std::uint64_t>> local_frames;
    std::deque<std::uint64_t> transient_local_refs;
};

struct FakeJvm::Impl {
    Impl(mem::FastmemArena& a, thunk::ThunkTable& t) : arena(a), thunks(t) {}

    [[nodiscard]] std::string ReadGuestCString(GuestAddr va, std::size_t max_len = 4096) const;
    [[nodiscard]] GuestAddr AllocGuestBufferLocked(std::size_t bytes, std::size_t align = 16);
    void FreeGuestBufferLocked(GuestAddr addr, std::size_t bytes);
    void RetainGuestBufferLocked(GuestAddr addr, std::size_t bytes);
    void ReleaseGuestBufferLocked(GuestAddr addr);
    void TrackLocalRefLocked(std::uint64_t handle_id);
    void CleanupThreadExitLocked(GuestAddr tpidr_el0) noexcept;
    void PruneJsCallbacksLocked() noexcept;
    static std::mutex& RegistryMutex() noexcept;
    static std::unordered_map<const thunk::ThunkTable*, Impl*>& RegistryMap();
    static void RegisterInstanceForTable(const thunk::ThunkTable& table, Impl* inst);
    static void UnregisterInstanceForTable(const thunk::ThunkTable& table, Impl* inst) noexcept;
    static void CleanupThreadExitForTable(const thunk::ThunkTable& table, GuestAddr tpidr_el0) noexcept;
    [[nodiscard]] std::uint64_t FindOrCreateClassLocked(const std::string& descriptor);
    [[nodiscard]] std::uint64_t CreateObjectLocked(const std::string& class_descriptor,
                                                   std::string text_payload = {},
                                                   JniRefKind ref_kind = JniRefKind::Global);
    [[nodiscard]] std::uint64_t CreateConfigurationLocked();
    [[nodiscard]] std::uint64_t CreateDisplayMetricsLocked();
    [[nodiscard]] std::uint64_t CreateRefLocked(std::uint64_t source_id, JniRefKind kind);
    void DeleteRefLocked(std::uint64_t handle_id);
    [[nodiscard]] std::uint64_t LookupOrCreateMemberLocked(std::uint64_t class_id, const std::string& name,
                                                           const std::string& sig, bool is_static, bool is_field);
    [[nodiscard]] std::uint64_t CreateStringLocked(const std::string& utf8);
    [[nodiscard]] std::uint64_t CreateArrayLocked(JniObjKind kind, std::uint32_t count, std::uint32_t elem_size);
    void PopulateEnvVtable(std::uint8_t* env_vtable_host);
    void PopulateEnvFieldAndCallSlots(std::uint8_t* env_vtable_host);
    void PopulateEnvStringAndArraySlots(std::uint8_t* env_vtable_host);
    [[nodiscard]] bool TryHandleInputEventGetterLocked(std::uint64_t obj_id, std::string_view method_name,
                                                       thunk::GuestCpuState& st, JniCallStyle style,
                                                       std::size_t first_reg) const;
    [[nodiscard]] std::string ExtractFirstStringArgLocked(std::uint64_t raw_x3) const;
    [[nodiscard]] std::uint64_t DecodeBase64ToByteArrayLocked(std::string_view b64);
    [[nodiscard]] std::vector<std::uint64_t> ReadJniArgsLocked(const thunk::GuestCpuState& st, JniCallStyle style,
                                                               std::size_t first_reg, std::size_t count) const;
    [[nodiscard]] bool ReadByteArrayLocked(std::uint64_t handle, std::vector<std::uint8_t>& out) const;
    [[nodiscard]] std::uint64_t HandleNewObjectLocked(std::uint64_t cls_id, std::uint64_t mid,
                                                      const thunk::GuestCpuState& st, JniCallStyle style);
    [[nodiscard]] bool TryHandleSecurityObjectCallLocked(std::uint64_t receiver_id,
                                                         const JniMemberRecord& m,
                                                         const thunk::GuestCpuState& st,
                                                         JniCallStyle style,
                                                         std::size_t first_reg,
                                                         std::uint64_t& out_obj);
    [[nodiscard]] bool TryHandleSecurityPrimCallLocked(std::uint64_t receiver_id,
                                                       const JniMemberRecord& m,
                                                       const thunk::GuestCpuState& st,
                                                       JniCallStyle style,
                                                       std::size_t first_reg,
                                                       std::uint64_t& out_val);
    [[nodiscard]] bool TryHandleSharedPrefsObjectCallLocked(detail::SharedPrefsStore& store,
                                                            std::uint64_t receiver_id,
                                                            const JniMemberRecord& m,
                                                            const thunk::GuestCpuState& st,
                                                            JniCallStyle style,
                                                            std::size_t first_reg,
                                                            std::uint64_t& out_obj);
    [[nodiscard]] bool TryHandleSharedPrefsPrimCallLocked(detail::SharedPrefsStore& store,
                                                          std::uint64_t receiver_id,
                                                          const JniMemberRecord& m,
                                                          thunk::GuestCpuState& st,
                                                          JniCallStyle style,
                                                          std::size_t first_reg);
    [[nodiscard]] bool TryHandleAppPlatformObjectCallLocked(std::uint64_t receiver_id, const JniMemberRecord& m,
                                                            const std::string& ret_cls, std::uint64_t& out_obj);
    [[nodiscard]] bool TryHandleAppPlatformPrimCallLocked(std::uint64_t receiver_id, const JniMemberRecord& m,
                                                          thunk::GuestCpuState& st, JniCallStyle style, std::size_t first_reg);
    [[nodiscard]] bool TryHandleFmodObjectCallLocked(const JniMemberRecord& m, const thunk::GuestCpuState& st,
                                                     JniCallStyle style, std::size_t first_reg, std::uint64_t& out_obj);
    [[nodiscard]] bool TryHandleFmodPrimCallLocked(std::uint64_t receiver_id, const JniMemberRecord& m,
                                                   thunk::GuestCpuState& st, JniCallStyle style,
                                                   std::size_t first_reg, PendingFmodAudioAction& out_audio);
    void ExecutePendingFmodAudioAction(const PendingFmodAudioAction& act, thunk::GuestCpuState& st);
    [[nodiscard]] bool TryHandleBedrockTextboxPrimCallLocked(const JniMemberRecord& m, thunk::GuestCpuState& st,
                                                             JniCallStyle style, std::size_t first_reg);
    void SetHostClipboardLocked(std::string_view utf8);
    [[nodiscard]] std::string GetHostClipboardLocked() const;
    [[nodiscard]] bool TryHandleCocosObjectCallLocked(std::uint64_t receiver_id, const JniMemberRecord& m,
                                                      const std::string& ret_cls, std::uint64_t& out_obj);
    [[nodiscard]] bool TryHandleCocosPrimCallLocked(std::uint64_t receiver_id, const JniMemberRecord& m,
                                                    thunk::GuestCpuState& st, JniCallStyle style,
                                                    std::size_t first_reg, PendingCocosFontTask& out_font_task);
    [[nodiscard]] bool TryHandleCocosMediaObjectCallLocked(std::string_view cls, const JniMemberRecord& m,
                                                           std::string_view ret_cls, std::uint64_t& out_obj);
    [[nodiscard]] bool TryHandleCocosMediaPrimCallLocked(std::string_view cls, const JniMemberRecord& m,
                                                         thunk::GuestCpuState& st, JniCallStyle style,
                                                         std::size_t first_reg);
    void ExecuteCocosFontBitmapTask(const PendingCocosFontTask& task);
    void InitDefaultUnisdkPropsLocked();
    void EnqueueSdkCallbackLocked(const char* label,
                                  GuestAddr fn_ptr,
                                  std::string_view tag,
                                  std::int32_t code,
                                  std::string_view extra);
    void ApplyLobbySessionLocked(const LobbySdkSession& s);
    void TryTriggerDeferredLoginDoneLocked();
    [[nodiscard]] bool TryHandleLobbyObjectCallLocked(const JniMemberRecord& m,
                                                      const thunk::GuestCpuState& st,
                                                      JniCallStyle style,
                                                      std::size_t first_reg,
                                                      const std::string& ret_cls,
                                                      std::uint64_t& out_obj);
    [[nodiscard]] bool TryHandleLobbyPrimCallLocked(const JniMemberRecord& m,
                                                    thunk::GuestCpuState& st,
                                                    JniCallStyle style,
                                                    std::size_t first_reg,
                                                    PendingLobbyAction& out_action);
    void ExecutePendingLobbyAction(const PendingLobbyAction& act);
    [[nodiscard]] bool TryHandleHttpClientObjectCallLocked(std::uint64_t receiver_id,
                                                           const JniMemberRecord& m,
                                                           const thunk::GuestCpuState& st,
                                                           JniCallStyle style,
                                                           std::size_t first_reg,
                                                           std::uint64_t& out_obj);
    [[nodiscard]] bool TryHandleHttpClientPrimCallLocked(std::uint64_t receiver_id,
                                                         const JniMemberRecord& m,
                                                         thunk::GuestCpuState& st,
                                                         JniCallStyle style,
                                                         std::size_t first_reg,
                                                         PendingHttpAction& out_action);
    void ExecutePendingHttpAction(const PendingHttpAction& act);

    void PushTickActionLocked(GuestTickAction action) {
        pending_tick_actions.push_back(std::move(action));
        has_pending_tick_actions.store(true, std::memory_order_release);
    }
    void PushCocosCallbackLocked(GuestTickAction action) {
        pending_cocos_callbacks.push_back(std::move(action));
        has_pending_cocos_callbacks.store(true, std::memory_order_release);
    }

    struct FastJniTls {
        std::uint64_t jvm_id = 0;
        std::uint32_t fast_frame_depth = 0;
    };
    static FastJniTls& ThreadFastTls() noexcept {
        static thread_local FastJniTls tls{};
        return tls;
    }

    JniThreadLocalState& CurrentThreadStateLocked() {
        return thread_states[std::this_thread::get_id()];
    }

    void MaterializeFastFramesLocked() {
        auto& tls = ThreadFastTls();
        if (tls.jvm_id == instance_id && tls.fast_frame_depth > 0) {
            auto& frames = CurrentThreadStateLocked().local_frames;
            while (tls.fast_frame_depth > 0) {
                if (frames.size() < 64U) frames.emplace_back();
                --tls.fast_frame_depth;
            }
        }
    }

    mem::FastmemArena& arena;
    thunk::ThunkTable& thunks;
    std::uint64_t instance_id = NextInstanceId();
    std::atomic<std::uint64_t> active_exceptions_count{0};
    static std::uint64_t NextInstanceId() noexcept {
        static std::atomic<std::uint64_t> seq{1};
        return seq.fetch_add(1, std::memory_order_relaxed);
    }
    FakeJvmConfig cfg{};
    mutable std::mutex mu;

    GuestAddr java_vm_ptr = 0;
    GuestAddr jni_env_ptr = 0;
    GuestAddr heap_cursor = 0;
    GuestAddr heap_limit = 0;

    std::uint64_t asset_manager_handle = 0;
    std::uint64_t surface_handle = 0;
    std::uint64_t activity_handle = 0;
    std::uint64_t config_handle = 0;
    std::uint64_t display_metrics_handle = 0;
    std::uint64_t cocos_font_handle = 0, cocos_kb_handle = 0;
    std::uint64_t cocos_cclive_handle = 0, cocos_webview_handle = 0;
    std::int32_t next_webview_id = 0;
    GuestAddr cocos_cclive_on_notify = 0, cocos_webview_did_finish = 0, cocos_webview_did_fail = 0;
    bool cclive_logged_once = false;

    std::uint64_t next_handle = 0x10000ULL, next_member_id = 0x80000ULL, next_http_id = 1ULL;

    std::unordered_map<std::string, std::uint64_t> classes_by_name;
    std::unordered_map<std::uint64_t, std::string> class_names_by_id;
    std::unordered_map<std::uint64_t, JniObjectRecord> objects;
    std::unordered_map<GuestAddr, GuestBufRef> guest_buf_refs;
    std::array<std::vector<GuestAddr>, kGuestBufSizeClasses> free_small_bufs;
    std::vector<std::pair<GuestAddr, std::uint64_t>> decommitted_large_bufs;
    std::unordered_map<std::thread::id, JniThreadLocalState> thread_states;
    std::unordered_map<GuestAddr, std::thread::id> tpidr_to_host_tid;
    std::unordered_map<std::string, std::uint64_t> static_fields;
    std::unordered_map<JniMemberKey, std::uint64_t, JniMemberKeyHash> members_by_key;
    std::unordered_map<std::uint64_t, JniMemberRecord> members_by_id;
    static constexpr std::size_t kMaxJsCallbacks = 64U;
    std::unordered_map<std::uint64_t, JsCallbackResult> js_callbacks;
    std::deque<std::uint64_t> js_callback_order;
    std::vector<GuestTickAction> pending_tick_actions;
    std::vector<GuestTickAction> pending_cocos_callbacks;
    std::string last_runtime_msg, runtime_msg_history, last_top_screen;
    CocosNativeCallbacks cocos_cbs{};
    CocosJniStats cocos_stats{};
    thunk::TextBoxState bedrock_textbox, cocos_textbox;
    std::atomic<bool> bedrock_kb_active{false}, cocos_kb_active{false}, cocos_ingame_overlay_active{false};
    std::atomic<std::uint32_t> bedrock_caret_pos{0};
    std::string host_clipboard_utf8;
    std::atomic<bool> cursor_lock_requested{false};
    std::atomic<InputMode> input_mode{InputMode::NativeKbMouse};
    ILauncherBridge* launcher_bridge = nullptr;
    LobbyNativeCallbacks lobby_cbs{};
    LobbyJniStats lobby_stats{};
    bool lobby_session_ready = false, login_done_dispatched = false;
    std::unordered_map<std::string, std::string> unisdk_props;
    std::unordered_map<std::uint64_t, HttpRequestRecord> http_requests;
    std::unordered_map<std::uint64_t, HttpResponseRecord> http_responses;
    std::vector<RegisteredNativeMethod> registered_natives;
    JniCallStats stats{};
    std::atomic<std::uint64_t> fast_method_invocations{0};
    std::atomic<std::uint32_t> atomic_window_width{1280}, atomic_window_height{720};
    std::atomic<bool> atomic_cocos_enabled{true};
    std::atomic<std::uint64_t> hot_mid_tick{0}, hot_mid_get_free_memory{0}, hot_mid_get_caret_pos{0};
    std::atomic<std::uint64_t> hot_mid_is_app_state_active{0}, hot_mid_get_num_cores{0};
    std::atomic<std::uint64_t> hot_mid_get_time_from_start{0}, hot_mid_get_screen_width{0}, hot_mid_get_screen_height{0};
    std::atomic<std::uint64_t> hot_mid_check_cocos_enabled{0}, hot_mid_is_on_wifi{0};
    std::atomic<std::uint64_t> hot_mid_get_used_memory{0}, hot_mid_get_pss_memory{0};
    std::atomic<bool> has_pending_tick_actions{false}, has_pending_cocos_callbacks{false};
};

} // namespace nemc::jni
