// SPDX-License-Identifier: Apache-2.0
// Implements Android AppPlatform storage-location, device-info, and React Callback JNI mocks.
// Uses constexpr sorted tables for O(log N) method dispatch and keeps legacy storage empty on API 33.
// nemc-size-exempt: Android AppPlatform JNI constexpr dispatch tables and bounded React Callback mocks.
#include "jni/jvm/fake_jvm_internal.hpp"
#include "jni/platform/jni_textbox_clipboard.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <string_view>

#ifdef _WIN32
#include <windows.h>
#endif

namespace nemc::jni {

namespace {

struct DirMethodEntry {
    std::string_view name;
    std::string_view target;
};

float QueryHostDisplayRefreshRateHz() noexcept {
    static const float cached_hz = []() noexcept -> float {
#ifdef _WIN32
        DEVMODEW dm{};
        dm.dmSize = sizeof(dm);
        if (::EnumDisplaySettingsW(nullptr, ENUM_CURRENT_SETTINGS, &dm) != FALSE &&
            dm.dmDisplayFrequency > 1U) {
            return std::clamp(static_cast<float>(dm.dmDisplayFrequency), 30.0f, 360.0f);
        }
#endif
        return 60.0f;
    }();
    return cached_hz;
}

std::uint64_t QueryHostFramePeriodNanos() noexcept {
    return static_cast<std::uint64_t>(1'000'000'000.0 / static_cast<double>(QueryHostDisplayRefreshRateHz()));
}

std::int32_t QueryHostUtcOffsetMinutes() noexcept {
    static const std::int32_t cached_min = []() noexcept -> std::int32_t {
#ifdef _WIN32
        TIME_ZONE_INFORMATION tzi{};
        const DWORD state = ::GetTimeZoneInformation(&tzi);
        if (state != TIME_ZONE_ID_INVALID) {
            LONG bias = tzi.Bias;
            if (state == TIME_ZONE_ID_DAYLIGHT) bias += tzi.DaylightBias;
            else if (state == TIME_ZONE_ID_STANDARD) bias += tzi.StandardBias;
            return static_cast<std::int32_t>(-bias); // local - UTC in minutes
        }
#endif
        return 0;
    }();
    return cached_min;
}

std::string FormatHostTimeZoneId() {
    const std::int32_t off = QueryHostUtcOffsetMinutes();
    if (off == 0) return "UTC";
    const char sign = (off >= 0) ? '+' : '-';
    const std::int32_t abs_min = (off >= 0) ? off : -off;
    char buf[16]{};
    std::snprintf(buf, sizeof(buf), "GMT%c%02d:%02d", sign, abs_min / 60, abs_min % 60);
    return std::string(buf);
}

constexpr std::array<DirMethodEntry, 5> kDirMethodTable = {{
    {"getCacheDir",         kGuestCacheDir},
    {"getExternalCacheDir", kGuestExternalCacheDir},
    {"getExternalFilesDir", kGuestExternalDir},
    {"getFilesDir",         kGuestInternalDir},
    {"getObbDir",           kGuestObbDir},
}};
static_assert(IsSortedDispatchTable(kDirMethodTable), "kDirMethodTable must stay sorted");

enum class StrPlatAction : std::uint8_t {
    TextBoxBackend, ReadClipboard, LegacyExternalDir, InternalDir, ExternalDir,
    SharingDir, GalleryDir, PackageName, ConstStr, UuidV4, AndroidIdHex16,
    DeviceId, MacAddress, Board, Model, Brand, OsVersion, Abi, FilePath,
    ReceiverClassName, LocalTimeZone,
};

struct StrPlatEntry {
    std::string_view name;
    StrPlatAction action;
    std::string_view literal = {};
};

constexpr std::array<StrPlatEntry, 47> kStrPlatTable = {{
    {"createUUID",                   StrPlatAction::UuidV4},
    {"getAbsolutePath",              StrPlatAction::FilePath},
    {"getAndroidId",                 StrPlatAction::UuidV4},
    {"getAndroidVersion",            StrPlatAction::OsVersion},
    {"getBoard",                     StrPlatAction::Board},
    {"getCPUFeatures",               StrPlatAction::ConstStr, "fp asimd aes pmull sha1 sha2 crc32"},
    {"getCPUName",                   StrPlatAction::ConstStr, "ARM64"},
    {"getCPUType",                   StrPlatAction::Abi},
    {"getCanonicalPath",             StrPlatAction::FilePath},
    {"getCountry",                   StrPlatAction::ConstStr, "US"},
    {"getCpuFreq",                   StrPlatAction::ConstStr, "2400"},
    {"getCpuName",                   StrPlatAction::ConstStr, "ARM64"},
    {"getCurDensityImgDirPath",      StrPlatAction::ConstStr, "xxhdpi"},
    {"getDeviceId",                  StrPlatAction::UuidV4},
    {"getDeviceModel",               StrPlatAction::Model},
    {"getDeviceModelName",           StrPlatAction::Model},
    {"getExternalStoragePath",       StrPlatAction::ExternalDir},
    {"getFileSharingStoragePath",    StrPlatAction::SharingDir},
    {"getFilesStoragePath",          StrPlatAction::InternalDir},
    {"getGalleryPath",               StrPlatAction::GalleryDir},
    {"getHardwareInfo",              StrPlatAction::Model},
    {"getInstallerPackageName",      StrPlatAction::PackageName},
    {"getInternalStoragePath",       StrPlatAction::InternalDir},
    {"getLanguage",                  StrPlatAction::ConstStr, "en"},
    {"getLegacyDeviceID",            StrPlatAction::UuidV4},
    {"getLegacyExternalStoragePath", StrPlatAction::LegacyExternalDir},
    {"getLocale",                    StrPlatAction::ConstStr, "en_US"},
    {"getMacAddress",                StrPlatAction::MacAddress},
    {"getMachineCode",               StrPlatAction::DeviceId},
    {"getName",                      StrPlatAction::ReceiverClassName},
    {"getNetworkISP",                StrPlatAction::ConstStr, "WiFi"},
    {"getOSName",                    StrPlatAction::Brand},
    {"getOSVersion",                 StrPlatAction::OsVersion},
    {"getPackageName",               StrPlatAction::PackageName},
    {"getPath",                      StrPlatAction::FilePath},
    {"getPlatformStringVar",         StrPlatAction::Model},
    {"getRawModelName",              StrPlatAction::Model},
    {"getRomSize",                   StrPlatAction::ConstStr, "65536"},
    {"getSecureId",                  StrPlatAction::AndroidIdHex16},
    {"getSerialNumber",              StrPlatAction::DeviceId},
    {"getSoCName",                   StrPlatAction::ConstStr, "Qualcomm Snapdragon 8 Gen 2"},
    {"getSysLanguage",               StrPlatAction::ConstStr, "en_US"},
    {"getTextBoxBackend",            StrPlatAction::TextBoxBackend},
    {"getTimeZone",                  StrPlatAction::LocalTimeZone},
    {"getUserLanguage",              StrPlatAction::ConstStr, "en_US"},
    {"readFromClipboard",            StrPlatAction::ReadClipboard},
    {"toLanguageTag",                StrPlatAction::ConstStr, "en-US"},
}};
static_assert(IsSortedDispatchTable(kStrPlatTable), "kStrPlatTable must stay sorted");

enum class PrimPlatAction : std::uint8_t {
    ConstU64, ConstF32, WindowWidth, WindowHeight, HideLogo, LockCursor, UnlockCursor,
    HasHardwareKeyboard, SdkInt, NumCores, PerfCoreCount, TotalMemory, MemoryLimit, FreeMemory,
    SignaturesHashCode, TimeFromProcessStart, IsRootedOrEmulator, DensityDpi,
    RefreshRate, PresentationDeadlineNanos, TimezoneOffsetMinutes, TimezoneOffsetMs,
};

struct PrimPlatEntry {
    std::string_view name;
    PrimPlatAction action;
    std::uint64_t imm_u64 = 0;
    float imm_f32 = 0.0f;
};

constexpr std::array<PrimPlatEntry, 55> kPrimPlatTable = {{
    {"captionBar",                        PrimPlatAction::ConstU64, 4ULL},
    {"checkKeepStartSize",                PrimPlatAction::IsRootedOrEmulator},
    {"copyInnerAssetDir",                 PrimPlatAction::ConstU64, 1ULL},
    {"displayCutout",                     PrimPlatAction::ConstU64, 128ULL},
    {"exists",                            PrimPlatAction::ConstU64, 1ULL},
    {"getAndroidVersion",                 PrimPlatAction::SdkInt},
    {"getAvailableMemory",                PrimPlatAction::FreeMemory},
    {"getCPUBits",                        PrimPlatAction::ConstU64, 64ULL},
    {"getDensity",                        PrimPlatAction::ConstF32, 0ULL, 2.0f},
    {"getDensityDpi",                     PrimPlatAction::DensityDpi},
    {"getDisplayHeight",                  PrimPlatAction::WindowHeight},
    {"getDisplayWidth",                   PrimPlatAction::WindowWidth},
    {"getFontScale",                      PrimPlatAction::ConstF32, 0ULL, 1.0f},
    {"getFreeMemory",                     PrimPlatAction::FreeMemory},
    {"getHeight",                         PrimPlatAction::WindowHeight},
    {"getIsEmulator",                     PrimPlatAction::IsRootedOrEmulator},
    {"getIsRoot",                         PrimPlatAction::IsRootedOrEmulator},
    {"getIsRooted",                       PrimPlatAction::IsRootedOrEmulator},
    {"getLogoStep",                       PrimPlatAction::ConstU64, 3ULL},
    {"getLowMemoryThreshold",             PrimPlatAction::ConstU64, 128ULL * 1024 * 1024},
    {"getMemoryLimit",                    PrimPlatAction::MemoryLimit},
    {"getNotchHeight",                    PrimPlatAction::IsRootedOrEmulator},
    {"getNumClusters",                    PrimPlatAction::ConstU64, 2ULL},
    {"getNumCores",                       PrimPlatAction::NumCores},
    {"getOrientation",                    PrimPlatAction::ConstU64, 2ULL},
    {"getPSSMemory",                      PrimPlatAction::ConstU64, 512ULL * 1024 * 1024},
    {"getPerformanceCoreCount",           PrimPlatAction::PerfCoreCount},
    {"getPlatformDpi",                    PrimPlatAction::DensityDpi},
    {"getPresentationDeadlineNanos",      PrimPlatAction::PresentationDeadlineNanos},
    {"getRawOffset",                      PrimPlatAction::TimezoneOffsetMs},
    {"getRefreshRate",                    PrimPlatAction::RefreshRate},
    {"getScreenHeight",                   PrimPlatAction::WindowHeight},
    {"getScreenWidth",                    PrimPlatAction::WindowWidth},
    {"getSignaturesHashCode",             PrimPlatAction::SignaturesHashCode},
    {"getTimeFromProcessStart",           PrimPlatAction::TimeFromProcessStart},
    {"getTimezoneOffset",                 PrimPlatAction::TimezoneOffsetMinutes},
    {"getTotalMemory",                    PrimPlatAction::TotalMemory},
    {"getUsedMemory",                     PrimPlatAction::ConstU64, 512ULL * 1024 * 1024},
    {"getWidth",                          PrimPlatAction::WindowWidth},
    {"hasHardwareKeyboard",               PrimPlatAction::HasHardwareKeyboard},
    {"hasWriteExternalStoragePermission", PrimPlatAction::ConstU64, 1ULL},
    {"hideLogo",                          PrimPlatAction::HideLogo},
    {"ime",                               PrimPlatAction::ConstU64, 8ULL},
    {"isAppStateActive",                  PrimPlatAction::ConstU64, 1ULL},
    {"isDeviceRooted",                    PrimPlatAction::IsRootedOrEmulator},
    {"isDirectory",                       PrimPlatAction::ConstU64, 1ULL},
    {"lockCursor",                        PrimPlatAction::LockCursor},
    {"mandatorySystemGestures",           PrimPlatAction::ConstU64, 32ULL},
    {"mkdirs",                            PrimPlatAction::ConstU64, 1ULL},
    {"navigationBars",                    PrimPlatAction::ConstU64, 2ULL},
    {"statusBars",                        PrimPlatAction::ConstU64, 1ULL},
    {"systemBars",                        PrimPlatAction::ConstU64, 7ULL},
    {"systemGestures",                    PrimPlatAction::ConstU64, 16ULL},
    {"tappableElement",                   PrimPlatAction::ConstU64, 64ULL},
    {"unlockCursor",                      PrimPlatAction::UnlockCursor},
}};
static_assert(IsSortedDispatchTable(kPrimPlatTable), "kPrimPlatTable must stay sorted");

} // namespace

void FakeJvm::Impl::PruneJsCallbacksLocked() noexcept {
    auto delete_if_host_owned = [this](std::uint64_t id) noexcept {
        auto oit = objects.find(id);
        if (oit != objects.end() && oit->second.linked_handle == id) {
            DeleteRefLocked(id);
        }
    };
    // Pass 1: Prefer evicting already-invoked callbacks so pending uninvoked callbacks are preserved.
    if (js_callbacks.size() > kMaxJsCallbacks) {
        for (auto it = js_callback_order.begin();
             it != js_callback_order.end() && js_callbacks.size() > kMaxJsCallbacks;) {
            const std::uint64_t id = *it;
            auto cbit = js_callbacks.find(id);
            if (cbit == js_callbacks.end()) {
                it = js_callback_order.erase(it);
                continue;
            }
            if (cbit->second.invoked) {
                js_callbacks.erase(cbit);
                delete_if_host_owned(id);
                it = js_callback_order.erase(it);
            } else {
                ++it;
            }
        }
    }
    // Pass 2: Hard-cap fallback if > kMaxJsCallbacks fire-and-forget uninvoked callbacks accumulate.
    while (js_callbacks.size() > kMaxJsCallbacks && !js_callback_order.empty()) {
        const std::uint64_t old_id = js_callback_order.front();
        js_callback_order.pop_front();
        if (js_callbacks.erase(old_id) > 0) {
            delete_if_host_owned(old_id);
        }
    }
    if (js_callback_order.size() > kMaxJsCallbacks * 4U) {
        std::deque<std::uint64_t> compacted;
        for (const std::uint64_t id : js_callback_order) {
            if (js_callbacks.contains(id)) compacted.push_back(id);
        }
        js_callback_order.swap(compacted);
    }
}

std::uint64_t FakeJvm::CreateJsCallback() {
    std::lock_guard<std::mutex> lock(impl_->mu);
    const std::uint64_t id = impl_->CreateObjectLocked("com/facebook/react/bridge/Callback");
    impl_->objects[id].linked_handle = id;
    impl_->js_callbacks[id] = JsCallbackResult{};
    impl_->js_callback_order.push_back(id);
    impl_->PruneJsCallbacksLocked();
    return id;
}

JsCallbackResult FakeJvm::ReadJsCallbackResult(std::uint64_t handle) const {
    std::lock_guard<std::mutex> lock(impl_->mu);
    if (auto it = impl_->js_callbacks.find(handle); it != impl_->js_callbacks.end()) {
        return it->second;
    }
    return {};
}

void FakeJvm::ReleaseJsCallback(std::uint64_t handle) {
    if (handle == 0) return;
    std::lock_guard<std::mutex> lock(impl_->mu);
    if (impl_->js_callbacks.erase(handle) > 0) {
        auto oit = impl_->objects.find(handle);
        if (oit != impl_->objects.end() && oit->second.linked_handle == handle) {
            impl_->DeleteRefLocked(handle);
        }
    }
}

std::size_t FakeJvm::JsCallbackCount() const noexcept {
    std::lock_guard<std::mutex> lock(impl_->mu);
    return impl_->js_callbacks.size();
}

void FakeJvm::EnqueueTickAction(GuestTickAction action) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->pending_tick_actions.push_back(std::move(action));
    impl_->has_pending_tick_actions.store(true, std::memory_order_release);
}

bool FakeJvm::HasRuntimeMsgToken(std::string_view token) const {
    std::lock_guard<std::mutex> lock(impl_->mu);
    return impl_->last_runtime_msg.find(token) != std::string::npos ||
           impl_->runtime_msg_history.find(token) != std::string::npos;
}

std::string FakeJvm::LastTopScreen() const {
    std::lock_guard<std::mutex> lock(impl_->mu);
    return impl_->last_top_screen;
}

void FakeJvm::ClearLastTopScreenIf(std::string_view expected) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    if (expected.empty() || impl_->last_top_screen == expected) {
        impl_->last_top_screen.clear();
    }
}

bool FakeJvm::IsCursorLockRequested() const noexcept {
    return impl_->cursor_lock_requested.load(std::memory_order_acquire);
}
bool FakeJvm::IsTextEditingActive() const noexcept {
    return impl_->bedrock_kb_active.load(std::memory_order_acquire) ||
           impl_->cocos_kb_active.load(std::memory_order_acquire);
}
bool FakeJvm::IsBedrockTextEditingActive() const noexcept {
    return impl_->bedrock_kb_active.load(std::memory_order_acquire);
}
void FakeJvm::SetBedrockTextEditingActive(bool active) noexcept {
    impl_->bedrock_kb_active.store(active, std::memory_order_release);
}
TextBoxSnapshot FakeJvm::GetBedrockTextBoxSnapshot() const {
    std::lock_guard<std::mutex> lock(impl_->mu);
    return detail::MakeTextBoxSnapshot(impl_->bedrock_textbox);
}
void FakeJvm::SetHostClipboardUtf8(std::string_view utf8) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->SetHostClipboardLocked(utf8);
}
std::string FakeJvm::GetHostClipboardUtf8() const {
    std::lock_guard<std::mutex> lock(impl_->mu);
    return impl_->GetHostClipboardLocked();
}
void FakeJvm::Impl::SetHostClipboardLocked(std::string_view utf8) {
    host_clipboard_utf8.assign(utf8.data(), utf8.size());
#ifdef _WIN32
    if (cfg.enable_win32_clipboard || ::GetActiveWindow() != nullptr) {
        (void)detail::TryWriteWin32ClipboardUtf8(utf8);
    }
#endif
}
std::string FakeJvm::Impl::GetHostClipboardLocked() const {
#ifdef _WIN32
    if (cfg.enable_win32_clipboard || ::GetActiveWindow() != nullptr) {
        std::string sys;
        if (detail::TryReadWin32ClipboardUtf8(sys)) return sys;
    }
#endif
    return host_clipboard_utf8;
}

void FakeJvm::SetInputMode(InputMode mode) noexcept {
    impl_->input_mode.store(mode, std::memory_order_release);
}

InputMode FakeJvm::input_mode() const noexcept {
    return impl_->input_mode.load(std::memory_order_acquire);
}

void FakeJvm::SetScreenSize(std::uint32_t width, std::uint32_t height) noexcept {
    if (width == 0 || height == 0) return;
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->cfg.window_width = width;
    impl_->cfg.window_height = height;
    impl_->atomic_window_width.store(width, std::memory_order_release);
    impl_->atomic_window_height.store(height, std::memory_order_release);
    impl_->cfg.device_profile.screen_width = width;
    impl_->cfg.device_profile.screen_height = height;
    if (impl_->display_metrics_handle != 0) {
        if (auto it = impl_->objects.find(impl_->display_metrics_handle); it != impl_->objects.end()) {
            it->second.fields["widthPixels"] = width;
            it->second.fields["heightPixels"] = height;
        }
    }
    if (impl_->config_handle != 0) {
        if (auto it = impl_->objects.find(impl_->config_handle); it != impl_->objects.end()) {
            it->second.fields["screenWidthDp"] = width / 2U;
            it->second.fields["screenHeightDp"] = height / 2U;
            it->second.fields["smallestScreenWidthDp"] = std::min(width, height) / 2U;
            it->second.fields["orientation"] = (width >= height) ? 2ULL : 1ULL;
        }
    }
}

bool FakeJvm::Impl::TryHandleAppPlatformObjectCallLocked(std::uint64_t receiver_id,
                                                         const JniMemberRecord& m,
                                                         const std::string& ret_cls,
                                                         std::uint64_t& out_obj) {
    if (const auto* dir = FindDispatchEntry(kDirMethodTable, m.name)) {
        out_obj = CreateObjectLocked("java/io/File", std::string(dir->target), JniRefKind::Local);
        return true;
    }

    if (m.name == "getMemoryInfo" || ret_cls == "android/app/ActivityManager$MemoryInfo") {
        const auto& dp = cfg.device_profile;
        const std::uint64_t mem_id = CreateObjectLocked("android/app/ActivityManager$MemoryInfo", {}, JniRefKind::Local);
        auto& f = objects[mem_id].fields;
        f["totalMem"] = dp.total_memory_bytes;
        f["availMem"] = (dp.total_memory_bytes * 3ULL) / 4ULL;
        f["threshold"] = 128ULL * 1024 * 1024;
        f["lowMemory"] = 0;
        out_obj = mem_id;
        return true;
    }

    if (ret_cls != "java/lang/String") return false;

    const auto& dp = cfg.device_profile;
    std::string val;
    if (const auto* entry = FindDispatchEntry(kStrPlatTable, m.name)) {
        switch (entry->action) {
            case StrPlatAction::TextBoxBackend:    val = bedrock_textbox.TextUtf8(); break;
            case StrPlatAction::ReadClipboard:     val = GetHostClipboardLocked(); break;
            case StrPlatAction::LegacyExternalDir: val = cfg.paths.legacy_external_dir; break;
            case StrPlatAction::InternalDir:       val = std::string(kGuestInternalDir); break;
            case StrPlatAction::ExternalDir:       val = std::string(kGuestExternalDir); break;
            case StrPlatAction::SharingDir:        val = std::string(kGuestSharingDir); break;
            case StrPlatAction::GalleryDir:        val = std::string(kGuestGalleryDir); break;
            case StrPlatAction::PackageName:       val = dp.package_name; break;
            case StrPlatAction::ConstStr:          val = std::string(entry->literal); break;
            case StrPlatAction::UuidV4:            val = dp.uuid_v4; break;
            case StrPlatAction::AndroidIdHex16:    val = dp.android_id_hex16; break;
            case StrPlatAction::DeviceId:          val = dp.device_id; break;
            case StrPlatAction::MacAddress:
                val = "02:00:00:" + dp.android_id_hex16.substr(0, 2) + ":" +
                      dp.android_id_hex16.substr(2, 2) + ":" + dp.android_id_hex16.substr(4, 2);
                break;
            case StrPlatAction::Board:             val = dp.board; break;
            case StrPlatAction::Model:             val = dp.model; break;
            case StrPlatAction::Brand:             val = dp.brand; break;
            case StrPlatAction::OsVersion:         val = "Android " + dp.os_release; break;
            case StrPlatAction::Abi:               val = dp.abi; break;
            case StrPlatAction::FilePath: {
                auto oit = objects.find(receiver_id);
                val = (oit != objects.end() && !oit->second.text.empty())
                    ? oit->second.text : std::string(kGuestInternalDir);
                break;
            }
            case StrPlatAction::ReceiverClassName:
                if (auto oit = objects.find(receiver_id); oit != objects.end()) {
                    val = oit->second.text;
                    std::replace(val.begin(), val.end(), '/', '.');
                }
                break;
            case StrPlatAction::LocalTimeZone:
                val = FormatHostTimeZoneId();
                break;
        }
    } else if (m.name.find("Path") != std::string::npos ||
               m.name.find("Dir") != std::string::npos ||
               m.name.find("Storage") != std::string::npos) {
        val = std::string(kGuestInternalDir);
    } else {
        return false;
    }

    out_obj = CreateStringLocked(val);
    return true;
}

bool FakeJvm::Impl::TryHandleAppPlatformPrimCallLocked(std::uint64_t receiver_id,
                                                       const JniMemberRecord& m,
                                                       thunk::GuestCpuState& st,
                                                       JniCallStyle style,
                                                       std::size_t first_reg) {
    // React/NetEase Callback capture for nativeJsCall(env, activity, json, callback).
    const bool is_cb_method = (m.name == "Result" || m.name == "Reject" || m.name == "invoke");
    if (is_cb_method) {
        if (auto oit = objects.find(receiver_id); oit != objects.end()) {
            auto cit = class_names_by_id.find(oit->second.class_id);
            const bool is_cb_class = (cit != class_names_by_id.end() &&
                                      cit->second == "com/facebook/react/bridge/Callback");
            if (is_cb_class || m.name == "Result" || m.name == "Reject") {
                const std::uint64_t cb_key = oit->second.linked_handle != 0 ? oit->second.linked_handle : receiver_id;
                const auto [cb_it, inserted] = js_callbacks.try_emplace(cb_key);
                if (inserted) {
                    js_callback_order.push_back(cb_key);
                    PruneJsCallbacksLocked();
                }
                auto& cb_res = js_callbacks[cb_key];
                if (m.name == "Result") {
                    const auto args = ReadJniArgsLocked(st, style, first_reg, 2);
                    cb_res.invoked = true;
                    cb_res.rejected = false;
                    cb_res.code = static_cast<std::int32_t>(static_cast<std::int64_t>(args[0]));
                    cb_res.payload = ExtractFirstStringArgLocked(args[1]);
                    log::Info("JsBridge", "Callback.Result(code=" + std::to_string(cb_res.code) +
                                              ", payload=" + cb_res.payload + ")");
                    return true;
                }
                if (m.name == "Reject") {
                    const auto args = ReadJniArgsLocked(st, style, first_reg, 1);
                    cb_res.invoked = true;
                    cb_res.rejected = true;
                    cb_res.code = static_cast<std::int32_t>(static_cast<std::int64_t>(args[0]));
                    log::Warn("JsBridge", "Callback.Reject(code=" + std::to_string(cb_res.code) + ")");
                    return true;
                }
                const auto args = ReadJniArgsLocked(st, style, first_reg, 1);
                cb_res.invoked = true;
                cb_res.payload = ExtractFirstStringArgLocked(args[0]);
                return true;
            }
        }
    }

    const std::string& nm = m.name;
    if (nm == "setRuntimeMsg") {
        const auto args = ReadJniArgsLocked(st, style, first_reg, 1);
        last_runtime_msg = ExtractFirstStringArgLocked(args[0]);
        if (runtime_msg_history.size() < 16384U) {
            runtime_msg_history += last_runtime_msg;
            runtime_msg_history.push_back('\n');
        }
        constexpr std::string_view kKey = "\"top_screen\":\"";
        if (const auto pos = last_runtime_msg.find(kKey); pos != std::string::npos) {
            const auto start = pos + kKey.size();
            if (const auto end = last_runtime_msg.find('"', start); end != std::string::npos && end > start) {
                last_top_screen = last_runtime_msg.substr(start, end - start);
            }
        }
        if (last_runtime_msg.find("showLoginView") != std::string::npos ||
            last_runtime_msg.find("setLoginStage(10") != std::string::npos ||
            last_runtime_msg.find("setLoginStage(11") != std::string::npos ||
            last_runtime_msg.find("setLoginStage(12") != std::string::npos ||
            last_runtime_msg.find("login_stage\":10") != std::string::npos ||
            last_runtime_msg.find("login_stage\":11") != std::string::npos ||
            last_runtime_msg.find("login_stage\":12") != std::string::npos) {
            TryTriggerDeferredLoginDoneLocked();
        }
        detail::ParseRuntimeMsgCocosOverlay(last_runtime_msg, cocos_ingame_overlay_active);
        log::Info("AppPlatform", "setRuntimeMsg: " + last_runtime_msg);
        return true;
    }

    if (TryHandleBedrockTextboxPrimCallLocked(m, st, style, first_reg)) return true;

    const auto* entry = FindDispatchEntry(kPrimPlatTable, nm);
    if (!entry) return false;

    switch (entry->action) {
        case PrimPlatAction::ConstU64:     st.x[0] = entry->imm_u64; break;
        case PrimPlatAction::ConstF32:     st.SetS(0, entry->imm_f32); break;
        case PrimPlatAction::WindowWidth:  st.x[0] = cfg.window_width; break;
        case PrimPlatAction::WindowHeight: st.x[0] = cfg.window_height; break;
        case PrimPlatAction::HideLogo: {
            const auto args = ReadJniArgsLocked(st, style, first_reg, 1);
            log::Info("AppPlatform", "MainActivity.hideLogo(" + std::to_string(args[0] != 0 ? 1 : 0) + ")");
            break;
        }
        case PrimPlatAction::LockCursor:
            cursor_lock_requested.store(true, std::memory_order_release);
            bedrock_kb_active.store(false, std::memory_order_release);
            log::Debug("AppPlatform", "MainActivity.lockCursor()");
            break;
        case PrimPlatAction::UnlockCursor:
            cursor_lock_requested.store(false, std::memory_order_release);
            log::Debug("AppPlatform", "MainActivity.unlockCursor()");
            break;
        case PrimPlatAction::HasHardwareKeyboard:
            st.x[0] = (input_mode.load(std::memory_order_acquire) == InputMode::NativeKbMouse) ? 1ULL : 0ULL;
            break;
        case PrimPlatAction::SdkInt:             st.x[0] = cfg.device_profile.sdk_int; break;
        case PrimPlatAction::NumCores:           st.x[0] = cfg.device_profile.cpu_cores; break;
        case PrimPlatAction::PerfCoreCount:
            st.x[0] = DetectGuestPerformanceCoreCount(cfg.device_profile.cpu_cores);
            break;
        case PrimPlatAction::TotalMemory:        st.x[0] = cfg.device_profile.total_memory_bytes; break;
        case PrimPlatAction::MemoryLimit:        st.x[0] = cfg.device_profile.total_memory_bytes - (128ULL * 1024 * 1024); break;
        case PrimPlatAction::FreeMemory:         st.x[0] = (cfg.device_profile.total_memory_bytes * 3ULL) / 4ULL; break;
        case PrimPlatAction::SignaturesHashCode: st.x[0] = cfg.device_profile.signatures_hash_code; break;
        case PrimPlatAction::TimeFromProcessStart:
            st.x[0] = ElapsedMsSinceProcessStart();
            break;
        case PrimPlatAction::IsRootedOrEmulator:
            st.x[0] = (cfg.device_profile.is_rooted || cfg.device_profile.is_emulator) ? 1ULL : 0ULL;
            break;
        case PrimPlatAction::DensityDpi:                st.x[0] = cfg.device_profile.density_dpi; break;
        case PrimPlatAction::RefreshRate:               st.SetS(0, QueryHostDisplayRefreshRateHz()); break;
        case PrimPlatAction::PresentationDeadlineNanos: st.x[0] = QueryHostFramePeriodNanos(); break;
        case PrimPlatAction::TimezoneOffsetMinutes:
            st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(-QueryHostUtcOffsetMinutes()));
            break;
        case PrimPlatAction::TimezoneOffsetMs:
            st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(QueryHostUtcOffsetMinutes()) * 60'000LL);
            break;
    }
    return true;
}

} // namespace nemc::jni
