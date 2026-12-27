// SPDX-License-Identifier: Apache-2.0
// Registers JNINativeInterface field accessors and typed method call dispatch for FakeJvm.
// Supplies realistic Android Configuration, DisplayMetrics, Locale, File, and AssetManager mocks.
#include "jni/jvm/fake_jvm_internal.hpp"
#include "jni/platform/jni_fmod.hpp"
#include "jni/storage/shared_prefs_store.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstring>
#include <string_view>

namespace nemc::jni {

namespace {

void WriteSlot(std::uint8_t* vtable, std::size_t idx, GuestAddr fn) noexcept {
    if (idx < kJniNativeInterfaceSlots) std::memcpy(vtable + idx * 8, &fn, 8);
}

std::string ParseReturnClass(const std::string& sig) {
    const std::size_t rp = sig.find(')');
    if (rp != std::string::npos && rp + 2 < sig.size() && sig[rp + 1] == 'L') {
        const std::size_t semi = sig.find(';', rp + 2);
        if (semi != std::string::npos) return sig.substr(rp + 2, semi - (rp + 2));
    }
    return "java/lang/Object";
}

enum class CoreObjDispatch : std::uint8_t {
    FindOrLoadClass,
    GetApplication,
    GetAssets,
    GetConfiguration,
    GetDisplayMetrics,
};

struct CoreObjEntry {
    std::string_view name;
    CoreObjDispatch action;
};

constexpr std::array<CoreObjEntry, 7> kCoreObjDispatchTable = {{
    {"findClass", CoreObjDispatch::FindOrLoadClass},
    {"getApplication", CoreObjDispatch::GetApplication},
    {"getApplicationContext", CoreObjDispatch::GetApplication},
    {"getAssets", CoreObjDispatch::GetAssets},
    {"getConfiguration", CoreObjDispatch::GetConfiguration},
    {"getDisplayMetrics", CoreObjDispatch::GetDisplayMetrics},
    {"loadClass", CoreObjDispatch::FindOrLoadClass},
}};
static_assert(IsSortedDispatchTable(kCoreObjDispatchTable), "kCoreObjDispatchTable must stay sorted");

} // namespace

void FakeJvm::Impl::PopulateEnvFieldAndCallSlots(std::uint8_t* vtable) {
    auto reg = [&](const char* name, thunk::ThunkHandler fn) -> GuestAddr {
        return thunks.Register(name, "libjvm.fake", std::move(fn));
    };

    auto read_field = [this](std::uint64_t obj_id, std::uint64_t field_id, bool is_static) -> std::uint64_t {
        ++stats.field_accesses;
        const auto mit = members_by_id.find(field_id);
        if (mit == members_by_id.end()) return 0;
        const std::string& fname = mit->second.name;
        if (is_static) {
            if (auto sit = static_fields.find(fname); sit != static_fields.end()) return sit->second;
            return 0;
        }
        if (auto oit = objects.find(obj_id); oit != objects.end()) {
            if (auto fit = oit->second.fields.find(fname); fit != oit->second.fields.end()) {
                return fit->second;
            }
        }
        if (auto sit = static_fields.find(fname); sit != static_fields.end()) return sit->second;
        return 0;
    };

    auto write_field = [this](std::uint64_t obj_id, std::uint64_t field_id, std::uint64_t val, bool is_static) {
        ++stats.field_accesses;
        const auto mit = members_by_id.find(field_id);
        if (mit == members_by_id.end()) return;
        const std::string& fname = mit->second.name;
        if (is_static) {
            static_fields[fname] = val;
            return;
        }
        if (auto oit = objects.find(obj_id); oit != objects.end()) {
            oit->second.fields[fname] = val;
        }
    };

    // Slots 95..103 (Get*Field) & 145..153 (GetStatic*Field)
    auto make_get_field = [&](const char* sym, bool is_static, int fp_kind) {
        return reg(sym, [this, read_field, is_static, fp_kind](thunk::GuestCpuState& st) {
            std::lock_guard<std::mutex> lock(mu);
            const std::uint64_t raw = read_field(st.x[1], st.x[2], is_static);
            if (fp_kind == 1) {
                st.SetS(0, std::bit_cast<float>(static_cast<std::uint32_t>(raw)));
            } else if (fp_kind == 2) {
                st.SetD(0, std::bit_cast<double>(raw));
            } else {
                st.x[0] = raw;
            }
        });
    };
    const GuestAddr fn_get_int = make_get_field("JNINativeInterface::GetFieldInt", false, 0);
    const GuestAddr fn_get_flt = make_get_field("JNINativeInterface::GetFieldFloat", false, 1);
    const GuestAddr fn_get_dbl = make_get_field("JNINativeInterface::GetFieldDouble", false, 2);
    for (std::size_t s = 95; s <= 103; ++s) WriteSlot(vtable, s, fn_get_int);
    WriteSlot(vtable, 102, fn_get_flt);
    WriteSlot(vtable, 103, fn_get_dbl);

    const GuestAddr fn_sget_int = make_get_field("JNINativeInterface::GetStaticFieldInt", true, 0);
    const GuestAddr fn_sget_flt = make_get_field("JNINativeInterface::GetStaticFieldFloat", true, 1);
    const GuestAddr fn_sget_dbl = make_get_field("JNINativeInterface::GetStaticFieldDouble", true, 2);
    for (std::size_t s = 145; s <= 153; ++s) WriteSlot(vtable, s, fn_sget_int);
    WriteSlot(vtable, 152, fn_sget_flt);
    WriteSlot(vtable, 153, fn_sget_dbl);

    // Slots 104..112 (Set*Field) & 154..162 (SetStatic*Field)
    auto make_set_field = [&](const char* sym, bool is_static, int fp_kind) {
        return reg(sym, [this, write_field, is_static, fp_kind](thunk::GuestCpuState& st) {
            std::lock_guard<std::mutex> lock(mu);
            std::uint64_t val = st.x[3];
            if (fp_kind == 1) val = std::bit_cast<std::uint32_t>(st.GetS(0));
            if (fp_kind == 2) val = std::bit_cast<std::uint64_t>(st.GetD(0));
            write_field(st.x[1], st.x[2], val, is_static);
        });
    };
    const GuestAddr fn_set_int = make_set_field("JNINativeInterface::SetFieldInt", false, 0);
    const GuestAddr fn_set_flt = make_set_field("JNINativeInterface::SetFieldFloat", false, 1);
    const GuestAddr fn_set_dbl = make_set_field("JNINativeInterface::SetFieldDouble", false, 2);
    for (std::size_t s = 104; s <= 112; ++s) WriteSlot(vtable, s, fn_set_int);
    WriteSlot(vtable, 111, fn_set_flt);
    WriteSlot(vtable, 112, fn_set_dbl);

    const GuestAddr fn_sset_int = make_set_field("JNINativeInterface::SetStaticFieldInt", true, 0);
    const GuestAddr fn_sset_flt = make_set_field("JNINativeInterface::SetStaticFieldFloat", true, 1);
    const GuestAddr fn_sset_dbl = make_set_field("JNINativeInterface::SetStaticFieldDouble", true, 2);
    for (std::size_t s = 154; s <= 162; ++s) WriteSlot(vtable, s, fn_sset_int);
    WriteSlot(vtable, 161, fn_sset_flt);
    WriteSlot(vtable, 162, fn_sset_dbl);

    auto prefs = std::make_shared<detail::SharedPrefsStore>();
    if (!cfg.paths.shared_prefs_dir.empty()) prefs->SetStorageDir(cfg.paths.shared_prefs_dir);

    // Smart CallObjectMethod / CallStaticObjectMethod / CallNonvirtualObjectMethod dispatch
    auto make_call_obj = [&](const char* sym, JniCallStyle style, bool nonvirtual) {
        return reg(sym, [this, prefs, style, nonvirtual](thunk::GuestCpuState& st) {
            std::lock_guard<std::mutex> lock(mu);
            ++stats.method_invocations;
            const std::uint64_t mid = nonvirtual ? st.x[3] : st.x[2];
            const std::size_t first_reg = nonvirtual ? 4U : 3U;
            const auto it = members_by_id.find(mid);
            if (it == members_by_id.end()) {
                st.x[0] = 0;
                return;
            }
            const auto& m = it->second;
            if (log::GetLevel() <= log::Level::Debug) {
                log::Debug("FakeJVM", "CallObjectMethod: " + m.name + m.sig);
            }

            std::uint64_t sec_obj = 0;
            if (TryHandleSecurityObjectCallLocked(st.x[1], m, st, style, first_reg, sec_obj)) {
                st.x[0] = sec_obj;
                return;
            }
            std::uint64_t prefs_obj = 0;
            if (TryHandleSharedPrefsObjectCallLocked(*prefs, st.x[1], m, st, style, first_reg, prefs_obj)) {
                st.x[0] = prefs_obj;
                return;
            }

            if (const auto* core = FindDispatchEntry(kCoreObjDispatchTable, m.name)) {
                switch (core->action) {
                    case CoreObjDispatch::FindOrLoadClass: {
                        const auto args = ReadJniArgsLocked(st, style, first_reg, 1);
                        std::string desc = ExtractFirstStringArgLocked(args[0]);
                        if (!desc.empty()) {
                            std::replace(desc.begin(), desc.end(), '.', '/');
                            st.x[0] = FindOrCreateClassLocked(desc);
                            return;
                        }
                        break;
                    }
                    case CoreObjDispatch::GetAssets:
                        if (asset_manager_handle == 0) {
                            asset_manager_handle = CreateObjectLocked("android/content/res/AssetManager");
                        }
                        st.x[0] = asset_manager_handle;
                        return;
                    case CoreObjDispatch::GetConfiguration:
                        st.x[0] = CreateConfigurationLocked();
                        return;
                    case CoreObjDispatch::GetDisplayMetrics:
                        st.x[0] = CreateDisplayMetricsLocked();
                        return;
                    case CoreObjDispatch::GetApplication:
                        st.x[0] = (activity_handle != 0) ? activity_handle : st.x[1];
                        return;
                }
            }

            std::uint64_t fmod_obj = 0;
            if (TryHandleFmodObjectCallLocked(m, st, style, first_reg, fmod_obj)) {
                st.x[0] = fmod_obj;
                return;
            }
            const std::size_t rp_pos = m.sig.find(')');
            if (rp_pos != std::string::npos && rp_pos + 1 < m.sig.size() && m.sig[rp_pos + 1] == '[') {
                const bool is_byte = (rp_pos + 2 < m.sig.size() && m.sig[rp_pos + 2] == 'B');
                st.x[0] = CreateArrayLocked(is_byte ? JniObjKind::ByteArray : JniObjKind::PrimitiveArray,
                                            0, is_byte ? 1U : 8U);
                return;
            }

            const std::string ret_cls = ParseReturnClass(m.sig);
            if (m.name == "getParent" && ret_cls == "java/lang/ThreadGroup") {
                st.x[0] = 0;
                return;
            }
            std::uint64_t http_obj = 0;
            if (TryHandleHttpClientObjectCallLocked(st.x[1], m, st, style, first_reg, http_obj)) {
                st.x[0] = http_obj;
                return;
            }
            std::uint64_t lobby_obj = 0;
            if (TryHandleLobbyObjectCallLocked(m, st, style, first_reg, ret_cls, lobby_obj)) {
                st.x[0] = lobby_obj;
                return;
            }
            std::uint64_t cocos_obj = 0;
            if (TryHandleCocosObjectCallLocked(st.x[1], m, ret_cls, cocos_obj)) {
                st.x[0] = cocos_obj;
                return;
            }
            std::uint64_t plat_obj = 0;
            if (TryHandleAppPlatformObjectCallLocked(st.x[1], m, ret_cls, plat_obj)) {
                st.x[0] = plat_obj;
                return;
            }
            if (ret_cls == "java/lang/String") {
                st.x[0] = CreateStringLocked({});
                return;
            }
            if (ret_cls == "androidx/core/graphics/Insets") {
                const std::uint64_t ins = CreateObjectLocked(ret_cls, {}, JniRefKind::Local);
                auto& f = objects[ins].fields;
                f["left"] = 0;
                f["top"] = 0;
                f["right"] = 0;
                f["bottom"] = 0;
                st.x[0] = ins;
                return;
            }
            st.x[0] = CreateObjectLocked(ret_cls, {}, JniRefKind::Local);
        });
    };

    // Typed primitive Call*Method* / CallStatic*Method* / CallNonvirtual*Method*
    auto make_call_prim = [&](const char* sym, JniCallStyle style, bool nonvirtual) {
        return reg(sym, [this, prefs, style, nonvirtual](thunk::GuestCpuState& st) {
            const std::uint64_t mid = nonvirtual ? st.x[3] : st.x[2];
            if (mid != 0) {
                auto fast_ret = [&](std::uint64_t val) noexcept {
                    fast_method_invocations.fetch_add(1, std::memory_order_relaxed);
                    st.x[0] = val;
                };
                if (mid == hot_mid_tick.load(std::memory_order_relaxed) &&
                    !has_pending_tick_actions.load(std::memory_order_acquire)) { fast_ret(0); return; }
                if (mid == hot_mid_get_free_memory.load(std::memory_order_relaxed)) { fast_ret((cfg.device_profile.total_memory_bytes * 3ULL) / 4ULL); return; }
                if (mid == hot_mid_get_caret_pos.load(std::memory_order_relaxed)) { fast_ret(bedrock_caret_pos.load(std::memory_order_acquire)); return; }
                if (mid == hot_mid_is_app_state_active.load(std::memory_order_relaxed)) { fast_ret(1); return; }
                if (mid == hot_mid_get_num_cores.load(std::memory_order_relaxed)) { fast_ret(cfg.device_profile.cpu_cores); return; }
                if (mid == hot_mid_get_time_from_start.load(std::memory_order_relaxed)) { fast_ret(ElapsedMsSinceProcessStart()); return; }
                if (mid == hot_mid_get_screen_width.load(std::memory_order_relaxed)) { fast_ret(atomic_window_width.load(std::memory_order_acquire)); return; }
                if (mid == hot_mid_get_screen_height.load(std::memory_order_relaxed)) { fast_ret(atomic_window_height.load(std::memory_order_acquire)); return; }
                if (mid == hot_mid_check_cocos_enabled.load(std::memory_order_relaxed)) { fast_ret(atomic_cocos_enabled.load(std::memory_order_acquire) ? 1ULL : 0ULL); return; }
                if (mid == hot_mid_is_on_wifi.load(std::memory_order_relaxed)) { fast_ret(1ULL); return; }
                if (mid == hot_mid_get_used_memory.load(std::memory_order_relaxed)) { fast_ret(512ULL * 1024 * 1024); return; }
                if (mid == hot_mid_get_pss_memory.load(std::memory_order_relaxed)) { fast_ret(512ULL * 1024 * 1024); return; }
            }

            GuestTickAction tick_action{};
            PendingCocosFontTask font_task{};
            PendingLobbyAction lobby_action{};
            PendingHttpAction http_action{};
            PendingFmodAudioAction fmod_audio_action{};
            {
                std::lock_guard<std::mutex> lock(mu);
                ++stats.method_invocations;
                st.x[0] = 0;
                const std::size_t first_reg = nonvirtual ? 4U : 3U;
                const auto it = members_by_id.find(mid);
                if (it == members_by_id.end()) {
                    st.SetD(0, 0.0);
                    return;
                }
                const std::string& nm = it->second.name;
                if (nm == "postPyErrorDump") {
                    const auto args = ReadJniArgsLocked(st, style, first_reg, 2);
                    log::Warn("GuestPy", "postPyErrorDump [" + ExtractFirstStringArgLocked(args[0]) +
                                             "]: " + ExtractFirstStringArgLocked(args[1]));
                    return;
                }
                if (log::GetLevel() <= log::Level::Debug) {
                    log::Debug("FakeJVM", "CallMethod: " + nm + it->second.sig);
                }
                if (nm == "tick" && !pending_tick_actions.empty()) {
                    st.SetD(0, 0.0);
                    tick_action = std::move(pending_tick_actions.front());
                    pending_tick_actions.erase(pending_tick_actions.begin());
                    has_pending_tick_actions.store(!pending_tick_actions.empty(), std::memory_order_release);
                } else {
                    if (TryHandleSharedPrefsPrimCallLocked(*prefs, st.x[1], it->second, st, style, first_reg)) {
                        return;
                    }
                    st.SetD(0, 0.0);
                    std::uint64_t sec_val = 0;
                    if (TryHandleSecurityPrimCallLocked(st.x[1], it->second, st, style, first_reg, sec_val)) {
                        st.x[0] = sec_val;
                        return;
                    }
                    if (TryHandleInputEventGetterLocked(st.x[1], nm, st, style, first_reg)) return;
                    if (TryHandleFmodPrimCallLocked(st.x[1], it->second, st, style, first_reg, fmod_audio_action)) {
                        // Execute blocking audio output write/close outside mu below if pending.
                    } else if (TryHandleHttpClientPrimCallLocked(st.x[1], it->second, st, style, first_reg, http_action)) {
                        // Execute blocking HTTP/stream callback outside mu below if pending.
                    } else if (TryHandleLobbyPrimCallLocked(it->second, st, style, first_reg, lobby_action)) {
                        // Execute blocking lobby HTTP action outside mu below if pending.
                    } else if (TryHandleCocosPrimCallLocked(st.x[1], it->second, st, style, first_reg, font_task)) {
                        // Execute synchronous font bitmap callback outside mu below if pending.
                    } else {
                        (void)TryHandleAppPlatformPrimCallLocked(st.x[1], it->second, st, style, first_reg);
                        return;
                    }
                }
            }

            if (fmod_audio_action.kind != PendingFmodAudioAction::Kind::None) {
                ExecutePendingFmodAudioAction(fmod_audio_action, st);
            }
            if (http_action.kind != PendingHttpAction::Kind::None) {
                ExecutePendingHttpAction(http_action);
            }
            if (lobby_action.kind != PendingLobbyAction::Kind::None) {
                ExecutePendingLobbyAction(lobby_action);
            }
            if (font_task.pending) {
                ExecuteCocosFontBitmapTask(font_task);
            }
            if (tick_action.fn_ptr != 0) {
                if (auto* inv = thunks.callback_invoker()) {
                    auto res = inv->InvokeGuestCallback(
                        tick_action.fn_ptr, tick_action.x0, tick_action.x1,
                        tick_action.x2, tick_action.x3, tick_action.x4);
                    if (res) {
                        log::Info("JsBridge", tick_action.label + " (on tick) OK");
                    } else {
                        log::Warn("JsBridge", tick_action.label + " (on tick) STOP: " + res.error());
                    }
                }
            }
            if (tick_action.cleanup_ref != 0) {
                std::lock_guard<std::mutex> lock(mu);
                DeleteRefLocked(tick_action.cleanup_ref);
            }
        });
    };

    const GuestAddr prim[3] = {
        make_call_prim("JNINativeInterface::CallPrimMethod", JniCallStyle::Direct, false),
        make_call_prim("JNINativeInterface::CallPrimMethodV", JniCallStyle::VaList, false),
        make_call_prim("JNINativeInterface::CallPrimMethodA", JniCallStyle::Array, false),
    };
    const GuestAddr nv_prim[3] = {
        make_call_prim("JNINativeInterface::CallNonvirtualPrim", JniCallStyle::Direct, true),
        make_call_prim("JNINativeInterface::CallNonvirtualPrimV", JniCallStyle::VaList, true),
        make_call_prim("JNINativeInterface::CallNonvirtualPrimA", JniCallStyle::Array, true),
    };
    const GuestAddr obj[3] = {
        make_call_obj("JNINativeInterface::CallObjectMethod", JniCallStyle::Direct, false),
        make_call_obj("JNINativeInterface::CallObjectMethodV", JniCallStyle::VaList, false),
        make_call_obj("JNINativeInterface::CallObjectMethodA", JniCallStyle::Array, false),
    };
    const GuestAddr nv_obj[3] = {
        make_call_obj("JNINativeInterface::CallNonvirtualObject", JniCallStyle::Direct, true),
        make_call_obj("JNINativeInterface::CallNonvirtualObjectV", JniCallStyle::VaList, true),
        make_call_obj("JNINativeInterface::CallNonvirtualObjectA", JniCallStyle::Array, true),
    };

    for (std::size_t s = 34; s <= 63; ++s) WriteSlot(vtable, s, prim[(s - 34) % 3]);
    for (std::size_t s = 64; s <= 93; ++s) WriteSlot(vtable, s, nv_prim[(s - 64) % 3]);
    for (std::size_t s = 114; s <= 143; ++s) WriteSlot(vtable, s, prim[(s - 114) % 3]);
    for (std::size_t k = 0; k < 3; ++k) {
        WriteSlot(vtable, 34 + k, obj[k]);
        WriteSlot(vtable, 64 + k, nv_obj[k]);
        WriteSlot(vtable, 114 + k, obj[k]);
    }
}

} // namespace nemc::jni
