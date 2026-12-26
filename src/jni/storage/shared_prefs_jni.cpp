// SPDX-License-Identifier: Apache-2.0
// Implements JNI call dispatch for SharedPreferences, Editor, and MainActivity SecureStorageKey.
#include "jni/jvm/fake_jvm_internal.hpp"
#include "jni/storage/shared_prefs_store.hpp"

#include <array>
#include <bit>
#include <cmath>
#include <string>
#include <string_view>

namespace nemc::jni {

namespace {

float ReadJniFloatArg(const thunk::GuestCpuState& st,
                      JniCallStyle style,
                      std::size_t first_reg,
                      std::size_t arg_idx,
                      const mem::FastmemArena& arena) noexcept {
    if (style == JniCallStyle::Array) {
        const GuestAddr ptr = (first_reg < 8U) ? st.x[first_reg] : 0ULL;
        std::uint32_t raw = 0;
        if (ptr != 0 && arena.ReadBytes(ptr + static_cast<std::uint64_t>(arg_idx) * 8ULL, &raw, 4)) {
            return std::bit_cast<float>(raw);
        }
        return 0.0f;
    }
    if (style == JniCallStyle::VaList) {
        const GuestAddr ptr = (first_reg < 8U) ? st.x[first_reg] : 0ULL;
        GuestAddr va_stack = 0;
        GuestAddr vr_top = 0;
        std::int32_t vr_offs = 0;
        if (ptr != 0 && arena.ReadBytes(ptr + 0, &va_stack, 8) &&
            arena.ReadBytes(ptr + 16, &vr_top, 8) && arena.ReadBytes(ptr + 28, &vr_offs, 4)) {
            std::uint64_t bits = 0;
            if (vr_offs < 0 && vr_offs >= -128) {
                const GuestAddr slot = static_cast<GuestAddr>(static_cast<std::int64_t>(vr_top) + vr_offs);
                (void)arena.ReadBytes(slot, &bits, 8);
            } else if (va_stack != 0) {
                (void)arena.ReadBytes(va_stack, &bits, 8);
            }
            if ((bits >> 32) == 0ULL && (bits & 0xFFFFFFFFULL) != 0ULL) {
                return std::bit_cast<float>(static_cast<std::uint32_t>(bits));
            }
            return static_cast<float>(std::bit_cast<double>(bits));
        }
        return 0.0f;
    }
    const std::uint64_t raw_v0 = std::bit_cast<std::uint64_t>(st.GetD(0));
    if ((raw_v0 >> 32) == 0ULL && (raw_v0 & 0xFFFFFFFFULL) != 0ULL) {
        return std::bit_cast<float>(static_cast<std::uint32_t>(raw_v0));
    }
    return static_cast<float>(st.GetD(0));
}

enum class EditorObjAction : std::uint8_t {
    Clear,
    PutBoolean,
    PutFloat,
    PutInt,
    PutLong,
    PutString,
    Remove,
};

struct EditorObjEntry {
    std::string_view name;
    EditorObjAction action;
};

constexpr std::array<EditorObjEntry, 7> kEditorObjTable = {{
    {"clear",      EditorObjAction::Clear},
    {"putBoolean", EditorObjAction::PutBoolean},
    {"putFloat",   EditorObjAction::PutFloat},
    {"putInt",     EditorObjAction::PutInt},
    {"putLong",    EditorObjAction::PutLong},
    {"putString",  EditorObjAction::PutString},
    {"remove",     EditorObjAction::Remove},
}};
static_assert(IsSortedDispatchTable(kEditorObjTable), "kEditorObjTable must stay sorted");

enum class PrefsPrimAction : std::uint8_t {
    Contains,
    GetBoolean,
    GetFloat,
    GetInt,
    GetLong,
};

struct PrefsPrimEntry {
    std::string_view name;
    PrefsPrimAction action;
};

constexpr std::array<PrefsPrimEntry, 5> kPrefsPrimTable = {{
    {"contains",   PrefsPrimAction::Contains},
    {"getBoolean", PrefsPrimAction::GetBoolean},
    {"getFloat",   PrefsPrimAction::GetFloat},
    {"getInt",     PrefsPrimAction::GetInt},
    {"getLong",    PrefsPrimAction::GetLong},
}};
static_assert(IsSortedDispatchTable(kPrefsPrimTable), "kPrefsPrimTable must stay sorted");

} // namespace

bool FakeJvm::Impl::TryHandleSharedPrefsObjectCallLocked(detail::SharedPrefsStore& store,
                                                         std::uint64_t receiver_id,
                                                         const JniMemberRecord& m,
                                                         const thunk::GuestCpuState& st,
                                                         JniCallStyle style,
                                                         std::size_t first_reg,
                                                         std::uint64_t& out_obj) {
    if (!store.HasStorageDir()) {
        const auto paths = cfg.paths.shared_prefs_dir.empty()
            ? RuntimePaths::FromCacheDir("./cache")
            : cfg.paths;
        store.SetStorageDir(paths.shared_prefs_dir);
    }

    if (m.name == "getSharedPreferences") {
        const auto args = ReadJniArgsLocked(st, style, first_reg, 2);
        std::string name = ExtractFirstStringArgLocked(args[0]);
        if (name.empty()) name = "default";
        (void)store.LoadFile(name);
        out_obj = CreateObjectLocked("android/content/SharedPreferences", name, JniRefKind::Local);
        return true;
    }
    if (m.name == "getDefaultSharedPreferences") {
        const std::string name = "default_preferences";
        (void)store.LoadFile(name);
        out_obj = CreateObjectLocked("android/content/SharedPreferences", name, JniRefKind::Local);
        return true;
    }
    if (m.name == "getSecureStorageKey") {
        const bool takes_key = (m.sig.find("Ljava/lang/String;") != std::string::npos) &&
                               (m.sig.find("()") == std::string::npos);
        std::string key = "_default";
        if (takes_key) {
            const auto args = ReadJniArgsLocked(st, style, first_reg, 1);
            const std::string k = ExtractFirstStringArgLocked(args[0]);
            if (!k.empty()) key = k;
        }
        const auto& obj = store.LoadFile(detail::kSecureStoragePrefName);
        std::string val;
        if (auto it = obj.find(key); it != obj.end() && it->second.kind == JsonValue::Kind::String) {
            val = it->second.str_val;
        }
        out_obj = CreateStringLocked(val);
        return true;
    }

    auto oit = objects.find(receiver_id);
    if (oit == objects.end()) return false;
    auto cit = class_names_by_id.find(oit->second.class_id);
    if (cit == class_names_by_id.end()) return false;
    const std::string& recv_cls = cit->second;
    const std::string pref_name = oit->second.text;

    if (recv_cls == "android/content/SharedPreferences") {
        if (m.name == "edit") {
            out_obj = CreateObjectLocked("android/content/SharedPreferences$Editor",
                                         pref_name, JniRefKind::Local);
            store.BeginEdit(out_obj, pref_name);
            return true;
        }
        if (m.name == "getString") {
            const auto args = ReadJniArgsLocked(st, style, first_reg, 2);
            const std::string key = ExtractFirstStringArgLocked(args[0]);
            const auto& obj = store.LoadFile(pref_name);
            if (auto it = obj.find(key); it != obj.end() && it->second.kind == JsonValue::Kind::String) {
                out_obj = CreateStringLocked(it->second.str_val);
            } else {
                out_obj = (args[1] == 0ULL)
                    ? 0ULL
                    : CreateStringLocked(ExtractFirstStringArgLocked(args[1]));
            }
            return true;
        }
    }
    if (recv_cls == "android/content/SharedPreferences$Editor") {
        const auto* entry = FindDispatchEntry(kEditorObjTable, m.name);
        if (!entry) return false;
        switch (entry->action) {
            case EditorObjAction::PutString: {
                const auto args = ReadJniArgsLocked(st, style, first_reg, 2);
                const std::string key = ExtractFirstStringArgLocked(args[0]);
                if (args[1] == 0ULL) {
                    store.StageRemove(receiver_id, pref_name, key);
                } else {
                    store.StagePut(receiver_id, pref_name, key,
                                   JsonValue::FromString(ExtractFirstStringArgLocked(args[1])));
                }
                break;
            }
            case EditorObjAction::PutInt: {
                const auto args = ReadJniArgsLocked(st, style, first_reg, 2);
                store.StagePut(receiver_id, pref_name, ExtractFirstStringArgLocked(args[0]),
                               JsonValue::FromInt(static_cast<std::int32_t>(args[1])));
                break;
            }
            case EditorObjAction::PutLong: {
                const auto args = ReadJniArgsLocked(st, style, first_reg, 2);
                store.StagePut(receiver_id, pref_name, ExtractFirstStringArgLocked(args[0]),
                               JsonValue::FromInt(static_cast<std::int64_t>(args[1])));
                break;
            }
            case EditorObjAction::PutFloat: {
                const auto args = ReadJniArgsLocked(st, style, first_reg, 2);
                const float fv = ReadJniFloatArg(st, style, first_reg, 1, arena);
                store.StagePut(receiver_id, pref_name, ExtractFirstStringArgLocked(args[0]),
                               JsonValue::FromDouble(std::isfinite(fv) ? static_cast<double>(fv) : 0.0));
                break;
            }
            case EditorObjAction::PutBoolean: {
                const auto args = ReadJniArgsLocked(st, style, first_reg, 2);
                store.StagePut(receiver_id, pref_name, ExtractFirstStringArgLocked(args[0]),
                               JsonValue::FromBool(args[1] != 0ULL));
                break;
            }
            case EditorObjAction::Remove: {
                const auto args = ReadJniArgsLocked(st, style, first_reg, 1);
                store.StageRemove(receiver_id, pref_name, ExtractFirstStringArgLocked(args[0]));
                break;
            }
            case EditorObjAction::Clear:
                store.StageClear(receiver_id, pref_name);
                break;
        }
        out_obj = receiver_id;
        return true;
    }
    return false;
}

bool FakeJvm::Impl::TryHandleSharedPrefsPrimCallLocked(detail::SharedPrefsStore& store,
                                                       std::uint64_t receiver_id,
                                                       const JniMemberRecord& m,
                                                       thunk::GuestCpuState& st,
                                                       JniCallStyle style,
                                                       std::size_t first_reg) {
    if (!store.HasStorageDir()) {
        const auto paths = cfg.paths.shared_prefs_dir.empty()
            ? RuntimePaths::FromCacheDir("./cache")
            : cfg.paths;
        store.SetStorageDir(paths.shared_prefs_dir);
    }

    if (m.name == "setSecureStorageKey") {
        const bool two_args = (m.sig.find("Ljava/lang/String;Ljava/lang/String;") != std::string::npos);
        if (two_args) {
            const auto args = ReadJniArgsLocked(st, style, first_reg, 2);
            const std::string key = ExtractFirstStringArgLocked(args[0]);
            const std::string val = ExtractFirstStringArgLocked(args[1]);
            (void)store.SetImmediateString(detail::kSecureStoragePrefName, key.empty() ? "_default" : key,
                                           args[1] != 0ULL, val);
        } else {
            const auto args = ReadJniArgsLocked(st, style, first_reg, 1);
            (void)store.SetImmediateString(detail::kSecureStoragePrefName, "_default", args[0] != 0ULL,
                                           ExtractFirstStringArgLocked(args[0]));
        }
        st.x[0] = 0;
        return true;
    }

    auto oit = objects.find(receiver_id);
    if (oit == objects.end()) return false;
    auto cit = class_names_by_id.find(oit->second.class_id);
    if (cit == class_names_by_id.end()) return false;
    const std::string& recv_cls = cit->second;
    const std::string pref_name = oit->second.text;

    if (recv_cls == "android/content/SharedPreferences$Editor") {
        if (m.name == "apply") {
            (void)store.CommitEdit(receiver_id, pref_name);
            st.x[0] = 0;
            return true;
        }
        if (m.name == "commit") {
            st.x[0] = store.CommitEdit(receiver_id, pref_name) ? 1ULL : 0ULL;
            return true;
        }
    }
    if (recv_cls == "android/content/SharedPreferences") {
        const auto* entry = FindDispatchEntry(kPrefsPrimTable, m.name);
        if (!entry) return false;
        const auto& obj = store.LoadFile(pref_name);
        switch (entry->action) {
            case PrefsPrimAction::Contains: {
                const auto args = ReadJniArgsLocked(st, style, first_reg, 1);
                st.x[0] = obj.contains(ExtractFirstStringArgLocked(args[0])) ? 1ULL : 0ULL;
                return true;
            }
            case PrefsPrimAction::GetInt: {
                const auto args = ReadJniArgsLocked(st, style, first_reg, 2);
                const std::string key = ExtractFirstStringArgLocked(args[0]);
                std::int32_t res = static_cast<std::int32_t>(args[1]);
                if (auto it = obj.find(key); it != obj.end() && it->second.kind == JsonValue::Kind::Int64) {
                    res = static_cast<std::int32_t>(it->second.int_val);
                }
                st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(res));
                return true;
            }
            case PrefsPrimAction::GetLong: {
                const auto args = ReadJniArgsLocked(st, style, first_reg, 2);
                const std::string key = ExtractFirstStringArgLocked(args[0]);
                std::int64_t res = static_cast<std::int64_t>(args[1]);
                if (auto it = obj.find(key); it != obj.end() && it->second.kind == JsonValue::Kind::Int64) {
                    res = it->second.int_val;
                }
                st.x[0] = static_cast<std::uint64_t>(res);
                return true;
            }
            case PrefsPrimAction::GetFloat: {
                const auto args = ReadJniArgsLocked(st, style, first_reg, 2);
                const std::string key = ExtractFirstStringArgLocked(args[0]);
                float res = ReadJniFloatArg(st, style, first_reg, 1, arena);
                if (auto it = obj.find(key); it != obj.end()) {
                    if (it->second.kind == JsonValue::Kind::Double) res = static_cast<float>(it->second.double_val);
                    else if (it->second.kind == JsonValue::Kind::Int64) res = static_cast<float>(it->second.int_val);
                }
                st.SetS(0, res);
                return true;
            }
            case PrefsPrimAction::GetBoolean: {
                const auto args = ReadJniArgsLocked(st, style, first_reg, 2);
                const std::string key = ExtractFirstStringArgLocked(args[0]);
                bool res = (args[1] != 0ULL);
                if (auto it = obj.find(key); it != obj.end() && it->second.kind == JsonValue::Kind::Bool) {
                    res = it->second.bool_val;
                }
                st.x[0] = res ? 1ULL : 0ULL;
                return true;
            }
        }
    }
    return false;
}

} // namespace nemc::jni
