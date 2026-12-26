// SPDX-License-Identifier: Apache-2.0
// Implements atomic JSON-backed Android SharedPreferences & SecureStorageKey persistence.
#include "jni/storage/shared_prefs_store.hpp"
#include "nemc/common/atomic_file.hpp"
#include "nemc/common/log.hpp"

#include <utility>

namespace nemc::jni::detail {

void SharedPrefsStore::SetStorageDir(const std::filesystem::path& dir) {
    if (!dir.empty()) storage_dir_ = dir;
}

const JsonObject& SharedPrefsStore::LoadFile(std::string_view pref_name) {
    const std::string safe = SanitizeFilenameComponent(pref_name, "default");
    auto it = files_.find(safe);
    if (it != files_.end()) return it->second;
    JsonObject loaded;
    if (!storage_dir_.empty()) {
        const auto path = storage_dir_ / (safe + ".json");
        if (auto txt = ReadFileText(path, 2U * 1024U * 1024U); txt) {
            if (auto parsed = ParseJsonObject(txt.value()); parsed) {
                loaded = std::move(parsed.value());
            }
        }
    }
    return files_.emplace(safe, std::move(loaded)).first->second;
}

bool SharedPrefsStore::SaveFile(const std::string& safe, const JsonObject& obj) const {
    if (storage_dir_.empty()) return true;
    const auto path = storage_dir_ / (safe + ".json");
    auto wr = AtomicWriteFile(path, SerializeJsonObject(obj));
    if (!wr) {
        log::Warn("SharedPrefs", "Failed to persist " + HostPathToUtf8(path) + ": " + wr.error());
        return false;
    }
    return true;
}

void SharedPrefsStore::BeginEdit(std::uint64_t editor_id, std::string_view pref_name) {
    const std::string safe = SanitizeFilenameComponent(pref_name, "default");
    (void)LoadFile(safe);
    editors_[editor_id] = PendingEdit{.safe_name = safe};
}

void SharedPrefsStore::StagePut(std::uint64_t editor_id, std::string_view pref_name,
                                std::string key, JsonValue val) {
    auto& ed = EnsureEditor(editor_id, pref_name);
    ed.removals.erase(key);
    ed.puts[std::move(key)] = std::move(val);
}

void SharedPrefsStore::StageRemove(std::uint64_t editor_id, std::string_view pref_name,
                                   const std::string& key) {
    auto& ed = EnsureEditor(editor_id, pref_name);
    ed.puts.erase(key);
    ed.removals.insert(key);
}

void SharedPrefsStore::StageClear(std::uint64_t editor_id, std::string_view pref_name) {
    auto& ed = EnsureEditor(editor_id, pref_name);
    ed.clear_all = true;
    ed.puts.clear();
    ed.removals.clear();
}

bool SharedPrefsStore::CommitEdit(std::uint64_t editor_id, std::string_view pref_name) {
    auto& ed = EnsureEditor(editor_id, pref_name);
    const std::string safe = ed.safe_name;
    (void)LoadFile(safe);
    auto& target = files_[safe];
    if (ed.clear_all) target.clear();
    for (const auto& rk : ed.removals) target.erase(rk);
    for (const auto& [k, v] : ed.puts) target[k] = v;
    editors_.erase(editor_id);
    return SaveFile(safe, target);
}

bool SharedPrefsStore::SetImmediateString(std::string_view pref_name, const std::string& key,
                                          bool has_val, std::string val) {
    const std::string safe = SanitizeFilenameComponent(pref_name, "default");
    (void)LoadFile(safe);
    auto& target = files_[safe];
    if (has_val) target[key] = JsonValue::FromString(std::move(val));
    else target.erase(key);
    return SaveFile(safe, target);
}

SharedPrefsStore::PendingEdit& SharedPrefsStore::EnsureEditor(std::uint64_t editor_id,
                                                              std::string_view pref_name) {
    auto it = editors_.find(editor_id);
    if (it == editors_.end()) {
        const std::string safe = SanitizeFilenameComponent(pref_name, "default");
        it = editors_.emplace(editor_id, PendingEdit{.safe_name = safe}).first;
    }
    return it->second;
}

} // namespace nemc::jni::detail
