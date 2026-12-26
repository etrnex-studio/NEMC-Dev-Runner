// SPDX-License-Identifier: Apache-2.0
// Atomic JSON-backed Android SharedPreferences & SecureStorageKey store under <profile>/shared_prefs.
#pragma once

#include "nemc/common/json_mini.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

namespace nemc::jni::detail {

inline constexpr std::string_view kSecureStoragePrefName = "_secure_storage";

class SharedPrefsStore {
public:
    struct PendingEdit {
        std::string safe_name;
        bool clear_all = false;
        std::unordered_set<std::string> removals;
        JsonObject puts;
    };

    void SetStorageDir(const std::filesystem::path& dir);
    [[nodiscard]] bool HasStorageDir() const noexcept { return !storage_dir_.empty(); }

    const JsonObject& LoadFile(std::string_view pref_name);
    bool SaveFile(const std::string& safe, const JsonObject& obj) const;
    void BeginEdit(std::uint64_t editor_id, std::string_view pref_name);
    void StagePut(std::uint64_t editor_id, std::string_view pref_name,
                  std::string key, JsonValue val);
    void StageRemove(std::uint64_t editor_id, std::string_view pref_name, const std::string& key);
    void StageClear(std::uint64_t editor_id, std::string_view pref_name);
    bool CommitEdit(std::uint64_t editor_id, std::string_view pref_name);
    bool SetImmediateString(std::string_view pref_name, const std::string& key,
                            bool has_val, std::string val);

private:
    PendingEdit& EnsureEditor(std::uint64_t editor_id, std::string_view pref_name);

    std::filesystem::path storage_dir_;
    std::unordered_map<std::string, JsonObject> files_;
    std::unordered_map<std::uint64_t, PendingEdit> editors_;
};

} // namespace nemc::jni::detail
