// SPDX-License-Identifier: Apache-2.0
// Implements L0 profile.json load/create with atomic persistence and OS entropy seed generation.
#include "nemc/common/profile_store.hpp"
#include "nemc/common/atomic_file.hpp"
#include "nemc/common/json_mini.hpp"

#include <array>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <random>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#endif

namespace nemc {

namespace {

std::string GenerateRandomSeedHex32() {
    std::array<std::uint8_t, 16> bytes{};
    bool filled = false;
#ifdef _WIN32
    filled = (::BCryptGenRandom(nullptr, bytes.data(), static_cast<ULONG>(bytes.size()),
                                BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0);
#endif
    if (!filled) {
        std::random_device rd;
        std::mt19937_64 gen(
            (static_cast<std::uint64_t>(rd()) << 32) ^ static_cast<std::uint64_t>(rd()) ^
            static_cast<std::uint64_t>(std::chrono::high_resolution_clock::now().time_since_epoch().count()));
        for (std::size_t i = 0; i < bytes.size(); ++i) {
            bytes[i] = static_cast<std::uint8_t>(gen() & 0xFFU);
        }
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out = "prof-";
    out.reserve(5U + bytes.size() * 2U);
    for (const std::uint8_t b : bytes) {
        out.push_back(kHex[(b >> 4) & 0xFU]);
        out.push_back(kHex[b & 0xFU]);
    }
    return out;
}

std::string CurrentUtcIso8601() {
    const std::time_t now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    std::tm utc{};
#ifdef _WIN32
    (void)gmtime_s(&utc, &now);
#else
    (void)gmtime_r(&now, &utc);
#endif
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02dZ",
                  utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday,
                  utc.tm_hour, utc.tm_min, utc.tm_sec);
    return std::string(buf);
}

std::string InferProfileId(const std::filesystem::path& profile_dir, std::string_view fallback) {
    if (!fallback.empty()) return SanitizeFilenameComponent(fallback, "default");
    const std::string leaf = HostPathToUtf8(profile_dir.filename());
    return SanitizeFilenameComponent(leaf, "default");
}

} // namespace

Result<ProfileMetadata> LoadOrCreateProfileMetadata(
    const std::filesystem::path& profile_dir,
    std::string_view fallback_profile_id) {
    if (profile_dir.empty()) {
        return Result<ProfileMetadata>::Err("LoadOrCreateProfileMetadata: empty profile_dir");
    }
    const std::filesystem::path meta_path = profile_dir / "profile.json";
    if (auto txt = ReadFileText(meta_path, 64U * 1024U); txt) {
        if (auto parsed = ParseJsonObject(txt.value()); parsed) {
            const auto& obj = parsed.value();
            auto seed_it = obj.find("device_seed");
            if (seed_it != obj.end() && seed_it->second.kind == JsonValue::Kind::String &&
                !seed_it->second.str_val.empty()) {
                ProfileMetadata meta{};
                if (auto ver = obj.find("schema_version");
                    ver != obj.end() && ver->second.kind == JsonValue::Kind::Int64) {
                    meta.schema_version = ver->second.int_val;
                }
                if (auto pid = obj.find("profile_id");
                    pid != obj.end() && pid->second.kind == JsonValue::Kind::String) {
                    meta.profile_id = pid->second.str_val;
                } else {
                    meta.profile_id = InferProfileId(profile_dir, fallback_profile_id);
                }
                meta.device_seed = seed_it->second.str_val;
                if (auto ts = obj.find("created_at");
                    ts != obj.end() && ts->second.kind == JsonValue::Kind::String) {
                    meta.created_at = ts->second.str_val;
                }
                return Result<ProfileMetadata>::Ok(std::move(meta));
            }
        }
    }

    ProfileMetadata meta{};
    meta.schema_version = 1;
    meta.profile_id = InferProfileId(profile_dir, fallback_profile_id);
    meta.device_seed = GenerateRandomSeedHex32();
    meta.created_at = CurrentUtcIso8601();

    JsonObject obj;
    obj["schema_version"] = JsonValue::FromInt(meta.schema_version);
    obj["profile_id"] = JsonValue::FromString(meta.profile_id);
    obj["device_seed"] = JsonValue::FromString(meta.device_seed);
    obj["created_at"] = JsonValue::FromString(meta.created_at);

    if (auto wr = AtomicWriteFile(meta_path, SerializeJsonObject(obj)); !wr) {
        return Result<ProfileMetadata>::Err(wr.error());
    }
    return Result<ProfileMetadata>::Ok(std::move(meta));
}

} // namespace nemc
