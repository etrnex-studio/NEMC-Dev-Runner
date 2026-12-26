// SPDX-License-Identifier: Apache-2.0
// L0 zero-dependency JSON/JSONC parser for --world-config with strict warn-and-default fallback.
// Supports file path or inline JSON object, enum string aliases, range checks, and safe defaults.
#pragma once

#include "nemc/common/atomic_file.hpp"
#include "nemc/common/json_mini.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace nemc {

struct WorldBasicInfo {
    int game_type = 1;                 // 0=survival, 1=creative, 2=adventure
    int difficulty = 0;                // 0=peaceful, 1=easy, 2=normal, 3=hard
    std::optional<std::string> level_name;
    int player_permission_level = 1;   // 0=visitor, 1=member, 2=operator
};

struct WorldCheatInfo {
    bool enable = true;
    bool keep_inventory = true;
    bool daylight_cycle = true;
    bool weather_cycle = true;
    bool mob_spawn = true;
    std::optional<bool> mob_loot;
    std::optional<bool> tile_drops;
    std::optional<bool> entities_drop_loot;
    std::optional<bool> always_day;
    std::optional<bool> command_blocks_enabled;
    std::optional<int> random_tick_speed; // 0..4096
};

struct WorldOptionInfo { std::map<std::string, bool> bools; std::map<std::string, int> ints; };
struct WorldPlayerInfo { std::string user_name = "DevPlayer"; std::string user_id = "10001"; };

struct WorldCreationConfig {
    std::string seed = "12345";
    bool bonus_chest = false;
    bool start_with_map = false;
    int multiplayer_game_type = 0; // 0..3
    WorldBasicInfo basic_info{};
    WorldCheatInfo cheat_info{};
    WorldOptionInfo option_info{};
    WorldPlayerInfo player_info{};
};

struct WorldConfigParseResult {
    WorldCreationConfig config{};
    std::vector<std::string> warnings;
    bool loaded_from_file = false;
    bool loaded_from_inline_json = false;
};

namespace world_config_detail {

inline std::string ToLowerAscii(std::string_view s) {
    std::string out(s);
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

inline std::string_view StripUtf8Bom(std::string_view raw) noexcept {
    if (raw.size() >= 3U && static_cast<unsigned char>(raw[0]) == 0xEFU &&
        static_cast<unsigned char>(raw[1]) == 0xBBU && static_cast<unsigned char>(raw[2]) == 0xBFU) {
        raw.remove_prefix(3U);
    }
    return raw;
}

inline Result<std::string> StripBomAndJsoncComments(std::string_view raw) {
    raw = StripUtf8Bom(raw);
    std::string out;
    out.reserve(raw.size());
    bool in_str = false;
    for (std::size_t i = 0, n = raw.size(); i < n;) {
        const char c = raw[i], nxt = (i + 1U < n) ? raw[i + 1U] : '\0';
        if (in_str) {
            out.push_back(c);
            if (c == '\\' && i + 1U < n) { out.push_back(nxt); i += 2U; continue; }
            if (c == '"') in_str = false;
            ++i; continue;
        }
        if (c == '"') { in_str = true; out.push_back(c); ++i; continue; }
        if (c == '/' && nxt == '/') { for (i += 2U; i < n && raw[i] != '\n'; ++i) {} continue; }
        if (c == '/' && nxt == '*') {
            bool closed = false;
            for (i += 2U; i + 1U < n; ++i) {
                if (raw[i] == '*' && raw[i + 1U] == '/') { i += 2U; closed = true; break; }
                if (raw[i] == '\n') out.push_back('\n');
            }
            if (!closed) return Result<std::string>::Err("Unterminated block comment in world config");
            continue;
        }
        out.push_back(c); ++i;
    }
    return Result<std::string>::Ok(std::move(out));
}

class WorldJsonCursor {
public:
    explicit WorldJsonCursor(std::string_view text) noexcept : s_(text) {}
    void SkipWs() noexcept {
        while (pos_ < s_.size() && std::isspace(static_cast<unsigned char>(s_[pos_])) != 0) ++pos_;
    }
    bool AtEnd() const noexcept { return pos_ >= s_.size(); }
    char Peek() const noexcept { return pos_ < s_.size() ? s_[pos_] : '\0'; }
    bool Consume(char ch) noexcept { return pos_ < s_.size() && s_[pos_] == ch ? (++pos_, true) : false; }

    static Result<JsonValue> DecodeScalar(std::string_view literal) {
        auto parsed = ParseJsonObject("{\"v\":" + std::string(literal) + "}");
        return parsed ? Result<JsonValue>::Ok(std::move(parsed.value().at("v")))
                      : Result<JsonValue>::Err(parsed.error());
    }

    Result<std::string> ParseString() {
        if (Peek() != '"') return Result<std::string>::Err("Expected JSON string");
        const std::size_t start = pos_++;
        bool has_escape = false;
        while (pos_ < s_.size()) {
            const char c = s_[pos_++];
            if (c == '"') {
                if (!has_escape) return Result<std::string>::Ok(std::string(s_.substr(start + 1U, pos_ - start - 2U)));
                auto v = DecodeScalar(s_.substr(start, pos_ - start));
                return v ? Result<std::string>::Ok(std::move(v.value().str_val)) : Result<std::string>::Err(v.error());
            }
            if (static_cast<unsigned char>(c) < 0x20U) return Result<std::string>::Err("Control char in JSON string");
            if (c == '\\') {
                has_escape = true;
                if (pos_ >= s_.size()) return Result<std::string>::Err("Truncated JSON escape");
                ++pos_;
            }
        }
        return Result<std::string>::Err("Unterminated JSON string");
    }

    Result<std::optional<JsonValue>> ReadScalarOrSkip(int depth = 0) {
        SkipWs();
        const char c = Peek();
        if (c == '{' || c == '[') {
            if (auto r = SkipValue(depth); !r) return Result<std::optional<JsonValue>>::Err(r.error());
            return Result<std::optional<JsonValue>>::Ok(std::nullopt);
        }
        if (c == '"') {
            auto s = ParseString();
            return s ? Result<std::optional<JsonValue>>::Ok(JsonValue::FromString(std::move(s.value())))
                     : Result<std::optional<JsonValue>>::Err(s.error());
        }
        const std::size_t start = pos_;
        while (pos_ < s_.size()) {
            const char ch = s_[pos_];
            if (std::isspace(static_cast<unsigned char>(ch)) != 0 ||
                ch == ',' || ch == '}' || ch == ']' || ch == '"' || ch == '{' || ch == '[' || ch == ':') break;
            ++pos_;
        }
        if (pos_ == start) return Result<std::optional<JsonValue>>::Err("Unexpected token in world config");
        auto v = DecodeScalar(s_.substr(start, pos_ - start));
        return v ? Result<std::optional<JsonValue>>::Ok(std::move(v.value()))
                 : Result<std::optional<JsonValue>>::Err(v.error());
    }

    template <typename Fn>
    Result<void> ParseDelimited(char open_ch, char close_ch, Fn&& on_item) {
        SkipWs();
        if (!Consume(open_ch)) return Result<void>::Err("Expected container start in world config");
        SkipWs();
        if (Consume(close_ch)) return Result<void>::Ok();
        while (true) {
            if (auto r = on_item(); !r) return r;
            SkipWs();
            if (Consume(',')) { SkipWs(); if (Consume(close_ch)) return Result<void>::Ok(); continue; }
            if (Consume(close_ch)) return Result<void>::Ok();
            return Result<void>::Err("Expected ',' or closing delimiter in world config");
        }
    }

    template <typename Fn>
    Result<void> ParseObject(Fn&& on_member) {
        return ParseDelimited('{', '}', [&]() -> Result<void> {
            auto key = ParseString();
            if (!key) return Result<void>::Err(key.error());
            SkipWs();
            if (!Consume(':')) return Result<void>::Err("Expected ':' after JSON key");
            SkipWs();
            return on_member(key.value());
        });
    }

    Result<void> SkipValue(int depth = 0) {
        if (depth > 64) return Result<void>::Err("JSON nesting depth limit exceeded");
        SkipWs();
        const char c = Peek();
        if (c == '"') { auto s = ParseString(); return s ? Result<void>::Ok() : Result<void>::Err(s.error()); }
        if (c == '{') return ParseObject([&](std::string_view) { return SkipValue(depth + 1); });
        if (c == '[') return ParseDelimited('[', ']', [&]() { return SkipValue(depth + 1); });
        auto sc = ReadScalarOrSkip(depth + 1);
        return sc ? Result<void>::Ok() : Result<void>::Err(sc.error());
    }

private:
    std::string_view s_;
    std::size_t pos_ = 0;
};

struct EnumAlias { std::string_view name; int value; };

inline Result<void> ReadOptBool(WorldJsonCursor& cur, std::string_view field,
                                std::optional<bool>& dst, std::vector<std::string>& warns) {
    auto v = cur.ReadScalarOrSkip(1);
    if (!v) return Result<void>::Err(v.error());
    if (v.value().has_value() && v.value()->kind == JsonValue::Kind::Bool) { dst = v.value()->bool_val; }
    else { dst.reset(); warns.push_back("Invalid type for '" + std::string(field) + "' (expected boolean); using default"); }
    return Result<void>::Ok();
}

inline Result<void> ReadBool(WorldJsonCursor& cur, std::string_view field,
                             bool& dst, bool fallback, std::vector<std::string>& warns) {
    std::optional<bool> b;
    if (auto r = ReadOptBool(cur, field, b, warns); !r) return r;
    dst = b.value_or(fallback);
    return Result<void>::Ok();
}

inline Result<void> ReadOptIntRange(WorldJsonCursor& cur, std::string_view field,
                                    int min_v, int max_v, std::optional<int>& dst,
                                    std::vector<std::string>& warns) {
    auto v = cur.ReadScalarOrSkip(1);
    if (!v) return Result<void>::Err(v.error());
    if (!v.value().has_value() || v.value()->kind != JsonValue::Kind::Int64) {
        dst.reset();
        warns.push_back("Invalid type for '" + std::string(field) + "' (expected integer); using default");
    } else if (v.value()->int_val < min_v || v.value()->int_val > max_v) {
        dst.reset();
        warns.push_back("Out-of-range value for '" + std::string(field) + "' (expected " +
                        std::to_string(min_v) + ".." + std::to_string(max_v) + "); using default");
    } else { dst = static_cast<int>(v.value()->int_val); }
    return Result<void>::Ok();
}

inline Result<void> ReadOptNonEmptyStr(WorldJsonCursor& cur, std::string_view field,
                                       std::optional<std::string>& dst, std::vector<std::string>& warns) {
    auto v = cur.ReadScalarOrSkip(1);
    if (!v) return Result<void>::Err(v.error());
    if (!v.value().has_value() || v.value()->kind != JsonValue::Kind::String) {
        dst.reset(); warns.push_back("Invalid type for '" + std::string(field) + "' (expected string); using default");
    } else if (v.value()->str_val.empty()) {
        dst.reset(); warns.push_back("Empty string for '" + std::string(field) + "'; using default");
    } else { dst = std::move(v.value()->str_val); }
    return Result<void>::Ok();
}

template <std::size_t N>
inline Result<void> ReadEnumInt(WorldJsonCursor& cur, std::string_view field,
                                int min_v, int max_v, const std::array<EnumAlias, N>& aliases,
                                int& dst, int fallback, std::vector<std::string>& warns) {
    auto v = cur.ReadScalarOrSkip(1);
    if (!v) return Result<void>::Err(v.error());
    if (v.value().has_value() && v.value()->kind == JsonValue::Kind::Int64) {
        if (v.value()->int_val >= min_v && v.value()->int_val <= max_v) { dst = static_cast<int>(v.value()->int_val); return Result<void>::Ok(); }
        dst = fallback;
        warns.push_back("Out-of-range value for '" + std::string(field) + "' (expected " +
                        std::to_string(min_v) + ".." + std::to_string(max_v) + "); using default");
        return Result<void>::Ok();
    }
    if (v.value().has_value() && v.value()->kind == JsonValue::Kind::String) {
        const std::string lc = ToLowerAscii(v.value()->str_val);
        for (const auto& a : aliases) { if (lc == a.name) { dst = a.value; return Result<void>::Ok(); } }
        dst = fallback;
        warns.push_back("Unknown enum value '" + v.value()->str_val + "' for '" + std::string(field) + "'; using default");
        return Result<void>::Ok();
    }
    dst = fallback;
    warns.push_back("Invalid type for '" + std::string(field) + "' (expected integer or enum string); using default");
    return Result<void>::Ok();
}

inline bool IsKnownOptionBoolKey(std::string_view k) noexcept {
    static constexpr std::array<std::string_view, 15> kKeys = {
        "show_coordinates", "fire_spreads", "tnt_explodes", "mob_griefing",
        "natural_regeneration", "immediate_respawn", "pvp", "friendly_fire",
        "respawn_blocks_explode", "recipes_unlock", "holiday_creator_features",
        "custom_biomes", "molang_features", "upcoming_creator_features", "gametest",
    };
    return std::find(kKeys.begin(), kKeys.end(), k) != kKeys.end();
}

inline Result<void> ParseBasicInfoObject(WorldJsonCursor& cur, WorldBasicInfo& out, std::vector<std::string>& warns) {
    static constexpr std::array<EnumAlias, 3> kGameTypes = {{{"survival", 0}, {"creative", 1}, {"adventure", 2}}};
    static constexpr std::array<EnumAlias, 4> kDiffs = {{{"peaceful", 0}, {"easy", 1}, {"normal", 2}, {"hard", 3}}};
    static constexpr std::array<EnumAlias, 3> kPerms = {{{"visitor", 0}, {"member", 1}, {"operator", 2}}};
    return cur.ParseObject([&](std::string_view k) -> Result<void> {
        if (k == "game_type") return ReadEnumInt(cur, "basic_info.game_type", 0, 2, kGameTypes, out.game_type, 1, warns);
        if (k == "difficulty") return ReadEnumInt(cur, "basic_info.difficulty", 0, 3, kDiffs, out.difficulty, 0, warns);
        if (k == "player_permission_level") return ReadEnumInt(cur, "basic_info.player_permission_level", 0, 2, kPerms, out.player_permission_level, 1, warns);
        if (k == "level_name") return ReadOptNonEmptyStr(cur, "basic_info.level_name", out.level_name, warns);
        warns.push_back("Unknown field 'basic_info." + std::string(k) + "'; ignoring");
        return cur.SkipValue(1);
    });
}

inline Result<void> ParseCheatInfoObject(WorldJsonCursor& cur, WorldCheatInfo& out, std::vector<std::string>& warns) {
    return cur.ParseObject([&](std::string_view k) -> Result<void> {
        if (k == "enable") return ReadBool(cur, "cheat_info.enable", out.enable, true, warns);
        if (k == "keep_inventory") return ReadBool(cur, "cheat_info.keep_inventory", out.keep_inventory, true, warns);
        if (k == "daylight_cycle") return ReadBool(cur, "cheat_info.daylight_cycle", out.daylight_cycle, true, warns);
        if (k == "weather_cycle") return ReadBool(cur, "cheat_info.weather_cycle", out.weather_cycle, true, warns);
        if (k == "mob_spawn") return ReadBool(cur, "cheat_info.mob_spawn", out.mob_spawn, true, warns);
        if (k == "mob_loot") return ReadOptBool(cur, "cheat_info.mob_loot", out.mob_loot, warns);
        if (k == "tile_drops") return ReadOptBool(cur, "cheat_info.tile_drops", out.tile_drops, warns);
        if (k == "entities_drop_loot") return ReadOptBool(cur, "cheat_info.entities_drop_loot", out.entities_drop_loot, warns);
        if (k == "always_day") return ReadOptBool(cur, "cheat_info.always_day", out.always_day, warns);
        if (k == "command_blocks_enabled") return ReadOptBool(cur, "cheat_info.command_blocks_enabled", out.command_blocks_enabled, warns);
        if (k == "random_tick_speed") return ReadOptIntRange(cur, "cheat_info.random_tick_speed", 0, 4096, out.random_tick_speed, warns);
        warns.push_back("Unknown field 'cheat_info." + std::string(k) + "'; ignoring");
        return cur.SkipValue(1);
    });
}

inline Result<void> ParseOptionInfoObject(WorldJsonCursor& cur, WorldOptionInfo& out, std::vector<std::string>& warns) {
    return cur.ParseObject([&](std::string_view k) -> Result<void> {
        if (IsKnownOptionBoolKey(k)) {
            std::optional<bool> b;
            if (auto r = ReadOptBool(cur, "option_info." + std::string(k), b, warns); !r) return r;
            if (b.has_value()) out.bools[std::string(k)] = *b; else out.bools.erase(std::string(k));
            return Result<void>::Ok();
        }
        if (k == "simulation_distance" || k == "respawn_radius") {
            std::optional<int> iv;
            const int min_v = (k == "simulation_distance") ? 4 : 0;
            const int max_v = (k == "simulation_distance") ? 12 : 128;
            if (auto r = ReadOptIntRange(cur, "option_info." + std::string(k), min_v, max_v, iv, warns); !r) return r;
            if (iv.has_value()) out.ints[std::string(k)] = *iv; else out.ints.erase(std::string(k));
            return Result<void>::Ok();
        }
        warns.push_back("Unknown field 'option_info." + std::string(k) + "'; ignoring");
        return cur.SkipValue(1);
    });
}

inline Result<void> ParsePlayerInfoObject(WorldJsonCursor& cur, WorldPlayerInfo& out, std::vector<std::string>& warns) {
    return cur.ParseObject([&](std::string_view k) -> Result<void> {
        if (k == "user_name" || k == "user_id") {
            std::optional<std::string> s;
            if (auto r = ReadOptNonEmptyStr(cur, "player_info." + std::string(k), s, warns); !r) return r;
            if (k == "user_name") out.user_name = s.value_or("DevPlayer");
            else out.user_id = s.value_or("10001");
            return Result<void>::Ok();
        }
        warns.push_back("Unknown field 'player_info." + std::string(k) + "'; ignoring");
        return cur.SkipValue(1);
    });
}

} // namespace world_config_detail

[[nodiscard]] inline WorldConfigParseResult ParseWorldCreationConfigJson(std::string_view json_text) {
    using namespace world_config_detail;
    WorldConfigParseResult out{};
    auto clean = StripBomAndJsoncComments(json_text);
    if (!clean) {
        out.warnings.push_back("Malformed world config JSON (" + clean.error() + "); falling back to defaults");
        return out;
    }
    WorldJsonCursor cur(clean.value());
    cur.SkipWs();
    if (cur.Peek() != '{') {
        out.warnings.push_back("Malformed world config JSON (expected top-level JSON object); falling back to defaults");
        return out;
    }
    auto parse_section = [&](std::string_view name, auto&& fn) -> Result<void> {
        if (cur.Peek() == '{') return fn();
        if (auto r = cur.SkipValue(1); !r) return r;
        out.warnings.push_back("Invalid type for '" + std::string(name) + "' (expected object); using defaults");
        return Result<void>::Ok();
    };
    auto root_res = cur.ParseObject([&](std::string_view k) -> Result<void> {
        if (k == "seed") {
            auto v = cur.ReadScalarOrSkip(1);
            if (!v) return Result<void>::Err(v.error());
            if (v.value().has_value() && v.value()->kind == JsonValue::Kind::String) out.config.seed = std::move(v.value()->str_val);
            else if (v.value().has_value() && v.value()->kind == JsonValue::Kind::Int64) out.config.seed = std::to_string(v.value()->int_val);
            else { out.config.seed = "12345"; out.warnings.push_back("Invalid type for 'seed' (expected string or integer); using default"); }
            return Result<void>::Ok();
        }
        if (k == "bonus_chest") return ReadBool(cur, "bonus_chest", out.config.bonus_chest, false, out.warnings);
        if (k == "start_with_map") return ReadBool(cur, "start_with_map", out.config.start_with_map, false, out.warnings);
        if (k == "multiplayer_game_type") {
            std::optional<int> iv;
            if (auto r = ReadOptIntRange(cur, "multiplayer_game_type", 0, 3, iv, out.warnings); !r) return r;
            out.config.multiplayer_game_type = iv.value_or(0);
            return Result<void>::Ok();
        }
        if (k == "basic_info") return parse_section(k, [&]() { return ParseBasicInfoObject(cur, out.config.basic_info, out.warnings); });
        if (k == "cheat_info") return parse_section(k, [&]() { return ParseCheatInfoObject(cur, out.config.cheat_info, out.warnings); });
        if (k == "option_info") return parse_section(k, [&]() { return ParseOptionInfoObject(cur, out.config.option_info, out.warnings); });
        if (k == "player_info") return parse_section(k, [&]() { return ParsePlayerInfoObject(cur, out.config.player_info, out.warnings); });
        out.warnings.push_back("Unknown field '" + std::string(k) + "' in world config; ignoring");
        return cur.SkipValue(1);
    });
    if (root_res) {
        cur.SkipWs();
        if (!cur.AtEnd()) root_res = Result<void>::Err("Trailing data after world config JSON object");
    }
    if (!root_res) {
        out.config = WorldCreationConfig{};
        out.warnings.assign(1U, "Malformed world config JSON (" + root_res.error() + "); falling back to defaults");
    }
    return out;
}

[[nodiscard]] inline WorldConfigParseResult LoadWorldCreationConfig(std::string_view spec) {
    using namespace world_config_detail;
    std::string_view trimmed = StripUtf8Bom(spec);
    while (!trimmed.empty() && std::isspace(static_cast<unsigned char>(trimmed.front())) != 0) trimmed.remove_prefix(1U);
    if (trimmed.empty()) {
        return WorldConfigParseResult{.warnings = {"Empty --world-config value; falling back to defaults"}};
    }
    if (trimmed.front() == '{') {
        auto res = ParseWorldCreationConfigJson(trimmed);
        res.loaded_from_inline_json = true;
        return res;
    }
    auto text = ReadFileText(Utf8ToHostPath(spec));
    if (!text) {
        return WorldConfigParseResult{
            .warnings = {"Failed to read world config file '" + std::string(spec) + "': " + text.error() + "; falling back to defaults"},
            .loaded_from_file = true,
        };
    }
    auto res = ParseWorldCreationConfigJson(text.value());
    res.loaded_from_file = true;
    return res;
}

} // namespace nemc
