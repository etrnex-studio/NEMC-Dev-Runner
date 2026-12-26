// SPDX-License-Identifier: Apache-2.0
// L0 zero-dependency RFC 8259 flat JSON object serializer, parser, and string escaper.
#pragma once

#include "nemc/common/types.hpp"

#include <cstdint>
#include <map>
#include <string>
#include <string_view>

namespace nemc {

struct JsonValue {
    enum class Kind : std::uint8_t { Null = 0, Bool, Int64, Double, String };

    Kind kind = Kind::Null;
    bool bool_val = false;
    std::int64_t int_val = 0;
    double double_val = 0.0;
    std::string str_val;

    [[nodiscard]] static JsonValue FromNull() noexcept { return JsonValue{}; }
    [[nodiscard]] static JsonValue FromBool(bool v) noexcept {
        JsonValue j{}; j.kind = Kind::Bool; j.bool_val = v; return j;
    }
    [[nodiscard]] static JsonValue FromInt(std::int64_t v) noexcept {
        JsonValue j{}; j.kind = Kind::Int64; j.int_val = v; return j;
    }
    [[nodiscard]] static JsonValue FromDouble(double v) noexcept {
        JsonValue j{}; j.kind = Kind::Double; j.double_val = v; return j;
    }
    [[nodiscard]] static JsonValue FromString(std::string v) {
        JsonValue j{}; j.kind = Kind::String; j.str_val = std::move(v); return j;
    }
};

using JsonObject = std::map<std::string, JsonValue>;

// Escapes a UTF-8 string for JSON string literals (without surrounding quotes).
[[nodiscard]] std::string JsonEscapeString(std::string_view input);

// Serializes a flat key/value JSON object with deterministic sorted key ordering.
[[nodiscard]] std::string SerializeJsonObject(const JsonObject& obj);

// Parses a flat JSON object whose values are null, boolean, number, or string.
[[nodiscard]] Result<JsonObject> ParseJsonObject(std::string_view text);

} // namespace nemc
