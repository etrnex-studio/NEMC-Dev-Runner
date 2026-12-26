// SPDX-License-Identifier: Apache-2.0
// Implements L0 RFC 8259 JSON escaping, serialization, and strict flat-object parsing.
#include "nemc/common/json_mini.hpp"
#include "nemc/common/utf_codec.hpp"

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <iomanip>
#include <locale>
#include <sstream>

namespace nemc {

namespace {

bool ParseHex4(std::string_view s, std::size_t pos, std::uint32_t& out) noexcept {
    if (pos + 4U > s.size()) return false;
    std::uint32_t val = 0;
    for (std::size_t i = 0; i < 4U; ++i) {
        const char c = s[pos + i];
        val <<= 4;
        if (c >= '0' && c <= '9') val |= static_cast<std::uint32_t>(c - '0');
        else if (c >= 'a' && c <= 'f') val |= static_cast<std::uint32_t>(10 + (c - 'a'));
        else if (c >= 'A' && c <= 'F') val |= static_cast<std::uint32_t>(10 + (c - 'A'));
        else return false;
    }
    out = val;
    return true;
}

class JsonCursor {
public:
    explicit JsonCursor(std::string_view text) : s_(text) {}

    void SkipWs() noexcept {
        while (pos_ < s_.size()) {
            const char c = s_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') ++pos_;
            else break;
        }
    }

    bool AtEnd() const noexcept { return pos_ >= s_.size(); }
    char Peek() const noexcept { return pos_ < s_.size() ? s_[pos_] : '\0'; }
    bool Consume(char expected) noexcept {
        if (pos_ < s_.size() && s_[pos_] == expected) { ++pos_; return true; }
        return false;
    }

    Result<std::string> ParseString() {
        if (!Consume('"')) return Result<std::string>::Err("Expected '\"' in JSON string");
        std::string out;
        while (pos_ < s_.size()) {
            const char c = s_[pos_++];
            if (c == '"') return Result<std::string>::Ok(std::move(out));
            if (static_cast<unsigned char>(c) < 0x20U) {
                return Result<std::string>::Err("Unescaped control char in JSON string");
            }
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            if (pos_ >= s_.size()) return Result<std::string>::Err("Truncated escape in JSON string");
            const char esc = s_[pos_++];
            switch (esc) {
                case '"':  out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/':  out.push_back('/'); break;
                case 'b':  out.push_back('\b'); break;
                case 'f':  out.push_back('\f'); break;
                case 'n':  out.push_back('\n'); break;
                case 'r':  out.push_back('\r'); break;
                case 't':  out.push_back('\t'); break;
                case 'u': {
                    std::uint32_t u1 = 0;
                    if (!ParseHex4(s_, pos_, u1)) {
                        return Result<std::string>::Err("Invalid \\uXXXX escape in JSON string");
                    }
                    pos_ += 4U;
                    if (u1 >= 0xD800U && u1 <= 0xDBFFU) {
                        std::uint32_t u2 = 0;
                        if (pos_ + 6U <= s_.size() && s_[pos_] == '\\' && s_[pos_ + 1U] == 'u' &&
                            ParseHex4(s_, pos_ + 2U, u2) && u2 >= 0xDC00U && u2 <= 0xDFFFU) {
                            pos_ += 6U;
                            const std::uint32_t cp = 0x10000U + (((u1 - 0xD800U) << 10) | (u2 - 0xDC00U));
                            AppendCodepointUtf8(out, cp);
                        } else {
                            AppendCodepointUtf8(out, 0xFFFDU);
                        }
                    } else {
                        AppendCodepointUtf8(out, u1);
                    }
                    break;
                }
                default:
                    return Result<std::string>::Err("Unsupported escape in JSON string");
            }
        }
        return Result<std::string>::Err("Unterminated JSON string");
    }

    Result<JsonValue> ParseValue() {
        SkipWs();
        if (AtEnd()) return Result<JsonValue>::Err("Unexpected end of JSON value");
        const char c = Peek();
        if (c == '"') {
            auto s = ParseString();
            if (!s) return Result<JsonValue>::Err(s.error());
            return Result<JsonValue>::Ok(JsonValue::FromString(std::move(s.value())));
        }
        if (s_.substr(pos_, 4U) == "true") {
            pos_ += 4U;
            return Result<JsonValue>::Ok(JsonValue::FromBool(true));
        }
        if (s_.substr(pos_, 5U) == "false") {
            pos_ += 5U;
            return Result<JsonValue>::Ok(JsonValue::FromBool(false));
        }
        if (s_.substr(pos_, 4U) == "null") {
            pos_ += 4U;
            return Result<JsonValue>::Ok(JsonValue::FromNull());
        }
        if (c == '-' || (c >= '0' && c <= '9')) {
            const std::size_t start = pos_;
            bool is_float = false;
            if (s_[pos_] == '-') ++pos_;
            while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
            if (pos_ < s_.size() && s_[pos_] == '.') {
                is_float = true;
                ++pos_;
                while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
            }
            if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
                is_float = true;
                ++pos_;
                if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) ++pos_;
                while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
            }
            const std::string token(s_.substr(start, pos_ - start));
            char* endp = nullptr;
            if (!is_float) {
                const long long iv = std::strtoll(token.c_str(), &endp, 10);
                if (endp == token.c_str() + token.size()) {
                    return Result<JsonValue>::Ok(JsonValue::FromInt(static_cast<std::int64_t>(iv)));
                }
            }
            const double dv = std::strtod(token.c_str(), &endp);
            if (endp != token.c_str() + token.size() || !std::isfinite(dv)) {
                return Result<JsonValue>::Err("Invalid JSON number: " + token);
            }
            return Result<JsonValue>::Ok(JsonValue::FromDouble(dv));
        }
        return Result<JsonValue>::Err("Unsupported JSON value token");
    }

private:
    std::string_view s_;
    std::size_t pos_ = 0;
};

} // namespace

std::string JsonEscapeString(std::string_view input) {
    std::string out;
    out.reserve(input.size() + 8U);
    for (const char c : input) {
        const unsigned char uc = static_cast<unsigned char>(c);
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (uc < 0x20U) {
                    char buf[8]{};
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned int>(uc));
                    out += buf;
                } else {
                    out.push_back(c);
                }
                break;
        }
    }
    return out;
}

std::string SerializeJsonObject(const JsonObject& obj) {
    std::ostringstream oss;
    oss << "{\n";
    bool first = true;
    for (const auto& [k, v] : obj) {
        if (!first) oss << ",\n";
        first = false;
        oss << "  \"" << JsonEscapeString(k) << "\": ";
        switch (v.kind) {
            case JsonValue::Kind::Null:
                oss << "null";
                break;
            case JsonValue::Kind::Bool:
                oss << (v.bool_val ? "true" : "false");
                break;
            case JsonValue::Kind::Int64:
                oss << v.int_val;
                break;
            case JsonValue::Kind::Double: {
                const double clean = std::isfinite(v.double_val) ? v.double_val : 0.0;
                std::ostringstream num;
                num.imbue(std::locale::classic());
                num << std::setprecision(9) << clean;
                std::string s = num.str();
                if (s.find('.') == std::string::npos && s.find('e') == std::string::npos &&
                    s.find('E') == std::string::npos) {
                    s += ".0";
                }
                oss << s;
                break;
            }
            case JsonValue::Kind::String:
                oss << "\"" << JsonEscapeString(v.str_val) << "\"";
                break;
        }
    }
    if (!first) oss << "\n";
    oss << "}\n";
    return oss.str();
}

Result<JsonObject> ParseJsonObject(std::string_view text) {
    JsonCursor cur(text);
    cur.SkipWs();
    if (!cur.Consume('{')) return Result<JsonObject>::Err("Expected '{' at JSON object start");
    JsonObject obj;
    cur.SkipWs();
    if (cur.Consume('}')) {
        cur.SkipWs();
        return cur.AtEnd() ? Result<JsonObject>::Ok(std::move(obj))
                           : Result<JsonObject>::Err("Trailing data after JSON object");
    }
    while (true) {
        cur.SkipWs();
        auto key = cur.ParseString();
        if (!key) return Result<JsonObject>::Err(key.error());
        cur.SkipWs();
        if (!cur.Consume(':')) return Result<JsonObject>::Err("Expected ':' after JSON key");
        auto val = cur.ParseValue();
        if (!val) return Result<JsonObject>::Err(val.error());
        obj[std::move(key.value())] = std::move(val.value());
        cur.SkipWs();
        if (cur.Consume(',')) continue;
        if (cur.Consume('}')) break;
        return Result<JsonObject>::Err("Expected ',' or '}' in JSON object");
    }
    cur.SkipWs();
    if (!cur.AtEnd()) return Result<JsonObject>::Err("Trailing data after JSON object");
    return Result<JsonObject>::Ok(std::move(obj));
}

} // namespace nemc
