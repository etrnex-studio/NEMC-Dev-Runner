// SPDX-License-Identifier: Apache-2.0
// L0 local mod pack discovery and JSONC manifest.json parser for Behavior and Resource packs.
// Pure header reusing L0 atomic_file and json_mini; validates UUIDs and rejects duplicate (kind, uuid).
#pragma once

#include "nemc/common/atomic_file.hpp"
#include "nemc/common/json_mini.hpp"
#include "nemc/common/log.hpp"
#include "nemc/common/types.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <filesystem>
#include <set>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace nemc {

enum class ModPackKind : std::uint8_t { Behavior = 0, Resource = 1 };

struct DiscoveredModPack {
    ModPackKind kind = ModPackKind::Behavior;
    std::string uuid;
    std::string mount_name;
    std::string display_name;
    std::filesystem::path host_dir;
    bool has_entities_dir = false;
    bool has_python_scripts = false;
    std::string netease_mod_name;
    std::vector<std::string> dependency_uuids;
    std::vector<std::string> required_mod_names;
};

namespace mod_scanner_detail {

inline std::filesystem::path StripWinPrefix(const std::filesystem::path& p) {
#ifdef _WIN32
    const std::wstring& w = p.native();
    if (w.rfind(L"\\\\?\\UNC\\", 0) == 0) return std::filesystem::path(L"\\\\" + w.substr(8));
    if (w.rfind(L"\\\\?\\", 0) == 0) return std::filesystem::path(w.substr(4));
#endif
    return p;
}

inline std::string U8Str(const std::u8string& u8) {
    return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
}
inline std::string PathToUtf8(const std::filesystem::path& p) { return U8Str(p.generic_u8string()); }
inline std::string FilenameToUtf8(const std::filesystem::path& p) { return U8Str(p.filename().u8string()); }

inline std::string ToLowerAscii(std::string_view s) {
    std::string out(s);
    std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

inline bool IsPathContainedIn(const std::filesystem::path& child, const std::filesystem::path& parent) {
    std::string c = PathToUtf8(StripWinPrefix(child)), p = PathToUtf8(StripWinPrefix(parent));
#ifdef _WIN32
    c = ToLowerAscii(c);
    p = ToLowerAscii(p);
#endif
    return c.size() >= p.size() && c.compare(0, p.size(), p) == 0 &&
           (c.size() == p.size() || (!p.empty() && p.back() == '/') || c[p.size()] == '/');
}

inline bool IsIgnoredModSubdir(std::string_view name) noexcept {
    return name.empty() || name[0] == '.' || name == "__pycache__" || name == "node_modules";
}

inline Result<std::string> StripBomAndJsoncComments(std::string_view raw) {
    if (raw.size() >= 3U && static_cast<unsigned char>(raw[0]) == 0xEFU &&
        static_cast<unsigned char>(raw[1]) == 0xBBU && static_cast<unsigned char>(raw[2]) == 0xBFU) {
        raw.remove_prefix(3U);
    }
    std::string out;
    out.reserve(raw.size());
    bool in_str = false;
    for (std::size_t i = 0, n = raw.size(); i < n;) {
        const char c = raw[i];
        const char nxt = (i + 1U < n) ? raw[i + 1U] : '\0';
        if (in_str) {
            out.push_back(c);
            if (c == '\\' && i + 1U < n) { out.push_back(nxt); i += 2U; continue; }
            if (c == '"') in_str = false;
            ++i;
            continue;
        }
        if (c == '"') { in_str = true; out.push_back(c); ++i; continue; }
        if (c == '/' && nxt == '/') { for (i += 2U; i < n && raw[i] != '\n'; ++i) {} continue; }
        if (c == '/' && nxt == '*') {
            bool closed = false;
            for (i += 2U; i + 1U < n; ++i) {
                if (raw[i] == '*' && raw[i + 1U] == '/') { i += 2U; closed = true; break; }
                if (raw[i] == '\n') out.push_back('\n');
            }
            if (!closed) return Result<std::string>::Err("Unterminated block comment in manifest.json");
            continue;
        }
        out.push_back(c);
        ++i;
    }
    return Result<std::string>::Ok(std::move(out));
}

class ManifestJsonCursor {
public:
    explicit ManifestJsonCursor(std::string_view text) noexcept : s_(text) {}

    void SkipWs() noexcept {
        while (pos_ < s_.size() && std::isspace(static_cast<unsigned char>(s_[pos_]))) ++pos_;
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
            if (static_cast<unsigned char>(c) < 0x20U) return Result<std::string>::Err("Control char in string");
            if (c == '\\') {
                has_escape = true;
                if (pos_ >= s_.size()) return Result<std::string>::Err("Truncated JSON escape");
                ++pos_;
            }
        }
        return Result<std::string>::Err("Unterminated JSON string");
    }

    template <typename Fn>
    Result<void> ParseDelimited(char open_ch, char close_ch, Fn&& on_item) {
        SkipWs();
        if (!Consume(open_ch)) return Result<void>::Err("Unexpected JSON container start");
        while (true) {
            SkipWs();
            if (Consume(close_ch)) return Result<void>::Ok();
            if (auto r = on_item(); !r) return r;
            SkipWs();
            if (Consume(',')) continue;
            if (Consume(close_ch)) return Result<void>::Ok();
            return Result<void>::Err("Expected ',' or closing delimiter in manifest.json");
        }
    }

    template <typename Fn>
    Result<void> ParseObject(Fn&& on_member) {
        return ParseDelimited('{', '}', [&]() -> Result<void> {
            auto key = ParseString();
            if (!key) return Result<void>::Err(key.error());
            SkipWs();
            if (!Consume(':')) return Result<void>::Err("Expected ':' in JSON object");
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
        const std::size_t start = pos_;
        while (pos_ < s_.size() && !std::isspace(static_cast<unsigned char>(s_[pos_])) &&
               s_[pos_] != ',' && s_[pos_] != '}' && s_[pos_] != ']') {
            ++pos_;
        }
        if (pos_ == start) return Result<void>::Err("Unexpected token in manifest.json");
        auto v = DecodeScalar(s_.substr(start, pos_ - start));
        return v ? Result<void>::Ok() : Result<void>::Err(v.error());
    }

private:
    std::string_view s_;
    std::size_t pos_ = 0;
};

inline bool ValidateAndNormalizeUuid(std::string_view raw, std::string& out_uuid, std::string& out_mount) {
    if (raw.size() != 36U) return false;
    out_uuid.clear();
    out_mount.clear();
    for (std::size_t i = 0; i < 36U; ++i) {
        const unsigned char c = static_cast<unsigned char>(raw[i]);
        if (i == 8U || i == 13U || i == 18U || i == 23U) { if (c != '-') return false; out_uuid.push_back('-'); continue; }
        if (!std::isxdigit(c)) return false;
        const char lc = static_cast<char>(std::tolower(c));
        out_uuid.push_back(lc);
        out_mount.push_back(lc);
    }
    return out_mount.size() == 32U;
}

inline Result<DiscoveredModPack> ParsePackManifest(const std::filesystem::path& pack_dir) {
    using PackRes = Result<DiscoveredModPack>;
    auto text_res = ReadFileText(pack_dir / "manifest.json");
    if (!text_res) return PackRes::Err("Failed to read manifest.json: " + text_res.error());
    auto clean = StripBomAndJsoncComments(text_res.value());
    if (!clean) return PackRes::Err(clean.error());

    ManifestJsonCursor cur(clean.value());
    std::string raw_uuid, display_name;
    std::vector<std::string> dep_uuids;
    bool has_header = false, has_bp = false, has_rp = false;
    auto parse_header = [&](std::string_view hk) -> Result<void> {
        if ((hk != "uuid" && hk != "name") || cur.Peek() != '"') return cur.SkipValue(1);
        auto hv = cur.ParseString();
        if (!hv) return Result<void>::Err(hv.error());
        (hk == "uuid" ? raw_uuid : display_name) = std::move(hv.value());
        return Result<void>::Ok();
    };
    auto parse_module = [&](std::string_view mk) -> Result<void> {
        if (mk != "type" || cur.Peek() != '"') return cur.SkipValue(2);
        auto mv = cur.ParseString();
        if (!mv) return Result<void>::Err(mv.error());
        const std::string mt = ToLowerAscii(mv.value());
        if (mt == "resources") has_rp = true;
        else if (mt == "data" || mt == "script" || mt == "client_data") has_bp = true;
        return Result<void>::Ok();
    };
    auto parse_dep = [&](std::string_view dk) -> Result<void> {
        if (dk != "uuid" || cur.Peek() != '"') return cur.SkipValue(2);
        auto dv = cur.ParseString();
        if (!dv) return Result<void>::Err(dv.error());
        std::string nu, nm;
        if (ValidateAndNormalizeUuid(dv.value(), nu, nm)) dep_uuids.push_back(std::move(nu));
        return Result<void>::Ok();
    };
    auto root_res = cur.ParseObject([&](std::string_view key) -> Result<void> {
        if (key == "header" && cur.Peek() == '{') { has_header = true; return cur.ParseObject(parse_header); }
        if (key == "modules" && cur.Peek() == '[') {
            return cur.ParseDelimited('[', ']', [&]() {
                return cur.Peek() == '{' ? cur.ParseObject(parse_module) : cur.SkipValue(1);
            });
        }
        if (key == "dependencies" && cur.Peek() == '[') {
            return cur.ParseDelimited('[', ']', [&]() {
                return cur.Peek() == '{' ? cur.ParseObject(parse_dep) : cur.SkipValue(1);
            });
        }
        return cur.SkipValue(0);
    });
    if (!root_res) return PackRes::Err(root_res.error());
    cur.SkipWs();
    if (!cur.AtEnd()) return PackRes::Err("Trailing data after manifest.json object");
    if (!has_header || raw_uuid.empty()) return PackRes::Err("manifest.json missing header.uuid");
    if (!has_bp && !has_rp) return PackRes::Err("manifest.json missing recognized modules[].type");
    if (has_bp && has_rp) return PackRes::Err("manifest.json mixes behavior and resource types");

    std::string norm_uuid, mount_name;
    if (!ValidateAndNormalizeUuid(raw_uuid, norm_uuid, mount_name)) return PackRes::Err("Invalid header.uuid: " + raw_uuid);
    return PackRes::Ok(DiscoveredModPack{
        has_rp ? ModPackKind::Resource : ModPackKind::Behavior, std::move(norm_uuid), std::move(mount_name),
        display_name.empty() ? FilenameToUtf8(pack_dir) : std::move(display_name), pack_dir, false, false,
        {}, std::move(dep_uuids), {},
    });
}

inline void ParseNeteaseRequireOptional(const std::filesystem::path& pack_dir, DiscoveredModPack& pack) {
    auto text_res = ReadFileText(pack_dir / "config" / "netease_require.json");
    if (!text_res) return;
    auto clean = StripBomAndJsoncComments(text_res.value());
    if (!clean) return;
    ManifestJsonCursor cur(clean.value());
    cur.SkipWs();
    if (cur.Peek() != '{') return;
    (void)cur.ParseObject([&](std::string_view key) -> Result<void> {
        if (key == "modName" && cur.Peek() == '"') {
            auto mv = cur.ParseString();
            if (!mv) return Result<void>::Err(mv.error());
            if (!mv.value().empty()) pack.netease_mod_name = std::move(mv.value());
            return Result<void>::Ok();
        }
        if (key == "modRequire" && cur.Peek() == '[') {
            return cur.ParseDelimited('[', ']', [&]() -> Result<void> {
                if (cur.Peek() != '"') return cur.SkipValue(2);
                auto rv = cur.ParseString();
                if (!rv) return Result<void>::Err(rv.error());
                if (!rv.value().empty()) pack.required_mod_names.push_back(std::move(rv.value()));
                return Result<void>::Ok();
            });
        }
        return cur.SkipValue(1);
    });
}

inline bool HasPythonScriptsShallow(const std::filesystem::path& dir, int depth = 0) {
    std::error_code ec;
    for (const auto& entry : std::filesystem::directory_iterator(ToExtendedHostPath(dir), ec)) {
        if (ec) break;
        const std::string name = FilenameToUtf8(entry.path());
        if (IsIgnoredModSubdir(name)) continue;
        std::error_code tec;
        if (entry.is_regular_file(tec) && !tec) {
            const std::string lc = ToLowerAscii(name);
            if ((lc.size() > 3U && lc.ends_with(".py")) ||
                (lc.size() > 4U && lc.ends_with(".pyc"))) return true;
        } else if (depth < 3 && entry.is_directory(tec) && !tec && !entry.is_symlink(tec) &&
                   HasPythonScriptsShallow(entry.path(), depth + 1)) {
            return true;
        }
    }
    return false;
}

inline bool HasRegularManifest(const std::filesystem::path& pack_dir) {
    std::error_code ec;
    const auto mf = ToExtendedHostPath(pack_dir / "manifest.json");
    if (!std::filesystem::is_regular_file(mf, ec) || ec) return false;
    const auto canon = std::filesystem::canonical(mf, ec);
    return !ec && IsPathContainedIn(StripWinPrefix(canon), pack_dir);
}

inline void CollectChildPackDirs(const std::filesystem::path& parent_dir,
                                 const std::filesystem::path& boundary_root,
                                 std::vector<std::filesystem::path>& out) {
    std::error_code ec;
    std::vector<std::filesystem::path> children;
    for (const auto& entry : std::filesystem::directory_iterator(ToExtendedHostPath(parent_dir), ec)) {
        if (ec || IsIgnoredModSubdir(FilenameToUtf8(entry.path()))) continue;
        std::error_code dec;
        if (!entry.is_directory(dec) || dec) continue;
        const auto canon = StripWinPrefix(std::filesystem::canonical(ToExtendedHostPath(entry.path()), dec));
        if (!dec && IsPathContainedIn(canon, boundary_root) && HasRegularManifest(canon)) children.push_back(canon);
    }
    std::sort(children.begin(), children.end());
    out.insert(out.end(), children.begin(), children.end());
}

} // namespace mod_scanner_detail

[[nodiscard]] inline std::vector<std::string> FindMissingModDependencies(
    const std::vector<DiscoveredModPack>& packs) {
    using namespace mod_scanner_detail;
    std::set<std::string> mounted_uuids, mounted_names;
    auto add_name = [&](std::string_view n) { if (!n.empty()) mounted_names.insert(ToLowerAscii(n)); };
    for (const auto& p : packs) {
        mounted_uuids.insert(p.uuid);
        add_name(p.netease_mod_name);
        add_name(p.display_name);
        add_name(FilenameToUtf8(p.host_dir));
        if (p.host_dir.has_parent_path()) {
            const auto parent = p.host_dir.parent_path();
            const std::string pname = FilenameToUtf8(parent);
            add_name(pname);
            const std::string plc = ToLowerAscii(pname);
            if ((plc == "behavior_packs" || plc == "resource_packs") && parent.has_parent_path()) {
                add_name(FilenameToUtf8(parent.parent_path()));
            }
        }
    }
    std::vector<std::string> warnings;
    for (const auto& p : packs) {
        for (const auto& dep : p.dependency_uuids) {
            if (!mounted_uuids.contains(dep)) {
                warnings.push_back("Mod pack '" + p.display_name + "' depends on UUID " + dep +
                                   " which is not among the mounted --mod packs");
            }
        }
        for (const auto& req : p.required_mod_names) {
            if (!mounted_names.contains(ToLowerAscii(req))) {
                warnings.push_back("Mod pack '" + p.display_name + "' requires mod '" + req +
                                   "' (config/netease_require.json) which is not among the mounted --mod packs");
            }
        }
    }
    return warnings;
}

[[nodiscard]] inline Result<std::vector<DiscoveredModPack>> ScanLocalModPacks(
    const std::vector<std::filesystem::path>& input_paths) {
    using namespace mod_scanner_detail;
    using ScanRes = Result<std::vector<DiscoveredModPack>>;
    std::vector<DiscoveredModPack> results;
    std::set<std::pair<ModPackKind, std::string>> seen_packs;

    for (const auto& raw_input : input_paths) {
        if (raw_input.empty()) return ScanRes::Err("Empty --mod path");
        std::error_code ec;
        const auto abs_in = std::filesystem::absolute(raw_input, ec);
        const auto io_in = ToExtendedHostPath(ec ? raw_input : abs_in);
        if (!std::filesystem::is_directory(io_in, ec) || ec) {
            return ScanRes::Err("Mod path is not an existing directory: " + PathToUtf8(raw_input));
        }
        const auto root_dir = StripWinPrefix(std::filesystem::canonical(io_in, ec));
        if (ec || root_dir.empty()) return ScanRes::Err("Failed to canonicalize mod path: " + PathToUtf8(raw_input));

        std::vector<std::filesystem::path> pack_dirs;
        if (HasRegularManifest(root_dir)) {
            pack_dirs.push_back(root_dir);
        } else {
            CollectChildPackDirs(root_dir, root_dir, pack_dirs);
            if (pack_dirs.empty()) {
                CollectChildPackDirs(root_dir / "behavior_packs", root_dir, pack_dirs);
                CollectChildPackDirs(root_dir / "resource_packs", root_dir, pack_dirs);
            }
        }
        if (pack_dirs.empty()) return ScanRes::Err("No valid mod manifest.json found under: " + PathToUtf8(root_dir));

        for (const auto& pack_dir : pack_dirs) {
            auto pack = ParsePackManifest(pack_dir);
            if (!pack) return ScanRes::Err("Invalid pack " + PathToUtf8(pack_dir) + ": " + pack.error());
            if (!seen_packs.insert({pack.value().kind, pack.value().uuid}).second) {
                return ScanRes::Err("Duplicate mod pack UUID detected: " + pack.value().uuid);
            }
            std::error_code eec;
            pack.value().has_entities_dir = std::filesystem::is_directory(ToExtendedHostPath(pack_dir / "entities"), eec) && !eec;
            pack.value().has_python_scripts = HasPythonScriptsShallow(pack_dir);
            ParseNeteaseRequireOptional(pack_dir, pack.value());
            results.push_back(std::move(pack.value()));
        }
    }
    for (const auto& warn : FindMissingModDependencies(results)) {
        log::Warn("Mods", warn);
    }
    return ScanRes::Ok(std::move(results));
}

} // namespace nemc
