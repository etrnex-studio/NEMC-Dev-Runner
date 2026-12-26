// SPDX-License-Identifier: Apache-2.0
// Implements GLSL ES 1.00 / 3.00 -> Desktop GLSL 3.30 Core shader translation for WGL fallback.
#include "nemc/thunk/glsl_translator.hpp"

#include <cctype>
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace nemc::thunk {

namespace {

bool IsIdentStart(char c) noexcept {
    const auto u = static_cast<unsigned char>(c);
    return std::isalpha(u) != 0 || c == '_';
}

bool IsIdentChar(char c) noexcept {
    const auto u = static_cast<unsigned char>(c);
    return std::isalnum(u) != 0 || c == '_';
}

bool IsPrecisionQual(std::string_view tok) noexcept {
    return tok == "highp" || tok == "mediump" || tok == "lowp";
}

bool IsEsOnlyExtension(std::string_view ext) noexcept {
    return ext.starts_with("GL_OES_") || ext.starts_with("GL_ARM_") ||
           ext.starts_with("GL_QCOM_") || ext.starts_with("GL_IMG_") ||
           ext.starts_with("GL_ANDROID_") || ext.starts_with("GL_ANGLE_") ||
           ext == "GL_EXT_shader_texture_lod" || ext == "GL_EXT_frag_depth" ||
           ext == "GL_EXT_draw_buffers" || ext == "GL_EXT_shadow_samplers" ||
           ext == "GL_EXT_gpu_shader5" || ext == "GL_EXT_YUV_target" ||
           ext == "GL_EXT_color_buffer_float" || ext == "GL_EXT_color_buffer_half_float" ||
           ext == "GL_EXT_shader_non_constant_global_initializers" || ext == "GL_EXT_shader_io_blocks" ||
           ext == "GL_EXT_texture_array" || ext == "GL_NV_shadow_samplers_cube";
}

bool IsPackingBuiltin(std::string_view tok) noexcept {
    return tok == "packHalf2x16" || tok == "unpackHalf2x16" ||
           tok == "packUnorm2x16" || tok == "unpackUnorm2x16" ||
           tok == "packSnorm2x16" || tok == "unpackSnorm2x16" ||
           tok == "packUnorm4x8" || tok == "unpackUnorm4x8" ||
           tok == "packSnorm4x8" || tok == "unpackSnorm4x8";
}

bool IsGpuShader5Builtin(std::string_view tok) noexcept {
    return tok == "bitfieldExtract" || tok == "bitfieldInsert" ||
           tok == "findLSB" || tok == "findMSB" || tok == "fma";
}

std::string NormalizeNewlines(std::string_view src) {
    if (src.size() >= 3 && static_cast<unsigned char>(src[0]) == 0xEF &&
        static_cast<unsigned char>(src[1]) == 0xBB && static_cast<unsigned char>(src[2]) == 0xBF) {
        src.remove_prefix(3);
    }
    std::string out;
    out.reserve(src.size());
    for (std::size_t i = 0; i < src.size(); ++i) {
        if (src[i] == '\r') {
            if (i + 1 < src.size() && src[i + 1] == '\n') continue;
            out.push_back('\n');
        } else {
            out.push_back(src[i]);
        }
    }
    return out;
}

struct VersionInfo {
    bool found = false;
    int number = 100;
    bool is_es = false;
    std::size_t line_index = 0;
};

std::vector<std::string> SplitLines(std::string_view text) {
    std::vector<std::string> lines;
    std::size_t pos = 0;
    while (pos <= text.size()) {
        const std::size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) {
            lines.emplace_back(text.substr(pos));
            break;
        }
        lines.emplace_back(text.substr(pos, nl - pos));
        pos = nl + 1;
    }
    return lines;
}

std::string_view TrimLeft(std::string_view sv) noexcept {
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t')) sv.remove_prefix(1);
    return sv;
}

VersionInfo DetectVersion(const std::vector<std::string>& lines) {
    VersionInfo info{};
    bool in_block = false;
    for (std::size_t idx = 0; idx < lines.size(); ++idx) {
        std::string_view sv = TrimLeft(lines[idx]);
        if (in_block) {
            const auto end = sv.find("*/");
            if (end == std::string_view::npos) continue;
            in_block = false;
            sv = TrimLeft(sv.substr(end + 2));
        }
        if (sv.starts_with("/*")) {
            const auto end = sv.find("*/", 2);
            if (end == std::string_view::npos) { in_block = true; continue; }
            sv = TrimLeft(sv.substr(end + 2));
        }
        if (sv.empty() || sv.starts_with("//")) continue;
        if (!sv.starts_with("#")) break;
        sv.remove_prefix(1);
        sv = TrimLeft(sv);
        if (!sv.starts_with("version")) continue;
        sv.remove_prefix(7);
        if (!sv.empty() && IsIdentChar(sv.front())) continue;
        sv = TrimLeft(sv);
        int ver = 0;
        std::size_t d = 0;
        while (d < sv.size() && std::isdigit(static_cast<unsigned char>(sv[d])) != 0) {
            ver = ver * 10 + (sv[d] - '0');
            ++d;
        }
        if (d > 0) {
            info.found = true;
            info.number = ver;
            info.line_index = idx;
            const std::string_view rest = TrimLeft(sv.substr(d));
            info.is_es = rest.starts_with("es") && (rest.size() == 2 || !IsIdentChar(rest[2]));
        }
        break;
    }
    return info;
}

std::string_view MapEs1TextureCall(std::string_view tok) noexcept {
    if (tok == "texture2D" || tok == "textureCube" || tok == "texture3D" ||
        tok == "texture2DArray" || tok == "shadow2DEXT") return "texture";
    if (tok == "texture2DProj" || tok == "shadow2DProjEXT") return "textureProj";
    if (tok == "texture2DLod" || tok == "texture2DLodEXT" ||
        tok == "textureCubeLod" || tok == "textureCubeLodEXT" ||
        tok == "texture3DLod" || tok == "texture2DArrayLod") return "textureLod";
    if (tok == "texture2DProjLod" || tok == "texture2DProjLodEXT") return "textureProjLod";
    if (tok == "texture2DGrad" || tok == "texture2DGradEXT" ||
        tok == "textureCubeGrad" || tok == "textureCubeGradEXT" ||
        tok == "texture2DArrayGrad") return "textureGrad";
    if (tok == "texture2DProjGradEXT") return "textureProjGrad";
    return {};
}

bool NextNonSpaceIs(std::string_view line, std::size_t pos, char ch) noexcept {
    while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t')) ++pos;
    return pos < line.size() && line[pos] == ch;
}

struct RewriteFlags {
    bool is_es1 = false;
    bool is_vertex = false;
    bool is_fragment = false;
    bool uses_frag_color = false;
    bool uses_frag_data = false;
    bool uses_packing = false;
    bool uses_gpu_shader5 = false;
    bool uses_layout_binding = false;
};

std::string RewriteCodeLine(std::string_view line, bool& in_block_comment, RewriteFlags& flags) {
    std::string out;
    out.reserve(line.size() + 16);
    std::size_t i = 0;
    char prev_sig = '\0';
    bool in_layout = false;
    int layout_parens = 0;

    while (i < line.size()) {
        if (in_block_comment) {
            const std::size_t end = line.find("*/", i);
            if (end == std::string_view::npos) {
                out.append(line.substr(i));
                return out;
            }
            out.append(line.substr(i, end + 2 - i));
            i = end + 2;
            in_block_comment = false;
            continue;
        }
        if (i + 1 < line.size() && line[i] == '/' && line[i + 1] == '/') {
            out.append(line.substr(i));
            return out;
        }
        if (i + 1 < line.size() && line[i] == '/' && line[i + 1] == '*') {
            out.append("/*");
            i += 2;
            in_block_comment = true;
            continue;
        }
        if (IsIdentStart(line[i])) {
            std::size_t j = i + 1;
            while (j < line.size() && IsIdentChar(line[j])) ++j;
            const std::string_view tok = line.substr(i, j - i);
            const bool after_dot = (prev_sig == '.');

            // Strip standalone default precision statements: precision highp float;
            if (!after_dot && tok == "precision") {
                const std::size_t semi = line.find(';', j);
                if (semi != std::string_view::npos) {
                    i = semi + 1;
                    continue;
                }
            }
            if (!after_dot && IsPrecisionQual(tok)) {
                i = j;
                while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) ++i;
                continue;
            }

            if (!after_dot && tok == "layout") { in_layout = true; layout_parens = 0; }
            if (in_layout && layout_parens > 0 && tok == "binding") flags.uses_layout_binding = true;
            if (!after_dot && IsPackingBuiltin(tok)) flags.uses_packing = true;
            if (!after_dot && IsGpuShader5Builtin(tok)) flags.uses_gpu_shader5 = true;

            std::string_view repl = tok;
            if (!after_dot) {
                if (tok == "samplerExternalOES") repl = "sampler2D";
                else if (tok == "gl_FragDepthEXT") repl = "gl_FragDepth";
                else if (flags.is_es1) {
                    if (flags.is_vertex && tok == "attribute") repl = "in";
                    else if (flags.is_vertex && tok == "varying") repl = "out";
                    else if (flags.is_fragment && tok == "varying") repl = "in";
                    else if (flags.is_fragment && tok == "gl_FragColor") { flags.uses_frag_color = true; repl = "nemc_FragColor"; }
                    else if (flags.is_fragment && tok == "gl_FragData") { flags.uses_frag_data = true; repl = "nemc_FragData"; }
                    else if (NextNonSpaceIs(line, j, '(')) {
                        if (const auto mapped = MapEs1TextureCall(tok); !mapped.empty()) repl = mapped;
                    }
                }
            }
            out.append(repl);
            prev_sig = 'a';
            i = j;
            continue;
        }
        const char ch = line[i++];
        if (in_layout) {
            if (ch == '(') ++layout_parens;
            else if (ch == ')') {
                --layout_parens;
                if (layout_parens <= 0) in_layout = false;
            }
        }
        if (ch != ' ' && ch != '\t') prev_sig = ch;
        out.push_back(ch);
    }
    return out;
}

} // namespace

std::string TranslateGlslEsToDesktop330(std::string_view source, std::uint32_t shader_type) {
    if (source.empty()) return {};
    const std::string normalized = NormalizeNewlines(source);
    std::vector<std::string> lines = SplitLines(normalized);
    const VersionInfo ver = DetectVersion(lines);

    // Leave Desktop GLSL (>= 330 without "es") untouched.
    if (ver.found && !ver.is_es && ver.number >= 330) {
        return normalized;
    }

    RewriteFlags flags{};
    flags.is_es1 = (!ver.found) || (!ver.is_es && ver.number < 300) || (ver.number == 100);
    flags.is_vertex = (shader_type == kGlVertexShader);
    flags.is_fragment = (shader_type == kGlFragmentShader);

    std::vector<std::string> kept_extensions;
    std::vector<std::string> body;
    body.reserve(lines.size() + 4);
    bool in_block_comment = false;

    for (std::size_t idx = 0; idx < lines.size(); ++idx) {
        if (ver.found && idx == ver.line_index) continue;
        const std::string_view trimmed = TrimLeft(lines[idx]);
        if (!in_block_comment && trimmed.starts_with("#")) {
            std::string_view dir = TrimLeft(trimmed.substr(1));
            if (dir.starts_with("extension")) {
                std::string_view rest = TrimLeft(dir.substr(9));
                std::size_t end = 0;
                while (end < rest.size() && IsIdentChar(rest[end])) ++end;
                if (IsEsOnlyExtension(rest.substr(0, end))) {
                    body.emplace_back("// stripped ES extension");
                } else {
                    kept_extensions.push_back(lines[idx]);
                }
                continue;
            }
            if (dir.starts_with("define") && (dir.size() == 6 || !IsIdentChar(dir[6]))) {
                // Rewrite macro body (e.g., #define bgfxTexture2D(s, u) texture2D(s, u)) without touching macro name.
                const std::size_t hash_pos = lines[idx].find('#');
                const std::size_t def_pos = lines[idx].find("define", hash_pos);
                std::size_t p = def_pos + 6;
                while (p < lines[idx].size() && (lines[idx][p] == ' ' || lines[idx][p] == '\t')) ++p;
                const std::size_t name_start = p;
                while (p < lines[idx].size() && IsIdentChar(lines[idx][p])) ++p;
                const std::string_view macro_name = std::string_view(lines[idx]).substr(name_start, p - name_start);
                if (p < lines[idx].size() && lines[idx][p] == '(') {
                    while (p < lines[idx].size() && lines[idx][p] != ')') ++p;
                    if (p < lines[idx].size()) ++p;
                }
                if (!IsPrecisionQual(macro_name) && p < lines[idx].size()) {
                    bool macro_blk = false;
                    std::string rewritten = lines[idx].substr(0, p);
                    rewritten += RewriteCodeLine(std::string_view(lines[idx]).substr(p), macro_blk, flags);
                    body.push_back(std::move(rewritten));
                    continue;
                }
            }
            body.push_back(lines[idx]);
            continue;
        }
        body.push_back(RewriteCodeLine(lines[idx], in_block_comment, flags));
    }

    std::string result;
    result.reserve(normalized.size() + 128);
    result += "#version 330 core\n";
    for (const auto& ext_line : kept_extensions) { result += ext_line; result.push_back('\n'); }
    if (flags.uses_packing) result += "#extension GL_ARB_shading_language_packing : enable\n";
    if (flags.uses_gpu_shader5) result += "#extension GL_ARB_gpu_shader5 : enable\n";
    if (flags.uses_layout_binding) result += "#extension GL_ARB_shading_language_420pack : enable\n";
    if (flags.uses_frag_color) result += "layout(location = 0) out vec4 nemc_FragColor;\n";
    if (flags.uses_frag_data) result += "out vec4 nemc_FragData[4];\n";
    for (std::size_t i = 0; i < body.size(); ++i) {
        result += body[i];
        if (i + 1 < body.size()) result.push_back('\n');
    }
    return result;
}

} // namespace nemc::thunk
