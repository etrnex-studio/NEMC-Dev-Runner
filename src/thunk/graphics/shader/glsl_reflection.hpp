// SPDX-License-Identifier: Apache-2.0
// Lightweight GLSL ES 1.00 / 3.00 interface reflection parser for HeadlessGLES3 programs.
#pragma once

#include <cctype>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace nemc::thunk::graphics::detail {

struct ReflectedGlslVar {
    std::string name;
    std::uint32_t gl_type = 0x8B52U; // GL_FLOAT_VEC4 default
    std::int32_t array_size = 1;
};

struct ReflectedUniformBlock {
    std::string name;
    std::uint32_t binding = 0;
    std::int32_t data_size = 64;
    std::int32_t active_uniforms = 0;
};

struct ReflectedShaderInterface {
    std::vector<ReflectedGlslVar> uniforms;
    std::vector<ReflectedGlslVar> attribs;
    std::vector<ReflectedUniformBlock> uniform_blocks;
};

inline std::uint32_t MapGlslTypeToGlEnum(std::string_view ty) noexcept {
    if (ty == "float") return 0x1406U;
    if (ty == "vec2") return 0x8B50U;
    if (ty == "vec3") return 0x8B51U;
    if (ty == "vec4") return 0x8B52U;
    if (ty == "int") return 0x1404U;
    if (ty == "ivec2") return 0x8B53U;
    if (ty == "ivec3") return 0x8B54U;
    if (ty == "ivec4") return 0x8B55U;
    if (ty == "uint") return 0x1405U;
    if (ty == "uvec2") return 0x8DC6U;
    if (ty == "uvec3") return 0x8DC7U;
    if (ty == "uvec4") return 0x8DC8U;
    if (ty == "bool") return 0x8B56U;
    if (ty == "bvec2") return 0x8B57U;
    if (ty == "bvec3") return 0x8B58U;
    if (ty == "bvec4") return 0x8B59U;
    if (ty == "mat2") return 0x8B5AU;
    if (ty == "mat3") return 0x8B5BU;
    if (ty == "mat4") return 0x8B5CU;
    if (ty == "sampler2D" || ty == "samplerExternalOES") return 0x8B5EU;
    if (ty == "sampler3D") return 0x8B5FU;
    if (ty == "samplerCube") return 0x8B60U;
    if (ty == "sampler2DShadow") return 0x8B62U;
    if (ty == "sampler2DArray") return 0x8DC1U;
    if (ty == "sampler2DArrayShadow") return 0x8DC4U;
    if (ty == "samplerCubeShadow") return 0x8DC5U;
    if (ty == "isampler2D") return 0x8DCAU;
    if (ty == "usampler2D") return 0x8DD2U;
    return 0x8B52U;
}

inline std::vector<std::string> TokenizeGlslForReflection(std::string_view src) {
    std::vector<std::string> toks;
    std::size_t i = 0;
    bool line_start = true;
    while (i < src.size()) {
        const char c = src[i];
        if (c == '\n' || c == '\r') { line_start = true; ++i; continue; }
        if (c == ' ' || c == '\t') { ++i; continue; }
        if (line_start && c == '#') {
            while (i < src.size() && src[i] != '\n') ++i;
            continue;
        }
        if (i + 1 < src.size() && c == '/' && src[i + 1] == '/') {
            while (i < src.size() && src[i] != '\n') ++i;
            continue;
        }
        if (i + 1 < src.size() && c == '/' && src[i + 1] == '*') {
            i += 2;
            while (i + 1 < src.size() && !(src[i] == '*' && src[i + 1] == '/')) ++i;
            i = (i + 1 < src.size()) ? i + 2 : src.size();
            continue;
        }
        line_start = false;
        const auto u = static_cast<unsigned char>(c);
        if (std::isalpha(u) != 0 || c == '_') {
            std::size_t j = i + 1;
            while (j < src.size() && (std::isalnum(static_cast<unsigned char>(src[j])) != 0 || src[j] == '_')) ++j;
            toks.emplace_back(src.substr(i, j - i));
            i = j;
            continue;
        }
        if (std::isdigit(u) != 0) {
            std::size_t j = i + 1;
            while (j < src.size() && (std::isalnum(static_cast<unsigned char>(src[j])) != 0 || src[j] == '.')) ++j;
            toks.emplace_back(src.substr(i, j - i));
            i = j;
            continue;
        }
        toks.emplace_back(1, c);
        ++i;
    }
    return toks;
}

inline bool IsGlslQualifierTok(std::string_view t) noexcept {
    return t == "highp" || t == "mediump" || t == "lowp" || t == "flat" ||
           t == "smooth" || t == "centroid" || t == "invariant" ||
           t == "coherent" || t == "volatile" || t == "readonly" || t == "writeonly";
}

inline std::size_t SkipBalancedParens(const std::vector<std::string>& toks, std::size_t i) noexcept {
    if (i >= toks.size() || toks[i] != "(") return i;
    int depth = 0;
    while (i < toks.size()) {
        if (toks[i] == "(") ++depth;
        else if (toks[i] == ")") { --depth; if (depth <= 0) return i + 1; }
        ++i;
    }
    return i;
}

inline std::int32_t ParsePositiveIntTok(std::string_view s) noexcept {
    if (s.empty() || std::isdigit(static_cast<unsigned char>(s[0])) == 0) return 1;
    std::int32_t v = 0;
    for (char c : s) {
        if (std::isdigit(static_cast<unsigned char>(c)) == 0) break;
        if (v > 100000) break;
        v = v * 10 + (c - '0');
    }
    return v > 0 ? v : 1;
}

inline ReflectedShaderInterface ReflectGlslShaderInterface(std::string_view source, std::uint32_t shader_type) {
    ReflectedShaderInterface out;
    const auto toks = TokenizeGlslForReflection(source);
    int brace_depth = 0;
    int paren_depth = 0;
    const bool is_vertex = (shader_type == 0x8B31U);

    for (std::size_t i = 0; i < toks.size(); ++i) {
        const std::string& t = toks[i];
        if (t == "{") { ++brace_depth; continue; }
        if (t == "}") { if (brace_depth > 0) --brace_depth; continue; }
        if (t == "(") { ++paren_depth; continue; }
        if (t == ")") { if (paren_depth > 0) --paren_depth; continue; }
        if (brace_depth != 0 || paren_depth != 0) continue;

        const bool is_uniform = (t == "uniform");
        const bool is_attrib = is_vertex && (t == "attribute" || t == "in");
        if (!is_uniform && !is_attrib) continue;

        std::size_t k = i + 1;
        while (k < toks.size()) {
            if (toks[k] == "layout" && k + 1 < toks.size() && toks[k + 1] == "(") {
                k = SkipBalancedParens(toks, k + 1);
            } else if (IsGlslQualifierTok(toks[k])) {
                ++k;
            } else {
                break;
            }
        }
        if (k >= toks.size()) break;
        const std::string& type_or_block = toks[k];
        if (type_or_block == ";" || type_or_block == "{") { i = k; continue; }

        // Uniform block: uniform BlockName { ... } [inst];
        if (is_uniform && k + 1 < toks.size() && toks[k + 1] == "{") {
            ReflectedUniformBlock blk{};
            blk.name = type_or_block;
            int bd = 1;
            int fields = 0;
            std::size_t j = k + 2;
            while (j < toks.size() && bd > 0) {
                if (toks[j] == "{") ++bd;
                else if (toks[j] == "}") --bd;
                else if (bd == 1 && toks[j] == ";") ++fields;
                ++j;
            }
            blk.active_uniforms = fields > 0 ? fields : 1;
            blk.data_size = blk.active_uniforms * 16;
            out.uniform_blocks.push_back(std::move(blk));
            while (j < toks.size() && toks[j] != ";") ++j;
            i = j;
            continue;
        }

        const std::uint32_t gl_type = MapGlslTypeToGlEnum(type_or_block);
        ++k;
        auto& dest = is_uniform ? out.uniforms : out.attribs;
        while (k < toks.size() && toks[k] != ";") {
            if (toks[k] == ",") { ++k; continue; }
            const std::string& name = toks[k];
            if (name.empty() || (!std::isalpha(static_cast<unsigned char>(name[0])) && name[0] != '_')) {
                ++k;
                continue;
            }
            std::int32_t arr_size = 1;
            ++k;
            if (k < toks.size() && toks[k] == "[") {
                if (k + 1 < toks.size() && toks[k + 1] != "]") arr_size = ParsePositiveIntTok(toks[k + 1]);
                while (k < toks.size() && toks[k] != "]" && toks[k] != ";") ++k;
                if (k < toks.size() && toks[k] == "]") ++k;
            }
            if (k < toks.size() && toks[k] == "=") {
                int ep = 0;
                while (k < toks.size() && !(ep == 0 && (toks[k] == "," || toks[k] == ";"))) {
                    if (toks[k] == "(") ++ep;
                    else if (toks[k] == ")" && ep > 0) --ep;
                    ++k;
                }
            }
            dest.push_back(ReflectedGlslVar{name, gl_type, arr_size});
        }
        i = k;
    }
    return out;
}

} // namespace nemc::thunk::graphics::detail
