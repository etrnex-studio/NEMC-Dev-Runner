// SPDX-License-Identifier: Apache-2.0
// Headless GLES 3.0 shader/program registry with GLSL uniform, attrib & UBO reflection.
#pragma once

#include "nemc/thunk/graphics_backend.hpp"
#include "thunk/graphics/shader/glsl_reflection.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace nemc::thunk::graphics::detail {

struct GlShaderRecord {
    std::uint32_t type = 0;
    std::string source;
    bool compiled = false;
};

struct GlProgramRecord {
    std::unordered_set<std::uint32_t> attached_shaders;
    std::unordered_map<std::string, std::int32_t> uniforms;
    std::unordered_map<std::string, std::int32_t> attribs;
    std::vector<ReflectedGlslVar> active_uniforms;
    std::vector<ReflectedGlslVar> active_attribs;
    std::vector<ReflectedUniformBlock> uniform_blocks;
    std::int32_t next_uniform = 1;
    std::int32_t next_attrib = 0;
    bool linked = false;
};

class HeadlessProgramStore {
public:
    std::uint32_t CreateShader(std::uint32_t id, std::uint32_t shader_type, GraphicsStats& stats) {
        shaders_[id] = GlShaderRecord{shader_type, {}, false};
        ++stats.shaders_created;
        return id;
    }
    void DeleteShader(std::uint32_t shader) { shaders_.erase(shader); }
    bool IsShader(std::uint32_t shader) const noexcept { return shaders_.contains(shader); }
    void ShaderSource(std::uint32_t shader, std::string_view src) {
        if (auto it = shaders_.find(shader); it != shaders_.end()) it->second.source.assign(src);
    }
    void CompileShader(std::uint32_t shader, GraphicsStats& stats) {
        if (auto it = shaders_.find(shader); it != shaders_.end()) { it->second.compiled = true; ++stats.shaders_compiled; }
    }
    void GetShaderiv(std::uint32_t shader, std::uint32_t pname, std::int32_t* params) const noexcept {
        if (!params) return;
        auto it = shaders_.find(shader);
        if (it == shaders_.end()) { *params = 0; return; }
        if (pname == 0x8B81) *params = 1;
        else if (pname == 0x8B4F) *params = static_cast<std::int32_t>(it->second.type);
        else if (pname == 0x8B88) *params = static_cast<std::int32_t>(it->second.source.size() + 1);
        else *params = 0;
    }

    std::uint32_t CreateProgram(std::uint32_t id, GraphicsStats& stats) {
        programs_[id] = GlProgramRecord{};
        ++stats.programs_created;
        return id;
    }
    void DeleteProgram(std::uint32_t program) { programs_.erase(program); }
    bool IsProgram(std::uint32_t program) const noexcept { return programs_.contains(program); }
    void AttachShader(std::uint32_t program, std::uint32_t shader) {
        if (auto it = programs_.find(program); it != programs_.end()) it->second.attached_shaders.insert(shader);
    }
    void DetachShader(std::uint32_t program, std::uint32_t shader) {
        if (auto it = programs_.find(program); it != programs_.end()) it->second.attached_shaders.erase(shader);
    }
    void BindAttribLocation(std::uint32_t program, std::uint32_t index, std::string_view name) {
        if (auto it = programs_.find(program); it != programs_.end()) {
            std::string key(name);
            if (!it->second.attribs.contains(key)) {
                it->second.active_attribs.push_back(ReflectedGlslVar{key, 0x8B52U, 1});
            }
            it->second.attribs[std::move(key)] = static_cast<std::int32_t>(index);
        }
    }
    void LinkProgram(std::uint32_t program, GraphicsStats& stats) {
        auto it = programs_.find(program);
        if (it == programs_.end()) return;
        auto& prog = it->second;
        prog.active_uniforms.clear();
        prog.uniform_blocks.clear();
        std::unordered_set<std::string> seen_u, seen_a, seen_b;
        for (const auto& a : prog.active_attribs) seen_a.insert(a.name);
        for (std::uint32_t sid : prog.attached_shaders) {
            auto sit = shaders_.find(sid);
            if (sit == shaders_.end() || sit->second.source.empty()) continue;
            const auto refl = ReflectGlslShaderInterface(sit->second.source, sit->second.type);
            for (const auto& u : refl.uniforms) {
                if (!seen_u.insert(u.name).second) continue;
                prog.active_uniforms.push_back(u);
                if (!prog.uniforms.contains(u.name)) prog.uniforms.emplace(u.name, prog.next_uniform++);
            }
            for (const auto& a : refl.attribs) {
                if (!seen_a.insert(a.name).second) continue;
                prog.active_attribs.push_back(a);
                if (!prog.attribs.contains(a.name)) prog.attribs.emplace(a.name, prog.next_attrib++);
            }
            for (const auto& b : refl.uniform_blocks) {
                if (seen_b.insert(b.name).second) prog.uniform_blocks.push_back(b);
            }
        }
        prog.linked = true;
        ++stats.programs_linked;
    }
    void GetProgramiv(std::uint32_t program, std::uint32_t pname, std::int32_t* params) const noexcept {
        if (!params) return;
        auto it = programs_.find(program);
        if (it == programs_.end()) { *params = 0; return; }
        if (pname == 0x8B82 || pname == 0x8B83) *params = 1;
        else if (pname == 0x8B85) *params = static_cast<std::int32_t>(it->second.attached_shaders.size());
        else if (pname == 0x8B86) *params = static_cast<std::int32_t>(it->second.active_uniforms.size());
        else if (pname == 0x8B87) *params = MaxVarLen(it->second.active_uniforms);
        else if (pname == 0x8B89) *params = static_cast<std::int32_t>(it->second.active_attribs.size());
        else if (pname == 0x8B8A) *params = MaxVarLen(it->second.active_attribs);
        else if (pname == 0x8A36) *params = static_cast<std::int32_t>(it->second.uniform_blocks.size());
        else if (pname == 0x8A35) *params = MaxBlockLen(it->second.uniform_blocks);
        else *params = 0;
    }
    void GetActiveEntry(std::uint32_t program, bool is_uniform, std::uint32_t index, std::int32_t buf_size,
                        std::int32_t* length, std::int32_t* size, std::uint32_t* type, char* name) const noexcept {
        if (length) *length = 0;
        if (size) *size = 1;
        if (type) *type = 0x8B52U;
        if (name && buf_size > 0) name[0] = '\0';
        auto it = programs_.find(program);
        if (it == programs_.end()) return;
        const auto& vec = is_uniform ? it->second.active_uniforms : it->second.active_attribs;
        if (index >= vec.size()) return;
        const auto& entry = vec[index];
        if (size) *size = entry.array_size;
        if (type) *type = entry.gl_type;
        CopyName(entry.name, buf_size, length, name);
    }
    std::int32_t GetUniformLocation(std::uint32_t program, std::string_view name) {
        auto it = programs_.find(program);
        if (it == programs_.end()) return -1;
        std::string key(name);
        if (const auto pos = key.find("[0]"); pos != std::string::npos && pos + 3 == key.size()) {
            key.resize(pos);
        }
        auto [uit, inserted] = it->second.uniforms.emplace(key, it->second.next_uniform);
        if (inserted) {
            ++it->second.next_uniform;
            it->second.active_uniforms.push_back(ReflectedGlslVar{std::move(key), 0x8B52U, 1});
        }
        return uit->second;
    }
    std::int32_t GetAttribLocation(std::uint32_t program, std::string_view name) {
        auto it = programs_.find(program);
        if (it == programs_.end()) return -1;
        std::string key(name);
        auto [ait, inserted] = it->second.attribs.emplace(key, it->second.next_attrib);
        if (inserted) {
            ++it->second.next_attrib;
            it->second.active_attribs.push_back(ReflectedGlslVar{std::move(key), 0x8B52U, 1});
        }
        return ait->second;
    }
    std::uint32_t GetUniformBlockIndex(std::uint32_t program, std::string_view name) const noexcept {
        auto it = programs_.find(program);
        if (it == programs_.end()) return 0xFFFFFFFFU;
        for (std::size_t i = 0; i < it->second.uniform_blocks.size(); ++i) {
            if (it->second.uniform_blocks[i].name == name) return static_cast<std::uint32_t>(i);
        }
        return 0xFFFFFFFFU;
    }
    void UniformBlockBinding(std::uint32_t program, std::uint32_t block_index, std::uint32_t binding) noexcept {
        auto it = programs_.find(program);
        if (it != programs_.end() && block_index < it->second.uniform_blocks.size()) {
            it->second.uniform_blocks[block_index].binding = binding;
        }
    }
    void GetActiveUniformBlockiv(std::uint32_t program, std::uint32_t block_index,
                                 std::uint32_t pname, std::int32_t* params) const noexcept {
        if (!params) return;
        auto it = programs_.find(program);
        if (it == programs_.end() || block_index >= it->second.uniform_blocks.size()) { *params = 0; return; }
        const auto& blk = it->second.uniform_blocks[block_index];
        if (pname == 0x8A3FU) *params = static_cast<std::int32_t>(blk.binding);
        else if (pname == 0x8A40U) *params = blk.data_size;
        else if (pname == 0x8A41U) *params = static_cast<std::int32_t>(blk.name.size() + 1);
        else if (pname == 0x8A42U) *params = blk.active_uniforms;
        else *params = 0;
    }
    void GetActiveUniformBlockName(std::uint32_t program, std::uint32_t block_index, std::int32_t buf_size,
                                   std::int32_t* length, char* name) const noexcept {
        if (length) *length = 0;
        if (name && buf_size > 0) name[0] = '\0';
        auto it = programs_.find(program);
        if (it == programs_.end() || block_index >= it->second.uniform_blocks.size()) return;
        CopyName(it->second.uniform_blocks[block_index].name, buf_size, length, name);
    }

private:
    static void CopyName(const std::string& entry, std::int32_t buf_size,
                         std::int32_t* length, char* name) noexcept {
        const std::int32_t copy_n = (buf_size > 1) ? std::min<std::int32_t>(static_cast<std::int32_t>(entry.size()), buf_size - 1) : 0;
        if (name && buf_size > 0) {
            if (copy_n > 0) std::memcpy(name, entry.data(), static_cast<std::size_t>(copy_n));
            name[copy_n] = '\0';
        }
        if (length) *length = copy_n;
    }
    static std::int32_t MaxVarLen(const std::vector<ReflectedGlslVar>& v) noexcept {
        std::size_t m = 0;
        for (const auto& s : v) m = std::max(m, s.name.size() + 1);
        return static_cast<std::int32_t>(m);
    }
    static std::int32_t MaxBlockLen(const std::vector<ReflectedUniformBlock>& v) noexcept {
        std::size_t m = 0;
        for (const auto& s : v) m = std::max(m, s.name.size() + 1);
        return static_cast<std::int32_t>(m);
    }

    std::unordered_map<std::uint32_t, GlShaderRecord> shaders_;
    std::unordered_map<std::uint32_t, GlProgramRecord> programs_;
};

} // namespace nemc::thunk::graphics::detail
