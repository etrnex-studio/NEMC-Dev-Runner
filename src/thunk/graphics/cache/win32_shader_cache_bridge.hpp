// SPDX-License-Identifier: Apache-2.0
// Win32 GL program binary cache controller with warm-boot deferred shader compile & safe fallback.
#pragma once

#ifdef _WIN32

#include "nemc/common/atomic_file.hpp"
#include "nemc/common/log.hpp"
#include "nemc/thunk/glsl_translator.hpp"
#include "thunk/graphics/astc/astc_cache.hpp"
#include "thunk/graphics/cache/shader_binary_cache.hpp"
#include "thunk/graphics/win32/gl/win32_gles_forwarder.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace nemc::thunk::graphics::detail {

struct Win32ShaderCompileCounters {
    std::atomic<std::uint64_t> shaders_compiled{0};
    std::atomic<std::uint64_t> shaders_failed{0};
    std::atomic<std::uint64_t> programs_linked{0};
    std::atomic<std::uint64_t> programs_failed{0};
    std::atomic<std::uint64_t> cache_hits{0};
    std::atomic<std::uint64_t> cache_misses{0};
};

class Win32ShaderBinaryBridge {
public:
    void SetCacheDir(const std::filesystem::path& dir) {
        disk_cache_.SetCacheDir(dir);
        if (!dir.empty()) {
            const std::filesystem::path parent = dir.parent_path();
            astc::SetAstcDiskCacheDir(parent.empty() ? (dir / "astc_cache") : (parent / "astc_cache"));
        }
        if (disk_cache_.IsEnabled()) {
            log::Info("DesktopGfx", std::string("Shader binary cache configured: ") + HostPathToUtf8(dir) +
                                        (disk_cache_.IsWarm() ? " (warm)" : " (cold)"));
        }
    }

    void ProbeDriver(const Win32GlesForwarder& fwd, bool translate_glsl_es) {
        if (driver_probed_ || !fwd.loaded) return;
        driver_probed_ = true;
        std::int32_t num_fmts = 0;
        if (fwd.glGetIntegerv) fwd.glGetIntegerv(0x87FEU /*GL_NUM_PROGRAM_BINARY_FORMATS*/, &num_fmts);
        program_binary_supported_ = (num_fmts > 0 && fwd.ext.glGetProgramBinary != nullptr &&
                                     fwd.ext.glProgramBinary != nullptr);
        auto gl_str = [&](std::uint32_t name) -> std::string {
            if (!fwd.glGetString) return {};
            const auto* s = fwd.glGetString(name);
            return s ? std::string(reinterpret_cast<const char*>(s)) : std::string{};
        };
        driver_fingerprint_ = gl_str(0x1F00U) + "|" + gl_str(0x1F01U) + "|" + gl_str(0x1F02U) +
                              (translate_glsl_es ? "|WGL33_RAWES" : "|ANGLE");
    }

    void OnShaderSource(const Win32GlesForwarder& fwd, std::uint32_t guest_id,
                        std::uint32_t host_id, std::uint32_t shader_type,
                        std::string_view raw_src, bool translate_glsl_es) {
        auto& rec = shaders_[guest_id];
        rec.host_id = host_id;
        rec.shader_type = shader_type;
        rec.source.assign(raw_src);
        rec.needs_translate = translate_glsl_es;
        rec.compiled_on_gpu = false;
        rec.compile_deferred = false;
        rec.counted_on_hit = false;
        if (CanDeferCompile()) return;
        UploadSourceNow(fwd, host_id, rec);
    }

    void OnCompileShader(const Win32GlesForwarder& fwd, std::uint32_t guest_id,
                         std::uint32_t host_id, Win32ShaderCompileCounters& counters) {
        auto it = shaders_.find(guest_id);
        if (it != shaders_.end() && CanDeferCompile()) {
            it->second.compile_deferred = true;
            return;
        }
        CompileShaderNow(fwd, guest_id, host_id, counters);
        if (it != shaders_.end()) it->second.compiled_on_gpu = true;
    }

    [[nodiscard]] bool TryGetShaderivDeferred(std::uint32_t guest_id, std::uint32_t pname,
                                              std::int32_t* out) const noexcept {
        if (!out) return false;
        auto it = shaders_.find(guest_id);
        if (it == shaders_.end() || !it->second.compile_deferred || it->second.compiled_on_gpu) return false;
        if (pname == 0x8B81U) { *out = 1; return true; } // GL_COMPILE_STATUS
        if (pname == 0x8B84U) { *out = 0; return true; } // GL_INFO_LOG_LENGTH
        return false;
    }

    void OnDeleteShader(std::uint32_t guest_id) {
        auto it = shaders_.find(guest_id);
        if (it == shaders_.end()) return;
        // Only snapshot source if an unlinked program still depends on this shader before link.
        for (auto& [pid, pr] : programs_) {
            if (!pr.linked && std::find(pr.attached.begin(), pr.attached.end(), guest_id) != pr.attached.end()) {
                pr.snapshots[guest_id] = it->second;
            }
        }
        shaders_.erase(it);
    }

    void OnAttachShader(std::uint32_t prog_id, std::uint32_t sh_id) {
        auto& pr = programs_[prog_id];
        pr.linked = false;
        if (std::find(pr.attached.begin(), pr.attached.end(), sh_id) == pr.attached.end()) {
            pr.attached.push_back(sh_id);
        }
    }

    void OnDetachShader(std::uint32_t prog_id, std::uint32_t sh_id) {
        auto it = programs_.find(prog_id);
        if (it == programs_.end()) return;
        auto& vec = it->second.attached;
        vec.erase(std::remove(vec.begin(), vec.end(), sh_id), vec.end());
        it->second.snapshots.erase(sh_id);
    }

    void OnBindAttribLocation(std::uint32_t prog_id, std::uint32_t idx, std::string_view name) {
        auto& attribs = programs_[prog_id].bound_attribs;
        for (auto& [i, n] : attribs) {
            if (n == name) { i = idx; return; }
        }
        attribs.emplace_back(idx, std::string(name));
    }

    void OnDeleteProgram(std::uint32_t prog_id) { programs_.erase(prog_id); }

    void OnLinkProgram(const Win32GlesForwarder& fwd, std::uint32_t prog_id,
                       std::uint32_t host_prog, Win32ShaderCompileCounters& counters) {
        std::string cache_key;
        auto pit = programs_.find(prog_id);
        const bool can_cache = program_binary_supported_ && disk_cache_.IsEnabled() && pit != programs_.end();

        if (can_cache) {
            cache_key = BuildProgramKey(pit->second);
            if (!cache_key.empty()) {
                std::uint32_t bin_fmt = 0;
                std::vector<std::uint8_t> bin_data;
                if (disk_cache_.Load(cache_key, bin_fmt, bin_data)) {
                    fwd.ext.glProgramBinary(host_prog, bin_fmt, bin_data.data(),
                                            static_cast<std::int32_t>(bin_data.size()));
                    std::int32_t ok = 0;
                    if (fwd.glGetProgramiv) fwd.glGetProgramiv(host_prog, 0x8B82U, &ok);
                    if (ok != 0) {
                        counters.programs_linked.fetch_add(1, std::memory_order_relaxed);
                        counters.cache_hits.fetch_add(1, std::memory_order_relaxed);
                        CreditDeferredShadersOnHit(pit->second, counters);
                        ReleaseProgramSourcesAfterLink(pit->second);
                        return;
                    }
                    // Driver rejected cached binary (e.g. driver update); evict and recompile cleanly.
                    disk_cache_.Remove(cache_key);
                    log::Debug("DesktopGfx", "Evicted rejected shader binary cache entry; recompiling program");
                }
            }
            counters.cache_misses.fetch_add(1, std::memory_order_relaxed);
        }

        // Cache miss or caching unavailable: compile any deferred shaders now before linking.
        if (pit != programs_.end()) {
            FlushDeferredShaders(fwd, pit->second, counters);
        }

        if (can_cache && fwd.ext.glProgramParameteri) {
            fwd.ext.glProgramParameteri(host_prog, 0x8257U /*GL_PROGRAM_BINARY_RETRIEVABLE_HINT*/, 1);
        }
        fwd.glLinkProgram(host_prog);

        if (fwd.glGetProgramiv) {
            std::int32_t ok = 0;
            fwd.glGetProgramiv(host_prog, 0x8B82U, &ok);
            if (ok != 0) {
                counters.programs_linked.fetch_add(1, std::memory_order_relaxed);
                if (can_cache && !cache_key.empty()) StoreProgramBinary(fwd, host_prog, cache_key);
            } else {
                const std::uint64_t fails = counters.programs_failed.fetch_add(1, std::memory_order_relaxed) + 1;
                if (fails <= 5 && fwd.glGetProgramInfoLog) {
                    char buf[512]{};
                    std::int32_t len = 0;
                    fwd.glGetProgramInfoLog(host_prog, static_cast<std::int32_t>(sizeof(buf) - 1), &len, buf);
                    log::Warn("DesktopGfx", "GPU program link failed (guest=" + std::to_string(prog_id) + "): " + std::string(buf));
                }
            }
        }
        if (pit != programs_.end()) ReleaseProgramSourcesAfterLink(pit->second);
    }

private:
    struct ShaderRec {
        std::uint32_t host_id = 0;
        std::uint32_t shader_type = 0;
        std::string source;
        bool needs_translate = false;
        bool compiled_on_gpu = false;
        bool compile_deferred = false;
        bool counted_on_hit = false;
    };

    struct ProgramRec {
        std::vector<std::uint32_t> attached;
        std::unordered_map<std::uint32_t, ShaderRec> snapshots;
        std::vector<std::pair<std::uint32_t, std::string>> bound_attribs;
        bool linked = false;
    };

    static void ReleaseProgramSourcesAfterLink(ProgramRec& pr) noexcept {
        pr.linked = true;
        pr.snapshots.clear();
        pr.attached.clear();
        pr.attached.shrink_to_fit();
        pr.bound_attribs.clear();
        pr.bound_attribs.shrink_to_fit();
    }

    [[nodiscard]] bool CanDeferCompile() const noexcept {
        return program_binary_supported_ && disk_cache_.IsWarm();
    }

    static void UploadSourceNow(const Win32GlesForwarder& fwd, std::uint32_t host_id, const ShaderRec& rec) {
        if (!fwd.glShaderSource) return;
        if (rec.needs_translate) {
            const std::string translated = TranslateGlslEsToDesktop330(rec.source, rec.shader_type);
            const char* p = translated.data();
            const std::int32_t len = static_cast<std::int32_t>(translated.size());
            fwd.glShaderSource(host_id, 1, &p, &len);
            return;
        }
        const char* p = rec.source.data();
        const std::int32_t len = static_cast<std::int32_t>(rec.source.size());
        fwd.glShaderSource(host_id, 1, &p, &len);
    }

    static void CompileShaderNow(const Win32GlesForwarder& fwd, std::uint32_t guest_id,
                                 std::uint32_t host_id, Win32ShaderCompileCounters& counters) {
        if (!fwd.glCompileShader) return;
        fwd.glCompileShader(host_id);
        if (!fwd.glGetShaderiv) return;
        std::int32_t ok = 0;
        fwd.glGetShaderiv(host_id, 0x8B81U, &ok);
        if (ok != 0) {
            counters.shaders_compiled.fetch_add(1, std::memory_order_relaxed);
        } else {
            const std::uint64_t fails = counters.shaders_failed.fetch_add(1, std::memory_order_relaxed) + 1;
            if (fails <= 5 && fwd.glGetShaderInfoLog) {
                char buf[512]{};
                std::int32_t len = 0;
                fwd.glGetShaderInfoLog(host_id, static_cast<std::int32_t>(sizeof(buf) - 1), &len, buf);
                log::Warn("DesktopGfx", "GPU shader compile failed (guest=" + std::to_string(guest_id) + "): " + std::string(buf));
            }
        }
    }

    std::string BuildProgramKey(const ProgramRec& pr) const {
        if (pr.attached.empty()) return {};
        std::vector<ShaderCacheKeyPart> parts;
        parts.reserve(pr.attached.size());
        for (std::uint32_t sh_id : pr.attached) {
            const ShaderRec* rec = nullptr;
            if (auto it = shaders_.find(sh_id); it != shaders_.end()) rec = &it->second;
            else if (auto sit = pr.snapshots.find(sh_id); sit != pr.snapshots.end()) rec = &sit->second;
            if (!rec || rec->source.empty()) return {};
            parts.push_back(ShaderCacheKeyPart{rec->shader_type, rec->source});
        }
        std::sort(parts.begin(), parts.end(), [](const ShaderCacheKeyPart& a, const ShaderCacheKeyPart& b) {
            return (a.shader_type != b.shader_type) ? (a.shader_type < b.shader_type) : (a.source < b.source);
        });
        auto attribs = pr.bound_attribs;
        std::sort(attribs.begin(), attribs.end());
        return ShaderBinaryCache::ComputeKey(driver_fingerprint_, parts, attribs);
    }

    void CreditDeferredShadersOnHit(ProgramRec& pr, Win32ShaderCompileCounters& counters) noexcept {
        for (std::uint32_t sh_id : pr.attached) {
            if (auto it = shaders_.find(sh_id); it != shaders_.end()) {
                if (it->second.compile_deferred && !it->second.compiled_on_gpu && !it->second.counted_on_hit) {
                    it->second.counted_on_hit = true;
                    counters.shaders_compiled.fetch_add(1, std::memory_order_relaxed);
                }
            } else if (auto sit = pr.snapshots.find(sh_id); sit != pr.snapshots.end()) {
                if (sit->second.compile_deferred && !sit->second.compiled_on_gpu && !sit->second.counted_on_hit) {
                    sit->second.counted_on_hit = true;
                    counters.shaders_compiled.fetch_add(1, std::memory_order_relaxed);
                }
            }
        }
    }

    void FlushDeferredShaders(const Win32GlesForwarder& fwd, ProgramRec& pr, Win32ShaderCompileCounters& counters) {
        for (std::uint32_t sh_id : pr.attached) {
            ShaderRec* rec = nullptr;
            if (auto it = shaders_.find(sh_id); it != shaders_.end()) rec = &it->second;
            else if (auto sit = pr.snapshots.find(sh_id); sit != pr.snapshots.end()) rec = &sit->second;
            if (!rec || !rec->compile_deferred || rec->compiled_on_gpu || rec->host_id == 0) continue;
            UploadSourceNow(fwd, rec->host_id, *rec);
            CompileShaderNow(fwd, sh_id, rec->host_id, counters);
            rec->compiled_on_gpu = true;
        }
    }

    void StoreProgramBinary(const Win32GlesForwarder& fwd, std::uint32_t host_prog, std::string_view key) {
        std::int32_t bin_len = 0;
        fwd.glGetProgramiv(host_prog, 0x8741U /*GL_PROGRAM_BINARY_LENGTH*/, &bin_len);
        if (bin_len <= 0 || static_cast<std::size_t>(bin_len) > ShaderBinaryCache::kMaxBinaryBytes) return;
        std::vector<std::uint8_t> buf(static_cast<std::size_t>(bin_len));
        std::int32_t actual_len = 0;
        std::uint32_t bin_fmt = 0;
        fwd.ext.glGetProgramBinary(host_prog, bin_len, &actual_len, &bin_fmt, buf.data());
        if (actual_len > 0 && static_cast<std::size_t>(actual_len) <= buf.size()) {
            (void)disk_cache_.Store(key, bin_fmt, buf.data(), static_cast<std::size_t>(actual_len));
        }
    }

    ShaderBinaryCache disk_cache_;
    bool driver_probed_ = false;
    bool program_binary_supported_ = false;
    std::string driver_fingerprint_;
    std::unordered_map<std::uint32_t, ShaderRec> shaders_;
    std::unordered_map<std::uint32_t, ProgramRec> programs_;
};

} // namespace nemc::thunk::graphics::detail

#endif // _WIN32
