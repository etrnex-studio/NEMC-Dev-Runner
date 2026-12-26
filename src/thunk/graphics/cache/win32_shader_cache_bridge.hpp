// SPDX-License-Identifier: Apache-2.0
// Win32 GL program binary cache controller with parallel shader compile, deferred glGetShaderiv
// sync points, async disk persistence & generic shader_recipes.bin recording.
#pragma once

#ifdef _WIN32

#include "nemc/common/atomic_file.hpp"
#include "nemc/common/log.hpp"
#include "nemc/thunk/glsl_translator.hpp"
#include "thunk/graphics/astc/astc_cache.hpp"
#include "thunk/graphics/cache/shader_binary_cache.hpp"
#include "thunk/graphics/cache/shader_recipe_cache.hpp"
#include "thunk/graphics/win32/gl/win32_gles_forwarder.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <thread>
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
    ~Win32ShaderBinaryBridge() { Shutdown(); }

    void SetCacheDir(const std::filesystem::path& dir) {
        SaveRecipesIfDirty();
        disk_cache_.SetCacheDir(dir);
        recipe_cache_.Clear();
        recipes_path_.clear();
        if (!dir.empty()) {
            const std::filesystem::path parent = dir.parent_path();
            astc::SetAstcDiskCacheDir(parent.empty() ? (dir / "astc_cache") : (parent / "astc_cache"));
            recipes_path_ = dir / "shader_recipes.bin";
            const bool loaded_recipes = recipe_cache_.LoadFromFile(recipes_path_);
            if (disk_cache_.IsWarm()) disk_cache_.PreloadAllAsync();
            log::Info("DesktopGfx", std::string("Shader binary cache configured: ") + HostPathToUtf8(dir) +
                                        (disk_cache_.IsWarm() ? " (warm)" : " (cold)") +
                                        (loaded_recipes ? (", recipes=" + std::to_string(recipe_cache_.Count())) : ""));
        }
    }

    void PreloadBinariesSync() { disk_cache_.PreloadAllSync(); }

    void Shutdown() noexcept {
        SaveRecipesIfDirty();
        disk_cache_.Shutdown();
    }

    [[nodiscard]] ShaderBinaryCache* DiskCache() noexcept { return &disk_cache_; }
    [[nodiscard]] std::vector<ShaderRecipeEntry> SnapshotRecipes() const { return recipe_cache_.Snapshot(); }
    [[nodiscard]] const std::string& DriverFingerprint() const noexcept { return driver_fingerprint_; }
    [[nodiscard]] bool IsDriverProbed() const noexcept { return driver_probed_; }
    [[nodiscard]] bool IsProgramBinarySupported() const noexcept { return program_binary_supported_; }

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
        ConfigureParallelShaderCompile(fwd);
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
        rec.status_checked = false;
        rec.counted_on_hit = false;
        if (CanDeferCompile()) return;
        UploadSourceNow(fwd, host_id, rec);
    }

    void OnCompileShader(const Win32GlesForwarder& fwd, std::uint32_t guest_id,
                         std::uint32_t host_id, Win32ShaderCompileCounters&) {
        auto it = shaders_.find(guest_id);
        if (it != shaders_.end() && CanDeferCompile()) {
            it->second.compile_deferred = true;
            return;
        }
        // Defer glGetShaderiv(GL_COMPILE_STATUS) sync until glLinkProgram so VS+FS compile in parallel.
        if (fwd.glCompileShader) fwd.glCompileShader(host_id);
        if (it != shaders_.end()) {
            it->second.compiled_on_gpu = true;
            it->second.status_checked = false;
        }
    }

    [[nodiscard]] bool TryGetShaderivDeferred(std::uint32_t guest_id, std::uint32_t pname,
                                              std::int32_t* out) const noexcept {
        if (!out) return false;
        auto it = shaders_.find(guest_id);
        if (it == shaders_.end()) return false;
        // Only synthesize GL_TRUE when compile is genuinely deferred (warm binary cache hit).
        // Once submitted to the GPU (compiled_on_gpu), forward explicit guest glGetShaderiv
        // to the real driver so feature probes and error checks get exact results.
        if (it->second.compile_deferred && !it->second.compiled_on_gpu) {
            if (pname == 0x8B81U) { *out = 1; return true; } // GL_COMPILE_STATUS
            if (pname == 0x8B84U) { *out = 0; return true; } // GL_INFO_LOG_LENGTH
            return false;
        }
        if (it->second.compiled_on_gpu && pname == 0x8B81U) {
            it->second.status_checked = true;
        }
        return false;
    }

    void OnDeleteShader(std::uint32_t guest_id) {
        auto it = shaders_.find(guest_id);
        if (it == shaders_.end()) return;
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

        if (pit != programs_.end() && !recipes_path_.empty()) {
            RecordProgramRecipe(pit->second);
        }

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
                        CreditAttachedShaders(pit->second, counters);
                        ReleaseProgramSourcesAfterLink(pit->second);
                        return;
                    }
                    disk_cache_.Remove(cache_key);
                    log::Debug("DesktopGfx", "Evicted rejected shader binary cache entry; recompiling program");
                }
            }
            counters.cache_misses.fetch_add(1, std::memory_order_relaxed);
        }

        // Submit all deferred VS+FS compiles in a batch without intermediate glGetShaderiv stalls.
        if (pit != programs_.end()) {
            SubmitDeferredShadersParallel(fwd, pit->second);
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
                if (pit != programs_.end()) CreditAttachedShaders(pit->second, counters);
                if (can_cache && !cache_key.empty()) StoreProgramBinary(fwd, host_prog, cache_key);
            } else {
                if (pit != programs_.end()) VerifyShaderStatusesOnFailure(fwd, pit->second, counters);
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
        mutable bool status_checked = false;
        bool counted_on_hit = false;
    };

    struct ProgramRec {
        std::vector<std::uint32_t> attached;
        std::unordered_map<std::uint32_t, ShaderRec> snapshots;
        std::vector<std::pair<std::uint32_t, std::string>> bound_attribs;
        bool linked = false;
    };

    void SaveRecipesIfDirty() noexcept {
        if (recipes_path_.empty()) return;
        try { (void)recipe_cache_.SaveToFile(recipes_path_, true); } catch (...) {}
    }

    static void ConfigureParallelShaderCompile(const Win32GlesForwarder& fwd) noexcept {
        if (!fwd.ext.glMaxShaderCompilerThreadsARB) return;
        bool supported = false;
        if (fwd.glGetIntegerv && fwd.glGetStringi) {
            std::int32_t ext_n = 0;
            fwd.glGetIntegerv(0x821DU /*GL_NUM_EXTENSIONS*/, &ext_n);
            for (std::int32_t i = 0; i < ext_n; ++i) {
                const auto* s = reinterpret_cast<const char*>(fwd.glGetStringi(0x1F03U, static_cast<std::uint32_t>(i)));
                if (!s) continue;
                const std::string_view ext(s);
                if (ext == "GL_ARB_parallel_shader_compile" || ext == "GL_KHR_parallel_shader_compile") {
                    supported = true;
                    break;
                }
            }
        }
        if (!supported) return;
        const std::uint32_t hw = static_cast<std::uint32_t>(std::thread::hardware_concurrency());
        const std::uint32_t threads = std::clamp<std::uint32_t>(hw / 2U, 2U, 4U);
        fwd.ext.glMaxShaderCompilerThreadsARB(threads);
        log::Info("DesktopGfx", "Enabled parallel shader compiler threads: " + std::to_string(threads));
    }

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

    void RecordProgramRecipe(const ProgramRec& pr) {
        if (pr.attached.empty()) return;
        std::vector<ShaderRecipeStage> stages;
        stages.reserve(pr.attached.size());
        for (std::uint32_t sh_id : pr.attached) {
            const ShaderRec* rec = nullptr;
            if (auto it = shaders_.find(sh_id); it != shaders_.end()) rec = &it->second;
            else if (auto sit = pr.snapshots.find(sh_id); sit != pr.snapshots.end()) rec = &sit->second;
            if (!rec || rec->source.empty()) return;
            stages.push_back(ShaderRecipeStage{rec->shader_type, rec->source});
        }
        (void)recipe_cache_.Record(std::move(stages), pr.bound_attribs);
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

    ShaderRec* FindMutableShaderRec(ProgramRec& pr, std::uint32_t sh_id) noexcept {
        if (auto it = shaders_.find(sh_id); it != shaders_.end()) return &it->second;
        if (auto sit = pr.snapshots.find(sh_id); sit != pr.snapshots.end()) return &sit->second;
        return nullptr;
    }

    void CreditAttachedShaders(ProgramRec& pr, Win32ShaderCompileCounters& counters) noexcept {
        for (std::uint32_t sh_id : pr.attached) {
            if (auto* rec = FindMutableShaderRec(pr, sh_id)) {
                rec->status_checked = true;
                if (!rec->counted_on_hit) {
                    rec->counted_on_hit = true;
                    counters.shaders_compiled.fetch_add(1, std::memory_order_relaxed);
                }
            }
        }
    }

    void SubmitDeferredShadersParallel(const Win32GlesForwarder& fwd, ProgramRec& pr) {
        if (!fwd.glCompileShader) return;
        for (std::uint32_t sh_id : pr.attached) {
            auto* rec = FindMutableShaderRec(pr, sh_id);
            if (!rec || !rec->compile_deferred || rec->compiled_on_gpu || rec->host_id == 0) continue;
            UploadSourceNow(fwd, rec->host_id, *rec);
            fwd.glCompileShader(rec->host_id);
            rec->compiled_on_gpu = true;
            rec->status_checked = false;
        }
    }

    void VerifyShaderStatusesOnFailure(const Win32GlesForwarder& fwd, ProgramRec& pr,
                                       Win32ShaderCompileCounters& counters) noexcept {
        if (!fwd.glGetShaderiv) return;
        for (std::uint32_t sh_id : pr.attached) {
            auto* rec = FindMutableShaderRec(pr, sh_id);
            if (!rec || rec->counted_on_hit || rec->host_id == 0) continue;
            rec->status_checked = true;
            rec->counted_on_hit = true;
            std::int32_t ok = 0;
            fwd.glGetShaderiv(rec->host_id, 0x8B81U, &ok);
            if (ok != 0) {
                counters.shaders_compiled.fetch_add(1, std::memory_order_relaxed);
            } else {
                const std::uint64_t fails = counters.shaders_failed.fetch_add(1, std::memory_order_relaxed) + 1;
                if (fails <= 5 && fwd.glGetShaderInfoLog) {
                    char buf[512]{};
                    std::int32_t len = 0;
                    fwd.glGetShaderInfoLog(rec->host_id, static_cast<std::int32_t>(sizeof(buf) - 1), &len, buf);
                    log::Warn("DesktopGfx", "GPU shader compile failed (guest=" + std::to_string(sh_id) + "): " + std::string(buf));
                }
            }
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
    ShaderRecipeCache recipe_cache_;
    std::filesystem::path recipes_path_;
    bool driver_probed_ = false;
    bool program_binary_supported_ = false;
    std::string driver_fingerprint_;
    std::unordered_map<std::uint32_t, ShaderRec> shaders_;
    std::unordered_map<std::uint32_t, ProgramRec> programs_;
};

} // namespace nemc::thunk::graphics::detail

#endif // _WIN32
