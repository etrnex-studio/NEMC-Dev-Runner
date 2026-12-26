// SPDX-License-Identifier: Apache-2.0
// Shared-WGL / ANGLE background shader recipe pre-compiler with immediate teardown on finish.
// Never touches primary GlShadowState TLS; safely cancels & joins before GPU shutdown.
#pragma once

#ifdef _WIN32

#include "nemc/common/host_thread_qos.hpp"
#include "nemc/common/log.hpp"
#include "nemc/thunk/glsl_translator.hpp"
#include "thunk/graphics/cache/shader_binary_cache.hpp"
#include "thunk/graphics/cache/shader_recipe_cache.hpp"
#include "thunk/graphics/win32/gl/win32_gles_forwarder.hpp"
#include "thunk/graphics/win32/win32_secondary_wgl.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace nemc::thunk::graphics::detail {

class Win32ShaderPrecompiler {
public:
    Win32ShaderPrecompiler() = default;
    ~Win32ShaderPrecompiler() { StopAndJoin(); }

    Win32ShaderPrecompiler(const Win32ShaderPrecompiler&) = delete;
    Win32ShaderPrecompiler& operator=(const Win32ShaderPrecompiler&) = delete;

    [[nodiscard]] bool HasStarted() const noexcept {
        return started_.load(std::memory_order_acquire);
    }

    // Launches a single temporary shared-context worker to compile any recipes missing from disk_cache.
    // Must be called with primary context creation synchronized (caller holds bridge_.mu).
    void LaunchLocked(const Win32GpuContext& gpu,
                      HDC hdc,
                      bool primary_idle,
                      bool translate_glsl_es,
                      std::string driver_fingerprint,
                      ShaderBinaryCache* disk_cache,
                      std::vector<ShaderRecipeEntry> recipes,
                      bool blocking) {
        if (!disk_cache || !disk_cache->IsEnabled() || driver_fingerprint.empty() || recipes.empty()) return;
        if (started_.exchange(true, std::memory_order_acq_rel)) return;

        // Filter out recipes already present in RAM/disk binary cache for this driver fingerprint.
        std::vector<PendingRecipe> missing;
        missing.reserve(recipes.size());
        for (auto& rec : recipes) {
            std::vector<ShaderCacheKeyPart> parts;
            parts.reserve(rec.stages.size());
            for (const auto& s : rec.stages) parts.push_back(ShaderCacheKeyPart{s.shader_type, s.source});
            std::string key = ShaderBinaryCache::ComputeKey(driver_fingerprint, parts, rec.attribs);
            if (!disk_cache->HasKey(key)) {
                missing.push_back(PendingRecipe{std::move(key), std::move(rec)});
            }
        }
        if (missing.empty()) return;

        SharedPrewarmContext ctx = SecondaryWglRegistry::Instance().CreatePrewarmContextLocked(gpu, hdc, primary_idle);
        if (!ctx.valid()) {
            log::Debug("DesktopGfx", "Shared pre-compiler context unavailable; skipping shader recipe prewarm");
            return;
        }

        cancel_.store(false, std::memory_order_release);
        std::thread worker([this, &gpu, ctx, translate_glsl_es, disk_cache,
                            jobs = std::move(missing), blocking]() mutable {
            WorkerMain(gpu, ctx, translate_glsl_es, disk_cache, jobs, blocking);
        });

        if (blocking) {
            if (worker.joinable()) worker.join();
            disk_cache->Flush();
        } else {
            std::lock_guard lk(worker_mu_);
            worker_ = std::move(worker);
        }
    }

    void StopAndJoin() noexcept {
        cancel_.store(true, std::memory_order_release);
        std::thread to_join;
        {
            std::lock_guard lk(worker_mu_);
            to_join = std::move(worker_);
        }
        if (to_join.joinable()) to_join.join();
        started_.store(false, std::memory_order_release);
    }

private:
    struct PendingRecipe {
        std::string key;
        ShaderRecipeEntry recipe;
    };

    struct ActiveCompile {
        std::uint32_t prog = 0;
        std::vector<std::uint32_t> shaders;
        const PendingRecipe* job = nullptr;
    };

    static void CleanupCompile(const Win32GlesForwarder& fwd, ActiveCompile& ac) noexcept {
        if (ac.prog != 0 && fwd.glDeleteProgram) fwd.glDeleteProgram(ac.prog);
        if (fwd.glDeleteShader) {
            for (std::uint32_t s : ac.shaders) {
                if (s != 0) fwd.glDeleteShader(s);
            }
        }
        ac.prog = 0;
        ac.shaders.clear();
    }

    void WorkerMain(const Win32GpuContext& gpu,
                    SharedPrewarmContext ctx,
                    bool translate_glsl_es,
                    ShaderBinaryCache* disk_cache,
                    const std::vector<PendingRecipe>& jobs,
                    bool blocking) noexcept {
        (void)nemc::ApplyCurrentThreadQos(
            blocking ? nemc::ThreadQosTier::NormalWorker : nemc::ThreadQosTier::BackgroundUtility);

        const auto t0 = std::chrono::steady_clock::now();
        bool bound = false;
        if (ctx.using_wgl && gpu.wgl.wglMakeCurrent) {
            bound = (gpu.wgl.wglMakeCurrent(ctx.hdc, ctx.wgl_ctx) != FALSE);
        } else if (ctx.using_angle && gpu.angle.eglMakeCurrent) {
            bound = (gpu.angle.eglMakeCurrent(ctx.angle_display, nullptr, nullptr, ctx.angle_ctx) != 0);
        }

        std::size_t compiled_ok = 0;
        try {
        if (bound) {
            Win32GlesForwarder fwd;
            if (ctx.using_angle) fwd.LoadFromAngle(gpu.angle.gles_mod);
            else if (ctx.using_wgl) fwd.LoadFromWgl(gpu.wgl.gl_mod, gpu.wgl.wglGetProcAddress);

            std::int32_t num_fmts = 0;
            if (fwd.glGetIntegerv) fwd.glGetIntegerv(0x87FEU /*GL_NUM_PROGRAM_BINARY_FORMATS*/, &num_fmts);
            const bool can_extract = (num_fmts > 0 && fwd.glCreateShader && fwd.glShaderSource &&
                                      fwd.glCompileShader && fwd.glCreateProgram && fwd.glAttachShader &&
                                      fwd.glLinkProgram && fwd.glGetProgramiv &&
                                      fwd.ext.glGetProgramBinary != nullptr);
            if (can_extract) {
                if (fwd.ext.glMaxShaderCompilerThreadsARB) {
                    const std::uint32_t hw = static_cast<std::uint32_t>(std::thread::hardware_concurrency());
                    const std::uint32_t threads = blocking
                        ? std::clamp<std::uint32_t>(hw / 2U, 2U, 4U)
                        : 2U;
                    fwd.ext.glMaxShaderCompilerThreadsARB(threads);
                }

                constexpr std::size_t kBatchSize = 4;
                std::vector<ActiveCompile> batch;
                batch.reserve(kBatchSize);
                std::vector<std::uint8_t> bin_buf;

                for (std::size_t base = 0; base < jobs.size(); base += kBatchSize) {
                    if (cancel_.load(std::memory_order_acquire)) break;
                    batch.clear();
                    const std::size_t end = std::min<std::size_t>(base + kBatchSize, jobs.size());

                    // Phase 1: submit shader compilation & linking for batch so driver compiles in parallel.
                    for (std::size_t i = base; i < end; ++i) {
                        if (cancel_.load(std::memory_order_acquire)) break;
                        const auto& job = jobs[i];
                        if (disk_cache->HasKey(job.key)) continue;

                        ActiveCompile ac;
                        ac.job = &job;
                        ac.prog = fwd.glCreateProgram();
                        if (ac.prog == 0) continue;

                        bool stage_ok = true;
                        for (const auto& st : job.recipe.stages) {
                            const std::uint32_t sh = fwd.glCreateShader(st.shader_type);
                            if (sh == 0) { stage_ok = false; break; }
                            ac.shaders.push_back(sh);
                            const std::string translated = translate_glsl_es
                                ? TranslateGlslEsToDesktop330(st.source, st.shader_type)
                                : std::string{};
                            const std::string& src_ref = translate_glsl_es ? translated : st.source;
                            const char* ptr = src_ref.data();
                            const std::int32_t len = static_cast<std::int32_t>(src_ref.size());
                            fwd.glShaderSource(sh, 1, &ptr, &len);
                            fwd.glCompileShader(sh);
                            fwd.glAttachShader(ac.prog, sh);
                        }
                        if (!stage_ok) { CleanupCompile(fwd, ac); continue; }

                        if (fwd.glBindAttribLocation) {
                            for (const auto& [loc, name] : job.recipe.attribs) {
                                fwd.glBindAttribLocation(ac.prog, loc, name.c_str());
                            }
                        }
                        if (fwd.ext.glProgramParameteri) {
                            fwd.ext.glProgramParameteri(ac.prog, 0x8257U /*GL_PROGRAM_BINARY_RETRIEVABLE_HINT*/, 1);
                        }
                        fwd.glLinkProgram(ac.prog);
                        batch.push_back(std::move(ac));
                    }

                    // Phase 2: harvest binaries & destroy temporary GL objects immediately.
                    for (auto& ac : batch) {
                        if (!cancel_.load(std::memory_order_acquire)) {
                            std::int32_t linked = 0;
                            fwd.glGetProgramiv(ac.prog, 0x8B82U /*GL_LINK_STATUS*/, &linked);
                            if (linked != 0) {
                                std::int32_t bin_len = 0;
                                fwd.glGetProgramiv(ac.prog, 0x8741U /*GL_PROGRAM_BINARY_LENGTH*/, &bin_len);
                                if (bin_len > 0 && static_cast<std::size_t>(bin_len) <= ShaderBinaryCache::kMaxBinaryBytes) {
                                    bin_buf.resize(static_cast<std::size_t>(bin_len));
                                    std::int32_t actual = 0;
                                    std::uint32_t fmt = 0;
                                    fwd.ext.glGetProgramBinary(ac.prog, bin_len, &actual, &fmt, bin_buf.data());
                                    if (actual > 0 && static_cast<std::size_t>(actual) <= bin_buf.size()) {
                                        if (disk_cache->Store(ac.job->key, fmt, bin_buf.data(), static_cast<std::size_t>(actual), true)) {
                                            ++compiled_ok;
                                        }
                                    }
                                }
                            }
                        }
                        CleanupCompile(fwd, ac);
                    }
                }
            }
        }
        } catch (...) {}

        // Destroy temporary shared WGL/ANGLE context immediately on finish (0 steady-state overhead).
        SecondaryWglRegistry::DestroyPrewarmContext(gpu, ctx);
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        log::Info("DesktopGfx", "Shader recipe pre-compiler finished: " + std::to_string(compiled_ok) +
                                    "/" + std::to_string(jobs.size()) + " compiled in " +
                                    std::to_string(ms) + " ms (shared context released)");
    }

    std::atomic<bool> started_{false};
    std::atomic<bool> cancel_{false};
    std::mutex worker_mu_;
    std::thread worker_;
};

} // namespace nemc::thunk::graphics::detail

#endif // _WIN32
