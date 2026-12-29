// SPDX-License-Identifier: Apache-2.0
// Coordinates Bionic TLS setup, Guest data symbols, dynamic linker hooks, and Bionic submodules.
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/common/atomic_file.hpp"
#include "nemc/common/log.hpp"
#include "thunk/arm64_inline/inline_heap.hpp"
#include "thunk/arm64_inline/inline_log.hpp"
#include "thunk/arm64_inline/inline_mem.hpp"
#include "thunk/arm64_inline/inline_str.hpp"
#include "thunk/arm64_inline/inline_sync.hpp"
#include "thunk/arm64_inline/inline_tls_math.hpp"
#include "thunk/bionic/bionic_internal.hpp"
#include "thunk/bionic/io/bionic_epoll.hpp"
#include "thunk/bionic/io/bionic_pipe.hpp"
#include "thunk/bionic/mem/bionic_tcache.hpp"
#include "thunk/bionic/net/bionic_socket_table.hpp"
#include "thunk/bionic/net/tls/bionic_win_ca.hpp"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <mutex>
#include <unordered_map>

namespace nemc::thunk {

namespace {

std::mutex g_context_registry_mu;
std::unordered_map<const ThunkTable*, std::weak_ptr<bionic::BionicContext>> g_context_registry;

std::shared_ptr<bionic::BionicContext> GetOrCreateContext(ThunkTable& thunks) {
    std::lock_guard<std::mutex> lock(g_context_registry_mu);
    for (auto it = g_context_registry.begin(); it != g_context_registry.end();) {
        if (it->second.expired()) {
            it = g_context_registry.erase(it);
        } else {
            ++it;
        }
    }
    if (auto it = g_context_registry.find(&thunks); it != g_context_registry.end()) {
        if (auto existing = it->second.lock()) {
            return existing;
        }
    }
    auto ctx = std::make_shared<bionic::BionicContext>(thunks);
    g_context_registry[&thunks] = ctx;
    return ctx;
}

} // namespace

Result<BionicThreadTls> AllocateBionicTls(mem::FastmemArena& arena, std::uint64_t guest_tid) {
    auto res = arena.AllocateRegion(kPageSize16K, kPageSize16K, mem::Prot::RW);
    if (!res) return Result<BionicThreadTls>::Err(res.error());

    const GuestAddr tls_base = res.value();
    std::uint8_t* ptr = arena.HostPtr(tls_base);
    if (!ptr) return Result<BionicThreadTls>::Err("Failed to resolve TLS host pointer");
    std::memset(ptr, 0, kPageSize16K);

    // Deterministic non-zero terminator canary with NUL LSB (standard Bionic ARM64 layout).
    constexpr std::uint64_t kCanary = 0x5A3C9E17D4B28100ULL;
    const GuestAddr thread_id_slot  = tls_base + 0x80ULL;
    const GuestAddr bionic_tls_slot = tls_base + 0x100ULL;
    const GuestAddr errno_slot      = tls_base + kTlsSlotErrnoOffset;

    std::memcpy(ptr + kTlsSlotSelfOffset, &tls_base, sizeof(tls_base));
    std::memcpy(ptr + kTlsSlotThreadIdOffset, &thread_id_slot, sizeof(thread_id_slot));
    std::memcpy(ptr + kTlsSlotTidValueOffset, &guest_tid, sizeof(guest_tid));
    std::memcpy(ptr + kTlsSlotStackGuardOffset, &kCanary, sizeof(kCanary));
    std::memcpy(ptr + kTlsSlotBionicTlsOffset, &bionic_tls_slot, sizeof(bionic_tls_slot));

    return Result<BionicThreadTls>::Ok(BionicThreadTls{
        .tpidr_el0 = tls_base,
        .stack_guard = kCanary,
        .errno_addr = errno_slot,
        .guest_tid = guest_tid,
    });
}

Result<void> RegisterBionicDataSymbols(ThunkTable& thunks) {
    auto ctx = GetOrCreateContext(thunks);
    return bionic::RegisterBionicDataSubmodule(ctx);
}

void RegisterBionicShims(ThunkTable& thunks) {
    auto ctx = GetOrCreateContext(thunks);
    if (auto data_res = bionic::RegisterBionicDataSubmodule(ctx); !data_res) {
        log::Error("Bionic", "Failed to initialize Bionic Guest data symbols: " + data_res.error());
    }
    bionic::RegisterBionicMemSubmodule(ctx);
    bionic::RegisterBionicStringWcharSubmodule(ctx);
    bionic::RegisterBionicLocaleWcharSubmodule(ctx);
    bionic::RegisterBionicIoSubmodule(ctx);
    bionic::RegisterBionicPthreadSubmodule(ctx);
    bionic::RegisterBionicSysSubmodule(ctx);
    bionic::RegisterBionicMathZlibSubmodule(ctx);
    arm64_inline::RegisterInlineTlsAndMath(thunks);
    arm64_inline::RegisterInlineMem(thunks);
    arm64_inline::RegisterInlineStr(thunks);
    arm64_inline::RegisterInlineSync(thunks);
    arm64_inline::RegisterInlineHeap(thunks);
    arm64_inline::RegisterInlineLog(thunks);
}

void SetDynamicLinkerHooks(ThunkTable& thunks, DynamicLinkerHooks hooks) {
    std::shared_ptr<bionic::BionicContext> ctx;
    {
        std::lock_guard<std::mutex> lock(g_context_registry_mu);
        if (auto it = g_context_registry.find(&thunks); it != g_context_registry.end()) {
            ctx = it->second.lock();
        }
    }
    if (!ctx) return;
    std::lock_guard<std::mutex> dl_lock(ctx->dl_mu);
    if (!hooks.call_guest_fn && ctx->dl_hooks.call_guest_fn) {
        hooks.call_guest_fn = std::move(ctx->dl_hooks.call_guest_fn);
    }
    ctx->dl_hooks = std::move(hooks);
}

void SetBionicSandboxRoot(ThunkTable& thunks, const std::filesystem::path& root_dir) {
    auto hub = bionic::detail::GetOrCreateFdHub(thunks);
    hub->SetSandboxRoot(root_dir);
}

void SetBionicSandboxPaths(ThunkTable& thunks, const RuntimePaths& paths) {
    paths.EnsureDirectories();
    auto hub = bionic::detail::GetOrCreateFdHub(thunks);
    hub->SetSandboxRoot(paths.userdata_root);
}

void SetBionicVirtualMounts(ThunkTable& thunks, std::vector<VirtualDirMount> mounts) {
    auto hub = bionic::detail::GetOrCreateFdHub(thunks);
    hub->SetVirtualMounts(std::move(mounts));
}

void SetBionicDeviceProfile(ThunkTable& thunks, const DeviceProfile& profile) {
    auto ctx = GetOrCreateContext(thunks);
    {
        std::lock_guard<std::mutex> lk(ctx->profile_mu);
        ctx->device_profile = profile;
    }
    if (profile.cpu_cores > 0) {
        ctx->reported_cores.store(std::clamp<std::uint32_t>(profile.cpu_cores, 1U, 16U),
                                  std::memory_order_relaxed);
    }
}

void SetBionicMockProxyConfig(ThunkTable& thunks, const MockProxyConfig& config) {
    auto ctx = GetOrCreateContext(thunks);
    const bool active = config.enabled && ValidateMockProxyConfig(config).ok();
    {
        std::lock_guard<std::mutex> lk(ctx->profile_mu);
        ctx->mock_proxy = active ? config : MockProxyConfig{};
        if (active) {
            ctx->net_mode = LaunchMode::Proxy;
        } else if (ctx->net_mode == LaunchMode::Proxy) {
            ctx->net_mode = LaunchMode::SkipLobby;
        }
    }
    std::lock_guard<std::mutex> env_lk(ctx->env_mu);
    static constexpr const char* kProxyEnvKeys[] = {
        "http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY",
    };
    if (active) {
        const std::string base = config.BaseUrl();
        for (const char* key : kProxyEnvKeys) {
            ctx->env_vars[key] = base;
            ctx->env_guest_ptrs.erase(key);
        }
    } else {
        for (const char* key : kProxyEnvKeys) {
            ctx->env_vars.erase(key);
            ctx->env_guest_ptrs.erase(key);
        }
    }
    if (ctx->data.initialized) ctx->SyncEnvironArrayLocked();
}

void SetBionicNetMode(ThunkTable& thunks, LaunchMode mode) {
    auto ctx = GetOrCreateContext(thunks);
    {
        std::lock_guard<std::mutex> lk(ctx->profile_mu);
        ctx->net_mode = mode;
        if (mode != LaunchMode::Proxy) {
            ctx->mock_proxy = MockProxyConfig{};
        }
    }
    if (mode != LaunchMode::Proxy) {
        std::lock_guard<std::mutex> env_lk(ctx->env_mu);
        static constexpr const char* kProxyEnvKeys[] = {
            "http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY",
        };
        for (const char* key : kProxyEnvKeys) {
            ctx->env_vars.erase(key);
            ctx->env_guest_ptrs.erase(key);
        }
        if (ctx->data.initialized) ctx->SyncEnvironArrayLocked();
    }
}

void SetBionicReportedCores(ThunkTable& thunks, std::uint32_t core_count) {
    auto ctx = GetOrCreateContext(thunks);
    const std::uint32_t clamped = std::clamp<std::uint32_t>(core_count, 1U, 16U);
    ctx->reported_cores.store(clamped, std::memory_order_relaxed);
    std::lock_guard<std::mutex> lk(ctx->profile_mu);
    ctx->device_profile.cpu_cores = clamped;
}

void WakeAllBionicSync(ThunkTable& thunks) {
    std::shared_ptr<bionic::BionicContext> ctx;
    {
        std::lock_guard<std::mutex> lock(g_context_registry_mu);
        if (auto it = g_context_registry.find(&thunks); it != g_context_registry.end()) {
            ctx = it->second.lock();
        }
    }
    if (ctx) {
        ctx->mutexes.ForEach([](bionic::GuestMutex& mu) {
            mu.NotifyAllWaiters();
        });
        for (auto& ep : ctx->mutex_epochs) {
            ep.fetch_add(1, std::memory_order_release);
        }
        ctx->heap.reset_epoch.fetch_add(1, std::memory_order_release);
        ctx->conds.ForEach([](bionic::CondState& cond) {
            { std::lock_guard lk(cond.mu); ++cond.seq; }
            cond.cv.notify_all();
        });
        ctx->sems.ForEach([](bionic::SemaphoreState& sem) {
            { std::lock_guard lk(sem.mu); }
            sem.cv.notify_all();
        });
        ctx->rwlocks.ForEach([](bionic::RwlockState& rw) {
            { std::lock_guard lk(rw.mu); }
            rw.cv.notify_all();
        });
        std::vector<std::shared_ptr<bionic::OnceState>> onces;
        {
            std::lock_guard lk(ctx->sync_mu);
            onces.reserve(ctx->once_controls.size());
            for (const auto& [va, ptr] : ctx->once_controls) if (ptr) onces.push_back(ptr);
        }
        for (const auto& o : onces) {
            { std::lock_guard lk(o->mu); }
            o->cv.notify_all();
        }
        { std::lock_guard lk(ctx->guard_mu); }
        ctx->guard_cv.notify_all();
        std::vector<std::function<void()>> wakers;
        {
            std::lock_guard lk(ctx->wakers_mu);
            wakers = ctx->extra_wakers;
        }
        for (const auto& w : wakers) if (w) w();
    }
    auto hub = bionic::detail::GetOrCreateFdHub(thunks);
    hub->RequestShutdown();
    auto ep = bionic::detail::GetOrCreateEpollHub(thunks);
    ep->RequestShutdown();
    auto socks = bionic::detail::GetOrCreateSocketTable(thunks);
    socks->RequestShutdown();
}

void FlushBionicThreadHeapCache(ThunkTable& thunks, GuestAddr tpidr_el0) noexcept {
    std::shared_ptr<bionic::BionicContext> ctx;
    {
        std::lock_guard<std::mutex> lock(g_context_registry_mu);
        if (auto it = g_context_registry.find(&thunks); it != g_context_registry.end()) {
            ctx = it->second.lock();
        }
    }
    if (ctx && tpidr_el0 != 0) bionic::detail::FlushGuestTlsHeapCache(*ctx, tpidr_el0);
    bionic::detail::FlushCurrentThreadHeapCache();
}

std::size_t GetBionicActiveMutexCount(const ThunkTable& thunks) noexcept {
    std::shared_ptr<bionic::BionicContext> ctx;
    {
        std::lock_guard<std::mutex> lock(g_context_registry_mu);
        if (auto it = g_context_registry.find(&thunks); it != g_context_registry.end()) {
            ctx = it->second.lock();
        }
    }
    return ctx ? ctx->mutexes.Count() : 0U;
}

void SetBionicMockCaCertPath(ThunkTable& thunks, const std::filesystem::path& pem_path) {
    auto ctx = GetOrCreateContext(thunks);
    std::string pem_text;
    if (!pem_path.empty()) {
        std::error_code ec;
        const auto sz = std::filesystem::file_size(pem_path, ec);
        if (ec || sz == 0 || sz > 4ULL * 1024ULL * 1024ULL) {
            log::Warn("BionicNet", "Ignoring invalid CA PEM file: " + HostPathToUtf8(pem_path));
        } else {
            std::ifstream ifs(pem_path, std::ios::binary);
            std::string raw(static_cast<std::size_t>(sz), '\0');
            if (ifs.read(raw.data(), static_cast<std::streamsize>(sz)) &&
                raw.find("-----BEGIN CERTIFICATE-----") != std::string::npos &&
                raw.find("PRIVATE KEY") == std::string::npos) {
                pem_text = std::move(raw);
            } else {
                log::Warn("BionicNet", "Rejected CA PEM (invalid cert header or contains private key): " + HostPathToUtf8(pem_path));
            }
        }
    }
    {
        std::lock_guard<std::mutex> lk(ctx->profile_mu);
        ctx->mock_ca_cert_pem = pem_text;
    }
    std::lock_guard<std::mutex> env_lk(ctx->env_mu);
    static constexpr const char* kCaFileEnvKeys[] = {"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE"};
    if (!pem_text.empty()) {
        for (const char* k : kCaFileEnvKeys) {
            ctx->env_vars[k] = "/system/etc/security/cacerts/nemc-mock-ca.pem";
            ctx->env_guest_ptrs.erase(k);
        }
        ctx->env_vars["SSL_CERT_DIR"] = "/system/etc/security/cacerts";
        ctx->env_guest_ptrs.erase("SSL_CERT_DIR");
        log::Info("BionicNet", "Mounted local dev CA PEM (" + std::to_string(pem_text.size()) +
                               " B) at /system/etc/security/cacerts/nemc-mock-ca.pem");
    } else {
        for (const char* k : kCaFileEnvKeys) {
            ctx->env_vars.erase(k);
            ctx->env_guest_ptrs.erase(k);
        }
        ctx->env_vars.erase("SSL_CERT_DIR");
        ctx->env_guest_ptrs.erase("SSL_CERT_DIR");
    }
    if (ctx->data.initialized) ctx->SyncEnvironArrayLocked();
}

void SetBionicSafaiaTarget(ThunkTable& thunks,
                           std::string_view host,
                           std::uint16_t port,
                           bool enable_loopback_ipc,
                           bool allow_lan) {
    auto ctx = GetOrCreateContext(thunks);
    const bool eff_allow_lan = allow_lan || ctx->SnapshotMockProxyConfig().allow_lan;
    auto socks = bionic::detail::GetOrCreateSocketTable(thunks);
    socks->SetSafaiaPolicy(host, port, enable_loopback_ipc, eff_allow_lan);
}

void SetBionicTracyConfig(ThunkTable& thunks, const TracyConfig& config) {
    auto ctx = GetOrCreateContext(thunks);
    TracyConfig eff{};
    if (config.enabled) {
        if (auto v = ValidateTracyConfig(config); v) {
            eff = config;
        } else {
            log::Warn("Tracy", "Fail-Closed rejected invalid TracyConfig: " + v.error());
        }
    }
    auto socks = bionic::detail::GetOrCreateSocketTable(thunks);
    socks->SetTracyPolicy(eff);

    std::lock_guard<std::mutex> env_lk(ctx->env_mu);
    ctx->env_vars["TRACY_NO_SYS_TRACE"] = "1";
    ctx->env_guest_ptrs.erase("TRACY_NO_SYS_TRACE");
    for (const char* k : {"TRACY_PORT", "TRACY_ONLY_LOCALHOST", "TRACY_ONLY_IPV4"}) {
        ctx->env_vars.erase(k);
        ctx->env_guest_ptrs.erase(k);
    }
    if (eff.enabled) {
        if (eff.port != kDefaultTracyPort) {
            const auto pol = socks->SnapshotTracyPolicy();
            const std::uint16_t chosen = bionic::detail::SelectAvailableTracyPort(pol);
            ctx->env_vars["TRACY_PORT"] = std::to_string(chosen);
        }
        if (!eff.allow_lan) {
            ctx->env_vars["TRACY_ONLY_LOCALHOST"] = "1";
            if (!eff.IsIpv6Bind()) ctx->env_vars["TRACY_ONLY_IPV4"] = "1";
        } else if (!eff.IsIpv6Bind()) {
            ctx->env_vars["TRACY_ONLY_IPV4"] = "1";
        }
    }
    if (ctx->data.initialized) ctx->SyncEnvironArrayLocked();
}

Result<std::size_t> ExportWindowsRootCaBundle(const std::filesystem::path& dest_pem) {
    return bionic::detail::ExportHostRootCaBundlePem(dest_pem);
}

} // namespace nemc::thunk
