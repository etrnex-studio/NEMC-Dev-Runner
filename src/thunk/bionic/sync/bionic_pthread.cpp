// SPDX-License-Identifier: Apache-2.0
// Implements real multi-threaded pthread lifecycle, 3-state pthread_once, and TLS keys.
#include "thunk/bionic/bionic_internal.hpp"
#include "thunk/bionic/mem/bionic_tcache.hpp"
#include "thunk/bionic/sync/bionic_pthread_sync.hpp"
#include "thunk/bionic/sync/bionic_sync.hpp"
#include "thunk/bionic/sys/bionic_syscall.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>
#include <cstring>
#include <thread>
#include <utility>
#include <vector>

namespace nemc::thunk::bionic {

namespace {

std::mutex g_pthread_ctx_mu;
std::unordered_map<const ThunkTable*, std::weak_ptr<BionicContext>> g_pthread_ctx_by_table;

void RegisterPthreadContext(const std::shared_ptr<BionicContext>& ctx) {
    std::lock_guard<std::mutex> lk(g_pthread_ctx_mu);
    for (auto it = g_pthread_ctx_by_table.begin(); it != g_pthread_ctx_by_table.end();) {
        if (it->second.expired()) it = g_pthread_ctx_by_table.erase(it);
        else ++it;
    }
    g_pthread_ctx_by_table[&ctx->thunks] = ctx;
}

std::shared_ptr<BionicContext> LookupPthreadContext(const ThunkTable& thunks) noexcept {
    std::lock_guard<std::mutex> lk(g_pthread_ctx_mu);
    auto it = g_pthread_ctx_by_table.find(&thunks);
    if (it == g_pthread_ctx_by_table.end()) return {};
    auto sp = it->second.lock();
    if (!sp) g_pthread_ctx_by_table.erase(it);
    return sp;
}

struct TlsLocalCache {
    std::uint64_t context_id = 0;
    std::uint64_t tid = 0;
    std::uint64_t epoch = 0;
    std::array<GuestAddr, 256> fast{};
    std::unordered_map<std::uint32_t, GuestAddr> overflow;
};

TlsLocalCache& LocalTlsCacheStorage() noexcept {
    thread_local TlsLocalCache cache{};
    return cache;
}

void ResetLocalTlsCache() noexcept {
    auto& cache = LocalTlsCacheStorage();
    cache.tid = 0;
    cache.fast.fill(0);
    cache.overflow.clear();
}

TlsLocalCache& ThreadTlsCache(BionicContext& c, std::uint64_t tid) {
    auto& cache = LocalTlsCacheStorage();
    const std::uint64_t ep = c.tls_epoch.load(std::memory_order_acquire);
    if (cache.context_id == c.context_id && cache.tid == tid && cache.epoch == ep) return cache;
    cache.context_id = c.context_id;
    cache.tid = tid;
    cache.epoch = ep;
    cache.fast.fill(0);
    cache.overflow.clear();
    std::lock_guard lk(c.tls_mu);
    if (auto it = c.tls_keys.find(tid); it != c.tls_keys.end()) {
        for (const auto& [k, v] : it->second) {
            if (k < cache.fast.size()) cache.fast[k] = v;
            else cache.overflow[k] = v;
        }
    }
    return cache;
}

void CleanupBionicThreadExitInternal(BionicContext& ctx, GuestAddr tpidr_el0) {
    const std::uint64_t tid = (tpidr_el0 != 0)
        ? tpidr_el0
        : static_cast<std::uint64_t>(std::hash<std::thread::id>{}(std::this_thread::get_id()));
    constexpr int kPthreadDestructorIterations = 4;

    // 1. Run C++11 thread_local destructors (__cxa_thread_atexit_impl) in LIFO order.
    if (!detail::IsStopRequested(ctx)) {
        for (int iter = 0; iter < kPthreadDestructorIterations; ++iter) {
            std::vector<AtexitEntry> to_run;
            {
                std::lock_guard<std::mutex> lk(ctx.atexit_mu);
                auto it = ctx.thread_atexit_handlers.find(tid);
                if (it == ctx.thread_atexit_handlers.end() || it->second.empty()) break;
                to_run = std::move(it->second);
                ctx.thread_atexit_handlers.erase(it);
            }
            for (auto rit = to_run.rbegin(); rit != to_run.rend(); ++rit) {
                if (detail::IsStopRequested(ctx)) break;
                if (rit->func != 0) {
                    if (auto res = ctx.InvokeGuestCallback(rit->func, rit->arg); !res) {
                        log::Warn("BionicPthread", "__cxa_thread_atexit_impl dtor failed: " + res.error());
                    }
                }
            }
        }
    }

    // 2. Run pthread_key_create destructors up to PTHREAD_DESTRUCTOR_ITERATIONS (4) rounds.
    // Slot is reset to 0 and tls_mu released before invoking any guest callback.
    if (!detail::IsStopRequested(ctx)) {
        for (int iter = 0; iter < kPthreadDestructorIterations; ++iter) {
            std::vector<std::pair<GuestAddr, GuestAddr>> dtors_to_run;
            {
                std::lock_guard<std::mutex> lk(ctx.tls_mu);
                auto tit = ctx.tls_keys.find(tid);
                if (tit == ctx.tls_keys.end() || tit->second.empty()) break;
                for (auto& [key, val] : tit->second) {
                    if (val == 0) continue;
                    auto dit = ctx.tls_key_dtors.find(key);
                    if (dit == ctx.tls_key_dtors.end() || dit->second == 0) continue;
                    const GuestAddr saved_val = val;
                    val = 0;
                    if (tpidr_el0 != 0 && key < 256U) {
                        const GuestAddr slot_va = tpidr_el0 + 0x200ULL + static_cast<std::uint64_t>(key) * 8ULL;
                        if (ctx.arena.IsWritable(slot_va, 8)) {
                            const GuestAddr zero = 0;
                            std::memcpy(reinterpret_cast<void*>(slot_va), &zero, 8);
                        }
                    }
                    dtors_to_run.emplace_back(dit->second, saved_val);
                }
            }
            if (dtors_to_run.empty()) break;
            ResetLocalTlsCache();
            for (const auto& [dtor_fn, val] : dtors_to_run) {
                if (detail::IsStopRequested(ctx)) break;
                if (auto res = ctx.InvokeGuestCallback(dtor_fn, val); !res) {
                    log::Warn("BionicPthread", "pthread TLS key dtor failed: " + res.error());
                }
            }
        }
    }

    // 3. Erase per-thread host maps so detached/exiting threads never leak memory.
    {
        std::lock_guard<std::mutex> lk(ctx.atexit_mu);
        ctx.thread_atexit_handlers.erase(tid);
    }
    {
        std::lock_guard<std::mutex> lk(ctx.tls_mu);
        ctx.tls_keys.erase(tid);
    }
    {
        std::lock_guard<std::mutex> lk(ctx.sync_mu);
        ctx.thread_names.erase(tid);
    }
    if (tpidr_el0 != 0) {
        std::lock_guard<std::mutex> lk(ctx.dl_mu);
        ctx.last_dlerror_by_tid.erase(tpidr_el0);
    }
    ResetLocalTlsCache();
}

} // namespace

void RegisterBionicPthreadSubmodule(const std::shared_ptr<BionicContext>& ctx) {
    RegisterPthreadContext(ctx);
    detail::RegisterPthreadSyncPrimitives(ctx);
    auto& t = ctx->thunks;

    // 3-state pthread_once invoking Guest init_fn via IGuestCallbackInvoker.
    (void)t.Register("pthread_once", "libc.so", [ctx](GuestCpuState& st) {
        const GuestAddr ctrl_va = st.x[0], init_fn = st.x[1];
        std::int32_t guest_val = 0;
        if (ctrl_va == 0 || !ctx->arena.ReadBytes(ctrl_va, &guest_val, 4)) { st.x[0] = 22; return; }
        auto once = detail::GetOrCreateOnce(*ctx, ctrl_va);
        std::unique_lock lk(once->mu);
        (void)ctx->arena.ReadBytes(ctrl_va, &guest_val, 4);
        if (guest_val == 2 || once->state == 2) { st.x[0] = 0; return; }
        while (once->state == 1) {
            if (auto* sp = ctx->thunks.thread_spawner(); sp && sp->IsStopRequested()) { st.x[0] = 4; return; }
            (void)once->cv.wait_for(lk, std::chrono::milliseconds(50), [&] { return once->state != 1; });
        }
        if (once->state == 2) { st.x[0] = 0; return; }
        once->state = 1;
        const std::int32_t running = 1;
        (void)ctx->arena.WriteBytes(ctrl_va, &running, 4);
        lk.unlock();

        bool ok = true;
        if (init_fn != 0) {
            if (auto res = ctx->InvokeGuestCallback(init_fn); !res) {
                log::Error("BionicPthread", "pthread_once callback failed: " + res.error());
                ok = false;
            }
        }
        lk.lock();
        once->state = ok ? 2 : 0;
        const std::int32_t final_val = ok ? 2 : 0;
        (void)ctx->arena.WriteBytes(ctrl_va, &final_val, 4);
        once->cv.notify_all();
        st.x[0] = ok ? 0ULL : 22ULL;
    });

    // Thread-specific TLS keys with lock-free thread_local fast cache for pthread_getspecific.
    (void)t.Register("pthread_key_create", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] == 0) { st.x[0] = 22; return; }
        std::uint32_t key = 0;
        {
            std::lock_guard lk(ctx->tls_mu);
            key = ctx->next_tls_key++;
            ctx->tls_key_dtors[key] = st.x[1];
        }
        st.x[0] = ctx->arena.WriteBytes(st.x[0], &key, 4) ? 0ULL : 22ULL;
    });
    (void)t.Register("pthread_key_delete", "libc.so", [ctx](GuestCpuState& st) {
        const std::uint32_t key = static_cast<std::uint32_t>(st.x[0]);
        {
            std::lock_guard lk(ctx->tls_mu);
            ctx->tls_key_dtors.erase(key);
            for (auto& [tid, kv] : ctx->tls_keys) {
                kv.erase(key);
                if (key < 256U && tid != 0 && ctx->arena.IsWritable(tid + 0x200ULL + static_cast<std::uint64_t>(key) * 8ULL, 8)) {
                    const GuestAddr zero = 0;
                    std::memcpy(reinterpret_cast<void*>(tid + 0x200ULL + static_cast<std::uint64_t>(key) * 8ULL), &zero, 8);
                }
            }
        }
        ctx->tls_epoch.fetch_add(1, std::memory_order_release);
        st.x[0] = 0;
    });
    (void)t.Register("pthread_setspecific", "libc.so", [ctx](GuestCpuState& st) {
        const std::uint64_t tid = detail::ThreadIdentity(st);
        const std::uint32_t key = static_cast<std::uint32_t>(st.x[0]);
        {
            std::lock_guard lk(ctx->tls_mu);
            ctx->tls_keys[tid][key] = st.x[1];
        }
        if (st.tpidr_el0 != 0 && key < 256U &&
            ctx->arena.IsWritable(st.tpidr_el0 + 0x200ULL + static_cast<std::uint64_t>(key) * 8ULL, 8)) {
            std::memcpy(reinterpret_cast<void*>(st.tpidr_el0 + 0x200ULL + static_cast<std::uint64_t>(key) * 8ULL),
                        &st.x[1], 8);
        }
        auto& cache = ThreadTlsCache(*ctx, tid);
        if (key < cache.fast.size()) cache.fast[key] = st.x[1];
        else cache.overflow[key] = st.x[1];
        st.x[0] = 0;
    }, false);
    (void)t.Register("pthread_getspecific", "libc.so", [ctx](GuestCpuState& st) {
        const std::uint64_t tid = detail::ThreadIdentity(st);
        const std::uint32_t key = static_cast<std::uint32_t>(st.x[0]);
        const auto& cache = ThreadTlsCache(*ctx, tid);
        if (key < cache.fast.size()) { st.x[0] = cache.fast[key]; return; }
        auto it = cache.overflow.find(key);
        st.x[0] = (it != cache.overflow.end()) ? it->second : 0ULL;
    }, false);

    // Real Guest thread lifecycle wired to IGuestThreadSpawner.
    (void)t.Register("pthread_attr_init", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] != 0) { std::lock_guard lk(ctx->sync_mu); ctx->thread_attrs[st.x[0]] = ThreadAttrState{}; }
        st.x[0] = 0;
    });
    (void)t.Register("pthread_attr_destroy", "libc.so", [ctx](GuestCpuState& st) {
        std::lock_guard lk(ctx->sync_mu);
        ctx->thread_attrs.erase(st.x[0]);
        st.x[0] = 0;
    });
    (void)t.Register("pthread_attr_setstacksize", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] != 0) {
            std::lock_guard lk(ctx->sync_mu);
            ctx->thread_attrs[st.x[0]].stack_size = std::clamp<std::uint64_t>(st.x[1], 256ULL * 1024, 16ULL * 1024 * 1024);
        }
        st.x[0] = 0;
    });
    (void)t.Register("pthread_attr_setdetachstate", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] != 0) { std::lock_guard lk(ctx->sync_mu); ctx->thread_attrs[st.x[0]].detached = (st.x[1] != 0); }
        st.x[0] = 0;
    });
    (void)t.Register("pthread_create", "libc.so", [ctx](GuestCpuState& st) {
        auto* spawner = ctx->thunks.thread_spawner();
        if (!spawner) {
            log::Warn("BionicPthread", "pthread_create: no IGuestThreadSpawner bound; returning EAGAIN");
            st.x[0] = 11;
            return;
        }
        if (st.x[2] == 0) { st.x[0] = 22; return; }
        GuestThreadSpawnRequest req{};
        req.start_routine = st.x[2];
        req.arg = st.x[3];
        if (st.x[1] != 0) {
            std::lock_guard lk(ctx->sync_mu);
            if (auto it = ctx->thread_attrs.find(st.x[1]); it != ctx->thread_attrs.end()) {
                req.stack_size = it->second.stack_size;
                req.detached = it->second.detached;
            }
        }
        auto res = spawner->SpawnThread(req);
        if (!res) {
            log::Warn("BionicPthread", "pthread_create failed: " + res.error());
            st.x[0] = 11;
            return;
        }
        if (st.x[0] != 0 && !ctx->arena.WriteBytes(st.x[0], &res.value().thread_handle, 8)) {
            st.x[0] = 14;
            return;
        }
        st.x[0] = 0;
    });
    (void)t.Register("pthread_join", "libc.so", [ctx](GuestCpuState& st) {
        auto* spawner = ctx->thunks.thread_spawner();
        if (!spawner) { st.x[0] = 3; return; }
        auto res = spawner->JoinThread(st.x[0]);
        if (!res) { st.x[0] = 22; return; }
        if (st.x[1] != 0) (void)ctx->arena.WriteBytes(st.x[1], &res.value(), 8);
        { std::lock_guard lk(ctx->tls_mu); ctx->tls_keys.erase(st.x[0]); }
        st.x[0] = 0;
    });
    (void)t.Register("pthread_detach", "libc.so", [ctx](GuestCpuState& st) {
        auto* spawner = ctx->thunks.thread_spawner();
        if (!spawner) { st.x[0] = 0; return; }
        st.x[0] = spawner->DetachThread(st.x[0]) ? 0ULL : 22ULL;
    });
    (void)t.Register("pthread_exit", "libc.so", [ctx](GuestCpuState& st) {
        CleanupBionicThreadExitInternal(*ctx, st.tpidr_el0);
        detail::FlushGuestTlsHeapCache(*ctx, st.tpidr_el0);
        detail::FlushCurrentThreadHeapCache();
        if (auto* spawner = ctx->thunks.thread_spawner()) spawner->ExitCurrentThread(st.x[0]);
        st.x[0] = 0;
    });
    (void)t.Register("pthread_setname_np", "libc.so", [ctx](GuestCpuState& st) {
        const std::string name = ctx->ReadGuestCString(st.x[1], 64);
        if (auto* spawner = ctx->thunks.thread_spawner()) (void)spawner->SetThreadName(st.x[0], name);
        { std::lock_guard lk(ctx->sync_mu); ctx->thread_names[st.x[0]] = name; }
        st.x[0] = 0;
    });
    (void)t.Register("pthread_getname_np", "libc.so", [ctx](GuestCpuState& st) {
        const std::size_t cap = static_cast<std::size_t>(st.x[2]);
        if (st.x[1] == 0 || cap == 0) { st.x[0] = 22; return; }
        std::string name;
        if (auto* spawner = ctx->thunks.thread_spawner()) name = spawner->GetThreadName(st.x[0]);
        if (name.empty()) {
            std::lock_guard lk(ctx->sync_mu);
            if (auto it = ctx->thread_names.find(st.x[0]); it != ctx->thread_names.end()) name = it->second;
        }
        const std::size_t n = std::min(name.size(), cap - 1);
        std::string out = name.substr(0, n);
        out.push_back('\0');
        st.x[0] = ctx->arena.WriteBytes(st.x[1], out.data(), out.size()) ? 0ULL : 14ULL;
    });
    (void)t.Register("pthread_self", "libc.so", [](GuestCpuState& st) { st.x[0] = detail::ThreadIdentity(st); }, false);
    (void)t.Register("pthread_equal", "libc.so", [](GuestCpuState& st) { st.x[0] = (st.x[0] == st.x[1]) ? 1ULL : 0ULL; }, false);
    (void)t.Register("pthread_gettid_np", "libc.so", [ctx](GuestCpuState& st) {
        st.x[0] = detail::ResolveGuestTid(*ctx, st, st.x[0]);
    }, false);
    auto yield_sleep_state = std::make_shared<detail::InterruptibleSleepState>();
    {
        std::lock_guard wlk(ctx->wakers_mu);
        ctx->extra_wakers.push_back([yield_sleep_state]() {
            { std::lock_guard lk(yield_sleep_state->mu); yield_sleep_state->stop = true; }
            yield_sleep_state->cv.notify_all();
        });
    }
    (void)t.Register("sched_yield", "libc.so", [ctx, yield_sleep_state](GuestCpuState& st) {
        detail::MaybeFlushThreadHeapCacheOnEpoch(*ctx, st.tpidr_el0);
        detail::HandleAdaptiveGuestYield(*ctx, *yield_sleep_state);
        st.x[0] = 0;
    }, false);
    (void)t.Register("sched_get_priority_min", "libc.so", [](GuestCpuState& st) { st.x[0] = 1; });
    (void)t.Register("sched_get_priority_max", "libc.so", [](GuestCpuState& st) { st.x[0] = 99; });
    (void)t.Register("sched_getaffinity", "libc.so", [ctx](GuestCpuState& st) {
        const std::uint64_t cpusetsize = st.x[1];
        const GuestAddr mask_va = st.x[2];
        if (mask_va == 0) {
            ctx->SetGuestErrno(st, 14); // EFAULT
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        if (cpusetsize < sizeof(std::uint64_t) || cpusetsize > (1ULL << 20)) {
            ctx->SetGuestErrno(st, 22); // EINVAL
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        if (!ctx->arena.IsWritable(mask_va, cpusetsize)) {
            ctx->SetGuestErrno(st, 14); // EFAULT
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        std::uint8_t* dst = ctx->arena.HostPtr(mask_va);
        std::memset(dst, 0, static_cast<std::size_t>(cpusetsize));
        const std::uint32_t cores = ctx->ReportedCpuCores();
        const std::uint64_t mask = (cores >= 64U) ? ~0ULL : ((1ULL << cores) - 1ULL);
        std::memcpy(dst, &mask, sizeof(mask));
        st.x[0] = 0;
    }, false, 3);

    (void)t.Register("pthread_mutexattr_init", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] != 0) { std::lock_guard lk(ctx->sync_mu); ctx->mutexattr_types[st.x[0]] = 0; }
        st.x[0] = 0;
    }, false);
    (void)t.Register("pthread_mutexattr_destroy", "libc.so", [ctx](GuestCpuState& st) {
        std::lock_guard lk(ctx->sync_mu);
        ctx->mutexattr_types.erase(st.x[0]);
        st.x[0] = 0;
    }, false);
    (void)t.Register("pthread_mutexattr_settype", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] != 0) { std::lock_guard lk(ctx->sync_mu); ctx->mutexattr_types[st.x[0]] = static_cast<int>(st.x[1]); }
        st.x[0] = 0;
    }, false);

    static constexpr const char* kAttrStubs[] = {
        "pthread_attr_getstack", "pthread_attr_setschedparam", "pthread_getattr_np",
        "pthread_getschedparam", "pthread_setschedparam", "pthread_kill", "pthread_sigmask",
        "sched_setaffinity", "setpriority",
    };
    for (const char* s : kAttrStubs) {
        (void)t.Register(s, "libc.so", [s](GuestCpuState& st) {
            log::Debug("BionicPthread", std::string("Thunk invoked: ") + s);
            st.x[0] = 0;
        });
    }
}

} // namespace nemc::thunk::bionic

namespace nemc::thunk {

void CleanupBionicThreadExit(ThunkTable& thunks, GuestAddr tpidr_el0) {
    if (auto ctx = bionic::LookupPthreadContext(thunks)) {
        bionic::CleanupBionicThreadExitInternal(*ctx, tpidr_el0);
    }
}

} // namespace nemc::thunk
