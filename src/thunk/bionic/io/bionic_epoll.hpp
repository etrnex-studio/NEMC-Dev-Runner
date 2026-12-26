// SPDX-License-Identifier: Apache-2.0
// Implements Linux ARM64 eventfd(), epoll_create/1(), epoll_ctl(), and epoll_wait/pwait() thunks.
// Supports edge-triggered EPOLLET state tracking, EPOLLONESHOT, and peer half-close EPOLLRDHUP.
#pragma once

#include "thunk/bionic/bionic_internal.hpp"
#include "thunk/bionic/io/bionic_pipe.hpp"
#include "thunk/bionic/net/bionic_socket_table.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace nemc::thunk::bionic::detail {

inline constexpr std::uint32_t kEpollIn      = 0x0001U;
inline constexpr std::uint32_t kEpollOut     = 0x0004U;
inline constexpr std::uint32_t kEpollErr     = 0x0008U;
inline constexpr std::uint32_t kEpollHup     = 0x0010U;
inline constexpr std::uint32_t kEpollRdHup   = 0x2000U;
inline constexpr std::uint32_t kEpollOneshot = 1U << 30;
inline constexpr std::uint32_t kEpollEt      = 1U << 31;
inline constexpr std::uint32_t kEpollOutMask = kEpollIn | kEpollOut | kEpollErr | kEpollHup | kEpollRdHup;

// ARM64 Linux struct epoll_event is 16 bytes (naturally 8-byte aligned data field).
struct GuestEpollEvent {
    std::uint32_t events = 0;
    std::uint32_t pad = 0;
    std::uint64_t data = 0;
};
static_assert(sizeof(GuestEpollEvent) == 16, "ARM64 Linux struct epoll_event must be 16 bytes");

class EpollHub {
public:
    // Disjoint FD ranges: sockets 500..999, vfd 1000+, pipes 2000..2999, epoll 3000..3499, eventfd 3500..3999, fs 4000+.
    static constexpr int kMinPipeFd  = 2000;
    static constexpr int kMinEpollFd = 3000, kMaxEpollFd = 3499;
    static constexpr int kMinEventFd = 3500, kMaxEventFd = 3999;

    struct EventFdEntry { std::uint64_t counter = 0; bool nonblocking = false; bool semaphore = false; };
    struct WatchedEntry { GuestEpollEvent ev{}; std::uint32_t last_ready_mask = 0U; std::uint64_t seen_read_epoch = 0, seen_write_epoch = 0; };
    struct EpollEntry { std::unordered_map<int, WatchedEntry> watched; };

    void RequestShutdown() noexcept {
        shutdown_.store(true, std::memory_order_release);
        cv_.notify_all();
    }

    int CreateEventFd(std::uint32_t initval, int flags, int& out_errno) {
        std::lock_guard lk(mu_);
        const int fd = AllocInRange(eventfds_, next_efd_, kMinEventFd, kMaxEventFd,
                                    EventFdEntry{static_cast<std::uint64_t>(initval), (flags & 0x800) != 0, (flags & 1) != 0});
        if (fd < 0) out_errno = 24;
        return fd;
    }

    int CreateEpoll(int& out_errno) {
        std::lock_guard lk(mu_);
        const int fd = AllocInRange(epolls_, next_epfd_, kMinEpollFd, kMaxEpollFd, EpollEntry{});
        if (fd < 0) out_errno = 24;
        return fd;
    }

    bool IsEventFd(int fd) const { if (fd < kMinEventFd || fd > kMaxEventFd) return false; std::lock_guard lk(mu_); return eventfds_.contains(fd); }
    bool IsEpollFd(int fd) const { if (fd < kMinEpollFd || fd > kMaxEpollFd) return false; std::lock_guard lk(mu_); return epolls_.contains(fd); }
    bool IsEventFdNonBlocking(int fd) const { std::lock_guard lk(mu_); auto it = eventfds_.find(fd); return it != eventfds_.end() && it->second.nonblocking; }
    void SetEventFdNonBlocking(int fd, bool nb) { std::lock_guard lk(mu_); if (auto it = eventfds_.find(fd); it != eventfds_.end()) it->second.nonblocking = nb; }
    bool IsEventFdReadable(int fd) const { std::lock_guard lk(mu_); auto it = eventfds_.find(fd); return it != eventfds_.end() && it->second.counter > 0ULL; }

    std::int64_t ReadEventFd(int fd, std::uint8_t* dst, std::size_t count, int& out_errno) {
        if (count < 8U) { out_errno = 22; return -1; }
        std::unique_lock lk(mu_);
        for (;;) {
            auto it = eventfds_.find(fd);
            if (it == eventfds_.end()) { out_errno = 9; return -1; }
            if (it->second.counter > 0ULL) {
                const std::uint64_t val = it->second.semaphore ? 1ULL : it->second.counter;
                it->second.counter -= val;
                if (it->second.counter == 0ULL) ClearEdgeBitsLocked(fd, kEpollIn);
                std::memcpy(dst, &val, sizeof(val));
                return 8;
            }
            ClearEdgeBitsLocked(fd, kEpollIn);
            if (it->second.nonblocking || shutdown_.load(std::memory_order_acquire)) { out_errno = 11; return -1; }
            (void)cv_.wait_for(lk, std::chrono::milliseconds(25));
        }
    }

    std::int64_t WriteEventFd(int fd, const std::uint8_t* src, std::size_t count, int& out_errno) {
        if (count < 8U) { out_errno = 22; return -1; }
        std::uint64_t add_val = 0;
        std::memcpy(&add_val, src, sizeof(add_val));
        if (add_val == ~0ULL) { out_errno = 22; return -1; }
        {
            std::lock_guard lk(mu_);
            auto it = eventfds_.find(fd);
            if (it == eventfds_.end()) { out_errno = 9; return -1; }
            constexpr std::uint64_t kMaxVal = ~0ULL - 1ULL;
            it->second.counter = (add_val > kMaxVal - it->second.counter) ? kMaxVal : (it->second.counter + add_val);
            if (add_val > 0ULL) ClearEdgeBitsLocked(fd, kEpollIn);
        }
        cv_.notify_all();
        return 8;
    }

    void NotifyPipeActivity() {
        {
            std::lock_guard lk(mu_);
            for (auto& [ep, entry] : epolls_)
                for (auto& [fd, w] : entry.watched)
                    if (fd >= kMinPipeFd && fd < kMinEpollFd) w.last_ready_mask &= ~kEpollIn;
        }
        cv_.notify_all();
    }

    int EpollCtl(int epfd, int op, int fd, const GuestEpollEvent* ev, int& out_errno) {
        std::lock_guard lk(mu_);
        auto it = epolls_.find(epfd);
        if (it == epolls_.end()) { out_errno = 9; return -1; }
        auto& w = it->second.watched;
        if (op == 1) { // EPOLL_CTL_ADD
            if (!ev) { out_errno = 14; return -1; }
            if (w.contains(fd)) { out_errno = 17; return -1; }
            w[fd] = WatchedEntry{*ev, 0U, 0, 0};
        } else if (op == 2) { // EPOLL_CTL_DEL
            if (w.erase(fd) == 0) { out_errno = 2; return -1; }
        } else if (op == 3) { // EPOLL_CTL_MOD
            if (!ev) { out_errno = 14; return -1; }
            auto wit = w.find(fd);
            if (wit == w.end()) { out_errno = 2; return -1; }
            wit->second = WatchedEntry{*ev, 0U, 0, 0};
        } else { out_errno = 22; return -1; }
        cv_.notify_all();
        return 0;
    }

    bool SnapshotWatched(int epfd, std::vector<std::pair<int, WatchedEntry>>& out) const {
        std::lock_guard lk(mu_);
        auto it = epolls_.find(epfd);
        if (it == epolls_.end()) return false;
        out.clear(); out.reserve(it->second.watched.size());
        for (const auto& [fd, w] : it->second.watched) out.emplace_back(fd, w);
        return true;
    }

    void UpdateWatchedState(int epfd, int fd, std::uint32_t ready_mask,
                            std::uint64_t r_ep, std::uint64_t w_ep, bool disarm_oneshot) {
        std::lock_guard lk(mu_);
        if (auto it = epolls_.find(epfd); it != epolls_.end()) {
            if (auto wit = it->second.watched.find(fd); wit != it->second.watched.end()) {
                wit->second.last_ready_mask = ready_mask;
                wit->second.seen_read_epoch = r_ep;
                wit->second.seen_write_epoch = w_ep;
                if (disarm_oneshot) wit->second.ev.events = 0U;
            }
        }
    }

    void WaitStep(std::chrono::milliseconds step) {
        std::unique_lock lk(mu_);
        if (!shutdown_.load(std::memory_order_acquire)) (void)cv_.wait_for(lk, step);
    }

    bool Close(int fd) {
        bool erased = false;
        {
            std::lock_guard lk(mu_);
            erased = (eventfds_.erase(fd) > 0) || (epolls_.erase(fd) > 0);
            for (auto& [ep, entry] : epolls_) entry.watched.erase(fd);
        }
        if (erased) cv_.notify_all();
        return erased;
    }

private:
    template <typename MapT, typename ValT>
    static int AllocInRange(MapT& map, int& next, int lo, int hi, ValT&& val) {
        for (int tries = 0; tries <= (hi - lo); ++tries) {
            const int cand = next++;
            if (next > hi) next = lo;
            if (!map.contains(cand)) { map.emplace(cand, std::forward<ValT>(val)); return cand; }
        }
        return -1;
    }
    void ClearEdgeBitsLocked(int fd, std::uint32_t bits) noexcept {
        for (auto& [ep, entry] : epolls_)
            if (auto wit = entry.watched.find(fd); wit != entry.watched.end()) wit->second.last_ready_mask &= ~bits;
    }

    mutable std::mutex mu_;
    std::condition_variable cv_;
    std::atomic<bool> shutdown_{false};
    int next_efd_ = kMinEventFd;
    int next_epfd_ = kMinEpollFd;
    std::unordered_map<int, EventFdEntry> eventfds_;
    std::unordered_map<int, EpollEntry> epolls_;
};

inline std::shared_ptr<EpollHub> GetOrCreateEpollHub(const ThunkTable& thunks) {
    static std::mutex reg_mu;
    static std::unordered_map<const ThunkTable*, std::weak_ptr<EpollHub>> reg;
    std::lock_guard lk(reg_mu);
    for (auto it = reg.begin(); it != reg.end();) {
        if (it->second.expired()) it = reg.erase(it);
        else ++it;
    }
    if (auto it = reg.find(&thunks); it != reg.end()) {
        if (auto existing = it->second.lock()) return existing;
    }
    auto hub = std::make_shared<EpollHub>();
    reg[&thunks] = hub;
    return hub;
}

inline void RegisterEpollAndEventFdThunks(const std::shared_ptr<BionicContext>& ctx) {
    auto& t = ctx->thunks;
    auto ep = GetOrCreateEpollHub(ctx->thunks);
    auto pipes = GetOrCreateFdHub(ctx->thunks);
    auto socks = GetOrCreateSocketTable(ctx->thunks);
    std::weak_ptr<EpollHub> weak_ep = ep;
    (void)pipes->AddWaiter([weak_ep]() {
        if (auto sp = weak_ep.lock()) sp->NotifyPipeActivity();
    });

    (void)t.Register("eventfd", "libc.so", [ctx, ep](GuestCpuState& st) {
        int err = 24;
        const int fd = ep->CreateEventFd(static_cast<std::uint32_t>(st.x[0]), static_cast<int>(st.x[1]), err);
        if (fd < 0) { ctx->SetGuestErrno(st, err); st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        st.x[0] = static_cast<std::uint64_t>(fd);
    }, false);

    auto do_epoll_create = [ctx, ep](GuestCpuState& st) {
        int err = 24;
        const int fd = ep->CreateEpoll(err);
        if (fd < 0) { ctx->SetGuestErrno(st, err); st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        st.x[0] = static_cast<std::uint64_t>(fd);
    };
    (void)t.Register("epoll_create", "libc.so", do_epoll_create, false);
    (void)t.Register("epoll_create1", "libc.so", do_epoll_create, false);

    (void)t.Register("epoll_ctl", "libc.so", [ctx, ep](GuestCpuState& st) {
        const int epfd = static_cast<int>(st.x[0]), op = static_cast<int>(st.x[1]), fd = static_cast<int>(st.x[2]);
        GuestEpollEvent ev{};
        const GuestEpollEvent* ev_ptr = nullptr;
        if (op != 2) {
            if (st.x[3] == 0 || !ctx->arena.ReadBytes(st.x[3], &ev, sizeof(ev))) {
                ctx->SetGuestErrno(st, 14); st.x[0] = static_cast<std::uint64_t>(-1LL); return;
            }
            ev_ptr = &ev;
        }
        int err = 22;
        if (ep->EpollCtl(epfd, op, fd, ev_ptr, err) != 0) {
            ctx->SetGuestErrno(st, err); st.x[0] = static_cast<std::uint64_t>(-1LL); return;
        }
        st.x[0] = 0;
    }, false);

    auto do_epoll_wait = [ctx, ep, pipes, socks](GuestCpuState& st) {
        const int epfd = static_cast<int>(st.x[0]), maxevents = static_cast<int>(st.x[2]), timeout_ms = static_cast<int>(st.x[3]);
        const GuestAddr out_va = st.x[1];
        if (!ep->IsEpollFd(epfd) || maxevents <= 0 || out_va == 0) {
            ctx->SetGuestErrno(st, ep->IsEpollFd(epfd) ? 22 : 9); st.x[0] = static_cast<std::uint64_t>(-1LL); return;
        }
        const std::size_t cap = std::min<std::size_t>(static_cast<std::size_t>(maxevents), 1024U);
        if (!ctx->arena.IsWritable(out_va, cap * sizeof(GuestEpollEvent))) {
            ctx->SetGuestErrno(st, 14); st.x[0] = static_cast<std::uint64_t>(-1LL); return;
        }
        const bool infinite = (timeout_ms < 0);
        const auto deadline = std::chrono::steady_clock::now() +
                              std::chrono::milliseconds(infinite ? 0 : std::min<int>(timeout_ms, 60000));
        std::vector<std::pair<int, EpollHub::WatchedEntry>> watched;
        std::vector<GuestEpollEvent> ready;
        ready.reserve(std::min<std::size_t>(cap, 32U));
        auto is_stopping = [&]() noexcept { const auto* sp = ctx->thunks.thread_spawner(); return sp && sp->IsStopRequested(); };

        for (;;) {
            if (!ep->SnapshotWatched(epfd, watched)) break;
            ready.clear();
            bool any_sock = false;
            for (const auto& [fd, w] : watched) {
                if (ready.size() >= cap || w.ev.events == 0U) continue;
                std::uint32_t cur_rev = 0U;
                std::uint64_t r_ep = 0, w_ep = 0;
                if (ep->IsEventFd(fd)) {
                    if ((w.ev.events & kEpollIn) != 0U && ep->IsEventFdReadable(fd)) cur_rev |= kEpollIn;
                } else if (pipes->IsPipeFd(fd)) {
                    if ((w.ev.events & kEpollIn) != 0U && pipes->IsPipeReadable(fd)) cur_rev |= kEpollIn;
                } else if (socks->Has(fd)) {
                    any_sock = true;
                    const std::int16_t req = static_cast<std::int16_t>(
                        ((w.ev.events & kEpollIn) ? 1 : 0) | ((w.ev.events & kEpollOut) ? 4 : 0) |
                        ((w.ev.events & kEpollRdHup) ? 0x2000 : 0));
                    cur_rev = static_cast<std::uint32_t>(socks->PollStatus(fd, req)) & kEpollOutMask;
                    (void)socks->GetIoEpochs(fd, r_ep, w_ep);
                }
                const bool edge_trig = (w.ev.events & kEpollEt) != 0U;
                const bool oneshot = (w.ev.events & kEpollOneshot) != 0U;
                if (edge_trig) {
                    std::uint32_t prev = w.last_ready_mask;
                    if (r_ep != w.seen_read_epoch) prev &= ~(kEpollIn | kEpollRdHup);
                    if (w_ep != w.seen_write_epoch) prev &= ~kEpollOut;
                    if ((cur_rev & ~prev) != 0U) {
                        ready.push_back(GuestEpollEvent{cur_rev, 0U, w.ev.data});
                        ep->UpdateWatchedState(epfd, fd, cur_rev, r_ep, w_ep, oneshot);
                    } else if ((prev & cur_rev) != w.last_ready_mask || r_ep != w.seen_read_epoch || w_ep != w.seen_write_epoch) {
                        ep->UpdateWatchedState(epfd, fd, prev & cur_rev, r_ep, w_ep, false);
                    }
                } else if (cur_rev != 0U) {
                    ready.push_back(GuestEpollEvent{cur_rev, 0U, w.ev.data});
                    if (oneshot) ep->UpdateWatchedState(epfd, fd, cur_rev, r_ep, w_ep, true);
                }
            }
            if (!ready.empty() || timeout_ms == 0 || is_stopping()) break;
            if (!infinite) {
                const auto now = std::chrono::steady_clock::now();
                if (now >= deadline) break;
                ep->WaitStep(std::min<std::chrono::milliseconds>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now),
                    std::chrono::milliseconds(any_sock ? 2 : 10)));
            } else {
                ep->WaitStep(std::chrono::milliseconds(any_sock ? 2 : 20));
            }
        }
        if (!ready.empty()) (void)ctx->arena.WriteBytes(out_va, ready.data(), ready.size() * sizeof(GuestEpollEvent));
        st.x[0] = static_cast<std::uint64_t>(ready.size());
    };
    (void)t.Register("epoll_wait", "libc.so", do_epoll_wait, false);
    (void)t.Register("epoll_pwait", "libc.so", do_epoll_wait, false);
}

} // namespace nemc::thunk::bionic::detail
