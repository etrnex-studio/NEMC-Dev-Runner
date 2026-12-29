// SPDX-License-Identifier: Apache-2.0
// Policy-aware WinSock2/POSIX socket FD table supporting Direct, Fail-Closed Proxy, and offline modes.
// nemc-size-exempt: Cohesive SocketTable covering Direct, Fail-Closed Proxy, Safaia, and Tracy policies.
#pragma once

#include "nemc/common/launch_mode.hpp"
#include "nemc/common/log.hpp"
#include "nemc/thunk/thunk_table.hpp"
#include "thunk/bionic/net/bionic_proxy_tunnel.hpp"
#include "thunk/bionic/net/bionic_safaia_policy.hpp"
#include "thunk/bionic/net/bionic_socket_platform.hpp"
#include "thunk/bionic/net/tracy/bionic_tracy_policy.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace nemc::thunk::bionic::detail {

class SocketTable {
public:
    static constexpr int kMinSocketFd = 500;
    static constexpr int kMaxSocketFd = 999;

    struct Entry {
        NativeSocket sock = kInvalidNativeSocket;
        int domain = 2;
        int sock_type = 1;
        bool nonblocking = false;
        bool is_bound_loopback = false;
        bool is_listening = false;
        bool is_tracy_listener = false;
        std::string tracy_bind_addr;
        std::uint16_t tracy_bind_port = 0;
        bool has_virtual_peer = false;
        std::array<std::uint8_t, 4> virtual_peer_ip{};
        std::uint16_t virtual_peer_port = 0;
        std::uint64_t read_epoch = 0;
        std::uint64_t write_epoch = 0;
    };

    std::array<std::uint8_t, 4> ResolveVirtualTunnelIp(std::string_view host) { return tunnel_map_.AssignIp(host); }
    void SetSafaiaPolicy(std::string_view host, std::uint16_t port, bool enable_loopback_ipc, bool allow_lan) {
        std::lock_guard lk(mu_);
        safaia_policy_ = BuildSafaiaTargetPolicy(host, port, enable_loopback_ipc, allow_lan);
    }
    SafaiaTargetPolicy SnapshotSafaiaPolicy() const { std::lock_guard lk(mu_); return safaia_policy_; }
    bool IsLoopbackIpcEnabled() const { std::lock_guard lk(mu_); return safaia_policy_.enable_loopback_ipc; }
    void SetTracyPolicy(const TracyConfig& cfg) { std::lock_guard lk(mu_); tracy_policy_ = BuildTracySocketPolicy(cfg); }
    TracySocketPolicy SnapshotTracyPolicy() const { std::lock_guard lk(mu_); return tracy_policy_; }
    bool IsShutdownRequested() const noexcept { return shutdown_.load(std::memory_order_acquire); }

    ~SocketTable() {
        RequestShutdown();
    }

    // Immediately aborts and closes all active sockets so blocked guest worker threads wake cleanly.
    void RequestShutdown() noexcept {
        {
            std::lock_guard slk(shutdown_mu_);
            shutdown_.store(true, std::memory_order_release);
        }
        shutdown_cv_.notify_all();
        std::unordered_map<int, Entry> to_close;
        {
            std::lock_guard lk(mu_);
            active_tracy_listen_fd_ = -1;
            to_close.swap(sockets_);
        }
        for (auto& [fd, e] : to_close) {
            if (e.sock != kInvalidNativeSocket) {
                int dummy_err = 0;
                (void)ShutdownNativeSocket(e.sock, 2 /*SHUT_RDWR*/, dummy_err);
                CloseNativeSocket(e.sock);
            }
        }
    }

    // Bounds tight guest retry loops on fail-closed external rejections without slowing localhost/LAN.
    void BackoffFailClosedRetry(const IGuestThreadSpawner* sp) noexcept {
        auto is_stopped = [&]() noexcept {
            return shutdown_.load(std::memory_order_acquire) || (sp && sp->IsStopRequested());
        };
        if (is_stopped()) return;
        struct ThreadBackoffState {
            std::uint64_t table_id = 0;
            std::chrono::steady_clock::time_point last_tp{};
            std::uint32_t streak = 0;
        };
        thread_local ThreadBackoffState st{};
        const auto now = std::chrono::steady_clock::now();
        if (st.table_id != table_id_ || st.last_tp == std::chrono::steady_clock::time_point{} ||
            (now - st.last_tp) > std::chrono::milliseconds(150)) {
            st.table_id = table_id_;
            st.streak = 0;
        }
        ++st.streak;
        st.last_tp = now;
        if (st.streak <= 2U) return;
        const std::uint32_t wait_ms = (st.streak == 3U) ? 2U :
                                      (st.streak == 4U) ? 5U :
                                      (st.streak == 5U) ? 10U : 20U;
        std::unique_lock slk(shutdown_mu_);
        (void)shutdown_cv_.wait_for(slk, std::chrono::milliseconds(wait_ms), is_stopped);
        st.last_tp = std::chrono::steady_clock::now();
    }

    int Create(int linux_domain, int linux_type, int protocol, int& out_errno) {
        if (shutdown_.load(std::memory_order_acquire)) { out_errno = 4; return -1; } // EINTR
        int base_type = 1;
        bool nonblock = false;
        const NativeSocket s = CreateNativeSocketForLinux(linux_domain, linux_type, protocol, base_type, nonblock, out_errno);
        if (s == kInvalidNativeSocket) return -1;
        std::lock_guard lk(mu_);
        if (shutdown_.load(std::memory_order_acquire)) { CloseNativeSocket(s); out_errno = 4; return -1; }
        const int fd = AllocateFdLocked(Entry{s, linux_domain, base_type, nonblock});
        if (fd >= 0) return fd;
        CloseNativeSocket(s);
        out_errno = 24; // EMFILE
        return -1;
    }

    int CreatePair(int linux_domain, int linux_type, int out_fds[2], int& out_errno) {
        if (shutdown_.load(std::memory_order_acquire)) { out_errno = 4; return -1; }
        const int base_type = linux_type & 0xFF;
        const bool nonblock = (linux_type & 0x800) != 0;
        if ((linux_domain != 1 && linux_domain != 2) || base_type != 1) { out_errno = 97; return -1; }
        NativeSocket s0 = kInvalidNativeSocket, s1 = kInvalidNativeSocket;
        if (!CreateLoopbackNativePair(s0, s1, nonblock, out_errno)) return -1;
        std::lock_guard lk(mu_);
        if (shutdown_.load(std::memory_order_acquire)) { CloseNativeSocket(s0); CloseNativeSocket(s1); out_errno = 4; return -1; }
        const int fd0 = AllocateFdLocked(Entry{s0, linux_domain, 1, nonblock});
        const int fd1 = (fd0 >= 0) ? AllocateFdLocked(Entry{s1, linux_domain, 1, nonblock}) : -1;
        if (fd0 < 0 || fd1 < 0) {
            if (fd0 >= 0) sockets_.erase(fd0);
            CloseNativeSocket(s0); CloseNativeSocket(s1);
            out_errno = 24;
            return -1;
        }
        out_fds[0] = fd0; out_fds[1] = fd1;
        return 0;
    }

    bool Has(int fd) const {
        if (fd < kMinSocketFd || fd > kMaxSocketFd) return false;
        std::lock_guard lk(mu_); return sockets_.contains(fd);
    }
    bool SetNonBlocking(int fd, bool nb) {
        if (fd < kMinSocketFd || fd > kMaxSocketFd) return false;
        std::lock_guard lk(mu_);
        auto it = sockets_.find(fd);
        if (it == sockets_.end() || !ApplyNativeNonBlocking(it->second.sock, nb)) return false;
        it->second.nonblocking = nb;
        return true;
    }
    bool IsNonBlocking(int fd) const {
        if (fd < kMinSocketFd || fd > kMaxSocketFd) return false;
        std::lock_guard lk(mu_);
        auto it = sockets_.find(fd);
        return it != sockets_.end() && it->second.nonblocking;
    }
    int BindLoopback(int fd, const std::uint8_t* sa, std::size_t len, int& out_errno,
                     LaunchMode mode = LaunchMode::Proxy) {
        NativeSocket s = kInvalidNativeSocket;
        int sock_type = 1;
        SafaiaTargetPolicy safaia{};
        TracySocketPolicy tracy{};
        const std::uint16_t port = (sa && len >= 4U)
            ? static_cast<std::uint16_t>((static_cast<std::uint16_t>(sa[2]) << 8U) | sa[3]) : 0U;
        bool use_tracy = false;
        bool claimed_slot = false;
        {
            std::lock_guard lk(mu_);
            auto it = sockets_.find(fd);
            if (it == sockets_.end()) { out_errno = 9; return -1; }
            s = it->second.sock; sock_type = it->second.sock_type;
            safaia = safaia_policy_; tracy = tracy_policy_;
            if (!tracy.enabled &&
                ((sock_type == 1 && IsDefaultTracyPort(port)) || (sock_type == 2 && port == kTracyBroadcastPort))) {
                out_errno = 13;
                return -1;
            }
            if (tracy.enabled && !tracy.allow_lan && sock_type == 2 && port == kTracyBroadcastPort) {
                out_errno = 13;
                return -1;
            }
            const bool tracy_only = (mode == LaunchMode::SkipLobby && !safaia.enable_loopback_ipc);
            use_tracy = tracy.enabled && (tracy_only || (sock_type == 1 && tracy.IsPortInWindow(port)));
            if (use_tracy && sock_type == 1) {
                if (active_tracy_listen_fd_ >= 0 && active_tracy_listen_fd_ != fd) { out_errno = 13; return -1; }
                if (active_tracy_listen_fd_ < 0) {
                    active_tracy_listen_fd_ = fd;
                    claimed_slot = true;
                }
            }
        }
        if (use_tracy) {
            std::string baddr; std::uint16_t bport = 0; bool is_tracy_tcp = false;
            const int rc = BindTracyNativeSocket(s, sock_type, sa, len, tracy, baddr, bport, is_tracy_tcp, out_errno);
            std::lock_guard lk(mu_);
            auto it = sockets_.find(fd);
            if (rc == 0 && it != sockets_.end()) {
                if (is_tracy_tcp) {
                    active_tracy_listen_fd_ = fd;
                    it->second.is_bound_loopback = true;
                    it->second.is_tracy_listener = true;
                    it->second.tracy_bind_addr = std::move(baddr);
                    it->second.tracy_bind_port = bport;
                } else if (claimed_slot && active_tracy_listen_fd_ == fd) {
                    active_tracy_listen_fd_ = -1;
                }
            } else if (claimed_slot && active_tracy_listen_fd_ == fd) {
                active_tracy_listen_fd_ = -1;
            }
            return rc;
        }
        const int rc = BindLoopbackNativeSocket(s, sa, len, out_errno, mode);
        if (rc == 0) {
            std::lock_guard lk(mu_);
            if (auto it = sockets_.find(fd); it != sockets_.end()) it->second.is_bound_loopback = true;
        }
        return rc;
    }

    int Listen(int fd, int backlog, int& out_errno) {
        NativeSocket s = kInvalidNativeSocket;
        bool is_tracy = false;
        {
            std::lock_guard lk(mu_);
            auto it = sockets_.find(fd);
            if (it == sockets_.end()) { out_errno = 9; return -1; }
            if (it->second.sock_type != 1) { out_errno = 95; return -1; } // EOPNOTSUPP
            if (!it->second.is_bound_loopback) { out_errno = 13; return -1; } // EACCES (loopback-only)
            is_tracy = it->second.is_tracy_listener;
            if (is_tracy && active_tracy_listen_fd_ >= 0 && active_tracy_listen_fd_ != fd) { out_errno = 13; return -1; }
            s = it->second.sock;
        }
        if (ListenNativeSocket(s, backlog, out_errno) != 0) {
            if (is_tracy) {
                std::lock_guard lk(mu_);
                if (active_tracy_listen_fd_ == fd) active_tracy_listen_fd_ = -1;
            }
            return -1;
        }
        std::string log_addr; std::uint16_t log_port = 0; bool log_tracy = false, log_lan = false;
        {
            std::lock_guard lk(mu_);
            if (auto it = sockets_.find(fd); it != sockets_.end()) {
                it->second.is_listening = true; ++it->second.read_epoch;
                if (it->second.is_tracy_listener && tracy_policy_.enabled) {
                    active_tracy_listen_fd_ = fd;
                    log_tracy = true; log_addr = it->second.tracy_bind_addr;
                    log_port = it->second.tracy_bind_port; log_lan = tracy_policy_.allow_lan;
                }
            }
        }
        if (log_tracy) LogTracyListening(log_addr, log_port, log_lan);
        return 0;
    }

    int Accept(int fd, std::uint8_t* out_sa, std::size_t* io_len, int linux_flags, int& out_errno) {
        if (shutdown_.load(std::memory_order_acquire)) { out_errno = 4; return -1; }
        NativeSocket s = kInvalidNativeSocket;
        int domain = 2;
        bool allow_private_lan = false;
        {
            std::lock_guard lk(mu_);
            auto it = sockets_.find(fd);
            if (it == sockets_.end()) { out_errno = 9; return -1; }
            if (!it->second.is_listening || !it->second.is_bound_loopback) { out_errno = 22; return -1; }
            s = it->second.sock; domain = it->second.domain;
            allow_private_lan = it->second.is_tracy_listener && tracy_policy_.enabled && tracy_policy_.allow_lan;
        }
        const bool nb = (linux_flags & 0x800) != 0;
        sockaddr_storage peer_ss{};
        NativeSocket cli = AcceptLoopbackNativeSocket(s, nb, peer_ss, out_errno, allow_private_lan);
        if (cli == kInvalidNativeSocket) {
            if (out_errno == 11) BumpEpoch(fd, true);
            return -1;
        }
        int cli_fd = -1;
        {
            std::lock_guard lk(mu_);
            if (shutdown_.load(std::memory_order_acquire)) {
                CloseNativeSocket(cli);
                out_errno = 4; // EINTR
                return -1;
            }
            cli_fd = AllocateFdLocked(Entry{cli, domain, 1, nb});
        }
        if (cli_fd < 0) { CloseNativeSocket(cli); out_errno = 24; return -1; }
        if (out_sa && io_len) ConvertNativeSockAddrToLinux(peer_ss, out_sa, *io_len);
        return cli_fd;
    }

    int Connect(int fd, LaunchMode mode, const MockProxyConfig& cfg,
                const std::uint8_t* sa, std::size_t len, int& out_errno) {
        if (shutdown_.load(std::memory_order_acquire)) { out_errno = 4; return -1; }
        NativeSocket s = kInvalidNativeSocket;
        bool nb = false;
        SafaiaTargetPolicy safaia{};
        {
            std::lock_guard lk(mu_);
            auto it = sockets_.find(fd);
            if (it == sockets_.end()) { out_errno = 9; return -1; }
            s = it->second.sock;
            nb = it->second.nonblocking;
            ++it->second.read_epoch;
            ++it->second.write_epoch;
            safaia = safaia_policy_;
        }
        bool is_vp = false;
        std::array<std::uint8_t, 4> vp_ip{};
        std::uint16_t vp_port = 0;
        const int rc = ConnectViaTunnelOrPolicy(
            s, nb, mode, cfg, safaia, tunnel_map_, sa, len, is_vp, vp_ip, vp_port, out_errno);
        if (rc == 0 && is_vp) {
            std::lock_guard lk(mu_);
            if (auto it = sockets_.find(fd); it != sockets_.end()) {
                it->second.has_virtual_peer = true;
                it->second.virtual_peer_ip = vp_ip;
                it->second.virtual_peer_port = vp_port;
            }
        }
        return rc;
    }

    std::int64_t SendTo(int fd, LaunchMode mode, const MockProxyConfig& cfg,
                        const void* buf, std::size_t len, int linux_flags,
                        const std::uint8_t* sa, std::size_t sa_len, int& out_errno) {
        NativeSocket s = kInvalidNativeSocket;
        int sock_type = 1;
        SafaiaTargetPolicy safaia{};
        TracySocketPolicy tracy{};
        {
            std::lock_guard lk(mu_);
            auto it = sockets_.find(fd);
            if (it == sockets_.end()) { out_errno = 9; return -1; }
            s = it->second.sock; sock_type = it->second.sock_type;
            safaia = safaia_policy_; tracy = tracy_policy_;
        }
        if ((linux_flags & 0x40) != 0 && !IsNonBlocking(fd) && (PollStatus(fd, 4) & 4) == 0) {
            BumpEpoch(fd, false); out_errno = 11; return -1;
        }
        const auto rc = (sa && sa_len > 0)
            ? SendToPolicyNativeSocket(s, mode, cfg, safaia, tracy, sock_type, buf, len, sa, sa_len, out_errno)
            : SendNativeSocket(s, buf, len, out_errno);
        if (rc < 0 && out_errno == 11) BumpEpoch(fd, false);
        return rc;
    }

    std::int64_t Send(int fd, const void* buf, std::size_t len, int& out_errno, int linux_flags = 0) {
        return SendTo(fd, LaunchMode::Direct, MockProxyConfig{}, buf, len, linux_flags, nullptr, 0, out_errno);
    }

    std::int64_t RecvFrom(int fd, void* buf, std::size_t len, int& out_errno, int linux_flags = 0,
                          std::uint8_t* out_sa = nullptr, std::size_t* io_sa_len = nullptr) {
        NativeSocket s = LookupSocket(fd);
        if (s == kInvalidNativeSocket) { out_errno = 9; return -1; }
        if ((linux_flags & 0x40) != 0 && !IsNonBlocking(fd) && (PollStatus(fd, 1) & 1) == 0) {
            BumpEpoch(fd, true); out_errno = 11; return -1;
        }
        bool had_peer = false;
        const auto rc = RecvFromNativeSocket(s, buf, len, linux_flags, out_sa, io_sa_len, had_peer, out_errno);
        if (rc < 0) { if (out_errno == 11) BumpEpoch(fd, true); return -1; }
        if (out_sa && io_sa_len && !had_peer) {
            int nerr = 0;
            if (GetName(fd, true, out_sa, *io_sa_len, nerr) != 0) *io_sa_len = 0;
        }
        if (rc == 0) BumpEpoch(fd, true);
        return rc;
    }

    std::int64_t Recv(int fd, void* buf, std::size_t len, int& out_errno, int linux_flags = 0) {
        return RecvFrom(fd, buf, len, out_errno, linux_flags, nullptr, nullptr);
    }

    int GetSockType(int fd) const { std::lock_guard lk(mu_); auto it = sockets_.find(fd); return (it != sockets_.end()) ? it->second.sock_type : 1; }
    int SetSockTimeoutMs(int fd, bool is_recv, std::uint32_t ms, int& out_errno) {
        const NativeSocket s = LookupSocket(fd);
        return (s == kInvalidNativeSocket) ? (out_errno = 9, -1) : SetNativeSockTimeoutMs(s, is_recv, ms, out_errno);
    }
    int SetBoolOpt(int fd, int host_level, int host_opt, int val, int& out_errno) {
        const NativeSocket s = LookupSocket(fd);
        return (s == kInvalidNativeSocket) ? (out_errno = 9, -1) : SetNativeBoolOpt(s, host_level, host_opt, val, out_errno);
    }
    int GetSockError(int fd, int& out_so_err, int& out_errno) {
        const NativeSocket s = LookupSocket(fd);
        return (s == kInvalidNativeSocket) ? (out_errno = 9, -1) : GetNativeSockError(s, out_so_err, out_errno);
    }
    int SetTcpNoDelay(int fd, int val, int& out_errno) { return SetBoolOpt(fd, IPPROTO_TCP, TCP_NODELAY, val, out_errno); }

    int GetName(int fd, bool peer, std::uint8_t* out_sa, std::size_t& io_len, int& out_errno) {
        NativeSocket s = kInvalidNativeSocket;
        bool has_vp = false;
        std::array<std::uint8_t, 4> vp_ip{};
        std::uint16_t vp_port = 0;
        {
            std::lock_guard lk(mu_);
            auto it = sockets_.find(fd);
            if (it == sockets_.end()) { out_errno = 9; return -1; }
            s = it->second.sock;
            has_vp = peer && it->second.has_virtual_peer;
            vp_ip = it->second.virtual_peer_ip;
            vp_port = it->second.virtual_peer_port;
        }
        if (has_vp) { WriteLinuxIpv4SockAddr(vp_ip, vp_port, out_sa, io_len); return 0; }
        return QueryLinuxSockAddrFromNative(s, peer, out_sa, io_len, out_errno);
    }

    int Shutdown(int fd, int how, int& out_errno) {
        const NativeSocket s = LookupSocket(fd);
        return (s == kInvalidNativeSocket) ? (out_errno = 9, -1) : ShutdownNativeSocket(s, how, out_errno);
    }

    std::int16_t PollStatus(int fd, std::int16_t req_events) const {
        NativeSocket s = kInvalidNativeSocket;
        bool is_stream = true, is_listening = false;
        {
            std::lock_guard lk(mu_);
            if (auto it = sockets_.find(fd); it != sockets_.end()) {
                s = it->second.sock; is_stream = (it->second.sock_type == 1); is_listening = it->second.is_listening;
            }
        }
        return PollNativeSocketStatus(s, req_events, is_stream, is_listening);
    }

    bool GetIoEpochs(int fd, std::uint64_t& out_read, std::uint64_t& out_write) const {
        std::lock_guard lk(mu_);
        auto it = sockets_.find(fd);
        if (it == sockets_.end()) return false;
        out_read = it->second.read_epoch; out_write = it->second.write_epoch;
        return true;
    }

    int PollSocketsBlocking(const int* fds, const std::int16_t* events,
                            std::int16_t* out_revents, std::size_t count, std::uint32_t wait_ms) const {
        if (!fds || !events || !out_revents || count == 0U || count > 64U) return 0;
        std::array<PollNativeSocketReq, 64> reqs{};
        {
            std::lock_guard lk(mu_);
            for (std::size_t i = 0; i < count; ++i) {
                reqs[i].events = events[i];
                if (auto it = sockets_.find(fds[i]); it != sockets_.end()) {
                    reqs[i].sock = it->second.sock;
                    reqs[i].is_stream = (it->second.sock_type == 1);
                    reqs[i].is_listening = it->second.is_listening;
                }
            }
        }
        const int ready = PollNativeSocketsBlocking(reqs.data(), count, wait_ms);
        for (std::size_t i = 0; i < count; ++i) out_revents[i] = reqs[i].revents;
        return ready;
    }

    bool Close(int fd) {
        if (fd < kMinSocketFd || fd > kMaxSocketFd) return false;
        NativeSocket s = kInvalidNativeSocket;
        {
            std::lock_guard lk(mu_);
            auto it = sockets_.find(fd);
            if (it == sockets_.end()) return false;
            if (active_tracy_listen_fd_ == fd) active_tracy_listen_fd_ = -1;
            s = it->second.sock; sockets_.erase(it);
        }
        CloseNativeSocket(s);
        return true;
    }

private:
    int AllocateFdLocked(const Entry& e) {
        for (int tries = 0; tries <= (kMaxSocketFd - kMinSocketFd); ++tries) {
            const int cand = next_fd_;
            next_fd_ = (next_fd_ >= kMaxSocketFd) ? kMinSocketFd : (next_fd_ + 1);
            if (!sockets_.contains(cand)) { sockets_[cand] = e; return cand; }
        }
        return -1;
    }
    void BumpEpoch(int fd, bool is_read) {
        std::lock_guard lk(mu_);
        if (auto it = sockets_.find(fd); it != sockets_.end()) {
            if (is_read) ++it->second.read_epoch;
            else ++it->second.write_epoch;
        }
    }
    NativeSocket LookupSocket(int fd) const {
        if (fd < kMinSocketFd || fd > kMaxSocketFd) return kInvalidNativeSocket;
        std::lock_guard lk(mu_);
        auto it = sockets_.find(fd);
        return (it != sockets_.end()) ? it->second.sock : kInvalidNativeSocket;
    }

    static std::uint64_t NextTableId() noexcept {
        static std::atomic<std::uint64_t> counter{1};
        return counter.fetch_add(1, std::memory_order_relaxed);
    }

    mutable std::mutex mu_;
    std::mutex shutdown_mu_;
    std::condition_variable shutdown_cv_;
    std::uint64_t table_id_ = NextTableId();
    std::atomic<bool> shutdown_{false};
    int next_fd_ = kMinSocketFd;
    int active_tracy_listen_fd_ = -1;
    std::unordered_map<int, Entry> sockets_;
    ProxyTunnelMap tunnel_map_;
    SafaiaTargetPolicy safaia_policy_{};
    TracySocketPolicy tracy_policy_{};
};

inline std::shared_ptr<SocketTable> GetOrCreateSocketTable(const ThunkTable& thunks) {
    static std::mutex reg_mu;
    static std::unordered_map<const ThunkTable*, std::weak_ptr<SocketTable>> reg;
    std::lock_guard lk(reg_mu);
    for (auto it = reg.begin(); it != reg.end();) {
        if (it->second.expired()) it = reg.erase(it);
        else ++it;
    }
    if (auto it = reg.find(&thunks); it != reg.end()) {
        if (auto existing = it->second.lock()) return existing;
    }
    auto tbl = std::make_shared<SocketTable>();
    reg[&thunks] = tbl;
    return tbl;
}

} // namespace nemc::thunk::bionic::detail
