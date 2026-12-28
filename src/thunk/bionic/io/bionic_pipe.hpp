// SPDX-License-Identifier: Apache-2.0
// Thread-safe in-process POSIX pipe hub (shared with ALooper) composing SandboxFs.
#pragma once

#include "nemc/thunk/thunk_table.hpp"
#include "thunk/bionic/io/fs/bionic_sandbox_fs.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace nemc::thunk::bionic::detail {

struct PipeChannel {
    std::mutex mu;
    std::condition_variable cv;
    std::deque<std::uint8_t> buf;
    bool read_closed = false;
    bool write_closed = false;
    bool nonblocking_read = false;
    bool nonblocking_write = false;
};

struct PipeEndpoint {
    std::shared_ptr<PipeChannel> channel;
    bool is_write = false;
};

class FdHub {
public:
    void SetSandboxRoot(const std::filesystem::path& root) { fs_.SetRoot(root); }
    void SetVirtualMounts(std::vector<VirtualDirMount> mounts) { fs_.SetVirtualMounts(std::move(mounts)); }
    SandboxFs& fs() noexcept { return fs_; }
    const SandboxFs& fs() const noexcept { return fs_; }

    static constexpr int kPipeFdMin = 2000;
    static constexpr int kPipeFdMax = 2999; // Bounded strictly below EpollHub [3000..3999].

    bool CreatePipe(int& out_read_fd, int& out_write_fd) {
        auto ch = std::make_shared<PipeChannel>();
        std::lock_guard lk(mu_);
        const int rfd = AllocPipeFdLocked();
        if (rfd < 0) return false;
        const int wfd = AllocPipeFdLocked();
        if (wfd < 0) {
            free_pipe_fds_.push_back(rfd);
            return false;
        }
        out_read_fd = rfd;
        out_write_fd = wfd;
        pipes_[out_read_fd] = PipeEndpoint{ch, false};
        pipes_[out_write_fd] = PipeEndpoint{ch, true};
        return true;
    }

    bool IsPipeFd(int fd) const {
        if (fd < kPipeFdMin || fd > kPipeFdMax) return false;
        std::lock_guard lk(mu_);
        return pipes_.contains(fd);
    }

    bool IsPipeReadable(int fd) const {
        if (fd < kPipeFdMin || fd > kPipeFdMax) return false;
        std::shared_ptr<PipeChannel> ch;
        {
            std::lock_guard lk(mu_);
            auto it = pipes_.find(fd);
            if (it == pipes_.end() || it->second.is_write) return false;
            ch = it->second.channel;
        }
        std::lock_guard clk(ch->mu);
        return !ch->buf.empty() || ch->write_closed;
    }

    void SetPipeNonBlocking(int fd, bool nonblocking) {
        if (fd < kPipeFdMin || fd > kPipeFdMax) return;
        std::shared_ptr<PipeChannel> ch;
        bool is_write = false;
        {
            std::lock_guard lk(mu_);
            auto it = pipes_.find(fd);
            if (it == pipes_.end()) return;
            ch = it->second.channel;
            is_write = it->second.is_write;
        }
        std::lock_guard clk(ch->mu);
        if (is_write) ch->nonblocking_write = nonblocking;
        else ch->nonblocking_read = nonblocking;
    }

    std::int64_t ReadPipe(int fd, std::uint8_t* dst, std::size_t count, int& out_errno) {
        if (fd < kPipeFdMin || fd > kPipeFdMax) { out_errno = 9; return -1; }
        std::shared_ptr<PipeChannel> ch;
        {
            std::lock_guard lk(mu_);
            auto it = pipes_.find(fd);
            if (it == pipes_.end() || it->second.is_write) { out_errno = 9; return -1; }
            ch = it->second.channel;
        }
        if (count == 0) return 0;
        std::unique_lock clk(ch->mu);
        while (ch->buf.empty() && !ch->write_closed) {
            if (ch->nonblocking_read) { out_errno = 11; return -1; }
            if (shutdown_requested_.load(std::memory_order_acquire)) { out_errno = 4; return -1; }
            (void)ch->cv.wait_for(clk, std::chrono::milliseconds(50), [&] {
                return !ch->buf.empty() || ch->write_closed ||
                       shutdown_requested_.load(std::memory_order_acquire);
            });
        }
        if (ch->buf.empty()) return 0;
        const std::size_t n = std::min(count, ch->buf.size());
        for (std::size_t i = 0; i < n; ++i) { dst[i] = ch->buf.front(); ch->buf.pop_front(); }
        return static_cast<std::int64_t>(n);
    }

    std::int64_t WritePipe(int fd, const std::uint8_t* src, std::size_t count, int& out_errno) {
        if (fd < kPipeFdMin || fd > kPipeFdMax) { out_errno = 9; return -1; }
        std::shared_ptr<PipeChannel> ch;
        {
            std::lock_guard lk(mu_);
            auto it = pipes_.find(fd);
            if (it == pipes_.end() || !it->second.is_write) { out_errno = 9; return -1; }
            ch = it->second.channel;
        }
        if (count == 0) return 0;
        {
            std::lock_guard clk(ch->mu);
            if (ch->read_closed) { out_errno = 32; return -1; }
            ch->buf.insert(ch->buf.end(), src, src + count);
        }
        ch->cv.notify_all();
        NotifyWaiters();
        return static_cast<std::int64_t>(count);
    }

    bool ClosePipe(int fd) {
        if (fd < kPipeFdMin || fd > kPipeFdMax) return false;
        std::shared_ptr<PipeChannel> ch;
        bool is_write = false;
        {
            std::lock_guard lk(mu_);
            auto it = pipes_.find(fd);
            if (it == pipes_.end()) return false;
            ch = it->second.channel;
            is_write = it->second.is_write;
            pipes_.erase(it);
            if (fd >= kPipeFdMin && fd <= kPipeFdMax) free_pipe_fds_.push_back(fd);
        }
        {
            std::lock_guard clk(ch->mu);
            if (is_write) ch->write_closed = true;
            else ch->read_closed = true;
        }
        ch->cv.notify_all();
        NotifyWaiters();
        return true;
    }

    std::uint64_t AddWaiter(std::function<void()> wake_fn) {
        std::lock_guard lk(mu_);
        const std::uint64_t id = next_waiter_id_++;
        waiters_[id] = std::move(wake_fn);
        return id;
    }

    void RemoveWaiter(std::uint64_t id) { std::lock_guard lk(mu_); waiters_.erase(id); }

    void NotifyWaiters() {
        std::vector<std::function<void()>> cbs;
        {
            std::lock_guard lk(mu_);
            cbs.reserve(waiters_.size());
            for (const auto& [id, cb] : waiters_) cbs.push_back(cb);
        }
        for (const auto& cb : cbs) if (cb) cb();
    }

    void RequestShutdown() {
        std::vector<std::shared_ptr<PipeChannel>> channels;
        {
            std::lock_guard lk(mu_);
            shutdown_requested_.store(true, std::memory_order_release);
            for (const auto& [fd, ep] : pipes_) channels.push_back(ep.channel);
        }
        for (const auto& ch : channels) ch->cv.notify_all();
        NotifyWaiters();
    }

private:
    int AllocPipeFdLocked() noexcept {
        while (!free_pipe_fds_.empty()) {
            const int fd = free_pipe_fds_.back();
            free_pipe_fds_.pop_back();
            if (fd >= kPipeFdMin && fd <= kPipeFdMax && !pipes_.contains(fd)) return fd;
        }
        while (next_pipe_fd_ <= kPipeFdMax) {
            const int fd = next_pipe_fd_++;
            if (!pipes_.contains(fd)) return fd;
        }
        return -1;
    }

    mutable std::mutex mu_;
    std::atomic<bool> shutdown_requested_{false};
    int next_pipe_fd_ = kPipeFdMin;
    std::vector<int> free_pipe_fds_;
    std::uint64_t next_waiter_id_ = 1;
    std::unordered_map<int, PipeEndpoint> pipes_;
    std::unordered_map<std::uint64_t, std::function<void()>> waiters_;
    SandboxFs fs_;
};

inline std::shared_ptr<FdHub> GetOrCreateFdHub(const ThunkTable& thunks) {
    static std::mutex reg_mu;
    static std::unordered_map<const ThunkTable*, std::weak_ptr<FdHub>> reg;
    std::lock_guard lk(reg_mu);
    for (auto it = reg.begin(); it != reg.end();) {
        if (it->second.expired()) it = reg.erase(it);
        else ++it;
    }
    if (auto it = reg.find(&thunks); it != reg.end()) {
        if (auto existing = it->second.lock()) return existing;
    }
    auto hub = std::make_shared<FdHub>();
    reg[&thunks] = hub;
    return hub;
}

} // namespace nemc::thunk::bionic::detail
