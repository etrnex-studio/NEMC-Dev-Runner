// SPDX-License-Identifier: Apache-2.0
// RAII tracker for writable MAP_SHARED file mappings that flushes dirty pages on msync/munmap/teardown.
#pragma once

#include "nemc/mem/fastmem_arena.hpp"
#include "thunk/bionic/io/bionic_pipe.hpp"

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <limits>
#include <memory>
#include <mutex>
#include <vector>

#ifdef _WIN32
#include <io.h>
#else
#include <unistd.h>
#endif

namespace nemc::thunk::bionic::detail {

struct SharedFileMap {
    GuestAddr base = 0;
    std::uint64_t req_len = 0;
    int fd = -1;
    std::int64_t file_off = 0;
    std::filesystem::path host_path;
};

class SharedMapRegistry {
public:
    SharedMapRegistry(mem::FastmemArena& arena, std::shared_ptr<FdHub> hub)
        : arena_(arena), hub_(std::move(hub)) {}

    ~SharedMapRegistry() {
        FlushAll();
    }

    void Track(GuestAddr base, std::uint64_t req_len, int fd, std::int64_t file_off) {
        if (hub_ && hub_->fs().IsReadOnlyFd(fd)) return;
        std::filesystem::path host_p;
        if (hub_) (void)hub_->fs().StatFd(fd, host_p);
        std::lock_guard lk(mu_);
        maps_.push_back(SharedFileMap{base, req_len, fd, file_off, std::move(host_p)});
    }

    void FlushRange(GuestAddr addr, std::uint64_t len, bool erase) {
        std::lock_guard lk(mu_);
        const GuestAddr req_end = (len > std::numeric_limits<GuestAddr>::max() - addr)
            ? std::numeric_limits<GuestAddr>::max()
            : (addr + len);
        for (auto it = maps_.begin(); it != maps_.end();) {
            const GuestAddr map_end = (it->req_len > std::numeric_limits<GuestAddr>::max() - it->base)
                ? std::numeric_limits<GuestAddr>::max()
                : (it->base + it->req_len);
            const bool match = (len == 0)
                ? (addr == it->base)
                : (addr < map_end && req_end > it->base);
            if (!match) { ++it; continue; }
            FlushOneLocked(*it);
            it = erase ? maps_.erase(it) : std::next(it);
        }
    }

    void FlushAll() {
        std::lock_guard lk(mu_);
        for (const auto& m : maps_) FlushOneLocked(m);
    }

private:
    void FlushOneLocked(const SharedFileMap& m) const noexcept {
        if (m.req_len == 0 || !arena_.Contains(m.base, m.req_len)) return;
        const std::uint8_t* src = arena_.HostPtr(m.base);
        if (!src) return;
        if (hub_ && hub_->fs().Has(m.fd)) {
            (void)hub_->fs().Write(m.fd, src, static_cast<std::size_t>(m.req_len), m.file_off);
            (void)hub_->fs().Sync(m.fd);
            return;
        }
        // POSIX allows closing fd while a MAP_SHARED mapping remains active; flush by saved host path.
        if (m.host_path.empty()) return;
        std::FILE* fp = SandboxFs::OpenHostFile(m.host_path, "r+b");
        if (!fp) return;
        if (SandboxFs::Seek64(fp, m.file_off, SEEK_SET)) {
            (void)std::fwrite(src, 1, static_cast<std::size_t>(m.req_len), fp);
            std::fflush(fp);
#ifdef _WIN32
            const int os_fd = ::_fileno(fp);
            if (os_fd >= 0) (void)::_commit(os_fd);
#else
            const int os_fd = ::fileno(fp);
            if (os_fd >= 0) (void)::fsync(os_fd);
#endif
        }
        std::fclose(fp);
    }

    mem::FastmemArena& arena_;
    std::shared_ptr<FdHub> hub_;
    mutable std::mutex mu_;
    std::vector<SharedFileMap> maps_;
};

} // namespace nemc::thunk::bionic::detail
