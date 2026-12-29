// SPDX-License-Identifier: Apache-2.0
// Implements interruptible timeout-honoring select(), poll(), and __FD_*_chk bitmask thunks.
#pragma once

#include "thunk/bionic/bionic_internal.hpp"
#include "thunk/bionic/io/bionic_pipe.hpp"
#include "thunk/bionic/net/bionic_socket_table.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <memory>
#include <thread>
#include <vector>

namespace nemc::thunk::bionic::detail {

inline bool IsThreadStopRequested(const BionicContext& ctx) noexcept {
    if (const auto* sp = ctx.thunks.thread_spawner()) return sp->IsStopRequested();
    return false;
}

inline void RegisterPollAndSelectThunks(const std::shared_ptr<BionicContext>& ctx) {
    auto& t = ctx->thunks;
    auto hub = GetOrCreateFdHub(ctx->thunks);
    auto socks = GetOrCreateSocketTable(ctx->thunks);

    // Real 1024-bit fd_set helpers (Bionic fortify checks).
    (void)t.Register("__FD_SET_chk", "libc.so", [ctx](GuestCpuState& st) {
        const int fd = static_cast<int>(st.x[0]);
        if (fd >= 0 && fd < 1024 && st.x[1] != 0) {
            const GuestAddr word_va = st.x[1] + static_cast<std::uint64_t>(fd / 64) * 8ULL;
            std::uint64_t w = 0;
            if (ctx->arena.ReadBytes(word_va, &w, 8)) {
                w |= (1ULL << (fd % 64));
                (void)ctx->arena.WriteBytes(word_va, &w, 8);
            }
        }
        st.x[0] = 0;
    });
    (void)t.Register("__FD_CLR_chk", "libc.so", [ctx](GuestCpuState& st) {
        const int fd = static_cast<int>(st.x[0]);
        if (fd >= 0 && fd < 1024 && st.x[1] != 0) {
            const GuestAddr word_va = st.x[1] + static_cast<std::uint64_t>(fd / 64) * 8ULL;
            std::uint64_t w = 0;
            if (ctx->arena.ReadBytes(word_va, &w, 8)) {
                w &= ~(1ULL << (fd % 64));
                (void)ctx->arena.WriteBytes(word_va, &w, 8);
            }
        }
        st.x[0] = 0;
    });
    (void)t.Register("__FD_ISSET_chk", "libc.so", [ctx](GuestCpuState& st) {
        const int fd = static_cast<int>(st.x[0]);
        std::uint64_t bit = 0;
        if (fd >= 0 && fd < 1024 && st.x[1] != 0) {
            const GuestAddr word_va = st.x[1] + static_cast<std::uint64_t>(fd / 64) * 8ULL;
            std::uint64_t w = 0;
            if (ctx->arena.ReadBytes(word_va, &w, 8)) bit = (w >> (fd % 64)) & 1ULL;
        }
        st.x[0] = bit;
    });

    (void)t.Register("select", "libc.so", [ctx, hub, socks](GuestCpuState& st) {
        const int nfds = std::clamp<int>(static_cast<int>(st.x[0]), 0, 1024);
        const GuestAddr read_va = st.x[1], write_va = st.x[2], except_va = st.x[3], tv_va = st.x[4];
        std::array<std::uint64_t, 16> rbits{}, wbits{}, ebits{};
        if (read_va != 0 && nfds > 0) (void)ctx->arena.ReadBytes(read_va, rbits.data(), sizeof(rbits));
        if (write_va != 0 && nfds > 0) (void)ctx->arena.ReadBytes(write_va, wbits.data(), sizeof(wbits));
        if (except_va != 0 && nfds > 0) (void)ctx->arena.ReadBytes(except_va, ebits.data(), sizeof(ebits));

        std::int64_t wait_us = 25000;
        bool has_tv = false;
        if (tv_va != 0) {
            std::int64_t tv[2]{};
            if (ctx->arena.ReadBytes(tv_va, tv, sizeof(tv))) {
                has_tv = true;
                wait_us = std::clamp<std::int64_t>(tv[0] * 1000000LL + tv[1], 0, 10000000LL);
            }
        }

        const auto deadline = std::chrono::steady_clock::now() + std::chrono::microseconds(wait_us);
        std::array<std::uint64_t, 16> ready_r{}, ready_w{}, ready_e{};
        int ready_count = 0;

        for (;;) {
            bool any_sock = false;
            for (int fd = 0; fd < nfds; ++fd) {
                const std::size_t w = static_cast<std::size_t>(fd / 64);
                const std::uint64_t bit = 1ULL << (fd % 64);
                const bool want_r = (read_va != 0) && ((rbits[w] & bit) != 0ULL);
                const bool want_w = (write_va != 0) && ((wbits[w] & bit) != 0ULL);
                const bool want_e = (except_va != 0) && ((ebits[w] & bit) != 0ULL);
                if (!want_r && !want_w && !want_e) continue;
                if (socks->Has(fd)) {
                    any_sock = true;
                    const std::int16_t req = static_cast<std::int16_t>((want_r ? 1 : 0) | (want_w ? 4 : 0));
                    const std::int16_t rev = socks->PollStatus(fd, req);
                    if (want_r && (rev & 1) != 0) { ready_r[w] |= bit; ++ready_count; }
                    if (want_w && (rev & 4) != 0) { ready_w[w] |= bit; ++ready_count; }
                    if (want_e && (rev & 8) != 0) { ready_e[w] |= bit; ++ready_count; }
                } else if (want_r && hub->IsPipeReadable(fd)) {
                    ready_r[w] |= bit;
                    ++ready_count;
                }
            }
            if (ready_count > 0 || IsThreadStopRequested(*ctx)) break;
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline) break;
            const auto rem = std::chrono::duration_cast<std::chrono::microseconds>(deadline - now);
            const auto slice = any_sock ? std::chrono::microseconds(2000) : std::chrono::microseconds(25000);
            std::this_thread::sleep_for(std::min<std::chrono::microseconds>(rem, slice));
            if (!has_tv) break;
        }

        const std::array<std::uint64_t, 16> zero{};
        if (read_va != 0) (void)ctx->arena.WriteBytes(read_va, ready_count > 0 ? ready_r.data() : zero.data(), sizeof(zero));
        if (write_va != 0) (void)ctx->arena.WriteBytes(write_va, ready_count > 0 ? ready_w.data() : zero.data(), sizeof(zero));
        if (except_va != 0) (void)ctx->arena.WriteBytes(except_va, ready_count > 0 ? ready_e.data() : zero.data(), sizeof(zero));
        st.x[0] = static_cast<std::uint64_t>(ready_count);
    }, false);

    (void)t.Register("poll", "libc.so", [ctx, hub, socks](GuestCpuState& st) {
        struct GuestPollFd { std::int32_t fd; std::int16_t events; std::int16_t revents; };
        static_assert(sizeof(GuestPollFd) == 8, "pollfd must be 8 bytes");
        const GuestAddr fds_va = st.x[0];
        const std::size_t nfds = std::min<std::size_t>(static_cast<std::size_t>(st.x[1]), 1024ULL);
        const int timeout_ms = static_cast<int>(st.x[2]);
        std::vector<GuestPollFd> fds(nfds);
        if (nfds > 0 && (fds_va == 0 || !ctx->arena.ReadBytes(fds_va, fds.data(), nfds * sizeof(GuestPollFd)))) {
            ctx->SetGuestErrno(st, 14);
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }

        bool has_any_sock = false;
        bool has_non_sock = false;
        std::size_t valid_sock_count = 0;
        for (const auto& p : fds) {
            if (p.fd < 0) continue;
            if (socks->Has(p.fd)) {
                has_any_sock = true;
                ++valid_sock_count;
            } else {
                has_non_sock = true;
            }
        }
        const bool all_valid_are_socks = !has_non_sock && valid_sock_count > 0U;
        const std::int64_t wait_ms = (timeout_ms < 0)
            ? (has_any_sock ? 1000LL : 25LL)
            : std::min<std::int64_t>(timeout_ms, 10000LL);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(wait_ms);
        int ready = 0;

        bool used_blocking_select = false;
        if (all_valid_are_socks && valid_sock_count > 0U && valid_sock_count <= 64U) {
            used_blocking_select = true;
            std::array<int, 64> sfds{};
            std::array<std::int16_t, 64> sev{};
            std::array<std::int16_t, 64> srev{};
            std::array<std::size_t, 64> map_idx{};
            std::size_t n_socks = 0;
            for (std::size_t i = 0; i < nfds; ++i) {
                fds[i].revents = 0;
                if (fds[i].fd >= 0) {
                    sfds[n_socks] = fds[i].fd;
                    sev[n_socks] = fds[i].events;
                    map_idx[n_socks] = i;
                    ++n_socks;
                }
            }
            for (;;) {
                std::uint32_t slice_ms = 0U;
                if (timeout_ms != 0) {
                    const auto now = std::chrono::steady_clock::now();
                    if (now < deadline) {
                        const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
                        slice_ms = static_cast<std::uint32_t>(std::clamp<std::int64_t>(rem, 1LL, 50LL));
                    }
                }
                ready = socks->PollSocketsBlocking(sfds.data(), sev.data(), srev.data(), n_socks, slice_ms);
                if (ready < 0) {
                    ready = 0;
                    used_blocking_select = false;
                    break;
                }
                if (ready > 0) {
                    for (std::size_t k = 0; k < n_socks; ++k) fds[map_idx[k]].revents = srev[k];
                    break;
                }
                if (timeout_ms == 0 || IsThreadStopRequested(*ctx) || socks->IsShutdownRequested()) break;
                if (std::chrono::steady_clock::now() >= deadline) break;
            }
        }
        if (!used_blocking_select) {
            for (;;) {
                bool any_sock = false;
                for (auto& p : fds) {
                    p.revents = 0;
                    if (socks->Has(p.fd)) {
                        any_sock = true;
                        p.revents = socks->PollStatus(p.fd, p.events);
                        if (p.revents != 0) ++ready;
                    } else if ((p.events & 1) != 0 && hub->IsPipeReadable(p.fd)) {
                        p.revents = 1; // POLLIN
                        ++ready;
                    }
                }
                if (ready > 0 || timeout_ms == 0 || IsThreadStopRequested(*ctx)) break;
                const auto now = std::chrono::steady_clock::now();
                if (now >= deadline) break;
                const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
                const auto slice = any_sock ? std::chrono::milliseconds(2) : std::chrono::milliseconds(25);
                std::this_thread::sleep_for(std::min<std::chrono::milliseconds>(rem, slice));
            }
        }

        if (nfds > 0) (void)ctx->arena.WriteBytes(fds_va, fds.data(), nfds * sizeof(GuestPollFd));
        st.x[0] = static_cast<std::uint64_t>(ready);
    }, false);
}

} // namespace nemc::thunk::bionic::detail
