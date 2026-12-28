// SPDX-License-Identifier: Apache-2.0
// Implements ARM64 Linux scatter/gather sendmsg() and recvmsg() thunks over SocketTable.
#pragma once

#include "thunk/bionic/bionic_internal.hpp"
#include "thunk/bionic/net/bionic_socket_table.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <vector>

namespace nemc::thunk::bionic::detail {

struct GuestIovecArm64 {
    GuestAddr iov_base = 0;
    std::uint64_t iov_len = 0;
};
static_assert(sizeof(GuestIovecArm64) == 16, "ARM64 struct iovec must be 16 bytes");

struct GuestMsgHdrArm64 {
    GuestAddr msg_name = 0;
    std::uint32_t msg_namelen = 0;
    std::uint32_t pad0 = 0;
    GuestAddr msg_iov = 0;
    std::uint64_t msg_iovlen = 0;
    GuestAddr msg_control = 0;
    std::uint64_t msg_controllen = 0;
    std::int32_t msg_flags = 0;
    std::uint32_t pad1 = 0;
};
static_assert(sizeof(GuestMsgHdrArm64) == 56, "ARM64 struct msghdr must be 56 bytes");

inline void RegisterBionicNetMsgThunks(const std::shared_ptr<BionicContext>& ctx,
                                       const std::shared_ptr<SocketTable>& socks) {
    auto& t = ctx->thunks;
    constexpr std::size_t kMaxMsgBytes = 4ULL * 1024 * 1024;
    constexpr std::size_t kMaxIovCount = 1024U;

    (void)t.Register("send", "libc.so", [ctx, socks](GuestCpuState& st) {
        const int fd = static_cast<int>(st.x[0]);
        const std::size_t len = static_cast<std::size_t>(st.x[2]);
        if (!socks->Has(fd) || (len > 0 && !ctx->arena.Contains(st.x[1], len))) {
            ctx->SetGuestErrno(st, socks->Has(fd) ? 14 : 9);
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        int err = 5;
        const auto put = socks->Send(fd, ctx->arena.HostPtr(st.x[1]), len, err, static_cast<int>(st.x[3]));
        if (put < 0) { ctx->SetGuestErrno(st, err); st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        st.x[0] = static_cast<std::uint64_t>(put);
    }, false);

    (void)t.Register("recv", "libc.so", [ctx, socks](GuestCpuState& st) {
        const int fd = static_cast<int>(st.x[0]);
        const std::size_t len = static_cast<std::size_t>(st.x[2]);
        if (!socks->Has(fd) || (len > 0 && !ctx->arena.IsWritable(st.x[1], len))) {
            ctx->SetGuestErrno(st, socks->Has(fd) ? 14 : 9);
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        int err = 5;
        const auto got = socks->Recv(fd, ctx->arena.HostPtr(st.x[1]), len, err, static_cast<int>(st.x[3]));
        if (got < 0) { ctx->SetGuestErrno(st, err); st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        st.x[0] = static_cast<std::uint64_t>(got);
    }, false);

    (void)t.Register("sendto", "libc.so", [ctx, socks](GuestCpuState& st) {
        const int fd = static_cast<int>(st.x[0]);
        const std::size_t len = static_cast<std::size_t>(st.x[2]);
        const int flags = static_cast<int>(st.x[3]);
        const GuestAddr dest_va = st.x[4];
        const std::size_t addrlen = static_cast<std::size_t>(static_cast<std::uint32_t>(st.x[5]));
        if (!socks->Has(fd) || (len > 0 && !ctx->arena.Contains(st.x[1], len))) {
            ctx->SetGuestErrno(st, socks->Has(fd) ? 14 : 9);
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        std::uint8_t sa[128]{};
        const std::uint8_t* sa_ptr = nullptr;
        if (dest_va != 0 && addrlen > 0) {
            if (addrlen > sizeof(sa) || !ctx->arena.Contains(dest_va, addrlen)) {
                ctx->SetGuestErrno(st, 14);
                st.x[0] = static_cast<std::uint64_t>(-1LL);
                return;
            }
            (void)ctx->arena.ReadBytes(dest_va, sa, addrlen);
            sa_ptr = sa;
        }
        const LaunchMode mode = ctx->SnapshotNetMode();
        int err = 5;
        const auto put = socks->SendTo(fd, mode, ctx->SnapshotMockProxyConfig(),
                                       ctx->arena.HostPtr(st.x[1]), len, flags, sa_ptr, addrlen, err);
        if (put < 0) {
            if (err == 13 && mode != LaunchMode::Direct) {
                socks->BackoffFailClosedRetry(ctx->thunks.thread_spawner());
            }
            ctx->SetGuestErrno(st, err);
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        st.x[0] = static_cast<std::uint64_t>(put);
    }, false);

    (void)t.Register("recvfrom", "libc.so", [ctx, socks](GuestCpuState& st) {
        const int fd = static_cast<int>(st.x[0]);
        const std::size_t len = static_cast<std::size_t>(st.x[2]);
        const int flags = static_cast<int>(st.x[3]);
        const GuestAddr src_va = st.x[4];
        const GuestAddr len_va = st.x[5];
        if (!socks->Has(fd) || (len > 0 && !ctx->arena.IsWritable(st.x[1], len))) {
            ctx->SetGuestErrno(st, socks->Has(fd) ? 14 : 9);
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        std::uint32_t cap = 0;
        std::uint8_t sa[128]{};
        std::size_t io_len = 0;
        const bool want_sa = (src_va != 0);
        if (want_sa) {
            if (len_va == 0 || !ctx->arena.IsWritable(len_va, 4)) {
                ctx->SetGuestErrno(st, 14);
                st.x[0] = static_cast<std::uint64_t>(-1LL);
                return;
            }
            (void)ctx->arena.ReadBytes(len_va, &cap, 4);
            io_len = std::min<std::size_t>(cap, sizeof(sa));
            if (io_len > 0 && !ctx->arena.IsWritable(src_va, io_len)) {
                ctx->SetGuestErrno(st, 14);
                st.x[0] = static_cast<std::uint64_t>(-1LL);
                return;
            }
        }
        int err = 5;
        const auto got = socks->RecvFrom(fd, ctx->arena.HostPtr(st.x[1]), len, err, flags,
                                         want_sa ? sa : nullptr, want_sa ? &io_len : nullptr);
        if (got < 0) { ctx->SetGuestErrno(st, err); st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        if (want_sa) {
            const std::size_t wr = std::min<std::size_t>(cap, io_len);
            if (wr > 0) (void)ctx->WriteGuestBytes(src_va, sa, wr);
            const std::uint32_t out_sz = static_cast<std::uint32_t>(io_len);
            (void)ctx->WriteGuestBytes(len_va, &out_sz, 4);
        }
        st.x[0] = static_cast<std::uint64_t>(got);
    }, false);

    (void)t.Register("sendmsg", "libc.so", [ctx, socks](GuestCpuState& st) {
        const int fd = static_cast<int>(st.x[0]);
        const GuestAddr msg_va = st.x[1];
        const int flags = static_cast<int>(st.x[2]);
        if (!socks->Has(fd)) { ctx->SetGuestErrno(st, 9); st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        GuestMsgHdrArm64 hdr{};
        if (msg_va == 0 || !ctx->arena.ReadBytes(msg_va, &hdr, sizeof(hdr))) {
            ctx->SetGuestErrno(st, 14);
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        const std::size_t iov_n = std::min<std::size_t>(static_cast<std::size_t>(hdr.msg_iovlen), kMaxIovCount);
        if (iov_n == 0) { st.x[0] = 0; return; }
        if (hdr.msg_iov == 0 || !ctx->arena.Contains(hdr.msg_iov, iov_n * sizeof(GuestIovecArm64))) {
            ctx->SetGuestErrno(st, 14);
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        std::vector<GuestIovecArm64> iovs(iov_n);
        (void)ctx->arena.ReadBytes(hdr.msg_iov, iovs.data(), iov_n * sizeof(GuestIovecArm64));

        std::uint8_t dest_sa[128]{};
        const std::uint8_t* dest_ptr = nullptr;
        std::size_t dest_len = 0;
        if (hdr.msg_name != 0 && hdr.msg_namelen > 0) {
            dest_len = static_cast<std::size_t>(hdr.msg_namelen);
            if (dest_len > sizeof(dest_sa) || !ctx->arena.Contains(hdr.msg_name, dest_len)) {
                ctx->SetGuestErrno(st, 14);
                st.x[0] = static_cast<std::uint64_t>(-1LL);
                return;
            }
            (void)ctx->arena.ReadBytes(hdr.msg_name, dest_sa, dest_len);
            dest_ptr = dest_sa;
        }
        const LaunchMode mode = ctx->SnapshotNetMode();
        const MockProxyConfig cfg = ctx->SnapshotMockProxyConfig();

        int err = 5;
        if (iov_n == 1U) {
            const std::size_t len = std::min<std::size_t>(static_cast<std::size_t>(iovs[0].iov_len), kMaxMsgBytes);
            if (len == 0) { st.x[0] = 0; return; }
            if (!ctx->arena.Contains(iovs[0].iov_base, len)) {
                ctx->SetGuestErrno(st, 14);
                st.x[0] = static_cast<std::uint64_t>(-1LL);
                return;
            }
            const auto put = socks->SendTo(fd, mode, cfg, ctx->arena.HostPtr(iovs[0].iov_base), len,
                                           flags, dest_ptr, dest_len, err);
            if (put < 0) {
                if (err == 13 && mode != LaunchMode::Direct) {
                    socks->BackoffFailClosedRetry(ctx->thunks.thread_spawner());
                }
                ctx->SetGuestErrno(st, err);
                st.x[0] = static_cast<std::uint64_t>(-1LL);
                return;
            }
            st.x[0] = static_cast<std::uint64_t>(put);
            return;
        }

        std::vector<std::uint8_t> flat;
        for (const auto& iv : iovs) {
            if (iv.iov_len == 0) continue;
            const std::size_t rem = (flat.size() < kMaxMsgBytes) ? (kMaxMsgBytes - flat.size()) : 0U;
            const std::size_t take = std::min<std::size_t>(static_cast<std::size_t>(iv.iov_len), rem);
            if (take == 0) break;
            if (!ctx->arena.Contains(iv.iov_base, take)) {
                ctx->SetGuestErrno(st, 14);
                st.x[0] = static_cast<std::uint64_t>(-1LL);
                return;
            }
            const std::size_t prev = flat.size();
            flat.resize(prev + take);
            std::memcpy(flat.data() + prev, ctx->arena.HostPtr(iv.iov_base), take);
        }
        if (flat.empty()) { st.x[0] = 0; return; }
        const auto put = socks->SendTo(fd, mode, cfg, flat.data(), flat.size(), flags, dest_ptr, dest_len, err);
        if (put < 0) {
            if (err == 13 && mode != LaunchMode::Direct) {
                socks->BackoffFailClosedRetry(ctx->thunks.thread_spawner());
            }
            ctx->SetGuestErrno(st, err);
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        st.x[0] = static_cast<std::uint64_t>(put);
    }, false);

    (void)t.Register("recvmsg", "libc.so", [ctx, socks](GuestCpuState& st) {
        const int fd = static_cast<int>(st.x[0]);
        const GuestAddr msg_va = st.x[1];
        const int flags = static_cast<int>(st.x[2]);
        if (!socks->Has(fd)) { ctx->SetGuestErrno(st, 9); st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        GuestMsgHdrArm64 hdr{};
        if (msg_va == 0 || !ctx->arena.ReadBytes(msg_va, &hdr, sizeof(hdr))) {
            ctx->SetGuestErrno(st, 14);
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        const std::size_t iov_n = std::min<std::size_t>(static_cast<std::size_t>(hdr.msg_iovlen), kMaxIovCount);
        if (iov_n == 0) { st.x[0] = 0; return; }
        if (hdr.msg_iov == 0 || !ctx->arena.Contains(hdr.msg_iov, iov_n * sizeof(GuestIovecArm64))) {
            ctx->SetGuestErrno(st, 14);
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        std::vector<GuestIovecArm64> iovs(iov_n);
        (void)ctx->arena.ReadBytes(hdr.msg_iov, iovs.data(), iov_n * sizeof(GuestIovecArm64));

        int err = 5;
        std::int64_t got = 0;
        if (iov_n == 1U) {
            const std::size_t cap = std::min<std::size_t>(static_cast<std::size_t>(iovs[0].iov_len), kMaxMsgBytes);
            if (cap > 0 && !ctx->arena.IsWritable(iovs[0].iov_base, cap)) {
                ctx->SetGuestErrno(st, 14);
                st.x[0] = static_cast<std::uint64_t>(-1LL);
                return;
            }
            if (cap > 0) got = socks->Recv(fd, ctx->arena.HostPtr(iovs[0].iov_base), cap, err, flags);
        } else {
            std::size_t total_cap = 0;
            for (const auto& iv : iovs) {
                if (iv.iov_len == 0) continue;
                const std::size_t rem = (total_cap < kMaxMsgBytes) ? (kMaxMsgBytes - total_cap) : 0U;
                const std::size_t take = std::min<std::size_t>(static_cast<std::size_t>(iv.iov_len), rem);
                if (take > 0 && !ctx->arena.IsWritable(iv.iov_base, take)) {
                    ctx->SetGuestErrno(st, 14);
                    st.x[0] = static_cast<std::uint64_t>(-1LL);
                    return;
                }
                total_cap += take;
                if (total_cap >= kMaxMsgBytes) break;
            }
            if (total_cap > 0) {
                std::vector<std::uint8_t> flat(total_cap);
                got = socks->Recv(fd, flat.data(), flat.size(), err, flags);
                if (got > 0) {
                    std::size_t off = 0;
                    const std::size_t n = static_cast<std::size_t>(got);
                    for (const auto& iv : iovs) {
                        if (off >= n) break;
                        const std::size_t step = std::min<std::size_t>(static_cast<std::size_t>(iv.iov_len), n - off);
                        if (step > 0) {
                            std::memcpy(ctx->arena.HostPtr(iv.iov_base), flat.data() + off, step);
                            off += step;
                        }
                    }
                }
            }
        }
        if (got < 0) { ctx->SetGuestErrno(st, err); st.x[0] = static_cast<std::uint64_t>(-1LL); return; }

        if (hdr.msg_name != 0 && hdr.msg_namelen > 0) {
            std::uint8_t peer_sa[128]{};
            std::size_t peer_len = std::min<std::size_t>(hdr.msg_namelen, sizeof(peer_sa));
            int nerr = 0;
            if (socks->GetName(fd, true, peer_sa, peer_len, nerr) == 0) {
                const std::size_t wr = std::min<std::size_t>(hdr.msg_namelen, peer_len);
                if (wr > 0) (void)ctx->WriteGuestBytes(hdr.msg_name, peer_sa, wr);
                hdr.msg_namelen = static_cast<std::uint32_t>(peer_len);
            }
        }
        hdr.msg_controllen = 0;
        hdr.msg_flags = 0;
        (void)ctx->WriteGuestBytes(msg_va, &hdr, sizeof(hdr));
        st.x[0] = static_cast<std::uint64_t>(got);
    }, false);
}

} // namespace nemc::thunk::bionic::detail
