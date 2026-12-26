// SPDX-License-Identifier: Apache-2.0
// Registers Bionic IP string conversion helpers (inet_pton/ntop/addr) and Direct-mode OS DNS.
#pragma once

#include "thunk/bionic/bionic_internal.hpp"
#include "thunk/bionic/net/bionic_proxy_tunnel.hpp"
#include "thunk/bionic/net/bionic_socket_platform.hpp"

#include <array>
#include <atomic>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#ifndef _WIN32
#include <netdb.h>
#endif

namespace nemc::thunk::bionic::detail {

// ARM64 Linux Bionic struct addrinfo (48 bytes) + sockaddr_in (16B) / sockaddr_in6 (28B) layout.
struct GuestAddrInfoArm64 {
    std::int32_t ai_flags = 0;
    std::int32_t ai_family = 2;     // AF_INET
    std::int32_t ai_socktype = 1;   // SOCK_STREAM
    std::int32_t ai_protocol = 6;   // IPPROTO_TCP
    std::uint32_t ai_addrlen = 16;
    std::uint32_t pad = 0;
    GuestAddr ai_canonname = 0;
    GuestAddr ai_addr = 0;
    GuestAddr ai_next = 0;
};
static_assert(sizeof(GuestAddrInfoArm64) == 48, "ARM64 Linux struct addrinfo must be 48 bytes");

inline std::int64_t WriteSingleGuestAddrInfo(BionicContext& ctx,
                                             int linux_af,
                                             int socktype,
                                             int protocol,
                                             const std::uint8_t* ip,
                                             std::uint16_t port,
                                             GuestAddr out_res_va) {
    const GuestAddr mem = ctx.GuestMalloc(sizeof(GuestAddrInfoArm64) + 32U);
    if (mem == 0) return -10LL; // EAI_MEMORY
    const GuestAddr sa_va = mem + sizeof(GuestAddrInfoArm64);
    std::uint8_t sa[32]{};
    GuestAddrInfoArm64 ai{};
    ai.ai_family = (linux_af == 10) ? 10 : 2;
    ai.ai_socktype = (socktype == 2) ? 2 : 1;
    ai.ai_protocol = (protocol == 17 || ai.ai_socktype == 2) ? 17 : 6;
    ai.ai_addrlen = (linux_af == 10) ? 28U : 16U;
    ai.ai_addr = sa_va;
    const std::uint16_t af = static_cast<std::uint16_t>(ai.ai_family);
    std::memcpy(sa + 0, &af, 2);
    sa[2] = static_cast<std::uint8_t>((port >> 8) & 0xFFU);
    sa[3] = static_cast<std::uint8_t>(port & 0xFFU);
    if (linux_af == 10) std::memcpy(sa + 8, ip, 16);
    else std::memcpy(sa + 4, ip, 4);
    (void)ctx.WriteGuestBytes(mem, &ai, sizeof(ai));
    (void)ctx.WriteGuestBytes(sa_va, sa, sizeof(sa));
    (void)ctx.WriteGuestBytes(out_res_va, &mem, sizeof(mem));
    return 0LL;
}

inline const char* LookupGaiErrorMessage(int errcode) noexcept {
    switch (errcode) {
        case 0: return "Success";
        case -1: case 3: return "Bad value for ai_flags";
        case -2: case 8: return "Name or service not known";
        case -3: case 2: return "Temporary failure in name resolution";
        case -4: case 4: return "Non-recoverable failure in name resolution";
        case -6: case 5: return "ai_family not supported";
        case -7: case 10: return "ai_socktype not supported";
        case -8: case 9: return "Servname not supported for ai_socktype";
        case -10: case 6: return "Memory allocation failure";
        case -11: case 11: return "System error";
        case -12: case 14: return "Argument buffer overflow";
        default: return "Unknown getaddrinfo error";
    }
}

inline std::int64_t ResolveDirectOsAddrInfo(BionicContext& ctx,
                                            const std::string& node,
                                            const std::string& service,
                                            GuestAddr hints_va,
                                            GuestAddr out_res_va) {
    EnsureSocketRuntimeReady();
    addrinfo host_hints{};
    int hint_family = 0, hint_socktype = 1, hint_protocol = 6;
    if (hints_va != 0 && ctx.arena.Contains(hints_va, 16)) {
        std::int32_t h[4]{};
        (void)ctx.arena.ReadBytes(hints_va, h, sizeof(h));
        if ((h[0] & 0x1) != 0) host_hints.ai_flags |= AI_PASSIVE;
        if ((h[0] & 0x4) != 0) host_hints.ai_flags |= AI_NUMERICHOST;
        hint_family = h[1];
        if (h[1] == 2) host_hints.ai_family = AF_INET;
        else if (h[1] == 10) host_hints.ai_family = AF_INET6;
        else host_hints.ai_family = AF_UNSPEC;
        if (h[2] == 1) { host_hints.ai_socktype = SOCK_STREAM; hint_socktype = 1; }
        else if (h[2] == 2) { host_hints.ai_socktype = SOCK_DGRAM; hint_socktype = 2; }
        if (h[3] == 6) { host_hints.ai_protocol = IPPROTO_TCP; hint_protocol = 6; }
        else if (h[3] == 17) { host_hints.ai_protocol = IPPROTO_UDP; hint_protocol = 17; }
    }
    if (IsGuestRunnerHostname(node)) {
        const std::uint16_t port = ParsePortNumber(service, 0U);
        if (hint_family == 10) {
            static constexpr std::uint8_t kLo6[16]{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
            return WriteSingleGuestAddrInfo(ctx, 10, hint_socktype, hint_protocol, kLo6, port, out_res_va);
        }
        static constexpr std::uint8_t kLo4[4]{127, 0, 0, 1};
        return WriteSingleGuestAddrInfo(ctx, 2, hint_socktype, hint_protocol, kLo4, port, out_res_va);
    }
    addrinfo* raw_res = nullptr;
    const int rc = ::getaddrinfo(node.empty() ? nullptr : node.c_str(),
                                 service.empty() ? nullptr : service.c_str(),
                                 hints_va != 0 ? &host_hints : nullptr,
                                 &raw_res);
    if (rc != 0 || !raw_res) return -2LL; // EAI_NONAME

    struct PackedNode {
        GuestAddrInfoArm64 ai{};
        std::uint8_t sa[32]{};
    };
    std::vector<PackedNode> nodes;
    for (addrinfo* p = raw_res; p != nullptr && nodes.size() < 16U; p = p->ai_next) {
        if (p->ai_family != AF_INET && p->ai_family != AF_INET6) continue;
        PackedNode n{};
        n.ai.ai_socktype = (p->ai_socktype == SOCK_DGRAM) ? 2 : 1;
        n.ai.ai_protocol = (p->ai_protocol == IPPROTO_UDP) ? 17 : 6;
        if (p->ai_family == AF_INET && p->ai_addrlen >= sizeof(sockaddr_in)) {
            const auto* s4 = reinterpret_cast<const sockaddr_in*>(p->ai_addr);
            n.ai.ai_family = 2;
            n.ai.ai_addrlen = 16;
            const std::uint16_t af = 2;
            std::memcpy(n.sa + 0, &af, 2);
            std::memcpy(n.sa + 2, &s4->sin_port, 2);
            std::memcpy(n.sa + 4, &s4->sin_addr, 4);
        } else if (p->ai_family == AF_INET6 && p->ai_addrlen >= sizeof(sockaddr_in6)) {
            const auto* s6 = reinterpret_cast<const sockaddr_in6*>(p->ai_addr);
            n.ai.ai_family = 10;
            n.ai.ai_addrlen = 28;
            const std::uint16_t af = 10;
            std::memcpy(n.sa + 0, &af, 2);
            std::memcpy(n.sa + 2, &s6->sin6_port, 2);
            std::memcpy(n.sa + 4, &s6->sin6_flowinfo, 4);
            std::memcpy(n.sa + 8, &s6->sin6_addr, 16);
            std::memcpy(n.sa + 24, &s6->sin6_scope_id, 4);
        } else {
            continue;
        }
        nodes.push_back(n);
    }
    ::freeaddrinfo(raw_res);
    if (nodes.empty()) return -2LL;

    constexpr std::size_t kStride = sizeof(GuestAddrInfoArm64) + 32U;
    const GuestAddr block = ctx.GuestMalloc(nodes.size() * kStride);
    if (block == 0) return -10LL; // EAI_MEMORY
    for (std::size_t i = 0; i < nodes.size(); ++i) {
        const GuestAddr node_va = block + static_cast<GuestAddr>(i * kStride);
        nodes[i].ai.ai_addr = node_va + sizeof(GuestAddrInfoArm64);
        nodes[i].ai.ai_next = (i + 1U < nodes.size()) ? (node_va + kStride) : 0ULL;
        (void)ctx.WriteGuestBytes(node_va, &nodes[i].ai, sizeof(GuestAddrInfoArm64));
        (void)ctx.WriteGuestBytes(nodes[i].ai.ai_addr, nodes[i].sa, 32U);
    }
    (void)ctx.WriteGuestBytes(out_res_va, &block, sizeof(block));
    return 0LL;
}

inline void RegisterBionicNetAddrThunks(const std::shared_ptr<BionicContext>& ctx) {
    auto& t = ctx->thunks;

    (void)t.Register("inet_pton", "libc.so", [ctx](GuestCpuState& st) {
        const int af = static_cast<int>(st.x[0]);
        const std::string src = ctx->ReadGuestCString(st.x[1], 128);
        const GuestAddr dst = st.x[2];
        if (af == 2) {
            std::array<std::uint8_t, 4> bytes{};
            if (!ParseIpv4Octets(src, bytes)) { st.x[0] = 0; return; }
            st.x[0] = ctx->WriteGuestBytes(dst, bytes.data(), bytes.size()) ? 1ULL : 0ULL;
            return;
        }
        if (af == 10) {
            EnsureSocketRuntimeReady();
            in6_addr addr6{};
            const int rc = ::inet_pton(AF_INET6, src.c_str(), &addr6);
            if (rc != 1) { st.x[0] = 0; return; }
            st.x[0] = ctx->WriteGuestBytes(dst, &addr6, sizeof(addr6)) ? 1ULL : 0ULL;
            return;
        }
        ctx->SetGuestErrno(st, 97);
        st.x[0] = static_cast<std::uint64_t>(-1LL);
    }, false);

    (void)t.Register("inet_ntop", "libc.so", [ctx](GuestCpuState& st) {
        const int af = static_cast<int>(st.x[0]);
        const GuestAddr src = st.x[1], dst = st.x[2];
        const std::size_t size = static_cast<std::size_t>(st.x[3]);
        if (af == 2 && size > 0 && ctx->arena.Contains(src, 4)) {
            std::uint8_t b[4]{};
            (void)ctx->arena.ReadBytes(src, b, 4);
            char buf[32]{};
            const int n = std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
            if (n > 0 && static_cast<std::size_t>(n) < size &&
                ctx->WriteGuestBytes(dst, buf, static_cast<std::size_t>(n) + 1U)) {
                st.x[0] = dst;
                return;
            }
            ctx->SetGuestErrno(st, 28);
            st.x[0] = 0;
            return;
        }
        if (af == 10 && size > 0 && ctx->arena.Contains(src, 16)) {
            EnsureSocketRuntimeReady();
            in6_addr addr6{};
            (void)ctx->arena.ReadBytes(src, &addr6, 16);
            char buf[64]{};
            if (::inet_ntop(AF_INET6, &addr6, buf, sizeof(buf)) != nullptr) {
                const std::size_t len = std::strlen(buf);
                if (len + 1U <= size && ctx->WriteGuestBytes(dst, buf, len + 1U)) {
                    st.x[0] = dst;
                    return;
                }
            }
            ctx->SetGuestErrno(st, 28);
            st.x[0] = 0;
            return;
        }
        ctx->SetGuestErrno(st, 97);
        st.x[0] = 0;
    }, false);

    struct NetAddrThunkState {
        std::mutex mu;
        GuestAddr ntoa_ring_va = 0;
        std::atomic<std::uint32_t> ntoa_slot{0};
        std::unordered_map<const char*, GuestAddr> gai_err_ptrs;
    };
    auto addr_state = std::make_shared<NetAddrThunkState>();

    (void)t.Register("inet_addr", "libc.so", [ctx](GuestCpuState& st) {
        std::array<std::uint8_t, 4> b{};
        if (!ParseIpv4Octets(ctx->ReadGuestCString(st.x[0], 64), b)) { st.x[0] = 0xFFFFFFFFULL; return; }
        std::uint32_t net_ip = 0;
        std::memcpy(&net_ip, b.data(), 4);
        st.x[0] = net_ip;
    }, false);

    (void)t.Register("inet_ntoa", "libc.so", [ctx, addr_state](GuestCpuState& st) {
        const std::uint32_t ipv4_net = static_cast<std::uint32_t>(st.x[0]);
        std::uint8_t b[4]{};
        std::memcpy(b, &ipv4_net, 4);
        char buf[32]{};
        const int n = std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
        GuestAddr ring = 0;
        {
            std::lock_guard lk(addr_state->mu);
            if (addr_state->ntoa_ring_va == 0) addr_state->ntoa_ring_va = ctx->GuestMalloc(16U * 32U);
            ring = addr_state->ntoa_ring_va;
        }
        if (ring == 0 || n <= 0) { st.x[0] = 0; return; }
        const std::uint32_t slot = addr_state->ntoa_slot.fetch_add(1U, std::memory_order_relaxed) & 15U;
        const GuestAddr dst = ring + static_cast<GuestAddr>(slot) * 32ULL;
        (void)ctx->WriteGuestBytes(dst, buf, static_cast<std::size_t>(n) + 1U);
        st.x[0] = dst;
    }, false);

    (void)t.Register("gai_strerror", "libc.so", [ctx, addr_state](GuestCpuState& st) {
        const int code = static_cast<int>(static_cast<std::int32_t>(st.x[0]));
        const char* msg = LookupGaiErrorMessage(code);
        std::lock_guard lk(addr_state->mu);
        auto& va = addr_state->gai_err_ptrs[msg];
        if (va == 0) va = ctx->AllocGuestCString(msg);
        st.x[0] = va;
    }, false);

    (void)t.Register("getnameinfo", "libc.so", [ctx](GuestCpuState& st) {
        const GuestAddr sa_va = st.x[0];
        const std::size_t salen = static_cast<std::size_t>(static_cast<std::uint32_t>(st.x[1]));
        const GuestAddr host_va = st.x[2];
        const std::size_t hostlen = static_cast<std::size_t>(static_cast<std::uint32_t>(st.x[3]));
        const GuestAddr serv_va = st.x[4];
        const std::size_t servlen = static_cast<std::size_t>(static_cast<std::uint32_t>(st.x[5]));
        if (sa_va == 0 || salen < 16U || !ctx->arena.Contains(sa_va, std::min<std::size_t>(salen, 28U))) {
            ctx->SetGuestErrno(st, 22);
            st.x[0] = static_cast<std::uint64_t>(-11LL); // EAI_SYSTEM
            return;
        }
        std::uint8_t sa[28]{};
        const std::size_t rd = std::min<std::size_t>(salen, sizeof(sa));
        (void)ctx->arena.ReadBytes(sa_va, sa, rd);
        std::uint16_t linux_af = 0;
        std::memcpy(&linux_af, sa, 2);
        const std::uint16_t port = static_cast<std::uint16_t>((static_cast<std::uint16_t>(sa[2]) << 8) | sa[3]);
        char host_buf[64]{};
        if (linux_af == 2 && salen >= 16U) {
            (void)std::snprintf(host_buf, sizeof(host_buf), "%u.%u.%u.%u", sa[4], sa[5], sa[6], sa[7]);
        } else if (linux_af == 10 && salen >= 28U) {
            EnsureSocketRuntimeReady();
            in6_addr addr6{};
            std::memcpy(&addr6, sa + 8, 16);
            if (::inet_ntop(AF_INET6, &addr6, host_buf, sizeof(host_buf)) == nullptr) {
                st.x[0] = static_cast<std::uint64_t>(-11LL);
                return;
            }
        } else {
            st.x[0] = static_cast<std::uint64_t>(-6LL); // EAI_FAMILY
            return;
        }
        if (host_va != 0 && hostlen > 0) {
            const std::size_t hlen = std::strlen(host_buf);
            if (hlen + 1U > hostlen) { st.x[0] = static_cast<std::uint64_t>(-12LL); return; } // EAI_OVERFLOW
            if (!ctx->WriteGuestBytes(host_va, host_buf, hlen + 1U)) { st.x[0] = static_cast<std::uint64_t>(-11LL); return; }
        }
        if (serv_va != 0 && servlen > 0) {
            char serv_buf[16]{};
            const int slen = std::snprintf(serv_buf, sizeof(serv_buf), "%u", static_cast<unsigned>(port));
            if (slen < 0 || static_cast<std::size_t>(slen) + 1U > servlen) {
                st.x[0] = static_cast<std::uint64_t>(-12LL);
                return;
            }
            if (!ctx->WriteGuestBytes(serv_va, serv_buf, static_cast<std::size_t>(slen) + 1U)) {
                st.x[0] = static_cast<std::uint64_t>(-11LL);
                return;
            }
        }
        st.x[0] = 0;
    }, false);
}

} // namespace nemc::thunk::bionic::detail
