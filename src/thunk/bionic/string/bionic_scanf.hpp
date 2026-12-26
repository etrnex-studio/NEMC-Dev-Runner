// SPDX-License-Identifier: Apache-2.0
// Zero-alloc AAPCS64 sscanf/vsscanf parser using direct Fastmem views and stack token buffers.
#pragma once

#include "thunk/bionic/string/bionic_printf.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>

namespace nemc::thunk::bionic::detail {

inline std::string_view ViewGuestCStringZeroAlloc(const BionicContext& ctx,
                                                  GuestAddr va,
                                                  std::size_t max_len,
                                                  std::string& fallback) {
    if (va == 0 || max_len == 0) return {};
    const std::uint64_t avail = ctx.arena.ContiguousReadableBytes(va, max_len);
    if (avail > 0) {
        const char* p = reinterpret_cast<const char*>(va);
        if (const void* nul = std::memchr(p, '\0', static_cast<std::size_t>(avail))) {
            return std::string_view(p, static_cast<std::size_t>(static_cast<const char*>(nul) - p));
        }
        if (avail == max_len) return std::string_view(p, max_len);
    }
    fallback = ctx.ReadGuestCString(va, max_len);
    return fallback;
}

inline void StoreScannedInt(const BionicContext& ctx, GuestAddr dst, int len_mod, std::uint64_t val) {
    if (dst == 0) return;
    if (len_mod == -2) { const auto v = static_cast<std::uint8_t>(val); (void)ctx.WriteGuestBytes(dst, &v, 1); }
    else if (len_mod == -1) { const auto v = static_cast<std::uint16_t>(val); (void)ctx.WriteGuestBytes(dst, &v, 2); }
    else if (len_mod >= 1) { (void)ctx.WriteGuestBytes(dst, &val, 8); }
    else { const auto v = static_cast<std::uint32_t>(val); (void)ctx.WriteGuestBytes(dst, &v, 4); }
}

inline bool MatchScanSet(std::string_view fmt, std::size_t& fi, std::array<bool, 256>& allowed) {
    bool invert = false;
    if (fi < fmt.size() && fmt[fi] == '^') { invert = true; ++fi; }
    allowed.fill(invert);
    bool first = true;
    while (fi < fmt.size()) {
        const unsigned char c = static_cast<unsigned char>(fmt[fi++]);
        if (c == ']' && !first) return true;
        first = false;
        if (fi + 1 < fmt.size() && fmt[fi] == '-' && fmt[fi + 1] != ']') {
            const unsigned char end_c = static_cast<unsigned char>(fmt[fi + 1]);
            fi += 2;
            const unsigned char lo = std::min(c, end_c);
            const unsigned char hi = std::max(c, end_c);
            for (unsigned int k = lo; k <= hi; ++k) allowed[k] = !invert;
        } else {
            allowed[c] = !invert;
        }
    }
    return false;
}

inline int ScanWithCursor(const BionicContext& ctx, std::string_view input,
                          std::string_view fmt, VarargCursor& cur) {
    std::size_t ip = 0;
    std::size_t fi = 0;
    int assigned = 0;
    char num_buf[132];

    auto skip_ws = [&]() {
        while (ip < input.size() && std::isspace(static_cast<unsigned char>(input[ip]))) ++ip;
    };

    while (fi < fmt.size()) {
        if (std::isspace(static_cast<unsigned char>(fmt[fi]))) { skip_ws(); ++fi; continue; }
        if (fmt[fi] != '%') {
            if (ip >= input.size()) return (assigned == 0) ? -1 : assigned;
            if (input[ip] != fmt[fi]) return assigned;
            ++ip; ++fi;
            continue;
        }
        ++fi;
        if (fi >= fmt.size()) break;
        if (fmt[fi] == '%') {
            skip_ws();
            if (ip >= input.size()) return (assigned == 0) ? -1 : assigned;
            if (input[ip] != '%') return assigned;
            ++ip; ++fi;
            continue;
        }

        bool suppress = false;
        if (fmt[fi] == '*') { suppress = true; ++fi; }

        bool has_width = false;
        std::size_t width = 0;
        while (fi < fmt.size() && fmt[fi] >= '0' && fmt[fi] <= '9') {
            has_width = true;
            width = width * 10 + static_cast<std::size_t>(fmt[fi++] - '0');
        }
        if (has_width && width == 0) break;

        int len_mod = 0;
        if (fi < fmt.size()) {
            if (fmt[fi] == 'h') {
                ++fi;
                if (fi < fmt.size() && fmt[fi] == 'h') { len_mod = -2; ++fi; }
                else len_mod = -1;
            } else if (fmt[fi] == 'l') {
                ++fi;
                if (fi < fmt.size() && fmt[fi] == 'l') { len_mod = 2; ++fi; }
                else len_mod = 1;
            } else if (fmt[fi] == 'z' || fmt[fi] == 'j' || fmt[fi] == 't' || fmt[fi] == 'L') {
                len_mod = 2;
                ++fi;
            }
        }
        if (fi >= fmt.size()) break;
        const char conv = fmt[fi++];

        if (conv == 'n') {
            if (!suppress) StoreScannedInt(ctx, cur.NextInt(), len_mod, static_cast<std::uint64_t>(ip));
            continue;
        }
        if (conv == 'c') {
            const std::size_t want = has_width ? width : 1;
            if (ip >= input.size()) return (assigned == 0) ? -1 : assigned;
            if (ip + want > input.size()) break;
            if (!suppress) {
                const GuestAddr dst = cur.NextInt();
                if (dst != 0) (void)ctx.WriteGuestBytes(dst, input.data() + ip, want);
                ++assigned;
            }
            ip += want;
            continue;
        }
        if (conv == '[') {
            std::array<bool, 256> allowed{};
            if (!MatchScanSet(fmt, fi, allowed)) break;
            if (ip >= input.size()) return (assigned == 0) ? -1 : assigned;
            const std::size_t start = ip;
            const std::size_t limit = has_width ? std::min(input.size(), ip + width) : input.size();
            while (ip < limit && allowed[static_cast<unsigned char>(input[ip])]) ++ip;
            if (ip == start) break;
            if (!suppress) {
                const GuestAddr dst = cur.NextInt();
                const std::size_t n = ip - start;
                const char nul = '\0';
                if (dst != 0) { (void)ctx.WriteGuestBytes(dst, input.data() + start, n); (void)ctx.WriteGuestBytes(dst + n, &nul, 1); }
                ++assigned;
            }
            continue;
        }

        skip_ws();
        if (ip >= input.size()) return (assigned == 0) ? -1 : assigned;
        const std::size_t rem = input.size() - ip;
        const std::size_t max_len = has_width ? std::min(width, rem) : rem;

        if (conv == 's') {
            const std::size_t start = ip;
            const std::size_t limit = ip + max_len;
            while (ip < limit && !std::isspace(static_cast<unsigned char>(input[ip]))) ++ip;
            if (ip == start) break;
            if (!suppress) {
                const GuestAddr dst = cur.NextInt();
                const std::size_t n = ip - start;
                const char nul = '\0';
                if (dst != 0) { (void)ctx.WriteGuestBytes(dst, input.data() + start, n); (void)ctx.WriteGuestBytes(dst + n, &nul, 1); }
                ++assigned;
            }
            continue;
        }

        if (conv == 'd' || conv == 'i' || conv == 'u' || conv == 'o' || conv == 'x' || conv == 'X' || conv == 'p') {
            const std::size_t sn = std::min<std::size_t>(max_len, 128);
            std::memcpy(num_buf, input.data() + ip, sn);
            num_buf[sn] = '\0';
            char* endp = nullptr;
            const int base = (conv == 'd' || conv == 'u') ? 10 : (conv == 'o' ? 8 : (conv == 'i' ? 0 : 16));
            const std::uint64_t val = (conv == 'd' || conv == 'i')
                ? static_cast<std::uint64_t>(std::strtoll(num_buf, &endp, base))
                : static_cast<std::uint64_t>(std::strtoull(num_buf, &endp, base));
            if (!endp || endp == num_buf) break;
            ip += static_cast<std::size_t>(endp - num_buf);
            if (!suppress) {
                StoreScannedInt(ctx, cur.NextInt(), conv == 'p' ? 2 : len_mod, val);
                ++assigned;
            }
            continue;
        }

        if (conv == 'f' || conv == 'F' || conv == 'e' || conv == 'E' || conv == 'g' || conv == 'G' || conv == 'a' || conv == 'A') {
            const std::size_t sn = std::min<std::size_t>(max_len, 128);
            std::memcpy(num_buf, input.data() + ip, sn);
            num_buf[sn] = '\0';
            char* endp = nullptr;
            const double val = std::strtod(num_buf, &endp);
            if (!endp || endp == num_buf) break;
            ip += static_cast<std::size_t>(endp - num_buf);
            if (!suppress) {
                const GuestAddr dst = cur.NextInt();
                if (dst != 0) {
                    if (len_mod >= 1) (void)ctx.WriteGuestBytes(dst, &val, sizeof(double));
                    else { const float fv = static_cast<float>(val); (void)ctx.WriteGuestBytes(dst, &fv, sizeof(float)); }
                }
                ++assigned;
            }
            continue;
        }
        break;
    }
    return assigned;
}

inline int ScanGuestSscanf(const BionicContext& ctx, const GuestCpuState& st) {
    if (st.x[0] == 0 || st.x[1] == 0) return -1;
    std::string in_fb, fmt_fb;
    const std::string_view input = ViewGuestCStringZeroAlloc(ctx, st.x[0], 16384, in_fb);
    const std::string_view fmt = ViewGuestCStringZeroAlloc(ctx, st.x[1], 2048, fmt_fb);
    VarargCursor cur{ctx, &st, 2, 0, 0, false, {}};
    return ScanWithCursor(ctx, input, fmt, cur);
}

inline int ScanGuestVsscanf(const BionicContext& ctx, const GuestCpuState& st) {
    if (st.x[0] == 0 || st.x[1] == 0 || st.x[2] == 0 || !ctx.arena.Contains(st.x[2], sizeof(AArch64VaList))) return -1;
    std::string in_fb, fmt_fb;
    const std::string_view input = ViewGuestCStringZeroAlloc(ctx, st.x[0], 16384, in_fb);
    const std::string_view fmt = ViewGuestCStringZeroAlloc(ctx, st.x[1], 2048, fmt_fb);
    VarargCursor cur{ctx, nullptr, 0, 0, 0, true, {}};
    std::memcpy(&cur.va, ctx.arena.HostPtr(st.x[2]), sizeof(AArch64VaList));
    return ScanWithCursor(ctx, input, fmt, cur);
}

} // namespace nemc::thunk::bionic::detail
