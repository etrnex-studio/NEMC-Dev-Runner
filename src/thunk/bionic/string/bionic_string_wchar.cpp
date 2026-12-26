// SPDX-License-Identifier: Apache-2.0
// Implements 0-offset Fastmem C string, strtok, and integer/floating-point parse shims.
#include "thunk/bionic/bionic_internal.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <string>

namespace nemc::thunk::bionic {

namespace {

int AsciiLower(int c) noexcept { return (c >= 'A' && c <= 'Z') ? (c + 32) : c; }

int AsciiStrCaseCmp(const std::string& a, const std::string& b, std::size_t n) noexcept {
    const std::size_t lim = std::min(n, std::max(a.size(), b.size()) + 1);
    for (std::size_t i = 0; i < lim; ++i) {
        const int ca = (i < a.size()) ? AsciiLower(static_cast<unsigned char>(a[i])) : 0;
        const int cb = (i < b.size()) ? AsciiLower(static_cast<unsigned char>(b[i])) : 0;
        if (ca != cb || ca == 0) return ca - cb;
    }
    return 0;
}

std::size_t GuestStrLenBounded(const mem::FastmemArena& arena, GuestAddr s, std::size_t max_n) noexcept {
    return arena.BoundedStringLength(s, max_n);
}

int GuestStrCmpFast(const BionicContext& ctx, GuestAddr a, GuestAddr b, std::size_t max_n) {
    if (max_n == 0 || a == b) return 0;
    const std::uint64_t lim = std::min<std::uint64_t>(max_n, 65536ULL);
    const std::uint64_t ra = ctx.arena.ContiguousReadableBytes(a, lim);
    const std::uint64_t rb = ctx.arena.ContiguousReadableBytes(b, lim);
    const std::size_t span = static_cast<std::size_t>(std::min(ra, rb));
    if (span > 0) {
        const auto* pa = reinterpret_cast<const unsigned char*>(a);
        const auto* pb = reinterpret_cast<const unsigned char*>(b);
        for (std::size_t i = 0; i < span; ++i) {
            if (pa[i] != pb[i]) return (pa[i] < pb[i]) ? -1 : 1;
            if (pa[i] == 0) return 0;
        }
        if (span == max_n) return 0;
    }
    const int r = ctx.ReadGuestCString(a, max_n).compare(ctx.ReadGuestCString(b, max_n));
    return r < 0 ? -1 : (r > 0 ? 1 : 0);
}

GuestAddr GuestStrtokImpl(BionicContext& ctx, GuestAddr str_va, GuestAddr delim_va, GuestAddr& save_va) {
    GuestAddr cur = (str_va != 0) ? str_va : save_va;
    if (cur == 0 || !ctx.arena.Contains(cur, 1)) { save_va = 0; return 0; }
    const std::string delim = ctx.ReadGuestCString(delim_va, 256);
    const std::string s = ctx.ReadGuestCString(cur, 1ULL << 16);
    const std::size_t tok_start = s.find_first_not_of(delim);
    if (tok_start == std::string::npos) {
        save_va = 0;
        return 0;
    }
    const std::size_t tok_end = s.find_first_of(delim, tok_start);
    const GuestAddr token_va = cur + tok_start;
    if (tok_end == std::string::npos) {
        save_va = 0;
    } else {
        const char nul = '\0';
        (void)ctx.WriteGuestBytes(cur + tok_end, &nul, 1);
        save_va = cur + tok_end + 1;
    }
    return token_va;
}

const char* FastNumCStr(const BionicContext& ctx, GuestAddr va, char (&buf)[128], std::string& fallback) {
    if (va == 0) { buf[0] = '\0'; return buf; }
    const std::uint64_t avail = ctx.arena.ContiguousReadableBytes(va, sizeof(buf));
    if (avail > 0) {
        const char* p = reinterpret_cast<const char*>(va);
        if (const void* nul = std::memchr(p, '\0', static_cast<std::size_t>(avail))) {
            const std::size_t n = static_cast<std::size_t>(static_cast<const char*>(nul) - p);
            std::memcpy(buf, p, n + 1);
            return buf;
        }
    }
    fallback = ctx.ReadGuestCString(va, 4096);
    return fallback.c_str();
}

void WriteEndPtr(const BionicContext& ctx, GuestAddr base, GuestAddr endptr_va,
                 const char* s_begin, const char* s_end) {
    if (endptr_va != 0) {
        const GuestAddr off = base + static_cast<std::uint64_t>(s_end - s_begin);
        (void)ctx.WriteGuestBytes(endptr_va, &off, sizeof(off));
    }
}

} // namespace

void RegisterBionicStringWcharSubmodule(const std::shared_ptr<BionicContext>& ctx) {
    auto& t = ctx->thunks;
    auto do_strlen = [ctx](GuestCpuState& st) {
        st.x[0] = GuestStrLenBounded(ctx->arena, st.x[0], 1ULL << 24);
    };
    (void)t.Register("strlen", "libc.so", do_strlen, false);
    (void)t.Register("__strlen_chk", "libc.so", do_strlen, false);
    (void)t.Register("strnlen", "libc.so", [ctx](GuestCpuState& st) {
        st.x[0] = GuestStrLenBounded(ctx->arena, st.x[0], static_cast<std::size_t>(st.x[1]));
    }, false);
    (void)t.Register("strcmp", "libc.so", [ctx](GuestCpuState& st) {
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(GuestStrCmpFast(*ctx, st.x[0], st.x[1], 65536)));
    }, false);
    (void)t.Register("strncmp", "libc.so", [ctx](GuestCpuState& st) {
        const std::size_t n = static_cast<std::size_t>(st.x[2]);
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(GuestStrCmpFast(*ctx, st.x[0], st.x[1], n)));
    }, false);
    (void)t.Register("strcasecmp", "libc.so", [ctx](GuestCpuState& st) {
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(
            AsciiStrCaseCmp(ctx->ReadGuestCString(st.x[0]), ctx->ReadGuestCString(st.x[1]), SIZE_MAX)));
    }, false, 2);
    (void)t.Register("strncasecmp", "libc.so", [ctx](GuestCpuState& st) {
        const std::size_t n = static_cast<std::size_t>(st.x[2]);
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(
            AsciiStrCaseCmp(ctx->ReadGuestCString(st.x[0], n), ctx->ReadGuestCString(st.x[1], n), n)));
    }, false, 3);
    auto do_strcpy = [ctx](GuestCpuState& st) {
        const std::size_t len = GuestStrLenBounded(ctx->arena, st.x[1], 65536);
        if (len < 65536 && ctx->arena.ContiguousReadableBytes(st.x[1], len + 1) >= len + 1 &&
            ctx->arena.IsWritable(st.x[0], len + 1)) {
            std::memcpy(reinterpret_cast<void*>(st.x[0]), reinterpret_cast<const void*>(st.x[1]), len + 1);
            return;
        }
        const std::string s = ctx->ReadGuestCString(st.x[1]);
        (void)ctx->WriteGuestBytes(st.x[0], s.c_str(), s.size() + 1);
    };
    (void)t.Register("strcpy", "libc.so", do_strcpy, false);
    (void)t.Register("__strcpy_chk", "libc.so", do_strcpy, false);
    auto do_strncpy = [ctx](GuestCpuState& st) {
        const std::size_t n = static_cast<std::size_t>(st.x[2]);
        if (n > 0 && ctx->arena.IsWritable(st.x[0], n)) {
            const std::string s = ctx->ReadGuestCString(st.x[1], n);
            std::uint8_t* dst = ctx->arena.HostPtr(st.x[0]);
            std::memcpy(dst, s.data(), s.size());
            if (s.size() < n) std::memset(dst + s.size(), 0, n - s.size());
        }
    };
    for (const char* s : {"strncpy", "__strncpy_chk", "__strncpy_chk2"}) (void)t.Register(s, "libc.so", do_strncpy, false);
    auto do_strlcpy = [ctx](GuestCpuState& st) {
        const std::size_t sz = static_cast<std::size_t>(st.x[2]);
        const std::string s = ctx->ReadGuestCString(st.x[1]);
        if (sz > 0 && ctx->arena.IsWritable(st.x[0], sz)) {
            const std::size_t copy_n = std::min(s.size(), sz - 1);
            std::uint8_t* dst = ctx->arena.HostPtr(st.x[0]);
            if (copy_n > 0) std::memcpy(dst, s.data(), copy_n);
            dst[copy_n] = 0;
        }
        st.x[0] = s.size();
    };
    for (const char* s : {"strlcpy", "__strlcpy_chk"}) (void)t.Register(s, "libc.so", do_strlcpy, false);
    auto do_strcat = [ctx](GuestCpuState& st) {
        const std::size_t dlen = GuestStrLenBounded(ctx->arena, st.x[0], 1ULL << 20);
        const std::string s = ctx->ReadGuestCString(st.x[1]);
        (void)ctx->WriteGuestBytes(st.x[0] + dlen, s.c_str(), s.size() + 1);
    };
    for (const char* s : {"strcat", "__strcat_chk"}) (void)t.Register(s, "libc.so", do_strcat, false, 2);
    (void)t.Register("strncat", "libc.so", [ctx](GuestCpuState& st) {
        const std::size_t dlen = GuestStrLenBounded(ctx->arena, st.x[0], 1ULL << 20);
        const std::string s = ctx->ReadGuestCString(st.x[1], static_cast<std::size_t>(st.x[2]));
        (void)ctx->WriteGuestBytes(st.x[0] + dlen, s.c_str(), s.size() + 1);
    }, false, 3);
    auto do_strchr = [ctx](GuestCpuState& st) {
        const char ch = static_cast<char>(st.x[1] & 0xFFU);
        const std::size_t len = GuestStrLenBounded(ctx->arena, st.x[0], 65536);
        if (len < 65536 && ctx->arena.ContiguousReadableBytes(st.x[0], len + 1) >= len + 1) {
            if (ch == '\0') { st.x[0] = st.x[0] + len; return; }
            const auto* base = reinterpret_cast<const char*>(st.x[0]);
            const void* f = std::memchr(base, static_cast<unsigned char>(ch), len);
            st.x[0] = f ? (st.x[0] + static_cast<std::uint64_t>(static_cast<const char*>(f) - base)) : 0ULL;
            return;
        }
        const std::string s = ctx->ReadGuestCString(st.x[0]);
        const std::size_t pos = (ch == '\0') ? s.size() : s.find(ch);
        st.x[0] = (pos == std::string::npos) ? 0ULL : (st.x[0] + pos);
    };
    for (const char* s : {"strchr", "__strchr_chk"}) (void)t.Register(s, "libc.so", do_strchr, false);
    (void)t.Register("strrchr", "libc.so", [ctx](GuestCpuState& st) {
        const std::string s = ctx->ReadGuestCString(st.x[0]);
        const char ch = static_cast<char>(st.x[1] & 0xFFU);
        const std::size_t pos = (ch == '\0') ? s.size() : s.rfind(ch);
        st.x[0] = (pos == std::string::npos) ? 0ULL : (st.x[0] + pos);
    }, false);
    (void)t.Register("strstr", "libc.so", [ctx](GuestCpuState& st) {
        const std::size_t pos = ctx->ReadGuestCString(st.x[0]).find(ctx->ReadGuestCString(st.x[1]));
        st.x[0] = (pos == std::string::npos) ? 0ULL : (st.x[0] + pos);
    }, false);
    (void)t.Register("strdup", "libc.so", [ctx](GuestCpuState& st) {
        st.x[0] = ctx->AllocGuestCString(ctx->ReadGuestCString(st.x[0]), st.tpidr_el0);
    }, false);
    (void)t.Register("strndup", "libc.so", [ctx](GuestCpuState& st) {
        st.x[0] = ctx->AllocGuestCString(ctx->ReadGuestCString(st.x[0], static_cast<std::size_t>(st.x[1])), st.tpidr_el0);
    }, false);
    (void)t.Register("strspn", "libc.so", [ctx](GuestCpuState& st) {
        const std::string s = ctx->ReadGuestCString(st.x[0]);
        const std::size_t p = s.find_first_not_of(ctx->ReadGuestCString(st.x[1]));
        st.x[0] = (p == std::string::npos) ? s.size() : p;
    }, false, 2);
    (void)t.Register("strcspn", "libc.so", [ctx](GuestCpuState& st) {
        const std::string s = ctx->ReadGuestCString(st.x[0]);
        const std::size_t p = s.find_first_of(ctx->ReadGuestCString(st.x[1]));
        st.x[0] = (p == std::string::npos) ? s.size() : p;
    }, false, 2);
    (void)t.Register("strpbrk", "libc.so", [ctx](GuestCpuState& st) {
        const std::size_t p = ctx->ReadGuestCString(st.x[0]).find_first_of(ctx->ReadGuestCString(st.x[1]));
        st.x[0] = (p == std::string::npos) ? 0ULL : (st.x[0] + p);
    }, false, 2);
    (void)t.Register("strtok", "libc.so", [ctx](GuestCpuState& st) {
        thread_local GuestAddr tls_strtok_saved = 0;
        st.x[0] = GuestStrtokImpl(*ctx, st.x[0], st.x[1], tls_strtok_saved);
    }, false, 2);
    (void)t.Register("strtok_r", "libc.so", [ctx](GuestCpuState& st) {
        GuestAddr saved = 0;
        if (st.x[2] != 0 && ctx->arena.Contains(st.x[2], 8)) {
            std::memcpy(&saved, ctx->arena.HostPtr(st.x[2]), 8);
        }
        const GuestAddr tok = GuestStrtokImpl(*ctx, st.x[0], st.x[1], saved);
        if (st.x[2] != 0) (void)ctx->WriteGuestBytes(st.x[2], &saved, 8);
        st.x[0] = tok;
    }, false, 3);
    (void)t.Register("basename", "libc.so", [ctx](GuestCpuState& st) {
        const std::size_t pos = ctx->ReadGuestCString(st.x[0]).find_last_of('/');
        st.x[0] = (pos == std::string::npos) ? st.x[0] : (st.x[0] + pos + 1);
    }, false, 1);
    (void)t.Register("strerror", "libc.so", [ctx](GuestCpuState& st) {
        const std::string msg = "errno=" + std::to_string(static_cast<int>(st.x[0]));
        (void)ctx->WriteGuestBytes(ctx->data.strerror_buf_va, msg.c_str(), std::min<std::size_t>(msg.size(), 127) + 1);
        st.x[0] = ctx->data.strerror_buf_va;
    }, false, 1);
    (void)t.Register("strerror_r", "libc.so", [ctx](GuestCpuState& st) {
        const std::string msg = "errno=" + std::to_string(static_cast<int>(st.x[0]));
        const std::size_t buflen = static_cast<std::size_t>(st.x[2]);
        if (buflen > 0) {
            const std::size_t n = std::min(msg.size(), buflen - 1);
            const char nul = '\0';
            (void)ctx->WriteGuestBytes(st.x[1], msg.c_str(), n);
            (void)ctx->WriteGuestBytes(st.x[1] + n, &nul, 1);
        }
        st.x[0] = 0;
    }, false, 3);

    // Integer and floating-point string parsers (zero-alloc stack buffer fast-path, FP in V0/D0/S0).
    auto do_strtoll = [ctx](GuestCpuState& st) {
        char buf[128]; std::string fb;
        const char* s = FastNumCStr(*ctx, st.x[0], buf, fb);
        char* end = nullptr;
        const long long v = std::strtoll(s, &end, static_cast<int>(st.x[2]));
        WriteEndPtr(*ctx, st.x[0], st.x[1], s, end ? end : s);
        st.x[0] = static_cast<std::uint64_t>(v);
    };
    auto do_strtoull = [ctx](GuestCpuState& st) {
        char buf[128]; std::string fb;
        const char* s = FastNumCStr(*ctx, st.x[0], buf, fb);
        char* end = nullptr;
        const unsigned long long v = std::strtoull(s, &end, static_cast<int>(st.x[2]));
        WriteEndPtr(*ctx, st.x[0], st.x[1], s, end ? end : s);
        st.x[0] = static_cast<std::uint64_t>(v);
    };
    for (const char* s : {"strtol", "strtoll", "strtoll_l"}) (void)t.Register(s, "libc.so", do_strtoll, false);
    for (const char* s : {"strtoul", "strtoull", "strtoull_l"}) (void)t.Register(s, "libc.so", do_strtoull, false);
    (void)t.Register("atoi", "libc.so", [ctx](GuestCpuState& st) {
        char buf[128]; std::string fb;
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(std::atoi(FastNumCStr(*ctx, st.x[0], buf, fb))));
    }, false);
    for (const char* s : {"atol", "atoll"}) {
        (void)t.Register(s, "libc.so", [ctx](GuestCpuState& st) {
            char buf[128]; std::string fb;
            st.x[0] = static_cast<std::uint64_t>(std::strtoll(FastNumCStr(*ctx, st.x[0], buf, fb), nullptr, 10));
        }, false);
    }
    auto do_strtod = [ctx](GuestCpuState& st) {
        char buf[128]; std::string fb;
        const char* s = FastNumCStr(*ctx, st.x[0], buf, fb);
        char* end = nullptr;
        const double v = std::strtod(s, &end);
        WriteEndPtr(*ctx, st.x[0], st.x[1], s, end ? end : s);
        st.SetD(0, v);
    };
    for (const char* s : {"strtod", "strtold", "strtold_l"}) (void)t.Register(s, "libc.so", do_strtod);
    (void)t.Register("strtof", "libc.so", [ctx](GuestCpuState& st) {
        char buf[128]; std::string fb;
        const char* s = FastNumCStr(*ctx, st.x[0], buf, fb);
        char* end = nullptr;
        const float v = std::strtof(s, &end);
        WriteEndPtr(*ctx, st.x[0], st.x[1], s, end ? end : s);
        st.SetS(0, v);
    });
    (void)t.Register("atof", "libc.so", [ctx](GuestCpuState& st) {
        char buf[128]; std::string fb;
        st.SetD(0, std::strtod(FastNumCStr(*ctx, st.x[0], buf, fb), nullptr));
    });
}

} // namespace nemc::thunk::bionic
