// SPDX-License-Identifier: Apache-2.0
// Implements UTF-32 wchar_t, locale/ctype, div, and callback-backed qsort/bsearch shims.
#include "thunk/bionic/bionic_internal.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <numeric>
#include <string>
#include <vector>

namespace nemc::thunk::bionic {

namespace {

int AsciiLower(int c) noexcept { return (c >= 'A' && c <= 'Z') ? (c + 32) : c; }
int AsciiUpper(int c) noexcept { return (c >= 'a' && c <= 'z') ? (c - 32) : c; }

std::size_t GuestWcsLen(const mem::FastmemArena& arena, GuestAddr ws, std::size_t max_n = 65536) {
    if (ws == 0 || !arena.Contains(ws, 4)) return 0;
    const std::uint8_t* p = arena.HostPtr(ws);
    for (std::size_t i = 0; i < max_n; ++i) {
        if (!arena.Contains(ws + i * 4, 4)) return i;
        std::uint32_t wc = 0;
        std::memcpy(&wc, p + i * 4, 4);
        if (wc == 0) return i;
    }
    return max_n;
}

std::string ReadGuestWcsAsAscii(const mem::FastmemArena& arena, GuestAddr ws) {
    const std::size_t n = GuestWcsLen(arena, ws);
    std::string out;
    out.reserve(n);
    const std::uint8_t* p = arena.HostPtr(ws);
    for (std::size_t i = 0; i < n; ++i) {
        std::uint32_t wc = 0;
        std::memcpy(&wc, p + i * 4, 4);
        out.push_back((wc < 128) ? static_cast<char>(wc) : '?');
    }
    return out;
}

void RegisterQsortAndBsearch(const std::shared_ptr<BionicContext>& ctx) {
    auto& t = ctx->thunks;
    (void)t.Register("qsort", "libc.so", [ctx](GuestCpuState& st) {
        const GuestAddr base = st.x[0];
        const std::size_t nmemb = static_cast<std::size_t>(st.x[1]);
        const std::size_t elem_sz = static_cast<std::size_t>(st.x[2]);
        const GuestAddr cmp_fn = st.x[3];
        st.x[0] = 0;
        if (nmemb <= 1 || elem_sz == 0 || base == 0 || cmp_fn == 0) return;
        if (nmemb > (64ULL * 1024 * 1024) / elem_sz) return;
        const std::size_t total = nmemb * elem_sz;
        if (!ctx->arena.IsWritable(base, total)) return;

        std::vector<std::size_t> order(nmemb);
        std::iota(order.begin(), order.end(), 0);
        bool failed = false;
        std::stable_sort(order.begin(), order.end(), [&](std::size_t a, std::size_t b) {
            if (failed) return false;
            auto res = ctx->InvokeGuestCallback(cmp_fn, base + a * elem_sz, base + b * elem_sz);
            if (!res) {
                log::Error("BionicQsort", "qsort comparator callback failed: " + res.error());
                failed = true;
                return false;
            }
            return static_cast<std::int32_t>(res.value()) < 0;
        });
        if (failed) return;

        std::vector<std::uint8_t> tmp(total);
        const std::uint8_t* src = ctx->arena.HostPtr(base);
        for (std::size_t i = 0; i < nmemb; ++i) {
            std::memcpy(tmp.data() + i * elem_sz, src + order[i] * elem_sz, elem_sz);
        }
        std::memcpy(ctx->arena.HostPtr(base), tmp.data(), total);
    });

    (void)t.Register("bsearch", "libc.so", [ctx](GuestCpuState& st) {
        const GuestAddr key = st.x[0];
        const GuestAddr base = st.x[1];
        const std::size_t nmemb = static_cast<std::size_t>(st.x[2]);
        const std::size_t elem_sz = static_cast<std::size_t>(st.x[3]);
        const GuestAddr cmp_fn = st.x[4];
        st.x[0] = 0;
        if (nmemb == 0 || elem_sz == 0 || base == 0 || cmp_fn == 0) return;
        if (nmemb > (64ULL * 1024 * 1024) / elem_sz) return;
        if (!ctx->arena.Contains(base, nmemb * elem_sz)) return;

        std::size_t lo = 0;
        std::size_t hi = nmemb;
        while (lo < hi) {
            const std::size_t mid = lo + (hi - lo) / 2;
            const GuestAddr elem_va = base + mid * elem_sz;
            auto res = ctx->InvokeGuestCallback(cmp_fn, key, elem_va);
            if (!res) {
                log::Error("BionicBsearch", "bsearch comparator callback failed: " + res.error());
                return;
            }
            const std::int32_t cmp = static_cast<std::int32_t>(res.value());
            if (cmp == 0) { st.x[0] = elem_va; return; }
            if (cmp < 0) hi = mid;
            else lo = mid + 1;
        }
    });
}

} // namespace

void RegisterBionicLocaleWcharSubmodule(const std::shared_ptr<BionicContext>& ctx) {
    auto& t = ctx->thunks;
    RegisterQsortAndBsearch(ctx);

    (void)t.RegisterFast("isspace", "libc.so", [](void*, GuestCpuState& st) {
        const int c = static_cast<int>(st.x[0] & 0xFFU);
        st.x[0] = (c == ' ' || (c >= '\t' && c <= '\r')) ? 1ULL : 0ULL;
    }, nullptr, false, 1);
    (void)t.RegisterFast("tolower", "libc.so", [](void*, GuestCpuState& st) {
        st.x[0] = static_cast<std::uint64_t>(AsciiLower(static_cast<int>(st.x[0])));
    }, nullptr, false, 1);
    (void)t.RegisterFast("div", "libc.so", [](void*, GuestCpuState& st) {
        const std::int32_t num = static_cast<std::int32_t>(st.x[0]);
        const std::int32_t den = static_cast<std::int32_t>(st.x[1]);
        const std::int32_t q = (den != 0) ? (num / den) : 0;
        const std::int32_t r = (den != 0) ? (num % den) : 0;
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::uint32_t>(q)) |
                  (static_cast<std::uint64_t>(static_cast<std::uint32_t>(r)) << 32);
    }, nullptr, false, 2);
    (void)t.RegisterFast("lldiv", "libc.so", [](void*, GuestCpuState& st) {
        const std::int64_t num = static_cast<std::int64_t>(st.x[0]);
        const std::int64_t den = static_cast<std::int64_t>(st.x[1]);
        st.x[0] = static_cast<std::uint64_t>((den != 0) ? (num / den) : 0);
        st.x[1] = static_cast<std::uint64_t>((den != 0) ? (num % den) : 0);
    }, nullptr, false, 2);

    // Android ARM64 wchar_t is 32-bit UTF-32 (unlike Windows 16-bit wchar_t).
    (void)t.Register("wcslen", "libc.so", [ctx](GuestCpuState& st) {
        st.x[0] = GuestWcsLen(ctx->arena, st.x[0]);
    }, false, 1);
    auto do_wmemcpy = [ctx](GuestCpuState& st) {
        const std::size_t n = static_cast<std::size_t>(st.x[2]);
        if (n > (SIZE_MAX / 4)) return;
        const std::size_t bytes = n * 4;
        if (bytes > 0 && ctx->arena.IsWritable(st.x[0], bytes) && ctx->arena.Contains(st.x[1], bytes)) {
            std::memmove(ctx->arena.HostPtr(st.x[0]), ctx->arena.HostPtr(st.x[1]), bytes);
        }
    };
    (void)t.Register("wmemcpy", "libc.so", do_wmemcpy, false, 3);
    (void)t.Register("wmemmove", "libc.so", do_wmemcpy, false, 3);
    (void)t.Register("wmemcmp", "libc.so", [ctx](GuestCpuState& st) {
        const std::size_t n = static_cast<std::size_t>(st.x[2]);
        if (n == 0 || n > (SIZE_MAX / 4) || !ctx->arena.Contains(st.x[0], n * 4) ||
            !ctx->arena.Contains(st.x[1], n * 4)) {
            st.x[0] = 0; return;
        }
        const std::uint8_t* a = ctx->arena.HostPtr(st.x[0]);
        const std::uint8_t* b = ctx->arena.HostPtr(st.x[1]);
        for (std::size_t i = 0; i < n; ++i) {
            std::uint32_t wa = 0, wb = 0;
            std::memcpy(&wa, a + i * 4, 4);
            std::memcpy(&wb, b + i * 4, 4);
            if (wa != wb) {
                st.x[0] = (wa < wb) ? static_cast<std::uint64_t>(-1LL) : 1ULL;
                return;
            }
        }
        st.x[0] = 0;
    }, false, 3);
    (void)t.Register("wmemchr", "libc.so", [ctx](GuestCpuState& st) {
        const std::size_t n = static_cast<std::size_t>(st.x[2]);
        const std::uint32_t target = static_cast<std::uint32_t>(st.x[1]);
        if (n == 0 || n > (SIZE_MAX / 4) || !ctx->arena.Contains(st.x[0], n * 4)) { st.x[0] = 0; return; }
        const std::uint8_t* a = ctx->arena.HostPtr(st.x[0]);
        for (std::size_t i = 0; i < n; ++i) {
            std::uint32_t wc = 0;
            std::memcpy(&wc, a + i * 4, 4);
            if (wc == target) { st.x[0] = st.x[0] + i * 4; return; }
        }
        st.x[0] = 0;
    }, false, 3);
    for (const char* s : {"wcstol", "wcstoll"}) {
        (void)t.Register(s, "libc.so", [ctx](GuestCpuState& st) {
            const std::string a = ReadGuestWcsAsAscii(ctx->arena, st.x[0]);
            st.x[0] = static_cast<std::uint64_t>(std::strtoll(a.c_str(), nullptr, static_cast<int>(st.x[2])));
        }, false, 3);
    }
    for (const char* s : {"wcstoul", "wcstoull"}) {
        (void)t.Register(s, "libc.so", [ctx](GuestCpuState& st) {
            const std::string a = ReadGuestWcsAsAscii(ctx->arena, st.x[0]);
            st.x[0] = static_cast<std::uint64_t>(std::strtoull(a.c_str(), nullptr, static_cast<int>(st.x[2])));
        }, false, 3);
    }
    (void)t.Register("wcstof", "libc.so", [ctx](GuestCpuState& st) {
        st.SetS(0, std::strtof(ReadGuestWcsAsAscii(ctx->arena, st.x[0]).c_str(), nullptr));
    });
    for (const char* s : {"wcstod", "wcstold"}) {
        (void)t.Register(s, "libc.so", [ctx](GuestCpuState& st) {
            st.SetD(0, std::strtod(ReadGuestWcsAsAscii(ctx->arena, st.x[0]).c_str(), nullptr));
        });
    }
    (void)t.RegisterFast("btowc", "libc.so", [](void*, GuestCpuState& st) {
        const std::int32_t c = static_cast<std::int32_t>(st.x[0]);
        st.x[0] = (c >= 0 && c < 128) ? static_cast<std::uint64_t>(c) : 0xFFFFFFFFULL;
    }, nullptr, false, 1);
    (void)t.RegisterFast("wctob", "libc.so", [](void*, GuestCpuState& st) {
        const std::uint32_t wc = static_cast<std::uint32_t>(st.x[0]);
        st.x[0] = (wc < 128) ? static_cast<std::uint64_t>(wc) : static_cast<std::uint64_t>(-1LL);
    }, nullptr, false, 1);
    (void)t.RegisterFast("__ctype_get_mb_cur_max", "libc.so", [](void*, GuestCpuState& st) { st.x[0] = 1; }, nullptr, false, 0);
    (void)t.RegisterFast("localeconv", "libc.so", [](void* p, GuestCpuState& st) { st.x[0] = static_cast<BionicContext*>(p)->data.lconv_va; }, ctx.get(), false, 0);
    (void)t.RegisterFast("setlocale", "libc.so", [](void* p, GuestCpuState& st) { st.x[0] = static_cast<BionicContext*>(p)->data.locale_str_va; }, ctx.get(), false, 2);
    (void)t.RegisterFast("newlocale", "libc.so", [](void*, GuestCpuState& st) { st.x[0] = 1; }, nullptr, false, 3);
    (void)t.RegisterFast("uselocale", "libc.so", [](void*, GuestCpuState& st) { st.x[0] = 1; }, nullptr, false, 1);
    (void)t.RegisterFast("freelocale", "libc.so", [](void*, GuestCpuState& st) { st.x[0] = 0; }, nullptr, false, 1);
    (void)t.RegisterFast("towlower_l", "libc.so", [](void*, GuestCpuState& st) {
        st.x[0] = static_cast<std::uint64_t>(AsciiLower(static_cast<int>(st.x[0])));
    }, nullptr, false, 2);
    (void)t.RegisterFast("towupper_l", "libc.so", [](void*, GuestCpuState& st) {
        st.x[0] = static_cast<std::uint64_t>(AsciiUpper(static_cast<int>(st.x[0])));
    }, nullptr, false, 2);
    static constexpr struct { const char* name; int (*pred)(int); } kIswTable[] = {
        {"iswalpha_l", std::isalpha}, {"iswcntrl_l", std::iscntrl}, {"iswdigit_l", std::isdigit},
        {"iswlower_l", std::islower}, {"iswprint_l", std::isprint}, {"iswpunct_l", std::ispunct},
        {"iswspace_l", std::isspace}, {"iswupper_l", std::isupper}, {"iswxdigit_l", std::isxdigit},
    };
    for (const auto& e : kIswTable) {
        (void)t.Register(e.name, "libc.so", [fn = e.pred](GuestCpuState& st) {
            st.x[0] = fn(static_cast<unsigned char>(st.x[0])) ? 1ULL : 0ULL;
        }, false, 2);
    }
    (void)t.RegisterFast("iswblank_l", "libc.so", [](void*, GuestCpuState& st) {
        st.x[0] = (st.x[0] == ' ' || st.x[0] == '\t') ? 1ULL : 0ULL;
    }, nullptr, false, 2);

    static constexpr const char* kRemainingLocale[] = {
        "fnmatch", "mbrlen", "mbrtowc", "mbtowc", "wcrtomb", "mbsrtowcs", "mbsnrtowcs",
        "wcsrtombs", "wcsnrtombs", "swprintf", "getwc", "fputwc", "ungetwc",
        "strcoll_l", "strxfrm_l", "wcscoll_l", "wcsxfrm_l",
    };
    for (const char* s : kRemainingLocale) {
        (void)t.Register(s, "libc.so", [s](GuestCpuState& st) {
            log::Debug("BionicLocale", std::string("Thunk invoked: ") + s);
            st.x[0] = 0;
        });
    }
}

} // namespace nemc::thunk::bionic
