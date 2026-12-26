// SPDX-License-Identifier: Apache-2.0
// Implements real POSIX-compatible strftime/strftime_l, mktime, timegm, difftime, asctime, and ctime.
#pragma once

#include "thunk/bionic/bionic_internal.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <memory>
#include <string>
#include <vector>

namespace nemc::thunk::bionic::detail {

inline bool ReadGuestTmRaw(const BionicContext& ctx, GuestAddr src, std::tm& out) noexcept {
    if (src == 0 || !ctx.arena.Contains(src, 36)) return false;
    std::int32_t f[9]{};
    std::memcpy(f, ctx.arena.HostPtr(src), sizeof(f));
    out = std::tm{};
    out.tm_sec = f[0];   out.tm_min = f[1];  out.tm_hour = f[2];
    out.tm_mday = f[3];  out.tm_mon = f[4];  out.tm_year = f[5];
    out.tm_wday = f[6];  out.tm_yday = f[7]; out.tm_isdst = f[8];
    return true;
}

inline void WriteGuestTmFields(const BionicContext& ctx, GuestAddr dst, const std::tm& src) {
    if (dst == 0 || !ctx.arena.IsWritable(dst, 56)) return;
    std::uint8_t buf[56]{};
    const std::int32_t fields[9] = {
        src.tm_sec, src.tm_min, src.tm_hour, src.tm_mday, src.tm_mon,
        src.tm_year, src.tm_wday, src.tm_yday, src.tm_isdst,
    };
    std::memcpy(buf, fields, sizeof(fields));
    (void)ctx.WriteGuestBytes(dst, buf, sizeof(buf));
}

inline std::tm ClampTmForStrftime(std::tm t) noexcept {
    t.tm_sec  = std::clamp(t.tm_sec,  0, 60);
    t.tm_min  = std::clamp(t.tm_min,  0, 59);
    t.tm_hour = std::clamp(t.tm_hour, 0, 23);
    t.tm_mday = std::clamp(t.tm_mday, 1, 31);
    t.tm_mon  = std::clamp(t.tm_mon,  0, 11);
    t.tm_wday = std::clamp(t.tm_wday, 0, 6);
    t.tm_yday = std::clamp(t.tm_yday, 0, 365);
    return t;
}

inline std::string TranslatePosixStrftimeFmt(std::string_view fmt, const std::tm& tm_val) {
    std::string out;
    out.reserve(fmt.size() + 16);
    for (std::size_t i = 0; i < fmt.size(); ++i) {
        if (fmt[i] != '%' || i + 1 >= fmt.size()) {
            out.push_back(fmt[i]);
            continue;
        }
        ++i;
        // Strip optional POSIX/GNU modifier flags (-, _, 0, +, ^, #, E, O) that MSVC CRT rejects.
        while (i < fmt.size() && (fmt[i] == '-' || fmt[i] == '_' || fmt[i] == '0' ||
                                  fmt[i] == '+' || fmt[i] == '^' || fmt[i] == '#' ||
                                  fmt[i] == 'E' || fmt[i] == 'O')) {
            ++i;
        }
        if (i >= fmt.size()) break;
        const char c = fmt[i];
        char tmp[32]{};
        switch (c) {
            case '%': out += "%%"; break;
            case 'F': out += "%Y-%m-%d"; break;
            case 'T': out += "%H:%M:%S"; break;
            case 'R': out += "%H:%M"; break;
            case 'D': out += "%m/%d/%y"; break;
            case 'h': out += "%b"; break;
            case 'n': out.push_back('\n'); break;
            case 't': out.push_back('\t'); break;
            case 'e': std::snprintf(tmp, sizeof(tmp), "%2d", tm_val.tm_mday); out += tmp; break;
            case 'k': std::snprintf(tmp, sizeof(tmp), "%2d", tm_val.tm_hour); out += tmp; break;
            case 'l': {
                const int h12 = (tm_val.tm_hour % 12 == 0) ? 12 : (tm_val.tm_hour % 12);
                std::snprintf(tmp, sizeof(tmp), "%2d", h12);
                out += tmp;
                break;
            }
            case 'u': {
                const int iso_wday = (tm_val.tm_wday == 0) ? 7 : tm_val.tm_wday;
                std::snprintf(tmp, sizeof(tmp), "%d", iso_wday);
                out += tmp;
                break;
            }
            case 'C': std::snprintf(tmp, sizeof(tmp), "%02d", (tm_val.tm_year + 1900) / 100); out += tmp; break;
            case 's': {
                std::tm copy = tm_val;
                const std::time_t epoch = std::mktime(&copy);
                std::snprintf(tmp, sizeof(tmp), "%lld", static_cast<long long>(epoch));
                out += tmp;
                break;
            }
            case 'P': out += (tm_val.tm_hour < 12) ? "am" : "pm"; break;
            case 'a': case 'A': case 'b': case 'B': case 'c': case 'd': case 'H': case 'I':
            case 'j': case 'm': case 'M': case 'p': case 'S': case 'U': case 'w': case 'W':
            case 'x': case 'X': case 'y': case 'Y': case 'z': case 'Z':
                out.push_back('%');
                out.push_back(c);
                break;
            default:
                out.push_back(c);
                break;
        }
    }
    return out;
}

inline std::size_t FormatGuestStrftime(const BionicContext& ctx,
                                       GuestAddr dst,
                                       std::size_t maxsize,
                                       GuestAddr fmt_va,
                                       GuestAddr tm_va) {
    if (dst == 0 || maxsize == 0 || fmt_va == 0) return 0;
    std::tm tm_val{};
    if (!ReadGuestTmRaw(ctx, tm_va, tm_val)) return 0;
    const std::tm safe_tm = ClampTmForStrftime(tm_val);
    const std::string raw_fmt = ctx.ReadGuestCString(fmt_va, 1024);
    const std::string safe_fmt = TranslatePosixStrftimeFmt(raw_fmt, safe_tm);
    const std::size_t cap = std::min<std::size_t>(maxsize, 4096U);
    std::vector<char> buf(cap, '\0');
    const std::size_t n = std::strftime(buf.data(), buf.size(), safe_fmt.c_str(), &safe_tm);
    if (n == 0 && !safe_fmt.empty()) return 0;
    if (!ctx.WriteGuestBytes(dst, buf.data(), n + 1U)) return 0;
    return n;
}

inline void RegisterTimeFormatThunks(const std::shared_ptr<BionicContext>& ctx) {
    auto& t = ctx->thunks;
    auto do_strftime = [ctx](GuestCpuState& st) {
        st.x[0] = FormatGuestStrftime(*ctx, st.x[0], static_cast<std::size_t>(st.x[1]), st.x[2], st.x[3]);
    };
    (void)t.Register("strftime", "libc.so", do_strftime, false);
    (void)t.Register("strftime_l", "libc.so", do_strftime, false);

    (void)t.Register("mktime", "libc.so", [ctx](GuestCpuState& st) {
        std::tm tm_val{};
        if (!ReadGuestTmRaw(*ctx, st.x[0], tm_val)) { st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        const std::time_t res = std::mktime(&tm_val);
        if (res != static_cast<std::time_t>(-1)) WriteGuestTmFields(*ctx, st.x[0], tm_val);
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(res));
    }, false);

    (void)t.Register("timegm", "libc.so", [ctx](GuestCpuState& st) {
        std::tm tm_val{};
        if (!ReadGuestTmRaw(*ctx, st.x[0], tm_val)) { st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
#ifdef _WIN32
        const std::time_t res = ::_mkgmtime(&tm_val);
#else
        const std::time_t res = ::timegm(&tm_val);
#endif
        if (res != static_cast<std::time_t>(-1)) WriteGuestTmFields(*ctx, st.x[0], tm_val);
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(res));
    }, false);

    (void)t.Register("difftime", "libc.so", [](GuestCpuState& st) {
        st.SetD(0, std::difftime(static_cast<std::time_t>(static_cast<std::int64_t>(st.x[0])),
                                 static_cast<std::time_t>(static_cast<std::int64_t>(st.x[1]))));
    }, true);

    auto do_asctime = [ctx](GuestCpuState& st, GuestAddr dst_va) {
        std::tm tm_val{};
        if (!ReadGuestTmRaw(*ctx, st.x[0], tm_val) || dst_va == 0) { st.x[0] = 0; return; }
        const std::tm safe_tm = ClampTmForStrftime(tm_val);
        char buf[64]{};
        const std::size_t n = std::strftime(buf, sizeof(buf), "%a %b %d %H:%M:%S %Y\n", &safe_tm);
        st.x[0] = (n > 0 && ctx->WriteGuestBytes(dst_va, buf, n + 1U)) ? dst_va : 0ULL;
    };
    (void)t.Register("asctime", "libc.so", [ctx, do_asctime](GuestCpuState& st) {
        do_asctime(st, ctx->data.static_time_str_va);
    }, false);
    (void)t.Register("asctime_r", "libc.so", [do_asctime](GuestCpuState& st) {
        do_asctime(st, st.x[1]);
    }, false);

    auto do_ctime = [ctx](GuestCpuState& st, GuestAddr dst_va) {
        std::int64_t tsec = 0;
        if (st.x[0] == 0 || !ctx->arena.ReadBytes(st.x[0], &tsec, 8) || dst_va == 0) { st.x[0] = 0; return; }
        std::tm tm_val{};
        const std::time_t tt = static_cast<std::time_t>(tsec);
#ifdef _WIN32
        const bool ok = (::localtime_s(&tm_val, &tt) == 0);
#else
        const bool ok = (::localtime_r(&tt, &tm_val) != nullptr);
#endif
        if (!ok) { st.x[0] = 0; return; }
        char buf[64]{};
        const std::size_t n = std::strftime(buf, sizeof(buf), "%a %b %d %H:%M:%S %Y\n", &tm_val);
        st.x[0] = (n > 0 && ctx->WriteGuestBytes(dst_va, buf, n + 1U)) ? dst_va : 0ULL;
    };
    (void)t.Register("ctime", "libc.so", [ctx, do_ctime](GuestCpuState& st) {
        do_ctime(st, ctx->data.static_time_str_va);
    }, false);
    (void)t.Register("ctime_r", "libc.so", [do_ctime](GuestCpuState& st) {
        do_ctime(st, st.x[1]);
    }, false);
    (void)t.Register("tzset", "libc.so", [](GuestCpuState& st) { st.x[0] = 0; }, false);
}

} // namespace nemc::thunk::bionic::detail
