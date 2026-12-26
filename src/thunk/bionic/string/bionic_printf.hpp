// SPDX-License-Identifier: Apache-2.0
// Zero-alloc stack-buffered AAPCS64 printf and va_list formatter for Bionic stdio/liblog shims.
#pragma once

#include "thunk/bionic/bionic_internal.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>

namespace nemc::thunk::bionic::detail {

struct AArch64VaList {
    GuestAddr stack = 0;
    GuestAddr gr_top = 0;
    GuestAddr vr_top = 0;
    std::int32_t gr_offs = 0;
    std::int32_t vr_offs = 0;
};
static_assert(sizeof(AArch64VaList) == 32, "AAPCS64 va_list must be 32 bytes");

struct VarargCursor {
    const BionicContext& ctx;
    const GuestCpuState* direct_st = nullptr;
    std::size_t gp_idx = 0;
    std::size_t fp_idx = 0;
    std::size_t stack_idx = 0;
    bool use_va_list = false;
    AArch64VaList va{};

    std::uint64_t NextInt() noexcept {
        if (use_va_list) {
            if (va.gr_offs < 0) {
                const std::int32_t offs = va.gr_offs;
                va.gr_offs += 8;
                if (va.gr_offs <= 0) {
                    const GuestAddr addr = static_cast<GuestAddr>(static_cast<std::int64_t>(va.gr_top) + offs);
                    std::uint64_t v = 0;
                    if (ctx.arena.Contains(addr, 8)) std::memcpy(&v, ctx.arena.HostPtr(addr), 8);
                    return v;
                }
            }
            std::uint64_t v = 0;
            if (ctx.arena.Contains(va.stack, 8)) std::memcpy(&v, ctx.arena.HostPtr(va.stack), 8);
            va.stack += 8;
            return v;
        }
        if (gp_idx < 8) return direct_st->x[gp_idx++];
        const GuestAddr slot = direct_st->sp + static_cast<std::uint64_t>(stack_idx++) * 8ULL;
        std::uint64_t v = 0;
        if (slot != 0 && ctx.arena.Contains(slot, 8)) std::memcpy(&v, ctx.arena.HostPtr(slot), 8);
        return v;
    }

    double NextDouble() noexcept {
        if (use_va_list) {
            if (va.vr_offs < 0) {
                const std::int32_t offs = va.vr_offs;
                va.vr_offs += 16;
                if (va.vr_offs <= 0) {
                    const GuestAddr addr = static_cast<GuestAddr>(static_cast<std::int64_t>(va.vr_top) + offs);
                    double v = 0.0;
                    if (ctx.arena.Contains(addr, 8)) std::memcpy(&v, ctx.arena.HostPtr(addr), 8);
                    return v;
                }
            }
            double v = 0.0;
            if (ctx.arena.Contains(va.stack, 8)) std::memcpy(&v, ctx.arena.HostPtr(va.stack), 8);
            va.stack += 8;
            return v;
        }
        if (fp_idx < 8) return direct_st->GetD(fp_idx++);
        const GuestAddr slot = direct_st->sp + static_cast<std::uint64_t>(stack_idx++) * 8ULL;
        double v = 0.0;
        if (slot != 0 && ctx.arena.Contains(slot, 8)) std::memcpy(&v, ctx.arena.HostPtr(slot), 8);
        return v;
    }
};

struct PrintfSink {
    static constexpr std::size_t kStackCap = 512;
    char stack_buf[kStackCap]{};
    std::size_t stack_len = 0;
    std::string heap_buf;
    bool spilled = false;

    void Push(char c) {
        if (!spilled && stack_len < kStackCap) { stack_buf[stack_len++] = c; return; }
        Spill();
        heap_buf.push_back(c);
    }
    void Append(const char* p, std::size_t n) {
        if (n == 0) return;
        if (!spilled && stack_len + n <= kStackCap) {
            std::memcpy(stack_buf + stack_len, p, n);
            stack_len += n;
            return;
        }
        Spill();
        heap_buf.append(p, n);
    }
    void Append(std::string_view sv) { Append(sv.data(), sv.size()); }
    [[nodiscard]] std::string_view View() const noexcept {
        return spilled ? std::string_view(heap_buf) : std::string_view(stack_buf, stack_len);
    }

private:
    void Spill() {
        if (spilled) return;
        heap_buf.reserve(kStackCap * 2U);
        heap_buf.assign(stack_buf, stack_len);
        spilled = true;
    }
};

inline std::string_view ReadGuestCStringViewFast(const BionicContext& ctx,
                                                 GuestAddr va,
                                                 std::size_t max_len,
                                                 std::string& fallback) {
    if (va == 0) return {};
    const std::size_t avail = ctx.arena.ContiguousReadableBytes(va, max_len);
    if (avail > 0) {
        const auto* base = reinterpret_cast<const char*>(ctx.arena.HostPtr(va));
        const void* nul = std::memchr(base, '\0', avail);
        if (nul != nullptr) {
            return std::string_view(base, static_cast<std::size_t>(static_cast<const char*>(nul) - base));
        }
        if (avail == max_len) return std::string_view(base, max_len);
    }
    fallback = ctx.ReadGuestCString(va, max_len);
    return fallback;
}

inline void FormatIntoSink(const BionicContext& ctx, std::string_view fmt, VarargCursor& cur, PrintfSink& out) {
    for (std::size_t i = 0; i < fmt.size(); ++i) {
        if (fmt[i] != '%' || i + 1 >= fmt.size()) { out.Push(fmt[i]); continue; }
        ++i;
        if (fmt[i] == '%') { out.Push('%'); continue; }

        char spec[48]{};
        std::size_t sp = 0;
        auto push_spec = [&](char c) { if (sp + 4 < sizeof(spec)) spec[sp++] = c; };
        push_spec('%');
        while (i < fmt.size() && std::strchr("-+ #0", fmt[i]) != nullptr) push_spec(fmt[i++]);
        if (i < fmt.size() && fmt[i] == '*') {
            const int w = static_cast<int>(cur.NextInt());
            const int n = std::snprintf(spec + sp, sizeof(spec) - sp - 4, "%d", w);
            if (n > 0) sp += static_cast<std::size_t>(std::min<int>(n, static_cast<int>(sizeof(spec) - sp - 4)));
            ++i;
        } else {
            while (i < fmt.size() && fmt[i] >= '0' && fmt[i] <= '9') push_spec(fmt[i++]);
        }
        if (i < fmt.size() && fmt[i] == '.') {
            push_spec('.');
            ++i;
            if (i < fmt.size() && fmt[i] == '*') {
                const int p = static_cast<int>(cur.NextInt());
                const int n = std::snprintf(spec + sp, sizeof(spec) - sp - 4, "%d", p);
                if (n > 0) sp += static_cast<std::size_t>(std::min<int>(n, static_cast<int>(sizeof(spec) - sp - 4)));
                ++i;
            } else {
                while (i < fmt.size() && fmt[i] >= '0' && fmt[i] <= '9') push_spec(fmt[i++]);
            }
        }
        bool is_long = false;
        while (i < fmt.size() && (fmt[i] == 'l' || fmt[i] == 'h' || fmt[i] == 'z' || fmt[i] == 't' || fmt[i] == 'j')) {
            if (fmt[i] == 'l' || fmt[i] == 'z' || fmt[i] == 't' || fmt[i] == 'j') is_long = true;
            ++i;
        }
        if (i >= fmt.size()) break;

        char buf[256]{};
        const char conv = fmt[i];
        switch (conv) {
            case 's': {
                const GuestAddr p = cur.NextInt();
                std::string s_fb;
                const std::string_view sv = (p != 0) ? ReadGuestCStringViewFast(ctx, p, 4096, s_fb) : std::string_view("(null)");
                if (sp == 1U) {
                    out.Append(sv);
                } else {
                    spec[sp++] = 's'; spec[sp] = '\0';
                    const char* cstr = (p != 0 && s_fb.empty() && ctx.arena.Contains(p, sv.size() + 1U) &&
                                        sv.data()[sv.size()] == '\0')
                        ? sv.data() : (s_fb.empty() ? (s_fb = std::string(sv), s_fb.c_str()) : s_fb.c_str());
                    const int n = std::snprintf(buf, sizeof(buf), spec, cstr);
                    if (n > 0 && static_cast<std::size_t>(n) < sizeof(buf)) out.Append(buf, static_cast<std::size_t>(n));
                    else out.Append(sv);
                }
                break;
            }
            case 'd': case 'i': {
                const std::uint64_t v = cur.NextInt();
                const long long sv = is_long ? static_cast<long long>(v) : static_cast<long long>(static_cast<std::int32_t>(v));
                spec[sp++] = 'l'; spec[sp++] = 'l'; spec[sp++] = 'd'; spec[sp] = '\0';
                const int n = std::snprintf(buf, sizeof(buf), spec, sv);
                if (n > 0) out.Append(buf, std::min<std::size_t>(static_cast<std::size_t>(n), sizeof(buf) - 1U));
                break;
            }
            case 'u': case 'x': case 'X': case 'o': {
                const std::uint64_t v = cur.NextInt();
                const unsigned long long uv = is_long ? static_cast<unsigned long long>(v)
                                                      : static_cast<unsigned long long>(static_cast<std::uint32_t>(v));
                spec[sp++] = 'l'; spec[sp++] = 'l'; spec[sp++] = conv; spec[sp] = '\0';
                const int n = std::snprintf(buf, sizeof(buf), spec, uv);
                if (n > 0) out.Append(buf, std::min<std::size_t>(static_cast<std::size_t>(n), sizeof(buf) - 1U));
                break;
            }
            case 'p': {
                const int n = std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(cur.NextInt()));
                if (n > 0) out.Append(buf, std::min<std::size_t>(static_cast<std::size_t>(n), sizeof(buf) - 1U));
                break;
            }
            case 'c':
                out.Push(static_cast<char>(cur.NextInt() & 0xFFU));
                break;
            case 'f': case 'F': case 'e': case 'E': case 'g': case 'G': {
                spec[sp++] = conv; spec[sp] = '\0';
                const int n = std::snprintf(buf, sizeof(buf), spec, cur.NextDouble());
                if (n > 0) out.Append(buf, std::min<std::size_t>(static_cast<std::size_t>(n), sizeof(buf) - 1U));
                break;
            }
            default:
                out.Push('%');
                out.Push(conv);
                break;
        }
    }
}

inline void WriteBoundedCString(const BionicContext& ctx, GuestAddr dst, std::size_t cap, std::string_view out) noexcept {
    if (cap == 0 || dst == 0) return;
    const std::size_t n = std::min(out.size(), cap - 1U);
    if (!ctx.arena.IsWritable(dst, n + 1U)) return;
    std::uint8_t* p = ctx.arena.HostPtr(dst);
    if (n > 0) std::memcpy(p, out.data(), n);
    p[n] = 0;
}

inline std::size_t FormatGuestPrintfToGuest(const BionicContext& ctx, const GuestCpuState& st,
                                            GuestAddr fmt_va, std::size_t first_gp_reg,
                                            GuestAddr dst_va, std::size_t dst_cap, bool unbounded = false) {
    std::string fmt_fb;
    const std::string_view fmt = ReadGuestCStringViewFast(ctx, fmt_va, 2048, fmt_fb);
    VarargCursor cur{ctx, &st, first_gp_reg, 0, 0, false, {}};
    PrintfSink sink;
    FormatIntoSink(ctx, fmt, cur, sink);
    const std::string_view view = sink.View();
    if (unbounded) {
        if (dst_va != 0) {
            if (!view.empty()) (void)ctx.WriteGuestBytes(dst_va, view.data(), view.size());
            const char nul = '\0';
            (void)ctx.WriteGuestBytes(dst_va + view.size(), &nul, 1);
        }
    } else {
        WriteBoundedCString(ctx, dst_va, dst_cap, view);
    }
    return view.size();
}

inline std::size_t FormatGuestVPrintfToGuest(const BionicContext& ctx, GuestAddr fmt_va, GuestAddr va_list_va,
                                             GuestAddr dst_va, std::size_t dst_cap, bool unbounded = false) {
    std::string fmt_fb;
    const std::string_view fmt = ReadGuestCStringViewFast(ctx, fmt_va, 2048, fmt_fb);
    PrintfSink sink;
    if (va_list_va != 0 && ctx.arena.Contains(va_list_va, sizeof(AArch64VaList))) {
        VarargCursor cur{ctx, nullptr, 0, 0, 0, true, {}};
        std::memcpy(&cur.va, ctx.arena.HostPtr(va_list_va), sizeof(AArch64VaList));
        FormatIntoSink(ctx, fmt, cur, sink);
    } else {
        sink.Append(fmt);
    }
    const std::string_view view = sink.View();
    if (unbounded) {
        if (dst_va != 0) {
            if (!view.empty()) (void)ctx.WriteGuestBytes(dst_va, view.data(), view.size());
            const char nul = '\0';
            (void)ctx.WriteGuestBytes(dst_va + view.size(), &nul, 1);
        }
    } else {
        WriteBoundedCString(ctx, dst_va, dst_cap, view);
    }
    return view.size();
}

inline std::string FormatGuestPrintf(const BionicContext& ctx, const GuestCpuState& st,
                                     std::string_view fmt, std::size_t first_gp_reg) {
    VarargCursor cur{ctx, &st, first_gp_reg, 0, 0, false, {}};
    PrintfSink sink;
    FormatIntoSink(ctx, fmt, cur, sink);
    return std::string(sink.View());
}

inline std::string FormatGuestVPrintf(const BionicContext& ctx, std::string_view fmt, GuestAddr va_list_va) {
    if (va_list_va == 0 || !ctx.arena.Contains(va_list_va, sizeof(AArch64VaList))) return std::string(fmt);
    VarargCursor cur{ctx, nullptr, 0, 0, 0, true, {}};
    std::memcpy(&cur.va, ctx.arena.HostPtr(va_list_va), sizeof(AArch64VaList));
    PrintfSink sink;
    FormatIntoSink(ctx, fmt, cur, sink);
    return std::string(sink.View());
}

} // namespace nemc::thunk::bionic::detail
