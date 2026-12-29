// SPDX-License-Identifier: Apache-2.0
// Allocates Guest Fastmem data buffers for Bionic globals (stdio, environ, _ctype_, opt*) and helpers.
#include "thunk/bionic/bionic_internal.hpp"
#include "thunk/bionic/io/bionic_virtual_paths.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>
#include <array>
#include <cstring>

namespace nemc::thunk::bionic {

namespace {

// Standard Android Bionic <ctype.h> ASCII bitmask flags.
constexpr std::uint8_t kCtypeU = 0x01; // upper
constexpr std::uint8_t kCtypeL = 0x02; // lower
constexpr std::uint8_t kCtypeN = 0x04; // digit
constexpr std::uint8_t kCtypeS = 0x08; // space
constexpr std::uint8_t kCtypeP = 0x10; // punct
constexpr std::uint8_t kCtypeC = 0x20; // cntrl
constexpr std::uint8_t kCtypeX = 0x40; // xdigit
constexpr std::uint8_t kCtypeB = 0x80; // blank (space)

std::array<std::uint8_t, 257> BuildBionicCtypeTable() {
    std::array<std::uint8_t, 257> tab{};
    tab[0] = 0; // EOF (-1)
    for (int c = 0; c < 128; ++c) {
        std::uint8_t m = 0;
        if (c >= 'A' && c <= 'Z') m |= kCtypeU;
        if (c >= 'a' && c <= 'z') m |= kCtypeL;
        if (c >= '0' && c <= '9') m |= kCtypeN;
        if (c == ' ' || (c >= '\t' && c <= '\r')) m |= kCtypeS;
        if (c == ' ') m |= kCtypeB;
        if (c < 0x20 || c == 0x7F) m |= kCtypeC;
        if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f')) m |= kCtypeX;
        if (c > 0x20 && c < 0x7F && !(m & (kCtypeU | kCtypeL | kCtypeN))) m |= kCtypeP;
        tab[static_cast<std::size_t>(c + 1)] = m;
    }
    return tab;
}

} // namespace

BionicContext::BionicContext(ThunkTable& table)
    : thunks(table), arena(table.arena()) {
    for (auto& ep : mutex_epochs) ep.store(1, std::memory_order_relaxed);
    env_vars["HOME"] = std::string(detail::kGuestDefaultCwd);
    env_vars["TMPDIR"] = std::string(detail::kGuestDefaultCwd);
    env_vars["ANDROID_DATA"] = "/data";
    env_vars["ANDROID_ROOT"] = "/system";
    env_vars["TRACY_NO_SYS_TRACE"] = "1";
}

Result<void> BionicContext::EnsureDataRegion() {
    if (data.initialized) return Result<void>::Ok();

    auto reg = arena.AllocateRegion(kPageSize64K, kPageSize64K, mem::Prot::RW);
    if (!reg) return Result<void>::Err(reg.error());

    const GuestAddr base = reg.value();
    std::uint8_t* mem = arena.HostPtr(base);
    if (!mem) return Result<void>::Err("Failed to map Bionic Guest data region");
    std::memset(mem, 0, kPageSize64K);

    data.base = base;
    // FILE __sF[3] (152 bytes per Bionic ARM64 __sFILE; reserve 256B spacing safely after 3*152B).
    constexpr std::uint64_t kBionicFileStride = 152ULL;
    data.sf_array_va = base + 0x0000ULL;
    const GuestAddr stdin_file  = data.sf_array_va + 0ULL * kBionicFileStride;
    const GuestAddr stdout_file = data.sf_array_va + 1ULL * kBionicFileStride;
    const GuestAddr stderr_file = data.sf_array_va + 2ULL * kBionicFileStride;

    data.stdin_ptr_va  = base + 0x0300ULL;
    data.stdout_ptr_va = base + 0x0308ULL;
    data.stderr_ptr_va = base + 0x0310ULL;
    std::memcpy(mem + 0x0300, &stdin_file, 8);
    std::memcpy(mem + 0x0308, &stdout_file, 8);
    std::memcpy(mem + 0x0310, &stderr_file, 8);

    // _ctype_ is `extern const char* _ctype_;` pointing to a 257-byte ASCII table.
    data.ctype_table_va = base + 0x0400ULL;
    data.ctype_ptr_va   = base + 0x0600ULL;
    const auto ctype_tab = BuildBionicCtypeTable();
    std::memcpy(mem + 0x0400, ctype_tab.data(), ctype_tab.size());
    std::memcpy(mem + 0x0600, &data.ctype_table_va, 8);

    // _tolower_tab_ and _toupper_tab_ are `const short*` pointing to 257-entry int16_t tables.
    data.tolower_table_va = base + 0x0700ULL;
    data.toupper_table_va = base + 0x0A00ULL;
    data.tolower_ptr_va   = base + 0x0D00ULL;
    data.toupper_ptr_va   = base + 0x0D08ULL;
    for (int i = 0; i < 257; ++i) {
        const int c = i - 1;
        const std::int16_t lo = (c >= 'A' && c <= 'Z') ? static_cast<std::int16_t>(c + 32)
                                                       : static_cast<std::int16_t>(c);
        const std::int16_t hi = (c >= 'a' && c <= 'z') ? static_cast<std::int16_t>(c - 32)
                                                       : static_cast<std::int16_t>(c);
        std::memcpy(mem + 0x0700 + static_cast<std::size_t>(i) * 2, &lo, 2);
        std::memcpy(mem + 0x0A00 + static_cast<std::size_t>(i) * 2, &hi, 2);
    }
    std::memcpy(mem + 0x0D00, &data.tolower_table_va, 8);
    std::memcpy(mem + 0x0D08, &data.toupper_table_va, 8);

    // `extern char** environ;` points to NULL-terminated array of Guest char* pointers.
    data.environ_array_va = base + 0x1000ULL; // 64 slots * 8B = 512B
    data.environ_ptr_va   = base + 0x1200ULL;
    std::memcpy(mem + 0x1200, &data.environ_array_va, 8);

    // getopt globals.
    data.optarg_va = base + 0x1210ULL;
    data.optind_va = base + 0x1218ULL;
    data.opterr_va = base + 0x121CULL;
    data.optopt_va = base + 0x1220ULL;
    const std::int32_t one = 1;
    std::memcpy(mem + 0x1218, &one, 4);
    std::memcpy(mem + 0x121C, &one, 4);

    // Fallback errno / h_errno slots when tpidr_el0 is unset.
    data.fallback_errno_va  = base + 0x1230ULL;
    data.fallback_herrno_va = base + 0x1234ULL;

    // Constant C strings & static buffers.
    data.empty_str_va      = base + 0x1300ULL;
    data.dot_str_va        = base + 0x1310ULL;
    data.locale_str_va     = base + 0x1320ULL;
    data.progname_va       = base + 0x1340ULL;
    data.static_tm_va      = base + 0x1400ULL;
    data.static_time_str_va = base + 0x1480ULL;
    data.strerror_buf_va   = base + 0x1500ULL;
    data.dlerror_buf_va    = base + 0x1600ULL;
    data.dladdr_str_va     = base + 0x1700ULL;
    std::memcpy(mem + 0x1310, ".", 2);
    std::memcpy(mem + 0x1320, "C", 2);
    std::memcpy(mem + 0x1340, "nemc-dev-runner", 16);

    // Standard C locale `struct lconv` (10 char* pointers followed by 14 char fields on LP64).
    data.lconv_va = base + 0x1800ULL;
    std::memcpy(mem + 0x1800, &data.dot_str_va, 8); // decimal_point = "."
    for (std::size_t i = 1; i < 10; ++i) {
        std::memcpy(mem + 0x1800 + i * 8, &data.empty_str_va, 8);
    }
    std::memset(mem + 0x1800 + 80, 0x7F, 14); // CHAR_MAX

    data.initialized = true;
    return Result<void>::Ok();
}

std::string BionicContext::ReadGuestCString(GuestAddr addr, std::size_t max_len) const {
    return arena.ReadCString(addr, max_len);
}

bool BionicContext::WriteGuestBytes(GuestAddr addr, const void* src, std::size_t len) const {
    return arena.WriteBytes(addr, src, len);
}

Result<std::uint64_t> BionicContext::InvokeGuestCallback(GuestAddr fn,
                                                         std::uint64_t x0,
                                                         std::uint64_t x1,
                                                         std::uint64_t x2,
                                                         std::uint64_t x3) {
    if (fn == 0) return Result<std::uint64_t>::Err("Null guest callback address");
    if (auto* inv = thunks.callback_invoker()) {
        return inv->InvokeGuestCallback(fn, x0, x1, x2, x3);
    }
    std::function<std::uint64_t(GuestAddr, std::uint64_t, std::uint64_t, std::uint64_t)> fallback;
    {
        std::lock_guard<std::mutex> lk(dl_mu);
        fallback = dl_hooks.call_guest_fn;
    }
    if (fallback) {
        return Result<std::uint64_t>::Ok(fallback(fn, x0, x1, x2));
    }
    return Result<std::uint64_t>::Err("No IGuestCallbackInvoker bound to ThunkTable");
}

GuestAddr BionicContext::GetErrnoSlot(const GuestCpuState& st) const {
    if (st.tpidr_el0 != 0 && arena.Contains(st.tpidr_el0 + kTlsSlotErrnoOffset, 4)) {
        return st.tpidr_el0 + kTlsSlotErrnoOffset;
    }
    return data.fallback_errno_va;
}

GuestAddr BionicContext::GetHErrnoSlot(const GuestCpuState& st) const {
    if (st.tpidr_el0 != 0 && arena.Contains(st.tpidr_el0 + kTlsSlotHErrnoOffset, 4)) {
        return st.tpidr_el0 + kTlsSlotHErrnoOffset;
    }
    return data.fallback_herrno_va;
}

void BionicContext::SetGuestErrno(const GuestCpuState& st, int err) const {
    const GuestAddr slot = GetErrnoSlot(st);
    const std::int32_t v = static_cast<std::int32_t>(err);
    (void)WriteGuestBytes(slot, &v, sizeof(v));
}

void BionicContext::SyncEnvironArrayLocked() {
    if (!data.initialized) return;
    std::uint8_t* arr = arena.HostPtr(data.environ_array_va);
    if (!arr) return;
    std::size_t idx = 0;
    constexpr std::size_t kMaxEnvEntries = 63;
    for (const auto& [k, v] : env_vars) {
        if (idx >= kMaxEnvEntries) break;
        const std::string kv = k + "=" + v;
        const GuestAddr str_va = AllocGuestCString(kv);
        if (str_va == 0) break;
        std::memcpy(arr + idx * 8, &str_va, 8);
        ++idx;
    }
    const GuestAddr nul = 0;
    std::memcpy(arr + idx * 8, &nul, 8);
}

Result<void> RegisterBionicDataSubmodule(const std::shared_ptr<BionicContext>& ctx) {
    if (auto res = ctx->EnsureDataRegion(); !res) return res;
    auto& t = ctx->thunks;
    const auto& d = ctx->data;

    (void)t.RegisterDataSymbol("__sF", "libc.so", d.sf_array_va);
    (void)t.RegisterDataSymbol("stdin", "libc.so", d.stdin_ptr_va);
    (void)t.RegisterDataSymbol("stdout", "libc.so", d.stdout_ptr_va);
    (void)t.RegisterDataSymbol("stderr", "libc.so", d.stderr_ptr_va);
    (void)t.RegisterDataSymbol("_ctype_", "libc.so", d.ctype_ptr_va);
    (void)t.RegisterDataSymbol("_tolower_tab_", "libc.so", d.tolower_ptr_va);
    (void)t.RegisterDataSymbol("_toupper_tab_", "libc.so", d.toupper_ptr_va);
    (void)t.RegisterDataSymbol("environ", "libc.so", d.environ_ptr_va);
    (void)t.RegisterDataSymbol("optarg", "libc.so", d.optarg_va);
    (void)t.RegisterDataSymbol("optind", "libc.so", d.optind_va);
    (void)t.RegisterDataSymbol("opterr", "libc.so", d.opterr_va);
    (void)t.RegisterDataSymbol("optopt", "libc.so", d.optopt_va);
    return Result<void>::Ok();
}

} // namespace nemc::thunk::bionic
