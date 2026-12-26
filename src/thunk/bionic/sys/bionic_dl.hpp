// SPDX-License-Identifier: Apache-2.0
// Private libdl.so thunk registration helper used by bionic_sys.cpp.
#pragma once

#include "thunk/bionic/bionic_internal.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace nemc::thunk::bionic::detail {

inline void RegisterLibdlShims(const std::shared_ptr<BionicContext>& ctx) {
    auto& t = ctx->thunks;
    (void)t.Register("dlopen", "libdl.so", [ctx](GuestCpuState& st) {
        const std::string name = (st.x[0] != 0) ? ctx->ReadGuestCString(st.x[0], 512) : std::string{};
        std::lock_guard<std::mutex> lk(ctx->dl_mu);
        const GuestAddr h = ctx->dl_hooks.dlopen_fn ? ctx->dl_hooks.dlopen_fn(name) : (name.empty() ? 0xD1000001ULL : 0ULL);
        ctx->last_dlerror_by_tid[st.tpidr_el0] = (h == 0) ? ("dlopen failed: " + name) : std::string{};
        st.x[0] = h;
    });
    (void)t.Register("dlsym", "libdl.so", [ctx](GuestCpuState& st) {
        const std::string sym = ctx->ReadGuestCString(st.x[1], 512);
        GuestAddr addr = 0;
        {
            std::lock_guard<std::mutex> lk(ctx->dl_mu);
            if (ctx->dl_hooks.dlsym_fn) addr = ctx->dl_hooks.dlsym_fn(st.x[0], sym);
            if (addr == 0) addr = ctx->thunks.FindStubAddr(sym);
            ctx->last_dlerror_by_tid[st.tpidr_el0] = (addr == 0) ? ("dlsym symbol not found: " + sym) : std::string{};
        }
        st.x[0] = addr;
    });
    (void)t.Register("dlclose", "libdl.so", [](GuestCpuState& st) { st.x[0] = 0; });
    (void)t.Register("dlerror", "libdl.so", [ctx](GuestCpuState& st) {
        std::lock_guard<std::mutex> lk(ctx->dl_mu);
        auto it = ctx->last_dlerror_by_tid.find(st.tpidr_el0);
        if (it == ctx->last_dlerror_by_tid.end() || it->second.empty()) { st.x[0] = 0; return; }
        const std::size_t n = std::min<std::size_t>(it->second.size(), 255);
        (void)ctx->WriteGuestBytes(ctx->data.dlerror_buf_va, it->second.c_str(), n);
        const char nul = '\0';
        (void)ctx->WriteGuestBytes(ctx->data.dlerror_buf_va + n, &nul, 1);
        it->second.clear();
        st.x[0] = ctx->data.dlerror_buf_va;
    });
    (void)t.Register("dladdr", "libdl.so", [ctx](GuestCpuState& st) {
        DlSymbolInfo info{};
        bool ok = false;
        { std::lock_guard<std::mutex> lk(ctx->dl_mu); ok = ctx->dl_hooks.dladdr_fn && ctx->dl_hooks.dladdr_fn(st.x[0], info); }
        if (!ok || st.x[1] == 0 || !ctx->arena.IsWritable(st.x[1], 32)) { st.x[0] = 0; return; }
        (void)ctx->WriteGuestBytes(ctx->data.dladdr_str_va, info.module_name.c_str(),
                                   std::min<std::size_t>(info.module_name.size(), 255) + 1);
        const std::uint64_t dl_info[4] = {ctx->data.dladdr_str_va, info.module_base, 0, info.symbol_addr};
        (void)ctx->WriteGuestBytes(st.x[1], dl_info, sizeof(dl_info));
        st.x[0] = 1;
    });
    (void)t.Register("dl_iterate_phdr", "libdl.so", [ctx](GuestCpuState& st) {
        const GuestAddr cb_va = st.x[0], user_data = st.x[1];
        std::vector<DlPhdrEntry> mods;
        { std::lock_guard<std::mutex> lk(ctx->dl_mu); if (ctx->dl_hooks.list_modules_fn) mods = ctx->dl_hooks.list_modules_fn(); }
        std::uint64_t result_rc = 0;
        if (cb_va != 0 && !mods.empty()) {
            if (const GuestAddr info_va = ctx->GuestMalloc(64); info_va != 0) {
                for (const auto& entry : mods) {
                    const GuestAddr name_va = ctx->AllocGuestCString(entry.name);
                    std::uint8_t buf[64]{};
                    std::memcpy(buf + 0, &entry.load_bias, 8);
                    std::memcpy(buf + 8, &name_va, 8);
                    std::memcpy(buf + 16, &entry.phdr_addr, 8);
                    std::memcpy(buf + 24, &entry.phnum, 2);
                    (void)ctx->WriteGuestBytes(info_va, buf, sizeof(buf));
                    auto rc = ctx->InvokeGuestCallback(cb_va, info_va, 64, user_data);
                    ctx->GuestFree(name_va);
                    if (!rc) { log::Error("BionicDl", "dl_iterate_phdr callback failed: " + rc.error()); break; }
                    if (rc.value() != 0) { result_rc = rc.value(); break; }
                }
                ctx->GuestFree(info_va);
            }
        }
        st.x[0] = result_rc;
    });
}

} // namespace nemc::thunk::bionic::detail
