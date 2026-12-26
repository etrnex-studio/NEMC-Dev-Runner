// SPDX-License-Identifier: Apache-2.0
// Implements thread-safe on-demand AAssetManager/AAsset/AAssetDir NDK thunks and telemetry.
#include "thunk/android/asset_manager_shim.hpp"
#include "nemc/common/atomic_file.hpp"
#include "thunk/android/asset_manager_state.hpp"

#include <algorithm>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace nemc::thunk::android {

namespace {

std::mutex g_asset_state_mu;
std::unordered_map<const ThunkTable*, std::weak_ptr<detail::AssetManagerState>> g_asset_states;

} // namespace

AssetManagerStats QueryAssetManagerStats(const ThunkTable& thunks) noexcept {
    std::shared_ptr<detail::AssetManagerState> state;
    {
        std::lock_guard<std::mutex> lk(g_asset_state_mu);
        if (auto it = g_asset_states.find(&thunks); it != g_asset_states.end()) {
            state = it->second.lock();
        }
    }
    if (!state) return {};
    return state->SnapshotStats();
}

void RegisterAssetManagerShims(ThunkTable& thunks, const AndroidShimConfig& cfg) {
    auto state = std::make_shared<detail::AssetManagerState>(thunks.arena(), cfg);
    {
        std::lock_guard<std::mutex> lk(g_asset_state_mu);
        for (auto it = g_asset_states.begin(); it != g_asset_states.end();) {
            if (it->second.expired()) it = g_asset_states.erase(it);
            else ++it;
        }
        g_asset_states[&thunks] = state;
    }

    (void)thunks.Register("AAssetManager_fromJava", "libandroid.so", [state](GuestCpuState& st) {
        state->from_java_calls.fetch_add(1, std::memory_order_relaxed);
        st.x[0] = detail::kAssetManagerHandle;
    }, false, 2);

    (void)thunks.Register("AAssetManager_open", "libandroid.so", [state](GuestCpuState& st) {
        char path_buf[1024];
        std::string fallback;
        const std::string_view path = state->ReadGuestPathFast(st.x[1], path_buf, sizeof(path_buf), fallback);
        state->open_calls.fetch_add(1, std::memory_order_relaxed);
        if (path.empty()) {
            state->open_misses.fetch_add(1, std::memory_order_relaxed);
            st.x[0] = 0;
            return;
        }
        std::uint64_t size = 0;
        bool found = false;
        if (state->provider) {
            if (auto sz = state->provider->GetAssetSize(path); sz.has_value()) { size = *sz; found = true; }
        } else if (!state->fallback_dir.empty() && state->IsSafeRelPath(path)) {
            std::error_code ec;
            const auto disk = state->fallback_dir / path;
            if (std::filesystem::is_regular_file(disk, ec) && !ec) {
                size = std::filesystem::file_size(disk, ec);
                found = !ec;
            }
        }
        if (!found) {
            state->open_misses.fetch_add(1, std::memory_order_relaxed);
            st.x[0] = 0;
            return;
        }
        state->open_hits.fetch_add(1, std::memory_order_relaxed);
        std::string owned_path = fallback.empty() ? std::string(path) : std::move(fallback);
        std::lock_guard<std::mutex> lk(state->mu);
        const GuestAddr handle = detail::kAssetHandleBase + state->next_asset_id++;
        state->open_assets.emplace(handle, detail::OpenAsset{.path = std::move(owned_path), .size = size});
        st.x[0] = handle;
    }, false, 3);

    auto do_get_len = [state](GuestCpuState& st) {
        std::lock_guard<std::mutex> lk(state->mu);
        auto it = state->open_assets.find(st.x[0]);
        st.x[0] = (it != state->open_assets.end()) ? it->second.size : 0ULL;
    };
    (void)thunks.Register("AAsset_getLength", "libandroid.so", do_get_len, false, 1);
    (void)thunks.Register("AAsset_getLength64", "libandroid.so", do_get_len, false, 1);

    auto do_get_rem = [state](GuestCpuState& st) {
        std::lock_guard<std::mutex> lk(state->mu);
        auto it = state->open_assets.find(st.x[0]);
        if (it == state->open_assets.end()) { st.x[0] = 0; return; }
        st.x[0] = (it->second.offset <= it->second.size) ? (it->second.size - it->second.offset) : 0ULL;
    };
    (void)thunks.Register("AAsset_getRemainingLength", "libandroid.so", do_get_rem, false, 1);
    (void)thunks.Register("AAsset_getRemainingLength64", "libandroid.so", do_get_rem, false, 1);

    (void)thunks.Register("AAsset_read", "libandroid.so", [state](GuestCpuState& st) {
        const GuestAddr handle = st.x[0], dst_va = st.x[1];
        const std::size_t count = static_cast<std::size_t>(st.x[2]);
        std::shared_ptr<const std::vector<std::uint8_t>> bytes;
        std::uint64_t read_off = 0;
        std::size_t to_copy = 0;
        {
            std::unique_lock<std::mutex> lk(state->mu);
            if (!state->open_assets.contains(handle)) { st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
            if (count == 0) { st.x[0] = 0; return; }
            if (!state->EnsureAssetLoadedUnlocking(handle, lk)) { st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
            auto it = state->open_assets.find(handle);
            if (it == state->open_assets.end()) { st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
            const std::uint64_t rem = (it->second.offset <= it->second.size) ? (it->second.size - it->second.offset) : 0ULL;
            to_copy = static_cast<std::size_t>(std::min<std::uint64_t>(count, rem));
            if (to_copy == 0) { st.x[0] = 0; return; }
            bytes = it->second.shared_bytes;
            read_off = it->second.offset;
            if (!bytes || read_off > bytes->size() || to_copy > bytes->size() - read_off) {
                st.x[0] = static_cast<std::uint64_t>(-1LL);
                return;
            }
        }
        if (!state->arena.WriteBytes(dst_va, bytes->data() + read_off, to_copy)) {
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        {
            std::lock_guard<std::mutex> lk(state->mu);
            if (auto it = state->open_assets.find(handle); it != state->open_assets.end()) {
                it->second.offset = std::min(it->second.size, it->second.offset + to_copy);
            }
        }
        state->read_calls.fetch_add(1, std::memory_order_relaxed);
        state->bytes_read.fetch_add(to_copy, std::memory_order_relaxed);
        st.x[0] = to_copy;
    }, false, 3);

    auto do_seek = [state](GuestCpuState& st) {
        const GuestAddr handle = st.x[0];
        const std::int64_t off = static_cast<std::int64_t>(st.x[1]);
        const int whence = static_cast<int>(st.x[2]);
        std::lock_guard<std::mutex> lk(state->mu);
        auto it = state->open_assets.find(handle);
        if (it == state->open_assets.end()) { st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        std::int64_t base = 0;
        if (whence == 0) base = 0;
        else if (whence == 1) base = static_cast<std::int64_t>(it->second.offset);
        else if (whence == 2) base = static_cast<std::int64_t>(it->second.size);
        else { st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        const std::int64_t target = base + off;
        if (target < 0 || static_cast<std::uint64_t>(target) > it->second.size) {
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        it->second.offset = static_cast<std::uint64_t>(target);
        st.x[0] = it->second.offset;
    };
    (void)thunks.Register("AAsset_seek", "libandroid.so", do_seek, false, 3);
    (void)thunks.Register("AAsset_seek64", "libandroid.so", do_seek, false, 3);

    (void)thunks.Register("AAsset_getBuffer", "libandroid.so", [state](GuestCpuState& st) {
        const GuestAddr handle = st.x[0];
        std::unique_lock<std::mutex> lk(state->mu);
        auto it = state->open_assets.find(handle);
        if (it == state->open_assets.end()) { st.x[0] = 0; return; }
        state->get_buffer_calls.fetch_add(1, std::memory_order_relaxed);
        if (it->second.guest_buf_va != 0) { st.x[0] = it->second.guest_buf_va; return; }
        if (!state->EnsureAssetLoadedUnlocking(handle, lk)) { st.x[0] = 0; return; }
        it = state->open_assets.find(handle);
        if (it == state->open_assets.end()) { st.x[0] = 0; return; }
        if (it->second.guest_buf_va != 0) { st.x[0] = it->second.guest_buf_va; return; }
        std::shared_ptr<const std::vector<std::uint8_t>> bytes = it->second.shared_bytes;
        const std::size_t data_sz = bytes ? bytes->size() : 0U;
        const std::uint64_t bytes_sz = std::max<std::uint64_t>(1, data_sz);
        std::uint64_t cap = 0;
        bool in_pool = false;
        const GuestAddr va = state->AllocGuestBufferLocked(bytes_sz, cap, in_pool);
        if (va == 0) { st.x[0] = 0; return; }
        lk.unlock();
        if (data_sz > 0) {
            (void)state->arena.WriteBytes(va, bytes->data(), data_sz);
            state->bytes_read.fetch_add(data_sz, std::memory_order_relaxed);
        }
        lk.lock();
        it = state->open_assets.find(handle);
        if (it == state->open_assets.end()) {
            state->FreeGuestBufferLocked(va, cap, in_pool);
            st.x[0] = 0;
            return;
        }
        if (it->second.guest_buf_va != 0) {
            state->FreeGuestBufferLocked(va, cap, in_pool);
            st.x[0] = it->second.guest_buf_va;
            return;
        }
        it->second.guest_buf_va = va;
        it->second.guest_buf_cap = cap;
        it->second.guest_buf_in_pool = in_pool;
        st.x[0] = va;
    }, false, 1);

    (void)thunks.Register("AAsset_close", "libandroid.so", [state](GuestCpuState& st) {
        std::lock_guard<std::mutex> lk(state->mu);
        if (auto it = state->open_assets.find(st.x[0]); it != state->open_assets.end()) {
            state->FreeGuestBufferLocked(it->second.guest_buf_va, it->second.guest_buf_cap, it->second.guest_buf_in_pool);
            state->open_assets.erase(it);
        }
        st.x[0] = 0;
    }, false, 1);

    auto do_open_fd = [](GuestCpuState& st) { st.x[0] = static_cast<std::uint64_t>(-1LL); };
    (void)thunks.Register("AAsset_openFileDescriptor", "libandroid.so", do_open_fd, false, 3);
    (void)thunks.Register("AAsset_openFileDescriptor64", "libandroid.so", do_open_fd, false, 3);

    (void)thunks.Register("AAssetManager_openDir", "libandroid.so", [state](GuestCpuState& st) {
        char dir_buf[1024];
        std::string fallback;
        const std::string_view dir_name = state->ReadGuestPathFast(st.x[1], dir_buf, sizeof(dir_buf), fallback);
        std::vector<std::string> files;
        if (state->provider) {
            files = state->provider->ListDirectory(dir_name);
        } else if (!state->fallback_dir.empty() && (dir_name.empty() || state->IsSafeRelPath(dir_name))) {
            std::error_code ec;
            const auto target = dir_name.empty() ? state->fallback_dir : (state->fallback_dir / dir_name);
            if (std::filesystem::is_directory(target, ec) && !ec) {
                for (const auto& e : std::filesystem::directory_iterator(target, ec)) {
                    if (e.is_regular_file(ec) && !ec) files.push_back(HostPathToUtf8(e.path().filename()));
                }
                std::sort(files.begin(), files.end());
            }
        }
        state->open_dir_calls.fetch_add(1, std::memory_order_relaxed);
        std::lock_guard<std::mutex> lk(state->mu);
        const GuestAddr handle = detail::kAssetDirHandleBase + state->next_dir_id++;
        detail::OpenAssetDir dir{};
        dir.entries = std::move(files);
        dir.name_buf_va = state->AllocGuestBufferLocked(detail::kDirNameBufSize, dir.name_buf_cap, dir.name_buf_in_pool);
        state->open_dirs.emplace(handle, std::move(dir));
        st.x[0] = handle;
    }, false, 2);

    (void)thunks.Register("AAssetDir_getNextFileName", "libandroid.so", [state](GuestCpuState& st) {
        std::lock_guard<std::mutex> lk(state->mu);
        auto it = state->open_dirs.find(st.x[0]);
        if (it == state->open_dirs.end() || it->second.cursor >= it->second.entries.size() || it->second.name_buf_va == 0) {
            st.x[0] = 0;
            return;
        }
        const std::string& name = it->second.entries[it->second.cursor++];
        const std::size_t n = std::min<std::size_t>(name.size(), static_cast<std::size_t>(detail::kDirNameBufSize - 1));
        const char nul = '\0';
        (void)state->arena.WriteBytes(it->second.name_buf_va, name.data(), n);
        (void)state->arena.WriteBytes(it->second.name_buf_va + n, &nul, 1);
        st.x[0] = it->second.name_buf_va;
    }, false, 1);

    (void)thunks.Register("AAssetDir_rewind", "libandroid.so", [state](GuestCpuState& st) {
        std::lock_guard<std::mutex> lk(state->mu);
        if (auto it = state->open_dirs.find(st.x[0]); it != state->open_dirs.end()) it->second.cursor = 0;
        st.x[0] = 0;
    }, false, 1);

    (void)thunks.Register("AAssetDir_close", "libandroid.so", [state](GuestCpuState& st) {
        std::lock_guard<std::mutex> lk(state->mu);
        if (auto it = state->open_dirs.find(st.x[0]); it != state->open_dirs.end()) {
            state->FreeGuestBufferLocked(it->second.name_buf_va, it->second.name_buf_cap, it->second.name_buf_in_pool);
            state->open_dirs.erase(it);
        }
        st.x[0] = 0;
    }, false, 1);
}

} // namespace nemc::thunk::android
