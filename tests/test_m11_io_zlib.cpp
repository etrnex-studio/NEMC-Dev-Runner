// SPDX-License-Identifier: Apache-2.0
// Tests M11 Windows extended-length (280+ char) SandboxFs POSIX I/O and O(N) streaming libz inflate.
#include "test_harness.hpp"
#include "nemc/common/asset_provider.hpp"
#include "nemc/common/atomic_file.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/android_ndk_shim.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <string>
#include <thread>
#include <vector>

namespace {

nemc::thunk::GuestCpuState CallBionic(nemc::thunk::ThunkTable& thunks, const char* sym,
                                      std::uint64_t x0 = 0, std::uint64_t x1 = 0,
                                      std::uint64_t x2 = 0, std::uint64_t x3 = 0) {
    const auto id = thunks.FindThunkId(sym);
    EXPECT(id != 0);
    nemc::thunk::GuestCpuState st{};
    st.x[0] = x0; st.x[1] = x1; st.x[2] = x2; st.x[3] = x3;
    EXPECT(thunks.Dispatch(id, st));
    return st;
}

std::vector<std::uint8_t> BuildFixedHuffmanZlib(std::vector<std::uint8_t>& out_plain) {
    out_plain.clear();
    out_plain.reserve(41285);
    const char seed[4] = {'A', 'B', 'C', 'D'};
    for (int i = 0; i < 4; ++i) out_plain.push_back(static_cast<std::uint8_t>(seed[i]));
    for (int rep = 0; rep < 160; ++rep) {
        for (int i = 0; i < 258; ++i) out_plain.push_back(out_plain[out_plain.size() - 4U]);
    }
    out_plain.push_back(static_cast<std::uint8_t>('Z'));

    std::vector<std::uint8_t> z = {0x78U, 0x9CU};
    std::uint32_t cur = 0;
    int cur_bits = 0;
    auto push_bit = [&](std::uint32_t b) {
        cur |= (b & 1U) << cur_bits;
        if (++cur_bits == 8) { z.push_back(static_cast<std::uint8_t>(cur)); cur = 0; cur_bits = 0; }
    };
    auto push_msb = [&](std::uint32_t code, int nbits) {
        for (int i = nbits - 1; i >= 0; --i) push_bit((code >> i) & 1U);
    };
    push_bit(1); push_bit(1); push_bit(0); // BFINAL=1, BTYPE=01 (fixed Huffman)
    for (int i = 0; i < 4; ++i) push_msb(48U + static_cast<std::uint32_t>(seed[i]), 8);
    for (int rep = 0; rep < 160; ++rep) {
        push_msb(197U, 8); // sym 285 -> length 258 (0 extra bits)
        push_msb(3U, 5);   // dist code 3 -> distance 4 (0 extra bits)
    }
    push_msb(48U + static_cast<std::uint32_t>('Z'), 8);
    push_msb(0U, 7); // sym 256 -> end of block
    if (cur_bits > 0) z.push_back(static_cast<std::uint8_t>(cur));

    std::uint32_t s1 = 1, s2 = 0;
    for (const std::uint8_t b : out_plain) {
        s1 = (s1 + b) % 65521U;
        s2 = (s2 + s1) % 65521U;
    }
    const std::uint32_t adler = (s2 << 16) | s1;
    z.push_back(static_cast<std::uint8_t>((adler >> 24) & 0xFFU));
    z.push_back(static_cast<std::uint8_t>((adler >> 16) & 0xFFU));
    z.push_back(static_cast<std::uint8_t>((adler >> 8) & 0xFFU));
    z.push_back(static_cast<std::uint8_t>(adler & 0xFFU));
    return z;
}

void TestSandboxLongPath280Plus() {
    const auto tmp_root = std::filesystem::temp_directory_path() / "nemc_m11_longpath_sandbox";
    std::error_code ec;
    std::filesystem::remove_all(tmp_root, ec);
    std::filesystem::create_directories(tmp_root, ec);

    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    nemc::thunk::SetBionicSandboxRoot(thunks, tmp_root);
    EXPECT(thunks.Seal().ok());

    auto mem = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(mem.ok());
    const nemc::GuestAddr p1_va = mem.value();
    const nemc::GuestAddr p2_va = mem.value() + 1024;
    const nemc::GuestAddr buf_va = mem.value() + 2048;
    const nemc::GuestAddr st_va = mem.value() + 3072;

    std::string rel_dir;
    for (int i = 0; i < 8; ++i) {
        if (!rel_dir.empty()) rel_dir.push_back('/');
        rel_dir += "mod_pack_nested_dir_segment_0" + std::to_string(i);
        EXPECT(arena.WriteBytes(p1_va, rel_dir.c_str(), rel_dir.size() + 1));
        EXPECT(CallBionic(thunks, "mkdir", p1_va, 0755ULL).x[0] == 0ULL);
    }
    const std::string file1 = rel_dir + "/behavior_pack_manifest_payload_alpha.json";
    const std::string file2 = rel_dir + "/behavior_pack_manifest_payload_beta.json";
    EXPECT(nemc::HostPathToGenericUtf8(tmp_root / file1).size() >= 290U);

    EXPECT(arena.WriteBytes(p1_va, file1.c_str(), file1.size() + 1));
    EXPECT(arena.WriteBytes(p2_va, file2.c_str(), file2.size() + 1));

    // O_RDWR(2) | O_CREAT(0100) | O_TRUNC(01000) = 01102
    const auto fd_ret = static_cast<std::int64_t>(CallBionic(thunks, "open", p1_va, 01102ULL, 0644ULL).x[0]);
    EXPECT(fd_ret >= 0);
    const std::string payload = "NEMC_LONG_PATH_OK_300_CHARS";
    EXPECT(arena.WriteBytes(buf_va, payload.data(), payload.size()));
    EXPECT(CallBionic(thunks, "write", static_cast<std::uint64_t>(fd_ret), buf_va, payload.size()).x[0] == payload.size());
    EXPECT(CallBionic(thunks, "lseek", static_cast<std::uint64_t>(fd_ret), 0ULL, 0ULL).x[0] == 0ULL);
    std::string zero(payload.size(), '\0');
    EXPECT(arena.WriteBytes(buf_va, zero.data(), zero.size()));
    EXPECT(CallBionic(thunks, "read", static_cast<std::uint64_t>(fd_ret), buf_va, payload.size()).x[0] == payload.size());
    std::string got(payload.size(), '\0');
    EXPECT(arena.ReadBytes(buf_va, got.data(), got.size()) && got == payload);
    EXPECT(CallBionic(thunks, "close", static_cast<std::uint64_t>(fd_ret)).x[0] == 0ULL);

    EXPECT(CallBionic(thunks, "stat", p1_va, st_va).x[0] == 0ULL);
    std::int64_t st_size = 0;
    EXPECT(arena.ReadBytes(st_va + 48ULL, &st_size, 8) && st_size == static_cast<std::int64_t>(payload.size()));
    EXPECT(CallBionic(thunks, "rename", p1_va, p2_va).x[0] == 0ULL);
    EXPECT(CallBionic(thunks, "stat", p1_va, st_va).x[0] != 0ULL);
    EXPECT(CallBionic(thunks, "stat", p2_va, st_va).x[0] == 0ULL);
    EXPECT(CallBionic(thunks, "unlink", p2_va).x[0] == 0ULL);
    EXPECT(CallBionic(thunks, "stat", p2_va, st_va).x[0] != 0ULL);

    // Path traversal must still be rejected.
    const char* bad_path = "../escape_sandbox_probe.txt";
    EXPECT(arena.WriteBytes(p1_va, bad_path, std::strlen(bad_path) + 1));
    EXPECT(static_cast<std::int64_t>(CallBionic(thunks, "open", p1_va, 01102ULL, 0644ULL).x[0]) < 0);

    // Tear down nested dirs via Guest rmdir so cleanup works cleanly on Windows without MAX_PATH errors.
    for (int i = 7; i >= 0; --i) {
        EXPECT(arena.WriteBytes(p1_va, rel_dir.c_str(), rel_dir.size() + 1));
        (void)CallBionic(thunks, "rmdir", p1_va);
        const auto pos = rel_dir.rfind('/');
        rel_dir = (pos == std::string::npos) ? std::string{} : rel_dir.substr(0, pos);
    }
    std::filesystem::remove_all(tmp_root, ec);
}

void TestStreamingInflateMultiChunk() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());

    std::vector<std::uint8_t> expected;
    const std::vector<std::uint8_t> compressed = BuildFixedHuffmanZlib(expected);
    EXPECT(expected.size() == 41285U && compressed.size() < 1024U);

    auto mem = arena.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(mem.ok());
    const nemc::GuestAddr zs_va = mem.value();
    const nemc::GuestAddr in_va = mem.value() + 0x200;
    const nemc::GuestAddr out_va = mem.value() + 0x1000;

    struct alignas(8) GuestZStream {
        std::uint64_t next_in = 0; std::uint32_t avail_in = 0, pad0 = 0; std::uint64_t total_in = 0;
        std::uint64_t next_out = 0; std::uint32_t avail_out = 0, pad1 = 0; std::uint64_t total_out = 0;
        std::uint64_t msg = 0, state = 0, zalloc = 0, zfree = 0, opaque = 0;
        std::int32_t data_type = 0; std::uint32_t pad2 = 0; std::uint64_t adler = 1, reserved = 0;
    };
    static_assert(sizeof(GuestZStream) == 112);

    GuestZStream zs{};
    EXPECT(arena.WriteBytes(zs_va, &zs, sizeof(zs)));
    EXPECT(CallBionic(thunks, "inflateInit2_", zs_va, 15ULL).x[0] == 0ULL);

    std::vector<std::uint8_t> decoded;
    decoded.reserve(expected.size());
    std::size_t in_off = 0;
    int rc = 0;
    int iters = 0;
    while (rc != 1 && iters < 2000) {
        ++iters;
        EXPECT(arena.ReadBytes(zs_va, &zs, sizeof(zs)));
        if (zs.avail_in == 0 && in_off < compressed.size()) {
            const std::size_t chunk = std::min<std::size_t>(17U, compressed.size() - in_off);
            EXPECT(arena.WriteBytes(in_va, compressed.data() + in_off, chunk));
            zs.next_in = in_va;
            zs.avail_in = static_cast<std::uint32_t>(chunk);
            in_off += chunk;
        }
        zs.next_out = out_va;
        zs.avail_out = 257U;
        EXPECT(arena.WriteBytes(zs_va, &zs, sizeof(zs)));
        rc = static_cast<int>(static_cast<std::int64_t>(CallBionic(thunks, "inflate", zs_va, 0ULL).x[0]));
        EXPECT(rc == 0 || rc == 1);
        EXPECT(arena.ReadBytes(zs_va, &zs, sizeof(zs)));
        const std::size_t produced = 257U - zs.avail_out;
        if (produced > 0) {
            const std::size_t prev = decoded.size();
            decoded.resize(prev + produced);
            EXPECT(arena.ReadBytes(out_va, decoded.data() + prev, produced));
        }
    }
    EXPECT(rc == 1 && decoded == expected && zs.total_out == expected.size());
    EXPECT(CallBionic(thunks, "inflateEnd", zs_va).x[0] == 0ULL);
}

void TestAssetDecommitFutexPipeAndOfflineSocket() {
    struct BigAssetProvider final : public nemc::IAssetProvider {
        std::shared_ptr<const std::vector<std::uint8_t>> big =
            std::make_shared<std::vector<std::uint8_t>>(17U * 1024U * 1024U, 0x5AU);
        bool HasAsset(std::string_view p) const override { return p == "big.bin"; }
        std::optional<std::uint64_t> GetAssetSize(std::string_view p) const override {
            if (p == "big.bin") return big->size();
            return std::nullopt;
        }
        nemc::Result<std::vector<std::uint8_t>> ReadAsset(std::string_view p) const override {
            if (p == "big.bin") return nemc::Result<std::vector<std::uint8_t>>::Ok(*big);
            return nemc::Result<std::vector<std::uint8_t>>::Err("missing");
        }
        nemc::Result<std::shared_ptr<const std::vector<std::uint8_t>>> ReadAssetShared(
            std::string_view p) const override {
            if (p == "big.bin") return nemc::Result<std::shared_ptr<const std::vector<std::uint8_t>>>::Ok(big);
            return nemc::Result<std::shared_ptr<const std::vector<std::uint8_t>>>::Err("missing");
        }
        std::vector<std::string> ListDirectory(std::string_view) const override { return {}; }
    } provider;

    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(128ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    nemc::thunk::AndroidShimConfig acfg{};
    acfg.asset_provider = &provider;
    nemc::thunk::RegisterAndroidAndGraphicsShims(thunks, acfg);
    EXPECT(thunks.Seal().ok());

    auto mem = arena.AllocateRegion(512ULL * 1024, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(mem.ok());
    const nemc::GuestAddr base = mem.value();

    // 1. AssetManagerState out-of-pool (> 16 MiB) buffer MUST decommit on AAsset_close, and AAsset_read works unlocked.
    EXPECT(arena.WriteBytes(base, "big.bin", 8));
    const nemc::GuestAddr asset = CallBionic(thunks, "AAssetManager_open", 0, base, 0).x[0];
    EXPECT(asset != 0);
    const nemc::GuestAddr big_va = CallBionic(thunks, "AAsset_getBuffer", asset).x[0];
    EXPECT(big_va != 0 && arena.IsCommitted(big_va, 17ULL * 1024 * 1024));
    std::uint8_t probe = 0;
    EXPECT(arena.ReadBytes(big_va + 16ULL * 1024 * 1024, &probe, 1) && probe == 0x5AU);
    EXPECT(CallBionic(thunks, "AAsset_read", asset, base + 256, 1024).x[0] == 1024ULL);
    EXPECT(arena.ReadBytes(base + 256 + 1023, &probe, 1) && probe == 0x5AU);
    EXPECT(CallBionic(thunks, "AAsset_close", asset).x[0] == 0ULL);
    EXPECT(!arena.IsCommitted(big_va, 17ULL * 1024 * 1024));

    // 2. FdHub pipe FD recycling strictly within [2000..2999] (never colliding with EpollHub [3000..3999]).
    for (int i = 0; i < 650; ++i) {
        EXPECT(CallBionic(thunks, "pipe2", base + 64, 0x800ULL).x[0] == 0ULL);
        std::int32_t fds[2]{-1, -1};
        EXPECT(arena.ReadBytes(base + 64, fds, sizeof(fds)));
        EXPECT(fds[0] >= 2000 && fds[0] <= 2999 && fds[1] >= 2000 && fds[1] <= 2999 && fds[0] != fds[1]);
        EXPECT(CallBionic(thunks, "close", static_cast<std::uint64_t>(fds[0])).x[0] == 0ULL);
        EXPECT(CallBionic(thunks, "close", static_cast<std::uint64_t>(fds[1])).x[0] == 0ULL);
    }

    // 3. Offline denied socket() MUST fail immediately without any 1 ms sleep.
    const auto t0 = std::chrono::steady_clock::now();
    for (int i = 0; i < 32; ++i) {
        EXPECT(static_cast<std::int64_t>(CallBionic(thunks, "socket", 2, 1, 6).x[0]) == -1LL);
    }
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();
    EXPECT(elapsed_ms < 150LL);

    // 4. SyscallFutexTable striped 256-bucket wake MUST wake target waiter cleanly even on hash collision.
    const nemc::GuestAddr u1 = base + 0x1000ULL;
    const nemc::GuestAddr u2 = base + 0x41000ULL; // ((u1>>2)^(u1>>10))&255 == ((u2>>2)^(u2>>10))&255
    const std::uint32_t zero_val = 0U;
    EXPECT(arena.WriteBytes(u1, &zero_val, 4) && arena.WriteBytes(u2, &zero_val, 4));
    std::atomic<bool> w1_started{false}, w1_done{false}, w2_started{false};
    std::thread t_col([&]() {
        w2_started.store(true, std::memory_order_release);
        (void)CallBionic(thunks, "syscall", 98ULL, u2, 0ULL, 0ULL);
    });
    std::thread t_wait([&]() {
        w1_started.store(true, std::memory_order_release);
        const auto r = CallBionic(thunks, "syscall", 98ULL, u1, 0ULL, 0ULL);
        EXPECT(r.x[0] == 0ULL);
        w1_done.store(true, std::memory_order_release);
    });
    while (!w1_started.load(std::memory_order_acquire) || !w2_started.load(std::memory_order_acquire)) {
        std::this_thread::yield();
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(80));
    const std::uint32_t one_val = 1U;
    EXPECT(arena.WriteBytes(u1, &one_val, 4));
    EXPECT(CallBionic(thunks, "syscall", 98ULL, u1, 1ULL, 1ULL).x[0] == 1ULL);
    t_wait.join();
    EXPECT(w1_done.load(std::memory_order_acquire));
    EXPECT(arena.WriteBytes(u2, &one_val, 4));
    (void)CallBionic(thunks, "syscall", 98ULL, u2, 1ULL, 1ULL);
    t_col.join();
}

} // namespace

void RunM11IoZlibTests() {
    TestSandboxLongPath280Plus();
    TestStreamingInflateMultiChunk();
    TestAssetDecommitFutexPipeAndOfflineSocket();
}
