// SPDX-License-Identifier: Apache-2.0
// Tests M11 SandboxFs I/O, streaming libz inflate, MappedBinaryFile streaming, and Linker symbol interning.
#include "test_harness.hpp"
// nemc-size-exempt: Cohesive M11 SandboxFs I/O, streaming zlib, overlay pread, MappedBinaryFile, and Linker tests.
#include "test_fixtures.hpp"
#include "test_m11_crc_pwrite_cases.hpp"
#include "nemc/common/asset_provider.hpp"
#include "nemc/common/atomic_file.hpp"
#include "nemc/elf/elf64.hpp"
#include "nemc/elf/linker.hpp"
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
#include <fstream>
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

void TestOverlayRoStatCacheAndConcurrentPread() {
    const auto tmp_root = std::filesystem::temp_directory_path() / "nemc_m11_ro_stat_pread_test";
    std::error_code ec;
    std::filesystem::remove_all(tmp_root, ec);
    const auto sb_root = tmp_root / "sandbox", ro_dir = tmp_root / "ro_mod", rw_dir = tmp_root / "rw_mod";
    std::filesystem::create_directories(sb_root, ec);
    std::filesystem::create_directories(ro_dir / "sub", ec);
    std::filesystem::create_directories(rw_dir, ec);

    const std::string ro_v1 = "RO_MOD_INITIAL_24_BYTES!";
    EXPECT(ro_v1.size() == 24U && nemc::AtomicWriteFile(ro_dir / "manifest.json", ro_v1).ok() &&
           nemc::AtomicWriteFile(rw_dir / "mutable.bin", "0123456789").ok());

    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    nemc::thunk::SetBionicSandboxRoot(thunks, sb_root);
    const std::string ro_guest = "/data/user/0/com.netease.x19/files/games/com.netease/behavior_packs/ro01";
    const std::string rw_guest = "/data/user/0/com.netease.x19/files/games/com.netease/behavior_packs/rw01";
    nemc::thunk::SetBionicVirtualMounts(thunks, {
        nemc::thunk::VirtualDirMount{ro_guest, ro_dir, true, false},
        nemc::thunk::VirtualDirMount{rw_guest, rw_dir, false, false},
    });
    EXPECT(thunks.Seal().ok());

    auto mem = arena.AllocateRegion(128ULL * 1024, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(mem.ok());
    const nemc::GuestAddr p_va = mem.value(), st_va = mem.value() + 1024ULL, buf_va = mem.value() + 4096ULL;
    auto read_stat = [&](const std::string& gpath, std::uint32_t& mode, std::int64_t& size) -> bool {
        if (!arena.WriteBytes(p_va, gpath.c_str(), gpath.size() + 1)) return false;
        if (CallBionic(thunks, "stat", p_va, st_va).x[0] != 0ULL) return false;
        return arena.ReadBytes(st_va + 16ULL, &mode, 4) && arena.ReadBytes(st_va + 48ULL, &size, 8);
    };

    // (a) Read-only overlay positive stat cache returns accurate metadata and never leaks into writable paths.
    std::uint32_t mode = 0;
    std::int64_t sz = -1;
    EXPECT(read_stat(ro_guest + "/manifest.json", mode, sz) && mode == 0100644U && sz == 24);
    EXPECT(read_stat(ro_guest + "/sub", mode, sz) && mode == 0040755U && sz == 4096);
    const std::string ro_file = ro_guest + "/manifest.json";
    EXPECT(arena.WriteBytes(p_va, ro_file.c_str(), ro_file.size() + 1));
    const auto ro_fd = static_cast<std::int64_t>(CallBionic(thunks, "open", p_va, 0ULL).x[0]);
    std::string ro_got(24U, '\0');
    EXPECT(ro_fd >= 0 && CallBionic(thunks, "read", static_cast<std::uint64_t>(ro_fd), buf_va, 64ULL).x[0] == 24ULL &&
           arena.ReadBytes(buf_va, ro_got.data(), 24U) && ro_got == ro_v1 &&
           CallBionic(thunks, "close", static_cast<std::uint64_t>(ro_fd)).x[0] == 0ULL);

    // Mutate host RO file externally: cached positive stat stays 24 (proving RO positive cache hit).
    EXPECT(nemc::AtomicWriteFile(ro_dir / "manifest.json", "MODIFIED_EXTERNALLY_40_BYTES_PAYLOAD!!!!").ok());
    EXPECT(read_stat(ro_file, mode, sz) && mode == 0100644U && sz == 24);

    // Writable overlay and writable sandbox paths MUST stay live (never cached).
    EXPECT(read_stat(rw_guest + "/mutable.bin", mode, sz) && sz == 10);
    EXPECT(nemc::AtomicWriteFile(rw_dir / "mutable.bin", "GROWN_TO_25_BYTES_LIVE!!!").ok());
    EXPECT(read_stat(rw_guest + "/mutable.bin", mode, sz) && sz == 25);

    const std::string sb_file = "/data/user/0/com.netease.x19/files/live_sb.bin";
    EXPECT(arena.WriteBytes(p_va, sb_file.c_str(), sb_file.size() + 1) && arena.WriteBytes(buf_va, "HELLO12345", 10U));
    const auto sfd = static_cast<std::int64_t>(CallBionic(thunks, "open", p_va, 0x242ULL, 0644ULL).x[0]);
    EXPECT(sfd >= 0 && CallBionic(thunks, "write", static_cast<std::uint64_t>(sfd), buf_va, 10U).x[0] == 10ULL &&
           CallBionic(thunks, "close", static_cast<std::uint64_t>(sfd)).x[0] == 0ULL && read_stat(sb_file, mode, sz) && sz == 10);
    const auto sfd2 = static_cast<std::int64_t>(CallBionic(thunks, "open", p_va, 0x402ULL, 0644ULL).x[0]);
    EXPECT(sfd2 >= 0 && CallBionic(thunks, "write", static_cast<std::uint64_t>(sfd2), buf_va, 10U).x[0] == 10ULL &&
           CallBionic(thunks, "close", static_cast<std::uint64_t>(sfd2)).x[0] == 0ULL && read_stat(sb_file, mode, sz) && sz == 20);
    EXPECT(CallBionic(thunks, "unlink", p_va).x[0] == 0ULL && !read_stat(sb_file, mode, sz));

    // (b) Concurrent multi-threaded pread/pread64 on the same O_RDONLY fd preserves lseek/read cursor.
    constexpr std::size_t kDataSize = 192U * 1024U;
    std::string table_data(kDataSize, '\0');
    for (std::size_t i = 0; i < kDataSize; ++i) table_data[i] = static_cast<char>((i * 131U + (i >> 8) * 17U) & 0xFFU);
    EXPECT(nemc::AtomicWriteFile(sb_root / "internal" / "level_table.ldb", table_data).ok());
    const std::string ldb_guest = "/data/user/0/com.netease.x19/files/level_table.ldb";
    EXPECT(arena.WriteBytes(p_va, ldb_guest.c_str(), ldb_guest.size() + 1));
    const auto lfd = static_cast<std::int64_t>(CallBionic(thunks, "open", p_va, 0ULL).x[0]);
    std::string seq_head(100U, '\0');
    EXPECT(lfd >= 0 && CallBionic(thunks, "lseek", static_cast<std::uint64_t>(lfd), 1234ULL, 0ULL).x[0] == 1234ULL &&
           CallBionic(thunks, "read", static_cast<std::uint64_t>(lfd), buf_va, 100ULL).x[0] == 100ULL &&
           arena.ReadBytes(buf_va, seq_head.data(), 100U) && seq_head == table_data.substr(1234U, 100U));

    constexpr int kThreads = 6, kIters = 128;
    std::atomic<int> failures{0};
    std::vector<std::thread> workers;
    workers.reserve(kThreads);
    for (int t = 0; t < kThreads; ++t) {
        workers.emplace_back([&, t]() {
            const nemc::GuestAddr tbuf = buf_va + 4096ULL + static_cast<std::uint64_t>(t) * 4096ULL;
            std::string got(2048U, '\0');
            for (int iter = 0; iter < kIters; ++iter) {
                const std::size_t off = (static_cast<std::size_t>(t * 17389 + iter * 997) % (kDataSize - 2048U));
                const std::size_t len = 128U + static_cast<std::size_t>((t * 37 + iter * 53) % 1920U);
                const char* fn = ((iter & 1) == 0) ? "pread" : "pread64";
                const auto r = static_cast<std::int64_t>(CallBionic(thunks, fn, static_cast<std::uint64_t>(lfd), tbuf, len, off).x[0]);
                if (r != static_cast<std::int64_t>(len) || !arena.ReadBytes(tbuf, got.data(), len) ||
                    std::memcmp(got.data(), table_data.data() + off, len) != 0) {
                    failures.fetch_add(1, std::memory_order_relaxed);
                    return;
                }
            }
            const auto eof_short = static_cast<std::int64_t>(
                CallBionic(thunks, "pread64", static_cast<std::uint64_t>(lfd), tbuf, 512ULL, kDataSize - 77U).x[0]);
            if (eof_short != 77 || !arena.ReadBytes(tbuf, got.data(), 77U) ||
                std::memcmp(got.data(), table_data.data() + (kDataSize - 77U), 77U) != 0 ||
                CallBionic(thunks, "pread", static_cast<std::uint64_t>(lfd), tbuf, 64ULL, kDataSize + 100U).x[0] != 0ULL) {
                failures.fetch_add(1, std::memory_order_relaxed);
            }
        });
    }
    for (auto& w : workers) w.join();
    std::string seq_tail(256U, '\0');
    EXPECT(failures.load() == 0 &&
           static_cast<std::int64_t>(CallBionic(thunks, "pread", static_cast<std::uint64_t>(lfd), buf_va, 16ULL, static_cast<std::uint64_t>(-4LL)).x[0]) == -1 &&
           CallBionic(thunks, "lseek", static_cast<std::uint64_t>(lfd), 0ULL, 1ULL).x[0] == 1334ULL &&
           CallBionic(thunks, "read", static_cast<std::uint64_t>(lfd), buf_va, 256ULL).x[0] == 256ULL &&
           arena.ReadBytes(buf_va, seq_tail.data(), 256U) && seq_tail == table_data.substr(1334U, 256U) &&
           CallBionic(thunks, "close", static_cast<std::uint64_t>(lfd)).x[0] == 0ULL);
    std::filesystem::remove_all(tmp_root, ec);
}

void TestLinkerNativeInterposeToggle() {
    auto run_case = [](bool enable_interpose) {
        nemc::mem::FastmemArena arena;
        EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
        nemc::thunk::ThunkTable thunks(arena);
        EXPECT(thunks.Initialize().ok());
        nemc::thunk::RegisterBionicShims(thunks);
        EXPECT(thunks.Seal().ok());

        nemc::elf::Linker linker(arena, thunks);
        EXPECT(linker.native_interpose_enabled());
        linker.SetNativeInterposeEnabled(enable_interpose);
        EXPECT(linker.native_interpose_enabled() == enable_interpose);

        nemc::elf::Elf64Image mc{};
        mc.filename = "libminecraftpe.so";
        mc.soname = "libminecraftpe.so";
        mc.min_vaddr = 0;
        mc.max_vaddr = nemc::kPageSize64K;
        mc.min_pt_load_align = nemc::kPageSize64K;
        mc.raw_bytes.resize(nemc::kPageSize16K, 0);
        constexpr std::uint32_t kOrigPrologue[2] = {0xD503201FU, 0xD65F03C0U}; // NOP; RET
        std::memcpy(mc.raw_bytes.data() + 0x00, kOrigPrologue, sizeof(kOrigPrologue));
        std::memcpy(mc.raw_bytes.data() + 0x10, kOrigPrologue, sizeof(kOrigPrologue));
        mc.phdrs.push_back(nemc::elf::ProgramHeader{
            nemc::elf::kPtLoad, nemc::elf::kPfR | nemc::elf::kPfX, 0, 0, 0, nemc::kPageSize16K, nemc::kPageSize16K, nemc::kPageSize64K
        });
        mc.dynsyms.push_back(nemc::elf::DynSymbol{"_ZN7leveldb6crc32c6ExtendEjPKcm", nemc::elf::kStbGlobal, 2, 1, 0x00, 16});
        mc.dynsyms.push_back(nemc::elf::DynSymbol{"crc32", nemc::elf::kStbGlobal, 2, 1, 0x10, 8});
        auto mc_res = linker.LoadImage(mc);
        EXPECT(mc_res.ok());

        std::uint32_t insn0[2]{0, 0}, insn1[2]{0, 0};
        const auto mc_base = mc_res.value().base_addr;
        EXPECT(arena.ReadBytes(mc_base + 0x00, insn0, sizeof(insn0)) &&
               arena.ReadBytes(mc_base + 0x10, insn1, sizeof(insn1)));

        nemc::elf::Elf64Image caller{};
        caller.filename = "libcaller.so";
        caller.soname = "libcaller.so";
        caller.min_vaddr = 0;
        caller.max_vaddr = nemc::kPageSize64K;
        caller.min_pt_load_align = nemc::kPageSize64K;
        caller.raw_bytes.resize(nemc::kPageSize16K, 0);
        caller.phdrs.push_back(nemc::elf::ProgramHeader{
            nemc::elf::kPtLoad, nemc::elf::kPfR | nemc::elf::kPfW, 0, 0, 0, nemc::kPageSize16K, nemc::kPageSize16K, nemc::kPageSize64K
        });
        caller.dynsyms.push_back(nemc::elf::DynSymbol{"", 0, 0, 0, 0, 0});
        caller.dynsyms.push_back(nemc::elf::DynSymbol{"_ZN7leveldb6crc32c6ExtendEjPKcm", nemc::elf::kStbGlobal, 2, 0, 0, 0});
        caller.dynsyms.push_back(nemc::elf::DynSymbol{"crc32", nemc::elf::kStbGlobal, 2, 0, 0, 0});
        caller.rela_plt.push_back(nemc::elf::RelaEntry{0x100, 1, nemc::elf::kRAArch64JumpSlot, 0});
        caller.rela_plt.push_back(nemc::elf::RelaEntry{0x108, 2, nemc::elf::kRAArch64JumpSlot, 0});
        auto caller_res = linker.LoadImage(caller);
        EXPECT(caller_res.ok());
        std::uint64_t got0 = 0, got1 = 0;
        EXPECT(arena.ReadBytes(caller_res.value().base_addr + 0x100, &got0, 8) &&
               arena.ReadBytes(caller_res.value().base_addr + 0x108, &got1, 8));

        if (enable_interpose) {
            EXPECT(mc_res.value().thunked_symbols == 2ULL &&
                   insn0[0] == nemc::thunk::ThunkTable::EncodeSvcThunk(thunks.FindThunkId("_ZN7leveldb6crc32c6ExtendEjPKcm")) &&
                   insn0[1] == nemc::thunk::ThunkTable::kArm64Ret &&
                   insn1[0] == nemc::thunk::ThunkTable::EncodeSvcThunk(thunks.FindThunkId("crc32")) &&
                   insn1[1] == nemc::thunk::ThunkTable::kArm64Ret &&
                   caller_res.value().thunked_symbols == 2ULL &&
                   got0 == thunks.FindStubAddr("_ZN7leveldb6crc32c6ExtendEjPKcm") &&
                   got1 == thunks.FindStubAddr("crc32"));
        } else {
            EXPECT(mc_res.value().thunked_symbols == 0ULL &&
                   insn0[0] == kOrigPrologue[0] && insn0[1] == kOrigPrologue[1] &&
                   insn1[0] == kOrigPrologue[0] && insn1[1] == kOrigPrologue[1] &&
                   caller_res.value().thunked_symbols == 0ULL &&
                   got0 == mc_base + 0x00 && got1 == mc_base + 0x10);
        }
    };
    run_case(false);
    run_case(true);
}

void TestMappedBinaryFileAndStreamingPreload() {
    const auto tmp_root = std::filesystem::temp_directory_path() / "nemc_m11_mapped_elf_test";
    struct TempCleanup {
        std::filesystem::path dir;
        ~TempCleanup() {
            std::error_code ec;
            std::filesystem::remove_all(dir, ec);
        }
    } cleanup{tmp_root};
    std::error_code ec;
    std::filesystem::remove_all(tmp_root, ec);
    std::filesystem::create_directories(tmp_root / "lib", ec);

    // 1. Missing file and invalid empty path must fail cleanly.
    EXPECT(!nemc::elf::MappedBinaryFile::Open(tmp_root / "does_not_exist.so").ok());
    EXPECT(!nemc::elf::MappedBinaryFile::Open(std::filesystem::path{}).ok());

    // 2. Empty (0-byte) file must open without calling CreateFileMappingW / mmap on 0 bytes.
    const auto empty_path = tmp_root / "empty.bin";
    {
        std::ofstream ofs(empty_path, std::ios::binary | std::ios::trunc);
        EXPECT(static_cast<bool>(ofs));
    }
    {
        auto empty_res = nemc::elf::MappedBinaryFile::Open(empty_path);
        EXPECT(empty_res.ok());
        auto& mf = empty_res.value();
        EXPECT(mf.is_open() && static_cast<bool>(mf) && mf.empty() && mf.size() == 0U && mf.data() == nullptr);
        EXPECT(!nemc::elf::ParseElf64("empty.bin", mf.data(), mf.size()).ok());
        EXPECT(!nemc::elf::ParseElf64("null.bin", nullptr, 64U).ok());
        mf.Close();
        EXPECT(!mf.is_open() && !static_cast<bool>(mf) && mf.data() == nullptr && mf.size() == 0U);
        mf.Close(); // Idempotent close.
    }
    EXPECT(std::filesystem::remove(empty_path, ec) && !ec);

    // 3. Valid synthetic ELF64: move ctor, move assign, self-move, zero-copy ParseElf64, clean unmap.
    const auto elf_bytes = nemc::test_fixtures::BuildSyntheticArm64Elf();
    const auto elf_path = tmp_root / "lib" / "libroot_stream.so";
    {
        std::ofstream ofs(elf_path, std::ios::binary | std::ios::trunc);
        ofs.write(reinterpret_cast<const char*>(elf_bytes.data()), static_cast<std::streamsize>(elf_bytes.size()));
        EXPECT(static_cast<bool>(ofs));
    }
    {
        auto m1_res = nemc::elf::MappedBinaryFile::Open(elf_path);
        EXPECT(m1_res.ok());
        nemc::elf::MappedBinaryFile m1 = std::move(m1_res.value());
        EXPECT(m1.is_open() && !m1.empty() && m1.size() == elf_bytes.size() && m1.data() != nullptr);
        EXPECT(std::memcmp(m1.data(), elf_bytes.data(), elf_bytes.size()) == 0);

        nemc::elf::MappedBinaryFile m2(std::move(m1));
        EXPECT(!m1.is_open() && m1.data() == nullptr && m1.size() == 0U);
        EXPECT(m2.is_open() && m2.size() == elf_bytes.size() &&
               std::memcmp(m2.data(), elf_bytes.data(), elf_bytes.size()) == 0);

        auto m3_res = nemc::elf::MappedBinaryFile::Open(elf_path);
        EXPECT(m3_res.ok());
        nemc::elf::MappedBinaryFile m3 = std::move(m3_res.value());
        m3 = std::move(m2);
        EXPECT(!m2.is_open() && m2.data() == nullptr && m2.size() == 0U);
        EXPECT(m3.is_open() && m3.size() == elf_bytes.size());

        auto& m3_self = m3;
        m3 = std::move(m3_self);
        EXPECT(m3.is_open() && m3.size() == elf_bytes.size() &&
               std::memcmp(m3.data(), elf_bytes.data(), elf_bytes.size()) == 0);

        auto parsed = nemc::elf::ParseElf64("libroot_stream.so", m3.data(), m3.size());
        EXPECT(parsed.ok());
        EXPECT(parsed.value().raw_bytes.empty()); // Zero heap copy!
        EXPECT(parsed.value().pass_16kb_align && parsed.value().dynsyms.size() == 3U);

        m3.Close();
        EXPECT(!m3.is_open() && m3.data() == nullptr && m3.size() == 0U);
    }

    // 4. End-to-end streaming Linker::PreloadWithDependencies + LoadPreloaded unmaps immediately.
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    nemc::thunk::RegisterAndroidAndGraphicsShims(thunks, nemc::thunk::AndroidShimConfig{});
    EXPECT(thunks.Seal().ok());

    auto preloaded = nemc::elf::Linker::PreloadWithDependencies(tmp_root / "lib", "libroot_stream.so");
    EXPECT(preloaded.ok());
    EXPECT(preloaded.value().topo_order.size() == 1U &&
           preloaded.value().images.at("libroot_stream.so").raw_bytes.empty() &&
           preloaded.value().mapped_files.at("libroot_stream.so").is_open());

    nemc::elf::Linker linker(arena, thunks);
    auto link_res = linker.LoadPreloaded(std::move(preloaded.value()));
    EXPECT(link_res.ok() && link_res.value().modules.size() == 1U);
    const auto& mod = link_res.value().modules[0];
    EXPECT(mod.jni_onload_addr == mod.load_bias + 0x4000ULL &&
           mod.relocations_applied == 2ULL &&
           mod.thunked_symbols == 1ULL &&
           linker.FindExportedSymbol("JNI_OnLoad") == mod.jni_onload_addr);

    // File must be cleanly unmapped on Windows immediately after LoadPreloaded (removable right away).
    EXPECT(std::filesystem::remove(elf_path, ec) && !ec && !std::filesystem::exists(elf_path));
}

void TestLinkerInternedMultiModuleSymbolsAndLifetime() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());

    auto scratch = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(scratch.ok());
    const nemc::GuestAddr str_va = scratch.value();
    const nemc::GuestAddr sym_va = scratch.value() + 512ULL;

    nemc::elf::Linker linker(arena, thunks);

    constexpr int kModuleCount = 16;
    constexpr int kSymsPerModule = 128;
    std::vector<nemc::GuestAddr> mod_bases(kModuleCount, 0);

    auto make_long_sym = [](int mod_idx, int sym_idx) {
        return "_ZN4nemc9interning24long_mangled_export_symbol_module_" + std::to_string(mod_idx) +
               "_entry_" + std::to_string(sym_idx) + "_padded_past_sso_limitEv";
    };

    // Load 16 modules in inner scopes so every Elf64Image (and its std::string dynsyms) is destroyed
    // immediately after LoadImage(); ASan verifies zero dangling string_view references across rehashes.
    for (int m = 0; m < kModuleCount; ++m) {
        nemc::elf::Elf64Image img{};
        img.filename = "libintern_mod_" + std::to_string(m) + ".so";
        img.soname = img.filename;
        img.min_vaddr = 0;
        img.max_vaddr = nemc::kPageSize64K;
        img.min_pt_load_align = nemc::kPageSize64K;
        img.raw_bytes.resize(nemc::kPageSize16K, 0);
        img.phdrs.push_back(nemc::elf::ProgramHeader{
            nemc::elf::kPtLoad, nemc::elf::kPfR | nemc::elf::kPfW, 0, 0, 0,
            nemc::kPageSize16K, nemc::kPageSize16K, nemc::kPageSize64K
        });
        img.dynsyms.push_back(nemc::elf::DynSymbol{}); // index 0 null sym
        for (int s = 0; s < kSymsPerModule; ++s) {
            img.dynsyms.push_back(nemc::elf::DynSymbol{
                make_long_sym(m, s), nemc::elf::kStbGlobal, 2, 1,
                0x1000ULL + static_cast<std::uint64_t>(s) * 16ULL, 16ULL
            });
        }
        // Weak-vs-strong precedence: mod 0 exports weak, mod 1 exports strong with same name.
        img.dynsyms.push_back(nemc::elf::DynSymbol{
            "_ZN4nemc9interning28shared_weak_or_strong_symbol_padded_past_ssoEv",
            (m == 1) ? nemc::elf::kStbGlobal : nemc::elf::kStbWeak, 2, 1, 0x2800ULL, 16ULL
        });
        // Local sized symbol (not exported, only in module_symbols_ for ResolveAddressSymbol).
        img.dynsyms.push_back(nemc::elf::DynSymbol{
            "_ZN4nemc9interning24local_internal_symbol_mod_" + std::to_string(m) + "_padded_past_ssoEv",
            nemc::elf::kStbLocal, 2, 1, 0x2900ULL, 32ULL
        });
        // Cross-module relocation against module 0 and previous module (m - 1).
        if (m > 0) {
            const auto imp_mod0 = static_cast<std::uint32_t>(img.dynsyms.size());
            img.dynsyms.push_back(nemc::elf::DynSymbol{make_long_sym(0, 7), nemc::elf::kStbGlobal, 2, 0, 0, 0});
            const auto imp_prev = static_cast<std::uint32_t>(img.dynsyms.size());
            img.dynsyms.push_back(nemc::elf::DynSymbol{make_long_sym(m - 1, 42), nemc::elf::kStbGlobal, 2, 0, 0, 0});
            img.rela_plt.push_back(nemc::elf::RelaEntry{0x3000ULL, imp_mod0, nemc::elf::kRAArch64JumpSlot, 0});
            img.rela_plt.push_back(nemc::elf::RelaEntry{0x3008ULL, imp_prev, nemc::elf::kRAArch64JumpSlot, 0});
        }

        auto res = linker.LoadImage(img);
        EXPECT(res.ok());
        mod_bases[static_cast<std::size_t>(m)] = res.value().base_addr;
        if (m > 0) {
            std::uint64_t got0 = 0, got_prev = 0;
            EXPECT(arena.ReadBytes(res.value().base_addr + 0x3000ULL, &got0, 8) &&
                   arena.ReadBytes(res.value().base_addr + 0x3008ULL, &got_prev, 8));
            EXPECT(got0 == mod_bases[0] + 0x1000ULL + 7ULL * 16ULL);
            EXPECT(got_prev == mod_bases[static_cast<std::size_t>(m - 1)] + 0x1000ULL + 42ULL * 16ULL);
        }
    }

    // Verify every module's interned exports & address symbolization remain valid after all Elf64Images died.
    for (int m = 0; m < kModuleCount; ++m) {
        const auto base = mod_bases[static_cast<std::size_t>(m)];
        for (int s : {0, 17, 63, kSymsPerModule - 1}) {
            const std::string name = make_long_sym(m, s);
            const nemc::GuestAddr expected = base + 0x1000ULL + static_cast<std::uint64_t>(s) * 16ULL;
            EXPECT(linker.FindExportedSymbol(name) == expected);
            const auto resolved = linker.ResolveAddressSymbol(expected + 4ULL);
            EXPECT(resolved.found &&
                   resolved.module_name == "libintern_mod_" + std::to_string(m) + ".so" &&
                   resolved.symbol_name == name &&
                   resolved.symbol_offset == 4ULL);
        }
        const auto local_res = linker.ResolveAddressSymbol(base + 0x2900ULL + 12ULL);
        EXPECT(local_res.found &&
               local_res.symbol_name == "_ZN4nemc9interning24local_internal_symbol_mod_" + std::to_string(m) + "_padded_past_ssoEv" &&
               local_res.symbol_offset == 12ULL);
    }

    // Strong export in mod 1 must take precedence over weak export in mod 0.
    EXPECT(linker.FindExportedSymbol("_ZN4nemc9interning28shared_weak_or_strong_symbol_padded_past_ssoEv") ==
           mod_bases[1] + 0x2800ULL);

    // Handle-scoped dlsym via Bionic dlopen/dlsym hooks resolves per-module exports without leaking across modules.
    const std::string mod0_name = "libintern_mod_0.so";
    const std::string mod0_sym = make_long_sym(0, 5);
    const std::string mod5_sym = make_long_sym(5, 5);
    EXPECT(arena.WriteBytes(str_va, mod0_name.c_str(), mod0_name.size() + 1));
    const nemc::GuestAddr h0 = CallBionic(thunks, "dlopen", str_va, 0ULL).x[0];
    EXPECT(h0 != 0ULL);
    EXPECT(arena.WriteBytes(sym_va, mod0_sym.c_str(), mod0_sym.size() + 1));
    EXPECT(CallBionic(thunks, "dlsym", h0, sym_va).x[0] == mod_bases[0] + 0x1000ULL + 5ULL * 16ULL);
    EXPECT(arena.WriteBytes(sym_va, mod5_sym.c_str(), mod5_sym.size() + 1));
    EXPECT(CallBionic(thunks, "dlsym", h0, sym_va).x[0] == 0ULL);
}

} // namespace

void RunM11IoZlibTests() {
    TestSandboxLongPath280Plus();
    TestStreamingInflateMultiChunk();
    TestAssetDecommitFutexPipeAndOfflineSocket();
    TestOverlayRoStatCacheAndConcurrentPread();
    TestLinkerNativeInterposeToggle();
    TestMappedBinaryFileAndStreamingPreload();
    TestLinkerInternedMultiModuleSymbolsAndLifetime();
    m11_crc_pwrite::TestNativeCrc32cAndZlibHashThunks();
    m11_crc_pwrite::TestConcurrentOverlappedPwriteAndPread();
    m11_crc_pwrite::TestThreadExitTimeoutsFutexPipeAndGnuHash();
}
