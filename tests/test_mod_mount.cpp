// SPDX-License-Identifier: Apache-2.0
// Unit tests for L0 local mod pack scanner and L2 SandboxFs read-only virtual overlay mounts.
// nemc-size-exempt: Cohesive local mod scanner, overlay VFS, world-entry fallback & memory diet tests.
#include "test_harness.hpp"
#include "nemc/common/atomic_file.hpp"
#include "nemc/common/mod_pack_scanner.hpp"
#include "nemc/common/runtime_paths.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/runtime/cli_options.hpp"
#include "nemc/runtime/engine.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <string>
#include <string_view>
#include <thread>
#include <vector>
#ifdef _WIN32
#include <windows.h>
#endif

namespace {

struct ScopedTempDir {
    std::filesystem::path dir;
    explicit ScopedTempDir(const char* name) : dir(std::filesystem::temp_directory_path() / name) {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir, ec);
    }
    ~ScopedTempDir() { std::error_code ec; std::filesystem::remove_all(dir, ec); }
};

struct BionicTestEnv {
    nemc::mem::FastmemArena arena;
    std::unique_ptr<nemc::thunk::ThunkTable> thunks;
    nemc::thunk::BionicThreadTls tls{};
    nemc::GuestAddr p0_va = 0, p1_va = 0, buf_va = 0, stat_va = 0;

    void Init(const nemc::RuntimePaths& paths, std::vector<nemc::thunk::VirtualDirMount> mounts) {
        EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
        thunks = std::make_unique<nemc::thunk::ThunkTable>(arena);
        EXPECT(thunks->Initialize().ok());
        nemc::thunk::RegisterBionicShims(*thunks);
        nemc::thunk::SetBionicSandboxPaths(*thunks, paths);
        nemc::thunk::SetBionicVirtualMounts(*thunks, std::move(mounts));
        EXPECT(thunks->Seal().ok());
        auto tls_res = nemc::thunk::AllocateBionicTls(arena);
        EXPECT(tls_res.ok());
        tls = tls_res.value();
        auto reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
        EXPECT(reg.ok());
        p0_va = reg.value(); p1_va = p0_va + 2048; buf_va = p0_va + 4096; stat_va = p0_va + 8192;
    }

    int ReadErrno() const {
        std::int32_t err = 0;
        EXPECT(arena.ReadBytes(tls.errno_addr, &err, sizeof(err)));
        return err;
    }
    void ClearErrno() { const std::int32_t zero = 0; EXPECT(arena.WriteBytes(tls.errno_addr, &zero, sizeof(zero))); }

    nemc::thunk::GuestCpuState Call(const char* sym, std::uint64_t x0 = 0, std::uint64_t x1 = 0,
                                    std::uint64_t x2 = 0, std::uint64_t x3 = 0, std::uint64_t x4 = 0,
                                    std::uint64_t x5 = 0) {
        ClearErrno();
        const auto id = thunks->FindThunkId(sym);
        EXPECT(id != 0);
        nemc::thunk::GuestCpuState st{};
        st.tpidr_el0 = tls.tpidr_el0;
        st.x[0] = x0; st.x[1] = x1; st.x[2] = x2; st.x[3] = x3; st.x[4] = x4; st.x[5] = x5;
        EXPECT(thunks->Dispatch(id, st));
        return st;
    }

    void PutStr(nemc::GuestAddr va, std::string_view s) {
        EXPECT(arena.WriteBytes(va, s.data(), s.size()));
        const char nul = '\0';
        EXPECT(arena.WriteBytes(va + s.size(), &nul, 1));
    }

    std::string GetStr(nemc::GuestAddr va, std::size_t max_len = 512) const {
        std::string out(max_len, '\0');
        EXPECT(arena.ReadBytes(va, out.data(), max_len));
        out.resize(std::strlen(out.c_str()));
        return out;
    }

    std::vector<std::pair<std::string, std::uint8_t>> ReadDirEntries(std::string_view guest_dir) {
        PutStr(p0_va, guest_dir);
        const auto dirp = Call("opendir", p0_va).x[0];
        EXPECT(dirp != 0);
        std::vector<std::pair<std::string, std::uint8_t>> items;
        while (true) {
            const auto ent_va = Call("readdir", dirp).x[0];
            if (ent_va == 0) break;
            std::uint8_t raw[280]{};
            EXPECT(arena.ReadBytes(ent_va, raw, sizeof(raw)));
            items.emplace_back(std::string(reinterpret_cast<const char*>(raw + 19)), raw[18]);
        }
        EXPECT(Call("closedir", dirp).x[0] == 0ULL);
        return items;
    }
};

void WriteManifest(const std::filesystem::path& dir, std::string_view body) {
    EXPECT(nemc::AtomicWriteFile(dir / "manifest.json", body).ok());
}

void TestModPackScannerDiscoveryAndValidation() {
    ScopedTempDir tmp("nemc_mod_scanner_test");

    // 1) Root pack with UTF-8 BOM + JSONC comments + URL literal + depth-3 .pyc + no entities/.
    const auto root_pack = tmp.dir / "root_bp";
    const std::string bom_jsonc =
        "\xEF\xBB\xBF// Leading line comment\n{\"format_version\":2,/*block*/\"header\":{\"name\":\"Mod // http://example.com /* keep */\","
        "\"uuid\":\"A1B2C3D4-E5F6-4789-ABCD-0123456789EF\",\"version\":[1,0,0],},"
        "\"modules\":[{\"type\":\"data\",\"uuid\":\"11111111-2222-3333-4444-555555555555\",\"version\":[1,0,0]}]}\n";
    WriteManifest(root_pack, bom_jsonc);
    EXPECT(nemc::AtomicWriteFile(root_pack / "pkg" / "sub1" / "sub2" / "modMain.pyc", "pyc").ok());

    auto res1 = nemc::ScanLocalModPacks({root_pack});
    EXPECT(res1.ok() && res1.value().size() == 1U);
    const auto& p0 = res1.value()[0];
    EXPECT(p0.kind == nemc::ModPackKind::Behavior && p0.uuid == "a1b2c3d4-e5f6-4789-abcd-0123456789ef");
    EXPECT(p0.mount_name == "a1b2c3d4e5f64789abcd0123456789ef" && p0.display_name == "Mod // http://example.com /* keep */");
    EXPECT(!p0.has_entities_dir && p0.has_python_scripts);

    // 2) Dual BP/RP child subdirs + ignored .git directory.
    const auto dual_root = tmp.dir / "dual_mod";
    WriteManifest(dual_root / "BP", R"({"format_version":2,"header":{"name":"DualBP","uuid":"10000000-0000-4000-8000-000000000001"},"modules":[{"type":"client_data"}]})");
    WriteManifest(dual_root / "RP", R"({"format_version":2,"header":{"name":"DualRP","uuid":"10000000-0000-4000-8000-000000000001"},"modules":[{"type":"resources"}]})");
    std::filesystem::create_directories(dual_root / "BP" / "entities");
    WriteManifest(dual_root / ".git", R"({"format_version":2,"header":{"name":"Ignored","uuid":"99999999-0000-4000-8000-000000000009"},"modules":[{"type":"data"}]})");
    auto res2 = nemc::ScanLocalModPacks({dual_root});
    EXPECT(res2.ok() && res2.value().size() == 2U);
    EXPECT(res2.value()[0].kind == nemc::ModPackKind::Behavior && res2.value()[0].has_entities_dir);
    EXPECT(res2.value()[1].kind == nemc::ModPackKind::Resource && !res2.value()[1].has_python_scripts);

    // 3) Container layout (behavior_packs/* and resource_packs/*).
    const auto container = tmp.dir / "container_mod";
    WriteManifest(container / "behavior_packs" / "bp_one", R"({"format_version":2,"header":{"name":"ContBP","uuid":"20000000-0000-4000-8000-000000000002"},"modules":[{"type":"script"}]})");
    WriteManifest(container / "resource_packs" / "rp_one", R"({"format_version":2,"header":{"name":"ContRP","uuid":"30000000-0000-4000-8000-000000000003"},"modules":[{"type":"resources"}]})");
    auto res3 = nemc::ScanLocalModPacks({container});
    EXPECT(res3.ok() && res3.value().size() == 2U && res3.value()[0].kind == nemc::ModPackKind::Behavior && res3.value()[1].kind == nemc::ModPackKind::Resource);

    // 4) Duplicate (kind, uuid) rejection + error cases.
    const auto dup_bp = tmp.dir / "dup_bp";
    WriteManifest(dup_bp, R"({"format_version":2,"header":{"name":"Dup","uuid":"a1b2c3d4-e5f6-4789-abcd-0123456789ef"},"modules":[{"type":"data"}]})");
    EXPECT(!nemc::ScanLocalModPacks({root_pack, dup_bp}).ok() && !nemc::ScanLocalModPacks({tmp.dir / "does_not_exist"}).ok());
    const auto empty_dir = tmp.dir / "empty_dir";
    std::filesystem::create_directories(empty_dir);
    EXPECT(!nemc::ScanLocalModPacks({empty_dir}).ok());
    const auto bad_uuid_dir = tmp.dir / "bad_uuid";
    WriteManifest(bad_uuid_dir, R"({"header":{"uuid":"not-a-valid-uuid"},"modules":[{"type":"data"}]})");
    EXPECT(!nemc::ScanLocalModPacks({bad_uuid_dir}).ok());
    const auto bad_comment_dir = tmp.dir / "bad_comment";
    WriteManifest(bad_comment_dir, "/* unterminated {\"header\":{\"uuid\":\"40000000-0000-4000-8000-000000000004\"}}");
    EXPECT(!nemc::ScanLocalModPacks({bad_comment_dir}).ok());

    // 5) dependencies[].uuid + config/netease_require.json diagnostics + UTF-8 non-ASCII mod paths.
    const auto dep_utf8 = tmp.dir / nemc::Utf8ToHostPath("中文模组") / nemc::Utf8ToHostPath("测试目录-Dev");
    WriteManifest(dep_utf8, R"({"format_version":2,"header":{"name":"SampleGuide","uuid":"50000000-0000-4000-8000-000000000005"},"modules":[{"type":"data"}],"dependencies":[{"uuid":"60000000-0000-4000-8000-000000000006","version":[1,0,0]}]})");
    EXPECT(nemc::AtomicWriteFile(dep_utf8 / "config" / "netease_require.json", R"({"modName":"SampleGuide","modRequire":["SampleCoreLib"]})").ok());
    const auto lib_dir = tmp.dir / "SampleCoreLib" / "bp";
    WriteManifest(lib_dir, R"({"format_version":2,"header":{"name":"CoreLib","uuid":"60000000-0000-4000-8000-000000000006"},"modules":[{"type":"data"}]})");
    EXPECT(nemc::AtomicWriteFile(lib_dir / "config" / "netease_require.json", R"({"modName":"SampleCoreLib","modRequire":[]})").ok());

    auto dep_only = nemc::ScanLocalModPacks({dep_utf8});
    EXPECT(dep_only.ok() && dep_only.value().size() == 1U && dep_only.value()[0].netease_mod_name == "SampleGuide");
    const auto missing_warns = nemc::FindMissingModDependencies(dep_only.value());
    EXPECT(missing_warns.size() == 2U && missing_warns[0].find("60000000-0000-4000-8000-000000000006") != std::string::npos &&
           missing_warns[1].find("SampleCoreLib") != std::string::npos);
    auto dep_both = nemc::ScanLocalModPacks({dep_utf8, lib_dir});
    EXPECT(dep_both.ok() && nemc::FindMissingModDependencies(dep_both.value()).empty());

    // 6) World-entry script resolves existing netease_world_*_packs.json UUIDs without wiping them.
    const auto paths = nemc::RuntimePaths::FromUserdataRoot(tmp.dir / "wprof", tmp.dir / "wcache");
    const auto py_empty = nemc::runtime::StageEnterWorldScript("TestW", nemc::WorldType::Flat, paths);
    auto txt_empty = nemc::ReadFileText(py_empty);
    EXPECT(txt_empty.ok() && txt_empty.value().find("rp_names = None\n") != std::string::npos &&
           txt_empty.value().find("bp_names = None\n") != std::string::npos &&
           txt_empty.value().find("rp_names = []") == std::string::npos &&
           txt_empty.value().find("bp_names = []") == std::string::npos &&
           txt_empty.value().find("if fb[2] is None: fb[2] = []") != std::string::npos &&
           txt_empty.value().find("def _resolve_saved_packs(world_dir, json_name, pack_subdir") != std::string::npos &&
           txt_empty.value().find("_resolve_saved_packs(matched_dir, 'netease_world_resource_packs.json', 'resource_packs')") != std::string::npos &&
           txt_empty.value().find("_resolve_saved_packs(matched_dir, 'netease_world_behavior_packs.json', 'behavior_packs')") != std::string::npos &&
           txt_empty.value().find("json_name.startswith('netease_')") != std::string::npos &&
           txt_empty.value().find("'development_' + pack_subdir") != std::string::npos &&
           txt_empty.value().find("hdr.get('uuid')") != std::string::npos &&
           txt_empty.value().find("item.get('pack_id')") != std::string::npos &&
           txt_empty.value().find("_call_play(world.play_world, matched_id, matched_name or wname, player_info, eff_rp, eff_bp)") != std::string::npos);
    const auto py_mods = nemc::runtime::StageEnterWorldScript("TestW", nemc::WorldType::Flat, paths, true, false, "TestW", {"rp01"}, {"bp01"});
    auto txt_mods = nemc::ReadFileText(py_mods);
    EXPECT(txt_mods.ok() && txt_mods.value().find("rp_names = ['rp01']\n") != std::string::npos &&
           txt_mods.value().find("bp_names = ['bp01']\n") != std::string::npos);

    // 7) UTF-8 non-ASCII CLI roundtrip & CP1252-safe error paths (never calls ACP path::string()).
    const std::string u8_mod = nemc::HostPathToUtf8(dep_utf8);
    auto cli_u8 = nemc::runtime::ParseCliArgs({"nemc-dev-runner", "测试.apk", "--mod", u8_mod});
    EXPECT(cli_u8.ok() && nemc::HostPathToUtf8(cli_u8.value().options.apk_path) == "测试.apk" &&
           nemc::HostPathToUtf8(cli_u8.value().options.mod_paths[0]) == u8_mod);
    auto missing_u8 = nemc::ReadFileText(dep_utf8 / nemc::Utf8ToHostPath("不存在.json"));
    EXPECT(!missing_u8.ok() && missing_u8.error().find("测试目录-Dev") != std::string::npos);
}

void TestSandboxFsVirtualOverlayMounts() {
    ScopedTempDir tmp("nemc_overlay_vfs_test");
    const auto paths = nemc::RuntimePaths::FromUserdataRoot(tmp.dir / "prof", tmp.dir / "cache");
    paths.EnsureDirectories();

    // Prepare host mod directories and an outside secret file for traversal tests.
    const auto bp_host = tmp.dir / "host_mod" / "bp";
    const auto rp_host = tmp.dir / "host_mod" / "rp";
    EXPECT(nemc::AtomicWriteFile(bp_host / "manifest.json", R"({"mod":"bp_ok"})").ok());
    EXPECT(nemc::AtomicWriteFile(bp_host / "pkg" / "modMain.py", "print('ok')").ok());
    EXPECT(nemc::AtomicWriteFile(rp_host / "manifest.json", R"({"mod":"rp_ok"})").ok());
    EXPECT(nemc::AtomicWriteFile(tmp.dir / "host_mod" / "secret.txt", "TOP_SECRET").ok());

    const std::string bp_guest = "/data/user/0/com.netease.x19/files/games/com.netease/behavior_packs/bp01";
    const std::string rp_guest = "/data/user/0/com.netease.x19/files/games/com.netease/resource_packs/rp01";
    const std::string bp_alt   = "/data/data/com.netease.x19/files/games/com.netease/behavior_packs/bp01";

    BionicTestEnv env;
    env.Init(paths, {
        nemc::thunk::VirtualDirMount{bp_guest, bp_host, true, true},
        nemc::thunk::VirtualDirMount{rp_guest, rp_host, true, false},
    });

    // 1) Read mounted file via both canonical and /data/data alias + fopen("rb").
    for (const std::string& mpath : {bp_guest + "/manifest.json", bp_alt + "/manifest.json"}) {
        env.PutStr(env.p0_va, mpath);
        const auto fd = static_cast<std::int64_t>(env.Call("open", env.p0_va, 0ULL).x[0]);
        EXPECT(fd >= 0);
        EXPECT(env.Call("read", static_cast<std::uint64_t>(fd), env.buf_va, 64ULL).x[0] == 15ULL && env.GetStr(env.buf_va, 15U) == R"({"mod":"bp_ok"})");
        EXPECT(env.Call("close", static_cast<std::uint64_t>(fd)).x[0] == 0ULL);
    }
    env.PutStr(env.p0_va, rp_guest + "/manifest.json"); env.PutStr(env.p1_va, "rb");
    const auto fp = env.Call("fopen", env.p0_va, env.p1_va).x[0];
    EXPECT(fp != 0 && env.Call("fread", env.buf_va, 1ULL, 15ULL, fp).x[0] == 15ULL && env.GetStr(env.buf_va, 15U) == R"({"mod":"rp_ok"})");
    const auto borrowed_fd = static_cast<std::int64_t>(env.Call("fileno", fp).x[0]);
    EXPECT(borrowed_fd >= 0);
    // ftruncate, writable MAP_SHARED mmap, and fwrite+ferror on read-only overlay must fail with EROFS (30).
    EXPECT(static_cast<std::int64_t>(env.Call("ftruncate", static_cast<std::uint64_t>(borrowed_fd), 0ULL).x[0]) == -1 && env.ReadErrno() == 30);
    EXPECT(env.Call("mmap", 0ULL, 4096ULL, 3ULL, 1ULL, static_cast<std::uint64_t>(borrowed_fd), 0ULL).x[0] == ~0ULL && env.ReadErrno() == 30);
    EXPECT(env.Call("fwrite", env.buf_va, 1ULL, 4ULL, fp).x[0] == 0ULL && env.ReadErrno() == 30);
    EXPECT(env.Call("ferror", fp).x[0] != 0ULL && env.Call("fclose", fp).x[0] == 0ULL);

    // 2) opendir on missing parent dir merges virtual mount children; stat/access on ancestor succeeds (0755).
    const std::string bp_parent = "/data/user/0/com.netease.x19/files/games/com.netease/behavior_packs";
    env.PutStr(env.p0_va, bp_parent);
    EXPECT(env.Call("stat", env.p0_va, env.stat_va).x[0] == 0ULL);
    std::uint32_t st_mode = 0;
    EXPECT(env.arena.ReadBytes(env.stat_va + 16U, &st_mode, sizeof(st_mode)));
    EXPECT(st_mode == 0040755U);
    EXPECT(env.Call("access", env.p0_va, 0ULL).x[0] == 0ULL);

    auto missing_parent_ents = env.ReadDirEntries(bp_parent);
    EXPECT(missing_parent_ents.size() == 1U && missing_parent_ents[0].first == "bp01" &&
           missing_parent_ents[0].second == 4U);

    // Create real profile sibling + duplicate dir name to verify merge + deduplication.
    std::filesystem::create_directories(paths.internal_dir / "games" / "com.netease" / "behavior_packs" / "local_bp");
    std::filesystem::create_directories(paths.internal_dir / "games" / "com.netease" / "behavior_packs" / "bp01");
    auto merged_ents = env.ReadDirEntries("/data/data/com.netease.x19/files/games/com.netease/behavior_packs");
    EXPECT(merged_ents.size() == 2U);
    int bp01_count = 0, local_count = 0;
    for (const auto& [name, dtype] : merged_ents) {
        if (name == "bp01") { ++bp01_count; EXPECT(dtype == 4U); }
        if (name == "local_bp") { ++local_count; EXPECT(dtype == 4U); }
    }
    EXPECT(bp01_count == 1 && local_count == 1);

    // 3) Synthetic empty entities/ dir on BP mount (S_IFDIR | 0555, empty opendir, W_OK -> EROFS).
    auto bp_root_ents = env.ReadDirEntries(bp_guest);
    const bool has_syn_entities = std::any_of(bp_root_ents.begin(), bp_root_ents.end(),
                                              [](const auto& e) { return e.first == "entities" && e.second == 4U; });
    EXPECT(has_syn_entities);
    const std::string syn_entities = bp_guest + "/entities";
    env.PutStr(env.p0_va, syn_entities);
    EXPECT(env.Call("lstat", env.p0_va, env.stat_va).x[0] == 0ULL);
    EXPECT(env.arena.ReadBytes(env.stat_va + 16U, &st_mode, sizeof(st_mode)));
    EXPECT(st_mode == 0040555U);
    EXPECT(env.Call("access", env.p0_va, 0ULL).x[0] == 0ULL);
    EXPECT(static_cast<std::int64_t>(env.Call("access", env.p0_va, 2ULL).x[0]) == -1 && env.ReadErrno() == 30);
    EXPECT(env.ReadDirEntries(syn_entities).empty());

    // 4) realpath reverse mapping (alias POSIX path & host path -> canonical guest POSIX path).
    env.PutStr(env.p0_va, bp_alt + "/./manifest.json");
    EXPECT(env.Call("realpath", env.p0_va, env.buf_va).x[0] == env.buf_va);
    EXPECT(env.GetStr(env.buf_va) == bp_guest + "/manifest.json");
    const auto host_mf_u8 = (bp_host / "manifest.json").generic_u8string();
    env.PutStr(env.p0_va, std::string(reinterpret_cast<const char*>(host_mf_u8.data()), host_mf_u8.size()));
    EXPECT(env.Call("realpath", env.p0_va, env.buf_va).x[0] == env.buf_va);
    EXPECT(env.GetStr(env.buf_va) == bp_guest + "/manifest.json");
#ifdef _WIN32
    wchar_t short_buf[1024]{};
    if (const DWORD n = ::GetShortPathNameW((bp_host / "manifest.json").c_str(), short_buf, 1024); n > 0 && n < 1024) {
        const auto s_u8 = std::filesystem::path(short_buf).generic_u8string();
        env.PutStr(env.p0_va, std::string(reinterpret_cast<const char*>(s_u8.data()), s_u8.size()));
        EXPECT(env.Call("realpath", env.p0_va, env.buf_va).x[0] == env.buf_va && env.GetStr(env.buf_va) == bp_guest + "/manifest.json");
    }
#endif

    // 5) Strict EROFS (30) protection across ALL write/mutation syscalls.
    auto expect_erofs_int = [&](const char* sym, std::uint64_t a0, std::uint64_t a1 = 0,
                                std::uint64_t a2 = 0, std::uint64_t a3 = 0) {
        const auto rc = static_cast<std::int64_t>(env.Call(sym, a0, a1, a2, a3).x[0]);
        EXPECT(rc == -1 && env.ReadErrno() == 30);
    };
    env.PutStr(env.p0_va, bp_guest + "/manifest.json");
    expect_erofs_int("open", env.p0_va, 1ULL);                 // O_WRONLY
    expect_erofs_int("open", env.p0_va, 2ULL);                 // O_RDWR
    expect_erofs_int("open", env.p0_va, 0x200ULL);             // O_TRUNC
    expect_erofs_int("open", env.p0_va, 0x400ULL);             // O_APPEND
    expect_erofs_int("creat", env.p0_va, 0644ULL);
    expect_erofs_int("truncate", env.p0_va, 0ULL);
    expect_erofs_int("unlink", env.p0_va);
    expect_erofs_int("remove", env.p0_va);
    for (const char* m : {"w", "a", "r+"}) {
        env.PutStr(env.p1_va, m);
        EXPECT(env.Call("fopen", env.p0_va, env.p1_va).x[0] == 0ULL && env.ReadErrno() == 30);
    }
    env.PutStr(env.p0_va, bp_guest + "/new_file.txt");
    EXPECT(env.Call("open", env.p0_va, 0x41ULL, 0644ULL).x[0] == ~0ULL && env.ReadErrno() == 30);
    env.PutStr(env.p0_va, bp_guest + "/new_sub");
    expect_erofs_int("mkdir", env.p0_va, 0755ULL);
    env.PutStr(env.p0_va, syn_entities);
    expect_erofs_int("rmdir", env.p0_va);
    env.PutStr(env.p0_va, syn_entities + "/mob.json");
    expect_erofs_int("open", env.p0_va, 0x41ULL, 0644ULL);

    // rename (RO -> sandbox and sandbox -> RO) must fail with EROFS.
    const std::string sb_file = "/data/user/0/com.netease.x19/files/tmp_sb.txt";
    EXPECT(nemc::AtomicWriteFile(paths.internal_dir / "tmp_sb.txt", "sb").ok());
    env.PutStr(env.p0_va, bp_guest + "/manifest.json");
    env.PutStr(env.p1_va, sb_file);
    expect_erofs_int("rename", env.p0_va, env.p1_va);
    expect_erofs_int("rename", env.p1_va, env.p0_va);

    // Host file content must remain completely untouched after all mutation attempts.
    auto intact = nemc::ReadFileText(bp_host / "manifest.json");
    EXPECT(intact.ok() && intact.value() == R"({"mod":"bp_ok"})");

    // 6) Path traversal (`..`) blocked Fail-Closed.
    for (const std::string& esc : {bp_guest + "/../secret.txt", bp_guest + "\\..\\secret.txt"}) {
        env.PutStr(env.p0_va, esc);
        EXPECT(static_cast<std::int64_t>(env.Call("open", env.p0_va, 0ULL).x[0]) == -1);
        EXPECT(static_cast<std::int64_t>(env.Call("stat", env.p0_va, env.stat_va).x[0]) == -1);
        EXPECT(env.Call("realpath", env.p0_va, env.buf_va).x[0] == 0ULL);
    }

    // 7) Fast-path parent dir caching + read-only overlay ENOENT caching + Fail-Closed symlink containment.
    env.PutStr(env.p0_va, bp_guest + "/pkg/modMain.py");
    EXPECT(env.Call("stat", env.p0_va, env.stat_va).x[0] == 0ULL);
    EXPECT(env.Call("access", env.p0_va, 0ULL).x[0] == 0ULL);
    env.PutStr(env.p0_va, bp_guest + "/pkg/does_not_exist_probe.py");
    for (int i = 0; i < 3; ++i) {
        EXPECT(static_cast<std::int64_t>(env.Call("stat", env.p0_va, env.stat_va).x[0]) == -1);
        EXPECT(static_cast<std::int64_t>(env.Call("access", env.p0_va, 0ULL).x[0]) == -1);
        EXPECT(static_cast<std::int64_t>(env.Call("open", env.p0_va, 0ULL).x[0]) == -1);
    }
    std::error_code sym_ec;
    std::filesystem::create_directory_symlink(tmp.dir / "host_mod", bp_host / "escape_dir", sym_ec);
    if (!sym_ec) {
        env.PutStr(env.p0_va, bp_guest + "/escape_dir/secret.txt");
        EXPECT(static_cast<std::int64_t>(env.Call("open", env.p0_va, 0ULL).x[0]) == -1);
        EXPECT(static_cast<std::int64_t>(env.Call("stat", env.p0_va, env.stat_va).x[0]) == -1);
    }
}

void TestMemoryDietSnapshotReclaimAndVfdRecycling() {
    ScopedTempDir tmp("nemc_mem_diet_test");
    const auto paths = nemc::RuntimePaths::FromUserdataRoot(tmp.dir / "prof", tmp.dir / "cache");
    paths.EnsureDirectories();
    BionicTestEnv env;
    env.Init(paths, {});

    // 1) M4 FastmemArena snapshot reclamation: >65,536 updates keep publishing lock-free snapshots cleanly.
    auto prot_reg = env.arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(prot_reg.ok());
    std::atomic<bool> stop_readers{false};
    std::thread reader([&]() {
        while (!stop_readers.load(std::memory_order_acquire)) (void)env.arena.Contains(prot_reg.value(), 4096);
    });
    for (int i = 0; i < 66000; ++i) {
        EXPECT(env.arena.Protect(prot_reg.value(), nemc::kPageSize4K, (i & 1) ? nemc::mem::Prot::RW : nemc::mem::Prot::Read).ok());
    }
    stop_readers.store(true, std::memory_order_release);
    reader.join();
    EXPECT(env.arena.snapshot_version() >= 66000ULL);
    EXPECT(env.arena.Protect(prot_reg.value(), nemc::kPageSize4K, nemc::mem::Prot::RW).ok());

    // 2) M4 Guest heap empty-slab real OS decommit (MEM_DECOMMIT) & VA recycling + mremap decommit.
    std::vector<nemc::GuestAddr> ptrs;
    for (int i = 0; i < 20; ++i) {
        const auto p = env.Call("malloc", 200ULL * 1024).x[0];
        EXPECT(p != 0 && env.arena.IsWritable(p, 200ULL * 1024));
        std::memset(env.arena.HostPtr(p), 0x5A, 4096);
        ptrs.push_back(p);
    }
    const auto used_before = env.arena.used_size();
    for (const auto p : ptrs) (void)env.Call("free", p);
    int decommitted_count = 0;
    for (const auto p : ptrs) {
        if (!env.arena.IsCommitted(p, 4096)) ++decommitted_count;
    }
    EXPECT(decommitted_count > 0);
    for (auto& p : ptrs) { p = env.Call("malloc", 200ULL * 1024).x[0]; EXPECT(p != 0 && env.arena.IsWritable(p, 200ULL * 1024)); }
    EXPECT(env.arena.used_size() == used_before);
    for (const auto p : ptrs) (void)env.Call("free", p);

    const auto old_map = env.Call("mmap", 0ULL, 32768ULL, 3ULL, 0x22ULL, ~0ULL, 0ULL).x[0];
    EXPECT(old_map != ~0ULL && env.arena.IsWritable(old_map, 32768ULL));
    const auto new_map = env.Call("mremap", old_map, 32768ULL, 65536ULL, 1ULL).x[0];
    EXPECT(new_map != ~0ULL && env.arena.IsWritable(new_map, 65536ULL));
    EXPECT(!env.arena.IsCommitted(old_map, 4096ULL));

    // 3) 8 GiB Guest RAM (> 4.5 GiB libminecraftpe.so mIsLowPhysicalMemoryDevice cutoff) + VFD recycling (1000..1999).
    EXPECT(env.Call("sysconf", 98ULL).x[0] == 2097152ULL);
    EXPECT(env.Call("sysconf", 99ULL).x[0] == 1572864ULL);
    EXPECT(env.Call("sysinfo", env.buf_va).x[0] == 0ULL);
    std::uint64_t si_total = 0, si_free = 0; std::uint32_t si_unit = 0;
    EXPECT(env.arena.ReadBytes(env.buf_va + 32U, &si_total, 8) && si_total == 8ULL * 1024 * 1024 * 1024);
    EXPECT(env.arena.ReadBytes(env.buf_va + 40U, &si_free, 8) && si_free == 6ULL * 1024 * 1024 * 1024);
    EXPECT(env.arena.ReadBytes(env.buf_va + 104U, &si_unit, 4) && si_unit == 1U);

    env.PutStr(env.p0_va, "/proc/meminfo");
    for (int i = 0; i < 1100; ++i) {
        const auto fd = static_cast<std::int64_t>(env.Call("open", env.p0_va, 0ULL).x[0]);
        EXPECT(fd >= 1000 && fd <= 1999);
        if (i == 0) {
            const auto n = env.Call("read", static_cast<std::uint64_t>(fd), env.buf_va, 256ULL).x[0];
            const std::string meminfo = env.GetStr(env.buf_va, static_cast<std::size_t>(n));
            EXPECT(n > 0 && meminfo.find("8388608 kB") != std::string::npos && meminfo.find("6291456 kB") != std::string::npos);
        }
        EXPECT(env.Call("close", static_cast<std::uint64_t>(fd)).x[0] == 0ULL);
    }
}

} // namespace

void RunModMountTests() {
    TestModPackScannerDiscoveryAndValidation();
    TestSandboxFsVirtualOverlayMounts();
    TestMemoryDietSnapshotReclaimAndVfdRecycling();
}
