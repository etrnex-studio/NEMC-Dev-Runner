// SPDX-License-Identifier: Apache-2.0
// Unit tests for shared-cache/profile split, Android POSIX mount table, SharedPreferences, and MAP_SHARED flush.
#include "test_fixtures.hpp"
#include "test_harness.hpp"
#include "test_m13_p0_boot_cases.hpp"
#include "nemc/byob/apk_extractor.hpp"
#include "nemc/common/atomic_file.hpp"
#include "nemc/common/device_profile.hpp"
#include "nemc/common/json_mini.hpp"
#include "nemc/common/profile_store.hpp"
#include "nemc/common/runtime_paths.hpp"
#include "nemc/common/utf_codec.hpp"
#include "nemc/jni/fake_jvm.hpp"
#include "nemc/jni/main_activity_bridge.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/runtime/engine.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <cmath>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>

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

nemc::thunk::GuestCpuState CallBionic(nemc::thunk::ThunkTable& thunks, const char* sym,
                                      std::uint64_t x0 = 0, std::uint64_t x1 = 0, std::uint64_t x2 = 0,
                                      std::uint64_t x3 = 0, std::uint64_t x4 = 0, std::uint64_t x5 = 0) {
    const auto id = thunks.FindThunkId(sym);
    EXPECT(id != 0);
    nemc::thunk::GuestCpuState st{};
    st.x[0] = x0; st.x[1] = x1; st.x[2] = x2; st.x[3] = x3; st.x[4] = x4; st.x[5] = x5;
    EXPECT(thunks.Dispatch(id, st));
    return st;
}

nemc::thunk::GuestCpuState CallJniSlot(nemc::mem::FastmemArena& arena, nemc::thunk::ThunkTable& thunks,
                                       nemc::GuestAddr env, std::size_t slot, std::uint64_t x1 = 0,
                                       std::uint64_t x2 = 0, std::uint64_t x3 = 0, std::uint64_t x4 = 0,
                                       double d0 = 0.0) {
    nemc::GuestAddr vtable = 0, fn_stub = 0;
    EXPECT(arena.ReadBytes(env, &vtable, 8) && arena.ReadBytes(vtable + slot * 8ULL, &fn_stub, 8));
    std::uint32_t insn = 0;
    EXPECT(arena.ReadBytes(fn_stub, &insn, 4));
    nemc::thunk::GuestCpuState st{};
    st.x[0] = env; st.x[1] = x1; st.x[2] = x2; st.x[3] = x3; st.x[4] = x4;
    st.SetD(0, d0);
    EXPECT(thunks.Dispatch(DecodeStubThunkId(insn), st));
    return st;
}

void TestL0AtomicJsonUtfAndSanitize() {
    ScopedTempDir tmp("nemc_m13_l0_test");
    const std::filesystem::path target = tmp.dir / "nested" / "data.json";
    EXPECT(nemc::AtomicWriteFile(target, "first").ok() && nemc::AtomicWriteFile(target, "second").ok());
    auto txt = nemc::ReadFileText(target);
    EXPECT(txt.ok() && txt.value() == "second");
    int count = 0;
    for (const auto& entry : std::filesystem::directory_iterator(target.parent_path())) {
        EXPECT(nemc::HostPathToUtf8(entry.path().filename()).find(".tmp.") == std::string::npos);
        ++count;
    }
    EXPECT(count == 1);

    nemc::JsonObject obj;
    obj["str"] = nemc::JsonValue::FromString("quote\"slash\\nl\nCJK:\xE7\xBD\x91\xE6\x98\x93");
    obj["neg"] = nemc::JsonValue::FromInt(-42);
    obj["big"] = nemc::JsonValue::FromInt(9000000000LL);
    obj["flt"] = nemc::JsonValue::FromDouble(1.0);
    obj["flag"] = nemc::JsonValue::FromBool(true);
    obj["nil"] = nemc::JsonValue::FromNull();
    auto decoded = nemc::ParseJsonObject(nemc::SerializeJsonObject(obj));
    EXPECT(decoded.ok());
    EXPECT(decoded.value().at("str").str_val == obj["str"].str_val);
    EXPECT(decoded.value().at("neg").int_val == -42 && decoded.value().at("big").int_val == 9000000000LL);
    EXPECT(decoded.value().at("flt").kind == nemc::JsonValue::Kind::Double &&
           std::fabs(decoded.value().at("flt").double_val - 1.0) < 1e-6);
    EXPECT(decoded.value().at("flag").bool_val && decoded.value().at("nil").kind == nemc::JsonValue::Kind::Null);
    EXPECT(!nemc::ParseJsonObject("{bad").ok());

    const std::string utf8 = "Hello \xE6\x88\x91\xE7\x9A\x84\xE4\xB8\x96\xE7\x95\x8C \xF0\x9F\x98\x80";
    EXPECT(nemc::Utf16ToUtf8(nemc::Utf8ToUtf16(utf8)) == utf8);
    EXPECT(nemc::SanitizeFilenameComponent("../etc/passwd", "def") == ".._etc_passwd");
    EXPECT(nemc::SanitizeFilenameComponent("..", "def") == "def" &&
           nemc::SanitizeFilenameComponent("", "def") == "def");
}

void TestPortableProfileJsonDeviceSeed() {
    ScopedTempDir tmp("nemc_m13_profile_seed_test");
    const auto prof_a = tmp.dir / "profile_alpha";
    const auto prof_b = tmp.dir / "moved_profile_beta";

    auto meta_a = nemc::LoadOrCreateProfileMetadata(prof_a, "alpha");
    EXPECT(meta_a.ok() && !meta_a.value().device_seed.empty() && meta_a.value().schema_version == 1);
    EXPECT(std::filesystem::exists(prof_a / "profile.json"));
    const auto dev_a = nemc::DeviceProfile::DeriveDeterministic(meta_a.value().device_seed);

    std::filesystem::rename(prof_a, prof_b);
    auto meta_b = nemc::LoadOrCreateProfileMetadata(prof_b, "beta");
    EXPECT(meta_b.ok() && meta_b.value().device_seed == meta_a.value().device_seed);
    const auto dev_b = nemc::DeviceProfile::DeriveDeterministic(meta_b.value().device_seed);
    EXPECT(dev_a.device_id == dev_b.device_id && dev_a.uuid_v4 == dev_b.uuid_v4 &&
           dev_a.android_id_hex16 == dev_b.android_id_hex16 &&
           dev_a.mpay_device_key_hex32 == dev_b.mpay_device_key_hex32);

    auto meta_c = nemc::LoadOrCreateProfileMetadata(tmp.dir / "profile_fresh", "fresh");
    EXPECT(meta_c.ok() && meta_c.value().device_seed != meta_a.value().device_seed);
}

void TestPosixMountTableTraversalAndRealpath() {
    ScopedTempDir tmp("nemc_m13_mount_table_test");
    const auto paths = nemc::RuntimePaths::FromUserdataRoot(tmp.dir / "prof", tmp.dir / "cache");
    paths.EnsureDirectories();

    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    nemc::thunk::SetBionicSandboxPaths(thunks, paths);
    EXPECT(thunks.Seal().ok());

    auto reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(reg.ok());
    const nemc::GuestAddr p_va = reg.value(), buf_va = reg.value() + 1024, mode_va = reg.value() + 2048;

    auto write_guest = [&](const char* guest_path, std::string_view data) {
        EXPECT(arena.WriteBytes(p_va, guest_path, std::strlen(guest_path) + 1));
        const auto fd = static_cast<std::int64_t>(CallBionic(thunks, "open", p_va, 01102ULL, 0644ULL).x[0]);
        EXPECT(fd >= 0 && arena.WriteBytes(buf_va, data.data(), data.size()));
        EXPECT(CallBionic(thunks, "write", static_cast<std::uint64_t>(fd), buf_va, data.size()).x[0] == data.size() &&
               CallBionic(thunks, "close", static_cast<std::uint64_t>(fd)).x[0] == 0ULL);
    };
    auto check_access = [&](const char* guest_path) {
        EXPECT(arena.WriteBytes(p_va, guest_path, std::strlen(guest_path) + 1));
        return CallBionic(thunks, "access", p_va, 0ULL).x[0] == 0ULL;
    };

    write_guest("/data/user/0/com.netease.x19/files/options.txt", "fov:95");
    write_guest("/storage/emulated/0/Android/data/com.netease.x19/files/sharing/world.txt", "w1");
    write_guest("/storage/emulated/0/Android/obb/com.netease.x19/patch.obb", "obb");
    write_guest("/data/user/0/com.netease.x19/cache/c.bin", "cache");
    write_guest("/tmp/scratch.txt", "tmp");

    EXPECT(std::filesystem::exists(paths.internal_dir / "options.txt") &&
           check_access("/data/data/com.netease.x19/files/options.txt"));
    EXPECT(std::filesystem::exists(paths.sharing_dir / "world.txt") &&
           check_access("/sdcard/sharing/world.txt") && check_access("/mnt/sdcard/sharing/world.txt"));
    EXPECT(std::filesystem::exists(paths.obb_dir / "patch.obb") &&
           std::filesystem::exists(paths.app_cache_dir / "c.bin") &&
           std::filesystem::exists(paths.tmp_dir / "scratch.txt") &&
           check_access("/data/local/tmp/scratch.txt"));

    const char* rp_in = "/sdcard//./sharing/world.txt";
    EXPECT(arena.WriteBytes(p_va, rp_in, std::strlen(rp_in) + 1));
    EXPECT(CallBionic(thunks, "realpath", p_va, buf_va).x[0] == buf_va);
    const std::string rp_out = arena.ReadCString(buf_va, 512);
    EXPECT(rp_out == "/storage/emulated/0/Android/data/com.netease.x19/files/sharing/world.txt" &&
           rp_out.find(':') == std::string::npos && rp_out.find('\\') == std::string::npos);

    for (const char* bad : {"/data/user/0/com.netease.x19/files/../../escape.txt",
                            "/sdcard/../escape.txt", "C:/Windows/System32/cmd.exe",
                            "/etc/passwd", "/tmp2/escape.txt"}) {
        EXPECT(arena.WriteBytes(p_va, bad, std::strlen(bad) + 1));
        EXPECT(static_cast<std::int64_t>(CallBionic(thunks, "open", p_va, 01102ULL, 0644ULL).x[0]) < 0);
    }
    EXPECT(arena.WriteBytes(p_va, "/tmp/scratch.txt", 17) && arena.WriteBytes(mode_va, "zzz", 4));
    EXPECT(CallBionic(thunks, "fopen", p_va, mode_va).x[0] == 0ULL);
}

void TestSharedPreferencesAndSecureStorageRoundtrip() {
    ScopedTempDir tmp("nemc_m13_shared_prefs_test");
    const auto paths = nemc::RuntimePaths::FromUserdataRoot(tmp.dir / "prof", tmp.dir / "cache");
    paths.EnsureDirectories();

    auto run_session = [&](bool write_phase) {
        nemc::mem::FastmemArena arena;
        EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
        nemc::thunk::ThunkTable thunks(arena);
        EXPECT(thunks.Initialize().ok());
        nemc::jni::FakeJvm jvm(arena, thunks);
        EXPECT(jvm.Initialize(nemc::jni::FakeJvmConfig{.paths = paths}).ok());
        EXPECT(thunks.Seal().ok());

        auto scratch = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
        EXPECT(scratch.ok());
        const nemc::GuestAddr b = scratch.value(), env = jvm.jni_env_ptr();
        const std::uint64_t act = jvm.CreateMainActivity();
        const std::uint64_t act_cls = jvm.FindOrCreateClass("com/mojang/minecraftpe/MainActivity");
        const std::uint64_t sp_cls = jvm.FindOrCreateClass("android/content/SharedPreferences");
        const std::uint64_t ed_cls = jvm.FindOrCreateClass("android/content/SharedPreferences$Editor");
        auto mid = [&](std::uint64_t cls, const char* nm, const char* sg) {
            EXPECT(arena.WriteBytes(b + 0x100, nm, std::strlen(nm) + 1) &&
                   arena.WriteBytes(b + 0x200, sg, std::strlen(sg) + 1));
            return CallJniSlot(arena, thunks, env, 33, cls, b + 0x100, b + 0x200).x[0];
        };
        auto jni = [&](std::size_t sl, std::uint64_t o, std::uint64_t m,
                       std::uint64_t a0 = 0, std::uint64_t a1 = 0, double d0 = 0.0) {
            return CallJniSlot(arena, thunks, env, sl, o, m, a0, a1, d0);
        };
        auto S = [&](const char* s) { return jvm.CreateString(s); };
        const std::uint64_t sp = jni(34, act, mid(act_cls, "getSharedPreferences", "(Ljava/lang/String;I)Landroid/content/SharedPreferences;"), S("game_cfg")).x[0];
        EXPECT(sp != 0);

        const std::uint64_t gstr = mid(sp_cls, "getString", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;");
        const std::uint64_t gint = mid(sp_cls, "getInt", "(Ljava/lang/String;I)I"), glng = mid(sp_cls, "getLong", "(Ljava/lang/String;J)J");
        const std::uint64_t gflt = mid(sp_cls, "getFloat", "(Ljava/lang/String;F)F"), gbln = mid(sp_cls, "getBoolean", "(Ljava/lang/String;Z)Z");
        const std::uint64_t has = mid(sp_cls, "contains", "(Ljava/lang/String;)Z"), edit = mid(sp_cls, "edit", "()Landroid/content/SharedPreferences$Editor;");
        const std::uint64_t pstr = mid(ed_cls, "putString", "(Ljava/lang/String;Ljava/lang/String;)Landroid/content/SharedPreferences$Editor;");
        const std::uint64_t pint = mid(ed_cls, "putInt", "(Ljava/lang/String;I)Landroid/content/SharedPreferences$Editor;");
        const std::uint64_t plng = mid(ed_cls, "putLong", "(Ljava/lang/String;J)Landroid/content/SharedPreferences$Editor;");
        const std::uint64_t pflt = mid(ed_cls, "putFloat", "(Ljava/lang/String;F)Landroid/content/SharedPreferences$Editor;");
        const std::uint64_t pbln = mid(ed_cls, "putBoolean", "(Ljava/lang/String;Z)Landroid/content/SharedPreferences$Editor;");
        const std::uint64_t rem = mid(ed_cls, "remove", "(Ljava/lang/String;)Landroid/content/SharedPreferences$Editor;");
        const std::uint64_t clr = mid(ed_cls, "clear", "()Landroid/content/SharedPreferences$Editor;");
        const std::uint64_t cmt = mid(ed_cls, "commit", "()Z"), app = mid(ed_cls, "apply", "()V");
        const std::uint64_t ssec = mid(act_cls, "setSecureStorageKey", "(Ljava/lang/String;Ljava/lang/String;)V");
        const std::uint64_t gsec = mid(act_cls, "getSecureStorageKey", "(Ljava/lang/String;)Ljava/lang/String;");

        if (write_phase) {
            EXPECT(jvm.ReadStringHandle(jni(34, sp, gstr, S("missing"), S("fb")).x[0]) == "fb");
            EXPECT(jni(34, sp, gstr, S("missing"), 0).x[0] == 0ULL);
            EXPECT(static_cast<std::int32_t>(jni(49, sp, gint, S("mi"), static_cast<std::uint64_t>(-77LL)).x[0]) == -77);
            EXPECT(jni(52, sp, glng, S("ml"), 9000000000ULL).x[0] == 9000000000ULL);
            EXPECT(std::fabs(jni(55, sp, gflt, S("mf"), 0, 2.5).GetS(0) - 2.5f) < 1e-5f);
            EXPECT(jni(37, sp, gbln, S("mb"), 1).x[0] == 1ULL && jni(37, sp, has, S("lang")).x[0] == 0ULL);

            const std::uint64_t ed = jni(34, sp, edit).x[0];
            EXPECT(jni(34, ed, pstr, S("lang"), S("zh_CN")).x[0] == ed && jni(34, ed, pint, S("fov"), 95).x[0] == ed);
            EXPECT(jni(34, ed, plng, S("ts"), 1700000000123ULL).x[0] == ed &&
                   jni(34, ed, pflt, S("vol"), 0, 0.75).x[0] == ed && jni(34, ed, pbln, S("eula"), 1).x[0] == ed);
            EXPECT(jni(37, sp, has, S("lang")).x[0] == 0ULL && jni(37, ed, cmt).x[0] == 1ULL);
            (void)jni(61, act, ssec, S("k1"), S("sec-val"));
            EXPECT(std::filesystem::exists(paths.shared_prefs_dir / "game_cfg.json"));
        } else {
            EXPECT(jni(37, sp, has, S("lang")).x[0] == 1ULL);
            EXPECT(jvm.ReadStringHandle(jni(34, sp, gstr, S("lang"), S("en")).x[0]) == "zh_CN");
            EXPECT(static_cast<std::int32_t>(jni(49, sp, gint, S("fov"), 60).x[0]) == 95);
            EXPECT(jni(52, sp, glng, S("ts"), 0).x[0] == 1700000000123ULL);
            EXPECT(std::fabs(jni(55, sp, gflt, S("vol"), 0, 0.1).GetS(0) - 0.75f) < 1e-5f);
            EXPECT(jni(37, sp, gbln, S("eula"), 0).x[0] == 1ULL);
            EXPECT(jvm.ReadStringHandle(jni(34, act, gsec, S("k1")).x[0]) == "sec-val");

            const std::uint64_t ed = jni(34, sp, edit).x[0];
            (void)jni(34, ed, rem, S("fov")); (void)jni(61, ed, app);
            EXPECT(jni(37, sp, has, S("fov")).x[0] == 0ULL &&
                   static_cast<std::int32_t>(jni(49, sp, gint, S("fov"), 42).x[0]) == 42);
            (void)jni(34, ed, clr); (void)jni(34, ed, pstr, S("fresh"), S("ok")); (void)jni(61, ed, app);
            EXPECT(jni(37, sp, has, S("lang")).x[0] == 0ULL &&
                   jvm.ReadStringHandle(jni(34, sp, gstr, S("fresh"), 0).x[0]) == "ok");
        }
    };
    run_session(true);
    run_session(false);
}

void TestMapSharedFlushedOnTeardownEvenAfterClose() {
    ScopedTempDir tmp("nemc_m13_map_shared_test");
    const auto paths = nemc::RuntimePaths::FromUserdataRoot(tmp.dir / "prof", tmp.dir / "cache");
    paths.EnsureDirectories();
    const auto host_file = paths.internal_dir / "mapped.bin";

    {
        nemc::mem::FastmemArena arena;
        EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
        nemc::thunk::ThunkTable thunks(arena);
        EXPECT(thunks.Initialize().ok());
        nemc::thunk::RegisterBionicShims(thunks);
        nemc::thunk::SetBionicSandboxPaths(thunks, paths);
        EXPECT(thunks.Seal().ok());

        auto reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
        EXPECT(reg.ok());
        const char* gpath = "/data/user/0/com.netease.x19/files/mapped.bin";
        EXPECT(arena.WriteBytes(reg.value(), gpath, std::strlen(gpath) + 1));
        const auto fd = static_cast<std::int64_t>(CallBionic(thunks, "open", reg.value(), 01102ULL, 0644ULL).x[0]);
        const std::string init = "INITIAL_CONTENT!!", updated = "FLUSHED_ON_EXIT!!";
        EXPECT(fd >= 0 && arena.WriteBytes(reg.value() + 256, init.data(), init.size()) &&
               CallBionic(thunks, "write", static_cast<std::uint64_t>(fd), reg.value() + 256, init.size()).x[0] == init.size());
        const nemc::GuestAddr mapped = CallBionic(thunks, "mmap", 0ULL, init.size(), 3ULL, 1ULL,
                                                  static_cast<std::uint64_t>(fd), 0ULL).x[0];
        EXPECT(mapped != 0 && mapped != ~0ULL &&
               CallBionic(thunks, "close", static_cast<std::uint64_t>(fd)).x[0] == 0ULL &&
               arena.WriteBytes(mapped, updated.data(), updated.size()));
    }
    auto flushed = nemc::ReadFileText(host_file);
    EXPECT(flushed.ok() && flushed.value() == "FLUSHED_ON_EXIT!!");

    // Verify file-backed mmap(MAP_FIXED) reads file content and superset munmap flushes SharedMapRegistry.
    const auto fixed_file = paths.internal_dir / "fixed_shared.bin";
    {
        nemc::mem::FastmemArena arena;
        EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
        nemc::thunk::ThunkTable thunks(arena);
        EXPECT(thunks.Initialize().ok());
        nemc::thunk::RegisterBionicShims(thunks);
        nemc::thunk::SetBionicSandboxPaths(thunks, paths);
        EXPECT(thunks.Seal().ok());

        auto reg = arena.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize16K, nemc::mem::Prot::RW);
        EXPECT(reg.ok());
        const char* gpath = "/data/user/0/com.netease.x19/files/fixed_shared.bin";
        EXPECT(arena.WriteBytes(reg.value(), gpath, std::strlen(gpath) + 1));
        const auto fd = static_cast<std::int64_t>(CallBionic(thunks, "open", reg.value(), 01102ULL, 0644ULL).x[0]);
        const std::string init = "ORIG_FIXED_16B!!", mod = "SUPERSET_FLUSH!!";
        EXPECT(fd >= 0 && arena.WriteBytes(reg.value() + 256, init.data(), init.size()) &&
               CallBionic(thunks, "write", static_cast<std::uint64_t>(fd), reg.value() + 256, init.size()).x[0] == init.size());

        const nemc::GuestAddr map_base = CallBionic(thunks, "mmap", 0ULL, nemc::kPageSize64K, 3ULL, 0x22ULL,
                                                    static_cast<std::uint64_t>(-1LL), 0ULL).x[0];
        EXPECT(map_base != 0 && map_base != ~0ULL);
        const nemc::GuestAddr fixed_va = map_base + nemc::kPageSize16K;
        EXPECT(CallBionic(thunks, "mmap", fixed_va, init.size(), 3ULL, 0x11ULL,
                          static_cast<std::uint64_t>(fd), 0ULL).x[0] == fixed_va);
        std::string read_back(init.size(), '\0');
        EXPECT(arena.ReadBytes(fixed_va, read_back.data(), init.size()) && read_back == init);
        EXPECT(arena.WriteBytes(fixed_va, mod.data(), mod.size()));
        // Superset munmap starting before fixed_va must still flush fixed_va back to disk.
        EXPECT(CallBionic(thunks, "munmap", map_base, nemc::kPageSize64K).x[0] == 0ULL);
        EXPECT(CallBionic(thunks, "close", static_cast<std::uint64_t>(fd)).x[0] == 0ULL);

        // Verify FastmemArena::DiscardPages handles mixed Prot::None + Prot::RW ranges cleanly.
        auto mix = arena.AllocateRegion(32ULL * 1024, nemc::kPageSize16K, nemc::mem::Prot::RW);
        EXPECT(mix.ok());
        std::vector<std::uint8_t> fill(32U * 1024U, 0xABU);
        EXPECT(arena.WriteBytes(mix.value(), fill.data(), fill.size()));
        EXPECT(arena.Protect(mix.value(), nemc::kPageSize16K, nemc::mem::Prot::None).ok());
        EXPECT(arena.DiscardPages(mix.value(), 32ULL * 1024).ok());
        EXPECT(!arena.IsCommitted(mix.value(), nemc::kPageSize16K));
        std::uint8_t rw_byte = 0xFFU;
        EXPECT(arena.ReadBytes(mix.value() + nemc::kPageSize16K, &rw_byte, 1) && rw_byte == 0U);
        EXPECT(arena.Protect(mix.value(), nemc::kPageSize16K, nemc::mem::Prot::RW).ok());
        EXPECT(arena.ReadBytes(mix.value(), &rw_byte, 1) && rw_byte == 0U);
    }
    auto fixed_flushed = nemc::ReadFileText(fixed_file);
    EXPECT(fixed_flushed.ok() && fixed_flushed.value() == "SUPERSET_FLUSH!!");
}

void TestSharedApkBucketVanillaHardlinkAndEphemeral() {
    ScopedTempDir tmp("nemc_m13_shared_cache_test");
    const auto apk_path = tmp.dir / "dev_sample.apk";
    const auto elf_bytes = nemc::test_fixtures::BuildSyntheticArm64Elf();
    const auto zip_bytes = nemc::test_fixtures::BuildSyntheticStoredZip({
        {"AndroidManifest.xml", "manifest"},
        {"lib/arm64-v8a/libminecraftpe.so", std::string(reinterpret_cast<const char*>(elf_bytes.data()), elf_bytes.size())},
        {"assets/vanilla.mcp", "SYNTHETIC_VANILLA_MCP_PAYLOAD"},
    });
    std::ofstream(apk_path, std::ios::binary)
        .write(reinterpret_cast<const char*>(zip_bytes.data()), static_cast<std::streamsize>(zip_bytes.size()));

    const auto cache_dir = tmp.dir / "shared_cache";
    nemc::runtime::EngineOptions o1{};
    o1.apk_path = apk_path; o1.cache_dir = cache_dir; o1.profile_name = "alpha";
    o1.fastmem_reserve_bytes = 64ULL * 1024 * 1024;
    nemc::runtime::RuntimeEngine eng1;
    auto r1 = eng1.PrepareAndLoad(o1);
    EXPECT(r1.ok());
    const auto apk_bucket = r1.value().extraction.cache_dir, shared_mcp = apk_bucket / "vanilla.mcp";
    const auto p1_mcp = cache_dir / "profiles" / "alpha" / "internal" / "games" / "com.netease" / "vanilla.mcp";
    EXPECT(apk_bucket.parent_path().filename() == "apks" &&
           nemc::HostPathToUtf8(apk_bucket.filename()).rfind("dev_sample_", 0) == 0 &&
           std::filesystem::equivalent(shared_mcp, p1_mcp));

    nemc::runtime::EngineOptions o2 = o1; o2.profile_name = "beta";
    nemc::runtime::RuntimeEngine eng2;
    auto r2 = eng2.PrepareAndLoad(o2);
    EXPECT(r2.ok() && r2.value().extraction.cache_dir == apk_bucket &&
           std::filesystem::equivalent(shared_mcp, cache_dir / "profiles" / "beta" / "internal" / "games" / "com.netease" / "vanilla.mcp"));

    nemc::runtime::EngineOptions bad = o1; bad.data_dir = tmp.dir / "custom_data";
    EXPECT(!eng2.PrepareAndLoad(bad).ok());

    nemc::runtime::EngineOptions eph = o1; eph.profile_name.clear(); eph.ephemeral_profile = true;
    nemc::runtime::RuntimeEngine eng_eph;
    EXPECT(eng_eph.PrepareAndLoad(eph).ok());
}

} // namespace

void RunM13StorageTests() {
    TestL0AtomicJsonUtfAndSanitize();
    TestPortableProfileJsonDeviceSeed();
    TestPosixMountTableTraversalAndRealpath();
    TestSharedPreferencesAndSecureStorageRoundtrip();
    TestMapSharedFlushedOnTeardownEvenAfterClose();
    TestSharedApkBucketVanillaHardlinkAndEphemeral();
    nemc::p0_tests::TestSharedZipIndexWarmStampAndParallelExtract();
    nemc::p0_tests::TestParallelRelativeRelocationsBitExact();
    nemc::p0_tests::TestPrewarmPriorityClassificationAndOrdering();
    nemc::p0_tests::TestPgoBootAssetManifestAndPrewarmOrdering();
    nemc::p0_tests::TestApkAssetStoreConcurrentUnmapAndFallback();
    nemc::p0_tests::TestPostHudShaderAndAstcTrimFallback();
    nemc::p0_tests::TestJsBridgeReadySignalAndFallbackSafety();
}
