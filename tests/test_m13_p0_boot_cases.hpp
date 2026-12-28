// SPDX-License-Identifier: Apache-2.0
// Unit tests for P0 fast-path startup: single ZIP index, warm .extract_stamp, parallel extract/RELA,
// startup-priority + PGO AssetPrewarmPool sorting, and JsBridge ready-signal/fallback gating.
// nemc-size-exempt: Cohesive P0 startup, PGO asset prewarm, and JsBridge readiness test suite.
#pragma once

#include "test_fixtures.hpp"
#include "test_harness.hpp"
#include "nemc/byob/apk_asset_store.hpp"
#include "nemc/byob/apk_extractor.hpp"
#include "nemc/common/atomic_file.hpp"
#include "nemc/elf/elf64.hpp"
#include "nemc/elf/linker.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/android_ndk_shim.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/graphics_backend.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace nemc::runtime {
bool ExerciseJsBridgeReadinessForTest(const std::filesystem::path& temp_root, std::string& out_error);
} // namespace nemc::runtime

namespace nemc::p0_tests {

struct TempDirGuard {
    std::filesystem::path dir;
    explicit TempDirGuard(const char* name) : dir(std::filesystem::temp_directory_path() / name) {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir, ec);
    }
    ~TempDirGuard() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

// Encodes payload as a valid RFC 1951 raw DEFLATE stream using uncompressed stored blocks (BTYPE=00).
inline std::vector<std::uint8_t> EncodeRawDeflateStored(std::string_view payload) {
    std::vector<std::uint8_t> out;
    out.reserve(payload.size() + 16U);
    std::size_t off = 0;
    do {
        const std::size_t chunk = std::min<std::size_t>(payload.size() - off, 65535U);
        const bool is_final = (off + chunk == payload.size());
        const auto len = static_cast<std::uint16_t>(chunk);
        const auto nlen = static_cast<std::uint16_t>(~len);
        out.push_back(is_final ? 0x01U : 0x00U);
        out.push_back(static_cast<std::uint8_t>(len & 0xFFU));
        out.push_back(static_cast<std::uint8_t>((len >> 8) & 0xFFU));
        out.push_back(static_cast<std::uint8_t>(nlen & 0xFFU));
        out.push_back(static_cast<std::uint8_t>((nlen >> 8) & 0xFFU));
        if (chunk > 0) {
            out.insert(out.end(), payload.begin() + static_cast<std::ptrdiff_t>(off),
                       payload.begin() + static_cast<std::ptrdiff_t>(off + chunk));
        }
        off += chunk;
    } while (off < payload.size());
    return out;
}

inline std::vector<std::uint8_t> BuildSyntheticDeflateZip(
    const std::vector<std::pair<std::string, std::string>>& entries) {
    using nemc::test_fixtures::AppendLE;
    std::vector<std::uint8_t> out;
    struct Rec { std::string name; std::uint32_t crc; std::uint32_t csz; std::uint32_t usz; std::uint32_t lfh_off; };
    std::vector<Rec> recs;
    recs.reserve(entries.size());

    for (const auto& [name, content] : entries) {
        const auto off = static_cast<std::uint32_t>(out.size());
        const auto usz = static_cast<std::uint32_t>(content.size());
        const auto crc = nemc::byob::ApkExtractor::ComputeCrc32(
            reinterpret_cast<const std::uint8_t*>(content.data()), content.size());
        const auto comp = EncodeRawDeflateStored(content);
        const auto csz = static_cast<std::uint32_t>(comp.size());

        AppendLE<std::uint32_t>(out, 0x04034B50U);
        AppendLE<std::uint16_t>(out, 20);
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint16_t>(out, 8); // DEFLATE
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint32_t>(out, crc);
        AppendLE<std::uint32_t>(out, csz);
        AppendLE<std::uint32_t>(out, usz);
        AppendLE<std::uint16_t>(out, static_cast<std::uint16_t>(name.size()));
        AppendLE<std::uint16_t>(out, 0);
        out.insert(out.end(), name.begin(), name.end());
        out.insert(out.end(), comp.begin(), comp.end());
        recs.push_back(Rec{name, crc, csz, usz, off});
    }

    const auto cd_off = static_cast<std::uint32_t>(out.size());
    for (const auto& r : recs) {
        AppendLE<std::uint32_t>(out, 0x02014B50U);
        AppendLE<std::uint16_t>(out, 20);
        AppendLE<std::uint16_t>(out, 20);
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint16_t>(out, 8); // DEFLATE
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint32_t>(out, r.crc);
        AppendLE<std::uint32_t>(out, r.csz);
        AppendLE<std::uint32_t>(out, r.usz);
        AppendLE<std::uint16_t>(out, static_cast<std::uint16_t>(r.name.size()));
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint32_t>(out, 0);
        AppendLE<std::uint32_t>(out, r.lfh_off);
        out.insert(out.end(), r.name.begin(), r.name.end());
    }
    const auto cd_sz = static_cast<std::uint32_t>(out.size() - cd_off);
    AppendLE<std::uint32_t>(out, 0x06054B50U);
    AppendLE<std::uint16_t>(out, 0);
    AppendLE<std::uint16_t>(out, 0);
    AppendLE<std::uint16_t>(out, static_cast<std::uint16_t>(recs.size()));
    AppendLE<std::uint16_t>(out, static_cast<std::uint16_t>(recs.size()));
    AppendLE<std::uint32_t>(out, cd_sz);
    AppendLE<std::uint32_t>(out, cd_off);
    AppendLE<std::uint16_t>(out, 0);
    return out;
}

inline void TestSharedZipIndexWarmStampAndParallelExtract() {
    TempDirGuard tmp("nemc_p0_warm_stamp_test");
    const auto apk_path = tmp.dir / "sample_multi.apk";
    const auto cache_dir = tmp.dir / "cache";

    const auto elf_base = nemc::test_fixtures::BuildSyntheticArm64Elf();
    const std::string elf_str(reinterpret_cast<const char*>(elf_base.data()), elf_base.size());
    std::string elf_fmod = elf_str;
    elf_fmod[0x3000] = 0x55;
    std::string elf_cxx = elf_str;
    elf_cxx[0x3000] = 0x66;
    std::string elf_physx = elf_str;
    elf_physx[0x3000] = 0x77;
    const std::string vanilla_payload = "SYNTHETIC_VANILLA_MCP_FOR_STAMP_TEST_0123456789";

    const auto zip_bytes = nemc::test_fixtures::BuildSyntheticStoredZip({
        {"AndroidManifest.xml", "manifest"},
        {"lib/arm64-v8a/libminecraftpe.so", elf_str},
        {"lib/arm64-v8a/libfmod.so", elf_fmod},
        {"lib/arm64-v8a/libc++_shared.so", elf_cxx},
        {"lib/arm64-v8a/libPhysX.so", elf_physx},
        {"assets/vanilla.mcp", vanilla_payload},
        {"assets/definitions/entity.json", "{\"id\":\"zombie\"}"},
    });
    {
        std::ofstream ofs(apk_path, std::ios::binary);
        ofs.write(reinterpret_cast<const char*>(zip_bytes.data()), static_cast<std::streamsize>(zip_bytes.size()));
    }

    // 1. Single ZIP Central Directory parse shared across ApkExtractor and ApkAssetStore.
    auto idx1 = nemc::byob::ApkExtractor::ReadZipIndex(apk_path);
    EXPECT(idx1.ok() && idx1.value().entries.size() == 7U);
    auto ext1 = nemc::byob::ApkExtractor::ExtractPhase1CoreLibs(idx1.value(), cache_dir);
    EXPECT(ext1.ok() && !ext1.value().warm_stamp_hit && ext1.value().libraries.size() == 4U);

    // Verify all 4 parallel-extracted .so files and shared vanilla.mcp match byte-for-byte.
    auto check_file_eq = [](const std::filesystem::path& p, std::string_view expected) {
        auto txt = nemc::ReadFileText(p, 16U * 1024U * 1024U);
        EXPECT(txt.ok() && txt.value() == expected);
    };
    check_file_eq(ext1.value().lib_dir / "libminecraftpe.so", elf_str);
    check_file_eq(ext1.value().lib_dir / "libfmod.so", elf_fmod);
    check_file_eq(ext1.value().lib_dir / "libc++_shared.so", elf_cxx);
    check_file_eq(ext1.value().lib_dir / "libPhysX.so", elf_physx);
    check_file_eq(ext1.value().cache_dir / "vanilla.mcp", vanilla_payload);
    EXPECT(std::filesystem::exists(ext1.value().lib_dir / ".extract_stamp"));

    // Move shared ApkZipIndex directly into ApkAssetStore (zero second ZIP parse).
    nemc::byob::ApkAssetStore store;
    EXPECT(store.Open(std::move(idx1.value()), false).ok());
    EXPECT(store.asset_count() == 2U && store.HasAsset("definitions/entity.json"));
    auto ent_res = store.ReadAsset("definitions/entity.json");
    EXPECT(ent_res.ok() && std::string(ent_res.value().begin(), ent_res.value().end()) == "{\"id\":\"zombie\"}");
    store.Close();

    // 2. Warm start: exact stamp match hits fast path (< 1 ms, zero CRC re-read).
    auto ext2 = nemc::byob::ApkExtractor::ExtractPhase1CoreLibs(apk_path, cache_dir);
    EXPECT(ext2.ok() && ext2.value().warm_stamp_hit && ext2.value().libraries.size() == 4U);

    // 3. Invalidation on extracted .so size/content change -> restores pristine bytes & rewrites stamp.
    const auto fmod_disk = ext2.value().lib_dir / "libfmod.so";
    EXPECT(nemc::AtomicWriteFile(fmod_disk, "CORRUPT_SHORT_DATA").ok());
    auto ext3 = nemc::byob::ApkExtractor::ExtractPhase1CoreLibs(apk_path, cache_dir);
    EXPECT(ext3.ok() && !ext3.value().warm_stamp_hit);
    check_file_eq(fmod_disk, elf_fmod);
    auto ext3_warm = nemc::byob::ApkExtractor::ExtractPhase1CoreLibs(apk_path, cache_dir);
    EXPECT(ext3_warm.ok() && ext3_warm.value().warm_stamp_hit);

    // 4. Invalidation on extracted .so mtime change -> misses stamp, re-verifies & refreshes stamp.
    std::error_code ec;
    const auto old_fmod_time = std::filesystem::last_write_time(fmod_disk, ec);
    EXPECT(!ec);
    std::filesystem::last_write_time(fmod_disk, old_fmod_time + std::chrono::seconds(5), ec);
    EXPECT(!ec);
    auto ext4 = nemc::byob::ApkExtractor::ExtractPhase1CoreLibs(apk_path, cache_dir);
    EXPECT(ext4.ok() && !ext4.value().warm_stamp_hit);
    auto ext4_warm = nemc::byob::ApkExtractor::ExtractPhase1CoreLibs(apk_path, cache_dir);
    EXPECT(ext4_warm.ok() && ext4_warm.value().warm_stamp_hit);

    // 5. Invalidation on APK mtime change -> misses stamp & refreshes stamp.
    const auto old_apk_time = std::filesystem::last_write_time(apk_path, ec);
    EXPECT(!ec);
    std::filesystem::last_write_time(apk_path, old_apk_time + std::chrono::seconds(7), ec);
    EXPECT(!ec);
    auto ext5 = nemc::byob::ApkExtractor::ExtractPhase1CoreLibs(apk_path, cache_dir);
    EXPECT(ext5.ok() && !ext5.value().warm_stamp_hit);
    auto ext5_warm = nemc::byob::ApkExtractor::ExtractPhase1CoreLibs(apk_path, cache_dir);
    EXPECT(ext5_warm.ok() && ext5_warm.value().warm_stamp_hit);

    // 6. Invalidation on corrupt stamp or tampered vanilla.mcp.
    EXPECT(nemc::AtomicWriteFile(ext5.value().lib_dir / ".extract_stamp", "corrupt_stamp\n").ok());
    auto ext6 = nemc::byob::ApkExtractor::ExtractPhase1CoreLibs(apk_path, cache_dir);
    EXPECT(ext6.ok() && !ext6.value().warm_stamp_hit);
    EXPECT(nemc::AtomicWriteFile(ext6.value().cache_dir / "vanilla.mcp", "BAD_MCP").ok());
    auto ext7 = nemc::byob::ApkExtractor::ExtractPhase1CoreLibs(apk_path, cache_dir);
    EXPECT(ext7.ok() && !ext7.value().warm_stamp_hit);
    check_file_eq(ext7.value().cache_dir / "vanilla.mcp", vanilla_payload);
}

inline void TestParallelRelativeRelocationsBitExact() {
    auto run_case = [](bool unsorted_with_duplicates) {
        nemc::mem::FastmemArena arena;
        EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
        nemc::thunk::ThunkTable thunks(arena);
        EXPECT(thunks.Initialize().ok());
        nemc::thunk::RegisterBionicShims(thunks);
        nemc::thunk::RegisterAndroidAndGraphicsShims(thunks, nemc::thunk::AndroidShimConfig{});

        // Build a synthetic ELF64 image directly with 10,000 R_AARCH64_RELATIVE entries (> 4096 threshold)
        // plus one trailing symbolic JUMP_SLOT to verify parallel + serial interop.
        constexpr std::size_t kRelCount = 10000U;
        constexpr std::uint64_t kDataBase = 0x10000ULL;
        constexpr std::uint64_t kImageSize = 0x40000ULL; // 256 KiB (64 pages)

        nemc::elf::Elf64Image img{};
        img.filename = unsorted_with_duplicates ? "unsorted_reloc.so" : "sorted_reloc.so";
        img.soname = img.filename;
        img.machine = nemc::elf::kEmAArch64;
        img.min_vaddr = 0;
        img.max_vaddr = kImageSize;
        img.min_pt_load_align = nemc::kPageSize16K;
        img.raw_bytes.assign(static_cast<std::size_t>(kImageSize), 0);
        img.phdrs.push_back(nemc::elf::ProgramHeader{
            .type = nemc::elf::kPtLoad,
            .flags = nemc::elf::kPfR | nemc::elf::kPfW,
            .offset = 0,
            .vaddr = 0,
            .paddr = 0,
            .filesz = kImageSize,
            .memsz = kImageSize,
            .align = nemc::kPageSize16K,
        });
        img.dynsyms.push_back(nemc::elf::DynSymbol{}); // index 0 null sym
        img.dynsyms.push_back(nemc::elf::DynSymbol{
            .name = "ANativeWindow_getWidth",
            .bind = nemc::elf::kStbGlobal,
            .type = 2,
            .shndx = 0,
            .value = 0,
            .size = 0,
        });

        img.rela_dyn.reserve(kRelCount + 1U);
        std::unordered_map<std::uint64_t, std::int64_t> serial_expected;
        serial_expected.reserve(kRelCount);

        for (std::size_t i = 0; i < kRelCount; ++i) {
            std::uint64_t off = kDataBase + static_cast<std::uint64_t>(i) * 8ULL;
            if (unsorted_with_duplicates) {
                // Deliberately scramble page/slot order and introduce duplicate r_offset writes.
                const std::size_t scrambled_slot = (i < 9500U)
                    ? ((i * 7919U) % 9500U)
                    : ((i - 9500U) * 7U); // Overwrites earlier slots: tests last-writer-wins!
                off = kDataBase + static_cast<std::uint64_t>(scrambled_slot) * 8ULL;
            }
            const auto addend = static_cast<std::int64_t>(0x100000ULL + i * 17ULL);
            img.rela_dyn.push_back(nemc::elf::RelaEntry{
                .offset = off,
                .sym_index = 0,
                .type = nemc::elf::kRAArch64Relative,
                .addend = addend,
            });
            serial_expected[off] = addend;
        }
        const std::uint64_t sym_slot_off = kDataBase + static_cast<std::uint64_t>(kRelCount + 4U) * 8ULL;
        img.rela_dyn.push_back(nemc::elf::RelaEntry{
            .offset = sym_slot_off,
            .sym_index = 1,
            .type = nemc::elf::kRAArch64JumpSlot,
            .addend = 0,
        });

        nemc::elf::Linker linker(arena, thunks);
        auto mod_res = linker.LoadImage(img);
        EXPECT(mod_res.ok());
        const auto& mod = mod_res.value();
        EXPECT(mod.relocations_applied == kRelCount + 1U);
        EXPECT(mod.thunked_symbols == 1U);

        for (const auto& [off, addend] : serial_expected) {
            std::uint64_t actual = 0;
            EXPECT(arena.ReadBytes(mod.load_bias + off, &actual, sizeof(actual)));
            const std::uint64_t expected = static_cast<std::uint64_t>(
                static_cast<std::int64_t>(mod.load_bias) + addend);
            EXPECT(actual == expected);
        }
        std::uint64_t got_sym = 0;
        EXPECT(arena.ReadBytes(mod.load_bias + sym_slot_off, &got_sym, sizeof(got_sym)));
        EXPECT(got_sym == thunks.FindStubAddr("ANativeWindow_getWidth"));
    };

    run_case(false); // ContiguousChunks fast path (strictly increasing)
    run_case(true);  // PageStriped race-free path (unsorted + duplicate r_offset last-writer-wins)
}

inline void TestPrewarmPriorityClassificationAndOrdering() {
    using nemc::byob::ApkAssetStore;

    // 1. Verify priority tiers for critical boot/world-open vs bulk assets.
    EXPECT(ApkAssetStore::ClassifyPrewarmPriority("resource_packs/vanilla/ui/hud_screen.json") == 0U);
    EXPECT(ApkAssetStore::ClassifyPrewarmPriority("assets/assets/resource_packs/vanilla/font/default8.png") == 0U);
    EXPECT(ApkAssetStore::ClassifyPrewarmPriority("resource_packs/vanilla/textures/ui/title.png") == 0U);
    EXPECT(ApkAssetStore::ClassifyPrewarmPriority("scripts/netease/boot.pyc") == 0U);
    EXPECT(ApkAssetStore::ClassifyPrewarmPriority("assets/font/cjk.fontdata") == 0U);
    EXPECT(ApkAssetStore::ClassifyPrewarmPriority("materials/entity.material") == 0U);

    EXPECT(ApkAssetStore::ClassifyPrewarmPriority("definitions/entities/player.json") == 1U);
    EXPECT(ApkAssetStore::ClassifyPrewarmPriority("behavior_packs/vanilla/recipes/wood.json") == 1U);
    EXPECT(ApkAssetStore::ClassifyPrewarmPriority("assets/pack_manifest.json") == 1U);

    EXPECT(ApkAssetStore::ClassifyPrewarmPriority("resource_packs/vanilla/textures/blocks/stone.png") == 2U);
    EXPECT(ApkAssetStore::ClassifyPrewarmPriority("sounds/music/game/calm1.ogg") == 3U);
    EXPECT(ApkAssetStore::ClassifyPrewarmPriority("skins/persona/default.png") == 3U);

    // 2. End-to-end prewarm ordering under a constrained budget:
    //    Place low-priority bulk assets at LOWER ZIP offsets and critical boot assets at HIGHER ZIP offsets.
    //    Prewarm must prioritize critical Tier 0/1 assets first despite their higher ZIP offsets!
    TempDirGuard tmp("nemc_p0_prewarm_priority_test");
    const auto apk_path = tmp.dir / "prewarm_priority.apk";

    std::vector<std::pair<std::string, std::string>> entries;
    const std::string bulk_blob(8192U, 'B');
    const std::string boot_blob(4096U, 'P');
    for (int i = 0; i < 10; ++i) {
        entries.emplace_back("assets/sounds/music/track_" + std::to_string(i) + ".ogg", bulk_blob);
    }
    for (int i = 0; i < 4; ++i) {
        entries.emplace_back("assets/resource_packs/vanilla/ui/screen_" + std::to_string(i) + ".json", boot_blob);
        entries.emplace_back("assets/scripts/mod_" + std::to_string(i) + ".pyc", boot_blob);
        entries.emplace_back("assets/definitions/mob_" + std::to_string(i) + ".json", boot_blob);
        entries.emplace_back("assets/materials/mat_" + std::to_string(i) + ".material", boot_blob);
    }
    const auto zip_bytes = BuildSyntheticDeflateZip(entries);
    {
        std::ofstream ofs(apk_path, std::ios::binary);
        ofs.write(reinterpret_cast<const char*>(zip_bytes.data()), static_cast<std::streamsize>(zip_bytes.size()));
    }

    auto idx_res = nemc::byob::ApkExtractor::ReadZipIndex(apk_path);
    EXPECT(idx_res.ok());
    ApkAssetStore store;
    EXPECT(store.Open(std::move(idx_res.value()), /*auto_prewarm=*/false).ok());

    // 144 KiB LRU => 72 KiB prewarm budget (fits all 16 * 4 KiB = 64 KiB critical assets,
    // leaving only 8 KiB for at most 1 of the 10 * 8 KiB bulk sound entries).
    store.ShrinkCacheTo(144ULL * 1024ULL);
    store.StartBackgroundPrewarm(2U);
    for (int spin = 0; spin < 200 && store.prewarm_inflated_count() < 16U; ++spin) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    store.StopBackgroundPrewarm();
    EXPECT(store.prewarm_inflated_count() >= 16U);

    // Every critical boot/world-open asset must hit LRU with 0 misses!
    const std::uint64_t misses_before = store.cache_misses();
    for (int i = 0; i < 4; ++i) {
        EXPECT(store.ReadAssetShared("resource_packs/vanilla/ui/screen_" + std::to_string(i) + ".json").ok());
        EXPECT(store.ReadAssetShared("scripts/mod_" + std::to_string(i) + ".pyc").ok());
        EXPECT(store.ReadAssetShared("definitions/mob_" + std::to_string(i) + ".json").ok());
        EXPECT(store.ReadAssetShared("materials/mat_" + std::to_string(i) + ".material").ok());
    }
    EXPECT(store.cache_misses() == misses_before);
    EXPECT(store.cache_hits() >= 16U);

    // Low-priority bulk entries at the end of the sounds list should NOT have crowded out boot assets.
    EXPECT(store.ReadAssetShared("sounds/music/track_9.ogg").ok());
    EXPECT(store.cache_misses() > misses_before);
}

inline void TestPgoBootAssetManifestAndPrewarmOrdering() {
    using nemc::byob::ApkAssetStore;

    TempDirGuard tmp("nemc_p0_pgo_manifest_test");
    const auto apk_path = tmp.dir / "pgo_sample.apk";
    const auto manifest_path = tmp.dir / "boot_assets_pgo.txt";

    const std::string blob(4096U, 'Z');
    std::vector<std::pair<std::string, std::string>> entries;
    // Place static Tier-0 UI/script assets at LOWER ZIP offsets.
    for (int i = 0; i < 4; ++i) {
        entries.emplace_back("assets/resource_packs/vanilla/ui/static_ui_" + std::to_string(i) + ".json", blob);
        entries.emplace_back("assets/scripts/static_boot_" + std::to_string(i) + ".pyc", blob);
    }
    // Place PGO-accessed assets (including static Tier-3 bulk paths + P3a defs/BP) at HIGHER ZIP offsets.
    const std::vector<std::string> pgo_targets = {
        "sounds/custom/boot_cue_0.ogg",
        "sounds/custom/boot_cue_1.ogg",
        "sounds/custom/boot_cue_2.ogg",
        "skins/pgo_boot_0.png",
        "skins/pgo_boot_1.png",
        "skins/pgo_boot_2.png",
        "definitions/p3a_0.json",
        "definitions/p3a_1.json",
        "behavior_packs/vanilla/p3a_0.json",
        "behavior_packs/vanilla/p3a_1.json",
    };
    for (const auto& rel : pgo_targets) {
        entries.emplace_back("assets/" + rel, blob);
    }
    const auto zip_bytes = BuildSyntheticDeflateZip(entries);
    {
        std::ofstream ofs(apk_path, std::ios::binary);
        ofs.write(reinterpret_cast<const char*>(zip_bytes.data()), static_cast<std::streamsize>(zip_bytes.size()));
    }

    // 1. Cold run: record boot accesses (with duplicates), then TrimAfterHud() stops recording & saves atomically.
    std::uint64_t expected_fp = 0;
    {
        auto idx = nemc::byob::ApkExtractor::ReadZipIndex(apk_path);
        EXPECT(idx.ok());
        ApkAssetStore cold;
        cold.SetPgoManifestPath(manifest_path);
        EXPECT(cold.Open(std::move(idx.value()), /*auto_prewarm=*/false).ok());
        expected_fp = cold.apk_fingerprint();
        EXPECT(expected_fp != 0ULL && cold.pgo_loaded_count() == 0U);
        for (const auto& rel : pgo_targets) {
            EXPECT(cold.ReadAsset(rel).ok());
            EXPECT(cold.ReadAssetShared(rel).ok()); // Duplicate must not double-record.
        }
        EXPECT(cold.pgo_recorded_count() == pgo_targets.size());
        cold.TrimAfterHud();
        EXPECT(cold.pgo_saved_at_hud());
        EXPECT(cold.pgo_recorded_count() == 0U); // Recording buffer released post-HUD.
        // Post-HUD reads must NOT record anything further.
        EXPECT(cold.ReadAsset("scripts/static_boot_0.pyc").ok());
        EXPECT(cold.pgo_recorded_count() == 0U);
    }
    auto saved_txt = nemc::ReadFileText(manifest_path);
    EXPECT(saved_txt.ok());
    EXPECT(saved_txt.value().find("# nemc_boot_assets_pgo v1\n") == 0U);
    EXPECT(saved_txt.value().find("sounds/custom/boot_cue_0.ogg\n") != std::string::npos);

    // 2. Warm run under tight budget (88 KiB LRU => 44 KiB prewarm budget fits 10*4 KiB = 40 KiB PGO assets,
    //    crowding out unrecorded static Tier-0 assets at lower ZIP offsets).
    {
        auto idx = nemc::byob::ApkExtractor::ReadZipIndex(apk_path);
        EXPECT(idx.ok());
        ApkAssetStore warm;
        warm.SetPgoManifestPath(manifest_path);
        EXPECT(warm.Open(std::move(idx.value()), /*auto_prewarm=*/false).ok());
        EXPECT(warm.pgo_loaded_count() == pgo_targets.size());
        warm.ShrinkCacheTo(88ULL * 1024ULL);
        warm.StartBackgroundPrewarm(2U);
        for (int spin = 0; spin < 200 && warm.prewarm_inflated_count() < pgo_targets.size(); ++spin) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        warm.StopBackgroundPrewarm();
        EXPECT(warm.pgo_queued_count() == pgo_targets.size());
        EXPECT(warm.prewarm_inflated_count() >= pgo_targets.size());

        const std::uint64_t misses_before = warm.cache_misses();
        for (const auto& rel : pgo_targets) {
            EXPECT(warm.ReadAssetShared(rel).ok());
        }
        EXPECT(warm.cache_misses() == misses_before);
        EXPECT(warm.cache_hits() >= pgo_targets.size());

        // Static heuristic Tier-0 asset NOT in PGO manifest was NOT crowded ahead of PGO Tier 0.
        EXPECT(warm.ReadAssetShared("scripts/static_boot_3.pyc").ok());
        EXPECT(warm.cache_misses() > misses_before);
    }

    // 3. Stale APK fingerprint manifest must be cleanly ignored.
    EXPECT(nemc::AtomicWriteFile(
        manifest_path, "# nemc_boot_assets_pgo v1\n# apk_fp=00000000deadbeef\nsounds/custom/boot_cue_0.ogg\n").ok());
    {
        auto idx = nemc::byob::ApkExtractor::ReadZipIndex(apk_path);
        EXPECT(idx.ok());
        ApkAssetStore stale;
        stale.SetPgoManifestPath(manifest_path);
        EXPECT(stale.Open(std::move(idx.value()), /*auto_prewarm=*/false).ok());
        EXPECT(stale.pgo_loaded_count() == 0U);
    }

    // 4. Matching fingerprint with unsafe/missing paths filters cleanly to only valid existing APK entries.
    char fp_buf[24]{};
    std::snprintf(fp_buf, sizeof(fp_buf), "%016llx", static_cast<unsigned long long>(expected_fp));
    const std::string mixed = std::string("# nemc_boot_assets_pgo v1\n# apk_fp=") + fp_buf +
        "\n../escape.txt\nmissing/not_in_apk.json\ndefinitions/p3a_0.json\n";
    EXPECT(nemc::AtomicWriteFile(manifest_path, mixed).ok());
    {
        auto idx = nemc::byob::ApkExtractor::ReadZipIndex(apk_path);
        EXPECT(idx.ok());
        ApkAssetStore filtered;
        filtered.SetPgoManifestPath(manifest_path);
        EXPECT(filtered.Open(std::move(idx.value()), /*auto_prewarm=*/false).ok());
        EXPECT(filtered.pgo_loaded_count() == 2U); // "../escape.txt" rejected at parse; missing path filtered at queue
        filtered.StartBackgroundPrewarm(1U);
        for (int spin = 0; spin < 200 && filtered.prewarm_inflated_count() < 1U; ++spin) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        filtered.StopBackgroundPrewarm();
        EXPECT(filtered.pgo_queued_count() == 1U);
    }
}

inline std::vector<std::uint8_t> BuildSyntheticMixedZip(
    const std::vector<std::tuple<std::string, std::string, bool>>& entries) {
    using nemc::test_fixtures::AppendLE;
    std::vector<std::uint8_t> out;
    struct Rec { std::string name; std::uint16_t method; std::uint32_t crc; std::uint32_t csz; std::uint32_t usz; std::uint32_t lfh_off; };
    std::vector<Rec> recs;
    recs.reserve(entries.size());

    for (const auto& [name, content, use_deflate] : entries) {
        const auto off = static_cast<std::uint32_t>(out.size());
        const auto usz = static_cast<std::uint32_t>(content.size());
        const auto crc = nemc::byob::ApkExtractor::ComputeCrc32(
            reinterpret_cast<const std::uint8_t*>(content.data()), content.size());
        const std::uint16_t method = use_deflate ? 8U : 0U;
        const auto comp = use_deflate ? EncodeRawDeflateStored(content)
                                      : std::vector<std::uint8_t>(content.begin(), content.end());
        const auto csz = static_cast<std::uint32_t>(comp.size());

        AppendLE<std::uint32_t>(out, 0x04034B50U);
        AppendLE<std::uint16_t>(out, 20);
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint16_t>(out, method);
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint32_t>(out, crc);
        AppendLE<std::uint32_t>(out, csz);
        AppendLE<std::uint32_t>(out, usz);
        AppendLE<std::uint16_t>(out, static_cast<std::uint16_t>(name.size()));
        AppendLE<std::uint16_t>(out, 0);
        out.insert(out.end(), name.begin(), name.end());
        out.insert(out.end(), comp.begin(), comp.end());
        recs.push_back(Rec{name, method, crc, csz, usz, off});
    }

    const auto cd_off = static_cast<std::uint32_t>(out.size());
    for (const auto& r : recs) {
        AppendLE<std::uint32_t>(out, 0x02014B50U);
        AppendLE<std::uint16_t>(out, 20);
        AppendLE<std::uint16_t>(out, 20);
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint16_t>(out, r.method);
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint32_t>(out, r.crc);
        AppendLE<std::uint32_t>(out, r.csz);
        AppendLE<std::uint32_t>(out, r.usz);
        AppendLE<std::uint16_t>(out, static_cast<std::uint16_t>(r.name.size()));
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint32_t>(out, 0);
        AppendLE<std::uint32_t>(out, r.lfh_off);
        out.insert(out.end(), r.name.begin(), r.name.end());
    }
    const auto cd_sz = static_cast<std::uint32_t>(out.size() - cd_off);
    AppendLE<std::uint32_t>(out, 0x06054B50U);
    AppendLE<std::uint16_t>(out, 0);
    AppendLE<std::uint16_t>(out, 0);
    AppendLE<std::uint16_t>(out, static_cast<std::uint16_t>(recs.size()));
    AppendLE<std::uint16_t>(out, static_cast<std::uint16_t>(recs.size()));
    AppendLE<std::uint32_t>(out, cd_sz);
    AppendLE<std::uint32_t>(out, cd_off);
    AppendLE<std::uint16_t>(out, 0);
    return out;
}

inline void TestApkAssetStoreConcurrentUnmapAndFallback() {
    using nemc::byob::ApkAssetStore;
    static_assert(ApkAssetStore::kPostHudCacheMaxBytes == 64ULL * 1024 * 1024);

    TempDirGuard tmp("nemc_p0_concurrent_unmap_test");
    const auto apk_path = tmp.dir / "concurrent_unmap.apk";

    // Mix stored & DEFLATE entries covering small (4 KiB), medium (48 KiB), and large (>256 KiB) paths.
    std::vector<std::tuple<std::string, std::string, bool>> entries;
    std::vector<std::pair<std::string, std::string>> expected;
    auto make_payload = [](std::size_t sz, std::uint8_t seed) {
        std::string s(sz, '\0');
        for (std::size_t i = 0; i < sz; ++i) {
            s[i] = static_cast<char>((seed + i * 31U + (i >> 7)) & 0xFFU);
        }
        return s;
    };
    for (int i = 0; i < 16; ++i) {
        const bool is_deflate = (i % 2) == 0;
        const std::size_t sz = (i >= 14) ? (300ULL * 1024ULL) : ((i % 3 == 0) ? (48ULL * 1024ULL) : (4ULL * 1024ULL));
        const std::string rel = "data/item_" + std::to_string(i) + (is_deflate ? ".json" : ".bin");
        std::string payload = make_payload(sz, static_cast<std::uint8_t>(i * 13 + 7));
        entries.emplace_back("assets/" + rel, payload, is_deflate);
        expected.emplace_back(rel, std::move(payload));
    }
    const auto zip_bytes = BuildSyntheticMixedZip(entries);
    {
        std::ofstream ofs(apk_path, std::ios::binary);
        ofs.write(reinterpret_cast<const char*>(zip_bytes.data()), static_cast<std::streamsize>(zip_bytes.size()));
    }

    // Phase 1: Default 192 MiB boot budget -> TrimAfterHud() keeps APK mapped & caps LRU at 64 MiB.
    {
        auto idx = nemc::byob::ApkExtractor::ReadZipIndex(apk_path);
        EXPECT(idx.ok());
        ApkAssetStore store;
        EXPECT(store.Open(std::move(idx.value()), /*auto_prewarm=*/false).ok());
        EXPECT(store.cache_max_bytes() == 192ULL * 1024 * 1024);
        EXPECT(store.is_mapped());
        store.TrimAfterHud();
        EXPECT(store.is_mapped());
        EXPECT(store.cache_max_bytes() == ApkAssetStore::kPostHudCacheMaxBytes);
        for (const auto& [rel, exp] : expected) {
            auto r = store.ReadAsset(rel);
            EXPECT(r.ok() && r.value().size() == exp.size() &&
                   std::memcmp(r.value().data(), exp.data(), exp.size()) == 0);
        }
        store.TrimAfterHud(); // Idempotent second call.
        EXPECT(store.is_mapped());
    }

    // Phase 2: 4 concurrent ReadAsset() threads racing mid-flight ReleaseMappedView() + prewarm pool stop,
    // exercising the FILE_FLAG_OVERLAPPED ReadFileSlice / pread fallback path directly.
    {
        auto idx = nemc::byob::ApkExtractor::ReadZipIndex(apk_path);
        EXPECT(idx.ok());
        ApkAssetStore store;
        EXPECT(store.Open(std::move(idx.value()), /*auto_prewarm=*/false).ok());
        EXPECT(store.is_mapped());
        // Tiny LRU forces every ReadAsset() to enter ReadEntryFast() directly across the unmap barrier.
        store.ShrinkCacheTo(4ULL * 1024ULL);
        store.StartBackgroundPrewarm(2U);

        constexpr int kThreads = 4;
        constexpr int kPasses = 35;
        std::atomic<int> started_reads{0};
        std::atomic<int> failures{0};
        std::atomic<std::uint64_t> total_ok{0};
        std::vector<std::thread> readers;
        readers.reserve(kThreads);
        for (int t = 0; t < kThreads; ++t) {
            readers.emplace_back([&, t]() {
                for (int pass = 0; pass < kPasses; ++pass) {
                    for (std::size_t i = 0; i < expected.size(); ++i) {
                        const std::size_t idx_e = (i + static_cast<std::size_t>(t * 3 + pass)) % expected.size();
                        auto r = store.ReadAsset(expected[idx_e].first);
                        if (!r.ok() || r.value().size() != expected[idx_e].second.size() ||
                            std::memcmp(r.value().data(), expected[idx_e].second.data(), expected[idx_e].second.size()) != 0) {
                            failures.fetch_add(1, std::memory_order_relaxed);
                        } else {
                            total_ok.fetch_add(1, std::memory_order_relaxed);
                        }
                        if (pass == 0 && i == 2) started_reads.fetch_add(1, std::memory_order_release);
                    }
                }
            });
        }

        while (started_reads.load(std::memory_order_acquire) < kThreads) {
            std::this_thread::yield();
        }
        store.ReleaseMappedView();
        EXPECT(!store.is_mapped());
        for (auto& th : readers) th.join();
        EXPECT(failures.load() == 0);
        EXPECT(total_ok.load() == static_cast<std::uint64_t>(kThreads * kPasses * expected.size()));

        // Pure post-HUD concurrent overlapped ReadFile/pread fallback check across 8 reader threads.
        constexpr int kPostHudThreads = 8;
        std::vector<std::thread> post_readers;
        post_readers.reserve(kPostHudThreads);
        for (int t = 0; t < kPostHudThreads; ++t) {
            post_readers.emplace_back([&, t]() {
                for (int pass = 0; pass < 8; ++pass) {
                    for (std::size_t i = 0; i < expected.size(); ++i) {
                        const std::size_t idx_e = (i + static_cast<std::size_t>(t)) % expected.size();
                        auto r = store.ReadAsset(expected[idx_e].first);
                        if (!r.ok() || r.value().size() != expected[idx_e].second.size() ||
                            std::memcmp(r.value().data(), expected[idx_e].second.data(), expected[idx_e].second.size()) != 0) {
                            failures.fetch_add(1, std::memory_order_relaxed);
                        }
                    }
                }
            });
        }
        for (auto& th : post_readers) th.join();
        EXPECT(failures.load() == 0);
        EXPECT(!store.is_mapped());
    }
}

inline void TestPostHudShaderAndAstcTrimFallback() {
    TempDirGuard tmp("nemc_p0_post_hud_gfx_trim_test");
    EXPECT(nemc::thunk::VerifyShaderBinaryCachePreloadSkipStat(tmp.dir / "shader_trim"));
}

inline void TestJsBridgeReadySignalAndFallbackSafety() {
    TempDirGuard tmp("nemc_p0_jsbridge_ready_test");
    std::string err;
    EXPECT(nemc::runtime::ExerciseJsBridgeReadinessForTest(tmp.dir, err));
    EXPECT(err.empty());
}

} // namespace nemc::p0_tests
