# Dynarmic Patch Series (0BSD + MIT)

Unified `git format-patch` stack applied cleanly on top of upstream
`h-sumiya/dynarmic` pinned at `91b91175be4ea35733da9e40329fad3adef7dfcc`
by [`cmake/apply_dynarmic_patches.cmake`](../../cmake/apply_dynarmic_patches.cmake).

This replaces the legacy 5,472-line CMake string-template overlays
(`dynarmic_m12_overlay.cmake`, `dynarmic_v020_overlay.cmake`, `dynarmic_v030_overlay.cmake`)
with 9 atomic, reviewable C++ commits that work identically for both
`NEMC_DYNARMIC_SHARED_CACHE=ON/OFF` and x86_64/ARM64 hosts.

## Patch Stack

| # | Patch | Scope |
|---|-------|-------|
| 0001 | `x64/seh` | Guard Windows SEH against non-AV/RIP=0 faults & `fastmem_patch_info.end()` deref |
| 0002 | `a64/x64` | Tier-1 baseline fixes: `RSBSize=64`, `SVC #(0x8000\|id)` `LinkBlock`, direct `B`/`BL` trace continuation, `T_NEAR`, 1 MiB prelude commit diet, `RegisterBlock` overwrite |
| 0003 | `x64/exclusive` | Fast sentinel `LDXR` & Tier-0/1 `STXR`/LSE parity under `Unsafe_IgnoreGlobalMonitor` |
| 0004 | `a64/x64` | Native ARMv8.1 LSE atomics (`CAS`/`CASP`/`SWP`/`LD*`) with x86_64 `LOCK` lowering (guarded `#if defined(__x86_64__) \|\| defined(_M_X64)` for ARM64 host safety) |
| 0005 | `x64/shared_cache` | Staged bulk persistence (4–6 `NORMAL` eager restore workers, 80% restore cap, race-free worker restore-before-compile), 8-worker cap + zero-UAF `CallSVC` epoch-unpinning trampoline + non-deadlocking LRU eviction & backpressure + loading/EcoQoS burst relief, batched `RegisterIncoming`, fast Tier-0 promotion, slim `SharedCodeCache` metadata (drop dead `source_words`/`relocations`, 32 KiB `SharedFastmemChunk` slab arena, static `JitStateInfo`), Tier-0 64 KiB `ConstantPool` & prelude diet, post-HUD `ShrinkCapacity` with boot `mtime` preservation, `DYNARMIC_NEMC_SHARED_CACHE` CMake option |
| 0006 | `x64/direct_ir` | 2-way 512 KiB Direct-IR / 128 KiB Tier-0 FDT, per-site bimorphic PIC, inline Invariant-TSC `CNTPCT`, `FlatPtr` scratch buffers & `PrepareShared*` unlock |
| 0007 | `a64/x64` | Direct-IR Adaptive Burst-Guard (lazy `burst_counters`), `ResetCallRegisters`, `PrewarmHotBlocks`, heat-ranked `SnapshotHotLocations` & ARM64 backend fallback stubs |
| 0008 | `x64/fastmem` | Compact 12-byte offset `std::vector<CompactFastmemPatch>` replacing 56B/bucket `tsl::robin_map` on non-recompiling A64 fastmem sites (eliminates 266–616 MiB RAM bloat & mid-frame rehash stalls, VEH/SEH-safe lazy introsort + `lower_bound`) |
| 0009 | `x64/tables` | Replace 112B/bucket `EmitX64::patch_information` `tsl::robin_map` (+ 4 per-target `std::vector`s -> 56/112/224 MiB `Host_Private_RW`) with compact 16B open-addressed head table + 8B intrusive `PatchSiteNode` pool; shrink `EmitX64::block_descriptors` to 8B offset+size (32B->24B/bucket) & raise `block_descriptors`/`PageRangeIndex` load factor to 0.75; release map/vector capacity on `ClearCache()` (`rehash(0)`/`shrink_to_fit()`) and `MEM_DECOMMIT` unused RWX tail in `BlockOfCode::ClearCache()` |

## Updating the Patch Series

```bash
git clone https://github.com/h-sumiya/dynarmic.git dynarmic-work
cd dynarmic-work
git checkout -b nemc-main 91b91175be4ea35733da9e40329fad3adef7dfcc
git am /path/to/NEMC-Dev-Runner/patches/dynarmic/*.patch
# ... edit, test, and interactive-rebase commits ...
git format-patch --no-signature -N -o /path/to/NEMC-Dev-Runner/patches/dynarmic 91b91175be4ea35733da9e40329fad3adef7dfcc..HEAD
```

## One-Command Migration to `etrnex-studio/dynarmic` Fork

Once `https://github.com/etrnex-studio/dynarmic` is created:

```bash
git clone https://github.com/h-sumiya/dynarmic.git dynarmic-fork
cd dynarmic-fork
git checkout -b nemc-main 91b91175be4ea35733da9e40329fad3adef7dfcc
git am /path/to/NEMC-Dev-Runner/patches/dynarmic/*.patch
git remote add etrnex https://github.com/etrnex-studio/dynarmic.git
git push -u etrnex nemc-main
```

Then pin the resulting `nemc-main` commit SHA in `CMakeLists.txt` (`GIT_REPOSITORY https://github.com/etrnex-studio/dynarmic.git`) and delete `patches/dynarmic/` + `cmake/apply_dynarmic_patches.cmake`.
