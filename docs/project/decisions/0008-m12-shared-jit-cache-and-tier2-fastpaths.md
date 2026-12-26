# ADR-0008：共享多核 JIT 缓存与持久化、PIC GL 状态影页、`libc++` 零陷入内联与时间优先 I/O 加速

> 状态：已接受 · 日期：2026-12-25 · 关联：[ADR-0007](0007-m11-zero-trap-arm64-touch-and-real-lobby.md) · [分层架构总览](../../architecture/overview.md)

## 1. 背景

在 ADR-0007 落地（`218.97 FPS` 3D 稳态、`67.4s` 进档、3.88 GiB 进程工作集）之后，对真实开发版 APK 的进一步剖析显示了下一代 250–300+ FPS 与 `<30s` 进档瓶颈所在：

1. **线程私有 JIT 重复编译与内存放大**：42+ 个并发 Guest 线程各自持有 `64 MiB` 独立代码缓存，同一段 `libminecraftpe.so` 热点函数被重复翻译数十次，冷启动编译耗时长且推高工作集；
2. **跨库 `libc++_shared.so` 同步/时钟与高频 GL 状态切换陷入**：`libminecraftpe.so` 存在 5,492 处 `libc++_shared.so` 互斥锁/条件变量/`steady_clock::now` PLT 跳点，且 `glActiveTexture`/`glBindTexture`/`glBindBuffer`/`glViewport`/`glScissor`/`glEnable`/`glDisable`/`glUseProgram` 在 RenderThread 上仍产生大量 `SVC` 陷入；
3. **资产、ASTC 与操作系统调度开销**：原 `48 MiB / <=256 KiB` 资产 LRU 仅 48.9% 命中率（排除了 70% JSON 与 95% `.bin`）；`2048x2048` ASTC `.2` 纹理首次解压存在 5–37 ms 帧抖动；Windows 混合大小核调度器易将 RenderThread/主游戏线程降频或迁至 E-Core，且默认 15.6 ms 系统时钟粒度放大帧间隔抖动。

## 2. 决策

采用“**时间优先、空间其次、稳定与跨平台零妥协**”的两阶段（Tier-1 + Tier-2）优化架构，所有外部依赖保持纯宽松许可（0BSD/MIT/BSL-1.0/zlib，零 GPL）：

### 2.1 Tier-1：零/低风险高收益基础层

- **`libc++_shared.so` 限定作用域零陷入内联（`src/elf/linker.cpp`、`src/thunk/arm64_inline/`）**：
  - `ElfLinker` 仅在符号归属确认为 `libc++_shared.so` 时命中 `ThunkTable::FindScopedOverride("libc++_shared.so", sym)`，将 `std::__ndk1::{mutex,recursive_mutex}::{lock,unlock,try_lock}`、`condition_variable::notify_{one,all}` 与 2 指令 `mrs x0, cntpct_el0; ret` 的 `steady_clock::now` 绑定至原生 ARM64 内联微库；`try_lock` 发射专用布尔反转桩（`1`=成功、`0`=已锁），匹配 `cntfrq_el0 = 1 GHz`。
- **位置无关（PIC）Guest ARM64 GL 状态影页消重（`include/nemc/thunk/gl_shadow_state.hpp`、`src/thunk/arm64_inline/inline_gl.hpp`）**：
  - 在 `FastmemArena` 分配 4 KiB 固定布局 `alignas(4096) GlShadowState` POD（所有偏移经 `static_assert` 校验），通过 `IGraphicsBackend::BindGlShadowState` 与宿主单写者状态缓存严格写穿同步，并在 `glDelete*`/`glLinkProgram`/VAO 切换/`Reset`/`MakeCurrent`/`SetWindowSize`（原子 `viewport_dirty` 握手）时失效；
  - 仅在 `eglMakeCurrent` 成功绑定有效上下文时将影页 Guest VA 写入该 RenderThread 的 `tpidr_el0 + 0x180`（其余线程恒为 `0`，`eglReleaseThread`/线程退出时清零），确保内联指令 100% 位置无关以兼容 `--jit-cache` 持久化。
- **扁平函数指针分派与 Dynarmic 微调（`ThunkTable::LookupFastSlot`、`src/jit/dynarmic/`）**：
  - 32B 缓存行对齐 `FastThunkSlot`（`fn`、`user`、`arg_count`、`uses_fp`、`is_trap`）取代热路径 `std::function`；仅快照 `x[0..arg_count-1]`；配置 `cntfrq_el0 = 1 GHz`、`warm_jit_pool_capacity = 32` 与 `RSBSize = 32`。
- **Win32 混合三层线程 QoS 与 RAII 1 ms 时钟（`include/nemc/common/host_thread_qos.hpp`、`src/common/host_thread_qos.cpp`）**：
  - `#ifdef _WIN32` 严格隔离于 `.cpp`（零 `<windows.h>` 头文件泄露）：Tier-A（`RenderThread`/`android_main`/`GameThread`）启用 HighQoS + `ABOVE_NORMAL` + `GetSystemCpuSetInformation` P-Core 集合（保留 SMT 对、物理核 >4 时为 OS 保留 `>=2` 核、尊重用户进程亲和度）；Tier-B（玩法/区块工作线程）保持 `NORMAL` 无限制；Tier-C（`JitWatchdog`/FMOD/辅助线程）设为 `BELOW_NORMAL` + E-Core 偏好；`RuntimeEngine::Run` 生命周期内使用 RAII `ScopedHighResTimer` 管理 `timeBeginPeriod(1)`/`timeEndPeriod(1)`。
- **时间优先资产缓存、ELF 链接与并发 `libz`（`src/byob/`、`src/elf/`、`src/thunk/bionic/sys/`）**：
  - `ApkAssetStore` 升级至 `512 MiB` / `8 MiB` 单项 LRU、只读 `MapViewOfFile`/`mmap`、9-bit 霍夫曼 LUT 解压与开机后台并行 `.json`/`.bin`/`.lang` 预热（析构前确定性 `join`，零分离线程）；`ElfLinker` 缓存符号索引并加载后即刻释放 `raw_bytes`；`libz` 切换为每流独立锁与 Slice-by-8 `crc32`。

### 2.2 Tier-2：混合双模 JIT 缓存、磁盘持久化与扩展快路径

- **`h-sumiya/dynarmic`（不可变提交 `91b91175be4ea35733da9e40329fad3adef7dfcc`，0BSD+MIT）混合 JIT 架构**：
  - 默认在 Win/Linux x86_64 启用 `-DNEMC_DYNARMIC_SHARED_CACHE=ON`（`#ifdef NEMC_HAS_SHARED_CODE_CACHE` 完整保留 macOS ARM64 Oaknut 与 `--no-shared-jit` 运行时回退），启用 `A2E_DYNARMIC_SHARDED_MONITOR=ON`（确保共享缓存下独占原子访存保持内联）；
  - **混合线程路由**：40+ 后台/世界加载/资源工作线程共享单一进程级 `768 MiB` `SharedCodeCache`（`16 MiB` 区域、`1M` 块槽、`2..4` 编译线程、按需惰性提交 `64 MiB`/`1 MiB` 分段基线缓存避免热块过早回收），而延迟敏感的 `RenderThread`（首线程 `TID=kVirtualGuestTid+1` 及任意经 `eglMakeCurrent(non-null)` 触发安全点切换的渲染线程）与 `--no-shared-jit` 回退路径运行在独立直连 Tier-1 IR 引擎上（直跳 `JMP rel32` + 1M `fast_dispatch_table` + 零代际检查）；配置 `optimize_zero_base_fastmem = true`、`memory_callbacks_preserve_state = true` 与零拷贝 `Jit::GetRegisterData()`，并暴露 `allocated_bytes`/`retired_bytes`/`dropped_jobs`/`restored_blocks`/`persisted_regions` 遥测。
- **磁盘持久化 JIT 缓存（`--jit-cache <dir>`）与精简编译器补丁（`cmake/dynarmic_m12_overlay.cmake`）**：
  - `PrepareAndLoad` 完成 ELF 重定位与 `ThunkTable::Seal()` 后，一次性向 `SharedCodeCache` 注册 9 个 ELF 镜像、`nemc_inline_pool` 与 `nemc_stub_pool`（`restore=false`）并执行单次 `RestorePersistence()`；仅在零分离线程且无工作线程错误（`threads_detached_on_shutdown == 0 && last_worker_error.empty()`）的洁净退出路径执行 `FlushPersistence()`；
  - `cmake/dynarmic_m12_overlay.cmake` 实施带严格锚点校验的 6 处极小补丁：(1) `RSBSize 8 -> 32`；(2) 高比特 `SVC #(0x8000|id)` 直连 `CheckHalt{LinkBlock(PC+4)}`（保留暂停/故障检查与普通 `SVC #0` 系统调用）；(3) `TranslateTrace` 守卫轨迹内的直跳 `B`/`BL` 延续；(4) `BlockOfCode::GenRunCode` 使用 `T_NEAR` 防止 `enable_cycle_counting=true` 与缓存 SP/FP 组合溢出 `disp8`；(5) `emit_exclusive_memory_sharded.inc` 在 `Unsafe_IgnoreGlobalMonitor` 下跳过桶自旋锁与纪元递增，以无锁宽松加载 `bucket.epoch` 配合硬件 `lock cmpxchg`/`lock cmpxchg16b` 保持跨层原子等价；(6) `a64_baseline_jit.inc` 在 `enable_baseline_hot_optimization=false` 时直达原生 Tier-1 IR 发射路径。
- **Bionic 扩展快路径、ASTC 并行解码缓存与 `--silent-audio`**：
  - 扩展线程本地堆弹匣至 `<= 4 KiB` 分箱与内联 `calloc`/`realloc` 快路径、零分配 `snprintf`/单系统调用 `stat` + ENOENT 负缓存；
  - ASTC `>= 256x256` 纹理启用行级并行工作池与 `256 MiB` 内容哈希零拷贝 LRU 缓存；新增可选 `--silent-audio` 标志对接 `ApkAssetStore::SetSilentAudio(true)`，在不改动磁盘 APK 的前提下跳过音频解码。

## 3. 验证与影响

- **Tier-1 实测基准（真机 APK 95s 无争用 3D `hud_screen`）**：`steady_fps` 由 `218.97 FPS` 提升至 **`243.70 FPS`**（`4.10 ms/frame`，`p95 = 6.72 ms`，较 ADR-0006 基线提升 `3.69x`），进档时间由 `67.4s` 缩短至 **`54.3s`**（较 ADR-0006 基线提速 `2.02x`），资产 LRU 命中率由 `48.9%` 升至 **`73.3%`**，GL 冗余消重达 **`9.53M`** 次，零 VEH 故障与零分离线程；
- **全套门禁与测试**：`tests/test_m12_tier1.cpp` 与 `tests/test_m12_tier2.cpp` 覆盖全部 Tier-1/Tier-2 并发、ABI 与磁盘持久化场景，`check_repo_gates.py --verbose` 0 FAIL / 0 WARN，双预设 `/W4` 零警告通过。
