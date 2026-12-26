# ADR-0004：热路径无锁性能优化、L0 路径单一真源、存储迁移消警与嵌入式 Python 2.7 本地世界入口

> 状态：已接受 · 日期：2026-12-25 · 关联：[ADR-0001](0001-runtime-architecture.md) · [ADR-0002](0002-threading-and-window-backend.md) · [ADR-0003](0003-direct-fastmem-and-visual-rendering.md) · [分层架构总览](../../architecture/overview.md)

## 1. 背景

在 0 偏移硬件 Fastmem 与 WGL-GL33 实时渲染打通后，真包长稳剖析暴露了四类核心工程瓶颈与功能阻塞：

1. **JIT 与热路径开销**：
   - `Dynarmic::A64::UserConfig::check_halt_on_memory_access = true` 在 Dynarmic x64 后端（`a64_interface.cpp`）中会整段跳过 `A64GetSetElimination` 与 `DeadCodeElimination` 优化；后台工作线程（含 `android_main` 与渲染线程）代码缓存上限仅 16 MiB；
   - 每次 `HLT` Thunk 调用（单次 45s 运行超 9,100 万次）均两次获取 `ThunkTable` 共享锁、拷贝 `std::shared_ptr` 原子引用计数，并无条件读写全部 32 个 128-bit 向量寄存器（`V0–V31`）；
   - `Win32DesktopGraphicsBackend` 在未请求截图时仍周期性在 `EglSwapBuffers` 执行 `glReadPixels(1280, 720)`，且 GL 对象映射依赖 `std::unordered_map`；Bionic 同步原语共用单把全局互斥锁。
2. **存储路径双嵌套与阻塞弹窗**：
   - 相对 `--cache` 参数在不同层次重复拼接导致沙箱路径嵌套；
   - `MainActivity.getLegacyExternalStoragePath` 返回了内部存储路径而非 Android 11–13（API 30–33）Scoped Storage 下的空串 `""`，使 `Bedrock::StorageMigration::MigrationDetector_Disk` 反复弹出「新的存储位置 / 开始复制文件」模态框阻塞启动。
3. **开发版启动流与嵌入式 Python 2.7 入口**：
   - 官方开发版 APK 的 `assets/assets/vanilla.mcp`（29.2 MiB）需由 `MainActivity` 拷贝至应用内部数据目录后，引擎才会完成 `mtl_level` 初始化并激活内嵌 Python 2.7.13 引擎脚本运行时（含 `_world`、`_leveldb`、`_gui`、`world`、`clientlevel` 等 1,055 个模块）；
   - `MainActivity.nativeJsCall` 必须在 Guest `MainActivity.tick()` 帧边界（`android_main` 线程）执行，且 Python `execfile` 词法分析器依赖真实返回 `EOF` 的 `getc`/`ungetc` 与可写 `fputc`/`fputs`。

## 2. 决策

### 2.1 JIT 与运行时热路径性能工程

- **Dynarmic 安全优化解锁（`src/jit/dynarmic/dynarmic_fastmem_veh.hpp`）**：
  - 将 `uc.check_halt_on_memory_access` 设为 `false`，解锁 `A64GetSetElimination` + `DeadCodeElimination`，同时在 `DynarmicBackend` 与 `FastmemCallbacks::HandleHltThunk` 中提升 `fault_message_` 优先级，确保 VEH/SEH 内存故障恢复与符号化诊断 100% 保持原样；
  - 启用 `uc.wall_clock_cntpct = true`（与 `steady_clock` 墙钟实现一致），将 `depth == 0` 工作线程代码缓存虚空间提升至 64 MiB（按 1 MiB 惰性提交），并将墙钟看门狗检查频率降为每 4096 次 tick 回调采样一次；
  - 经真包 A/B 实测，`fastmem_exclusive_access = false` 与 `true` 吞吐差异小于 0.5%，保留 `false` 以规避 64 核槽位内联展开风险且永不启用 `Unsafe_IgnoreGlobalMonitor`。
- **无锁 Thunk/Fastmem 与精简寄存器封送**：
  - `ThunkTable` 在 `Seal()` 后发布不可变平面表，`Dispatch`/`Lookup`/`LookupByStubAddr` 零锁、零 `shared_ptr` 引用计数；`FastmemArena` 映射查询改用无锁发布快照；
  - `FastmemCallbacks::HandleHltThunk` 消除热路径冗余 `Lookup(id)`，复用每槽位 `scratch_state_`，仅同步 AAPCS64 实测触及的 `V0–V7` 与变化返回值寄存器（`X0`/`X1`/`V0`/`SP`）；
  - `Win32DesktopGraphicsBackend` 改用平面密集句柄表（`DenseHandleTable`）、默认关闭 `glReadPixels` 并提供按需单帧抓捕（`SetCaptureEnabled` / `RequestSingleFrameCapture`）、动态窗口标题栏（`SetWindowTitle`）与帧耗时 `avg_frame_ms`/`p95_frame_ms` 统计；
  - `BionicContext` 对 `mutex`/`cond`/`rwlock`/`sem` 实施 64 路缓存行分片与无锁 `thread_local` TLS 缓存。

### 2.2 L0 路径单一真源（`RuntimePaths`）与存储迁移消警

- 在 L0 新增 [`include/nemc/common/runtime_paths.hpp`](../../../include/nemc/common/runtime_paths.hpp) 定义 `nemc::RuntimePaths`，从 `--cache` 一次性规范化派生 `cache_root`、`assets_dir`、`userdata_root`、`internal_dir`、`external_dir`、`sharing_dir`、`gallery_dir`、`obb_dir`、`app_cache_dir` 与 `legacy_external_dir`，统一注入 `RuntimeEngine`、`FakeJvmConfig`、`MainActivityBridge` 与 `AndroidShimConfig`/`SandboxFs`，杜绝分散路径拼接与双嵌套。
- 在 `src/jni/platform/jni_app_platform.cpp` 中对齐 Android API 33 行为：`getLegacyExternalStoragePath` 返回 `""`，`getInternalStoragePath`/`getFilesStoragePath` 返回 `internal_dir`，`getExternalStoragePath` 返回 `external_dir`，彻底消除存储迁移阻塞弹窗。

### 2.3 交互式窗口模式与嵌入式 Python 2.7 本地世界入口

- **交互式 `--window --timeout-ms 0`**：当 `--window` 与 `--timeout-ms 0` 组合使用时，关闭工作线程超时与帧数上限，持续泵送 Win32 鼠标/键盘/缩放输入并每 500 ms 更新实时 FPS 与 `p95` 耗时至窗口标题栏，直至用户关闭窗口优雅退出。
- **合规嵌入式 Python 2.7 桥接**：
  - 在 `RuntimeEngine::PrepareAndLoad` 中通过 `ApkAssetStore` 按需将用户 BYOB APK 内的 `assets/assets/vanilla.mcp` 暂存至被 `.gitignore` 忽略的 `userdata/internal/games/com.netease/vanilla.mcp`；
  - `FakeJvm` 实现 `com/facebook/react/bridge/Callback`（`Result(ILjava/lang/String;)V` / `Reject(I)V`，经 `NewGlobalRef` 共享回执状态）与 `EnqueueTickAction`，在 Guest `MainActivity.tick()` 帧边界安全调用 `MainActivity.nativeJsCall` 与 `MainActivity.nativeLaunchCommand`；
  - CLI 提供 `--py-eval <expr>`、`--py-script <path.py>`、`--js-call <json>`、`--launch-command <cmd>`，严禁任何官方认证/DRM 绕过，仅面向本地开发测试与 ModSDK 调试。

## 3. 实测验证结果与影响

基于用户本地 BYOB 官方开发版 APK（`3.11.100.303923` / SemVer `1.26.20`）的端到端对比验证：

| 指标 | 优化前基线（45s 窗口） | 优化后实测 | 提升/结果 |
| ---- | ---------------------- | -------------- | --------- |
| 窗口模式 JIT 吞吐 | `187.42 M ticks/s` | **`244.51–265.66 M ticks/s`** | **+30.5% ~ +41.7%** |
| 无头模式 JIT 吞吐 | — | **`329.58–348.40 M ticks/s`** | 稳态高吞吐 |
| Thunk 分派吞吐 | `1.98 M thunks/s` | **`2.70–3.53 M thunks/s`** | **+36.4% ~ +78.3%** |
| 窗口模式平均帧率 / p95 | `56.9 FPS` | **`63.79–116.50 FPS` / `5.03–5.49 ms`** | 消除每帧回读停顿 |
| Fastmem VEH 异常数 | `0` | **`0`** | 0 宿主崩溃 |
| 存储迁移阻塞弹窗 | 弹出阻塞 | **已消除** | `getLegacyExternalStoragePath == ""` |
| 嵌入式 Python 2.7.13 | 未打通 | **`1,055` 模块在线，`Callback.Result(0)` 成功** | `__builtin__.eval` / `execfile` 实测通过 |
| 本地世界创建与启动 | 未打通 | **`world.create_world=True`、`can_play_world=1`、`play_world=True`** | 真实写入 2,969B `level.dat`，拉起 59 条 Guest 线程 |

## 4. 约束与后续演进

- `RuntimePaths` 是全仓缓存与存储目录的唯一真源，后续新增子系统严禁自行拼接 `userdata/` 路径。
- 当前验证已打通本地世界创建、LevelDB 存储与世界服务端线程拉起；后续进入完整 3D 世界画面与游戏内 UI 渲染将沿双启动模式路线演进（详见 [`docs/architecture/launch-modes-and-cocos-ui.md`](../../architecture/launch-modes-and-cocos-ui.md)）。
