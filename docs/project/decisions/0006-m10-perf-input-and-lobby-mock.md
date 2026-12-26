# ADR-0006：热 JIT 工作线程池、无周期计数看门狗、渲染与资产多级缓存、原生键鼠光标锁定及通用 `--mock-proxy` 大厅桥接

> 状态：已接受 · 日期：2026-12-25 · 关联：[ADR-0005](0005-scalable-allocator-and-3d-world-bringup.md) · [分层架构总览](../../architecture/overview.md) · [原生键鼠与指针捕获架构](../../architecture/input-and-pointer-capture.md) · [双启动模式与 `CocosUI` 架构](../../architecture/launch-modes-and-cocos-ui.md)

## 1. 背景

在完成 32 分片多线程 Guest 堆分配器、3D GLES 3.0 完备性与零残留线程退出后，实测长稳剖析与桌面交互体验揭示了四个关键瓶颈：

1. **JIT 重复冷编译与每基本块周期计数开销**：
   - Dynarmic 默认 `enable_cycle_counting = true` 在每个基本块出口发射 `cycles_remaining` 扣减与跳转分支；
   - 工作线程退出时销毁 `Dynarmic::A64::Jit` 实例，导致后续线程重复冷编译 `libminecraftpe.so`；
   - `sysconf`、`/sys/devices/system/cpu/online` 与 `FakeJvm::getNumCores()` 核数不一致，触发线程过度订阅与指令缓存抖动；
   - `FakeJvm` 在每帧高频 `tick()` / `getFreeMemory()` / `getCaretPosition()` 上频繁加锁并构造调试字符串。
2. **渲染状态冗余、磁盘着色器冷编译与高频小对象/互斥锁/资产开销**：
   - 桌面渲染后端在实时 GPU 路径仍持有无头影子状态锁并重复提交等价 GL 状态，冷启动编译 483 份着色器与 259 个程序造成数十秒停顿；
   - `ApkAssetStore` 每次资产打开分配临时路径字符串并反复解压热点资产；`SandboxFs::Write()` 每次写入强制 `std::fflush()`；
   - V8/OreUI 高频非争用 `pthread_mutex_lock/unlock` 与 `<= 512 B` 小对象分配造成 UI 帧耗时尖峰。
3. **3D 世界鼠标视角与光标锁定缺失**：
   - `libminecraftpe.so` 原生调用 `MainActivity.lockCursor()` / `unlockCursor()` 与 `SOURCE_MOUSE_RELATIVE (0x20004)` 相对位移事件，此前缺少 Win32 Raw Input（`WM_INPUT`）捕获、光标限位隐藏与 `actionButton` 精确填充。
4. **解耦的本地 Mock 大厅启动需求**：
   - 需要支持 `--launch-mode lobby-mock` 验证游戏本体内嵌 `CocosUI` + Python 2.7 大厅流，但绝不可硬编码耦合任何特定第三方本地测试服务，必须通过通用本地 HTTP 正向代理（`--mock-proxy <host:port>`）与严格 Fail-Closed 安全边界实现。

## 2. 决策

### 2.1 JIT 2× 性能优化（`src/jit/dynarmic/pool/`、`src/jni/jvm/`）

- **无周期计数执行 + 轻量级墙钟看门狗线程（`src/jit/dynarmic/pool/jit_watchdog.hpp`）**：
  - 在实时运行模式下配置 `enable_cycle_counting = false`，消除每个基本块的周期扣减与回调分支；
  - 引入单条 `JitWatchdog` 线程以 RAII 注册表跟踪活跃 `Dynarmic::A64::Jit*`，在 `global_stop`、线程取消或墙钟超时到达时通过线程安全的 `HaltExecution(HaltReason::UserDefined2)` 立即中断执行；在释放或回收 `Jit` 前严格注销，确保零 UAF。
- **验证安全的浮点/向量与原子优化（`src/jit/dynarmic/dynarmic_fastmem_veh.hpp`）**：
  - 启用 `Unsafe_InaccurateNaN | Unsafe_ReducedErrorFP | Unsafe_IgnoreStandardFPCRValue`（适用于 ARM64 Bedrock 与指针标记 V8；严格禁用 `Unsafe_IgnoreGlobalMonitor` 与 `Unsafe_UnfuseFMA`），并支持 `fastmem_exclusive_access = true`（保留故障重编译回退）。
- **热 `Dynarmic::A64::Jit` 工作线程池与内存配额调优（`src/jit/dynarmic/pool/jit_worker_pool.hpp`、`src/jni/jvm/`）**：
  - 将 `{processor_id, tpidr_el0, tpidrro_el0, thread_stop, callbacks, jit}` 打包为固定堆地址的 `PooledJitUnit`，按时间-空间平衡配置主线程 `32 MiB`、depth-0 工作线程 `24 MiB`、嵌套 depth `>= 1` 槽位 `4 MiB`、池上限 `8` 实例（匹配 6 核 Guest + 渲染/音频），线程退出时归还热编译代码缓存并在 `JoinAllThreads()` 之后统一销毁；
  - `FakeJvm` 实装 `PushLocalFrame`/`PopLocalFrame`、有界瞬态局部引用回收（上限 `2048`）与 Guest 字符串/数组缓冲复用，并在 `RunSummary` / CLI 暴露 `QueryProcessMemoryUsage()`（`WorkingSet` / `PeakWorkingSet` / `PrivateBytes`）。
- **核数单一真源与 `FakeJvm` 无锁快路径**：
  - 在 L0 [`include/nemc/common/device_profile.hpp`](../../../include/nemc/common/device_profile.hpp) 统一定义 `kDefaultGuestCoreCount = 6`、`kDefaultGuestPerfCoreCount = 4`，贯穿 `FakeJvm`、`sysconf`、`/sys/devices/system/cpu/*` 与 `/proc/cpuinfo`；
  - 在 `FakeJvm` 对 `tick()`（配合原子 `has_pending_tick_actions`）、`getFreeMemory()`、`getCaretPosition()`、`isAppStateActive()`、`getNumCores()` 提供无锁原子快路径，并在 Info 日志级别跳过 Debug 字符串拼接。
- **跨版本自适应进档与世界类型（`src/runtime/world_entry.hpp`）**：
  - 新增 `--world-type <flat|infinite>`（默认 `flat` 提升本地开发迭代速度，`infinite` 用于完整程序化地形测试），在 Python 脚本中通过 `inspect.getargspec` 自适应匹配 `world.create_world` / `world.play_world` 参数签名。

### 2.2 图形、资产与 Bionic 热路径加速

- **L2 图形热路径去冗余与磁盘着色器缓存（`src/thunk/graphics/{cache,win32}/`）**：
  - 在实时 GPU 线程旁路无头影子状态互斥锁，通过 `win32_gl_state_cache.hpp` 消除重复 `glUseProgram` / `glBind*` / `glEnable` / `glBlend*` 调用，并为纯整型 GL Thunk 标注 `uses_fp = false` 跳过 `V0–V7` 拷贝；
  - 通过 `GL_ARB_get_program_binary` 将链接后的程序二进制持久化至被 `.gitignore` 忽略的 `cache/shader_cache/`（`IGraphicsBackend::SetShaderCacheDir`），驱动拒绝时自动删除失效条目并无感回退编译链接。
- **L1 零分配资产查找与 64 MiB LRU 缓存（`src/byob/{apk_asset_store.cpp,asset_lru_cache.hpp}`）**：
  - 采用 C++20 透明 `std::string_view` 哈希表消除路径查找堆分配，并对 `<= 512 KiB` 的热点解压资产启用有界 64 MiB 线程安全 LRU 缓存。
- **L2 Bionic 线程本地互斥锁/小对象缓存与缓冲文件 I/O（`src/thunk/bionic/{sync,mem,io}/`）**：
  - 为 `pthread_mutex_lock/unlock/trylock` 增加按 `(context_id, mutex_epoch)` 校验的 16 槽位 `thread_local` 快路径；
  - 为 `<= 512 B` 小对象增加 `thread_local` 弹匣缓存；移除 `SandboxFs::Write()` 每次写入的强制 `std::fflush()`（仅在读写切换、`fsync`/`fdatasync` 或关闭时刷新）。

### 2.3 原生键鼠、光标锁定与可热切换输入（`input-and-pointer-capture.md`）

- 在 L0 [`include/nemc/common/input_event.hpp`](../../../include/nemc/common/input_event.hpp) 新增 `InputMode`（`NativeKbMouse` / `TouchEmulation`）、`DesktopInputKind::ToggleInputMode`（`F8`）、`kAndroidSourceMouseRelative (131076)` 与 `dx/dy/action_button/is_relative` 字段；
- L2 `IGraphicsBackend` 新增线程安全 `SetPointerCapture(bool)` / `IsPointerCaptured()`，Win32 窗口注册前台 Raw Input（`WM_INPUT`），在锁定态使用 `ClipCursor` + 平衡计数 `ShowCursor` 隐藏光标，并在 `Esc`、`Alt+Tab`、`WM_KILLFOCUS`、`WM_CLOSE` 与 `F8` 时强制无条件解锁；
- L3 `FakeJvm` 响应 `MainActivity.lockCursor()` / `unlockCursor()` / `hasHardwareKeyboard()`，`MainActivityBridge` 精确传递 `SOURCE_MOUSE_RELATIVE` 轴 `0/1/27/28` 与 `actionButton`，并在 `TouchEmulation` 模式下屏蔽悬停并强制回退 `SOURCE_TOUCHSCREEN`。

### 2.4 严格解耦的分层 `--launch-mode lobby-mock` 与 `--mock-proxy`

- **L0（`device_profile.hpp`、`mock_proxy_config.hpp`）**：提供纯确定性 SHA-256 合成设备画像 `DeviceProfile` 与通用 `--mock-proxy <host:port>`（默认 `127.0.0.1:18888`，`--allow-lan-mock` 可选放行 RFC 1918 私网 IP），**Fail-Closed** 无条件拦截一切公网 IP、非回环域名及官方生产域名（`*.163.com`、`*.netease.com`、`*.16163.com`、`*.minecraft.net` 等）。
- **L2（`src/thunk/bionic/net/`）**：为 Bionic 提供代理受控 WinSock2 POSIX 套接字垫片（`connect()` 硬拒绝除已校验 `--mock-proxy` 外的所有目标）与 `DeviceProfile` 系统属性支持。
- **L3（`include/nemc/jni/lobby_bridge.hpp`、`src/jni/lobby/jni_lobby_bridge.cpp`）**：零网络依赖的 `ILauncherBridge` 扩展缝、UniSDK 属性表与 `SdkCallback`（`nativeFinishInit` / `nativeLoginDone` / `nativeExtendFuncCall`）安全点投递。
- **L4（`src/runtime/launcher/{mock_endpoint_guard.cpp,local_http_client.hpp,lobby_mock_bridge.cpp}`）**：使用标准 RFC 7230 HTTP/1.1 正向代理请求完成本地 Mock 游客会话握手并回注 L3 `FakeJvm`，与具体第三方代理实现彻底解耦。

## 3. 验证与影响

- 所有新增模块均严守 6 层单向 DAG、`<= 350` 行文件规模与 `<= 8` 文件叶子目录布局，零 GPL 依赖、零官方资产与零认证绕过；
- `tests/test_m10_live.cpp` 覆盖热 JIT 池复用、无周期计数看门狗中断、`DeviceProfile` 确定性、`MockProxyConfig` Fail-Closed 拦截、实时回环 Mock HTTP 代理握手、原生相对鼠标/光标锁定/动态窗口缩放与资产 LRU/Bionic 互斥锁快路径；
- 基于本地 BYOB 开发版 APK（`3.11.100.303923` / SemVer `1.26.20`）的实测表现：
  - 磁盘着色器二进制缓存暖启命中 **`259/259`（100% 命中，0 编译失败）**，冗余 GL 调用消除 **`425,815`** 次，资产 LRU 命中 **`16,365/32,791`（~50%）**；
  - 窗口模式吞吐达 **`7.34–8.20 M thunks/s`**、平均帧率 **`82.4–111.0 FPS`**、加载期 `p95_frame_ms` 降至 **`5.49 ms`**，`hud_screen` 抵达 **`84.86 s`**，工作线程缩减至 **`42`** 条且 **`42/42` 零残留退出**（`vehFaults = 0`）；
  - `--launch-mode lobby-mock --mock-proxy 127.0.0.1:<port>` 端到端完成 6 步 RFC 7230 正向代理握手并驱动真实 `libminecraftpe.so` 执行 `SdkCallback.nativeFinishInit` / `nativeLoginDone` / `nativeExtendFuncCall` 与 `LoginStateMachine` 状态跃迁（`1 -> 14 -> 1 -> 2`）。
