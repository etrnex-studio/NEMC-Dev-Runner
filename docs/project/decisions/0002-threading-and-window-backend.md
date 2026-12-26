# ADR-0002：多线程 Guest 执行、AGDK GameActivity 引导与桌面窗口图形后端

> 状态：已接受 · 日期：2026-12-25 · 关联：[ADR-0001](0001-runtime-architecture.md) · [分层架构总览](../../architecture/overview.md)

## 1. 背景

在完成 9 个核心 ARM64 模块装载、全量 2,590 个 `DT_INIT_ARRAY` 构造函数以及 `libPlayFabMultiplayer.so` / `libfmod.so` / `libminecraftpe.so` 的 `JNI_OnLoad` 实机执行后，对真实开发版 `libminecraftpe.so` 的符号与引导链审计揭示了三项关键工程事实：

1. **真实入口为 AGDK `GameActivity` 而非旧版 `MainActivity.nativeOnCreate`**：`libminecraftpe.so` 通过 8 参数 AAPCS64 签名的 `Java_com_google_androidgamesdk_GameActivity_initializeNativeCode` 启动，向 `FakeJVM` 动态 `RegisterNatives` 注册 24 个 `GameActivity` 生命周期原生方法，并依赖进程内 `pipe()`、`ALooper` 与真实 `pthread_create` 启动 `android_main` 后台线程。
2. **多线程 Guest 执行与内存并发安全**：`pthread_create` 必须派生真实宿主线程并运行隔离的 ARM64 JIT 实例，同时共享原子独占监视器与 0 偏移 `FastmemArena`；所有内存查询、符号桩分派、Bionic 同步原语及 `FakeJVM` 状态均须具备并发线程安全保证。
3. **无膨胀桌面窗口后端**：在保持 `HeadlessGLES3` 用于自动化测试与无头运行的同时，`--window` 模式需要零 GPL 依赖、不破坏默认 CMake 预设的真实桌面窗口与 EGL/GLES 桥接能力。

## 2. 决策

### 2.1 DAG 安全的 L0 线程派生接口与隔离式多核 Dynarmic JIT

- 在 **L0 (`include/nemc/common/guest_thread.hpp`)** 定义纯虚接口 `IGuestThreadSpawner` 与统计结构 `GuestThreadStats`，保持严格 6 层单向 DAG（`L2:thunk` 仅依赖 L0 接口，`L3:jit` 实现，`L4:runtime` 装配注入）。
- `DynarmicBackend` 为每条 Guest 线程维护独立的 `ThreadExecState`、独立 `processor_id`（共享 64 槽位 `Dynarmic::ExclusiveMonitor`）、独立 2 MiB Guest 栈（支持退出回收复用）、独立 16 KiB `tpidr_el0` Bionic TLS 块（含唯一 TID、`+0x28` 栈金丝雀与每线程 `errno`）以及独立的 `Dynarmic::A64::Jit` 实例和嵌套回调槽位。
- 引入全局协同停止标记（`RequestStopAllThreads`）、每线程周期/墙钟看门狗及 `WakeAllAndroidLoopers` 唤醒机制，确保析构与退出阶段在 `FastmemArena::Shutdown()` 前安全汇合所有后台线程。
- 扩展 `ICpuBackend::CallGuestFunction` 支持 8 个 AAPCS64 通用寄存器参数（`X0..X7`），原生覆盖 `GameActivity_initializeNativeCode` 8 参数 JNI 签名。

### 2.2 线程安全 Fastmem、真实进程内 Pipe/ALooper 与沙箱数据目录

- `FastmemArena` 使用 `std::shared_mutex` 并发读写锁，对外提供加锁的 `ReadBytes`/`WriteBytes`/`ReadCString`/`SnapshotMappings` 接口，`FakeJVM` 与所有 Thunk 不再无锁访问内部映射表。
- Bionic I/O 与 Android NDK 层实现线程安全的进程内 `pipe()`/`read`/`write`/`close` 与真实 `ALooper_prepare`/`forThread`/`addFd`/`pollOnce`/`wake` 事件分派，并将可写用户数据目录严格限制在 `--cache/<apk>/userdata/` 沙箱内（拒绝 `..` 路径穿越）。

### 2.3 零 GPL 桌面窗口图形后端（Win32 + 动态 ANGLE / WGL 降级）

- `IGraphicsBackend` 保留在 **L2 (`include/nemc/thunk/graphics_backend.hpp`)**，扩展 `PollEvents()`、`IsWindowOpen()`、`GlObjectKind::VertexArray` 与细粒度 EGL/GLES3 统计计数。
- 新增 `CreateDesktopGraphicsBackend(width, height, title)`：在 Windows 桌面环境创建原生 Win32 窗口并按需动态加载 `libEGL.dll` / `libGLESv2.dll`（ANGLE，BSD-3-Clause）或 WGL，若宿主处于无头/CI 环境或缺少 GPU 上下文则自动降级至 `HeadlessGLES3`。
- 保留可选 `-DNEMC_ENABLE_SDL3=ON`（zlib 协议）构建开关，确保默认 `win-msvc-release` 与 `win-msvc-dynarmic` 预设零额外构建依赖、0 `/W4` 警告且编译迅速。
- 在 `ThunkTable::Seal()` W^X 锁定之前预注册核心 GLES 3.0 扩展入口，保证 `eglGetProcAddress` 在只读执行阶段可返回有效 8B `HLT` 桩地址。

## 3. 后果与约束

- **正面**：彻底打通多核 ARM64 `pthread_create` + 原子 LL/SC + 互斥/条件变量 + `ALooper` + `GameActivity` 真实引导链路，并提供可观测的线程、资产与图形实测指标。
- **约束**：每条 Guest 线程的 `Dynarmic::A64::Jit` 在线程退出时必须先释放再归还 `processor_id`；`RuntimeEngine::ResetState()` 必须严格遵循“唤醒 Looper → 停止并汇合所有线程 → 释放 CPU/Linker/FakeJVM/ThunkTable → 释放 FastmemArena”的销毁顺序。
