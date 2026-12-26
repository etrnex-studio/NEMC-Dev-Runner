# ADR-0007：零陷入原生 AArch64 Bionic 微库、SVC RSB 分派、64-bit Fastmem、可用触控模拟与真实 `CocosUI` 大厅桥接

> 状态：已接受 · 日期：2026-12-25 · 关联：[ADR-0006](0006-m10-perf-input-and-lobby-mock.md) · [分层架构总览](../../architecture/overview.md) · [原生键鼠与指针捕获架构](../../architecture/input-and-pointer-capture.md) · [双启动模式与 `CocosUI` 架构](../../architecture/launch-modes-and-cocos-ui.md)

## 1. 背景

在 ADR-0006 落地后，真实 APK 性能剖析与实机测试暴露出三大核心问题：

1. **性能瓶颈与前序变更回退**：
   - 进档与 3D 世界运行期间产生约 **8 亿次** `HLT` Thunk 陷入（`memcmp`/`memcpy`/`memmove`/`strcmp`/`strlen`/`memset` 占 50.66%、`malloc`/`free` 占 33.81%、`pthread_mutex`/`pthread_getspecific`/TLS 占 11.48%）；
   - `HLT #id` 命中 Dynarmic `UnallocatedEncoding -> ReturnToDispatch`，每次陷入强制执行完整 C++ 块表哈希查找；`fastmem_address_space_bits = 47` 在每条访存指令前发射额外移位与分支；`fastmem_exclusive_access = false` 令每次原子操作陷入全局锁；
   - `FastmemArena` 在大块频繁 `DecommitRegion` 后触发 `kMaxRetiredSnapshots = 4096` 上限，导致 `active_snapshot_` 永久失效并关闭线程本地 MRU 缓存；工作线程代码缓存缩小至 `24 MiB` 触发抖动重编译；`options.txt` 的 `gfx_ne_vsync:1` 经 `wglSwapIntervalEXT(1)` 引起 VSync 掉帧悬崖。
2. **`TouchEmulation`（模拟触控）不可用与轴读取缺陷**：
   - `GameActivityMotionEvent_fromJava` 通过 `CallFloatMethodV`（AAPCS64 `va_list`）调用 `MotionEvent.getAxisValue(II)F`，而 `FakeJvm` 误将 `x3` 指针当作整型 `axis` 参数导致所有触控与鼠标坐标/增量/滚轮均返回 `0.0f`；
   - `CreateMotionEvent` 未隔离 `TouchEmulation` 标志，向触控事件注入 `SOURCE_MOUSE` / `TOOL_TYPE_MOUSE` 与非零 `buttonState`/`actionButton`，且 `onTouchEventNative` 缺失 `s0`/`s1`（`precisionX/Y = 1.0f`）。
3. **`--launch-mode lobby-mock` 无法进入真实 `CocosUI` 大厅**：
   - `LoginStateMachine`（Stage 2 `ReqServerlistStage`、Stage 5 `PatchListStage`、Stage 14 `UserAuthCheckStage`、Stage 15 `ReQWebGrayStage`）通过 `libHttpClient.Android.so` 经 Java `com/xbox/httpclient/HttpClientRequest` 发起 HTTP 请求，此前 `FakeJvm` 未桥接该类；
   - `SdkCallback.nativeLoginDone` 在 `Engine Ready` 立即派发跳过了 Stage 2；`ThreadGroup.getParent()` 未返回 `null`、`getSdkUid()` 为空；`--cocos-surface auto` 未在 `lobby-mock` 激活 `CocosUI` RNGL 表面；`libcurl` 缺少 `socketpair` 与可选开发 CA 挂载。

## 2. 决策

### 2.1 零陷入原生 AArch64 微库与 Dynarmic 200-FPS 代码生成（`src/thunk/arm64_inline/`、`src/jit/dynarmic/`）

- **W^X `RX` 原生 AArch64 内联代码池（`ThunkTable::RegisterInlineArm64`）**：
  - 在 `FastmemArena` 内独立分配 64 KiB W^X `RX` 内联代码区，`FindStubAddr` 优先返回内联入口 VA，`LookupByStubAddr` 在双池上支持区间二分符号化，`FindThunkId` 保留慢路径索引；
  - 将热点内存/字符串（128-bit NEON/64-bit `memcpy`/`memmove`/`memset`/`memcmp`/`memchr`/`strlen`/`strnlen`/`strcmp`/`strncmp`/`strcpy`/`strchr`）、22 项单指令硬件浮点数学、TLS/守卫（`pthread_self`/`equal`/`gettid_np`/`__errno`/`__cxa_guard_acquire`/`pthread_once`/`pthread_getspecific`）、非争用 LL/SC `pthread_mutex_lock/trylock/unlock` 与基于 `tpidr_el0 + 0x1000` 的 `<= 512 B` 线程本地小对象 `malloc`/`free` 全部下沉为原生 ARM64 机器码（零陷入），退出时经 `FlushBionicThreadHeapCache` 归还分片。
- **`SVC #(0x8000 | id)` RSB 零查找分派与 64-bit Fastmem / 原子直通**：
  - 8 字节桩与慢路径尾部由 `HLT #id` 切换为 `SVC #(0x8000 | id); RET`（保留 `SVC #0` 供 Linux 系统调用与 `HLT #0` 供返回哨兵），`FastmemCallbacks::CallSVC` 在 `(swinum & 0x8000U)` 时直接分派且不覆写 PC，保持 Dynarmic x64/Oaknut RSB 100% 命中；
  - 启用 `fastmem_address_space_bits = 64`（消除每条访存指令的移位与分支，越界由硬件 `#PF/#GP` 经 SEH 安全接管）、x64 平台配对启用 `fastmem_exclusive_access = true` 与 `Unsafe_IgnoreGlobalMonitor`（原生 `lock cmpxchg`）、恢复 `64 MiB` 延迟提交工作线程代码缓存并开启 `DYNARMIC_IGNORE_ASSERTS ON`。
- **内存回收与 GPU/资产无抖动调优**：
  - `FastmemArena` 合并相邻同权限 `MappingRecord` 并提升快照回收预算；大块分配器增加 `48 MiB` 热 RW 回收池（仅对 `> 4 MiB` 或超预算块执行 `DecommitRegion`）；
  - `ApkAssetStore` 调优至 `48 MiB / <= 256 KiB` LRU + 零拷贝 `IAssetProvider::ReadAssetShared` + `thread_local` 读缓冲；`Win32DesktopGraphicsBackend` 强制 `wglSwapIntervalEXT(0)`、发布态零同步 `glGetError()`、栈上 GL 对象数组、O(1) sRGB 稠密标志与扩展光栅/着色器位置缓存。

### 2.2 精确 `TouchEmulation` 与 `NativeKbMouse` 输入管线（`src/jni/`、`src/thunk/graphics/win32/`）

- 修复 `FakeJvm::Impl::TryHandleInputEventGetterLocked` 的 `getAxisValue` 通过 `ReadJniArgsLocked(st, style, first_reg, 2)` 正确解码 AAPCS64 `va_list`；
- 在 `TouchEmulation` 模式下由 `MainActivityBridge` 严格维护 `touch_down_active` 状态机，仅输出 `ACTION_DOWN (0) -> ACTION_MOVE (2)* -> ACTION_UP (1)`，屏蔽悬停/滚轮/非主键，强制 `source = 4098`、`toolType = TOOL_TYPE_FINGER (1)`、`pointerId = 0`、`buttonState = 0`、`actionButton = 0`，并通过 `ICpuBackend::SetPendingFloatArgs(1.0f, 1.0f)` 传入 `precisionX/Y`；
- 新增 `--input-mode <native|touch>` CLI 参数，同步 `hasHardwareKeyboard()` 与窗口标题模式提示 `[KB+Mouse | F8]` / `[Touch | F8]`，并在 `Win32InputQueue` 消除 `F8` 捕获竞态与拖拽粘连。

### 2.3 解耦的 `libHttpClient.Android.so` 桥接与真实 `CocosUI` 大厅引导（`src/jni/lobby/`、`src/runtime/launcher/`）

- 在 `src/jni/lobby/jni_http_client.cpp` 实装 `com/xbox/httpclient/HttpClientRequest` / `HttpClientResponse` 全量 JNI 桥接（含 `nativeRead`/`nativeWrite`/`OnRequestCompleted`/`OnRequestFailed`，利用 `IGuestCallbackInvoker::InvokeGuestCallbackEx` 传递 7 参数），所有请求在释放锁后委托至 L4 `ILauncherBridge::ExecuteHttpRequest`（`local_http_client.hpp` 严格经 `GuardMockEndpoint` 仅连本机/opt-in LAN `--mock-proxy`，零第三方代理耦合）；
- `SdkCallback.nativeLoginDone` 延迟至 `LoginStateMachine` 进入登录阶段（Stage 10–12 / `unisdkLogin`）触发，保障 Stage 2 `ReqServerlistStage` 正常执行；补齐 `getSdkUid`、`ThreadGroup.getParent() -> null`、`getMacAddress`/`getMachineCode`/`getNetworkISP`/`getRomSize`；
- 在 `--launch-mode lobby-mock` 下默认由 `--cocos-surface auto` 激活 `CocosUI` RNGL 表面，新增通用 `--mock-ca-cert <path.pem>` 挂载至 `/system/etc/security/cacerts/nemc-mock-ca.pem` 与 `SSL_CERT_FILE`，并补齐 Bionic 回环 `socketpair` 支持 `libcurl`。

## 3. 验证与影响

- 所有改动严格遵守 6 层 DAG、`<= 350` 行文件规模与 `<= 8` 文件叶子目录门禁，零 GPL 依赖、零官方认证绕过；
- `tests/test_m11_live.cpp` 与 `tests/test_m11_lobby.cpp` 在 `win-msvc-release` 与 `win-msvc-dynarmic` 双预设下 100% 覆盖原生 ARM64 零陷入快路径（实测 `thunk_calls == 0`）、AAPCS64 `va_list` `MotionEvent` ABI、严格 `TouchEmulation` 状态机、`--mock-ca-cert` 挂载、`libHttpClient` 双向流回调与回环 `socketpair`。
