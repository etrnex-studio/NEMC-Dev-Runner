# ADR-0001 核心运行时架构选型

- 状态：已接受
- 日期：2026-12-25
- 决策者：项目架构组

## 背景与实测依据

对官方开发版安装包 `dev_launcher_3.11.100.303923.apk`（ARM64 `arm64-v8a`）执行静态 ELF64 审计与依赖闭包分析后，得到以下关键实测事实：

1. **标准未加壳 ELF64 与 9-lib 核心闭包**：`libminecraftpe.so` 为标准未加密 ELF64，通过 `DT_NEEDED` 传递闭包共需加载 **9 个核心 Guest `.so`**（`libc++_shared`、`libPhysXFoundation`、`libPhysXCommon`、`libPhysXCooking`、`libPhysX`、`libfmod`、`libHttpClient.Android`、`libPlayFabMultiplayer`、`libminecraftpe`），其余 20 个商业大厅/直播/语音/渠道 SDK `.so` 可在 Phase 1 安全跳过。
2. **重定位与异常展开规模**：9 模块合计包含 **1,089,531** 条 `RELA` 重定位项，`.eh_frame` 达 **37.7 MiB**，要求链接器维护完整的 `dl_iterate_phdr` 注册表并严格处理数据符号与函数符号分离。
3. **系统库 Thunk 边界清晰**：核心闭包仅依赖 **9 个 Android 系统/NDK 库**（`libc.so`、`libm.so`、`libdl.so`(5)、`liblog.so`(4)、`libstdc++.so`、`libz.so`、`libEGL.so`(19)、`libGLESv2.so`(82)、`libandroid.so`(46)）。
4. **入口为 `JNI_OnLoad` + `MainActivity`**：引擎并非仅靠裸 `ANativeActivity_onCreate` 启动，而是导出 `JNI_OnLoad` 与 `MainActivity` 相关的 **87 个 `Java_*`** 原生方法。
5. **静态编入 Python 2.7 与 Apple Silicon 约束**：`libminecraftpe.so` 静态链入 Python 2.7（含高频间接跳转的 `PyEval_EvalFrameEx`）；指令扫描同时检出 **227,885** 条 `mrs Xt, tpidr_el0` 与 **1,700+** 处 `x18` 引用，意味着 macOS Apple Silicon 无法依赖原始指令直跑（XNU 限制 `tpidr_el0` 且保留 `x18` 并采用 16KB 页）。

## 备选方案

1. **核心语言**：
   - *C++20 + CMake*：与 `azahar-emu/dynarmic`、ANGLE、SDL3、Win32 VEH / POSIX `SIGSEGV` 原生同语言，热路径零 FFI 阻抗。
   - *Rust + C++ FFI*：内存安全优势明显，但在 Dynarmic 回调、Fastmem 异常恢复与 Thunk 桩解包热路径会引入额外 FFI 胶水与构建复杂度。
2. **CPU 执行引擎**：
   - *`azahar-emu/dynarmic`（0BSD）*：活跃维护的 C++20 ARM64→x86_64 与 Oaknut ARM64→ARM64 JIT，宽松 0BSD 许可，支持 0 偏移 Fastmem 与内联控制流优化。
   - *QEMU / Unicorn（GPL-2.0-only）*：与 Apache-2.0 及 GPL-3.0 均不兼容，且 TCG 在 C++ 虚函数与 Python 解释器循环上性能显著落后。
   - *全量静态二进制翻译（SBT）*：面对 150–300MB+ 剥离符号的 C++ 引擎存在 CFG 恢复不全与 BYOB 违法分发风险，不作为主引擎。
3. **内存模型与 Thunk 机制**：
   - *0 偏移低 47-bit 规范地址 Fastmem（`fastmem_pointer = nullptr`）+ 8 字节 `HLT #id; RET` 桩*：Guest 指针即 Host 指针，ANGLE/zlib/I/O Thunk 零拷贝直连，且 8B 桩直接携带 `thunk_id` 免哈希查表。
   - *基址偏移 Arena + 软件页表翻译*：每次内存读写与 Thunk 指针参数均需加减基址或查表，增加寄存器压力与拷贝开销。

## 决策

1. **工程技术栈与许可证**：采用 **C++20 + CMake（>= 3.24）**，项目主体采用 **Apache-2.0** 协议，全依赖链路限定在宽松许可白名单（`0BSD` / `MIT` / `Apache-2.0` / `BSD-2/3-Clause` / `Zlib` / `BSL-1.0`）。
2. **CPU 执行后端**：
   - Windows / Linux x86_64：采用 **`azahar-emu/dynarmic`（0BSD）**，构建期可通过 `NEMC_ENABLE_DYNARMIC` 切换真实 JIT 后端与无依赖桩后端以便快速回归测试；
   - Linux ARM64：支持同构原生直跑；
   - macOS Apple Silicon：默认采用 Dynarmic Oaknut ARM64→ARM64 轻量 JIT 统一解决 `tpidr_el0`、`x18` 与 16KB 页对齐冲突。
3. **0 偏移低 47-bit Fastmem 与严格 W^X**：统一在宿主低 47-bit 规范地址空间保留匿名虚拟内存（`fastmem_pointer = nullptr`），段写入使用 `RW`，执行前切换 `RX`/`RO`；JIT 代码缓存遵循无常驻 `RWX` 的双映射 / `MAP_JIT` 策略。
4. **8 字节 `HLT #id; RET` Thunk 与数据符号分离**：函数符号统一映射到 `RX` 桩池的 8B 机器码（`0xD4400000 | (id << 5)` + `0xD65F03C0`，`id = 0` 保留为 `CallGuestFunction` 返回哨兵）；数据符号（`stderr`/`stdout`/`stdin`/`environ`/`_ctype_` 等）在 `FastmemArena` 分配真实 Guest 读写/只读内存。
5. **Phase-1 `MainActivity` JNI 引导 + `ILauncherBridge` 扩展缝**：实现标准 `JavaVM` / `JNIEnv` 虚表与 `RegisterNatives` 捕获表，驱动 `JNI_OnLoad` 与 `MainActivity` 原生入口；Phase-2 启动器交互能力经 `ILauncherBridge` 抽象隔离。

## 后果

- **收益**：
  - 许可证完全洁净，无 GPL 传染风险，利于社区协作与未来跨平台签名分发；
  - 0 偏移 Fastmem 令 `memcpy`/文件 I/O/OpenGL 缓冲区与纹理上传实现零拷贝，并释放 1 个 x86_64 通用寄存器；
  - 8B `HLT` 桩与 6 层清晰 DAG 使 Bionic/NDK/EGL 垫片可以按子域模块化演进与独立单测。
- **代价与约束**：
  - 所有暴露给 Guest 的 Host 侧数据结构（栈、堆、Bionic TLS、FakeJVM 虚表、数据符号）必须分配在 `FastmemArena` 内并经过严格范围校验；
  - 必须由自动化门禁（`tools/check_repo_gates.py`）持续守护层间依赖、许可证白名单与 450 行文件规模上限，防止 Bionic 垫片膨胀为巨石文件。
