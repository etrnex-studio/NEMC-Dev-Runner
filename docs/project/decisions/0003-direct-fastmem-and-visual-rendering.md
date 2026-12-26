# ADR-0003：0 偏移硬件 Fastmem、无锁 Win32 VEH 协同恢复、GLSL ES→GL33 实时渲染与帧缓冲截图

> 状态：已接受 · 日期：2026-12-25 · 关联：[ADR-0001](0001-runtime-architecture.md) · [ADR-0002](0002-threading-and-window-backend.md) · [分层架构总览](../../architecture/overview.md)

## 1. 背景

在多线程 AGDK `GameActivity` 与 WGL/ANGLE 桌面图形管线打通后，全回调内存访问（`fastmem_pointer = std::nullopt`）与未经翻译的 WGL 着色器转发构成了核心瓶颈与渲染真实性缺口：

1. **内存访问开销**：每次 ARM64 访存均经 C++ 虚回调加锁校验，限制了多线程 `.material.bin` 资产解包与着色器编译吞吐，使引擎难以在合理时间内到达 `Engine Ready`。
2. **Fastmem 故障安全恢复**：开启 0 偏移直访后，Guest 访问空指针、未提交的 `Prot::None` 保留页（如 V8 指针压缩笼）或只读/可执行代码页会触发硬件 `EXCEPTION_ACCESS_VIOLATION`；必须在不引入锁/堆分配的前提下安全拦截与分类，确保宿主进程永不崩溃。
3. **WGL 实时着色器编译真实性与可观测画面**：桌面 OpenGL 3.3+（WGL）不原生接受 `#version 300 es` / `#version 100` 与 `precision` 限定符，而 UBO 桩与 `HeadlessGLES3` uniform 反射缺失会导致实际绘制缺少 uniform 数据且无法验证帧缓冲输出。

## 2. 决策

### 2.1 0 偏移 47-bit 硬件 Fastmem 与无锁 Win32 VEH + Dynarmic SEH 协同恢复

- **Dynarmic 0 偏移配置（`src/jit/dynarmic/dynarmic_fastmem_veh.hpp`）**：
  - 主线程与所有后台 Guest 线程默认启用 `uc.fastmem_pointer = std::optional<std::uintptr_t>{0}`（`r13 = 0`，直接生成 `[r13 + vaddr]` 原生访存）、`uc.fastmem_address_space_bits = 47`、`uc.silently_mirror_fastmem = false`（高位非法地址经 `shr tmp, 47; jnz abort` 直接进入回调拦截，禁止静默镜像）、`uc.recompile_on_fastmem_failure = true`、`uc.check_halt_on_memory_access = true`（仅在慢速异常路径发射检查，热路径零额外指令）。
  - 保持 `uc.fastmem_exclusive_access = false`，让 LL/SC 独占访问继续通过 `ExclusiveMonitor` 与已验证的原子 CAS 回调执行，兼顾多核正确性与常规访存原生性能。
  - 提供 CLI 开关 `--no-fastmem`（对应 `EngineOptions::enable_direct_fastmem`），支持 `0-offset-direct` 与 `checked-callbacks` 的端到端 A/B 吞吐对比。
- **无锁 Win32 VEH 与 Dynarmic 内建 SEH 协同**：
  - `FastmemArena` 通过原子 `ReservedBase()` / `ReservedEnd()` / `IsInReservedRange()` 提供零锁、零分配的地址域判定。
  - `FastmemVehRegistry` 注册引用计数的 `AddVectoredExceptionHandler(1, ...)`，仅通过线程局部执行深度标记与原子统计记录 `EXCEPTION_ACCESS_VIOLATION` 分类（arena 内/外、读/写、最后故障地址），**严禁获取互斥锁、分配堆内存或写日志**，并始终返回 `EXCEPTION_CONTINUE_SEARCH`，交由 Dynarmic 通过 `RtlAddFunctionTable` 注册的 Windows x64 SEH 句柄完成精确的寄存器保护 `FakeCall` 重定向，落入 `FastmemCallbacks::ReportMemoryFault(..., HaltReason::MemoryAbort)` 输出符号化 PC/LR/SP/BT 后干净停机。

### 2.2 GLSL ES 1.00/3.00 → Desktop GLSL 3.30 Core 翻译、诚实 GPU 遥测与 UBO 转发

- **仅在 WGL 回退路径启用翻译（`src/thunk/graphics/shader/glsl_es_translator.cpp`）**：
  - 当动态加载 ANGLE（`libEGL.dll` / `libGLESv2.dll`）时原样透传原生 GLSL ES；当运行于 WGL OpenGL 3.3+ 时，将 `#version 300 es` / `#version 100` 翻译为 `#version 330 core`（去除 `precision`/`highp`/`mediump`/`lowp`、重写 `attribute`/`varying`/`gl_FragColor`/`texture2D`/`textureCube`/`samplerExternalOES`、保留 `layout(location=...)`）。
  - 桌面 Core Profile 下自动维护默认 VAO，避免 Guest 绑定 VAO `0` 导致绘制丢弃。
- **诚实 GPU 编译/链接遥测与完整 UBO 转发**：
  - `Win32DesktopGraphicsBackend` 真实查询驱动 `glGetShaderiv(GL_COMPILE_STATUS)` 与 `glGetProgramiv(GL_LINK_STATUS)`，通过 `GraphicsStats` 如实报告 `gpu_shaders_compiled`、`gpu_shaders_failed`、`gpu_programs_linked`、`gpu_programs_failed`，绝不伪造编译成功。
  - 实现 `glGetUniformBlockIndex`、`glUniformBlockBinding`、`glBindBufferBase`、`glBindBufferRange`、`glGetActiveUniformBlockiv`、`glGetActiveUniformBlockName` 的 Guest↔Host 句柄转换与真实转发；同时在 `HeadlessGLES3` 中通过 `glsl_reflection.hpp` 在链接阶段解析声明的 `uniform`/`attribute`/UBO 块，修复无头模式 `GL_ACTIVE_UNIFORMS` 反射为 0 的问题。

### 2.3 渲染线程帧缓冲捕获与零依赖 24-bit BMP 截图 CLI

- 在 `IGraphicsBackend` 新增 `ReadFramebufferRgba(out_w, out_h, out_rgba)`，约定输出自顶向下（`row 0 = top`）的 RGBA8888 缓冲区。
- `Win32DesktopGraphicsBackend` 通过 `Win32FrameCapture` 在 Guest 渲染线程执行 `SwapBuffers` 前自动以 `glReadPixels(GL_RGBA, GL_UNSIGNED_BYTE)` 捕获 FBO 0（保存并恢复 `GL_READ_FRAMEBUFFER` 与 `GL_PACK_ALIGNMENT`，垂直翻转并加锁缓存最新有效画面），避免主线程跨线程争夺 OpenGL 上下文。
- `RuntimeEngine::Run` 与 CLI `--screenshot <path.bmp>` 在销毁表面前读取快照，使用零依赖 `src/runtime/bmp_writer.hpp` 编码 24-bit BMP 并输出非黑像素占比与唯一颜色数。

## 3. 后果与约束

- **正面**：在不破坏严格 W^X 与 6 层 DAG 边界的前提下，实现数倍 ARM64 JIT 吞吐提升，使真实开发版 `libminecraftpe.so` 在 1 分钟内完成全量资产与着色器加载并自然到达 `Engine Ready: YES`，在桌面 WGL 上以 100% 着色器编译/链接通过率输出清晰可验证的实时画面。
- **约束**：Win32 VEH 回调函数内不得引入任何锁、内存分配或非异步安全调用；`DynarmicBackend` 销毁或重置时必须先停止并汇合全部工作线程，再释放 VEH 租约与 `FastmemArena`；临时截图文件仅限写入被忽略的本地缓存或临时目录，严禁入库。
