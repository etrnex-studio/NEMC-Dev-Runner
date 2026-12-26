# ADR-0005：32 分片多线程 Guest 堆分配器、零拷贝资产 I/O、3D 世界 GLES3 完备性与零残留线程优雅退出

> 状态：已接受 · 日期：2026-12-25 · 关联：[ADR-0004](0004-performance-and-world-entry.md) · [分层架构总览](../../architecture/overview.md)

## 1. 背景

在打通默认 `CocosUI` 启动与 `--enter-world` 本地进档后，真包长稳剖析揭示了阻止顺畅进入可交互第一人称 3D 世界（`hud_screen`）与洁净退出的四类核心瓶颈：

1. **多线程并发分配与资产 I/O 串行化**：
   - `libminecraftpe.so` 进档建图阶段并发拉起 60+ Guest 线程，单把全局堆互斥锁在区块生成与实体创建期成为严重争用点；
   - 进档期 `AAssetManager` 执行近 9.9 万次打开与 3.26 万次读取（288.9 MiB），原实现全程持有全局锁且每次重新 `CreateFileW` + 逐位 Inflate；
   - `FastmemCallbacks::HandleHltThunk` 每次 HLT 调用均查 `IsCommitted` 区间并无条件拷贝 31 个通用寄存器与 `V0–V7` 向量寄存器。
2. **3D 实体与地形渲染期 `eglGetProcAddress` 缺失**：
   - 进入 `hud_screen` 后，RenderDragon `ShaderConstantOGLMatrix3x4` 通过 `eglGetProcAddress` 解析 `glUniformMatrix3x4fv` 及相关 GLES 3.0 入口；缺失符号返回 `NULL` 导致渲染线程跳转 `PC=0x0`；同时 `GL_HALF_FLOAT_OES` 属性标准化、3D 压缩纹理数组与 `GL_OES_mapbuffer` 扩展声明需与桌面 OpenGL 对齐。
3. **退出期线程池条件变量死锁（22 条工作线程被迫 `detach`）**：
   - 原 `pthread_cond_wait` 在检测到 `IsStopRequested()` 返回 `EINTR` 时保留了互斥锁持有态，随后 `HandleHltThunk` 立即中止线程导致互斥锁永不释放；同池其余等待线程卡死在 `std::condition_variable_any::wait_for` 内部重锁阶段，被迫在 1.5s 超时后分离。
4. **`hud_screen` 到达感知、智能截图与桌面键鼠控制**：
   - 缺少基于 `MainActivity.setRuntimeMsg` `top_screen` 的 `hud_screen` 状态追踪与进档后稳定抓帧时机；无按键鼠标移动误报为触屏拖拽。

## 2. 决策

### 2.1 32 分片 O(1) 多线程 Guest 堆分配器与零拷贝资产读取

- **32 分片 O(1) 隔离分箱分配器（`src/thunk/bionic/mem/{bionic_heap_types.hpp,bionic_heap.hpp,bionic_mem.cpp}`）**：
  - 按线程哈希映射至 32 个独立分片，分片内采用隔离分箱 O(1) 空闲链表；每个块头携带原子属主分片标记（`owner_shard`），确保跨线程 `free` / `realloc` / `malloc_usable_size` 始终无竞争路由至属主分片，并在分片锁外向 `FastmemArena` 申请新 Slab。
- **零拷贝并发资产 I/O 与快速 Inflate（`src/byob/{apk_asset_store.cpp,inflate.hpp}`、`src/thunk/android/asset_manager_shim.cpp`）**：
  - `ApkAssetStore` 在 Windows 使用持久化只读 `MapViewOfFile`（配合 `ReadFile+OVERLAPPED`/`pread` 回退），实现 60+ 线程无锁并发读取；`AssetManagerState` 在调用 `ReadAsset()` 前释放互斥锁；`inflate.hpp` 引入 9-bit Huffman 查表与 32-bit 位流快速填充；`SandboxFs` 细化至按 fd 独立加锁。

### 2.2 JIT 热路径优化与 128 并发核槽位

- **O(1) 封印桩池分派与按需 FP 寄存器封送（`src/jit/dynarmic/dynarmic_callbacks.{hpp,cpp}`、`include/nemc/thunk/thunk_table.hpp`）**：
  - `FastmemCallbacks` 缓存 `sentinel_va_` 与封印后的 `ThunkTable` 连续桩池区间 `[stub_pool_base_, stub_pool_end_)`，在 `ExceptionRaised` 中以一次区间判断 + 右移 3 位直接定位 `ThunkId`，消除每次 HLT 的 `IsCommitted` 二分查找与 4B `memcpy`；
  - `ThunkDescriptor` 新增 `uses_fp` 元数据位与无锁 `ThunkTable::ThunkUsesFp(id)`，纯整型高频 Thunk（堆分配、同步原语、时钟、字符串、资产读取等）跳过全部 `V0–V7` 向量寄存器封送，且仅同步 `X0–X8` 参数/间接返回寄存器。
- **并发槽位扩容（`src/jit/dynarmic/dynarmic_backend_internal.hpp`）**：将 `kMaxProcessorSlots` 从 `64` 提升至 `128`，避免多线程建图期触及 `ExclusiveMonitor` 上限。

### 2.3 3D 地形/实体 GLES 3.0 完备性

- 在 `src/thunk/graphics/thunks/{egl_gles_thunk.cpp,gles_3d_thunk.hpp}` 与桌面/无头图形后端中：
  - 实装 GPU 透传 `glUniformMatrix{2x3,3x2,2x4,4x2,3x4,4x3}fv`、`glVertexAttribI4{i,iv,ui,uiv}`、`glCopyTexSubImage3D`、`glGetFragDataLocation`、`glSamplerParameter{fv,iv}`、`glCompressedTexImage3D`/`SubImage3D`（含逐层 ETC2 软件回退）、`glCopyBufferSubData` 与 `glVertexAttrib{1,2,3}fv`；
  - `eglGetProcAddress` 增加 `EXT`/`OES`/`KHR`/`ARB`/`ANGLE` 后缀剥离回退，并在 `Seal()` 前预注册 GLES 3.0 核心入口与调试/查询桩；
  - 标准化 `GL_HALF_FLOAT_OES` → `GL_HALF_FLOAT`，移除未实现的 `GL_OES_mapbuffer` 能力通告，并在 `glsl_es_translator.cpp` 中清理 3D 纹理数组扩展声明，保持 `gpuFail = 0`。

### 2.4 零残留线程优雅退出与 `hud_screen` 交互闭环

- **可中断 `CondState` 与广播唤醒（`src/thunk/bionic/sync/bionic_pthread_sync.hpp`、`include/nemc/thunk/bionic_shim.hpp`、`src/runtime/{engine.cpp,engine_run.cpp}`、`src/jit/dynarmic/dynarmic_threads.cpp`）**：
  - 以自定义 `CondState`（显式释放 Guest 互斥锁、等待序列号与可中断定时重锁）替代 `std::condition_variable_any`，彻底消除停止期持锁线程中止引发的级联死锁；
  - 停机时严格按 `RequestStopAllThreads()` → `WakeAllAndroidLoopers()` → `WakeAllBionicSync()` → `JoinAllThreads()` 顺序执行，并在 `GuestThreadStats` 记录 `threads_detached_on_shutdown`。
- **`hud_screen` 追踪、智能截图与桌面键鼠（`src/jni/platform/jni_app_platform.cpp`、`src/runtime/world_progress.hpp`、`src/jni/activity/main_activity_bridge.cpp`、`src/jni/jvm/jni_input_events.cpp`）**：
  - 从 `MainActivity.setRuntimeMsg` 实时解析 `top_screen` 并在抵达 `hud_screen` 时记录 `time_to_in_world_ms`、隐藏遮挡层并触发稳定 3D 帧截屏；
  - 区分无按键悬停（`ACTION_HOVER_MOVE` + 鼠标源）与按键拖拽（`ACTION_MOVE`），配合 `WASD`/空格/Shift/Esc 键盘透传。

## 3. 实测验证结果

基于本地 BYOB 官方开发版 APK（`3.11.100.303923` / SemVer `1.26.20`）窗口模式 `--launch-mode cocos-ui --enter-world` 实测对比：

| 指标 | 优化前基线（180s） | 优化后实测（150s 窗口） | 变化 |
| ---- | ------------------ | ----------------------- | ---- |
| `Engine Ready` 耗时 | `33,679–34,312 ms` | **`18,820 ms`** | **缩短 45%（1.82×）** |
| 进入 3D 世界 `hud_screen` 耗时 | `~175,000 ms`（179.2s 故障） | **`90,522 ms`**（持续稳定 60s+） | **提速 ~1.93×，0 故障** |
| JIT 吞吐 | `397–444 M ticks/s` | **`650.82 M ticks/s`** | **+47% ~ +64%** |
| 窗口平均帧率 / p95 | `60.6–73.5 FPS` | **`74.92 FPS` / `20.11 ms`**（含 852,813 次 3D 绘制） | 稳态流畅渲染 |
| GPU 着色器 / 程序 | `483/483` / `259/259` | **`483/483`（0 fail） / `259/259`（0 fail）** | `gpuFail = 0` |
| `eglGetProcAddress` 命中 | `0/137`（`PC=0x0` 崩溃） | **`31/44`**（0 崩溃） | 消除 3D 渲染空指针跳转 |
| 退出时强行分离线程数 | `22` / `61` | **`0` / `61`（61/61 全部洁净回收）** | **0 残留线程** |
| Fastmem VEH 故障 | `0` | **`0`** | 0 宿主崩溃 |

## 4. 后续演进

- 在完成 3D 世界稳定进入与零残留退出后，后续性能演进将围绕世界加载各阶段耗时剖析与世界内稳态帧率（如线程间 JIT 代码缓存开销、高频热路径与 GL 状态批处理）持续推进。
