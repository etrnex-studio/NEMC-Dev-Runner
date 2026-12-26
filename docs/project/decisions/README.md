# 架构决策记录（ADR）

> 状态：生效

本目录记录 NEMC-Dev-Runner 中影响深远、变更代价高的核心技术决策。已接受的 ADR 作为历史记录保留，不直接覆写；若后续推翻或演进，须新增 ADR 并在本索引注明取代关系。

| 编号 | 标题 | 状态 | 日期 |
| ---- | ---- | ---- | ---- |
| [0001](0001-runtime-architecture.md) | 核心运行时架构：C++20/CMake、Apache-2.0、Dynarmic(0BSD)、0 偏移 Fastmem、8B HLT Thunk 与 MainActivity JNI 引导 | 已接受 | 2026-12-25 |
| [0002](0002-threading-and-window-backend.md) | 多线程 Guest 执行、AGDK GameActivity 引导与桌面窗口图形后端 | 已接受 | 2026-12-25 |
| [0003](0003-direct-fastmem-and-visual-rendering.md) | 0 偏移硬件 Fastmem、无锁 Win32 VEH 协同恢复、GLSL ES→GL33 实时渲染与帧缓冲截图 | 已接受 | 2026-12-25 |
| [0004](0004-performance-and-world-entry.md) | 热路径无锁性能优化、L0 路径单一真源、存储迁移消警与嵌入式 Python 2.7 本地世界入口 | 已接受 | 2026-12-25 |
| [0005](0005-scalable-allocator-and-3d-world-bringup.md) | 32 分片多线程 Guest 堆分配器、零拷贝资产 I/O、3D 世界 GLES3 完备性与零残留线程优雅退出 | 已接受 | 2026-12-25 |
| [0006](0006-m10-perf-input-and-lobby-mock.md) | 热 JIT 池与无周期计数看门狗、磁盘着色器缓存、资产 LRU、原生鼠标准心锁定与通用 `--mock-proxy` 大厅桥接 | 已接受 | 2026-12-25 |
| [0007](0007-m11-zero-trap-arm64-touch-and-real-lobby.md) | 零陷入原生 AArch64 Bionic 微库、SVC RSB 分派、64-bit Fastmem、可用触控模拟与真实 `CocosUI` 大厅桥接 | 已接受 | 2026-12-25 |
| [0008](0008-m12-shared-jit-cache-and-tier2-fastpaths.md) | 共享多核 JIT 缓存与持久化、PIC GL 状态影页、`libc++` 零陷入内联与时间优先 I/O 加速 | 已接受 | 2026-12-25 |
| [0009](0009-direct-launch-mode-and-ime.md) | 三模式网络架构、按需 Win32 中文输入法与轻量化 Windows CI 分发 | 已接受 | 2026-12-26 |
