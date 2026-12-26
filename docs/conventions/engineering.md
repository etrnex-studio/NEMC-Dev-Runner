# C++20 工程与测试规范

> 状态：生效 · 配套门禁：[`tools/check_repo_gates.py`](../../tools/check_repo_gates.py)

## 1. 语言标准与编译器门禁

- **C++20 严格模式**：`CMAKE_CXX_STANDARD 20`、`CMAKE_CXX_STANDARD_REQUIRED ON`、`CMAKE_CXX_EXTENSIONS OFF`。
- **零警告红线**：本项目自有代码在以下告警级别下必须 **0 error、0 warning**：
  - MSVC / `clang-cl`：`/W4 /permissive- /utf-8 /Zc:__cplusplus`
  - GCC / Clang：`-Wall -Wextra -Wpedantic`
- 第三方外部依赖（如 `FetchContent` 引入的 `dynarmic`、`SDL3`）通过 `SYSTEM` 头文件或独立 target 隔离，不得为了屏蔽第三方警告而放宽本项目告警等级。
- 避免平台专有未定义行为：涉及字节序、位宽与 Guest ABI 结构体时一律使用 `<cstdint>` 固定宽度类型（`std::uint32_t`、`std::uint64_t` 等）与 `static_assert(sizeof(...))` 断言。

## 2. SPDX 许可头与模块注释

### 2.1 强制 SPDX 许可头

- 所有 `.hpp` / `.h` / `.cpp` / `.cc` 文件**第 1 行**必须是：
  ```cpp
  // SPDX-License-Identifier: Apache-2.0
  ```
- 所有 `CMakeLists.txt` 与 `tools/*.py` 文件须在第 1 行（或 `#!/usr/bin/env python3` 后的第 2 行）声明：
  ```cmake
  # SPDX-License-Identifier: Apache-2.0
  ```

### 2.2 简洁模块头注释与行内注释纪律

- **模块头注释（1–3 行上限）**：新增或重构的 `.hpp`/`.cpp` 建议紧跟 SPDX 行下方写 **1 至 3 行**简明注释，交代本文件职责与关键不变量（例如地址空间约定或线程安全要求）；**绝不超过 3 行**。复杂架构说明写入 `docs/` 并在注释中指路。
- **注释只解释“为什么与约束”**：解释 ABI 偏移、W^X 时序、Bionic 结构体布局陷阱或锁顺序，不复述显而易见的代码。
- **禁止写入源码注释的内容**：
  - 临时开发过程记录、阶段编号、日期署名或“待验证”等非代码事实；
  - Markdown 标题（`##`）、警告符号（`⚠`）或长分隔横线（`========`）；
  - 注释掉的废弃代码（需要找回时查阅 Git 历史）。
- `TODO` 必须附带可追踪标识（如 `// TODO(#42): ...`），禁止无主悬空 `TODO`。

## 3. 文件规模与函数复杂度上限

| 指标 | 阈值 | 超出处理 |
| ---- | ---- | -------- |
| 单个 `.hpp` / `.cpp` 文件行数 | **450 行硬上限**（门禁报错；显式豁免表上限 600 行） | 按子域拆分为独立模块（建议 150–400 行/TU）；**严禁通过删空行或单行多语句压缩排版凑数** |
| 单个函数体 | 建议 ≤ 80 行 | 提取有语义的辅助函数或改用查表分派 |
| `src/` 单个叶子目录 C/C++ 文件数 | **>8 个警告，>12 个硬上限**（门禁报错） | 公开头文件 `include/nemc/<layer>/` 保持扁平稳定，私有实现按 `src/<layer>/<subsystem>/<subdomain>/` 语义分组拆分并保留有辨识度的文件名 |

- **语义子目录拆分范例**：公开 API 出口 `include/nemc/<layer>/` 维持扁平门面；私有实现按子系统与子域语义组织，例如 `src/thunk/bionic/{mem,string,io,sync,sys}/`、`src/thunk/graphics/{thunks,headless,win32}/`、`src/jit/{dynarmic,syscall}/`、`src/jni/{jvm,activity}/`，使每个叶子目录均控制在 3–8 个文件、每个 TU 维持清晰自然的多行排版与有辨识度的文件名（便于 IDE 与栈回溯定位）。
- **显式豁免机制**：
  - 密集分派表/后端门面/链接器/引擎核心 TU 若在自然排版下确需超过 450 行，须在 `tools/check_repo_gates.py` 的 `LINE_LIMIT_EXEMPTIONS` 中登记精确路径、上限（≤ 600 行）与简明理由；
  - 纯生成物或声明式静态查表文件亦可在文件前 10 行显式声明豁免标记并给出理由：
    ```cpp
    // nemc-gate: allow-long-file (auto-generated GLESv2 thunk dispatch table)
    ```
  禁止通过单行堆叠多条语句规避行数门禁。

## 4. 命名与目录卫生

| 类别 | 规范 | 示例 |
| ---- | ---- | ---- |
| 目录 / 文件名 | `snake_case` | `fastmem_arena.hpp`, `bionic_pthread.cpp` |
| 命名空间 | `nemc` 或 `nemc::<layer>` | `nemc::elf`, `nemc::thunk` |
| 类型 / 结构体 / 函数 | `PascalCase` | `FastmemArena`, `RegisterDataSymbol` |
| 局部变量 / 参数 | `snake_case` | `guest_addr`, `thunk_id` |
| 私有成员变量 | `snake_case_`（尾随下划线） | `arena_`, `stubs_base_` |
| 常量 / 枚举值 | `kPascalCase` | `kPageSize4K`, `kMaxThunkCount` |

- 禁止使用 `utils`、`helpers`、`misc`、`manager` 这类无语义杂物箱命名；`common/` 是全仓唯一允许的 L0 基础共享模块。
- 头文件统一使用 `#pragma once`，公开头文件必须自包含（单独 `#include` 即可编译通过）。

## 5. 错误处理：`Result<T>` 模型

- 跨模块边界、I/O、ELF 解析、内存映射与 JIT 执行控制流一律使用 `nemc::Result<T>` / `nemc::Result<void>`（定义于 `include/nemc/common/types.hpp`）：
  - 不使用 C++ 异常跨越运行时层边界、JIT 回调或 Thunk 桩边界；
  - 严禁吞掉失败或将未知状态伪装成成功；失败信息须包含可定位上下文（模块名、符号名、Guest VA、页对齐或系统错误码）。
- 未实现的系统调用（`SVC`）或未覆盖的 Thunk 回调必须按结构化日志明确记录 Guest PC、调用号或符号名，并执行确定性的安全退化或中止，绝不静默返回随机寄存器垃圾值。

## 6. 底层运行时核心不变量

### 6.1 0 偏移 47-bit Fastmem 与严格 W^X

1. **0 偏移 1:1 映射**：`FastmemArena` 必须位于宿主低 47-bit 规范用户地址空间（`< 0x0000800000000000ULL`），满足 `fastmem_pointer == nullptr`，即 Guest 地址数值上等同于宿主进程有效指针。
2. **宿主侧强制边界校验**：任何来自 Guest 寄存器的地址在 Host 侧解引用前，**必须**经由 `FastmemArena::Contains(addr, size)` 校验，防止越界读/写破坏宿主堆或栈。
3. **严格 W^X（Write XOR Execute）**：
   - 内存页写入阶段使用 `RW`，切入执行前显式改为 `RX`（只读段与 `PT_GNU_RELRO` 切为 `RO`）；
   - **严禁**申请常驻 `RWX` 内存页；JIT 代码缓存须使用双映射（独立 `RW` 写入视图 + `RX` 执行视图）或 macOS `MAP_JIT` + `pthread_jit_write_protect_np`，同时兼顾安全与 Windows Defender / macOS Hardened Runtime 兼容性。

### 6.2 Thunk 桩与 Guest 数据符号分离

1. **函数符号 → 8 字节 `SVC #(0x8000 | id); RET` 桩与原生内联微库**：位于 `RX` 桩池，指令编码固定为 `0xD4000001 | ((0x8000 | id) << 5)` 后接 `0xD65F03C0`（热点 Bionic/GL 函数可直接下沉至 `RX` 原生 ARM64 内联代码池零陷入执行）。`id = 0` 永久保留为 `HLT #0; RET` 返回哨兵，普通 Thunk 从 `id >= 1` 分配。
2. **数据符号 → Fastmem 真实内存**：`stderr`、`stdout`、`stdin`、`__sF`、`environ`、`_ctype_`、`_tolower_tab_`、`_toupper_tab_`、`optarg`、`optind` 等全局数据对象**严禁**指向 `HLT` 指令桩，必须通过 `RegisterDataSymbol` 指向 `FastmemArena` 内真实可读/可写缓冲区。

### 6.3 Bionic ARM64 TLS 与线程状态

- 每条 Guest 线程在 `FastmemArena` 持有独立的 Bionic TLS 块并绑定到 `TPIDR_EL0`：
  - `+0x28`：`TLS_SLOT_STACK_GUARD`（非零栈金丝雀，供 Clang `-fstack-protector` 读取）；
  - `+0x30`：`TLS_SLOT_BIONIC_TLS`（指向线程级元数据与 `errno` 槽位，使 `__errno()` 返回有效的 Guest 指针）。
- `malloc`/`calloc`/`realloc`/`free` 等堆分配函数必须从 `FastmemArena` 内的 Guest 堆区分配，确保返回指针落入低 47-bit 域内且可被 Guest 指令与 Host Thunk 双向直访。

## 7. 测试与验收门禁

所有改动交付前必须依次通过以下门禁：

| 门禁 | 命令 | 验收标准 |
| ---- | ---- | -------- |
| 仓库治理门禁 | `python tools/check_repo_gates.py` | 退出码 `0`：0 越层/循环包含、全量 SPDX、0 超 450 行违规、0 合规/资产/GPL 违规 |
| 默认构建与单测 | `cmake --preset win-msvc-release && cmake --build --preset win-msvc-release && ctest --preset win-msvc-release` | 0 编译错误、0 `/W4` 警告、全部 CTest 用例通过 |
| 真实 JIT 构建与单测 | `cmake --preset win-msvc-dynarmic && cmake --build --preset win-msvc-dynarmic && ctest --preset win-msvc-dynarmic` | 在 `NEMC_HAS_DYNARMIC=1` 下通过真实 ARM64→x64 指令执行、TLS、`HLT` Thunk 与 `SVC` 单测 |
| 本机 BYOB 真包验证 | `nemc-dev-runner` 本地运行用户自带开发版 APK | 仅在本地环境执行（不入 CI、不入库）：核验 `Core Modules Loaded = 9`、`Unresolved Strong Syms = 0`、`Total RELA Applied = 1,089,531` 与端到端启动稳定性 |

- 修复缺陷时必须先补充最小可复现单测再修复；单测夹具须使用内存合成 ELF64 或临时目录并在结束后清理，**严禁**将真实游戏二进制放进 `tests/`。
