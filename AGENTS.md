# AGENTS.md —— NEMC-Dev-Runner Agent 工程入口

> 状态：生效 · 许可证：Apache-2.0

本文件是 **NEMC-Dev-Runner**（面向网易《我的世界》中国版开发版 Android ARM64 `libminecraftpe.so` 的开源、BYOB、跨平台 C++20 运行时）的公共 Agent 工程协作入口。任何贡献者或 Agent 开始阅读、修改代码或执行构建验证前，须按以下顺序查阅规范。

> 若本地工作区存在未入库的 `AGENTS.local.md`（已在 `.gitignore` 中忽略），本地 Agent 可一并加载作为维护者个人工作流补充。

## 强制阅读顺序

1. [项目愿景与范围](docs/project/vision.md) — Phase-1（游戏本体优先）与 Phase-2（可选启动器桥接）的目标边界与不做清单。
2. [分层架构与目录编排](docs/architecture/overview.md) — 6 层依赖 DAG（`L0` → `L5`）、子模块划分、头文件隐私与零循环包含规则（**写代码前必读**）。
3. [C++20 工程与测试规范](docs/conventions/engineering.md) — 编译告警门禁、SPDX 与 3 行模块头注释、450 行文件规模软提醒（非阻塞，支持 Agent 文件头自豁免）、`Result<T>` 错误模型、W^X 与 0 偏移 Fastmem 不变量、CTest 与真机 APK 验收门禁。
4. [开源合规与安全红线](docs/conventions/compliance-and-safety.md) — BYOB 零官方资产原则、反脱壳红线、宽松许可白名单与禁用 GPL 清单（**必读**）。
5. 按需查阅：[架构决策记录（ADR）索引](docs/project/decisions/README.md) 与 [ADR-0001 核心运行时架构](docs/project/decisions/0001-runtime-architecture.md)。

## 不可突破的硬规则

### 1. BYOB 与零官方资产

- 严禁向仓库写入、复制、打包或提交任何官方 `.apk`、`.apks`、`.xapk`、`.so`、`assets/`、解密密钥、官方私有协议报文或认证令牌。
- 用户自行提供的官方开发版 APK 只能在 `.gitignore` 忽略的本地目录（如 `cache/`）中进行只读校验与提取，绝不可泄漏至源码、测试夹具或文档。

### 2. 零 GPL 传染与洁净室开发

- 本项目采用 **Apache-2.0** 协议；所有参与链接或分发的依赖必须在宽松许可白名单内（`0BSD` / `MIT` / `Apache-2.0` / `BSD-2/3-Clause` / `Zlib` / `BSL-1.0`）。
- **严禁**复制、链接或引用 `GPL-2.0-only`（如 `QEMU`、`Unicorn`）或 `GPL-3.0`（如 `minecraft-linux/libc-shim`、`mcpelauncher-client`、`mcpelauncher-manifest`、GPLv3 Dynarmic 分叉）的源码。

### 3. 反脱壳与安全边界

- 仅当用户提供的开发版 APK 中 `libminecraftpe.so` 为标准未加壳、未加密 ELF64 时放行加载；检测到加壳或段加密必须立即中止，严禁实现脱壳或解密绕过逻辑。
- 严禁集成任何反作弊绕过、官方账号认证伪造或未授权公网服务器劫持代码；商业大厅/渠道 SDK 在 Phase 1 仅做跳过或可观测的 Fail-Safe 桩化。

### 4. 敏感数据与不可信输入

- 严禁读取、搜索、打印、复制或提交任何 `.env` / `.env.*`（仅允许 `.env.example`）、`secrets.json`、`accounts.json`、私钥（`*.pem` / `*.key`）或真实账号凭据。
- 用户提供的 APK、ZIP 条目路径与 ELF64 头部一律视为不可信二进制数据：解析器必须做整数溢出、越界偏移与路径穿越（`..` / 绝对路径）校验，严禁将未校验文件名拼入 shell 命令。

### 5. 文档同步与仓库卫生

- **代码与文档同步**：变更目录结构、层间依赖、公开头文件契约、CLI 命令或构建预设时，须在同一次变更中同步更新 `docs/`；关键且难逆的技术选型变更须新增 ADR，不篡改已接受的旧 ADR。
- **客体符号拦截与 ABI 契约同步（必守）**：新增、修改或删除任何 `libminecraftpe.so` 序言覆写、`libc++_shared.so` 作用域覆写或 `src/thunk/arm64_inline/` 跨 ABI 假定时，**必须**在代码旁注释写明符号来源库、还原后的完整 C/C++ 函数签名与寄存器/布局契约，并在同一次变更中同步更新 [客体符号拦截清单与 ABI 契约](docs/architecture/symbol-interposition.md)；严禁留存无注释的修饰符号名或硬编码二进制偏移。
- **文件规模软提醒与自豁免**：450 行文件规模与 `src/` 单目录 >8 文件属于**非阻塞 `[ADVISORY]` 防膨胀提醒**，而非硬约束；禁止为迎合行数机械拆碎高内聚逻辑或压缩排版。高内聚模块可在文件前 20 行内声明 `// nemc-size-exempt: <简明理由>` 自行豁免（详见 [工程与测试规范](docs/conventions/engineering.md#3-文件规模与函数复杂度指引)）。
- **提交与内容洁净**：提交信息、PR 描述、文档与源码注释只保留稳定技术事实，不写入 `Co-Authored-By:` 署名标记、广告链接、临时开发过程记录或仅本机可用的绝对路径。

## 常用命令

```powershell
# 1. 仓库工程门禁（提交前必跑：6 层 DAG、零循环、SPDX、合规与禁入资产；450 行规模为非阻塞 [ADVISORY] 软提醒，可用 --strict-size 审计）
python tools/check_repo_gates.py

# 2. 默认构建与单元测试（Windows VS2022 Release，0 警告 / 100% 通过）
cmake --preset win-msvc-release
cmake --build --preset win-msvc-release
ctest --preset win-msvc-release

# 3. 启用真实 h-sumiya/dynarmic (0BSD+MIT) 后端构建
cmake --preset win-msvc-dynarmic
cmake --build --preset win-msvc-dynarmic
ctest --preset win-msvc-dynarmic

# 4. 本地 BYOB 官方开发版 APK 验证（仅本机只读验证，产物留在被忽略的 cache/）
.\build\win-msvc-dynarmic\Release\nemc-dev-runner.exe <path\to\dev_launcher.apk>
.\build\win-msvc\Release\nemc-dev-runner.exe inspect <path\to\dev_launcher.apk>
.\build\win-msvc\Release\nemc-dev-runner.exe load <path\to\dev_launcher.apk> --cache .\cache
```
