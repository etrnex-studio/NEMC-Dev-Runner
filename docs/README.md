# NEMC-Dev-Runner 文档索引

> 状态：生效

本目录维护 NEMC-Dev-Runner 的当前架构事实、工程规范、合规基线与架构决策记录（ADR）。所有面向外部贡献者的规范均以本目录为准；修改架构、模块边界或对外契约时须同步更新对应文档。

## 项目与决策

- [项目愿景与范围](project/vision.md) — 目标定位、范围边界、不做清单与工程原则。
- [架构决策记录（ADR）索引](project/decisions/README.md) — 完整技术选型与架构演进记录（ADR-0001 至 ADR-0009）。

## 架构设计

- [分层架构与目录编排](architecture/overview.md) — 6 层依赖 DAG（`L0` → `L5`）、子模块组织、头文件隔离规则与运行期数据流。
- [原生键鼠输入、光标锁定与可热切换输入架构](architecture/input-and-pointer-capture.md) — `MainActivity.lockCursor/unlockCursor`、Win32 Raw Input、`SOURCE_MOUSE_RELATIVE` 与输入模式切换。
- [启动模式与 `CocosUI` 架构](architecture/launch-modes-and-cocos-ui.md) — 直连模式、纯离线 `CocosUI` 模式与严格 Fail-Closed 的本地代理大厅模式。
- [客体符号拦截清单与 ABI 契约](architecture/symbol-interposition.md) — `libminecraftpe.so`、`libc++_shared.so` 与零陷阱内联 ARM64 符号来源、函数签名契约及防漂移维护规范。

## 工程与合规规范

- [C++20 工程与测试规范](conventions/engineering.md) — 编译器告警、SPDX 与模块头注释、文件规模上限、`Result<T>`、W^X/Fastmem/TLS 不变量、测试与验收门禁。
- [开源合规与安全红线](conventions/compliance-and-safety.md) — BYOB 原则、反脱壳红线、许可证白名单与禁用 GPL 清单、敏感信息与不可信二进制输入防护。
