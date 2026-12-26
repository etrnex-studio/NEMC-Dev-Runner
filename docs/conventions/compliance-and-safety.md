# 开源合规与安全红线

> 状态：生效 · 配套门禁：[`tools/check_repo_gates.py`](../../tools/check_repo_gates.py)

本文件定义 NEMC-Dev-Runner 不可妥协的法律、许可证与工程安全边界。所有代码、构建脚本、测试夹具与文档均须遵守以下规则。

## 1. BYOB（Bring Your Own Binary）原则

1. **零官方文件入库**：仓库及任何公开 CI 产物、Release 包中严禁包含官方 `.apk`、`.apks`、`.xapk`、`.so`、`assets/`、资源贴图、加密密钥、证书或官方私有协议捕获数据。
2. **仅本机只读消费**：开发者在本地提供合法获取的开发版 APK；`byob` 层仅对其执行只读解析，并只将运行必需的 9 个核心 `.so` 解压至 `.gitignore` 忽略的本地缓存目录（如 `cache/`）。
3. **测试夹具洁净**：`tests/` 中的 ELF64 / ZIP / Thunk 测试一律使用纯代码合成的最小二进制夹具，绝不截取或派生官方 `.so` 的任何字节片段。

## 2. 反脱壳、反作弊与网络边界

1. **反脱壳红线（DMCA §1201 /《中华人民共和国著作权法》第四十九、五十条）**：
   - `byob` 合规闸门在提取前必须验证 `libminecraftpe.so` 为标准、未加密、未加壳的 ELF64 动态库；
   - 若检测到商业加固壳、自定义段解密加载器或加密 `.text` 段，必须**立即中止并报错**，严禁集成任何脱壳、Dump 或绕过技术措施的代码。
2. **零反作弊绕过与认证伪造**：
   - 严禁编写任何绕过、Hook 屏蔽或欺骗反作弊模块（如 NetEase Protect 等）的逻辑；
   - 严禁伪造官方登录令牌、篡改设备签名或劫持未授权的公网联机服务器通信。
3. **商业 SDK 隔离策略**：
   - 开发版 APK 中与游戏核心渲染/逻辑无关的 20 个商业大厅、直播、语音、推送及埋点 `.so` 在 Phase 1 直接跳过；
   - 引擎回调触及的非核心 JNI 商业方法仅提供可观测的 Fail-Safe 桩并记录日志，不模拟商业协议。

## 3. 开源许可证白名单与防 GPL 传染

### 3.1 项目主体许可

- 本项目主体采用 **Apache-2.0**（根目录 `LICENSE`），全部源码须声明 `SPDX-License-Identifier: Apache-2.0`。

### 3.2 允许引入的第三方许可白名单

所有静态/动态链接或随运行产物分发的第三方依赖，其许可证必须在以下宽松许可白名单内：

- `0BSD`
- `MIT`
- `Apache-2.0`
- `BSD-2-Clause` / `BSD-3-Clause`
- `Zlib`
- `BSL-1.0`（Boost Software License 1.0）
- `ISC` / `Unlicense` / `CC0-1.0`

**已核验的洁净依赖栈**：

| 依赖项目 | 用途 | 核验许可证 | 状态 |
| -------- | ---- | ---------- | ---- |
| `h-sumiya/dynarmic` / `azahar-emu/dynarmic` | ARM64→x64 / Oaknut ARM64→ARM64 JIT（含共享代码缓存） | **0BSD + MIT**（内置 `xbyak` BSD-3、`oaknut`/`mcl`/`fmt`/`robin-map` MIT、`Boost` BSL-1.0） | 允许 |
| `google/angle` | OpenGL ES 2/3 → D3D11/Metal/Vulkan | **BSD-3-Clause** | 允许 |
| `MoltenVK` | macOS Vulkan 桥接 | **Apache-2.0** | 允许 |
| `SDL3` / `GLFW` | 桌面窗口、输入与音频 | **Zlib** | 允许 |
| `Capstone` | 调试期可选反汇编 | **BSD-3-Clause** | 允许 |
| `libhybris`（架构参考） | Bionic 兼容模式参考 | **Apache-2.0** | 允许 |
| `mcpelauncher-linker`（仅参考） | Bionic ELF 链接器参考 | **MIT**（须逐文件审计 AOSP 许可头） | 慎用/需审计 |

### 3.3 严格禁用的许可证与污染陷阱

以下许可证与项目**严禁**合入源码、作为子模块/FetchContent 引入或复制其实现：

| 禁用项 | 许可证 | 风险说明 |
| ------ | ------ | -------- |
| `QEMU` / `Unicorn` | **GPL-2.0-only** | 与 Apache-2.0 及 GPL-3.0 **双向不兼容**，绝对禁止链接进运行时核心 |
| `minecraft-linux/libc-shim` | **GPL-3.0** | 强 Copyleft 传染；本项目 Bionic 垫片必须洁净室自研 |
| `mcpelauncher-client` / `mcpelauncher-manifest` | **GPL-3.0** | 强 Copyleft 传染，禁止抄录代码 |
| Citron Neo 等 GPLv3 Dynarmic 分叉 | **GPL-3.0** | 必须仅拉取 0BSD 的 `azahar-emu/dynarmic` 或上游 0BSD 提交 |
| 其他 `GPL-*` / `AGPL-*` / 静态 `LGPL-*` / `SSPL` | Copyleft / 非 OSI | 均不得进入依赖链 |

## 4. 敏感凭据与不可信输入安全

1. **严禁 `.env` 与凭据入库**：禁止读取、打印或提交 `.env`、`.env.*`（仅允许 `.env.example`）、`secrets.json`、`accounts.json`、私钥文件或任何 API Token；`tools/check_repo_gates.py` 会自动拦截敏感文件名与私钥特征串。
2. **不可信二进制输入防御**：
   - APK 的 ZIP 中央目录、压缩长度与条目路径均视为不可信数据：必须拒绝包含 `..`、盘符或绝对路径的条目（防 Zip Slip），并限制单文件解压体积上限；
   - ELF64 解析器必须校验 `e_phoff`/`e_phnum`/`p_offset`/`p_filesz`/`p_memsz` 边界，杜绝整数回绕与越界读；
   - 不使用 `system()`/`popen()` 拼接用户路径，防止命令注入。
3. **提交与文档洁净**：严禁在源码、文档或提交信息中写入 `Co-Authored-By:` 署名标记或临时开发过程标识。
