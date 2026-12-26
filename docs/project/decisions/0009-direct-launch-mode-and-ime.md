# ADR-0009：三模式网络架构、按需 Win32 中文输入法与轻量化 Windows CI 分发

> 状态：已接受 · 日期：2026-12-26 · 关联：[ADR-0006](0006-m10-perf-input-and-lobby-mock.md) · [ADR-0008](0008-m12-shared-jit-cache-and-tier2-fastpaths.md) · [分层架构总览](../../architecture/overview.md)

## 1. 背景

在桌面交互渲染、多核共享 JIT 与本地模拟大厅能力跑通后，日常开发与社区使用暴露出四类核心体验与工程缺口：

1. **网络启动模式与底层稳定性**：默认直接进入离线模式无法满足开箱直连官方开发版服务的需求；同时 `setjmp`/`longjmp` 占位桩、`epoll` 缺少 `EPOLLET`/`EPOLLRDHUP` 语义、次级 RNGL 渲染线程缺少共享 WGL 上下文以及长会话工作线程 JIT 内存累积，会影响大厅复杂页面的长期稳定性。
2. **中文输入法与游戏键位冲突**：Win32 窗口默认关联系统 IME 会导致 `WASD` 移动按键被中文输入法拦截；同时缺少宿主侧 UTF-16 文本框状态管理、Bedrock 5 参数 `nativeSetTextboxText` 同步与剪贴板桥接。
3. **游戏内触控切换与弹窗交互**：依赖 Guest 侧异或锁存的 `Alt` 切触控偶发相位反转或点击重锁，且游戏内弹出的 Cocos2d 模态指引窗未能自动切换至自由触控指针；离线进档时部分游戏内 Cocos2d 菜单尚未切入战斗态。
4. **持续集成与便携打包**：缺少自动化 Windows CI 流水线来统一把关仓库门禁、双预设构建测试及无冗余文件的单文件便携 ZIP 分发。

## 2. 决策

### 2.1 三模式网络策略与严格 Fail-Closed 边界

在 `include/nemc/common/launch_mode.hpp` 中确立三种正交启动模式，并在 Bionic 套接字层与宿主 HTTP 层统一强制执行：

| 启动模式 | CLI 触发方式 | 网络策略与安全边界 |
| -------- | ------------ | ------------------ |
| **`direct`（默认，别名 `official`）** | 直接运行 `nemc-dev-runner <dev.apk>` 或 `--launch-mode direct` | 标准系统网络透传（宿主系统 DNS、直连 TCP/TLS 与系统 CA 证书库），允许本机回环端口；不伪造认证、不修改官方 `.so` 二进制 |
| **`lobby-mock`** | `--lobby`、`--mock-proxy <host:port>` 或 `--launch-mode lobby-mock` | 严格 **Fail-Closed**：仅放行已校验本地/局域网代理与本机回环调试端口，拒绝一切公网直连；未显式指定 `--mock-ca-cert` 与 `NEMC_MOCK_CA_CERT` 时，尝试从已校验本地代理只读获取公开 `/ca.crt` 根证书（严禁接触私钥） |
| **`cocos-ui`** | `--offline`、`--launch-mode cocos-ui`，或传入 `--world` 且未显式指定模式时自动切换 | 严格 **Fail-Closed 离线**：阻断全部外部 DNS、TCP 与 HTTP 访问，面向零网络极速进档与离线模组脚本调试 |

离线进档路径同时在 Python 引导层补齐单机战斗态初始化（含游戏内 Cocos2d 菜单与底部 UID 显示），并提供默认关闭、全模式通用的 `--no-watermark` 参数用于按需隐藏开发版水印。

### 2.2 Bionic 完备性、共享 WGL 上下文与 JIT 内存治理

- **真实 AArch64 `setjmp`/`longjmp`/`sigsetjmp`/`siglongjmp`**：在 Guest `jmp_buf`（遵循 Android Bionic AArch64 32 字 / 256 B 布局，使用其中 24 字）内真实保存与恢复被调用者保存寄存器 `x19..x30`、`sp` 与 `d8..d15`，`longjmp(env, 0)` 按标准语义返回 `1`。
- **`EPOLLET` 与 `EPOLLRDHUP`**：在 `bionic_epoll.hpp` 中维护边沿触发就绪状态与对端半关闭事件，消除异步 HTTP 轮询空转。
- **多槽位 RNGL 与共享 WGL 上下文**：支持辅助渲染线程经共享 WGL 上下文绑定次级 RNGL 表面，避免大厅详情页/背包页的次级 EGL 绑定失败。
- **工作线程 JIT 池收敛**：在工作线程退出路径及时回收并收敛 JIT 池内存，防止大量短生命周期大厅线程累积私有内存。

### 2.3 按需 Win32 IME、宿主权威 `Alt` 切换与弹窗自动识别

- **按需 IME 绑定**：`Win32SurfaceWindow` 创建后立即解绑系统 IME（`ImmAssociateContext(hwnd, nullptr)`），保证普通游玩时 `WASD` 零劫持；仅当 Bedrock 输入框或 `CocosUIKeyboard` 处于激活态时，经 `IGraphicsBackend::SetTextInputActive(true)` 动态绑定默认 IME 上下文并透传 `WM_CHAR`，在组合态屏蔽原始按键向 Guest 泄露。
- **统一 UTF-16 文本框状态与双向桥接**：在 `L2: thunk` 引入复用 `L0` 编解码器的 `TextBoxState`（支持代理对、选区与光标移动），经 `MainActivity` 5 参数 `nativeSetTextboxText(env, activity, text, selStart, selEnd)`、`nativeReturnKeyPressed`、`nativeBackspacePressed` 与 `CocosUIKeyboard` 回调双向同步，并接入 Win32 Unicode 剪贴板。
- **宿主权威 `Alt` 与 Cocos2d 弹窗检测**：游戏内按 `Alt` 直接由宿主 `InputContextController` 原子切换自由触控与 3D 锁鼠并同步 UI 线程释放捕获，屏蔽向 Guest 的裸 `Alt` 透传以杜绝状态反转；同时通过轻量回调感知游戏内 Cocos2d 弹窗栈，有模态界面打开时强制切至自由触控指针。
- **极简窗口标题**：加载阶段显示 `NEMC-Dev-Runner | <W>x<H> | Loading...`，稳态显示 `NEMC-Dev-Runner | <FPS> FPS | <W>x<H>`。

### 2.4 Windows 轻量化 CI 与便携分发

- 新增 `.github/workflows/ci-windows.yml`（仅 `windows-latest`），依次执行严格 0 FAIL / 0 WARN 仓库门禁、`win-msvc-release` 与 `win-msvc-dynarmic` 双预设编译与 CTest。
- 在 `CMakePresets.json` 的 Release 预设中启用 `/Gw /Gy` 与 `/INCREMENTAL:NO /OPT:REF /OPT:ICF`，CI 便携构建进一步采用静态 CRT（`MultiThreaded`）减少运行库依赖，仅将 `nemc-dev-runner.exe`、`README.md`、`LICENSE`（及可选 `NOTICE`）高压缩打包为 `nemc-dev-runner-windows-x64.zip`，严禁打包 `.pdb`、`.lib`、`.obj`、`.apk`、`cache/` 或测试程序，并在 `v*` 标签推送时自动上传至 GitHub Release。

## 3. 后果与约束

- **收益**：用户默认一条命令即可直连运行自带开发版 APK，需要本地代理或纯离线调试时仍具备清晰的 Fail-Closed 隔离；中文输入、快捷键切换与多页面大厅渲染体验显著提升；CI 产出约 2 MiB 级独立便携压缩包，开箱即用。
- **约束**：新增模式与输入桥接严格遵守既有 6 层 DAG（`L0 -> L2 -> L3 -> L4`）与 0 警告门禁；任何默认网络透传路径绝不引入认证伪造、反作弊绕过或官方二进制分发。
