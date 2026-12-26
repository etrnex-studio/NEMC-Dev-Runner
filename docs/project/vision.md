# 项目愿景与范围

> 状态：生效

## 1. 定位

**NEMC-Dev-Runner** 是面向《我的世界》中国版模组开发者的**开源（Apache-2.0）、BYOB（Bring Your Own Binary）跨平台 Android ARM64 `libminecraftpe.so` 高性能运行时**。

它允许开发者在桌面端（Windows x64、Linux x64/ARM64、macOS Apple Silicon）直接运行自己合法持有的网易《我的世界》开发版 APK 中的核心原生游戏引擎，以获得比传统 Android 模拟器更低开销、更易调试、可集成现代桌面工具链的本地模组测试体验。

## 2. 分阶段范围

### Phase 1（当前阶段）：游戏本体优先（Game-Core-First Dev `.so` Runner）

聚焦直接加载并启动 `libminecraftpe.so` 及其最小依赖闭包，跳过商业大厅、直播、语音及第三方渠道 SDK：

| 能力域       | Phase 1 目标范围                                                                                                                  |
| ------------ | --------------------------------------------------------------------------------------------------------------------------------- |
| BYOB 拆解    | 零外部依赖 ZIP/RFC 1951 Inflate；合规闸门校验 ELF64 标准性；只提取 `libminecraftpe.so` 传递依赖闭包内的 9 个核心 `.so`            |
| 虚拟内存     | 0 偏移低 47-bit 规范地址空间 `FastmemArena`（Guest 地址即 Host 指针），严格 W^X（`RW` 写入后切换 `RX`/`RO`）                      |
| ELF64 链接器 | 洁净室 `PT_LOAD` / `PT_DYNAMIC` / `RELA` / `PT_GNU_RELRO` / `DT_INIT_ARRAY` / `PT_TLS` 加载；9 模块拓扑排序与 `dl_iterate_phdr`  |
| Host Thunk   | 8 字节 `SVC #(0x8000 | id); RET` 桩池 + 原生 ARM64 内联微库 + Fastmem 内置 Guest 数据符号；覆盖 `libc`/`libm`/`libdl`/`liblog`/`libstdc++`/`libz`/`libEGL`/`libGLESv2`/`libandroid` |
| JNI 引导     | 最小 `FakeJVM`（`JavaVM`/`JNIEnv` 虚表与 `RegisterNatives`）+ `MainActivity` / `GameActivity` 原生桥接，满足 `JNI_OnLoad` 与引擎启动所需宿主回调 |
| CPU 执行     | Windows/Linux x86_64 走 `h-sumiya/dynarmic`（0BSD+MIT，支持共享代码缓存与持久化）；Linux ARM64 原生直跑；macOS Apple Silicon 走 Dynarmic Oaknut ARM64→ARM64 |
| 窗口与图形   | 桌面原生窗口（Win32 WGL / 动态 ANGLE，及可选 SDL3 zlib）提供图形、原生键鼠/触控、按需 IME 与音频桥接 |

### Phase 2（后续演进）：可选启动器桥接与桌面工具链集成

在游戏本体稳定运行之后，经由 `include/nemc/jni/` 预留的 `ILauncherBridge` 扩展缝按需演进：

- 接入可选的开发者启动器/存档配置桥接，支持与外部桌面模组工作台（日志追读、热重载、测试世界目录挂载）协同；
- 视实测性能收益引入选择性热块持久化缓存（PPTC）与图形/脚本性能分析挂钩；
- 扩展跨平台打包与签名发布（Windows SignPath / macOS Hardened Runtime + Notarization / Linux AppImage & Flatpak）。

## 3. 明确不做（Non-Goals）

- **不分发任何官方二进制或资产**：仓库与发布物永不包含官方 APK、`.so`、`assets/`、贴图、脚本、密钥或私有协议数据。
- **不实现加壳脱壳与 DRM 绕过**：若目标 APK 的 `libminecraftpe.so` 经过加密加壳，直接中止并报错，绝不编写反保护/脱壳模块。
- **不做反作弊绕过或协议伪造**：不破解、绕过或屏蔽商业反作弊模块，不伪造官方登录令牌或劫持公网联机认证。
- **不支持未越狱 iOS 与 Android 套娃运行**：未越狱 iOS App Store 无公开 JIT 权限，Android 设备可直接原生运行 APK，二者均不在本项目支持范围内。
- **不引入强 Copyleft 依赖**：核心运行时不引入 GPL-2.0 / GPL-3.0 / AGPL / 静态 LGPL 代码。
- **不试图全量复刻商业大厅 App**：React Native / Cocos 商业大厅、直播、商城与广告 SDK 不在 Phase 1 范围内。

## 4. 工程原则

1. **合规与洁净室先于进度**：宁可缺失特性，也绝不踩踏许可证传染、官方资产入库或反脱壳红线。
2. **数据驱动，拒绝猜测**：所有符号需求、ABI 布局与平台适配结论均以 `inspect_apk.py` 与真实 CTest/APK 探测结果为准。
3. **严格分层与可验证门禁**：目录即边界，依赖方向、文件规模与合规规则交由 `tools/check_repo_gates.py` 与 CTest 自动把关。
4. **高性能热路径零冗余抽象**：Guest↔Host 保持 0 偏移指针直连，避免在 JIT/Fastmem/Thunk 热路径引入 FFI 桥接税或动态查找。
