# 三启动模式、`CocosUI` 最小唤醒与解耦本地代理大厅架构

> 状态：生效 · 关联：[项目愿景](../project/vision.md) · [分层架构总览](overview.md) · [原生键鼠与指针捕获架构](input-and-pointer-capture.md) · [开源合规与安全红线](../conventions/compliance-and-safety.md) · [ADR-0001](../project/decisions/0001-runtime-architecture.md) · [ADR-0006](../project/decisions/0006-m10-perf-input-and-lobby-mock.md) · [ADR-0009](../project/decisions/0009-direct-launch-mode-and-ime.md)

本文基于对官方开发版 APK（`arm64-v8a`、`libminecraftpe.so`、5 个 DEX、29 个 ARM64 `.so`）的只读实证审计，说明运行时支持的三种正交启动模式——**默认标准直连（`--mode direct`）**、**严格离线跳过大厅直启（`--mode skip-lobby` / `--skip-lobby`）**与**可选解耦本地代理大厅（`--mode proxy` / `--proxy [host:port]`）**的分层架构、CLI 规范与安全闸门。

> **严格解耦与合规边界**：`direct` 模式仅对用户自带的未修改官方开发版执行标准操作系统网络透传（零认证伪造、零二进制补丁）；`proxy` 模式采用标准 RFC 7230 HTTP/1.1 正向代理契约（`--proxy [host:port]`，默认 `127.0.0.1:18888`），严格 Fail-Closed 隔离公网请求；`skip-lobby` 模式严格 Fail-Closed 阻断一切外部网络。

---

## 1. 定位与合规边界

### 1.1 BYOB 本地开发测试定位

**NEMC-Dev-Runner** 的唯一目标是服务《我的世界》中国版模组开发者的**本机开发、渲染调试与 Python 逻辑测试**。本项目采用 Apache-2.0 协议与 BYOB（Bring Your Own Binary）模式，不分发任何官方二进制、资产、贴图、脚本、密钥或私有抓包数据。

### 1.2 不可突破的登录与网络红线

1. **零认证伪造、零反作弊绕过与零二进制补丁**：
   - 运行时**严禁**伪造官方账号凭证、篡改设备签名、绕过反作弊保护（如 NetEase Protect）、对官方 `.so` 打补丁或劫持未授权公网服务器流量。
2. **三条清晰隔离的洁净启动路径**：
   - **默认直连路径（`--mode direct`）**：仅对用户自行提供的未修改官方开发版 APK 执行标准系统网络透传（系统 DNS、直连 TCP/TLS 与 Windows 系统 CA 校验，放行本机回环调试端口），不介入或改写认证流程。
   - **离线极速路径（`--mode skip-lobby` / `--skip-lobby`，传入 `--world` 或 `--new-world` 时自动选用）**：严格 Fail-Closed 离线，阻断全部外部 DNS/TCP/HTTP；完全跳过商业大厅、`mpay` 与 `ntunisdk`，仅唤醒 `libminecraftpe.so` 及其静态链接的 `CocosUI` 渲染层与内嵌 Python 2.7 运行时，实现零网络依赖的本地进档与游戏内 PY 替换逻辑验证。
   - **本地代理大厅路径（`--mode proxy` / `--proxy [host:port]`）**：严格 Fail-Closed 至已校验本地/局域网正向代理（默认 `127.0.0.1:18888`），并支持只读自动发现代理公开 `/ca.crt` 根证书（严禁私钥），拒绝一切公网直连泄漏；用于本地模拟大厅与资源中心组件挂载联调。
3. **反脱壳与 9-lib 核心闭包守恒**：
   - 三种模式均严格复用 `L1: byob` 合规闸门（仅放行标准未加壳 ELF64）与既有 **9 个核心 Guest `.so` 闭包**，不加载商业加固、广告、直播、语音或渠道 SDK `.so`。

---

## 2. `mpay` 游客登录设备指纹实证评估

开发者普遍担心：在引入大厅登录流时，`mpay` 会采集多源设备信息组装设备指纹，桌面运行时难以完整且安全地满足。下面基于二进制与本地模拟代理协议进行逐层实证拆解。

### 2.1 APK DEX 与原生 `.so` 实证结论

对官方开发版 APK 执行只读 ELF64 与 DEX 元数据审计，得到四项决定性事实：

1. **全部 `mpay` 与 `ntunisdk` 逻辑位于 `classes.dex` 纯 Java 层**：
   - APK 共包含 5 个 DEX；其中 `assets/mpay-rocoofix.dex` 仅为 1 类的热修复占位壳（`com.dodola.rocoo.Hack`），不含业务逻辑；
   - 全部 `com.netease.mpay.*`（**1,578 类**）与 `com.netease.ntunisdk.*`（**1,279 类**）均位于 `classes.dex`。
2. **`libminecraftpe.so` 对 `mpay` / `ntunisdk` / `envsdk` 零原生耦合**：
   - `libminecraftpe.so` 的 `DT_NEEDED` 闭包仅 9 个游戏引擎与基础库，不依赖 `libntunisdk.so` 或 `libenvsdk.so`；
   - 其 78,566 个导出符号中 `mpay` / `unisdk` / `envsdk` 相关导出为 **0**；
   - 其 `.rodata` 中引用的 `com/mojang/minecraftpe/*` JNI 类共 12 个（见第 3.3.3 节），而 `com/netease/*` 类仅 1 个（`com/netease/androidcrashhandler/NTCrashHunterKit`），**游戏引擎本体只通过 `MainActivity` 与 `SdkCallback` 的薄 JNI 回调接收登录态**。
3. **`libntunisdk.so` 与 `libenvsdk.so` 的真实职能澄清**：
   - `libntunisdk.so`（~0.01 MiB，依赖 5 个 NDK 系统库）：仅导出 1 个 JNI 方法 `Java_com_netease_ntunisdk_base_Checker_getRandom`，属于极轻量的随机数校验辅助库，**不包含 `/proc` 或系统属性硬件指纹扫描逻辑**。
   - `libenvsdk.so`（~0.99 MiB，依赖 4 个 NDK 系统库，配合 `classes3.dex` / `classes4.dex` 中的 `com.netease.environment.EnvManager`）：实为**敏感词与昵称合规审核 SDK**（`reviewNickname`、`reviewWords`、`setAndroidID`），`.rodata` 仅引用 `ro.arch`，并非 `mpay` 游客登录设备指纹采集器。
4. **核心架构含义**：
   - `NEMC-Dev-Runner` 是无 ART/Dalvik JVM 的洁净室 C++20 运行时，不承载上述 2,857 个商业 SDK Java 类；
   - 因此，在 `--mode proxy` 下，**正确路径不是去模拟执行 `mpay` Java 字节码，而是在 C++ `ILauncherBridge` 中通过本地 HTTP 代理完成游客会话协商，再通过 `SdkCallback` 与 `MainActivity` 原生入口回注会话状态**。

### 2.2 `mpay` / `ntunisdk` 多源设备信息采集面全量清单

基于 `classes.dex` 方法/字段引用与 `DeviceDataCenter`、`EmulatorDetector`、`DeviceInfoModule`、`DeviceUtils`、`GaidUtils` 等类实测，官方客户端 SDK 侧采集的设备信息分为 8 类：

| 采集类别 | Java / 系统 API 与探针面 | 典型采集项（实测） | 本地自洽要求（防崩溃） | 对接本地模拟代理时是否需真实硬件值 |
| -------- | ------------------------ | ------------------ | ---------------------- | ---------------------------------- |
| **1. `Build` 静态画像** | `android.os.Build.*`（22 字段）、`Build.VERSION.*`、`Build.getSerial()` | `BRAND`、`MANUFACTURER`、`MODEL`、`DEVICE`、`BOARD`、`HARDWARE`、`FINGERPRINT`、`SUPPORTED_ABIS`、`SDK_INT`、`RELEASE` | **必需**：`libminecraftpe.so` 的 `HardwareInformation` / `MainActivity` 也会读取，须非空且语义一致 | **否**：确定性合成值即可（现有 `FakeJvm` 已覆盖基础项） |
| **2. 系统设置标识** | `Settings.Secure.getString` | `android_id`（16 位 hex） | **必需**：用作本地稳定标识，不能为 `null` | **否**：由工作区种子派生固定 16 位 hex |
| **3. 蜂窝与 SIM 信息** | `TelephonyManager` | `getDeviceId`（IMEI）、`getSubscriberId`（IMSI）、`getSimSerialNumber`（ICCID）、`getSimOperator`、`getSimCountryIso` | 可选（Android 10+ 真实手机亦无权限返回空串） | **否**：本地代理服务端忽略 |
| **4. Wi-Fi 与网卡信息** | `WifiManager`、`WifiInfo`、`ConnectivityManager`、`NetworkInterface` | `getMacAddress`、`getSSID`、`getBSSID`、`getIpAddress`、`getNetworkInterfaces` | 仅需联网态返回有效（如 Wi-Fi / `127.0.0.1`） | **否**：严禁泄露宿主真实 MAC/SSID |
| **5. 应用与包签名** | `PackageManager`、`PackageInfo`、`Signature` | `getPackageName`、`getPackageInfo`、`Signature.toByteArray` / `hashCode`、`getInstalledPackages` | **必需（基础项）**：包名与 `getSignaturesHashCode` 需稳定非零 | **否**：不校验真实线上签名链，不扫描已装应用 |
| **6. 显示、内存与存储** | `Display`、`DisplayMetrics`、`DisplayCutout`、`ActivityManager`、`StatFs`、`Runtime` | 分辨率、DPI、安全区挖孔、总/可用 RAM、可用磁盘、CPU 核数 | **必需**：直接影响窗口视口、UI 缩放与引擎资源分级 | **按桌面窗口与合理定额生成**（如 1280×720、320 DPI、8 GiB RAM、6–8 核） |
| **7. Procfs / Sysfs / `getprop` 与反模拟器探针** | `/proc/{cpuinfo,meminfo,tty/drivers,version}`、`/sys/devices/system/cpu/*`、`ro.*` / `gsm.*` 属性、`su` / `nox-prop` / `EmuCoreService.apk` | CPU 频率与核数、内核属性 `ro.kernel.qemu*`、Root/模拟器文件探测 | Bionic 沙箱对 `/proc/cpuinfo`、`/proc/meminfo` 与 `isDeviceRooted`/`getIsEmulator` 返回洁净一致值即可 | **否**：统一报告 `is_root=0`、`is_emulator=0` |
| **8. 原生辅助库** | `libntunisdk.so`（`Checker.getRandom`）、`libenvsdk.so`（`ro.arch` / 敏感词审核） | 随机数校验、本地敏感词过滤 | **不加载**，对应 JNI 回调由 `FakeJvm` 返回安全默认值 | **否**：零原生加载需求 |

### 2.3 本地模拟代理登录协议的字段必要性实证

基于本地离线沙箱代理协议实证，完整本地代理登录链路仅依赖极少数字段的自洽性：

| 协议阶段 | 本地代理端点 | 服务端实际读取的客户端请求字段 | 服务端返回中**客户端强约束**字段 | 服务端忽略的字段 |
| -------- | ------------ | ------------------------------ | -------------------------------- | ---------------- |
| **Stage 1 启动路由** | `GET /serverlist/*` | 仅路径匹配 | 重写 `CoreServerURL`、`WebServerURL`、`APIGatewayURL`、`CDNUrl` 指向本地直连基址 | 全部硬件参数 |
| **Stage 2a Mpay 配置** | `GET /mpay/games/<id>/config` 与 `/login_methods` | 仅路径匹配 | `encrypt.switch = false`、`login.default_login_type = "guest"`、`auto_login = true`、`login.guest.enabled = true`、仅下发 `type = 2` 游客入口 | 全部设备上报参数 |
| **Stage 2b Mpay 设备绑定** | `POST /mpay/games/<id>/devices`（HTTP `201`） | **不校验请求体中的硬件指纹** | `device.id`（非空）、`device.key`（**必须为 32 字符 hex，解码为 16B AES-128 密钥**）、`device.urs_device_id`（**必须非空**，否则客户端严格 `getString` 失败） | IMEI、IMSI、MAC、OAID、`/proc`、模拟器标志 |
| **Stage 2c Mpay 游客认证** | `POST /mpay/games/<id>/devices/<dev>/users` | 仅提取 URL 路径段 `<dev>`（失败则回退 `ClientIP`）作为 `guestKey` 查/建持久化账号 | `user.id`（`EntityID`）、`user.token`（`MpayToken`）、`login_type = 2`、`need_aas = false`、`realname_status = 3`、`verify_status = 2` | 客户端表单内的硬件详情 |
| **Stage 2d Mpay 设备上报** | `POST /mpay/api/devices/upload` | **完全忽略** | `{"code": 0}` | 全部上报载荷 |
| **Stage 2e UniSDK 鉴权** | `POST /x19/sdk/uni_sauth` | 仅解析 `platform`（默认 `"ad"`）与 `app_channel`（默认 `"netease"`） | `code = 200`、`aid`、`sdkuid`、`unisdk_login_json`（Base64）、`realname_msg = {}`（**必须为 JSON 对象而非空字符串**） | 全部设备指纹与风控字段 |
| **Stage 3 G79 核心认证** | `POST /pe-authentication` | 从请求体 `udid` / `device_id` / `machine_code` / `sdkuid` / `uid` 或 `sauth_json` 提取 `guestKey` 绑定一机一号持久化账号 | `entity.entity_id`、`token`、`aid`、`sdkuid`、`sead`（256 字符）、`unisdk_login_json` | 硬件序列号、SIM、Wi-Fi、基带 |

**核心实证结论**：
- 在对接本地离线模拟代理时，设备画像仅需满足**客户端本地字段格式自洽 + 跨重启确定性 `guestKey` 稳定**；
- 唯一需要严守的格式不变量仅 5 项：`device_id`/`udid` 确定性持久化、`mpay_device_key` 严格 32 字符 hex、`urs_device_id` 非空、`realname_msg` 为 JSON 对象、`Build`/`DisplayMetrics` 与 `FakeJvm` 保持一致。

### 2.4 `DeviceProfile`（L0 确定性本地沙箱虚拟设备画像）设计

为消除 `src/jni/jvm/fake_jvm.cpp` 与 `src/jni/platform/jni_app_platform.cpp` 中分散硬编码的设备字符串，并为 `proxy` 多开联调提供确定性身份，运行时提供统一的 **L0 结构体 `nemc::DeviceProfile`**（路径：`include/nemc/common/device_profile.hpp`，归属 `L0: common`，满足全仓 6 层 DAG 零反向依赖）。

```cpp
// 概念契约（归属 L0: include/nemc/common/device_profile.hpp）
namespace nemc {

struct DeviceProfile {
    // 1. 确定性本地沙箱身份（由 --device-seed 或 profile.json 经 SHA-256 确定性派生）
    std::string device_id;              // 例如 "nemc-sandbox-<16-hex>"（用作 guestKey / udid）
    std::string uuid_v4;                // 格式合规范的确定性 UUID，供 MainActivity.getDeviceId/createUUID
    std::string android_id_hex16;       // 16 字符 hex，供 Settings.Secure.ANDROID_ID / getSecureId
    std::string urs_device_id;          // 非空，例如 "offline-urs-nemc-sandbox-<16-hex>"
    std::string mpay_device_key_hex32;  // 严格 32 字符 hex（16B AES-128），满足本地 Mpay 协议格式

    // 2. 自洽 Android 设备画像（统一驱动 FakeJvm Build.* 与 Bionic /proc 虚拟视图）
    std::uint32_t sdk_int = 33;
    std::string os_release = "13";
    std::string brand = "Android";
    std::string manufacturer = "NEMC";
    std::string model = "NEMC-Dev-Runner";
    std::string device = "generic_arm64";
    std::string hardware = "nemc";
    std::string board = "nemc";
    std::string abi = "arm64-v8a";
    std::string package_name = "com.netease.x19";
    std::string app_channel = "netease";
    std::uint32_t signatures_hash_code = 0x12345678U;

    // 3. 显示与硬件配额（与桌面窗口及 EngineOptions 同步）
    std::uint32_t screen_width = 1280;
    std::uint32_t screen_height = 720;
    std::uint32_t density_dpi = 320;
    std::uint32_t cpu_cores = 6;
    std::uint64_t total_memory_bytes = 8ULL * 1024 * 1024 * 1024;
    bool is_rooted = false;
    bool is_emulator = false;

    static DeviceProfile DeriveDeterministic(std::string_view seed,
                                             std::uint32_t width,
                                             std::uint32_t height);
};

} // namespace nemc
```

---

## 3. 三启动模式架构与 CLI 规范

### 3.1 CLI 规范设计

`nemc-dev-runner` 支持**默认 `run` 子命令、默认 `direct` 模式与默认交互窗口**：直接传入 APK 路径即可等价调用 `run`（默认 1280×720 交互窗口直至关闭；传入 `--world` 或 `--new-world` 时自动切换为离线 `skip-lobby` 极速进档；传入 `--proxy` 时自动切换为 `proxy` 模式；传入 `--headless` 切换为无头 CI 模式，默认 3 帧 / 8000 ms）：

```text
# 极简日常启动（默认 run 子命令 + 1280x720 交互窗口）
nemc-dev-runner <path-to-dev.apk>                       # 默认直连模式（direct）
nemc-dev-runner <path-to-dev.apk> --world dev_flat      # 自动切换离线 skip-lobby，同名/同 ID 存档优先重进
nemc-dev-runner <path-to-dev.apk> --mod <dir>           # 只读挂载本地模组并离线进档（自动启用 --plain-py 与离线模组设置）
nemc-dev-runner <path-to-dev.apk> --proxy               # 启用本地代理模式（默认 127.0.0.1:18888，自动发现 /ca.crt）
nemc-dev-runner <path-to-dev.apk> --skip-lobby          # 简写启用严格离线 skip-lobby 模式
nemc-dev-runner <path-to-dev.apk> --headless            # 无头 CI 模式（默认 3 帧 / 8000 ms）

# 完整参数列表（[run] 可省略）
nemc-dev-runner [run] <path-to-dev.apk>
  # Common Options
  [--mode <direct|proxy|skip-lobby>]                   # 默认：direct（--proxy 自动选 proxy，--world/--new-world 自动选 skip-lobby）
  [--proxy [host:port]]                                # 本地 HTTP 正向代理（不传地址默认 127.0.0.1:18888；自动启用 proxy 模式）
  [--ca-cert <path.pem>]                               # 仅 proxy 模式可选：挂载代理 CA PEM（未传时依次读取 NEMC_CA_CERT 或自动拉取 /ca.crt）
  [--allow-lan]                                        # 可选：显式放行 RFC 1918 私网 IP 用于 --proxy 或 --safaia（默认仅允许回环）
  [--skip-lobby]                                       # 简写：等价于 --mode skip-lobby（严格离线）
  [--world [name_or_id]]                               # 可选：按目录 ID 或 levelname.txt 自动重进已有世界，不存在则创建并进入
  [--new-world [name]]                                 # 可选：强制新建全新本地世界而不重进既有存档
  [--world-type <flat|infinite>]                       # 默认：flat（快速平坦开发世界）；infinite 为完整程序化地形
  [--mod <path>]                                       # 可重复：零拷贝只读挂载本地模组目录（隐式启用 --plain-py；无模式/世界时默认离线进档）
  [--plain-py]                                         # 可选：Engine Ready 提前挂载明文 .py 导入器，首次进档即原生加载行为包
  [--safaia [host:port]]                               # 可选：开启本机回环 MCSSafaia IPC（skip-lobby 离线模式亦仅放行回环，零外网泄漏）
  [--no-watermark]                                     # 可选：全模式隐藏开发版水印（默认关闭，保留官方原样）
  [--ingame-ui]                                        # 可选：离线进档时显式启用游戏内 Cocos2d gui_2d UI（默认走轻量模式）
  [--no-audio]                                         # 可选：静音模式，跳过音频资产解码
  [--no-font-mipmaps]                                  # 可选：关闭低分辨率 DynamicTextTexture 动态字体图集自动 Mipmap
  [--no-jit-cache]                                     # 可选：禁用默认开启的共享 JIT 磁盘缓存
  [--show-update-ui]                                   # 可选：skip-lobby 模式下保留启动器更新/重试弹窗（默认零闪烁静默关闭）
  [--window|--headless] [--width N] [--height N]
  [--input-mode <native|touch>]                        # 默认：native（自动 3 态，运行中 Alt 切触控 / F8 覆写）
  [--lobby-fps-cap <N>]                                # 默认：120（非游戏大厅界面帧率上限，0 表示不限；进 3D 世界自动放开）
  [--cache <dir>]                                      # 共享只读/派生缓存目录（APK 拆包、着色器缓存、JIT 磁盘缓存）
  [--data-dir <dir>|--profile <name>|--ephemeral]      # 每实例隔离可写用户目录（互斥；默认 <cache>/profiles/default）
  # Debug / Internal Options
  [--max-frames N] [--timeout-ms N] [--screenshot <path.bmp>] [--device-seed <string>]
  [--cocos-surface <auto|on|off>] [--jit-cache <dir>] [--no-shared-jit] [--no-fastmem] [--cycle-counting]
  [--py-eval <expr>] [--py-script <script.py>] [--js-call <json>] [--launch-command <cmd>]
  [--trace-thunks] [--debug]
```

### 3.2 三启动模式精确对比表

| 维度 | `direct`（**默认**） | `skip-lobby`（`--skip-lobby` / `--world` 自动选用） | `proxy`（`--proxy [host:port]`） |
| ---- | -------------------- | --------------------------------------------------- | -------------------------------- |
| **定位与适用场景** | 开箱直接运行未修改的官方开发版 APK（标准系统网络） | 日常模组开发、自定义 `CocosUI` 界面调试、离线 Python 脚本与本地存档快测 | 本地模拟大厅联调、资源中心组件挂载、多虚拟账号与本地代理协议测试 |
| **网络策略** | **标准系统网络透传**（系统 DNS、直连 TCP/TLS，自动导出 Windows 系统根证书至虚拟 CA 路径供 OpenSSL/libcurl 校验；无 ART 时无法唤起官方 `mpay` Java 登录页） | **严格 Fail-Closed 离线**（阻断全部外部 DNS/TCP/HTTP；显式传 `--safaia` 时仅放行本机回环调试 IPC） | **严格 Fail-Closed 本地代理**（仅放行已校验 `--proxy` 与回环调试端口，支持自动拉取公开 `/ca.crt`，零公网泄漏） |
| **加载 `.so` 集合** | **严格 9-lib 核心闭包** | **严格 9-lib 核心闭包** | **严格 9-lib 核心闭包** |
| **宿主桥接行为** | `LobbyMockBridge::CreateDirect` 提供直连 WinHTTP，`OnGameCoreReady` 仅在 Engine Ready 同步 `NetworkMonitor` 在线状态（零认证伪造） | 跳过商业大厅登录，补齐单机战斗态 `gui_2d` 初始化与零闪烁清理 | 经 `ILauncherBridge` 对接本地正向 HTTP 代理并回注 `SdkCallback` |
| **外部服务依赖** | 无需本地代理 | **无**（单文件 + 本地 APK 即可离线运行） | 依赖本地或受控局域网运行的正向代理进程 |

### 3.3 `skip-lobby`（`--mode skip-lobby` / `--skip-lobby`）离线架构设计

实证扫描 `libminecraftpe.so` 确认：网易 `CocosUI` 并非独立 `.so`，而是**直接静态链接于 `libminecraftpe.so` 的 Bedrock Dragon 帧渲染管线内部**（含 `Netease::CocosUIHub`、`Netease::CocosUIScene`、`Netease::CocosUIGeometry`、`Netease::CocosUI::PythonEngine`、`Netease::CocosUI::CocosIME`、`Netease::RNGLScreen`、`CocosUIPass`、`CocosUIObject`、`CocosRNGLObject`）。因此，无需加载 React Native 或任何外部商业大厅模块，仅需补齐 `CocosUI` 对宿主的 **4 组极简 JNI 桥接面**即可完整唤醒游戏内自定义 UI 与 Python 替换逻辑。

#### 3.3.1 组件与分层数据流图

```mermaid
flowchart TD
  CLI["L5: CLI (run --mode skip-lobby)"] --> ENG["L4: RuntimeEngine"]
  ENG --> DP["L0: DeviceProfile (确定性画像)"]
  ENG --> MAB["L3: MainActivityBridge (AGDK GameActivity)"]
  ENG --> CUB["L3: CocosUiBridge (onRNGLSurface / Font / Keyboard)"]
  ENG --> FJVM["L3: FakeJvm (JNI 1.6 + tick 安全点调度)"]
  CUB --> FONT["L2/Host: 桌面字形光栅器 (DirectWrite / GDI)"]
  CUB --> GFX["L2: IGraphicsBackend (ANGLE / WGL 共享上下文)"]
  MAB --> JIT["L3: Dynarmic ARM64 JIT (0 偏移 Fastmem)"]
  CUB --> JIT
  FJVM --> JIT
  JIT --> MC["Guest: libminecraftpe.so (9-lib 闭包)"]
  MC --> DRAGON["Bedrock Dragon FrameRenderer + CocosUIPass"]
  MC --> PY["内嵌 Python 2.7.13 + Netease::CocosUI::PythonEngine"]
```

#### 3.3.2 唤醒与交互时序图

```mermaid
sequenceDiagram
  participant Engine as L4 RuntimeEngine
  participant Bridge as L3 MainActivity/CocosUiBridge
  participant FakeJVM as L3 FakeJvm
  participant Guest as libminecraftpe.so (ARM64)
  participant HostFont as 桌面字形/IME 适配层

  Engine->>Guest: DT_INIT_ARRAY + JNI_OnLoad (9-lib 拓扑加载)
  Engine->>Bridge: AGDK GameActivity_initializeNativeCode -> onStart/onResume/onSurfaceCreated
  Bridge->>Guest: CocosUIMTextFont_nativeRegisterClass + CocosUIKeyboard_NativeRegisterClass
  Guest-->>FakeJVM: setRuntimeMsg("engineIsReady ...")
  Bridge->>Guest: onRNGLSurfaceInit() -> slot_id
  Bridge->>Guest: onRNGLSurfaceCreated(surface, slot_id, width, height)
  Bridge->>Guest: onRNGLSurfaceChanged(slot_id, width, height) + onRNGLSurfaceEnable(slot_id, true)
  Engine->>FakeJVM: EnqueueTickAction(nativeJsCall: 进档脚本调用 create_world/play_world)
  Guest->>FakeJVM: MainActivity.tick() 触发安全点执行
  FakeJVM->>Guest: Java_com_mojang_minecraftpe_MainActivity_nativeJsCall(...)
  Guest->>FakeJVM: CocosUIMTextFont.createTextBitmap(w, h)
  FakeJVM->>HostFont: DirectWrite / GDI 光栅化 UTF-8 / CJK 字形为 RGBA8888
  HostFont-->>Guest: 回调 CocosUIMTextFont_nativeInitBitmapDC(w, h, byte[])
  Guest->>FakeJVM: CocosUIKeyboard.showInputView(...)
  HostFont-->>Guest: 桌面键盘输入 -> OnTextChanged / OnInputFinish
```

#### 3.3.3 `CocosUI` 最小 JNI 契约清单（实证核验）

| 子域 | 方向 | 精确符号 / JNI 方法签名（源自 APK 实测） | 宿主实现策略 |
| ---- | ---- | ---------------------------------------- | ------------ |
| **RNGL 表面生命周期** | Host → Guest | `MainActivity_onRNGLSurfaceInit()I`<br/>`MainActivity_onRNGLSurfaceCreated(Landroid/view/Surface;III)Z`<br/>`MainActivity_onRNGLSurfaceChanged(III)V`<br/>`MainActivity_onRNGLSurfaceEnable(IZ)V`<br/>`MainActivity_onRNGLSurfaceDestroyed(I)V`<br/>`MainActivity_onRNGLSurfaceRelease(I)V` | `Engine Ready` 后按序唤醒；复用主窗口 `Surface`（`ANativeWindow_fromSurface`）并在窗口 Resize/退出时严格配对 `Changed` / `Destroyed` / `Release` |
| **RNGL 状态查询** | Guest → Host | `MainActivity.checkIsCocosEnabled()Z` | 默认返回 `true`（`--cocos-surface off` 时返回 `false`） |
| **MTextFont 位图出字** | 双向 | Host → Guest：`CocosUIMTextFont_nativeRegisterClass()V`<br/>Guest → Host：`CocosUIMTextFont.getInstance()`、`createTextBitmap(II)V`<br/>Host → Guest：`CocosUIMTextFont_nativeInitBitmapDC(II[B)V` | Windows 下通过 **DirectWrite**（GDI 兜底，支持 CJK 与彩色/灰度抗锯齿）生成位图，在 `FastmemArena` 分配临时 `jbyteArray` 并经 `IGuestCallbackInvoker` 同步回传 `nativeInitBitmapDC`；Linux/macOS 预留 FreeType/CoreText 接口 |
| **CocosUI 键盘 / IME** | 双向 | Host → Guest：`CocosUIKeyboard_NativeRegisterClass()V`<br/>Guest → Host：`CocosUIKeyboard.getInstance()`、`showInputView(Ljava/lang/String;Ljava/lang/String;IIIIIIIIII)Z`、`closeInputView()Z`<br/>Host → Guest：`CocosUIKeyboard_OnTextChanged(Ljava/lang/String;)V`、`OnInputFinish(Ljava/lang/String;Z)V`、`OnHeightChanged(FZ)V` | 拦截 `showInputView` / `closeInputView` 切换桌面文本输入态（接收 Win32 `WM_CHAR` / IME 组合串），在 `MainActivity.tick()` 安全点将 UTF-8 字符串回推 Guest |
| **Python 引擎与本地进档** | Host → Guest | `MainActivity_nativeJsCall(Ljava/lang/String;Lcom/facebook/react/bridge/Callback;)V`<br/>`MainActivity_nativeLaunchCommand(Ljava/lang/String;)V`<br/>`MainActivity_nativeIsEngineReady()Z`<br/>`MainActivity_nativeIsInGame()Z` | 在 `MainActivity.tick()` 安全点执行 `__builtin__.eval` / `__builtin__.execfile`，驱动内嵌 Python 2.7.13（`world.create_world`、`world.play_world`、`Netease::CocosUI::PythonEngine`）一键进档并可选加载 `--plain-py` 行为包 |
| **非核心商业类隔离** | Guest → Host | `CocosWebView`、`CCLive`、`NTCrashHunterKit` 等其余类 | 保持可观测的 Fail-Safe 桩与结构化日志，不拉起外部浏览器或网络请求 |

> **分层边界守恒**：`CocosUiBridge` 归属 `L3: jni`（仅依赖 `L0..L2` 公开头）；桌面字形光栅化接口 `IFontRasterizer` 定义在 `L2: thunk`，由 `L4: runtime` 装配注入 `FakeJvm`，避免 `L3: jni` 直接引入 Win32 DirectWrite/GDI 依赖。

#### 3.3.4 `LoginUpdateUi`（“检查资源更新中...”）无侵入清理与 `checkIsCocosEnabled` 实证说明

实证逆向确认两项引擎内部约束：
1. **`MainActivity.checkIsCocosEnabled()` 仅作用于 Java 层**：`libminecraftpe.so` 内部的 `AppPlatform_android::isCocosEnabled()` 恒返回 `true`，且 `record.is_nolauncher()` 恒为 `False`，因此 `init.py` 始终执行 `launcher.launcher.run()` → `on_cocos_ready()` → `start_login_progress()`，创建名为 `'launcher_scene'` 的 Cocos 场景并调用 `show_patch_loading_ui()` 弹出 `LoginUpdateUi`。
2. **`MainActivity.getLogoStep()` 必须保持 `3`**：将其调低会阻塞 `Engine Ready` 握手。

因此，在离线 `--mode skip-lobby` 下（零二进制补丁、不影响游戏内模组 `CocosUI`，且在 `direct` 与 `proxy` 模式下自动关闭）：
- **零闪烁更新与重试弹窗抑制**：通过 4 个幂等 `try/except` 块关闭 `MUI.EnableRenderLoadingScreen(False)`、将 `launcher.launcher.show_patch_loading_ui` 与 `show_tip_window` 置为空操作并销毁已有 `loading_ui`/`patch_tip_window`、包装 `launcher.launcher.start_login_progress` 在 `on_cocos_ready()` 落地瞬间仅隐藏名称为 `'launcher_scene'` 的场景（绝不隐藏 `BaseScene`），并包装顶层 `engine_notify_handler_auto.show_tip_window` 仅在 `not launcher.launch_finished` 期间拦截断网重试弹窗（`launch_finished == True` 后正常放行游戏内 `GUI.message_box_mgr` 提示）。开发者可传入 `--show-update-ui` 禁用该清理。
- **轻量离线默认与可选游戏内 Cocos2d UI（`--ingame-ui`）**：在 `skip-lobby` 下配合 `--world` / `--new-world` / `--mod` 默认采用极速轻量模式（不初始化重型 `gui_2d.ui_main.init()`，显著降低内存与进档耗时并提升帧率），同时在暂停菜单中保留原生单按钮纯离线「模组设置」（将 `GeneralSettingsClientSystem` 的实例字段 `_hasCocos` 切换为 `False`、注册 `PauseScreenProxy` 与 `PauseScreenMgr` 去重保护，不改动全局 `B_COCOS_ENABLED`，并支持 `CreateConfigClient` 本地持久化）；需要完整离线游戏内 Cocos2d UI / 水印 / UID 覆盖层时，可显式传入 `--ingame-ui`，脚本将在隐藏 `'launcher_scene'` 后初始化离线玩家与 `gui_2d.ui_main.init()`，设置 `mc_game_ctrl` 单机状态与 `GUI.game_mgr.game_type = InGameType.Single`、调用 `GUI.login_mgr.switch_to_battle()` 与 `GUI.ui_mgr.set_ui_visible(False)`、回退 `setting.get_login_uid`，并过滤非模态 Toast/水印避免误锁游戏内键鼠切换。
- **可选开发版水印控制（`--no-watermark`）**：默认保持官方原样水印不变；显式传入 `--no-watermark` 时，在三种启动模式下均通过零二进制补丁的 Python 层挂钩静默隐藏开发版水印节点。
- **媒体类温和桩化、多槽位 RNGL 与大厅帧率限频**：`CCLive` 与 `CocosWebView` 通过 `jni_cocos_media_stub.hpp` 与 `DrainPendingCocosMainThreadCallbacks()` 在主线程派发确定性结束/错误回调以恢复游戏 BGM；辅助渲染线程通过 `win32_secondary_wgl.hpp` 共享 WGL 上下文绑定次级 RNGL 表面；非游戏大厅激活期间自动应用 `--lobby-fps-cap`（默认 120 FPS），进入 3D 世界后自动解除限频。

---

### 3.4 `proxy`（`--mode proxy` / `--proxy [host:port]`）本地代理架构设计

`--mode proxy` 面向需要验证**完整开发大厅流（资源中心本地 Mod 挂载、多账号切换、3D 角色界面与本地协议联调）**的场景。其核心原则是：**绝不耦合到 `L3: jni` 核心启动链路，完全通过 `ILauncherBridge` 插件化装配，且严格受限于已校验的本地/局域网正向代理服务**。

#### 3.4.1 `ILauncherBridge` 扩展缝与安全闸门架构

```mermaid
flowchart LR
  CLI["L5: CLI (--proxy [host:port])"] --> GUARD["L4: GuardMockEndpoint (强制回环/私网校验 + 禁止官方域名)"]
  GUARD -->|通过| BRIDGE["L4: LobbyMockBridge (实现 ILauncherBridge)"]
  GUARD -->|拒绝| FAIL["立即中止 (Fail-Closed)"]
  DP["L0: DeviceProfile"] --> BRIDGE
  BRIDGE <-->|HTTP JSON (仅本机/局域网)| PROXY["外部本地进程: 本地 HTTP 模拟代理"]
  BRIDGE --> MAB["L3: MainActivityBridge / FakeJvm"]
  MAB -->|"SdkCallback.nativeFinishInit / nativeLoginDone"| MC["Guest: libminecraftpe.so"]
```

#### 3.4.2 本地代理登录时序

```mermaid
sequenceDiagram
  participant Engine as L4 RuntimeEngine
  participant Guard as L4 GuardMockEndpoint
  participant Bridge as L4 LobbyMockBridge
  participant Proxy as Local HTTP Proxy (127.0.0.1:18888)
  participant Guest as libminecraftpe.so (SdkCallback/MainActivity)

  Engine->>Guard: 校验 --proxy 地址
  Guard-->>Engine: 确认回环/私网地址且非官方域名
  Engine->>Bridge: OnGameCoreReady(DeviceProfile, SdkCallbackInvoker)
  Bridge->>Proxy: GET /serverlist/... (获取本地路由表)
  Bridge->>Proxy: GET /mpay/games/x19/config & /login_methods (确认 encrypt=false, guest=2)
  Bridge->>Proxy: POST /mpay/games/x19/devices (携带确定性 DeviceProfile)
  Proxy-->>Bridge: HTTP 201 {device: {id, key(32-hex), urs_device_id}}
  Bridge->>Proxy: POST /mpay/games/x19/devices/<id>/users
  Proxy-->>Bridge: HTTP 200 {user: {id: EntityID, token, login_type: 2}}
  Bridge->>Proxy: POST /x19/sdk/uni_sauth (platform="ad", app_channel="netease")
  Proxy-->>Bridge: HTTP 200 {aid, sdkuid, unisdk_login_json, realname_msg: {}}
  Bridge->>Proxy: POST /pe-authentication (udid=DeviceProfile.device_id)
  Proxy-->>Bridge: HTTP 200 {entity: {entity_id, token, sead, unisdk_login_json}}
  Bridge->>Guest: SdkCallback_nativeFinishInit(uid, 0, extra)
  Bridge->>Guest: MainActivity.setLoginInformation + SdkCallback_nativeLoginDone(sauth_json, 0, extra)
  Note over Guest: 引擎内嵌 Python 大厅层接收登录成功态，后续 HTTP 流量通过 libHttpClient 走同一本地代理
```

#### 3.4.3 `ILauncherBridge` 契约

在 `include/nemc/jni/lobby_bridge.hpp` 的 `ILauncherBridge` 中定义最小状态回调接口（不暴露任何网络类型给 `L3: jni`）：

| 方法 | 职责 |
| ---- | ---- |
| `Name()` | 返回桥接器标识（如 `"direct"`、`"skip-lobby:offline"` 或 `"proxy:127.0.0.1:18888"`） |
| `OnGameCoreReady()` | `Engine Ready` 后触发网络状态同步或本地代理握手 |
| `PerformGuestLogin()` | 在 `proxy` 模式下执行本地游客会话协商；在 `direct`/`skip-lobby` 下返回明确错误 |
| `HandleExtendFunc(std::string_view req_json)` | 处理大厅 Python 侧通过 `MainActivity.extendFunc` 发起的 SDK 查询（账号信息、设备 ID、登录触发） |
| `ExecuteHttpRequest(const HttpRequestSpec& req)` | 在 `direct` 下走系统 WinHTTP，在 `proxy` 下走本地代理，在 `skip-lobby` 下 Fail-Closed 拦截 |

#### 3.4.4 `--proxy` 硬性安全约束（Fail-Closed）

1. **通用本地代理默认与 Fail-Closed**：启用 `--mode proxy` 或 `--proxy [host:port]` 时可指定任意本机正向 HTTP 代理（默认 `127.0.0.1:18888`）；C++ 层未启用 `MockProxyConfig::enabled` 或配置校验失败时直接报错中止，**绝不内置或回退任何公网服务地址**。
2. **严格地址白名单（L0 `MockProxyConfig` + L2 Bionic `connect()` 守卫 + L4 `GuardMockEndpoint` 三层防护）**：
   - 仅允许纯本地 `http://` 代理协议；
   - 默认仅放行回环地址：`127.0.0.0/8`、`::1`、`localhost`；
   - 仅当用户显式追加 `--allow-lan` 时，才额外放行 RFC 1918 私网 IPv4（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`）与链路本地地址（`169.254.0.0/16`）；
   - Bionic POSIX 套接字 `connect()` 同样强制仅放行目标为已校验 `--proxy` 与本机回环调试端口的连接，拒绝其余全部外连（`EACCES`）。
3. **公网与官方域名硬拒绝**：任何公网 IP、非回环域名或匹配 `*.netease.com`、`*.163.com`、`*.16163.com`、`*.minecraft.net`、`*.mojang.com`、`*.xboxlive.com` 的主机名均被无条件拒绝。
4. **TLS 说明与凭据卫生**：宿主侧 `LobbyMockBridge` 与本地代理间采用纯 HTTP RFC 7230 正向代理报文，无 TLS 证书阻力；引擎内 `libcurl` 访问 `https://` 端点时经由本地代理隧道路由，支持自动拉取代理公开 `/ca.crt` 或通过 `--ca-cert <path.pem>` / `NEMC_CA_CERT` 挂载开发 CA（严禁私钥）；合成令牌仅驻留内存并在日志中自动脱敏。

---

## 4. 关键风险与工程缓解清单

| 编号 | 风险描述 | 缓解与工程兜底措施 |
| ---- | -------- | ------------------ |
| **R1** | `onRNGLSurfaceCreated` 与 Bedrock 主渲染线程争抢同一桌面 OpenGL/ANGLE 上下文，导致黑屏或 `EGL_BAD_ACCESS` | 主渲染与次级 RNGL 表面通过共享 WGL 上下文（`win32_secondary_wgl.hpp`）协同渲染，并在销毁时严格配对 `Destroyed`/`Release` |
| **R2** | `CocosUIMTextFont.createTextBitmap(II)V` 像素格式（RGBA vs BGRA / 预乘 Alpha / 行对齐）与 C++ 预期不匹配，导致乱码或花屏 | 采用 DirectWrite 灰度光栅器与 GDI 回退，统一输出 RGBA8888 预乘位图并由 CTest 回归验证 |
| **R3** | `nativeInitBitmapDC` 或 `CocosUIKeyboard` 回调发生跨线程重入，破坏 `FastmemArena` 临时 JNI 堆或 Guest 栈 | 所有 Host → Guest 回调均经 `MainActivity.tick()` 队列或在调用线程同步栈帧中执行，并对临时 `jbyteArray`/`jstring` 立即调用 `DeleteLocalRef` 释放 |
| **R4** | `proxy` 模式下 `libminecraftpe.so` 内部 `libHttpClient.Android.so` 的 HTTPS 校验不信任本地代理自签证书 | 自动只读拉取本地代理 `/ca.crt`（拒绝含私钥响应），并支持 `--ca-cert` 或 `NEMC_CA_CERT` 挂载至虚拟 CA 目录与 `SSL_CERT_FILE` |
| **R5** | 误将 `--proxy` 或 `--safaia` 指向公网地址或官方域名，触发合规风险 | L0 `ValidateMockProxyConfig`、L2 Bionic `connect()`/`sendto()` 与 L4 `GuardMockEndpoint` 执行三层强制 Fail-Closed 校验，纳入默认 CTest 必跑门禁 |
| **R6** | `DeviceProfile` 某字段格式变动（如 `mpay_device_key` 长度非 32 hex 或 `urs_device_id` 为空）导致客户端崩溃 | `DeviceProfile::DeriveDeterministic` 与 `ValidateInvariants()` 强制约束格式不变量并由单元测试覆盖 |
| **R7** | 新增桥接与平台适配代码导致文件超限、叶子目录膨胀或破坏 6 层 DAG / Apache-2.0 许可证白名单 | 按语义子目录拆分，依赖限定宽松许可或系统自带 API（DirectWrite / WinHTTP），所有改动前必跑 `python tools/check_repo_gates.py --verbose` |
