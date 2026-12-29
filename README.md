# NEMC-Dev-Runner

**NEMC-Dev-Runner** 是一个面向《我的世界》中国版模组开发者的开源工具，可以在多平台的桌面端 上直接运行你自己提供的开发版 Android ARM64 APK。

> **合规性声明**:
> 本仓库不分发官方的apk文件 您需要自行下载
> 
## 主要功能

- **三种启动模式，按需切换**：
  - **直接启动（`direct`）**：直接进行官方启动流程（目前暂不支持官方账号登录）
  - **本地代理大厅（`--proxy` / `proxy`）**：只连接你指定的地址(默认 `127.0.0.1:18888`)，并支持自动从本地代理获取公开根证书 `/ca.crt`。
  - **跳过大厅纯离线进档（`--skip-lobby` / `--world` / `--mod` / `skip-lobby`）**：完全断网，直接拉起游戏并进入本地存档；支持 `--mod <path>` 零拷贝只读挂载本地行为包/资源包并在离线暂停菜单中原生使用「模组设置」   


- **独立存档隔离与缓存复用**：
  - 多个测试账号或不同模组环境可以用 `--profile`、`--data-dir` 或阅后即焚的 `--ephemeral` 隔离开，同时共享同一份 APK 解包缓存、着色器缓存和 JIT 磁盘缓存。

## 实测性能参考

以下为常见桌面 Windows x64 环境（1280×720 窗口，开启 Dynarmic JIT 与默认缓存）下的实测参考数据，实际表现会随硬件与场景复杂度有所波动：

| 测试项 | 实测参考表现 |
| ------ | ------------ |
| 3D 世界稳态帧率（1280×720） | 超平坦约 **391 FPS** / 无限地形约 **310 FPS** |
| 大厅界面帧率 | 默认限频稳定 **120 FPS**（可通过 `--lobby-fps-cap` 调整） |
| 首次冷启动进档耗时 | 约 **43 – 49 秒** |
| 便携发行包体积 | 单可执行文件，ZIP 压缩后约 **2 MiB** 左右，不依赖额外 DLL |

## 快速上手

下载 Release 压缩包解压（或自行构建）后，在终端里直接把你的开发版 APK 路径传给 `nemc-dev-runner.exe` 即可：

```powershell
# 1. 直接启动（默认直连模式，打开 1280x720 窗口）
.\nemc-dev-runner.exe .\dev_launcher.apk

# 2. 离线直进本地开发存档（同名存档自动重进，没有就自动新建）
.\nemc-dev-runner.exe .\dev_launcher.apk --world dev_flat

# 3. 零拷贝只读挂载本地模组并离线进档（自动启用明文 .py 加载与离线模组设置）
.\nemc-dev-runner.exe .\dev_launcher.apk --mod .\my_mod_dir

# 4. 连接本地模拟大厅代理（默认 127.0.0.1:18888，自动发现 /ca.crt）
.\nemc-dev-runner.exe .\dev_launcher.apk --proxy

# 5. 严格离线跳过大厅，或多开隔离 / 临时沙箱（退出后自动清理）
.\nemc-dev-runner.exe .\dev_launcher.apk --skip-lobby
.\nemc-dev-runner.exe .\dev_launcher.apk --profile mod_test_a --world test_a
.\nemc-dev-runner.exe .\dev_launcher.apk --ephemeral --world quick_check
```

### 常用窗口快捷键

| 快捷键 | 作用                                               |
| ------ |--------------------------------------------------|
| `Alt` | 在游戏内切换 原生键鼠操作 与 模拟触控输入                           |
| `F8` | 手动强制循环切换输入模式：`自动 [Native+Alt]` → `强制触控` → `强制鼠标` |

## 命令行参数说明

`run` 为默认子命令，日常使用时可以直接省略：

```text
nemc-dev-runner [run] <dev.apk> [参数...]
```

### 1. 启动模式与代理

| 参数 | 默认值 | 说明 |
| ---- | ------ | ---- |
| `--mode <direct\|proxy\|skip-lobby>` | `direct` | 显式指定启动模式：`direct`（直连官方）、`proxy`（仅走本地代理）、`skip-lobby`（严格离线跳过大厅） |
| `--proxy [host:port]` | `127.0.0.1:18888` | 启用本地 HTTP 代理并可选指定地址；未显式传 `--mode` 时自动切换到 `proxy` 模式 |
| `--ca-cert <path.pem>` | 自动发现 | 仅 `proxy` 模式使用：指定本地代理 CA 证书（不传时依次读取环境变量 `NEMC_CA_CERT` 或从代理 `/ca.crt` 自动拉取） |
| `--allow-lan` | 关闭 | 允许 `--proxy` 或 `--safaia` 指向局域网私网 IP（默认仅允许本机回环地址） |
| `--skip-lobby` | 关闭 | 简写，等价于 `--mode skip-lobby`，严格阻断所有外网请求 |

> 提示：传入 `--world`、`--new-world` 或 `--mod` 且没有显式指定 `--mode` 或 `--proxy` 时，程序会自动切到离线 `skip-lobby` 模式，方便快速进档调试。

### 2. 本地进档与开发开关

| 参数 | 默认值 | 说明 |
| ---- | ------ | ---- |
| `--world [name_or_id]` | `NEMC_Dev_World` | 启动后自动进入指定名称或存档目录 ID 的本地世界；已有匹配存档（目录名或 `levelname.txt`）优先重进，不存在则新建 |
| `--new-world [name]` | `NEMC_Dev_World` | 强制新建一个本地世界，不重进已有同名存档 |
| `--world-type <flat\|infinite>` | `flat` | 新建存档的地形类型：`flat`（超平坦，进档快）或 `infinite`（无限地形） |
| `--world-config <file\|json>` | 默认安全值 | 通过 `.json`（支持 JSONC 注释）文件路径或内联 JSON 对象自定义新建世界参数（`seed`、`bonus_chest`、`start_with_map`、`multiplayer_game_type`、`basic_info`、`cheat_info`、`option_info`、`player_info`）；任意未知、类型错误或越界字段均记录告警并回退至默认值 |
| `--mod <path>` | 空 | 零拷贝只读挂载本地模组目录（可重复传参；支持单包、BP/RP 子目录或 `behavior_packs/`+`resource_packs/` 结构；隐式启用 `--plain-py`，未显式指定模式/世界时自动以离线 `skip-lobby` 进入 `NEMC_Dev_World` 并启用纯离线暂停菜单「模组设置」） |
| `--plain-py` | 关闭 | 引擎就绪时提前注入无状态明文 `.py` 导入器，使未打包的明文行为包在首次进世界时原生加载（全启动模式通用，无需重进档或热重载） |
| `--safaia [host:port]` | 关闭 | 开启本机回环 `MCSSafaia` 调试通信（即使在 `--skip-lobby`/`--world` 离线模式下也仅放行回环端口，不外泄公网）；传入 `host:port` 时同时注入目标地址 |
| `--tracy [port\|addr[:port]\|lan]` | 关闭 | 暴露原生 Tracy Profiler（Protocol v83，全模式含纯 `--world`/`--skip-lobby` 通用；默认回环 `127.0.0.1:8086`，支持端口 `1024..65516`、`[::1]:8086`、`0.0.0.0:8086`、`lan` 或私网 LAN/ULA IP，Fail-Closed 拒绝公网 IP 与出站 `connect`） |
| `--no-watermark` | 关闭 | 隐藏开发版水印（默认保留官方原样水印，三种启动模式均生效） |
| `--ingame-ui` | 关闭（`skip-lobby`） | 在离线 `skip-lobby` 模式下显式启用游戏内 Cocos2d `gui_2d` UI（默认走极速轻量离线模式，仍保留原生单按钮暂停菜单「模组设置」） |
| `--no-audio` | 关闭 | 静音模式，跳过音频解码以减少测试开销 |
| `--no-font-mipmaps` | 关闭 | 关闭低分辨率动态 UI 字体图集的自动 Mipmap 优化 |
| `--no-jit-cache` | 关闭 | 禁用默认开启的 JIT 磁盘持久化缓存 |
| `--prewarm-shaders` | 关闭 | 启动时阻塞预编译已记录的着色器配方缓存（默认在后台静默预编译，不阻塞进档） |
| `--show-update-ui` | 关闭（`skip-lobby`） | 在离线 `skip-lobby` 模式下保留启动器更新/重试提示弹窗（默认静默跳过） |

### 3. 窗口、输入与多开存储

| 参数 | 默认值 | 说明 |
| ---- | ------ | ---- |
| `--window` / `--headless` | `--window` | 交互窗口模式（默认持续运行至手动关闭）或无头模式（默认跑 3 帧 / 8000 ms，适合自动化测试） |
| `--width <N>` / `--height <N>` | `1280` / `720` | 窗口分辨率（宽 `320..7680`，高 `240..4320`） |
| `--input-mode <native\|touch>` | `native` | 初始桌面输入模式：`native`（原生键鼠 + `Alt` 切触控）或 `touch`（触屏模拟） |
| `--lobby-fps-cap <N>` | `120` | 非游戏大厅界面的帧率上限（`0..1000`，`0` 表示不限；进 3D 世界后自动解除限制） |
| `--cache <dir>` | `./cache` | 共享只读与派生缓存目录（存放 APK 拆包、着色器缓存与 JIT 磁盘缓存） |
| `--profile <name>` | `default` | 指定独立存档与配置名称（存放于 `<cache>/profiles/<name>`，与 `--data-dir`、`--ephemeral` 互斥） |
| `--data-dir <dir>` | 空 | 指定自定义隔离可写数据目录（与 `--profile`、`--ephemeral` 互斥） |
| `--ephemeral` | 关闭 | 使用临时目录运行，退出后自动清理（与 `--profile`、`--data-dir` 互斥） |

### 4. 调试与内部参数

| 参数 | 默认值 | 说明 |
| ---- | ------ | ---- |
| `--max-frames <N>` | 窗口 `0` / 无头 `3` | 限制运行帧数后自动退出（`0` 表示不限） |
| `--timeout-ms <N>` | 窗口 `0` / 无头 `8000` | 限制运行时长（毫秒）后自动退出（`0` 表示不限） |
| `--screenshot <path.bmp>` | 空 | 运行结束前将当前画面保存为 BMP 截图 |
| `--device-seed <string>` | 自动持久化 | 覆盖 `profile.json` 里的本地虚拟设备种子，方便同机多开区分身份 |
| `--cocos-surface <auto\|on\|off>` | `auto` | 控制游戏内 CocosUI 渲染表面开关 |
| `--jit-cache <dir>` | `<cache>/jit_cache/v3` | 自定义共享 JIT 磁盘缓存目录 |
| `--no-shared-jit` | 关闭 | 关闭多核共享 JIT 代码缓存，回退为每线程独立 JIT |
| `--no-fastmem` | 关闭 | 关闭 0 偏移 Fastmem 直访，改为安全回调访存（仅排查问题时使用） |
| `--no-native-interpose` | 关闭 | 禁用宿主原生 x64 插桩（跳过 `libminecraftpe.so` 哈希函数作用域覆盖与 8 字节序言补丁），一键回退至 100% 未修改 Guest ARM64 执行用于排障 |
| `--cycle-counting` | 关闭 | 在 `run` 模式下开启 JIT 周期计数 |
| `--py-eval <expr>` | 空 | 引擎就绪后通过内嵌 Python 2.7 执行一段表达式 |
| `--py-script <file.py>` | 空 | 引擎就绪后执行本地 Python 脚本文件 |
| `--js-call <json>` | 空 | 引擎就绪后调用 `MainActivity.nativeJsCall` |
| `--launch-command <cmd>` | 空 | 引擎就绪后发送启动指令 |
| `--trace-thunks` | 关闭 | 打印宿主 Thunk 调用追踪日志 |
| `--debug` | 关闭 | 开启详细 Debug 日志输出 |

### 5. 其他子命令

| 命令 | 说明 |
| ---- | ---- |
| `nemc-dev-runner inspect <dev.apk> [--debug]` | 只读检查 APK 结构、合规闸门与核心 `.so` 闭包 |
| `nemc-dev-runner load <dev.apk> [--cache\|--data-dir\|--profile\|--ephemeral\|--no-jit-cache\|--no-native-interpose\|--debug]` | 仅执行拆包、内存映射、重定位与符号绑定干跑检查 |
| `nemc-dev-runner boot-probe <dev.apk> [同 load + --trace-thunks --no-fastmem]` | 探测各模块 `DT_INIT_ARRAY` 与 `JNI_OnLoad` 启动链路 |
| `nemc-dev-runner --help` / `-h` | 打印命令行帮助信息 |

## 从源码构建（Windows）

需要 **Visual Studio 2022**（包含「使用 C++ 的桌面开发」工作负载）、**CMake >= 3.24** 与 **Python 3**（用于运行仓库检查脚本）：

```powershell
# 1. 运行仓库检查门禁
python tools/check_repo_gates.py --verbose

# 2. 构建带 Dynarmic JIT 的完整运行版本 (推荐日常使用)
cmake --preset win-msvc-dynarmic
cmake --build --preset win-msvc-dynarmic --parallel
ctest --preset win-msvc-dynarmic --output-on-failure

# 可选：构建无外部依赖的快速回归版本
cmake --preset win-msvc-release
cmake --build --preset win-msvc-release --parallel
ctest --preset win-msvc-release --output-on-failure
```

编译产物位于 `build/win-msvc-dynarmic/Release/nemc-dev-runner.exe`。更多分层架构说明、工程规范与技术决策记录见 [`docs/`](docs/architecture/overview.md)。

## 开源协议与依赖

- 本项目采用 **Apache-2.0** 协议发布，详见 [LICENSE](LICENSE)。
- 全部第三方依赖均限定在宽松开源协议范围内（`0BSD` / `MIT` / `Apache-2.0` / `BSD` / `Zlib` / `BSL-1.0`），不包含任何 GPL 代码。
