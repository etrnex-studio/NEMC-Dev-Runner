# 分层架构与目录编排

> 状态：生效 · 可执行规则见 [`tools/check_repo_gates.py`](../../tools/check_repo_gates.py)

## 1. 设计目标

- **目录即边界**：每个层次只通过 `include/nemc/<layer>/` 暴露公开头文件；跨层内部实现完全私有化。
- **严格单向 6 层 DAG**：禁止反向包含、禁止未授权跨同层包含、禁止任意文件级或层级循环依赖。
- **规则交由工具把关**：所有 `#include` 依赖边界、循环检测、SPDX 头与合规红线均由 `python tools/check_repo_gates.py` 自动拦截；450 行文件规模与单目录 >8 文件以非阻塞 `[ADVISORY]` 提醒把关并支持文件头自豁免。

## 2. 六层依赖 DAG 总览

```mermaid
flowchart TD
  L5["L5: app / cli<br/>src/main.cpp · src/app/"]
  L4["L4: runtime<br/>RuntimeEngine 组合根"]
  L3_JNI["L3: jni<br/>FakeJVM · MainActivityBridge"]
  L3_JIT["L3: jit<br/>ICpuBackend · DynarmicBackend"]
  L2_ELF["L2: elf<br/>ELF64 解析 · 9-lib Linker"]
  L2_THUNK["L2: thunk<br/>8B SVC 桩池 · ARM64 内联微库 · Bionic/NDK/Graphics 垫片"]
  L1_MEM["L1: mem<br/>0 偏移 47-bit FastmemArena · W^X"]
  L1_BYOB["L1: byob<br/>ZIP/Inflate · APK 合规闸门"]
  L0["L0: common<br/>GuestAddr · Result&lt;T&gt; · 日志"]

  L5 --> L4
  L5 --> L1_BYOB
  L4 --> L3_JNI
  L4 --> L3_JIT
  L4 --> L2_ELF
  L4 --> L2_THUNK
  L4 --> L1_BYOB
  L4 --> L1_MEM
  L3_JNI --> L2_ELF
  L3_JNI --> L2_THUNK
  L3_JNI --> L1_MEM
  L3_JIT --> L2_THUNK
  L3_JIT --> L1_MEM
  L2_ELF --> L2_THUNK
  L2_ELF --> L1_MEM
  L2_THUNK --> L1_MEM
  L1_MEM --> L0
  L1_BYOB --> L0
```

### 2.1 层间依赖允许矩阵（机器强制规则）

下表与 `tools/check_repo_gates.py` 中的 `ALLOWED_LAYER_DEPS` 一一对应，修改本表时必须同步更新门禁脚本：

| 层级 | 模块目录 | 允许包含的 `nemc/<layer>/` 公开头 | 明确禁止 |
| ---- | -------- | --------------------------------- | -------- |
| **L0** | `common` | `common` | 一切更高层（`mem`/`byob`/`thunk`/`elf`/`jni`/`jit`/`runtime`/`app`） |
| **L1** | `mem` | `common`, `mem` | `byob` 及 `L2..L5` |
| **L1** | `byob` | `common`, `byob` | `mem` 及 `L2..L5` |
| **L2** | `thunk` | `common`, `mem`, `thunk` | `byob`, **`elf`**, `L3..L5`（`elf -> thunk` 严格单向） |
| **L2** | `elf` | `common`, `mem`, `thunk`, `elf` | `byob`, `L3..L5` |
| **L3** | `jni` | `common`, `mem`, `thunk`, `elf`, `jni` | `byob`, `jit`, `L4..L5` |
| **L3** | `jit` | `common`, `mem`, `thunk`, `jit` | `byob`, `elf`, `jni`, `L4..L5` |
| **L4** | `runtime` | `common`, `mem`, `byob`, `thunk`, `elf`, `jni`, `jit`, `runtime` | `app`（L5） |
| **L5** | `app` (`src/main.cpp`, `src/app/`) | `L0..L4`, `app` | 禁止包含任何下层 `src/` 私有头 |
| **Test** | `tests/` | `L0..L4` 公开头（`nemc/...`） | 禁止包含 `src/` 下任意私有实现头 |

> **关键不变量**：
> - `L2` 内部仅允许 `elf -> thunk` 单向依赖（链接器在重定位阶段向 `ThunkTable` 解析或分配函数桩与数据符号），**严禁 `thunk -> elf`**；若 Bionic 垫片需要 `dlopen`/`dlsym`/`dl_iterate_phdr` 等动态链接回调，须通过函数指针或轻量接口由 `L4: runtime` 在装配期注入。
> - `L3` 中 `jni` 与 `jit` 彼此隔离；`FakeJVM` 调用 Guest 代码或读取寄存器时经由注入回调或 `L4: runtime` 协调，不互相包含。

## 3. 多级目录编排与子模块约定

```text
NEMC-Dev-Runner/
├─ .github/workflows/             ci-windows.yml（Windows x64 门禁、双预设测试与轻量便携包流水线）
├─ AGENTS.md                      公共 Agent 协作入口（本地可选叠加未入库的 AGENTS.local.md）
├─ CMakeLists.txt                 CMake 构建主配置（C++20 / 可选 0BSD Dynarmic & zlib SDL3）
├─ CMakePresets.json              跨平台构建与测试预设（Release 启用 /Gw /Gy /OPT:REF /OPT:ICF）
├─ include/nemc/                  公开头文件树（唯一跨层 API 出口）
│  ├─ common/                     L0：types.hpp（GuestAddr/ThunkId/Result<T>/PID·TID）、log.hpp、
│  │                              atomic_file.hpp（原子写入/安全重命名/长路径辅助）、
│  │                              json_mini.hpp（零依赖 RFC 8259 扁平 JSON 编解码与转义 SSOT）、
│  │                              utf_codec.hpp（UTF-8↔UTF-16 与 Win32 宽字符编解码，支持代理对）、
│  │                              profile_store.hpp（profile.json 确定性 device_seed 持久化）、
│  │                              runtime_paths.hpp（共享缓存/隔离配置目录与纯 Android POSIX 虚拟路径 SSOT）、
│  │                              device_profile.hpp（DeviceProfile 确定性设备画像与动态 6–8 核缩放 SSOT）、
│  │                              host_thread_qos.hpp（3 层 Win32 混合核 QoS 与 RAII 1 ms 时钟）、
│  │                              mock_proxy_config.hpp（MockProxyConfig 通用本地代理 Fail-Closed 校验）、
│  │                              mod_pack_scanner.hpp（本地模组行为包/资源包扫描、JSONC manifest 解析与 UUID 去重）、
│  │                              process_memory.hpp（跨平台进程内存 WorkingSet/Peak/PrivateBytes 遥测）、
│  │                              launch_mode.hpp（LaunchMode[Direct/SkipLobby/Proxy]/CocosSurfaceMode/WorldType 与看门狗裕量）、
│  │                              tracy_config.hpp（TracyConfig CLI 解析与回环/私网 LAN Fail-Closed 端口窗口校验）、
│  │                              world_config.hpp（零依赖 JSON/JSONC 世界创建配置解析与告警回退默认 SSOT）、
│  │                              guest_callback.hpp（IGuestCallbackInvoker）、
│  │                              guest_thread.hpp（IGuestThreadSpawner）、asset_provider.hpp（IAssetProvider）、
│  │                              input_event.hpp（DesktopInputEvent[含 TextChar]/InputMode/相对鼠标源常量）、symbolizer.hpp
│  ├─ mem/                        L1：fastmem_arena.hpp（0 偏移 47-bit 虚拟内存域、无锁快照查询 + 原子保留范围）
│  ├─ byob/                       L1：apk_extractor.hpp（ZIP/APK 只读检视、9-lib 拆解与按 APK 哈希分桶缓存）、
│  │                              apk_asset_store.hpp（mmap + 512 MiB LRU + 后台预热 + SetSilentAudio）
│  ├─ thunk/                      L2：thunk_table.hpp（32B FastThunkSlot、SVC 桩池与 W^X RX 内联 ARM64 池）、
│  │                              gl_shadow_state.hpp（4 KiB PIC GL 状态影页 POD，锚定 tpidr_el0+0x180）、
│  │                              bionic_shim.hpp（含 SetBionicNetMode 三模式策略、SetBionicSafaiaTarget、SetBionicTracyConfig、SetBionicVirtualMounts 与 ExportWindowsRootCaBundle）、android_ndk_shim.hpp、
│  │                              textbox_state.hpp（复用 L0 utf_codec 的 UTF-16 代理对感知文本框状态机）、
│  │                              font_rasterizer.hpp（IFontRasterizer DirectWrite 灰度/GDI/无头字形光栅器）、
│  │                              graphics_backend.hpp（IGraphicsBackend、着色器缓存、指针捕获、按需 IME 开关、大厅限频与字体 Mipmap）、
│  │                              graphics_types.hpp、glsl_translator.hpp（GLSL ES 1.00/3.00 → Desktop GLSL 3.30 Core 翻译）
│  ├─ elf/                        L2：elf64.hpp、linker.hpp（支持 SetNativeInterposeEnabled 原生插桩开关）
│  ├─ jni/                        L3：fake_jvm.hpp（233 槽位 JNI 1.6、双路文本框/剪贴板/Cocos 弹窗态与无锁热路径）、lobby_bridge.hpp（ILauncherBridge）、
│  │                              main_activity_bridge.hpp（支持 NativeKbMouse/TouchEmulation、5 参数 nativeSetTextboxText 与 SdkCallback 解析）
│  ├─ jit/                        L3：cpu_backend.hpp（继承 IGuestCallbackInvoker）、dynarmic_backend.hpp
│  └─ runtime/                    L4：cli_options.hpp（纯 CLI 参数解析与三模式智能默认/简写规则）、
│                                 engine.hpp（组合根与编排）、
│                                 input_context.hpp（3 态上下文输入控制器 + 宿主权威 Alt 触控切换 + Cocos 弹窗自动切触控 + F8 覆写）、
│                                 lobby_mock_bridge.hpp（直连 WinHTTP / 本地代理桥接与 /ca.crt 自动发现）
├─ src/                           实现与层内私有头文件（禁止跨层 include，叶子目录 ≤8 警告 / ≤12 上限）
│  ├─ common/                     atomic_file.cpp、device_profile.cpp、host_thread_qos.cpp、json_mini.cpp、
│  │                              log.cpp、mock_proxy_config.cpp、process_memory.cpp、profile_store.cpp
│  ├─ mem/                        fastmem_arena.cpp、fastmem_os_ops.hpp、fastmem_snapshot.hpp
│  ├─ byob/                       apk_extractor.cpp、apk_asset_store.cpp、asset_lru_cache.hpp、asset_prewarm.hpp、
│  │  │                           elf_needed_scan.hpp、extract_stamp.hpp、silent_audio.hpp
│  │  └─ zip/                     inflate.hpp、inflate.cpp（RFC 1951 DEFLATE 解压）、zip_reader.hpp、zip_reader.cpp（ZIP64 中央目录解析）
│  ├─ thunk/                      thunk_table.cpp、bionic_shim.cpp、android_ndk_shim.cpp
│  │  ├─ arm64_inline/            arm64_asm.hpp、inline_gl.hpp（PIC GL 影页）、inline_heap.hpp（46-bin TLS 堆）、
│  │  │                           inline_mem.hpp、inline_str.hpp、inline_sync.hpp、inline_tls_math.hpp
│  │  ├─ bionic/                  bionic_internal.hpp 及按子域拆分的 6 个语义子目录：
│  │  │  ├─ mem/                  bionic_data.cpp、bionic_mem.cpp、bionic_heap.hpp、bionic_heap_types.hpp、
│  │  │  │                        bionic_large_alloc.hpp、bionic_shared_map.hpp（MAP_SHARED 退出落盘）、bionic_tcache.hpp
│  │  │  ├─ string/               bionic_string_wchar.cpp、bionic_locale_wchar.cpp、bionic_printf.hpp、bionic_scanf.hpp
│  │  │  ├─ io/                   bionic_epoll.hpp（含 EPOLLET 边沿触发与 EPOLLRDHUP）、bionic_io.cpp、bionic_pipe.hpp、bionic_poll_select.hpp、
│  │  │  │  │                     bionic_vfd.hpp、bionic_virtual_paths.hpp（虚拟/沙箱路径常量 SSOT）
│  │  │  │  └─ fs/                bionic_dir_fs.hpp（纯 POSIX realpath）、bionic_fd_io.hpp、
│  │  │  │                        bionic_path_resolver.hpp（最长前缀挂载表与路径穿越防线）、
│  │  │  │                        bionic_sandbox_fs.hpp、bionic_stdio_dir.hpp、bionic_win_path.hpp
│  │  │  │  └─ mount/             bionic_overlay_mounts.hpp（本地模组零拷贝只读虚拟叠加挂载、EROFS 写保护与虚拟 entities 目录）
│  │  │  ├─ sync/                 bionic_mutex_fast.hpp、bionic_pthread.cpp、bionic_pthread_sync.hpp、bionic_sync.hpp
│  │  │  ├─ net/                  bionic_net.hpp（三模式网络策略：Direct 透传 / Proxy Fail-Closed / SkipLobby 离线）、
│  │  │  │  │                     bionic_net_addr.hpp、bionic_net_msg.hpp、
│  │  │  │  │                     bionic_proxy_tunnel.hpp（Fail-Closed 本地代理 CONNECT 隧道）、
│  │  │  │  │                     bionic_safaia_policy.hpp（回环 Safaia IPC 策略与隔离校验）、
│  │  │  │  │                     bionic_socket_platform.hpp、bionic_socket_table.hpp、bionic_sysprop.hpp
│  │  │  │  ├─ tracy/             bionic_tracy_policy.hpp（Tracy TCP 端口窗口单槽监听与 LAN UDP 8086 Fail-Closed 策略）
│  │  │  │  └─ tls/               bionic_win_ca.hpp（Windows 系统 ROOT CA 证书束 PEM 导出）
│  │  │  └─ sys/                  bionic_sys.cpp（含真实 AArch64 setjmp/longjmp 寄存器上下文保存恢复）、bionic_math_zlib.cpp、bionic_cxa.hpp、bionic_dl.hpp、
│  │  │     │                     bionic_syscall.hpp（统一防溢出可中断休眠）、bionic_time.hpp、bionic_zlib_codec.hpp、bionic_zlib_stream.hpp
│  │  │     └─ zlib/              zlib_huff.hpp
│  │  ├─ android/                 asset_manager_shim.cpp、asset_manager_shim.hpp、asset_manager_state.hpp、looper_shim.hpp
│  │  │  └─ audio/                aaudio_types.hpp、wasapi_sink.hpp（零依赖 Win32 WASAPI 共享事件驱动输出与静默回退）、
│  │  │                           host_pcm_output.hpp（推流 PCM_I16 环形缓冲）、aaudio_registry.hpp（独立 Guest 音频线程泵）、
│  │  │                           aaudio_shim.hpp、aaudio_shim.cpp（libaaudio.so 桩与 AudioDevice 宿主输出）
│  │  └─ graphics/                frame_interval_tracker.hpp（加载与大厅 FPS 限频）及子域：
│  │     ├─ astc/                 astc_bise.hpp、astc_cache.hpp、astc_cem.hpp、astc_decoder.hpp
│  │     ├─ cache/                shader_binary_cache.hpp、win32_shader_cache_bridge.hpp
│  │     ├─ font/                 win32_dwrite_font_rasterizer.hpp、win32_dwrite_font_rasterizer.cpp（DirectWrite 灰度光栅器与 OpenType 紧致度量）、
│  │     │                        win32_font_rasterizer.cpp（GDI 灰度回退）、font_composite.hpp（对比度曲线 LUT）、headless_font_fallback.hpp
│  │     ├─ headless/             headless_graphics_backend.cpp、headless_egl_state.hpp、headless_gles_caps.hpp、
│  │     │                        headless_gles_state.hpp、headless_program_state.hpp
│  │     ├─ shader/               glsl_es_translator.cpp（WGL GLSL ES→GL33 翻译）、glsl_reflection.hpp
│  │     ├─ win32/                desktop_graphics_backend.cpp、win32_egl_loader.hpp、win32_frame_capture.hpp、
│  │     │  │                     win32_gpu_init.hpp、win32_input_queue.hpp（按需 IME/WM_CHAR 与 Alt 反重锁）、
│  │     │  │                     win32_raw_mouse.hpp、win32_secondary_wgl.hpp（次级线程共享 WGL 上下文）、
│  │     │  │                     win32_window.hpp（Alt 菜单屏蔽与按需 imm32 动态绑定）
│  │     │  ├─ dispatch/          desktop_backend_impl.hpp、desktop_backend_gl_ops.cpp（GLES3 着色器/纹理/绘制分派）
│  │     │  └─ gl/                win32_dense_handles.hpp、win32_etc2_decoder.hpp、win32_tex_compat.hpp、
│  │     │     │                  win32_gl_state_cache.hpp、win32_gles_bridge.hpp（跨线程延迟删除队列）、
│  │     │     │                  win32_gles_bridge_ext.hpp、win32_gles_forwarder.hpp、win32_gles_forwarder_ext.hpp
│  │     │     └─ atlas/          ui_font_mipmap.hpp（DynamicTextTexture 动态 UI 字体图集自动 Mipmap 与 LOD Bias）
│  │     └─ thunks/               egl_gles_thunk.cpp、egl_gles_thunk.hpp、gles_thunk_state.hpp、
│  │                              gles_shader_thunk.cpp、gles_draw_thunk.cpp、gles_ext_thunk.hpp、gles_3d_thunk.hpp
│  ├─ elf/                        elf64.cpp、linker.cpp、linker_preload.hpp、linker_reloc.hpp、linker_reloc.cpp、linker_symtab.hpp（实现 IAddressSymbolizer 实时地址符号化）
│  ├─ jni/                        L3 JNI 按子域拆分：
│  │  ├─ jvm/                     fake_jvm.cpp、fake_jvm_internal.hpp、jni_env_methods.cpp、jni_env_fields.cpp、
│  │  │                           jni_env_arrays_strings.cpp（UTF-8↔UTF-16 JNI 字符串）、jni_input_events.cpp、jni_security.cpp、jni_rsa_verify.hpp
│  │  ├─ storage/                 shared_prefs_store.hpp、shared_prefs_store.cpp、shared_prefs_jni.cpp（原子 JSON SharedPreferences 与 SecureStorageKey）
│  │  ├─ platform/                jni_app_platform.cpp（纯 POSIX AppPlatform、lockCursor/unlockCursor、top_screen 追踪与 tick 队列）、
│  │  │                           jni_fmod.hpp（org/fmod/FMOD 与 org/fmod/AudioDevice JNI 桥接）、
│  │  │                           jni_textbox_clipboard.hpp、jni_textbox_clipboard.cpp（Bedrock 文本框状态与 Win32 Unicode 剪贴板辅助）
│  │  ├─ cocos/                   jni_cocos_bridge.cpp、jni_cocos_media_stub.hpp（CCLive/CocosWebView 温和桩与主线程回调）
│  │  ├─ lobby/                   jni_lobby_bridge.cpp、jni_http_client.cpp、unisdk_props_helper.hpp
│  │  └─ activity/                main_activity_bridge.cpp
│  ├─ jit/                        cpu_backend.cpp 及按子域拆分：
│  │  ├─ dynarmic/                dynarmic_backend.cpp、dynarmic_backend_internal.hpp、dynarmic_threads.cpp、
│  │  │  │                        dynarmic_callbacks.cpp、dynarmic_callbacks.hpp、dynarmic_cas.hpp、
│  │  │  │                        dynarmic_fastmem_veh.hpp、dynarmic_fault_diag.hpp
│  │  │  └─ pool/                 jit_slot_factory.hpp（Direct-IR 与 SharedCodeCache 槽位装配）、jit_worker_pool.hpp（热 Dynarmic::A64::Jit 池）、jit_watchdog.hpp（看门狗）、shared_jit_cache.hpp（SharedCodeCache 与持久化）
│  │  └─ syscall/                 linux_syscall.cpp、linux_syscall.hpp、linux_syscall_io_mem.cpp
│  ├─ runtime/                    engine.cpp、engine_run.cpp、profile_staging.hpp（共享缓存与隔离配置装载）、
│  │  │                           run_helpers.hpp（极简标题与双路 IME/文本框调度）、bmp_writer.hpp、
│  │  │                           cocos_lifecycle.hpp（多槽位 RNGL 与主线程回调排空）、
│  │  │                           world_entry.hpp（零闪烁清理/离线战斗态 gui_2d 引导/存档重进）、world_progress.hpp
│  │  ├─ scripts/                 launcher_ui_scripts.hpp（离线更新弹窗清理与 gui_2d 战斗态引导脚本构建器）、
│  │  │                           plain_py_loader.hpp（早注入无状态明文 .py 导入器、离线模组设置与 Safaia 目标提示）、
│  │  │                           runtime_hooks.hpp（跨模式 Cocos2d 模态弹窗过滤与可选水印抑制）
│  │  └─ launcher/                direct_http_client.hpp（直连 WinHTTP 客户端，系统 CA 校验）、
│  │                              mock_endpoint_guard.cpp、local_http_client.hpp、
│  │                              lobby_mock_bridge.cpp（直连与本地代理桥接、/ca.crt 自动发现）
│  ├─ app/                        cli_print.hpp（CLI 用法与汇总格式化）
│  └─ main.cpp                    L5：CLI 入口（默认 run 交互窗口、简写解析与 CRT 无效参数防护）
├─ tests/                         CTest 单元测试与实时 JIT/ELF/Thunk 集成验证
├─ tools/                         零依赖运维与静态门禁脚本
│  ├─ check_repo_gates.py         仓库自动化工程门禁（DAG / SPDX / 行数 / 合规）
│  └─ inspect_apk.py              Phase-0 APK/ELF64 只读审计工具
└─ docs/                          架构、决策、工程规范与合规文档
```

### 3.1 共享缓存、隔离配置与纯 Android POSIX 虚拟路径边界

- **共享缓存与实例配置解耦**：`--cache <dir>` 仅保存只读/派生共享产物（`apks/<stem>_<crc8>/lib/arm64-v8a/*.so`、`vanilla.mcp` 硬链接源、`shader_cache/`、`jit_cache/` 默认启用且可用 `--no-jit-cache` 关闭）；可写用户数据按实例严格隔离至 `--data-dir <dir>`、`--profile <name>`（默认 `<cache>/profiles/default`）或退出自动清理的 `--ephemeral` 临时沙箱。每个配置目录通过 `<profile>/profile.json` 原子持久化固定 `device_seed`，迁移或重命名目录不改变设备身份；`SharedPreferences` 原子落盘于 `<profile>/shared_prefs/*.json`。
- **零宿主机盘符泄漏**：所有 Guest 可见边界（`MainActivityBridge`、`AppPlatform`、`java/io/File`、`realpath` 与 `nativeJsCall` Python `execfile` 参数）一律只传递纯 Android Linux POSIX 虚拟路径（`/data/user/0/com.netease.x19/files`、`/storage/emulated/0/Android/data/com.netease.x19/files`、`.../obb/...`、`.../cache`、`/data/local/tmp`），由 `bionic_path_resolver.hpp` 的单一真源最长前缀挂载表在 `SandboxFs` 内部转换为受限宿主机路径并严守 `..` 越界拒绝。
- **关键运行开关**：支持省略 `run` 子命令直传 `<apk>` 且默认 `direct` 模式 + 1280×720 交互窗口（`--headless` 切换为 3 帧 / 8000 ms 无头 CI）；支持 `--mode <direct|proxy|skip-lobby>`、`--skip-lobby`（等价 `skip-lobby`）、`--world [name_or_id]` / `--new-world [name]`（未显式指定模式时自动切离线 `skip-lobby`，同名或同目录 ID 存档优先重进）、`--world-config <file|json>`（JSON/JSONC 文件或内联对象自定义世界创建参数，非法/未知字段告警并安全回退）、`--mod <path>`（可重复，零拷贝只读挂载本地模组包，隐式启用 `--plain-py` 并在未指定模式/世界时默认离线进档与纯离线暂停菜单模组设置）、`--proxy [host:port]` 自动切换 `proxy` 模式（默认 `127.0.0.1:18888`，未传 `--ca-cert` 时依次读取 `NEMC_CA_CERT` 或从本地代理自动发现 `/ca.crt`）、`--allow-lan`、`--safaia [host:port]`（全模式可选回环 Safaia 调试 IPC）、`--tracy [port|addr[:port]|lan]`（全模式 Fail-Closed 原生 Tracy Profiler 端口窗口监听与 LAN 广播策略）、`--plain-py`（首次进档原生加载明文 `.py` 行为包）、`--no-watermark`（全模式可选隐藏开发水印），以及 `--data-dir <dir>`、`--profile <name>`、`--ephemeral`、`--no-jit-cache`、`--no-native-interpose`（禁用宿主原生 x64 插桩与 `libminecraftpe.so` 8 字节序言热补丁，一键回退至纯 Guest ARM64 执行排障）、`--no-font-mipmaps`、`--no-audio`、`--lobby-fps-cap <N>`、`--ingame-ui` 与 `--show-update-ui`。

### 3.2 目录拆分与头文件隐私规则

1. **语义子目录与叶子文件数上限**：空目录与占位文件不入库；公开头文件 `include/nemc/<layer>/` 保持扁平稳定，私有实现按 `src/<layer>/<subsystem>/<subdomain>/` 语义分组，每个叶子目录超过 8 个 C/C++ 文件触发门禁警告、超过 12 个触发门禁报错，并保持有辨识度的文件名。
2. **公开头文件洁净度**：`include/nemc/<layer>/**` 内的任何引号包含（`#include "..."`）**必须**以 `"nemc/<allowed_layer>/"` 开头，严禁使用 `../` 相对路径穿越目录，严禁包含 `src/` 私有头。
3. **层内私有头文件隔离**：`src/<layer>/**` 中允许包含本层私有头文件（例如 `src/byob/apk_extractor.cpp` 包含 `"byob/inflate.hpp"`，或 `src/thunk/bionic/io/bionic_io.cpp` 包含 `"thunk/bionic/bionic_internal.hpp"`），但**严禁**包含其他层的私有头或使用 `../` 越层引用。
4. **禁止循环依赖**：不仅层与层之间必须构成 DAG，同一层内的头文件之间也不允许出现循环 `#include`；门禁脚本会对完整包含图做 DFS 环路检测。

## 4. 核心运行时数据流

```text
用户官方开发版 APK（只读 BYOB）
  │
  ▼ [L1: byob] 合规闸门：校验未加壳 ELF64 → 提取 9-lib 闭包至 gitignored cache/
  ▼ [L1: mem]  保留 0 偏移低 47-bit 规范 FastmemArena（严格 W^X）
  ▼ [L2: thunk] 注册 8B SVC #(0x8000|id); RET 函数桩 + 原生 ARM64 内联微库 + Fastmem Guest 数据符号 + Bionic TLS
  ▼ [L2: elf]  按 DT_NEEDED 拓扑装载 9 模块 → 应用 1,089,531 RELA → 登记 dl_iterate_phdr
  ▼ [L3: jni]  在 Fastmem 构建 FakeJVM / JNIEnv 虚表与 MainActivity/GameActivity 原生桥接
  ▼ [L3: jit]  绑定 Fastmem / TPIDR_EL0 / SVC·HLT 分派 / Linux ARM64 SVC → 执行 DT_INIT_ARRAY & JNI_OnLoad
  ▲ [L4: runtime / L5: app] 统一编排 inspect / load / boot-probe / run 生命周期
```
