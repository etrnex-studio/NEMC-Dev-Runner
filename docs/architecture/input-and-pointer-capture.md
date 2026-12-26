# 原生键盘鼠标输入、光标锁定/隐藏与热切换输入架构设计

> 状态：实证审计与架构规范 · 关联：[分层架构总览](overview.md) · [三启动模式与 CocosUI](launch-modes-and-cocos-ui.md) · [工程编码规范](../conventions/engineering.md) · [开源合规与安全红线](../conventions/compliance-and-safety.md)

本文基于对官方开发版 APK（`libminecraftpe.so` ARM64 机器码反汇编 + `classes.dex` / `classes4.dex` 字节码审计）以及 `NEMC-Dev-Runner` 输入管线（`input_event.hpp`、`win32_input_queue.hpp`、`main_activity_bridge.cpp`、`jni_input_events.cpp`）的实证分析，说明两项核心设计：

1. **原生键鼠输入与 3D 视角光标锁定/隐藏机制**；
2. **高内聚、低耦合的输入翻译层与上下文状态机，支持无缝热切换「原生键鼠 (`NativeKbMouse`)」与「触屏模拟 (`TouchEmulation`)」**。

---

## 1. 二进制与 DEX 实证审计结论

### 1.1 `libminecraftpe.so` 与 `classes.dex` 实测发现

通过对 `libminecraftpe.so`（`.text` 与 `.rodata`）及 `classes.dex` / `classes4.dex` 的只读审计，确认了 Bedrock Android（含网易中国版 3.11）完整的原生鼠标与光标锁定链路：

| 实证维度 | 定位位置（只读审计） | 精确机制与签名 |
| -------- | -------------------- | -------------- |
| **光标锁定 JNI 回调** | `libminecraftpe.so` `0x6b3790c` / `0x6b3793c`（`AppPlatform_android`）与 `classes.dex` `0x27ecb0` / `0x28285c` | 引擎在进入 3D 世界 / 关闭菜单时主动调用 `MainActivity.lockCursor()V`；在打开 `Esc` 暂停菜单、背包、聊天或退出世界时主动调用 `MainActivity.unlockCursor()V`。Android 侧通过 `View.setPointerIcon(TYPE_NULL)` + `View.requestPointerCapture()` / `releasePointerCapture()` 切换相对鼠标流。 |
| **物理键盘探测** | `libminecraftpe.so` `0x6b37a60` 与 `classes.dex` `0x27def4` | 引擎调用 `MainActivity.hasHardwareKeyboard()Z` 查询物理键盘状态；返回 `true` 后启用完整桌面键鼠热键与交互布局。 |
| **AGDK 输入入口** | `classes4.dex` `GameActivity.processMotionEvent` (`0x230c4c`) 与 `libminecraftpe.so` `GameActivityEventsInit` (`0x12460068`) | `onGenericMotionEvent` 与 `onTouchEvent` 统一调用 `onTouchEventNative(JLandroid/view/MotionEvent;IIIIIJJIIIIIIFF)Z`，共 16 个参数：前 8 个整型/指针槽走 `x0..x7`，第 9..17 槽走 9 个 AAPCS64 栈槽（`action`, `eventTime`, `downTime`, `flags`, `metaState`, `actionButton`, `buttonState`, `classification`, `edgeFlags`），最后 2 个 `float`（`xPrecision`, `yPrecision`）走 `s0`/`s1`。 |
| **输入源分流器** | `libminecraftpe.so` `main_android.cpp` `0x6b23914`..`0x6b239a8` | 引擎按 `MotionEvent.getSource()` 严格分流：<br/>- `0x2002`（`AINPUT_SOURCE_MOUSE = 8194`）→ `0xaa68680(ev, is_relative=false)`（绝对桌面鼠标）<br/>- `0x20004`（`AINPUT_SOURCE_MOUSE_RELATIVE = 131076`）或 `0x10004`（`TRACKBALL`）→ **`0xaa68680(ev, is_relative=true)`（3D FPS 相对视角旋转）**<br/>- `0x1002`（`AINPUT_SOURCE_TOUCHSCREEN = 4098`）→ `0x6b2da70(ev)`（触屏多指处理） |
| **相对鼠标轴读取** | `libminecraftpe.so` `0xaa68680`..`0xaa68780` | 当 `is_relative == true`（`source == 0x20004`）时，引擎通过 `GameActivityPointerAxes_getAxisValue` 读取 **`AXIS_X (0)` 作为 `dx`**、**`AXIS_Y (1)` 作为 `dy`**，并直接喂入 `Mouse::feed`（`0x92b91ac` / `0x92b91d8`）；当 `action == 8`（`ACTION_SCROLL`）时读取 **`AXIS_VSCROLL (9)`** 并乘以 `120.0f`；按键状态读取 `buttonState`（`offset +44`：`BUTTON_PRIMARY=1`、`BUTTON_SECONDARY=2`、`BUTTON_TERTIARY=4`）。 |

### 1.2 早期输入管线缺陷根因（设计动因）

审计现有代码发现导致「键盘可用但鼠标与 3D 视角不可用」的 4 个精确根因：

1. **未承接 `lockCursor()` / `unlockCursor()`**：`FakeJvm`（`src/jni/platform/jni_app_platform.cpp`）未拦截这两个 `MainActivity` 方法，导致引擎进入世界后的光标锁定请求被静默吞掉。
2. **仅发送绝对坐标，从未发送 `SOURCE_MOUSE_RELATIVE (0x20004)`**：`Win32InputQueue` 仅处理被裁剪在 `[0, w] × [0, h]` 内的 `WM_MOUSEMOVE`，未注册 Win32 Raw Input（`WM_INPUT`）获取无界硬件位移 `(lLastX, lLastY)`，鼠标撞到窗口边缘即卡死且无法触发 Bedrock 相对视角分支。
3. **`actionButton` 抬起归零缺陷**：`MainActivityBridge::PrepareInputDispatch` 将栈槽 5（`actionButton`）与栈槽 6（`buttonState`）均填为 `ev.button_mask`。当 `WM_LBUTTONUP` 发生时 `button_mask` 已变为 `0`，导致 `actionButton` 丢失抬起按键标识。
4. **未返回 `hasHardwareKeyboard() == true`**：`FakeJvm` 对该布尔查询默认返回 `0`，未向引擎显式声明桌面硬件键盘就绪。

---

## 2. 优雅度与可行性评估结论

> **工程结论：完全复用 Android 官方公开输入契约落地，零 Hack、零内存补丁、零私有符号依赖。**

| 评估维度 | 结论与依据 |
| -------- | ---------- |
| **协议洁净度** | 完全复用 Android 官方公开契约：`MainActivity.lockCursor/unlockCursor` + AGDK `onTouchEventNative` + `AINPUT_SOURCE_MOUSE (0x2002)` / `AINPUT_SOURCE_MOUSE_RELATIVE (0x20004)`。不修改 Guest 内存，不注入非公开结构。 |
| **实现规模** | 跨 L0/L2/L3/L4 净增量不足 **180 行 C++20**，可完全落在单文件 `<= 350` 行与 6 层 DAG 约束内。 |
| **平台可靠性** | Windows 原生 `RegisterRawInputDevices`（`WM_INPUT`）+ `ClipCursor` + 幂等 `ShowCursor` 状态机属于标准桌面游戏引擎做法，支持高回报率鼠标且不受 DPI 缩放与窗口边缘截断影响。 |
| **防锁死安全性** | 通过显式状态机确保任何失焦、切屏、`Esc`、热键或关闭事件都会**在 Win32 UI 线程无条件释放光标并恢复可见**，杜绝锁死用户桌面鼠标的风险。 |

---

## 3. 分层架构设计：可热切换 `IInputTranslator` 与光标捕获状态机

### 3.1 6 层 DAG 输入数据流与职责划分

严格遵守项目 6 层 DAG（`L0 -> L2 -> L3 -> L4`，`L2` 永不反向依赖 `L3`/`L4`）：

```mermaid
flowchart LR
  subgraph L2["L2: thunk/graphics/win32"]
    WIN["Win32SurfaceWindow<br/>RegisterRawInputDevices + ClipCursor + ShowCursor"]
    IQ["Win32InputQueue<br/>WM_INPUT / WM_MOUSE* / WM_KEY* / WM_KILLFOCUS"]
    WIN --> IQ
  end

  subgraph L0["L0: common/input_event.hpp"]
    EV["DesktopInputEvent (POD)<br/>kind, x, y, dx, dy, button_mask, action_button, is_relative"]
    MODE["InputMode 枚举<br/>NativeKbMouse / TouchEmulation"]
  end

  subgraph L4["L4: runtime/engine_run.cpp"]
    PUMP["Frame & Input Pump<br/>同步 lockCursor -> SetPointerCapture<br/>F8 热切换 InputMode"]
  end

  subgraph L3["L3: jni/activity & jni/jvm"]
    TR["IInputTranslator 接口"]
    TR_KM["NativeKbMouseTranslator<br/>0x2002 绝对 / 0x20004 相对"]
    TR_TC["TouchEmulationTranslator<br/>0x1002 触屏模拟"]
    MAB["MainActivityBridge<br/>PrepareInputDispatch"]
    JVM["FakeJvm<br/>lockCursor / unlockCursor / CreateMotionEvent"]
    TR --> TR_KM
    TR --> TR_TC
    TR --> MAB
    MAB --> JVM
  end

  IQ -->|DrainInputEvents| EV
  EV --> PUMP
  PUMP --> TR
  JVM -->|"IsCursorLockRequested()"| PUMP
  PUMP -->|"SetPointerCapture(bool)"| WIN
  MAB -->|"onTouchEventNative / onKey*Native"| GUEST["Guest: libminecraftpe.so (AGDK)"]
```

### 3.2 L0 数据模型扩展（`include/nemc/common/input_event.hpp`）

保持 `DesktopInputEvent` 为轻量零堆分配 POD，新增字段与常量如下：

```cpp
enum class InputMode : std::uint8_t {
    NativeKbMouse = 0,   // 默认：原生键盘 + 绝对/相对鼠标（3D FPS 自动锁鼠标）
    TouchEmulation = 1,  // 触屏模拟（适配纯触控模组 UI）
};

inline constexpr std::uint32_t kAndroidSourceTouchscreen   = 0x00001002U; // 4098
inline constexpr std::uint32_t kAndroidSourceMouse         = 0x00002002U; // 8194
inline constexpr std::uint32_t kAndroidSourceMouseRelative = 0x00020004U; // 131076
inline constexpr std::int32_t  kAndroidMotionActionButtonPress   = 11;
inline constexpr std::int32_t  kAndroidMotionActionButtonRelease = 12;

// DesktopInputKind 新增：
//   ToggleInputMode = 9, // 由 F8 触发，在 NativeKbMouse 与 TouchEmulation 间热切换
//
// DesktopInputEvent 新增字段：
//   float dx = 0.0f;                  // 相对模式下的原始硬件增量 X（WM_INPUT lLastX）
//   float dy = 0.0f;                  // 相对模式下的原始硬件增量 Y（WM_INPUT lLastY）
//   std::uint32_t action_button = 0;  // 本次按下/抬起发生状态变化的单按键位
//   bool is_relative = false;         // true 表示来自指针捕获态的相对鼠标流
```

### 3.3 L2 Win32 Raw Input 与光标捕获状态机（`win32_window.hpp` / `win32_input_queue.hpp`）

#### 3.3.1 `IGraphicsBackend` 最小扩展

在 `include/nemc/thunk/graphics_backend.hpp` 仅新增两个带默认空实现的虚函数（保持 Headless 后端零改动兼容）：

```cpp
virtual void SetPointerCapture(bool captured) noexcept { (void)captured; }
[[nodiscard]] virtual bool IsPointerCaptured() const noexcept { return false; }
```

#### 3.3.2 跨线程安全与防锁死状态机

Win32 的 `ShowCursor` 维护**每线程引用计数**，`ClipCursor` 依赖前台窗口坐标；因此捕获状态的切换必须遵循**「跨线程提交期望状态 + UI 线程幂等落地」**原则：

```mermaid
stateDiagram-v2
  [*] --> Unlocked: 窗口创建 (cursor_hidden=false, ClipCursor=nullptr)

  Unlocked --> Captured: Guest 调用 lockCursor() 且窗口前台聚焦<br/>[UI 线程: ClipCursor(client) + ShowCursor(FALSE)]
  Captured --> Unlocked: Guest 调用 unlockCursor() (打开背包/菜单/聊天)<br/>[UI 线程: ClipCursor(nullptr) + ShowCursor(TRUE)]
  Captured --> SoftPaused: 用户按 Esc / Alt+Tab / WM_KILLFOCUS / WM_ACTIVATEAPP(0)<br/>[立即释放 ClipCursor + ShowCursor(TRUE)，绝不困住鼠标]
  SoftPaused --> Captured: 窗口重新获焦且用户左键点击客户区（Guest 仍请求锁定）
  SoftPaused --> Unlocked: Guest 调用 unlockCursor() 或 F8 切至 TouchEmulation
  Captured --> Unlocked: F8 切换至 TouchEmulation 或 WM_CLOSE/WM_DESTROY
```

**必须严守的 6 条 Win32 安全不变量**：

1. **前台限定 Raw Input**：注册 `RAWINPUTDEVICE{.usUsagePage = 0x01, .usUsage = 0x02, .dwFlags = 0, .hwndTarget = hwnd}`（禁止使用 `RIDEV_INPUTSINK`，确保后台窗口绝不窃听全局鼠标）。
2. **幂等 `ShowCursor` 计数**：维护 `bool cursor_hidden_ = false` 标志，仅在 `want_hide != cursor_hidden_` 时调用一次 `::ShowCursor(want_hide ? FALSE : TRUE)`，防止内部显示计数器漂移导致鼠标永久消失。
3. **无反馈环的 `WM_INPUT` 采集**：处于 `Captured` 态时：
   - 仅处理 `WM_INPUT`（校验 `raw.header.dwType == RIM_TYPEMOUSE` 且 `(raw.data.mouse.usFlags & MOUSE_MOVE_ABSOLUTE) == 0`），当 `lLastX != 0 || lLastY != 0` 时推入 `PointerMove{is_relative=true, dx=lLastX, dy=lLastY, button_mask=held_buttons_}`；
   - 忽略 `WM_MOUSEMOVE`（避免与 `WM_INPUT` 重复注入绝对位置导致视角抖动）；
   - 将光标限位在客户区矩形（`ClipCursor(&client_screen_rect)`）并在 `WM_MOVE` / `WM_SIZE` 时刷新限位框；无需反复 `SetCursorPos`（即使在边界，`WM_INPUT` 仍持续输出真实硬件增量，或在必要时仅单次归中并忽略合成 `WM_MOUSEMOVE`）。
4. **全路径自动解锁（铁律）**：`WM_KILLFOCUS`、`WM_ACTIVATEAPP(FALSE)`、`WM_CLOSE`、`WM_DESTROY`、以及热切换 `TouchEmulation` 时，**无条件**调用 `ReleasePointerCaptureOnUiThread()`（`::ClipCursor(nullptr)` + 恢复 `ShowCursor(TRUE)` + `release_all_held()` 清理按住的键鼠状态）。
5. **精准 `action_button` 填充**：`WM_LBUTTONDOWN`/`WM_LBUTTONUP` 均填写 `ev.action_button = kPointerButtonPrimary`（右键 `Secondary`、中键 `Middle`），而 `ev.button_mask` 反映事件发生后的当前按住掩码。
6. **无阻塞窗口标题提示**：可选在窗口标题后缀提示 `[Mouse Locked · Esc 解锁 | F8 模式]`，降低开发者认知负担。

### 3.4 L3 可热切换 `IInputTranslator` 契约（`src/jni/activity/`）

为支持未来在「原生键鼠」与「触屏模拟」间热切换而不污染 `Win32InputQueue` 与 `MainActivityBridge`，在 `L3: jni` 定义极简策略接口：

```cpp
// 归属 L3: include/nemc/jni/input_translator.hpp（或并入 main_activity_bridge.hpp）
namespace nemc::jni {

struct TranslatedMotion {
    std::int32_t action = kAndroidMotionActionMove;
    std::uint32_t source = kAndroidSourceMouse;
    std::uint32_t tool_type = 3U; // AMOTION_EVENT_TOOL_TYPE_MOUSE=3, FINGER=1
    std::uint32_t button_state = 0;
    std::uint32_t action_button = 0;
    float x = 0.0f;
    float y = 0.0f;
    float rel_x = 0.0f;
    float rel_y = 0.0f;
    float wheel_x = 0.0f;
    float wheel_y = 0.0f;
};

class IInputTranslator {
public:
    virtual ~IInputTranslator() = default;
    [[nodiscard]] virtual InputMode Mode() const noexcept = 0;
    [[nodiscard]] virtual bool SupportsPointerCapture() const noexcept = 0;
    [[nodiscard]] virtual bool TranslatePointer(const DesktopInputEvent& ev,
                                                TranslatedMotion& out) noexcept = 0;
};

} // namespace nemc::jni
```

#### 两种模式行为对比

| 维度 | `NativeKbMouseTranslator`（原生键鼠模式） | `TouchEmulationTranslator`（触屏模拟模式） |
| ---- | --------------------------------------------- | ------------------------------------------------ |
| **光标锁定支持** | `SupportsPointerCapture() == true`（响应 `lockCursor` / `unlockCursor`） | `SupportsPointerCapture() == false`（强制释放光标，保持自由指针） |
| **锁定态移动** | `source = 0x20004 (SOURCE_MOUSE_RELATIVE)`，`action = ACTION_MOVE (2)`，`x/AXIS_X = dx`，`y/AXIS_Y = dy`，同时镜像至 `AXIS_RELATIVE_X(27)` / `AXIS_RELATIVE_Y(28)` | 不触发锁定态 |
| **非锁定态移动** | `source = 0x2002 (SOURCE_MOUSE)`，`action = (button_mask ? ACTION_MOVE(2) : ACTION_HOVER_MOVE(7))`，`x/y` 为表面坐标 | 按住左键时输出 `source = 0x1002 (SOURCE_TOUCHSCREEN)`、`tool_type = 1 (FINGER)`、`ACTION_MOVE (2)`；未按键时丢弃悬浮移动 |
| **点击与按键** | `source = is_relative ? 0x20004 : 0x2002`，`action = DOWN(0)/UP(1)`，`actionButton = ev.action_button`，`buttonState = ev.button_mask` | 左键映射为单指 `ACTION_DOWN(0)` / `ACTION_UP(1)`，右键/热键可扩展为虚拟第二指或快捷操作 |
| **滚轮** | `source = is_relative ? 0x20004 : 0x2002`，`action = ACTION_SCROLL(8)`，`AXIS_VSCROLL(9) = wheel_y`、`AXIS_HSCROLL(10) = wheel_x` | 可选映射为触屏缩放手势或丢弃 |
| **热切换安全动作** | 切换前由 `RuntimeEngine` 注入合成抬起（清零按住按键）并同步 `SetPointerCapture(false)`，避免切模式后按键粘连 | 同左，确保零状态残留 |

### 3.5 `FakeJvm` 最小 JNI 配合项

1. **`MainActivity.lockCursor()V`**（`jni_app_platform.cpp`）：设置 `cursor_lock_requested_.store(true, std::memory_order_release)`。
2. **`MainActivity.unlockCursor()V`**（`jni_app_platform.cpp`）：设置 `cursor_lock_requested_.store(false, std::memory_order_release)`。
3. **`MainActivity.hasHardwareKeyboard()Z`**（`jni_app_platform.cpp`）：按当前 `InputMode` 动态返回（`NativeKbMouse` 返回 `1`，`TouchEmulation` 返回 `0`），并支持 `--input-mode <native|touch>` 启动参数与 `F8` 热切换。
4. **`MotionEvent.getAxisValue(II)F`**（`jni_input_events.cpp`）：通过 `ReadJniArgsLocked(st, style, first_reg, 2)` 完整兼容 `CallFloatMethodV`（AAPCS64 `va_list`）：
   - `axis == 0` (`AXIS_X`) → `x`（相对模式下即 `dx`）
   - `axis == 1` (`AXIS_Y`) → `y`（相对模式下即 `dy`）
   - `axis == 2 / 3` (`AXIS_PRESSURE` / `AXIS_SIZE`) → `1.0f`
   - `axis == 9` (`AXIS_VSCROLL`) → `wheelY`
   - `axis == 10` (`AXIS_HSCROLL`) → `wheelX`
   - `axis == 27` (`AXIS_RELATIVE_X`) → `relX`
   - `axis == 28` (`AXIS_RELATIVE_Y`) → `relY`
5. **`MotionEvent.getActionButton()I`** vs **`getButtonState()I`**（`jni_input_events.cpp`）：`NativeKbMouse` 下分离存储 `actionButton` 与 `buttonState`；`TouchEmulation` 下严格清零 `buttonState`/`actionButton`、锁定 `source = 4098`、`toolType = TOOL_TYPE_FINGER (1)`，仅发出合法 `ACTION_DOWN(0) -> ACTION_MOVE(2)* -> ACTION_UP(1)` 序列，并通过 `ICpuBackend::SetPendingFloatArgs(1.0f, 1.0f)` 传入 `precisionX/Y`。

### 3.6 3 态上下文输入控制器、宿主权威 `Alt` 切换与游戏内 Cocos2d 弹窗检测（`include/nemc/runtime/input_context.hpp`）

由于 Android 版 `libminecraftpe.so` 的 `CocosUI` 仅监听 `SOURCE_TOUCHSCREEN (0x1002)`，而游戏内 3D 原版菜单（背包/箱子/暂停）需要完整桌面鼠标（`SOURCE_MOUSE 0x2002`），运行时在 L4 提供 `InputContextController` 统一调度 3 个清晰上下文状态：

| 状态 | 触发条件（默认 `Auto` 模式） | 光标与输入分派行为 |
| ---- | ---------------------------- | ------------------ |
| **State A：`Captured3DLook`** | `in_game && cursor_lock_requested && !alt_simulate_touch_active && !cocos_overlay_active && !text_editing_active` | Win32 RawInput + `ClipCursor` + `ShowCursor(FALSE)` + `SOURCE_MOUSE_RELATIVE (0x20004)` |
| **State B：`FreeDesktopMouse`** | `in_game && !cursor_lock_requested && !alt_simulate_touch_active && !cocos_overlay_active`（`Esc`/背包/箱子/聊天） | 可见解锁光标 + `SOURCE_MOUSE (0x2002)`（悬停提示、右键分半、Shift 快移、滚轮） |
| **State C：`FreeTouchPointer`** | `!in_game`（Cocos2d 大厅与首次控制方式弹窗）、游戏内按下 `Alt` 切触控，或游戏内 Cocos2d 模态弹窗激活（`cocos_overlay_active`） | 可见解锁光标 + 左键点击/拖拽发送 `SOURCE_TOUCHSCREEN (0x1002)`（`TOOL_TYPE_FINGER`, `buttonState=0`），同时保持 `hasHardwareKeyboard() == true` 使 `WASD`/热键始终生效 |

- **宿主权威 `Alt` 切换与防重锁**：游戏内按非重复裸 `Alt` 时，由 `Win32InputQueue` 在 UI 线程即刻调用 `SetDesiredCapture(false)` 与 `ForceReleaseOnUiThread()`，并由 `InputContextController` 原子翻转 `alt_simulate_touch_active_` 且吞掉发往 Guest 的裸 `Alt` 键事件，彻底消除 Guest 异或锁存反转与紧随点击误重锁问题；`win32_window.hpp` 继续拦截 `SC_KEYMENU` 阻止 Windows 菜单栏夺焦，同时放行 `Alt+F4`/`Alt+Tab`/`Alt+Space`。
- **游戏内 Cocos2d 弹窗自动识别**：Python 轻量桥接监听 `GUI.ui_mgr.ingame_ui_stack` 与 `DeviceInputManager.switch_game_mouse_mode`，通过 `MainActivity.setRuntimeMsg` / `SetCocosUIHasFocus` 通知 `FakeJvm::SetCocosIngameOverlayActive(bool)`；有模态指引或模组弹窗打开时在 `Auto` 模式下强制进入 `FreeTouchPointer`，覆盖 `Captured3DLook` 与 `FreeDesktopMouse`。
- **`F8` 三态手动覆写与极简标题**：按 `F8` 循环切换 `Auto` → `Force Touch` → `Force Mouse` → `Auto`（模式变更输出结构化日志）；窗口标题保持极简，加载中显示 `NEMC-Dev-Runner | <W>x<H> | Loading...`，稳态显示 `NEMC-Dev-Runner | <FPS> FPS | <W>x<H>`。

### 3.7 按需 Win32 中文输入法（IME）、双路文本框与剪贴板桥接

为避免系统中文输入法在正常游玩时拦截 `WASD` 移动按键，同时完整支持聊天框、命令栏与 Cocos2d 输入框的中文/Unicode 输入与编辑，运行时建立分层按需 IME 管线：

- **L2 按需 IME 与 `WM_CHAR` 投递（`win32_window.hpp`、`win32_input_queue.hpp`）**：
  - 窗口创建后即刻通过动态解析的 `imm32.dll` 调用 `ImmAssociateContext(hwnd, nullptr)` 解绑默认 IME；
  - 仅在 `IGraphicsBackend::SetTextInputActive(true)` 激活时调用 `ImmAssociateContextEx(hwnd, nullptr, IACE_DEFAULT)` 重新关联，并在 `WM_IME_STARTCOMPOSITION` 定位候选框；组合态或 `VK_PROCESSKEY` 期间屏蔽原始按键向 Guest 泄露，确认上屏后经 `WM_CHAR` 产出 `DesktopInputKind::TextChar` 事件。
- **L2 统一 UTF-16 `TextBoxState`（`include/nemc/thunk/textbox_state.hpp`）**：
  - 复用 `L0` `utf_codec.hpp` 实现代理对感知的光标与选区编辑（支持 `max_length`、`numbers_only`、`multiline`、左右/首尾光标移动、选区复制剪切与防回环 `SetText`）。
- **L3 双路 JNI 同步与 Win32 Unicode 剪贴板（`fake_jvm.hpp`、`jni_textbox_clipboard.hpp`、`jni_cocos_bridge.cpp`）**：
  - Bedrock 路径拦截 `MainActivity.showKeyboard`/`hideKeyboard`/`setTextBoxBackend`/`setCaretPosition`/`getCaretPosition`（热路径原子读取最新光标位）/`setTextBoxSelection`，通过 5 参数 `nativeSetTextboxText(env, activity, text, selStart, selEnd)`、`nativeReturnKeyPressed` 与 `nativeBackspacePressed` 同步；
  - `CocosUIKeyboard` 路径共用 `TextBoxState` 并经 `OnTextChanged` / `OnInputFinish` 回调；
  - `setClipboard`/`copyToClipboard`/`readFromClipboard` 在窗口态对接 Win32 `CF_UNICODETEXT`，无头态使用进程内回退缓冲。

---

## 4. 验证与回归测试清单

| 验证项 | 验证方式 | 通过标准 |
| ------ | -------- | -------- |
| **单元测试 (`test_m10_live.cpp`)** | 校验 `NativeKbMouseTranslator` 在锁定态（`is_relative=true`）生成 `source=0x20004`、`x=dx`、`y=dy`、`actionButton!=0`；非锁定态生成 `source=0x2002`；`F8` 热切换至 `TouchEmulation` 生成 `source=0x1002` 且禁用指针捕获。 | CTest 100% PASS |
| **反锁死安全测试** | 模拟 `lockCursor()` -> `WM_KILLFOCUS` / `VK_ESCAPE` / `WM_CLOSE` 序列，验证 `IsPointerCaptured()` 立即归 `false` 且 `ShowCursor` 状态无计数漂移。 | CTest 100% PASS |
| **真包实机交互验收** | 启动本地开发版 `dev_launcher.apk` 进入 3D 世界，确认进入世界自动隐藏并锁定光标、360° 自由旋转镜头无边界卡顿、左键破坏/右键放置/滚轮切栏正常、按 `Esc` 立即释放并显示桌面光标、切出窗口 (`Alt+Tab`) 光标不丢失。 | 手动与自动化闭环通过 |
