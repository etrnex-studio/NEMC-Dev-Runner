# 客体符号拦截清单与 ABI 契约

> 状态：生效 · 配套规范：[`AGENTS.md`](../../AGENTS.md) · [`docs/conventions/engineering.md`](../conventions/engineering.md)

本文档是 **NEMC-Dev-Runner** 中所有**非标准系统库覆写符号**（`libc++_shared.so`、`libminecraftpe.so`）与**零陷阱内联 ARM64 微库**的唯一事实真源（SSOT）。任何 Agent 或贡献者在新增、修改、删除符号拦截逻辑时，必须同步更新本文档与对应源码注释，防止符号漂移、ABI 假定失效或版本升级后的隐蔽崩溃。

---

## 1. 设计原则与防漂移红线

1. **只按公开 `.dynsym` 符号匹配，严禁硬编码二进制偏移**：
   - 所有对客体库的拦截必须基于动态符号表（`.dynsym`）名称解析；严禁依赖固定偏移量或脆弱的字节特征码扫描，确保不同版本开发版 APK 可自动生效或安全降级。
2. **安全降级与一键逃生开关**：
   - 对 `libminecraftpe.so` 等客体本体符号的原生宿主拦截，**必须**受 `Linker::SetNativeInterposeEnabled()` / CLI `--no-native-interpose` 控制；关闭后或新版本 APK 隐藏/重命名该符号时，必须静默回退至客体原 ARM64 实现，绝不崩溃。
   - 写入 8 字节 `SVC #(0x8000 | id); RET` 序言热补丁前，必须同时校验：`STT_FUNC`、`STB_GLOBAL`/`STB_WEAK`、`size >= 8`、4 字节对齐、位于 `PF_X` 可执行段内且 W^X 封口前可写。
3. **有状态库必须全家族原子覆写**：
   - 无状态/纯标量函数（如哈希、校验）可按单个符号独立拦截；
   - 凡涉及不透明内部状态指针（如 `z_stream::state`）的库，**严禁**只拦截其中部分函数，必须全家族原子覆盖，防止未拦截的同族函数解引用宿主合成句柄导致 `SIGSEGV`。
4. **跨平台宿主实现优先**：
   - 宿主侧优先使用标准 C/C++ 实现或宽松许可跨平台库，配合运行时 CPUID 检测与可移植标量回退（如 SSE4.2 + Castagnoli 查表回退），不将核心语义绑死到单一宿主指令集。

---

## 2. 三层符号拦截机制总览

| 层级 | 目标库 | 拦截机制 | 降级与开关 | 典型收益与风险 |
| --- | --- | --- | --- | --- |
| **Layer 1** | Android 系统库（`libc.so`、`libm.so`、`liblog.so`、`libGLESv2.so` 等） | 8B `SVC; RET` 桩池 + `src/thunk/arm64_inline/` 零陷阱内联 ARM64 | 标准 OS ABI 边界，快路径未命中自动回落 `SVC` 慢路径 | 极稳（POSIX / Android NDK / GLES3 契约）；消除 95%+ 客体→宿主陷阱 |
| **Layer 2** | 客体自带 `libc++_shared.so` | `ThunkTable::FindScopedOverride("libc++_shared.so", sym)`（重定位期优先绑定） | 依赖 Android NDK `std::__ndk1` ABI；符号缺失时自动使用客体原符号 | 很稳；显著降低 C++ 堆分配、互斥锁与时钟热路径开销 |
| **Layer 3** | 客体本体 `libminecraftpe.so` | `Linker::ResolveSymbol` 作用域覆写 + W^X 封口前 8B `SVC; RET` 序言热补丁 | 受 `--no-native-interpose` 总开关控制；符号缺失或 `<8B` 时静默回退客体原实现 | 偏稳（纯标量第三方开源库导出符号）；大存档/校验场景单函数提速 10×~30× |

---

## 3. Layer 3：`libminecraftpe.so` 原生宿主拦截清单（10 符号）

- **注册入口**：[src/elf/linker.cpp](../../src/elf/linker.cpp)（`IsVerifiedMinecraftHashOverride` / `FindModuleScopedOverride` / `MapAndRelocate` 序言覆写）
- **实现位置**：[src/thunk/bionic/sys/zlib/bionic_crc32c.hpp](../../src/thunk/bionic/sys/zlib/bionic_crc32c.hpp)（`RegisterCrc32cThunks`）、[src/thunk/bionic/sys/bionic_zlib_stream.hpp](../../src/thunk/bionic/sys/bionic_zlib_stream.hpp)（`RegisterZlibThunks`）
- **总开关**：`--no-native-interpose`（`Linker::SetNativeInterposeEnabled(false)`）
- **版本漂移防护**：全部按 `.dynsym` 精确名称查找；新版本 APK 若隐藏符号则自动跳过并执行客体原函数。

| 导出符号名 | 来源库 | 还原函数签名 | AAPCS64 寄存器与边界契约 | 宿主实现与备注 |
| --- | --- | --- | --- | --- |
| `_ZN7leveldb6crc32c6ExtendEjPKcm` | LevelDB（静态链入） | `uint32_t leveldb::crc32c::Extend(uint32_t init_crc, const char* data, size_t n)` | `w0=init_crc`, `x1=data`, `x2=n` → `w0=crc32c`；Castagnoli 多项式 `0x82F63B78`，输入/输出均做 `^ 0xFFFFFFFF`；`n==0` 或 `data==nullptr` 或越界时安全返回 `init_crc` | `FastCrc32cExtend`（运行时检测 x64 SSE4.2 `_mm_crc32_u64` + 标量 slice-by-8 回退） |
| `_ZN6crc32c6ExtendEjPKhm` | Google `crc32c`（静态链入） | `uint32_t crc32c::Extend(uint32_t crc, const uint8_t* data, size_t count)` | 同上（`w0=crc`, `x1=data`, `x2=count` → `w0`） | `FastCrc32cExtend` |
| `_ZN6crc32c11ExtendArm64EjPKhm` | Google `crc32c` ARM64 后端 | `uint32_t crc32c::ExtendArm64(uint32_t crc, const uint8_t* data, size_t count)` | 同上（`w0=crc`, `x1=data`, `x2=count` → `w0`） | `FastCrc32cExtend` |
| `_ZN6crc32c14ExtendPortableEjPKhm` | Google `crc32c` 便携后端 | `uint32_t crc32c::ExtendPortable(uint32_t crc, const uint8_t* data, size_t count)` | 同上（`w0=crc`, `x1=data`, `x2=count` → `w0`） | `FastCrc32cExtendScalar`（走标量 slice-by-8，便于交叉验证位精确一致） |
| `crc32c_extend` | Google `crc32c` C 包装 | `uint32_t crc32c_extend(uint32_t crc, const uint8_t* data, size_t count)` | 同上（`w0=crc`, `x1=data`, `x2=count` → `w0`） | 在 PLT 绑定时走 `FastCrc32cExtend`；在 `libminecraftpe.so` 中本体仅 4 字节（单条 `B` 尾跳至 `_ZN6crc32c6ExtendEjPKhm`），因此序言补丁按 `sym.size < 8` 安全跳过并自然复用目标函数补丁 |
| `crc32c_value` | Google `crc32c` C 包装 | `uint32_t crc32c_value(const uint8_t* data, size_t count)` | `x0=data`, `x1=count` → `w0=crc32c(0, data, count)`；`data==nullptr` 或 `count==0` 返回 `0` | `FastCrc32cValue` |
| `crc32` | zlib 1.3.1（静态链入） | `uLong crc32(uLong crc, const Bytef* buf, uInt len)` | `w0=crc`, `x1=buf`, **`w2=len`（强制 32-bit `uInt` 截断，匹配 ARM64 `mov w2, w2`）** → `x0=crc32`；`buf==nullptr` 返回 `0`，`len==0` 返回 `crc` | `FastZlibCrc32`（IEEE 802.3 CRC-32） |
| `crc32_z` | zlib 1.3.1（静态链入） | `uLong crc32_z(uLong crc, const Bytef* buf, z_size_t len)` | `w0=crc`, `x1=buf`, `x2=len`（64-bit `size_t`）→ `x0=crc32`；`buf==nullptr` 返回 `0` | `FastZlibCrc32Z` |
| `adler32` | zlib 1.3.1（静态链入） | `uLong adler32(uLong adler, const Bytef* buf, uInt len)` | `w0=adler`, `x1=buf`, **`w2=len`（32-bit `uInt` 截断）** → `x0=adler32`；`buf==nullptr` 返回 `1`，`len==0` 返回 `adler` | `FastZlibAdler32` |
| `adler32_z` | zlib 1.3.1（静态链入） | `uLong adler32_z(uLong adler, const Bytef* buf, z_size_t len)` | `w0=adler`, `x1=buf`, `x2=len`（64-bit `size_t`）→ `x0=adler32`；`buf==nullptr` 返回 `1` | `FastZlibAdler32Z` |

---

## 4. Layer 2：`libc++_shared.so` 作用域覆写清单（16 符号）

- **注册入口**：[src/thunk/thunk_table.cpp](../../src/thunk/thunk_table.cpp)（`libcxx_overrides_` + `FindScopedOverride("libc++_shared.so", sym)`）
- **绑定时机**：[src/elf/linker.cpp](../../src/elf/linker.cpp)（`ResolveSymbol` 解析到 `libc++_shared.so` 导出时优先替换）
- **ABI 基线**：Android NDK LLVM `libc++`（内联命名空间 `std::__ndk1`）AArch64 Itanium C++ ABI。

### 4.1 堆分配操作符（6 符号）

实现位置：[src/thunk/arm64_inline/inline_heap.hpp](../../src/thunk/arm64_inline/inline_heap.hpp)

| 导出符号名 | 还原 C++ 签名 | AAPCS64 寄存器契约 | 作用与 ABI 假定 |
| --- | --- | --- | --- |
| `_Znwm` | `void* operator new(std::size_t)` | `x0=size` → `x0=ptr` | 复用零陷阱 TLS 堆 `malloc` 内联入口（`<=4096B` 零 `SVC`，超出回落 Host 堆） |
| `_Znam` | `void* operator new[](std::size_t)` | `x0=size` → `x0=ptr` | 同上 |
| `_ZdlPv` | `void operator delete(void*) noexcept` | `x0=ptr` → `void` | 复用零陷阱 TLS 堆 `free` 内联入口（`ptr==nullptr` 立即返回） |
| `_ZdaPv` | `void operator delete[](void*) noexcept` | `x0=ptr` → `void` | 同上 |
| `_ZdlPvm` | `void operator delete(void*, std::size_t) noexcept` | `x0=ptr`, `x1=size`（忽略）→ `void` | C++14 sized delete；安全忽略 `x1`，直接复用 `free` 内联入口 |
| `_ZdaPvm` | `void operator delete[](void*, std::size_t) noexcept` | `x0=ptr`, `x1=size`（忽略）→ `void` | 同上 |

### 4.2 同步原语（8 符号）

实现位置：[src/thunk/arm64_inline/inline_sync.hpp](../../src/thunk/arm64_inline/inline_sync.hpp)

> **关键隐含 ABI 假定（NDK 升级必查）**：Android NDK `libc++` 中 `std::__ndk1::mutex` 与 `std::__ndk1::recursive_mutex` 的唯一数据成员为位于偏移 `+0x00` 的 `pthread_mutex_t`（`__m_`），`std::__ndk1::condition_variable` 的唯一数据成员为位于偏移 `+0x00` 的 `pthread_cond_t`（`__cv_`）。因此 `this` 指针可直接等价于对应 Bionic 结构体指针。

| 导出符号名 | 还原 C++ 签名 | AAPCS64 寄存器与返回值契约 | 作用与关键注意点 |
| --- | --- | --- | --- |
| `_ZNSt6__ndk15mutex4lockEv` | `void std::__ndk1::mutex::lock()` | `x0=this` → `void` | 复用 `pthread_mutex_lock` 零陷阱无争抢 LL/SC 快路径（争抢/未初始化回落 Host） |
| `_ZNSt6__ndk115recursive_mutex4lockEv` | `void std::__ndk1::recursive_mutex::lock()` | `x0=this` → `void` | 同上（同线程重入命中 `word0 != 0` 后回落 Host 递归计数慢路径） |
| `_ZNSt6__ndk15mutex8try_lockEv` | `bool std::__ndk1::mutex::try_lock()` | `x0=this` → **`w0=1(true)/0(false)`** | **独立内联代码（不可直接别名 `pthread_mutex_trylock`）**：Bionic 返回 `0=成功 / EBUSY=失败`，C++ `try_lock` 返回布尔反相 `1=成功 / 0=失败` |
| `_ZNSt6__ndk115recursive_mutex8try_lockEv` | `bool std::__ndk1::recursive_mutex::try_lock()` | `x0=this` → **`w0=1(true)/0(false)`** | 复用上面布尔反相内联入口；检测 `word[1]!=0` 且同线程时回落 Host 递归快增 |
| `_ZNSt6__ndk15mutex6unlockEv` | `void std::__ndk1::mutex::unlock()` | `x0=this` → `void` | 复用 `pthread_mutex_unlock` 零陷阱释放快路径 |
| `_ZNSt6__ndk115recursive_mutex6unlockEv` | `void std::__ndk1::recursive_mutex::unlock()` | `x0=this` → `void` | 同上（存在等待者或递归计数 >1 时回落 Host） |
| `_ZNSt6__ndk118condition_variable10notify_oneEv` | `void std::__ndk1::condition_variable::notify_one()` | `x0=this` → `void` | 复用 `pthread_cond_signal` 无等待者零陷阱快退（读取 `waiters` 槽 `+0x08`） |
| `_ZNSt6__ndk118condition_variable10notify_allEv` | `void std::__ndk1::condition_variable::notify_all()` | `x0=this` → `void` | 复用 `pthread_cond_broadcast` 无等待者零陷阱快退（读取 `waiters` 槽 `+0x08`）；`wait`/`wait_for` 因可阻塞均走 Host 慢路径 |

### 4.3 时钟原语（2 符号）

实现位置：[src/thunk/arm64_inline/inline_tls_math.hpp](../../src/thunk/arm64_inline/inline_tls_math.hpp)

| 导出符号名 | 还原 C++ 签名 | AAPCS64 寄存器与单位契约 | 作用与 ABI 假定 |
| --- | --- | --- | --- |
| `_ZNSt6__ndk16chrono12steady_clock3nowEv` | `steady_clock::time_point std::__ndk1::chrono::steady_clock::now()` | 无参 → `x0=int64_t`（**纳秒**） | 2 指令内联 `MRS X0, CNTPCT_EL0; RET`（零陷阱）；假定运行时配置 `CNTFRQ_EL0 = 1 GHz` 且 `steady_clock::period = std::nano` |
| `_ZNSt6__ndk16chrono12system_clock3nowEv` | `system_clock::time_point std::__ndk1::chrono::system_clock::now()` | 无参 → `x0=int64_t`（**微秒**） | `RegisterFast` 宿主快路径；假定 Android NDK `libc++` `system_clock::period = std::micro`（非纳秒！） |

---

## 5. Layer 1：Android 系统库零陷阱内联微库索引

所有系统库符号属于 Android NDK / POSIX / Khronos 标准契约，完整慢路径实现位于 `src/thunk/bionic/` 与 `src/thunk/graphics/`；以下为下沉至 `RX` 内联 ARM64 代码池的热点子集（供排查 `tpidr_el0` 与结构体布局依赖）：

| 文件 | 覆盖库与符号组 | 核心布局与不变量 |
| --- | --- | --- |
| [inline_heap.hpp](../../src/thunk/arm64_inline/inline_heap.hpp) | `libc.so`: `malloc`, `calloc`, `realloc`, `free`, `posix_memalign`, `strdup` | 锚定 `tpidr_el0 + 0x1000`（`heads[46]`）与 `+0x1200`（`counts[46]`），46 档 `<=4 KiB` 零原子弹出；`hdr->flags` 位于 `ptr - 28` |
| [inline_mem.hpp](../../src/thunk/arm64_inline/inline_mem.hpp) | `libc.so`: `memmove`, `memcpy`, `__memcpy_chk`, `__memmove_chk`, `memset`, `__memset_chk`, `memcmp`, `memchr` | 纯零陷阱 NEON 32B/SWAR 8B 拷贝与比较（严格边界检查，零越界读） |
| [inline_str.hpp](../../src/thunk/arm64_inline/inline_str.hpp) | `libc.so`: `strlen`, `__strlen_chk`, `strnlen`, `strcmp`, `strncmp`, `strcpy`, `__strcpy_chk`, `strchr`, `__strchr_chk` | 8 字节对齐守卫页安全的 SWAR 扫描 |
| [inline_sync.hpp](../../src/thunk/arm64_inline/inline_sync.hpp) | `libc.so`: `pthread_mutex_{lock,trylock,unlock}`, `pthread_cond_{signal,broadcast}`, `sem_{wait,trywait,post}`, `pthread_rwlock_*` | `pthread_mutex_t` word0：`0=未锁`、`0x40000000|tid=快锁`、`bit31=慢路径`；`sem_t` 16B `SEM1` 魔数布局 |
| [inline_tls_math.hpp](../../src/thunk/arm64_inline/inline_tls_math.hpp) | `libc.so`: `getuid`/`geteuid`/`getgid`/`getegid`, `pthread_self`/`equal`/`once`/`getspecific`, `gettid`/`pthread_gettid_np`, `__cxa_guard_acquire`, `clock_gettime`；`libm.so`: `fabs`/`sqrt`/`ceil`/`floor`/`trunc`/`round`/`rint`/`fma`/`fmin`/`fmax`/`copysign` | `tpidr_el0` 槽位与 Bionic TLS 布局；单指令浮点直译至宿主 SSE/AVX |
| [inline_log.hpp](../../src/thunk/arm64_inline/inline_log.hpp) | `liblog.so`: `__android_log_{write,print,vprint}` | 低于当前日志级别时零陷阱早退返回 `0` |
| [inline_gl.hpp](../../src/thunk/arm64_inline/inline_gl.hpp) & [inline_gl_uniform_ring.hpp](../../src/thunk/arm64_inline/gl/inline_gl_uniform_ring.hpp) | `libGLESv2.so`: 冗余状态消除（`glBlend*`, `glDepthMask`, `glColorMask`, `glBind*`, `glEnable`/`Disable`, `glViewport`/`Scissor`, `glVertexAttrib*`）与 Uniform 批处理环 | 锚定 `tpidr_el0 + 0x180` 指向 4 KiB PIC GL 影页（`gl_shadow_state.hpp`） |

---

## 6. 明确禁止或暂不拦截的符号边界

以下类别经评估属于**高耦合/高维护风险**，严禁随意加入 `Linker` 拦截名单：

- **`libpng`（`png_*`）与私有脚本解密（如 `rotor`）**：在客体 `.dynsym` 中均无导出符号（0 exports）；严禁使用固定地址偏移或字节特征码打补丁。
- **`snappy`、`libjpeg`、`libwebp`、`FreeType`、`OpenSSL EVP_*`**：涉及复杂 C++ STL ABI（`std::__ndk1::string` / 虚表）或版本敏感的大型状态结构体（`jpeg_error_mgr`、`FT_FaceRec`、`EVP_MD_CTX`），漂移风险远大于收益。
- **`libminecraftpe.so` 流式 `zlib`（`inflate*` / `deflate*`）**：仅当引入完整宽松许可宿主实现（如 Zlib 许可的 `zlib-ng` compat 模式）并**原子覆盖同家族全部导出函数**（含 `inflateCopy`、`inflateSetDictionary`、`inflateGetHeader`、`inflateValidate`、`inflateResetKeep`、`inflateSync`、`inflatePrime` 及 `Z_BUF_ERROR` / `Z_NEED_DICT` 语义）且挂入 `--no-native-interpose` 开关后，方可纳入拦截；禁止半套拦截。

---

## 7. 后续 Agent 维护与评审必检清单

任何提交若**新增、修改或删除**上述 Layer 2 / Layer 3 符号拦截或 Layer 1 跨 ABI 假定，**必须在同一次变更中完成以下 5 项**：

1. **源码强制自解释注释**：在注册表（如 `IsVerifiedMinecraftHashOverride`、`RegisterInline*`、`Register*Thunks`）旁逐条写明：符号来源库、还原后的完整 C/C++ 函数签名、寄存器/位宽截断约定（如 32-bit `uInt` vs 64-bit `size_t`）、以及关键布局假定。
2. **同步更新本文档**：按第 3/4/5 节表格补齐或修正对应条目，确保文档与代码 1:1 一致。
3. **接入逃生开关与安全降级**：凡覆写 `libminecraftpe.so` 等客体本体符号，必须受 `--no-native-interpose` 控制，并验证符号缺失或 `<8B` 时静默回退客体原实现。
4. **补齐 ABI 边界单测**：针对每个新增拦截符号，必须有单测验证标准测试向量、`nullptr`/0 长度、越界 Guest 指针、以及关闭拦截开关后的行为一致性。
5. **审查必查**：代码审查员在审核涉及 `src/elf/linker.cpp` 或 `src/thunk/` 的 PR 时，若发现无注释的修饰符号名或本文档未同步，直接判定为 **P1 退回补齐**。
