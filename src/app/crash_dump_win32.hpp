// SPDX-License-Identifier: Apache-2.0
// Header-only Win32 unhandled-exception crash reporter and dynamic MiniDumpWriteDump writer.
// Pre-resolves dbghelp.dll at install time (zero extra link deps, no loader lock on crash).
#pragma once

#include <filesystem>

#ifdef _WIN32

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <windows.h>

namespace nemc::app {
namespace detail {

#pragma pack(push, 4)
struct MinidumpExceptionInfo {
    DWORD thread_id;
    EXCEPTION_POINTERS* exception_pointers;
    BOOL client_pointers;
};
#pragma pack(pop)

#ifdef _WIN64
static_assert(sizeof(MinidumpExceptionInfo) == 16);
#endif

inline constexpr DWORD kMiniDumpNormal = 0x00000000U;
inline constexpr DWORD kMiniDumpWithIndirectlyReferencedMemory = 0x00000040U;
inline constexpr DWORD kMiniDumpWithThreadInfo = 0x00001000U;
inline constexpr std::size_t kMaxCrashPathChars = 1024U;

using MiniDumpWriteDumpFn = BOOL(WINAPI*)(HANDLE, DWORD, HANDLE, DWORD,
                                          const MinidumpExceptionInfo*,
                                          const void*, const void*);

struct HostCrashState {
    std::atomic<bool> installed{false};
    std::atomic<bool> in_handler{false};
    std::atomic<std::uint32_t> dir_ready{0U};
    std::atomic<MiniDumpWriteDumpFn> minidump_fn{nullptr};
    wchar_t cache_dir[kMaxCrashPathChars]{};
};

inline HostCrashState& CrashState() noexcept {
    static HostCrashState state{};
    return state;
}

inline void WriteAllToHandle(HANDLE h, const char* data, std::size_t len) noexcept {
    if (!h || h == INVALID_HANDLE_VALUE || !data || len == 0U) return;
    std::size_t off = 0U;
    while (off < len) {
        const DWORD chunk = static_cast<DWORD>(
            (len - off > 65536U) ? 65536U : (len - off));
        DWORD written = 0;
        if (!::WriteFile(h, data + off, chunk, &written, nullptr) || written == 0) break;
        off += static_cast<std::size_t>(written);
    }
}

inline void WideToUtf8Fixed(const wchar_t* wide, char* out, std::size_t out_cap) noexcept {
    if (!out || out_cap == 0U) return;
    out[0] = '\0';
    if (!wide || wide[0] == L'\0') return;
    const int n = ::WideCharToMultiByte(
        CP_UTF8, 0, wide, -1, out, static_cast<int>(out_cap), nullptr, nullptr);
    if (n <= 0) out[0] = '\0';
    out[out_cap - 1U] = '\0';
}

inline const wchar_t* WideBasename(const wchar_t* path) noexcept {
    if (!path) return L"<unknown>";
    const wchar_t* base = path;
    for (const wchar_t* p = path; *p != L'\0'; ++p) {
        if (*p == L'\\' || *p == L'/') base = p + 1;
    }
    return (*base != L'\0') ? base : path;
}

inline const char* AccessViolationOpName(ULONG_PTR kind) noexcept {
    if (kind == 0U) return "read";
    if (kind == 1U) return "write";
    if (kind == 8U) return "dep_exec";
    return "unknown";
}

inline bool TryWriteMinidump(const wchar_t* dump_path,
                             EXCEPTION_POINTERS* ep,
                             DWORD tid) noexcept {
    if (!dump_path || dump_path[0] == L'\0' || !ep) return false;
    const auto fn = CrashState().minidump_fn.load(std::memory_order_acquire);
    if (!fn) return false;

    HANDLE file = ::CreateFileW(
        dump_path, GENERIC_WRITE, FILE_SHARE_READ, nullptr,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;

    MinidumpExceptionInfo mei{};
    mei.thread_id = tid;
    mei.exception_pointers = ep;
    mei.client_pointers = FALSE;

    const HANDLE proc = ::GetCurrentProcess();
    const DWORD pid = ::GetCurrentProcessId();
    BOOL ok = fn(proc, pid, file,
                 kMiniDumpWithThreadInfo | kMiniDumpWithIndirectlyReferencedMemory,
                 &mei, nullptr, nullptr);
    if (!ok) {
        (void)::SetFilePointer(file, 0, nullptr, FILE_BEGIN);
        (void)::SetEndOfFile(file);
        ok = fn(proc, pid, file, kMiniDumpNormal, &mei, nullptr, nullptr);
    }
    ::CloseHandle(file);
    return ok != FALSE;
}

inline LONG WINAPI UnhandledExceptionCrashFilter(EXCEPTION_POINTERS* ep) noexcept {
    auto& st = CrashState();
    if (st.in_handler.exchange(true, std::memory_order_acq_rel)) {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    const DWORD pid = ::GetCurrentProcessId();
    const DWORD tid = ::GetCurrentThreadId();
    const DWORD code = (ep && ep->ExceptionRecord) ? ep->ExceptionRecord->ExceptionCode : 0U;
    const std::uintptr_t addr = (ep && ep->ExceptionRecord)
        ? reinterpret_cast<std::uintptr_t>(ep->ExceptionRecord->ExceptionAddress)
        : 0U;

    wchar_t mod_path_w[MAX_PATH]{};
    std::uintptr_t mod_offset = 0U;
    HMODULE mod = nullptr;
    if (addr != 0U &&
        ::GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(addr), &mod) != FALSE &&
        mod != nullptr) {
        mod_offset = addr - reinterpret_cast<std::uintptr_t>(mod);
        (void)::GetModuleFileNameW(mod, mod_path_w, MAX_PATH);
    }
    char mod_name_utf8[MAX_PATH * 2]{};
    WideToUtf8Fixed((mod_path_w[0] != L'\0') ? WideBasename(mod_path_w) : L"<unknown>",
                    mod_name_utf8, sizeof(mod_name_utf8));

    SYSTEMTIME utc{};
    ::GetSystemTime(&utc);

    wchar_t dump_path_w[kMaxCrashPathChars]{};
    wchar_t report_path_w[kMaxCrashPathChars]{};
    bool dump_written = false;
    if (st.dir_ready.load(std::memory_order_acquire) != 0U && st.cache_dir[0] != L'\0') {
        (void)::CreateDirectoryW(st.cache_dir, nullptr);
        wchar_t dumps_dir_w[kMaxCrashPathChars]{};
        if (::swprintf(dumps_dir_w, kMaxCrashPathChars, L"%ls\\crash_dumps", st.cache_dir) > 0) {
            (void)::CreateDirectoryW(dumps_dir_w, nullptr);
            if (::swprintf(dump_path_w, kMaxCrashPathChars,
                           L"%ls\\crash_%04u%02u%02u_%02u%02u%02u_%03u.dmp",
                           dumps_dir_w,
                           static_cast<unsigned>(utc.wYear),
                           static_cast<unsigned>(utc.wMonth),
                           static_cast<unsigned>(utc.wDay),
                           static_cast<unsigned>(utc.wHour),
                           static_cast<unsigned>(utc.wMinute),
                           static_cast<unsigned>(utc.wSecond),
                           static_cast<unsigned>(utc.wMilliseconds)) > 0) {
                dump_written = TryWriteMinidump(dump_path_w, ep, tid);
            }
        }
        (void)::swprintf(report_path_w, kMaxCrashPathChars, L"%ls\\last_crash_report.txt", st.cache_dir);
    }

    char dump_path_utf8[kMaxCrashPathChars * 2]{};
    if (dump_written) {
        WideToUtf8Fixed(dump_path_w, dump_path_utf8, sizeof(dump_path_utf8));
    }

    char av_line[160]{};
    if (ep && ep->ExceptionRecord &&
        (code == EXCEPTION_ACCESS_VIOLATION || code == EXCEPTION_IN_PAGE_ERROR) &&
        ep->ExceptionRecord->NumberParameters >= 2U) {
        (void)std::snprintf(
            av_line, sizeof(av_line),
            "access_violation=%s fault_va=0x%llx\n",
            AccessViolationOpName(ep->ExceptionRecord->ExceptionInformation[0]),
            static_cast<unsigned long long>(ep->ExceptionRecord->ExceptionInformation[1]));
    }

    char report[2048]{};
    const int report_len = std::snprintf(
        report, sizeof(report),
        "timestamp_utc=%04u-%02u-%02uT%02u:%02u:%02uZ\n"
        "source=host_unhandled_exception\n"
        "pid=%lu\n"
        "tid=%lu\n"
        "exception_code=0x%08lx\n"
        "exception_address=0x%llx\n"
        "module=%s+0x%llx\n"
        "%s"
        "minidump=%s\n",
        static_cast<unsigned>(utc.wYear),
        static_cast<unsigned>(utc.wMonth),
        static_cast<unsigned>(utc.wDay),
        static_cast<unsigned>(utc.wHour),
        static_cast<unsigned>(utc.wMinute),
        static_cast<unsigned>(utc.wSecond),
        static_cast<unsigned long>(pid),
        static_cast<unsigned long>(tid),
        static_cast<unsigned long>(code),
        static_cast<unsigned long long>(addr),
        mod_name_utf8,
        static_cast<unsigned long long>(mod_offset),
        av_line,
        dump_written ? dump_path_utf8 : "<not_written>");

    if (report_len > 0) {
        const std::size_t n = static_cast<std::size_t>(
            (static_cast<std::size_t>(report_len) < sizeof(report))
                ? static_cast<std::size_t>(report_len)
                : (sizeof(report) - 1U));
        WriteAllToHandle(::GetStdHandle(STD_ERROR_HANDLE), report, n);
        if (report_path_w[0] != L'\0') {
            HANDLE rf = ::CreateFileW(
                report_path_w, GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (rf != INVALID_HANDLE_VALUE) {
                WriteAllToHandle(rf, report, n);
                ::CloseHandle(rf);
            }
        }
    }

    return EXCEPTION_CONTINUE_SEARCH;
}

} // namespace detail

inline void SetHostCrashDumpDir(const std::filesystem::path& cache_dir) noexcept {
    auto& st = detail::CrashState();
    st.dir_ready.store(0U, std::memory_order_release);
    if (cache_dir.empty()) {
        st.cache_dir[0] = L'\0';
        return;
    }
    const std::wstring wdir = cache_dir.wstring();
    if (wdir.empty() || wdir.size() >= detail::kMaxCrashPathChars - 64U) {
        st.cache_dir[0] = L'\0';
        return;
    }
    std::memcpy(st.cache_dir, wdir.c_str(), (wdir.size() + 1U) * sizeof(wchar_t));
    std::size_t len = wdir.size();
    while (len > 3U && (st.cache_dir[len - 1U] == L'\\' || st.cache_dir[len - 1U] == L'/')) {
        st.cache_dir[--len] = L'\0';
    }
    st.dir_ready.store(1U, std::memory_order_release);
}

inline void InstallHostCrashHandler(const std::filesystem::path& cache_dir) noexcept {
    SetHostCrashDumpDir(cache_dir);
    auto& st = detail::CrashState();
    if (!st.installed.exchange(true, std::memory_order_acq_rel)) {
        if (HMODULE dbghelp = ::LoadLibraryW(L"dbghelp.dll")) {
            if (auto fn = reinterpret_cast<detail::MiniDumpWriteDumpFn>(
                    ::GetProcAddress(dbghelp, "MiniDumpWriteDump"))) {
                st.minidump_fn.store(fn, std::memory_order_release);
            }
        }
        (void)::SetUnhandledExceptionFilter(&detail::UnhandledExceptionCrashFilter);
    }
}

} // namespace nemc::app

#else

namespace nemc::app {

inline void SetHostCrashDumpDir(const std::filesystem::path&) noexcept {}
inline void InstallHostCrashHandler(const std::filesystem::path&) noexcept {}

} // namespace nemc::app

#endif
