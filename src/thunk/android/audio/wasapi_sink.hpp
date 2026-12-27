// SPDX-License-Identifier: Apache-2.0
// Zero-dependency Windows WASAPI shared event-driven PCM output sink with RAII COM/MMCSS lifecycle.
// Falls back cleanly to a silent null-sink when audio hardware is unavailable or disabled.
#pragma once

#include "nemc/common/log.hpp"
#include "thunk/android/audio/aaudio_types.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <sstream>
#include <string>

#ifdef _WIN32
#include <windows.h>
#include <audioclient.h>
#include <mmdeviceapi.h>
#include <mmreg.h>
#include <objbase.h>
#ifndef AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM
#define AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM 0x80000000U
#endif
#ifndef AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY
#define AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY 0x08000000U
#endif
#endif

namespace nemc::thunk::android::audio {

enum class WasapiWaitResult : std::uint8_t {
    StopSignaled = 0,
    BufferReady = 1,
    Timeout = 2,
    DeviceLost = 3,
    Error = 4,
};

#ifdef _WIN32

class ScopedComMta {
public:
    ScopedComMta() noexcept {
        const HRESULT hr = ::CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        owned_ = (hr == S_OK || hr == S_FALSE);
        usable_ = owned_ || (hr == RPC_E_CHANGED_MODE);
    }

    ~ScopedComMta() noexcept {
        if (owned_) ::CoUninitialize();
    }

    ScopedComMta(const ScopedComMta&) = delete;
    ScopedComMta& operator=(const ScopedComMta&) = delete;

    [[nodiscard]] bool usable() const noexcept { return usable_; }

private:
    bool owned_ = false;
    bool usable_ = false;
};

class ScopedAudioThreadPriority {
public:
    ScopedAudioThreadPriority() noexcept {
        avrt_dll_ = ::LoadLibraryExW(L"avrt.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (avrt_dll_) {
            using SetCharsFn = HANDLE(WINAPI*)(LPCWSTR, LPDWORD);
            using RevertFn = BOOL(WINAPI*)(HANDLE);
            auto set_fn = reinterpret_cast<SetCharsFn>(
                ::GetProcAddress(avrt_dll_, "AvSetMmThreadCharacteristicsW"));
            revert_fn_ = reinterpret_cast<RevertFn>(
                ::GetProcAddress(avrt_dll_, "AvRevertMmThreadCharacteristics"));
            if (set_fn && revert_fn_) {
                DWORD task_idx = 0;
                mmcss_handle_ = set_fn(L"Pro Audio", &task_idx);
            }
        }
        if (!mmcss_handle_) {
            prev_priority_ = ::GetThreadPriority(::GetCurrentThread());
            if (::SetThreadPriority(::GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL)) {
                boosted_priority_ = true;
            }
        }
    }

    ~ScopedAudioThreadPriority() noexcept {
        if (mmcss_handle_ && revert_fn_) {
            (void)revert_fn_(mmcss_handle_);
            mmcss_handle_ = nullptr;
        }
        if (boosted_priority_) {
            (void)::SetThreadPriority(::GetCurrentThread(), prev_priority_);
        }
        if (avrt_dll_) {
            ::FreeLibrary(avrt_dll_);
            avrt_dll_ = nullptr;
        }
    }

    ScopedAudioThreadPriority(const ScopedAudioThreadPriority&) = delete;
    ScopedAudioThreadPriority& operator=(const ScopedAudioThreadPriority&) = delete;

private:
    using RevertFnType = BOOL(WINAPI*)(HANDLE);
    HMODULE avrt_dll_ = nullptr;
    RevertFnType revert_fn_ = nullptr;
    HANDLE mmcss_handle_ = nullptr;
    int prev_priority_ = THREAD_PRIORITY_NORMAL;
    bool boosted_priority_ = false;
};

class WasapiOutputSink {
public:
    WasapiOutputSink() = default;
    ~WasapiOutputSink() noexcept { Close(); }

    WasapiOutputSink(const WasapiOutputSink&) = delete;
    WasapiOutputSink& operator=(const WasapiOutputSink&) = delete;

    [[nodiscard]] bool Open(std::int32_t sample_rate,
                            std::int32_t channels,
                            std::int32_t aaudio_format) {
        Close();
        sample_rate_ = ResolveSampleRate(sample_rate);
        channels_ = ResolveChannelCount(channels);
        format_ = ResolveFormat(aaudio_format);

        HRESULT hr = ::CoCreateInstance(
            __uuidof(MMDeviceEnumerator), nullptr, CLSCTX_ALL,
            __uuidof(IMMDeviceEnumerator), reinterpret_cast<void**>(&enumerator_));
        if (FAILED(hr) || !enumerator_) {
            LogFail("CoCreateInstance(MMDeviceEnumerator)", hr);
            Close();
            return false;
        }

        hr = enumerator_->GetDefaultAudioEndpoint(eRender, eConsole, &device_);
        if (FAILED(hr) || !device_) {
            LogFail("GetDefaultAudioEndpoint", hr);
            Close();
            return false;
        }

        hr = device_->Activate(__uuidof(IAudioClient), CLSCTX_ALL, nullptr,
                               reinterpret_cast<void**>(&client_));
        if (FAILED(hr) || !client_) {
            LogFail("IMMDevice::Activate(IAudioClient)", hr);
            Close();
            return false;
        }

        REFERENCE_TIME def_period = 0;
        REFERENCE_TIME min_period = 0;
        if (FAILED(client_->GetDevicePeriod(&def_period, &min_period)) || def_period <= 0) {
            def_period = 100'000LL; // 10 ms fallback
        }
        // Request a 40 ms shared buffer (or 4x device period) so JIT compilation spikes never crackle.
        const REFERENCE_TIME buf_duration = std::max<REFERENCE_TIME>(def_period * 4LL, 400'000LL);

        WAVEFORMATEXTENSIBLE wfxe{};
        auto& wfx = wfxe.Format;
        wfx.nChannels = static_cast<WORD>(channels_);
        wfx.nSamplesPerSec = static_cast<DWORD>(sample_rate_);
        wfx.wBitsPerSample = static_cast<WORD>(BytesPerSample(format_) * 8U);
        wfx.nBlockAlign = static_cast<WORD>(wfx.nChannels * (wfx.wBitsPerSample / 8U));
        wfx.nAvgBytesPerSec = wfx.nSamplesPerSec * wfx.nBlockAlign;
        if (channels_ > 2) {
            static constexpr GUID kSubFormatPcm = {
                0x00000001, 0x0000, 0x0010, {0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71}};
            static constexpr GUID kSubFormatFloat = {
                0x00000003, 0x0000, 0x0010, {0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71}};
            wfx.wFormatTag = WAVE_FORMAT_EXTENSIBLE;
            wfx.cbSize = sizeof(WAVEFORMATEXTENSIBLE) - sizeof(WAVEFORMATEX);
            wfxe.Samples.wValidBitsPerSample = wfx.wBitsPerSample;
            wfxe.dwChannelMask = DefaultChannelMask(channels_);
            wfxe.SubFormat = (format_ == kAAudioFormatPcmI16) ? kSubFormatPcm : kSubFormatFloat;
        } else {
            wfx.wFormatTag = (format_ == kAAudioFormatPcmI16) ? WAVE_FORMAT_PCM : WAVE_FORMAT_IEEE_FLOAT;
            wfx.cbSize = 0;
        }

        const DWORD flags = AUDCLNT_STREAMFLAGS_EVENTCALLBACK |
                            AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM |
                            AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY;
        hr = client_->Initialize(AUDCLNT_SHAREMODE_SHARED, flags, buf_duration, 0, &wfx, nullptr);
        if (FAILED(hr)) {
            LogFail("IAudioClient::Initialize(shared+autoconvert)", hr);
            Close();
            return false;
        }

        buffer_event_ = ::CreateEventW(nullptr, FALSE, FALSE, nullptr);
        if (!buffer_event_) {
            Close();
            return false;
        }
        hr = client_->SetEventHandle(buffer_event_);
        if (FAILED(hr)) {
            LogFail("IAudioClient::SetEventHandle", hr);
            Close();
            return false;
        }

        hr = client_->GetBufferSize(&buffer_frames_);
        if (FAILED(hr) || buffer_frames_ == 0) {
            LogFail("IAudioClient::GetBufferSize", hr);
            Close();
            return false;
        }

        hr = client_->GetService(__uuidof(IAudioRenderClient),
                                 reinterpret_cast<void**>(&render_client_));
        if (FAILED(hr) || !render_client_) {
            LogFail("IAudioClient::GetService(IAudioRenderClient)", hr);
            Close();
            return false;
        }

        // Prime initial shared buffer with silence so Start() begins cleanly with zero pop.
        BYTE* prime_ptr = nullptr;
        if (SUCCEEDED(render_client_->GetBuffer(buffer_frames_, &prime_ptr)) && prime_ptr) {
            (void)render_client_->ReleaseBuffer(buffer_frames_, AUDCLNT_BUFFERFLAGS_SILENT);
        }

        hr = client_->Start();
        if (FAILED(hr)) {
            LogFail("IAudioClient::Start", hr);
            Close();
            return false;
        }
        started_ = true;
        return true;
    }

    void Close() noexcept {
        if (started_ && client_) {
            (void)client_->Stop();
        }
        started_ = false;
        if (render_client_) { render_client_->Release(); render_client_ = nullptr; }
        if (client_) { client_->Release(); client_ = nullptr; }
        if (device_) { device_->Release(); device_ = nullptr; }
        if (enumerator_) { enumerator_->Release(); enumerator_ = nullptr; }
        if (buffer_event_) { ::CloseHandle(buffer_event_); buffer_event_ = nullptr; }
        buffer_frames_ = 0;
    }

    [[nodiscard]] bool is_open() const noexcept { return started_ && client_ && render_client_; }
    [[nodiscard]] std::uint32_t buffer_frames() const noexcept { return buffer_frames_; }

    [[nodiscard]] WasapiWaitResult WaitForBufferOrStop(HANDLE stop_event,
                                                       std::uint32_t timeout_ms) noexcept {
        if (!is_open()) return WasapiWaitResult::Error;
        HANDLE handles[2] = {stop_event, buffer_event_};
        const DWORD wr = ::WaitForMultipleObjects(2, handles, FALSE, timeout_ms);
        if (wr == WAIT_OBJECT_0) return WasapiWaitResult::StopSignaled;
        if (wr == WAIT_OBJECT_0 + 1) return WasapiWaitResult::BufferReady;
        if (wr == WAIT_TIMEOUT) return WasapiWaitResult::Timeout;
        return WasapiWaitResult::Error;
    }

    // Invokes fill_fn(dst_pcm, num_frames) -> true if rendered audio should play, false to emit silence.
    template <typename FillFn>
    [[nodiscard]] WasapiWaitResult PumpAvailable(FillFn&& fill_fn) {
        if (!is_open()) return WasapiWaitResult::Error;
        UINT32 padding = 0;
        HRESULT hr = client_->GetCurrentPadding(&padding);
        if (hr == AUDCLNT_E_DEVICE_INVALIDATED || hr == AUDCLNT_E_SERVICE_NOT_RUNNING) {
            return WasapiWaitResult::DeviceLost;
        }
        if (FAILED(hr)) return WasapiWaitResult::Error;
        if (padding >= buffer_frames_) return WasapiWaitResult::BufferReady;

        const UINT32 avail = buffer_frames_ - padding;
        BYTE* dst = nullptr;
        hr = render_client_->GetBuffer(avail, &dst);
        if (hr == AUDCLNT_E_DEVICE_INVALIDATED || hr == AUDCLNT_E_SERVICE_NOT_RUNNING) {
            return WasapiWaitResult::DeviceLost;
        }
        if (FAILED(hr) || !dst) return WasapiWaitResult::Error;

        const bool keep_audio = fill_fn(reinterpret_cast<std::uint8_t*>(dst), static_cast<std::uint32_t>(avail));
        hr = render_client_->ReleaseBuffer(avail, keep_audio ? 0U : AUDCLNT_BUFFERFLAGS_SILENT);
        if (hr == AUDCLNT_E_DEVICE_INVALIDATED || hr == AUDCLNT_E_SERVICE_NOT_RUNNING) {
            return WasapiWaitResult::DeviceLost;
        }
        return SUCCEEDED(hr) ? WasapiWaitResult::BufferReady : WasapiWaitResult::Error;
    }

private:
    static DWORD DefaultChannelMask(std::int32_t channels) noexcept {
        switch (channels) {
            case 3: return 0x7U;   // FL|FR|FC
            case 4: return 0x33U;  // FL|FR|BL|BR
            case 5: return 0x37U;  // FL|FR|FC|BL|BR
            case 6: return 0x3FU;  // 5.1
            case 7: return 0x13FU; // 6.1
            case 8: return 0x63FU; // 7.1
            default: return 0x3U;  // FL|FR
        }
    }

    static void LogFail(const char* stage, HRESULT hr) noexcept {
        try {
            std::ostringstream oss;
            oss << "WASAPI " << stage << " failed (hr=0x" << std::hex << static_cast<std::uint32_t>(hr)
                << "); falling back to silent null-sink";
            log::Warn("AAudio", oss.str());
        } catch (...) {}
    }

    IMMDeviceEnumerator* enumerator_ = nullptr;
    IMMDevice* device_ = nullptr;
    IAudioClient* client_ = nullptr;
    IAudioRenderClient* render_client_ = nullptr;
    HANDLE buffer_event_ = nullptr;
    std::uint32_t buffer_frames_ = 0;
    std::int32_t sample_rate_ = kDefaultSampleRate;
    std::int32_t channels_ = kDefaultChannelCount;
    std::int32_t format_ = kAAudioFormatPcmFloat;
    bool started_ = false;
};

#else

class ScopedComMta {
public:
    [[nodiscard]] bool usable() const noexcept { return false; }
};

class ScopedAudioThreadPriority {};

class WasapiOutputSink {
public:
    [[nodiscard]] bool Open(std::int32_t, std::int32_t, std::int32_t) { return false; }
    void Close() noexcept {}
    [[nodiscard]] bool is_open() const noexcept { return false; }
    [[nodiscard]] std::uint32_t buffer_frames() const noexcept { return 0; }
};

#endif

} // namespace nemc::thunk::android::audio
