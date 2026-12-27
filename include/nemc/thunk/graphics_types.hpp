// SPDX-License-Identifier: Apache-2.0
// Shared GLES3 object kinds and graphics backend telemetry counters.
#pragma once

#include <cstdint>

namespace nemc::thunk {

enum class GlObjectKind : std::uint8_t {
    Buffer,
    Texture,
    Framebuffer,
    Renderbuffer,
    VertexArray,
    Sampler,
    Query,
};

struct GraphicsStats {
    std::uint64_t egl_init_calls = 0;
    std::uint64_t egl_swap_buffers_calls = 0;
    std::uint64_t egl_get_proc_address_calls = 0;
    std::uint64_t egl_get_proc_address_hits = 0;
    std::uint64_t gl_draw_calls = 0;
    std::uint64_t gl_clear_calls = 0;
    std::uint64_t gl_use_program_calls = 0;
    std::uint64_t shaders_created = 0;
    std::uint64_t shaders_compiled = 0;
    std::uint64_t programs_created = 0;
    std::uint64_t programs_linked = 0;
    std::uint64_t buffers_generated = 0;
    std::uint64_t buffer_uploads = 0;
    std::uint64_t buffer_bytes_uploaded = 0;
    std::uint64_t textures_generated = 0;
    std::uint64_t texture_uploads = 0;
    std::uint64_t framebuffers_generated = 0;
    std::uint64_t vaos_generated = 0;
    std::uint64_t uniform_updates = 0;
    std::uint64_t gpu_shaders_compiled = 0;
    std::uint64_t gpu_shaders_failed = 0;
    std::uint64_t gpu_programs_linked = 0;
    std::uint64_t gpu_programs_failed = 0;
    std::uint64_t gpu_program_cache_hits = 0;
    std::uint64_t gpu_program_cache_misses = 0;
    std::uint64_t live_forwarded_calls = 0;
    std::uint64_t redundant_gl_calls_elided = 0;
    std::uint64_t input_events_captured = 0;
    std::uint64_t last_swap_us = 0;
    double avg_frame_ms = 0.0;
    double p95_frame_ms = 0.0;
    double p99_frame_ms = 0.0;
    double max_frame_ms = 0.0;
    std::uint64_t spikes_gt_16ms = 0;
    std::uint64_t spikes_gt_50ms = 0;
    std::uint64_t spikes_gt_200ms = 0;
    std::uint64_t frames_captured = 0;
};

} // namespace nemc::thunk
