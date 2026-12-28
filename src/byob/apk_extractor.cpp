// SPDX-License-Identifier: Apache-2.0
// nemc-size-exempt: cohesive APK ZIP indexing, slice-by-8 CRC32, warm stamp, and parallel extraction
// Implements BYOB APK ZIP indexing, warm-start .extract_stamp fast path, and parallel extraction.
#include "nemc/byob/apk_extractor.hpp"
#include "byob/elf_needed_scan.hpp"
#include "byob/extract_stamp.hpp"
#include "byob/zip/inflate.hpp"
#include "byob/zip/zip_reader.hpp"
#include "nemc/common/atomic_file.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <fstream>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <unordered_set>

namespace nemc::byob {

namespace {

std::string FileBaseName(const std::string& zip_path) {
    const auto slash = zip_path.find_last_of('/');
    return (slash == std::string::npos) ? zip_path : zip_path.substr(slash + 1);
}

// Slice-by-8 IEEE 802.3 CRC32 (bit-exact with byte-wise polynomial 0xEDB88320).
std::uint32_t UpdateCrc32(std::uint32_t crc, const std::uint8_t* data, std::size_t size) noexcept {
    static const auto kTables = []() {
        std::array<std::array<std::uint32_t, 256>, 8> t{};
        for (std::uint32_t i = 0; i < 256; ++i) {
            std::uint32_t c = i;
            for (int k = 0; k < 8; ++k) c = (c & 1U) ? (0xEDB88320U ^ (c >> 1)) : (c >> 1);
            t[0][i] = c;
        }
        for (std::size_t s = 1; s < 8; ++s) {
            for (std::uint32_t i = 0; i < 256; ++i) {
                const std::uint32_t prev = t[s - 1][i];
                t[s][i] = (prev >> 8) ^ t[0][prev & 0xFFU];
            }
        }
        return t;
    }();

    std::size_t i = 0;
    while (i + 8U <= size) {
        std::uint32_t lo = 0;
        std::uint32_t hi = 0;
        std::memcpy(&lo, data + i, 4);
        std::memcpy(&hi, data + i + 4, 4);
        const std::uint32_t c = crc ^ lo;
        crc = kTables[7][c & 0xFFU] ^
              kTables[6][(c >> 8) & 0xFFU] ^
              kTables[5][(c >> 16) & 0xFFU] ^
              kTables[4][(c >> 24) & 0xFFU] ^
              kTables[3][hi & 0xFFU] ^
              kTables[2][(hi >> 8) & 0xFFU] ^
              kTables[1][(hi >> 16) & 0xFFU] ^
              kTables[0][(hi >> 24) & 0xFFU];
        i += 8U;
    }
    while (i < size) {
        crc = kTables[0][(crc ^ data[i]) & 0xFFU] ^ (crc >> 8);
        ++i;
    }
    return crc;
}

bool VerifyCachedFileCrc(const std::filesystem::path& path,
                         std::uint64_t expected_size,
                         std::uint32_t expected_crc) {
    std::error_code ec;
    const auto io_path = ToExtendedHostPath(path);
    if (io_path.empty() || !std::filesystem::exists(io_path, ec) || ec) return false;
    if (std::filesystem::file_size(io_path, ec) != expected_size || ec) return false;
    if (expected_size == 0) return true;
    if (expected_crc == 0) return false;

    std::ifstream in(io_path, std::ios::binary);
    if (!in) return false;

    std::array<std::uint8_t, 65536> buf{};
    std::uint32_t crc = 0xFFFFFFFFU;
    std::uint64_t total = 0;
    while (in) {
        in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
        const auto got = static_cast<std::size_t>(in.gcount());
        if (got == 0) break;
        total += got;
        crc = UpdateCrc32(crc, buf.data(), got);
    }
    return total == expected_size && (crc ^ 0xFFFFFFFFU) == expected_crc;
}

const ZipEntryInfo* FindVanillaMcpEntry(const ApkZipIndex& zip_index) noexcept {
    const ZipEntryInfo* nested = nullptr;
    for (const auto& e : zip_index.entries) {
        if (e.name == "assets/vanilla.mcp") return &e;
        if (e.name == "assets/assets/vanilla.mcp") nested = &e;
    }
    return nested;
}

struct ExtractJob {
    std::string label;
    const ZipEntryInfo* entry = nullptr;
    std::filesystem::path dst_path;
};

Result<void> RunExtractWaveParallel(const std::filesystem::path& apk_path,
                                    std::vector<ExtractJob>& jobs) {
    if (jobs.empty()) return Result<void>::Ok();

    // Longest-Processing-Time first so large libs (libminecraftpe.so) start immediately on worker 0.
    std::sort(jobs.begin(), jobs.end(), [](const ExtractJob& a, const ExtractJob& b) noexcept {
        return a.entry->uncompressed_size > b.entry->uncompressed_size;
    });

    const std::size_t hw = std::max<std::size_t>(1U, std::thread::hardware_concurrency());
    const std::size_t worker_count = std::min<std::size_t>({jobs.size(), 4U, hw});

    std::atomic<std::size_t> next_idx{0};
    std::atomic<bool> failed{false};
    std::mutex err_mu;
    std::string first_error;

    auto record_error = [&](std::string msg) noexcept {
        try {
            std::lock_guard lk(err_mu);
            if (first_error.empty()) first_error = std::move(msg);
        } catch (...) {
        }
        failed.store(true, std::memory_order_release);
    };

    auto run_worker = [&]() noexcept {
        try {
            while (!failed.load(std::memory_order_acquire)) {
                const std::size_t idx = next_idx.fetch_add(1, std::memory_order_relaxed);
                if (idx >= jobs.size()) break;
                const ExtractJob& job = jobs[idx];

                if (VerifyCachedFileCrc(job.dst_path, job.entry->uncompressed_size, job.entry->crc32)) {
                    log::Info("BYOB", "Cache hit (CRC32 verified): " + job.label);
                    continue;
                }
                log::Info("BYOB", "Extracting " + job.label + " (" +
                                      std::to_string(job.entry->uncompressed_size / (1024 * 1024)) + " MiB)...");
                auto data = ApkExtractor::ReadEntry(apk_path, *job.entry);
                if (!data) {
                    record_error(data.error());
                    return;
                }
                const std::string_view payload(reinterpret_cast<const char*>(data.value().data()),
                                               data.value().size());
                if (auto wr = AtomicWriteFile(job.dst_path, payload); !wr) {
                    record_error("Failed to write cached file: " + wr.error());
                    return;
                }
            }
        } catch (const std::exception& e) {
            record_error(std::string("Exception during parallel APK extraction: ") + e.what());
        } catch (...) {
            record_error("Unknown exception during parallel APK extraction");
        }
    };

    std::vector<std::thread> workers;
    struct WorkerPoolJoiner {
        std::vector<std::thread>& threads;
        std::atomic<bool>& stop;
        ~WorkerPoolJoiner() noexcept {
            stop.store(true, std::memory_order_release);
            for (auto& w : threads) {
                if (w.joinable()) w.join();
            }
        }
    } joiner{workers, failed};

    try {
        workers.reserve(worker_count > 1U ? worker_count - 1U : 0U);
        for (std::size_t t = 1; t < worker_count; ++t) {
            workers.emplace_back(run_worker);
        }
    } catch (const std::exception& e) {
        record_error(std::string("Failed to spawn extraction worker: ") + e.what());
        return Result<void>::Err(first_error.empty() ? "Parallel APK extraction failed" : first_error);
    } catch (...) {
        record_error("Failed to spawn extraction worker");
        return Result<void>::Err(first_error.empty() ? "Parallel APK extraction failed" : first_error);
    }

    run_worker();
    for (auto& w : workers) {
        if (w.joinable()) w.join();
    }

    if (failed.load(std::memory_order_acquire)) {
        return Result<void>::Err(first_error.empty() ? "Parallel APK extraction failed" : first_error);
    }
    return Result<void>::Ok();
}

} // namespace

std::uint32_t ApkExtractor::ComputeCrc32(const std::uint8_t* data, std::size_t size) noexcept {
    return UpdateCrc32(0xFFFFFFFFU, data, size) ^ 0xFFFFFFFFU;
}

std::uint32_t ApkExtractor::ComputeApkBucketCrc32(const ApkInspection& inspection) noexcept {
    std::uint32_t crc = 0xFFFFFFFFU;
    std::vector<const ZipEntryInfo*> sorted;
    sorted.reserve(inspection.arm64_libs.size());
    for (const auto& e : inspection.arm64_libs) sorted.push_back(&e);
    std::sort(sorted.begin(), sorted.end(), [](const ZipEntryInfo* a, const ZipEntryInfo* b) {
        return a->name < b->name;
    });
    for (const ZipEntryInfo* e : sorted) {
        crc = UpdateCrc32(crc, reinterpret_cast<const std::uint8_t*>(e->name.data()), e->name.size());
        crc = UpdateCrc32(crc, reinterpret_cast<const std::uint8_t*>(&e->crc32), sizeof(e->crc32));
        crc = UpdateCrc32(crc, reinterpret_cast<const std::uint8_t*>(&e->uncompressed_size), sizeof(e->uncompressed_size));
    }
    crc = UpdateCrc32(crc, reinterpret_cast<const std::uint8_t*>(&inspection.asset_total_bytes),
                      sizeof(inspection.asset_total_bytes));
    return crc ^ 0xFFFFFFFFU;
}

Result<ApkZipIndex> ApkExtractor::ReadZipIndex(const std::filesystem::path& apk_path) {
    auto entries_res = detail::ParseZipCentralDirectory(apk_path);
    if (!entries_res) return Result<ApkZipIndex>::Err(entries_res.error());

    ApkZipIndex out{};
    out.apk_path = apk_path;
    if (!detail::QueryFileStat(apk_path, out.file_size, out.mtime_ns)) {
        std::error_code ec;
        out.file_size = std::filesystem::file_size(apk_path, ec);
        if (ec) {
            return Result<ApkZipIndex>::Err("Failed to stat APK: " + HostPathToUtf8(apk_path));
        }
    }
    out.entries = std::move(entries_res.value());
    return Result<ApkZipIndex>::Ok(std::move(out));
}

ApkInspection ApkExtractor::InspectFromIndex(const ApkZipIndex& zip_index) {
    ApkInspection out{};
    out.apk_path = zip_index.apk_path;
    out.total_entries = zip_index.entries.size();

    for (const auto& e : zip_index.entries) {
        if (e.name == "AndroidManifest.xml") {
            out.has_manifest = true;
        } else if (e.name.rfind("META-INF/", 0) == 0 &&
                   (e.name.ends_with(".RSA") || e.name.ends_with(".DSA") || e.name.ends_with(".EC"))) {
            out.has_signature_cert = true;
        } else if (e.name.rfind("assets/", 0) == 0 && !e.name.ends_with("/")) {
            ++out.asset_file_count;
            out.asset_total_bytes += e.uncompressed_size;
        } else if (e.name.rfind("lib/arm64-v8a/", 0) == 0 && e.name.ends_with(".so")) {
            if (e.name == "lib/arm64-v8a/libminecraftpe.so") {
                out.has_arm64_libminecraftpe = true;
            }
            out.arm64_libs.push_back(e);
        }
    }

    std::sort(out.arm64_libs.begin(), out.arm64_libs.end(),
              [](const ZipEntryInfo& a, const ZipEntryInfo& b) {
                  return a.uncompressed_size > b.uncompressed_size;
              });
    return out;
}

Result<ApkInspection> ApkExtractor::Inspect(const std::filesystem::path& apk_path) {
    auto idx_res = ReadZipIndex(apk_path);
    if (!idx_res) return Result<ApkInspection>::Err(idx_res.error());
    return Result<ApkInspection>::Ok(InspectFromIndex(idx_res.value()));
}

Result<std::vector<std::uint8_t>> ApkExtractor::ReadEntry(
    const std::filesystem::path& apk_path,
    const ZipEntryInfo& entry) {
    std::error_code ec;
    const auto file_size = std::filesystem::file_size(apk_path, ec);
    if (ec) {
        return Result<std::vector<std::uint8_t>>::Err("Failed to stat APK: " + HostPathToUtf8(apk_path));
    }
    if (!detail::RangeWithin(entry.local_header_offset, 30, file_size)) {
        return Result<std::vector<std::uint8_t>>::Err("ZIP local header offset out of bounds for: " + entry.name);
    }

    std::ifstream f(apk_path, std::ios::binary);
    if (!f) {
        return Result<std::vector<std::uint8_t>>::Err("Failed to open APK: " + HostPathToUtf8(apk_path));
    }

    std::uint8_t lfh[30]{};
    if (!detail::ReadFileAt(f, entry.local_header_offset, lfh, 30) ||
        detail::ReadU32LE(lfh) != detail::kSigLocalHeader) {
        return Result<std::vector<std::uint8_t>>::Err("Invalid ZIP local file header for: " + entry.name);
    }
    const std::uint16_t name_len  = detail::ReadU16LE(lfh + 26);
    const std::uint16_t extra_len = detail::ReadU16LE(lfh + 28);
    const std::uint64_t hdr_total = 30ULL + name_len + extra_len;
    if (!detail::RangeWithin(entry.local_header_offset, hdr_total, file_size)) {
        return Result<std::vector<std::uint8_t>>::Err("ZIP local header overflow for: " + entry.name);
    }
    const std::uint64_t data_off = entry.local_header_offset + hdr_total;

    constexpr std::uint64_t kMaxEntryBytes = 1024ULL * 1024 * 1024;
    if (!detail::RangeWithin(data_off, entry.compressed_size, file_size) ||
        entry.compressed_size > kMaxEntryBytes || entry.uncompressed_size > kMaxEntryBytes) {
        return Result<std::vector<std::uint8_t>>::Err("ZIP payload range invalid for: " + entry.name);
    }

    std::vector<std::uint8_t> compressed(static_cast<std::size_t>(entry.compressed_size));
    if (entry.compressed_size > 0 && !detail::ReadFileAt(f, data_off, compressed.data(), compressed.size())) {
        return Result<std::vector<std::uint8_t>>::Err("Failed to read compressed payload for: " + entry.name);
    }

    std::vector<std::uint8_t> raw;
    if (entry.compression_method == 0) {
        raw = std::move(compressed);
    } else if (entry.compression_method == 8) {
        auto inf = detail::InflateRaw(compressed.data(), compressed.size(),
                                      static_cast<std::size_t>(entry.uncompressed_size));
        if (!inf) {
            return Result<std::vector<std::uint8_t>>::Err("DEFLATE failed for " + entry.name + ": " + inf.error());
        }
        raw = std::move(inf.value());
    } else {
        return Result<std::vector<std::uint8_t>>::Err(
            "Unsupported ZIP compression method " + std::to_string(entry.compression_method) + " for " + entry.name);
    }

    if (raw.size() != entry.uncompressed_size) {
        return Result<std::vector<std::uint8_t>>::Err(
            "Size mismatch for " + entry.name + ": got " + std::to_string(raw.size()) +
            ", expected " + std::to_string(entry.uncompressed_size));
    }
    const std::uint32_t actual_crc = ComputeCrc32(raw.data(), raw.size());
    if (entry.crc32 != 0 && actual_crc != entry.crc32) {
        return Result<std::vector<std::uint8_t>>::Err("CRC32 mismatch for " + entry.name);
    }
    return Result<std::vector<std::uint8_t>>::Ok(std::move(raw));
}

Result<ExtractionResult> ApkExtractor::ExtractPhase1CoreLibs(
    const ApkZipIndex& zip_index,
    const std::filesystem::path& cache_root) {
    const ApkInspection insp = InspectFromIndex(zip_index);
    if (!insp.has_arm64_libminecraftpe) {
        return Result<ExtractionResult>::Err("APK does not contain lib/arm64-v8a/libminecraftpe.so");
    }

    std::unordered_map<std::string, const ZipEntryInfo*> apk_libs_by_name;
    apk_libs_by_name.reserve(insp.arm64_libs.size());
    for (const auto& entry : insp.arm64_libs) {
        if (!detail::IsSafeZipRelativePath(entry.name)) continue;
        apk_libs_by_name.emplace(FileBaseName(entry.name), &entry);
    }

    const std::uint32_t bucket_crc = ComputeApkBucketCrc32(insp);
    const std::string bucket_name =
        SanitizeFilenameComponent(HostPathToUtf8(zip_index.apk_path.stem()), "apk") + "_" +
        detail::FormatHex8(bucket_crc);
    const std::filesystem::path cache_dir = cache_root / "apks" / bucket_name;
    const std::filesystem::path lib_dir   = cache_dir / "lib" / "arm64-v8a";
    const ZipEntryInfo* vanilla_entry = FindVanillaMcpEntry(zip_index);

    ExtractionResult res{};
    res.cache_dir = cache_dir;
    res.lib_dir   = lib_dir;

    // Fast warm-start path: validate .extract_stamp metadata (< 1 ms) to avoid 344 MiB disk CRC re-read.
    if (detail::TryValidateExtractStamp(cache_dir, lib_dir, zip_index, bucket_crc,
                                        apk_libs_by_name, vanilla_entry, res.libraries)) {
        res.warm_stamp_hit = true;
        log::Info("BYOB", "Warm-start stamp hit (" + std::to_string(res.libraries.size()) +
                              " core libs verified via .extract_stamp)");
        return Result<ExtractionResult>::Ok(std::move(res));
    }

    std::error_code ec;
    // Remove any invalid/stale stamp before cold extraction so a mid-wave failure never leaves stale metadata.
    const auto stale_stamp = ToExtendedHostPath(lib_dir / detail::kExtractStampFilename);
    if (!stale_stamp.empty()) std::filesystem::remove(stale_stamp, ec);
    ec.clear();
    std::filesystem::create_directories(ToExtendedHostPath(lib_dir), ec);
    if (ec) {
        return Result<ExtractionResult>::Err("Failed to create cache dir: " + HostPathToUtf8(lib_dir));
    }

    std::unordered_set<std::string> queued;
    std::vector<std::string> wave_libs;
    std::vector<std::string> all_libs_order;
    auto enqueue = [&](const std::string& lib_name) {
        if (apk_libs_by_name.contains(lib_name) && queued.insert(lib_name).second) {
            wave_libs.push_back(lib_name);
            all_libs_order.push_back(lib_name);
        }
    };
    for (const char* name : kPhase1CoreLibs) enqueue(name);

    bool include_vanilla_in_wave = (vanilla_entry != nullptr);
    while (!wave_libs.empty()) {
        std::vector<ExtractJob> jobs;
        jobs.reserve(wave_libs.size() + (include_vanilla_in_wave ? 1U : 0U));
        for (const auto& base : wave_libs) {
            jobs.push_back(ExtractJob{base, apk_libs_by_name.at(base), lib_dir / base});
        }
        if (include_vanilla_in_wave) {
            jobs.push_back(ExtractJob{"vanilla.mcp", vanilla_entry, cache_dir / "vanilla.mcp"});
            include_vanilla_in_wave = false;
        }

        if (auto wave_res = RunExtractWaveParallel(zip_index.apk_path, jobs); !wave_res) {
            return Result<ExtractionResult>::Err(wave_res.error());
        }

        // Dynamic transitive DT_NEEDED discovery for cross-version APK core-lib resilience.
        const std::vector<std::string> scanned_wave = std::move(wave_libs);
        wave_libs.clear();
        for (const auto& base : scanned_wave) {
            for (const std::string& dep : detail::ScanElf64DtNeededFromFile(lib_dir / base)) {
                if (apk_libs_by_name.contains(dep) && !queued.contains(dep)) {
                    log::Info("BYOB", "Discovered transitive DT_NEEDED core lib: " + dep + " (from " + base + ")");
                    enqueue(dep);
                }
            }
        }
    }

    res.libraries.clear();
    res.libraries.reserve(all_libs_order.size());
    for (const auto& base : all_libs_order) {
        const ZipEntryInfo& entry = *apk_libs_by_name.at(base);
        res.libraries.push_back(ExtractedLibrary{
            .name = base,
            .disk_path = lib_dir / base,
            .size_bytes = entry.uncompressed_size,
            .crc32 = entry.crc32,
        });
    }

    detail::WriteExtractStamp(cache_dir, lib_dir, zip_index, bucket_crc, vanilla_entry, res.libraries);
    return Result<ExtractionResult>::Ok(std::move(res));
}

Result<ExtractionResult> ApkExtractor::ExtractPhase1CoreLibs(
    const std::filesystem::path& apk_path,
    const std::filesystem::path& cache_root) {
    auto idx_res = ReadZipIndex(apk_path);
    if (!idx_res) return Result<ExtractionResult>::Err(idx_res.error());
    return ExtractPhase1CoreLibs(idx_res.value(), cache_root);
}

} // namespace nemc::byob
