// SPDX-License-Identifier: Apache-2.0
// Implements 8-byte ARM64 SVC stub pool, RX native inline ARM64 pool, flat fn-ptr dispatch, and W^X seal.
#include "nemc/thunk/thunk_table.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>
#include <cstring>
#include <mutex>

namespace nemc::thunk {

namespace {

void InvokeStdFunctionThunk(void* user, GuestCpuState& state) {
    (*static_cast<const ThunkHandler*>(user))(state);
}

template <typename EntryVec>
const ThunkDescriptor* FindInlineEntry(const EntryVec& entries, GuestAddr va) noexcept {
    if (entries.empty()) return nullptr;
    auto it = std::upper_bound(entries.begin(), entries.end(), va,
                               [](GuestAddr target, const auto& e) { return target < e.desc.stub_addr; });
    if (it == entries.begin()) return nullptr;
    --it;
    return (va >= it->desc.stub_addr && va < it->desc.stub_addr + it->code_bytes) ? &it->desc : nullptr;
}

} // namespace

ThunkTable::ThunkTable(mem::FastmemArena& arena) : arena_(arena) {}

Result<void> ThunkTable::Initialize() {
    std::unique_lock<std::shared_mutex> lock(mu_);
    if (pool_base_ != 0) return Result<void>::Ok();
    pool_bytes_ = AlignUp(kMaxThunks * kStubStride, kPageSize16K);
    auto res = arena_.AllocateRegion(pool_bytes_, kPageSize64K, mem::Prot::RW);
    if (!res) return Result<void>::Err(res.error());
    auto inl = arena_.AllocateRegion(kInlinePoolBytes, kPageSize64K, mem::Prot::RW);
    if (!inl) return Result<void>::Err(inl.error());
    pool_base_ = res.value();
    inline_pool_base_ = inl.value();
    inline_pool_bytes_ = kInlinePoolBytes;
    inline_cursor_ = 0;
    sealed_ = false;
    sealed_atomic_.store(false, std::memory_order_release);
    frozen_.store(nullptr, std::memory_order_release);
    by_id_.reserve(1024);
    return Result<void>::Ok();
}

void ThunkTable::PublishFrozenLocked() {
    auto snap = std::make_unique<FrozenSnapshot>();
    snap->pool_base = pool_base_;
    snap->pool_bytes = pool_bytes_;
    snap->inline_pool_base = inline_pool_base_;
    snap->inline_pool_bytes = inline_pool_bytes_;
    snap->descriptors.reserve(by_id_.size());
    for (const auto& entry : by_id_) snap->descriptors.push_back(*entry);
    snap->fast_slots.resize(snap->descriptors.size());
    for (std::size_t i = 0; i < snap->descriptors.size(); ++i) {
        auto& d = snap->descriptors[i];
        FastThunkSlot slot{};
        slot.arg_count = std::min<std::uint8_t>(d.arg_count, 9U);
        slot.uses_fp = d.uses_fp;
        slot.is_trap = d.is_trap;
        if (d.fast_fn != nullptr) { slot.fn = d.fast_fn; slot.user = d.fast_user; }
        else if (d.handler) { slot.fn = &InvokeStdFunctionThunk; slot.user = &d.handler; }
        snap->fast_slots[i] = slot;
    }
    snap->inline_entries = inline_entries_;
    const FrozenSnapshot* raw = snap.get();
    retired_snapshots_.push_back(std::move(snap));
    frozen_.store(raw, std::memory_order_release);
}

Result<void> ThunkTable::Seal() {
    std::unique_lock<std::shared_mutex> lock(mu_);
    if (pool_base_ == 0 || inline_pool_base_ == 0) return Result<void>::Err("ThunkTable::Seal called before Initialize");
    if (sealed_) return Result<void>::Ok();
    if (auto res = arena_.Protect(pool_base_, pool_bytes_, mem::Prot::RX); !res) {
        return Result<void>::Err("ThunkTable W^X Seal (RW->RX) failed: " + res.error());
    }
    if (auto res = arena_.Protect(inline_pool_base_, inline_pool_bytes_, mem::Prot::RX); !res) {
        return Result<void>::Err("ThunkTable inline W^X Seal (RW->RX) failed: " + res.error());
    }
    sealed_ = true;
    PublishFrozenLocked();
    sealed_atomic_.store(true, std::memory_order_release);
    return Result<void>::Ok();
}

bool ThunkTable::is_sealed() const noexcept { return sealed_atomic_.load(std::memory_order_acquire); }

GuestAddr ThunkTable::EmitStubLocked(const std::string& symbol, const std::string& library,
                                     bool is_trap, bool uses_fp, std::uint8_t arg_count,
                                     FastThunkFn fast_fn, void* fast_user, ThunkHandler handler) {
    if (pool_base_ == 0) return 0;
    const std::uint8_t clamped_args = std::min<std::uint8_t>(arg_count, 9U);
    if (!is_trap) {
        data_symbols_.erase(symbol);
        inline_by_symbol_.erase(symbol);
        if (auto it = by_symbol_.find(symbol); it != by_symbol_.end()) {
            const auto& prev = by_id_[it->second - 1];
            const GuestAddr stub_va = prev->stub_addr;
            by_id_[it->second - 1] = std::make_shared<ThunkDescriptor>(ThunkDescriptor{
                .id = prev->id, .symbol = prev->symbol, .library = library, .stub_addr = stub_va,
                .is_trap = false, .uses_fp = uses_fp, .arg_count = clamped_args,
                .fast_fn = fast_fn, .fast_user = fast_user, .handler = std::move(handler),
            });
            if (library == "libc++_shared.so") libcxx_overrides_[symbol] = stub_va;
            if (sealed_) PublishFrozenLocked();
            return stub_va;
        }
    }
    if (by_id_.size() >= kMaxThunks) return 0;
    const ThunkId id = static_cast<ThunkId>(by_id_.size() + 1);
    const GuestAddr stub_va = pool_base_ + static_cast<std::uint64_t>(id - 1) * kStubStride;
    const bool was_sealed = sealed_;
    if (was_sealed) {
        if (!arena_.Protect(pool_base_, pool_bytes_, mem::Prot::RW)) {
            log::Error("ThunkTable", "Failed to temporarily unseal stub pool for: " + symbol);
            return 0;
        }
        sealed_ = false;
    }
    const std::uint32_t insns[2] = {EncodeSvcThunk(id), kArm64Ret};
    const bool wrote = arena_.WriteBytes(stub_va, insns, sizeof(insns));
    if (was_sealed) {
        if (auto reseal = arena_.Protect(pool_base_, pool_bytes_, mem::Prot::RX); !reseal) {
            log::Error("ThunkTable", "ThunkTable W^X re-seal failed: " + reseal.error());
            sealed_atomic_.store(false, std::memory_order_release);
        } else {
            sealed_ = true;
        }
    }
    if (!wrote) return 0;
    by_id_.push_back(std::make_shared<ThunkDescriptor>(ThunkDescriptor{
        .id = id, .symbol = symbol, .library = library, .stub_addr = stub_va,
        .is_trap = is_trap, .uses_fp = uses_fp, .arg_count = clamped_args,
        .fast_fn = fast_fn, .fast_user = fast_user, .handler = std::move(handler),
    }));
    by_symbol_[symbol] = id;
    if (library == "libc++_shared.so") libcxx_overrides_[symbol] = stub_va;
    if (sealed_) PublishFrozenLocked();
    return stub_va;
}

GuestAddr ThunkTable::Register(const std::string& symbol, const std::string& library,
                               ThunkHandler handler, bool uses_fp, std::uint8_t arg_count) {
    std::unique_lock<std::shared_mutex> lock(mu_);
    return EmitStubLocked(symbol, library, false, uses_fp, arg_count, nullptr, nullptr, std::move(handler));
}

GuestAddr ThunkTable::RegisterFast(const std::string& symbol, const std::string& library,
                                   FastThunkFn fn, void* user, bool uses_fp, std::uint8_t arg_count) {
    std::unique_lock<std::shared_mutex> lock(mu_);
    return EmitStubLocked(symbol, library, false, uses_fp, arg_count, fn, user, {});
}

GuestAddr ThunkTable::RegisterInlineArm64(const std::string& symbol, const std::string& library,
                                          std::span<const std::uint32_t> insns) {
    if (insns.empty()) return 0;
    std::unique_lock<std::shared_mutex> lock(mu_);
    if (inline_pool_base_ == 0) return 0;
    const std::uint64_t aligned_off = AlignUp(inline_cursor_, 16ULL);
    const std::uint64_t code_bytes = static_cast<std::uint64_t>(insns.size()) * sizeof(std::uint32_t);
    if (aligned_off + code_bytes > inline_pool_bytes_) {
        log::Error("ThunkTable", "Inline ARM64 pool exhausted registering: " + symbol);
        return 0;
    }
    const GuestAddr entry_va = inline_pool_base_ + aligned_off;
    const bool was_sealed = sealed_;
    if (was_sealed) {
        if (!arena_.Protect(inline_pool_base_, inline_pool_bytes_, mem::Prot::RW)) return 0;
        sealed_ = false;
    }
    const bool wrote = arena_.WriteBytes(entry_va, insns.data(), static_cast<std::size_t>(code_bytes));
    if (was_sealed) {
        if (!arena_.Protect(inline_pool_base_, inline_pool_bytes_, mem::Prot::RX)) sealed_atomic_.store(false, std::memory_order_release);
        else sealed_ = true;
    }
    if (!wrote) return 0;
    inline_cursor_ = aligned_off + code_bytes;
    data_symbols_.erase(symbol);
    const ThunkId slow_id = by_symbol_.contains(symbol) ? by_symbol_[symbol] : 0;
    inline_entries_.push_back(InlineEntry{
        .desc = ThunkDescriptor{slow_id, symbol, library, entry_va, false, false, 8, nullptr, nullptr, {}},
        .code_bytes = code_bytes,
    });
    inline_by_symbol_[symbol] = entry_va;
    if (library == "libc++_shared.so") libcxx_overrides_[symbol] = entry_va;
    if (sealed_) PublishFrozenLocked();
    return entry_va;
}

GuestAddr ThunkTable::RegisterInlineAlias(const std::string& symbol, const std::string& library,
                                          GuestAddr inline_entry_va) {
    std::unique_lock<std::shared_mutex> lock(mu_);
    if (inline_pool_base_ == 0 || inline_entry_va < inline_pool_base_ ||
        inline_entry_va >= inline_pool_base_ + inline_pool_bytes_) return 0;
    data_symbols_.erase(symbol);
    inline_by_symbol_[symbol] = inline_entry_va;
    if (library == "libc++_shared.so") libcxx_overrides_[symbol] = inline_entry_va;
    return inline_entry_va;
}
GuestAddr ThunkTable::RegisterDataSymbol(const std::string& symbol, const std::string& library,
                                         GuestAddr data_addr) {
    if (data_addr == 0 || !arena_.Contains(data_addr, 1)) {
        log::Error("ThunkTable", "Rejected out-of-arena data symbol: " + symbol);
        return 0;
    }
    std::unique_lock<std::shared_mutex> lock(mu_);
    by_symbol_.erase(symbol);
    inline_by_symbol_.erase(symbol);
    libcxx_overrides_.erase(symbol);
    data_symbols_[symbol] = DataSymbolDescriptor{symbol, library, data_addr};
    return data_addr;
}
GuestAddr ThunkTable::GetOrCreateUnresolvedTrap(const std::string& symbol) {
    std::unique_lock<std::shared_mutex> lock(mu_);
    if (auto it = data_symbols_.find(symbol); it != data_symbols_.end()) return it->second.data_addr;
    if (auto it = inline_by_symbol_.find(symbol); it != inline_by_symbol_.end()) return it->second;
    if (auto it = by_symbol_.find(symbol); it != by_symbol_.end()) return by_id_[it->second - 1]->stub_addr;
    return EmitStubLocked(symbol, "<unresolved>", true, true, 8, nullptr, nullptr, [symbol](GuestCpuState& st) {
        log::Error("ThunkTrap", "Unresolved external symbol invoked at runtime: " + symbol);
        st.x[0] = 0;
    });
}
GuestAddr ThunkTable::FindStubAddr(const std::string& symbol) const noexcept {
    std::shared_lock<std::shared_mutex> lock(mu_);
    if (auto dit = data_symbols_.find(symbol); dit != data_symbols_.end()) return dit->second.data_addr;
    if (auto iit = inline_by_symbol_.find(symbol); iit != inline_by_symbol_.end()) return iit->second;
    if (auto it = by_symbol_.find(symbol); it != by_symbol_.end()) return by_id_[it->second - 1]->stub_addr;
    return 0;
}

GuestAddr ThunkTable::FindScopedOverride(std::string_view owner_library, const std::string& symbol) const noexcept {
    if (owner_library != "libc++_shared.so") return 0;
    std::shared_lock<std::shared_mutex> lock(mu_);
    auto it = libcxx_overrides_.find(symbol);
    return (it != libcxx_overrides_.end()) ? it->second : 0;
}
GuestAddr ThunkTable::FindHltStubAddr(const std::string& symbol) const noexcept {
    std::shared_lock<std::shared_mutex> lock(mu_);
    auto it = by_symbol_.find(symbol);
    return (it != by_symbol_.end()) ? by_id_[it->second - 1]->stub_addr : 0;
}
ThunkId ThunkTable::FindThunkId(const std::string& symbol) const noexcept {
    std::shared_lock<std::shared_mutex> lock(mu_);
    auto it = by_symbol_.find(symbol);
    return (it != by_symbol_.end()) ? it->second : 0;
}
GuestAddr ThunkTable::FindDataAddr(const std::string& symbol) const noexcept {
    std::shared_lock<std::shared_mutex> lock(mu_);
    auto dit = data_symbols_.find(symbol);
    return (dit != data_symbols_.end()) ? dit->second.data_addr : 0;
}
bool ThunkTable::IsDataSymbol(const std::string& symbol) const noexcept {
    std::shared_lock<std::shared_mutex> lock(mu_);
    return data_symbols_.find(symbol) != data_symbols_.end();
}

std::size_t ThunkTable::RegisteredCount() const noexcept { std::shared_lock lk(mu_); return by_id_.size() + data_symbols_.size(); }
std::size_t ThunkTable::InlineSymbolCount() const noexcept { std::shared_lock lk(mu_); return inline_by_symbol_.size(); }
std::size_t ThunkTable::DataSymbolCount() const noexcept { std::shared_lock lk(mu_); return data_symbols_.size(); }
std::size_t ThunkTable::FunctionStubCount() const noexcept {
    if (const FrozenSnapshot* snap = frozen_.load(std::memory_order_acquire)) return snap->descriptors.size();
    std::shared_lock<std::shared_mutex> lock(mu_);
    return by_id_.size();
}

const ThunkDescriptor* ThunkTable::Lookup(ThunkId id) const noexcept {
    if (const FrozenSnapshot* snap = frozen_.load(std::memory_order_acquire)) {
        return (id == 0 || id > snap->descriptors.size()) ? nullptr : &snap->descriptors[id - 1];
    }
    std::shared_lock<std::shared_mutex> lock(mu_);
    return (id == 0 || id > by_id_.size()) ? nullptr : by_id_[id - 1].get();
}

const ThunkDescriptor* ThunkTable::LookupByStubAddr(GuestAddr va) const noexcept {
    if (const FrozenSnapshot* snap = frozen_.load(std::memory_order_acquire)) {
        if (snap->pool_base != 0 && va >= snap->pool_base && va < snap->pool_base + snap->pool_bytes) {
            const std::uint64_t idx = (va - snap->pool_base) / kStubStride;
            return (idx < snap->descriptors.size()) ? &snap->descriptors[static_cast<std::size_t>(idx)] : nullptr;
        }
        if (snap->inline_pool_base != 0 && va >= snap->inline_pool_base && va < snap->inline_pool_base + snap->inline_pool_bytes) {
            return FindInlineEntry(snap->inline_entries, va);
        }
        return nullptr;
    }
    std::shared_lock<std::shared_mutex> lock(mu_);
    if (pool_base_ != 0 && va >= pool_base_ && va < pool_base_ + pool_bytes_) {
        const std::uint64_t idx = (va - pool_base_) / kStubStride;
        return (idx < by_id_.size()) ? by_id_[static_cast<std::size_t>(idx)].get() : nullptr;
    }
    if (inline_pool_base_ != 0 && va >= inline_pool_base_ && va < inline_pool_base_ + inline_pool_bytes_) {
        return FindInlineEntry(inline_entries_, va);
    }
    return nullptr;
}

const FastThunkSlot* ThunkTable::LookupFastSlot(ThunkId id) const noexcept {
    if (const FrozenSnapshot* snap = frozen_.load(std::memory_order_acquire)) {
        return (id == 0 || id > snap->fast_slots.size()) ? nullptr : &snap->fast_slots[id - 1];
    }
    return nullptr;
}

bool ThunkTable::Dispatch(ThunkId id, GuestCpuState& state) const {
    if (const FrozenSnapshot* snap = frozen_.load(std::memory_order_acquire)) {
        if (id == 0 || id > snap->fast_slots.size()) return false;
        const FastThunkSlot& slot = snap->fast_slots[id - 1];
        if (!slot.fn) return false;
        slot.fn(slot.user, state);
        return !slot.is_trap;
    }
    std::shared_ptr<ThunkDescriptor> desc;
    { std::shared_lock lk(mu_); if (id == 0 || id > by_id_.size()) return false; desc = by_id_[id - 1]; }
    if (!desc) return false;
    if (desc->fast_fn) { desc->fast_fn(desc->fast_user, state); return !desc->is_trap; }
    if (!desc->handler) return false;
    desc->handler(state);
    return !desc->is_trap;
}

bool ThunkTable::ThunkUsesFp(ThunkId id) const noexcept {
    if (const FrozenSnapshot* snap = frozen_.load(std::memory_order_acquire)) {
        return (id == 0 || id > snap->fast_slots.size()) ? true : snap->fast_slots[id - 1].uses_fp;
    }
    std::shared_lock<std::shared_mutex> lock(mu_);
    return (id == 0 || id > by_id_.size()) ? true : by_id_[id - 1]->uses_fp;
}

void ThunkTable::SetCallbackInvoker(IGuestCallbackInvoker* invoker) noexcept { callback_invoker_.store(invoker, std::memory_order_release); }
IGuestCallbackInvoker* ThunkTable::callback_invoker() const noexcept { return callback_invoker_.load(std::memory_order_acquire); }
void ThunkTable::SetThreadSpawner(IGuestThreadSpawner* spawner) noexcept { thread_spawner_.store(spawner, std::memory_order_release); }
IGuestThreadSpawner* ThunkTable::thread_spawner() const noexcept { return thread_spawner_.load(std::memory_order_acquire); }

} // namespace nemc::thunk
