#pragma once
#include <algorithm>
#include <memory>
#include <new>
#include <type_traits>
#include <vector>

namespace ws {
// Reclamation thresholds, never limits on live elements. Keep small metadata
// caches; reclaim a large historical peak only after a fourfold load reduction.
inline bool excess_storage(size_t capacity, size_t live) noexcept {
    return capacity > 64 && live <= capacity / 4;
}
template<class T>
void compact_vector(std::vector<T>& values, size_t live_hint = 0) noexcept {
    static_assert(std::is_nothrow_move_constructible_v<T>);
    const auto live = std::max(values.size(), live_hint);
    if (!excess_storage(values.capacity(), live)) return;
    try {
        // MSVC's default vector ctor is noexcept even though Debug allocates
        // an iterator proxy. The zero-count ctor lets that failure be caught.
        std::vector<T> replacement(size_t{0});
        // The test above makes multiplication safe and leaves regrowth room.
        replacement.reserve(live * 2);
        for (auto& value : values) replacement.push_back(std::move(value));
        values.swap(replacement);
    } catch (const std::bad_alloc&) { /* Optional housekeeping must not lose data. */ }
}
template<class Table>
void compact_hash(Table& values) noexcept {
    if (!excess_storage(values.bucket_count(), values.size())) return;
    try {
        // MSVC rehash() never shrinks. Reserve a fresh table before transferring
        // nodes; these tables use std::allocator and nonthrowing hash/equality.
        // merge() then needs no allocations and preserves element addresses.
        Table replacement(0, values.hash_function(), values.key_eq(), values.get_allocator());
        replacement.max_load_factor(values.max_load_factor());
        replacement.reserve(values.size() * 2);
        replacement.merge(values);
        values.swap(replacement);
    } catch (const std::bad_alloc&) { /* Keep the original table on allocation failure. */ }
}
}
