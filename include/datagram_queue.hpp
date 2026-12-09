#pragma once
#include "common.hpp"
#include "storage.hpp"
#include <deque>

namespace ws {
// MSVC deque retains popped blocks. Bound historical spare storage, not queued
// datagrams: live data still has no count/byte quota.
class DatagramQueue {
    std::deque<Bytes> packets_;
    size_t peak_ = 0;
public:
    bool empty() const { return packets_.empty(); }
    size_t size() const { return packets_.size(); }
    Bytes& front() { return packets_.front(); }
    void push_back(Bytes packet) {
        packets_.push_back(std::move(packet));
        peak_ = std::max(peak_, packets_.size());
    }
    void pop_front() {
        packets_.pop_front();
        if (packets_.empty()) compact();
    }
    // Also called by maintenance when a large queue subsides but never empties.
    void compact() noexcept {
        if (!excess_storage(peak_, packets_.size())) return;
        try {
            packets_.shrink_to_fit();
            peak_ = packets_.size();
        } catch (const std::bad_alloc&) { /* Retry on a later maintenance pass. */ }
    }
};
}
