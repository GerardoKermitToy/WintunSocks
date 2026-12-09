#include "pbuf_queue.hpp"
#include "storage.hpp"
extern "C" {
#include "lwip/pbuf.h"
}
#include <algorithm>
#include <cassert>

namespace ws {
PbufQueue::~PbufQueue() {
    for (size_t i = head_; i < packets_.size(); ++i) pbuf_free(packets_[i]);
}
void PbufQueue::push(pbuf* packet) {
    assert(packet);
    if (!packet->tot_len) { pbuf_free(packet); return; }
    // Compact only pointer metadata, and amortize even that across removals.
    if (head_ && head_ >= packets_.size() / 2) {
        packets_.erase(packets_.begin(), packets_.begin() + static_cast<ptrdiff_t>(head_));
        head_ = 0;
    }
    packets_.push_back(packet);
}
size_t PbufQueue::gather(std::span<WSABUF> buffers, size_t max_bytes) const {
    size_t count = 0, skip = offset_;
    for (size_t i = head_; i < packets_.size(); ++i) {
        for (const auto* p = packets_[i]; p; p = p->next) {
            const auto length = std::min<size_t>(p->len - skip, max_bytes);
            if (length) {
                if (count == buffers.size()) return count;
                buffers[count++] = {static_cast<ULONG>(length), static_cast<char*>(p->payload) + skip};
                max_bytes -= length;
            }
            skip = 0;
            if (!max_bytes) return count;
        }
    }
    return count;
}
void PbufQueue::consume(size_t bytes) {
    while (!empty()) {
        auto*& packet = packets_[head_];
        const size_t available = packet->len - offset_;
        if (bytes < available) { offset_ += bytes; return; }
        bytes -= available; offset_ = 0;
        auto* next = packet->next;
        // Keep our own reference to the suffix before freeing its predecessor.
        // This also works if another owner holds a reference to either pbuf.
        if (next) pbuf_ref(next);
        pbuf_free(packet); packet = next;
        if (!packet) ++head_;
        if (!bytes && (empty() || packets_[head_]->len)) break;
    }
    assert(!bytes);
    if (empty()) { packets_.clear(); head_ = 0; compact_vector(packets_); }
}
void PbufQueue::compact() noexcept {
    if (head_ && head_ >= packets_.size() / 2) {
        packets_.erase(packets_.begin(), packets_.begin() + static_cast<ptrdiff_t>(head_));
        head_ = 0;
    }
    compact_vector(packets_);
}
}
