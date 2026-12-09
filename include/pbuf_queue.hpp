#pragma once
#include "common.hpp"

struct pbuf;
namespace ws {
// Own received lwIP packets until Winsock has accepted their bytes. No payload
// copy, aggregate pbuf length or queue quota; only pointer storage grows.
class PbufQueue {
    std::vector<pbuf*> packets_;
    size_t head_ = 0, offset_ = 0;
public:
    PbufQueue() = default;
    ~PbufQueue();
    PbufQueue(const PbufQueue&) = delete;
    PbufQueue& operator=(const PbufQueue&) = delete;
    bool empty() const { return head_ == packets_.size(); }
    // Ownership transfers only on success. A throwing push leaves packet owned
    // by the caller, as required by lwIP's ERR_MEM receive/retry contract.
    void push(pbuf* packet);
    size_t gather(std::span<WSABUF> buffers, size_t max_bytes) const;
    void consume(size_t bytes);
    // Reclaim consumed pointer slots after a burst without copying payloads.
    void compact() noexcept;
};
}
