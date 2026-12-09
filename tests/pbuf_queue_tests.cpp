#include "pbuf_queue.hpp"
extern "C" {
#include "lwip/pbuf.h"
}
#include <algorithm>
#include <array>
#include <cstring>
#include <functional>

namespace {
using Check = std::function<void(bool, const char*)>;
pbuf* packet(std::span<const uint8_t> bytes) {
    auto* p = pbuf_alloc(PBUF_RAW, static_cast<u16_t>(bytes.size()), PBUF_RAM);
    if (!p) throw std::bad_alloc();
    pbuf_take(p, bytes.data(), static_cast<u16_t>(bytes.size()));
    return p;
}
ws::Bytes gathered(const ws::PbufQueue& queue, size_t slots, size_t bytes) {
    std::array<WSABUF, 16> buffers{};
    const auto count = queue.gather(std::span(buffers).first(slots), bytes);
    ws::Bytes result;
    for (size_t i = 0; i < count; ++i) {
        const auto* data = reinterpret_cast<const uint8_t*>(buffers[i].buf);
        result.insert(result.end(), data, data + buffers[i].len);
    }
    return result;
}
}
void test_pbuf_queue(const Check& check) {
    {
        ws::PbufQueue queue;
        check(queue.empty() && gathered(queue, 16, 16384).empty(), "empty pbuf queue has no send buffers");
        queue.consume(0);
        queue.push(packet({}));
        check(queue.empty(), "zero-length receive packet does not create a zero-byte WSASend");
        const ws::Bytes first{1, 2, 3}, second{4, 5, 6, 7}, third{8, 9};
        auto* p = packet(first);
        auto* tail = packet(second);
        pbuf_cat(p, tail);
        pbuf_ref(p); pbuf_ref(tail);
        queue.push(p); queue.push(packet(third));
        check(gathered(queue, 16, 16384) == ws::Bytes({1, 2, 3, 4, 5, 6, 7, 8, 9}), "scatter/gather preserves pbuf-chain and packet order");
        check(gathered(queue, 1, 16384) == first, "send batch stops at scatter/gather descriptor count, not a queue limit");
        check(gathered(queue, 16, 5) == ws::Bytes({1, 2, 3, 4, 5}), "send batch stops inside a pbuf at byte boundary");
        check(gathered(queue, 0, 10).empty() && gathered(queue, 16, 0).empty(), "zero-byte and zero-descriptor batches are empty");
        queue.consume(2);
        check(gathered(queue, 16, 16384) == ws::Bytes({3, 4, 5, 6, 7, 8, 9}), "partial send retains original payload suffix");
        queue.consume(3);
        check(p->ref == 1 && tail->ref == 3, "consuming a predecessor preserves externally referenced pbuf chain");
        check(gathered(queue, 16, 16384) == ws::Bytes({6, 7, 8, 9}), "partial send crosses pbuf boundary without copying");
        pbuf_free(p);
        queue.consume(2);
        check(tail->ref == 1, "fully consumed suffix releases queue reference promptly");
        pbuf_free(tail);
        queue.consume(2);
        check(queue.empty(), "all acknowledged bytes release the whole queue");
        queue.push(packet(first));
        check(gathered(queue, 16, 16384) == first, "drained queue can be reused");
    }
    {
        ws::PbufQueue queue;
        auto* p = packet(ws::Bytes{1}); pbuf_ref(p);
        {
            ws::PbufQueue discarded;
            discarded.push(p);
        }
        check(p->ref == 1, "flow destruction releases unsent receive packet ownership");
        pbuf_free(p);
        ws::Bytes expected;
        for (unsigned round = 0; round < 2000; ++round) {
            ws::Bytes bytes(79 + round % 127, static_cast<uint8_t>(round));
            expected.insert(expected.end(), bytes.begin(), bytes.end());
            queue.push(packet(bytes));
            if (round % 3 == 0) {
                const auto sent = gathered(queue, 3, 151);
                check(std::equal(sent.begin(), sent.end(), expected.begin()), "metadata compaction preserves outstanding byte order");
                queue.consume(sent.size());
                expected.erase(expected.begin(), expected.begin() + static_cast<ptrdiff_t>(sent.size()));
            }
        }
        check(expected.size() > 65535, "queue aggregate grows beyond pbuf 16-bit wire length without truncation");
        while (!queue.empty()) {
            const auto sent = gathered(queue, 16, 16384);
            check(!sent.empty() && std::equal(sent.begin(), sent.end(), expected.begin()), "large queue drains in ordered API-sized batches");
            queue.consume(sent.size());
            expected.erase(expected.begin(), expected.begin() + static_cast<ptrdiff_t>(sent.size()));
        }
        check(expected.empty(), "unbounded pbuf queue drains without lost or duplicated bytes");
    }
}
