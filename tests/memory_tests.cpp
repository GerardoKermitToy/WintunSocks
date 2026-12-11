// Memory regressions use public APIs and ordinary C++ allocation accounting.
// No adapters, route changes, real DNS queries or transmitted network packets.
#include "common.hpp"
#include "network.hpp"
#include "datagram_queue.hpp"
#include "pbuf_queue.hpp"
#include "protocol.hpp"
#include "resolver.hpp"
#include "socket_notifications.hpp"
#include "storage.hpp"
#include <bcrypt.h>
#include <algorithm>
#include <atomic>
#include <charconv>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <crtdbg.h>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <unordered_map>
// IP Helper protocol IDs and lwIP statistics use unrelated macro names.
// The Windows declarations are parsed; keep those IDs out of lwIP (as in bridge.cpp).
#undef IP_STATS
#undef ICMP_STATS
#undef UDP_STATS
#undef TCP_STATS
#undef IP6_STATS
extern "C" {
#include "lwip/init.h"
#include "lwip/pbuf.h"
}

namespace allocations {
struct alignas(std::max_align_t) Header { size_t size; bool tracked; };
std::atomic<size_t> bytes = 0;
thread_local bool enabled = false;
thread_local size_t fail_after = SIZE_MAX, fail_min_size = 0;
void* allocate(size_t size) {
    if (size >= fail_min_size && fail_after != SIZE_MAX) {
        if (!fail_after) { fail_after = SIZE_MAX; throw std::bad_alloc(); }
        --fail_after;
    }
    if (size > SIZE_MAX - sizeof(Header)) throw std::bad_alloc();
    auto* header = static_cast<Header*>(std::malloc(sizeof(Header) + (size ? size : 1)));
    if (!header) throw std::bad_alloc();
    header->size = size; header->tracked = enabled;
    if (header->tracked) bytes += size;
    return header + 1;
}
void release(void* memory) noexcept {
    if (!memory) return;
    auto* header = static_cast<Header*>(memory) - 1;
    if (header->tracked) bytes -= header->size;
    std::free(header);
}
struct Track {
    bool previous = enabled;
    size_t baseline = bytes.load();
    Track() { enabled = true; }
    ~Track() { enabled = previous; }
    size_t live() const { return bytes.load() - baseline; }
};
struct Fail {
    size_t previous = fail_after, previous_min = fail_min_size;
    explicit Fail(size_t after, size_t min_size = 0) { fail_after = after; fail_min_size = min_size; }
    ~Fail() { fail_after = previous; fail_min_size = previous_min; }
};
}
void* operator new(size_t size) { return allocations::allocate(size); }
void* operator new[](size_t size) { return allocations::allocate(size); }
void operator delete(void* memory) noexcept { allocations::release(memory); }
void operator delete[](void* memory) noexcept { allocations::release(memory); }
void operator delete(void* memory, size_t) noexcept { allocations::release(memory); }
void operator delete[](void* memory, size_t) noexcept { allocations::release(memory); }

namespace {
bool inject_message_failure = false;
HLOCAL message_allocation = nullptr;
unsigned message_frees = 0;
DWORD audit_format_message(DWORD flags, LPCVOID source, DWORD message, DWORD language,
        LPSTR buffer, DWORD size, va_list* arguments) {
    const auto result = ::FormatMessageA(flags, source, message, language, buffer, size, arguments);
    if (inject_message_failure && result > 15) {
        message_allocation = *reinterpret_cast<HLOCAL*>(buffer);
        if (message_allocation) allocations::fail_after = 0;
    }
    return result;
}
HLOCAL audit_local_free(HLOCAL memory) {
    if (memory == message_allocation && memory) { ++message_frees; message_allocation = nullptr; }
    return ::LocalFree(memory);
}
}
// Compile the real implementation with native-call observation, not a copied
// error_text algorithm. proxy_support's common.obj is not needed by this binary.
#define FormatMessageA audit_format_message
#define LocalFree audit_local_free
#include "../src/common.cpp"
#undef FormatMessageA
#undef LocalFree

namespace {
unsigned checks = 0;
void check(bool value, const char* message) {
    ++checks;
    if (!value) throw std::runtime_error(message);
}
void test_vectors() {
    allocations::Track tracking;
    std::vector<std::unique_ptr<unsigned>> values;
    for (unsigned i = 0; i < 4096; ++i) values.push_back(std::make_unique<unsigned>(i));
    auto* first = values.front().get();
    values.resize(1);
    ws::compact_vector(values);
    check(values.capacity() <= 2 && values.front().get() == first && *first == 0,
        "TCP-style pointer table shrinks without moving its live flow");
    check(tracking.live() < 4096, "one live flow does not retain a historical vector peak");
    for (unsigned i = 0; i < 4096; ++i) values.push_back(std::make_unique<unsigned>(i));
    check(values.size() == 4097, "compaction imposes no live-element quota");
    values.clear(); ws::compact_vector(values);
    check(values.capacity() == 0, "large empty vector releases its array");

    unsigned sentinel = 7;
    std::vector<unsigned*> slots(4096);
    slots.resize(10); slots[7] = &sentinel;
    ws::compact_vector(slots);
    check(slots.size() == 10 && slots[7] == &sentinel && !slots[6] && slots.capacity() <= 20,
        "work-vector compaction preserves null slots and recorded indices");
    std::vector<void*> small; small.reserve(64);
    ws::compact_vector(small);
    check(small.capacity() == 64, "small metadata cache is reused instead of reallocated on each packet");
    std::vector<void*> working; working.reserve(4096);
    ws::compact_vector(working, 2048);
    check(working.capacity() == 4096, "live socket hint preserves capacity for a busy next batch");
    ws::compact_vector(working, 1);
    check(working.capacity() <= 2, "small remaining socket population releases oversized work arrays");

    for (size_t failure = 0; failure < 4; ++failure) {
        values.reserve(4096); values.push_back(std::make_unique<unsigned>(42));
        auto* owned = values.front().get();
        { allocations::Fail fail(failure); ws::compact_vector(values); }
        check(values.size() == 1 && values.front().get() == owned && *owned == 42,
            "vector compaction allocation failure preserves ownership and contents");
        values.clear();
    }
}
void test_hash_tables() {
    allocations::Track tracking;
    std::unordered_map<unsigned, std::unique_ptr<unsigned>> values;
    values.reserve(4096);
    for (unsigned i = 0; i < 4096; ++i) values.emplace(i, std::make_unique<unsigned>(i));
    auto* node = &*values.find(7);
    auto* object = node->second.get();
    std::erase_if(values, [](const auto& entry) { return entry.first != 7; });
    ws::compact_hash(values);
    check(values.size() == 1 && values.bucket_count() <= 64 && &*values.find(7) == node && node->second.get() == object,
        "UDP-style hash compaction preserves live nodes and flow addresses");
    check(tracking.live() < 4096, "one live hash entry does not retain peak buckets");
    values.max_load_factor(0.5f);
    for (unsigned i = 100; i < 131; ++i) values.emplace(i, std::make_unique<unsigned>(i));
    for (size_t failure = 0; failure < 8; ++failure) {
        values.reserve(4096);
        // MSVC Debug's internal hash-vector ctor is noexcept but allocates an
        // iterator proxy. That STL allocation cannot propagate bad_alloc. In
        // Debug target the initial/grown bucket arrays instead (>=128 bytes);
        // Release tests every allocation, including the list sentinel.
        constexpr size_t min_fault_size = _ITERATOR_DEBUG_LEVEL ? 128 : 0;
        { allocations::Fail fail(failure, min_fault_size); ws::compact_hash(values); }
        bool intact = values.size() == 32 && &*values.find(7) == node && *object == 7;
        for (unsigned i = 100; i < 131; ++i) {
            const auto it = values.find(i);
            intact = intact && it != values.end() && *it->second == i;
        }
        check(intact && values.max_load_factor() == 0.5f,
            "hash compaction allocation failure preserves every node, data and load policy");
    }
    values.clear(); ws::compact_hash(values);
    check(values.bucket_count() <= 64, "empty hash table releases historical bucket storage");
}
void test_datagrams() {
    constexpr unsigned count = 4096;
    allocations::Track tracking;
    ws::DatagramQueue packets;
    for (unsigned i = 0; i < count; ++i) packets.push_back(ws::Bytes(64, static_cast<uint8_t>(i)));
    for (unsigned i = 0; i < count; ++i) {
        check(packets.front().front() == static_cast<uint8_t>(i), "queued UDP payload order survives draining");
        packets.pop_front();
    }
    check(packets.empty() && tracking.live() < 4096, "empty UDP queue releases large MSVC deque blocks and map");
    std::printf("UDP queue after drain: %zu tracked bytes\n", tracking.live());
    for (unsigned i = 0; i < count; ++i) packets.push_back(ws::Bytes(64, static_cast<uint8_t>(i)));
    for (unsigned i = 0; i < count - 8; ++i) packets.pop_front();
    { allocations::Fail fail(0); packets.compact(); }
    check(packets.size() == 8 && packets.front().front() == static_cast<uint8_t>(count - 8),
        "deque shrink allocation failure leaves queued datagrams intact");
    packets.compact();
    check(tracking.live() < 4096, "nonempty UDP queue also releases a former large burst");
    for (unsigned i = count - 8; i < count; ++i) {
        check(packets.front().front() == static_cast<uint8_t>(i), "partial UDP compaction preserves payload order");
        packets.pop_front();
    }
}
void test_pbuf_storage() {
    constexpr unsigned count = 4096;
    allocations::Track tracking;
    ws::PbufQueue packets;
    const auto push = [&] {
        auto* packet = pbuf_alloc(PBUF_RAW, 1, PBUF_RAM);
        check(packet != nullptr, "allocate one-byte packet for wrapper storage test");
        *static_cast<uint8_t*>(packet->payload) = 42;
        try { packets.push(packet); } catch (...) { pbuf_free(packet); throw; }
    };
    for (unsigned i = 0; i < count; ++i) push();
    packets.consume(count);
    check(packets.empty() && tracking.live() < 4096, "drained TCP queue releases its large pointer array");
    std::printf("TCP queue after drain: %zu tracked bytes\n", tracking.live());
    for (unsigned i = 0; i < count; ++i) push();
    packets.consume(count - 1); packets.compact();
    std::array<WSABUF, 1> buffers{};
    check(packets.gather(buffers, 1) == 1 && buffers[0].len == 1 && *buffers[0].buf == 42,
        "TCP metadata compaction preserves the last owned payload");
    check(tracking.live() < 4096, "one live TCP packet does not retain consumed pointer slots");
    packets.consume(1);
}
struct FakeDns {
    struct Operation {
        PADDRINFOEXW* output;
        OVERLAPPED* native;
        LPLOOKUPSERVICE_COMPLETION_ROUTINE callback;
        bool finished = false;
    };
    static inline FakeDns* active = nullptr;
    std::vector<Operation> operations;
    unsigned releases = 0, cancels = 0;
    explicit FakeDns(size_t count) { operations.reserve(count); active = this; }
    ~FakeDns() { active = nullptr; }
    static INT WSAAPI start(PCWSTR, PCWSTR, DWORD, LPGUID, const ADDRINFOEXW*, PADDRINFOEXW* output,
            timeval*, OVERLAPPED* native, LPLOOKUPSERVICE_COMPLETION_ROUTINE callback, LPHANDLE handle) {
        active->operations.push_back({output, native, callback});
        *handle = active;
        return WSA_IO_PENDING;
    }
    static INT WSAAPI cancel(LPHANDLE) { ++active->cancels; return ERROR_SUCCESS; }
    static void WSAAPI release(PADDRINFOEXW result) {
        ++active->releases;
        delete reinterpret_cast<sockaddr_in*>(result->ai_addr);
        delete result;
    }
    void finish(size_t index, DWORD error = ERROR_SUCCESS) {
        auto& operation = operations[index];
        operation.finished = true;
        if (!error) {
            auto address = std::make_unique<sockaddr_in>();
            address->sin_family = AF_INET; address->sin_addr.s_addr = htonl(0x7f000001);
            auto result = std::make_unique<ADDRINFOEXW>();
            result->ai_family = AF_INET; result->ai_addrlen = sizeof(sockaddr_in);
            result->ai_addr = reinterpret_cast<sockaddr*>(address.release());
            *operation.output = result.release();
        }
        operation.callback(error, 0, operation.native);
    }
    struct CompleteOnExit {
        FakeDns& fake;
        ~CompleteOnExit() {
            for (size_t i = 0; i < fake.operations.size(); ++i)
                if (!fake.operations[i].finished) fake.finish(i, WSA_OPERATION_ABORTED);
        }
    };
};
void test_resolver_storage() {
    constexpr unsigned count = 512;
    FakeDns fake(count + 1);
    std::vector<std::unique_ptr<ws::Resolver::Request>> requests;
    requests.reserve(count);
    allocations::Track tracking;
    ws::Resolver resolver({FakeDns::start, FakeDns::cancel, FakeDns::release});
    FakeDns::CompleteOnExit finish{fake};
    for (unsigned i = 0; i < count; ++i)
        requests.push_back(resolver.start("relay.invalid", 53, ws::now_ms() + 60000));
    auto pending = resolver.start("relay.invalid", 5353, ws::now_ms() + 60000);
    for (unsigned i = 0; i < count; ++i) {
        fake.finish(i);
        check(requests[i]->poll().has_value(), "fake DNS completes without network traffic");
    }
    requests.clear();
    { allocations::Fail fail(0); resolver.collect(); }
    resolver.collect(); // no new start() to trigger weak-reference cleanup
    check(fake.releases == count && !pending->poll(), "collection frees completed queries but keeps pending native storage");
    check(tracking.live() < 4096, "one pending DNS query does not retain expired make_shared allocations or the registry peak");
    std::printf("DNS registry with one pending query: %zu tracked bytes\n", tracking.live());
    pending.reset(); resolver.collect();
    check(fake.cancels == 1 && !fake.operations.back().finished, "collection does not free storage for an asynchronous cancellation");
    fake.finish(count);
    resolver.collect();
    check(fake.releases == count + 1 && tracking.live() < 1024, "late DNS completion releases detached query and combined allocation");
}
struct Event {
    HANDLE value = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    Event() { if (!value) ws::fail("CreateEvent(memory test)"); }
    ~Event() { CloseHandle(value); }
};
ws::Socket datagram_socket() {
    ws::Socket result(::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
    if (!result) ws::socket_fail("socket(memory test)");
    result.nonblocking(); return result;
}
void test_notification_storage() {
    constexpr unsigned count = 512;
    using Registration = ws::SocketNotifications::Registration;
    std::vector<std::unique_ptr<Registration>> temporary;
    std::vector<SOCKET> retired;
    temporary.reserve(count); retired.reserve(count);
    Event input, stop;
    allocations::Track tracking;
    ws::SocketNotifications notifications(input.value, stop.value);
    Registration anchor(notifications, datagram_socket());
    unsigned calls = 0;
    const auto ready = +[](void* context) { ++*static_cast<unsigned*>(context); };
    anchor.on_ready(ready, &calls); anchor.watch(POLLWRNORM);
    const auto idle_deadline = ws::now_ms() + 60000;
    anchor.deadline(idle_deadline);
    {
        allocations::Fail fail(0);
        anchor.deadline(idle_deadline + 60000);
    }
    check(notifications.wait_timeout() > 110000, "activity reschedules a timer without allocating another tree node");
    for (unsigned i = 0; i < count; ++i) {
        auto socket = std::make_unique<Registration>(notifications, datagram_socket());
        socket->on_ready(ready, &calls); socket->watch(POLLWRNORM); socket->activate();
        socket->deadline(idle_deadline + i);
        retired.push_back(socket->get()); temporary.push_back(std::move(socket));
    }
    notifications.wait(0); notifications.dispatch();
    temporary.clear();
    const auto deadline = ws::now_ms() + 5000;
    bool removed = false;
    do {
        notifications.wait(10); notifications.dispatch(); notifications.maintenance();
        removed = true;
        for (const auto socket : retired) {
            int type = 0, length = sizeof(type);
            if (!getsockopt(socket, SOL_SOCKET, SO_TYPE, reinterpret_cast<char*>(&type), &length)) { removed = false; break; }
        }
    } while (!removed && ws::now_ms() < deadline);
    check(removed, "all retired sockets close only after REMOVE completions");
    check(tracking.live() < 8192, "one remaining socket does not retain empty IOCP work-array peaks");
    std::printf("IOCP with one remaining socket: %zu tracked bytes\n", tracking.live());
    const auto before = calls;
    anchor.activate(); anchor.watch(POLLWRNORM);
    notifications.maintenance(); notifications.dispatch(); notifications.wait(0);
    notifications.dispatch();
    check(calls > before, "ready and dirty indices remain usable across compaction");

    // Cancel a large unregistered batch with a live callback at the final index.
    for (unsigned i = 0; i < count; ++i) {
        auto socket = std::make_unique<Registration>(notifications, datagram_socket());
        socket->on_ready(ready, &calls); socket->activate(); socket->watch(POLLWRNORM);
        temporary.push_back(std::move(socket));
    }
    anchor.activate(); anchor.watch(0); temporary.clear();
    const auto sparse_before = calls;
    notifications.maintenance(); notifications.dispatch(); notifications.wait(0);
    check(calls == sparse_before + 1, "maintenance preserves sparse ready/dirty slots until they are consumed");
    notifications.maintenance();
    check(tracking.live() < 8192, "cancelled null slots release capacity after the next batch");
}
ws::Bytes fragment(unsigned id, bool first = false) {
    ws::Bytes packet(56);
    packet[0] = 0x60; packet[6] = 44; ws::write_be16(packet.data() + 4, 16);
    packet[40] = 17; ws::write_be16(packet.data() + 42, first ? 1 : 8);
    packet[44] = static_cast<uint8_t>(id >> 24); packet[45] = static_cast<uint8_t>(id >> 16);
    packet[46] = static_cast<uint8_t>(id >> 8); packet[47] = static_cast<uint8_t>(id);
    return packet;
}
void test_fragment_storage() {
    constexpr unsigned count = 1024;
    allocations::Track tracking;
    ws::Ipv6PacketFilter filter;
    for (unsigned i = 0; i < count; ++i) check(filter.inspect(fragment(i), 0).buffered, "buffer fragment for expiration burst");
    check(filter.inspect(fragment(count), 10000).buffered, "keep one younger fragment identity");
    check(filter.expire(15000) == count, "old fragment payloads expire while one identity remains");
    check(tracking.live() < 4096, "one live fragment identity does not retain the old bucket peak");
    std::printf("IPv6 admission with one remaining identity: %zu tracked bytes\n", tracking.live());
    auto accepted = filter.inspect(fragment(count, true), 15001);
    check(accepted.accepted && accepted.pending.size() == 1 && accepted.pending.front() == fragment(count),
        "hash compaction preserves the remaining identity and its original pending packet");
}
struct RouteMemoryApi {
    static inline RouteMemoryApi* active = nullptr;
    MIB_IPFORWARD_ROW2 old{}, owned{};
    bool has_owned = false, fail_remove = false;
    unsigned creates = 0, sets = 0;
    RouteMemoryApi() {
        active = this;
        InitializeIpForwardEntry(&old);
        old.InterfaceLuid.Value = 7; old.InterfaceIndex = 7;
        old.DestinationPrefix.Prefix.si_family = AF_INET; old.NextHop.si_family = AF_INET;
        old.Metric = 0; old.Protocol = MIB_IPPROTO_NETMGMT;
    }
    ~RouteMemoryApi() { active = nullptr; }
    // Fixed native storage: injected C++ allocation failures affect only the
    // real journal/diagnostics, never a fake API's own bookkeeping.
    static NETIO_STATUS WINAPI create(const MIB_IPFORWARD_ROW2* row) {
        ++active->creates; active->owned = *row; active->has_owned = true; return NO_ERROR;
    }
    static NETIO_STATUS WINAPI get(MIB_IPFORWARD_ROW2* row) {
        if (!row->DestinationPrefix.PrefixLength) { *row = active->old; return NO_ERROR; }
        if (!active->has_owned) return ERROR_NOT_FOUND;
        *row = active->owned; return NO_ERROR;
    }
    static NETIO_STATUS WINAPI set(const MIB_IPFORWARD_ROW2* row) { ++active->sets; active->old = *row; return NO_ERROR; }
    static NETIO_STATUS WINAPI remove(const MIB_IPFORWARD_ROW2*) {
        if (active->fail_remove) return ERROR_ACCESS_DENIED;
        active->has_owned = false; return NO_ERROR;
    }
    ws::RouteApi api() const { return {create, get, set, remove}; }
};
void test_route_storage() {
    allocations::Track tracking;
    for (const bool metric : {false, true}) {
        RouteMemoryApi fake;
        {
            ws::RouteChanges changes(fake.api());
            auto host = fake.old; host.DestinationPrefix.PrefixLength = 32;
            bool failed = false;
            try {
                allocations::Fail failure(0);
                if (metric) changes.set_metric(fake.old, 2);
                else changes.add(host);
            } catch (const std::bad_alloc&) { failed = true; }
            check(failed && fake.creates == 0 && fake.sets == 0, "journal allocation failure occurs before any native route mutation");
        }
    }
    for (const bool metric_first : {false, true}) {
        RouteMemoryApi fake;
        {
            ws::RouteChanges changes(fake.api());
            auto host = fake.old; host.DestinationPrefix.PrefixLength = 32;
            if (metric_first) changes.set_metric(fake.old, 2);
            else changes.add(host);
            bool failed = false;
            try {
                allocations::Fail failure(0);
                if (metric_first) changes.add(host);
                else changes.set_metric(fake.old, 2);
            } catch (const std::bad_alloc&) { failed = true; }
            check(failed, "growing a partially populated route journal can fail without losing prior ownership");
        }
        check(!fake.has_owned && fake.old.Metric == 0, "rollback after journal growth failure restores prior native state");
    }
    {
        RouteMemoryApi fake;
        auto changes = std::make_unique<ws::RouteChanges>(fake.api());
        auto host = fake.old; host.DestinationPrefix.PrefixLength = 32;
        changes->set_metric(fake.old, 2); changes->add(host);
        fake.fail_remove = true;
        {
            allocations::Fail failure(0);
            changes.reset(); // Throw while formatting a cleanup error, then continue rollback.
        }
        check(fake.old.Metric == 0 && fake.sets == 2, "allocation failure in cleanup diagnostics cannot skip restoration of an earlier default metric");
    }
    check(tracking.live() == 0, "route journal storage is reclaimed after both success and allocation failures");
}
void test_error_text_cleanup() {
    check(ws::error_text(ERROR_ACCESS_DENIED).find("(5)") != std::string::npos, "error formatting still includes the native error code");
    message_frees = 0; inject_message_failure = true;
    bool failed = false;
    try { (void)ws::error_text(ERROR_ACCESS_DENIED); }
    catch (const std::bad_alloc&) { failed = true; }
    inject_message_failure = false; allocations::fail_after = SIZE_MAX;
    const auto leaked = std::exchange(message_allocation, nullptr);
    if (leaked) ::LocalFree(leaked); // clean up even when running against the regression
    check(failed && message_frees == 1 && !leaked, "bad_alloc while copying FormatMessage output frees the native buffer exactly once");
}
}
int main() {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    std::set_terminate([] {
        std::fputs("FAIL: unexpected termination during allocation-failure testing\n", stderr);
        std::_Exit(3);
    });
#ifdef _DEBUG
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
#endif
    try {
        ws::Winsock winsock; lwip_init();
        const std::array<void (*)(), 9> tests{test_vectors, test_hash_tables, test_datagrams, test_pbuf_storage,
            test_resolver_storage, test_notification_storage, test_fragment_storage, test_route_storage, test_error_text_cleanup};
        unsigned group = 0;
        for (const auto test : tests) {
            std::printf("Memory group %u\n", ++group);
            test();
            check(allocations::bytes.load() == 0, "tracked C++ storage is freed after its owner is destroyed");
        }
        std::printf("PASS: %u memory checks\n", checks);
        return 0;
    } catch (const std::exception& error) {
        std::fprintf(stderr, "FAIL after %u memory checks: %s\n", checks, error.what());
        return 1;
    }
}
