// Production TCP bridge regression: memory-only adapter and loopback-only
// SOCKS5 CONNECT fixture. No FIN/half-close scenarios or PCB ownership checks.
#include "socks.hpp"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <deque>
#include <map>

namespace ws {
struct MemoryAdapter {
    static constexpr uint8_t ipv4_prefix_length = 32;
    uint32_t address = parse_ipv4("192.0.2.10");
    bool ipv6 = true;
    Ipv6Address address6 = parse_ipv6("fd12:3456::1");
    HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::deque<Bytes> input;
    Bytes current, allocation;
    std::vector<Bytes> emitted;
    MemoryAdapter() { if (!event) fail("CreateEvent(memory adapter)"); }
    ~MemoryAdapter() { CloseHandle(event); }
    HANDLE read_event() const { return event; }
    std::span<const uint8_t> receive() {
        if (input.empty()) return {};
        current = std::move(input.front()); input.pop_front(); return current;
    }
    void release(std::span<const uint8_t>) { current.clear(); }
    std::span<uint8_t> allocate_send(size_t size) { allocation.resize(size); return allocation; }
    void commit_send(std::span<uint8_t> bytes) { emitted.emplace_back(bytes.begin(), bytes.end()); }
    bool send(std::span<const uint8_t> bytes) { emitted.emplace_back(bytes.begin(), bytes.end()); return true; }
};
uint64_t tcp_test_clock = 1000;
uint64_t tcp_test_now_ms() { return tcp_test_clock; }
}
// As in udp_bridge_tests.cpp, compile the actual bridge with only its adapter
// substituted. Freeze/advance only bridge time; Winsock, SOCKS and lwIP keep
// their real clocks, so the idle deadline needs no five-minute wall-clock wait.
#define Adapter MemoryAdapter
#define now_ms tcp_test_now_ms
#include "../src/bridge.cpp"
#undef now_ms
#undef Adapter

namespace {
unsigned checks = 0;
void check(bool value, const char* message) { ++checks; if (!value) throw std::runtime_error(message); }
struct Event {
    HANDLE value = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    Event() { if (!value) ws::fail("CreateEvent(TCP test)"); }
    ~Event() { CloseHandle(value); }
};
ws::Endpoint destination(bool ipv6) {
    return ipv6 ? ws::Endpoint::v6(ws::parse_ipv6("2001:db8::25"), 443) : ws::Endpoint{ws::parse_ipv4("198.51.100.25"), 443};
}
uint32_t read32(const uint8_t* bytes) { uint32_t value; memcpy(&value, bytes, 4); return ntohl(value); }
void write32(uint8_t* bytes, uint32_t value) { value = htonl(value); memcpy(bytes, &value, 4); }
struct LoopbackProxy {
    ws::Socket listener, peer;
    ws::Endpoint endpoint, target;
    ws::Bytes input, output;
    size_t sent = 0;
    unsigned stage = 0;
    bool closed = false;
    LoopbackProxy(bool transport6, bool target6)
        : listener(::socket(transport6 ? AF_INET6 : AF_INET, SOCK_STREAM, IPPROTO_TCP)),
          endpoint(transport6 ? ws::Endpoint::v6(ws::parse_ipv6("::1")) : ws::Endpoint{ws::parse_ipv4("127.0.0.1"), 0}),
          target(destination(target6)) {
        if (!listener) ws::socket_fail("socket(TCP fixture)");
        sockaddr_storage address{};
        int size = transport6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
        if (transport6) {
            const DWORD one = 1;
            check(!setsockopt(listener.get(), IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&one), sizeof(one)),
                "fixture listener is IPv6-only");
            *reinterpret_cast<sockaddr_in6*>(&address) = endpoint.sockaddr6();
        } else *reinterpret_cast<sockaddr_in*>(&address) = endpoint.sockaddr();
        check(!bind(listener.get(), reinterpret_cast<const sockaddr*>(&address), size), "bind loopback fixture");
        check(!listen(listener.get(), 1), "listen on loopback fixture");
        check(!getsockname(listener.get(), reinterpret_cast<sockaddr*>(&address), &size), "get fixture port");
        endpoint.port = ntohs(transport6 ? reinterpret_cast<sockaddr_in6*>(&address)->sin6_port : reinterpret_cast<sockaddr_in*>(&address)->sin_port);
        listener.nonblocking();
    }
    void queue(const ws::Bytes& bytes) { output.insert(output.end(), bytes.begin(), bytes.end()); }
    void consume(size_t size) { input.erase(input.begin(), input.begin() + static_cast<ptrdiff_t>(size)); }
    void pump() {
        if (closed) return;
        if (!peer) {
            peer = ws::Socket(::accept(listener.get(), nullptr, nullptr));
            if (!peer) { check(WSAGetLastError() == WSAEWOULDBLOCK, "nonblocking fixture accept"); return; }
            peer.nonblocking();
            const BOOL one = TRUE;
            check(!setsockopt(peer.get(), IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof(one)), "fixture TCP_NODELAY");
        }
        std::array<uint8_t, 1024> bytes;
        for (;;) {
            const int size = recv(peer.get(), reinterpret_cast<char*>(bytes.data()), static_cast<int>(bytes.size()), 0);
            if (size == SOCKET_ERROR) {
                const auto error = WSAGetLastError();
                if (error == WSAECONNRESET) { closed = true; peer.reset(); return; }
                check(error == WSAEWOULDBLOCK, "nonblocking fixture receive"); break;
            }
            if (!size) { closed = true; peer.reset(); return; }
            input.insert(input.end(), bytes.begin(), bytes.begin() + size);
        }
        if (!stage && input.size() >= 3) {
            check(input[0] == 5 && input[1] == 1 && input[2] == 0, "SOCKS5 no-auth greeting");
            consume(3); queue({5, 0}); stage = 1;
        }
        const auto request = ws::socks_request(1, target);
        if (stage == 1 && input.size() >= request.size()) {
            check(std::equal(request.begin(), request.end(), input.begin()), "CONNECT carries the exact original destination");
            consume(request.size()); queue(ws::socks_request(0, endpoint)); stage = 2;
        }
        if (stage == 2) check(input.empty(), "idle regression sends no client application payload");
        if (sent < output.size()) {
            const auto size = send(peer.get(), reinterpret_cast<const char*>(output.data() + sent), static_cast<int>(output.size() - sent), 0);
            if (size == SOCKET_ERROR) check(WSAGetLastError() == WSAEWOULDBLOCK, "nonblocking fixture send");
            else { check(size > 0, "nonzero fixture send"); sent += size; }
            if (sent == output.size()) { output.clear(); sent = 0; }
        }
    }
};
struct Client {
    ws::MemoryAdapter& adapter;
    bool ipv6, established = false, reset = false;
    uint32_t sequence = 100000, next_receive = 0;
    ws::Bytes received;
    std::map<uint32_t, ws::Bytes> pending;
    Client(ws::MemoryAdapter& adapter, bool ipv6) : adapter(adapter), ipv6(ipv6) {}
    ws::Endpoint local() const { return ipv6 ? ws::Endpoint::v6(adapter.address6, 42000) : ws::Endpoint{adapter.address, 42000}; }
    void packet(uint8_t flags, uint32_t acknowledgement) {
        const size_t ip_size = ipv6 ? 40 : 20;
        ws::Bytes bytes(ip_size + 20);
        const auto source = local(), target = destination(ipv6);
        if (ipv6) {
            bytes[0] = 0x60; bytes[6] = 6; bytes[7] = 64;
            ws::write_be16(bytes.data() + 4, 20);
            std::copy(source.address6.begin(), source.address6.end(), bytes.begin() + 8);
            std::copy(target.address6.begin(), target.address6.end(), bytes.begin() + 24);
        } else {
            bytes[0] = 0x45; bytes[8] = 64; bytes[9] = 6;
            ws::write_be16(bytes.data() + 2, static_cast<uint16_t>(bytes.size()));
            memcpy(bytes.data() + 12, &source.address, 4); memcpy(bytes.data() + 16, &target.address, 4);
            ws::write_be16(bytes.data() + 10, ws::internet_checksum(std::span(bytes).first(20)));
        }
        auto tcp = std::span(bytes).subspan(ip_size);
        ws::write_be16(tcp.data(), source.port); ws::write_be16(tcp.data() + 2, target.port);
        write32(tcp.data() + 4, sequence); write32(tcp.data() + 8, acknowledgement);
        tcp[12] = 0x50; tcp[13] = flags; ws::write_be16(tcp.data() + 14, 65535);
        ws::write_be16(tcp.data() + 16, ws::transport_checksum(source, target, 6, tcp));
        adapter.input.push_back(std::move(bytes));
    }
    void start() { packet(2, 0); ++sequence; }
    void acknowledge() { packet(0x10, next_receive); }
    void consume() {
        for (const auto& bytes : adapter.emitted) {
            const size_t ip_size = ipv6 ? 40 : size_t(bytes[0] & 15) * 4;
            check(bytes.size() >= ip_size + 20, "complete emitted TCP header");
            const auto tcp = std::span(bytes).subspan(ip_size);
            check(ws::transport_checksum(destination(ipv6), local(), 6, tcp) == 0, "emitted TCP checksum");
            const auto seq = read32(tcp.data() + 4);
            const uint8_t flags = tcp[13];
            if (flags & 4) { reset = true; continue; }
            check(!(flags & 1), "no FIN/half-close in idle regression");
            if ((flags & 0x12) == 0x12 && !established) {
                check(read32(tcp.data() + 8) == sequence, "SYN acknowledgement");
                next_receive = seq + 1; established = true; acknowledge();
            }
            const size_t header = size_t(tcp[12] >> 4) * 4;
            check(header >= 20 && header <= tcp.size(), "emitted TCP data offset");
            const auto payload = tcp.subspan(header);
            if (!payload.empty()) pending.insert_or_assign(seq, ws::Bytes(payload.begin(), payload.end()));
            while (!pending.empty() && pending.begin()->first <= next_receive) {
                const auto it = pending.begin();
                const auto skip = static_cast<size_t>(next_receive - it->first);
                if (skip < it->second.size()) {
                    received.insert(received.end(), it->second.begin() + static_cast<ptrdiff_t>(skip), it->second.end());
                    next_receive += static_cast<uint32_t>(it->second.size() - skip);
                }
                pending.erase(it);
            }
        }
        adapter.emitted.clear(); // data ACKs are deliberately explicit
    }
};
struct Fixture {
    LoopbackProxy proxy;
    ws::MemoryAdapter adapter;
    Event stop;
    ws::ProxyConfig config;
    ws::Bridge bridge;
    Client client;
    Fixture(bool transport6, bool target6)
        : proxy(transport6, target6), config{transport6 ? "::1" : "127.0.0.1", proxy.endpoint.port, {}, {}, false},
          bridge(adapter, config, ws::Outbound::find(proxy.endpoint), stop.value), client(adapter, target6) {}
    void turn() { proxy.pump(); bridge.step(); client.consume(); bridge.wait(1); proxy.pump(); }
    void settle() { for (int i = 0; i < 8; ++i) turn(); }
    template<class Predicate> void until(Predicate predicate) {
        const auto deadline = ws::now_ms() + 5000;
        while (!predicate() && !client.reset && ws::now_ms() < deadline) turn();
        check(!client.reset, "unexpected TCP reset");
        check(predicate(), "TCP regression completes before deadline");
    }
    void connect() { client.start(); until([&] { return proxy.stage == 2 && bridge.metrics().tcp_connected == 1; }); }
};
void test_empty_idle() {
    ws::tcp_test_clock = 1000;
    Fixture fixture(false, false);
    fixture.bridge.step();
    check(fixture.bridge.wait_timeout() == INFINITE,
        "fresh bridge has no recurring maintenance, ND or empty reassembly timers");
    ws::tcp_test_clock += 3600000;
    fixture.bridge.step();
    check(fixture.bridge.wait_timeout() == INFINITE && fixture.bridge.metrics().packets_in == 0 &&
        fixture.bridge.metrics().packets_out == 0, "an hour of empty bridge time creates no background work");
    fixture.bridge.set_outbound(std::nullopt); fixture.bridge.step();
    check(fixture.bridge.wait_timeout() == INFINITE,
        "an unavailable network waits for a native event rather than retrying or probing");
}
enum class Activity { Progress, Idle, DuplicateAck };
void test_idle_activity(bool transport6, bool target6, Activity activity) {
    constexpr uint64_t start = 1000;
    ws::tcp_test_clock = start;
    Fixture fixture(transport6, target6);
    fixture.connect();
    const auto initial_ack = fixture.client.next_receive;
    ws::Bytes bytes(60000);
    for (size_t i = 0; i < bytes.size(); ++i) bytes[i] = static_cast<uint8_t>(i * 19 + 17);
    fixture.proxy.queue(bytes);
    fixture.until([&] { return fixture.bridge.metrics().tcp_down == bytes.size() && !fixture.client.received.empty(); });
    fixture.settle();
    const auto before = fixture.client.received.size();
    check(before < bytes.size(), "proxy response is buffered while client ACKs are withheld");
    check(fixture.bridge.metrics().tcp_up == 0, "no client payload can refresh activity");
    ws::tcp_test_clock = start + 299000;
    if (activity == Activity::Progress) {
        fixture.client.acknowledge();
        fixture.until([&] { return fixture.client.received.size() > before; });
    } else if (activity == Activity::DuplicateAck) {
        // Repeating the SYN-ACK acknowledgement advances no application bytes.
        fixture.client.packet(0x10, initial_ack);
    }
    fixture.settle();
    check(!fixture.client.reset, "connection survives before its original idle deadline");
    check(fixture.bridge.metrics().tcp_down == bytes.size(), "no new SOCKS reads can hide the missing ACK activity");
    ws::tcp_test_clock = start + 301000;
    fixture.settle();
    if (activity == Activity::Progress) {
        check(!fixture.client.reset, "acknowledged downstream progress prevents false idle timeout");
        fixture.until([&] {
            fixture.client.acknowledge();
            return fixture.client.received.size() == bytes.size();
        });
        check(fixture.client.received == bytes, "buffered response arrives without loss or corruption");
        fixture.client.acknowledge(); fixture.settle();
        ws::tcp_test_clock = start + 601001;
        fixture.settle();
        check(fixture.client.reset, "idle timeout still expires after the last acknowledged progress");
    } else {
        check(fixture.client.reset, "no ACK progress, including duplicate ACKs, preserves normal idle expiry");
    }
    std::printf("PASS TCP idle %s: proxy IPv%d, target IPv%d\n",
        activity == Activity::Progress ? "ACK progress" : activity == Activity::Idle ? "no ACK" : "duplicate ACK",
        transport6 ? 6 : 4, target6 ? 6 : 4);
}
}
int main() {
    try {
        ws::set_logging_enabled(false); ws::Winsock winsock;
        test_empty_idle();
        for (const bool transport6 : {false, true}) for (const bool target6 : {false, true}) {
            test_idle_activity(transport6, target6, Activity::Progress);
            test_idle_activity(transport6, target6, Activity::Idle);
            test_idle_activity(transport6, target6, Activity::DuplicateAck);
        }
        std::printf("TCP regressions passed (%u checks); no real adapters, route changes, DNS or remote targets.\n", checks);
        return 0;
    } catch (const std::exception& error) { std::fprintf(stderr, "TCP TEST ERROR: %s\n", error.what()); return 1; }
}
