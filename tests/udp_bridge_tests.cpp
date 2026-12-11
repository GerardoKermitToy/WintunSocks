// Exercise the production bridge with an in-memory adapter. Native sockets are
// restricted to a loopback SOCKS5 UDP ASSOCIATE fixture; DNS is injected.
#include "socks.hpp"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <deque>
#include <functional>
#include <iostream>
#include <sstream>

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
uint64_t udp_test_clock_offset = 0;
uint64_t udp_test_now_ms() { return now_ms() + udp_test_clock_offset; }
}
// network.hpp was parsed above, so only Bridge's adapter parameter and uses
// change. No production code path is reimplemented or exposed for the fixture.
#define Adapter MemoryAdapter
#define now_ms udp_test_now_ms
#include "../src/bridge.cpp"
#undef now_ms
#undef Adapter

void test_udp_reassembly(const std::function<void(bool, const char*)>& check);
namespace {
unsigned checks = 0;
void check(bool okay, const char* text) { ++checks; if (!okay) throw std::runtime_error(text); }
struct OwnedEvent {
    HANDLE value = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    OwnedEvent() { if (!value) ws::fail("CreateEvent(UDP test)"); }
    ~OwnedEvent() { CloseHandle(value); }
};
ws::Endpoint remote(bool ipv6, uint16_t port = 69) {
    return ipv6 ? ws::Endpoint::v6(ws::parse_ipv6("2001:db8::53"), port) : ws::Endpoint{ws::parse_ipv4("198.51.100.53"), port};
}
ws::Endpoint local(bool ipv6) {
    return ipv6 ? ws::Endpoint::v6(ws::parse_ipv6("fd12:3456::1"), 12345) : ws::Endpoint{ws::parse_ipv4("192.0.2.10"), 12345};
}
ws::Bytes client_packet(bool ipv6, size_t size, uint8_t tag = 0) {
    const auto from = local(ipv6), to = remote(ipv6);
    const size_t header = ipv6 ? 40 : 20;
    ws::Bytes bytes(header + 8 + size);
    if (ipv6) {
        bytes[0] = 0x60; bytes[6] = 17; bytes[7] = 64;
        ws::write_be16(bytes.data() + 4, static_cast<uint16_t>(bytes.size() - 40));
        std::copy(from.address6.begin(), from.address6.end(), bytes.begin() + 8);
        std::copy(to.address6.begin(), to.address6.end(), bytes.begin() + 24);
    } else {
        bytes[0] = 0x45; bytes[8] = 64; bytes[9] = 17;
        ws::write_be16(bytes.data() + 2, static_cast<uint16_t>(bytes.size()));
        ws::write_be16(bytes.data() + 4, 0x1234);
        memcpy(bytes.data() + 12, &from.address, 4); memcpy(bytes.data() + 16, &to.address, 4);
        ws::write_be16(bytes.data() + 10, ws::internet_checksum(std::span(bytes).first(20)));
    }
    auto udp = std::span(bytes).subspan(header);
    ws::write_be16(udp.data(), from.port); ws::write_be16(udp.data() + 2, to.port);
    ws::write_be16(udp.data() + 4, static_cast<uint16_t>(udp.size()));
    for (size_t i = 8; i < udp.size(); ++i) udp[i] = static_cast<uint8_t>(i + tag);
    const auto checksum = ws::transport_checksum(from, to, 17, udp);
    ws::write_be16(udp.data() + 6, checksum ? checksum : 0xffff);
    return bytes;
}
std::vector<ws::Bytes> fragments(const ws::Bytes& bytes, size_t mtu = ws::adapter_mtu) {
    const bool ipv6 = (bytes[0] >> 4) == 6;
    const size_t header = ipv6 ? 40 : 20;
    const size_t chunk = (mtu - header - (ipv6 ? 8 : 0)) & ~size_t(7);
    const auto transport = std::span(bytes).subspan(header);
    std::vector<ws::Bytes> result;
    for (size_t offset = 0; offset < transport.size(); offset += chunk) {
        const size_t size = std::min(chunk, transport.size() - offset);
        const bool more = offset + size < transport.size();
        ws::Bytes part(bytes.begin(), bytes.begin() + header);
        if (ipv6) {
            part[6] = 44; part.resize(48); part[40] = 17;
            ws::write_be16(part.data() + 42, static_cast<uint16_t>(offset | (more ? 1 : 0)));
            part[44] = 0xf0; part[45] = 0x12; part[46] = 0x34; part[47] = 0x56;
        }
        part.insert(part.end(), transport.begin() + offset, transport.begin() + offset + size);
        if (ipv6) ws::write_be16(part.data() + 4, static_cast<uint16_t>(part.size() - 40));
        else {
            ws::write_be16(part.data() + 2, static_cast<uint16_t>(part.size()));
            ws::write_be16(part.data() + 6, static_cast<uint16_t>((offset / 8) | (more ? 0x2000 : 0)));
            ws::write_be16(part.data() + 10, 0);
            ws::write_be16(part.data() + 10, ws::internet_checksum(std::span(part).first(20)));
        }
        result.push_back(std::move(part));
    }
    return result;
}
ws::Bytes domain_packet(std::string_view host, uint16_t port, std::span<const uint8_t> payload) {
    ws::Bytes bytes{0, 0, 0, 3, static_cast<uint8_t>(host.size())};
    bytes.insert(bytes.end(), host.begin(), host.end());
    bytes.push_back(static_cast<uint8_t>(port >> 8)); bytes.push_back(static_cast<uint8_t>(port));
    bytes.insert(bytes.end(), payload.begin(), payload.end());
    return bytes;
}
struct FakeDns {
    struct Query {
        std::wstring host;
        int family = 0, type = 0;
        PADDRINFOEXW* output;
        OVERLAPPED* operation;
        LPLOOKUPSERVICE_COMPLETION_ROUTINE completion;
    };
    static inline FakeDns* active = nullptr;
    std::deque<Query> queries;
    unsigned cancels = 0;
    FakeDns() { check(!active, "one injected resolver fixture at a time"); active = this; }
    ~FakeDns() { active = nullptr; }
    static INT WSAAPI start(PCWSTR host, PCWSTR, DWORD, LPGUID, const ADDRINFOEXW* hints, PADDRINFOEXW* output,
            timeval*, OVERLAPPED* operation, LPLOOKUPSERVICE_COMPLETION_ROUTINE completion, LPHANDLE handle) {
        auto& query = active->queries.emplace_back(Query{host, hints->ai_family, hints->ai_socktype, output, operation, completion});
        *handle = &query;
        return WSA_IO_PENDING;
    }
    static void finish(Query& query, ws::Endpoint address, DWORD error = ERROR_SUCCESS) {
        if (!error) {
            auto* result = new ADDRINFOEXW{};
            auto* native = new sockaddr_storage{};
            if (address.ipv6) { auto value = address.sockaddr6(); memcpy(native, &value, sizeof(value)); }
            else { auto value = address.sockaddr(); memcpy(native, &value, sizeof(value)); }
            result->ai_addr = reinterpret_cast<sockaddr*>(native);
            result->ai_family = address.ipv6 ? AF_INET6 : AF_INET;
            result->ai_addrlen = address.ipv6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
            *query.output = result;
        }
        auto callback = std::exchange(query.completion, nullptr);
        check(callback != nullptr, "fake DNS completes each operation once");
        callback(error, 0, query.operation);
    }
    static INT WSAAPI cancel(LPHANDLE handle) {
        ++active->cancels;
        finish(*static_cast<Query*>(*handle), {}, WSA_OPERATION_ABORTED);
        return ERROR_SUCCESS;
    }
    static void WSAAPI release(PADDRINFOEXW address) {
        delete reinterpret_cast<sockaddr_storage*>(address->ai_addr); delete address;
    }
    ws::ResolverApi api() const { return {start, cancel, release}; }
};
ws::Endpoint bind_local(ws::Socket& socket, int type) {
    socket = ws::Socket(::socket(AF_INET, type, type == SOCK_DGRAM ? IPPROTO_UDP : IPPROTO_TCP));
    if (!socket) ws::socket_fail("socket(UDP fixture)");
    auto local = ws::Endpoint{ws::parse_ipv4("127.0.0.1"), 0}.sockaddr();
    if (bind(socket.get(), reinterpret_cast<const sockaddr*>(&local), sizeof(local))) ws::socket_fail("bind(UDP fixture)");
    int size = sizeof(local);
    if (getsockname(socket.get(), reinterpret_cast<sockaddr*>(&local), &size)) ws::socket_fail("getsockname(UDP fixture)");
    if (type == SOCK_STREAM && listen(socket.get(), 8)) ws::socket_fail("listen(UDP fixture)");
    socket.nonblocking(); return {local.sin_addr.s_addr, ntohs(local.sin_port)};
}
struct LoopbackProxy {
    struct Peer { ws::Socket socket; ws::Bytes buffered; int state = 0; };
    struct Wire { ws::Bytes bytes; sockaddr_storage client{}; int client_size = sizeof(client); };
    ws::Socket listener, datagram;
    ws::Endpoint endpoint = bind_local(listener, SOCK_STREAM), relay = bind_local(datagram, SOCK_DGRAM);
    std::vector<Peer> peers;
    std::vector<Wire> records;
    static void send_control(SOCKET socket, const ws::Bytes& bytes) {
        check(::send(socket, reinterpret_cast<const char*>(bytes.data()), static_cast<int>(bytes.size()), 0) == static_cast<int>(bytes.size()),
            "loopback fixture sends UDP ASSOCIATE response");
    }
    void pump() {
        for (;;) {
            ws::Socket next(::accept(listener.get(), nullptr, nullptr));
            if (!next) { check(WSAGetLastError() == WSAEWOULDBLOCK, "fixture accept reaches would-block"); break; }
            next.nonblocking(); peers.push_back({std::move(next), {}, 0});
        }
        for (auto& peer : peers) {
            if (!peer.socket) continue;
            char buffer[1024];
            for (;;) {
                const auto n = ::recv(peer.socket.get(), buffer, sizeof(buffer), 0);
                if (n == SOCKET_ERROR) { check(WSAGetLastError() == WSAEWOULDBLOCK, "fixture control receive reaches would-block"); break; }
                if (!n) { peer.socket.reset(); break; }
                peer.buffered.insert(peer.buffered.end(), buffer, buffer + n);
            }
            if (!peer.socket) continue;
            if (peer.state == 0 && peer.buffered.size() >= 3) {
                check(peer.buffered[0] == 5 && peer.buffered[1] == 1 && peer.buffered[2] == 0, "UDP fixture greeting");
                peer.buffered.erase(peer.buffered.begin(), peer.buffered.begin() + 3);
                send_control(peer.socket.get(), {5, 0}); peer.state = 1;
            }
            if (peer.state == 1 && peer.buffered.size() >= 10) {
                check(peer.buffered[0] == 5 && peer.buffered[1] == 3, "fixture accepts only UDP ASSOCIATE, never CONNECT");
                peer.buffered.erase(peer.buffered.begin(), peer.buffered.begin() + 10);
                send_control(peer.socket.get(), ws::socks_request(0, relay)); peer.state = 2;
            }
        }
        for (;;) {
            std::array<uint8_t, 65535> buffer;
            Wire record;
            const auto n = recvfrom(datagram.get(), reinterpret_cast<char*>(buffer.data()), static_cast<int>(buffer.size()), 0,
                reinterpret_cast<sockaddr*>(&record.client), &record.client_size);
            if (n == SOCKET_ERROR) { check(WSAGetLastError() == WSAEWOULDBLOCK, "fixture UDP receive reaches would-block"); break; }
            record.bytes.assign(buffer.begin(), buffer.begin() + n); records.push_back(std::move(record));
        }
    }
    void reply(const Wire& record, const ws::Bytes& bytes, SOCKET sender = INVALID_SOCKET) {
        const auto n = sendto(sender == INVALID_SOCKET ? datagram.get() : sender,
            reinterpret_cast<const char*>(bytes.data()), static_cast<int>(bytes.size()), 0,
            reinterpret_cast<const sockaddr*>(&record.client), record.client_size);
        check(n == static_cast<int>(bytes.size()), "fixture sends a UDP relay datagram");
    }
};
struct Fixture {
    FakeDns dns;
    LoopbackProxy proxy;
    ws::MemoryAdapter adapter;
    OwnedEvent stop;
    ws::ProxyConfig config{"127.0.0.1", proxy.endpoint.port, {}, {}, false};
    ws::Bridge bridge{adapter, config, ws::Outbound::find(proxy.endpoint), stop.value, nullptr, dns.api()};
    void turn() { proxy.pump(); bridge.step(); bridge.wait(1); proxy.pump(); }
    template<class Predicate> void until(Predicate predicate) {
        const auto deadline = ws::now_ms() + 5000;
        while (!predicate() && ws::now_ms() < deadline) turn();
        check(predicate(), "UDP regression condition completes before deadline");
    }
    void settle() { for (int i = 0; i < 30; ++i) turn(); }
    void inject(const ws::Bytes& packet) {
        if (packet.size() <= ws::adapter_mtu) adapter.input.push_back(packet);
        else for (auto& part : fragments(packet)) { check(part.size() <= ws::adapter_mtu, "fragment fits Wintun-sized input"); adapter.input.push_back(std::move(part)); }
    }
    void establish(bool ipv6) {
        inject(client_packet(ipv6, 7)); until([&] { return !proxy.records.empty(); });
        proxy.reply(proxy.records.front(), proxy.records.front().bytes);
        until([&] { return bridge.metrics().udp_down == 1; });
    }
    void check_reply(bool ipv6, ws::Endpoint from, std::span<const uint8_t> payload) {
        check(!adapter.emitted.empty(), "UDP reply produces an IP packet");
        const auto& packet = adapter.emitted.back(); const size_t header = ipv6 ? 40 : 20;
        check(packet.size() == header + 8 + payload.size() && packet[ipv6 ? 6 : 9] == 17, "UDP reply wire size and family");
        if (ipv6) check(std::equal(from.address6.begin(), from.address6.end(), packet.begin() + 8), "reply preserves actual remote IPv6 source");
        else { uint32_t address; memcpy(&address, packet.data() + 12, 4); check(address == from.address, "reply preserves actual remote IPv4 source"); }
        const auto udp = std::span(packet).subspan(header);
        check(ws::read_be16(udp.data()) == from.port && ws::read_be16(udp.data() + 2) == local(ipv6).port, "reply preserves remote source and local destination ports");
        check(ws::transport_checksum(from, local(ipv6), 17, udp) == 0, "UDP reply checksum includes actual remote endpoint");
        check(std::equal(payload.begin(), payload.end(), udp.begin() + 8), "UDP reply preserves the payload");
    }
};
void test_idle_deadline(bool ipv6) {
    struct RestoreClock { ~RestoreClock() { ws::udp_test_clock_offset = 0; } } restore;
    Fixture fixture; fixture.establish(ipv6); fixture.settle();
    check(fixture.bridge.wait_timeout() > 59000 && fixture.bridge.wait_timeout() <= 60001,
        "ready UDP association sleeps to its idle deadline, without 250ms polling or empty lwIP timers");
    ws::udp_test_clock_offset = 30000;
    fixture.inject(client_packet(ipv6, 7));
    fixture.until([&] { return fixture.proxy.records.size() == 2; }); fixture.settle();
    check(fixture.bridge.wait_timeout() > 59000, "UDP fast send moves the deadline without scanning idle flows");
    ws::udp_test_clock_offset = 61000;
    fixture.settle();
    check(fixture.bridge.wait_timeout() > 28000, "the replaced original UDP deadline cannot expire the association");
    const auto emitted = fixture.adapter.emitted.size();
    ws::udp_test_clock_offset = 91002;
    fixture.settle();
    check(fixture.bridge.wait_timeout() == INFINITE && fixture.adapter.emitted.size() == emitted,
        "last UDP idle expiry emits no ICMP and restores indefinite event-only sleep");
    ws::udp_test_clock_offset = 0;
    std::printf("PASS UDP IPv%d: event-only idle wait, activity reschedule and expiry\n", ipv6 ? 6 : 4);
}
void test_fragment_timers(bool ipv6) {
    Fixture fixture;
    // A smaller source-path MTU can still fragment a datagram below our MTU.
    auto parts = fragments(client_packet(ipv6, 3016), 1500);
    fixture.adapter.input.push_back(parts.front()); fixture.bridge.step();
    check(fixture.bridge.wait_timeout() <= 1000 && fixture.proxy.records.empty(),
        "incomplete datagram arms the real reassembly timer without creating a UDP flow");
    for (size_t i = 1; i < parts.size(); ++i) fixture.adapter.input.push_back(parts[i]);
    fixture.until([&] { return fixture.proxy.records.size() == 1; }); fixture.settle();
    check(fixture.bridge.wait_timeout() > 14000,
        "completed IP reassembly immediately cancels its cyclic timer (IPv6 admission metadata keeps its own expiry)");
}
void test_parser() {
    const ws::Bytes payload{0, 255, 17};
    for (const bool ipv6 : {false, true}) {
        const auto address = remote(ipv6);
        const auto numeric = domain_packet(address.ip(), address.port, payload);
        const auto packet = ws::parse_socks_udp(numeric);
        check(packet && packet->host.empty() && packet->endpoint == address && std::equal(payload.begin(), payload.end(), packet->payload.begin()),
            "numeric ATYP=3 decodes without DNS for both families");
        const auto domain = domain_packet("reply.invalid", address.port, payload);
        const auto parsed = ws::parse_socks_udp(domain);
        check(parsed && parsed->host == "reply.invalid" && parsed->endpoint.port == address.port && parsed->payload.size() == payload.size(), "domain ATYP=3 is parsed without DNS");
        for (size_t n = 0; n < domain.size() - payload.size(); ++n)
            check(!ws::parse_socks_udp(std::span(domain).first(n)), "all truncated ATYP=3 headers are rejected");
    }
    for (const auto host : {std::string_view{}, std::string_view{"a\0b", 3}})
        check(!ws::parse_socks_udp(domain_packet(host, 69, payload)), "empty and NUL-containing UDP domains are rejected");
    check(!ws::parse_socks_udp(domain_packet("reply.invalid", 0, payload)), "domain UDP source port zero is rejected");
    const auto longest = domain_packet(std::string(255, 'a'), 69, {});
    const auto parsed = ws::parse_socks_udp(longest);
    check(parsed && parsed->host.size() == 255 && parsed->payload.empty(), "255-byte domain and empty payload retain wire boundaries");
}
void test_changed_remote(bool ipv6) {
    Fixture fixture; fixture.establish(ipv6);
    const ws::Bytes payload{1, 2, 3};
    auto from = remote(ipv6, 40000);
    fixture.proxy.reply(fixture.proxy.records.front(), ws::socks_udp_packet(from, payload));
    fixture.until([&] { return fixture.bridge.metrics().udp_down == 2; }); fixture.check_reply(ipv6, from, payload);
    if (ipv6) from.address6.back() ^= 1; else from.address ^= htonl(1);
    fixture.proxy.reply(fixture.proxy.records.front(), ws::socks_udp_packet(from, payload));
    fixture.until([&] { return fixture.bridge.metrics().udp_down == 3; }); fixture.check_reply(ipv6, from, payload);
    check(fixture.bridge.metrics().udp_associations == 1, "changed remote endpoint reuses the relay association");
    // Removing the remote-endpoint equality check must not admit other relays.
    ws::Socket outsider; (void)bind_local(outsider, SOCK_DGRAM);
    fixture.proxy.reply(fixture.proxy.records.front(), ws::socks_udp_packet(from, payload), outsider.get());
    fixture.settle(); check(fixture.bridge.metrics().udp_down == 3, "connected UDP socket rejects replies from another relay");
    const auto drops = fixture.bridge.metrics().dropped;
    fixture.proxy.reply(fixture.proxy.records.front(), ws::socks_udp_packet(remote(!ipv6), payload));
    fixture.until([&] { return fixture.bridge.metrics().dropped == drops + 1; });
    check(fixture.bridge.metrics().udp_down == 3, "unrepresentable opposite-family reply is dropped without resetting relay");
    for (int i = 0; i < 40; ++i) fixture.proxy.reply(fixture.proxy.records.front(), fixture.proxy.records.front().bytes);
    fixture.until([&] { return fixture.bridge.metrics().udp_down == 43; });
    std::printf("PASS UDP IPv%d: changed remote endpoint, relay isolation, 40-reply readiness\n", ipv6 ? 6 : 4);
}
void test_oversize(bool ipv6, bool established) {
    Fixture fixture;
    if (established) fixture.establish(ipv6);
    else fixture.inject(client_packet(ipv6, 7, 1)); // pending handshake/queue
    const auto before = fixture.bridge.metrics();
    fixture.inject(client_packet(ipv6, ws::socks_udp_payload_limit(ipv6) + 1));
    fixture.inject(client_packet(ipv6, 7, 2));
    fixture.until([&] { return fixture.proxy.records.size() == 2; });
    check(fixture.bridge.metrics().dropped == before.dropped + 1 && fixture.bridge.metrics().udp_associations == 1,
        "one oversized datagram drops once without retiring a ready or pending association");
    check(fixture.proxy.records.back().bytes.back() == 16, "small packet following oversize is sent on the same association");
    for (const auto& bytes : fixture.adapter.emitted)
        check(bytes[ipv6 ? 6 : 9] == 17, "oversize never emits a misleading ICMP Port Unreachable");
    fixture.proxy.reply(fixture.proxy.records.back(), fixture.proxy.records.back().bytes);
    fixture.until([&] { return fixture.bridge.metrics().udp_down == before.udp_down + 1; });
    check(fixture.bridge.metrics().udp_associations == 1 && fixture.proxy.peers.size() == 1, "healthy association and queued packet survive oversize");
    std::printf("PASS UDP IPv%d: oversize preserves %s association and queued datagrams\n", ipv6 ? 6 : 4, established ? "ready" : "pending");
}
void test_drop_logging(bool ipv6) {
    Fixture fixture; fixture.establish(ipv6);
    const auto limit = ws::socks_udp_payload_limit(ipv6);
    const auto before = fixture.bridge.metrics();
    for (const bool enabled : {true, false}) {
        struct Capture {
            bool previous_logging = ws::logging_enabled();
            std::ostringstream output;
            std::streambuf* previous_output = std::cout.rdbuf(output.rdbuf());
            explicit Capture(bool enabled) { ws::set_logging_enabled(enabled); }
            ~Capture() { ws::set_logging_enabled(previous_logging); std::cout.rdbuf(previous_output); }
        } capture(enabled);
        fixture.inject(client_packet(ipv6, limit + 1)); fixture.settle();
        const auto expected = "UDP drop " + local(ipv6).str() + " -> " + remote(ipv6).str() + ": payload " +
            std::to_string(limit + 1) + " bytes exceeds SOCKS5 limit " + std::to_string(limit) + " bytes\n";
        check(capture.output.str() == (enabled ? expected : std::string{}),
            enabled ? "console logs one oversize drop with endpoints, payload size and limit" :
                "silent logging emits nothing for an oversized UDP datagram");
    }
    check(fixture.bridge.metrics().dropped == before.dropped + 2 && fixture.bridge.metrics().udp_associations == before.udp_associations,
        "drop logging does not change counters or retire the association");
    fixture.inject(client_packet(ipv6, 7)); fixture.until([&] { return fixture.proxy.records.size() == 2; });
    fixture.proxy.reply(fixture.proxy.records.back(), fixture.proxy.records.back().bytes);
    fixture.until([&] { return fixture.bridge.metrics().udp_down == before.udp_down + 1; });
    check(fixture.bridge.metrics().udp_associations == before.udp_associations, "UDP exchange survives both logged and silent oversize drops");
    std::printf("PASS UDP IPv%d: console drop diagnostics and silent-mode suppression\n", ipv6 ? 6 : 4);
}
void test_mtu(bool ipv6) {
    check(ws::adapter_mtu == 9000, "Windows and lwIP share MTU 9000");
    Fixture fixture;
    const size_t header = ipv6 ? 40 : 20;
    const size_t unfragmented_limit = ws::adapter_mtu - header - 8;
    for (const size_t size : {size_t(3000), size_t(3016), unfragmented_limit, unfragmented_limit + 1}) {
        const auto packet = client_packet(ipv6, size);
        const auto payload = std::span(packet).subspan(header + 8);
        const auto records = fixture.proxy.records.size(), emitted = fixture.adapter.emitted.size();
        const auto received = fixture.bridge.metrics().udp_down;
        fixture.inject(packet);
        fixture.until([&] { return fixture.proxy.records.size() == records + 1; });
        const auto& record = fixture.proxy.records.back();
        check(record.bytes == ws::socks_udp_packet(remote(ipv6), payload),
            "jumbo UDP input preserves one SOCKS5 datagram and its exact payload");
        fixture.proxy.reply(record, record.bytes);
        fixture.until([&] { return fixture.bridge.metrics().udp_down == received + 1; });
        check(fixture.adapter.emitted.size() - emitted == (size <= unfragmented_limit ? 1u : 2u),
            "UDP replies fragment only above the 9000-byte IP MTU");
        for (size_t i = emitted; i < fixture.adapter.emitted.size(); ++i)
            check(fixture.adapter.emitted[i].size() <= ws::adapter_mtu, "jumbo UDP reply respects MTU 9000");
        if (size <= unfragmented_limit) fixture.check_reply(ipv6, remote(ipv6), payload);
    }
    check(fixture.bridge.metrics().udp_associations == 1 && fixture.bridge.metrics().dropped == 0,
        "jumbo and fragmented datagrams retain one healthy UDP association");
    std::printf("PASS UDP IPv%d: 3000/3016-byte payloads and MTU 9000 boundary\n", ipv6 ? 6 : 4);
}
void test_size_boundaries(bool ipv6) {
    Fixture fixture;
    fixture.inject(client_packet(ipv6, ws::socks_udp_payload_limit(ipv6) + 1));
    fixture.settle();
    check(fixture.bridge.metrics().dropped == 1 && fixture.bridge.metrics().udp_associations == 0 &&
        fixture.proxy.peers.empty() && fixture.adapter.emitted.empty(), "first oversized UDP datagram creates no flow, queue or ICMP");
    fixture.inject(client_packet(ipv6, ws::socks_udp_payload_limit(ipv6)));
    fixture.until([&] { return fixture.proxy.records.size() == 1; });
    check(fixture.proxy.records.front().bytes.size() == 65507, "largest supported UDP payload still reaches relay at the wire boundary");
    fixture.proxy.reply(fixture.proxy.records.front(), fixture.proxy.records.front().bytes);
    fixture.until([&] { return fixture.bridge.metrics().udp_down == 1; });
    check(fixture.adapter.emitted.size() > 1, "largest UDP reply is fragmented for the local MTU");
    for (const auto& packet : fixture.adapter.emitted) check(packet.size() <= ws::adapter_mtu, "UDP reply fragments respect the local MTU");
    std::printf("PASS UDP IPv%d: initial oversize and largest accepted datagram\n", ipv6 ? 6 : 4);
}
void test_last_quote(bool ipv6) {
    Fixture fixture; fixture.establish(ipv6);
    const auto valid = client_packet(ipv6, 7);
    fixture.inject(client_packet(ipv6, ws::socks_udp_payload_limit(ipv6) + 1)); fixture.settle();
    fixture.proxy.peers.front().socket.reset();
    fixture.until([&] { return fixture.adapter.emitted.back()[ipv6 ? 6 : 9] == (ipv6 ? 58 : 1); });
    const size_t header = ipv6 ? 40 : 20;
    check(fixture.adapter.emitted.back() == ws::udp_port_unreachable(std::span(valid).first(header), std::span(valid).subspan(header)),
        "real relay failure quotes the last accepted UDP datagram, never the rejected oversize");
}
void test_domain(bool ipv6) {
    Fixture fixture; fixture.establish(ipv6);
    const ws::Bytes payload{0, 1, 255}; const auto from = remote(ipv6, 40000);
    fixture.proxy.reply(fixture.proxy.records.front(), domain_packet(from.ip(), from.port, payload));
    fixture.until([&] { return fixture.bridge.metrics().udp_down == 2; });
    fixture.check_reply(ipv6, from, payload); check(fixture.dns.queries.empty(), "numeric domain reply does not start DNS");
    fixture.proxy.reply(fixture.proxy.records.front(), domain_packet("reply.invalid", from.port, payload));
    fixture.until([&] { return fixture.dns.queries.size() == 1; });
    const auto& query = fixture.dns.queries.front();
    check(query.host == L"reply.invalid" && query.family == (ipv6 ? AF_INET6 : AF_INET) && query.type == SOCK_DGRAM,
        "asynchronous domain reply lookup requests the local datagram family");
    // Reuse the shared receive buffer while the first reply is waiting for DNS.
    fixture.proxy.reply(fixture.proxy.records.front(), fixture.proxy.records.front().bytes);
    fixture.until([&] { return fixture.bridge.metrics().udp_down == 3; });
    FakeDns::finish(fixture.dns.queries.front(), from);
    fixture.until([&] { return fixture.bridge.metrics().udp_down == 4; }); fixture.check_reply(ipv6, from, payload);
    fixture.proxy.reply(fixture.proxy.records.front(), domain_packet("failed.invalid", from.port, payload));
    fixture.until([&] { return fixture.dns.queries.size() == 2; });
    const auto drops = fixture.bridge.metrics().dropped;
    FakeDns::finish(fixture.dns.queries.back(), {}, WSAHOST_NOT_FOUND);
    fixture.until([&] { return fixture.bridge.metrics().dropped == drops + 1; });
    fixture.proxy.reply(fixture.proxy.records.front(), fixture.proxy.records.front().bytes);
    fixture.until([&] { return fixture.bridge.metrics().udp_down == 5; });
    check(fixture.bridge.metrics().udp_associations == 1, "failed reply DNS leaves the association alive");
    const auto start = fixture.dns.queries.size();
    const auto received = fixture.bridge.metrics().udp_down;
    for (unsigned i = 0; i < 40; ++i)
        fixture.proxy.reply(fixture.proxy.records.front(), domain_packet("batch.invalid", from.port, ws::Bytes{static_cast<uint8_t>(i)}));
    fixture.until([&] { return fixture.dns.queries.size() == start + 40; });
    for (size_t i = start + 1; i < start + 40; ++i) FakeDns::finish(fixture.dns.queries[i], from);
    fixture.settle();
    check(fixture.bridge.metrics().udp_down == received, "pending domain reply retains its FIFO position without blocking numeric replies");
    const auto output = fixture.adapter.emitted.size();
    FakeDns::finish(fixture.dns.queries[start], from);
    fixture.until([&] { return fixture.bridge.metrics().udp_down == received + 40; });
    for (unsigned i = 0; i < 40; ++i)
        check(fixture.adapter.emitted[output + i].back() == i, "resolved UDP burst drains beyond the fairness batch with owned payloads in order");
    fixture.proxy.reply(fixture.proxy.records.front(), domain_packet("cancelled.invalid", from.port, payload));
    fixture.until([&] { return fixture.dns.queries.size() == start + 41; });
    fixture.bridge.set_outbound(std::nullopt);
    check(fixture.dns.cancels == 1 && !fixture.dns.queries.back().completion, "retiring the UDP flow cancels its pending reply DNS safely");
    std::printf("PASS UDP IPv%d: ATYP=3 numeric/domain, delayed resolution, DNS failure and cancellation\n", ipv6 ? 6 : 4);
}
void test_queue(bool ipv6) {
    Fixture fixture;
    for (unsigned i = 0; i < 48; ++i) fixture.inject(client_packet(ipv6, 7, static_cast<uint8_t>(i)));
    fixture.until([&] { return fixture.proxy.records.size() == 48; });
    check(fixture.bridge.metrics().udp_associations == 1, "queued burst creates one UDP association");
    for (unsigned i = 0; i < 48; ++i) {
        check(fixture.proxy.records[i].bytes.back() == i + 14, "queued UDP burst preserves order and payload");
        fixture.proxy.reply(fixture.proxy.records[i], fixture.proxy.records[i].bytes);
    }
    fixture.until([&] { return fixture.bridge.metrics().udp_down == 48; });
    const auto drops = fixture.bridge.metrics().dropped;
    auto fragment = fixture.proxy.records.front().bytes; fragment[2] = 1;
    auto reserved = fixture.proxy.records.front().bytes; reserved[0] = 1;
    auto zero_port = fixture.proxy.records.front().bytes;
    const size_t header = ipv6 ? 22 : 10; zero_port[header - 2] = zero_port[header - 1] = 0;
    for (const auto& bytes : {ws::Bytes{}, ws::Bytes{0, 0, 0, static_cast<uint8_t>(ipv6 ? 4 : 1)}, fragment, reserved, zero_port})
        fixture.proxy.reply(fixture.proxy.records.front(), bytes);
    fixture.until([&] { return fixture.bridge.metrics().dropped == drops + 5; });
    fixture.inject(client_packet(ipv6, 0)); fixture.until([&] { return fixture.proxy.records.size() == 49; });
    fixture.proxy.reply(fixture.proxy.records.back(), fixture.proxy.records.back().bytes);
    fixture.until([&] { return fixture.bridge.metrics().udp_down == 49; });
    check(fixture.bridge.metrics().udp_associations == 1, "invalid replies and empty datagrams do not reset the association");
    fixture.check_reply(ipv6, remote(ipv6), {});
    std::printf("PASS UDP IPv%d: 48 queued datagrams, invalid replies, empty payload\n", ipv6 ? 6 : 4);
}
}
int main() {
    try {
        ws::set_logging_enabled(false); ws::Winsock winsock;
        test_parser(); test_udp_reassembly(check);
        for (const bool ipv6 : {false, true}) {
            test_idle_deadline(ipv6); test_fragment_timers(ipv6);
            test_changed_remote(ipv6); test_oversize(ipv6, false); test_oversize(ipv6, true);
            test_mtu(ipv6); test_size_boundaries(ipv6); test_last_quote(ipv6); test_drop_logging(ipv6); test_domain(ipv6); test_queue(ipv6);
        }
        std::printf("UDP regressions passed (%u checks); no real adapters, route changes, external DNS or remote targets.\n", checks);
        return 0;
    } catch (const std::exception& error) { std::fprintf(stderr, "UDP TEST ERROR: %s\n", error.what()); return 1; }
}
