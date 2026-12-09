#include "socks.hpp"
#include <functional>

namespace {
using Check = std::function<void(bool, const char*)>;
struct Event {
    HANDLE value = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    Event() { if (!value) ws::fail("CreateEvent(proxy test)"); }
    ~Event() { CloseHandle(value); }
};
struct Listener {
    ws::Socket socket;
    ws::Endpoint endpoint;
    explicit Listener(bool ipv6, uint16_t port = 0, int type = SOCK_STREAM)
        : socket(::socket(ipv6 ? AF_INET6 : AF_INET, type, type == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP)),
          endpoint(ipv6 ? ws::Endpoint::v6(ws::parse_ipv6("::1"), port) : ws::Endpoint{ws::parse_ipv4("127.0.0.1"), port}) {
        if (!socket) ws::socket_fail("socket(proxy fixture)");
        if (ipv6) {
            const DWORD only = 1;
            if (setsockopt(socket.get(), IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&only), sizeof(only)))
                ws::socket_fail("IPV6_V6ONLY(proxy fixture)");
        }
        sockaddr_storage native{};
        const int length = ipv6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
        if (ipv6) *reinterpret_cast<sockaddr_in6*>(&native) = endpoint.sockaddr6();
        else *reinterpret_cast<sockaddr_in*>(&native) = endpoint.sockaddr();
        if (bind(socket.get(), reinterpret_cast<const sockaddr*>(&native), length)) ws::socket_fail("bind(proxy fixture)");
        int size = sizeof(native);
        if (getsockname(socket.get(), reinterpret_cast<sockaddr*>(&native), &size)) ws::socket_fail("getsockname(proxy fixture)");
        endpoint.port = ntohs(ipv6 ? reinterpret_cast<sockaddr_in6*>(&native)->sin6_port : reinterpret_cast<sockaddr_in*>(&native)->sin_port);
        if (type == SOCK_STREAM && listen(socket.get(), 8)) ws::socket_fail("listen(proxy fixture)");
    }
    ws::Socket accept() {
        WSAPOLLFD ready{socket.get(), POLLRDNORM, 0};
        if (WSAPoll(&ready, 1, 3000) != 1) throw std::runtime_error("Proxy fixture accept timed out");
        ws::Socket peer(::accept(socket.get(), nullptr, nullptr));
        if (!peer) ws::socket_fail("accept(proxy fixture)");
        const DWORD timeout = 3000;
        if (setsockopt(peer.get(), SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout)))
            ws::socket_fail("SO_RCVTIMEO(proxy fixture)");
        return peer;
    }
};
struct FakeDns {
    static inline FakeDns* active = nullptr;
    std::vector<ws::Endpoint> answers;
    std::wstring host;
    unsigned starts = 0, cancels = 0, releases = 0;
    DWORD name_space = 0;
    int family = 0, type = 0;
    bool pending = false;
    DWORD error = 0;
    PADDRINFOEXW* output = nullptr;
    OVERLAPPED* operation = nullptr;
    LPLOOKUPSERVICE_COMPLETION_ROUTINE completion = nullptr;
    FakeDns() { active = this; }
    ~FakeDns() { active = nullptr; }
    void fill() {
        if (error) return;
        auto** tail = output;
        for (const auto& endpoint : answers) {
            auto result = std::make_unique<ADDRINFOEXW>();
            auto address = std::make_unique<sockaddr_storage>();
            if (endpoint.ipv6) *reinterpret_cast<sockaddr_in6*>(address.get()) = endpoint.sockaddr6();
            else *reinterpret_cast<sockaddr_in*>(address.get()) = endpoint.sockaddr();
            result->ai_family = endpoint.ipv6 ? AF_INET6 : AF_INET;
            result->ai_addrlen = endpoint.ipv6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
            result->ai_addr = reinterpret_cast<sockaddr*>(address.release());
            *tail = result.release(); tail = &(*tail)->ai_next;
        }
    }
    static INT WSAAPI start(PCWSTR host, PCWSTR, DWORD name_space, LPGUID, const ADDRINFOEXW* hints,
            PADDRINFOEXW* output, timeval*, OVERLAPPED* operation, LPLOOKUPSERVICE_COMPLETION_ROUTINE completion, LPHANDLE handle) {
        auto& self = *active;
        ++self.starts; self.host = host; self.name_space = name_space;
        self.family = hints->ai_family; self.type = hints->ai_socktype;
        self.output = output; self.operation = operation;
        *handle = &self;
        if (self.pending) { self.completion = completion; return WSA_IO_PENDING; }
        self.fill(); return static_cast<INT>(self.error);
    }
    void finish(DWORD status = 0) {
        error = status; fill();
        auto callback = std::exchange(completion, nullptr);
        callback(status, 0, operation);
    }
    static INT WSAAPI cancel(LPHANDLE handle) { ++static_cast<FakeDns*>(*handle)->cancels; return 0; }
    static void WSAAPI release(PADDRINFOEXW result) {
        ++active->releases;
        while (result) {
            auto* next = result->ai_next;
            delete reinterpret_cast<sockaddr_storage*>(result->ai_addr);
            delete result; result = next;
        }
    }
    ws::ResolverApi api() const { return {start, cancel, release}; }
};
ws::Bytes read_exact(SOCKET socket, size_t size) {
    ws::Bytes result(size);
    for (size_t offset = 0; offset < size;) {
        const int count = recv(socket, reinterpret_cast<char*>(result.data() + offset), static_cast<int>(size - offset), 0);
        if (count <= 0) throw std::runtime_error("Proxy fixture receive failed");
        offset += count;
    }
    return result;
}
void send_bytes(SOCKET socket, const ws::Bytes& bytes) {
    for (size_t offset = 0; offset < bytes.size();) {
        const int count = send(socket, reinterpret_cast<const char*>(bytes.data() + offset), static_cast<int>(bytes.size() - offset), 0);
        if (count <= 0) throw std::runtime_error("Proxy fixture send failed");
        offset += count;
    }
}
void handshake(ws::SocksStream& stream, Listener& listener, bool udp, const Check& check) {
    auto peer = listener.accept();
    stream.advance(POLLWRNORM);
    check(read_exact(peer.get(), 3) == ws::Bytes({5, 1, 0}), "IPv4/IPv6 proxy receives SOCKS greeting");
    send_bytes(peer.get(), {5, 0}); stream.advance(POLLRDNORM | POLLWRNORM);
    const auto request = read_exact(peer.get(), 10);
    check(request[0] == 5 && request[1] == (udp ? 3 : 1), "hostname proxy supports CONNECT and UDP ASSOCIATE");
    send_bytes(peer.get(), ws::socks_request(0, listener.endpoint));
    stream.advance(POLLRDNORM | POLLWRNORM);
    if (stream.failed()) throw std::runtime_error(stream.error());
    check(stream.ready(), "SOCKS handshake completes over the selected transport family");
    if (udp) check(stream.relay() == listener.endpoint, "IPv4/IPv6 relay address survives SOCKS reply parsing");
}
void test_policy(bool pinned, bool initial_ipv6, const Check& check) {
    Listener v4(false), v6(true, v4.endpoint.port);
    FakeDns dns;
    dns.answers = {initial_ipv6 ? v6.endpoint : v4.endpoint};
    Event input, stop;
    ws::SocketNotifications notifications(input.value, stop.value, dns.api());
    auto startup = notifications.resolver().start("rotating.invalid", v4.endpoint.port, ws::now_ms() + 15000);
    const auto outbound = ws::Outbound::find(startup->wait());
    startup.reset();
    const ws::ProxyConfig config{"rotating.invalid", v4.endpoint.port, {}, {}, !pinned};
    for (unsigned i = 0; i < 3; ++i) {
        const bool changed_ipv6 = (i % 2 == 0) != initial_ipv6;
        dns.answers = {changed_ipv6 ? v6.endpoint : v4.endpoint};
        const bool selected_ipv6 = pinned ? initial_ipv6 : changed_ipv6;
        ws::SocksStream stream(config, outbound, {ws::parse_ipv4("192.0.2.7"), 80}, i == 1, notifications);
        handshake(stream, selected_ipv6 ? v6 : v4, i == 1, check);
        check(stream.outbound().proxy.ipv6 == selected_ipv6, "only unpinned connections follow changed DNS address families");
    }
    check(dns.starts == (pinned ? 1u : 4u), "default-route resolves once; ordinary mode resolves every new TCP/UDP association");
    check(dns.host == L"rotating.invalid" && dns.name_space == NS_ALL && dns.family == AF_UNSPEC && dns.type == SOCK_STREAM,
        "proxy lookup uses standard system namespaces and both IP families");
    check(dns.releases == dns.starts, "every proxy lookup releases its native result list");
}
void test_pending_and_failure(const Check& check) {
    Listener listener(false);
    FakeDns dns; dns.answers = {listener.endpoint}; dns.pending = true;
    Event input, stop;
    ws::SocketNotifications notifications(input.value, stop.value, dns.api());
    const auto outbound = ws::Outbound::find(listener.endpoint);
    const ws::ProxyConfig config{"pending.invalid", listener.endpoint.port, {}, {}};
    {
        ws::SocksStream stream(config, outbound, {ws::parse_ipv4("192.0.2.7"), 80}, false, notifications);
        check(stream.socket() == INVALID_SOCKET && stream.interests() == 0 && !stream.failed(),
            "pending proxy DNS creates no socket and never arms busy readiness");
        stream.advance(0);
        check(dns.starts == 1, "polling a pending lookup never starts another query");
        dns.finish(); stream.advance(0);
        handshake(stream, listener, false, check);
    }
    {
        ws::SocksStream stream(config, outbound, {}, true, notifications);
        dns.finish(WSAHOST_NOT_FOUND); stream.advance(0);
        check(stream.failed() && stream.socket() == INVALID_SOCKET, "proxy DNS failure fails the flow without a direct fallback");
    }
    {
        ws::SocksStream stream(config, outbound, {}, true, notifications);
    }
    check(dns.cancels == 1 && dns.completion, "retiring a flow cancels pending proxy resolution without waiting");
    dns.finish(WSA_OPERATION_ABORTED);
}
void test_connect_fallback(const Check& check) {
    Listener v4(false), closed6(true, v4.endpoint.port);
    const auto closed_endpoint = closed6.endpoint;
    closed6.socket.reset();
    FakeDns dns; dns.answers = {closed_endpoint, v4.endpoint};
    Event input, stop;
    ws::SocketNotifications notifications(input.value, stop.value, dns.api());
    const auto outbound = ws::Outbound::find(v4.endpoint);
    const ws::ProxyConfig config{"multi.invalid", v4.endpoint.port, {}, {}};
    ws::SocksStream stream(config, outbound, {ws::parse_ipv4("192.0.2.7"), 80}, false, notifications);
    for (int i = 0; i < 300 && stream.outbound().proxy.ipv6 && !stream.failed(); ++i) {
        stream.watch(stream.interests()); notifications.wait(10); stream.advance(stream.take_events());
    }
    if (stream.failed()) throw std::runtime_error(stream.error());
    handshake(stream, v4, false, check);
    check(dns.starts == 1 && !stream.outbound().proxy.ipv6, "connect failure tries the next system result without another DNS request");
}
void test_udp_transport(bool ipv6, const Check& check) {
    Listener relay(ipv6, 0, SOCK_DGRAM);
    Event input, stop;
    ws::SocketNotifications notifications(input.value, stop.value);
    const auto path = ws::Outbound::find(relay.endpoint);
    ws::SocketNotifications::Registration socket(notifications);
    socket.replace(path.socket(SOCK_DGRAM), POLLRDNORM | POLLWRNORM);
    check(!ws::connect_socket(socket.get(), relay.endpoint), "UDP relay socket connects using the selected IP family");
    const auto packet = ws::socks_udp_packet(ws::Endpoint::v6(ws::parse_ipv6("2001:db8::7"), 53), ws::Bytes{1, 2, 3});
    send_bytes(socket.get(), packet);
    WSAPOLLFD ready{relay.socket.get(), POLLRDNORM, 0};
    check(WSAPoll(&ready, 1, 3000) == 1, "IPv4/IPv6 loopback UDP relay receives a SOCKS datagram");
    check(read_exact(relay.socket.get(), packet.size()) == packet, "UDP relay transport does not change the tunneled destination family");
}
}
void test_proxy_connections(const std::function<void(bool, const char*)>& check) {
    for (const bool pinned : {false, true})
        for (const bool ipv6 : {false, true}) test_policy(pinned, ipv6, check);
    test_pending_and_failure(check);
    test_connect_fallback(check);
    test_udp_transport(false, check);
    test_udp_transport(true, check);
}
