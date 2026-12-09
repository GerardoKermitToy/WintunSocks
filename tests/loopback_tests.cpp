#include "socks.hpp"
#include <functional>
#include <iostream>

void test_proxy_connections(const std::function<void(bool, const char*)>& check);

namespace {
unsigned checks = 0;
void check(bool value, const char* name) { ++checks; if (!value) throw std::runtime_error(name); }
struct Event {
    HANDLE value = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    Event() { if (!value) ws::fail("CreateEvent(loopback test)"); }
    ~Event() { CloseHandle(value); }
};
struct Listener {
    ws::Socket socket{::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)};
    ws::Endpoint endpoint;
    Listener() {
        if (!socket) ws::socket_fail("socket(loopback listener)");
        auto address = ws::Endpoint{ws::parse_ipv4("127.0.0.1"), 0}.sockaddr();
        if (bind(socket.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) || listen(socket.get(), 1))
            ws::socket_fail("listen(loopback)");
        int length = sizeof(address);
        if (getsockname(socket.get(), reinterpret_cast<sockaddr*>(&address), &length)) ws::socket_fail("getsockname(loopback)");
        endpoint = {address.sin_addr.s_addr, ntohs(address.sin_port)};
    }
    ws::Socket accept() {
        ws::Socket peer(::accept(socket.get(), nullptr, nullptr));
        if (!peer) ws::socket_fail("accept(loopback)");
        const DWORD timeout = 3000;
        if (setsockopt(peer.get(), SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout)))
            ws::socket_fail("SO_RCVTIMEO(loopback)");
        return peer;
    }
};
void set_buffer(SOCKET socket, int option) {
    const int size = 16384;
    if (setsockopt(socket, SOL_SOCKET, option, reinterpret_cast<const char*>(&size), sizeof(size)))
        ws::socket_fail("setsockopt(loopback buffer)");
}
void test_half_close() {
    Listener listener;
    ws::Socket client(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    if (!client) ws::socket_fail("socket(loopback client)");
    const auto address = listener.endpoint.sockaddr();
    if (connect(client.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address))) ws::socket_fail("connect(loopback)");
    auto peer = listener.accept();
    client.nonblocking();
    set_buffer(client.get(), SO_SNDBUF); set_buffer(peer.get(), SO_RCVBUF);
    Event input, stop;
    ws::SocketNotifications notifications(input.value, stop.value);
    ws::SocketNotifications::Registration socket(notifications, std::move(client));
    socket.watch(POLLRDNORM); notifications.wait(0);
    if (shutdown(peer.get(), SD_SEND)) ws::socket_fail("shutdown(loopback half-close)");
    short events = 0;
    for (int i = 0; i < 20 && !(events & POLLHUP); ++i) {
        socket.watch(POLLRDNORM); notifications.wait(100); events |= socket.take_events();
    }
    check((events & POLLHUP) != 0, "read interest still reports peer half-close");
    char byte;
    check(recv(socket.get(), &byte, 1, 0) == 0, "peer half-close delivers EOF before write-only wait");
    std::array<char, 16384> bytes{};
    bool blocked = false;
    for (int i = 0; i < 65536; ++i) {
        if (send(socket.get(), bytes.data(), static_cast<int>(bytes.size()), 0) != SOCKET_ERROR) continue;
        if (WSAGetLastError() != WSAEWOULDBLOCK) ws::socket_fail("fill loopback send queue");
        blocked = true; break;
    }
    check(blocked, "non-reading peer creates TCP backpressure");
    bool slept = false;
    for (int i = 0; i < 5; ++i) {
        socket.watch(POLLWRNORM);
        const auto before = ws::now_ms();
        notifications.wait(100);
        events = socket.take_events();
        check(!(events & POLLHUP), "write-only rearm never repeats receive-side HANGUP");
        if (!events && ws::now_ms() - before >= 50) slept = true;
    }
    check(slept, "write-blocked half-closed socket sleeps instead of spinning");
    peer.nonblocking();
    bool writable = false;
    for (int i = 0; i < 40 && !writable; ++i) {
        while (recv(peer.get(), bytes.data(), static_cast<int>(bytes.size()), 0) > 0) {}
        socket.watch(POLLWRNORM); notifications.wait(50);
        writable = (socket.take_events() & POLLWRNORM) != 0;
    }
    check(writable, "write readiness resumes after the half-closed peer drains data");
    check(send(socket.get(), "x", 1, 0) == 1, "reverse-direction send survives peer half-close");
}
ws::Bytes read_exact(SOCKET socket, size_t size) {
    ws::Bytes bytes(size);
    size_t read = 0;
    while (read != size) {
        const int n = recv(socket, reinterpret_cast<char*>(bytes.data() + read), static_cast<int>(size - read), 0);
        if (n == SOCKET_ERROR) ws::socket_fail("recv(loopback SOCKS fixture)");
        if (!n) throw std::runtime_error("Unexpected loopback SOCKS EOF");
        read += n;
    }
    return bytes;
}
void send_bytes(SOCKET socket, std::span<const uint8_t> bytes) {
    while (!bytes.empty()) {
        const int n = send(socket, reinterpret_cast<const char*>(bytes.data()), static_cast<int>(bytes.size()), 0);
        if (n == SOCKET_ERROR) ws::socket_fail("send(loopback SOCKS fixture)");
        if (!n) throw std::runtime_error("Zero loopback SOCKS send");
        bytes = bytes.subspan(n);
    }
}
void test_domain_relay() {
    Listener listener;
    Event input, stop;
    ws::SocketNotifications notifications(input.value, stop.value);
    const ws::ProxyConfig config{"127.0.0.1", listener.endpoint.port, {}, {}, false};
    const auto outbound = ws::Outbound::find(listener.endpoint);
    ws::SocksStream stream(config, outbound, {}, true, notifications);
    auto peer = listener.accept();
    stream.advance(POLLWRNORM);
    check(read_exact(peer.get(), 3) == ws::Bytes({5, 1, 0}), "local SOCKS UDP association sends greeting");
    send_bytes(peer.get(), ws::Bytes{5, 0});
    stream.advance(POLLRDNORM | POLLWRNORM);
    auto request = read_exact(peer.get(), 10);
    check(request[0] == 5 && request[1] == 3, "local SOCKS fixture receives UDP ASSOCIATE");
    send_bytes(peer.get(), ws::Bytes{5, 0, 0, 3});
    stream.advance(POLLRDNORM);
    check(!stream.ready() && !stream.failed(), "fragmented domain relay reply remains pending");
    // localhost is resolved locally by Winsock, never through an external DNS server.
    send_bytes(peer.get(), ws::Bytes{9, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't', 0x14, 0xe9});
    stream.advance(POLLRDNORM);
    check(!stream.failed(), "domain relay parsing starts nonblocking native DNS");
    check(!stream.ready() && stream.interests() == 0, "pending DNS waits for maintenance without rearming a busy control socket");
    for (int i = 0; i < 300 && !stream.ready() && !stream.failed(); ++i) {
        stream.watch(stream.interests()); notifications.wait(10);
        stream.advance(stream.take_events()); // includes maintenance calls with zero events
    }
    if (stream.failed()) throw std::runtime_error(stream.error());
    const auto relay = stream.relay();
    check(stream.ready() && relay.port == 5353 && (relay.ipv6 ? relay.address6 == ws::parse_ipv6("::1") : relay.address == ws::parse_ipv4("127.0.0.1")),
        "SOCKS domain relay completes asynchronously with its original port and system-selected IP family");
}
}
int main() {
    try {
        ws::Winsock winsock;
        test_half_close();
        test_domain_relay();
        test_proxy_connections(check);
        std::cout << "PASS: " << checks << " loopback checks\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "FAIL after " << checks << " loopback checks: " << error.what() << '\n';
        return 1;
    }
}
