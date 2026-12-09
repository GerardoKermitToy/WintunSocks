#include "selftest.hpp"
#include "protocol.hpp"
#include <algorithm>
#include <array>
#include <cstring>

namespace ws {
namespace {
void wait_socket(SOCKET socket, short events, uint64_t deadline, HANDLE stop) {
    for (;;) {
        if (WaitForSingleObject(stop, 0) == WAIT_OBJECT_0) throw std::runtime_error("Test cancelled");
        const auto now = now_ms();
        if (now >= deadline) throw std::runtime_error("Test socket timed out");
        WSAPOLLFD fd{socket, events, 0};
        int n = WSAPoll(&fd, 1, static_cast<int>(std::min<uint64_t>(100, deadline - now)));
        if (n == SOCKET_ERROR) socket_fail("WSAPoll(test)");
        if (n > 0) return;
    }
}
void verify_test_source(SOCKET socket, const Adapter& adapter, bool ipv6) {
    sockaddr_storage local{}; int length = sizeof(local);
    if (getsockname(socket, reinterpret_cast<sockaddr*>(&local), &length)) socket_fail("getsockname(source-bound test)");
    if (ipv6) {
        const auto* address = reinterpret_cast<const sockaddr_in6*>(&local);
        if (local.ss_family != AF_INET6 || !address->sin6_port || memcmp(&address->sin6_addr, adapter.address6.data(), 16))
            throw std::runtime_error("Test source is not bound to the Wintun IPv6 address");
    } else {
        const auto* address = reinterpret_cast<const sockaddr_in*>(&local);
        if (local.ss_family != AF_INET || !address->sin_port || address->sin_addr.s_addr != adapter.address)
            throw std::runtime_error("Test source is not bound to the Wintun IPv4 address");
    }
}
Socket test_socket(const Adapter& adapter, int type, bool ipv6) {
    if (ipv6 && !adapter.ipv6) throw std::runtime_error("IPv6 is not enabled on Wintun");
    Socket socket(::socket(ipv6 ? AF_INET6 : AF_INET, type, type == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP));
    if (!socket) socket_fail("test socket");
    const auto source = ipv6 ? Endpoint::v6(adapter.address6) : Endpoint{adapter.address, 0};
    bind_to_adapter(socket.get(), adapter.index, source);
    const int level = ipv6 ? IPPROTO_IPV6 : IPPROTO_IP;
    const int option = ipv6 ? IPV6_UNICAST_IF : IP_UNICAST_IF;
    // getsockopt returns host byte order for both families.
    DWORD iface = 0; int size = sizeof(iface);
    if (getsockopt(socket.get(), level, option, reinterpret_cast<char*>(&iface), &size) || iface != adapter.index)
        throw std::runtime_error("Test outgoing interface binding was not confirmed");
    // Verify the mandatory source bind before connect, not just its result.
    verify_test_source(socket.get(), adapter, ipv6);
    socket.nonblocking();
    return socket;
}
void test_connect(SOCKET socket, Endpoint target, HANDLE stop) {
    sockaddr_storage address{};
    const int length = target.ipv6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
    if (target.ipv6) *reinterpret_cast<sockaddr_in6*>(&address) = target.sockaddr6();
    else *reinterpret_cast<sockaddr_in*>(&address) = target.sockaddr();
    if (!connect(socket, reinterpret_cast<const sockaddr*>(&address), length)) return;
    if (WSAGetLastError() != WSAEWOULDBLOCK) socket_fail("test connect");
    wait_socket(socket, POLLWRNORM, now_ms() + 15000, stop);
    int error = 0, size = sizeof(error);
    if (getsockopt(socket, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &size)) socket_fail("test SO_ERROR");
    if (error) fail("test connect", error);
}
void send_all(SOCKET socket, std::span<const uint8_t> bytes, HANDLE stop) {
    const auto deadline = now_ms() + 15000;
    while (!bytes.empty()) {
        int n = send(socket, reinterpret_cast<const char*>(bytes.data()), static_cast<int>(bytes.size()), 0);
        if (n == SOCKET_ERROR) { if (WSAGetLastError() == WSAEWOULDBLOCK) { wait_socket(socket, POLLWRNORM, deadline, stop); continue; } socket_fail("test send"); }
        if (!n) throw std::runtime_error("Test zero send");
        bytes = bytes.subspan(n);
    }
}
int test_recv(SOCKET socket, std::span<uint8_t> bytes, uint64_t deadline, HANDLE stop) {
    for (;;) {
        int n = recv(socket, reinterpret_cast<char*>(bytes.data()), static_cast<int>(bytes.size()), 0);
        if (n != SOCKET_ERROR) return n;
        if (WSAGetLastError() != WSAEWOULDBLOCK) socket_fail("test recv");
        wait_socket(socket, POLLRDNORM, deadline, stop);
    }
}
Bytes recv_exact(SOCKET socket, size_t size, HANDLE stop) {
    Bytes bytes(size); size_t read = 0;
    const auto deadline = now_ms() + 15000;
    while (read < size) {
        int n = test_recv(socket, std::span(bytes).subspan(read), deadline, stop);
        if (!n) throw std::runtime_error("Unexpected TCP EOF");
        read += n;
    }
    return bytes;
}
void tcp_http(const Adapter& adapter, Endpoint target, HANDLE stop) {
    auto socket = test_socket(adapter, SOCK_STREAM, target.ipv6);
    target.port = 80; test_connect(socket.get(), target, stop);
    verify_test_source(socket.get(), adapter, target.ipv6);
    const std::string request = "GET / HTTP/1.1\r\nHost: one.one.one.one\r\nConnection: close\r\nUser-Agent: wintun-socks-test\r\n\r\n";
    send_all(socket.get(), {reinterpret_cast<const uint8_t*>(request.data()), request.size()}, stop);
    // Exercise a real half-close: the response must still reach the client.
    if (shutdown(socket.get(), SD_SEND)) socket_fail("test TCP half-close");
    std::string response;
    const auto deadline = now_ms() + 15000;
    std::array<uint8_t, 4096> bytes{};
    for (;;) {
        int n = test_recv(socket.get(), bytes, deadline, stop);
        if (!n) break;
        response.append(reinterpret_cast<const char*>(bytes.data()), n);
    }
    const auto line = response.substr(0, response.find("\r\n"));
    if ((!line.starts_with("HTTP/1.1 ") && !line.starts_with("HTTP/1.0 ")) || response.find("\r\n\r\n") == std::string::npos)
        throw std::runtime_error("No valid HTTP response");
    log(std::string(target.ipv6 ? "[PASS] IPv6 TCP HTTP + half-close: " : "[PASS] TCP HTTP + half-close: ") + line + ", bytes=" + std::to_string(response.size()));
}
void tcp_dns(const Adapter& adapter, Endpoint target, HANDLE stop) {
    auto socket = test_socket(adapter, SOCK_STREAM, target.ipv6);
    target.port = 53; test_connect(socket.get(), target, stop);
    verify_test_source(socket.get(), adapter, target.ipv6);
    const auto id = static_cast<uint16_t>(random_u32());
    auto query = dns_query(id);
    Bytes framed(2); write_be16(framed.data(), static_cast<uint16_t>(query.size()));
    framed.insert(framed.end(), query.begin(), query.end());
    send_all(socket.get(), framed, stop);
    const auto length = recv_exact(socket.get(), 2, stop);
    auto response = recv_exact(socket.get(), read_be16(length.data()), stop);
    if (!valid_dns_answer(response, id)) throw std::runtime_error("Invalid DNS-over-TCP response");
    log(std::string(target.ipv6 ? "[PASS] IPv6 TCP DNS: example.com, bytes=" : "[PASS] TCP DNS: example.com, bytes=") + std::to_string(response.size()));
}
void udp_dns(const Adapter& adapter, Endpoint target, HANDLE stop) {
    auto socket = test_socket(adapter, SOCK_DGRAM, target.ipv6);
    target.port = 53; test_connect(socket.get(), target, stop);
    verify_test_source(socket.get(), adapter, target.ipv6);
    for (int i = 0; i < 5; ++i) {
        const auto id = static_cast<uint16_t>(random_u32());
        const auto query = dns_query(id);
        // Datagram sends must remain atomic; no stream-style split/retry.
        int n = send(socket.get(), reinterpret_cast<const char*>(query.data()), static_cast<int>(query.size()), 0);
        if (n != static_cast<int>(query.size())) socket_fail("test UDP send");
        std::array<uint8_t, 65535> response{};
        n = test_recv(socket.get(), response, now_ms() + 15000, stop);
        if (!valid_dns_answer(std::span(response.data(), static_cast<size_t>(n)), id)) throw std::runtime_error("Invalid UDP DNS response");
    }
    log(target.ipv6 ? "[PASS] IPv6 UDP DNS: 5/5 responses for example.com over one association" : "[PASS] UDP DNS: 5/5 responses for example.com over one association");
}
}
Bytes dns_query(uint16_t id) {
    Bytes query{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1};
    write_be16(query.data(), id); return query;
}
bool valid_dns_answer(std::span<const uint8_t> answer, uint16_t id) {
    return answer.size() >= 12 && read_be16(answer.data()) == id && (answer[2] & 0x80) &&
        !(answer[2] & 0x02) && !(answer[3] & 0x0f) && read_be16(answer.data() + 6) != 0;
}
TestResults run_self_tests(const Adapter& adapter, uint32_t test_address, Ipv6Address test_address6, HANDLE stop_event) {
    TestResults result;
    log("Self-test sockets: bind=" + Endpoint{adapter.address, 0}.ip() + ", IP_UNICAST_IF=" + std::to_string(adapter.index));
    try { tcp_http(adapter, Endpoint{test_address, 0}, stop_event); result.http = true; }
    catch (const std::exception& e) { log(std::string("[FAIL] TCP HTTP: ") + e.what()); }
    try { tcp_dns(adapter, Endpoint{test_address, 0}, stop_event); result.tcp_dns = true; }
    catch (const std::exception& e) { log(std::string("[FAIL] TCP DNS: ") + e.what()); }
    try { udp_dns(adapter, Endpoint{test_address, 0}, stop_event); result.udp_dns = true; }
    catch (const std::exception& e) { log(std::string("[FAIL] UDP DNS: ") + e.what()); }
    result.ipv6 = adapter.ipv6;
    if (adapter.ipv6) {
        log("IPv6 self-test sockets: bind=" + Endpoint::v6(adapter.address6).ip() + ", IPV6_UNICAST_IF=" + std::to_string(adapter.index));
        const auto target = Endpoint::v6(test_address6);
        try { tcp_http(adapter, target, stop_event); result.http6 = true; }
        catch (const std::exception& e) { log(std::string("[FAIL] IPv6 TCP HTTP: ") + e.what()); }
        try { tcp_dns(adapter, target, stop_event); result.tcp_dns6 = true; }
        catch (const std::exception& e) { log(std::string("[FAIL] IPv6 TCP DNS: ") + e.what()); }
        try { udp_dns(adapter, target, stop_event); result.udp_dns6 = true; }
        catch (const std::exception& e) { log(std::string("[FAIL] IPv6 UDP DNS: ") + e.what()); }
    }
    return result;
}
}
