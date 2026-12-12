#pragma once
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <array>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>
#include <utility>

namespace ws {
using Bytes = std::vector<uint8_t>;
[[noreturn]] void fail(std::string_view operation, DWORD code = GetLastError());
[[noreturn]] void socket_fail(std::string_view operation);
std::string error_text(DWORD code);
void set_logging_enabled(bool enabled) noexcept;
bool logging_enabled() noexcept;
void log(std::string_view message);
// A failed optional operation (or its diagnostic) must not abort the tunnel.
void warn(std::string_view operation, std::string_view message) noexcept;
void warn(std::string_view operation, DWORD code) noexcept;
std::string utf8(std::wstring_view text);
uint32_t random_u32();
uint64_t now_ms();
std::wstring widen(std::string_view text);

class Winsock {
public:
    Winsock();
    ~Winsock();
    Winsock(const Winsock&) = delete;
    Winsock& operator=(const Winsock&) = delete;
};
class Socket {
    SOCKET value_ = INVALID_SOCKET;
public:
    Socket() = default;
    explicit Socket(SOCKET value) : value_(value) {}
    ~Socket() { reset(); }
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
    Socket(Socket&& other) noexcept : value_(std::exchange(other.value_, INVALID_SOCKET)) {}
    Socket& operator=(Socket&& other) noexcept { if (this != &other) { reset(); value_ = std::exchange(other.value_, INVALID_SOCKET); } return *this; }
    SOCKET get() const { return value_; }
    explicit operator bool() const { return value_ != INVALID_SOCKET; }
    void reset() { if (*this) closesocket(std::exchange(value_, INVALID_SOCKET)); }
    void nonblocking() const;
};
using Ipv6Address = std::array<uint8_t, 16>;
struct Endpoint {
    uint32_t address = 0; // IPv4 in network byte order; zero for IPv6
    uint16_t port = 0;   // host byte order
    Ipv6Address address6{};
    bool ipv6 = false;
    uint32_t scope_id = 0; // IPv6 transport zone; never encoded in SOCKS destinations
    static Endpoint v6(Ipv6Address address, uint16_t port = 0);
    bool operator==(const Endpoint&) const = default;
    sockaddr_in sockaddr() const;
    sockaddr_in6 sockaddr6() const;
    std::string ip() const;
    std::string str() const;
};
// Native address conversion preserves IPv6 scope IDs for proxy/relay transport.
Endpoint endpoint_from_sockaddr(const sockaddr* address, size_t size, uint16_t port);
int connect_socket(SOCKET socket, Endpoint destination);
uint32_t parse_ipv4(std::string_view text);
Ipv6Address parse_ipv6(std::string_view text);
bool proxyable_ipv6(const Ipv6Address& address);
uint16_t parse_port(std::string_view text);
struct ProxyConfig {
    std::string host;
    uint16_t port = 0;
    std::string username;
    std::string password;
    bool resolve_each_connection = true;
};
ProxyConfig parse_proxy(std::string_view text);
std::string adapter_name(const ProxyConfig& proxy, bool ipv6);
struct Cidr {
    uint32_t network = 0; // host byte order
    uint8_t prefix = 0;
};
uint32_t prefix_mask(uint8_t prefix);
bool overlaps(Cidr left, Cidr right);
Cidr parse_cidr(std::string_view text);
std::string cidr_text(Cidr cidr);
struct Cidr6 {
    Ipv6Address network{};
    uint8_t prefix = 0;
};
bool overlaps(Cidr6 left, Cidr6 right);
}
