#include "common.hpp"
#include <bcrypt.h>
#include <algorithm>
#include <atomic>
#include <charconv>
#include <iostream>
#include <memory>
#include <mutex>

namespace ws {
std::string error_text(DWORD code) {
    char* buffer = nullptr;
    const auto size = FormatMessageA(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, code, MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), reinterpret_cast<char*>(&buffer), 0, nullptr);
    std::unique_ptr<char, decltype(&LocalFree)> message(buffer, LocalFree);
    std::string result = size && buffer ? std::string(buffer, size) : "Windows error";
    while (!result.empty() && (result.back() == '\r' || result.back() == '\n')) result.pop_back();
    return result + " (" + std::to_string(code) + ")";
}
[[noreturn]] void fail(std::string_view operation, DWORD code) { throw std::runtime_error(std::string(operation) + ": " + error_text(code)); }
[[noreturn]] void socket_fail(std::string_view operation) { fail(operation, static_cast<DWORD>(WSAGetLastError())); }
namespace { std::atomic<bool> logging = true; }
void set_logging_enabled(bool enabled) noexcept { logging.store(enabled); }
bool logging_enabled() noexcept { return logging.load(); }
void log(std::string_view message) {
    if (!logging_enabled()) return;
    static std::mutex mutex;
    std::lock_guard lock(mutex);
    std::cout << message << std::endl;
}
void warn(std::string_view operation, std::string_view message) noexcept {
    if (!logging_enabled()) return;
    try { log("[WARN] " + std::string(operation) + ": " + std::string(message)); } catch (...) {}
}
void warn(std::string_view operation, DWORD code) noexcept {
    if (!logging_enabled()) return;
    try { warn(operation, error_text(code)); } catch (...) {}
}
std::string utf8(std::wstring_view text) {
    if (text.empty()) return {};
    const int length = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    if (!length) fail("WideCharToMultiByte");
    std::string result(length, '\0');
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), result.data(), length, nullptr, nullptr))
        fail("WideCharToMultiByte");
    return result;
}
uint64_t now_ms() { return GetTickCount64(); }
uint32_t random_u32() {
    uint32_t result;
    if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&result), sizeof(result), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        throw std::runtime_error("BCryptGenRandom failed");
    return result;
}
std::wstring widen(std::string_view text) {
    if (text.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (!n) fail("MultiByteToWideChar");
    std::wstring result(n, L'\0');
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), result.data(), n)) fail("MultiByteToWideChar");
    return result;
}
Winsock::Winsock() { WSADATA data{}; if (int e = WSAStartup(MAKEWORD(2, 2), &data)) fail("WSAStartup", e); }
Winsock::~Winsock() { WSACleanup(); }
void Socket::nonblocking() const { u_long mode = 1; if (ioctlsocket(value_, FIONBIO, &mode)) socket_fail("FIONBIO"); }
Endpoint Endpoint::v6(Ipv6Address value, uint16_t port) { return {0, port, value, true}; }
sockaddr_in Endpoint::sockaddr() const {
    if (ipv6) throw std::runtime_error("IPv6 endpoint cannot be used with an IPv4 socket");
    sockaddr_in value{}; value.sin_family = AF_INET; value.sin_addr.s_addr = address; value.sin_port = htons(port); return value;
}
sockaddr_in6 Endpoint::sockaddr6() const {
    if (!ipv6) throw std::runtime_error("IPv4 endpoint cannot be used with an IPv6 socket");
    sockaddr_in6 value{}; value.sin6_family = AF_INET6; value.sin6_port = htons(port); value.sin6_scope_id = scope_id;
    std::copy(address6.begin(), address6.end(), value.sin6_addr.u.Byte);
    return value;
}
std::string Endpoint::ip() const {
    char result[INET6_ADDRSTRLEN]{};
    IN_ADDR addr{};
    addr.S_un.S_addr = address;
    const void* data = ipv6 ? static_cast<const void*>(address6.data()) : static_cast<const void*>(&addr);
    if (!InetNtopA(ipv6 ? AF_INET6 : AF_INET, data, result, sizeof(result))) socket_fail("InetNtop");
    return std::string(result) + (ipv6 && scope_id ? "%" + std::to_string(scope_id) : "");
}
std::string Endpoint::str() const { return (ipv6 ? "[" + ip() + "]" : ip()) + ":" + std::to_string(port); }
uint32_t parse_ipv4(std::string_view text) {
    IN_ADDR address{};
    if (InetPtonA(AF_INET, std::string(text).c_str(), &address) != 1) throw std::runtime_error("Invalid IPv4 address: " + std::string(text));
    return address.s_addr;
}
Ipv6Address parse_ipv6(std::string_view text) {
    IN6_ADDR address{};
    if (InetPtonA(AF_INET6, std::string(text).c_str(), &address) != 1)
        throw std::runtime_error("Invalid IPv6 address (numeric, no scope ID): " + std::string(text));
    Ipv6Address result{};
    std::copy(std::begin(address.u.Byte), std::end(address.u.Byte), result.begin());
    return result;
}
bool proxyable_ipv6(const Ipv6Address& address) {
    // SOCKS5 ATYP=4 carries no zone ID: accept global and unique-local unicast,
    // never link-local, multicast, loopback, unspecified or mapped IPv4.
    return (address[0] & 0xe0) == 0x20 || (address[0] & 0xfe) == 0xfc;
}
bool overlaps(Cidr6 left, Cidr6 right) {
    if (left.prefix > 128 || right.prefix > 128) throw std::runtime_error("IPv6 prefix must be 0..128");
    const auto bits = std::min(left.prefix, right.prefix);
    const size_t whole = bits / 8;
    if (!std::equal(left.network.begin(), left.network.begin() + whole, right.network.begin())) return false;
    const auto remainder = bits % 8;
    return !remainder || ((left.network[whole] ^ right.network[whole]) & (0xff << (8 - remainder))) == 0;
}
Endpoint endpoint_from_sockaddr(const sockaddr* address, size_t size, uint16_t port) {
    if (address && address->sa_family == AF_INET && size >= sizeof(sockaddr_in))
        return {reinterpret_cast<const sockaddr_in*>(address)->sin_addr.s_addr, port};
    if (address && address->sa_family == AF_INET6 && size >= sizeof(sockaddr_in6)) {
        const auto& native = *reinterpret_cast<const sockaddr_in6*>(address);
        Endpoint result = Endpoint::v6({}, port);
        std::copy_n(native.sin6_addr.u.Byte, 16, result.address6.begin());
        result.scope_id = native.sin6_scope_id;
        return result;
    }
    throw std::runtime_error("Invalid native IPv4/IPv6 address");
}
int connect_socket(SOCKET socket, Endpoint destination) {
    if (destination.ipv6) {
        const auto address = destination.sockaddr6();
        return connect(socket, reinterpret_cast<const sockaddr*>(&address), sizeof(address));
    }
    const auto address = destination.sockaddr();
    return connect(socket, reinterpret_cast<const sockaddr*>(&address), sizeof(address));
}
static unsigned number(std::string_view text, unsigned max) {
    unsigned value = 0;
    auto [ptr, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (text.empty() || error != std::errc{} || ptr != text.data() + text.size() || value > max)
        throw std::runtime_error("Invalid number: " + std::string(text));
    return value;
}
uint16_t parse_port(std::string_view text) {
    auto value = number(text, 65535);
    if (!value) throw std::runtime_error("Port must be in 1..65535");
    return static_cast<uint16_t>(value);
}
ProxyConfig parse_proxy(std::string_view text) {
    if (text.starts_with("socks5://")) text.remove_prefix(9);
    constexpr auto expected = "Expected [socks5://]hostname:port, IPv4:port or [IPv6]:port";
    if (text.empty() || text.find('\0') != text.npos || text.find_first_of("/@\\?# \r\n\t") != text.npos)
        throw std::runtime_error(expected);
    std::string_view host, port;
    if (text.front() == '[') {
        const auto close = text.find(']');
        if (close == text.npos || close + 1 >= text.size() || text[close + 1] != ':') throw std::runtime_error(expected);
        host = text.substr(1, close - 1); port = text.substr(close + 2);
        const auto scope = host.find('%');
        (void)parse_ipv6(host.substr(0, scope));
        if (scope != host.npos && !number(host.substr(scope + 1), 0xffffffffu))
            throw std::runtime_error("IPv6 scope ID must be a nonzero numeric interface index");
    } else {
        const auto colon = text.find(':');
        if (colon == text.npos || !colon || text.find(':', colon + 1) != text.npos || text.find_first_of("[]%") != text.npos)
            throw std::runtime_error(expected);
        host = text.substr(0, colon); port = text.substr(colon + 1);
    }
    return {std::string(host), parse_port(port), {}, {}};
}
std::string adapter_name(const ProxyConfig& proxy, bool ipv6) {
    std::string name;
    // Регистр адреса не должен разделять события одного экземпляра Wintun.
    for (unsigned char c : proxy.host) {
        if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c - 'A' + 'a');
        const bool safe = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || c == '-';
        name.push_back(safe ? static_cast<char>(c) : '_');
    }
    if (name.size() > 100) name.resize(100);
    name += "_" + std::to_string(proxy.port);
    if (ipv6 || !proxy.username.empty() || !proxy.password.empty()) {
        // CRC32/IEEE от UTF-8 логина, NUL, пароля, NUL и байта IPv6 (0/1).
        uint32_t checksum = 0xffffffffu;
        const auto update = [&](std::string_view text) {
            for (unsigned char byte : text) {
                checksum ^= byte;
                for (unsigned bit = 0; bit < 8; ++bit)
                    checksum = (checksum >> 1) ^ (0xedb88320u & (0u - (checksum & 1u)));
            }
        };
        update(proxy.username);
        update(std::string_view("\0", 1));
        update(proxy.password);
        update(std::string_view(ipv6 ? "\0\1" : "\0\0", 2));
        checksum = ~checksum;
        name.push_back('_');
        for (int shift = 28; shift >= 0; shift -= 4)
            name.push_back("0123456789ABCDEF"[(checksum >> shift) & 0xfu]);
    }
    return name;
}
uint32_t prefix_mask(uint8_t prefix) {
    if (prefix > 32) throw std::runtime_error("IPv4 prefix must be 0..32");
    return prefix ? (0xffffffffu << (32 - prefix)) : 0;
}
bool overlaps(Cidr a, Cidr b) { const auto mask = prefix_mask(std::min(a.prefix, b.prefix)); return (a.network & mask) == (b.network & mask); }
Cidr parse_cidr(std::string_view text) {
    auto slash = text.find('/');
    const auto prefix = slash == text.npos ? 32 : number(text.substr(slash + 1), 32);
    auto address = ntohl(parse_ipv4(text.substr(0, slash)));
    return {address & prefix_mask(static_cast<uint8_t>(prefix)), static_cast<uint8_t>(prefix)};
}
std::string cidr_text(Cidr cidr) { return Endpoint{htonl(cidr.network), 0}.ip() + "/" + std::to_string(cidr.prefix); }
}
