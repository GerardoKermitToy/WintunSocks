#pragma once
#include "common.hpp"
#include <optional>
#include <unordered_map>
namespace ws {
uint16_t read_be16(const uint8_t* p);
void write_be16(uint8_t* p, uint16_t value);
uint16_t internet_checksum(std::span<const uint8_t> data);
// Stateless check: a non-initial fragment identifies the transport only when
// its Fragment Header points directly to TCP/UDP. Use Ipv6PacketFilter for input.
std::optional<uint8_t> ipv6_transport_protocol(std::span<const uint8_t> packet);
// Gate fragments on the first fragment's validated extension chain. Later
// fragments arriving first are held briefly; lwIP still owns actual reassembly.
class Ipv6PacketFilter {
    using Identity = std::array<uint8_t, 36>;
    struct IdentityHash {
        size_t operator()(const Identity& identity) const noexcept;
    };
    struct Datagram {
        size_t header_offset = 0;
        uint8_t next = 0;
        bool allowed = false;
        uint64_t expires = 0;
        std::vector<Bytes> pending;
    };
    std::unordered_map<Identity, Datagram, IdentityHash> datagrams_;
    uint64_t next_expiration_ = UINT64_MAX;
    static size_t discard(Datagram& datagram);
public:
    static constexpr uint64_t timeout_ms = 15000;
    struct Result {
        bool accepted = false, buffered = false;
        size_t discarded = 0; // previously buffered packets expired/rejected
        std::vector<Bytes> pending; // feed AFTER the accepted current packet
    };
    Result inspect(std::span<const uint8_t> packet, uint64_t now);
    size_t expire(uint64_t now);
    uint64_t deadline() const { return next_expiration_; }
};
uint16_t transport_checksum(uint32_t source, uint32_t destination, uint8_t protocol, std::span<const uint8_t> data);
uint16_t transport_checksum(const Endpoint& source, const Endpoint& destination, uint8_t protocol, std::span<const uint8_t> data);
// Build a complete IPv4/IPv6 Port Unreachable for a validated, reassembled UDP
// datagram. Keep the original IP header (including options/extensions) in the quote.
Bytes udp_port_unreachable(std::span<const uint8_t> ip_header, std::span<const uint8_t> datagram);
void udp_port_unreachable(Bytes& reply, std::span<const uint8_t> ip_header, std::span<const uint8_t> datagram);
class IcmpRateLimiter {
    uint64_t updated_ = 0;
    unsigned tokens_ = burst;
public:
    static constexpr unsigned burst = 10;
    static constexpr uint64_t refill_ms = 100;
    bool allow(uint64_t now);
};
Bytes socks_greeting(const ProxyConfig& config);
Bytes socks_auth(const ProxyConfig& config);
Bytes socks_request(uint8_t command, Endpoint destination);
// nullopt means incomplete; throws for malformed replies. Size includes header.
std::optional<size_t> socks_reply_size(std::span<const uint8_t> reply);
struct SocksBoundAddress {
    Endpoint endpoint; // port is set for both numeric addresses and hostnames
    std::string host;  // nonempty means asynchronous IPv4 resolution is needed
};
// Parse only: never perform DNS from a protocol/event-loop callback.
SocksBoundAddress socks_bound_address(std::span<const uint8_t> reply, Endpoint proxy);
constexpr size_t socks_udp_payload_limit(bool ipv6) { return 65507 - (ipv6 ? 22 : 10); }
size_t socks_udp_header(Endpoint destination, size_t payload_size, std::span<uint8_t> output);
Bytes socks_udp_packet(Endpoint destination, std::span<const uint8_t> payload);
struct UdpPacket {
    Endpoint endpoint; // port is set even when host needs asynchronous resolution
    std::span<const uint8_t> payload;
    std::string_view host; // views the input; numeric ATYP=3 addresses are decoded immediately
};
// Parse only: a nonempty host must be resolved without blocking the event loop.
std::optional<UdpPacket> parse_socks_udp(std::span<const uint8_t> packet);
}
