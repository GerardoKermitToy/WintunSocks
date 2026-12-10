#include "protocol.hpp"
#include "storage.hpp"
#include <algorithm>
#include <cstring>
namespace ws {
uint16_t read_be16(const uint8_t* p) { return static_cast<uint16_t>((p[0] << 8) | p[1]); }
void write_be16(uint8_t* p, uint16_t v) { p[0] = static_cast<uint8_t>(v >> 8); p[1] = static_cast<uint8_t>(v); }
static uint32_t checksum_sum(std::span<const uint8_t> data, uint32_t sum = 0) {
    size_t i = 0;
    for (; i + 1 < data.size(); i += 2) sum += read_be16(data.data() + i);
    if (i < data.size()) sum += static_cast<uint32_t>(data[i]) << 8;
    return sum;
}
static uint16_t checksum_finish(uint32_t sum) { while (sum >> 16) sum = (sum & 65535) + (sum >> 16); return static_cast<uint16_t>(~sum); }
uint16_t internet_checksum(std::span<const uint8_t> data) { return checksum_finish(checksum_sum(data)); }
uint16_t transport_checksum(uint32_t source, uint32_t destination, uint8_t protocol, std::span<const uint8_t> data) {
    uint8_t pseudo[12]{};
    memcpy(pseudo, &source, 4); memcpy(pseudo + 4, &destination, 4);
    pseudo[9] = protocol; write_be16(pseudo + 10, static_cast<uint16_t>(data.size()));
    return checksum_finish(checksum_sum(data, checksum_sum(pseudo)));
}
uint16_t transport_checksum(const Endpoint& source, const Endpoint& destination, uint8_t protocol, std::span<const uint8_t> data) {
    if (source.ipv6 != destination.ipv6) throw std::runtime_error("Checksum address families differ");
    if (!source.ipv6) return transport_checksum(source.address, destination.address, protocol, data);
    uint8_t pseudo[40]{};
    memcpy(pseudo, source.address6.data(), 16); memcpy(pseudo + 16, destination.address6.data(), 16);
    const auto length = htonl(static_cast<uint32_t>(data.size()));
    memcpy(pseudo + 32, &length, 4); pseudo[39] = protocol;
    return checksum_finish(checksum_sum(data, checksum_sum(pseudo)));
}
namespace {
struct Ipv6Headers {
    bool valid = false;
    std::optional<uint8_t> protocol;
    size_t fragment = 0;
    uint16_t fragment_bits = 0;
};
Ipv6Headers ipv6_headers(std::span<const uint8_t> packet) {
    if (packet.size() < 40 || packet.size() > 65535 || (packet[0] >> 4) != 6 ||
        size_t(read_be16(packet.data() + 4)) + 40 != packet.size()) return {};
    Ipv6Headers result;
    uint8_t next = packet[6];
    size_t offset = 40;
    for (;;) {
        if (next == 6 || next == 17) {
            result.valid = true; result.protocol = next; return result;
        }
        if (offset + 8 > packet.size()) return result;
        const auto following = packet[offset];
        if (next == 44) {
            if (result.fragment) return result; // nested Fragment Headers
            result.fragment = offset;
            result.fragment_bits = read_be16(packet.data() + offset + 2);
            const auto data_size = packet.size() - offset - 8;
            if ((result.fragment_bits & 1) && (data_size % 8)) return result;
            if ((result.fragment_bits & 0xfff8) + data_size > 65535 - offset) return result;
            if (result.fragment_bits & 0xfff8) {
                // The transport header is not present here. Only a validated
                // first fragment can authorize an extension chain in this case.
                result.valid = true; return result;
            }
            offset += 8;
        } else if (next == 0 || next == 43 || next == 60) {
            const size_t length = (size_t(packet[offset + 1]) + 1) * 8;
            if (length > packet.size() - offset) return result;
            offset += length;
        } else return result;
        next = following;
    }
}
bool ipv6_supported_header(uint8_t next) {
    return next == 6 || next == 17 || next == 0 || next == 43 || next == 60;
}
}
std::optional<uint8_t> ipv6_transport_protocol(std::span<const uint8_t> packet) {
    const auto headers = ipv6_headers(packet);
    if (!headers.valid) return std::nullopt;
    if (headers.protocol) return headers.protocol;
    const auto next = packet[headers.fragment];
    return next == 6 || next == 17 ? std::optional<uint8_t>(next) : std::nullopt;
}
size_t Ipv6PacketFilter::IdentityHash::operator()(const Identity& identity) const noexcept {
    size_t hash = 2166136261u;
    // Mix every byte: MSVC's power-of-two bucket mask must see the high bytes
    // of a network-order fragment ID, not just its usually unchanged low byte.
    for (const auto byte : identity) hash = (hash ^ byte) * size_t(16777619u);
    return hash;
}
size_t Ipv6PacketFilter::discard(Datagram& datagram) {
    const auto count = datagram.pending.size();
    datagram.pending.clear();
    return count;
}
size_t Ipv6PacketFilter::expire(uint64_t now) {
    if (now < next_expiration_) return 0;
    size_t count = 0;
    next_expiration_ = UINT64_MAX;
    std::erase_if(datagrams_, [&](auto& entry) {
        auto& datagram = entry.second;
        if (now < datagram.expires) {
            next_expiration_ = std::min(next_expiration_, datagram.expires);
            return false;
        }
        count += discard(datagram); return true;
    });
    // Reclaim a historical bucket peak even if newer identities keep arriving.
    // Node transfer keeps live Datagram objects and their pending packets intact.
    compact_hash(datagrams_);
    return count;
}
Ipv6PacketFilter::Result Ipv6PacketFilter::inspect(std::span<const uint8_t> packet, uint64_t now) {
    Result result;
    result.discarded = expire(now);
    const auto headers = ipv6_headers(packet);
    // Non-fragmented and atomic-fragment packets have no shared fragment state
    // (RFC 6946). In particular, an atomic fragment cannot release a queued tail.
    if (!headers.fragment || !(headers.fragment_bits & 0xfff9)) {
        result.accepted = headers.valid && headers.protocol.has_value();
        return result;
    }
    std::array<uint8_t, 36> identity{};
    std::copy_n(packet.data() + 8, 32, identity.begin());
    std::copy_n(packet.data() + headers.fragment + 4, 4, identity.begin() + 32);
    auto it = datagrams_.find(identity);
    const auto next = packet[headers.fragment];
    const bool initial = !(headers.fragment_bits & 0xfff8);
    if (!headers.valid || !ipv6_supported_header(next) || (initial && !headers.protocol)) {
        if (it != datagrams_.end()) {
            result.discarded += discard(it->second);
            datagrams_.erase(it);
        }
        return result;
    }
    if (it == datagrams_.end()) {
        it = datagrams_.try_emplace(identity, Datagram{headers.fragment, next, false, now + timeout_ms, {}}).first;
        next_expiration_ = std::min(next_expiration_, it->second.expires);
    }
    auto& datagram = it->second;
    if (datagram.header_offset != headers.fragment || datagram.next != next) {
        // These fields must agree across a datagram. Do not let another header
        // chain borrow permission from a first fragment with the same identity.
        result.discarded += discard(datagram);
        datagrams_.erase(it);
        return result;
    }
    if (initial) {
        if (!datagram.allowed) datagram.expires = now + timeout_ms;
        datagram.allowed = true;
        result.accepted = true;
        result.pending.swap(datagram.pending);
    } else if (datagram.allowed) result.accepted = true;
    else {
        datagram.pending.emplace_back(packet.begin(), packet.end());
        result.buffered = true;
    }
    return result;
}
Bytes udp_port_unreachable(std::span<const uint8_t> ip_header, std::span<const uint8_t> datagram) {
    Bytes reply; udp_port_unreachable(reply, ip_header, datagram); return reply;
}
void udp_port_unreachable(Bytes& reply, std::span<const uint8_t> ip_header, std::span<const uint8_t> datagram) {
    const bool ipv6 = !ip_header.empty() && (ip_header[0] >> 4) == 6;
    const size_t header_size = ipv6 ? 40 : 20;
    if (ip_header.size() < header_size || (ip_header[0] >> 4) != (ipv6 ? 6 : 4) ||
        (!ipv6 && size_t(ip_header[0] & 15) * 4 != ip_header.size()) || datagram.size() < 8)
        throw std::runtime_error("Invalid UDP error quote");
    // RFC 1812 / RFC 4443: include as much as fits in 576 / 1280 bytes without
    // fragmenting the error. All unused ICMP fields are zero-initialized.
    const size_t quote_size = std::min(ip_header.size() + datagram.size(), (ipv6 ? 1280 : 576) - header_size - 8);
    reply.assign(header_size + 8 + quote_size, 0);
    auto icmp = std::span(reply).subspan(header_size);
    icmp[0] = ipv6 ? 1 : 3; icmp[1] = ipv6 ? 4 : 3;
    const auto quoted_header = std::min(ip_header.size(), quote_size);
    std::copy_n(ip_header.begin(), quoted_header, icmp.begin() + 8);
    std::copy_n(datagram.begin(), quote_size - quoted_header, icmp.begin() + 8 + static_cast<ptrdiff_t>(quoted_header));
    if (ipv6) {
        reply[0] = 0x60; reply[6] = 58; reply[7] = 64;
        write_be16(reply.data() + 4, static_cast<uint16_t>(icmp.size()));
        std::copy_n(ip_header.data() + 24, 16, reply.data() + 8);
        std::copy_n(ip_header.data() + 8, 16, reply.data() + 24);
        Ipv6Address source{}, target{};
        std::copy_n(reply.data() + 8, 16, source.begin());
        std::copy_n(reply.data() + 24, 16, target.begin());
        write_be16(icmp.data() + 2, transport_checksum(Endpoint::v6(source), Endpoint::v6(target), 58, icmp));
    } else {
        reply[0] = 0x45; reply[8] = 64; reply[9] = 1;
        write_be16(reply.data() + 2, static_cast<uint16_t>(reply.size()));
        std::copy_n(ip_header.data() + 16, 4, reply.data() + 12);
        std::copy_n(ip_header.data() + 12, 4, reply.data() + 16);
        write_be16(icmp.data() + 2, internet_checksum(icmp));
        write_be16(reply.data() + 10, internet_checksum(std::span(reply).first(header_size)));
    }
}
bool IcmpRateLimiter::allow(uint64_t now) {
    if (now >= updated_) {
        const auto refill = (now - updated_) / refill_ms;
        if (refill) {
            tokens_ = static_cast<unsigned>(std::min<uint64_t>(burst, tokens_ + refill));
            updated_ += refill * refill_ms;
        }
    }
    if (!tokens_) return false;
    --tokens_; return true;
}
Bytes socks_greeting(const ProxyConfig& config) { return {5, 1, static_cast<uint8_t>(config.username.empty() ? 0 : 2)}; }
Bytes socks_auth(const ProxyConfig& config) {
    if (config.username.empty() || config.username.size() > 255 || config.password.size() > 255)
        throw std::runtime_error("SOCKS credentials: username 1..255 bytes, password 0..255 bytes");
    Bytes result{1, static_cast<uint8_t>(config.username.size())};
    result.insert(result.end(), config.username.begin(), config.username.end());
    result.push_back(static_cast<uint8_t>(config.password.size()));
    result.insert(result.end(), config.password.begin(), config.password.end());
    return result;
}
Bytes socks_request(uint8_t command, Endpoint destination) {
    const size_t address_size = destination.ipv6 ? 16 : 4;
    Bytes result(6 + address_size);
    result[0] = 5; result[1] = command; result[3] = destination.ipv6 ? 4 : 1;
    if (destination.ipv6) memcpy(result.data() + 4, destination.address6.data(), 16);
    else memcpy(result.data() + 4, &destination.address, 4);
    write_be16(result.data() + 4 + address_size, destination.port);
    return result;
}
std::optional<size_t> socks_reply_size(std::span<const uint8_t> reply) {
    if (reply.size() < 4) return std::nullopt;
    if (reply[0] != 5 || reply[2] != 0) throw std::runtime_error("Malformed SOCKS5 reply");
    if (reply[1] != 0) throw std::runtime_error("SOCKS5 command rejected, REP=" + std::to_string(reply[1]));
    size_t size;
    switch (reply[3]) {
    case 1: size = 10; break;
    case 4: size = 22; break;
    case 3:
        if (reply.size() < 5) return std::nullopt;
        if (!reply[4]) throw std::runtime_error("Empty SOCKS5 domain");
        size = 7 + reply[4]; break;
    default: throw std::runtime_error("Unknown SOCKS5 address type");
    }
    return reply.size() >= size ? std::optional<size_t>(size) : std::nullopt;
}
SocksBoundAddress socks_bound_address(std::span<const uint8_t> reply, Endpoint proxy) {
    auto size = socks_reply_size(reply);
    if (!size) throw std::runtime_error("Truncated SOCKS5 reply");
    const auto port = read_be16(reply.data() + *size - 2);
    if (!port) throw std::runtime_error("SOCKS5 UDP relay returned port zero");
    if (reply[3] == 1) {
        uint32_t address;
        memcpy(&address, reply.data() + 4, 4);
        auto endpoint = address ? Endpoint{address, port} : proxy;
        endpoint.port = port;
        return {endpoint, {}};
    }
    if (reply[3] == 3) {
        std::string host(reinterpret_cast<const char*>(reply.data() + 5), reply[4]);
        if (host.find('\0') != host.npos) throw std::runtime_error("SOCKS5 UDP relay hostname contains NUL");
        return {{0, port}, std::move(host)};
    }
    Ipv6Address address{};
    std::copy_n(reply.data() + 4, 16, address.begin());
    auto endpoint = address == Ipv6Address{} ? proxy : Endpoint::v6(address);
    endpoint.port = port;
    // A SOCKS IPv6 address has no zone. A link-local relay on the proxy's
    // original interface uses that proxy's zone when one was specified.
    if (endpoint.ipv6 && endpoint.address6[0] == 0xfe && (endpoint.address6[1] & 0xc0) == 0x80)
        endpoint.scope_id = proxy.scope_id;
    return {endpoint, {}};
}
size_t socks_udp_header(Endpoint destination, size_t payload_size, std::span<uint8_t> output) {
    const size_t header = destination.ipv6 ? 22 : 10;
    // Keep the conservative IPv4-compatible bound for either transport family.
    if (payload_size > socks_udp_payload_limit(destination.ipv6)) throw std::runtime_error("UDP payload exceeds SOCKS5/IPv4 datagram limit");
    if (output.size() < header) throw std::runtime_error("SOCKS5 UDP header buffer is too small");
    std::fill_n(output.begin(), header, uint8_t{0});
    output[3] = destination.ipv6 ? 4 : 1;
    if (destination.ipv6) memcpy(output.data() + 4, destination.address6.data(), 16);
    else memcpy(output.data() + 4, &destination.address, 4);
    write_be16(output.data() + header - 2, destination.port);
    return header;
}
Bytes socks_udp_packet(Endpoint destination, std::span<const uint8_t> payload) {
    std::array<uint8_t, 22> prefix;
    const auto header = socks_udp_header(destination, payload.size(), prefix);
    Bytes packet(header + payload.size());
    std::copy_n(prefix.begin(), header, packet.begin());
    std::copy(payload.begin(), payload.end(), packet.begin() + static_cast<ptrdiff_t>(header));
    return packet;
}
std::optional<UdpPacket> parse_socks_udp(std::span<const uint8_t> packet) {
    // RFC 1928: RSV=0, FRAG=0. SOCKS-level fragments are deliberately unsupported.
    if (packet.size() < 4 || packet[0] || packet[1] || packet[2]) return std::nullopt;
    const size_t header = packet[3] == 1 ? 10 : packet[3] == 4 ? 22 :
        packet[3] == 3 && packet.size() >= 5 && packet[4] ? 7 + size_t(packet[4]) : 0;
    if (!header || packet.size() < header) return std::nullopt;
    Endpoint endpoint;
    std::string_view host;
    if (packet[3] == 3) {
        host = {reinterpret_cast<const char*>(packet.data() + 5), packet[4]};
        if (host.find('\0') != host.npos) return std::nullopt;
        // InetPton never performs DNS. A SOCKS domain is at most 255 bytes.
        std::array<char, 256> text{};
        std::copy(host.begin(), host.end(), text.begin());
        if (InetPtonA(AF_INET, text.data(), &endpoint.address) == 1) host = {};
        else if (InetPtonA(AF_INET6, text.data(), endpoint.address6.data()) == 1) {
            endpoint.ipv6 = true; host = {};
        }
    } else if (packet[3] == 4) {
        endpoint.ipv6 = true;
        memcpy(endpoint.address6.data(), packet.data() + 4, 16);
    } else memcpy(&endpoint.address, packet.data() + 4, 4);
    endpoint.port = read_be16(packet.data() + header - 2);
    if (!endpoint.port) return std::nullopt;
    return UdpPacket{endpoint, packet.subspan(header), host};
}
}
