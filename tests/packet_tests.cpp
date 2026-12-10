#include "protocol.hpp"
extern "C" {
#include "lwip/init.h"
#include "lwip/ip.h"
#include "lwip/ip6.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/tcp.h"
#include "lwip/udp.h"
#include "lwip/memp.h"
}
#include <algorithm>
#include <cstring>
#include <functional>

namespace {
using Check = std::function<void(bool, const char*)>;
ws::Endpoint source() { return ws::Endpoint::v6(ws::parse_ipv6("fd12:3456::1"), 12345); }
ws::Endpoint destination() { return ws::Endpoint::v6(ws::parse_ipv6("2001:db8::53"), 53); }
ws::Bytes fragment(std::span<const uint8_t> data, uint16_t bits, uint32_t id, uint8_t next = 60, bool hop_options = false) {
    const size_t header = hop_options ? 48 : 40;
    ws::Bytes packet(header + 8 + data.size());
    packet[0] = 0x60; packet[6] = hop_options ? 0 : 44; packet[7] = 64;
    ws::write_be16(packet.data() + 4, static_cast<uint16_t>(packet.size() - 40));
    const auto from = source(), to = destination();
    std::copy(from.address6.begin(), from.address6.end(), packet.begin() + 8);
    std::copy(to.address6.begin(), to.address6.end(), packet.begin() + 24);
    if (hop_options) packet[40] = 44; // remaining option bytes are Pad1
    packet[header] = next;
    ws::write_be16(packet.data() + header + 2, bits);
    for (size_t i = 0; i < 4; ++i) packet[header + 4 + i] = static_cast<uint8_t>(id >> (24 - 8 * i));
    std::copy(data.begin(), data.end(), packet.begin() + static_cast<ptrdiff_t>(header + 8));
    return packet;
}
struct Fragments { ws::Bytes first, last, atomic; };
Fragments datagram(uint32_t id, uint8_t protocol = 17, bool hop_options = false, bool destination_options = true) {
    const auto from = source(), to = destination();
    ws::Bytes transport(protocol == 17 ? 24 : 40);
    ws::write_be16(transport.data(), from.port); ws::write_be16(transport.data() + 2, to.port);
    if (protocol == 17) ws::write_be16(transport.data() + 4, static_cast<uint16_t>(transport.size()));
    else { transport[12] = 0x50; transport[13] = 2; } // complete TCP header with SYN
    const size_t header = protocol == 17 ? 8 : 20;
    for (size_t i = header; i < transport.size(); ++i) transport[i] = static_cast<uint8_t>(i);
    const auto checksum = ws::transport_checksum(from, to, protocol, transport);
    ws::write_be16(transport.data() + (protocol == 17 ? 6 : 16), checksum ? checksum : 0xffff);
    ws::Bytes data(destination_options ? 8 : 0);
    if (destination_options) data[0] = protocol;
    data.insert(data.end(), transport.begin(), transport.end());
    const size_t split = data.size() - 16;
    const uint8_t next = destination_options ? 60 : protocol;
    return {fragment(std::span(data).first(split), 1, id, next, hop_options),
        fragment(std::span(data).subspan(split), static_cast<uint16_t>(split), id, next, hop_options),
        fragment(data, 0, id, next, hop_options)};
}
void test_admission(const Check& check) {
    for (const uint8_t protocol : {uint8_t(6), uint8_t(17)}) {
        for (const bool options : {false, true}) {
            const auto bytes = datagram(1, protocol, options);
            check(ws::ipv6_transport_protocol(bytes.first) == protocol, "first fragment resolves transport after Destination Options");
            check(!ws::ipv6_transport_protocol(bytes.last), "stateless filter cannot infer a later fragment's extension chain");
            ws::Ipv6PacketFilter filter;
            auto first = filter.inspect(bytes.first, 0);
            check(first.accepted && !first.buffered && first.pending.empty(), "validated first fragment admitted");
            check(filter.inspect(bytes.last, 1).accepted, "later fragment with Destination Options admitted by datagram identity");

            ws::Ipv6PacketFilter reordered;
            auto last = reordered.inspect(bytes.last, 0);
            check(!last.accepted && last.buffered && last.pending.empty(), "out-of-order tail held until first fragment");
            first = reordered.inspect(bytes.first, 1);
            check(first.accepted && first.pending == std::vector<ws::Bytes>{bytes.last}, "first fragment releases original held tail");
            check(reordered.inspect(bytes.first, 2).pending.empty(), "held fragments released only once");
        }
    }
    for (const uint8_t protocol : {uint8_t(6), uint8_t(17)}) {
        const auto bytes = datagram(2, protocol, false, false);
        ws::Ipv6PacketFilter filter;
        check(filter.inspect(bytes.last, 0).buffered, "direct TCP/UDP tails also wait for first fragment");
        check(filter.inspect(bytes.first, 1).pending.size() == 1, "direct TCP/UDP fragment chain still admitted");
    }
    const auto bytes = datagram(3);
    for (const size_t address_byte : {size_t(23), size_t(39), size_t(47)}) {
        ws::Ipv6PacketFilter filter;
        check(filter.inspect(bytes.last, 0).buffered, "prepare identity-isolated pending tail");
        auto other = bytes.first; other[address_byte] ^= 1;
        auto result = filter.inspect(other, 1);
        check(result.accepted && result.pending.empty(), "other source, destination or ID cannot release pending tail");
        check(filter.inspect(bytes.first, 2).pending.size() == 1, "correct datagram identity releases pending tail");
    }
    for (const bool altered_offset : {false, true}) {
        ws::Ipv6PacketFilter filter;
        check(filter.inspect(bytes.last, 0).buffered, "prepare pending tail with header-chain identity");
        auto other = altered_offset ? datagram(3, 17, true).first : datagram(3, 17, false, false).first;
        const auto result = filter.inspect(other, 1);
        check(!result.accepted && !result.buffered && result.discarded == 1,
            "inconsistent Fragment Header position or Next Header rejected");
    }
    {
        ws::Ipv6PacketFilter filter;
        check(filter.inspect(bytes.last, 0).buffered, "prepare tail before atomic fragment");
        auto atomic = filter.inspect(bytes.atomic, 1);
        check(atomic.accepted && atomic.pending.empty(), "atomic fragment does not release another datagram's tail");
        check(filter.inspect(bytes.first, 2).pending.size() == 1, "atomic fragment leaves pending fragmented datagram intact");
    }
}
void test_rejections(const Check& check) {
    const auto bytes = datagram(10);
    for (const uint8_t next : {uint8_t(58), uint8_t(44), uint8_t(59), uint8_t(50)}) {
        ws::Ipv6PacketFilter filter;
        check(filter.inspect(bytes.last, 0).buffered, "prepare tail before rejected initial transport");
        auto first = bytes.first; first[48] = next;
        const auto rejected = filter.inspect(first, 1);
        check(!rejected.accepted && !rejected.buffered && rejected.pending.empty() && rejected.discarded == 1,
            "ICMP, nested fragments, no-next-header and ESP cannot release held tails");
        check(!filter.inspect(bytes.last, 2).accepted, "rejected first fragment grants no permission to later fragments");
    }
    {
        ws::Ipv6PacketFilter filter;
        check(filter.inspect(bytes.last, 0).buffered, "prepare tail before truncated extension header");
        auto first = bytes.first; first[49] = 3;
        auto rejected = filter.inspect(first, 1);
        check(!rejected.accepted && rejected.discarded == 1, "truncated first-fragment extension chain discards pending tail");
    }
    {
        ws::Ipv6PacketFilter filter;
        auto first = bytes.first;
        first.pop_back(); ws::write_be16(first.data() + 4, static_cast<uint16_t>(first.size() - 40));
        check(!filter.inspect(first, 0).accepted, "non-final fragment length must be a multiple of eight");
        auto later = bytes.last;
        ws::write_be16(later.data() + 42, 0xfff8);
        check(!filter.inspect(later, 0).buffered, "fragment range must fit a non-jumbo IPv6 packet");
        check(!filter.inspect(ws::Bytes(39), 0).accepted, "short IPv6 input rejected without fragment state");
        later = bytes.last; ++later[5];
        check(!filter.inspect(later, 0).buffered, "wrong IPv6 payload length rejected without fragment state");
    }
}
void test_fragment_retention(const Check& check) {
    const auto bytes = datagram(20);
    {
        ws::Ipv6PacketFilter filter;
        check(filter.inspect(bytes.last, 0).buffered, "prepare timed pending tail");
        check(filter.expire(ws::Ipv6PacketFilter::timeout_ms - 1) == 0, "pending tail survives until deadline");
        check(filter.expire(ws::Ipv6PacketFilter::timeout_ms) == 1, "pending tail expires at deadline");
        check(filter.expire(ws::Ipv6PacketFilter::timeout_ms) == 0, "expired fragment counted once");
        check(filter.inspect(bytes.first, ws::Ipv6PacketFilter::timeout_ms).pending.empty(), "expired tail is not released");
    }
    {
        ws::Ipv6PacketFilter filter;
        check(filter.inspect(bytes.last, 0).buffered, "prepare delayed first fragment");
        check(filter.inspect(bytes.first, ws::Ipv6PacketFilter::timeout_ms - 1).pending.size() == 1, "late first fragment releases tail");
        check(filter.inspect(bytes.last, ws::Ipv6PacketFilter::timeout_ms).accepted, "admission lifetime restarts when first fragment reaches stack");
        check(filter.inspect(bytes.last, 2 * ws::Ipv6PacketFilter::timeout_ms - 1).buffered, "old admission expires instead of authorizing ID reuse");
    }
    {
        ws::Ipv6PacketFilter filter;
        constexpr uint32_t count = 600;
        for (uint32_t i = 0; i < count; ++i) {
            const auto result = filter.inspect(datagram(i).last, 0);
            check(result.buffered && result.discarded == 0, "fragment identities grow beyond the former 64-datagram quota without eviction");
        }
        for (uint32_t i = 0; i < count; ++i) {
            const auto complete = datagram(i);
            const auto result = filter.inspect(complete.first, 1);
            check(result.accepted && result.pending == std::vector<ws::Bytes>{complete.last}, "all retained identities release their original tails");
        }
    }
    {
        ws::Ipv6PacketFilter filter;
        for (uint32_t i = 0; i < 200; ++i) {
            const auto complete = datagram(i);
            check(filter.inspect(complete.first, i).accepted && filter.inspect(complete.last, i).accepted,
                "completed traffic is not rate-limited by retained admission entries");
        }
    }
    {
        ws::Ipv6PacketFilter filter;
        constexpr size_t count = 600;
        for (size_t i = 0; i < count; ++i)
            check(filter.inspect(bytes.last, 0).buffered, "one datagram can retain more than the former 256 pending packets");
        const auto released = filter.inspect(bytes.first, 1);
        check(released.pending.size() == count, "all queued fragments are released without a packet-count cap");
        for (const auto& packet : released.pending) check(packet == bytes.last, "unbounded pending queue preserves packet contents");
        check(filter.inspect(datagram(21).last, 2).buffered, "pending queue remains usable after release");
    }
    {
        // Rehashing may relocate table nodes/iterators, never identity or tails.
        ws::Ipv6PacketFilter filter;
        constexpr uint32_t count = 4096;
        for (uint32_t i = 0; i < count; ++i)
            check(filter.inspect(datagram(i).last, i % 7).buffered, "hashed fragment table retains all identities through rehashing");
        for (uint32_t i = 0; i < count; ++i) {
            const auto complete = datagram(i);
            check(filter.inspect(complete.first, 100).pending == std::vector<ws::Bytes>{complete.last}, "hashed lookup returns only the exact fragment identity");
        }
        check(filter.expire(ws::Ipv6PacketFilter::timeout_ms + 100) == 0, "released fragment metadata expires without counting delivered tails");
        check(filter.inspect(datagram(0).last, ws::Ipv6PacketFilter::timeout_ms + 100).buffered, "empty fragment table can regrow after releasing buckets");
    }
    {
        // Extending one first-fragment lifetime must not postpone the older
        // pending datagram's original deadline in the expiration fast path.
        ws::Ipv6PacketFilter filter;
        check(filter.inspect(datagram(100).last, 0).buffered, "first expiring pending identity");
        check(filter.inspect(datagram(101).last, 10).buffered, "second expiring pending identity");
        check(filter.inspect(datagram(100).first, 100).accepted, "initial fragment extends only its identity lifetime");
        check(filter.expire(ws::Ipv6PacketFilter::timeout_ms) == 0, "extended metadata does not expire at the old deadline");
        check(filter.expire(ws::Ipv6PacketFilter::timeout_ms + 10) == 1, "minimum-deadline recomputation still expires the other identity exactly");
        check(filter.inspect(datagram(100).last, ws::Ipv6PacketFilter::timeout_ms + 99).accepted, "extended identity remains admitted before its own deadline");
    }
    {
        ws::Ipv6PacketFilter filter;
        const auto large = fragment(ws::Bytes(60000), 16, 20);
        constexpr size_t count = 20;
        for (size_t i = 0; i < count; ++i) check(filter.inspect(large, 0).buffered, "fragment memory grows beyond the former 256 KiB quota");
        const auto released = filter.inspect(bytes.first, 1);
        check(released.pending.size() == count, "all large pending packets released without a byte quota");
        for (const auto& packet : released.pending) check(packet == large, "large held fragments retain their contents");
        check(filter.inspect(fragment(ws::Bytes(60000), 16, 21), 2).buffered, "large pending queue remains usable after release");
    }
}
ws::Bytes udp_datagram(bool ipv6, size_t payload_size, bool options = false) {
    const auto from = ipv6 ? source() : ws::Endpoint{ws::parse_ipv4("192.0.2.10"), 12345};
    const auto to = ipv6 ? destination() : ws::Endpoint{ws::parse_ipv4("198.51.100.53"), 53};
    const size_t header = (ipv6 ? 40 : 20) + (options ? (ipv6 ? 8 : 4) : 0);
    ws::Bytes bytes(header + 8 + payload_size);
    if (ipv6) {
        bytes[0] = 0x60; bytes[6] = options ? 60 : 17; bytes[7] = 37;
        ws::write_be16(bytes.data() + 4, static_cast<uint16_t>(bytes.size() - 40));
        std::copy(from.address6.begin(), from.address6.end(), bytes.begin() + 8);
        std::copy(to.address6.begin(), to.address6.end(), bytes.begin() + 24);
        if (options) bytes[40] = 17; // Destination Options, containing only Pad1
    } else {
        bytes[0] = static_cast<uint8_t>(0x40 | (header / 4)); bytes[8] = 37; bytes[9] = 17;
        ws::write_be16(bytes.data() + 2, static_cast<uint16_t>(bytes.size()));
        ws::write_be16(bytes.data() + 4, 0x1234); ws::write_be16(bytes.data() + 6, 0x4000);
        memcpy(bytes.data() + 12, &from.address, 4); memcpy(bytes.data() + 16, &to.address, 4);
        if (options) { bytes[20] = 1; bytes[21] = 1; } // NOP, NOP, EOL, padding
        ws::write_be16(bytes.data() + 10, ws::internet_checksum(std::span(bytes).first(header)));
    }
    auto udp = std::span(bytes).subspan(header);
    ws::write_be16(udp.data(), from.port); ws::write_be16(udp.data() + 2, to.port);
    ws::write_be16(udp.data() + 4, static_cast<uint16_t>(udp.size()));
    for (size_t i = 8; i < udp.size(); ++i) udp[i] = static_cast<uint8_t>(i);
    const auto checksum = ws::transport_checksum(from, to, 17, udp);
    ws::write_be16(udp.data() + 6, checksum ? checksum : 0xffff);
    return bytes;
}
void check_icmp_reply(const Check& check, std::span<const uint8_t> original, size_t header, std::span<const uint8_t> reply) {
    const bool ipv6 = (original[0] >> 4) == 6;
    const size_t outer = ipv6 ? 40 : 20;
    check(reply.size() == std::min(original.size() + outer + 8, size_t(ipv6 ? 1280 : 576)),
        "ICMP quote includes as much original packet as fits in the family limit");
    check((reply[0] >> 4) == (ipv6 ? 6 : 4) && reply[ipv6 ? 6 : 9] == (ipv6 ? 58 : 1),
        "ICMP reply has the matching IP version and protocol");
    const auto icmp = reply.subspan(outer);
    check(icmp[0] == (ipv6 ? 1 : 3) && icmp[1] == (ipv6 ? 4 : 3), "standard ICMP Port Unreachable type and code");
    check(icmp[4] == 0 && icmp[5] == 0 && icmp[6] == 0 && icmp[7] == 0, "unused ICMP fields are zero");
    check(std::equal(icmp.begin() + 8, icmp.end(), original.begin()), "original IP header and UDP bytes quoted exactly");
    check(ws::read_be16(icmp.data() + 8 + header) == 12345 && ws::read_be16(icmp.data() + 10 + header) == 53,
        "quoted UDP ports identify the original local socket and target");
    if (ipv6) {
        check(std::equal(reply.begin() + 8, reply.begin() + 24, original.begin() + 24) &&
            std::equal(reply.begin() + 24, reply.begin() + 40, original.begin() + 8), "ICMPv6 reverses the original addresses");
        check(ws::read_be16(reply.data() + 4) == icmp.size(), "ICMPv6 payload length is exact");
        check(ws::transport_checksum(destination(), source(), 58, icmp) == 0, "ICMPv6 checksum includes reversed IPv6 pseudo-header");
    } else {
        check(reply[0] == 0x45 && ws::read_be16(reply.data() + 2) == reply.size(), "outer IPv4 header and total length are exact");
        check(std::equal(reply.begin() + 12, reply.begin() + 16, original.begin() + 16) &&
            std::equal(reply.begin() + 16, reply.begin() + 20, original.begin() + 12), "ICMPv4 reverses the original addresses");
        check(ws::internet_checksum(reply.first(outer)) == 0 && ws::internet_checksum(icmp) == 0,
            "outer IPv4 and ICMP checksums both verify");
    }
}
void test_icmp_replies(const Check& check) {
    for (const bool ipv6 : {false, true}) {
        for (const bool options : {false, true}) {
            for (const size_t payload : {size_t(0), size_t(1), size_t(16), size_t(2000)}) {
                const auto bytes = udp_datagram(ipv6, payload, options);
                const size_t header = (ipv6 ? 40 : 20) + (options ? (ipv6 ? 8 : 4) : 0);
                const auto packet = std::span(bytes);
                const auto reply = ws::udp_port_unreachable(packet.first(header), packet.subspan(header));
                check_icmp_reply(check, bytes, header, reply);
                ws::Bytes reused(2000, 0xff);
                ws::udp_port_unreachable(reused, packet.first(header), packet.subspan(header));
                check(reused == reply, "reused ICMP buffer resets all fields and checksums, including shrinking quotes");
            }
        }
    }
    for (const size_t length : {size_t(0), size_t(19), size_t(39)}) {
        const ws::Bytes header(length, 0x60);
        bool rejected = false;
        try { (void)ws::udp_port_unreachable(header, ws::Bytes(8)); } catch (const std::exception&) { rejected = true; }
        check(rejected, "short IP header cannot form a UDP error");
    }
    const auto bytes = udp_datagram(false, 0);
    bool rejected = false;
    try { (void)ws::udp_port_unreachable(std::span(bytes).first(20), ws::Bytes(7)); } catch (const std::exception&) { rejected = true; }
    check(rejected, "short UDP header cannot form a UDP error");
    // IPv6 extension chains may themselves exceed the quote budget. Never exceed
    // the minimum MTU, even when the transport header cannot fit in the quote.
    ws::Bytes long_header(1240); long_header[0] = 0x60;
    const auto limited = ws::udp_port_unreachable(long_header, ws::Bytes(8));
    check(limited.size() == 1280 && std::equal(limited.begin() + 48, limited.end(), long_header.begin()),
        "oversized IPv6 extension chain is safely truncated at the quote limit");
}
void test_icmp_rate_limit(const Check& check) {
    ws::IcmpRateLimiter limit;
    for (unsigned i = 0; i < ws::IcmpRateLimiter::burst; ++i) check(limit.allow(0), "initial ICMP burst allowed");
    check(!limit.allow(0) && !limit.allow(99), "ICMP burst is bounded without early refill");
    check(limit.allow(100) && !limit.allow(100), "one ICMP token replenishes after 100 ms");
    check(!limit.allow(199) && limit.allow(200) && !limit.allow(200), "refill uses elapsed time, not call count");
    for (unsigned i = 0; i < ws::IcmpRateLimiter::burst; ++i) check(limit.allow(10000), "idle time restores ICMP burst");
    check(!limit.allow(10000), "long idle cannot accumulate more than the burst cap");
    check(!limit.allow(9999), "a clock rollback does not refill the bucket");
    check(limit.allow(10100) && !limit.allow(10100), "limiter continues to refill after saturation");
}
struct TestStack {
    const Check& check;
    netif interface{};
    udp_pcb* listener = nullptr;
    ws::Bytes payload, original, unreachable;
    std::vector<ws::Bytes> emitted;
    size_t udp_offset = 0;
    unsigned delivered = 0;
    explicit TestStack(const Check& check) : check(check) {
        lwip_init();
        ip4_addr_t address4{ws::parse_ipv4("192.0.2.10")}, mask{0xffffffff}, zero{};
        this->check(netif_add(&interface, &address4, &mask, &zero, this, [](netif* iface) -> err_t {
            iface->name[0] = 't'; iface->name[1] = 's'; iface->mtu = 1500;
            iface->output = [](netif* iface, pbuf* packet, const ip4_addr_t*) -> err_t {
                return static_cast<TestStack*>(iface->state)->output(packet);
            };
            iface->output_ip6 = [](netif* iface, pbuf* packet, const ip6_addr_t*) -> err_t {
                return static_cast<TestStack*>(iface->state)->output(packet);
            };
            return ERR_OK;
        }, ip_input) != nullptr, "create private stack without Windows adapter");
        ip6_addr_t address{}; const auto from = source();
        memcpy(address.addr, from.address6.data(), 16);
        netif_ip6_addr_set(&interface, 0, &address);
        netif_ip6_addr_set_state(&interface, 0, IP6_ADDR_PREFERRED);
        netif_set_default(&interface); netif_set_up(&interface); netif_set_link_up(&interface);
        listener = udp_new_ip_type(IPADDR_TYPE_ANY);
        this->check(listener != nullptr && udp_bind(listener, IP_ANY_TYPE, destination().port) == ERR_OK,
            "register in-memory UDP receiver");
        udp_recv(listener, [](void* context, udp_pcb*, pbuf* packet, const ip_addr_t*, u16_t) {
            auto& self = *static_cast<TestStack*>(context);
            self.payload.resize(packet->tot_len);
            pbuf_copy_partial(packet, self.payload.data(), packet->tot_len, 0);
            self.udp_offset = ip_current_header_tot_len();
            const auto* header = ip_current_is_v6() ? reinterpret_cast<const uint8_t*>(ip6_current_header()) :
                reinterpret_cast<const uint8_t*>(ip4_current_header());
            self.check(pbuf_add_header(packet, 8) == 0, "restore validated UDP header for error quote");
            self.original.resize(self.udp_offset + packet->tot_len);
            std::copy_n(header, self.udp_offset, self.original.begin());
            self.check(pbuf_copy_partial(packet, self.original.data() + self.udp_offset, packet->tot_len, 0) == packet->tot_len,
                "copy complete UDP datagram from possibly chained pbufs");
            const auto original = std::span(self.original);
            self.unreachable = ws::udp_port_unreachable(original.first(self.udp_offset), original.subspan(self.udp_offset));
            ++self.delivered; pbuf_free(packet);
        }, this);
    }
    ~TestStack() { if (listener) udp_remove(listener); netif_remove(&interface); }
    err_t output(pbuf* packet) {
        auto& bytes = emitted.emplace_back(packet->tot_len);
        check(pbuf_copy_partial(packet, bytes.data(), packet->tot_len, 0) == packet->tot_len,
            "capture complete IP output without a Windows adapter");
        return ERR_OK;
    }
    void input(std::span<const uint8_t> bytes) {
        auto* packet = pbuf_alloc(PBUF_RAW, static_cast<u16_t>(bytes.size()), PBUF_RAM);
        check(packet != nullptr, "allocate in-memory IP packet");
        pbuf_take(packet, bytes.data(), static_cast<u16_t>(bytes.size()));
        check(interface.input(packet, &interface) == ERR_OK, "feed approved packet into private stack");
    }
};
void test_stack_resources(const Check& check, TestStack& stack) {
    check(MEM_LIBC_MALLOC && MEMP_MEM_MALLOC, "lwIP objects allocate from the heap, not fixed-size pools");
    check(IP_REASS_MAX_PBUFS == 0 && !IP_REASS_FREE_OLDEST, "reassembly has no pbuf quota or capacity-driven eviction");
    check(TCP_OOSEQ_MAX_BYTES == 0 && TCP_OOSEQ_MAX_PBUFS == 0 && !TCP_LISTEN_BACKLOG,
        "out-of-order TCP queues and pending handshakes have no resource quotas");
    check(TCP_SND_QUEUELEN == 0xffff, "TCP send queue retains only its integer representation boundary");
    std::vector<tcp_pcb*> tcp;
    std::vector<udp_pcb*> udp;
    std::vector<void*> segments;
    for (unsigned i = 0; i < 600; ++i) {
        auto* connection = tcp_new_ip_type(IPADDR_TYPE_ANY);
        check(connection != nullptr, "heap supports more than the former 512 TCP PCB setting");
        tcp.push_back(connection);
        auto* association = udp_new_ip_type(IPADDR_TYPE_ANY);
        check(association != nullptr, "heap supports more than 256 simultaneous UDP objects");
        udp.push_back(association);
    }
    for (unsigned i = 0; i < 5000; ++i) {
        auto* segment = memp_malloc(MEMP_TCP_SEG);
        check(segment != nullptr, "heap supports more than the former 4096 TCP segment setting");
        segments.push_back(segment);
    }
    for (auto* segment : segments) memp_free(MEMP_TCP_SEG, segment);
    for (auto* association : udp) udp_remove(association);
    for (auto* connection : tcp) tcp_abort(connection);

    // Keep more than the former global 256-pbuf cap in each real reassembler,
    // then prove even the oldest datagrams were retained and can be completed.
    constexpr uint32_t count = 320;
    for (const bool ipv6 : {false, true}) {
        std::vector<ws::Bytes> tails;
        const auto before = stack.delivered;
        for (uint32_t i = 0; i < count; ++i) {
            if (ipv6) {
                auto packets = datagram(10000 + i);
                stack.input(packets.first); tails.push_back(std::move(packets.last));
            } else {
                const auto bytes = udp_datagram(false, 16);
                ws::Bytes first(bytes.begin(), bytes.begin() + 36), last(bytes.begin(), bytes.begin() + 20);
                last.insert(last.end(), bytes.begin() + 36, bytes.end());
                ws::write_be16(first.data() + 6, 0x2000); ws::write_be16(last.data() + 6, 2);
                for (auto* part : {&first, &last}) {
                    ws::write_be16(part->data() + 4, static_cast<uint16_t>(10000 + i));
                    ws::write_be16(part->data() + 2, static_cast<uint16_t>(part->size()));
                    ws::write_be16(part->data() + 10, 0);
                    ws::write_be16(part->data() + 10, ws::internet_checksum(std::span(*part).first(20)));
                }
                stack.input(first); tails.push_back(std::move(last));
            }
        }
        check(stack.delivered == before, "incomplete datagrams stay queued until their tails arrive");
        for (uint32_t i = 0; i < count; ++i) {
            stack.input(tails[i]);
            check(stack.delivered == before + i + 1 && stack.payload.size() == 16,
                "all datagrams beyond the former global reassembly quota complete without eviction");
        }
    }
}
void test_stack_output(const Check& check, TestStack& stack) {
    unsigned evaluated = 0;
    LWIP_ASSERT("wintun-lwip-assert-string-regression", ++evaluated == 1);
    LWIP_PLATFORM_DIAG(("wintun-lwip-diagnostic-string-regression %u", ++evaluated));
    check(evaluated == 1, "lwIP invariant checks remain active but diagnostic arguments are not evaluated");
    check(!LWIP_RAW && !LWIP_NETCONN && !LWIP_SOCKET && !LWIP_STATS && NO_SYS,
        "private stack excludes RAW, socket/netconn, statistics and OS layers");
    check(!LWIP_ND6_QUEUEING && !LWIP_ND6_TCP_REACHABILITY_HINTS && !LWIP_TCP_KEEPALIVE,
        "IP-only interface excludes neighbor queues/hints and unused configurable keepalive options");
    const auto old_port = stack.listener->local_port;
    stack.listener->local_port = source().port;
    for (const bool ipv6 : {false, true}) {
        for (const size_t size : {size_t(0), size_t(7), size_t(1452), size_t(1472), size_t(3016),
                size_t(ipv6 ? 65487 : 65507)}) {
            const auto original = udp_datagram(ipv6, size);
            const size_t header = ipv6 ? 40 : 20;
            const auto local = ipv6 ? source() : ws::Endpoint{ws::parse_ipv4("192.0.2.10"), 12345};
            const auto remote = ipv6 ? destination() : ws::Endpoint{ws::parse_ipv4("198.51.100.53"), 53};
            ip_addr_t from{}, to{};
            if (ipv6) {
                IP_SET_TYPE_VAL(from, IPADDR_TYPE_V6); IP_SET_TYPE_VAL(to, IPADDR_TYPE_V6);
                memcpy(ip_2_ip6(&from)->addr, remote.address6.data(), 16);
                memcpy(ip_2_ip6(&to)->addr, local.address6.data(), 16);
            } else {
                ip_addr_set_ip4_u32(&from, remote.address); ip_addr_set_ip4_u32(&to, local.address);
            }
            auto* packet = pbuf_alloc(PBUF_IP, static_cast<u16_t>(8 + size), PBUF_RAM);
            check(packet != nullptr, "allocate UDP reply with IP header headroom");
            auto udp = std::span(static_cast<uint8_t*>(packet->payload), 8 + size);
            std::copy(original.begin() + static_cast<ptrdiff_t>(header), original.end(), udp.begin());
            ws::write_be16(udp.data(), remote.port); ws::write_be16(udp.data() + 2, local.port);
            ws::write_be16(udp.data() + 6, 0);
            const auto checksum = ws::transport_checksum(remote, local, 17, udp);
            ws::write_be16(udp.data() + 6, checksum ? checksum : 0xffff);
            stack.emitted.clear();
            check(ip_output_if(packet, &from, &to, UDP_TTL, 0, IP_PROTO_UDP, &stack.interface) == ERR_OK,
                "send pre-checksummed IPv4/IPv6 UDP directly without a RAW PCB");
            pbuf_free(packet);
            check(!stack.emitted.empty() && (stack.emitted.size() > 1) == (header + 8 + size > stack.interface.mtu),
                "direct IP output fragments only packets exceeding the interface MTU");
            for (const auto& bytes : stack.emitted) {
                check(bytes.size() <= stack.interface.mtu && bytes[ipv6 ? 7 : 8] == UDP_TTL,
                    "UDP output retains the interface MTU and previous TTL/hop limit");
                const size_t offset = ipv6 ? 8 : 12, width = ipv6 ? 16 : 4;
                check(std::equal(bytes.begin() + offset, bytes.begin() + offset + width,
                          original.begin() + offset + width) &&
                      std::equal(bytes.begin() + offset + width, bytes.begin() + offset + 2 * width,
                          original.begin() + offset),
                    "UDP reply preserves the explicit remote source and local destination");
                if (!ipv6) check(ws::internet_checksum(std::span(bytes).first(20)) == 0,
                    "direct IPv4 output generates valid header checksums");
            }
            const auto delivered = stack.delivered;
            for (const auto& bytes : stack.emitted) stack.input(bytes);
            check(stack.delivered == delivered + 1 && stack.payload.size() == size &&
                  std::equal(stack.payload.begin(), stack.payload.end(), original.begin() + header + 8),
                "ordinary and fragmented direct UDP output reassembles with exact payload and a valid UDP checksum");
        }
    }
    stack.listener->local_port = old_port;
}
void test_stack_icmp(const Check& check, TestStack& stack) {
    for (const bool ipv6 : {false, true}) {
        auto bytes = udp_datagram(ipv6, 0);
        const size_t header = ipv6 ? 40 : 20;
        bytes[ipv6 ? 6 : 9] = ipv6 ? 58 : 1;
        auto icmp = std::span(bytes).subspan(header);
        std::fill(icmp.begin(), icmp.end(), uint8_t(0)); icmp[0] = ipv6 ? 128 : 8;
        ws::write_be16(icmp.data() + 2, ipv6 ? ws::transport_checksum(source(), destination(), 58, icmp) :
            ws::internet_checksum(icmp));
        if (!ipv6) {
            ws::write_be16(bytes.data() + 10, 0);
            ws::write_be16(bytes.data() + 10, ws::internet_checksum(std::span(bytes).first(20)));
        }
        stack.emitted.clear();
        const auto delivered = stack.delivered;
        stack.input(bytes);
        check(stack.delivered == delivered && stack.emitted.empty(),
            "private stack drops unsupported ICMP echo input without retaining an echo handler");
    }
    auto bytes = udp_datagram(true, 0, true);
    bytes[42] = 0x80; // Unknown Destination Option: discard and send Parameter Problem.
    stack.emitted.clear();
    stack.input(bytes);
    check(stack.emitted.size() == 1, "ICMPv6 error generation remains enabled after removing ICMP input handlers");
    if (stack.emitted.size() == 1) {
        const auto& reply = stack.emitted.front();
        check(reply.size() >= 48 && reply[6] == 58 && reply[40] == 4 && reply[41] == 2,
            "invalid IPv6 option still produces an ICMPv6 Parameter Problem");
        const auto local = source();
        check(ws::transport_checksum(local, local, 58, std::span(reply).subspan(40)) == 0,
            "retained ICMPv6 error output has a valid checksum");
    }
}
void test_stack_delivery(const Check& check) {
    TestStack stack(check);
    stack.input(datagram(999).atomic);
    check(stack.delivered == 1 && stack.payload.size() == 16, "atomic UDP with Destination Options delivered by private stack");
    check_icmp_reply(check, stack.original, stack.udp_offset, stack.unreachable);
    for (const bool destination_options : {false, true}) {
        for (const bool reversed : {false, true}) {
            const auto bytes = datagram(1000 + stack.delivered, 17, false, destination_options);
            const auto before = stack.delivered;
            ws::Ipv6PacketFilter filter;
            for (const auto* packet : {reversed ? &bytes.last : &bytes.first, reversed ? &bytes.first : &bytes.last}) {
                auto result = filter.inspect(*packet, 0);
                if (result.accepted) stack.input(*packet);
                for (const auto& pending : result.pending) stack.input(pending);
            }
            check(stack.delivered == before + 1 && stack.payload.size() == 16, destination_options ?
                (reversed ? "fragmented UDP + Destination Options: out-of-order delivery" : "fragmented UDP + Destination Options: ordered delivery") :
                (reversed ? "direct fragmented UDP: out-of-order delivery" : "direct fragmented UDP: ordered delivery"));
            for (size_t i = 0; i < stack.payload.size(); ++i)
                check(stack.payload[i] == i + 8, "reassembled UDP payload preserved byte-for-byte");
            check_icmp_reply(check, stack.original, stack.udp_offset, stack.unreachable);
        }
    }
    for (const bool ipv6 : {false, true}) {
        for (const bool options : {false, true}) {
            const auto bytes = udp_datagram(ipv6, 7, options);
            const auto before = stack.delivered;
            stack.input(bytes);
            check(stack.delivered == before + 1 && stack.original == bytes, "stack preserves original UDP and IP options/extensions for ICMP");
            check_icmp_reply(check, stack.original, stack.udp_offset, stack.unreachable);
        }
    }
    for (const bool reversed : {false, true}) {
        const auto bytes = udp_datagram(false, 16);
        ws::Bytes first(bytes.begin(), bytes.begin() + 36), last(bytes.begin(), bytes.begin() + 20);
        last.insert(last.end(), bytes.begin() + 36, bytes.end());
        ws::write_be16(first.data() + 6, 0x2000); ws::write_be16(last.data() + 6, 2);
        for (auto* part : {&first, &last}) {
            ws::write_be16(part->data() + 2, static_cast<uint16_t>(part->size()));
            ws::write_be16(part->data() + 10, 0);
            ws::write_be16(part->data() + 10, ws::internet_checksum(std::span(*part).first(20)));
        }
        const auto before = stack.delivered;
        stack.input(reversed ? last : first); stack.input(reversed ? first : last);
        check(stack.delivered == before + 1 && stack.payload.size() == 16, "fragmented IPv4 UDP delivered in both arrival orders");
        check_icmp_reply(check, stack.original, stack.udp_offset, stack.unreachable);
        check(ws::internet_checksum(std::span(stack.original).first(20)) == 0, "reassembled IPv4 quote retains a valid IP checksum");
    }
    {
        const auto bytes = udp_datagram(true, 0);
        constexpr size_t headers = 32;
        ws::Bytes packet(40 + headers * 8);
        std::copy_n(bytes.begin(), 40, packet.begin()); packet[6] = 60;
        for (size_t i = 0; i < headers; ++i) packet[40 + i * 8] = i + 1 == headers ? 17 : 60;
        packet.insert(packet.end(), bytes.begin() + 40, bytes.end());
        ws::write_be16(packet.data() + 4, static_cast<uint16_t>(packet.size() - 40));
        ws::Ipv6PacketFilter filter;
        check(ws::ipv6_transport_protocol(packet) == 17 && filter.inspect(packet, 0).accepted,
            "valid extension chains are not capped at the former 16-header limit");
        const auto before = stack.delivered;
        stack.input(packet);
        check(stack.delivered == before + 1, "private stack delivers UDP after more than 16 extension headers");
    }
    test_stack_resources(check, stack);
    test_stack_output(check, stack);
    test_stack_icmp(check, stack);
}
}
// UDP-only entry point: the bridge regressions do not run TCP admission,
// resource, connection or byte-stream tests from this translation unit.
void test_udp_reassembly(const Check& check) {
    TestStack stack(check);
    for (const size_t header : {size_t(24), size_t(60)}) {
        for (const bool copied_options : {false, true}) {
            for (const bool reversed : {false, true}) {
                const auto base = udp_datagram(false, 24);
                ws::Bytes first(base.begin(), base.begin() + 20);
                first.resize(header, 1); first[0] = static_cast<uint8_t>(0x40 | (header / 4));
                if (copied_options) { first[20] = 0x94; first[21] = 4; first[22] = first[23] = 0; }
                first.insert(first.end(), base.begin() + 20, base.begin() + 36);
                ws::Bytes last(base.begin(), base.begin() + 20);
                if (copied_options) {
                    last[0] = 0x46;
                    last.insert(last.end(), {0x94, 4, 0, 0}); // copied Router Alert
                }
                last.insert(last.end(), base.begin() + 36, base.end());
                ws::write_be16(first.data() + 6, 0x2000); ws::write_be16(last.data() + 6, 2);
                for (auto* part : {&first, &last}) {
                    ws::write_be16(part->data() + 2, static_cast<uint16_t>(part->size()));
                    ws::write_be16(part->data() + 10, 0);
                    ws::write_be16(part->data() + 10, ws::internet_checksum(std::span(*part).first(size_t((*part)[0] & 15) * 4)));
                }
                const auto before = stack.delivered;
                stack.input(reversed ? last : first); stack.input(reversed ? first : last);
                check(stack.delivered == before + 1 && stack.payload.size() == 24,
                    "IPv4 UDP options reassemble with variable IHL and either fragment arrival order");
                check(stack.udp_offset == header && ws::internet_checksum(std::span(stack.original).first(header)) == 0,
                    "reassembled IPv4 UDP retains the first header length and valid header checksum");
                check(std::equal(stack.original.begin() + 20, stack.original.begin() + header, first.begin() + 20),
                    "reassembled IPv4 UDP preserves every byte of the first fragment's options");
                check(std::equal(stack.payload.begin(), stack.payload.end(), base.begin() + 28),
                    "IPv4 option stripping preserves the full UDP payload");
                check_icmp_reply(check, stack.original, stack.udp_offset, stack.unreachable);
            }
        }
    }
    for (const bool hop_options : {false, true}) {
        for (const bool destination_options : {false, true}) {
            for (const bool reversed : {false, true}) {
                const auto bytes = datagram(0xb000 + stack.delivered, 17, hop_options, destination_options);
                const auto before = stack.delivered;
                ws::Ipv6PacketFilter filter;
                for (const auto* packet : {reversed ? &bytes.last : &bytes.first, reversed ? &bytes.first : &bytes.last}) {
                    const auto result = filter.inspect(*packet, 0);
                    if (result.accepted) stack.input(*packet);
                    for (const auto& pending : result.pending) stack.input(pending);
                }
                check(stack.delivered == before + 1 && stack.payload.size() == 16,
                    "fragmented IPv6 UDP reassembles with Hop-by-Hop and Destination Options in either order of arrival");
                check(stack.udp_offset == 40 + (hop_options ? 8 : 0) + (destination_options ? 8 : 0),
                    "rebuilt IPv6 UDP chain removes only the Fragment header");
                for (size_t i = 0; i < stack.payload.size(); ++i)
                    check(stack.payload[i] == i + 8, "IPv6 UDP extension-chain reassembly preserves payload bytes");
                check_icmp_reply(check, stack.original, stack.udp_offset, stack.unreachable);
                stack.input(bytes.atomic);
                check(stack.delivered == before + 2, "atomic IPv6 UDP with extension headers is unchanged");
            }
        }
    }
    // A Hop-by-Hop after Fragment is still misplaced, both with and without an
    // original Hop-by-Hop before Fragment. Exercise the stack guard directly.
    for (const bool prefix : {false, true}) {
        auto bytes = datagram(0xc000 + stack.delivered, 17, prefix, true);
        const size_t frag = prefix ? 48 : 40;
        bytes.first[frag] = bytes.last[frag] = bytes.atomic[frag] = 0;
        const auto before = stack.delivered;
        stack.input(bytes.first); stack.input(bytes.last); stack.input(bytes.atomic);
        check(stack.delivered == before, "IPv6 UDP still rejects misplaced or repeated Hop-by-Hop after Fragment");
    }
}
void test_packet_filter(const Check& check) {
    test_admission(check);
    test_rejections(check);
    test_fragment_retention(check);
    test_icmp_replies(check);
    test_icmp_rate_limit(check);
    test_stack_delivery(check);
}
