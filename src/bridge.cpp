#include "bridge.hpp"
#include "datagram_queue.hpp"
#include "pbuf_queue.hpp"
#include "storage.hpp"
// IP Helper and lwIP use these unrelated macro names. IP Helper declarations
// have already been parsed; do not leak its protocol-ID macros into lwIP.
#undef IP_STATS
#undef ICMP_STATS
#undef UDP_STATS
#undef TCP_STATS
#undef IP6_STATS
extern "C" {
#include "lwip/init.h"
#include "lwip/ip.h"
#include "lwip/ip4.h"
#include "lwip/ip6.h"
#include "lwip/udp.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/tcp.h"
#include "lwip/timeouts.h"
#include "lwip_timers.h"
}
#include <algorithm>
#include <array>
#include <cstring>
#include <deque>
#include <unordered_set>

namespace ws {
namespace {
constexpr uint64_t tcp_idle_ms = 300000, udp_idle_ms = 60000;
ip_addr_t ip_address(Endpoint endpoint) {
    ip_addr_t result{};
    if (endpoint.ipv6) {
        IP_SET_TYPE_VAL(result, IPADDR_TYPE_V6);
        memcpy(ip_2_ip6(&result)->addr, endpoint.address6.data(), 16);
    } else ip_addr_set_ip4_u32(&result, endpoint.address);
    return result;
}
Endpoint endpoint(const ip_addr_t& address, uint16_t port) {
    if (!IP_IS_V6_VAL(address)) return {ip_addr_get_ip4_u32(&address), port};
    Ipv6Address bytes{}; memcpy(bytes.data(), ip_2_ip6(&address)->addr, 16);
    return Endpoint::v6(bytes, port);
}
bool would_block() { return WSAGetLastError() == WSAEWOULDBLOCK; }
struct ReceivedPacket {
    Adapter& adapter;
    std::span<const uint8_t> bytes;
    ~ReceivedPacket() { adapter.release(bytes); }
};
pbuf* stack_packet(std::span<const uint8_t> bytes) {
    auto* packet = pbuf_alloc(PBUF_RAW, static_cast<u16_t>(bytes.size()), PBUF_RAM);
    if (packet) pbuf_take(packet, bytes.data(), static_cast<u16_t>(bytes.size()));
    return packet;
}
}
struct Bridge::Impl {
    struct TcpFlow {
        Impl& owner;
        tcp_pcb* pcb;
        Endpoint source, target;
        SocksStream upstream;
        PbufQueue to_proxy;
        Bytes to_client;
        size_t client_offset = 0, index = 0;
        bool client_fin = false, proxy_fin = false, sent_fin = false, shutdown_sent = false, logged = false, dead = false;
        bool allocation_retry = false;
        uint64_t activity = now_ms();
        TcpFlow(Impl& owner, tcp_pcb* pcb);
        ~TcpFlow();
        void abort(std::string_view why);
        void service(short events);
        short interests() const;
        static void dispatch(void* arg);
        static err_t receive(void* arg, tcp_pcb*, pbuf* p, err_t);
        static err_t sent(void* arg, tcp_pcb*, u16_t);
        static void error(void* arg, err_t error);
    };
    struct UdpFlow {
        Impl& owner;
        Endpoint source, target;
        SocksStream control;
        SocketNotifications::Registration socket;
        DatagramQueue pending;
        struct DomainReply {
            std::unique_ptr<Resolver::Request> resolution;
            Bytes payload; // never retain views into the shared receive buffer
        };
        std::deque<DomainReply> replies;
        Bytes unreachable; // bounded by the ICMP/IP wire format, not a memory quota
        bool connected = false, dead = false, readable = false;
        uint64_t activity = now_ms();
        static void dispatch(void* arg);
        UdpFlow(Impl& owner, Endpoint source, Endpoint target)
            : owner(owner), source(source), target(target), control(owner.proxy, owner.outbound, {}, true, owner.notifications),
              socket(owner.notifications) {
            control.on_ready(dispatch, this); socket.on_ready(dispatch, this); control.activate();
        }
    };
    struct UdpKey {
        Endpoint source, target;
        bool operator==(const UdpKey&) const = default;
    };
    struct UdpKeyHash {
        using is_transparent = void;
        size_t operator()(const UdpKey& key) const noexcept {
            size_t hash = 2166136261u;
            const auto mix = [&](uint32_t value) {
                for (unsigned shift = 0; shift < 32; shift += 8)
                    hash = (hash ^ ((value >> shift) & 0xffu)) * size_t(16777619u);
            };
            for (const auto* address : {&key.source, &key.target}) {
                mix((uint32_t(address->port) << 1) | uint32_t(address->ipv6));
                if (!address->ipv6) mix(address->address);
                else for (size_t i = 0; i < address->address6.size(); i += 4) {
                    uint32_t word; memcpy(&word, address->address6.data() + i, 4); mix(word);
                }
            }
            return hash;
        }
        size_t operator()(const std::unique_ptr<UdpFlow>& flow) const noexcept {
            return (*this)(UdpKey{flow->source, flow->target});
        }
    };
    struct UdpKeyEqual {
        using is_transparent = void;
        bool operator()(const std::unique_ptr<UdpFlow>& left, const std::unique_ptr<UdpFlow>& right) const noexcept {
            return left->source == right->source && left->target == right->target;
        }
        bool operator()(const std::unique_ptr<UdpFlow>& flow, const UdpKey& key) const noexcept {
            return flow->source == key.source && flow->target == key.target;
        }
        bool operator()(const UdpKey& key, const std::unique_ptr<UdpFlow>& flow) const noexcept { return (*this)(flow, key); }
    };
    Adapter& adapter;
    ProxyConfig proxy;
    Outbound outbound;
    SocketNotifications notifications; // outlives all registered sockets
    std::array<uint8_t, 65535> packet_buffer; // shared by serialized TCP/UDP callbacks
    Bytes udp_send_buffer; // reusable contiguous Winsock fast-send buffer
    bool work_remaining = false, network_available = true;
    netif interface{};
    tcp_pcb* listener = nullptr;
    udp_pcb* udp_listener = nullptr;
    std::vector<std::unique_ptr<TcpFlow>> tcp;
    // Heterogeneous lookup uses the endpoints already in UdpFlow: no duplicate
    // 5-tuple keys and no second owning vector/index allocation per flow.
    std::unordered_set<std::unique_ptr<UdpFlow>, UdpKeyHash, UdpKeyEqual> udp;
    Ipv6PacketFilter ipv6_packets;
    IcmpRateLimiter icmp_limit;
    Metrics stats;
    std::string fatal;
    Impl(Adapter& adapter, const ProxyConfig& proxy, const Outbound& outbound, HANDLE stop, HANDLE network,
        ResolverApi resolver_api, HANDLE profiles);
    ~Impl();
    static err_t output(netif* iface, pbuf* packet, const ip4_addr_t*);
    static err_t output6(netif* iface, pbuf* packet, const ip6_addr_t*);
    static err_t accept(void* arg, tcp_pcb* pcb, err_t error);
    static void udp_receive(void* arg, udp_pcb*, pbuf* packet, const ip_addr_t* source, u16_t port);
    void queue_udp(Endpoint source, Endpoint target, std::span<const uint8_t> ip_header, std::span<const uint8_t> bytes);
    void send_udp_error(std::span<const uint8_t> reply);
    void fail_udp(UdpFlow& flow, std::string_view why);
    void reply_udp(UdpFlow& flow, const UdpPacket& packet);
    void udp_service(UdpFlow& flow, short control_events, short socket_events);
    void step();
};
Bridge::Impl::Impl(Adapter& adapter, const ProxyConfig& proxy, const Outbound& outbound, HANDLE stop, HANDLE network,
        ResolverApi resolver_api, HANDLE profiles)
    : adapter(adapter), proxy(proxy), outbound(outbound), notifications(adapter.read_event(), stop, resolver_api, network, profiles) {
    lwip_init();
    ip4_addr_t address{adapter.address}, mask{htonl(prefix_mask(Adapter::ipv4_prefix_length))}, gateway{};
    if (!netif_add(&interface, &address, &mask, &gateway, this, [](netif* iface) -> err_t {
        iface->name[0] = 'w'; iface->name[1] = 's'; iface->mtu = adapter_mtu;
        iface->output = output; iface->output_ip6 = output6; return ERR_OK;
    }, ip_input)) throw std::runtime_error("lwIP netif_add failed");
    if (adapter.ipv6) {
        auto address6 = ip_address(Endpoint::v6(adapter.address6));
        netif_ip6_addr_set(&interface, 0, ip_2_ip6(&address6));
        netif_ip6_addr_set_state(&interface, 0, IP6_ADDR_PREFERRED);
    }
    netif_set_default(&interface); // private lwIP stack, NOT a Windows default route
    netif_set_up(&interface); netif_set_link_up(&interface);
    try {
        auto* pcb = tcp_new_ip_type(IPADDR_TYPE_ANY);
        if (!pcb) throw std::runtime_error("lwIP tcp_new failed");
        err_t error;
        listener = tcp_listen_with_backlog_and_err(pcb, 0, &error);
        if (!listener) { tcp_abort(pcb); throw std::runtime_error("lwIP tcp_listen failed"); }
        tcp_arg(listener, this); tcp_accept(listener, accept);
        udp_listener = udp_new_ip_type(IPADDR_TYPE_ANY);
        if (!udp_listener) throw std::runtime_error("lwIP udp_new failed");
        if (udp_bind(udp_listener, IP_ANY_TYPE, 0) != ERR_OK) throw std::runtime_error("lwIP udp_bind failed");
        udp_listener->local_port = 0; // private patched wildcard, never a real port
        udp_recv(udp_listener, udp_receive, this);
    } catch (...) {
        if (udp_listener) udp_remove(udp_listener);
        if (listener) tcp_close(listener);
        netif_remove(&interface);
        throw;
    }
}
Bridge::Impl::~Impl() {
    tcp.clear(); udp.clear();
    if (listener) tcp_close(listener);
    if (udp_listener) udp_remove(udp_listener);
    netif_remove(&interface);
    ws_lwip_sync_timeouts();
}
err_t Bridge::Impl::output(netif* iface, pbuf* packet, const ip4_addr_t*) {
    auto& owner = *static_cast<Impl*>(iface->state);
    try {
        auto bytes = owner.adapter.allocate_send(packet->tot_len);
        if (bytes.empty()) { ++owner.stats.dropped; return ERR_MEM; }
        // A pbuf chain contains exactly tot_len bytes. No throwing operation is
        // allowed between allocating the Wintun ring slot and committing it.
        pbuf_copy_partial(packet, bytes.data(), packet->tot_len, 0);
        owner.adapter.commit_send(bytes);
        ++owner.stats.packets_out;
        return ERR_OK;
    } catch (const std::exception& e) { owner.fatal = e.what(); return ERR_IF; }
}
err_t Bridge::Impl::output6(netif* iface, pbuf* packet, const ip6_addr_t*) {
    return output(iface, packet, nullptr);
}
Bridge::Impl::TcpFlow::TcpFlow(Impl& owner, tcp_pcb* pcb) : owner(owner), pcb(pcb),
    source(endpoint(pcb->remote_ip, pcb->remote_port)), target(endpoint(pcb->local_ip, pcb->local_port)),
    upstream(owner.proxy, owner.outbound, target, false, owner.notifications) {
    index = owner.tcp.size() - 1;
    upstream.on_ready(dispatch, this); upstream.activate();
    // All throwing allocations precede installation of PCB ownership callbacks.
    tcp_arg(pcb, this); tcp_recv(pcb, receive); tcp_err(pcb, error);
    tcp_sent(pcb, sent); tcp_nagle_disable(pcb);
}
Bridge::Impl::TcpFlow::~TcpFlow() { if (pcb) { tcp_arg(pcb, nullptr); tcp_err(pcb, nullptr); tcp_abort(pcb); } }
void Bridge::Impl::TcpFlow::abort(std::string_view why) {
    if (!dead && logging_enabled()) log("TCP " + target.str() + ": " + std::string(why));
    dead = true;
    if (pcb) { auto* old = std::exchange(pcb, nullptr); tcp_arg(old, nullptr); tcp_err(old, nullptr); tcp_abort(old); }
}
err_t Bridge::Impl::TcpFlow::receive(void* arg, tcp_pcb*, pbuf* p, err_t) {
    auto& flow = *static_cast<TcpFlow*>(arg);
    if (!p) { flow.client_fin = true; flow.activity = now_ms(); flow.upstream.activate(); return ERR_OK; }
    try {
        flow.upstream.activate();
        flow.to_proxy.push(p);
        // The queue owns the pbuf now; tcp_recved is still delayed until Winsock
        // accepts its bytes. ERR_MEM leaves pbuf ownership with lwIP for retry.
        flow.activity = now_ms(); return ERR_OK;
    } catch (...) { return ERR_MEM; }
}
err_t Bridge::Impl::TcpFlow::sent(void* arg, tcp_pcb*, u16_t) {
    auto& flow = *static_cast<TcpFlow*>(arg);
    // ACKs are downstream progress even when all proxy bytes are buffered in lwIP.
    flow.activity = now_ms();
    flow.upstream.activate(); return ERR_OK;
}
void Bridge::Impl::TcpFlow::dispatch(void* arg) {
    auto& flow = *static_cast<TcpFlow*>(arg);
    flow.service(flow.upstream.take_events());
    flow.upstream.watch(flow.interests());
    if (!flow.dead) {
        flow.to_proxy.compact();
        auto deadline = std::min(flow.activity + tcp_idle_ms + 1, flow.upstream.deadline());
        if (flow.allocation_retry) deadline = std::min(deadline, now_ms() + 250);
        flow.upstream.wake_at(deadline);
        return;
    }
    auto& owner = flow.owner;
    const auto index = flow.index;
    if (index + 1 != owner.tcp.size()) {
        std::swap(owner.tcp[index], owner.tcp.back()); owner.tcp[index]->index = index;
    }
    owner.tcp.pop_back(); // no flow/key access after deleting the owning flow
    compact_vector(owner.tcp);
}
void Bridge::Impl::TcpFlow::error(void* arg, err_t error) {
    if (!arg) return;
    auto& flow = *static_cast<TcpFlow*>(arg);
    flow.pcb = nullptr; flow.dead = true;
    flow.upstream.activate();
    if (error != ERR_CLSD && logging_enabled()) log("TCP " + flow.target.str() + ": lwIP closed, error=" + std::to_string(error));
}
err_t Bridge::Impl::accept(void* arg, tcp_pcb* pcb, err_t error) {
    auto& owner = *static_cast<Impl*>(arg);
    if (!pcb) return ERR_MEM;
    if (error != ERR_OK || !owner.network_available) { tcp_abort(pcb); return ERR_ABRT; }
    try {
        // Grow storage before installing callbacks; allocation failure must not
        // destroy a flow that already owns the PCB and then abort it a second time.
        owner.tcp.emplace_back();
        try { owner.tcp.back() = std::make_unique<TcpFlow>(owner, pcb); }
        catch (...) { owner.tcp.pop_back(); throw; }
        ++owner.stats.tcp_accepted;
        return ERR_OK;
    } catch (const std::exception& e) { log(std::string("TCP accept: ") + e.what()); tcp_abort(pcb); return ERR_ABRT; }
}
short Bridge::Impl::TcpFlow::interests() const {
    if (dead || !pcb) return 0;
    if (!upstream.ready()) return upstream.interests();
    short result = 0;
    if (!proxy_fin && to_client.empty() && tcp_sndbuf(pcb)) result |= POLLRDNORM;
    if (!to_proxy.empty()) result |= POLLWRNORM;
    return result;
}
void Bridge::Impl::TcpFlow::service(short events) {
    if (dead || !pcb) return;
    allocation_retry = false;
    upstream.advance(events);
    if (upstream.failed()) { abort(upstream.error()); return; }
    if (now_ms() - activity > tcp_idle_ms) { abort("idle timeout"); return; }
    if (!upstream.ready()) return;
    if (!logged) {
        logged = true; ++owner.stats.tcp_connected; if (target.ipv6) ++owner.stats.tcp6_connected;
        if (logging_enabled()) log("TCP CONNECT " + source.str() + " -> " + target.str());
    }
    try {
        // Scatter/gather the owned receive pbufs directly into Winsock. The
        // 16-buffer/16-call batches bound work, never total queue capacity.
        bool blocked = false;
        for (int i = 0; i < 16 && !to_proxy.empty(); ++i) {
            std::array<WSABUF, 16> buffers;
            const auto count = to_proxy.gather(buffers, 16384);
            DWORD sent = 0;
            if (WSASend(upstream.socket(), buffers.data(), static_cast<DWORD>(count), &sent, 0, nullptr, nullptr) == SOCKET_ERROR) {
                if (would_block()) { blocked = true; break; }
                socket_fail("WSASend(proxy TCP)");
            }
            if (!sent) throw std::runtime_error("zero TCP send");
            to_proxy.consume(sent); owner.stats.tcp_up += sent; if (target.ipv6) owner.stats.tcp6_up += sent; activity = now_ms();
            tcp_recved(pcb, static_cast<u16_t>(sent));
        }
        if (!to_proxy.empty() && !blocked) { owner.work_remaining = true; upstream.activate(); }
        if (client_fin && to_proxy.empty() && !shutdown_sent) {
            if (shutdown(upstream.socket(), SD_SEND) && WSAGetLastError() != WSAENOTCONN) socket_fail("shutdown(proxy)");
            shutdown_sent = true;
        }
        bool readable = (events & (POLLRDNORM | POLLHUP | POLLERR)) != 0;
        bool wrote = false;
        for (int i = 0; i < 16 && pcb; ++i) {
            if (!to_client.empty()) {
                const auto size = static_cast<u16_t>(std::min<size_t>(to_client.size() - client_offset, tcp_sndbuf(pcb)));
                if (!size) break;
                const auto error = tcp_write(pcb, to_client.data() + client_offset, size, TCP_WRITE_FLAG_COPY);
                if (error == ERR_MEM) { allocation_retry = true; break; }
                if (error != ERR_OK) throw std::runtime_error("lwIP tcp_write failed");
                client_offset += size;
                owner.stats.tcp_down += size; if (target.ipv6) owner.stats.tcp6_down += size; wrote = true;
                if (client_offset != to_client.size()) continue;
                Bytes{}.swap(to_client); client_offset = 0;
                // Readiness may have arrived while the lwIP send buffer was
                // blocked. One read here both drains it and rearms FD_READ.
                readable = true;
            }
            if (!readable || proxy_fin || !tcp_sndbuf(pcb)) break;
            auto bytes = std::span(owner.packet_buffer).first(16384);
            const int n = recv(upstream.socket(), reinterpret_cast<char*>(bytes.data()),
                static_cast<int>(std::min<size_t>(bytes.size(), tcp_sndbuf(pcb))), 0);
            if (n == SOCKET_ERROR) { if (would_block()) break; socket_fail("recv(proxy TCP)"); }
            if (!n) { proxy_fin = true; break; }
            activity = now_ms();
            // Normally copy straight into lwIP, not stack -> vector -> lwIP.
            // Only its transient ERR_MEM case needs an owned retry buffer.
            const auto error = tcp_write(pcb, bytes.data(), static_cast<u16_t>(n), TCP_WRITE_FLAG_COPY);
            if (error == ERR_MEM) { to_client.assign(bytes.begin(), bytes.begin() + n); allocation_retry = true; break; }
            if (error != ERR_OK) throw std::runtime_error("lwIP tcp_write failed");
            owner.stats.tcp_down += n; if (target.ipv6) owner.stats.tcp6_down += n; wrote = true;
        }
        if (wrote) tcp_output(pcb);
        if (proxy_fin && to_client.empty() && !sent_fin) {
            const auto error = tcp_shutdown(pcb, 0, 1);
            if (error == ERR_OK) { sent_fin = true; tcp_output(pcb); }
            else if (error == ERR_MEM) allocation_retry = true;
            else throw std::runtime_error("lwIP half-close failed");
        }
        if (client_fin && proxy_fin && to_proxy.empty() && to_client.empty() && sent_fin) {
            // Closing transfers PCB ownership back to lwIP, including TIME_WAIT.
            tcp_recv(pcb, nullptr); tcp_sent(pcb, nullptr); tcp_err(pcb, nullptr); tcp_arg(pcb, nullptr);
            const auto error = tcp_close(pcb);
            if (error == ERR_OK) { pcb = nullptr; dead = true; }
            else {
                allocation_retry = true;
                tcp_arg(pcb, this); tcp_err(pcb, TcpFlow::error); tcp_recv(pcb, receive); tcp_sent(pcb, sent);
            }
        }
    } catch (const std::exception& e) { abort(e.what()); }
}
void Bridge::Impl::udp_receive(void* arg, udp_pcb*, pbuf* packet, const ip_addr_t* source, u16_t port) {
    auto& owner = *static_cast<Impl*>(arg);
    try {
        // lwIP has already validated/reassembled IP and removed the UDP header.
        // Restore just those 8 bytes to retain the original destination port.
        if (pbuf_add_header(packet, 8)) throw std::runtime_error("Missing UDP header headroom");
        std::span<const uint8_t> bytes;
        if (packet->len == packet->tot_len) bytes = {static_cast<const uint8_t*>(packet->payload), packet->len};
        else {
            pbuf_copy_partial(packet, owner.packet_buffer.data(), packet->tot_len, 0);
            bytes = std::span(owner.packet_buffer).first(packet->tot_len);
        }
        const auto* header = ip_current_is_v6() ? reinterpret_cast<const uint8_t*>(ip6_current_header()) :
            reinterpret_cast<const uint8_t*>(ip4_current_header());
        owner.queue_udp(endpoint(*source, port), endpoint(*ip_current_dest_addr(), read_be16(bytes.data() + 2)),
            std::span(header, ip_current_header_tot_len()), bytes);
    } catch (const std::exception& e) { ++owner.stats.dropped; log(std::string("UDP drop: ") + e.what()); }
    pbuf_free(packet);
}
void Bridge::Impl::UdpFlow::dispatch(void* arg) {
    auto& flow = *static_cast<UdpFlow*>(arg);
    auto& owner = flow.owner;
    const auto control = flow.control.take_events(), datagram = flow.socket.take_events();
    owner.udp_service(flow, control, datagram);
    if (flow.dead) {
        owner.udp.erase(owner.udp.find(UdpKey{flow.source, flow.target}));
        compact_hash(owner.udp);
        return;
    }
    flow.control.watch(flow.control.interests());
    flow.pending.compact();
    auto deadline = std::min(flow.activity + udp_idle_ms + 1, flow.control.deadline());
    if (!flow.replies.empty()) deadline = std::min(deadline, flow.replies.front().resolution->deadline());
    flow.control.wake_at(deadline);
    // Datagram edges stay registered from socket creation through retirement.
    // Sends always try first; receive readiness survives fairness batches.
}
void Bridge::Impl::queue_udp(Endpoint source, Endpoint target, std::span<const uint8_t> ip_header, std::span<const uint8_t> bytes) {
    if (bytes.size() < 8) { ++stats.dropped; return; }
    const size_t length = read_be16(bytes.data() + 4);
    if (length < 8 || length > bytes.size()) { ++stats.dropped; return; }
    bytes = bytes.first(length);
    const auto checksum = read_be16(bytes.data() + 6);
    if (!source.port || !target.port || (source.ipv6 && !checksum) ||
        (checksum && transport_checksum(source, target, 17, bytes))) { ++stats.dropped; return; }
    // A local format/size rejection belongs to this datagram, never to an
    // existing association (or its pending queue and last accepted ICMP quote).
    const auto payload = bytes.subspan(8);
    const auto limit = socks_udp_payload_limit(target.ipv6);
    if (payload.size() > limit) {
        ++stats.dropped;
        if (logging_enabled()) log("UDP drop " + source.str() + " -> " + target.str() + ": payload " +
            std::to_string(payload.size()) + " bytes exceeds SOCKS5 limit " + std::to_string(limit) + " bytes");
        return;
    }
    if (!network_available) {
        ++stats.dropped;
        send_udp_error(udp_port_unreachable(ip_header, bytes));
        return;
    }
    const UdpKey key{source, target};
    auto it = udp.find(key);
    if (it != udp.end() && (*it)->dead) { udp.erase(it); it = udp.end(); }
    UdpFlow* flow = it == udp.end() ? nullptr : it->get();
    try {
        if (!flow) flow = udp.insert(std::make_unique<UdpFlow>(*this, source, target)).first->get();
        // Reuse quote capacity and capture while lwIP's current header is valid.
        // No callback pointer survives the receive callback.
        udp_port_unreachable(flow->unreachable, ip_header, bytes);
        flow->activity = now_ms();
        if (flow->connected && flow->pending.empty()) {
            // Reuse one wire buffer across associations. A contiguous send is
            // cheaper than Winsock's scatter/gather path for small UDP packets.
            const size_t header = target.ipv6 ? 22 : 10;
            udp_send_buffer.resize(header + payload.size());
            socks_udp_header(target, payload.size(), udp_send_buffer);
            std::copy(payload.begin(), payload.end(), udp_send_buffer.begin() + static_cast<ptrdiff_t>(header));
            const int sent = send(flow->socket.get(), reinterpret_cast<const char*>(udp_send_buffer.data()), static_cast<int>(udp_send_buffer.size()), 0);
            if (sent != SOCKET_ERROR) {
                if (sent != static_cast<int>(udp_send_buffer.size())) throw std::runtime_error("Partial UDP send");
                ++stats.udp_up; if (target.ipv6) ++stats.udp6_up;
                auto deadline = flow->activity + udp_idle_ms + 1;
                if (!flow->replies.empty()) deadline = std::min(deadline, flow->replies.front().resolution->deadline());
                flow->control.wake_at(deadline);
                return;
            }
            if (!would_block()) socket_fail("send(UDP relay)");
        }
        flow->pending.push_back(socks_udp_packet(target, payload));
        flow->control.activate();
    } catch (const std::exception& e) {
        ++stats.dropped;
        if (flow) { flow->dead = true; flow->control.activate(); }
        if (logging_enabled()) log("UDP " + target.str() + ": " + e.what());
        send_udp_error(udp_port_unreachable(ip_header, bytes));
    }
}
void Bridge::Impl::send_udp_error(std::span<const uint8_t> reply) {
    if (reply.empty() || !icmp_limit.allow(now_ms())) return;
    try {
        if (adapter.send(reply)) ++stats.packets_out;
        else ++stats.dropped;
    } catch (const std::exception& e) { fatal = e.what(); }
}
void Bridge::Impl::fail_udp(UdpFlow& flow, std::string_view why) {
    if (flow.dead) return;
    flow.dead = true;
    if (logging_enabled()) log("UDP " + flow.target.str() + ": " + std::string(why));
    send_udp_error(flow.unreachable);
}
void Bridge::Impl::reply_udp(UdpFlow& flow, const UdpPacket& packet) {
    // The connected Winsock socket filters the relay, not the remote
    // sender encoded by SOCKS5. Servers may reply from a different port/address.
    // A TUN reply still needs a representable unicast source of the local family.
    const auto host = ntohl(packet.endpoint.address);
    if (packet.endpoint.ipv6 != flow.source.ipv6 || !packet.endpoint.port ||
        (packet.endpoint.ipv6 ? !proxyable_ipv6(packet.endpoint.address6) || packet.endpoint.address6 == flow.source.address6 :
            host < 0x01000000 || (host >> 24) == 127 || host >= 0xe0000000 || packet.endpoint.address == flow.source.address) ||
        packet.payload.size() > (flow.source.ipv6 ? 65487u : 65507u)) { ++stats.dropped; return; }
    const auto size = 8 + packet.payload.size();
    auto* p = pbuf_alloc(PBUF_IP, static_cast<u16_t>(size), PBUF_RAM);
    if (!p) { ++stats.dropped; return; }
    // PBUF_RAM is contiguous. Construct directly in its final allocation.
    auto bytes = std::span(static_cast<uint8_t*>(p->payload), size);
    write_be16(bytes.data(), packet.endpoint.port); write_be16(bytes.data() + 2, flow.source.port);
    write_be16(bytes.data() + 4, static_cast<uint16_t>(bytes.size())); write_be16(bytes.data() + 6, 0);
    std::copy(packet.payload.begin(), packet.payload.end(), bytes.begin() + 8);
    const auto checksum = transport_checksum(packet.endpoint, flow.source, 17, bytes);
    write_be16(bytes.data() + 6, checksum ? checksum : 0xffff);
    auto source = ip_address(packet.endpoint), destination = ip_address(flow.source);
    const auto error = ip_output_if(p, &source, &destination, UDP_TTL, 0, IP_PROTO_UDP, &interface);
    pbuf_free(p);
    if (error != ERR_OK) ++stats.dropped;
    else { ++stats.udp_down; if (flow.target.ipv6) ++stats.udp6_down; }
}
void Bridge::Impl::udp_service(UdpFlow& flow, short control_events, short socket_events) {
    if (flow.dead) return;
    flow.control.advance(control_events);
    if (flow.control.failed()) { fail_udp(flow, flow.control.error()); return; }
    if (now_ms() - flow.activity > udp_idle_ms) { flow.dead = true; return; }
    if (!flow.control.ready()) return;
    try {
        if (!flow.connected) {
            const auto relay = flow.control.relay();
            const auto& control_path = flow.control.outbound();
            const auto relay_path = control_path.for_destination(relay);
            flow.socket.replace(relay_path.socket(SOCK_DGRAM), POLLRDNORM | POLLWRNORM);
            if (connect_socket(flow.socket.get(), relay)) socket_fail("connect(UDP relay)");
            // Drain once even if readiness preceded the initial edge registration.
            flow.connected = true; flow.readable = true;
            ++stats.udp_associations; if (flow.target.ipv6) ++stats.udp6_associations;
            if (logging_enabled()) log("UDP ASSOCIATE " + flow.source.str() + " -> " + flow.target.str() + " relay=" + flow.control.relay().str());
        }
        if (control_events & (POLLRDNORM | POLLHUP | POLLERR)) {
            char byte;
            int n = recv(flow.control.socket(), &byte, 1, 0);
            if (!n) throw std::runtime_error("UDP control connection closed");
            if (n > 0) throw std::runtime_error("Unexpected bytes on UDP control connection");
            if (n == SOCKET_ERROR && !would_block()) socket_fail("UDP control recv");
        }
        bool send_blocked = false;
        for (int i = 0; i < 16 && !flow.pending.empty(); ++i) {
            auto& bytes = flow.pending.front();
            int n = send(flow.socket.get(), reinterpret_cast<const char*>(bytes.data()), static_cast<int>(bytes.size()), 0);
            if (n == SOCKET_ERROR) { if (would_block()) { send_blocked = true; break; } socket_fail("send(UDP relay)"); }
            if (n != static_cast<int>(bytes.size())) throw std::runtime_error("Partial UDP send");
            flow.pending.pop_front(); ++stats.udp_up; if (flow.target.ipv6) ++stats.udp6_up; flow.activity = now_ms();
        }
        if (!flow.pending.empty() && !send_blocked) { work_remaining = true; flow.control.activate(); }
        // Pending ATYP=3 replies own their payloads. Consume DNS completions on
        // this event-loop thread; failure drops the reply, not the relay.
        int resolved = 0;
        while (resolved < 16 && !flow.replies.empty()) {
            auto& reply = flow.replies.front();
            try {
                const auto address = reply.resolution->poll();
                if (!address) break;
                reply_udp(flow, UdpPacket{*address, reply.payload, {}});
            } catch (const std::exception& e) {
                ++stats.dropped;
                if (logging_enabled()) log("UDP reply resolution: " + std::string(e.what()));
            }
            flow.replies.pop_front(); ++resolved;
        }
        if (resolved == 16 && !flow.replies.empty()) { work_remaining = true; flow.control.activate(); }
        if (socket_events & (POLLRDNORM | POLLERR | POLLHUP)) flow.readable = true;
        if (!flow.readable) return;
        for (int i = 0; i < 16; ++i) {
            auto& bytes = packet_buffer;
            int n = recv(flow.socket.get(), reinterpret_cast<char*>(bytes.data()), static_cast<int>(bytes.size()), 0);
            if (n == SOCKET_ERROR) { if (would_block()) { flow.readable = false; break; } socket_fail("recv(UDP relay)"); }
            auto packet = parse_socks_udp(std::span(bytes.data(), static_cast<size_t>(n)));
            if (!packet) { ++stats.dropped; continue; }
            if (!packet->host.empty()) {
                try {
                    UdpFlow::DomainReply reply;
                    reply.payload.assign(packet->payload.begin(), packet->payload.end());
                    reply.resolution = notifications.resolver().start(packet->host, packet->endpoint.port,
                        now_ms() + 15000, flow.source.ipv6 ? AF_INET6 : AF_INET, SOCK_DGRAM);
                    reply.resolution->on_ready([](void* arg) { static_cast<UdpFlow*>(arg)->control.activate(); }, &flow);
                    flow.replies.push_back(std::move(reply));
                    flow.control.activate();
                } catch (const std::exception& e) {
                    ++stats.dropped;
                    if (logging_enabled()) log("UDP reply resolution: " + std::string(e.what()));
                }
            } else reply_udp(flow, *packet);
            flow.activity = now_ms();
        }
        // Keep draining readiness across fairness batches until recv actually
        // reports EWOULDBLOCK. The batch is never a packet-count quota.
        if (flow.readable) { work_remaining = true; flow.socket.activate(); }
    } catch (const std::exception& e) { fail_udp(flow, e.what()); }
}
void Bridge::Impl::step() {
    const auto received_before = stats.packets_in, sent_before = stats.packets_out;
    work_remaining = false;
    stats.dropped += ipv6_packets.expire(now_ms());
    for (int i = 0; i < 256; ++i) {
        auto packet = adapter.receive();
        if (packet.empty()) break;
        if (i == 255) work_remaining = true;
        ++stats.packets_in;
        pbuf* p = nullptr;
        Ipv6PacketFilter::Result filtered;
        {
            // Filtering can allocate a pending-fragment copy. Always release
            // the Wintun ring packet, even if that allocation throws.
            ReceivedPacket received{adapter, packet};
            // Only this host's unicast TCP/UDP; no RA, multicast or foreign sources.
            bool valid = packet.size() >= 20 && (packet[0] >> 4) == 4 && (packet[9] == 6 || packet[9] == 17);
            if (valid) {
                uint32_t source = 0, destination = 0;
                memcpy(&source, packet.data() + 12, 4); memcpy(&destination, packet.data() + 16, 4);
                const auto host = ntohl(destination);
                // With a /32 there is no synthetic /24 directed-broadcast address.
                valid = source == adapter.address && destination != adapter.address && host >= 0x01000000 &&
                    (host >> 24) != 127 && host < 0xe0000000;
            }
            if (packet.size() >= 40 && (packet[0] >> 4) == 6 && adapter.ipv6) {
                Ipv6Address source6{}, destination6{};
                memcpy(source6.data(), packet.data() + 8, 16); memcpy(destination6.data(), packet.data() + 24, 16);
                // Reject foreign sources/destinations BEFORE allocating fragment state.
                if (source6 == adapter.address6 && destination6 != adapter.address6 && proxyable_ipv6(destination6)) {
                    filtered = ipv6_packets.inspect(packet, now_ms());
                    stats.dropped += filtered.discarded;
                    valid = filtered.accepted;
                }
            }
            if (valid) p = stack_packet(packet);
        }
        if (p) interface.input(p, &interface);
        else if (!filtered.buffered) ++stats.dropped;
        // The validated first fragment must reach lwIP before any held tails.
        for (const auto& bytes : filtered.pending) {
            if (auto* pending = stack_packet(bytes)) interface.input(pending, &interface);
            else ++stats.dropped;
        }
    }
    sys_check_timeouts();
    notifications.dispatch(now_ms());
    notifications.maintenance();
    ws_lwip_sync_timeouts();
    // Keep draining actual progress before arming a thread-pool input wait.
    // Stop as soon as an iteration has no work: this is not an idle spin loop.
    work_remaining = work_remaining || stats.packets_in != received_before || stats.packets_out != sent_before;
    if (!fatal.empty()) throw std::runtime_error(fatal);
}
Bridge::Bridge(Adapter& adapter, const ProxyConfig& proxy, const Outbound& outbound, HANDLE stop, HANDLE network,
        ResolverApi resolver_api, HANDLE profiles)
    : impl_(std::make_unique<Impl>(adapter, proxy, outbound, stop, network, resolver_api, profiles)) {}
Bridge::~Bridge() = default;
bool Bridge::take_network_change() { return impl_->notifications.take_network_change(); }
void Bridge::disable_network_changes() noexcept { impl_->notifications.disable_network_changes(); }
bool Bridge::take_profile_change() { return impl_->notifications.take_profile_change(); }
bool Bridge::set_outbound(const std::optional<Outbound>& outbound) {
    auto& state = *impl_;
    if (outbound && state.network_available && same_outbound_path(state.outbound, *outbound)) {
        state.outbound = *outbound;
        return false; // unrelated/self-generated notifications must not reset flows
    }
    if (!outbound && !state.network_available) return false;
    state.network_available = false;
    state.tcp.clear(); // lwIP aborts old PCBs; registrations retire via IOCP REMOVE
    for (auto& flow : state.udp) {
        try { state.fail_udp(*flow, "outbound network changed"); } catch (...) {}
    }
    state.udp.clear(); // never replay queued datagrams on another association
    compact_vector(state.tcp); compact_hash(state.udp);
    if (outbound) { state.outbound = *outbound; state.network_available = true; }
    return true;
}
void Bridge::wait(DWORD milliseconds) { impl_->notifications.wait(milliseconds); }
void Bridge::wake() noexcept { impl_->notifications.wake(); }
DWORD Bridge::wait_timeout() const {
    if (impl_->work_remaining || impl_->notifications.has_ready()) return 0;
    // No blanket cadence: wait for actual protocol/operation deadlines. With
    // empty flow/fragment state, IOCP sleeps indefinitely until an event arrives.
    auto timeout = std::min<DWORD>(impl_->notifications.wait_timeout(now_ms()), sys_timeouts_sleeptime());
    const auto expires = impl_->ipv6_packets.deadline(), now = now_ms();
    if (expires != UINT64_MAX)
        timeout = std::min(timeout, expires <= now ? 0 : static_cast<DWORD>(std::min<uint64_t>(expires - now, INFINITE - 1)));
    return timeout;
}
void Bridge::step() { impl_->step(); }
const Metrics& Bridge::metrics() const { return impl_->stats; }
}
