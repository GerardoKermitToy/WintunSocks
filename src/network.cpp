#include "network.hpp"
#include "shutdown.hpp"
#include <algorithm>
#include <array>
#include <cstring>

namespace ws {
bool preserves_existing_route(const std::optional<RouteSelection>& before, const std::optional<RouteSelection>& after) {
    return !before || before == after;
}
static std::optional<RoutePath> find_route(Endpoint endpoint, NET_IFINDEX interface_index = 0) {
    SOCKADDR_INET destination{};
    if (endpoint.ipv6) destination.Ipv6 = endpoint.sockaddr6();
    else destination.Ipv4 = endpoint.sockaddr();
    SOCKADDR_INET source{};
    MIB_IPFORWARD_ROW2 route{};
    const auto error = GetBestRoute2(nullptr, interface_index, nullptr, &destination, 0, &route, &source);
    if (error == ERROR_NOT_FOUND || error == ERROR_NETWORK_UNREACHABLE || error == ERROR_HOST_UNREACHABLE) return std::nullopt;
    if (error) fail("GetBestRoute2", error);
    const auto local = endpoint_from_sockaddr(reinterpret_cast<const sockaddr*>(&source), sizeof(source), 0);
    return RoutePath{endpoint, local, route};
}
std::optional<RouteSelection> best_route(Endpoint endpoint) {
    const auto path = find_route(endpoint);
    if (!path) return std::nullopt;
    return RouteSelection{path->source, path->route.InterfaceIndex};
}
RoutePath RoutePath::find(Endpoint destination) {
    const auto path = find_route(destination);
    if (!path) throw std::runtime_error("No existing route to " + destination.ip());
    return *path;
}
Outbound Outbound::find(Endpoint proxy, NET_IFINDEX interface_index) {
    return find(std::span(&proxy, 1), interface_index);
}
Outbound Outbound::find(std::span<const Endpoint> addresses, NET_IFINDEX interface_index) {
    for (const auto& proxy : addresses) {
        if (const auto path = find_route(proxy, interface_index))
            return {proxy, path->source, path->route.InterfaceIndex, path->route};
    }
    throw std::runtime_error("No existing route to the resolved proxy/relay addresses");
}
Socket Outbound::socket(int type) const {
    Socket result(::socket(proxy.ipv6 ? AF_INET6 : AF_INET, type, type == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP));
    if (!result) socket_fail("socket(proxy)");
    bind_to_adapter(result.get(), index, source);
    if (type == SOCK_STREAM) {
        BOOL on = TRUE;
        if (setsockopt(result.get(), IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&on), sizeof(on))) socket_fail("TCP_NODELAY");
    }
    result.nonblocking();
    return result;
}
std::vector<Cidr> active_subnets() {
    ULONG size = 16384;
    std::vector<uint8_t> buffer;
    for (int attempt = 0; attempt < 5; ++attempt) {
        buffer.resize(size);
        auto* first = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
        DWORD e = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, nullptr, first, &size);
        if (e == ERROR_BUFFER_OVERFLOW) continue;
        if (e == ERROR_NO_DATA) return {};
        if (e) fail("GetAdaptersAddresses", e);
        std::vector<Cidr> result;
        for (auto* adapter = first; adapter; adapter = adapter->Next) {
            if (adapter->OperStatus != IfOperStatusUp) continue;
            for (auto* ip = adapter->FirstUnicastAddress; ip; ip = ip->Next) {
                if (ip->Address.lpSockaddr->sa_family != AF_INET || ip->OnLinkPrefixLength > 32) continue;
                auto address = ntohl(reinterpret_cast<sockaddr_in*>(ip->Address.lpSockaddr)->sin_addr.s_addr);
                if (address) result.push_back({address & prefix_mask(ip->OnLinkPrefixLength), ip->OnLinkPrefixLength});
            }
        }
        return result;
    }
    throw std::runtime_error("Interface list changed too often while choosing a subnet");
}
Cidr choose_private_subnet(std::span<const Cidr> occupied, uint32_t seed) {
    // Address-selection pool only, never a connected route on the adapter.
    // Visit every RFC1918 /24 exactly once, starting at a cryptographically random offset.
    constexpr uint32_t count = 65536 + 4096 + 256;
    for (uint32_t i = 0; i < count; ++i) {
        const auto n = (seed % count + i) % count;
        Cidr candidate{n < 65536 ? 0x0a000000u + (n << 8) :
            n < 69632 ? 0xac100000u + ((n - 65536) << 8) : 0xc0a80000u + ((n - 69632) << 8), 24};
        if (std::none_of(occupied.begin(), occupied.end(), [&](Cidr used) { return overlaps(candidate, used); })) return candidate;
    }
    throw std::runtime_error("No free RFC1918 /24 remains on active interfaces");
}
std::vector<Cidr6> active_subnets6() {
    MIB_UNICASTIPADDRESS_TABLE* raw = nullptr;
    const auto error = GetUnicastIpAddressTable(AF_INET6, &raw);
    if (error) fail("GetUnicastIpAddressTable(IPv6)", error);
    std::unique_ptr<MIB_UNICASTIPADDRESS_TABLE, decltype(&FreeMibTable)> table(raw, FreeMibTable);
    std::vector<Cidr6> result;
    for (ULONG i = 0; i < raw->NumEntries; ++i) {
        const auto& row = raw->Table[i];
        MIB_IF_ROW2 link{}; link.InterfaceLuid = row.InterfaceLuid;
        if (GetIfEntry2(&link) != NO_ERROR || link.OperStatus != IfOperStatusUp || row.OnLinkPrefixLength > 128) continue;
        Cidr6 subnet{}; subnet.prefix = row.OnLinkPrefixLength;
        memcpy(subnet.network.data(), &row.Address.Ipv6.sin6_addr, 16);
        result.push_back(subnet);
    }
    return result;
}
Cidr6 choose_private_subnet6(std::span<const Cidr6> occupied, Ipv6Address seed) {
    // RFC4193 ULA /64 selection pool (the adapter address itself uses /128).
    // Try diverse /48 global IDs too.
    uint64_t base = 0;
    for (size_t i = 1; i < 8; ++i) base = (base << 8) | seed[i];
    for (uint64_t attempt = 0; attempt < 65536; ++attempt) {
        auto prefix = base + attempt * 0x9e3779b97f4a7c15ULL;
        Cidr6 candidate{}; candidate.prefix = 64; candidate.network[0] = 0xfd;
        for (size_t i = 7; i > 0; --i) { candidate.network[i] = static_cast<uint8_t>(prefix); prefix >>= 8; }
        if (std::none_of(occupied.begin(), occupied.end(), [&](Cidr6 used) { return overlaps(candidate, used); })) return candidate;
    }
    throw std::runtime_error("Could not choose a non-overlapping ULA /64 on active interfaces");
}
static void CALLBACK wintun_log(WINTUN_LOGGER_LEVEL level, DWORD64, LPCWSTR message) {
    if (level == WINTUN_LOG_INFO) return;
    char buffer[2048]{};
    WideCharToMultiByte(CP_UTF8, 0, message, -1, buffer, sizeof(buffer), nullptr, nullptr);
    log(std::string("[wintun] ") + buffer);
}
WintunLogger::WintunLogger() { WintunSetLogger(logging_enabled() ? wintun_log : nullptr); }
WintunLogger::~WintunLogger() { WintunSetLogger(nullptr); }
Adapter::Adapter(const ProxyConfig& proxy, Endpoint resolved_proxy, const AdapterOptions& options, HANDLE stop)
    : stop_(stop), ipv6(options.ipv6), skip_as_source(options.skip_as_source && !options.default_route),
      default_route(options.default_route), name(adapter_name(proxy, options.ipv6)) {
    check_stop(stop_);
    // Snapshot active metrics before creating or configuring the new interface.
    ULONG max_interface_metric = 0;
    uint64_t max_default_metric = 0;
    MIB_IPINTERFACE_TABLE* raw_interfaces = nullptr;
    DWORD metric_error = GetIpInterfaceTable(ipv6 ? AF_UNSPEC : AF_INET, &raw_interfaces);
    if (metric_error) fail("GetIpInterfaceTable", metric_error);
    std::unique_ptr<MIB_IPINTERFACE_TABLE, decltype(&FreeMibTable)> interfaces(raw_interfaces, FreeMibTable);
    for (ULONG i = 0; i < raw_interfaces->NumEntries; ++i) {
        const auto& row = raw_interfaces->Table[i];
        MIB_IF_ROW2 link{}; link.InterfaceLuid = row.InterfaceLuid;
        if (GetIfEntry2(&link) == NO_ERROR && link.OperStatus == IfOperStatusUp)
            max_interface_metric = std::max(max_interface_metric, row.Metric);
    }
    MIB_IPFORWARD_TABLE2* raw_routes = nullptr;
    metric_error = GetIpForwardTable2(ipv6 ? AF_UNSPEC : AF_INET, &raw_routes);
    if (metric_error) fail("GetIpForwardTable2(metrics)", metric_error);
    std::unique_ptr<MIB_IPFORWARD_TABLE2, decltype(&FreeMibTable)> existing_routes(raw_routes, FreeMibTable);
    for (ULONG i = 0; i < raw_routes->NumEntries; ++i) {
        const auto& row = raw_routes->Table[i];
        if (row.DestinationPrefix.PrefixLength) continue;
        MIB_IF_ROW2 link{}; link.InterfaceLuid = row.InterfaceLuid;
        if (GetIfEntry2(&link) != NO_ERROR || link.OperStatus != IfOperStatusUp) continue;
        MIB_IPINTERFACE_ROW ip; InitializeIpInterfaceEntry(&ip);
        ip.Family = row.DestinationPrefix.Prefix.si_family; ip.InterfaceLuid = row.InterfaceLuid;
        const auto e = GetIpInterfaceEntry(&ip);
        if (e) fail("GetIpInterfaceEntry(metrics)", e);
        const auto effective = uint64_t(row.Metric) + ip.Metric;
        max_default_metric = std::max(max_default_metric, effective);
    }
    const auto metrics = choose_route_metrics(max_interface_metric, max_default_metric, default_route);
    interface_metric = metrics.interface_metric;
    default_route_metric = metrics.route_metric;
    auto occupied = active_subnets();
    if (!resolved_proxy.ipv6) occupied.push_back({ntohl(resolved_proxy.address), 32});
    for (const auto& endpoint : options.bypass_addresses)
        if (!endpoint.ipv6) occupied.push_back({ntohl(endpoint.address), 32});
    const auto address_pool = choose_private_subnet(occupied, random_u32());
    address = htonl(address_pool.network | (1 + random_u32() % 254));
    if (ipv6) {
        Ipv6Address seed{};
        for (size_t i = 0; i < seed.size(); i += 4) { const auto n = random_u32(); memcpy(seed.data() + i, &n, 4); }
        auto occupied6 = active_subnets6();
        if (resolved_proxy.ipv6) occupied6.push_back({resolved_proxy.address6, 128});
        for (const auto& endpoint : options.bypass_addresses)
            if (endpoint.ipv6) occupied6.push_back({endpoint.address6, 128});
        const auto address_pool6 = choose_private_subnet6(occupied6, seed);
        address6 = address_pool6.network;
        for (size_t i = 8; i < address6.size(); i += 4) { const auto n = random_u32(); memcpy(address6.data() + i, &n, 4); }
        address6.back() |= 1; // never the subnet-router anycast address
    }
    NET_LUID existing{};
    if (ConvertInterfaceAliasToLuid(widen(name).c_str(), &existing) == NO_ERROR)
        throw std::runtime_error("Interface already exists; refusing to modify it: " + name);
    try {
        check_stop(stop_);
        adapter_ = WintunCreateAdapter(widen(name).c_str(), L"Wintun SOCKS5", nullptr);
        if (!adapter_) fail("WintunCreateAdapter (administrator required)");
        WintunGetAdapterLUID(adapter_, &luid);
        DWORD e = ConvertInterfaceLuidToIndex(&luid, &index);
        if (e) fail("ConvertInterfaceLuidToIndex", e);
        configure();
        session_ = WintunStartSession(adapter_, 0x400000);
        if (!session_) fail("WintunStartSession");
        check_stop(stop_);
        profiles_.capture(luid, true);
        disable_netbios(luid, stop_);
        check_stop(stop_);
        configure_ip_bindings(luid, ipv6, stop_);
        // Applying bindings can restart the adapter and reset its IP settings.
        configure();
        check_stop(stop_);
        disable_adapter_name_services(luid);
        check_stop(stop_);
        profiles_.capture(luid, true);
    } catch (...) {
        if (index && !shutdown_cleanup_deadline()) profiles_.capture(luid, true);
        if (session_) WintunEndSession(session_);
        if (adapter_) WintunCloseAdapter(adapter_);
        profiles_.cleanup();
        throw;
    }
}
void Adapter::configure() {
    check_stop(stop_);
    for (ADDRESS_FAMILY family : {static_cast<ADDRESS_FAMILY>(AF_INET), static_cast<ADDRESS_FAMILY>(AF_INET6)}) {
        MIB_IPINTERFACE_ROW iface;
        InitializeIpInterfaceEntry(&iface); iface.Family = family; iface.InterfaceLuid = luid;
        DWORD e = GetIpInterfaceEntry(&iface);
        if (family == AF_INET6 && !ipv6 && (e == ERROR_NOT_FOUND || e == ERROR_NOT_SUPPORTED)) continue;
        if (e) fail("GetIpInterfaceEntry", e);
        // GetIpInterfaceEntry can return SitePrefixLength=255 for a new
        // interface. That sentinel is not legal input to SetIpInterfaceEntry.
        iface.SitePrefixLength = 0;
        iface.UseAutomaticMetric = FALSE; iface.Metric = interface_metric;
        iface.NlMtu = 1500; iface.DadTransmits = 0;
        iface.ForwardingEnabled = FALSE;
        iface.WeakHostSend = FALSE; iface.WeakHostReceive = FALSE;
        iface.AdvertisingEnabled = FALSE;
        iface.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
        iface.DisableDefaultRoutes = family == AF_INET6 && !ipv6;
        e = SetIpInterfaceEntry(&iface);
        if (e) fail(family == AF_INET ? "SetIpInterfaceEntry(IPv4)" : "SetIpInterfaceEntry(IPv6)", e);
    }
    MIB_UNICASTIPADDRESS_ROW ip;
    InitializeUnicastIpAddressEntry(&ip);
    ip.InterfaceLuid = luid;
    ip.Address.Ipv4 = Endpoint{address, 0}.sockaddr();
    // A host prefix must not install a connected /24 over an existing VPN route.
    ip.OnLinkPrefixLength = ipv4_prefix_length;
    ip.PrefixOrigin = IpPrefixOriginManual; ip.SuffixOrigin = IpSuffixOriginManual;
    ip.ValidLifetime = ip.PreferredLifetime = 0xffffffffu;
    // Default mode requires an explicit source bind. The opt-in flags allow
    // Windows to select this address automatically without enabling DNS registration.
    ip.SkipAsSource = skip_as_source;
    ip.DadState = IpDadStatePreferred;
    DWORD e = CreateUnicastIpAddressEntry(&ip);
    if (e == ERROR_OBJECT_ALREADY_EXISTS) e = SetUnicastIpAddressEntry(&ip);
    if (e) fail("Configure Wintun unicast address", e);
    if (ipv6) {
        InitializeUnicastIpAddressEntry(&ip);
        ip.InterfaceLuid = luid;
        ip.Address.Ipv6 = Endpoint::v6(address6).sockaddr6();
        ip.OnLinkPrefixLength = ipv6_prefix_length;
        ip.PrefixOrigin = IpPrefixOriginManual; ip.SuffixOrigin = IpSuffixOriginManual;
        ip.ValidLifetime = ip.PreferredLifetime = 0xffffffffu;
        ip.SkipAsSource = skip_as_source; ip.DadState = IpDadStatePreferred;
        e = CreateUnicastIpAddressEntry(&ip);
        if (e == ERROR_OBJECT_ALREADY_EXISTS) e = SetUnicastIpAddressEntry(&ip);
        if (e) fail("Configure Wintun IPv6 unicast address", e);
    }
}
Adapter::~Adapter() {
    if (!shutdown_cleanup_deadline()) profiles_.capture(luid, true);
    if (session_) WintunEndSession(session_);
    if (adapter_) WintunCloseAdapter(adapter_);
    profiles_.cleanup();
}
std::span<const uint8_t> Adapter::receive() {
    DWORD size = 0;
    auto* packet = WintunReceivePacket(session_, &size);
    if (!packet) { auto error = GetLastError(); if (error == ERROR_NO_MORE_ITEMS) return {}; fail("WintunReceivePacket", error); }
    return {packet, size};
}
void Adapter::release(std::span<const uint8_t> packet) { WintunReleaseReceivePacket(session_, packet.data()); }
bool Adapter::send(std::span<const uint8_t> packet) {
    auto output = allocate_send(packet.size());
    if (output.empty()) return false;
    memcpy(output.data(), packet.data(), packet.size()); commit_send(output);
    return true;
}
std::span<uint8_t> Adapter::allocate_send(size_t size) {
    if (!size || size > WINTUN_MAX_IP_PACKET_SIZE) return {};
    auto* output = WintunAllocateSendPacket(session_, static_cast<DWORD>(size));
    if (!output) { auto error = GetLastError(); if (error == ERROR_BUFFER_OVERFLOW) return {}; fail("WintunAllocateSendPacket", error); }
    return {output, size};
}
void Adapter::commit_send(std::span<uint8_t> packet) { WintunSendPacket(session_, packet.data()); }
void Adapter::assert_default(ADDRESS_FAMILY family) const {
    MIB_IPINTERFACE_ROW own_interface; InitializeIpInterfaceEntry(&own_interface);
    own_interface.Family = family; own_interface.InterfaceLuid = luid;
    auto error = GetIpInterfaceEntry(&own_interface);
    if (error) fail("GetIpInterfaceEntry(Wintun priority)", error);
    if (own_interface.Metric != interface_metric || own_interface.UseAutomaticMetric)
        throw std::runtime_error("Wintun interface metric changed unexpectedly");
    MIB_IPFORWARD_TABLE2* raw = nullptr;
    DWORD e = GetIpForwardTable2(family, &raw);
    if (e) fail("GetIpForwardTable2", e);
    std::unique_ptr<MIB_IPFORWARD_TABLE2, decltype(&FreeMibTable)> table(raw, FreeMibTable);
    bool found = false;
    const uint64_t effective = uint64_t(interface_metric) + default_route_metric;
    for (ULONG i = 0; i < raw->NumEntries; ++i) {
        const auto& row = raw->Table[i];
        if (row.DestinationPrefix.PrefixLength) continue;
        if (row.InterfaceLuid.Value == luid.Value) {
            if (row.Metric != default_route_metric) throw std::runtime_error("Wintun default route metric changed unexpectedly");
            found = true;
        } else {
            MIB_IF_ROW2 link{}; link.InterfaceLuid = row.InterfaceLuid;
            if (GetIfEntry2(&link) != NO_ERROR || link.OperStatus != IfOperStatusUp) continue;
            MIB_IPINTERFACE_ROW ip; InitializeIpInterfaceEntry(&ip); ip.Family = row.DestinationPrefix.Prefix.si_family; ip.InterfaceLuid = row.InterfaceLuid;
            e = GetIpInterfaceEntry(&ip);
            if (e) fail("GetIpInterfaceEntry(priority check)", e);
            const auto other = uint64_t(row.Metric) + ip.Metric;
            if (default_route ? other <= effective : other >= effective)
                throw std::runtime_error(default_route ?
                    "Wintun must have higher priority than every active existing default route" :
                    "Wintun must have lower priority than every active existing default route");
        }
    }
    if (!found) throw std::runtime_error("Wintun default route is missing");
}
void Adapter::raise_interface_metric(ULONG metric) {
    if (default_route || metric <= interface_metric) return;
    std::array<MIB_IPINTERFACE_ROW, 2> original{};
    const size_t count = ipv6 ? 2 : 1;
    for (size_t i = 0; i < count; ++i) {
        auto& row = original[i]; InitializeIpInterfaceEntry(&row);
        row.Family = static_cast<ADDRESS_FAMILY>(i ? AF_INET6 : AF_INET); row.InterfaceLuid = luid;
        const auto error = GetIpInterfaceEntry(&row);
        if (error) fail("GetIpInterfaceEntry(network priority)", error);
        if (row.Metric != interface_metric || row.UseAutomaticMetric)
            throw std::runtime_error("Wintun interface metric changed externally");
    }
    size_t changed = 0;
    try {
        for (; changed < count; ++changed) {
            auto row = original[changed]; row.Metric = metric;
            const auto error = SetIpInterfaceEntry(&row);
            if (error) fail("SetIpInterfaceEntry(network priority)", error);
        }
    } catch (...) {
        while (changed) {
            auto row = original[--changed];
            if (GetIpInterfaceEntry(&row) == NO_ERROR && !row.UseAutomaticMetric && row.Metric == metric) {
                row.Metric = original[changed].Metric;
                (void)SetIpInterfaceEntry(&row);
            }
        }
        throw;
    }
    interface_metric = metric;
}
void bind_to_adapter(SOCKET socket, NET_IFINDEX index, Endpoint source) {
    if (!index) throw std::runtime_error("Outgoing interface index must be nonzero");
    if (source.ipv6 ? source.address6 == Ipv6Address{} : source.address == INADDR_ANY)
        throw std::runtime_error("An explicit non-wildcard source IP is required");
    // setsockopt(IP_UNICAST_IF) takes NETWORK byte order; IPV6_UNICAST_IF
    // takes HOST byte order. Both families also require a concrete source bind.
    const DWORD iface = source.ipv6 ? index : htonl(index);
    const int level = source.ipv6 ? IPPROTO_IPV6 : IPPROTO_IP;
    const int option = source.ipv6 ? IPV6_UNICAST_IF : IP_UNICAST_IF;
    if (setsockopt(socket, level, option, reinterpret_cast<const char*>(&iface), sizeof(iface)))
        socket_fail(source.ipv6 ? "IPV6_UNICAST_IF" : "IP_UNICAST_IF");
    if (source.ipv6) {
        const auto address = source.sockaddr6();
        if (bind(socket, reinterpret_cast<const sockaddr*>(&address), sizeof(address))) socket_fail("bind(Wintun IPv6 source)");
    } else {
        const auto address = source.sockaddr();
        if (bind(socket, reinterpret_cast<const sockaddr*>(&address), sizeof(address))) socket_fail("bind(Wintun IPv4 source)");
    }
}
}
