#include "network.hpp"
#include <algorithm>
#include <cstring>
#include <sstream>

namespace ws {
namespace {
bool same_address(const SOCKADDR_INET& left, const SOCKADDR_INET& right) {
    if (left.si_family != right.si_family) return false;
    if (left.si_family == AF_INET) return left.Ipv4.sin_addr.s_addr == right.Ipv4.sin_addr.s_addr;
    return left.si_family == AF_INET6 && left.Ipv6.sin6_scope_id == right.Ipv6.sin6_scope_id &&
        memcmp(&left.Ipv6.sin6_addr, &right.Ipv6.sin6_addr, sizeof(IN6_ADDR)) == 0;
}
bool same_route(const MIB_IPFORWARD_ROW2& left, const MIB_IPFORWARD_ROW2& right) {
    return left.InterfaceLuid.Value == right.InterfaceLuid.Value && left.InterfaceIndex == right.InterfaceIndex &&
        left.DestinationPrefix.PrefixLength == right.DestinationPrefix.PrefixLength &&
        same_address(left.DestinationPrefix.Prefix, right.DestinationPrefix.Prefix) && same_address(left.NextHop, right.NextHop);
}
std::vector<std::string> snapshot_defaults(NET_IFINDEX exclude, const RouteChanges* changes = nullptr) {
    MIB_IPFORWARD_TABLE2* raw = nullptr;
    const auto error = GetIpForwardTable2(AF_UNSPEC, &raw);
    if (error) fail("GetIpForwardTable2", error);
    std::unique_ptr<MIB_IPFORWARD_TABLE2, decltype(&FreeMibTable)> table(raw, FreeMibTable);
    std::vector<std::string> result;
    for (ULONG i = 0; i < raw->NumEntries; ++i) {
        const auto& row = raw->Table[i];
        if (row.DestinationPrefix.PrefixLength || (exclude && row.InterfaceIndex == exclude)) continue;
        std::ostringstream text;
        text << row.InterfaceLuid.Value << ':' << row.InterfaceIndex << ':' <<
            (changes ? changes->original_metric(row) : row.Metric) << ':' << row.Protocol << ':' << row.NextHop.si_family << ':';
        if (row.NextHop.si_family == AF_INET) text << row.NextHop.Ipv4.sin_addr.s_addr;
        else {
            for (auto c : row.NextHop.Ipv6.sin6_addr.u.Byte) text << static_cast<unsigned>(c) << '.';
            text << '%' << row.NextHop.Ipv6.sin6_scope_id;
        }
        result.push_back(text.str());
    }
    std::sort(result.begin(), result.end());
    return result;
}
}
std::vector<std::string> default_routes(NET_IFINDEX exclude) { return snapshot_defaults(exclude); }
std::vector<std::string> RouteChanges::original_defaults(NET_IFINDEX exclude) const { return snapshot_defaults(exclude, this); }
std::vector<Endpoint> parse_bypass_addresses(std::string_view text) {
    std::vector<Endpoint> result;
    for (;;) {
        const auto comma = text.find(',');
        auto item = text.substr(0, comma);
        while (!item.empty() && (item.front() == ' ' || item.front() == '\t')) item.remove_prefix(1);
        while (!item.empty() && (item.back() == ' ' || item.back() == '\t')) item.remove_suffix(1);
        if (item.empty() || item.find('\0') != item.npos)
            throw std::runtime_error("--bypass-addresses requires a nonempty comma-separated list of numeric IP addresses");
        const auto address = item.find(':') == item.npos ? Endpoint{parse_ipv4(item), 0} : Endpoint::v6(parse_ipv6(item));
        const auto& v6 = address.address6;
        const bool mapped = std::all_of(v6.begin(), v6.begin() + 10, [](uint8_t c) { return c == 0; }) && v6[10] == 0xff && v6[11] == 0xff;
        if (address.ipv6 ? v6 == Ipv6Address{} || v6[0] == 0xff || mapped :
                !address.address || address.address == INADDR_BROADCAST || (ntohl(address.address) & 0xf0000000u) == 0xe0000000u)
            throw std::runtime_error("--bypass-addresses requires unicast IPv4/IPv6 addresses");
        if (std::find(result.begin(), result.end(), address) == result.end()) result.push_back(address);
        if (comma == text.npos) return result;
        text.remove_prefix(comma + 1);
    }
}
RouteMetrics choose_route_metrics(ULONG max_interface_metric, uint64_t max_default_metric, bool preferred) {
    if (preferred) return {1, 0}; // Real /0 defaults; competing metrics are journaled separately.
    constexpr uint64_t maximum = 0x7fffffff;
    if (max_default_metric > maximum - 1000 || uint64_t(max_interface_metric) > maximum - 1000)
        throw std::runtime_error("Existing metrics are too large to assign a safe lower-priority route");
    const auto metric = static_cast<ULONG>(std::max({uint64_t(5000), uint64_t(max_interface_metric) + 1000, max_default_metric + 1000}));
    return {metric, metric};
}
ULONG preferred_route_metric(ULONG route_metric, ULONG interface_metric) {
    return uint64_t(route_metric) + interface_metric <= 1 ? 2 - interface_metric : route_metric;
}
MIB_IPFORWARD_ROW2 bypass_route(const RoutePath& original) {
    const auto family = original.destination.ipv6 ? AF_INET6 : AF_INET;
    if (!original.route.InterfaceIndex || original.source.ipv6 != original.destination.ipv6 ||
            original.route.DestinationPrefix.Prefix.si_family != family || original.route.NextHop.si_family != family ||
            (original.source.ipv6 ? original.source.address6 == Ipv6Address{} : !original.source.address) ||
            (original.destination.ipv6 ? original.destination.address6 == Ipv6Address{} : !original.destination.address))
        throw std::runtime_error("Bypass requires an original route, explicit source and interface of the same IP family");
    MIB_IPFORWARD_ROW2 row;
    InitializeIpForwardEntry(&row);
    row.InterfaceLuid = original.route.InterfaceLuid;
    row.InterfaceIndex = original.route.InterfaceIndex;
    auto destination = original.destination;
    destination.port = 0;
    if (destination.ipv6) row.DestinationPrefix.Prefix.Ipv6 = destination.sockaddr6();
    else row.DestinationPrefix.Prefix.Ipv4 = destination.sockaddr();
    row.DestinationPrefix.PrefixLength = destination.ipv6 ? 128 : 32;
    row.NextHop = original.route.NextHop;
    row.Metric = original.route.Metric;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    return row;
}
MIB_IPFORWARD_ROW2 proxy_bypass_route(const Outbound& outbound) {
    if (!outbound.index || outbound.route.InterfaceIndex != outbound.index)
        throw std::runtime_error("Proxy bypass requires the original route, source and interface");
    return bypass_route({outbound.proxy, outbound.source, outbound.route});
}
void RoutePath::assert_preserved() const {
    const auto selected = RoutePath::find(destination);
    if (selected.source != source || selected.route.InterfaceIndex != route.InterfaceIndex ||
            selected.route.InterfaceLuid.Value != route.InterfaceLuid.Value || !same_address(selected.route.NextHop, route.NextHop))
        throw std::runtime_error("Bypass did not preserve the original interface, source and next hop for " + destination.ip());
}
bool RouteChanges::add(const MIB_IPFORWARD_ROW2& row) {
    // All potentially throwing storage growth must precede the native mutation.
    changes_.reserve(changes_.size() + 1);
    const auto error = api_.create(&row);
    if (error == ERROR_OBJECT_ALREADY_EXISTS) return false; // Never adopt an existing route.
    if (error) fail("CreateIpForwardEntry2", error);
    changes_.push_back({row, row.Metric, true});
    return true;
}
void RouteChanges::set_metric(const MIB_IPFORWARD_ROW2& original, ULONG metric) {
    if (metric == original.Metric) return;
    changes_.reserve(changes_.size() + 1);
    auto current = original;
    auto error = api_.get(&current);
    if (error) fail("GetIpForwardEntry2(before override)", error);
    if (current.Metric != original.Metric || current.Protocol != original.Protocol)
        throw std::runtime_error("Default route changed before its metric could be overridden");
    auto replacement = current;
    replacement.Metric = metric;
    error = api_.set(&replacement);
    if (error) fail("SetIpForwardEntry2(default override)", error);
    changes_.push_back({current, metric, false});
}
ULONG RouteChanges::original_metric(const MIB_IPFORWARD_ROW2& row) const {
    auto metric = row.Metric;
    for (auto it = changes_.rbegin(); it != changes_.rend(); ++it)
        if (!it->created && same_route(row, it->original) && row.Protocol == it->original.Protocol && metric == it->replacement_metric)
            metric = it->original.Metric;
    return metric;
}
RouteChanges::~RouteChanges() {
    for (auto it = changes_.rbegin(); it != changes_.rend(); ++it) {
        // Cleanup must continue even if a diagnostic allocation fails.
        try {
            auto current = it->original;
            auto error = api_.get(&current);
            if (error == ERROR_NOT_FOUND) continue; // Do not resurrect a route removed by somebody else.
            if (!error) {
                if (current.Metric != it->replacement_metric || current.Protocol != it->original.Protocol) {
                    log("Route cleanup: preserving an externally changed route");
                    continue;
                }
                if (it->created) error = api_.remove(&current);
                else {
                    // Restore just our metric, preserving current lifetimes and other settings.
                    current.Metric = it->original.Metric;
                    error = api_.set(&current);
                }
            }
            if (error && error != ERROR_NOT_FOUND) log("Route cleanup failed: " + error_text(error));
        } catch (...) {}
    }
}
void Routes::preserve_route(const RoutePath& original) {
    if (!adapter_.default_route) throw std::runtime_error("Route bypass requires --default-route");
    const auto row = bypass_route(original);
    if (row.InterfaceLuid.Value == adapter_.luid.Value || row.InterfaceIndex == adapter_.index)
        throw std::runtime_error("Route bypass cannot use Wintun");
    changes_.add(row);
    original.assert_preserved();
    log("Bypass route: " + original.destination.ip() + "/" + std::to_string(row.DestinationPrefix.PrefixLength) +
        " -> original ifIndex=" + std::to_string(row.InterfaceIndex));
}
void Routes::preserve_proxy_route() {
    if (proxy_preserved_) throw std::runtime_error("Proxy bypass is already installed");
    (void)proxy_bypass_route(outbound_);
    preserve_route({outbound_.proxy, outbound_.source, outbound_.route});
    proxy_preserved_ = true;
}
void Routes::prefer_over_existing(ADDRESS_FAMILY family) {
    MIB_IPFORWARD_TABLE2* raw = nullptr;
    const auto error = GetIpForwardTable2(family, &raw);
    if (error) fail("GetIpForwardTable2(default override)", error);
    std::unique_ptr<MIB_IPFORWARD_TABLE2, decltype(&FreeMibTable)> table(raw, FreeMibTable);
    for (ULONG i = 0; i < raw->NumEntries; ++i) {
        const auto& row = raw->Table[i];
        if (row.DestinationPrefix.PrefixLength || row.InterfaceLuid.Value == adapter_.luid.Value) continue;
        MIB_IF_ROW2 link{}; link.InterfaceLuid = row.InterfaceLuid;
        if (GetIfEntry2(&link) != NO_ERROR || link.OperStatus != IfOperStatusUp) continue;
        MIB_IPINTERFACE_ROW ip; InitializeIpInterfaceEntry(&ip);
        ip.Family = family; ip.InterfaceLuid = row.InterfaceLuid;
        const auto metric_error = GetIpInterfaceEntry(&ip);
        if (metric_error) fail("GetIpInterfaceEntry(default override)", metric_error);
        const auto metric = preferred_route_metric(row.Metric, ip.Metric);
        if (metric == row.Metric) continue;
        changes_.set_metric(row, metric);
        log("Temporary default override: ifIndex=" + std::to_string(row.InterfaceIndex) +
            (family == AF_INET6 ? " IPv6" : " IPv4") + " route_metric=" + std::to_string(row.Metric) + " -> " + std::to_string(metric));
    }
}
void Routes::add_default(ADDRESS_FAMILY family) {
    if (family != AF_INET && (family != AF_INET6 || !adapter_.ipv6)) throw std::runtime_error("IP family is not enabled on Wintun");
    if (adapter_.default_route) {
        if (!proxy_preserved_) throw std::runtime_error("Preserve the original proxy route before installing a preferred default");
        prefer_over_existing(family);
    }
    MIB_IPFORWARD_ROW2 row;
    InitializeIpForwardEntry(&row);
    row.InterfaceLuid = adapter_.luid;
    row.InterfaceIndex = adapter_.index;
    row.DestinationPrefix.Prefix.si_family = family;
    row.DestinationPrefix.PrefixLength = 0;
    row.NextHop.si_family = family;
    row.Metric = adapter_.default_route_metric; row.Protocol = MIB_IPPROTO_NETMGMT;
    if (!changes_.add(row)) throw std::runtime_error("Wintun default route already exists; refusing to adopt it");
    adapter_.assert_default(family);
}
void Routes::add(Cidr destination) {
    if (!destination.prefix) throw std::runtime_error("Default routes are forbidden");
    if (!outbound_.proxy.ipv6 && overlaps(destination, {ntohl(outbound_.proxy.address), 32})) throw std::runtime_error("A route may not include the SOCKS proxy itself");
    MIB_IPFORWARD_ROW2 row;
    InitializeIpForwardEntry(&row);
    row.InterfaceLuid = adapter_.luid;
    row.InterfaceIndex = adapter_.index;
    row.DestinationPrefix.Prefix.Ipv4 = Endpoint{htonl(destination.network), 0}.sockaddr();
    row.DestinationPrefix.PrefixLength = destination.prefix;
    row.NextHop.Ipv4.sin_family = AF_INET;
    row.Metric = 5000; row.Protocol = MIB_IPPROTO_NETMGMT;
    if (!changes_.add(row)) {
        log("Route already exists on Wintun: " + cidr_text(destination));
        return;
    }
    log("Temporary explicit route: " + cidr_text(destination) + " -> " + adapter_.name);
}
}
