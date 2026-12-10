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
bool low_priority_peer(const MIB_IF_ROW2& link, const MIB_IPINTERFACE_ROW& ip) {
    if (link.Type != IF_TYPE_PROP_VIRTUAL || ip.UseAutomaticMetric || ip.Metric < 5000) return false;
    // Wintun appends " Tunnel" to the type supplied to WintunCreateAdapter.
    // Windows may append a numbered suffix to make descriptions unique.
    constexpr std::wstring_view description = L"Wintun SOCKS5 Tunnel";
    std::wstring_view name(link.Description, std::find(std::begin(link.Description), std::end(link.Description), L'\0') - std::begin(link.Description));
    if (!name.starts_with(description)) return false;
    name.remove_prefix(description.size());
    if (name.empty()) return true;
    if (!name.starts_with(L" #")) return false;
    name.remove_prefix(2);
    return !name.empty() && std::all_of(name.begin(), name.end(), [](wchar_t c) { return c >= L'0' && c <= L'9'; });
}
RouteMetrics active_route_metrics(bool ipv6, bool preferred, NET_LUID excluded, RouteMetricApi api) {
    if (preferred) return choose_route_metrics(0, 0, true);
    ULONG max_interface = 0;
    uint64_t max_default = 0;
    const auto family = static_cast<ADDRESS_FAMILY>(ipv6 ? AF_UNSPEC : AF_INET);
    MIB_IPINTERFACE_TABLE* raw_interfaces = nullptr;
    auto error = api.interfaces(family, &raw_interfaces);
    if (error) fail("GetIpInterfaceTable(metrics)", error);
    std::unique_ptr<MIB_IPINTERFACE_TABLE, decltype(api.free)> interfaces(raw_interfaces, api.free);
    for (ULONG i = 0; i < raw_interfaces->NumEntries; ++i) {
        const auto& row = raw_interfaces->Table[i];
        if (row.InterfaceLuid.Value == excluded.Value) continue;
        MIB_IF_ROW2 link{}; link.InterfaceLuid = row.InterfaceLuid;
        if (api.link(&link) == NO_ERROR && link.OperStatus == IfOperStatusUp && !low_priority_peer(link, row))
            max_interface = std::max(max_interface, row.Metric);
    }
    MIB_IPFORWARD_TABLE2* raw_routes = nullptr;
    error = api.routes(family, &raw_routes);
    if (error) fail("GetIpForwardTable2(metrics)", error);
    std::unique_ptr<MIB_IPFORWARD_TABLE2, decltype(api.free)> routes(raw_routes, api.free);
    for (ULONG i = 0; i < raw_routes->NumEntries; ++i) {
        const auto& row = raw_routes->Table[i];
        if (row.DestinationPrefix.PrefixLength || row.InterfaceLuid.Value == excluded.Value) continue;
        MIB_IF_ROW2 link{}; link.InterfaceLuid = row.InterfaceLuid;
        if (api.link(&link) != NO_ERROR || link.OperStatus != IfOperStatusUp) continue;
        MIB_IPINTERFACE_ROW ip; InitializeIpInterfaceEntry(&ip);
        ip.Family = row.DestinationPrefix.Prefix.si_family; ip.InterfaceLuid = row.InterfaceLuid;
        error = api.ip(&ip);
        if (error) fail("GetIpInterfaceEntry(metrics)", error);
        if (!low_priority_peer(link, ip)) max_default = std::max(max_default, uint64_t(row.Metric) + ip.Metric);
    }
    return choose_route_metrics(max_interface, max_default, false);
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
bool RouteChanges::owns(const MIB_IPFORWARD_ROW2& row) const {
    return std::any_of(changes_.begin(), changes_.end(), [&](const auto& change) {
        return change.created && same_route(row, change.original) && row.Metric == change.replacement_metric &&
            row.Protocol == change.original.Protocol;
    });
}
void RouteChanges::replace_created(std::span<const MIB_IPFORWARD_ROW2> desired) {
    if (std::any_of(changes_.begin(), changes_.end(), [](const auto& change) { return !change.created; }))
        throw std::runtime_error("Host reconciliation cannot contain metric overrides");
    for (const auto& row : desired)
        if (row.DestinationPrefix.PrefixLength != (row.NextHop.si_family == AF_INET6 ? 128 : 32))
            throw std::runtime_error("Host reconciliation requires exact host routes");
    // Reserve the final journal BEFORE creating anything. A failed addition
    // rolls back only new routes; the old paths remain usable throughout.
    changes_.reserve(changes_.size() + desired.size());
    RouteChanges additions(api_);
    for (const auto& row : desired) additions.add(row);
    // A successfully recreated key proves the earlier owned row was absent.
    // Drop its stale journal entry rather than retaining duplicates on DHCP churn.
    std::erase_if(changes_, [&](const auto& old) {
        return std::any_of(additions.changes_.begin(), additions.changes_.end(),
            [&](const auto& added) { return same_route(old.original, added.original); });
    });
    changes_.insert(changes_.end(), additions.changes_.begin(), additions.changes_.end());
    additions.changes_.clear();
    for (auto it = changes_.begin(); it != changes_.end();) {
        if (std::any_of(desired.begin(), desired.end(), [&](const auto& row) { return same_route(row, it->original); })) {
            ++it; continue;
        }
        auto current = it->original;
        auto error = api_.get(&current);
        if (error != ERROR_NOT_FOUND && error) fail("GetIpForwardEntry2(old bypass)", error);
        if (!error && current.Metric == it->replacement_metric && current.Protocol == it->original.Protocol) {
            error = api_.remove(&current);
            // Keep the journal (including new paths) on failure, so a later
            // native event or teardown can retry without losing ownership.
            if (error && error != ERROR_NOT_FOUND) fail("DeleteIpForwardEntry2(old bypass)", error);
        }
        it = changes_.erase(it); // absent or externally changed rows are not ours
    }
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
namespace {
bool matches(Endpoint destination, const MIB_IPFORWARD_ROW2& row) {
    const auto prefix = row.DestinationPrefix.PrefixLength;
    if (row.DestinationPrefix.Prefix.si_family != (destination.ipv6 ? AF_INET6 : AF_INET)) return false;
    if (!destination.ipv6) return prefix <= 32 &&
        (ntohl(destination.address) & prefix_mask(prefix)) == (ntohl(row.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr) & prefix_mask(prefix));
    if (prefix > 128 || (destination.scope_id && destination.scope_id != row.InterfaceIndex)) return false;
    const auto* network = row.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte;
    for (unsigned bit = 0; bit < prefix; ++bit)
        if ((destination.address6[bit / 8] ^ network[bit / 8]) & (0x80u >> (bit % 8))) return false;
    return true;
}
bool next_hop_less(const SOCKADDR_INET& left, const SOCKADDR_INET& right) {
    if (left.si_family == AF_INET) return ntohl(left.Ipv4.sin_addr.s_addr) < ntohl(right.Ipv4.sin_addr.s_addr);
    const auto order = memcmp(&left.Ipv6.sin6_addr, &right.Ipv6.sin6_addr, 16);
    return order ? order < 0 : left.Ipv6.sin6_scope_id < right.Ipv6.sin6_scope_id;
}
}
std::optional<RoutePath> select_external_route(Endpoint destination, std::span<const ExternalRoute> candidates,
        NET_LUID excluded, const RouteChanges& metrics, const RouteChanges& bypasses, const Outbound* preferred) {
    const ExternalRoute* best = nullptr;
    uint64_t best_metric = 0;
    for (const auto& candidate : candidates) {
        const auto& row = candidate.row;
        if (!row.InterfaceIndex || row.InterfaceLuid.Value == excluded.Value || !matches(destination, row) ||
                row.NextHop.si_family != (destination.ipv6 ? AF_INET6 : AF_INET) || bypasses.owns(row) ||
                candidate.source.ipv6 != destination.ipv6 ||
                (candidate.source.ipv6 ? candidate.source.address6 == Ipv6Address{} : !candidate.source.address)) continue;
        const auto metric = uint64_t(metrics.original_metric(row)) + candidate.interface_metric;
        if (best) {
            const auto& old = best->row;
            if (row.DestinationPrefix.PrefixLength < old.DestinationPrefix.PrefixLength) continue;
            if (row.DestinationPrefix.PrefixLength == old.DestinationPrefix.PrefixLength) {
                if (metric > best_metric) continue;
                if (metric == best_metric) {
                    const auto preferred_path = [&](const ExternalRoute& item) {
                        return preferred && item.row.InterfaceIndex == preferred->index && item.source == preferred->source &&
                            item.row.InterfaceLuid.Value == preferred->route.InterfaceLuid.Value && same_address(item.row.NextHop, preferred->route.NextHop);
                    };
                    const bool keep = preferred_path(*best), replace = preferred_path(candidate);
                    if (keep != replace) { if (keep) continue; }
                    else if (row.InterfaceIndex > old.InterfaceIndex ||
                        (row.InterfaceIndex == old.InterfaceIndex && !next_hop_less(row.NextHop, old.NextHop))) continue;
                }
            }
        }
        best = &candidate; best_metric = metric;
    }
    if (!best) return std::nullopt;
    auto row = best->row;
    row.Metric = metrics.original_metric(row);
    return RoutePath{destination, best->source, row};
}
std::optional<RoutePath> find_external_route(Endpoint destination, NET_LUID excluded,
        const RouteChanges& metrics, const RouteChanges& bypasses, const Outbound* preferred) {
    MIB_IPFORWARD_TABLE2* raw = nullptr;
    const auto family = static_cast<ADDRESS_FAMILY>(destination.ipv6 ? AF_INET6 : AF_INET);
    const auto error = GetIpForwardTable2(family, &raw);
    if (error) fail("GetIpForwardTable2(network change)", error);
    std::unique_ptr<MIB_IPFORWARD_TABLE2, decltype(&FreeMibTable)> table(raw, FreeMibTable);
    std::vector<ExternalRoute> candidates;
    for (ULONG i = 0; i < raw->NumEntries; ++i) {
        const auto& row = raw->Table[i];
        if (row.InterfaceLuid.Value == excluded.Value || !matches(destination, row) || bypasses.owns(row)) continue;
        MIB_IF_ROW2 link{}; link.InterfaceLuid = row.InterfaceLuid;
        if (GetIfEntry2(&link) != NO_ERROR || link.OperStatus != IfOperStatusUp) continue;
        MIB_IPINTERFACE_ROW ip; InitializeIpInterfaceEntry(&ip);
        ip.Family = family; ip.InterfaceLuid = row.InterfaceLuid;
        if (GetIpInterfaceEntry(&ip) != NO_ERROR) continue;
        SOCKADDR_INET target{}, source{};
        if (destination.ipv6) target.Ipv6 = destination.sockaddr6();
        else target.Ipv4 = destination.sockaddr();
        MIB_IPFORWARD_ROW2 selected{};
        const auto result = GetBestRoute2(nullptr, row.InterfaceIndex, nullptr, &target, 0, &selected, &source);
        // Interface/address teardown can race this read-only snapshot. Try the
        // remaining candidates rather than abandoning a usable replacement.
        if (result) continue;
        candidates.push_back({row, endpoint_from_sockaddr(reinterpret_cast<const sockaddr*>(&source), sizeof(source), 0), ip.Metric});
    }
    return select_external_route(destination, candidates, excluded, metrics, bypasses, preferred);
}
bool same_outbound_path(const Outbound& left, const Outbound& right) noexcept {
    return left.proxy == right.proxy && left.source == right.source && left.index == right.index &&
        left.route.InterfaceLuid.Value == right.route.InterfaceLuid.Value && same_address(left.route.NextHop, right.route.NextHop);
}
void Routes::preserve_route(const RoutePath& original) {
    if (!adapter_.default_route) throw std::runtime_error("Route bypass requires --default-route");
    const auto row = bypass_route(original);
    if (row.InterfaceLuid.Value == adapter_.luid.Value || row.InterfaceIndex == adapter_.index)
        throw std::runtime_error("Route bypass cannot use Wintun");
    bypasses_.add(row);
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
        overrides_.set_metric(row, metric);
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
void Routes::refresh_priority() {
    if (adapter_.default_route) {
        prefer_over_existing(AF_INET);
        if (adapter_.ipv6) prefer_over_existing(AF_INET6);
    } else {
        // Only our interface metric grows. Peer low-priority tunnels share the
        // external baseline instead of triggering an endless metric arms race.
        adapter_.raise_interface_metric(active_route_metrics(adapter_.ipv6, false, adapter_.luid).interface_metric);
    }
    adapter_.assert_default();
    if (adapter_.ipv6) adapter_.assert_default(AF_INET6);
}
std::optional<Outbound> Routes::refresh(std::span<const Endpoint> bypass_addresses) {
    const auto selected = find_external_route(outbound_.proxy, adapter_.luid, overrides_, bypasses_, &outbound_);
    std::vector<RoutePath> paths;
    if (selected && adapter_.default_route) {
        paths.reserve(1 + bypass_addresses.size());
        paths.push_back(*selected);
        for (const auto& address : bypass_addresses) {
            const auto path = find_external_route(address, adapter_.luid, overrides_, bypasses_);
            if (!path) { refresh_priority(); return std::nullopt; }
            paths.push_back(*path);
        }
        std::vector<MIB_IPFORWARD_ROW2> desired;
        desired.reserve(paths.size());
        for (const auto& path : paths) desired.push_back(bypass_route(path));
        bypasses_.replace_created(desired);
    }
    refresh_priority();
    if (!selected) return std::nullopt;
    for (const auto& path : paths) path.assert_preserved();
    outbound_ = {selected->destination, selected->source, selected->route.InterfaceIndex, selected->route};
    return outbound_;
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
