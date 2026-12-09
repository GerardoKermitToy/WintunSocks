#include "network.hpp"
#include <algorithm>
#include <cstring>
#include <functional>

namespace {
bool same_address(const SOCKADDR_INET& a, const SOCKADDR_INET& b) {
    return a.si_family == b.si_family && (a.si_family == AF_INET ? a.Ipv4.sin_addr.s_addr == b.Ipv4.sin_addr.s_addr :
        a.Ipv6.sin6_scope_id == b.Ipv6.sin6_scope_id && memcmp(&a.Ipv6.sin6_addr, &b.Ipv6.sin6_addr, 16) == 0);
}
bool same_key(const MIB_IPFORWARD_ROW2& a, const MIB_IPFORWARD_ROW2& b) {
    return a.InterfaceIndex == b.InterfaceIndex && a.InterfaceLuid.Value == b.InterfaceLuid.Value &&
        a.DestinationPrefix.PrefixLength == b.DestinationPrefix.PrefixLength &&
        same_address(a.DestinationPrefix.Prefix, b.DestinationPrefix.Prefix) && same_address(a.NextHop, b.NextHop);
}
MIB_IPFORWARD_ROW2 route(bool ipv6, NET_IFINDEX index, ULONG metric, bool host = false) {
    MIB_IPFORWARD_ROW2 row;
    InitializeIpForwardEntry(&row);
    row.InterfaceIndex = index; row.InterfaceLuid.Value = index;
    row.Metric = metric; row.Protocol = MIB_IPPROTO_NETMGMT;
    row.DestinationPrefix.PrefixLength = host ? (ipv6 ? 128 : 32) : 0;
    if (ipv6) {
        row.DestinationPrefix.Prefix.Ipv6 = ws::Endpoint::v6(ws::parse_ipv6(host ? "2001:db8::7" : "::")).sockaddr6();
        row.NextHop.Ipv6 = ws::Endpoint::v6(ws::parse_ipv6("fe80::1")).sockaddr6();
        row.NextHop.Ipv6.sin6_scope_id = index;
    } else {
        row.DestinationPrefix.Prefix.Ipv4 = ws::Endpoint{ws::parse_ipv4(host ? "203.0.113.7" : "0.0.0.0"), 0}.sockaddr();
        row.NextHop.Ipv4 = ws::Endpoint{ws::parse_ipv4("192.0.2.1"), 0}.sockaddr();
    }
    return row;
}
struct FakeRoutes {
    static inline FakeRoutes* active = nullptr;
    std::vector<MIB_IPFORWARD_ROW2> rows;
    std::vector<std::string> events;
    unsigned creates = 0, sets = 0, removes = 0, gets = 0;
    unsigned fail_create = 0, fail_set = 0, fail_remove = 0, fail_get = 0;
    FakeRoutes() { active = this; }
    ~FakeRoutes() { active = nullptr; }
    auto find(const MIB_IPFORWARD_ROW2& key) {
        return std::find_if(rows.begin(), rows.end(), [&](const auto& row) { return same_key(key, row); });
    }
    void record(const char* operation, const MIB_IPFORWARD_ROW2& row) {
        events.push_back(std::string(operation) + (row.NextHop.si_family == AF_INET6 ? "6:" : "4:") + std::to_string(row.InterfaceIndex));
    }
    static NETIO_STATUS WINAPI create(const MIB_IPFORWARD_ROW2* row) {
        auto& self = *active;
        if (++self.creates == self.fail_create) return ERROR_ACCESS_DENIED;
        if (self.find(*row) != self.rows.end()) return ERROR_OBJECT_ALREADY_EXISTS;
        self.rows.push_back(*row); self.record("add", *row);
        return NO_ERROR;
    }
    static NETIO_STATUS WINAPI get(MIB_IPFORWARD_ROW2* row) {
        auto& self = *active;
        if (++self.gets == self.fail_get) return ERROR_ACCESS_DENIED;
        const auto found = self.find(*row);
        if (found == self.rows.end()) return ERROR_NOT_FOUND;
        *row = *found;
        return NO_ERROR;
    }
    static NETIO_STATUS WINAPI set(const MIB_IPFORWARD_ROW2* row) {
        auto& self = *active;
        if (++self.sets == self.fail_set) return ERROR_ACCESS_DENIED;
        const auto found = self.find(*row);
        if (found == self.rows.end()) return ERROR_NOT_FOUND;
        *found = *row; self.record("set", *row);
        return NO_ERROR;
    }
    static NETIO_STATUS WINAPI remove(const MIB_IPFORWARD_ROW2* row) {
        auto& self = *active;
        if (++self.removes == self.fail_remove) return ERROR_ACCESS_DENIED;
        const auto found = self.find(*row);
        if (found == self.rows.end()) return ERROR_NOT_FOUND;
        self.rows.erase(found); self.record("del", *row);
        return NO_ERROR;
    }
    ws::RouteApi api() const { return {create, get, set, remove}; }
};
}
void test_routes(const std::function<void(bool, const char*)>& check) {
    const auto throws = [&](const std::function<void()>& action, const char* message) {
        bool failed = false;
        try { action(); } catch (const std::exception&) { failed = true; }
        check(failed, message);
    };
    const auto addresses = ws::parse_bypass_addresses(" 203.0.113.7,2001:db8::7, 203.0.113.7 ,2001:0DB8:0:0::7\t");
    check(addresses == std::vector<ws::Endpoint>{{ws::parse_ipv4("203.0.113.7"), 0}, ws::Endpoint::v6(ws::parse_ipv6("2001:db8::7"))},
        "bypass list accepts both families, trims spaces and deduplicates numeric equivalents");
    check(ws::parse_bypass_addresses("127.0.0.1,::1,10.0.0.1,fd00::1").size() == 4, "local and private hosts can keep their old paths");
    for (const auto* bad : {"", " ", ",203.0.113.7", "203.0.113.7,", "203.0.113.7,,::1", "example.invalid", "203.0.113.7/32",
            "[2001:db8::7]", "203.0.113.7:80", "fe80::1%7", "0.0.0.0", "255.255.255.255", "224.0.0.1", "::", "ff02::1", "::ffff:192.0.2.7"})
        throws([&] { (void)ws::parse_bypass_addresses(bad); }, "bypass list rejects non-host, empty and non-unicast entries without DNS");
    throws([&] { (void)ws::parse_bypass_addresses(std::string_view{"203.0.113.7\0junk", 16}); }, "bypass list rejects embedded NUL");
    for (const bool ipv6 : {false, true}) {
        const auto original = route(ipv6, 7, 42);
        const auto source = ipv6 ? ws::Endpoint::v6(ws::parse_ipv6("2001:db8:1::8")) : ws::Endpoint{ws::parse_ipv4("192.0.2.8"), 0};
        ws::RoutePath path{addresses[ipv6 ? 1 : 0], source, original};
        path.destination.port = 443;
        const auto bypass = ws::bypass_route(path);
        check(bypass.DestinationPrefix.PrefixLength == (ipv6 ? 128 : 32) && bypass.InterfaceIndex == 7 && bypass.InterfaceLuid.Value == 7 &&
            bypass.Metric == 42 && bypass.Protocol == MIB_IPPROTO_NETMGMT && same_address(bypass.NextHop, original.NextHop),
            "host bypass preserves the selected interface, metric, gateway and IPv6 scope");
        check(ipv6 ? bypass.DestinationPrefix.Prefix.Ipv6.sin6_port == 0 &&
                memcmp(&bypass.DestinationPrefix.Prefix.Ipv6.sin6_addr, path.destination.address6.data(), 16) == 0 :
                bypass.DestinationPrefix.Prefix.Ipv4.sin_port == 0 && bypass.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr == path.destination.address,
            "host bypass uses the exact IPv4/IPv6 destination without the transport port");
        path.route.NextHop = {}; path.route.NextHop.si_family = ipv6 ? AF_INET6 : AF_INET;
        check(same_address(ws::bypass_route(path).NextHop, path.route.NextHop), "on-link bypass stays on-link for both families");
        path.route.InterfaceIndex = 0;
        throws([&] { (void)ws::bypass_route(path); }, "host bypass rejects missing interface");
        path.route = original; path.source.ipv6 = !ipv6;
        throws([&] { (void)ws::bypass_route(path); }, "host bypass rejects a mismatched source family");
    }
    const auto old4 = route(false, 7, 0), old6 = route(true, 8, 0);
    const auto host4 = route(false, 7, 42, true), host6 = route(true, 8, 42, true);
    const auto own4 = route(false, 90, 0), own6 = route(true, 90, 0);
    {
        FakeRoutes fake; fake.rows = {old4, old6};
        {
            ws::RouteChanges changes(fake.api());
            check(changes.add(host4) && changes.add(host6), "bypass host routes are journaled before default changes");
            changes.set_metric(old4, 2); changes.add(own4);
            changes.set_metric(old6, 2); changes.add(own6);
            check(changes.original_metric(fake.rows[0]) == 0 && changes.original_metric(fake.rows[1]) == 0,
                "invariant snapshots normalize only applied metric overrides");
            auto foreign = fake.rows[0]; foreign.Metric = 9;
            check(changes.original_metric(foreign) == 9, "external metric changes are not hidden by invariant snapshots");
            foreign = fake.rows[0]; foreign.NextHop.Ipv4.sin_addr.s_addr = ws::parse_ipv4("192.0.2.2");
            check(changes.original_metric(foreign) == 2, "metric normalization checks the exact original route identity");
            fake.rows[0].ValidLifetime = 123;
            fake.events.clear();
        }
        check(fake.events == std::vector<std::string>{"del6:90", "set6:8", "del4:90", "set4:7", "del6:8", "del4:7"},
            "rollback removes Wintun defaults, restores old metrics, then removes bypasses in reverse order");
        check(fake.rows.size() == 2 && fake.rows[0].Metric == 0 && fake.rows[1].Metric == 0 && fake.rows[0].ValidLifetime == 123,
            "normal exit restores both default metrics without resetting current native lifetimes");
    }
    {
        FakeRoutes fake;
        auto untouched = route(false, 8, 77);
        fake.rows = {old4, untouched};
        {
            ws::RouteChanges changes(fake.api()); changes.set_metric(old4, 2);
            // An independent default changes while Wintun is running. A global
            // snapshot restore would wrongly overwrite it on shutdown.
            fake.rows[1].Metric = 55;
            fake.events.clear();
        }
        check(fake.rows[0].Metric == 0 && fake.rows[1].Metric == 55 && fake.events == std::vector<std::string>{"set4:7"},
            "shutdown restores only the replaced default, never unrelated routes from a global snapshot");
    }
    {
        FakeRoutes fake; fake.rows = {host4};
        {
            ws::RouteChanges changes(fake.api());
            check(!changes.add(host4), "existing matching host route is not adopted");
            changes.set_metric(host4, host4.Metric);
        }
        check(fake.rows.size() == 1 && fake.sets == 0 && fake.removes == 0, "pre-existing host route settings and lifetime remain untouched");
    }
    {
        FakeRoutes fake; fake.rows = {old4}; fake.fail_create = 2;
        throws([&] {
            ws::RouteChanges changes(fake.api()); changes.add(host4); changes.set_metric(old4, 2); changes.add(own4);
        }, "default creation failure propagates");
        check(fake.rows.size() == 1 && fake.rows[0].Metric == 0, "failed startup rolls back a metric override and bypass");
    }
    {
        FakeRoutes fake; fake.rows = {old4, old6}; fake.fail_set = 2;
        throws([&] {
            ws::RouteChanges changes(fake.api()); changes.add(host4); changes.set_metric(old4, 2); changes.add(own4); changes.set_metric(old6, 2);
        }, "second-family native override failure propagates");
        check(fake.rows.size() == 2 && fake.rows[0].Metric == 0 && fake.rows[1].Metric == 0,
            "partial dual-stack setup rolls back the first family as well");
    }
    for (const bool protocol : {false, true}) {
        FakeRoutes fake; fake.rows = {old4};
        {
            ws::RouteChanges changes(fake.api()); changes.set_metric(old4, 2);
            if (protocol) fake.rows[0].Protocol = MIB_IPPROTO_LOCAL;
            else fake.rows[0].Metric = 9;
        }
        check(protocol ? fake.rows[0].Protocol == MIB_IPPROTO_LOCAL && fake.rows[0].Metric == 2 : fake.rows[0].Metric == 9,
            "cleanup does not overwrite an externally changed metric or route owner");
    }
    {
        FakeRoutes fake; fake.rows = {old4};
        {
            ws::RouteChanges changes(fake.api()); changes.set_metric(old4, 2);
            fake.rows.clear();
        }
        check(fake.rows.empty(), "cleanup never recreates a route deleted externally");
    }
    {
        FakeRoutes fake; fake.rows = {old4};
        {
            ws::RouteChanges changes(fake.api());
            auto stale = old4; stale.Metric = 9;
            throws([&] { changes.set_metric(stale, 2); }, "override refuses a stale route snapshot");
            fake.fail_get = fake.gets + 1;
            throws([&] { changes.set_metric(old4, 2); }, "lookup failure precedes any native mutation");
        }
        check(fake.rows[0].Metric == 0 && fake.sets == 0, "rejected overrides do not claim ownership or modify the old route");
    }
    {
        FakeRoutes fake; fake.rows = {old4};
        {
            ws::RouteChanges changes(fake.api()); changes.add(host4); changes.set_metric(old4, 2); changes.add(own4);
            fake.fail_remove = 1;
        }
        check(fake.rows.size() == 2 && fake.rows[0].Metric == 0 && fake.find(host4) == fake.rows.end(),
            "cleanup continues restoring old defaults and removing bypasses after a native deletion error");
    }
    {
        FakeRoutes fake; fake.rows = {old4};
        {
            ws::RouteChanges changes(fake.api()); changes.set_metric(old4, 1);
            const auto intermediate = fake.rows[0]; changes.set_metric(intermediate, 2);
            check(changes.original_metric(fake.rows[0]) == 0, "repeated metric edits normalize back to the original value");
        }
        check(fake.rows[0].Metric == 0, "repeated edits are restored in reverse order");
    }
    {
        FakeRoutes fake; fake.rows = {host4}; // pre-existing route must survive
        const auto first = route(false, 8, 42, true), next = route(false, 9, 42, true);
        {
            ws::RouteChanges hosts(fake.api());
            hosts.replace_created(std::array{host4, first});
            check(!hosts.owns(host4) && hosts.owns(first), "recovery never adopts a pre-existing matching host exception");
            fake.events.clear();
            hosts.replace_created(std::array{host4, first});
            check(fake.events.empty(), "unchanged network notifications do not churn host routes");
            hosts.replace_created(std::array{host4, next});
            check(fake.events == std::vector<std::string>{"add4:9", "del4:8"},
                "network switch installs the new bypass before deleting the old owned bypass");
        }
        check(fake.rows.size() == 1 && same_key(fake.rows[0], host4), "recovery cleanup preserves external host exceptions");
    }
    {
        FakeRoutes fake;
        ws::RouteChanges hosts(fake.api()); hosts.add(host4);
        const auto next4 = route(false, 8, 42, true);
        fake.fail_create = fake.creates + 2;
        throws([&] { hosts.replace_created(std::array{next4, host6}); }, "partial replacement creation failure propagates");
        check(fake.rows.size() == 1 && hosts.owns(fake.rows[0]) && same_key(fake.rows[0], host4),
            "failed replacement creation rolls back new paths without deleting the old bypass");
        fake.fail_create = 0; fake.fail_remove = fake.removes + 1;
        throws([&] { hosts.replace_created(std::array{next4}); }, "old bypass deletion failure propagates");
        check(fake.rows.size() == 2 && hosts.owns(host4) && hosts.owns(next4),
            "failed deletion retains journal ownership of old and replacement paths");
        fake.fail_remove = 0;
        hosts.replace_created(std::array{next4});
        check(fake.rows.size() == 1 && same_key(fake.rows[0], next4), "a later native change can finish a partially applied replacement");
    }
    for (const bool protocol : {false, true}) {
        FakeRoutes fake;
        ws::RouteChanges hosts(fake.api()); hosts.add(host4);
        if (protocol) fake.rows[0].Protocol = MIB_IPPROTO_LOCAL;
        else fake.rows[0].Metric = 99;
        check(!hosts.owns(fake.rows[0]), "externally changed host route is no longer treated as an owned routing exception");
        hosts.replace_created({});
        check(fake.rows.size() == 1 && fake.removes == 0, "network reconciliation preserves externally changed host metrics and owners");
    }
    {
        FakeRoutes fake;
        {
            ws::RouteChanges hosts(fake.api()); hosts.add(host4);
            fake.rows.clear();
            hosts.replace_created(std::array{host4});
            hosts.replace_created(std::array{host4});
        }
        check(fake.creates == 3 && fake.removes == 1, "recreated owned key replaces its stale journal entry without duplicate cleanup");
    }
    for (const bool ipv6 : {false, true}) {
        FakeRoutes fake;
        const auto first = route(ipv6, 7, 0), second = route(ipv6, 8, 0), own = route(ipv6, 99, 0);
        fake.rows = {first, second};
        ws::RouteChanges metrics(fake.api()), hosts(fake.api());
        metrics.set_metric(second, 2);
        auto host = route(ipv6, 7, 42, true); hosts.add(host);
        const auto destination = addresses[ipv6 ? 1 : 0];
        const auto source7 = ipv6 ? ws::Endpoint::v6(ws::parse_ipv6("2001:db8:7::8")) : ws::Endpoint{ws::parse_ipv4("192.0.2.7"), 0};
        const auto source8 = ipv6 ? ws::Endpoint::v6(ws::parse_ipv6("2001:db8:8::8")) : ws::Endpoint{ws::parse_ipv4("192.0.2.8"), 0};
        NET_LUID excluded{}; excluded.Value = 99;
        std::vector<ws::ExternalRoute> candidates{{fake.rows[0], source7, 1}, {fake.rows[1], source8, 0}, {own, source7, 0}, {host, source7, 0}};
        auto selected = ws::select_external_route(destination, candidates, excluded, metrics, hosts);
        check(selected && selected->route.InterfaceIndex == 8 && selected->route.Metric == 0 && selected->source == source8,
            "recovery excludes Wintun and owned host pins, and compares original external metrics in both IP families");
        auto specific = route(ipv6, 9, 5000, true); specific.DestinationPrefix.PrefixLength = ipv6 ? 64 : 24;
        candidates.push_back({specific, source7, 5000});
        selected = ws::select_external_route(destination, candidates, excluded, metrics, hosts);
        check(selected && selected->route.InterfaceIndex == 9, "external longest-prefix route wins before effective metric during recovery");
        candidates = {{own, source7, 0}, {host, source7, 0}};
        check(!ws::select_external_route(destination, candidates, excluded, metrics, hosts),
            "loss of all external paths is offline, never a route back through Wintun or an obsolete owned bypass");
        candidates = {{second, source8, 0}};
        selected = ws::select_external_route(destination, candidates, excluded, metrics, hosts);
        check(selected && selected->source == source8, "a later route event supplies the replacement interface and explicit source");
        candidates[0].source = source7;
        check(ws::select_external_route(destination, candidates, excluded, metrics, hosts)->source == source7,
            "DHCP/source changes on the same interface are not cached across network events");
        candidates[0].source = {};
        check(!ws::select_external_route(destination, candidates, excluded, metrics, hosts), "recovery rejects wildcard and wrong-family sources");
        const ws::Outbound outbound{destination, source8, 8, second};
        candidates = {{first, source7, 0}, {fake.rows[1], source8, 0}};
        check(ws::select_external_route(destination, candidates, excluded, metrics, hosts, &outbound)->route.InterfaceIndex == 8,
            "equal-cost notifications preserve the current path instead of resetting flows on table-order changes");
        candidates[1].interface_metric = 5;
        check(ws::select_external_route(destination, candidates, excluded, metrics, hosts, &outbound)->route.InterfaceIndex == 7,
            "current-path preference never defeats a strictly better external route");
        auto changed = outbound; changed.route.Metric = 100;
        check(ws::same_outbound_path(outbound, changed), "metric-only notifications preserve established flows");
        changed.source = source7;
        check(!ws::same_outbound_path(outbound, changed), "source-address replacement requires old flow retirement");
        changed = outbound; changed.index = 7;
        check(!ws::same_outbound_path(outbound, changed), "outbound-interface replacement requires old flow retirement");
        changed = outbound; ++changed.route.InterfaceLuid.Value;
        check(!ws::same_outbound_path(outbound, changed), "reused interface index with another LUID is a new path");
        changed = outbound;
        if (ipv6) ++changed.route.NextHop.Ipv6.sin6_scope_id;
        else ++changed.route.NextHop.Ipv4.sin_addr.s_addr;
        check(!ws::same_outbound_path(outbound, changed), "gateway or IPv6 zone replacement is a new path");
    }
}
