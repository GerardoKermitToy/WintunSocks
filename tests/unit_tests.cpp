#include "adapter_reuse.hpp"
#include "network.hpp"
#include "protocol.hpp"
#include <array>
#include <functional>
#include <iostream>

void test_options(const std::function<void(bool, const char*)>& check);
void test_packet_filter(const std::function<void(bool, const char*)>& check);
void test_pbuf_queue(const std::function<void(bool, const char*)>& check);
void test_socket_notifications(const std::function<void(bool, const char*)>& check);
void test_network_changes(const std::function<void(bool, const char*)>& check);
void test_resolver(const std::function<void(bool, const char*)>& check);
void test_routes(const std::function<void(bool, const char*)>& check);

namespace {
unsigned checks = 0;
void check(bool value, const char* name) { ++checks; if (!value) throw std::runtime_error(name); }
void throws(const std::function<void()>& action, const char* name) {
    bool threw = false; try { action(); } catch (const std::exception&) { threw = true; }
    check(threw, name);
}
struct AdapterCreation {
    static inline std::string calls;
    static inline bool first = false, second = false, removal_error = false;
    static WINTUN_ADAPTER_HANDLE WINAPI create(LPCWSTR name, LPCWSTR type, const GUID* guid) {
        check(std::wstring_view(name) == L"127_0_0_1_1234", "adapter creation keeps the requested name");
        check(std::wstring_view(type) == ws::adapter_tunnel_type && !guid, "adapter creation keeps the standard Wintun arguments");
        const bool success = calls.empty() ? first : second;
        calls += 'C';
        SetLastError(success ? ERROR_SUCCESS : ERROR_DEVICE_NOT_AVAILABLE);
        return success ? reinterpret_cast<WINTUN_ADAPTER_HANDLE>(uintptr_t(1)) : nullptr;
    }
    static void remove(LPCWSTR name) {
        check(std::wstring_view(name) == L"127_0_0_1_1234", "adapter removal uses the requested name directly");
        calls += 'R';
        if (removal_error) throw std::runtime_error("injected native removal failure");
    }
};
void test_adapter_creation() {
    const ws::AdapterCreateApi api{AdapterCreation::create, AdapterCreation::remove};
    for (bool removal_error : {false, true}) {
        AdapterCreation::calls.clear();
        AdapterCreation::first = true;
        AdapterCreation::second = false;
        AdapterCreation::removal_error = removal_error;
        check(ws::create_adapter(L"127_0_0_1_1234", api) != nullptr && AdapterCreation::calls == "C",
            "successful creation never enumerates, opens or removes existing adapters");
        AdapterCreation::calls.clear();
        AdapterCreation::first = false;
        AdapterCreation::second = true;
        check(ws::create_adapter(L"127_0_0_1_1234", api) != nullptr && AdapterCreation::calls == "CRC",
            "failed creation removes by name and retries even if removal reports an error");
        AdapterCreation::calls.clear();
        AdapterCreation::second = false;
        throws([&] { ws::create_adapter(L"127_0_0_1_1234", api); }, "a failed second create reports the native error");
        check(AdapterCreation::calls == "CRC", "failed creation has no extra attempts, checks or waits");
    }
}
void test_adapter_names() {
    auto proxy = ws::parse_proxy("127.0.0.1:1234");
    check(ws::adapter_name(proxy, false) == "127_0_0_1_1234", "unauthenticated IPv4-only alias remains compatible");
    check(ws::adapter_name(proxy, true) == "127_0_0_1_1234_8846E984", "IPv6 without credentials has its own CRC32 suffix");
    struct Credentials { const char* username; const char* password; const char* checksum4; const char* checksum6; };
    // Те же независимые CRC32-векторы проверяются в FirewallX и Python-оснастке.
    for (const auto& credentials : std::array{
            Credentials{"user", "password", "6E081DCC", "190F2D5A"},
            Credentials{"user2", "password", "B5C28F2B", "C2C5BFBD"},
            Credentials{"user", "password2", "675158F5", "10566863"},
            Credentials{"ab", "c", "DB092C08", "AC0E1C9E"},
            Credentials{"a", "bc", "A9D437AD", "DED3073B"},
            Credentials{"имя", "пароль", "E4B7A54E", "93B095D8"},
            Credentials{"🔑", "🔒", "2CC6110C", "5BC1219A"},
            Credentials{"user", "", "3E6ECFB7", "4969FF21"},
            Credentials{"", "password", "AA242B58", "DD231BCE"}}) {
        proxy.username = credentials.username;
        proxy.password = credentials.password;
        for (bool ipv6 : {false, true})
            check(ws::adapter_name(proxy, ipv6) == std::string("127_0_0_1_1234_") +
                  (ipv6 ? credentials.checksum6 : credentials.checksum4),
                "credential/IPv6 suffix matches CRC32/IEEE over UTF-8, NUL separators and the flag byte");
    }
    proxy.username.assign(255, 'u');
    proxy.password.assign(255, 'p');
    for (bool ipv6 : {false, true}) {
        const std::string suffix = ipv6 ? "_1518F7D0" : "_621FC746";
        proxy.host = "127.0.0.1";
        proxy.port = 1234;
        check(ws::adapter_name(proxy, ipv6) == "127_0_0_1_1234" + suffix, "full SOCKS credential lengths are hashed");
        proxy.host.assign(150, 'a');
        proxy.port = 65535;
        check(ws::adapter_name(proxy, ipv6) == std::string(100, 'a') + "_65535" + suffix,
            "host truncation preserves the port and identity suffix");
        proxy.host = "fe80::1%12";
        proxy.port = 1080;
        check(ws::adapter_name(proxy, ipv6) == "fe80__1_12_1080" + suffix, "IPv6 transport retains the identity suffix");
        proxy.host = "я.example";
        check(ws::adapter_name(proxy, ipv6) == "___example_1080" + suffix, "hostname sanitation counts UTF-8 bytes");
    }
    proxy.username.clear();
    proxy.password.clear();
    check(ws::adapter_name(proxy, false) == "___example_1080", "empty credentials and disabled IPv6 omit the checksum");
    check(ws::adapter_name(proxy, true) == "___example_1080_8846E984", "empty credentials retain the enabled IPv6 checksum");
    for (const auto* endpoint : {"Proxy-Name.EXAMPLE:01080", "socks5://proxy-name.example:1080"}) {
        proxy = ws::parse_proxy(endpoint);
        check(ws::adapter_name(proxy, false) == "proxy-name_example_1080", "hostname aliases ignore ASCII case");
        check(ws::adapter_name(proxy, true) == "proxy-name_example_1080_8846E984", "IPv6 aliases ignore ASCII host case");
        check(proxy.host == (std::string_view(endpoint).starts_with("socks5://") ?
            "proxy-name.example" : "Proxy-Name.EXAMPLE"), "alias normalization preserves the resolver input");
        proxy.username = "user";
        proxy.password = "password";
        for (bool ipv6 : {false, true}) {
            const std::string expected = ipv6 ? "proxy-name_example_1080_190F2D5A" : "proxy-name_example_1080_6E081DCC";
            proxy.username = "user";
            check(ws::adapter_name(proxy, ipv6) == expected, "host normalization preserves the uppercase identity checksum");
            proxy.username = "User";
            check(ws::adapter_name(proxy, ipv6) != expected, "credential case must still distinguish tunnel identity");
        }
    }
    check(ws::adapter_name(ws::parse_proxy("[FE80::ABCD%12]:1080"), false) == "fe80__abcd_12_1080",
        "IPv6 hexadecimal case is normalized without changing the scope");
    proxy = ws::parse_proxy(std::string(150, 'A') + ":65535");
    check(ws::adapter_name(proxy, false) == std::string(100, 'a') + "_65535", "truncated host aliases use lowercase");
}
void test_route_policy() {
    const ws::AdapterOptions defaults;
    check(ws::Adapter::ipv4_prefix_length == 32 && ws::prefix_mask(ws::Adapter::ipv4_prefix_length) == 0xffffffffu,
        "Wintun IPv4 is a host /32, not a connected /24");
    check(ws::Adapter::ipv6_prefix_length == 128, "Wintun IPv6 is a host /128, not a connected /64");
    check(!ws::overlaps({ntohl(ws::parse_ipv4("10.1.2.42")), ws::Adapter::ipv4_prefix_length}, ws::parse_cidr("10.1.2.7/32")),
        "IPv4 host prefix does not capture another address in its selection pool");
    check(!ws::overlaps({ws::parse_ipv6("fd12:3456::42"), ws::Adapter::ipv6_prefix_length}, {ws::parse_ipv6("fd12:3456::7"), 128}),
        "IPv6 host prefix does not capture another address in its selection pool");
    check(!defaults.ipv6 && defaults.skip_as_source && !defaults.default_route, "default adapter policy remains source-bound and low-priority");
    const ws::RouteSelection original{{ws::parse_ipv4("192.0.2.8"), 0}, 7};
    check(ws::preserves_existing_route(std::nullopt, std::nullopt), "no original diagnostic route is not a startup error");
    check(ws::preserves_existing_route(std::nullopt, original), "a new diagnostic route is allowed when none existed");
    check(ws::preserves_existing_route(original, original), "existing source and interface are preserved");
    check(!ws::preserves_existing_route(original, std::nullopt), "losing an existing diagnostic route is still an error");
    auto changed = original;
    ++changed.index;
    check(!ws::preserves_existing_route(original, changed), "changing an existing diagnostic interface is still an error");
    changed = original;
    changed.source.address = ws::parse_ipv4("192.0.2.9");
    check(!ws::preserves_existing_route(original, changed), "changing an existing diagnostic source is still an error");
    auto metrics = ws::choose_route_metrics(25, 50, false);
    check(metrics.interface_metric == 5000 && metrics.route_metric == 5000, "ordinary route keeps the metric floor");
    metrics = ws::choose_route_metrics(7000, 20000, false);
    check(metrics.interface_metric == 21000 && metrics.route_metric == 21000, "ordinary route ranks below all enabled families");
    metrics = ws::choose_route_metrics(9000, 100, false);
    check(metrics.interface_metric == 10000 && metrics.route_metric == 10000, "ordinary metric accounts for interface priority");
    metrics = ws::choose_route_metrics(25, 50, true);
    check(metrics.interface_metric == 1 && metrics.route_metric == 0, "preferred default uses effective metric one");
    metrics = ws::choose_route_metrics(0, 0, true);
    check(metrics.interface_metric == 1 && metrics.route_metric == 0, "preferred default works with no previous default");
    check(ws::preferred_route_metric(0, 0) == 2 && ws::preferred_route_metric(1, 0) == 2 &&
        ws::preferred_route_metric(0, 1) == 1, "preferred mode raises only conflicting defaults to effective metric two");
    check(ws::preferred_route_metric(0, 2) == 0 && ws::preferred_route_metric(7, 0) == 7 &&
        ws::preferred_route_metric(0xffffffff, 1) == 0xffffffff, "nonconflicting default metrics remain unchanged without overflow");
    throws([&] { (void)ws::choose_route_metrics(0xffffffff, 0, false); }, "ordinary metric rejects interface overflow");
    throws([&] { (void)ws::choose_route_metrics(1, UINT64_MAX, false); }, "ordinary metric rejects overflow before adding the margin");
    ws::Outbound outbound;
    outbound.proxy = {ws::parse_ipv4("203.0.113.7"), 1080};
    outbound.source = {ws::parse_ipv4("192.0.2.8"), 0}; outbound.index = 7;
    InitializeIpForwardEntry(&outbound.route);
    outbound.route.InterfaceIndex = outbound.index;
    outbound.route.InterfaceLuid.Value = 1234;
    outbound.route.DestinationPrefix.Prefix.si_family = AF_INET;
    outbound.route.NextHop.Ipv4 = ws::Endpoint{ws::parse_ipv4("192.0.2.1"), 0}.sockaddr();
    outbound.route.Metric = 42;
    const auto row = ws::proxy_bypass_route(outbound);
    check(row.DestinationPrefix.PrefixLength == 32 && row.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr == outbound.proxy.address &&
        row.DestinationPrefix.Prefix.Ipv4.sin_port == 0, "proxy bypass is an exact host route independent of proxy port");
    check(row.InterfaceIndex == 7 && row.InterfaceLuid.Value == 1234 && row.NextHop.Ipv4.sin_addr.s_addr == ws::parse_ipv4("192.0.2.1") &&
        row.Metric == 42 && row.Protocol == MIB_IPPROTO_NETMGMT, "proxy bypass preserves the original interface, gateway and route metric");
    outbound.route.NextHop.Ipv4.sin_addr.s_addr = 0;
    check(ws::proxy_bypass_route(outbound).NextHop.Ipv4.sin_addr.s_addr == 0, "on-link proxy stays on-link");
    outbound.index = 0;
    throws([&] { (void)ws::proxy_bypass_route(outbound); }, "proxy bypass rejects a missing interface");
    outbound.index = 8;
    throws([&] { (void)ws::proxy_bypass_route(outbound); }, "proxy bypass rejects a mismatched route snapshot");
    outbound.index = 7; outbound.source = {};
    throws([&] { (void)ws::proxy_bypass_route(outbound); }, "proxy bypass rejects a wildcard source");
    outbound.source = {ws::parse_ipv4("192.0.2.8"), 0}; outbound.proxy.address = 0;
    throws([&] { (void)ws::proxy_bypass_route(outbound); }, "proxy bypass rejects an unspecified proxy");
    outbound.proxy = ws::Endpoint::v6(ws::parse_ipv6("2001:db8::7"), 1080);
    throws([&] { (void)ws::proxy_bypass_route(outbound); }, "proxy bypass rejects mismatched source/proxy families");
    outbound.source = ws::Endpoint::v6(ws::parse_ipv6("2001:db8:1::8"));
    outbound.route.DestinationPrefix.Prefix.si_family = AF_INET6;
    outbound.route.NextHop = {};
    outbound.route.NextHop.Ipv6 = ws::Endpoint::v6(ws::parse_ipv6("fe80::1")).sockaddr6();
    outbound.route.NextHop.Ipv6.sin6_scope_id = outbound.index;
    const auto row6 = ws::proxy_bypass_route(outbound);
    check(row6.DestinationPrefix.PrefixLength == 128 && row6.DestinationPrefix.Prefix.si_family == AF_INET6 &&
        row6.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte[15] == 7 && row6.DestinationPrefix.Prefix.Ipv6.sin6_port == 0,
        "IPv6 proxy bypass is an exact /128 host route");
    check(row6.NextHop.Ipv6.sin6_scope_id == 7 && row6.InterfaceIndex == 7 && row6.Metric == 42,
        "IPv6 proxy bypass preserves gateway zone, interface and metric");
}
void test_source_binding(bool ipv6) {
    const auto loopback = ipv6 ? ws::Endpoint::v6(ws::parse_ipv6("::1")) : ws::Endpoint{ws::parse_ipv4("127.0.0.1"), 0};
    const auto wildcard = ipv6 ? ws::Endpoint::v6({}) : ws::Endpoint{};
    sockaddr_storage destination{};
    if (ipv6) *reinterpret_cast<sockaddr_in6*>(&destination) = loopback.sockaddr6();
    else *reinterpret_cast<sockaddr_in*>(&destination) = loopback.sockaddr();
    DWORD index = 0;
    check(GetBestInterfaceEx(reinterpret_cast<sockaddr*>(&destination), &index) == NO_ERROR && index != 0, "find loopback interface without network traffic");
    throws([&] { ws::bind_to_adapter(INVALID_SOCKET, index, loopback); }, "source binding rejects invalid socket");
    for (const int type : {SOCK_STREAM, SOCK_DGRAM}) {
        ws::Socket socket(::socket(ipv6 ? AF_INET6 : AF_INET, type, type == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP));
        check(static_cast<bool>(socket), "create source-bound test socket");
        throws([&] { ws::bind_to_adapter(socket.get(), 0, loopback); }, "source binding rejects index zero instead of falling back");
        throws([&] { ws::bind_to_adapter(socket.get(), index, wildcard); }, "source binding rejects wildcard IP");
        ws::bind_to_adapter(socket.get(), index, loopback);
        DWORD actual = 0; int size = sizeof(actual);
        check(getsockopt(socket.get(), ipv6 ? IPPROTO_IPV6 : IPPROTO_IP, ipv6 ? IPV6_UNICAST_IF : IP_UNICAST_IF,
            reinterpret_cast<char*>(&actual), &size) == 0 && size == sizeof(actual) && actual == index, "source binding uses correct interface byte order");
        sockaddr_storage local{}; int length = sizeof(local);
        check(getsockname(socket.get(), reinterpret_cast<sockaddr*>(&local), &length) == 0, "source is bound before connect");
        const bool bound = ipv6
            ? local.ss_family == AF_INET6 && IN6_IS_ADDR_LOOPBACK(&reinterpret_cast<const sockaddr_in6*>(&local)->sin6_addr)
            : local.ss_family == AF_INET && reinterpret_cast<const sockaddr_in*>(&local)->sin_addr.s_addr == loopback.address;
        check(bound, "source binding selects the explicit IP address");
        const auto port = ipv6 ? reinterpret_cast<const sockaddr_in6*>(&local)->sin6_port : reinterpret_cast<const sockaddr_in*>(&local)->sin_port;
        check(port != 0, "source binding allocates a local port before connect");
        throws([&] { ws::bind_to_adapter(socket.get(), index, loopback); }, "source bind errors do not silently fall back");
    }
}
}
int main() {
    try {
        ws::Winsock winsock;
        test_options(check);
        test_adapter_names();
        test_adapter_creation();
        test_route_policy();
        test_routes(check);
        test_packet_filter(check);
        test_pbuf_queue(check);
        test_socket_notifications(check);
        test_network_changes(check);
        test_resolver(check);
        test_source_binding(false);
        test_source_binding(true);
        const NET_LUID invalid_interface{};
        throws([&] { ws::disable_netbios(invalid_interface); }, "NetBIOS configuration rejects invalid interface before changing settings");
        throws([&] { ws::configure_ip_bindings(invalid_interface); }, "binding configuration rejects invalid interface before changing settings");
        throws([&] { ws::disable_adapter_name_services(invalid_interface); }, "DNS configuration rejects invalid interface before changing settings");
        throws([&] { ws::configure_ip_bindings(invalid_interface, true); }, "dual-stack bindings reject invalid interface before changing settings");
        auto proxy = ws::parse_proxy("socks5://127.0.0.1:10826");
        check(ws::adapter_name(proxy, false) == "127_0_0_1_10826", "adapter name");
        check(ws::adapter_name(ws::parse_proxy("proxy.example:1080"), false) == "proxy_example_1080", "hostname adapter name");
        check(ws::parse_proxy("socks5://proxy.example:1080").host == "proxy.example", "SOCKS hostname is retained for system resolution");
        check(ws::parse_proxy("[::1]:1080").host == "::1" && ws::parse_proxy("socks5://[2001:db8::1]:1080").port == 1080,
            "bracketed IPv6 proxy with optional scheme");
        check(ws::parse_proxy("[fe80::1%12]:1080").host == "fe80::1%12", "IPv6 proxy retains a numeric zone");
        check(ws::parse_proxy("прокси.example:1080").host == "прокси.example", "Unicode proxy hostname is retained as UTF-8");
        for (const char* bad : {"", "a:0", "a:65536", "a:-1", "a:80junk", "http://a:80", "a:1/x", "user@a:80", "a\n:80",
                "::1:1080", "[::1]", "[]:1080", "[abc]:1080", "[::1]:0", "[::1]:1080x", "[::1]x:1080", "[::1]]:1080",
                "[fe80::1%]:1080", "[fe80::1%0]:1080", "[fe80::1%4294967296]:1080", "[fe80::1%zone]:1080"})
            throws([&] { (void)ws::parse_proxy(bad); }, "reject malformed proxy");
        throws([&] { (void)ws::parse_proxy(std::string_view{"proxy\0invalid:1080", 18}); }, "proxy rejects embedded NUL");
        check(ws::prefix_mask(0) == 0 && ws::prefix_mask(32) == 0xffffffff, "prefix bounds");
        check(ws::overlaps(ws::parse_cidr("10.1.0.0/16"), ws::parse_cidr("10.1.2.0/24")), "overlapping prefixes");
        check(!ws::overlaps(ws::parse_cidr("10.1.0.0/16"), ws::parse_cidr("10.2.0.0/16")), "disjoint prefixes");
        const auto normalized = ws::cidr_text(ws::parse_cidr("192.168.5.9/24"));
        check(normalized == "192.168.5.0/24", "CIDR normalization");
        std::array occupied{ws::parse_cidr("10.0.0.0/8"), ws::parse_cidr("172.16.0.0/12")};
        for (uint32_t seed = 0; seed < 70000; seed += 997) {
            auto subnet = ws::choose_private_subnet(occupied, seed);
            check((subnet.network & 0xffff0000u) == 0xc0a80000u, "random subnet avoids entire occupied ranges");
        }
        std::array all{occupied[0], occupied[1], ws::parse_cidr("192.168.0.0/16")};
        throws([&] { (void)ws::choose_private_subnet(all, 0xffffffff); }, "no available subnet");
        std::array split{ws::parse_cidr("10.0.0.0/25")};
        check(!ws::overlaps(ws::choose_private_subnet(split, 0), split[0]), "avoid overlap even if existing prefix smaller than /24");
        check(ws::socks_greeting(proxy) == ws::Bytes({5, 1, 0}), "no auth greeting");
        proxy.username = "u"; proxy.password = "p";
        check(ws::socks_greeting(proxy) == ws::Bytes({5, 1, 2}), "auth greeting");
        check(ws::socks_auth(proxy) == ws::Bytes({1, 1, 'u', 1, 'p'}), "RFC1929 encoding");
        proxy.username.assign(256, 'x');
        throws([&] { (void)ws::socks_auth(proxy); }, "credential length bounds");
        const ws::Endpoint target{ws::parse_ipv4("1.2.3.4"), 1080};
        const auto request = ws::socks_request(1, target);
        check(request == ws::Bytes({5, 1, 0, 1, 1, 2, 3, 4, 4, 56}), "CONNECT encoding");
        auto reply = ws::Bytes({5, 0, 0, 1, 0, 0, 0, 0, 4, 56});
        for (size_t i = 0; i < reply.size(); ++i) check(!ws::socks_reply_size(std::span(reply).first(i)), "fragmented reply is incomplete");
        check(ws::socks_reply_size(reply) == 10, "complete reply");
        check(ws::socks_bound_address(reply, target).endpoint == target, "UDP wildcard relay uses proxy address");
        reply[1] = 7;
        throws([&] { (void)ws::socks_reply_size(reply); }, "SOCKS errors propagate");
        reply = {5, 0, 0, 3, 3, 'a', 'b', 'c', 0, 53};
        check(ws::socks_reply_size(reply) == 10, "domain reply length");
        const auto bound = ws::socks_bound_address(reply, target);
        check(bound.host == "abc" && bound.endpoint.address == 0 && bound.endpoint.port == 53,
            "domain relay parsing returns host and port without synchronous DNS");
        reply[6] = 0;
        throws([&] { (void)ws::socks_bound_address(reply, target); }, "relay hostname rejects embedded NUL instead of resolving a truncated name");
        reply[6] = 'b';
        reply[8] = reply[9] = 0;
        throws([&] { (void)ws::socks_bound_address(reply, target); }, "domain relay rejects port zero before starting DNS");
        reply[3] = 9;
        throws([&] { (void)ws::socks_reply_size(reply); }, "unknown ATYP rejected");
        auto udp = ws::socks_udp_packet(target, ws::Bytes{0, 255, 17});
        std::array<uint8_t, 22> udp_header;
        udp_header.fill(0xff);
        const auto udp_header_size = ws::socks_udp_header(target, 3, udp_header);
        check(udp_header_size == 10 && std::equal(udp_header.begin(), udp_header.begin() + 10, udp.begin()), "UDP header matches contiguous IPv4 wire encoding");
        throws([&] { (void)ws::socks_udp_header(target, 0, std::span(udp_header).first(9)); }, "UDP rejects undersized header buffer");
        throws([&] { (void)ws::socks_udp_header(target, 65498, udp_header); }, "UDP rejects oversized IPv4 payload before send");
        auto decoded = ws::parse_socks_udp(udp);
        check(decoded && decoded->endpoint == target && decoded->payload.size() == 3 && decoded->payload[1] == 255, "UDP roundtrip binary payload");
        udp[2] = 1; check(!ws::parse_socks_udp(udp), "SOCKS fragment rejected");
        udp[2] = 0; udp[0] = 1; check(!ws::parse_socks_udp(udp), "UDP RSV rejected");
        check(!ws::parse_socks_udp(ws::Bytes{0, 0}), "short UDP rejected");
        check(ws::parse_socks_udp(ws::socks_udp_packet(target, {}))->payload.empty(), "empty UDP supported");
        throws([&] { (void)ws::socks_udp_packet(target, ws::Bytes(65498)); }, "oversize UDP rejected");
        const ws::Bytes header{0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7};
        check(ws::internet_checksum(header) == 0x220d, "RFC1071 checksum vector");
        ws::Bytes datagram{0x12, 0x34, 0x00, 0x35, 0, 11, 0, 0, 'a', 'b', 'c'};
        auto checksum = ws::transport_checksum(target.address, ws::parse_ipv4("10.0.0.1"), 17, datagram);
        ws::write_be16(datagram.data() + 6, checksum ? checksum : 0xffff);
        check(ws::transport_checksum(target.address, ws::parse_ipv4("10.0.0.1"), 17, datagram) == 0, "UDP checksum including odd payload");
        datagram.back() ^= 1;
        check(ws::transport_checksum(target.address, ws::parse_ipv4("10.0.0.1"), 17, datagram) != 0, "corrupt UDP detected");
        const auto source6 = ws::Endpoint::v6(ws::parse_ipv6("2001:db8::1"), 0x1234);
        const auto target6 = ws::Endpoint::v6(ws::parse_ipv6("2001:db8::2"), 53);
        check(source6.ip() == "2001:db8::1" && source6.str() == "[2001:db8::1]:4660", "IPv6 endpoint formatting");
        const auto sa6 = target6.sockaddr6();
        check(sa6.sin6_family == AF_INET6 && ntohs(sa6.sin6_port) == 53 && sa6.sin6_addr.u.Byte[15] == 2, "IPv6 sockaddr encoding");
        throws([&] { (void)target6.sockaddr(); }, "IPv6 cannot be sent on IPv4 socket");
        throws([&] { (void)target.sockaddr6(); }, "IPv4 cannot be sent on IPv6 socket");
        for (const char* bad : {"", "1.2.3.4", "2001:db8:::1", "[::1]", "fe80::1%12"})
            throws([&] { (void)ws::parse_ipv6(bad); }, "reject malformed or scoped IPv6");
        for (const char* bad : {"::", "::1", "fe80::1", "ff02::1", "::ffff:1.2.3.4", "fec0::1"})
            check(!ws::proxyable_ipv6(ws::parse_ipv6(bad)), "reject nonproxyable IPv6 destination");
        check(ws::proxyable_ipv6(source6.address6) && ws::proxyable_ipv6(ws::parse_ipv6("fd12:3456::1")), "allow global and ULA IPv6");
        const auto network6 = ws::Cidr6{ws::parse_ipv6("fd12:3456:789a:1::"), 64};
        check(ws::overlaps(network6, {ws::parse_ipv6("fd12:3456:789a::"), 48}), "IPv6 supernet overlap");
        check(!ws::overlaps(network6, {ws::parse_ipv6("fd12:3456:789a:2::"), 64}), "IPv6 disjoint /64s");
        check(ws::overlaps(network6, {ws::parse_ipv6("fd12:3456:789a:1:8000::"), 65}), "IPv6 non-byte prefix overlap");
        check(!ws::overlaps({ws::parse_ipv6("fd12:3456:789a:1::"), 65}, {ws::parse_ipv6("fd12:3456:789a:1:8000::"), 65}), "IPv6 non-byte prefix mismatch");
        check(ws::overlaps(network6, {ws::parse_ipv6("::"), 0}), "IPv6 /0 overlaps all");
        throws([&] { (void)ws::overlaps(network6, {{}, 129}); }, "invalid IPv6 prefix rejected");
        const std::array occupied6{network6};
        const auto chosen6 = ws::choose_private_subnet6(occupied6, network6.network);
        check(chosen6.network[0] == 0xfd && chosen6.prefix == 64 && !ws::overlaps(chosen6, network6), "random ULA avoids occupied /64");
        const std::array all6{ws::Cidr6{ws::parse_ipv6("fd00::"), 8}};
        throws([&] { (void)ws::choose_private_subnet6(all6, {}); }, "blocked ULA range fails safely");
        auto request6 = ws::socks_request(1, target6);
        check(request6.size() == 22 && request6[0] == 5 && request6[1] == 1 && request6[3] == 4 &&
            std::equal(target6.address6.begin(), target6.address6.end(), request6.begin() + 4) && ws::read_be16(request6.data() + 20) == 53, "IPv6 CONNECT ATYP=4 encoding");
        request6[1] = 0;
        for (size_t i = 0; i < request6.size(); ++i)
            check(!ws::socks_reply_size(std::span(request6).first(i)), "IPv6 fragmented reply incomplete");
        check(ws::socks_reply_size(request6) == 22, "IPv6 reply parsed");
        check(ws::socks_bound_address(request6, target).endpoint == target6, "IPv6 UDP relay ATYP=4 is accepted over an IPv4 proxy");
        auto wildcard6 = ws::socks_request(0, ws::Endpoint::v6({}, 1080));
        check(ws::socks_bound_address(wildcard6, target6).endpoint == ws::Endpoint::v6(target6.address6, 1080),
            "IPv6 wildcard relay inherits the proxy IP and returned port");
        reply = {5, 0, 0, 1, 0, 0, 0, 0, 4, 56};
        check(ws::socks_bound_address(reply, target6).endpoint == ws::Endpoint::v6(target6.address6, 1080),
            "IPv4 wildcard relay inherits an IPv6 proxy without becoming 0.0.0.0");
        auto scoped = ws::Endpoint::v6(ws::parse_ipv6("fe80::1"), 1080); scoped.scope_id = 12;
        const auto native = scoped.sockaddr6();
        check(scoped.str() == "[fe80::1%12]:1080" && ws::endpoint_from_sockaddr(reinterpret_cast<const sockaddr*>(&native), sizeof(native), 1080) == scoped,
            "IPv6 transport scope survives native conversion and formatting");
        const auto udp6 = ws::socks_udp_packet(target6, ws::Bytes{0, 255, 17});
        udp_header.fill(0xff);
        check(ws::socks_udp_header(target6, 3, udp_header) == 22 && std::equal(udp_header.begin(), udp_header.end(), udp6.begin()), "UDP header matches contiguous IPv6 wire encoding");
        const auto decoded6 = ws::parse_socks_udp(udp6);
        check(decoded6 && decoded6->endpoint == target6 && decoded6->payload.size() == 3 && decoded6->payload[1] == 255, "IPv6 UDP ATYP=4 roundtrip");
        for (size_t i = 0; i < 22; ++i) check(!ws::parse_socks_udp(std::span(udp6).first(i)), "short IPv6 UDP header rejected");
        auto bad6 = udp6; bad6[2] = 1; check(!ws::parse_socks_udp(bad6), "IPv6 SOCKS fragments rejected");
        bad6 = udp6; bad6[20] = bad6[21] = 0; check(!ws::parse_socks_udp(bad6), "IPv6 UDP zero port rejected");
        check(ws::parse_socks_udp(ws::socks_udp_packet(target6, {}))->payload.empty(), "empty IPv6 UDP supported");
        check(ws::socks_udp_packet(target6, ws::Bytes(65485)).size() == 65507, "IPv6 SOCKS datagram size boundary");
        throws([&] { (void)ws::socks_udp_packet(target6, ws::Bytes(65486)); }, "oversize IPv6 UDP rejected");
        datagram = {0x12, 0x34, 0, 0x35, 0, 11, 0, 0, 'a', 'b', 'c'};
        const auto checksum6 = ws::transport_checksum(source6, target6, 17, datagram);
        check(checksum6 == 0xcd97, "IPv6 UDP independent checksum vector");
        ws::write_be16(datagram.data() + 6, checksum6);
        check(ws::transport_checksum(source6, target6, 17, datagram) == 0, "IPv6 UDP checksum verification");
        datagram.back() ^= 1;
        check(ws::transport_checksum(source6, target6, 17, datagram) != 0, "IPv6 corrupt UDP detected");
        throws([&] { (void)ws::transport_checksum(source6, target, 17, datagram); }, "mixed-family checksum rejected");
        ws::Bytes ipv6_packet(48); ipv6_packet[0] = 0x60; ipv6_packet[6] = 17; ws::write_be16(ipv6_packet.data() + 4, 8);
        check(ws::ipv6_transport_protocol(ipv6_packet) == 17, "plain IPv6 UDP accepted");
        ipv6_packet[6] = 6; check(ws::ipv6_transport_protocol(ipv6_packet) == 6, "plain IPv6 TCP accepted");
        ipv6_packet[6] = 58; check(!ws::ipv6_transport_protocol(ipv6_packet), "IPv6 ICMP not proxied");
        ipv6_packet[6] = 17; ipv6_packet[5] = 9; check(!ws::ipv6_transport_protocol(ipv6_packet), "IPv6 wrong payload length rejected");
        check(!ws::ipv6_transport_protocol(ws::Bytes(39)), "short IPv6 rejected");
        ipv6_packet.resize(56); ws::write_be16(ipv6_packet.data() + 4, 16); ipv6_packet[6] = 60; ipv6_packet[40] = 17;
        check(ws::ipv6_transport_protocol(ipv6_packet) == 17, "IPv6 destination extension accepted");
        ipv6_packet[41] = 2; check(!ws::ipv6_transport_protocol(ipv6_packet), "truncated IPv6 extension rejected");
        ipv6_packet[41] = 0; ipv6_packet[6] = 44;
        check(ws::ipv6_transport_protocol(ipv6_packet) == 17, "IPv6 first fragment accepted");
        ws::write_be16(ipv6_packet.data() + 42, 8);
        check(ws::ipv6_transport_protocol(ipv6_packet) == 17, "IPv6 subsequent UDP fragment accepted");
        ipv6_packet[40] = 58; check(!ws::ipv6_transport_protocol(ipv6_packet), "fragmented IPv6 ICMP not proxied");
        check(ws::utf8(L"") == "" && ws::utf8(L"proxy") == "proxy", "UTF-8 empty/ASCII command line");
        check(ws::utf8(ws::widen("пароль-прокси")) == "пароль-прокси", "Unicode command-line roundtrip");
        throws([&] { (void)ws::utf8(std::wstring(1, wchar_t(0xd800))); }, "invalid UTF-16 rejected");
        ws::set_logging_enabled(false);
        check(!ws::logging_enabled(), "silent logging policy");
        ws::set_logging_enabled(true);
        const std::wstring alias = L"127_0_0_1_10812";
        check(ws::matches_adapter_profile(alias, alias, alias), "exact legacy profile identity");
        check(ws::matches_adapter_profile(alias + L" 12", alias, alias), "Windows numeric profile suffix");
        for (const auto* suffix : {L" ", L"12", L" 12 extra", L" -1", L" 1.0", L" x", L" 1 2"})
            check(!ws::matches_adapter_profile(alias + suffix, alias, alias), "ambiguous legacy profile name preserved");
        check(!ws::matches_adapter_profile(alias, L"wintun", alias), "foreign profile description preserved");
        check(!ws::matches_adapter_profile(alias, alias, L""), "empty cleanup identity rejected");
        check(!ws::matches_adapter_profile(L"wintun 12", L"wintun", alias), "other Wintun profiles preserved");
        check(!ws::matches_adapter_profile(L"127_0_0_1_10826", L"127_0_0_1_10826", alias), "another proxy's profiles preserved");
        std::cout << "PASS: " << checks << " checks\n";
        return 0;
    } catch (const std::exception& e) { std::cerr << "FAIL after " << checks << " checks: " << e.what() << '\n'; return 1; }
}
