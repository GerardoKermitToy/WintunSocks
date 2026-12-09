#include "network_changes.hpp"
#include "bridge.hpp"
#include "selftest.hpp"
#include "shutdown.hpp"
#include "diagnostics.h"
#include "version.h"
#include <shellapi.h>
#include <cstdlib>
#include <atomic>
#include <algorithm>
#include <charconv>
#include <iostream>
#include <thread>

namespace {
#ifdef WINTUN_SILENT
constexpr bool silent = true;
#else
constexpr bool silent = false;
#endif

struct Options {
    ws::ProxyConfig proxy;
    std::vector<ws::Cidr> routes;
    bool self_test = false;
    ws::AdapterOptions adapter;
    uint32_t test_address = 0;
    ws::Ipv6Address test_address6{};
    unsigned seconds = 0;
};
void version() {
    std::cout << "wintun-socks " << WINTUN_SOCKS_VERSION << '\n';
}
void help() {
    version();
    std::cout << R"(
wintun-socks [socks5://]HOST:PORT [options]
  --proxy HOST:PORT          Alternative to the positional proxy; IPv6: [ADDRESS]:PORT
  --username USER           SOCKS5 username/password authentication
  --password-env NAME       Read SOCKS5 password from an environment variable
  --route IPv4[/prefix]     Explicit temporary destination route (repeatable)
  --ipv6                    Add a random ULA /128 and enable IPv6 TCP/UDP proxying
  --no-skip-as-source       Set SkipAsSource=false on the new IPv4/IPv6 addresses
  --default-route           Prefer Wintun defaults; implies --no-skip-as-source
                            Temporarily override conflicting default metrics
  --bypass-addresses IP,...  Keep the old paths to these IPv4/IPv6 hosts
                            Requires --default-route; proxy bypass is automatic
  --self-test               Source-bound HTTP, TCP DNS, 5 UDP DNS; both families with --ipv6
  --test-ip IPv4            IPv4 self-test target (default 1.1.1.1; ports 80/53)
  --test-ipv6 IPv6           IPv6 target (default 2606:4700:4700::1111; needs --ipv6)
  --run-seconds N           Stop after N seconds (otherwise Ctrl+C / Windows shutdown)
  --version                 Show the application version
  --help                    Show this help

Requires Administrator, SOCKS5 over IPv4/IPv6, matching wintun.dll beside the executable.
Proxy accepts DNS names, IPv4:PORT and [IPv6]:PORT (optional numeric %scope).
With --default-route the proxy IP is resolved once, before Wintun, and pinned.
Otherwise each new TCP connection / UDP association uses a system lookup (normal OS cache).
External interface/address/route notifications recover the proxy path without polling.
The adapter/IPs stay stable; a changed path closes old flows, and new flows use the new path.
Without an external proxy/bypass path, wait for another Windows network notification.
Adapter addresses are host-only: IPv4 /32 and optional IPv6 /128.
Normally on-link defaults have LOWER priority than existing defaults.
--default-route temporarily raises conflicting default metrics and restores them on exit.
More-specific routes still win; --bypass-addresses adds old-path /32 and /128 exceptions.
Without --ipv6 the IPv6 defaults are unchanged. Bypasses need existing routes, not DNS names.
Only requested IP bindings remain enabled on the new adapter; NetBIOS, DNS registration,
LLMNR and mDNS are disabled there. Other adapters and global services are unchanged.
With --ipv6 an on-link ::/0 with the same selected priority is added too.
Normally clients must bind the Wintun source IP (SkipAsSource=true).
--no-skip-as-source permits automatic source selection; it does not change priority.
Stop from another process: OpenEvent + SetEvent on Global\WintunSocks.Stop.<adapter-name>.
Opening alone does not stop the app; close the event handle after signaling it.
Readiness: wait on Global\WintunSocks.Completed.<adapter-name>; precreation is supported.
Use a manual-reset, initially unsignaled event; the app sets it after setup.
A separate instance mutex protects the adapter; retained event handles allow restart.
Without --default-route, unbound apps normally keep the original route.
Routes are system-wide: explicit --route also affects other traffic to that prefix.
No direct fallback if SOCKS fails: TCP RST / UDP ICMP Port Unreachable.
ICMP forwarding and SOCKS UDP fragments unsupported.
IPv6 destinations use ATYP=4; proxy/UDP relay transport independently uses IPv4 or IPv6.
)";
}
Options parse_options(int argc, char** argv) {
    Options options; options.test_address = ws::parse_ipv4("1.1.1.1");
    options.test_address6 = ws::parse_ipv6("2606:4700:4700::1111");
    bool test_ipv6_set = false;
    std::string proxy, username, password_variable;
    for (int i = 1; i < argc; ++i) {
        std::string_view arg = argv[i];
        auto value = [&]() -> std::string_view { if (++i >= argc) throw std::runtime_error("Missing value for " + std::string(arg)); return argv[i]; };
        if (arg == "--proxy") { if (!proxy.empty()) throw std::runtime_error("Specify proxy once"); proxy = value(); }
        else if (arg == "--username") username = value();
        else if (arg == "--password-env") password_variable = value();
        else if (arg == "--route") { auto route = ws::parse_cidr(value()); if (!route.prefix) throw std::runtime_error("Default routes are forbidden"); options.routes.push_back(route); }
        else if (arg == "--self-test") options.self_test = true;
        else if (arg == "--ipv6") options.adapter.ipv6 = true;
        else if (arg == "--no-skip-as-source") options.adapter.skip_as_source = false;
        else if (arg == "--default-route") options.adapter.default_route = true;
        else if (arg == "--bypass-addresses") {
            for (const auto& address : ws::parse_bypass_addresses(value())) {
                auto& addresses = options.adapter.bypass_addresses;
                if (std::find(addresses.begin(), addresses.end(), address) == addresses.end()) addresses.push_back(address);
            }
        }
        else if (arg == "--test-ipv6") { options.test_address6 = ws::parse_ipv6(value()); test_ipv6_set = true; }
        else if (arg == "--test-ip") options.test_address = ws::parse_ipv4(value());
        else if (arg == "--run-seconds") {
            const auto text = value();
            auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), options.seconds);
            if (error != std::errc{} || end != text.data() + text.size() || !options.seconds || options.seconds > 86400) throw std::runtime_error("run-seconds must be 1..86400");
        }
        else if (!arg.starts_with('-') && proxy.empty()) proxy = arg;
        else throw std::runtime_error("Unknown/duplicate option: " + std::string(arg));
    }
    if (proxy.empty()) throw std::runtime_error("Specify a SOCKS5 proxy; use --help");
    if (options.adapter.default_route) options.adapter.skip_as_source = false;
    if (!options.adapter.bypass_addresses.empty() && !options.adapter.default_route)
        throw std::runtime_error("--bypass-addresses requires --default-route");
    for (const auto& address : options.adapter.bypass_addresses)
        if (!address.ipv6 && std::any_of(options.routes.begin(), options.routes.end(), [&](ws::Cidr route) {
                return route.prefix == 32 && route.network == ntohl(address.address);
            })) throw std::runtime_error("An explicit --route /32 conflicts with --bypass-addresses");
    if (test_ipv6_set && !options.adapter.ipv6) throw std::runtime_error("--test-ipv6 requires --ipv6");
    if (options.adapter.ipv6 && !ws::proxyable_ipv6(options.test_address6)) throw std::runtime_error("IPv6 test target must be global or unique-local unicast");
    options.proxy = ws::parse_proxy(proxy); options.proxy.username = username;
    options.proxy.resolve_each_connection = !options.adapter.default_route;
    if (username.empty() != password_variable.empty()) throw std::runtime_error("Use --username and --password-env together");
    if (!password_variable.empty()) {
        const auto key = ws::widen(password_variable);
        const DWORD length = GetEnvironmentVariableW(key.c_str(), nullptr, 0);
        if (!length) throw std::runtime_error("Password environment variable is empty or absent");
        std::wstring password(length, L'\0');
        const DWORD used = GetEnvironmentVariableW(key.c_str(), password.data(), length);
        if (!used || used >= length) throw std::runtime_error("Password environment variable changed");
        const int bytes = WideCharToMultiByte(CP_UTF8, 0, password.data(), static_cast<int>(used), nullptr, 0, nullptr, nullptr);
        options.proxy.password.resize(bytes);
        WideCharToMultiByte(CP_UTF8, 0, password.data(), static_cast<int>(used), options.proxy.password.data(), bytes, nullptr, nullptr);
        SecureZeroMemory(password.data(), password.size() * sizeof(wchar_t));
        (void)ws::socks_auth(options.proxy);
    }
    return options;
}
void print_metrics(const ws::Metrics& stats) {
    ws::log("Packets: Wintun->stack=" + std::to_string(stats.packets_in) + " stack->Wintun=" + std::to_string(stats.packets_out) + " dropped=" + std::to_string(stats.dropped));
    ws::log("TCP: accepted=" + std::to_string(stats.tcp_accepted) + " SOCKS_CONNECTED=" + std::to_string(stats.tcp_connected) + " bytes_up=" + std::to_string(stats.tcp_up) + " bytes_down=" + std::to_string(stats.tcp_down));
    ws::log("UDP: associations=" + std::to_string(stats.udp_associations) + " datagrams_up=" + std::to_string(stats.udp_up) + " datagrams_down=" + std::to_string(stats.udp_down));
    ws::log("IPv6 TCP: SOCKS_CONNECTED=" + std::to_string(stats.tcp6_connected) + " bytes_up=" + std::to_string(stats.tcp6_up) + " bytes_down=" + std::to_string(stats.tcp6_down));
    ws::log("IPv6 UDP: associations=" + std::to_string(stats.udp6_associations) + " datagrams_up=" + std::to_string(stats.udp6_up) + " datagrams_down=" + std::to_string(stats.udp6_down));
}
}
int run_application(int argc, char** argv) {
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg == "--help") { if (!silent) help(); return 0; }
        if (arg == "--version") { if (!silent) version(); return 0; }
    }
    ws::Shutdown stop(!silent);
    const auto stop_event = stop.event();
    ws::Winsock winsock;
    const auto options = parse_options(argc, argv);
    // Serialize the entire lifecycle, including DNS, stale-profile cleanup and
    // adapter teardown. Notification handles do not identify a running instance.
    stop.claim_adapter(ws::adapter_name(options.proxy, options.adapter.ipv6));
    // The startup lookup always precedes Wintun. Preferred-default mode pins
    // this endpoint for the whole run; ordinary mode resolves each new stream.
    const auto outbound = [&] {
        ws::Resolver resolver;
        auto request = resolver.start(options.proxy.host, options.proxy.port, ws::now_ms() + 15000);
        return ws::Outbound::find(request->wait(stop_event));
    }();
    const auto proxy = outbound.proxy;
    std::vector<ws::RoutePath> bypasses;
    for (const auto& address : options.adapter.bypass_addresses) bypasses.push_back(ws::RoutePath::find(address));
    const auto before = ws::default_routes();
    // Only the proxy needs a pre-existing route. Diagnostic targets may be
    // unreachable until Wintun supplies a default, including in bound mode.
    const auto test_route_before = options.adapter.default_route ? std::nullopt :
        ws::best_route({options.test_address, 80});
    const auto ipv6_route_before = options.adapter.ipv6 && !options.adapter.default_route ?
        ws::best_route(ws::Endpoint::v6(options.test_address6)) : std::nullopt;
    stop.check();
    ws::cleanup_stale_network_profiles(ws::adapter_name(options.proxy, options.adapter.ipv6));
    stop.check();
    ws::TestResults results;
    ws::Metrics stats;
    bool interrupted = false;
    {
        ws::Adapter adapter(options.proxy, proxy, options.adapter, stop_event);
        stop.check();
        ws::Routes routes(adapter, outbound);
        if (adapter.default_route) routes.preserve_proxy_route();
        for (const auto& path : bypasses) routes.preserve_route(path);
        routes.add_default();
        if (options.adapter.ipv6) {
            routes.add_default(AF_INET6);
            const auto unbound = ws::best_route(ws::Endpoint::v6(options.test_address6));
            if (!adapter.default_route && !ws::preserves_existing_route(ipv6_route_before, unbound))
                throw std::runtime_error("Low-priority Wintun route changed ordinary IPv6 routing");
            if (!adapter.default_route) ws::log(ipv6_route_before ? "[PASS] Existing unbound IPv6 route is unchanged" :
                "[INFO] No pre-existing IPv6 route; bound IPv6 traffic will use the SOCKS tunnel");
        }
        if (!adapter.default_route && options.routes.empty()) {
            const auto unbound = ws::best_route({options.test_address, 80});
            if (!ws::preserves_existing_route(test_route_before, unbound))
                throw std::runtime_error("Low-priority Wintun route changed ordinary unbound routing");
            if (test_route_before) ws::log("[PASS] Unbound route to " + ws::Endpoint{options.test_address, 0}.ip() + " still uses original ifIndex=" + std::to_string(test_route_before->index));
            else ws::log("[INFO] No pre-existing IPv4 route; bound IPv4 traffic will use the SOCKS tunnel");
        }
        for (auto route : options.routes) routes.add(route);
        for (const auto& path : bypasses) path.assert_preserved();
        ws::RoutePath{proxy, outbound.source, outbound.route}.assert_preserved();
        if (before != routes.original_defaults()) throw std::runtime_error("Existing default routes changed during adapter creation");
        ws::log("Adapter: " + adapter.name + "  IPv4=" + ws::Endpoint{adapter.address, 0}.ip() + "/" +
            std::to_string(ws::Adapter::ipv4_prefix_length) + "  ifIndex=" + std::to_string(adapter.index));
        ws::log("Stop event: " + ws::utf8(ws::shutdown_event_name(adapter.name)) + " (OpenEvent + SetEvent)");
        const std::string source_policy = adapter.skip_as_source ? "true" : "false";
        if (adapter.ipv6) ws::log("Adapter IPv6: " + ws::Endpoint::v6(adapter.address6).ip() + "/" +
            std::to_string(ws::Adapter::ipv6_prefix_length) + "; SkipAsSource=" + source_policy);
        ws::log("SOCKS5: " + proxy.str() + " via ifIndex=" + std::to_string(outbound.index) + " source=" + outbound.source.ip());
        ws::log(options.proxy.resolve_each_connection ? "Proxy DNS: system lookup for each new TCP/UDP association" :
            "Proxy DNS: pinned before Wintun setup (--default-route)");
        ws::log(std::string(adapter.default_route ? "Preferred default: route_metric=" : "Low-priority default: route_metric=") +
            std::to_string(adapter.default_route_metric) + " interface_metric=" + std::to_string(adapter.interface_metric) +
            " effective=" + std::to_string(uint64_t(adapter.default_route_metric) + adapter.interface_metric) +
            "; SkipAsSource=" + source_policy + ". Ctrl+C to stop.");
        stop.check();
        ws::NetworkChanges network_changes(adapter.luid);
        ws::Bridge bridge(adapter, options.proxy, outbound, stop_event, network_changes.event());
        stop.publish_completed();
        ws::log("Completed event: " + ws::utf8(ws::completed_event_name(adapter.name)) + " (signaled)");
        std::atomic<bool> tests_done = false;
        std::jthread tester;
        if (options.self_test) tester = std::jthread([&] { results = ws::run_self_tests(adapter, options.test_address, options.test_address6, stop_event); tests_done.store(true); });
        const auto end = options.seconds ? ws::now_ms() + uint64_t(options.seconds) * 1000 : 0;
        try {
            while (WaitForSingleObject(stop_event, 0) != WAIT_OBJECT_0 && !tests_done.load()) {
                if (bridge.take_network_change() && network_changes.consume()) {
                    try {
                        const auto path = routes.refresh(options.adapter.bypass_addresses);
                        if (bridge.set_outbound(path)) {
                            if (path) ws::log("Network recovered: SOCKS5 " + path->proxy.str() + " via ifIndex=" +
                                std::to_string(path->index) + " source=" + path->source.ip());
                            else ws::log("Network unavailable: waiting for Windows network notifications");
                        }
                    } catch (const std::exception& e) {
                        bridge.set_outbound(std::nullopt);
                        ws::log(std::string("Network recovery pending: ") + e.what());
                    }
                }
                bridge.step();
                adapter.track_network_profiles();
                const auto now = ws::now_ms();
                if (end && now >= end) break;
                const auto timeout = end ? std::min<DWORD>(bridge.wait_timeout(), static_cast<DWORD>(end - now)) : bridge.wait_timeout();
                bridge.wait(timeout);
            }
        } catch (...) { SetEvent(stop_event); if (tester.joinable()) tester.join(); throw; }
        interrupted = stop.requested();
        SetEvent(stop_event);
        if (tester.joinable()) tester.join();
        // External routes and addresses may legitimately change during a run.
        // Cleanup uses only the ownership journals, never the startup snapshot.
        stats = bridge.metrics();
        print_metrics(stats);
    }
    if (interrupted || ws::shutdown_cleanup_deadline()) return 0;
    ws::log("Shutdown cleanup finished; external network changes were preserved.");
    if (options.self_test) {
        const bool through_proxy = stats.tcp_connected >= 2 && stats.tcp_up > 0 && stats.tcp_down > 0 && stats.udp_associations > 0 && stats.udp_up >= 5 && stats.udp_down >= 5;
        const bool ipv6_through_proxy = !options.adapter.ipv6 || (stats.tcp6_connected >= 2 && stats.tcp6_up > 0 && stats.tcp6_down > 0 &&
            stats.udp6_associations > 0 && stats.udp6_up >= 5 && stats.udp6_down >= 5);
        const bool passed = results.passed() && through_proxy && ipv6_through_proxy;
        ws::log(passed ? "[PASS] ALL LIVE TESTS" : "[FAIL] Live tests failed (no direct fallback was used)");
        return passed ? 0 : 2;
    }
    return 0;
}
namespace {
int run_wide(int argc, wchar_t** argv) noexcept {
    ws::set_logging_enabled(!silent);
    bridge_set_diagnostics_enabled(!silent);
    if (silent) {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
        _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
    }
    try {
        std::vector<std::string> text;
        text.reserve(argc);
        for (int i = 0; i < argc; ++i) text.push_back(ws::utf8(argv[i]));
        std::vector<char*> args;
        args.reserve(argc);
        for (auto& value : text) args.push_back(value.data());
        return run_application(argc, args.data());
    } catch (const ws::ShutdownRequested&) { return 0; }
    catch (const std::exception& e) {
        if (!silent) std::cerr << "Error: " << e.what() << std::endl;
        return 1;
    } catch (...) { return 1; }
}
}
#ifdef WINTUN_SILENT
int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    int argc = 0;
    auto** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) return 1;
    const auto result = run_wide(argc, argv);
    LocalFree(argv);
    return result;
}
#else
int wmain(int argc, wchar_t** argv) { return run_wide(argc, argv); }
#endif
