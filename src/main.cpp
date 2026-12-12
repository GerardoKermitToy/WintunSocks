#include "network_changes.hpp"
#include "options.hpp"
#include "bridge.hpp"
#include "selftest.hpp"
#include "shutdown.hpp"
#include "version.h"
#include <shellapi.h>
#include <cstdlib>
#include <atomic>
#include <algorithm>
#include <iostream>
#include <thread>

namespace {
#ifdef WINTUN_SILENT
constexpr bool silent = true;
#else
constexpr bool silent = false;
#endif

void version() {
    std::cout << "wintun-socks " << WINTUN_SOCKS_VERSION << '\n';
}
void help() {
    version();
    std::cout << R"(
wintun-socks [socks5://]HOST:PORT [options]
wintun-socks --config FILE [--profile NAME] [options]
  --config FILE             Read a UTF-8 INI file (only when explicitly requested)
  --profile NAME            Select a named section on top of [defaults]
  --check-config            Validate effective options/environment, then exit without network changes
  --list-profiles           List named sections, then exit; requires --config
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
  --run-seconds N           Stop after 1..86400 seconds; 0 removes the time limit
  --no-ipv6 / --no-default-route / --no-self-test
                            Disable the corresponding configured option
  --skip-as-source         Restore source-bound mode (unless --default-route)
  --clear-routes / --clear-bypass-addresses
                            Clear the corresponding inherited list
  --version                 Show the application version
  --help                    Show this help

INI precedence: built-in defaults < [defaults] < selected profile < command line.
Keys use option names without --; booleans are true/false; passwords use password-env.
The first route/bypass setting in a higher layer replaces the inherited list.
No automatic file discovery or reload. --check-config does not test proxy connectivity.

Requires Administrator, SOCKS5 over IPv4/IPv6, ownership-safe wintun.dll beside the executable.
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
Optional discovery, notifications and adapter hardening failures produce warnings, not exit.
Missing proxy/bypass paths keep the process running; incomplete IP/routes defer readiness.
Only this adapter is configured; other adapters and global services are unchanged.
With --ipv6 an on-link ::/0 with the same selected priority is added too.
Normally clients must bind the Wintun source IP (SkipAsSource=true).
--no-skip-as-source permits automatic source selection; it does not change priority.
Stop from another process: OpenEvent + SetEvent on Global\WintunSocks.Stop.<adapter-name>.
Opening alone does not stop the app; close the event handle after signaling it.
Readiness: wait on Global\WintunSocks.Completed.<adapter-name>; precreation is supported.
Use a manual-reset, initially unsignaled event; the app sets it after setup.
A separate instance mutex protects the adapter; retained event handles allow restart.
Adapter setup creates first; on failure it removes the same-name Wintun and retries.
Without --default-route, unbound apps normally keep the original route.
Routes are system-wide: explicit --route also affects other traffic to that prefix.
No direct fallback if SOCKS fails: TCP RST / UDP ICMP Port Unreachable.
ICMP forwarding and SOCKS UDP fragments unsupported.
IPv6 destinations use ATYP=4; proxy/UDP relay transport independently uses IPv4 or IPv6.
)";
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
    std::vector<std::string_view> arguments;
    for (int i = 1; i < argc; ++i) arguments.emplace_back(argv[i]);
    const auto options = ws::parse_options(arguments);
    switch (options.action) {
    case ws::OptionAction::help: if (!silent) help(); return 0;
    case ws::OptionAction::version: if (!silent) version(); return 0;
    case ws::OptionAction::check_config:
        if (!silent) std::cout << "Configuration is valid (no network changes made).\n";
        return 0;
    case ws::OptionAction::list_profiles:
        if (!silent) for (const auto& profile : options.profiles) std::cout << profile << '\n';
        return 0;
    case ws::OptionAction::run: break;
    }
    ws::Shutdown stop(!silent);
    const auto stop_event = stop.event();
    ws::Winsock winsock;
    // Serialize the entire lifecycle, including DNS, stale-profile cleanup and
    // adapter teardown. Notification handles do not identify a running instance.
    const auto alias = ws::adapter_name(options.proxy, options.adapter.ipv6);
    stop.claim_adapter(alias);
    // The startup lookup always precedes Wintun. Preferred-default mode pins
    // this endpoint for the whole run; ordinary mode resolves each new stream.
    std::vector<ws::Endpoint> proxy_addresses;
    {
        ws::Resolver resolver;
        auto request = resolver.start(options.proxy.host, options.proxy.port, ws::now_ms() + 15000);
        proxy_addresses = request->wait(stop_event);
    }
    const auto initial_path = ws::Outbound::lookup(proxy_addresses);
    const auto proxy = initial_path ? initial_path->proxy : proxy_addresses.front();
    const ws::Outbound outbound = initial_path.value_or(ws::Outbound{proxy});
    if (!initial_path) ws::warn("Proxy path", "not available yet; keeping the tunnel alive until a network change");
    std::vector<ws::RoutePath> bypasses;
    for (const auto& address : options.adapter.bypass_addresses) {
        if (const auto path = ws::RoutePath::lookup(address)) bypasses.push_back(*path);
        else ws::warn("Bypass path", "not available yet; preferred default setup will wait for a network change");
    }
    stop.check();
    // Remove this alias's stale records before the profile snapshot and adapter
    // creation, including when an older same-name Wintun still exists.
    ws::cleanup_stale_network_profiles(alias);
    stop.check();
    ws::TestResults results;
    ws::Metrics stats;
    bool interrupted = false;
    {
        ws::Adapter adapter(options.proxy, proxy, options.adapter, stop_event);
        stop.check();
        ws::Routes routes(adapter, outbound, initial_path ? std::span<const ws::Endpoint>{} : proxy_addresses);
        bool preferred_paths_ready = !adapter.default_route;
        if (adapter.default_route && initial_path && bypasses.size() == options.adapter.bypass_addresses.size())
            preferred_paths_ready = ws::try_network_setup("Preferred default bypasses", [&] {
                routes.preserve_proxy_route();
                for (const auto& path : bypasses) routes.preserve_route(path);
            }, stop_event);
        const auto install_routes = [&](bool paths_ready) {
            bool ready = paths_ready && adapter.ensure_configured();
            if (ready) {
                ready = ws::try_network_setup("Wintun IPv4 default route", [&] { routes.add_default(); }, stop_event);
                if (options.adapter.ipv6) {
                    const bool ready6 = ws::try_network_setup("Wintun IPv6 default route", [&] { routes.add_default(AF_INET6); }, stop_event);
                    ready = ready6 && ready;
                }
            }
            for (auto route : options.routes) {
                const bool added = ws::try_network_setup("Wintun explicit route", [&] { routes.add(route); }, stop_event);
                ready = added && ready;
            }
            return ready;
        };
        bool routes_ready = install_routes(preferred_paths_ready);
        // Windows routes may change during setup. Native notifications reconcile
        // the current path; a stale snapshot must never reject a ready adapter.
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
        ws::Bridge bridge(adapter, options.proxy, outbound, stop_event, network_changes.event(), {}, adapter.profiles_event());
        if (!initial_path) bridge.set_outbound(std::nullopt);
        bool completed = false;
        const auto publish_ready = [&] {
            if (!completed && adapter.ensure_configured() && routes_ready) {
                completed = ws::try_network_setup("Completed event", [&] { stop.publish_completed(); }, stop_event);
                if (completed) ws::log("Completed event: " + ws::utf8(ws::completed_event_name(adapter.name)) + " (signaled)");
            }
        };
        publish_ready();
        if (!completed) ws::warn("Tunnel setup", "incomplete; process remains running and readiness is not signaled");
        std::atomic<bool> tests_done = false;
        std::jthread tester;
        if (options.self_test) tester = std::jthread([&] {
            results = ws::run_self_tests(adapter, options.test_address, options.test_address6, stop_event);
            tests_done.store(true); bridge.wake();
        });
        const auto end = options.seconds ? ws::now_ms() + uint64_t(options.seconds) * 1000 : 0;
        bool initial_refresh = !network_changes.event();
        try {
            while (WaitForSingleObject(stop_event, 0) != WAIT_OBJECT_0 && !tests_done.load()) {
                bool changed = std::exchange(initial_refresh, false);
                if (bridge.take_network_change()) {
                    bool pending = false;
                    if (!ws::try_network_setup("Network change notification", [&] { pending = network_changes.consume(); }, stop_event))
                        bridge.disable_network_changes();
                    changed = pending || changed;
                }
                if (changed) {
                    try {
                        (void)adapter.ensure_configured();
                        const auto path = routes.refresh(options.adapter.bypass_addresses);
                        if (path || !adapter.default_route) routes_ready = install_routes(true);
                        publish_ready();
                        if (bridge.set_outbound(path)) {
                            if (path) ws::log("Network recovered: SOCKS5 " + path->proxy.str() + " via ifIndex=" +
                                std::to_string(path->index) + " source=" + path->source.ip());
                            else ws::log("Network unavailable: waiting for Windows network notifications");
                        }
                    } catch (const ws::ShutdownRequested&) { throw; }
                    catch (const std::bad_alloc&) { throw; }
                    catch (const std::exception& e) {
                        // An auxiliary snapshot failure is not evidence that a
                        // working bound socket path disappeared. Keep its flows.
                        ws::warn("Network recovery deferred; retaining the current path", e.what());
                    }
                }
                bridge.step();
                if (bridge.take_profile_change()) adapter.track_network_profiles();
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
