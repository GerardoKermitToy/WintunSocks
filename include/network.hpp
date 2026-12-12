#pragma once
#include "common.hpp"
#include "network_profiles.hpp"
#include "wintun_imports.hpp"
#include <iphlpapi.h>
#include <memory>
#include <optional>

namespace ws {
struct RouteLookupApi {
    decltype(&GetBestRoute2) best = GetBestRoute2;
};
struct Outbound {
    Endpoint proxy;
    Endpoint source;
    NET_IFINDEX index = 0;
    MIB_IPFORWARD_ROW2 route{}; // Snapshot before Wintun changes routing.
    static Outbound find(Endpoint proxy, NET_IFINDEX interface_index = 0);
    static Outbound find(std::span<const Endpoint> addresses, NET_IFINDEX interface_index = 0);
    // Startup may retain an unresolved path and recover on native notifications.
    static std::optional<Outbound> lookup(std::span<const Endpoint> addresses, NET_IFINDEX interface_index = 0,
        RouteLookupApi api = {});
    // Reuse an already selected source/interface for same-family connections;
    // their real socket operations, not a second route preflight, decide success.
    Outbound for_destination(Endpoint destination) const;
    Socket socket(int type) const;
};
std::vector<Cidr> active_subnets();
Cidr choose_private_subnet(std::span<const Cidr> occupied, uint32_t seed);
std::vector<Cidr6> active_subnets6();
Cidr6 choose_private_subnet6(std::span<const Cidr6> occupied, Ipv6Address seed);
// Configure only this interface. Optional hardening is best-effort at startup.
void configure_ip_bindings(const NET_LUID& luid, bool ipv6 = false, HANDLE stop = nullptr);
void disable_adapter_name_services(const NET_LUID& luid);
void disable_netbios(const NET_LUID& luid, HANDLE stop = nullptr);
class WintunLogger {
public:
    WintunLogger();
    ~WintunLogger();
    WintunLogger(const WintunLogger&) = delete;
    WintunLogger& operator=(const WintunLogger&) = delete;
};
struct AdapterOptions {
    bool ipv6 = false;
    bool skip_as_source = true;
    bool default_route = false;
    std::vector<Endpoint> bypass_addresses;
};
// Numeric host addresses only; duplicates in a comma-separated list are collapsed.
std::vector<Endpoint> parse_bypass_addresses(std::string_view text);
struct RoutePath {
    Endpoint destination;
    Endpoint source;
    MIB_IPFORWARD_ROW2 route{};
    static RoutePath find(Endpoint destination);
    static std::optional<RoutePath> lookup(Endpoint destination, NET_IFINDEX interface_index = 0, RouteLookupApi api = {});
};
struct RouteMetrics {
    ULONG interface_metric = 0;
    ULONG route_metric = 0;
};
RouteMetrics choose_route_metrics(ULONG max_interface_metric, uint64_t max_default_metric, bool preferred);
// Keep the Windows IP interfaces and the private lwIP netif in sync.
inline constexpr uint16_t adapter_mtu = 9000;
inline constexpr wchar_t adapter_tunnel_type[] = L"Wintun SOCKS5";
// Read-only priority classification, never evidence of device/route ownership.
// Ordinary instances are peers, not external defaults to outbid indefinitely.
bool low_priority_peer(const MIB_IF_ROW2& link, const MIB_IPINTERFACE_ROW& ip);
struct RouteMetricApi {
    decltype(&GetIpInterfaceTable) interfaces = GetIpInterfaceTable;
    decltype(&GetIpForwardTable2) routes = GetIpForwardTable2;
    decltype(&GetIfEntry2) link = GetIfEntry2;
    decltype(&GetIpInterfaceEntry) ip = GetIpInterfaceEntry;
    decltype(&FreeMibTable) free = FreeMibTable;
};
// Shared startup/recovery calculation; ignores only our interface and ordinary
// SOCKS tunnel peers. Other VPNs and preferred-default instances still count.
RouteMetrics active_route_metrics(bool ipv6, bool preferred, NET_LUID excluded = {}, RouteMetricApi api = {});
// Only defaults that would beat or tie Wintun's effective metric of one change.
ULONG preferred_route_metric(ULONG route_metric, ULONG interface_metric);
MIB_IPFORWARD_ROW2 bypass_route(const RoutePath& original);
// Build a /32 or /128 exception using the path selected before setup.
MIB_IPFORWARD_ROW2 proxy_bypass_route(const Outbound& outbound);
struct RouteApi {
    decltype(&CreateIpForwardEntry2) create = CreateIpForwardEntry2;
    decltype(&GetIpForwardEntry2) get = GetIpForwardEntry2;
    decltype(&SetIpForwardEntry2) set = SetIpForwardEntry2;
    decltype(&DeleteIpForwardEntry2) remove = DeleteIpForwardEntry2;
};
// A single reverse-order journal keeps bypasses alive until defaults are restored.
// Injected native calls let unit tests verify rollback without changing OS routes.
class RouteChanges {
    struct Change {
        MIB_IPFORWARD_ROW2 original;
        ULONG replacement_metric;
        bool created;
    };
    RouteApi api_;
    std::vector<Change> changes_;
public:
    explicit RouteChanges(RouteApi api = {}) : api_(api) {}
    ~RouteChanges();
    RouteChanges(const RouteChanges&) = delete;
    RouteChanges& operator=(const RouteChanges&) = delete;
    bool add(const MIB_IPFORWARD_ROW2& row);
    // Reconcile owned host exceptions: add replacements before removing old
    // paths, retain failed removals, and never adopt/delete external routes.
    void replace_created(std::span<const MIB_IPFORWARD_ROW2> desired);
    bool owns(const MIB_IPFORWARD_ROW2& row) const;
    bool set_metric(const MIB_IPFORWARD_ROW2& original, ULONG metric);
    // Normalize only our still-applied metric edits for external path selection.
    ULONG original_metric(const MIB_IPFORWARD_ROW2& row) const;
};
// Valid, operational external-interface candidates. Selection is separated
// from native enumeration for deterministic tests without routes or traffic.
struct ExternalRoute {
    MIB_IPFORWARD_ROW2 row{};
    Endpoint source;
    ULONG interface_metric = 0;
};
std::optional<RoutePath> select_external_route(Endpoint destination, std::span<const ExternalRoute> candidates,
    NET_LUID excluded, const RouteChanges& metrics, const RouteChanges& bypasses, const Outbound* preferred = nullptr);
std::optional<RoutePath> find_external_route(Endpoint destination, NET_LUID excluded,
    const RouteChanges& metrics, const RouteChanges& bypasses, const Outbound* preferred = nullptr);
bool same_outbound_path(const Outbound& left, const Outbound& right) noexcept;
class Adapter {
    WintunLogger logger_;
    NetworkProfiles profiles_;
    WINTUN_ADAPTER_HANDLE adapter_ = nullptr;
    WINTUN_SESSION_HANDLE session_ = nullptr;
    HANDLE stop_ = nullptr;
    bool configured_ = false;
    bool configure();
public:
    static constexpr uint8_t ipv4_prefix_length = 32;
    static constexpr uint8_t ipv6_prefix_length = 128;
    NET_LUID luid{};
    NET_IFINDEX index = 0;
    ULONG interface_metric = 0;
    ULONG default_route_metric = 0;
    uint32_t address = 0;
    bool ipv6 = false;
    bool skip_as_source = true;
    bool default_route = false;
    Ipv6Address address6{};
    std::string name;
    explicit Adapter(const ProxyConfig& proxy, Endpoint resolved_proxy, const AdapterOptions& options = {}, HANDLE stop = nullptr);
    ~Adapter();
    Adapter(const Adapter&) = delete;
    Adapter& operator=(const Adapter&) = delete;
    // Retry incomplete native IP setup only at startup or a network change.
    bool ensure_configured();
    HANDLE read_event() const { return WintunGetReadWaitEvent(session_); }
    // The view is valid until release(). Single stack/event-loop thread.
    std::span<const uint8_t> receive();
    void release(std::span<const uint8_t> packet);
    bool send(std::span<const uint8_t> packet);
    // A successful allocation must be committed immediately, exactly once.
    // Between these calls only nonthrowing copies into the Wintun ring are safe.
    std::span<uint8_t> allocate_send(size_t size);
    void commit_send(std::span<uint8_t> packet);
    // Low-priority mode only; keep new active defaults ahead of Wintun.
    void raise_interface_metric(ULONG metric);
    HANDLE profiles_event() const { return profiles_.event(); }
    void track_network_profiles() { profiles_.capture(luid); }
};
class Routes {
    Adapter& adapter_;
    Outbound outbound_;
    // Borrowed startup answers remain valid for the Routes lifetime. Until the
    // first usable path is selected, recovery may try every resolved candidate.
    std::span<const Endpoint> startup_candidates_;
    bool proxy_preserved_ = false;
    // Destruction order matters: remove defaults/restore metrics BEFORE hosts.
    RouteChanges bypasses_;
    RouteChanges overrides_;
    RouteChanges changes_;
    void prefer_over_existing(ADDRESS_FAMILY family);
    void refresh_priority();
public:
    Routes(Adapter& adapter, const Outbound& outbound, std::span<const Endpoint> startup_candidates = {})
        : adapter_(adapter), outbound_(outbound), startup_candidates_(startup_candidates) {}
    ~Routes() = default;
    Routes(const Routes&) = delete;
    Routes& operator=(const Routes&) = delete;
    void add(Cidr destination);
    void preserve_route(const RoutePath& original);
    void preserve_proxy_route();
    void add_default(ADDRESS_FAMILY family = AF_INET);
    // Only call in response to a native network-change completion. A missing
    // external path leaves existing exceptions intact and suspends the bridge.
    std::optional<Outbound> refresh(std::span<const Endpoint> bypass_addresses);
};
// Select the outgoing interface and bind an explicit, non-wildcard source IP.
void bind_to_adapter(SOCKET socket, NET_IFINDEX index, Endpoint source);
}
