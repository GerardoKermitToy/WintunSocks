#pragma once
#include "socks.hpp"
#include <memory>
namespace ws {
struct Metrics {
    uint64_t packets_in = 0, packets_out = 0, dropped = 0;
    uint64_t tcp_accepted = 0, tcp_connected = 0, tcp_up = 0, tcp_down = 0;
    uint64_t udp_associations = 0, udp_up = 0, udp_down = 0;
    uint64_t tcp6_connected = 0, tcp6_up = 0, tcp6_down = 0;
    uint64_t udp6_associations = 0, udp6_up = 0, udp6_down = 0;
};
class Bridge {
    struct Impl;
    std::unique_ptr<Impl> impl_;
public:
    Bridge(Adapter& adapter, const ProxyConfig& proxy, const Outbound& outbound, HANDLE stop,
        HANDLE network = nullptr, ResolverApi resolver_api = {}, HANDLE profiles = nullptr);
    ~Bridge();
    Bridge(const Bridge&) = delete;
    Bridge& operator=(const Bridge&) = delete;
    void step();
    bool take_network_change();
    void disable_network_changes() noexcept;
    bool take_profile_change();
    // Close old flows only when the usable path changes; nullopt suspends new
    // SOCKS connections until an external notification supplies a valid path.
    bool set_outbound(const std::optional<Outbound>& outbound);
    void wait(DWORD milliseconds);
    void wake() noexcept;
    DWORD wait_timeout() const;
    const Metrics& metrics() const;
};
}
