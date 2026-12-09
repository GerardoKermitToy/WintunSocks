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
    Bridge(Adapter& adapter, const ProxyConfig& proxy, const Outbound& outbound, HANDLE stop);
    ~Bridge();
    Bridge(const Bridge&) = delete;
    Bridge& operator=(const Bridge&) = delete;
    void step();
    void wait(DWORD milliseconds);
    DWORD wait_timeout() const;
    const Metrics& metrics() const;
};
}
