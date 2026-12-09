#pragma once
#include "network.hpp"
namespace ws {
struct TestResults {
    bool http = false, tcp_dns = false, udp_dns = false;
    bool ipv6 = false, http6 = false, tcp_dns6 = false, udp_dns6 = false;
    bool passed() const { return http && tcp_dns && udp_dns && (!ipv6 || (http6 && tcp_dns6 && udp_dns6)); }
};
Bytes dns_query(uint16_t id);
bool valid_dns_answer(std::span<const uint8_t> answer, uint16_t id);
TestResults run_self_tests(const Adapter& adapter, uint32_t test_address, Ipv6Address test_address6, HANDLE stop_event);
}
