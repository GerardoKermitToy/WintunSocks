#pragma once
#include "network.hpp"

namespace ws {
enum class OptionAction { run, help, version, check_config, list_profiles };
struct Options {
    ProxyConfig proxy;
    std::vector<Cidr> routes;
    bool self_test = false;
    AdapterOptions adapter;
    uint32_t test_address = 0;
    Ipv6Address test_address6{};
    unsigned seconds = 0;
    OptionAction action = OptionAction::run;
    std::vector<std::string> profiles;
};
// Arguments exclude the executable name. Parsing/checking never resolves names,
// creates adapters, claims instance events or changes routes. The optional reader
// lets tests supply configuration text without filesystem or network side effects.
using ConfigReader = std::string (*)(std::string_view path);
Options parse_options(std::span<const std::string_view> arguments, ConfigReader reader = nullptr);
}
