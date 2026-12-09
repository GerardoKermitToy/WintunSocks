#include "options.hpp"
#include "protocol.hpp"
#include <algorithm>
#include <charconv>
#include <climits>
#include <optional>
#include <set>

namespace ws {
namespace {
struct Layer {
    std::optional<ProxyConfig> proxy;
    std::optional<std::string> username, password_env;
    std::optional<std::vector<Cidr>> routes;
    std::optional<std::vector<Endpoint>> bypasses;
    std::optional<bool> ipv6, skip_as_source, default_route, self_test;
    std::optional<uint32_t> test_address;
    std::optional<Ipv6Address> test_address6;
    std::optional<unsigned> seconds;
};
struct Profile { std::string name; Layer values; };
struct Configuration { Layer defaults; std::vector<Profile> profiles; };

std::string_view trim(std::string_view text) {
    const auto first = text.find_first_not_of(" \t\r");
    if (first == text.npos) return {};
    return text.substr(first, text.find_last_not_of(" \t\r") - first + 1);
}
bool boolean(std::string_view text) {
    if (text == "true") return true;
    if (text == "false") return false;
    throw std::runtime_error("Expected true or false");
}
unsigned seconds(std::string_view text) {
    if (text.empty()) throw std::runtime_error("run-seconds must be 0..86400 (0 means no time limit)");
    unsigned value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc{} || end != text.data() + text.size() || value > 86400)
        throw std::runtime_error("run-seconds must be 0..86400 (0 means no time limit)");
    return value;
}
template<class T> void assign(std::optional<T>& target, T value, bool unique) {
    if (unique && target) throw std::runtime_error("Duplicate setting");
    target = std::move(value);
}
void setting(Layer& layer, std::string_view key, std::string_view value, bool unique) {
    if (key == "proxy") assign(layer.proxy, parse_proxy(value), unique);
    else if (key == "username") {
        if (value.size() > 255) throw std::runtime_error("SOCKS5 username must not exceed 255 UTF-8 bytes");
        assign(layer.username, std::string(value), unique);
    } else if (key == "password-env") {
        if (value.find('=') != value.npos) throw std::runtime_error("Invalid environment variable name");
        assign(layer.password_env, std::string(value), unique);
    } else if (key == "ipv6") assign(layer.ipv6, boolean(value), unique);
    else if (key == "skip-as-source") assign(layer.skip_as_source, boolean(value), unique);
    else if (key == "default-route") assign(layer.default_route, boolean(value), unique);
    else if (key == "self-test") assign(layer.self_test, boolean(value), unique);
    else if (key == "test-ip") assign(layer.test_address, parse_ipv4(value), unique);
    else if (key == "test-ipv6") {
        const auto address = parse_ipv6(value);
        if (!proxyable_ipv6(address)) throw std::runtime_error("IPv6 test target must be global or unique-local unicast");
        assign(layer.test_address6, address, unique);
    } else if (key == "run-seconds") assign(layer.seconds, seconds(value), unique);
    else if (key == "route") {
        if (!layer.routes) layer.routes.emplace();
        if (value.empty()) { layer.routes->clear(); return; }
        const auto route = parse_cidr(value);
        if (!route.prefix) throw std::runtime_error("Default routes are forbidden; use default-route instead");
        if (std::none_of(layer.routes->begin(), layer.routes->end(), [&](Cidr existing) {
                return existing.network == route.network && existing.prefix == route.prefix;
            })) layer.routes->push_back(route);
    } else if (key == "bypass-addresses") {
        if (!layer.bypasses) layer.bypasses.emplace();
        if (value.empty()) { layer.bypasses->clear(); return; }
        for (const auto& address : parse_bypass_addresses(value))
            if (std::find(layer.bypasses->begin(), layer.bypasses->end(), address) == layer.bypasses->end())
                layer.bypasses->push_back(address);
    } else if (key == "password") throw std::runtime_error("Literal passwords are not supported; use password-env");
    else throw std::runtime_error("Unknown setting");
}
void overlay(Layer& destination, const Layer& source) {
    const auto copy = [](auto& target, const auto& value) { if (value) target = value; };
    copy(destination.proxy, source.proxy);
    copy(destination.username, source.username);
    copy(destination.password_env, source.password_env);
    copy(destination.routes, source.routes);
    copy(destination.bypasses, source.bypasses);
    copy(destination.ipv6, source.ipv6);
    copy(destination.skip_as_source, source.skip_as_source);
    copy(destination.default_route, source.default_route);
    copy(destination.self_test, source.self_test);
    copy(destination.test_address, source.test_address);
    copy(destination.test_address6, source.test_address6);
    copy(destination.seconds, source.seconds);
}
std::string read_file(std::string_view path) {
    struct File {
        HANDLE handle;
        ~File() { if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle); }
    } file{CreateFileW(widen(path).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr)};
    if (file.handle == INVALID_HANDLE_VALUE) fail("Open configuration file '" + std::string(path) + "'");
    if (GetFileType(file.handle) != FILE_TYPE_DISK) throw std::runtime_error("Configuration must be a regular file");
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file.handle, &size)) fail("Get configuration file size");
    if (size.QuadPart < 0 || size.QuadPart > INT_MAX) throw std::runtime_error("Configuration file is too large");
    std::string text(static_cast<size_t>(size.QuadPart), '\0');
    size_t offset = 0;
    while (offset != text.size()) {
        DWORD read = 0;
        if (!ReadFile(file.handle, text.data() + offset, static_cast<DWORD>(text.size() - offset), &read, nullptr))
            fail("Read configuration file");
        if (!read) throw std::runtime_error("Configuration file changed while reading");
        offset += read;
    }
    return text;
}
Configuration configuration(std::string_view text, std::string_view path) {
    if (text.size() > INT_MAX) throw std::runtime_error("Configuration file is too large");
    // Reject UTF-16, embedded NUL and malformed UTF-8, rather than silently
    // truncating a value or using the machine's ANSI code page.
    try { (void)widen(text); }
    catch (const std::exception&) { throw std::runtime_error(std::string(path) + ": expected UTF-8 configuration"); }
    if (text.starts_with("\xef\xbb\xbf")) text.remove_prefix(3);
    Configuration result;
    Layer* current = &result.defaults;
    std::set<std::string> sections;
    size_t line_number = 0;
    while (!text.empty()) {
        ++line_number;
        const auto end = text.find('\n');
        auto line = text.substr(0, end);
        text = end == text.npos ? std::string_view{} : text.substr(end + 1);
        std::string key;
        try {
            if (std::any_of(line.begin(), line.end(), [](unsigned char c) {
                    return (c < 32 && c != '\t' && c != '\r') || c == 127;
                })) throw std::runtime_error("Control characters are not allowed");
            line = trim(line);
            if (line.find('\r') != line.npos) throw std::runtime_error("Unexpected carriage return");
            if (line.empty() || line.front() == '#' || line.front() == ';') continue;
            if (line.front() == '[') {
                if (line.back() != ']') throw std::runtime_error("Expected [profile-name]");
                const auto name = trim(line.substr(1, line.size() - 2));
                if (name.empty() || name.find_first_of("[]") != name.npos)
                    throw std::runtime_error("Invalid profile name");
                if (!sections.emplace(name).second) throw std::runtime_error("Duplicate section");
                if (name == "defaults") current = &result.defaults;
                else {
                    result.profiles.push_back({std::string(name), {}});
                    current = &result.profiles.back().values;
                }
                continue;
            }
            const auto equal = line.find('=');
            if (equal == line.npos) throw std::runtime_error("Expected key = value");
            key = trim(line.substr(0, equal));
            if (key.empty()) throw std::runtime_error("Empty setting name");
            setting(*current, key, trim(line.substr(equal + 1)), true);
        } catch (const std::exception& error) {
            throw std::runtime_error(std::string(path) + ":" + std::to_string(line_number) +
                (key.empty() ? ": " : ": " + key + ": ") + error.what());
        }
    }
    return result;
}
std::string password_from_environment(const std::string& name) {
    const auto key = widen(name);
    const DWORD length = GetEnvironmentVariableW(key.c_str(), nullptr, 0);
    if (!length) throw std::runtime_error("Password environment variable is empty or absent");
    struct Password {
        std::wstring text;
        ~Password() { SecureZeroMemory(text.data(), text.size() * sizeof(wchar_t)); }
    } password{std::wstring(length, L'\0')};
    const DWORD used = GetEnvironmentVariableW(key.c_str(), password.text.data(), length);
    if (!used || used >= length) throw std::runtime_error("Password environment variable changed");
    return utf8(std::wstring_view(password.text.data(), used));
}
}
Options parse_options(std::span<const std::string_view> arguments, ConfigReader reader) {
    Options result;
    Layer command_line;
    std::optional<std::string> path, profile;
    for (size_t i = 0; i < arguments.size(); ++i) {
        const auto arg = arguments[i];
        const auto value = [&]() {
            if (++i >= arguments.size()) throw std::runtime_error("Missing value for " + std::string(arg));
            return arguments[i];
        };
        // Actions are recognized only as arguments, never as option values
        // (a username or a configuration path may literally be --help).
        if (arg == "--help" || arg == "--version") {
            result.action = arg == "--help" ? OptionAction::help : OptionAction::version;
            return result;
        }
        if (arg == "--config" || arg == "--profile") {
            auto& target = arg == "--config" ? path : profile;
            const auto name = value();
            if (name.empty()) throw std::runtime_error("Empty value for " + std::string(arg));
            assign(target, std::string(name), true);
        } else if (arg == "--check-config" || arg == "--list-profiles") {
            if (result.action != OptionAction::run) throw std::runtime_error("Specify only one check/list action");
            result.action = arg == "--check-config" ? OptionAction::check_config : OptionAction::list_profiles;
        } else if (arg == "--proxy") {
            if (command_line.proxy) throw std::runtime_error("Specify proxy once");
            setting(command_line, "proxy", value(), false);
        } else if (arg == "--username" || arg == "--password-env" || arg == "--route" ||
                arg == "--bypass-addresses" || arg == "--test-ip" || arg == "--test-ipv6" || arg == "--run-seconds") {
            setting(command_line, arg.substr(2), value(), false);
        } else if (arg == "--ipv6" || arg == "--no-ipv6") command_line.ipv6 = arg == "--ipv6";
        else if (arg == "--skip-as-source" || arg == "--no-skip-as-source") command_line.skip_as_source = arg == "--skip-as-source";
        else if (arg == "--default-route" || arg == "--no-default-route") command_line.default_route = arg == "--default-route";
        else if (arg == "--self-test" || arg == "--no-self-test") command_line.self_test = arg == "--self-test";
        else if (arg == "--clear-routes") command_line.routes.emplace();
        else if (arg == "--clear-bypass-addresses") command_line.bypasses.emplace();
        else if (!arg.empty() && !arg.starts_with('-') && !command_line.proxy)
            setting(command_line, "proxy", arg, false);
        else throw std::runtime_error("Unknown/duplicate option: " + std::string(arg));
    }
    if (profile && !path) throw std::runtime_error("--profile requires --config");
    if (result.action == OptionAction::list_profiles && !path) throw std::runtime_error("--list-profiles requires --config");
    Layer effective;
    if (path) {
        const auto config = configuration((reader ? reader : read_file)(*path), *path);
        effective = config.defaults;
        for (const auto& item : config.profiles) result.profiles.push_back(item.name);
        if (profile) {
            const auto found = std::find_if(config.profiles.begin(), config.profiles.end(),
                [&](const auto& item) { return item.name == *profile; });
            if (found == config.profiles.end()) throw std::runtime_error("Unknown configuration profile: " + *profile);
            overlay(effective, found->values);
        }
    }
    // Listing checks syntax and individual values in every section, but does not
    // require a runnable default profile or read any password environment value.
    if (result.action == OptionAction::list_profiles) return result;
    overlay(effective, command_line);
    if (!effective.proxy) throw std::runtime_error("Specify a SOCKS5 proxy in the configuration or command line; use --help");
    result.proxy = *effective.proxy;
    result.proxy.username = effective.username.value_or("");
    result.routes = effective.routes.value_or(std::vector<Cidr>{});
    result.adapter.bypass_addresses = effective.bypasses.value_or(std::vector<Endpoint>{});
    result.adapter.ipv6 = effective.ipv6.value_or(false);
    result.adapter.default_route = effective.default_route.value_or(false);
    result.adapter.skip_as_source = !result.adapter.default_route && effective.skip_as_source.value_or(true);
    result.self_test = effective.self_test.value_or(false);
    result.seconds = effective.seconds.value_or(0);
    result.test_address = effective.test_address.value_or(parse_ipv4("1.1.1.1"));
    result.test_address6 = effective.test_address6.value_or(parse_ipv6("2606:4700:4700::1111"));
    result.proxy.resolve_each_connection = !result.adapter.default_route;
    if (!result.adapter.bypass_addresses.empty() && !result.adapter.default_route)
        throw std::runtime_error("bypass-addresses requires default-route");
    for (const auto& address : result.adapter.bypass_addresses)
        if (!address.ipv6 && std::any_of(result.routes.begin(), result.routes.end(), [&](Cidr route) {
                return route.prefix == 32 && route.network == ntohl(address.address);
            })) throw std::runtime_error("An explicit route /32 conflicts with bypass-addresses");
    if (effective.test_address6 && !result.adapter.ipv6) throw std::runtime_error("test-ipv6 requires ipv6");
    const auto password_env = effective.password_env.value_or("");
    if (result.proxy.username.empty() != password_env.empty()) throw std::runtime_error("Use username and password-env together");
    if (!password_env.empty()) {
        result.proxy.password = password_from_environment(password_env);
        (void)socks_auth(result.proxy);
    }
    return result;
}
}
