#include "options.hpp"
#include <functional>
#include <initializer_list>

namespace {
std::string input;
unsigned reads = 0;
std::string read_config(std::string_view path) {
    ++reads;
    if (path != "fixture.ini") throw std::runtime_error("Unexpected configuration path");
    return input;
}
ws::Options parse(std::initializer_list<std::string_view> arguments) {
    return ws::parse_options({arguments.begin(), arguments.size()}, read_config);
}
struct Environment {
    std::wstring name = L"WINTUN_OPTIONS_TEST_" + std::to_wstring(GetCurrentProcessId()) + L"_" + std::to_wstring(ws::random_u32());
    explicit Environment(std::wstring_view value) {
        if (!SetEnvironmentVariableW(name.c_str(), std::wstring(value).c_str())) ws::fail("Set test password");
    }
    ~Environment() { SetEnvironmentVariableW(name.c_str(), nullptr); }
};
}
void test_options(const std::function<void(bool, const char*)>& check) {
    const auto rejects = [&](auto action, const char* name) {
        bool threw = false;
        try { action(); } catch (const std::exception&) { threw = true; }
        check(threw, name);
    };
    const auto bad_config = [&](std::string text, const char* name) {
        input = std::move(text);
        rejects([&] { (void)parse({"--config", "fixture.ini", "--list-profiles"}); }, name);
    };
    reads = 0;
    auto options = parse({"socks5://127.0.0.1:1080"});
    check(reads == 0 && options.proxy.host == "127.0.0.1" && options.proxy.port == 1080 &&
        options.proxy.resolve_each_connection && !options.adapter.ipv6 && options.adapter.skip_as_source &&
        !options.adapter.default_route && !options.self_test && !options.seconds && options.routes.empty(),
        "legacy CLI defaults work without reading any configuration");
    check(options.test_address == ws::parse_ipv4("1.1.1.1") && options.test_address6 == ws::parse_ipv6("2606:4700:4700::1111"),
        "legacy self-test target defaults are unchanged");
    options = parse({"--proxy", "[::1]:1080", "--ipv6", "--default-route", "--self-test", "--run-seconds", "86400",
        "--route", "203.0.113.8/24", "--test-ip", "192.0.2.1", "--test-ipv6", "2001:db8::1", "--bypass-addresses", "192.0.2.2"});
    check(options.proxy.host == "::1" && !options.proxy.resolve_each_connection && options.adapter.ipv6 &&
        options.adapter.default_route && !options.adapter.skip_as_source && options.self_test && options.seconds == 86400 &&
        options.routes.size() == 1 && ws::cidr_text(options.routes[0]) == "203.0.113.0/24" && options.adapter.bypass_addresses.size() == 1,
        "legacy flags retain parsing, CIDR normalization and default-route implications");
    check(parse({"127.0.0.1:1080", "--check-config"}).action == ws::OptionAction::check_config && reads == 0,
        "effective CLI configuration can be checked without a file");
    check(parse({"--config", "missing.ini", "--help"}).action == ws::OptionAction::help &&
        parse({"--config", "missing.ini", "--version"}).action == ws::OptionAction::version && reads == 0,
        "help and version never open configuration files");

    input = R"(# UTF-8 INI with optional global defaults
proxy = 127.0.0.1:1080
[defaults]
ipv6 = true
skip-as-source = false
self-test = true
run-seconds = 42
route = 192.0.2.0/24
route = 192.0.2.3/24
[work]
proxy = socks5://proxy.example:1081
ipv6 = false
self-test = false
run-seconds = 0
route = 203.0.113.1/32
[other]
proxy = [2001:db8::1]:1082
)";
    options = parse({"--config", "fixture.ini"});
    check(reads == 1 && options.adapter.ipv6 && !options.adapter.skip_as_source && options.self_test && options.seconds == 42 &&
        options.routes.size() == 1 && options.profiles == std::vector<std::string>{"work", "other"},
        "no selected profile uses only global/defaults values and normalizes duplicate routes");
    options = parse({"--profile", "work", "--config", "fixture.ini"});
    check(options.proxy.host == "proxy.example" && options.proxy.port == 1081 && !options.adapter.ipv6 && !options.self_test &&
        !options.seconds && !options.adapter.skip_as_source && options.routes.size() == 1 && ws::cidr_text(options.routes[0]) == "203.0.113.1/32",
        "selected profile overrides defaults, including false, zero and replacement lists");
    options = parse({"--proxy", "localhost:1083", "--ipv6", "--self-test", "--run-seconds", "7", "--skip-as-source",
        "--route", "198.51.100.1", "--route", "198.51.100.2", "--config", "fixture.ini", "--profile", "work"});
    check(options.proxy.host == "localhost" && options.proxy.port == 1083 && options.adapter.ipv6 && options.self_test &&
        options.adapter.skip_as_source && options.seconds == 7 && options.routes.size() == 2 &&
        ws::cidr_text(options.routes[0]) == "198.51.100.1/32",
        "CLI wins regardless of argument order and its first route replaces inherited routes");
    options = parse({"127.0.0.1:1084", "--config", "fixture.ini", "--no-ipv6", "--no-self-test", "--run-seconds", "0", "--clear-routes"});
    check(options.proxy.port == 1084 && !options.adapter.ipv6 && !options.self_test && !options.seconds && options.routes.empty(),
        "positional proxy, negative flags, zero timeout and route clearing override file settings");
    options = parse({"--config", "fixture.ini", "--route", "198.51.100.1", "--clear-routes", "--route", "198.51.100.2"});
    check(options.routes.size() == 1 && ws::cidr_text(options.routes[0]) == "198.51.100.2/32",
        "explicit list clearing respects CLI order");

    input = R"([defaults]
proxy = proxy.example:1080
default-route = true
bypass-addresses = 192.0.2.1,2001:db8::1
bypass-addresses = 192.0.2.1
[empty]
route =
bypass-addresses =
default-route = false
[replace]
bypass-addresses = 198.51.100.1
)";
    options = parse({"--config", "fixture.ini"});
    check(options.adapter.default_route && !options.adapter.skip_as_source && options.adapter.bypass_addresses.size() == 2,
        "file defaults apply preferred routing and deduplicate IPv4/IPv6 bypasses");
    options = parse({"--config", "fixture.ini", "--profile", "replace", "--bypass-addresses", "203.0.113.1", "--bypass-addresses", "203.0.113.2,203.0.113.1"});
    check(options.adapter.bypass_addresses.size() == 2 && options.adapter.bypass_addresses.front().ip() == "203.0.113.1",
        "first CLI bypass replaces inherited list and repeated CLI bypasses append unique hosts");
    options = parse({"--config", "fixture.ini", "--profile", "empty"});
    check(!options.adapter.default_route && options.adapter.skip_as_source && options.adapter.bypass_addresses.empty() && options.routes.empty(),
        "empty profile lists clear inherited lists and disabling default-route removes its source-policy implication");
    options = parse({"--config", "fixture.ini", "--no-default-route", "--clear-bypass-addresses"});
    check(!options.adapter.default_route && options.adapter.skip_as_source && options.adapter.bypass_addresses.empty(),
        "negative default-route and clear-bypass CLI flags restore source-bound mode");
    options = parse({"--config", "fixture.ini", "--skip-as-source"});
    check(!options.adapter.skip_as_source, "preferred default always implies automatic source selection, including after CLI override");
    rejects([&] { (void)parse({"--config", "fixture.ini", "--no-default-route"}); }, "merged bypass/default-route dependency is enforced");
    rejects([&] { (void)parse({"--config", "fixture.ini", "--route", "192.0.2.1/32"}); }, "merged host route/bypass conflicts are enforced");

    Environment password(L"пароль🔒");
    const auto variable = ws::utf8(password.name);
    input = "[defaults]\nproxy = proxy.example:1080\nusername = имя#;=\npassword-env = " + variable +
        "\n[no-auth]\nusername =\npassword-env =\n[unused]\npassword-env = WINTUN_CONFIG_ABSENT_PASSWORD\n";
    options = parse({"--config", "fixture.ini", "--check-config"});
    check(options.action == ws::OptionAction::check_config && options.proxy.username == "имя#;=" && options.proxy.password == "пароль🔒",
        "check-config reads only the selected password environment and treats comment markers literally in values");
    options = parse({"--config", "fixture.ini", "--profile", "no-auth"});
    check(options.proxy.username.empty() && options.proxy.password.empty(), "empty username/password-env disable inherited authentication");
    options = parse({"--config", "fixture.ini", "--username", "", "--password-env", ""});
    check(options.proxy.username.empty() && options.proxy.password.empty(), "CLI can explicitly clear inherited authentication");
    options = parse({"--config", "fixture.ini", "--profile", "unused", "--password-env", variable, "--username", "cli-user"});
    check(options.proxy.username == "cli-user" && options.proxy.password == "пароль🔒", "CLI overrides environment reference before password lookup");
    options = parse({"--config", "fixture.ini", "--username", "--help", "--password-env", variable, "--check-config"});
    check(options.action == ws::OptionAction::check_config && options.proxy.username == "--help",
        "an option value that resembles an action cannot bypass configuration checking");
    rejects([&] { (void)parse({"--config", "--help", "--check-config"}); },
        "a configuration path that resembles help is read rather than treated as an action");
    rejects([&] { (void)parse({"--config", "fixture.ini", "--profile", "unused", "--check-config"}); }, "check-config rejects absent selected password environment");
    options = parse({"--config", "fixture.ini", "--profile", "unused", "--list-profiles"});
    check(options.action == ws::OptionAction::list_profiles && options.proxy.password.empty() && options.profiles.size() == 2,
        "list-profiles does not read credentials or require runnable selected settings");

    input = "\xef\xbb\xbf; UTF-8 BOM and CRLF\r\n[defaults]\r\nproxy = прокси.example:1080\r\n[Работа дома]\r\nipv6 = true\r\n";
    options = parse({"--config", "fixture.ini", "--profile", "Работа дома"});
    check(options.proxy.host == "прокси.example" && options.adapter.ipv6 && options.profiles == std::vector<std::string>{"Работа дома"},
        "UTF-8 BOM, CRLF, Unicode hostnames and case-sensitive spaced profile names are supported");
    rejects([&] { (void)parse({"--config", "fixture.ini", "--profile", "работа дома"}); }, "profile lookup is case-sensitive and never silently falls back");
    input = "[partial]\nipv6 = true\n";
    options = parse({"--config", "fixture.ini", "--list-profiles"});
    check(options.profiles == std::vector<std::string>{"partial"}, "listing supports partial profiles and no default proxy");
    options = parse({"--config", "fixture.ini", "--profile", "partial", "localhost:1080", "--check-config"});
    check(options.adapter.ipv6, "CLI can complete a partial selected profile");
    input = "";
    options = parse({"--config", "fixture.ini", "--list-profiles"});
    check(options.profiles.empty(), "empty configuration lists no named profiles");
    rejects([&] { (void)parse({"--config", "fixture.ini"}); }, "empty configuration cannot run without a proxy");
    rejects([&] { (void)parse({"--config", "missing.ini", "--check-config"}); }, "configuration reader failures propagate before setup");

    for (const auto args : {std::initializer_list<std::string_view>{}, {"--profile", "work"}, {"--list-profiles"},
            {"--config"}, {"--config", ""}, {"--profile", ""}, {"--config", "fixture.ini", "--config", "fixture.ini"},
            {"--profile", "a", "--profile", "b"}, {"--check-config", "--list-profiles"}, {"--check-config", "--check-config"},
            {"127.0.0.1:1080", "--proxy", "127.0.0.1:1081"}, {"--proxy", "127.0.0.1:1080", "127.0.0.1:1081"},
            {"127.0.0.1:1080", "--unknown"}, {"127.0.0.1:1080", "--run-seconds", "86401"},
            {"127.0.0.1:1080", "--run-seconds", "-1"}, {"127.0.0.1:1080", "--run-seconds", ""},
            {"127.0.0.1:1080", "--route", "0.0.0.0/0"}, {"127.0.0.1:1080", "--username", "user"},
            {"127.0.0.1:1080", "--password-env", variable}, {"127.0.0.1:1080", "--test-ipv6", "2001:db8::1"}})
        rejects([&] { (void)parse(args); }, "invalid/missing/duplicate CLI values are rejected before setup");
    for (const char* text : {"ipv6 = yes", "ipv6 = TRUE", "default-route = 1", "skip-as-source =", "self-test = no",
            "run-seconds = -1", "run-seconds = 86401", "run-seconds = 1x", "run-seconds = 4294967296", "run-seconds =",
            "proxy = \"localhost:1080\"", "proxy =", "route = ::1/128", "route = 0.0.0.0/0", "bypass-addresses = hostname",
            "test-ip = invalid", "test-ipv6 = fe80::1", "password-env = invalid=name", "unrecognized = true",
            "[broken", "[]", "[[nested]]", "[name] trailing", "= value", "key without equal",
            "[work]\nipv6 = true\n[work]\nipv6 = false", "[defaults]\n[defaults]", "ipv6 = true\nipv6 = false",
            "proxy = localhost:1080\n[unused]\nunknown = value", "username = a\nusername = b"})
        bad_config(text, "malformed syntax, unsupported keys, types and duplicates are rejected even in unused sections");
    bad_config(std::string("proxy = a:1\0ignored", 20), "embedded NUL cannot truncate a configuration");
    bad_config("# invalid UTF-8 \xc0\x80", "malformed UTF-8 in comments is rejected");
    bad_config(std::string("\xff\xfe[\0", 4), "UTF-16 is rejected rather than silently misparsed");
    bad_config("# control \x01", "unsupported control characters are rejected even in comments");
    bad_config("username = one\rtwo", "embedded carriage return is not accepted as part of a value");
    bad_config("username = " + std::string(256, 'x'), "oversized SOCKS username is rejected without reading credentials");
    input = "[unused]\npassword = never-print-this-secret\n";
    bool safe_error = false;
    try { (void)parse({"--config", "fixture.ini", "--list-profiles"}); }
    catch (const std::exception& error) {
        const std::string message = error.what();
        safe_error = message.find("fixture.ini:2: password:") != message.npos && message.find("password-env") != message.npos &&
            message.find("never-print-this-secret") == message.npos;
    }
    check(safe_error, "file errors identify path, line and key without echoing a literal password");
    input = "[defaults]\nproxy = localhost:1080\n[work]\nipv6 = maybe\n";
    bool location = false;
    try { (void)parse({"--config", "fixture.ini"}); }
    catch (const std::exception& error) { location = std::string_view(error.what()).starts_with("fixture.ini:4: ipv6:"); }
    check(location, "invalid unused profiles report the exact file/line/key instead of being silently ignored");
}
