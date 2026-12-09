"""Elevated live checks for source selection and preferred Wintun defaults.

Uses the lifecycle test's process/event/cleanup helpers. Tests temporarily change
system-wide default routing, including a controlled low-metric fixture, and check
restoration. Run serially, not alongside lifecycle.py or another adapter test.
"""
import argparse
import contextlib
import ctypes
import importlib.util
import json
from pathlib import Path
import socket
import struct
import sys
import time

# Keep generated artifacts under build/, including when loading sibling helpers.
sys.dont_write_bytecode = True

# Explicit sibling loading also works with Python's isolated (-I) mode.
spec = importlib.util.spec_from_file_location("lifecycle_helpers", Path(__file__).with_name("lifecycle.py"))
life = importlib.util.module_from_spec(spec)
spec.loader.exec_module(life)


def route_state(proxy_ip, bypasses=()):
    prefixes = ["0.0.0.0/0", "::/0", proxy_ip + "/32"]
    prefixes += [address + ("/128" if ":" in address else "/32") for address in bypasses]
    command = ("@(Get-NetRoute -PolicyStore ActiveStore | Where-Object { "
               "$_.DestinationPrefix -in @(" + ",".join("'" + prefix + "'" for prefix in prefixes) + ") } | "
               "Select-Object InterfaceIndex,DestinationPrefix,NextHop,RouteMetric,InterfaceMetric,Protocol | "
               "Sort-Object InterfaceIndex,DestinationPrefix,NextHop) | ConvertTo-Json -AsArray -Compress")
    return json.loads(life.powershell(command))


def selected_route(address):
    command = ("$s=@(Find-NetRoute -RemoteIPAddress '" + address + "'); "
               "$r=@($s | Where-Object DestinationPrefix)[0]; "
               "$a=@($s | Where-Object IPAddress)[0]; "
               "[pscustomobject]@{ Index=$r.InterfaceIndex; Prefix=$r.DestinationPrefix; "
               "NextHop=$r.NextHop; Source=$a.IPAddress } | ConvertTo-Json -Compress")
    return json.loads(life.powershell(command))


@contextlib.contextmanager
def existing_proxy_route(proxy_ip):
    before = route_state(proxy_ip)
    if any(row["DestinationPrefix"] == proxy_ip + "/32" for row in before):
        yield
        return
    old = selected_route(proxy_ip)
    selector = (" -DestinationPrefix '" + proxy_ip + "/32' -InterfaceIndex " + str(old["Index"]) +
                " -NextHop '" + old["NextHop"] + "' -PolicyStore ActiveStore")
    life.powershell("New-NetRoute" + selector + " -RouteMetric 71 -ErrorAction Stop | Out-Null")
    try:
        yield
    finally:
        life.powershell("Remove-NetRoute" + selector + " -Confirm:$false -ErrorAction Stop")
        life.check(route_state(proxy_ip) == before, "test-owned proxy /32 fixture removed without changing existing routes")


def recv_exact(stream, count):
    result = bytearray()
    while len(result) < count:
        block = stream.recv(count - len(result))
        if not block:
            raise RuntimeError("Unexpected TCP EOF in DNS test")
        result.extend(block)
    return result


def dns_exchange(address, source, index=None):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    query_id = 0x6A27
    query = struct.pack("!HHHHHH", query_id, 0x100, 1, 0, 0, 0) + b"\x07example\x03com\x00\x00\x01\x00\x01"
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        with socket.socket(family, kind) as client:
            client.settimeout(15)
            if index is not None:
                level, option = (socket.IPPROTO_IPV6, 31) if family == socket.AF_INET6 else (socket.IPPROTO_IP, 31)
                value = struct.pack("=I" if family == socket.AF_INET6 else "!I", index)
                client.setsockopt(level, option, value)
            # Deliberately no bind(): test automatic source selection, not the
            # explicit source bind used by the application's built-in self-test.
            client.connect((address, 53))
            life.check(socket.inet_pton(family, client.getsockname()[0]) == socket.inet_pton(family, source),
                       "automatic source selection uses Wintun for " + address + " " + str(kind))
            if kind == socket.SOCK_STREAM:
                client.sendall(struct.pack("!H", len(query)) + query)
                answer = recv_exact(client, struct.unpack("!H", recv_exact(client, 2))[0])
            else:
                client.send(query)
                answer = client.recv(65535)
            life.check(len(answer) >= 12 and struct.unpack_from("!H", answer)[0] == query_id and
                       answer[2] & 0x80 and not answer[3] & 15 and struct.unpack_from("!H", answer, 6)[0] > 0,
                       "real DNS reply through SOCKS without source bind: " + address + " " + str(kind))


def defaults(rows):
    return [row for row in rows if row["DestinationPrefix"] in ("0.0.0.0/0", "::/0")]


def normalized_defaults(rows, before, preferred, ipv6):
    result = []
    for row in defaults(rows):
        current = dict(row)
        for old in defaults(before):
            if all(old[key] == row[key] for key in ("InterfaceIndex", "DestinationPrefix", "NextHop", "Protocol", "InterfaceMetric")):
                enabled = row["DestinationPrefix"] == "0.0.0.0/0" or ipv6
                if preferred and enabled and old["RouteMetric"] + old["InterfaceMetric"] <= 1 and row["RouteMetric"] == 2 - old["InterfaceMetric"]:
                    current["RouteMetric"] = old["RouteMetric"]
                break
        result.append(current)
    return result


def check_clean(alias, network_before, routes_before, proxy_ip, label, bypasses=()):
    life.require_clean(alias, network_before, label)
    life.check(route_state(proxy_ip, bypasses) == routes_before, label + ": all original defaults, metrics and host routes restored")


def run_case(executable, proxy, case, label):
    ipv6 = case in ("default-dual", "existing-host-route")
    preferred = case != "allow-source"
    flags = ["--default-route"] if preferred else ["--no-skip-as-source"]
    if case == "existing-host-route":
        flags += ["--no-skip-as-source"]  # Both flags, in either order, are idempotent.
    if ipv6:
        flags += ["--ipv6"]
    alias = life.alias_for(proxy, ipv6=ipv6)
    proxy_ip = socket.gethostbyname(proxy.removeprefix("socks5://").rsplit(":", 1)[0])
    fixture = existing_proxy_route(proxy_ip) if case == "existing-host-route" else contextlib.nullcontext()
    with fixture:
        routes_before = route_state(proxy_ip)
        network_before = life.snapshot()
        proxy_before = selected_route(proxy_ip)
        internet_before = selected_route("1.1.1.1")
        with life.running(executable, [proxy, *flags, "--run-seconds", "90"]) as process:
            addresses = life.wait_ready(process, alias, ipv6=ipv6, skip_as_source=False)
            if not isinstance(addresses, list):
                addresses = [addresses]
            address4 = next(row for row in addresses if row["AddressFamily"] == 2)
            index = address4["InterfaceIndex"]
            life.check(all(not row["SkipAsSource"] for row in addresses), label + ": SkipAsSource=false")
            proxy_after = selected_route(proxy_ip)
            life.check(all(proxy_after[key] == proxy_before[key] for key in ("Index", "NextHop", "Source")),
                       label + ": proxy keeps original interface, gateway and source")
            active = route_state(proxy_ip)
            own = [row for row in defaults(active) if row["InterfaceIndex"] == index]
            life.check(len(own) == (2 if ipv6 else 1), label + ": real /0 defaults exist for enabled families only")
            others = [row for row in defaults(active) if row["InterfaceIndex"] != index]
            life.check(normalized_defaults(others, routes_before, preferred, ipv6) == defaults(routes_before),
                       label + ": only necessary default RouteMetrics may change; interface metrics are unchanged")
            if preferred:
                life.check(all(row["RouteMetric"] == 0 and row["InterfaceMetric"] == 1 for row in own),
                           label + ": preferred default has effective metric one")
                host = [row for row in active if row["DestinationPrefix"] == proxy_ip + "/32"]
                life.check(any(row["InterfaceIndex"] == proxy_before["Index"] and row["NextHop"] == proxy_before["NextHop"] for row in host),
                           label + ": exact proxy /32 bypass exists on the original path")
                if case == "existing-host-route":
                    life.check([row for row in active if row["DestinationPrefix"] == proxy_ip + "/32"] ==
                               [row for row in routes_before if row["DestinationPrefix"] == proxy_ip + "/32"],
                               label + ": pre-existing proxy /32 is not modified or adopted")
                if internet_before["Prefix"] == "0.0.0.0/0":
                    life.check(selected_route("1.1.1.1")["Index"] == index, label + ": ordinary unbound IPv4 now selects Wintun")
                else:
                    print("[INFO] Existing more-specific route to 1.1.1.1 remains authoritative", flush=True)
            else:
                life.check(all(row["RouteMetric"] >= 5000 and row["InterfaceMetric"] >= 5000 for row in own),
                           label + ": source-selection flag does not promote the default route")
                life.check(selected_route("1.1.1.1") == internet_before, label + ": ordinary unbound routing stays unchanged")
            # Default mode uses entirely unbound sockets. Source-only mode selects
            # just the interface, proving an explicit source bind is not needed.
            dns_exchange("1.1.1.1", address4["IPAddress"], None if preferred and internet_before["Prefix"] == "0.0.0.0/0" else index)
            if ipv6:
                address6 = next(row for row in addresses if row["AddressFamily"] == 23 and row["IPAddress"].lower().startswith("fd"))
                dns_exchange("2606:4700:4700::1111", address6["IPAddress"])
            with life.opened_event("Stop", alias) as event:
                life.check(bool(life.KERNEL32.SetEvent(event)), label + ": graceful Stop accepted")
            stdout = life.finish(process, executable, label, timeout=45)
            if executable.stem == "wintun-socks":
                life.check(b"UDP ASSOCIATE" in stdout and b"TCP CONNECT" in stdout, label + ": bridge confirms real SOCKS TCP/UDP traffic")
        check_clean(alias, network_before, routes_before, proxy_ip, label)


def failed_publication(executable, proxy, label):
    alias = life.alias_for(proxy)
    proxy_ip = socket.gethostbyname(proxy.removeprefix("socks5://").rsplit(":", 1)[0])
    routes_before, network_before = route_state(proxy_ip), life.snapshot()
    # Fail after installing preferred defaults, rather than using a pre-created
    # Completed event: observer-created events are now valid startup inputs.
    with life.running(executable, [proxy, "--default-route", "--route", proxy_ip + "/32",
                                    "--run-seconds", "1"]) as process:
        life.finish(process, executable, label, expected=1)
    life.check(life.named_event_absent("Completed", alias), label + ": failed setup leaves no readiness event")
    check_clean(alias, network_before, routes_before, proxy_ip, label)


def gateway_bypass(executable, label):
    # No service is contacted. This documentation-only address exercises a proxy
    # reached via the old default gateway rather than an on-link LAN proxy.
    proxy, proxy_ip = "203.0.113.7:1080", "203.0.113.7"
    alias = life.alias_for(proxy)
    life.check(life.no_adapter(alias) and life.named_event_absent("Stop", alias) and life.named_event_absent("Completed", alias),
               label + ": no pre-existing test resources")
    old = selected_route(proxy_ip)
    routes_before, network_before = route_state(proxy_ip), life.snapshot()
    with life.running(executable, [proxy, "--default-route", "--run-seconds", "60"]) as process:
        life.wait_ready(process, alias, ipv6=False, skip_as_source=False)
        selected = selected_route(proxy_ip)
        life.check(all(old[key] == selected[key] for key in ("Index", "NextHop", "Source")), label + ": gateway path preserved")
        life.check(selected["Prefix"] == proxy_ip + "/32", label + ": proxy uses the more-specific host exception")
        with life.opened_event("Stop", alias) as event:
            life.check(bool(life.KERNEL32.SetEvent(event)), label + ": Stop accepted")
        life.finish(process, executable, label, timeout=45)
    check_clean(alias, network_before, routes_before, proxy_ip, label)


@contextlib.contextmanager
def conflicting_default(proxy_ip):
    """A controlled active default of effective metric one; restore the fixture too."""
    before = route_state(proxy_ip)
    old = selected_route(proxy_ip)
    life.check(old["Prefix"] == "0.0.0.0/0", "override fixture needs an original IPv4 default, not a more-specific proxy route")
    index = old["Index"]
    original = next(row for row in before if row["DestinationPrefix"] == "0.0.0.0/0" and
                    row["InterfaceIndex"] == index and row["NextHop"] == old["NextHop"])
    selector = (" -DestinationPrefix '0.0.0.0/0' -InterfaceIndex " + str(index) +
                " -NextHop '" + old["NextHop"] + "' -PolicyStore ActiveStore")
    interface = " -AddressFamily IPv4 -InterfaceIndex " + str(index)
    settings = json.loads(life.powershell("Get-NetIPInterface" + interface +
                                          " | Select-Object InterfaceMetric,AutomaticMetric | ConvertTo-Json -Compress"))
    try:
        life.powershell("Set-NetIPInterface" + interface + " -InterfaceMetric 1 -AutomaticMetric Disabled -ErrorAction Stop; "
                        "Set-NetRoute" + selector + " -RouteMetric 0 -ErrorAction Stop")
        yield index
    finally:
        # Even a failed route restore must not skip the interface-policy restore.
        try:
            life.powershell("Set-NetRoute" + selector + " -RouteMetric " + str(original["RouteMetric"]) + " -ErrorAction Stop")
        finally:
            life.powershell("try { Set-NetIPInterface" + interface + " -InterfaceMetric " + str(settings["InterfaceMetric"]) +
                            " -ErrorAction Stop } finally { Set-NetIPInterface" + interface + " -AutomaticMetric " +
                            str(settings["AutomaticMetric"]) + " -ErrorAction Stop }")
        life.check(route_state(proxy_ip) == before, "low-metric fixture restores original default and interface metrics")
        current = json.loads(life.powershell("Get-NetIPInterface" + interface +
                                            " | Select-Object InterfaceMetric,AutomaticMetric | ConvertTo-Json -Compress"))
        life.check(current == settings, "low-metric fixture restores the original automatic-metric policy")


def bypass_and_override(executable, case, label):
    # No test socket connects to these hosts. Include distinct gateway/loopback
    # paths, a pre-existing IPv6 /128 and a bypass inside an explicit tunnel /24.
    proxy, proxy_ip = "203.0.113.7:1080", "203.0.113.7"
    bypasses = ("198.51.100.17", "127.0.0.2", "::1")
    alias = life.alias_for(proxy, ipv6=True)
    override = case.startswith("override")
    fail_publication = case.endswith("failed-publication")
    fixture = conflicting_default(proxy_ip) if override else existing_proxy_route(bypasses[0])
    with fixture as fixture_index:
        routes_before = route_state(proxy_ip, bypasses)
        network_before = life.snapshot()
        old_paths = {address: selected_route(address) for address in (proxy_ip, *bypasses)}
        flags = [proxy, "--default-route", "--ipv6", "--bypass-addresses", ",".join(bypasses),
                 "--bypass-addresses", bypasses[0], "--route", "198.51.100.0/24", "--run-seconds", "60"]
        if fail_publication:
            # Routes::add rejects a prefix containing the proxy, after defaults
            # and bypasses were installed; this exercises the same late rollback.
            with life.running(executable, [*flags, "--route", proxy_ip + "/32"]) as process:
                life.finish(process, executable, label, expected=1)
            life.check(life.named_event_absent("Completed", alias), label + ": failed setup leaves no readiness event")
        else:
            with life.running(executable, flags) as process:
                addresses = life.wait_ready(process, alias, ipv6=True, skip_as_source=False)
                index = addresses[0]["InterfaceIndex"]
                for address, old in old_paths.items():
                    selected = selected_route(address)
                    life.check(all(selected[key] == old[key] for key in ("Index", "NextHop", "Source")),
                               label + ": original path preserved for " + address)
                    life.check(selected["Prefix"] == address + ("/128" if ":" in address else "/32"),
                               label + ": exact host exception for " + address)
                active = route_state(proxy_ip, bypasses)
                others = [row for row in defaults(active) if row["InterfaceIndex"] != index]
                life.check(normalized_defaults(others, routes_before, True, True) == defaults(routes_before),
                           label + ": only journaled metric overrides affect old defaults")
                for address in bypasses:
                    prefix = address + ("/128" if ":" in address else "/32")
                    old = [row for row in routes_before if row["DestinationPrefix"] == prefix]
                    if old:
                        life.check([row for row in active if row["DestinationPrefix"] == prefix] == old,
                                   label + ": pre-existing host route is not modified or adopted: " + address)
                if override:
                    old_default = next(row for row in others if row["DestinationPrefix"] == "0.0.0.0/0" and
                                       row["InterfaceIndex"] == fixture_index and row["NextHop"] == old_paths[proxy_ip]["NextHop"])
                    life.check(old_default["RouteMetric"] == 1 and old_default["InterfaceMetric"] == 1,
                               label + ": conflicting default is temporarily demoted to effective metric two")
                with life.opened_event("Stop", alias) as event:
                    life.check(bool(life.KERNEL32.SetEvent(event)), label + ": graceful Stop accepted")
                life.finish(process, executable, label, timeout=45)
        check_clean(alias, network_before, routes_before, proxy_ip, label, bypasses)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--configs", nargs="+", default=["Release", "Debug"])
    parser.add_argument("--apps", nargs="+", choices=["wintun-socks", "wintun-socksw"], default=["wintun-socks", "wintun-socksw"])
    cases = ["allow-source", "default-v4", "default-dual", "existing-host-route", "failed-publication", "gateway",
             "bypass", "bypass-failed-publication", "override", "override-failed-publication"]
    parser.add_argument("--cases", nargs="+", choices=cases, default=cases)
    parser.add_argument("--proxy-v4", default="192.168.219.144:10826")
    parser.add_argument("--proxy-v6", default="192.168.219.144:10812")
    args = parser.parse_args()
    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise RuntimeError("Run elevated; preferred-default cases temporarily change system routing")
    life.ARTIFACTS = life.ROOT / "build" / ("routing-" + time.strftime("%Y%m%d-%H%M%S"))
    life.ARTIFACTS.mkdir(parents=True)
    for proxy, ipv6 in ((args.proxy_v4, False), (args.proxy_v6, True)):
        alias = life.alias_for(proxy, ipv6=ipv6)
        life.check(life.no_adapter(alias) and life.named_event_absent("Stop", alias) and life.named_event_absent("Completed", alias),
                   "no pre-existing test resources: " + alias)
    for config in args.configs:
        for app in args.apps:
            executable = life.ROOT / "build" / "vs2026" / config / (app + ".exe")
            for case in args.cases:
                label = config.lower() + "-" + app + "-" + case
                if case in ("bypass", "bypass-failed-publication", "override", "override-failed-publication"):
                    bypass_and_override(executable, case, label)
                elif case == "gateway":
                    gateway_bypass(executable, label)
                elif case == "failed-publication":
                    failed_publication(executable, args.proxy_v4, label)
                else:
                    proxy = args.proxy_v6 if case in ("default-dual", "existing-host-route") else args.proxy_v4
                    run_case(executable, proxy, case, label)
    print(f"[PASS] {life.checks} routing checks; artifacts: {life.ARTIFACTS}", flush=True)


if __name__ == "__main__":
    main()
