"""Elevated, serial, loopback-only regressions for leftover Wintun adapters.

Creates only isolated fixture adapters and documentation-address host routes.
No preferred defaults, remote targets, driver rebuilds or signing changes.
Run from the repository root: python -I tests/adapter_reuse.py
"""
import argparse
import contextlib
import ctypes
from ctypes import wintypes
import importlib.util
import json
from pathlib import Path
import socket
import sys
import time
import uuid

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("local_proxy", Path(__file__).with_name("local_proxy.py"))
local = importlib.util.module_from_spec(spec)
spec.loader.exec_module(local)
life = local.life


class Wintun:
    def __init__(self):
        self.dll = ctypes.WinDLL(str(ROOT / "wintun.dll"), use_last_error=True)
        self.dll.WintunCreateAdapter.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p]
        self.dll.WintunCreateAdapter.restype = wintypes.HANDLE
        self.dll.WintunCloseAdapter.argtypes = [wintypes.HANDLE]
        self.dll.WintunCloseAdapter.restype = None
        self.dll.WintunGetAdapterLUID.argtypes = [wintypes.HANDLE, ctypes.POINTER(ctypes.c_uint64)]
        self.dll.WintunGetAdapterLUID.restype = None
        self.dll.WintunStartSession.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        self.dll.WintunStartSession.restype = wintypes.HANDLE
        self.dll.WintunEndSession.argtypes = [wintypes.HANDLE]
        self.dll.WintunEndSession.restype = None
        self.ip = ctypes.WinDLL("iphlpapi", use_last_error=True)
        self.ip.ConvertInterfaceAliasToLuid.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_uint64)]
        self.ip.ConvertInterfaceAliasToLuid.restype = wintypes.DWORD

    def luid(self, alias):
        value = ctypes.c_uint64()
        error = self.ip.ConvertInterfaceAliasToLuid(alias, ctypes.byref(value))
        if error:
            raise ctypes.WinError(error)
        return value.value

    @contextlib.contextmanager
    def adapter(self, alias):
        life.check(life.no_adapter(alias), "fixture name is unused: " + alias)
        handle = self.dll.WintunCreateAdapter(alias, "Wintun SOCKS5", None)
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            yield handle
        finally:
            self.dll.WintunCloseAdapter(handle)
            # PnP teardown is asynchronous, especially for a disabled fixture.
            # Do not race it or borrow its name in a following test.
            deadline = time.monotonic() + 15
            while not life.no_adapter(alias):
                if time.monotonic() >= deadline:
                    raise RuntimeError("Fixture adapter removal timed out: " + alias)
                time.sleep(0.05)

    @contextlib.contextmanager
    def session(self, handle):
        session = self.dll.WintunStartSession(handle, 0x20000)
        if not session:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            yield
        finally:
            self.dll.WintunEndSession(session)


def state(alias):
    # Stable fields only: no lifetimes, counters or transient operational state.
    return json.loads(life.powershell(
        "$ErrorActionPreference='Stop'; $a=Get-NetAdapter -Name '" + alias + "' -IncludeHidden; "
        "@{Adapter=@($a | Select-Object InterfaceGuid,ifIndex,AdminStatus); "
        "Addresses=@(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 "
        "-ErrorAction SilentlyContinue | Sort-Object IPAddress | "
        "Select-Object IPAddress,PrefixLength,SkipAsSource); "
        "Routes=@(Get-NetRoute -InterfaceIndex $a.ifIndex -AddressFamily IPv4 "
        "-ErrorAction SilentlyContinue | Sort-Object DestinationPrefix,NextHop,RouteMetric | "
        "Select-Object DestinationPrefix,NextHop,RouteMetric)} | ConvertTo-Json -Depth 5 -Compress"))


def unchanged(alias, before, label):
    after = state(alias)
    if after != before:
        (life.ARTIFACTS / (label + "-state.json")).write_text(
            json.dumps({"before": before, "after": after}, indent=2), encoding="utf-8")
    life.check(after == before, label)


def stale_settings(alias):
    life.powershell("$ErrorActionPreference='Stop'; Set-NetIPInterface -InterfaceAlias '" + alias +
                    "' -AddressFamily IPv4 -Dhcp Disabled -RouterDiscovery Disabled -DadTransmits 0; "
                    "Get-NetIPAddress -InterfaceAlias '" + alias + "' -AddressFamily IPv4 "
                    "-ErrorAction SilentlyContinue | Where-Object IPAddress -Like '169.254.*' | "
                    "Remove-NetIPAddress -Confirm:$false -ErrorAction Stop; "
                    "New-NetIPAddress -InterfaceAlias '" + alias +
                    "' -IPAddress 198.51.100.123 -PrefixLength 32 -SkipAsSource $true | Out-Null; "
                    "New-NetRoute -InterfaceAlias '" + alias +
                    "' -DestinationPrefix 198.51.100.7/32 -NextHop 0.0.0.0 -RouteMetric 5000 | Out-Null")


def stop(process, executable, alias, label):
    with life.opened_event("Stop", alias) as event:
        life.check(bool(life.KERNEL32.SetEvent(event)), label + ": stop accepted")
    return life.finish(process, executable, label, timeout=30)


def echo(addresses, ipv6, label):
    if not isinstance(addresses, list):
        addresses = [addresses]
    for family in (socket.AF_INET, socket.AF_INET6) if ipv6 else (socket.AF_INET,):
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            with local.connect(addresses, family, kind) as client:
                payload = (label + ":" + str(family) + ":" + str(kind)).encode("ascii")
                client.sendall(payload)
                reply = local.recv_exact(client, len(payload)) if kind == socket.SOCK_STREAM else client.recv(65535)
                life.check(reply == payload, label + ": loopback SOCKS TCP/UDP echo " + str(family))


def replace_idle(api, executable, proxy, ipv6, disabled, label):
    alias = life.alias_for(proxy, ipv6=ipv6)
    with api.adapter(alias):
        old_luid = api.luid(alias)
        stale_settings(alias)
        if disabled:
            life.powershell("Disable-NetAdapter -Name '" + alias + "' -Confirm:$false")
        with life.running(executable, [proxy, "--run-seconds", "90"] + (["--ipv6"] if ipv6 else [])) as process:
            addresses = life.wait_ready(process, alias, ipv6=ipv6)
            life.check(api.luid(alias) != old_luid, label + ": idle adapter replaced under the same alias")
            actual = state(alias)
            life.check(all(row["IPAddress"] != "198.51.100.123" for row in actual["Addresses"]) and
                       all(row["DestinationPrefix"] != "198.51.100.7/32" for row in actual["Routes"]),
                       label + ": stale addresses and host routes removed")
            echo(addresses, ipv6, label)
            stop(process, executable, alias, label)
            life.check(life.no_adapter(alias), label + ": replacement removed on exit")
    life.check(life.named_event_absent("Stop", alias) and life.named_event_absent("Completed", alias),
               label + ": control events released")


def busy_session(api, executable, proxy, label):
    alias = life.alias_for(proxy)
    with api.adapter(alias) as handle:
        stale_settings(alias)
        before = state(alias)
        life.finish(life.start(executable, [proxy, "--check-config"]), executable, label + "-check-config")
        unchanged(alias, before, label + "-offline-validation-preserves-adapter")
        with api.session(handle), life.precreated_event("Completed", alias) as completed:
            process = life.start(executable, [proxy, "--run-seconds", "1"])
            life.finish(process, executable, label, expected=1, timeout=30)
            life.check(life.KERNEL32.WaitForSingleObject(completed, 0) == 258,
                       label + ": failed takeover never publishes readiness")
            life.check(state(alias) == before, label + ": busy adapter identity/settings/routes preserved")
        # The same device becomes eligible as soon as the real session ends.
        process = life.start(executable, [proxy, "--run-seconds", "1"])
        life.finish(process, executable, label + "-released", timeout=30)
        life.check(life.no_adapter(alias), label + ": released device reclaimed and cleaned up")


def duplicate(executable, other, proxy, label):
    alias = life.alias_for(proxy)
    with life.running(executable, [proxy, "--run-seconds", "90"]) as owner:
        addresses = life.wait_ready(owner, alias, ipv6=False)
        before = state(alias)
        with life.opened_event("Completed", alias) as completed, life.opened_event("Stop", alias) as event:
            life.finish(life.start(other, [proxy, "--run-seconds", "1"]), other, label + "-duplicate", expected=1)
            life.check(owner.poll() is None and life.KERNEL32.WaitForSingleObject(completed, 0) == 0 and
                       life.KERNEL32.WaitForSingleObject(event, 0) == 258 and state(alias) == before,
                       label + ": running instance, readiness, stop state and adapter preserved")
        echo(addresses, False, label)
        stop(owner, executable, alias, label)
    life.check(life.no_adapter(alias), label + ": owner cleaned up normally")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--configs", nargs="+", default=["Release", "Debug"])
    parser.add_argument("--apps", nargs="+", choices=["wintun-socks", "wintun-socksw"],
                        default=["wintun-socks", "wintun-socksw"])
    parser.add_argument("--cases", nargs="+", choices=["idle", "disabled", "busy", "duplicate"],
                        default=["idle", "disabled", "busy", "duplicate"])
    args = parser.parse_args()
    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise RuntimeError("Run adapter-reuse regressions elevated and serially")
    life.ARTIFACTS = ROOT / "build" / ("adapter-reuse-" + time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:8])
    life.ARTIFACTS.mkdir(parents=True)
    api = Wintun()
    # Foreign enabled/disabled devices use the same description as our targets.
    # They must survive every replacement with their exact identities/settings.
    guard = "wintun-reuse-guard-" + uuid.uuid4().hex
    with api.adapter(guard), api.adapter(guard + "-disabled"), local.LocalSocks() as server:
        life.powershell("Disable-NetAdapter -Name '" + guard + "-disabled' -Confirm:$false")
        guards = {name: state(name) for name in (guard, guard + "-disabled")}
        proxy = "127.0.0.1:" + str(server.port)
        for config in args.configs:
            for app in args.apps:
                executable = ROOT / "build" / "vs2026" / config / (app + ".exe")
                other = executable.with_name(("wintun-socksw" if app == "wintun-socks" else "wintun-socks") + ".exe")
                prefix = config.lower() + "-" + app
                for ipv6, disabled in ((False, False), (True, False), (False, True), (True, True)):
                    if ("disabled" if disabled else "idle") not in args.cases:
                        continue
                    label = prefix + ("-dual" if ipv6 else "-v4") + ("-disabled" if disabled else "-idle")
                    replace_idle(api, executable, proxy, ipv6, disabled, label)
                    life.check(all(state(name) == original for name, original in guards.items()),
                               label + ": foreign enabled/disabled Wintun devices unchanged")
                if "busy" in args.cases:
                    busy_session(api, executable, proxy, prefix + "-native-busy")
                if "duplicate" in args.cases:
                    duplicate(executable, other, proxy, prefix + "-mutex-owner")
                life.check(all(state(name) == original for name, original in guards.items()),
                           prefix + ": foreign devices unchanged after rejected takeovers")
    life.check(life.no_adapter(guard) and life.no_adapter(guard + "-disabled"), "fixture adapters removed")
    print(f"[PASS] {life.checks} adapter-reuse checks; artifacts: {life.ARTIFACTS}", flush=True)


if __name__ == "__main__":
    main()
