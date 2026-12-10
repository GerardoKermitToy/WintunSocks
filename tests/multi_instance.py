"""Elevated regression for idle low-priority Wintun instances.

Run serially, never alongside other live adapter tests. Creates two temporary
adapters with different loopback-only proxy endpoints; does not contact a proxy,
change preferred defaults, or change another interface's settings. --observe
records an old binary's escalation without requiring stable metrics/idle CPU.
"""
import argparse
import contextlib
import ctypes
from ctypes import wintypes
import importlib.util
import ipaddress
import json
from pathlib import Path
import sys
import time
import uuid

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("lifecycle_helpers", Path(__file__).with_name("lifecycle.py"))
life = importlib.util.module_from_spec(spec)
spec.loader.exec_module(life)

life.KERNEL32.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(ctypes.c_uint64)] * 4


def cpu_seconds(process):
    times = [ctypes.c_uint64() for _ in range(4)]
    if not life.KERNEL32.GetProcessTimes(int(process._handle), *(ctypes.byref(value) for value in times)):
        raise ctypes.WinError(ctypes.get_last_error())
    return (times[2].value + times[3].value) / 1e7


def priority_state(aliases=()):
    # Aliases are generated from validated numeric loopback endpoints, not shell input.
    select = (" | Where-Object InterfaceAlias -in @(" +
              ",".join("'" + alias + "'" for alias in aliases) + ")") if aliases else ""
    command = ("[pscustomobject]@{ Interfaces=@(Get-NetIPInterface" + select +
               " | Select-Object InterfaceIndex,AddressFamily,InterfaceMetric,AutomaticMetric"
               " | Sort-Object InterfaceIndex,AddressFamily); Defaults=@(Get-NetRoute -PolicyStore ActiveStore" + select +
               " | Where-Object DestinationPrefix -in @('0.0.0.0/0','::/0')"
               " | Select-Object InterfaceIndex,DestinationPrefix,NextHop,RouteMetric,InterfaceMetric,Protocol"
               " | Sort-Object InterfaceIndex,DestinationPrefix,NextHop) } | ConvertTo-Json -Depth 4 -Compress")
    return json.loads(life.powershell(command))


def stop(process, alias, executable, label):
    with life.opened_event("Stop", alias) as event:
        life.check(bool(life.KERNEL32.SetEvent(event)), label + ": Stop accepted")
    life.finish(process, executable, label, timeout=45)


def run_pair(executable, proxies, ipv6, seconds, observe, label, report):
    aliases = [life.alias_for(proxy, ipv6=ipv6) for proxy in proxies]
    for alias in aliases:
        life.check(life.no_adapter(alias) and life.named_event_absent("Stop", alias) and
                   life.named_event_absent("Completed", alias), label + ": no pre-existing resources for " + alias)
    before_network = life.snapshot()
    before_priority = priority_state()
    record = {"label": label, "executable": str(executable), "ipv6": ipv6, "proxies": proxies}
    report.append(record)
    arguments = (["--ipv6"] if ipv6 else []) + ["--run-seconds", "90"]
    try:
        # Start in order so the second instance sees the first one's defaults.
        # Distinct aliases are intentional: duplicate-instance refusal is not this bug.
        with contextlib.ExitStack() as stack:
            processes = []
            for proxy, alias in zip(proxies, aliases):
                process = stack.enter_context(life.running(executable, [proxy, *arguments]))
                processes.append(process)
                life.wait_ready(process, alias, ipv6=ipv6)
            time.sleep(1)  # Test-only settling interval; never an application retry.
            record["metrics_before"] = priority_state(aliases)
            record["descriptions"] = json.loads(life.powershell(
                "@(Get-NetAdapter -Name " + ",".join("'" + alias + "'" for alias in aliases) +
                " | Select-Object Name,InterfaceDescription | Sort-Object Name) | ConvertTo-Json -AsArray -Compress"))
            start_cpu = [cpu_seconds(process) for process in processes]
            started = time.perf_counter()
            time.sleep(seconds)
            elapsed = time.perf_counter() - started
            record["wall_seconds"] = elapsed
            record["cpu_seconds"] = [cpu_seconds(process) - initial for process, initial in zip(processes, start_cpu)]
            # 100% here is one fully occupied logical CPU, not the whole machine.
            record["cpu_percent_one_core"] = [value / elapsed * 100 for value in record["cpu_seconds"]]
            record["metrics_after"] = priority_state(aliases)
            life.check(all(process.poll() is None for process in processes), label + ": both processes remain running")
            print("[MEASURE] " + json.dumps(record), flush=True)
            stop(processes[1], aliases[1], executable, label + "-second")
            life.check(processes[0].poll() is None and not life.no_adapter(aliases[0]),
                       label + ": stopping one instance preserves the other")
            stop(processes[0], aliases[0], executable, label + "-first")
    finally:
        # All checks happen after graceful cleanup, even when measurements fail.
        (life.ARTIFACTS / "results.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        for alias in aliases:
            life.require_clean(alias, before_network, label + "-" + alias)
        life.check(priority_state() == before_priority, label + ": original routes and interface metrics unchanged")
        record["cleanup_verified"] = True
        (life.ARTIFACTS / "results.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    if not observe:
        life.check(record["metrics_before"] == record["metrics_after"],
                   label + ": peer interface/default metrics remain stable")
        life.check(all(value < 5 for value in record["cpu_percent_one_core"]),
                   label + ": each idle instance uses less than 5% of one logical CPU")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--configs", nargs="+", default=["Release", "Debug"])
    parser.add_argument("--apps", nargs="+", choices=["wintun-socks", "wintun-socksw"],
                        default=["wintun-socks", "wintun-socksw"])
    parser.add_argument("--executable", type=Path, help="preserved binary instead of the configuration/application matrix")
    parser.add_argument("--proxies", nargs=2, default=["127.0.0.0:1234", "127.0.0.0:12345"])
    parser.add_argument("--ipv6", action="store_true", help="enable tunneled IPv6 as well as IPv4")
    parser.add_argument("--seconds", type=float, default=6, help="idle CPU measurement interval")
    parser.add_argument("--observe", action="store_true", help="record baseline behavior without asserting idle/stable results")
    args = parser.parse_args()
    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise RuntimeError("Run the multi-instance checks elevated")
    if not 2 <= args.seconds <= 30:
        parser.error("--seconds must be between 2 and 30")
    for proxy in args.proxies:
        host, separator, port = proxy.rpartition(":")
        if not separator or not ipaddress.IPv4Address(host).is_loopback or not port.isascii() or not port.isdecimal() or not 1 <= int(port) <= 65535:
            parser.error("--proxies must be two numeric IPv4 loopback endpoints")
    if life.alias_for(args.proxies[0], ipv6=args.ipv6) == life.alias_for(args.proxies[1], ipv6=args.ipv6):
        parser.error("--proxies must have different adapter identities")
    life.ARTIFACTS = life.ROOT / "build" / ("multi-instance-" + time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:8])
    life.ARTIFACTS.mkdir(parents=True)
    report = []
    binaries = [("preserved", args.executable.resolve())] if args.executable else [
        (config + "-" + app, life.ROOT / "build" / "vs2026" / config / (app + ".exe"))
        for config in args.configs for app in args.apps]
    try:
        for label, executable in binaries:
            run_pair(executable, args.proxies, args.ipv6, args.seconds, args.observe, label, report)
    finally:
        (life.ARTIFACTS / "results.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        print("[INFO] Artifacts: " + str(life.ARTIFACTS), flush=True)
    print(f"[PASS] {life.checks} multi-instance checks", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print("[FAIL] " + str(error), file=sys.stderr, flush=True)
        sys.exit(1)
