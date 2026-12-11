"""Elevated, fully local SOCKS5/bridge regression and performance checks.

Run serially: python -I tests/local_proxy.py --config Release
The loopback-only SOCKS fixture reflects documentation-address TCP/UDP traffic;
no destination is resolved or contacted. Creates a temporary, low-priority
Wintun adapter, never a preferred default. All artifacts stay under build/.
CPU seconds are for the bridge process only, not Python/the SOCKS fixture.
"""
import argparse
import asyncio
import concurrent.futures
import contextlib
import ctypes
from ctypes import wintypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import threading
import time
import uuid
import winreg

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("lifecycle_helpers", Path(__file__).with_name("lifecycle.py"))
life = importlib.util.module_from_spec(spec)
spec.loader.exec_module(life)

TARGETS = {socket.AF_INET: "198.51.100.7", socket.AF_INET6: "2001:db8::7"}
PORT = 18080


async def socks_address(reader, atyp):
    if atyp not in (1, 4):
        raise ValueError("The local fixture accepts numeric addresses only")
    address = await reader.readexactly(4 if atyp == 1 else 16)
    port = struct.unpack("!H", await reader.readexactly(2))[0]
    family = socket.AF_INET if atyp == 1 else socket.AF_INET6
    return socket.inet_ntop(family, address), port


class Reflector(asyncio.DatagramProtocol):
    def __init__(self, control, diagnostics=None):
        self.control = control
        self.diagnostics = diagnostics
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, peer):
        if len(data) < 4 or data[:3] != b"\0\0\0" or data[3] not in (1, 4):
            return
        header = 10 if data[3] == 1 else 22
        family = socket.AF_INET if data[3] == 1 else socket.AF_INET6
        if len(data) < header or socket.inet_ntop(family, data[4:header - 2]) != TARGETS[family]:
            return
        if struct.unpack("!H", data[header - 2:header])[0] != PORT:
            return
        if self.diagnostics is not None:
            self.diagnostics.update(peer=peer, received=self.diagnostics.get("received", 0) + 1,
                                    last_payload_size=len(data) - header,
                                    last_prefix=data[header:header + 8].hex())
        if data[header:] == b"close-control":
            self.control.close()
        else:
            self.transport.sendto(data, peer)
            if self.diagnostics is not None:
                self.diagnostics["sent"] = self.diagnostics.get("sent", 0) + 1

    def error_received(self, error):
        if self.diagnostics is not None:
            self.diagnostics.setdefault("errors", []).append(repr(error))

    def connection_lost(self, error):
        if self.diagnostics is not None:
            self.diagnostics["closed"] = True


class LocalSocks:
    """A SOCKS5 fixture, not an open relay: bind and all traffic are loopback-only."""
    def __init__(self, diagnostics=False, proxy_host="127.0.0.1"):
        self.host = proxy_host
        self.family = socket.AF_INET6 if ":" in proxy_host else socket.AF_INET
        self.diagnostics = [] if diagnostics else None
        self.loop = None
        self.server = None
        self.port = None
        self.ready = threading.Event()
        self.errors = []
        self.thread = threading.Thread(target=self.run, daemon=True)

    async def start(self):
        self.server = await asyncio.start_server(self.handle, self.host, 0, family=self.family)
        self.port = self.server.sockets[0].getsockname()[1]

    def run(self):
        with asyncio.Runner() as runner:
            self.loop = runner.get_loop()
            runner.run(self.start())
            self.ready.set()
            self.loop.run_forever()

    async def handle(self, reader, writer):
        relay = None
        try:
            version, count = await reader.readexactly(2)
            methods = await reader.readexactly(count)
            if version != 5 or not methods or methods[0] not in (0, 2):
                raise ValueError("Invalid greeting")
            # Split replies across writes, exercising exact/incremental reads.
            writer.write(b"\x05")
            await writer.drain()
            await asyncio.sleep(0.002)
            writer.write(methods[:1])
            await writer.drain()
            if methods[0] == 2:
                version, count = await reader.readexactly(2)
                username = await reader.readexactly(count)
                count = (await reader.readexactly(1))[0]
                password = await reader.readexactly(count)
                if version != 1 or username != b"local-test" or password != b"local-password":
                    raise ValueError("Invalid test credentials")
                writer.write(b"\x01\x00")
                await writer.drain()
            version, command, reserved, atyp = await reader.readexactly(4)
            address, port = await socks_address(reader, atyp)
            if version != 5 or reserved or command not in (1, 3):
                raise ValueError("Invalid request")
            if command == 3:
                diagnostic = {} if self.diagnostics is not None else None
                relay, _ = await self.loop.create_datagram_endpoint(lambda: Reflector(writer, diagnostic), local_addr=(self.host, 0), family=self.family)
                port = relay.get_extra_info("sockname")[1]
                if diagnostic is not None:
                    diagnostic["relay_port"] = port
                    self.diagnostics.append(diagnostic)
            elif address not in TARGETS.values() or port != PORT:
                raise ValueError("The local fixture refuses external destinations")
            response_type = b"\x04" if self.family == socket.AF_INET6 else b"\x01"
            writer.write(b"\x05\x00\x00" + response_type + socket.inet_pton(self.family, self.host) + struct.pack("!H", port))
            await writer.drain()
            while block := await reader.read(65536):
                if command == 3:
                    raise ValueError("Unexpected UDP control data")
                writer.write(block)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass  # Expected on client abort, ICMP injection and adapter cleanup.
        except Exception as error:
            self.errors.append(repr(error))
        finally:
            if relay:
                relay.close()
            writer.close()
            with contextlib.suppress(ConnectionError, OSError):
                await writer.wait_closed()

    def __enter__(self):
        self.thread.start()
        if not self.ready.wait(10):
            raise RuntimeError("Local SOCKS fixture failed to start")
        return self

    def __exit__(self, *_):
        async def close():
            self.server.close()
            await self.server.wait_closed()
        asyncio.run_coroutine_threadsafe(close(), self.loop).result(10)
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(10)
        if self.thread.is_alive():
            raise RuntimeError("Local SOCKS fixture did not stop")
        if self.errors:
            raise RuntimeError("SOCKS fixture errors: " + repr(self.errors))


class CpuProfile:
    """Own only the WPR session we successfully start; keep all traces local."""
    def __enter__(self):
        self.instance = "LocalUdpCpu-" + uuid.uuid4().hex
        profile = str(Path(__file__).with_name("udp_cpu.wprp")) + "!UdpCpu"
        result = subprocess.run(["wpr.exe", "-start", profile, "-filemode", "-instancename", self.instance], capture_output=True)
        (life.ARTIFACTS / "cpu-start.log").write_bytes(result.stdout + result.stderr)
        if result.returncode:
            raise RuntimeError("Cannot start CPU recording; an existing WPR session is left untouched")
        return self

    def __exit__(self, *_):
        result = subprocess.run(["wpr.exe", "-stop", str(life.ARTIFACTS / "cpu.etl"), "-skipPdbGen",
                                 "-instancename", self.instance], capture_output=True)
        (life.ARTIFACTS / "cpu-stop.log").write_bytes(result.stdout + result.stderr)
        if result.returncode:
            raise RuntimeError("Cannot save CPU recording; inspect cpu-stop.log")


class MemoryCounters(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
        (name, ctypes.c_size_t) for name in ("PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage",
        "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage", "QuotaNonPagedPoolUsage", "PagefileUsage",
        "PeakPagefileUsage", "PrivateUsage")]


class ProcessStats:
    def __init__(self, pid):
        self.kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self.kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        self.kernel.OpenProcess.restype = wintypes.HANDLE
        self.kernel.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(ctypes.c_uint64)] * 4
        self.kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        self.psapi = ctypes.WinDLL("psapi", use_last_error=True)
        self.psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(MemoryCounters), wintypes.DWORD]
        self.handle = self.kernel.OpenProcess(0x410, False, pid)
        if not self.handle:
            raise ctypes.WinError(ctypes.get_last_error())

    def sample(self):
        times = [ctypes.c_uint64() for _ in range(4)]
        if not self.kernel.GetProcessTimes(self.handle, *(ctypes.byref(value) for value in times)):
            raise ctypes.WinError(ctypes.get_last_error())
        memory = MemoryCounters()
        memory.cb = ctypes.sizeof(memory)
        if not self.psapi.GetProcessMemoryInfo(self.handle, ctypes.byref(memory), memory.cb):
            raise ctypes.WinError(ctypes.get_last_error())
        return {"cpu_seconds": (times[2].value + times[3].value) / 1e7,
                "kernel_seconds": times[2].value / 1e7, "user_seconds": times[3].value / 1e7,
                "private_bytes": memory.PrivateUsage, "working_set_bytes": memory.WorkingSetSize}

    def close(self):
        self.kernel.CloseHandle(self.handle)


def measure(stats, action):
    before = stats.sample()
    start = time.perf_counter()
    action()
    elapsed = time.perf_counter() - start
    after = stats.sample()
    return {"started_qpc_seconds": start, "ended_qpc_seconds": start + elapsed,
            "wall_seconds": elapsed, "cpu_seconds": after["cpu_seconds"] - before["cpu_seconds"],
            "kernel_seconds": after["kernel_seconds"] - before["kernel_seconds"],
            "user_seconds": after["user_seconds"] - before["user_seconds"],
            "private_bytes": after["private_bytes"], "working_set_bytes": after["working_set_bytes"]}


def recv_exact(client, length):
    result = bytearray()
    while len(result) < length:
        data = client.recv(length - len(result))
        if not data:
            raise RuntimeError("Unexpected TCP EOF")
        result.extend(data)
    return bytes(result)


def connect(addresses, family, kind):
    row = next(row for row in addresses if row["AddressFamily"] == (2 if family == socket.AF_INET else 23))
    client = socket.socket(family, kind)
    try:
        client.settimeout(20)
        client.setsockopt(socket.IPPROTO_IP if family == socket.AF_INET else socket.IPPROTO_IPV6,
                          31, struct.pack("!I" if family == socket.AF_INET else "=I", row["InterfaceIndex"]))
        client.bind((row["IPAddress"], 0))
        client.connect((TARGETS[family], PORT))
        return client
    except BaseException:
        client.close()
        raise


def open_flow(addresses, index, kind):
    family = socket.AF_INET if index % 2 == 0 else socket.AF_INET6
    client = connect(addresses, family, kind)
    try:
        probe = b"probe-" + struct.pack("!I", index)
        client.sendall(probe)
        reply = recv_exact(client, len(probe)) if kind == socket.SOCK_STREAM else client.recv(65535)
        if reply != probe:
            raise RuntimeError("Local SOCKS reflection mismatch")
        return client
    except BaseException:
        client.close()
        raise


def bulk_echo(addresses, count, read_delay):
    for family in (socket.AF_INET, socket.AF_INET6):
        with connect(addresses, family, socket.SOCK_STREAM) as client:
            block = bytes(range(256)) * 256
            def send():
                remaining = count
                while remaining:
                    part = block[:min(remaining, len(block))]
                    client.sendall(part)
                    remaining -= len(part)
                client.shutdown(socket.SHUT_WR)
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                sent = executor.submit(send)
                if read_delay:
                    time.sleep(read_delay)  # deliberate downstream backpressure, no application quota
                remaining = count
                while remaining:
                    wanted = min(remaining, len(block))
                    if recv_exact(client, wanted) != block[:wanted]:
                        raise RuntimeError("TCP bulk data/order mismatch")
                    remaining -= wanted
                if client.recv(1) != b"":
                    raise RuntimeError("Missing TCP half-close")
                sent.result()


def udp_rounds(clients, rounds, payload_size=3016, diagnostics=False):
    # Preserve the old 3016-byte workload by default; matrix cases select exact
    # application payload sizes, not IP/UDP/SOCKS headers or an application quota.
    pattern = bytes(range(251))
    tail_size = payload_size - 4
    tail = (pattern * ((tail_size + len(pattern) - 1) // len(pattern)))[:tail_size]
    for round_number in range(rounds):
        payload = struct.pack("!I", round_number) + tail
        for client in clients:
            if client.send(payload) != len(payload):
                raise RuntimeError("Partial UDP workload send")
        for index, client in enumerate(clients):
            try:
                reply = client.recv(65535)
            except OSError as error:
                diagnostic = ""
                if diagnostics:
                    # Keep the run failed. Test whether fresh unrelated traffic
                    # releases the missing reply, rather than retrying it away.
                    winsock = ctypes.WinDLL("ws2_32", use_last_error=True)
                    winsock.ioctlsocket.argtypes = [ctypes.c_size_t, ctypes.c_long, ctypes.POINTER(wintypes.ULONG)]
                    queued = wintypes.ULONG()
                    if winsock.ioctlsocket(client.fileno(), 0x4004667f, ctypes.byref(queued)):
                        raise RuntimeError("FIONREAD failed during UDP diagnosis") from error
                    diagnostic = f", queued_before_wakeup={queued.value}, select_ready={bool(select.select([client], [], [], 0)[0])}"
                    clients[0].send(b"timeout-wakeup")
                    try:
                        recovered = client.recv(65535)
                        diagnostic += f", after_wakeup={recovered == payload}"
                    except OSError:
                        diagnostic += ", after_wakeup=False"
                raise RuntimeError(f"UDP receive failed: payload={payload_size}, round={round_number}, "
                                   f"flow={index}, family={client.family.name}, source={client.getsockname()}" + diagnostic) from error
            if reply != payload:
                raise RuntimeError(f"UDP fanout data/order mismatch: payload={payload_size}, round={round_number}, flow={index}")


def udp_matrix(stats, clients, sizes, rounds, mtu, diagnostics=False):
    results = []
    for size in sizes:
        for family, name, header in ((socket.AF_INET, "IPv4", 28), (socket.AF_INET6, "IPv6", 48)):
            selected = [client for client in clients if client.type == socket.SOCK_DGRAM and client.family == family]
            if not selected:
                raise RuntimeError("UDP matrix needs at least one flow per family")
            print(f"[UDP START] {name}, payload={size}, flows={len(selected)}, rounds={rounds}", flush=True)
            # Exclude case-specific warmup and already-completed SOCKS handshakes.
            udp_rounds(selected, 8, size, diagnostics)
            result = measure(stats, lambda: udp_rounds(selected, rounds, size, diagnostics))
            count = len(selected) * rounds
            result.update(family=name, payload_bytes=size, flows=len(selected), rounds=rounds,
                          datagram_echoes=count, mtu=mtu[name], expected_fragmentation=size + header > mtu[name],
                          cpu_us_per_echo=result["cpu_seconds"] * 1e6 / count,
                          echoes_per_second=count / result["wall_seconds"],
                          bidirectional_payload_mib_per_second=2 * count * size / (1024 ** 2) / result["wall_seconds"])
            results.append(result)
            print("[UDP] " + json.dumps(result), flush=True)
            # Keep completed phase data even if a later case fails; only results.json
            # written after lifecycle cleanup marks the whole run successful.
            (life.ARTIFACTS / "udp-matrix-progress.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    return results


def udp_burst(clients):
    for family in (socket.AF_INET, socket.AF_INET6):
        selected = next((client for client in clients if client.type == socket.SOCK_DGRAM and client.family == family), None)
        if selected is None:
            continue
        packets = {b"burst-" + struct.pack("!I", i) for i in range(64)}
        for payload in sorted(packets):
            selected.send(payload)
        received = [selected.recv(65535) for _ in range(len(packets))]
        if len(set(received)) != len(packets) or set(received) != packets:
            raise RuntimeError("UDP notification lost packets across a 16-receive fairness batch")


def warm_tcp(clients):
    payload = bytes(range(256)) * 128
    def echo(client):
        client.sendall(payload)
        if recv_exact(client, len(payload)) != payload:
            raise RuntimeError("TCP retained-buffer workload mismatch")
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as executor:
        list(executor.map(echo, [client for client in clients if client.type == socket.SOCK_STREAM]))


def udp_failure(addresses):
    for family in (socket.AF_INET, socket.AF_INET6):
        with connect(addresses, family, socket.SOCK_DGRAM) as client:
            client.send(b"close-control")
            try:
                client.recv(65535)
            except OSError as error:
                if getattr(error, "winerror", None) not in (10054, 10061):
                    raise
            else:
                raise RuntimeError("UDP control closure did not reach the local client as ICMP")


def application_arguments(authority, auth, run_seconds, profile_file=None):
    """Build equivalent CLI-only or explicit INI/profile application launches."""
    if profile_file is not None:
        text = ("[defaults]\nproxy = 127.0.0.1:1\nipv6 = false\nrun-seconds = 1\n"
                "[local-test]\nproxy = " + authority + "\nipv6 = true\nrun-seconds = " + str(run_seconds) + "\n")
        if auth:
            text += "username = local-test\npassword-env = WINTUN_LOCAL_TEST_PASSWORD\n"
        profile_file.write_text(text, encoding="utf-8")
        return ["--config", str(profile_file), "--profile", "local-test"]
    flags = [authority, "--ipv6", "--run-seconds", str(run_seconds)]
    if auth:
        flags += ["--username", "local-test", "--password-env", "WINTUN_LOCAL_TEST_PASSWORD"]
    return flags


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", choices=["Release", "Debug"], default="Release")
    parser.add_argument("--app", choices=["wintun-socks", "wintun-socksw"], default="wintun-socksw")
    parser.add_argument("--executable", type=Path, help="Optional baseline binary (direct-import binaries need wintun.dll beside the executable)")
    parser.add_argument("--flows", type=int, default=256, help="TCP and UDP flows each; test workload, not an application limit")
    parser.add_argument("--seconds", type=float, default=3)
    parser.add_argument("--udp-rounds", type=int, default=8)
    parser.add_argument("--udp-matrix", action="store_true", help="Measure each payload size separately for IPv4 and IPv6")
    parser.add_argument("--udp-payload-sizes", type=int, nargs="+", default=[64, 512, 1400, 3016, 9016],
                        help="UDP matrix application payload bytes; workload controls, not application quotas")
    parser.add_argument("--read-delay", type=float, default=0, help="Delay each bulk reader to exercise TCP backpressure")
    parser.add_argument("--bytes", type=int, default=8 * 1024 * 1024, help="TCP bytes per family")
    parser.add_argument("--label", default="local")
    parser.add_argument("--auth", action="store_true")
    parser.add_argument("--via-profile", action="store_true", help="Launch through a generated UTF-8 INI file and named profile instead of CLI-only settings")
    parser.add_argument("--proxy-transport", choices=["ipv4", "ipv6", "hostname"], default="ipv4",
                        help="Loopback SOCKS transport: numeric IPv4, numeric IPv6, or localhost (system resolution)")
    parser.add_argument("--cpu-profile", action="store_true", help="Record the UDP phase locally with WPR CPU; never stop a pre-existing recording")
    parser.add_argument("--diagnostics", action="store_true", help="Save local relay counters for loss diagnosis; disable for timing comparisons")
    args = parser.parse_args()
    if args.flows < 1 or args.seconds <= 0 or args.bytes < 1 or args.udp_rounds < 1 or args.read_delay < 0:
        parser.error("Workload sizes must be positive")
    if args.udp_rounds > 2 ** 32 or any(size < 4 or size > 65485 for size in args.udp_payload_sizes):
        parser.error("UDP needs a 32-bit round counter and 4..65485-byte payloads fitting both SOCKS address families")
    if args.udp_matrix and args.flows < 2:
        parser.error("The UDP matrix needs flows for both address families")
    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise RuntimeError("Run elevated; this check creates a real temporary Wintun adapter")
    executable = (args.executable or life.ROOT / "build" / "vs2026" / args.config / (args.app + ".exe")).resolve()
    life.ARTIFACTS = life.ROOT / "build" / ("local-proxy-" + time.strftime("%Y%m%d-%H%M%S") + "-" + args.label)
    life.ARTIFACTS.mkdir(parents=True)
    results = {"executable": str(executable), "executable_sha256": hashlib.sha256(executable.read_bytes()).hexdigest(),
               "fixture_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
               "cpu_profile_sha256": hashlib.sha256(Path(__file__).with_name("udp_cpu.wprp").read_bytes()).hexdigest() if args.cpu_profile else None,
               "wintun_sha256": hashlib.sha256((life.ROOT / "wintun.dll").read_bytes()).hexdigest(),
               "windows_build": sys.getwindowsversion().build, "python_version": sys.version,
               "flows_per_protocol": args.flows, "tcp_bytes_per_family": args.bytes, "udp_rounds": args.udp_rounds,
               "udp_matrix_enabled": args.udp_matrix, "udp_payload_sizes": args.udp_payload_sizes,
               "auth": args.auth, "proxy_transport": args.proxy_transport, "via_profile": args.via_profile,
               "read_delay_seconds": args.read_delay, "idle_seconds": args.seconds}
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
        results["processor"] = winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
    results["logical_processors"] = os.cpu_count()
    results["cpu_profile_enabled"] = args.cpu_profile
    results["diagnostics_enabled"] = args.diagnostics
    clients = []
    proxy_host = "::1" if args.proxy_transport == "ipv6" else "127.0.0.1"
    with LocalSocks(args.diagnostics, proxy_host) as proxy:
        host = "localhost" if args.proxy_transport == "hostname" else proxy_host
        authority = ("[" + host + "]" if ":" in host else host) + ":" + str(proxy.port)
        alias = life.alias_for(authority, "local-test" if args.auth else "", "local-password" if args.auth else "", ipv6=True)
        life.check(life.no_adapter(alias) and life.named_event_absent("Stop", alias) and life.named_event_absent("Completed", alias),
                   "no pre-existing local test resources")
        before = life.snapshot()
        if args.auth:
            os.environ["WINTUN_LOCAL_TEST_PASSWORD"] = "local-password"
        flags = application_arguments(authority, args.auth, 600 if args.udp_matrix else 300,
                                      life.ARTIFACTS / "launch.ini" if args.via_profile else None)
        with life.running(executable, flags) as process:
            results["pid"] = process.pid
            output = {"out": [], "err": []}
            def drain(stream, destination):
                destination.append(stream.read())
            readers = [threading.Thread(target=drain, args=(stream, output[kind]), daemon=True)
                       for kind, stream in (("out", process.stdout), ("err", process.stderr))]
            for reader in readers:
                reader.start()
            stats = None
            try:
                addresses = life.wait_ready(process, alias)
                if not isinstance(addresses, list):
                    addresses = [addresses]
                mtu = {}
                if args.udp_matrix:
                    interfaces = json.loads(life.powershell("Get-NetIPInterface -InterfaceAlias '" + alias +
                        "' | Select-Object AddressFamily,NlMtu | ConvertTo-Json -Compress"))
                    for interface in interfaces:
                        family = "IPv4" if interface["AddressFamily"] == 2 else "IPv6"
                        mtu[family] = interface["NlMtu"]
                    life.check(set(mtu) == {"IPv4", "IPv6"} and all(value > 0 for value in mtu.values()),
                               "UDP matrix independently reads both interface MTUs")
                    if not args.executable:
                        life.check(mtu == {"IPv4": 9000, "IPv6": 9000}, "current build uses MTU 9000 for both families")
                stats = ProcessStats(process.pid)
                results["empty_idle"] = measure(stats, lambda: time.sleep(args.seconds))
                with concurrent.futures.ThreadPoolExecutor(max_workers=32) as executor:
                    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                        # Collect as completed so an exceptional setup cannot leak sockets.
                        futures = [executor.submit(open_flow, addresses, i, kind) for i in range(args.flows)]
                        failures = []
                        for future in concurrent.futures.as_completed(futures):
                            try:
                                clients.append(future.result())
                            except Exception as error:
                                failures.append(error)
                        if failures:
                            raise failures[0]
                results["loaded_idle"] = measure(stats, lambda: time.sleep(args.seconds))
                results["warm_tcp"] = measure(stats, lambda: warm_tcp(clients))
                results["warm_idle"] = measure(stats, lambda: time.sleep(args.seconds))
                results["tcp_echo"] = measure(stats, lambda: bulk_echo(addresses, args.bytes, args.read_delay))
                with CpuProfile() if args.cpu_profile else contextlib.nullcontext():
                    if args.udp_matrix:
                        results["udp_matrix"] = udp_matrix(stats, clients, args.udp_payload_sizes, args.udp_rounds, mtu, args.diagnostics)
                    else:
                        results["udp_fanout"] = measure(stats, lambda: udp_rounds([s for s in clients if s.type == socket.SOCK_DGRAM], args.udp_rounds))
                udp_burst(clients)
                udp_failure(addresses)
                life.check(True, "IPv4/IPv6 TCP bulk, half-close, UDP payload/order, queued bursts and ICMP control-failure delivery")
            except BaseException as error:
                results["failure"] = {"type": type(error).__name__, "message": str(error)}
                raise
            finally:
                for client in clients:
                    client.close()
                if stats:
                    results["final_process_stats"] = stats.sample()
                    stats.close()
                if process.poll() is None:
                    with life.opened_event("Stop", alias) as event:
                        if not life.KERNEL32.SetEvent(event):
                            raise ctypes.WinError(ctypes.get_last_error())
                process.wait(timeout=45)
                for reader in readers:
                    reader.join(10)
                    if reader.is_alive():
                        raise RuntimeError("Test output reader did not stop")
                for kind in ("out", "err"):
                    (life.ARTIFACTS / (args.label + "." + kind)).write_bytes(b"".join(output[kind]))
                if proxy.diagnostics is not None:
                    (life.ARTIFACTS / "relay-diagnostics.json").write_text(json.dumps(proxy.diagnostics, indent=2), encoding="utf-8")
                (life.ARTIFACTS / "run.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
                life.check(process.returncode == 0, args.label + ": graceful exit=0")
                if executable.stem == "wintun-socksw":
                    life.check(not any(output["out"]) and not any(output["err"]), args.label + ": no stdout/stderr")
                life.require_clean(alias, before, args.label)
    path = life.ARTIFACTS / "results.json"
    path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(json.dumps(results, indent=2), flush=True)
    print("Results: " + str(path), flush=True)


if __name__ == "__main__":
    main()
