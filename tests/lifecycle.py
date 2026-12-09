"""Elevated Windows live checks; never initiate a real shutdown or logoff.

Run with python -I tests/lifecycle.py. The app itself does not require Python.
Creates isolated synthetic NetworkList records and temporary Wintun adapters,
then verifies only owned records/routes/adapters are removed. Test artifacts,
including a registry snapshot before cleanup, are written only under build/.
"""
import argparse
import contextlib
import ctypes
from ctypes import wintypes
import json
from pathlib import Path
import struct
import subprocess
import sys
import time
import uuid
import winreg
import zlib

ROOT = Path(__file__).resolve().parents[1]
BASE = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList"
BRANCHES = ("Profiles", r"Signatures\Unmanaged", r"Signatures\Managed")
USER32 = ctypes.WinDLL("user32", use_last_error=True)
CALLBACK = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
USER32.EnumWindows.argtypes = [CALLBACK, wintypes.LPARAM]
USER32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
USER32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
USER32.IsWindowVisible.argtypes = [wintypes.HWND]
USER32.SendMessageTimeoutW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM,
                                      wintypes.UINT, wintypes.UINT, ctypes.POINTER(ctypes.c_size_t)]
USER32.SendMessageTimeoutW.restype = wintypes.LPARAM
KERNEL32 = ctypes.WinDLL("kernel32", use_last_error=True)
KERNEL32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
KERNEL32.CreateEventW.restype = wintypes.HANDLE
KERNEL32.OpenEventW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
KERNEL32.OpenEventW.restype = wintypes.HANDLE
KERNEL32.SetEvent.argtypes = [wintypes.HANDLE]
KERNEL32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
KERNEL32.WaitForSingleObject.restype = wintypes.DWORD
KERNEL32.CloseHandle.argtypes = [wintypes.HANDLE]
ARTIFACTS = ROOT / "build" / ("lifecycle-" + time.strftime("%Y%m%d-%H%M%S"))
NO_WINDOW = subprocess.CREATE_NO_WINDOW
checks = 0


def check(value, message):
    global checks
    checks += 1
    if not value:
        raise RuntimeError(message)
    print("[PASS] " + message, flush=True)


def snapshot():
    result = {}
    def visit(path):
        try:
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, BASE + "\\" + path,
                                 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
        except FileNotFoundError:
            return
        with key:
            values = {}
            for i in range(winreg.QueryInfoKey(key)[1]):
                name, value, kind = winreg.EnumValue(key, i)
                values[name] = (kind, value.hex() if isinstance(value, bytes) else value)
            result[path] = values
            for i in range(winreg.QueryInfoKey(key)[0]):
                visit(path + "\\" + winreg.EnumKey(key, i))
    for branch in BRANCHES:
        visit(branch)
    return result


def alias_for(proxy, username="", password="", ipv6=False):
    authority = proxy.removeprefix("socks5://")
    host, port = authority.rsplit(":", 1)
    host = host.removeprefix("[").removesuffix("]")
    alias = "".join(chr(c) if 48 <= c <= 57 or 65 <= c <= 90 or 97 <= c <= 122 or c == 45 else "_"
                    for c in host.encode("utf-8"))[:100].lower() + "_" + str(int(port))
    if username or password or ipv6:
        identity = username.encode("utf-8") + b"\0" + password.encode("utf-8") + b"\0" + bytes([ipv6])
        alias += f"_{zlib.crc32(identity):08X}"
    return alias


def interface_event_name(kind, alias):
    return "Global\\WintunSocks." + kind + "." + alias


@contextlib.contextmanager
def opened_event(kind, alias, process=None):
    deadline = time.monotonic() + 30
    access = 0x00100000 | (2 if kind == "Stop" else 0)  # SYNCHRONIZE; Stop also needs EVENT_MODIFY_STATE.
    while True:
        handle = KERNEL32.OpenEventW(access, False, interface_event_name(kind, alias))
        if handle:
            break
        error = ctypes.get_last_error()
        if error != 2 or process is None or process.poll() is not None or time.monotonic() >= deadline:
            raise ctypes.WinError(error)
        time.sleep(0.002)
    try:
        yield handle
    finally:
        KERNEL32.CloseHandle(handle)


def named_event_absent(kind, alias):
    handle = KERNEL32.OpenEventW(0x00100000, False, interface_event_name(kind, alias))  # SYNCHRONIZE.
    if handle:
        KERNEL32.CloseHandle(handle)
        return False
    error = ctypes.get_last_error()
    if error != 2:
        raise ctypes.WinError(error)
    return True


@contextlib.contextmanager
def precreated_event(kind, alias, signaled=False):
    handle = KERNEL32.CreateEventW(None, True, signaled, interface_event_name(kind, alias))
    error = ctypes.get_last_error()
    if not handle:
        raise ctypes.WinError(error)
    try:
        if error == 183:  # The fixture must not borrow another controller's object.
            raise RuntimeError("A pre-existing " + kind + " event belongs to another controller")
        yield handle
    finally:
        KERNEL32.CloseHandle(handle)


def powershell(command, timeout=60):
    result = subprocess.run(["pwsh.exe", "-NoProfile", "-Command", command], cwd=ROOT,
                            capture_output=True, text=True, timeout=timeout, creationflags=NO_WINDOW)
    if result.returncode:
        raise RuntimeError("PowerShell inspection failed: " + result.stdout + result.stderr)
    return result.stdout.strip()


def no_adapter(alias):
    api = ctypes.WinDLL("iphlpapi", use_last_error=True)
    api.ConvertInterfaceAliasToLuid.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_uint64)]
    luid = ctypes.c_uint64()
    return api.ConvertInterfaceAliasToLuid(alias, ctypes.byref(luid)) != 0


def windows(pid):
    found = []
    @CALLBACK
    def callback(hwnd, _):
        process = wintypes.DWORD()
        USER32.GetWindowThreadProcessId(hwnd, ctypes.byref(process))
        if process.value == pid:
            name = ctypes.create_unicode_buffer(128)
            USER32.GetClassNameW(hwnd, name, len(name))
            found.append((hwnd, name.value, bool(USER32.IsWindowVisible(hwnd))))
        return True
    USER32.EnumWindows(callback, 0)
    return found


def wait_window(process):
    deadline = time.monotonic() + 15
    while process.poll() is None and time.monotonic() < deadline:
        found = [hwnd for hwnd, name, _ in windows(process.pid) if name == "WintunSocks.Shutdown"]
        if found:
            return found[0]
        time.sleep(0.02)
    raise RuntimeError("No shutdown notification window for PID " + str(process.pid))


def notify(hwnd, message, wparam=0, lparam=0):
    result = ctypes.c_size_t()
    ctypes.set_last_error(0)
    if not USER32.SendMessageTimeoutW(hwnd, message, wparam, lparam, 3, 7000, ctypes.byref(result)):
        error = ctypes.get_last_error()
        # A process can finish immediately after its cleanup acknowledgment.
        if error not in (0, 1400):
            raise ctypes.WinError(error)
    return result.value


def start(executable, arguments, cwd=ROOT):
    # Do NOT hide the GUI app with a creation flag: its Windows subsystem must
    # itself avoid console allocation. Console tests use an isolated hidden
    # console so Ctrl events cannot reach the user's terminal/session.
    startup = subprocess.STARTUPINFO()
    flags = 0
    if executable.stem == "wintun-socks":
        flags = subprocess.CREATE_NEW_CONSOLE
        startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startup.wShowWindow = 0
    return subprocess.Popen([str(executable), *arguments], cwd=cwd, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, creationflags=flags, startupinfo=startup)


def finish(process, executable, label, expected=0, timeout=120):
    stdout, stderr = process.communicate(timeout=timeout)
    (ARTIFACTS / (label + ".out")).write_bytes(stdout)
    (ARTIFACTS / (label + ".err")).write_bytes(stderr)
    check(process.returncode == expected,
          f"{label}: exit={process.returncode}, expected={expected}" +
          ("; " + stderr.decode(errors="replace") if process.returncode != expected else ""))
    if executable.stem == "wintun-socksw":
        check(not stdout and not stderr, label + ": no stdout/stderr, including redirected handles")
    return stdout


@contextlib.contextmanager
def running(executable, arguments):
    process = start(executable, arguments)
    try:
        yield process
    finally:
        if process.poll() is None:
            try:
                notify(wait_window(process), 0x0010)  # Graceful WM_CLOSE, never kill().
                process.wait(timeout=60)
            except Exception:
                print("[WARN] Test process may still be alive: PID=" + str(process.pid), flush=True)
                raise


def wait_ready(process, alias, ipv6=True, skip_as_source=True):
    with opened_event("Completed", alias, process) as completed:
        check(KERNEL32.WaitForSingleObject(completed, 30000) == 0 and
              KERNEL32.WaitForSingleObject(completed, 0) == 0,
              alias + ": Completed signals readiness and remains signaled")
        check(not no_adapter(alias), alias + ": Completed refers to an existing interface")
    with opened_event("Stop", alias) as stop:
        check(KERNEL32.WaitForSingleObject(stop, 0) == 258,
              alias + ": Stop is already available when Completed is signaled")
    # Independently verify the actual routes/IP settings after readiness.
    command = ("$ErrorActionPreference='Stop'; $end=[DateTime]::UtcNow.AddSeconds(60); "
               "do { if(-not (Get-Process -Id " + str(process.pid) + " -ErrorAction SilentlyContinue)) { throw 'App exited before readiness' }; "
               "$r=@(Get-NetRoute -InterfaceAlias '" + alias + "' -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue); "
               "$a=@(Get-NetIPAddress -InterfaceAlias '" + alias + "' -ErrorAction SilentlyContinue | Where-Object { "
               "$_.SkipAsSource -eq " + ("$true" if skip_as_source else "$false") +
               " -and ($_.AddressFamily -eq 'IPv4' -or $_.IPAddress -like 'fd*') }); "
               "if($r.Count -eq 1 -and $a.Count -ge " + ("2" if ipv6 else "1") + ") { "
               "$a | Select-Object AddressFamily,IPAddress,InterfaceIndex,SkipAsSource,PrefixLength | ConvertTo-Json -Compress; exit 0 }; "
               "Start-Sleep -Milliseconds 100 } while([DateTime]::UtcNow -lt $end); throw 'Readiness timeout'")
    addresses = json.loads(powershell(command, 75))
    for address in addresses if isinstance(addresses, list) else [addresses]:
        expected = 32 if address["AddressFamily"] == 2 else 128
        check(address["PrefixLength"] == expected, alias + ": host-only address prefix /" + str(expected))
    return addresses


def require_clean(alias, before, label):
    check(no_adapter(alias), label + ": temporary adapter absent")
    check(named_event_absent("Stop", alias), label + ": named stop event released")
    check(named_event_absent("Completed", alias), label + ": Completed event released")
    after = snapshot()
    if after != before:
        (ARTIFACTS / (label + "-before.json")).write_text(json.dumps(before, ensure_ascii=False, indent=2), encoding="utf-8")
        (ARTIFACTS / (label + "-after.json")).write_text(json.dumps(after, ensure_ascii=False, indent=2), encoding="utf-8")
        changed = sorted(k for k in before.keys() | after.keys() if before.get(k) != after.get(k))
        raise RuntimeError(label + ": unexpected NetworkList changes: " + repr(changed))
    check(True, label + ": all NetworkList keys/values restored, unrelated entries unchanged")


@contextlib.contextmanager
def cleanup_fixtures(alias):
    created = []
    def put(path, values):
        with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, BASE + "\\" + path,
                                0, winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY) as key:
            for name, value in values.items():
                winreg.SetValueEx(key, name, 0, winreg.REG_DWORD if isinstance(value, int) else winreg.REG_SZ, value)
        created.append(path)
    cases = []
    try:
        for case in ("exact", "suffix", "foreign-description", "bad-suffix", "domain", "managed", "bad-signature", "no-signature"):
            guid = "{" + str(uuid.uuid4()).upper() + "}"
            profile = "Profiles\\" + guid
            put(profile, {"ProfileName": alias + (" 22" if case == "suffix" else " other" if case == "bad-suffix" else ""),
                          "Description": "unrelated-vpn" if case == "foreign-description" else alias,
                          "Category": 2 if case == "domain" else 0})
            paths = [profile]
            if case != "no-signature":
                signature = "Signatures\\Unmanaged\\wintun-socks-test-" + uuid.uuid4().hex
                put(signature, {"ProfileGuid": guid, "Description": "another-adapter" if case == "bad-signature" else alias,
                                "FirstNetwork": alias})
                paths.append(signature)
            if case == "managed":
                managed = "Signatures\\Managed\\wintun-socks-test-" + uuid.uuid4().hex
                put(managed, {"ProfileGuid": guid, "Description": alias})
                paths.append(managed)
            cases.append((case, paths, case in ("exact", "suffix")))
        yield cases
    finally:
        for path in reversed(created):
            try:
                winreg.DeleteKeyEx(winreg.HKEY_LOCAL_MACHINE, BASE + "\\" + path, winreg.KEY_WOW64_64KEY)
            except FileNotFoundError:
                pass


def legacy_candidates(before, alias):
    # Expected deletions, not deletion code. Snapshot/back up the real entries
    # before starting the app; only matching legacy identities may disappear.
    allowed = set()
    for path, values in before.items():
        if not path.startswith("Profiles\\") or path.count("\\") != 1:
            continue
        name = values.get("ProfileName", (0, ""))[1]
        suffix = name[len(alias):] if name.startswith(alias) else "invalid"
        if values.get("Description", (0, ""))[1] != alias or values.get("Category", (0, 2))[1] == 2:
            continue
        if suffix and not (suffix.startswith(" ") and suffix[1:].isdigit()):
            continue
        guid = path.split("\\")[1]
        signatures = [p for p, v in before.items() if p.startswith("Signatures\\Unmanaged\\") and v.get("ProfileGuid", (0, ""))[1] == guid]
        if signatures and all(before[p].get("Description", (0, ""))[1] == alias and before[p].get("FirstNetwork", (0, ""))[1] == alias for p in signatures):
            if not any(p.startswith("Signatures\\Managed\\") and v.get("ProfileGuid", (0, ""))[1] == guid for p, v in before.items()):
                allowed.update([path, *signatures])
    return allowed


def verify_startup_cleanup(executable, proxy, label):
    alias = alias_for(proxy)
    with cleanup_fixtures(alias) as cases:
        before = snapshot()
        (ARTIFACTS / (label + "-networklist-backup.json")).write_text(json.dumps(before, ensure_ascii=False, indent=2), encoding="utf-8")
        allowed = legacy_candidates(before, alias)
        process = start(executable, [proxy, "--run-seconds", "1"])
        finish(process, executable, label)
        after = snapshot()
        for case, paths, should_delete in cases:
            check(all((path not in after) == should_delete for path in paths), label + ": fixture " + case)
        removed = before.keys() - after.keys()
        check(removed <= allowed and not (after.keys() - before.keys()), label + ": only eligible stale records deleted")
        check(all(after[k] == v for k, v in before.items() if k not in removed), label + ": every remaining key/value unchanged")
        check(no_adapter(alias), label + ": adapter cleaned up")
        print("[INFO] " + label + ": deleted " + str(len(removed)) + " eligible registry keys", flush=True)


def verify_precreated_events(executable, proxy, label):
    alias = alias_for(proxy, ipv6=True)
    before = snapshot()
    with precreated_event("Completed", alias) as completed, precreated_event("Stop", alias, True) as stop:
        for run in ("first", "restart"):
            run_label = label + "-" + run
            with running(executable, [proxy, "--ipv6", "--run-seconds", "90"]) as process:
                wait_ready(process, alias)
                check(KERNEL32.WaitForSingleObject(completed, 0) == 0 and
                      KERNEL32.WaitForSingleObject(stop, 0) == 258,
                      run_label + ": pre-created observer sees readiness; stale Stop is cleared")
                check(bool(KERNEL32.SetEvent(stop)), run_label + ": stop using the same pre-created handle")
                finish(process, executable, run_label, timeout=30)
                check(KERNEL32.WaitForSingleObject(completed, 0) == 258,
                      run_label + ": retained Completed reset for the next run")
                check(KERNEL32.WaitForSingleObject(stop, 0) == 0,
                      run_label + ": Stop remains signaled until the next claim")
    require_clean(alias, before, label)


def send_break(pid):
    # This helper runs in its own no-console process, attaches ONLY to the
    # isolated test console, and never signals the user's terminal.
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    handler_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.DWORD)
    handler = handler_type(lambda _: True)
    kernel.SetConsoleCtrlHandler.argtypes = [handler_type, wintypes.BOOL]
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.FreeConsole()  # Detach this helper only, if it inherited a console.
    if not kernel.AttachConsole(pid):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        if not kernel.SetConsoleCtrlHandler(handler, True):
            raise ctypes.WinError(ctypes.get_last_error())
        target = kernel.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE.
        if not target:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if not kernel.GenerateConsoleCtrlEvent(1, 0):  # CTRL_BREAK_EVENT.
                raise ctypes.WinError(ctypes.get_last_error())
            # Do not detach while delivery is still asynchronous: detaching
            # resets this helper's handler table and can terminate the helper.
            if kernel.WaitForSingleObject(target, 12000) != 0:
                raise RuntimeError("Test app did not exit after Ctrl+Break")
        finally:
            kernel.CloseHandle(target)
    finally:
        kernel.FreeConsole()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--configs", nargs="+", default=["Release", "Debug"])
    parser.add_argument("--apps", nargs="+", choices=["wintun-socks", "wintun-socksw"], default=["wintun-socks", "wintun-socksw"])
    parser.add_argument("--proxy-v4", default="192.168.219.144:10826")
    parser.add_argument("--proxy-v6", default="192.168.219.144:10812")
    args = parser.parse_args()
    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise RuntimeError("Run the lifecycle checks elevated")
    ARTIFACTS.mkdir(parents=True)
    (ARTIFACTS / "initial-networklist-backup.json").write_text(json.dumps(snapshot(), ensure_ascii=False, indent=2), encoding="utf-8")
    for proxy, ipv6 in ((args.proxy_v4, False), (args.proxy_v6, False), (args.proxy_v6, True)):
        alias = alias_for(proxy, ipv6=ipv6)
        check(no_adapter(alias), "no pre-existing test adapter: " + alias)
        check(named_event_absent("Stop", alias) and named_event_absent("Completed", alias),
              "no pre-existing controller events: " + alias)
    for config in args.configs:
        for name in args.apps:
            executable = ROOT / "build" / "vs2026" / config / (name + ".exe")
            prefix = config.lower() + "-" + name
            image = executable.read_bytes()
            pe = struct.unpack_from("<I", image, 0x3C)[0]
            subsystem = struct.unpack_from("<H", image, pe + 24 + 68)[0]
            check(subsystem == (2 if name.endswith("w") else 3), prefix + ": correct PE subsystem")
            for label, arguments, code in (("help", ["--help"], 0), ("version", ["--version"], 0),
                                            ("no-args", [], 1), ("bad-args", ["--run-seconds", "0"], 1)):
                finish(start(executable, arguments), executable, prefix + "-" + label, code)
            empty = ARTIFACTS / (prefix + "-without-dll")
            empty.mkdir()
            finish(start(executable, [args.proxy_v6, "--run-seconds", "1"], cwd=empty), executable,
                   prefix + "-missing-dll", 1)
            check(named_event_absent("Stop", alias_for(args.proxy_v6)), prefix + ": no stop event after failure before adapter creation")
            check(named_event_absent("Completed", alias_for(args.proxy_v6)), prefix + ": no Completed after failure before adapter creation")
            verify_startup_cleanup(executable, args.proxy_v6, prefix + "-startup-cleanup")
            verify_precreated_events(executable, args.proxy_v6, prefix + "-precreated-events")
            for ipv6, proxy in ((False, args.proxy_v4), (True, args.proxy_v6)):
                alias = alias_for(proxy, ipv6=ipv6)
                before = snapshot()
                arguments = [proxy, "--self-test"] + (["--ipv6"] if ipv6 else [])
                label = prefix + ("-selftest-dual" if ipv6 else "-selftest-v4")
                stdout = finish(start(executable, arguments), executable, label)
                if name == "wintun-socks":
                    check(b"[PASS] ALL LIVE TESTS" in stdout, label + ": TCP/UDP proxy I/O confirmed")
                require_clean(alias, before, label)
            modes = [("event-early", 0), ("event", 0), ("completed", 0), ("close", 0), ("shutdown", 0), ("logoff", 0x80000000)]
            if name == "wintun-socks":
                modes.append(("ctrl-break", 0))
            for mode, flags in modes:
                alias = alias_for(args.proxy_v6, ipv6=True)
                before = snapshot()
                label = prefix + "-" + mode
                with running(executable, [args.proxy_v6, "--ipv6", "--run-seconds", "90"]) as process:
                    hwnd = wait_window(process)
                    check(all(not visible for _, _, visible in windows(process.pid)), label + ": no visible app windows")
                    if mode != "event-early":
                        wait_ready(process, alias)
                    if mode in ("event", "event-early"):
                        with opened_event("Stop", alias,process if mode == "event-early" else None) as event:
                            # Stop is available during setup; only Completed
                            # proves that the interface and routes are ready.
                            check(process.poll() is None and KERNEL32.WaitForSingleObject(event, 0) == 258,
                                  label + ": opening alone leaves process running and event unsignaled")
                            if mode == "event":
                                time.sleep(0.1)
                                check(process.poll() is None, label + ": open-only controller does not stop the app")
                            check(bool(KERNEL32.SetEvent(event)), label + ": external SetEvent accepted")
                            finish(process, executable, label, timeout=30)
                            check(KERNEL32.WaitForSingleObject(event, 0) == 0,
                                  label + ": external handle retains the signaled event after owner exit")
                            if mode == "event":
                                with running(executable, [args.proxy_v6, "--ipv6", "--run-seconds", "90"]) as restarted:
                                    wait_ready(restarted, alias)
                                    check(KERNEL32.WaitForSingleObject(event, 0) == 258,
                                          label + ": restart clears the retained Stop signal")
                                    check(bool(KERNEL32.SetEvent(event)), label + ": retained handle stops the restarted process")
                                    finish(restarted, executable, label + "-retained-handle", timeout=30)
                    elif mode == "completed":
                        with opened_event("Completed", alias) as completed:
                            with opened_event("Stop", alias) as event:
                                check(bool(KERNEL32.SetEvent(event)), label + ": stop after Completed readiness accepted")
                            finish(process, executable, label, timeout=30)
                            check(named_event_absent("Stop", alias), label + ": Stop released while observer retains Completed")
                            check(KERNEL32.WaitForSingleObject(completed, 0) == 258,
                                  label + ": Completed is reset after normal cleanup")
                            with running(executable, [args.proxy_v6, "--ipv6", "--run-seconds", "90"]) as restarted:
                                wait_ready(restarted, alias)
                                check(KERNEL32.WaitForSingleObject(completed, 0) == 0,
                                      label + ": restart signals the same retained Completed handle")
                                with opened_event("Stop", alias) as event:
                                    check(bool(KERNEL32.SetEvent(event)), label + ": stop restarted process")
                                finish(restarted, executable, label + "-retained-handle", timeout=30)
                            check(KERNEL32.WaitForSingleObject(completed, 0) == 258,
                                  label + ": retained Completed is ready for another run")
                    else:
                        if mode == "close":
                            # A duplicate cannot take over or delete an active profile.
                            duplicate = start(executable, [args.proxy_v6, "--ipv6", "--run-seconds", "1"])
                            active = snapshot()
                            finish(duplicate, executable, label + "-duplicate", 1)
                            check(snapshot() == active and not no_adapter(alias), label + ": active instance/profile preserved")
                            notify(hwnd, 0x0010)
                        elif mode == "ctrl-break":
                            signal = subprocess.run([sys.executable, "-I", str(Path(__file__).resolve()), "--send-break", str(process.pid)],
                                                    capture_output=True, cwd=ROOT, creationflags=NO_WINDOW, timeout=15)
                            check(signal.returncode == 0, label + ": signal helper exit=" + str(signal.returncode) +
                                  "; " + signal.stderr.decode(errors="replace"))
                        else:
                            check(notify(hwnd, 0x0011, 0, flags) == 1, label + ": shutdown query accepted")
                            notify(hwnd, 0x0016, 0, flags)
                            check(process.poll() is None, label + ": cancelled shutdown keeps app alive")
                            start_time = time.monotonic()
                            notify(hwnd, 0x0016, 1, flags)
                            print("[INFO] " + label + ": cleanup acknowledgment in " + str(round(time.monotonic() - start_time, 3)) + "s", flush=True)
                        finish(process, executable, label, timeout=15)
                require_clean(alias, before, label)
    print(f"[PASS] {checks} lifecycle checks; artifacts: {ARTIFACTS}", flush=True)


if __name__ == "__main__":
    try:
        if len(sys.argv) == 3 and sys.argv[1] == "--send-break":
            send_break(int(sys.argv[2]))
        else:
            main()
    except Exception as error:
        print("[FAIL] " + str(error), file=sys.stderr, flush=True)
        sys.exit(1)
