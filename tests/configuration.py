"""Elevated offline CLI/configuration checks; no adapters, routes or DNS.

Run serially with python -I tests/configuration.py. Both EXEs still require their
UAC elevation and adjacent wintun.dll, even for --check-config/--list-profiles.
All fixture files/output are private to a new build/configuration-* directory.
"""
import argparse
import ctypes
import importlib.util
import os
from pathlib import Path
import sys
import time
import uuid

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("configuration_lifecycle", Path(__file__).with_name("lifecycle.py"))
life = importlib.util.module_from_spec(spec)
spec.loader.exec_module(life)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--configs", nargs="+", choices=["Release", "Debug"], default=["Release", "Debug"])
    parser.add_argument("--apps", nargs="+", choices=["wintun-socks", "wintun-socksw"], default=["wintun-socks", "wintun-socksw"])
    args = parser.parse_args()
    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise RuntimeError("Run elevated: the applications' Windows manifests require Administrator")
    life.ARTIFACTS = life.ROOT / "build" / ("configuration-" + time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:8])
    life.ARTIFACTS.mkdir(parents=True)
    folder = life.ARTIFACTS / "профили с пробелами"
    folder.mkdir()
    config = folder / "настройки.ini"
    missing = folder / "missing.ini"
    variable = "WINTUN_CONFIGURATION_TEST_" + uuid.uuid4().hex
    os.environ[variable] = "пароль🔒"
    before = life.snapshot()
    try:
        for build in args.configs:
            for app in args.apps:
                executable = life.ROOT / "build" / "vs2026" / build / (app + ".exe")
                prefix = build + "-" + app

                def run(label, flags, expected=0, output=None, error=None):
                    with life.running(executable, flags) as process:
                        stdout, stderr = process.communicate(timeout=20)
                    name = prefix + "-" + label
                    (life.ARTIFACTS / (name + ".out")).write_bytes(stdout)
                    (life.ARTIFACTS / (name + ".err")).write_bytes(stderr)
                    life.check(process.returncode == expected, name + ": exit=" + str(process.returncode))
                    if app == "wintun-socksw":
                        life.check(not stdout and not stderr, name + ": completely silent")
                    else:
                        if output is not None:
                            life.check(output in stdout.decode("utf-8").replace("\r\n", "\n"), name + ": expected console output")
                        if error is not None:
                            life.check(error in stderr.decode("utf-8"), name + ": expected error")
                    life.check(b"do-not-print-this-secret" not in stdout + stderr and
                               "пароль🔒".encode() not in stdout + stderr, name + ": no password output")

                config.write_text("[defaults]\nproxy = never-resolve.invalid:1080\n[Работа дома]\nipv6 = true\n"
                                  "default-route = true\nbypass-addresses = 192.0.2.10,2001:db8::10\n"
                                  "[authentication]\nusername = user\npassword-env = " + variable + "\n"
                                  "[partial]\nusername = user\npassword-env = WINTUN_TEST_MISSING_" + uuid.uuid4().hex + "\n",
                                  encoding="utf-8-sig", newline="\r\n")
                flags = ["--config", str(config)]
                run("list", flags + ["--list-profiles"], output="Работа дома\nauthentication\npartial\n")
                run("defaults", flags + ["--check-config"], output="Configuration is valid")
                run("selected", flags + ["--profile", "Работа дома", "--check-config"], output="Configuration is valid")
                run("authentication", flags + ["--profile", "authentication", "--check-config"], output="Configuration is valid")
                run("action-like-value", flags + ["--profile", "authentication", "--username", "--help", "--check-config"],
                    output="Configuration is valid")
                endpoint = "configuration-" + uuid.uuid4().hex + ".invalid:1080"
                alias = life.alias_for(endpoint)
                with life.precreated_event("Stop", alias, True) as stop, life.precreated_event("Completed", alias, True) as completed:
                    run("events-untouched", [endpoint, "--check-config"], output="Configuration is valid")
                    life.check(life.KERNEL32.WaitForSingleObject(stop, 0) == 0 and
                               life.KERNEL32.WaitForSingleObject(completed, 0) == 0,
                               prefix + ": check-config does not reset pre-existing control events")
                run("override", ["--proxy", "localhost:1081", "--no-ipv6", "--no-default-route", "--clear-bypass-addresses"] +
                    flags + ["--profile", "Работа дома", "--check-config"], output="Configuration is valid")
                run("missing-password", flags + ["--profile", "partial", "--check-config"], 1, error="Password environment variable")
                run("missing-profile", flags + ["--profile", "typo", "--check-config"], 1, error="Unknown configuration profile")
                run("missing-file", ["--config", str(missing), "--check-config"], 1, error="Open configuration file")
                run("help", ["--config", str(missing), "--help"], output="--config FILE")
                run("version", ["--config", str(missing), "--version"], output="wintun-socks ")
                # A broken conventionally named file in the working directory must
                # not influence a CLI-only invocation (no implicit discovery).
                # Never overwrite a user's file; run the same check in our private
                # folder by explicitly setting cwd on the existing start helper.
                (folder / "wintun-socks.ini").write_text("password = do-not-print-this-secret\n", encoding="utf-8")
                process = life.start(executable, ["never-resolve.invalid:1080", "--check-config"], cwd=folder)
                try:
                    out, err = process.communicate(timeout=20)
                    life.check(process.returncode == 0 and not err and (app != "wintun-socksw" or not out),
                               prefix + ": CLI-only ignores implicit configuration files")
                finally:
                    if process.poll() is None:
                        life.notify(life.wait_window(process), 0x0010)
                        process.wait(timeout=60)
                for text, label, expected_error in (
                        ("[defaults]\nproxy = localhost:1080\npassword = do-not-print-this-secret\n", "literal-password", ":3: password:"),
                        ("[unused]\nipv6 = yes\n", "invalid-unused", ":2: ipv6:"),
                        ("[work]\n[work]\n", "duplicate-section", "Duplicate section"),
                        ("[defaults]\nproxy = localhost:1080\nroute = 192.0.2.10/32\n"
                         "default-route = true\nbypass-addresses = 192.0.2.10\n", "merged-conflict", "conflicts")):
                    config.write_text(text, encoding="utf-8")
                    run(label, flags + ["--check-config"], 1, error=expected_error)
                config.write_text("[defaults]\nproxy = localhost:1080\n", encoding="utf-16")
                run("utf16", flags + ["--check-config"], 1, error="UTF-8")
                config.write_bytes(b"[defaults]\nproxy = localhost:1080\x00ignored\n")
                run("nul", flags + ["--check-config"], 1, error="Control characters")
                run("profile-without-file", ["--profile", "work", "--check-config"], 1, error="requires --config")
                run("list-without-file", ["--list-profiles"], 1, error="requires --config")
                run("directory", ["--config", str(folder), "--check-config"], 1, error="Open configuration file")
        life.check(life.snapshot() == before, "offline configuration actions preserve all NetworkList keys/values")
    finally:
        del os.environ[variable]
    print("Results: " + str(life.ARTIFACTS), flush=True)


if __name__ == "__main__":
    main()
