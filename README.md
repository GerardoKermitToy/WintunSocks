# wintun-socks

A SOCKS5 bridge for Windows 11. It creates a virtual network adapter and sends
IPv4 TCP/UDP traffic through your SOCKS5 proxy. Add `--ipv6` to also tunnel IPv6.

Two applications are available, with the same command-line options:

- **`wintun-socks.exe`** — console application with diagnostic output.
- **`wintun-socksw.exe`** — background application without a console, tray icon
  or logs. Even errors, `--help` and `--version` produce no text; the Windows
  administrator prompt still applies.

## Requirements

- A current **Windows 11** release and **administrator privileges**.
- **Microsoft Visual C++ Redistributable (v14)** matching the EXE's architecture
  (x64 for the supplied build presets).
- A reachable **SOCKS5 proxy**. UDP traffic also requires UDP support on the proxy.
- An architecture-matched **`wintun.dll`**, placed **beside the EXE**. Use the
  [patched DLL](docs/WINTUN_OWNERSHIP.md) to prevent Wintun's automatic cleanup
  from deleting other clients' devices. The application uses the standard
  Wintun API; it does not detect whether the DLL contains this fix. Before use,
  the patched DLL updates older drivers, including on disabled adapters, without
  deleting existing tunnels. A driver update can interrupt active VPN sessions
  or require a Windows restart.

No separate tun2socks, Go or Python installation is needed to run the application.

## Quick start

Open PowerShell **as Administrator** in the directory containing the EXE and
`wintun.dll`. The examples assume a SOCKS5 proxy at `127.0.0.1:1080`; replace it
with your proxy address.

To make Wintun the preferred route for ordinary IPv4 traffic:

```powershell
.\wintun-socks.exe 127.0.0.1:1080 --default-route
```

To tunnel both IPv4 and IPv6:

```powershell
.\wintun-socks.exe 127.0.0.1:1080 --default-route --ipv6
```

**`--default-route` changes routing for the whole computer, not just one
application.** More-specific routes, such as local subnet and VPN routes, still
win. This is not a kill switch or a guarantee against DNS or IPv6 leaks.

Press **Ctrl+C** to stop the console version gracefully and remove its temporary
adapter and routes. An existing adapter name is not a startup restriction: the
application creates first; if creation fails, it removes the same-name Wintun and
tries again. Manual deletion is unnecessary. Before creating the adapter, it
also removes stale Windows network profiles for that adapter; active and
unrelated network profiles are preserved.

Route lookup, metric/subnet discovery, network-notification subscriptions and
adapter hardening are best-effort: failures produce warnings in the console
build instead of discarding the adapter. Missing proxy/bypass paths leave the
process running until a Windows network change permits recovery. Failed IP or
route setup is also retained for an event-driven retry; readiness is not signaled
until required setup succeeds. No polling or direct-target fallback is used.
Wintun session/bridge resource failures can still prevent operation, and creating
an adapter cannot guarantee that the SOCKS server is reachable.

## Configuration files and profiles

Keep reusable settings in a UTF-8 INI file; see the ready-to-copy
[example](examples/profiles.ini) and [configuration reference](docs/CONFIGURATION.md).
For example:

```ini
[defaults]
proxy = 127.0.0.1:1080

[work]
default-route = true
ipv6 = true

[selected]
skip-as-source = false
route = 203.0.113.10/32
```

Select a profile explicitly:

```powershell
.\wintun-socks.exe --config .\profiles.ini --profile work
```

Check settings and the selected password environment variable **without creating
an adapter, changing routes or contacting the proxy**:

```powershell
.\wintun-socks.exe --config .\profiles.ini --profile work --check-config
```

List the available profile names:

```powershell
.\wintun-socks.exe --config .\profiles.ini --list-profiles
```

Priority is **built-in defaults → `[defaults]` → selected profile → CLI**.
Without `--profile`, only common settings are used. CLI options override the
file; `--no-ipv6`, `--no-default-route` and `--no-self-test` disable inherited
options. The first CLI `--route` or `--bypass-addresses` replaces that inherited
list; `--clear-routes` / `--clear-bypass-addresses` empty it. Use `run-seconds = 0`
or `--run-seconds 0` for no time limit.

Values are unquoted, booleans are `true`/`false`, and `#`/`;` comments occupy a
whole line. Store a `username` and `password-env` reference, **never a literal
password**. The file is read only with `--config`, once at startup; editing it
requires a restart. Profile names do not change adapter/control-event identity.
The background EXE stays silent, including check/list output and errors. UAC and
`wintun.dll` requirements apply to both EXEs, including check/list commands.

## Choosing a routing mode

| Mode | When to use it |
| --- | --- |
| No routing flag | For clients that explicitly bind to the Wintun **IP address**. Existing default routes keep higher priority; selecting only the adapter is not enough. |
| `--no-skip-as-source` | Allow Windows to select a Wintun source address without an explicit IP bind. Does **not** make Wintun the preferred route. |
| `--default-route` | Prefer Wintun for ordinary traffic and enable automatic source selection. IPv6 is included only with `--ipv6`. |

Without `--default-route`, ordinary applications normally keep their existing
route. If that route disappears, Wintun can become a fallback.

To add a route for a selected IPv4 destination instead of preferring Wintun for
all destinations:

```powershell
.\wintun-socks.exe 127.0.0.1:1080 --no-skip-as-source --route 203.0.113.10/32
```

Replace the example destination with your target. `--route` can be repeated and
also affects system-wide routing. It does not accept a default route or a prefix
containing the proxy. Without `--no-skip-as-source`, clients still need to bind
to the Wintun IP explicitly.

## Proxy addresses

Use `HOST:PORT`, `IPv4:PORT` or `[IPv6]:PORT`. The `socks5://` prefix is optional;
`--proxy` is an alternative to the positional address:

```powershell
.\wintun-socks.exe --proxy socks5://proxy.example:1080 --default-route
```

```powershell
.\wintun-socks.exe "[2001:db8::1]:1080" --default-route
```

The proxy connection can use IPv4 or IPv6 independently of `--ipv6`, which
controls the traffic inside the tunnel. Link-local proxy addresses may include
a numeric interface zone, for example `[fe80::1%12]:1080`.

With `--default-route`, proxy hostname changes take effect after restarting the
application. Without it, new connections use system name resolution again.

### Network changes

The application automatically reselects the outbound interface and source after
Windows reports interface, IP-address or route changes. There is **no periodic
network polling or retry timer**. The Wintun adapter and its IP addresses stay
unchanged. If the outbound path changes, existing TCP connections are closed and
UDP associations are discarded; applications must reconnect or send again.
Notifications that leave the path unchanged do not reset connections.

If there is no external route to the selected proxy IP, or to a requested bypass
host, the bridge stops opening SOCKS connections and waits for the next Windows
network notification. It never uses its own Wintun route as the proxy path and
never falls back to direct target connections. A reachable route does not prove
that the SOCKS server is available. The selected proxy IP remains the startup
anchor; `--default-route` does not re-resolve its hostname during recovery.

### Authentication

Set the password in an environment variable, then pass its name:

```powershell
$env:SOCKS_PASSWORD = 'your-password'
```

```powershell
.\wintun-socks.exe 127.0.0.1:1080 --default-route --username user --password-env SOCKS_PASSWORD
```

The password is not passed on the command line or logged. **SOCKS5 does not
encrypt passwords or traffic**; use a trusted connection to your proxy.

## Bypassing selected addresses

With `--default-route`, use `--bypass-addresses` to keep selected hosts outside
the tunnel. The proxy itself is bypassed automatically.

```powershell
.\wintun-socks.exe 127.0.0.1:1080 --default-route --bypass-addresses "192.168.1.10,2001:db8::10"
```

Replace these examples with hosts reachable before startup. Supply numeric IPv4
or IPv6 addresses, not hostnames or network prefixes. An IPv6 bypass does not
require `--ipv6`. A bypass cannot also be an explicit `--route /32` for the same
IPv4 address.

## Command-line options

| Option | Purpose |
| --- | --- |
| `--config FILE` | Read an explicit UTF-8 INI configuration file. |
| `--profile NAME` | Select a named section on top of common settings; requires `--config`. |
| `--check-config` | Validate effective settings/credentials and exit without network changes. |
| `--list-profiles` | List named sections and exit; requires `--config`. |
| `--proxy HOST:PORT` | Specify the proxy instead of using a positional argument. |
| `--username USER` | SOCKS5 username; use together with `--password-env`. |
| `--password-env NAME` | Read the password from the named environment variable. |
| `--ipv6` | Tunnel IPv6 as well as IPv4. The proxy must support IPv6 destinations. |
| `--default-route` | Prefer Wintun for ordinary traffic. |
| `--no-skip-as-source` | Allow automatic selection of the Wintun source IP. |
| `--route IPv4[/prefix]` | Add a temporary IPv4 destination route; repeatable. |
| `--bypass-addresses IP,...` | Keep listed hosts outside the tunnel; requires `--default-route`. |
| `--run-seconds N` | Stop gracefully after 1–86400 seconds; `0` removes the time limit. |
| `--no-ipv6`, `--no-default-route`, `--no-self-test` | Disable the corresponding inherited option. |
| `--skip-as-source` | Require a Wintun source-IP bind, unless preferred-default mode is enabled. |
| `--clear-routes`, `--clear-bypass-addresses` | Empty the corresponding inherited list. |
| `--self-test` | Check TCP and UDP through the proxy, then exit. |
| `--test-ip IPv4` | Change the IPv4 self-test server. |
| `--test-ipv6 IPv6` | Change the IPv6 self-test server; requires `--ipv6`. |
| `--version` | Show the application version in the console version. |
| `--help` | Show help in the console version. |

To check the version:

```powershell
.\wintun-socks.exe --version
```

You can also see the version of either EXE in **Properties → Details** in
Windows Explorer.

## Checking the connection

```powershell
.\wintun-socks.exe 127.0.0.1:1080 --self-test
```

Add `--ipv6` to check both families. The self-test creates a temporary adapter
and sends HTTP and DNS requests **through your proxy** to `1.1.1.1` and, with
IPv6, `2606:4700:4700::1111`. Alternative test servers must support HTTP on port
80 and DNS on TCP/UDP port 53.

A successful self-test confirms TCP/UDP transfer through the proxy, not that
all other applications use Wintun or that DNS leaks are prevented.

## Background operation and stopping

For a background run that stops automatically after 30 seconds:

```powershell
.\wintun-socksw.exe 127.0.0.1:1080 --default-route --run-seconds 30
```

The console version stops on **Ctrl+C** or **Ctrl+Break**. Both applications
handle Windows shutdown and logoff. For scripted readiness checks and graceful
stopping of the background version, see [Application integration](docs/INTEGRATION.md).

**Avoid forced termination** such as `Stop-Process -Force`: cleanup after a
forced exit, crash or power loss cannot be guaranteed. Normal cleanup removes
temporary routes and the adapter, restores route priorities changed by the
application and safely cleans up its own Windows network profiles.

Only one running instance may use the same adapter name. Different credentials
or IPv6 settings produce separate names. A leftover adapter does not block
creation; if creation fails, the same-name Wintun is removed and creation is
retried. If startup still fails, check the console version's error message.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Normal/graceful completion, successful self-test, configuration check/list, help or version request. |
| `1` | Invalid arguments or an application/setup error. |
| `2` | The network self-test ran but failed. |

The background version has no error output. Run the console version with the
same arguments to diagnose a problem.

## Limitations and important notes

- This is **not a firewall, kill switch or per-application traffic filter**.
  It does not block other interfaces, change DNS servers or automatically
  intercept DNS. With `--default-route`, IPv6 remains outside the tunnel unless
  you also enable `--ipv6`.
- SOCKS4 and HTTP proxies are not supported. UDP requires a reachable SOCKS5 UDP
  relay; UDP-over-TCP and SOCKS5-level UDP fragmentation are not supported.
- ICMP, multicast and broadcast are not forwarded. **`ping` is not a TCP/UDP
  connectivity test.** Use `--self-test` instead.
- The bridge never falls back to a direct target connection when SOCKS fails.
  Normal system routing resumes when the application stops.
- Heavy traffic can exhaust available memory or sockets; there are no
  application-level connection or traffic quotas.
- **Wintun 0.14.1 has a known issue that can stall UDP replies.** See
  [the UDP diagnosis](docs/UDP_DIAGNOSIS.md) for details.

## Further documentation

- [Configuration files and named profiles](docs/CONFIGURATION.md)
- [Building from source and running tests](docs/BUILDING.md)
- [Application integration: adapter names, socket binding and control events](docs/INTEGRATION.md)
- [Performance and local regression testing](docs/PERFORMANCE.md)
- [Test results and unverified scenarios](docs/TEST_REPORT.md)
- [Third-party notices and licenses](THIRD_PARTY_NOTICES.md)

## License

wintun-socks is licensed under the GNU General Public License, version 3 only
(`GPL-3.0-only`). See [LICENSE](LICENSE) for the full text.

Third-party components retain their respective licenses; see
[Third-party notices and licenses](THIRD_PARTY_NOTICES.md).
