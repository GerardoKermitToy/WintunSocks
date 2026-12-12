# Application integration

This reference is for applications and controllers integrating with wintun-socks.
For ordinary command-line use, see [README.md](../README.md); for builds and tests,
see [BUILDING.md](BUILDING.md).

## Configuration and named profiles

Controllers may launch either EXE with `--config FILE --profile NAME` instead of
constructing all options on the command line. See [CONFIGURATION.md](CONFIGURATION.md)
for the UTF-8 INI syntax, precedence and list replacement rules. Always supply an
explicit trusted path and protect the file from untrusted writes. The application
never discovers a file implicitly or reloads one while running.

Profile names select settings only: they do not become interface aliases,
mutex names or event names. Derive identity from the **effective merged** proxy,
credentials and IPv6 flag using the rules below. Two profiles can resolve to the
same identity and are then mutually exclusive, just like CLI-only launches.
No instance-alias override or IPC protocol was added.

`--check-config` returns before constructing `Shutdown` or initializing Winsock,
performing DNS, claiming the instance mutex, resetting notification events or
creating an adapter. Success means that effective options and the selected
password environment are valid, not that a proxy or route is reachable.
`--list-profiles` additionally needs no effective proxy/password; it checks file
syntax/individual values and lists section names. Neither action publishes
`Completed` or modifies an already running instance. Both retain direct DLL
imports and administrator manifests. Silent builds never output text, including
for these actions, so controllers must wait for the process and inspect its exit
code (`0`/`1`); use the console EXE when profile names/errors are needed.

## Adapter identity

For a proxy without authentication or `--ipv6`, the interface alias is derived
from its host and port. For example, `192.168.219.144:10826` produces
`192_168_219_144_10826`.

ASCII letters in the host are lowercased; each UTF-8 byte other than an ASCII
letter, digit or hyphen becomes `_`. The host portion is truncated to 100 bytes.
Thus `Proxy.EXAMPLE:1080` and `proxy.example:1080` share the
`proxy_example_1080` interface and notification names. The resolver input is not
changed.

With authentication or `--ipv6`, append `_XXXXXXXX`: eight uppercase hexadecimal
digits of CRC32/IEEE over:

```text
UTF-8(username) + 0x00 + UTF-8(password) + 0x00 + ipv6
```

`ipv6` is one byte: `0x00` without `--ipv6`, or `0x01` with it. For
`127.0.0.1:1234`, the aliases are:

| Credentials | IPv6 enabled | Alias |
| --- | --- | --- |
| None | No | `127_0_0_1_1234` |
| None | Yes | `127_0_0_1_1234_8846E984` |
| Username `user`, password `password` | No | `127_0_0_1_1234_6E081DCC` |
| Username `user`, password `password` | Yes | `127_0_0_1_1234_190F2D5A` |

The suffix is also part of the Stop/Completed event names and instance mutex.
Proxy transport family does not select the IPv6 flag: only `--ipv6` enables
tunneled IPv6. The checksum is an identifier, not encryption or a security
boundary. This format replaces the credentials-only checksum; update external
controllers together with the application, and stop old instances before
replacing them.

An existing Wintun interface with the same alias does not prevent restart.
The application acquires:

```text
Global\WintunSocks.Instance.<lowercase-interface-alias>
```

before DNS, stale-profile cleanup or adapter creation, and holds ownership
through all cleanup. A duplicate is rejected with exit code `1` before changing
an active instance's events. Mutex ownership, not existence of an observer's
handle, identifies an active run. An unowned or abandoned mutex is reusable.
New application-created mutexes use an explicit protected DACL granting full
access only to SYSTEM, the built-in Administrators group and the object owner.
A service's restrictive default DACL therefore cannot prevent an administrator
from restarting while an observer retains the released or abandoned mutex.
Existing mutex DACLs are not rewritten: pre-created mutexes (including ones
retained from older versions) must already allow the launching account
`SYNCHRONIZE | MUTEX_MODIFY_STATE` access.

With a free lock, adapter setup calls `WintunCreateAdapter` directly, without an
application-side GUID lookup, hardware-ID validation or driver-session probe.
If creation fails, it removes the same-name Wintun using the existing Wintun
PnP name property and calls `WintunCreateAdapter` again. A missing old device is
not an error; a removal error is logged but does not prevent the second create.
There is no application-side removal timer or wait loop. The DLL's normal name
handling applies when the first create succeeds; old GUIDs, indices and settings
are not preserved by contract. Only the new create handle is used by the bridge
and removed during normal cleanup. Required reboots and final native creation
errors are reported, never handled by automatically rebooting Windows.

## Startup behavior

Changes to Windows defaults, diagnostic routes, proxy selection or bypass paths
while the adapter is being created are not startup errors. The application does
not compare global routing snapshots or reject the adapter using post-setup
priority/path assertions. Native network notifications reconcile current paths;
loss of an external path suspends new proxy connections without deleting Wintun.

NetBIOS, protocol-binding and DNS/name-service hardening are attempted separately
on the exact created adapter. Failure of one does not skip the others or fail
startup; the console build reports a warning. No configuration readback pass or
WMI discovery/verification retry loop gates readiness. The INetCfg write lock is
requested once without waiting. Optional hardening is not guaranteed after such
a warning; silent builds still emit nothing. An unavailable NetworkList snapshot
also does not block startup, but disables runtime profile deletion because
ownership cannot be established safely.

Optional route lookups, interface/default-metric snapshots, occupied-subnet
enumeration and network-change subscriptions report warnings rather than
terminating the process. Independent subscriptions/settings are still attempted
if one fails; working subscriptions remain active. A failed auxiliary network
event can be detached without affecting socket IOCP or tearing down the tunnel.
A metric scan uses available
snapshots and falls back to the ordinary metric floor when none can be read.
Subnet-conflict discovery is advisory; proxy and explicit bypass host addresses
remain excluded from address selection.

IP configuration and route-installation failures also keep the adapter/session
alive. Setup is attempted again on native network changes, without a polling or
retry timer. A preferred default is not installed before the required proxy and
bypass exceptions exist. `Completed` remains unsignaled while required IP/routes
are incomplete, then is published after setup and bridge initialization succeed.
Optional snapshot/recovery errors do not retire a previously working socket path;
a confirmed missing path still suspends new connections. Same-family SOCKS proxy
and relay connections reuse the selected external source/interface without a
redundant route lookup.

Wintun creation/session failures, invalid configuration, DNS resolution failure,
bridge/synchronization resource failure and process memory exhaustion can still
prevent operation; cancellation is never suppressed. `Completed` does not mean
that optional hardening succeeded or that the SOCKS server is reachable. Only
routes created by this instance enter its cleanup journal; a pre-existing matching
Wintun default is left unmanaged instead of aborting startup.

## Idle behavior

After setup, an empty bridge waits indefinitely for actual IOCP events. There is
no periodic adapter/profile verification, route probing, DNS polling or 250 ms
all-flow sweep. NetworkList tracking uses `RegNotifyChangeKeyValue` on its registry
subtree; only a real change schedules an ownership capture on the main thread.
The watch is rearmed before capture so concurrent changes remain observable.
Failure of this optional watch warns rather than preventing adapter startup;
forced startup/teardown ownership captures remain subject to the original safety
checks. A final capture happens before adapter removal, not as a background timer.

Flow idle/handshake deadlines, actual allocation retries, pending fragment expiry
and lwIP TCP/reassembly work still have real timeouts. The requested `--run-seconds`
limit and live self-test completion also wake the loop. Eliminating empty-state
polling does not disable retransmission, delayed ACKs, TIME_WAIT or cancellation.

## Socket binding

By default, adapter addresses use `SkipAsSource=true`. Selecting the interface
alone is insufficient: a client must bind to the adapter's specific source IP.
The console application prints the address and interface index at startup.

An IPv4 example:

```cpp
NET_LUID luid{};
DWORD error = ConvertInterfaceAliasToLuid(L"192_168_219_144_10812", &luid);
if (error) throw std::runtime_error("Interface alias not found");
NET_IFINDEX index = 0;
error = ConvertInterfaceLuidToIndex(&luid, &index);
if (error) throw std::runtime_error("Interface index not found");
DWORD iface = htonl(index); // IP_UNICAST_IF takes network byte order
if (setsockopt(s, IPPROTO_IP, IP_UNICAST_IF,
              reinterpret_cast<const char*>(&iface), sizeof(iface)))
    throw std::runtime_error("IP_UNICAST_IF failed");
sockaddr_in local{};
local.sin_family = AF_INET;
local.sin_addr.s_addr = wintun_ipv4_network_order; // the adapter's IPv4 address
local.sin_port = 0;
if (bind(s, reinterpret_cast<const sockaddr*>(&local), sizeof(local)))
    throw std::runtime_error("Wintun source bind failed");
// Only after a successful bind: connect / sendto the destination.
```

Create the socket with `AF_INET`. `setsockopt(IP_UNICAST_IF)` takes network byte
order, while `getsockopt(IP_UNICAST_IF)` returns the index in host byte order.
The internal `bind_to_adapter(socket, index, source)` helper requires a specific
source, rejects wildcard addresses and never falls back to automatic selection
on a binding error.

For IPv6, create an `AF_INET6` socket and use `IPV6_UNICAST_IF` with **host byte
order**, plus a bind to the adapter's ULA:

```cpp
DWORD iface = wintun_if_index; // no htonl; resolve the index from the alias
if (setsockopt(s, IPPROTO_IPV6, IPV6_UNICAST_IF,
              reinterpret_cast<const char*>(&iface), sizeof(iface)))
    throw std::runtime_error("IPV6_UNICAST_IF failed");
sockaddr_in6 local{};
local.sin6_family = AF_INET6;
local.sin6_addr = wintun_ipv6; // the adapter's specific ULA
if (bind(s, reinterpret_cast<const sockaddr*>(&local), sizeof(local)))
    throw std::runtime_error("Wintun IPv6 source bind failed");
```

`--no-skip-as-source` permits automatic source selection for both enabled
families but does not increase route priority. `--default-route` implies this
setting. Selecting an interface does not create a route to an otherwise
unreachable destination; the application's defaults provide the tunnel routes.
Forwarding requires an external path to the proxy, not to the tunneled targets.
A missing startup proxy path keeps the process/adapter alive for event-driven
recovery instead of terminating startup.

IPv6 destinations may be global unicast or ULA. Link-local/scoped, multicast,
loopback, IPv4-mapped addresses and IPv6 jumbograms are unsupported. SOCKS5 does
not carry a scope ID for tunneled destinations.

## Proxy resolution and routing

Before creating Wintun, the application resolves the proxy and selects its
original outbound interface and source address. With `--default-route`, that
proxy IP is pinned for the run. Without it, every new TCP CONNECT or UDP
ASSOCIATE control connection performs a cancellable system lookup, using normal
OS caching and system result order. Each connection and its separate UDP relay
remain bound to the selected external interface and source for their lifetime.
Native network-change notifications can reselect that path for new connections.

### Event-driven network recovery

`NotifyIpInterfaceChange`, `NotifyUnicastIpAddressChange` and `NotifyRouteChange2`
subscribe to both IP families. Their callbacks only signal an owned event; a
thread-pool wait posts a dedicated completion to the bridge's existing IOCP.
Recovery runs on the main thread only after that completion. There is no network
poll interval, retry timer, periodic route check or network-monitor thread. The
existing lwIP/flow-maintenance deadlines do not invoke recovery. One initial
notification closes the setup/subscription race. Wintun's own interface/address/
route notifications are ignored; other bursts coalesce without a debounce timer.

Selection excludes this Wintun interface and still-owned host exceptions, and
compares external longest prefixes and original effective route metrics, undoing
only this run's still-applied default overrides for that comparison. It keeps the
current path on equal-cost ties. Newly created host exceptions precede removal of
obsolete owned ones. Pre-existing or externally modified host routes are never
adopted or deleted. New conflicting physical defaults receive the same journaled
RouteMetric override as during startup. Low-priority mode can increase only its
own Wintun InterfaceMetric to remain below new active external defaults. Ordinary
low-priority instances are peers: startup and recovery
exclude each other's interfaces/defaults from that baseline. Otherwise each
instance would repeatedly raise its metric in response to the other's native
notification. Classification requires a virtual interface, the application tunnel
description (`Wintun SOCKS5 Tunnel`, optionally followed by ` #<digits>`) and a
manual interface metric of at least 5000; it is not evidence of ownership and
never permits changing or removing a peer's resources. Other VPNs and
preferred-default instances remain part of the external priority baseline.

The adapter, addresses, instance mutex and readiness/stop event handles stay
stable. A changed interface, source, next hop or interface identity retires old
TCP/UDP flows on the main thread, preserving IOCP key ownership through REMOVE.
TCP clients must reconnect; queued UDP payloads are not replayed. Unchanged paths
retain existing flows. Missing external proxy/bypass paths suspend new SOCKS
connections until another native notification arrives; the Wintun route is never
an external candidate. A route proves reachability at the routing level, not
SOCKS-server health. The startup proxy IP remains the recovery anchor, including
when ordinary new connections resolve its name again; preferred-default mode
still pins its IP for the entire run. Scoped IPv6 proxies remain tied to their
explicit scope. Readiness continues to mean completed initialization, not live
network health.

Shutdown joins the event wait and native notification callbacks before closing
their event/context. Route cleanup removes owned tunnel routes first, restores
still-applied default-metric edits next, and finally removes owned host
exceptions. Legitimate external network changes are not compared against or
restored from the startup routing snapshot.

SOCKS and UDP relay transport independently support IPv4 and IPv6. Relay
hostnames use asynchronous system resolution under the 15-second handshake
deadline, without blocking other flows. Failed SOCKS operations never connect
directly to the target.

Adapter addresses have host prefixes `/32` and `/128`. Random RFC1918 `/24` and
ULA `/64` pools are only for address selection; they do not create connected
routes for neighboring addresses. Only the created adapter's bindings and
name-registration settings are changed. The application requests the enabled IP
bindings and disables NetBIOS, DNS registration, LLMNR, mDNS and non-IP bindings
on a best-effort basis; optional failures warn without discarding the adapter.
Other interfaces, global services and firewall rules are not modified.

Without `--default-route`, initial default metrics are chosen at startup.
Network-change recovery may subsequently raise only Wintun's InterfaceMetric;
the owned default RouteMetrics and other interfaces remain unchanged:

```text
M = max(5000,
        highest active enabled-family external interface metric + 1000,
        highest active enabled-family external default-route effective metric + 1000)

Wintun InterfaceMetric = M
Wintun default RouteMetric = M
Wintun default effective metric = 2 * M
```

IPv4 is always included; `--ipv6` also includes IPv6 interfaces/defaults in the
calculation and adds `::/0`. `M` is clamped to `0x7fffffff` rather than rejecting
high-metric networks. High metrics preserve the priority of ordinary existing
defaults, but are not a kill switch if those defaults disappear.

Preferred-default setup proceeds as follows:

1. Resolve the original proxy path and every requested numeric bypass host
   before creating Wintun. A bypass without an existing route fails before setup.
2. Install the proxy's `/32` or `/128` exception and requested bypass host routes
   through their original interfaces and next hops, before changing defaults.
   Existing matching host routes are neither modified nor adopted.
3. Install Wintun `/0` defaults with interface metric `1` and route metric `0`.
   For enabled families only, temporarily raise conflicting active defaults'
   RouteMetrics to make their effective metric `2`. Original interface metrics
   and automatic-metric settings are unchanged; there are no split `/1` routes.
4. Initialize the bridge and publish readiness without global routing snapshot,
   priority or selected-path equality gates. SOCKS sockets stay bound to the
   selected external interface and source; native notifications reconcile changes.
5. On graceful stop or setup error, remove owned Wintun defaults, restore only
   still-applied metric edits, then remove owned bypasses. Preserve externally
   changed metrics/owners and other current route fields. Never recreate an
   externally removed route or remove a pre-existing host route.

The rollback journal does not restore an entire routing-table snapshot.
More-specific routes still win. IPv6 bypasses do not require `--ipv6`, while an
identical explicit IPv4 `/32` tunnel route conflicts with a bypass.

## Readiness notification

Both versions use a named manual-reset event:

```text
Global\WintunSocks.Completed.<interface-alias>
```

Observers may create it before launch, initially unsignaled, and wait on the
same handle. `OpenEventW` cannot open a nonexistent object: use
`CreateEventW(nullptr, TRUE, FALSE, name)` or `CreateEventExW` first. Late
wait-only observers need `SYNCHRONIZE` access. All creators must use manual-reset
events with a DACL permitting the application to modify them. The application
does not broaden permissions or change the existing event type. Newly created
application-owned events grant full access only to SYSTEM, the built-in
Administrators group and the object owner, independently of the creator's
default DACL. This also permits elevated administrators to observe and stop a
SYSTEM-launched instance. Observers must not set/reset `Completed` during an
active run.

After acquiring the instance mutex, the application creates/opens both events
and resets signals left by an earlier run. `Completed` is set explicitly only
after DNS, interface configuration, route verification and bridge initialization
succeed. Startup errors and cancellation never signal readiness. Event existence
alone is not readiness; use a timeout and also watch the process.

For example, create/open the event from elevated PowerShell before launching an
unauthenticated IPv4 instance for `127.0.0.1:1080`, then wait up to 30 seconds:

```powershell
$event = [System.Threading.EventWaitHandle]::new($false, [System.Threading.EventResetMode]::ManualReset, 'Global\WintunSocks.Completed.127_0_0_1_1080')
try { $event.WaitOne(30000) } finally { $event.Dispose() }
```

`Completed` means initialization succeeded, **not** self-test success, proxy
reachability, process exit or cleanup completion. It remains signaled during
graceful cleanup and is reset at the end, before mutex ownership is released.
Handles can be retained across restarts. An abnormal exit may leave readiness
signaled until the next claim, so a signal alone does not prove that a process
is alive or that a new run has started.

## Stopping from another process

The named manual-reset stop event is:

```text
Global\WintunSocks.Stop.<interface-alias>
```

Both events are prepared after argument validation and the instance claim,
before DNS or adapter creation. They are not created by the application for
`--help`, `--version`, invalid arguments or loader failures; observers may
independently pre-create them. The console version prints the exact name.

A controller calls `OpenEventW(EVENT_MODIFY_STATE, FALSE, name)`, then `SetEvent`
and `CloseHandle`. Opening the event alone does not stop the application.
A controller may also pre-create a manual-reset event. Stop signals sent before
the new instance claims the adapter are discarded during that claim; signals
afterward cancel setup and normal operation. To stop a fully initialized run,
wait for `Completed` first. Use an elevated controller: application-created
events explicitly allow SYSTEM, Administrators and the owner, not ordinary users.
Pre-created events retain their original DACL; their creator must grant the
application and intended controllers the necessary access.

For an unauthenticated IPv4 instance for `127.0.0.1:1080`:

```powershell
$event = [System.Threading.EventWaitHandle]::OpenExisting('Global\WintunSocks.Stop.127_0_0_1_1080')
try { [void]$event.Set() } finally { $event.Dispose() }
```

The signal requests ordinary graceful cleanup and exit code `0`. `SetEvent`
acknowledges command delivery, not cleanup completion: wait for **the process**
to exit. Both events remain open until cleanup ends; external retained handles
do not prevent restart. Foreign kernel object types at event/mutex names or
insufficient access cause startup failure without adopting the foreign object.

## Shutdown and Windows profile cleanup

The console version also handles Ctrl+C/Ctrl+Break. Both versions handle
`WM_CLOSE`, Windows shutdown/restart and logoff through an invisible top-level
window. A canceled shutdown does not stop the application. Confirmed Windows
shutdown uses a shared four-second cleanup budget; named-event stops use the
ordinary cleanup limits.

Before creating the adapter, while holding the per-alias instance mutex, startup
removes eligible stale NetworkList profiles and their unmanaged signatures for
that exact adapter alias. This runs before the new profile-tracking snapshot,
including when an older same-name Wintun still exists. Each candidate's own NLM
connections are checked; the existence of a same-name interface does not suppress
cleanup of orphaned records. No startup polling or wait is added.

Bridge sessions close first, routes are rolled back, then the adapter and
provably owned NetworkList profiles/signatures are removed. Normal cleanup
preserves pre-existing, active, shared, ambiguous and domain-managed records.
Stale cleanup additionally requires exact adapter-derived identity,
corroborating unmanaged signatures, a disconnected NLM network and absent
associated adapters. This is not a broad name-based registry sweep. When safe
ownership cannot be established or the cleanup budget expires, the record is
retained. The application does not restart Windows networking services.

Forced termination, a crash or power loss cannot guarantee cleanup. See
[TEST_REPORT.md](TEST_REPORT.md) for verified ownership/shutdown scenarios and
historical behavior changes.
