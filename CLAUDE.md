# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Build and tests

This is a Windows-only C++20 project using MSVC, the Windows SDK and the DLL MSVC runtime (`/MD`, `/MDd` in Debug). All compiled targets use `/arch:SSE4.2`; optimized configurations use `/GL` and `/LTCG`. Both applications generate full optimized-build PDBs and embed only the PDB filename with `/PDBALTPATH:%_PDB%`. The runtime target is the latest Windows 11; the bridge uses native socket-state IOCP notifications (`ProcessSocketNotifications`), not a legacy OS fallback. CMake requires Windows/MSVC; Linux and MinGW builds are not supported. Run commands from the repository root in PowerShell. CMake >= 3.25 is required, but the VS2026 preset also needs a CMake version supporting the Visual Studio 18 generator.

Initialize the pinned lwIP submodule once:

```powershell
git submodule update --init --recursive
```

Configure, build and test the default x64 Visual Studio 2026 preset:

```powershell
cmake --preset vs2026
cmake --build --preset release --parallel
ctest --preset release
cmake --build --preset debug --parallel
ctest --preset debug
```

Visual Studio 2022 is also supported:

```powershell
cmake --preset vs2022
cmake --build --preset release-vs2022 --parallel
ctest --test-dir build/vs2022 -C Release --output-on-failure
```

Build only the test executables, or run one CTest suite:

```powershell
cmake --build --preset release --target unit-tests memory-tests shutdown-tests loopback-tests tcp-tests udp-tests --parallel
ctest --preset release -R '^unit$'
ctest --preset release -R '^shutdown$'
ctest --preset release -R '^tcp$'
ctest --preset release -R '^udp$'
```

The C++ executables use an internal check counter rather than a test framework with individually selectable cases. `unit`, `memory`, `shutdown`, `loopback`, `tcp` and `udp` are the C++ CTest test names; `wintun-imports` checks both applications' PE import tables without executing them, and `app-version` uses Windows PowerShell to check both VERSIONINFO resources without loading or running the applications. `app-build-metadata` checks PDB existence, filename-only CodeView references and MSVC DLL runtime imports. None creates a Wintun adapter or modifies routes. `unit`, `memory` and `shutdown` send no network traffic; `loopback` uses only connected loopback TCP sockets and local `localhost` resolution, never remote targets or external DNS. The resolver tests use injected native calls, not real DNS. `tcp` checks ACK-driven idle accounting in the production bridge with a memory-only adapter, numeric loopback SOCKS5 CONNECT proxy and test-only bridge clock across all proxy/target IPv4/IPv6 combinations; it includes no half-close or PCB ownership tests. `udp` exercises the production bridge with a memory-only adapter, a loopback-only SOCKS5 UDP ASSOCIATE relay and injected DNS; it does not run TCP data-plane tests or contact remote targets. `memory` accounts for C++ allocations, exercises burst-to-small-live-state reclamation and injects allocation failures, including after native FormatMessage allocation. There is no separate formatter/linter target; project C++ targets compile with `/W4 /permissive- /utf-8`. Check patch whitespace with `git diff --check`.

## Running and live verification

Both applications require administrator privileges and an architecture-matched, ownership-safe `wintun.dll` **beside the executable**. Apply `patches/wintun-ownership.patch` to the pinned Wintun source and build only the API using `tools/build_owned_wintun.ps1`; see `docs/WINTUN_OWNERSHIP.md`. For an explicitly requested signed driver/API rebuild, use `tools/build_signed_wintun.ps1`: keep version 0.14.2, `/INTEGRITYCHECK` on the SYS, the original DLL interface, and regenerate/sign the catalogue before embedding the exact signed SYS/INF/CAT package. Never install/load a rebuilt driver or change certificate stores/signing policy as part of building or offline verification. The application uses only standard Wintun exports and has no custom capability import or runtime DLL check. Unpatched DLLs remain ABI-compatible but retain unsafe global cleanup; deploy the patched DLL to preserve foreign devices. Never restore upstream legacy/orphan device sweeps, global disable/re-enable or forced INF uninstall. Before create/open uses an adapter, stage the embedded driver if installed versions are older, update devices matching the exact Wintun hardware ID in place via DiInstallDevice, including disabled devices, and verify the selected adapter's version. If PnP enables a previously disabled device, restore only that device's disabled state with DICS_DISABLE even after a partial update failure; report restoration errors. Never disable an originally enabled foreign adapter to unload the shared driver. Numeric version takes priority over date; reuse equal/newer versions without downgrading. Preserve foreign device identities/settings and disabled state; DLL handle closure removes only the exact device owned by a create handle. The application may explicitly replace only an idle same-alias Wintun under its instance mutex as described below. PnP may interrupt sessions during an update; propagate installation/enumeration errors and ERROR_SUCCESS_REBOOT_REQUIRED rather than silently using an old driver or rebooting Windows. Wintun is a direct DLL import, resolved by the Windows loader before application startup (including `--help` and `--version`), with no runtime symbol lookup or delay loading. A missing/incompatible DLL or missing export is a Windows loader failure, not application exit code 1. CMake generates the MSVC import library from `api/wintun.def` without requiring the DLL to build; if a root DLL exists at configure time, the build copies it beside applications and test executables. Tests that link adapter code also need the DLL at startup but still create no adapters. The DLL and `build/` are Git-ignored.

`wintun-socks.exe` is the console application. `wintun-socksw.exe` is the Windows-subsystem application built from the same `main.cpp` with `WINTUN_SILENT`; it must not allocate a console or emit stdout/stderr, file logs, Wintun logs or lwIP diagnostics, including on errors and `--help`. Exit codes are 0 for normal/graceful completion or successful self-test, 1 for application/setup errors, and 2 for failed live self-tests.

Inspect CLI help or create a short-lived adapter (replace the sample proxy with the intended SOCKS5 server):

```powershell
.\build\vs2026\Release\wintun-socks.exe --help
.\build\vs2026\Release\wintun-socks.exe 127.0.0.1:1080 --run-seconds 10
```

Live verification is separate from CTest and must run elevated. These commands create real adapters and routes; run them **serially**, never concurrently with each other or another instance using the same proxy/adapter alias:

```powershell
.\tests\adapter_settings.ps1
python -I -W error::SyntaxWarning .\tests\lifecycle.py
python -I -W error::SyntaxWarning .\tests\routing.py
```

`adapter_settings.ps1` independently checks adapter configuration and other interfaces' settings. `lifecycle.py` checks both applications in Release/Debug, real IPv4/IPv6 SOCKS traffic, named events, graceful shutdown and NetworkList cleanup using isolated registry fixtures. `routing.py` tests automatic source selection, preferred defaults, existing host routes, mixed IPv4/IPv6 bypasses and rollback after readiness failure. Its override fixture temporarily lowers an original IPv4 interface metric and default RouteMetric, restoring both and AutomaticMetric afterward; the application itself only changes necessary default RouteMetrics. **The routing suite temporarily changes system-wide default routing.** Python is test tooling only, not an application dependency. Artifacts are written under `build/`.

For automatic replacement of leftover same-alias Wintun devices, run `python -I -W error::SyntaxWarning tests/adapter_reuse.py` elevated and serially. It covers both EXEs in Release/Debug, enabled/disabled IPv4/dual-stack leftovers, stale IP/host-route removal, loopback TCP/UDP, busy native sessions, duplicate mutex owners, offline validation and preservation of unrelated enabled/disabled fixtures. Use `--configs`, `--apps` and `--cases` to narrow it. It makes no remote connections, preferred-default changes, DLL/API rebuilds or signing changes; artifacts stay under `build/adapter-reuse-*`.

The Python suites accept `--configs`, `--apps`, `--proxy-v4` and `--proxy-v6`. Their default proxies are documented in docs/BUILDING.md and may not be available on another machine. Run a single routing scenario with:

```powershell
python -I .\tests\routing.py --configs Release --apps wintun-socks --cases default-v4
```

For local regression/performance checks, use the self-contained loopback SOCKS5 fixture instead of the historical LAN proxy defaults. It reflects only documentation-address traffic, never contacts remote targets, and checks real IPv4/IPv6 TCP/UDP, half-close, ICMP delivery and cleanup. `--proxy-transport ipv4|ipv6|hostname` selects numeric IPv4 (default), numeric IPv6, or localhost system resolution for the proxy; this is independent of the tunneled destination families:

```powershell
python -I -W error::SyntaxWarning .\tests\local_proxy.py --config Release
```

```powershell
python -I -W error::SyntaxWarning .\tests\local_proxy.py --config Debug --auth
```

For separate CPU measurements of ordinary and fragmented UDP, add `--udp-matrix --udp-payload-sizes 64 --udp-rounds 256` and repeat in fresh processes for sizes 512, 1400 and 3016. Each size is measured independently for IPv4 and IPv6 with case-specific warmup outside the timer; the default mixed-family 3016-byte regression workload remains unchanged. Extended combined runs exposed a Wintun 0.14.1 receive-ring missed-wakeup race, confirmed by a nonempty published ring with Alertable=1 and release of the original reply after unrelated traffic. It is an upstream DLL/driver defect, not a resolved application bug; never hide it with retries/keepalives or access opaque session fields in production. See `docs/UDP_DIAGNOSIS.md`. The fixture verifies both interface MTUs before classifying fragmentation and records executable/fixture/Wintun hashes, CPU model and Windows build. Old-host measurements are obsolete after the hardware change.

`--cpu-profile` records just the UDP interval with the bundled sampled-only `tests/udp_cpu.wprp` (no context-switch stack collection). It uses a unique WPR instance and stops only that instance; a failed start never stops someone else's recording. PDB generation during trace merge is skipped. Use an optimized build with matching PDBs for function attribution; retain ETL locally. `--diagnostics` saves relay counters and, only after a timeout, checks whether unrelated traffic releases the original missing reply; the test still fails. Disable profiling and diagnostics for comparative timing. `run.json`/console output and cleanup checks are retained on exceptional exits as well as success. Run `python -I tests/local_proxy_tests.py` to check the fixture helpers without adapters or network traffic.

`--flows`, `--bytes`, `--udp-rounds`, `--udp-payload-sizes` and `--seconds` choose the **test workload**, not application quotas. `--executable` selects a preserved baseline binary. Run serially and elevated like the other live suites. Results and process-only CPU/private-memory samples are written under `build/local-proxy-*`. See `docs/PERFORMANCE.md` for methodology and measured limitations.

The built-in `--self-test` sends source-bound HTTP and DNS over TCP/UDP through the selected proxy; adding `--ipv6` tests both families. It is not equivalent to testing automatic source selection, which is covered by `routing.py`.

## Architecture and invariants

### Data plane

Windows routes packets into Wintun. `Bridge` validates packets and feeds its private, single-threaded lwIP raw-API stack, then services nonblocking Winsock connections in the main event loop. IPv6 fragments are admitted only after their first fragment proves a TCP/UDP extension chain; out-of-order tails wait in a dynamically allocated, expiring queue with no count/byte quota. Actual IP reassembly remains in lwIP. TCP flows use SOCKS5 CONNECT with half-close/backpressure handling. Each UDP 5-tuple owns a UDP ASSOCIATE TCP control session and a separate UDP socket. SOCKS transport and UDP relays independently support IPv4 and IPv6; tunneled IPv6 destinations use ATYP=4. Failed SOCKS operations never fall back to direct target connections. Detected UDP association/control/relay failures send a rate-limited IPv4 ICMP or ICMPv6 Port Unreachable to the local sender, quoting the last accepted datagram; idle expiry, congestion drops and shutdown do not. SOCKS5 UDP cannot report individual remote delivery failures. Oversized local datagrams are dropped before flow creation/lookup and never retire a healthy association or emit Port Unreachable. The connected relay socket filters outer senders; inner reply endpoints may differ from the original target, but must remain representable unicast addresses of the local family. ATYP=3 numeric reply addresses are decoded without DNS; names use cancellable asynchronous SOCK_DGRAM resolution limited to the local family and a 15-second deadline. Pending replies own their payloads; DNS failure drops only the affected reply.

The bridge sleeps on a single IOCP for socket readiness, Wintun input and stop notifications. Proxy names (without `--default-route`) and SOCKS UDP relay hostnames use cancellable overlapped `GetAddrInfoExW` with standard system namespaces and AF_UNSPEC, bounded by the handshake deadline; the existing 250 ms maintenance pass consumes completed results on the event-loop thread. Retired queries retain their native storage through cancellation, and bridge teardown joins outstanding queries before Winsock cleanup. Only ready flows and changed registrations enter the hot path; an ordinary maintenance pass handles idle deadlines and allocation retries. Do not assume removing the post-progress drain pass or batching Wintun publication improves CPU: both were measured on the new host and rejected because some UDP cases worsened. Commit each allocated Wintun packet immediately and exactly once. Thread-pool waits post only event notifications; they never call lwIP or access flow data. Socket handles/completion keys remain owned until `SOCK_NOTIFY_EVENT_REMOVE` is dequeued, preventing stale keys and handle reuse. Normal TCP upstream data stays in owned receive pbufs until Winsock accepts it; acknowledge it with `tcp_recved` only afterward. UDP readiness must survive fairness batches until `recv` returns `WSAEWOULDBLOCK`; persistent edge registrations must be installed before the first send and remain enabled until retirement. UDP flow lookup and IPv6 fragment admission use dynamic hash tables, with deadline-gated fragment expiration.

The bridge has no count/byte quotas on TCP/UDP flows, queues or IPv6 fragment metadata. lwIP uses heap allocation, no listen-backlog cap or out-of-order TCP queue quotas, and quota-free IP reassembly; protocol windows, format/API integer bounds, packet sizes, idle/fragment timeouts, event-loop work batches and ICMP rate limiting still apply. Resource exhaustion may cause allocation/socket failures, packet loss or process termination.

`proxy_support` contains Windows networking, protocol/SOCKS helpers and lifecycle support. `proxy_core` adds the bridge and live self-tests and links lwIP. `cmake/lwip.cmake` generates adaptations of six pinned upstream files into the build tree: transparent destinations/wildcard listeners, quota-free IPv4/IPv6 reassembly with size_t aggregate counters, variable-IHL IPv4 fragment options and correct IPv6 extension-chain restart after reassembly. Do not edit the submodule to implement those changes; configure intentionally fails if the exact upstream replacements no longer match. The private lwIP default netif does not itself change Windows default routing.

### Configuration and profiles

`options.cpp` provides shared CLI/UTF-8 INI parsing for both EXEs. Load only an explicitly requested `--config FILE`, once at startup; there is no auto-discovery, file watcher or reload timer. Precedence is built-ins, global keys/`[defaults]`, selected case-sensitive section via `--profile NAME`, then CLI independent of flag order. Scalars replace, including false/zero/empty credentials; the first route/bypass key in a higher layer replaces the inherited list, and subsequent entries append uniquely. Negative CLI booleans and explicit list-clear flags undo inherited settings. Validate unknown keys, individual values and duplicates in every section, then cross-field dependencies only on the effective merged settings. Never store a literal password; only the selected `password-env` is read after CLI overrides. Profile names do not change adapter/mutex/event identity.

`--check-config` validates effective options/credentials without DNS, proxy contact, Winsock/Shutdown construction, instance claim, adapter creation, event resets or route changes. `--list-profiles` validates file syntax/individual values, needs no effective proxy or password, and emits only section names in the console build; both actions stay silent in `wintun-socksw`. Their existing UAC manifest/direct DLL requirements remain. CTest injects file contents for parser tests. Elevated `python -I tests/configuration.py` checks both EXEs' file I/O and action/error behavior offline; `tests/local_proxy.py --via-profile` exercises a generated profile in the normal serial/elevated loopback data-plane fixture. See `docs/CONFIGURATION.md` for the exact format, options and limitations.

### Setup and routing

`main.cpp` resolves the proxy and captures its outbound interface, explicit source and route **before** creating Wintun. Proxy syntax accepts DNS names, IPv4:port and [IPv6%numeric-scope]:port, with optional socks5://. With `--default-route`, the selected IP is pinned for the run; without it, every new TCP/UDP control connection performs a fresh system lookup (normal OS caching), trying results in system order on connect failure while remaining bound to the currently selected external interface. All modes require an existing route only to the proxy, not to arbitrary diagnostic targets: a LAN-only host may have no default until Wintun supplies it. Low-priority mode verifies preservation of diagnostic routes only when they existed before setup. `Adapter` owns the Wintun logger callback, adapter/session and profile tracking. It chooses random RFC1918 and optional RFC4193 ULA addresses from pools that do not overlap active interface prefixes, but configures host-only IPv4 /32 and IPv6 /128 addresses; the /24 and /64 selection pools must not become connected routes. Binding changes can restart the adapter, so IP configuration is applied again afterward. Only this adapter is changed: requested IP bindings stay enabled, while NetBIOS, DNS registration, LLMNR and mDNS are disabled.

Without new flags, addresses use `SkipAsSource=true` and on-link defaults rank below all active external defaults; ordinary low-priority instances are peers, not defaults to outbid. Clients must explicitly bind the Wintun source IP; interface selection alone is insufficient. `--no-skip-as-source` permits automatic source selection for both enabled families without changing route priority. `--default-route` implies `SkipAsSource=false` and uses real /0 defaults with interface metric 1 and route metric 0. Conflicting active defaults of enabled families (effective metric <= 1) have only their RouteMetric temporarily raised to make the effective metric 2; original interface metrics and automatic-metric settings never change. More-specific existing routes still win; IPv6 defaults are installed only with `--ipv6`.

`--bypass-addresses IP,...` requires `--default-route`. Resolve the original interface, source and next hop for each numeric IPv4/IPv6 host before creating Wintun; fail before setup if any requested host has no route. Install /32 and /128 exceptions, plus the automatic /32 or /128 proxy exception, before changing defaults. Existing matching host routes are neither modified nor adopted. Bypass hosts are excluded from random address-selection pools. A broader explicit `--route` may coexist with a bypass; an identical explicit /32 is a conflict. IPv6 bypasses do not require `--ipv6`.

SOCKS TCP/UDP sockets are additionally bound to the selected external interface and source, including separate relay addresses. `RouteChanges` reserves journal storage before native mutations and undoes changes in reverse order: remove preferred defaults, restore changed old metrics, then remove owned bypasses. Restore only still-applied metric edits, using current native rows to preserve lifetimes/other fields; never recreate externally removed routes or overwrite externally changed metrics/owners. Never remove a route that this instance did not create. Invariant snapshots normalize only journaled, still-applied metric edits. Injected route APIs test this without modifying system routes.

### Event-driven network recovery

`NetworkChanges` subscribes to IPv4/IPv6 interface, unicast-address and route changes with `NotifyIpInterfaceChange`, `NotifyUnicastIpAddressChange` and `NotifyRouteChange2`. Native callbacks only signal an owned event; a joined thread-pool wait wakes the existing IOCP. Only its dedicated completion invokes `Routes::refresh` on the main thread. Never add network polling, retry/debounce timers, periodic route probes or a network-monitor thread. One initial event closes the setup/subscription race; own Wintun notifications are ignored. Ordinary lwIP/flow-maintenance deadlines must not call network recovery.

Recovery keeps the adapter, its addresses and control events stable. External route selection excludes Wintun and still-owned host pins, normalizes only still-applied default metric overrides, honors longest prefixes/effective metrics, and preserves the current proxy path on equal-cost ties. The startup proxy IP remains the recovery anchor; preferred-default mode does not refresh its DNS. Add replacement host paths before removing obsolete owned ones. New conflicting defaults use journaled RouteMetric edits; low-priority mode may only raise its own InterfaceMetric. Startup/recovery metric calculations and low-priority verification exclude ordinary peer tunnels (virtual `Wintun SOCKS5 Tunnel` descriptions, including numeric ` #` suffixes, with manual metrics >= 5000) so concurrent instances cannot trigger an endless mutual increase. This is read-only priority classification, never ownership; other VPNs and preferred-default instances still count. Missing proxy or requested bypass paths suspend new SOCKS connections until another native event. Changed interface/source/next-hop/LUID retires existing flows; never replay queued UDP or reconnect an established TCP byte stream. Unchanged paths retain flows. Cleanup uses ownership journals, not equality with a stale startup routing snapshot. Separate journals remove owned tunnel routes, then restore default metrics, then remove owned host exceptions.

### Shutdown and ownership

RAII destruction order is significant: bridge flows close first, routes are removed next, then the Wintun session/adapter and provably owned NetworkList records are cleaned up. `Shutdown` outlives all of them. A hidden top-level window handles WM_CLOSE and Windows logoff/shutdown; console builds also handle Ctrl events. Windows shutdown applies a shared four-second cleanup budget; normal named-event stops use ordinary cleanup limits.

`Shutdown::claim_adapter` acquires `Global\WintunSocks.Instance.<lowercase-adapter-alias>` before DNS, stale-profile cleanup or adapter creation and holds mutex ownership through all cleanup. Reject a duplicate based on a zero-time mutex wait, not `ERROR_ALREADY_EXISTS`: an unowned or abandoned mutex is reusable even if observers retain handles. A free mutex permits automatically replacing an idle same-name Wintun before DNS/routing snapshots; do not refuse startup solely because an interface exists. Verify the exact interface GUID and Wintun hardware ID, reserve a driver session to preserve active clients outside the mutex protocol, and remove only the selected device. A disabled selected Wintun can be removed without enabling it. Recreate under the same alias using the normal temporary-adapter lifecycle; old GUID/index/IPs/settings need not survive. Other devices remain untouched. Keep the original wintun.dll API/export signatures unchanged; WintunOpenAdapter is an existing standard import, never a new DLL export. Only after acquiring the mutex may this instance create/open and reset `Global\WintunSocks.Stop.<adapter-alias>` and `Global\WintunSocks.Completed.<adapter-alias>`. External processes may pre-create manual-reset, initially unsignaled events and wait before launch, or retain handles across restarts; do not relax their DACLs. Stop signals after the startup reset cancel setup and normal operation; OpenEvent alone does not stop anything. Explicitly SetEvent on Completed only after routes and bridge initialization succeed, never on failed/canceled startup; event existence is not readiness. Completed reports readiness, not self-test success, process exit or cleanup completion; reset it at the end of normal cleanup while still owning the mutex. After a crash it may remain signaled until the next claim, so observers must also track the process. Registered wait callbacks must finish before their context and handles are destroyed, and the mutex is released last.

NetworkList cleanup is ownership-sensitive, not a broad name-based registry sweep. Runtime cleanup removes only newly created profiles/signatures with confirmed ownership; stale cleanup additionally requires exact adapter-derived identity, corroborating unmanaged signatures, a disconnected NLM network and absent associated adapters. Preserve ambiguous, active, shared and domain-managed records. See docs/INTEGRATION.md for controller and cleanup details and docs/TEST_REPORT.md for verified scenarios and historical behavior changes.
