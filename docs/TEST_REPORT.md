# Test report

Checks were performed locally on Windows 11 x64 on 2026-12-07–2026-12-12.

By default, this version requires an **explicit source IP bind**: the Wintun
IPv4 address and optional IPv6 address have `SkipAsSource=true`.
`--no-skip-as-source` permits automatic source IP selection. `--default-route`
also changes default-route priority while preserving the original path to the
proxy, and likewise sets `SkipAsSource=false`. The sections "Mandatory IP binding
(2026-12-08)" and "Interface-only binding" describe configuration history; the
new modes are documented separately. The current version assigns addresses with
host prefixes `/32` and `/128`. The old `/24` and `/64` prefixes in the records
below belong to historical runs.

## Restart-safe instance-mutex permissions (2026-12-12)

New application-created instance mutexes now share the protected DACL policy
of named control events: full access only for SYSTEM, built-in Administrators
and the object owner, independently of the creator's default DACL. The handle
still requests only `SYNCHRONIZE | MUTEX_MODIFY_STATE`; the zero-time ownership
check, duplicate rejection and abandoned-mutex recovery are unchanged. Unnamed
internal events still use the default DACL. Existing mutex/event permissions
are never rewritten, including restrictive mutexes retained from older builds;
such objects must already grant the required access or have all handles closed
before the updated application recreates them.

The new shutdown regression temporarily sets only the test process's default
DACL to SYSTEM full access and Administrators read-only. Against the original
mutex implementation it failed because the resulting mutex lacked full
administrator access. It checks all three intended grants and absence of other
identity grants, reopening the mutex, duplicate rejection, cross-process
restart with a retained handle after normal cleanup and abandonment, unchanged
DACLs on reuse, preservation of a private observer-created mutex and deletion
after the last handle closes. Existing event-security regressions use the same
DACL inspection helper.

Both applications and all test targets rebuilt without compiler/linker warnings
or errors in Release and Debug. Each configuration passed **10/10 CTest suites**
(26.06 s and 27.15 s), including the new shutdown regression; `git diff --check`
was clean. Logs: `build/mutex-dacl-20261212-160709-0f61a8b6/`.
Verification used the current elevated administrator token; no new SYSTEM-account
process was launched. No Wintun adapter was created, no routes were changed and
no live tunnel suite was run.

## SYSTEM-to-administrator event control (2026-12-11)

New application-created `Stop` and `Completed` events use an explicit protected
DACL granting full access only to SYSTEM, built-in Administrators and the object
owner. Their rights no longer depend on the launching account's default DACL.
Unnamed internal events and the instance mutex are unchanged. Pre-created or
retained events keep their original DACLs; no existing object permissions are
rewritten.

The new shutdown regression temporarily supplies this test process with a
restrictive default DACL (SYSTEM full access, Administrators read-only). It
failed against the original code because Administrators lacked event-modification
rights, then passed with the explicit DACL. It also verifies owner access,
absence of grants to other identities, unchanged observer-created DACLs,
readiness, stop delivery and retained-handle cleanup semantics.

Both applications and all test targets rebuilt in Release and Debug without
compiler/linker warnings or errors. Each configuration passed **10/10 CTest
suites**, followed by ten consecutive successful `shutdown` repetitions.

A focused cross-account check launched `shutdown-tests --wait-stop <unique-alias>`
as actual SYSTEM through a temporary scheduled task in each configuration.
Elevated administrator PowerShell confirmed the Stop object's SYSTEM owner,
waited for `Completed` with synchronization-only access, opened `Stop` with
modification-only access and signaled it. Both SYSTEM controllers exited with
code `0` and reset retained readiness; temporary tasks were removed. This uses
the production shutdown controller but creates no Wintun adapter, changes no
routes and sends no network traffic. No live tunnel suite was run.

## Wintun dynamic MSVC CRT (2026-12-11)

The external API project now explicitly uses the dynamic MSVC CRT: `/MD`
(`MultiThreadedDLL`) in Release and `/MDd` (`MultiThreadedDebugDLL`) in Debug.
MSBuild evaluation confirmed these settings for all nine API C sources in both
configurations. Only the x64 **Release DLL** was rebuilt for this request; all
nine sources were recompiled with `/MD`, with zero compiler/linker warnings or
errors. The Debug application directory also receives this same Release DLL,
not a DLL requiring the nonredistributable debug CRT.

PE inspection confirms direct imports of `VCRUNTIME140.dll` and the UCRT
runtime/string/stdio/convert API-set DLLs, with no debug CRT dependency. The DLL
therefore requires a matching x64 Visual C++ Redistributable. All **14 export
names and ordinals** match the previous signed DLL. Version **0.14.2.0**, the
60-second interface wait and ownership-safe driver-update code are unchanged.

The new DLL was SHA-256 signed with the requested certificate and DigiCert RFC3161
timestamp; Authenticode and SignTool `/pa` verification passed. The existing signed
SYS/INF/CAT package was not rebuilt or re-signed: its hashes are unchanged and
its embedded resources match byte-for-byte. Driver `FORCE_INTEGRITY`, catalogue
membership and SYS/CAT signatures were reverified. The existing local certificate
chain still fails `/kp`; no trust-store or signing-policy change was made.

The reproducible ownership patch matches all seven modified API files exactly
from the pinned upstream revision, including the DLL-only CRT override. The
source-output, build-output, application-root and Release/Debug DLL copies have
identical SHA-256:
`F79242ADBC31A019F5925448CDF7021DFA0BC6DE5B474E8AA935FDCE251A214D`.
Reports and previous-DLL backups:
`build/wintun-owned/verification-dynamic-crt-j71m11_p/`.

With the newly signed DLL copied beside the existing application/test binaries,
Release and Debug each passed **10/10 CTest suites** (24.95 s and 25.84 s),
including `wintun-policy`, PE import/metadata checks and the loopback regressions.
Application/test executables were not rebuilt for this DLL-only change.
No driver was installed or loaded, and no live adapter/route test was run.

## TCP window scaling without a smaller window cap (2026-12-11)

The private lwIP stack now negotiates RFC 7323 Window Scale. Its receive window
uses the protocol's full representable range: `TCP_RCV_SCALE=14` and
`TCP_WND=65535<<14` (1,073,725,440 bytes). There is no 1 MiB application cap.
The SYN/SYN-ACK window remains unscaled; clients without the option retain a
maximum 65,535-byte window. Downstream `TCP_SND_BUF` stays at 65,535 bytes, and
Windows TCP sockets to the SOCKS proxy negotiate their own independent windows.
No receive buffer of the advertised size is preallocated; substantial memory
growth and allocation failure under backpressure remain possible.

The production-bridge `tcp` regressions now parse SYN-ACK options and window
fields. Across all proxy/target IPv4/IPv6 combinations, they check scaling and
legacy fallback, post-handshake window quantization/accounting, a 2 MiB upload
with an out-of-order gap, complete retention until SOCKS CONNECT readiness,
byte-exact delivery without truncation/duplication, receive-window reopening
only after accepted Winsock sends, and a 90,000-byte downstream response.
Existing ACK-driven idle tests remain. The new negotiation test failed against
the original unscaled configuration before enabling the feature.

Both applications and all test targets rebuilt without compiler warnings/errors.
The full Release and Debug runs passed **10/10 CTest suites each** with the
protocol-maximum window. After increasing the reordered upload to 2 MiB, the
final `tcp` suite was rebuilt and passed again in both configurations.
`git diff --check` passed. The lwIP submodule and Wintun DLL/driver are unchanged.

These tests use a memory-only adapter and loopback SOCKS fixture, with no real
Wintun adapters, route changes, DNS or remote targets. They exercise large-window
negotiation and transfers larger than 64 KiB, not a 1 GiB allocation stress test.
No live Wintun workload, CPU profiling or comparative throughput measurement was
performed for this change; it does not establish a fix for upload CPU spikes.

## Event-driven idle without periodic sweeps (2026-12-11)

Removed the blanket 250 ms bridge wake/all-flow sweep and once-per-second
NetworkList COM enumeration. An empty bridge now returns `INFINITE` for its IOCP
wait. DNS completions and NetworkList registry changes wake the loop through
joined thread-pool event waits. Ordered one-shot registration deadlines handle
handshake/idle expiry; only actual lwIP allocation failures schedule retries.
Activity reschedules existing deadline-tree nodes without allocating replacements.
The generated lwIP timer adaptation leaves TCP timers active for active/TIME_WAIT
PCBs, arms reassembly only for incomplete datagrams, and omits the unused ND timer.
The pinned upstream submodule and Wintun DLL/driver are unchanged.

Final Release and Debug builds passed **10/10 CTest suites each** (21.56 s and
21.63 s). New regressions cover indefinite empty/outage waits, per-owner deadlines,
activity rescheduling/cancellation/retirement/socket replacement, DNS and profile
completion wakes, UDP idle expiry without ICMP, and demand-driven fragment timers.
Allocation accounting also checks timer-node reclamation and allocation-free
rescheduling. All **11** offline local-fixture helper tests passed.

Two focused elevated `tests/local_proxy.py` runs completed serially, with four
flows per protocol, 64 KiB TCP per family and two UDP rounds:

- Numeric IPv4 loopback proxy, three 8-second idle intervals:
  `build/local-proxy-20261211-111001-event-idle/`.
- Final rebuilt binary with `localhost` proxy transport (per-connection system
  resolution), three 5-second idle intervals:
  `build/local-proxy-20261211-111913-event-idle-final/`.

For both runs, process CPU counters reported **0.0 seconds incremental CPU** in
empty, loaded and post-warmup idle intervals. These are short, counter-resolution-
limited observations, not proof of zero execution under every workload or Windows
notification pattern. No CPU sampling trace or comparative throughput benchmark
was collected. TCP protocol timers remain legitimate with open PCB state.

Both runs passed real IPv4/IPv6 TCP/UDP reflection, half-close, queued UDP bursts,
ICMP delivery on association failure, graceful exit and silent stdout/stderr.
Temporary adapters and named events were removed; NetworkList keys/values matched
the initial snapshots, with unrelated entries unchanged. No preferred-default
routing or remote targets were used. Final silent Release executable SHA-256:
`3ca71d0fb93728525aa5c317edf3d96cb121686132b1936b7cf782479dc287d3`.

## Startup without synthetic postcondition gates (2026-12-11)

Removed the fatal before/after default-route snapshot comparison, diagnostic
IPv4/IPv6 route preservation tests, global proxy/bypass-path equality assertions
and post-setup priority readbacks. Their unused helpers are removed rather than
left as dormant startup checks. Native network notifications already reconcile
changes; ordinary DHCP/VPN/adapter changes must not discard a created Wintun.
A stale/disappeared metric-override candidate is skipped without modifying or
adopting it; an existing Wintun default remains unmanaged instead of aborting.
High external metric baselines clamp to the supported range rather than fail.

NetBIOS, bindings and DNS/name-service hardening are attempted independently and
are best-effort. Failures are warnings, not adapter teardown. Removed binding/DNS
readback passes, the WMI discovery/verification retry loops and the timed INetCfg
lock retry loop; the optional write lock is tried once without waiting. Missing
NetworkList snapshot access disables ownership tracking rather than startup.
Required native IP/session/route/bridge failures and stop requests still
propagate; no errors are converted into false readiness. The DLL/API is unchanged.

The pre-cleanup implementation passed Release/Debug CTest and the serial live
matrix. The separate adapter-settings script then failed because it searched for
an old diagnostic log message, not because startup or the settings failed.
That log-text assertion is removed.

The synthetic adapter-reuse matrix, forced-failure helper executables and their
production injection APIs were subsequently removed at the user's request.
Historical test counts below describe earlier revisions, not the current source.
The final cleanup rebuilt both applications in Release and Debug successfully;
no test suite or live matrix was rerun.

## Wintun interface readiness wait (2026-12-11)

The external Wintun API's `WaitForInterface` now waits up to **60,000 ms** instead
of 15,000 ms for its device-interface query event. This changes the maximum wait,
not the time spent waiting when the interface becomes ready earlier. The
ownership patch includes the same change and reproduces the external API source
exactly from the pinned upstream revision. Other waits and timeouts are unchanged.

The x64 SYS/CAT/DLL were rebuilt and signed with the requested certificate and
timestamp, retaining version **0.14.2** and SYS `/INTEGRITYCHECK`. Offline checks
confirmed `FORCE_INTEGRITY`, valid `/pa` signatures, catalogue membership,
byte-identical embedded SYS/INF/CAT and all **14 original export names/ordinals**.
The local certificate chain still fails `/kp`; no signing-policy or trust-store
change was made. Reports: `build/wintun-owned/verification-interface-wait-60s/`.
Clean Release and Debug application/test rebuilds passed **10/10 CTest suites**
each (17.66 s and 18.82 s), including **603 Wintun policy checks** per
configuration; all eleven offline fixture-helper tests also passed. The root,
source-output, build-output and Release/Debug DLL copies have identical hashes.
The signed DLL SHA-256 is
`54C4BD2D75D03FEEF34FE91BDFDA18C4E88A41EB084A99C5D31D3DACCC593ED4`.
No rebuilt driver was installed or loaded and no live adapter/route tests were run.

## Create-first adapter setup (2026-12-11)

This supersedes the GUID/hardware-ID/session preflight in the historical idle
replacement section. Startup now calls `WintunCreateAdapter` directly; on failure
it removes the same-name Wintun using the existing PnP name property and calls
`WintunCreateAdapter` again. There is no application-side device-removal timeout,
GUID lookup, hardware-ID check or session reservation. A missing old device is
not an error, and a reported removal failure does not block the second create.
The per-alias mutex continues to serialize running wintun-socks instances.
The DLL's normal name-collision handling is unchanged. The DLL binary/API is
not modified by this application change.

Release and Debug builds passed **10/10 CTest suites** each (17.34 s and
18.51 s); each unit executable passed **24,125 checks**. The injected cases
verify immediate success without removal, create/remove/create ordering,
retrying even after a removal error, and reporting the final native failure.
All eleven offline local-proxy helper tests passed. A focused elevated ordinary
launch run passed **16 checks**, including real name-based removal/recreation
of enabled, disabled and busy devices while unrelated fixtures retained their
settings (`build/adapter-reuse-20261211-032837-5d294b11/`). The fixture waits for asynchronous PnP teardown only in its cleanup assertions,
not in production; its unrelated-device fixtures have DHCP/APIPA disabled before
state snapshots. The fixture releases its own live SW-device create handles
before asserting permanent removal: Windows can re-enumerate a device while
such a creator handle is still held. No LocalSystem test is part of verification
of this final change.

The final full ordinary-launch live matrix passed **395 checks** across both
EXEs in Release/Debug, including enabled/disabled IPv4/dual-stack name collisions,
real loopback TCP/UDP, forced create/remove/create on enabled/disabled/busy
fixtures, offline validation, cross-EXE duplicates, silent output and cleanup.
Unrelated enabled/disabled fixtures retained their settings. Artifacts:
`build/adapter-reuse-20261211-034414-9b6666e6/`.

## Startup NetworkList cleanup with an existing alias (2026-12-11)

Stale NetworkList cleanup already preceded the profile-tracking snapshot and
adapter creation, but a same-name existing interface caused the entire cleanup
to return early. Those alias-wide early returns are removed: startup checks each
matching profile's actual NLM connections, removing eligible orphaned profiles
and their unmanaged signatures even if another same-name interface still exists.
Active/shared profiles and ambiguous/managed/foreign records remain protected.
The per-alias mutex still precedes cleanup. Exit-time ownership cleanup is
unchanged, and no startup timer, polling loop or DLL/API change is introduced.

The new loopback-only `networklist` live case reproduced the defect with the old
Release console executable: the adapter reached readiness but the eligible exact-
name fixture profile was still present (`build/networklist-before-fix.log`). The
fixture gracefully stopped the process and removed its isolated registry records.

Release and Debug rebuilt without compiler warnings/errors and each passed
**10/10 CTest suites** (22.65 s and 18.53 s). All **11** offline fixture-helper
tests passed. The root and Release/Debug DLL SHA-256 values remain identical to
`54C4BD2D75D03FEEF34FE91BDFDA18C4E88A41EB084A99C5D31D3DACCC593ED4`.

The serial ordinary-launch `--cases networklist duplicate busy` matrix passed
**373 checks** across both EXEs in Release/Debug. All twelve startup cases
(absent/enabled/disabled old adapter × four binaries) removed exact-name and
numeric-suffix fixture profiles/signatures before the running app was stopped.
Protected fixture records and every other pre-existing key/value remained
unchanged; the complete snapshot matched after fixture cleanup. Cross-EXE
duplicates could not delete either stale or active-instance records. Native-
client collisions retained their existing device settings and passed loopback
TCP/UDP reflection; silent builds emitted no output. All fixture adapters were
removed. No LocalSystem launch was performed. Artifacts:
`build/adapter-reuse-20261211-042457-50f98d0f/`.

## Idle same-name Wintun replacement (2026-12-11, superseded)

This replaces the historical existing-interface refusal. After acquiring the
instance mutex, startup can remove an idle same-alias Wintun and create a clean
temporary adapter. The old GUID, interface index, addresses and routes are not
preserved. Initial reclamation happens before DNS and outbound-path snapshots.
The application rechecks the alias immediately before adapter construction as
well, so a name acquired during DNS/path discovery is not blindly passed to
Wintun's create-and-rename behavior. The exact
interface GUID and complete Wintun hardware-ID list select the device; a busy
driver session and unrelated enabled/disabled devices are preserved. A disabled
selected device is removed without being enabled. PnP removal is quiet, and
native failures/reboot requirements remain errors. The DLL binary, original
Wintun exports and calling conventions are unchanged; the new application
import is the existing standard `WintunOpenAdapter`.

Release and Debug builds passed all ten configured CTest suites in each
configuration, including the optional offline `wintun-policy` test. Each unit
executable passed 24,102 checks, including exact/malformed hardware-ID cases;
all 11 local fixture-helper tests passed. Elevated offline configuration actions
also passed for both EXEs in Release/Debug and preserved the complete NetworkList
snapshot (`build/configuration-20261211-022147-bab4d0cc/`). `wintun-imports` verified both EXEs'
standard direct imports and the unchanged complete DLL export set.

The serial loopback-only `tests/adapter_reuse.py` fixture passed **349 checks**
across both EXEs in Release/Debug (artifacts:
`build/adapter-reuse-20261211-021250-c48e1381/`). Coverage includes
IPv4/dual-stack enabled and disabled leftovers, stale address/host
route removal, real TCP/UDP reflection, normal replacement cleanup, an active
native Wintun session without the application mutex, cross-EXE duplicates under
the mutex, and offline `--check-config` preservation. Two unrelated Wintun
fixtures, one enabled and one disabled, retain their identities/settings. PnP
fixture teardown is awaited explicitly, and fixture DHCP is disabled before
address snapshots so Windows APIPA assignment cannot masquerade as an
application mutation. No application data-plane retries were introduced.
After the final alias recheck was added, both configurations were rebuilt and
again passed all ten CTest suites; a second serial live pass of idle replacement
and cross-EXE duplicate scenarios passed **183 checks** across both EXEs and
configurations (`build/adapter-reuse-20261211-022131-3916a4dd/`). All fixture
adapters were removed, no test application processes remained, and the root,
Release and Debug DLL copies had identical SHA-256 hashes.

No preferred-default/system-wide routing fixture, remote traffic, driver/API
rebuild, certificate-store or signing-policy change is part of these checks.

## UDP reply handling and extended reassembly (2026-12-10)

Five reproduced UDP problems are addressed together:

- The connected relay socket still filters the outer sender, but the remote
  source encoded inside a SOCKS5 UDP reply may have a different port/address
  from the initial target. The bridge preserves that actual source in its IP/UDP
  reply and checksum, rejects incompatible address families/non-unicast sources,
  and enforces the local IP wire-size limit.
- A local UDP payload above the conservative SOCKS wire limit (65,497 bytes for
  IPv4 destinations, 65,485 for IPv6) is dropped before association lookup/creation.
  It neither retires a ready/pending association nor clears queued traffic,
  changes the last accepted ICMP quote, or emits a misleading Port Unreachable.
  The console application logs each such drop with source/destination endpoints,
  the UDP payload size and the applicable SOCKS limit. The console-free build
  suppresses this diagnostic through the existing logging switch.
- UDP ATYP=3 headers are parsed, including numeric IPv4/IPv6 strings without DNS.
  Real names use cancellable overlapped SOCK_DGRAM resolution in the local
  family's address space with a 15-second deadline. Pending replies own their
  payloads, completion is consumed on the event-loop thread, and DNS failure
  drops only the affected reply. No blocking resolver or direct-target fallback
  was added.
- Generated IPv4 reassembly now retains the first fragment's IP options and
  tracks each fragment's IHL independently. The rebuilt total length/checksum
  and transport offset use the first header, even when another fragment
  completes the datagram. The IPv4 length bound includes that header.
- Generated IPv6 input restarts extension parsing at the rebuilt chain head
  after reassembly. A valid Hop-by-Hop before Fragment is retained; Hop-by-Hop
  following Fragment or another extension is still rejected. The historical
  limitation recorded in "Host prefixes and IPv6 fragments" is fixed here.

The permanent CTest `udp` target compiles the production bridge with a memory-only
adapter and a loopback SOCKS5 UDP ASSOCIATE relay. It uses injected DNS, sends no
remote traffic, creates no Windows adapter, changes no route and runs no TCP
admission/connection/data-plane tests. Its UDP cases include:

- changed remote source ports/addresses, a different outer relay, opposite-family
  replies, a 40-reply readiness burst and a 48-packet queued burst;
- oversize rejection during a pending handshake and an established association,
  initial oversize rejection, the largest accepted datagram, and preservation of
  the last accepted ICMP quote on a later real association failure;
- console diagnostics for oversized IPv4/IPv6 datagrams, exact message contents,
  silent-mode suppression, unchanged drop counters and continued UDP exchange;
- ATYP=3 parsing, truncation/NUL/empty-domain rejection, delayed completion while
  the shared receive buffer is reused, failed/cancelled resolution and draining
  40 completed domain replies across fairness batches;
- empty datagrams and malformed relay headers without association retirement;
- IPv4 options up to the 60-byte maximum header, copied options on later
  fragments, different first/tail IHLs and both fragment arrival orders;
- IPv6 Hop-by-Hop before Fragment, Destination Options after Fragment, both
  arrival orders, atomic fragments and rejection of misplaced/repeated
  Hop-by-Hop. Reassembled UDP payloads/checksums and ICMP quotes are checked.

The first UDP regression run failed on the negative IPv6 Hop-by-Hop case:
restarting the rebuilt chain alone could make a Hop-by-Hop originally following
Fragment appear to be the first option. The final adaptation explicitly rejects
that transition before reassembly; the negative case remains in the suite.

Both application variants and all C++ test executables built in Release and
Debug without compiler warnings. The final selected CTest runs passed **4/4 in
each configuration**: `udp`, `app-build-metadata`, `app-version` and
`wintun-imports`. After adding console drop diagnostics and their suppression
checks, the final runs took Release 7.91 s and Debug 8.72 s; the UDP suite itself
took 7.05 s and 7.77 s respectively. `git diff --check` passed. Suites containing TCP
checks were deliberately not executed; this is not a full CTest run.

No lwIP submodule, Wintun DLL/driver, certificate store, system adapter or route
was modified. New fragments fed to the bridge are at most 1500 bytes. Live Wintun
verification and comparative performance measurements are not part of this fix.

## Concurrent low-priority instances and idle CPU (2026-12-10)

The supplied console-free process dump showed an interface metric of
**61,963,000** with a default RouteMetric of **13,000**. The main thread had
accumulated 21.890 s of kernel CPU and 0.640 s of user CPU in about 71 s.
The application was repeatedly recalculating low-priority routing: each instance
included the other instance's tunnel/default in its external maximum, raised its
own InterfaceMetric, and woke the other instance through native IP Helper
notifications. There was no SOCKS traffic needed to sustain this loop.

The preserved original Release `wintun-socksw.exe` reproduced the issue with
`127.0.0.0:1234` and `127.0.0.0:12345`. In a 6.001 s idle measurement the two
processes consumed 1.969 s and 2.219 s of CPU (**32.8% and 37.0% of one logical
CPU**). Interface metrics grew from approximately 8.4 million to 25.6 million
during that interval. Both processes exited normally; the fixture verified
adapter/event/NetworkList cleanup and unchanged original routing/interface
metrics. Baseline artifacts: `build/multi-instance-20261210-081305-ba8ea456/`.

Startup and event-driven recovery now share the external-priority calculation.
Ordinary application tunnels are priority peers, excluded from that calculation
and from low-priority verification. Classification uses the virtual interface
type, application tunnel description and manual metric policy, not the proxy
endpoint or adapter alias, and confers no cleanup/mutation ownership. Other
VPNs and preferred-default instances still count. No polling, debounce, sleep or
network-retry mechanism was added to the application.

Injected offline tests cover repeated notifications among three IPv4/dual-stack
peers (including one with the inflated dump metric), external VPN/default changes,
no external defaults, ambiguous descriptions, preferred/automatic policies, LUID
exclusion and native snapshot failure cleanup. The elevated
`tests/multi_instance.py` fixture measures real idle processes without proxy
connections and checks that stopping one leaves the other alive, followed by
normal ownership-sensitive cleanup.

The corrected binaries passed all eight live pairs: console/console-free,
Release/Debug, and IPv4/IPv4+IPv6. Each six-second sample used only
**0.031–0.078 s of CPU per process (0.52–1.30% of one logical CPU)**; every enabled
interface/default metric remained **6000** throughout. The suites passed **112
IPv4 checks and 120 dual-stack checks**, including independent Stop delivery,
silent-build output suppression, adapter/event/NetworkList removal, and unchanged
original routes/interface metrics after each pair. Artifacts:
`build/multi-instance-20261210-081410-6c809211/` (IPv4) and
`build/multi-instance-20261210-081538-69456a29/` (dual-stack).

Both configurations rebuilt without compiler warnings; all **8/8 CTest suites**
passed in each final run (Release 5.06 s, Debug 6.12 s). `git diff --check` passed.
These live measurements verify idle coexistence and cleanup, not proxy-server
health, throughput, preferred-default takeover or a new network-failover matrix.
No driver rebuild, signing/trust-store change or third-party device mutation was
part of this fix.

## Older Wintun driver updates without device deletion (2026-12-11)

The previous policy of reusing even an older installed driver is superseded:
create/open now stage the embedded 0.14.2 package when only older versions exist
and update devices with the exact Wintun hardware ID in place using
`DiInstallDevice`, including disabled devices. Version takes priority over INF date and automatic signature
rank; equal/newer versions are not downgraded. The selected adapter is checked
again before use, including a new device initially bound to an older package.
Foreign device removal, global disable/re-enable, forced INF uninstall and
legacy/orphan sweeps remain absent. Disabled devices also receive the new driver;
a targeted DICS_DISABLE restores their disabled state if PnP enables them, even
on a partial update failure. Enabled foreign devices are never disabled as an
unload workaround. Restoration failures are returned to the caller.

The injected source-level regression suite passed **603 checks in both Release
and Debug**, covering an old driver with a later INF date, already-staged current
packages with old device bindings, multiple/current/newer versions, mixed and
disabled devices, restoration of disabled state after success/partial failure,
restoration errors, exact MULTI_SZ hardware IDs, unrelated devices, errors and
reboot requirements. PnP failures do not fall back to deletion or using an old
driver; `NeedReboot`, `DI_NEEDREBOOT` and `DI_NEEDRESTART` return error 3010.
These are mocked PnP checks, not a live upgrade/restart test.

The driver was rebuilt with `/INTEGRITYCHECK`, retaining **0.14.2**; the signed
SYS has PE `FORCE_INTEGRITY`. SYS, regenerated CAT and DLL were signed and
timestamped with the requested certificate. Authenticode `/pa` verification,
SYS/INF catalogue membership and byte-for-byte embedded SYS/INF/CAT checks
passed. The separate `/kp` check still fails for the local certificate chain;
no trust-store/signing-policy change was made. The installed SDK catalog tools
failed with `0x8007000B` (x64 managed tool with an x86 Wintrust dependency);
using the previously prepared matching x64 tool directory succeeded without
modifying installed SDK or Windows files.

All **10/10 CTest suites passed** in each complete configuration run (Release
18.03 s, Debug 17.85 s); the eleven offline local-proxy fixture-helper tests also
passed. All **14 exported names and ordinals** match the previous DLL exactly;
the public header/export definition and the applications' imports remain
unchanged. The root, build-output, source-output and Release/Debug application
DLL copies have the same SHA-256:
`F836E54B7C0268440D0C6995D5B64176636C80A70C31D1C170A560DF4EA6BEF0`.

Artifacts and offline verification reports:
`build/wintun-owned/verification-driver-update/`. No driver was installed or
loaded, no adapter was created and no system route was changed. Real foreign
VPN-device preservation and an actual in-use driver upgrade/reboot were not
tested on this machine.

## Foreign Wintun device preservation and signed 0.14.2 build (2026-12-10)

The Wintun API fix removes automatic legacy/orphan device sweeps and automatic
shared-driver replacement/disable/re-enable behavior. Close removes only the
instance owned by a created adapter descriptor, not a descriptor opened on an
existing adapter. No adapter-alias/NetworkList logic was changed for this fix.

The DLL public header and export definition remain unchanged. Comparing the
original DLL with the patched binary confirmed all **14 exported names and
ordinals** are identical. Both applications use their original standard Wintun
imports; no additional capability/check API is required. Upstream DLLs remain
ABI-compatible but do not contain the safety fix.

The x64 SYS was rebuilt with `/INTEGRITYCHECK`; its PE `FORCE_INTEGRITY` bit is
set. SYS and DLL retain version **0.14.2** (numeric `0.14.2.0`). Both were signed
using the explicitly requested Localhost Kernel Mode Driver Certificate with
SHA-256 and a DigiCert RFC 3161 timestamp. The catalogue was regenerated after
SYS signing, signed, and checked against SYS/INF. The SYS/INF/CAT resources
extracted from the signed DLL match that signed package byte-for-byte.
Authenticode `/pa` checks passed. The separate `/kp` kernel-policy check did
**not** pass for this local
certificate chain; no signing-policy or trust-store changes were made to work
around it. A valid local Authenticode signature is not Microsoft production
kernel-signing approval.

Both applications and all test targets built in Release and Debug. All **8/8
CTest suites passed** per configuration (Release 5.28 s, Debug 5.96 s), including
`wintun-policy`, which compiles the actual patched upstream C sources with
injected native calls. Its **33 checks** passed in each configuration without
loading a Wintun DLL or changing real devices/drivers. PE metadata checks passed
for the standard imports and complete original DLL export set. The signed DLL
copies at the repository root and beside Release/Debug applications have
identical hashes. `git diff --check` passed in both source trees.

Artifacts and build/signature logs: `build/wintun-owned/`. API comparison:
`build/wintun-owned/abi-verification.json`. The source patch and reproduction
steps are in [Wintun ownership safety](WINTUN_OWNERSHIP.md).

No rebuilt driver was installed or loaded; no live adapter/route tests were run.
Preservation of real third-party VPN devices was not tested on the live machine.

## Configuration files and named profiles (2026-12-09)

Both applications and all test targets built in Release/Debug with `/W4
/permissive-` and no compiler warnings. All seven CTest suites passed in each
configuration (final runs: Release 4.45 s, Debug 5.30 s). The eleven offline
`tests/local_proxy_tests.py` helper tests passed. `git diff --check` was clean.

New injected options tests cover legacy CLI defaults, explicit UTF-8 INI loading,
BOM/CRLF/Unicode names, optional global/default sections, case-sensitive profile
selection, default/profile/CLI precedence independent of argument order, false
and zero overrides, source-policy implications, list replacement/clearing/order,
deduplication, partial profiles and final cross-field dependencies. They also
cover credential inheritance/clearing, selected environment lookup, unknown and
malformed keys in unused sections, duplicate settings/sections, malformed UTF-8,
UTF-16/NUL/control rejection, file/line/key diagnostics without literal-password
output, and action-like option values that must not bypass checking.

The elevated **offline** `tests/configuration.py` suite passed for both EXEs in
Release and Debug. It checked actual file I/O through Unicode/spaced paths,
UTF-8 BOM/CRLF, effective-option checking, profile listing, credential environment
references, CLI overrides, missing files/profiles/passwords, merged conflicts,
malformed/UTF-16/NUL files and directory inputs. It verified no implicit file
discovery, help/version without file loading, preserved signal state of
pre-created Stop/Completed events, unchanged NetworkList keys/values and empty
stdout/stderr for every silent-build action/error. These actions return before
DNS, instance claim, lifecycle initialization or adapter/route changes. Artifacts:
`build/configuration-20261209-200743-4725d964/`.

Three elevated loopback-only regressions ran **serially**:

- Release `wintun-socksw`, numeric IPv4 proxy, no authentication, launched with a
  generated INI file and named profile: eight flows per protocol, 1 MiB TCP per
  destination family, four UDP rounds, 0.25-second idle phases.
- Debug `wintun-socks`, `localhost` proxy and SOCKS authentication, same named
  profile launch and workload.
- Release `wintun-socks`, numeric IPv6 proxy and SOCKS authentication, legacy
  CLI-only launch: eight flows per protocol, 256 KiB TCP per family, four UDP
  rounds and 0.25-second idle phases.

All passed IPv4/IPv6 TCP bulk/half-close, UDP payload/order/queued bursts, ICMP
control-failure delivery, graceful exit `0`, temporary adapter/event removal and
exact NetworkList cleanup. The silent run emitted no stdout/stderr; no test
application process remained. The profile fixture intentionally overrides an
unusable common proxy and short timeout, exercising actual selected settings
rather than merely passing unused `--config` arguments. Artifacts:

- `build/local-proxy-20261209-200747-profiles-release/`
- `build/local-proxy-20261209-200753-profiles-debug/`
- `build/local-proxy-20261209-200811-profiles-legacy-cli/`

No remote proxy/destination, physical network switch or system-wide preferred
routing fixture was used for this update. These compact live checks establish
configuration/data-plane/cleanup regression safety, not performance results or
resolution of the upstream Wintun receive-ring issue. Configuration is read only
at explicit startup: no automatic discovery, reload or polling timer was added.
Profile names do not change the existing adapter/control-object identity scheme.

## Event-driven network recovery (2026-12-09)

Release and Debug builds completed with `/W4 /permissive-`; all seven CTest
suites passed in each configuration. `python -I -W error::SyntaxWarning
tests/local_proxy_tests.py` passed all nine fixture-helper tests.

New deterministic checks cover native IPv4/IPv6 subscription settings, initial
refresh, interface/address/route notifications, burst coalescing, ignoring own
Wintun notifications, callback/consume races, partial-subscription cleanup and
real read-only IP Helper subscription/cancellation. A delayed event wakes a
blocking IOCP directly and can be rearmed. No test creates adapters or changes
routes inside CTest.

Injected route tests cover replacement-before-removal, unchanged-path stability,
pre-existing and externally modified host preservation, partial addition/removal
failures, retained ownership for later native-event recovery, and stale-key
replacement. Candidate tests cover IPv4/IPv6 external longest-prefix/metric
selection, normalization of still-applied overrides, exclusion of Wintun and
owned host pins, no-route suspension, new interface/source selection, equal-cost
current-path preference, and source/interface/LUID/gateway changes. Recovery is
called only after its dedicated IOCP completion, never from the ordinary 250 ms
lwIP/flow-maintenance pass; no network poll/retry/debounce timer was added.

Two elevated loopback-only live regressions ran serially, each with eight flows
per protocol, 1 MiB TCP per family, four UDP rounds and 0.25-second idle phases:

- Release `wintun-socksw`, numeric IPv4 proxy, no authentication.
- Debug `wintun-socks`, `localhost` proxy, username/password authentication.

Both passed IPv4/IPv6 TCP bulk and half-close, UDP payload/order/bursts, ICMP
control-failure delivery, graceful exit `0`, adapter/event removal and exact
NetworkList cleanup. The silent Release build emitted no stdout/stderr. Artifacts
are under `build/local-proxy-20261209-192918-net-recovery-release/` and
`build/local-proxy-20261209-192924-net-recovery-debug/`.

**Not live-verified:** physical Wi-Fi/Ethernet switching, real DHCP source
replacement, sleep/resume and prolonged offline/reconnect operation. Those
physical interfaces were not disabled, and no system-wide default-routing
fixture was run. The live checks establish data-plane/cleanup regression safety,
not end-to-end physical-network recovery; path changes are covered by injected
unit tests. The selected startup proxy IP remains the recovery anchor.

## Reusable notification events and instance ownership (2026-12-08)

This replaces the event-conflict rules recorded in the historical "Named stop
event" and "Completed readiness event" sections. `Shutdown::claim_adapter`
acquires a separate global mutex for the ASCII-case-normalized interface alias
before DNS, profile cleanup or adapter creation. Ownership, not object existence,
excludes duplicates and remains held until network cleanup, registered callbacks,
notification-window teardown and event-handle release finish. Existing unowned
and abandoned mutexes are reusable. The existing-interface refusal recorded
here was later replaced by automatic idle-adapter reclamation (see the
2026-12-11 entry).

Observers may pre-create manual-reset, unsignaled `Stop` / `Completed` events and
retain their handles between runs. After acquiring the mutex, the application
opens or creates both events and resets existing signals. A fresh `Stop` is not
reset again, preserving commands sent immediately after its creation. Explicit
`SetEvent` publishes `Completed` only after full readiness. Normal cleanup resets
readiness before releasing the mutex; after abnormal termination, the next
claim clears it. Event existence/signaling alone does not establish process
liveness. Default DACLs are unchanged, and foreign kernel object types still fail.

Both applications and all test targets rebuilt without warnings in Release and
Debug. All five CTest suites passed in each configuration (10/10 total). The
shutdown suite also passed ten consecutive repetitions per configuration.
Shutdown regressions cover pre-start waiters, multiple/late observers, wait-only access,
canceled initialization, stale signals, normal restart with retained handles,
rejected duplicate processes before/after readiness and during cleanup,
case-only aliases, independent interfaces, retained unowned mutexes, and a child
process that deliberately exits without releasing ownership or readiness.
Six offline Python helper tests and syntax checks for both edited live suites
also passed; `git diff --check` was clean.

The elevated lifecycle/routing suites were updated but were **not rerun** for
this change: no real adapters or system routes were modified during verification.
Routing rollback scenarios now use an invalid explicit proxy-containing route
that is rejected after default/bypass setup, rather than rejecting a valid
observer-created `Completed` event.

## Proxy hostnames and IPv6 transport (2026-12-08)

Proxy authorities now accept DNS names, IPv4 addresses and bracketed IPv6
literals, including numeric IPv6 scope IDs. Preferred-default mode resolves the
proxy once before Wintun setup and pins the selected endpoint; ordinary mode
performs a fresh standard system lookup for every TCP/UDP control connection,
with normal Windows caching and address ordering. SOCKS and UDP relay transport
support IPv4 and IPv6 independently of the tunneled destination family.

Release and Debug builds each passed all five CTest suites, followed by three
consecutive successful repetitions per configuration. New regressions
cover authority parsing, Unicode host preservation, IPv6 `/128` proxy bypasses,
native scope conversion, IPv4/IPv6 relay and wildcard replies, deferred socket
creation, callback-preserving socket replacement and removal ownership. Injected
resolver checks verify exactly one startup lookup for pinned TCP/UDP connections,
a lookup per ordinary connection, changing address families, failure/cancellation,
and trying the next system result after a refused connection. These checks make
no external DNS requests and never modify routes; connected cases use loopback.
Six offline Python fixture-helper tests also pass.

Serial elevated checks with `tests/local_proxy.py` passed using Release silent
with a numeric IPv4 proxy, Debug silent with a numeric IPv6 proxy and SOCKS
authentication, Release silent with `localhost` system resolution, and Release
console with a numeric IPv6 proxy. Each run
used eight TCP and eight UDP flows, 262,144 TCP bytes per tunneled family and four
UDP rounds, plus the fixture's half-close, burst/order and ICMP-failure checks.
All used documentation-address reflection through a local-only SOCKS fixture;
no remote destination was contacted. Exit status was zero, silent output was
empty, temporary adapters and named events were removed, and NetworkList
keys/values matched the pre-run snapshots. Artifacts are retained under
`build/local-proxy-20261208-215329-proxy-ipv4/`,
`build/local-proxy-20261208-215339-proxy-ipv6-auth/` and
`build/local-proxy-20261208-215344-proxy-hostname/` and
`build/local-proxy-20261208-215453-proxy-ipv6-console/`.

Live preferred-default/system-wide route changes and real DNS rotation on an
external domain were **not** exercised for this update. Pinning and rotation are
covered with injected resolver results; native bypass construction is covered
without modifying OS routes. These small live regressions are not performance
measurements and do not resolve the upstream Wintun receive-ring issue.

## Default overrides and explicit bypass hosts (2026-12-08)

`--default-route` now temporarily raises only conflicting active old default
RouteMetrics (effective metric 0 or 1) to give them effective metric 2. Original
interface metrics and automatic-metric policies are not changed by the app.
`--bypass-addresses` preserves separately captured original IPv4/IPv6 host paths
with /32 and /128 exceptions, installed before default overrides.

Only routes actually modified by this instance are restored, not the global
routing-table snapshot. A reverse-order journal removes Wintun defaults, restores
still-applied old metric edits, then removes owned host exceptions. Existing host
routes, unrelated defaults and externally changed route metrics/owners are not
adopted or overwritten. Externally removed routes are not recreated.

Release and Debug CTest each passed all five suites (`wintun-imports`, `unit`,
`memory`, `shutdown`, `loopback`). New injected-IP-Helper regressions cover
IPv4/IPv6 gateways and IPv6 scope, exact host prefixes, existing-route ownership,
reverse-order cleanup, startup failure in either family, native cleanup failure,
external changes and restoration of only the modified default when an unrelated
default changes independently. Allocation-failure checks verify journal growth
before native mutations, rollback of earlier changes and continued restoration
when cleanup error formatting runs out of memory.

CLI-only verification passed 44 help/error checks across both applications and
configurations, including no output from `wintun-socksw`. The routing suite's
argument parser and Python syntax checks passed, along with six offline routing
snapshot-helper checks and the five local proxy fixture helper tests. These checks created no Wintun adapters and changed no
system routes; only the existing `loopback` CTest uses local socket traffic.

New live `bypass`, `bypass-failed-publication`, `override` and
`override-failed-publication` scenarios are present in `tests/routing.py`, but
**have not been run for this change**. They require elevation and temporarily
change system-wide routing. The low-metric test fixture additionally changes and
restores an original IPv4 interface's metric and AutomaticMetric policy to force
a real conflict; that is fixture behavior, not application behavior. Real adapter
bypass selection and native default-metric restoration remain unverified by this
update. Forced termination, a process crash and power loss cannot guarantee RAII
cleanup and were not tested.

## Current-hardware UDP investigation (2026-12-08)

The hardware changed after the performance measurements in the next section.
Those old CPU/memory figures, including the 3–13× UDP ratio, are obsolete for
this machine. New profiles and serial comparisons were run on the replacement
host with Windows 11 build 26300. See [UDP_DIAGNOSIS.md](UDP_DIAGNOSIS.md) for current
results, identities and retained failures.

Application changes intended to reduce wakeups were evaluated, then rejected:
publication batching increased fragmented IPv4 CPU, and removing the post-progress
drain pass did not give a balanced CPU improvement. The original IOCP data plane
was restored; no new C++ performance change from this investigation is retained.
No timer, quota, packet-copy queue or lwIP change was introduced. Both variants
built without warnings and passed ten Release/Debug repetitions of `unit` and
`shutdown` (23,106 checks). Five fixture helper tests also pass without network
traffic or adapter creation.

The UDP timeout was traced to Wintun 0.14.1, not UDP socket readiness: during a
64-byte IPv6 stall all relay/application datagram counts matched, the client
socket was empty, and the published driver-receive ring stayed nonempty
(`Head=3909992`, `Tail=3910108`, `Alertable=1`) until unrelated traffic released
the original response. This matches upstream commit
[`ec0a6b98456fe1ba52567bb2add4bbf5f64315a1`](https://git.zx2c4.com/wintun/commit/?id=ec0a6b98456fe1ba52567bb2add4bbf5f64315a1).
Temporary read-only ring probes were removed from the source tree. The supplied
signed DLL/driver was not modified, so **timeouts are diagnosed, not eliminated**;
reliable combined workloads still require a trusted signed dependency with the
upstream fix. The fixture saves failure output/counters and checks cleanup even
on exceptional exits instead of hiding unsuccessful runs.

## Historical CPU/memory optimization (previous hardware)

The current Windows 11 bridge uses native socket-state IOCP notifications,
ready/changed-registration queues, owned receive pbufs for TCP upstream and
hash lookup for UDP/IPv6 fragment admission. This optimization does not modify
the lwIP submodule, its port/options or generated adaptations, and does not
introduce flow/queue/memory quotas.

Release and Debug builds and both CTest suites passed, including 20 consecutive
Release repetitions and 10 Debug repetitions; `unit-tests` passed **23,106 checks**
in each configuration. Serial live checks used
only the loopback SOCKS5 fixture in `tests/local_proxy.py`, never the historical
LAN proxy defaults: both applications/configurations, IPv4/IPv6 TCP/UDP,
authentication, TCP backpressure/half-close, fragmented UDP and bursts across
receive batches, UDP-control failure ICMP delivery, graceful stop, adapter and
named-event removal, and exact NetworkList snapshot restoration. Release silent
also passed 1,024 TCP + 1,024 UDP flows. Silent help/error paths and live runs
produced no stdout/stderr.

Three serial Release comparisons measured median TCP CPU 1.500 → 0.266 seconds
and warm private commit 24.25 → 12.97 MiB. Fragmented UDP CPU still regressed
0.797 → 0.906 seconds; idle CPU improvement and throughput improvement are not
claimed. See [PERFORMANCE.md](PERFORMANCE.md) for workloads, artifact identities,
ranges, remaining trade-offs and measurement limitations. A sampled CPU profiler
was unavailable and was not used; measurements use process time counters.

Additional isolated-size UDP measurements completed all 24 predetermined runs
(three per binary and payload size), timing 32,768 echoes per family/case. At
64/512/1400 bytes, median current process CPU was approximately **3–13 times
baseline**. The current binary retained lower private memory, but the desired
UDP CPU/memory balance is not met. A 3016-byte IPv4 case also regressed, while
longer isolated fragmented IPv6 improved; these are not interchangeable with
the earlier short mixed-family +14% result. All isolated runs passed payload,
silent-output and lifecycle/NetworkList cleanup checks. Raw sample ranges and
methodology are recorded in [PERFORMANCE.md](PERFORMANCE.md).

The separate-size testing also exposed a reliability gap beyond
those earlier passing workloads: combined 64/512/1400/3016-byte matrices failed
on the current binary in the 1400-byte IPv4 phase, both with 512 and 256 rounds
per family/size. Baseline completed both matrices. The shorter attempt failed
at round 110, client index 127. The cause was not established at that stage;
isolated-size measurements must not be presented as fixing or disproving the
timeout. The current-host ring diagnosis is recorded at the start of this report. See
[PERFORMANCE.md](PERFORMANCE.md) for the additional results and retained failures.
Application binaries were kept unchanged while adding and running the UDP
measurements; executable/fixture hashes identify each compared workload.

## Removal of resource quotas (2026-12-08)

The bridge no longer caps accepted TCP/UDP flows at 256, TCP queued data at
256 KiB or each UDP queue at 64 packets / 256 KiB. Queue byte-accounting used
only for those quotas was removed. TCP flow storage grows geometrically without
allocating its vector to exactly size+1 on each accept. Socket polling batches
only at the `ULONG` count boundary of the Windows API, avoiding silent truncation
of a larger dynamic socket list.

IPv6 admission has no datagram-count, packet-count or byte-count quotas and no
oldest-entry eviction. Valid extension chains are walked to their actual end,
not stopped after 16 headers. Lifetimes, address/transport validation and overlap
checks are unchanged. TCP listen-backlog and out-of-order queue quotas are
turned off. lwIP PCB/segment/pbuf allocations were already heap-backed; redundant
fixed-pool count overrides were removed. The send-queue setting is now the
16-bit representation maximum, not 512. The ordinary TCP window/send-buffer
semantics and lwIP integer overflow guards remain.

Two additional generated adaptations of pinned upstream `ip4_frag.c` and
`ip6_frag.c` make zero disable the aggregate reassembly pbuf quota and widen
the aggregate counters/updates to `size_t`, avoiding a new 16-bit wraparound
without introducing another resource quota. Heap allocation failure no longer
causes capacity-driven eviction of unrelated reassemblies. The submodule itself
remains pristine. The HTTP self-test's 128 KiB response cap was also removed.

Regression checks cover 600 retained IPv6 fragment identities, 600 pending tails
for one datagram, over 1 MiB of held fragment data, a 32-header extension chain,
600 simultaneous TCP PCBs and UDP PCBs, 5000 allocated TCP segments, and 320
simultaneous fragmented datagrams per family in the real private reassemblers.
Every retained reassembly completes, including the oldest ones.

Both applications built in Release and Debug without warnings. `ctest --preset
release` and `ctest --preset debug` passed `unit` and `shutdown` (4/4).
`unit-tests` passed **14107 checks** in each configuration; `git diff --check`
passed. No real adapters, routes or network traffic were created. Large live
SOCKS workloads and actual exhaustion of RAM, commit space, sockets or handles
were not tested. Such exhaustion may still cause allocation failures, packet
loss or process termination; OS/Wintun buffers, API/integer representation
boundaries, wire-format sizes, TCP backpressure, timeouts, per-iteration work
batches and the ICMP notification rate limit are not removed.

The sections below record earlier states and their test results; their former
resource-quota values do not describe the current configuration.

## UDP failure notifications (2026-12-08)

Detected UDP failures now inject an IPv4 ICMP Port Unreachable (Type 3 / Code 3)
or ICMPv6 Port Unreachable (Type 1 / Code 4) through Wintun to the local sender.
This includes SOCKS handshake/authentication/`UDP ASSOCIATE` failures and the
15-second handshake timeout, TCP control-channel errors/closure, UDP relay
socket errors, and local association/encapsulation failures. The error quotes
an owned copy of the last accepted datagram, including its IP options or IPv6
extension chain; it does not retain lwIP callback pointers. Asynchronous
failures produce at most one notification per association. A shared token
bucket allows a burst of 10 and refills one token every 100 ms.

The reply swaps the original IP addresses, has zeroed unused ICMP fields and
valid IPv4/ICMP or ICMPv6 pseudo-header checksums, and is capped at 576 / 1280
bytes respectively. Idle expiration, queue/flow-limit drops, invalid/unrelated
packets and ordinary shutdown do not synthesize port errors. SOCKS5 UDP does
not convey individual remote delivery errors, so silence or a remote closed
port cannot be diagnosed solely from missing replies.

The in-memory packet suite verifies both families, empty/odd/large UDP payloads,
IPv4 options and IPv6 extensions, quote-size bounds, reversed addresses,
checksums and rate-limit burst/refill behavior. It also constructs ICMP quotes
from real private-stack receive callbacks after IPv4 and IPv6 reassembly in
both fragment arrival orders, including Destination Options after Fragment.
No Windows adapter or network traffic is used by these checks.

Both applications built in Release and Debug without warnings. Both CTest
suites passed in both configurations (4/4); `unit-tests` passed **1303 checks**
in each configuration. `git diff --check` passed. Live SOCKS failure injection,
actual ICMP delivery through Wintun and the resulting Winsock application errors
have **not** been tested for this change; no real adapters or routes were created.

## Host prefixes and IPv6 fragments (2026-12-08)

The adapter is configured with IPv4 `/32` and IPv6 `/128` instead of connected
`/24` and `/64` subnets. Random RFC1918 `/24` and ULA `/64` ranges remain only
address-selection pools. The private IPv4 netif mask is aligned with `/32`, and
the old rejection of the pool's synthetic broadcast address has been removed.
`--help`, diagnostic output, `adapter_settings.ps1` and the readiness checks in
`lifecycle.py` have been updated.

The new `Ipv6PacketFilter` admits subsequent fragments after validating the
first fragment's header chain; fragments that arrive before it are held
temporarily. The key is source/destination/fragment identification, with checks
for the Fragment Header position and its Next Header. The queue is limited to
256 packets / 256 KiB, the table to 64 datagrams, and retention to 15 seconds.
Atomic fragments are isolated from the table. IP reassembly remains in the
unchanged lwIP stack.

`tests/packet_tests.cpp` is part of `unit`. Without creating a Windows adapter
or sending network traffic, it checks TCP/UDP admission, both fragment arrival
orders, address/ID isolation, inconsistent/truncated headers, ICMP rejection,
timeouts and both queue limits. Its integration tests pass IPv6 fragments
through the filter into the private stack and verify the received UDP payload
byte for byte: both with UDP directly after Fragment and with
`IPv6 -> Fragment -> Destination Options -> UDP`, in both arrival orders.

A separate in-memory comparison showed that Hop-by-Hop **before** the Fragment
Header is not delivered by the current stack configuration even with the old
filter and UDP directly after Fragment. This pre-existing limitation is outside
the fix; neither the lwIP submodule nor its adaptations were changed. The initial
expanded test of this combination failed. The current integration suite covers
the chain being fixed, without a preceding Hop-by-Hop header.

The final builds of both applications succeeded in Release and Debug without
warnings. `ctest --preset release` and `ctest --preset debug` passed `unit` and
`shutdown` in both configurations (4/4). The current `unit-tests` contains
**983 checks** and `shutdown-tests` contains **98**. `git diff --check` and syntax
checks of the PowerShell and Python scripts also passed.

No real adapters or system routes were created for this change. Windows `/32`
and `/128` settings, source selection, SOCKS traffic and cleanup have not yet
been verified with the updated live scripts.

## Environment

- Visual Studio 18 Enterprise / MSVC 19.51, `Visual Studio 18 2026` generator.
- Windows SDK 10.0.28000.0, target Windows 10.0.26300.
- CMake 4.4.2, C++20, x64, static MSVC runtime.
- lwIP 2.2.1, commit `77dcd25a72509eb83f72b033d219b1d40cd8eb95`.
- `wintun.dll` already present in the working directory.
- SOCKS5: `192.168.219.144:10826` (IPv4), `192.168.219.144:10812` (dual-stack),
  without authentication.

## Build and unit tests

Release and Debug were successfully built with Visual Studio/MSBuild through
CMake. `ctest --preset release` and `ctest --preset debug` passed.
At this earlier stage, CTest contained two executables: **283 checks** in
`unit-tests` and **98 checks** in `shutdown-tests`. Core checks covered CLI
proxy/CIDR parsing, interface-name generation, non-overlapping private subnet
selection, SOCKS5/RFC1929 wire formats, partial/invalid responses, UDP
encapsulation, size limits, RFC1071 and UDP checksums. Additional checks confirmed
that NetBIOS, binding and DNS configuration fail for a nonexistent interface
before any configuration changes. IPv6 checks covered addresses, ULA prefix
overlap including non-byte-aligned boundaries, ATYP=4 TCP/UDP, truncated headers,
IPv6 pseudo-header checksums against an independent `0xcd97` vector, size limits
and IPv6 TCP/UDP admission with extension/fragment headers.

An initial test found incorrect aggregate initialization of Windows `IN_ADDR`
when formatting IPv4 addresses. It was fixed by assigning `S_un.S_addr`.
The first live run found Windows `ERROR_INVALID_PARAMETER` from
`SetIpInterfaceEntry`: the sentinel `SitePrefixLength=255` returned for a new
interface cannot be passed back. This was fixed by setting it to `0`.
After these fixes, all subsequent checks described below passed on rerun.

## Live TCP/UDP tests

Run from the project root in an elevated process:

```powershell
.\build\vs2026\Release\wintun-socks.exe 192.168.219.144:10826 --self-test
```

The same test was also run separately using the Debug build with lwIP assertions.
Both returned exit code **0**. Final Release run:

```text
[PASS] Unbound route to 1.1.1.1 still uses original ifIndex=12
Adapter: 192_168_219_144_10826  IPv4=10.149.67.70/24  ifIndex=70
SOCKS5: 192.168.219.144:10826 via ifIndex=19 source=192.168.219.16
Low-priority default: route_metric=6000 interface_metric=6000 effective=12000; SkipAsSource=true. Ctrl+C to stop.
Self-test sockets: bind=10.149.67.70, IP_UNICAST_IF=70
TCP CONNECT 10.149.67.70:48736 -> 1.1.1.1:80
[PASS] TCP HTTP + half-close: HTTP/1.1 301 Moved Permanently, bytes=389
TCP CONNECT 10.149.67.70:48738 -> 1.1.1.1:53
[PASS] TCP DNS: example.com, bytes=61
UDP ASSOCIATE 10.149.67.70:53724 -> 1.1.1.1:53 relay=192.168.219.144:5596
[PASS] UDP DNS: 5/5 responses for example.com over one association
Packets: Wintun->stack=15 stack->Wintun=13 dropped=1
TCP: accepted=2 SOCKS_CONNECTED=2 bytes_up=122 bytes_down=452
UDP: associations=1 datagrams_up=5 datagrams_down=5
[PASS] Existing default routes unchanged; temporary adapter/routes removed.
[PASS] ALL LIVE TESTS
```

`301` is a normal response to an HTTP request to this server. The test checks
transport behavior, including half-close and EOF reception, rather than requiring
HTTP 200. The dropped counter includes packets the bridge did not accept/send;
the exact reason for each such packet was not traced in this run.

### Routing and cleanup

- Test sockets use both a source bind and `IP_UNICAST_IF`.
- The test **added no per-destination `/32` routes**; it used the low-priority
  Wintun default.
- Metrics were calculated from active interfaces. The highest active interface
  metric was `5000`, so Wintun received `6000` for both interface and route.
- The normal route to `1.1.1.1` stayed on the original VPN interface, `ifIndex=12`.
- SOCKS connections used the original physical interface, `ifIndex=19`.
- Snapshots of existing IPv4/IPv6 default routes matched before/during/after the run.
- After exit, an independent `Get-NetAdapter` check confirmed that
  `192_168_219_144_10826` was absent. The original route remained in the IPv4
  default table: `Ethernet`, ifIndex `19`, NextHop `192.168.219.144`,
  RouteMetric `256`, InterfaceMetric `1`.
- An invalid proxy port and `--route 0.0.0.0/0` were rejected with exit code `1`.

## Minimal Wintun configuration

The elevated PowerShell check `tests/adapter_settings.ps1` was added. It records
all adapters' original bindings and NetBIOS/DNS settings, plus keys under
`NetworkList\Profiles`, `Signatures\Unmanaged` and `Signatures\Managed`.
It runs the application for 30 seconds, independently verifies the created
interface and compares snapshots after exit.

The following temporary-adapter states were verified on Windows 11:

- only the `ms_tcpip` binding was enabled;
- `ms_tcpip6`, `ms_netbios`, `ms_netbt`, `ms_msclient`, `ms_server`, `ms_lldp`,
  `ms_lltdio`, `ms_rspndr`, `ms_ndisuio`, `ms_pppoe`, `ms_rdma_ndk`,
  `INSECURE_NPCAP` and `vmware_bridge` were disabled, as were all other bindings
  present;
- `TcpipNetbiosOptions=2`, with DNS registration disabled;
- `GetInterfaceDnsSettings` inside the executable confirmed disabled DNS
  registration, registration/use of the adapter name, LLMNR and mDNS;
- DHCP, forwarding, advertising, router discovery, WeakHostSend and
  WeakHostReceive were disabled. The sole IPv4 address had `/24` and
  `SkipAsSource=true` in this historical run.

The first run showed that WMI can return `TcpipNetbiosOptions=NULL` before
`WintunStartSession`. Configuration was moved until after session startup,
and lookup was restricted to the exact GUID, `InterfaceIndex` and
`IPEnabled=TRUE`.

PnP device removal is asynchronous: an immediate subsequent run sometimes sees
the previous interface, and the binding provider can briefly return Windows
error 1018, registry key marked for deletion. The verification script waits for
removal and retries reads for this specific transient error. The application
still refuses to take over an existing adapter.

NLA may create more than one profile while configuring a single interface.
A live run tracked two new GUIDs; after Wintun removal, both owned profiles and
one associated unmanaged signature were removed. Independent verification
confirmed that the key lists under `Profiles`, `Signatures\Unmanaged` and
`Signatures\Managed` matched exactly before and after the run. Other adapters'
bindings, NetBIOS and DNS registration also matched the original snapshot.
Pre-existing keys and managed entries are not removed; profiles associated with
another adapter are preserved. A COM/access/safety-check error produces a warning
and leaves any uncertain entry untouched.

The final Release and Debug self-tests after these changes returned **0**:
HTTP + half-close, DNS/TCP and **5/5 DNS/UDP** through `192.168.219.144:10826`,
with owned profile/signature removal and preservation of original default routes.
Builds completed without compiler warnings.

A post-configuration error was also triggered deliberately with
`--route 192.168.219.144/32`. The application returned the expected exit code **1**
and `A route may not include the SOCKS proxy itself`; the created profile and
unmanaged signature were removed. An independent before/after comparison of
`Profiles` and both `Signatures` branches matched for this failed run as well.

## Optional IPv6 (`--ipv6`)

Release dual-stack verification command:

```powershell
.\build\vs2026\Release\wintun-socks.exe 192.168.219.144:10812 --ipv6 --self-test
```

The live run after fixing the x64 reassembly configuration returned **0**.
Clients used the Wintun ULA, `AF_INET6` and `IPV6_UNICAST_IF` with the index in
host byte order, rather than connecting directly to SOCKS. No per-destination
`/128` routes were created. The IPv6 target was `2606:4700:4700::1111`;
SOCKS CONNECT and UDP headers used `ATYP=4`, while transport to the proxy/UDP
relay used IPv4.

```text
Adapter IPv6: fdac:4287:7249:3a3c:47c:1b8f:bd2e:6d9d/64; SkipAsSource=true
[PASS] IPv6 TCP HTTP + half-close: HTTP/1.1 301 Moved Permanently, bytes=389
[PASS] IPv6 TCP DNS: example.com, bytes=61
[PASS] IPv6 UDP DNS: 5/5 responses for example.com over one association
IPv6 TCP: SOCKS_CONNECTED=2 bytes_up=122 bytes_down=452
IPv6 UDP: associations=1 datagrams_up=5 datagrams_down=5
[PASS] Removed owned NetworkList profile and 1 unmanaged signature(s)
[PASS] Existing default routes unchanged; temporary adapter/routes removed.
[PASS] ALL LIVE TESTS
```

IPv4 HTTP + half-close, DNS/TCP and 5/5 DNS/UDP also passed in the same run.
Normal IPv4 routing stayed on the original `ifIndex=12`, while SOCKS sockets
used physical `ifIndex=19`. Wintun received interface/route metrics of
`6000 + 6000 = 12000` for both IPv4 and IPv6. **There was no IPv6 default route**
before startup: configuration was verified without direct IPv6 connectivity on
the computer. Preservation of an existing native IPv6 default route's priority
was not tested end-to-end in this environment. The code compares all existing
active default routes in both families.

The first experiment triggered the assertion
`sizeof(struct ip6_reass_helper) <= IP6_FRAG_HLEN`: on x64, the lwIP structure
does not fit in the eight-byte header. The required `IPV6_FRAG_COPYHEADER=1` was
enabled; the submodule was unchanged. After the crash, only this test's phantom
PnP device and remaining profile with one unmanaged signature were removed.
The profile was exported to `build/` before deletion, its GUID was verified,
and all other NetworkList keys remained unchanged.

A subsequent **Debug** dual-stack self-test also returned **0**: IPv6 HTTP +
half-close, DNS/TCP and **5/5 DNS/UDP**, with separate IPv6 counters of
`2 CONNECT, 122/452 TCP bytes, 1 ASSOCIATE, 5/5 datagrams`.
In one earlier Debug run, the first IPv6 UDP request timed out with one datagram
sent and no response; a repeat without code changes passed. The cause of this
single UDP timeout was not isolated. The test does not hide loss with automatic
retries or report a failed run as successful. Two more sequential Release and
Debug runs then passed all IPv4/IPv6 tests with exit code **0**, including
**5/5 IPv6 UDP** in each, without retries.

An independent `tests/adapter_settings.ps1 -Proxy 192.168.219.144:10812 -IPv6`
check confirmed only `ms_tcpip` + `ms_tcpip6`, a Preferred ULA `/64`,
`SkipAsSource=true`, on-link `::/0`, and disabled forwarding, advertising,
router discovery and weak-host send/receive. After exit, existing adapter
settings and the lists under `Profiles`, `Signatures\\Unmanaged` and
`Signatures\\Managed` matched the original snapshot. The script also passed
in IPv4-only mode, with only `ms_tcpip` enabled. A repeated IPv4-only self-test
through `10826` confirmed HTTP/half-close, DNS/TCP and **5/5 DNS/UDP** after the
UDP code changes.

Invalid `--test-ipv6`, a link-local target, and `--test-ipv6` without `--ipv6`
were rejected before adapter creation with exit code **1**.

## Mandatory IP binding (2026-12-08)

A new requirement restored **`SkipAsSource=true`** for IPv4 and optional IPv6.
Selecting only `IP_UNICAST_IF` / `IPV6_UNICAST_IF` is insufficient: clients must
explicitly bind their sockets to the specific Wintun IPv4/ULA address.
Route metrics, strong-host send/receive, disabled name services and pinning of
SOCKS sockets to the original physical interface were unchanged.

The `bind_to_adapter(socket, index, source)` helper requires a nonzero index
and a specific source IP; `0.0.0.0` and `::` are rejected. It sets the interface
option and calls `bind()`, propagating errors to the caller without fallback.
The self-test checks the source IP and assigned port **before `connect()`**,
then rechecks that the source address is preserved after connection.

Release and Debug built successfully without compiler warnings. Both CTest
presets and **248 unit checks** passed. Of these, 36 covered mandatory source
binding for IPv4/IPv6 TCP/UDP: invalid index/socket, wildcard source, interface
byte order, a specific local address and nonzero port before `connect()`, and
propagation of a repeated `bind()` error without fallback. These unit tests
create no Wintun adapter and send no network requests.

Four live self-tests, Release/Debug × IPv4-only/dual-stack, passed with exit
code **0**. IPv4 used SOCKS `192.168.219.144:10826`; dual-stack used
`192.168.219.144:10812`. HTTP + half-close, DNS/TCP and **5/5 DNS/UDP** passed
for each enabled family. Test sockets really bound their source IP before
`connect()`; no per-destination `/32` or `/128` routes were added.

Independent `tests/adapter_settings.ps1` runs passed in IPv4-only and dual-stack
modes, confirming `SkipAsSource=true`, minimal bindings, disabled name services
and low-priority default routes. After exit, other adapters' binding/NetBIOS/DNS
settings and the NetworkList Profiles/Managed/Unmanaged key lists matched the
original snapshots. Normal IPv4 routing stayed on `ifIndex=12`, SOCKS on physical
`19`; test Wintun used `ifIndex=78` with metrics `6000+6000`.

An independent Python client that did not use the C++ binding helper/self-test
passed **10/10 checks** on one dual-stack adapter:

- Without `bind()`, IPv4 TCP and UDP returned **WSAEHOSTUNREACH (10065)**.
- Without `bind()`, IPv6 TCP did not complete its handshake within three seconds;
  the local source remained `::`. IPv6 UDP `connect()` completed locally with a
  link-local `fe80::...` source, but the DNS request received no reply. The bridge
  accepts only its own IPv4/ULA and does not proxy a packet with that link-local
  source. Successful UDP `connect()` alone therefore does not bypass the binding
  requirement.
- With a specific IP bind, HTTP + half-close, DNS/TCP and **5/5 DNS/UDP** passed
  for each family without repeating requests/datagrams.

The bridge log confirmed exactly four SOCKS CONNECTs and two UDP ASSOCIATEs,
with two CONNECTs and one ASSOCIATE per family: `248/904 TCP bytes` and
`10/10 UDP datagrams`. Separate IPv6 counters were `124/452 TCP bytes` and
`5/5 datagrams`. Normal routing was unchanged; owned NetworkList entries and
the adapter were removed.

The first independent scenario failed: it incorrectly required IPv6 `connect()`
to fail immediately, and a separate IPv6 UDP check received **4/5** responses
followed by a timeout. Expectations were refined to check the source IP and
actual data exchange. A repeat **without changes to the C++ application** passed
all 10 checks. The cause of the single UDP loss was not isolated; the original
failed run was not reported as successful.

## Interface-only binding (historical, 2026-12-07)

This mode was replaced by mandatory IP binding on 2026-12-08. The results below
are retained as verification history for the previous version.

### Cause of the original failure and the change

On the already-running IPv4 adapter `192_168_219_144_10812`, `ifIndex=70`,
the test client resolved the name using `ConvertInterfaceAliasToLuid` and
`ConvertInterfaceLuidToIndex`, set only `IP_UNICAST_IF` and confirmed the index
with `getsockopt`. It did not call `bind()`; before `connect()`, the socket was
unbound and `getsockname` returned `WSAEINVAL`. Both HTTP to `1.1.1.1:80` and
DNS/TCP to `1.1.1.1:53` returned **WSAEHOSTUNREACH (10065)** from `connect()`.
The sole Wintun IPv4 address had `SkipAsSource=true`; `Find-NetRoute` restricted
to this interface also could not select a source address. IPv6 was disabled on
that instance and was not tested.

At that stage, IPv4 and the optional IPv6 ULA were changed to
**`SkipAsSource=false`**. Selecting only `IP_UNICAST_IF` / `IPV6_UNICAST_IF`
allowed Windows to assign a source IP without knowing the adapter's random
address. Metrics, strong-host mode, disabled DNS registration and pinning of
SOCKS transport to the original physical interface were preserved.
`SkipAsSource` was no longer used to preserve normal routing; the low-priority
default route provided that behavior.

The self-test stopped calling source `bind()`. Before `connect()`, it checked
that no local IP/port had been assigned; afterward, it checked the automatically
selected Wintun address. The interface option was verified for both families.
**20 checks** were added for IPv4/IPv6 TCP/UDP sockets: correct byte order,
absence of a source bind, and rejection of a zero index/invalid socket.
Unit tests sent no network requests. Release and Debug passed **232 checks**,
both CTest presets succeeded, and builds completed without compiler warnings.

### Live checks after the change

Through SOCKS `192.168.219.144:10812`, Release self-tests in IPv4-only and
IPv4/IPv6 modes returned **0**. Debug IPv4-only also returned **0**.
HTTP + half-close, DNS/TCP and **5/5 DNS/UDP** used interface selection only,
without `bind()` or per-destination `/32`/`/128` routes. A Release IPv4 regression
run through `192.168.219.144:10826` also passed with exit code **0**.

A separate Python Winsock client, not using the C++ helper/self-test, found
the adapter **by name** and performed four TCP requests. In all four cases,
it confirmed before `connect()` that no source bind existed and that the
selected interface index was `70`:

| Destination | Request | Automatically selected source | Result |
| --- | --- | --- | --- |
| `1.1.1.1:80` | HTTP + half-close | `10.108.31.169` | `301`, 389 bytes |
| `1.1.1.1:53` | DNS/TCP | `10.108.31.169` | 61 bytes, 2 answers |
| `[2606:4700:4700::1111]:80` | HTTP + half-close | `fda9:bf6f:f329:c0a7:f17a:7915:892:88db` | `301`, 389 bytes |
| `[2606:4700:4700::1111]:53` | DNS/TCP | `fda9:bf6f:f329:c0a7:f17a:7915:892:88db` | 61 bytes, 2 answers |

Independent client result: **4/4 PASS**. The bridge log confirmed all four SOCKS
connections, `SOCKS_CONNECTED=4` and TCP 248/904 bytes, including separate IPv6
`SOCKS_CONNECTED=2` and 124/452 bytes. Responses therefore did not bypass
Wintun/SOCKS.

In both modes, `tests/adapter_settings.ps1` confirmed `SkipAsSource=false`,
preserved minimal bindings and disabled name services. After exit, existing
binding/NetBIOS/DNS settings and NetworkList Profiles/Managed/Unmanaged key lists
matched the original snapshots. Normal IPv4 routing stayed on `ifIndex=12`,
SOCKS transport on `19`; Wintun metrics remained `6000 + 6000 = 12000`.
Existing default routes were unchanged. There was no native IPv6 default route
in the environment, so its priority remained unverified end-to-end.

Failed runs are not omitted: in the first Release dual-stack self-test, IPv4
HTTP closed without a valid response, producing `No valid HTTP response` and
self-test exit code **2**. A repeat without code changes passed. In one Debug
dual-stack run, IPv6 UDP received one response from two sent datagrams, then
`Test socket timed out` with exit code **2**. All TCP checks in that run passed.
A separate Debug repeat without code changes returned **0**: HTTP + half-close,
DNS/TCP and **5/5 DNS/UDP** for both families. IPv6 counters were `2 CONNECT`,
`122/452 TCP bytes`, `1 ASSOCIATE`, `5/5 datagrams`. The causes of these isolated
failures were not localized; automatic request/datagram retries were not added.

To run new tests, only the phantom PnP device of the stopped
`192_168_219_144_10812` instance was removed, GUID
`{225D64A0-87A0-42D2-961E-4341EE29798E}`. Its exact name/GUID, `Present=false`,
problem code `45` and absence of a process were confirmed. The active WireGuard
adapter and its device were not changed.

## One-time cleanup of stale entries

Following a separate request, previously accumulated entries were cleaned up
only for adapter `192_168_219_144_10826`: **9 disconnected profiles** and
**9 related unmanaged signatures** were removed. Before deletion, their GUIDs,
absence of association with existing adapters and absence of managed signatures
were verified. A full local NetworkList export and exports of every key to be
deleted were saved in `build/`. Comparing all other NetworkList keys and values
before and after deletion confirmed that they were unchanged. Backups and the
one-time cleanup tool are not tracked in Git. Other old VPN/Wintun profiles
were not removed.

## Console-free version and Windows shutdown (2026-12-08)

CMake builds two standalone executables: console `wintun-socks.exe`, PE subsystem
`Windows CUI`, and `wintun-socksw.exe`, `Windows GUI`. Both retain the
`requireAdministrator` UAC manifest, the same Unicode command line, DLL loading
from the current directory and mandatory source IP binding. The silent version
neither creates nor attaches to a console and suppresses normal output, errors,
help, the Wintun callback and lwIP diagnostics/assertion output.

`shutdown-tests` checks the hidden top-level window, an affirmative
`WM_QUERYENDSESSION` response without premature stopping, ignoring canceled
`WM_ENDSESSION(FALSE)`, and stopping on confirmed shutdown/restart, logoff,
Restart Manager and `WM_CLOSE`. It also confirms that the
`WM_ENDSESSION(TRUE)` handler does not return before cleanup acknowledgment,
and that the window, message thread and handles are released normally.
The test does not shut down Windows.

An additional **10 regression checks** cover late shutdown: already-running
PnP/NLM waits dynamically adopt the new shared limit instead of retaining the
previous 15/5-second limits. A 250 ms allowance remains for cleanup
acknowledgment. Final route comparisons recheck shutdown after RAII teardown;
networking services disappearing during a diagnostic call do not turn graceful
completion into an error. Without shutdown, genuine diagnostic errors still
propagate; interface-creation errors are not suppressed.

Live `tests/lifecycle.py` runs checked PE subsystem, help/invalid arguments,
a missing DLL and conflicts with an active interface of the same name.
Startup errors return **1**; successful stopping returns **0**.
The silent version's stdout/stderr remain empty, including explicitly redirected
handles.

IPv4 and dual-stack self-tests passed in both Release and both Debug versions:
HTTP/half-close, DNS/TCP and five DNS/UDP queries per family. After a real
dual-stack adapter became ready, `WM_CLOSE` and pairs of `WM_QUERYENDSESSION` /
`WM_ENDSESSION(FALSE/TRUE)` notifications for shutdown and logoff were sent.
Canceled session end did not stop the application. Confirmed session end
returned **0**, and the adapter and owned routes were removed. Initial cleanup
acknowledgment measurements were **0.492–0.636 seconds** across Release/Debug.
NetworkList key **and value** snapshots matched after exit, and the active
instance survived an attempted duplicate launch.

The first Debug dual-stack self-test returned **2**: IPv4 HTTP ended without
a valid HTTP response, while DNS/TCP, IPv4 UDP 5/5 and all IPv6 HTTP/TCP/UDP
checks passed. A repeated independent Debug run passed completely.
No automatic retries were added to the application; failed output is retained
in `build/lifecycle-20261208-011811/debug-wintun-socks-selftest-dual.out`.
The cause of the premature HTTP EOF was not conclusively established.

A live Debug run also confirmed **Ctrl+Break**, exit code **0** and an exact
before/after NetworkList match. The signal was sent only to an isolated test
console, not the user's terminal. The first version of the Python signal-sender
helper exited with code **1**. After adding a wait for application exit before
`FreeConsole`, the repeated check passed.

After the late-shutdown fixes, a full repeat of `python -I tests/lifecycle.py`
passed **202 lifecycle checks** without errors. All eight IPv4/dual-stack
self-tests returned **0**; both console builds stopped normally on real
Ctrl+Break; both executables in Release/Debug passed WM_CLOSE/shutdown/logoff
and stale-profile selection checks. In this final run, cleanup acknowledgment
took **0.488–0.669 seconds**. No test processes or adapters remained.

`tests/adapter_settings.ps1` passed separately for Release `wintun-socksw.exe`
with `--ipv6`, confirming only IPv4/IPv6 bindings, NetBIOS=2, disabled DNS
registration, a Preferred ULA /64 with `SkipAsSource=true`, and a low-priority
IPv6 default route. Application stdout/stderr were empty. Existing bindings,
other interfaces' NetBIOS/DNS settings and NetworkList keys were unchanged.

### Startup cleanup of stale NetworkList entries

On every run, cleanup is restricted to the adapter name for the selected SOCKS
endpoint. The test creates isolated temporary entries with unique GUIDs and
checks that:

- exact names and numeric Windows suffixes are removed together with
  corroborating unmanaged signatures;
- unrelated descriptions, ambiguous suffixes, a domain category, managed
  references, mismatched signatures and profiles without signatures are preserved;
- a duplicate instance does not delete an active profile/interface;
- all other keys and values under `Profiles`, `Signatures\\Unmanaged` and
  `Signatures\\Managed` remain unchanged.

All four applications, console/silent × Release/Debug, passed these checks.
Each set removed only two eligible test profiles and two related signatures;
protected entries were unchanged and were removed by the test itself in
`finally`. In addition to the fixtures, the first run removed the previously
leftover disconnected profile `{D4928EB8-62DA-4F67-B908-AD172BC15FFF}` for
`192_168_219_144_10812` and one matching unmanaged signature.
Other Wintun/VPN profiles were preserved.

Test-state snapshots are saved only in the ignored `build/` directory.
The product application writes no logs or registry exports to disk.

**Verification boundaries:** actual Windows shutdown/restart/logoff was not
initiated; delivery of the corresponding window notifications to running
processes was tested. Forced `TerminateProcess`/Task Manager termination cannot
run cleanup inside the killed process. Blocking system APIs and forced
termination by Windows may exceed the four-second budget. Unconfirmed NLA
entries are then retained for safe cleanup at the next startup.

## Named stop event (2026-12-08)

Both versions gained the manual-reset event
`Global\WintunSocks.Stop.<interface-alias>`. It is published **only after
successful adapter creation and configuration**, not at process startup.
`OpenEventW(EVENT_MODIFY_STATE)` / `OpenExisting` alone do not stop the application:
the controlling process must call `SetEvent` and then close its handle.
The Windows thread pool forwards the signal to the shared stop event, using
the existing interruptible waits and graceful RAII cleanup without a separate
polling thread or the four-second Windows shutdown budget.

Release and Debug were rebuilt; `ctest --preset release` and
`ctest --preset debug` passed. Each configuration ran **265 unit checks and
75 shutdown checks**. The new **24 shutdown checks** covered event absence before
publication, the exact global name, opening without stopping, minimal
`EVENT_MODIFY_STATE` access, signal delivery and wait cancellation, preservation
of the ordinary cleanup budget, protection against duplicate publication,
an existing event/object of another type, a retained external handle and an old
signal. After the last handle closed, event disappearance and a new run with
an unsignaled event were confirmed. The shutdown suite also ran **20 times in
Release and 20 times in Debug** without failures.

The registered wait is unregistered with synchronous callback completion before
its context and handles are released. The application retains the event until
cleanup ends; an existing object with the same name is neither reused nor reset.
The default DACL is not relaxed, and the controlling process usually also needs
elevated privileges.

A full `python -I -W error::SyntaxWarning tests/lifecycle.py` run passed
**318 lifecycle checks**. For each of the four applications, both executables
in Release/Debug, an external process called `OpenEvent` / `SetEvent` immediately
after event publication and after route readiness. All eight stops returned
**0**; opening alone did not stop the application. A retained external handle
kept the old signaled event alive. An attempted relaunch returned **1** without
resetting the existing event and cleaned up its new adapter. After the handle
closed, subsequent starts succeeded normally.

All eight IPv4/dual-stack TCP/UDP self-tests also returned **0**.
No regressions were found in WM_CLOSE, shutdown/logoff or Ctrl+Break.
All NetworkList key/value snapshots matched after cleanup, unrelated entries
were unchanged, and named events were released. The silent version's
stdout/stderr stayed empty, including on event-conflict errors.
An independent final check confirmed no test processes, adapters or routes
remained. Run artifacts: `build/lifecycle-20261208-100849/` (Git-ignored).

## Completed readiness event (2026-12-08)

Both versions additionally publish
`Global\WintunSocks.Completed.<interface-alias>` after successful interface
creation/configuration, route installation/verification and bridge initialization.
`Stop` is published first; `Completed` is created as manual-reset and already
signaled, using `CreateEventW` with `bInitialState=TRUE`. There is no intermediate
window in which an external observer could open an event that has not yet been
signaled.

An observer only needs `OpenEventW(SYNCHRONIZE)` and `WaitForSingleObject`.
The signal means initialization has completed, not a self-test or cleanup.
A startup canceled before readiness does not create `Completed`. An existing
object with the same name is neither reused, set nor reset. A conflict causes
the new run to exit with code **1** and release its resources. The default DACL
is not broadened. Owned handles for both events stay alive until cleanup ends;
an external observer must also close its own handle.

Release and Debug were rebuilt. In each configuration, CTest,
**265 unit checks and 98 shutdown checks** passed. The new **23 checks** covered
the exact `Completed` name, absence before explicit publication, the required
`Stop` → `Completed` order, atomic signaled state, persistent signaling for
multiple waits, access with `SYNCHRONIZE` only, independence from the stop event,
duplicate-publication and object-type-conflict errors, canceled startup,
a retained external handle and a correct restart after it closes.
The full 98-check shutdown suite also ran **20 times in Release and 20 times
in Debug** without errors.

A full `python -I -W error::SyntaxWarning tests/lifecycle.py` run passed
**498 lifecycle checks** for both executables in Release/Debug. An external
process opened `Completed` with only `SYNCHRONIZE`: both its first and subsequent
waits immediately reported a signal. By then, `Stop` was already available,
and an independent check confirmed the created interface and configured
IP addresses/routes. After readiness notification, stopping through `Stop`
ended the process with **0**.

In all four applications, a conflict with a pre-created unsignaled `Completed`
returned **1** without signaling the existing event. A retained observer handle
kept the old signal alive after exit. Relaunch rejected that object with **1**,
left its state unchanged and cleaned up its new resources.
After the external handle closed, subsequent starts succeeded.

All eight IPv4/dual-stack network self-tests passed with **0**;
the silent version's stdout/stderr were empty. After graceful stop and
publication errors, all NetworkList key/value snapshots matched.
A final independent PowerShell check confirmed no test processes, adapters,
routes or `Stop` / `Completed` objects remained.
Run artifacts: `build/lifecycle-20261208-103040/` (Git-ignored).

## Source selection and preferred-default options (2026-12-08)

Two flags were added to both application versions:

- `--no-skip-as-source` creates IPv4 and optional IPv6 addresses with
  `SkipAsSource=false`, retaining low-priority default routes.
- `--default-route` also enables `SkipAsSource=false`, but installs a real,
  preferred `/0` with `InterfaceMetric=1`, `RouteMetric=0`.
  Existing default routes and other interfaces' metrics are unchanged.
  An active default with an effective metric of `0` or `1` safely blocks startup
  rather than causing another interface's configuration to be changed or
  leaving an ambiguous tie.

Before installing the preferred default, an exact `<proxy-ip>/32` exception is
created through the interface and next hop selected before Wintun creation.
The original source IP, interface index and gateway are preserved and verified.
An on-link path stays on-link. An existing matching `/32` is neither modified
nor adopted by this run. An owned `/32` is removed after owned default routes;
the same RAII rollback applies on errors. SOCKS TCP/UDP sockets remain pinned
to the original interface and source IP.

Release and Debug built successfully; CTest passed in both configurations:
**283 unit checks and 98 shutdown checks**. The new 18 unit checks covered
metric selection, boundaries and overflow, tie rejection, an exact `/32`,
preservation of interface/gateway/metric, on-link routing and invalid original
parameters. The unit suite also ran **10 times in Release and 10 times in Debug**
without failures. Python tests passed syntax checks with
`-I -W error::SyntaxWarning`.

The separate `tests/routing.py` suite sends real DNS queries over TCP/UDP without
a source bind. With `--no-skip-as-source`, only the interface is selected;
with `--default-route`, sockets are completely unbound. It covers both versions,
Release/Debug, IPv4/dual-stack, an existing `/32`, a remote proxy behind the
original gateway without connecting to it, `Completed` publication errors and
cleanup. Snapshots of original default routes, interface metrics, the proxy host
route and NetworkList are compared with post-exit state. The suite runs serially
with lifecycle checks because it temporarily changes the system default route.

The full run passed **462 routing checks**, followed by **498 lifecycle checks**,
for both applications in Release/Debug. Real DNS/TCP and DNS/UDP through SOCKS
without a source IP bind were confirmed, along with preservation of the original
proxy path and an existing `/32`, removal of the owned exception and full rollback
on a `Completed` conflict. Across all four silent/console build variants, the
original default route was preserved; silent-version stdout/stderr were empty.
No regressions were found in graceful stopping, window notifications, self-tests
or NetworkList cleanup.

An independent final check confirmed no test processes, adapters, routes or
instances of either named event remained for any test alias. The original default
route was again the only one, with its gateway and metrics preserved.
Artifacts: `build/routing-20261208-105943/` and
`build/lifecycle-20261208-110516/` (Git-ignored).

Review also removed an unnecessary dependency of `--default-route` on an original
route to the diagnostic IPv4/IPv6 target: only a path to the SOCKS proxy is
required before Wintun creation. Verification that the test route remains
unchanged is retained only in low-priority mode. A machine with no original
IPv4 default route was not emulated by deleting real routes; this is a live-test
limitation. After the fix, both configurations were rebuilt and CTest passed
again. An additional **186 routing checks** passed for IPv4/dual-stack
preferred-default mode in both versions and Release/Debug.
Artifacts: `build/routing-20261208-111333/`.
A repeated final check confirmed zero test processes, adapters and routes;
events and NetworkList were checked within every scenario.

An English `CLAUDE.md` was added with build commands, individual CTest-suite and
live-check commands, architecture, and route/profile ownership constraints.

## What was not verified end-to-end

SOCKS username/password handling was checked at the encoding level, but no
authenticated server was provided for a live test. Dedicated load tests,
long-running operation, packet loss/reordering, large fragmented UDP datagrams
and network-interface changes were not tested. ICMP and SOCKS-level UDP
fragmentation are unsupported, not considered verified. The VS2022 preset was
added, but the installed Visual Studio here is 2026; a VS2022 build was not run.
Windows 10 1903+, systems with a domain-managed profile specifically for Wintun,
third-party driver restrictions on binding changes, and abnormal termination
without destructor execution were not tested separately.
