# Building and testing

For installation and everyday use, see the [user guide](../README.md).
Run the following commands in PowerShell from the repository root.

## Requirements

This is a Windows-only C++20 project using MSVC and the DLL MSVC runtime
(`/MD`, or `/MDd` in Debug). Linux and MinGW builds are not supported.
The runtime target is current Windows 11; the CPU target is SSE4.2.
Use a current MSVC toolset that accepts `/arch:SSE4.2`; configuration checks both
the C and C++ compilers and rejects toolsets that would ignore the option.

Install:

- Visual Studio 2026 or 2022 with **Desktop development with C++**;
- a Windows 11 SDK (10.0.22000 or newer);
- Git and CMake >= 3.25.

The VS2026 preset additionally requires a CMake release supporting the
Visual Studio 18 generator; CMake 4.4.2 was used for verification.

Initialize the pinned lwIP submodule:

```powershell
git submodule update --init --recursive
```

## Release build

Place the architecture-matched, ownership-safe `wintun.dll` in the repository
root before configuring if you want the build to copy it beside applications
and test executables. See [Wintun ownership safety](WINTUN_OWNERSHIP.md) for the
source patch, API-only build and unchanged embedded driver package. The
application keeps the standard Wintun ABI, without additional exports or runtime
capability checks. Upstream DLLs remain API-compatible but retain their global
cleanup behavior: use the patched DLL to avoid deleting other clients' devices.
Before create/open, the patched DLL stages its embedded driver if the installed
version is older and updates existing Wintun devices in place, including disabled
ones, restoring their disabled state afterward; equal/newer versions are reused.
It does not delete foreign devices. PnP updates can interrupt
active sessions; a required restart is returned as error 3010 rather than using
the old driver or automatically restarting Windows.
The DLL is not needed to build: CMake generates the MSVC import library from
`api/wintun.def`. It is needed at startup by applications and tests linking
adapter code.

```powershell
cmake --preset vs2026
```

```powershell
cmake --build --preset release --parallel
```

The x64 applications are written to `build/vs2026/Release/`.
You can also open the repository folder in Visual Studio, or open the generated
`build/vs2026/wintun_socks.slnx`/`.sln` solution.

For Visual Studio 2022:

```powershell
cmake --preset vs2022
```

```powershell
cmake --build --preset release-vs2022 --parallel
```

The output directory is `build/vs2022/Release/`.

## Compiler and linker settings

All compiled targets, including the libraries and tests, use `/arch:SSE4.2`
and the same DLL runtime to avoid mixing `/MD` and `/MT` objects. Compiler debug
information uses `/Zi`, including in Release.

Optimized configurations (`Release`, `RelWithDebInfo`, `MinSizeRel`) enable CMake
interprocedural optimization: `/GL` during C/C++ compilation and `/LTCG` during
linking. Debug retains ordinary non-LTCG debugging.

Both applications link with `/PDBALTPATH:%_PDB%`, embedding only the PDB filename
rather than the build machine's absolute path. Visual Studio expands the macro
through an MSBuild property to avoid CMake escaping the percent signs; other
generators receive the equivalent PDB filename directly. Optimized application
links explicitly select full `/LTCG` and also use
`/DEBUG:FULL /OPT:REF /OPT:ICF /INCREMENTAL:NO`: matching PDBs are written
beside the EXEs without disabling reference elimination or identical-code folding.
The private lwIP library uses `/Gy /Gw`; its Debug consumers also use
`/OPT:REF /INCREMENTAL:NO` to discard unreferenced lwIP functions/data while
retaining ordinary debug information and without enabling identical-code folding.

Release deployment requires the matching Microsoft Visual C++ Redistributable
(v14). Debug uses the development-only debug runtime and is not a redistributable
application build.

## Ordinary tests

```powershell
ctest --preset release
```

To build and test Debug as well:

```powershell
cmake --build --preset debug --parallel
```

```powershell
ctest --preset debug
```

For the VS2022 Release build:

```powershell
ctest --test-dir build/vs2022 -C Release --output-on-failure
```

CTest creates no Wintun adapters and changes no system routes. The `unit`,
`memory` and `shutdown` suites send no network traffic; `loopback` uses local TCP
sockets and `localhost` resolution only. `wintun-imports` inspects both EXEs' PE
import tables, and `app-version` uses Windows PowerShell to inspect their version
resources without starting either application. `app-build-metadata` verifies
application PDBs, filename-only CodeView references and DLL runtime imports.
The resolver tests inject native calls rather than performing real DNS queries.
The `tcp` suite runs the production bridge with an in-memory adapter, a numeric
loopback SOCKS5 CONNECT proxy and a test-only bridge clock. It verifies that
acknowledged downstream progress refreshes the five-minute idle deadline, while
no ACK or a duplicate ACK without progress does not; a completed transfer still
expires when genuinely idle. All four proxy/target IPv4/IPv6 combinations are
covered, without real adapters, route changes, DNS, remote targets, half-close
scenarios or PCB ownership checks. Run it independently with:

```powershell
cmake --build --preset release --target tcp-tests --parallel
```

```powershell
ctest --preset release -R '^tcp$'
```

The `udp` suite runs the production bridge with an in-memory adapter and a
loopback SOCKS5 UDP ASSOCIATE relay. Reply-name resolution is injected: there is
no external DNS, remote traffic, Wintun adapter, route mutation or TCP data-plane
test in this suite. It covers remote source-port/address changes, relay isolation,
nonfatal oversized datagrams, ATYP=3 responses, queues/readiness and UDP
reassembly with IPv4 options and IPv6 Hop-by-Hop/Destination Options.

To build and run only these UDP regressions:

```powershell
cmake --build --preset release --target udp-tests --parallel
```

```powershell
ctest --preset release -R '^udp$'
```

The options tests inject INI contents and verify merging, profiles, credentials,
validation and legacy CLI behavior without file discovery or network traffic.
With `-DWINTUN_SOURCE_DIR=C:/wintun_src`, the additional `wintun-policy` suite
compiles the patched upstream API with injected native calls to verify device
ownership and shared-driver preservation, without loading a DLL or creating
adapters. See [Wintun ownership safety](WINTUN_OWNERSHIP.md).

For process-level configuration tests of both EXEs in Release/Debug:

```powershell
python -I -W error::SyntaxWarning .\tests\configuration.py
```

These checks are separate from CTest: application manifests still require
**Administrator**, and each EXE needs its adjacent `wintun.dll`. The test uses
only `--check-config`, `--list-profiles`, help/version and rejected options. It
creates no adapters/routes and makes no DNS/proxy requests. UTF-8/Unicode paths,
credential references, console/silent output and failures are checked; artifacts
stay under `build/configuration-*`.

There is no separate formatter/linter target. C++ targets compile with
`/W4 /permissive- /utf-8`. Check patch whitespace with:

```powershell
git diff --check
```

## Live verification

Live tests require **administrator privileges**, the matching `wintun.dll`
beside the executable and, for the Python scripts, Python 3. Run live tests
**serially**, never alongside another test or application using the same proxy
and adapter alias. They create real adapters and routes.

Prefer the self-contained loopback proxy fixture for local regressions:

```powershell
python -I -W error::SyntaxWarning .\tests\local_proxy.py --config Release
```

It reflects documentation-address traffic locally and never contacts remote
targets. Add `--via-profile` to exercise a generated INI file and named profile
with the same data-plane/cleanup checks instead of CLI-only settings. The
`--config Release|Debug` option belongs to the Python fixture and selects the
build; it is not the application's `--config FILE` option. See
[PERFORMANCE.md](PERFORMANCE.md) for its options and profiling
methodology, and [UDP_DIAGNOSIS.md](UDP_DIAGNOSIS.md) for the known upstream
Wintun UDP issue. To check fixture helpers without adapters or network traffic:

```powershell
python -I tests/local_proxy_tests.py
```

Additional live suites:

```powershell
python -I -W error::SyntaxWarning .\tests\adapter_reuse.py
```

This loopback-only suite checks create-first setup with enabled/disabled
same-name IPv4/dual-stack devices, fresh addresses/routes on the new adapter,
real TCP/UDP reflection, native-client name collisions, duplicate running
instances (including cross-EXE duplicates), and unrelated enabled/disabled
Wintun devices. The live-only `adapter-create-retry` helper forces the first
create to fail, then exercises real removal/recreation of enabled, disabled and
busy same-name fixtures; it is built with the tests but never registered in CTest.
Both EXEs in Release/Debug are covered by default; `--configs`, `--apps` and
`--cases` narrow the matrix (`--cases retry` selects only the forced-failure path).
`--cases networklist` verifies stale NetworkList removal at readiness, before
shutdown, with absent/enabled/disabled same-name adapters. It backs up the
registry snapshot under the artifact directory, seeds only isolated profiles and
signatures, preserves ambiguous/managed/foreign records and checks exact snapshot
restoration after fixture cleanup. Duplicate-instance cases also confirm that a
rejected process cannot clean profiles before acquiring the mutex.
Only its own temporary devices, synthetic registry fixtures and documentation-
address host routes are changed; no preferred-default fixture or remote traffic
is used. Artifacts stay under `build/adapter-reuse-*`.

```powershell
.\tests\adapter_settings.ps1
```

```powershell
python -I -W error::SyntaxWarning .\tests\lifecycle.py
```

```powershell
python -I -W error::SyntaxWarning .\tests\routing.py
```

**The routing suite temporarily changes system-wide default routing.** Its
controlled override fixture also changes an original interface metric and
automatic-metric policy, restoring them afterward; the application itself only
changes necessary default RouteMetrics.

The historical LAN proxy defaults are `192.168.219.144:10826` for IPv4 tests and
`192.168.219.144:10812` for dual-stack tests. They may not exist on another
machine. The Python suites accept `--proxy-v4`, `--proxy-v6`, `--configs` and
`--apps`; `adapter_settings.ps1` accepts `-Proxy`, `-Executable` and `-IPv6`.
Artifacts are saved under `build/`. Coverage, results and limitations are recorded
in [TEST_REPORT.md](TEST_REPORT.md).

The multi-instance idle regression needs no reachable proxy. It starts two
ordinary low-priority instances with distinct loopback-only endpoints, measures
process CPU and interface/default metric stability, stops one without disrupting
the other, and checks route/interface/NetworkList cleanup. Run it elevated and
serially with other live suites (only its own two instances run concurrently):

```powershell
python -I -W error::SyntaxWarning .\tests\multi_instance.py
```

```powershell
python -I -W error::SyntaxWarning .\tests\multi_instance.py --ipv6
```

By default it covers both EXEs in Release/Debug using `127.0.0.0:1234` and
`127.0.0.0:12345`; `--configs`, `--apps`, `--proxies` and `--seconds` select the
fixture. It never enables `--default-route` or sends application test traffic.
`--executable FILE --observe` records a preserved baseline without asserting
stable metrics/idle CPU; cleanup checks still apply. Artifacts are saved under
`build/multi-instance-*`.

## Version and generated sources

`project(wintun_socks VERSION ...)` in `CMakeLists.txt` is the version's single
source of truth. Configuration generates `version.h` from `cmake/version.h.in`
and a `VERSIONINFO` resource for each application from `src/version.rc.in`.
The CLI and resource strings use the project version; the numeric Windows
version has four components, with an omitted fourth component defaulting to
zero. Debug builds set `VS_FF_DEBUG`. No Git hash or build timestamp is required.

lwIP is pinned by the submodule. `cmake/lwip.cmake` generates private adaptations
in the build tree without modifying upstream sources. Its exact-match checks
intentionally reject incompatible upstream revisions. Only the explicitly listed
IP/TCP/UDP sources are built: lwIP applications, socket/netconn APIs, Ethernet,
ARP, DHCP and DNS are not included. The unused RAW PCB layer is disabled; the
bridge sends its already checksummed UDP replies through `ip_output_if` instead.
`stats.c` and `sys.c` are omitted because statistics and the OS layer are disabled.
The generated IP inputs drop ICMP/ICMPv6 instead of retaining echo/neighbor-input
handlers: Bridge already admits only unicast TCP/UDP. ICMP error generation,
checksums, IPv4/IPv6 fragmentation/reassembly and TCP timers remain enabled.
Neighbor packet queues and TCP reachability hints are disabled for the IP-only
Wintun interface; ND6 MTU handling remains available for IPv6 output.
lwIP diagnostics are discarded at compile time in every configuration.
Assertion conditions still execute and abort on invariant failure, but their
messages, source paths and the former diagnostic formatter are not compiled in.
Wintun is directly imported, not delay-loaded or resolved through runtime symbol lookup.
For data-plane and resource-management details, see [PERFORMANCE.md](PERFORMANCE.md)
and the architecture invariants in [CLAUDE.md](../CLAUDE.md).
