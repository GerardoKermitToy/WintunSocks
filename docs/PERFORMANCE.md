# CPU and memory optimization

> **Hardware changed on 2026-12-08.** All performance numbers under the historical
> results headings describe the previous host and are obsolete for the current
> machine. Do not use the old 3–13× UDP ratios, +14% figure or TCP percentages as
> current conclusions. New CPU profiles, same-hardware measurements, and the
> confirmed Wintun missed-wakeup cause are recorded in
> [UDP_DIAGNOSIS.md](UDP_DIAGNOSIS.md).

## Scope

The runtime target is the current Windows 11 release. The application remains
single-threaded with respect to lwIP and flow state. The pinned lwIP submodule
remains unchanged; `cmake/lwip.cmake` generates private-stack adaptations, including
demand-driven reassembly timers.

There are no new limits on flows, queued bytes, packets, IPv6 fragment identities
or total memory. Protocol windows, wire/API integer ranges, socket/OS buffers,
timeouts, per-iteration fairness batches and ICMP rate limiting still apply.
Exhaustion of memory, handles, sockets or commit space can still cause failures;
this is not a guarantee of infinite resources.

## Implementation

- Native Winsock socket-state notifications replace repeated construction and
  polling of an all-flow socket array. A single IOCP receives socket readiness
  and thread-pool notifications for Wintun input and stop events. Only the main
  thread accesses lwIP or flow data.
- Ready registrations and changed interests enter deduplicated work queues.
  Ordinary traffic does not service every idle flow. Ordered, one-shot deadlines
  activate only the flow whose handshake, idle expiry or allocation retry is due;
  there is no recurring 250 ms all-flow maintenance pass. An allocation retry is
  scheduled only after an actual transient lwIP allocation failure. The
  post-progress drain pass is retained: removing it did not give a balanced CPU
  improvement on the new host.
- With no flows, pending fragments or other operation deadlines, the main thread
  waits indefinitely on the IOCP. DNS completions and NetworkList registry changes
  signal events instead of periodic DNS polling and once-per-second COM scans.
  The private lwIP stack runs TCP timers only while it owns active/TIME_WAIT PCBs,
  and IP reassembly timers only while it owns incomplete datagrams. It needs no
  IPv6 neighbor-discovery timer on its raw TUN netif. Real traffic, stop events,
  network notifications, requested run limits and live-test completion still wake
  the loop. Open TCP state and pending fragments can require protocol timers even
  without new application payload; this is not a promise of zero CPU in that state.
- TCP uses one-shot, level-triggered notifications so buffered data remains
  observable after lwIP backpressure. UDP uses persistent edges installed before
  the first send, avoiding both repeated registrations and a fast-reply race.
  A UDP receive batch retains readiness until `recv` returns `WSAEWOULDBLOCK`;
  stopping after 16 receives schedules another batch, not a congestion drop.
- Socket handles and completion keys remain owned until
  `SOCK_NOTIFY_EVENT_REMOVE` is dequeued. Flow destruction cancels queued
  callbacks; it does not immediately recycle an asynchronously registered key.
  Thread-pool waits finish before their context and completion port are freed.
- TCP upstream payload stays in owned lwIP receive pbufs and is passed to Winsock
  with `WSASend` scatter/gather. `tcp_recved` acknowledges only bytes actually
  accepted by Winsock. Pointer metadata grows dynamically; a fairness batch does
  not impose a queue-size limit.
- Normal downstream TCP data goes directly from the shared receive buffer into
  lwIP; an owned retry buffer is allocated only for transient `ERR_MEM`.
  SOCKS handshake buffers are released after setup, and configuration/password
  strings are not duplicated for every flow.
- lwIP output copies directly into a Wintun send-ring slot, without an
  intermediate packet vector. UDP replies are built in the final contiguous
  lwIP pbuf. Established UDP sends share a reusable contiguous wire buffer;
  each association retains a reusable ICMP error quote. Publication batching
  was tested on the new host but rejected because fragmented IPv4 CPU increased.
- UDP 5-tuples use heterogeneous hash lookup without duplicating endpoint keys.
  IPv6 fragment admission uses a hash table with deadline-gated expiration.
  Fragment identity hashing mixes individual bytes, including the changing
  high-order bytes of network-order IDs; word-at-a-time XOR/multiply hashing
  otherwise caused severe bucket clustering with MSVC's power-of-two buckets.
- Large historical metadata peaks are reclaimed after a fourfold drop in live
  state, with a 64-slot/bucket threshold to avoid churning small caches. This is
  a reclamation threshold, not a live-element quota. Vector
  compaction leaves room for regrowth and preserves indices; hash compaction
  transfers nodes into a preallocated smaller table because MSVC `rehash()` does
  not shrink. Live flow addresses and completion keys stay stable. Flow tables
  compact after retirement; queue metadata and IOCP scratch storage compact after
  actual dispatch work, and DNS weak references after completions/retirement.
  Fragment buckets are reclaimed after expiration. UDP deque blocks
  are reclaimed after large queues drain/subside, and consumed TCP pointer
  metadata is released without copying payloads. Failed optional compaction
  leaves live data owned and can be retried. `FormatMessage` output is RAII-owned
  even if copying its text throws.

## TCP receive window

The private lwIP stack negotiates RFC 7323 Window Scale with local TCP clients.
`port/lwipopts.h` enables `LWIP_WND_SCALE`, sets `TCP_RCV_SCALE=14` and uses the
full representable receive window: `TCP_WND = 65,535 << 14`, or **1,073,725,440
bytes** (just under 1 GiB). There is no smaller application-imposed window cap.
The 16-bit header field represents this window in 16 KiB units; SYN/SYN-ACK
window fields themselves are never scaled. Clients that omit Window Scale
continue to use an unscaled receive window of at most 65,535 bytes.

This is the **local client → Wintun → lwIP** receive window, not the independently
negotiated Windows TCP connection to the SOCKS proxy. It is a build-time setting,
not a CLI/INI option or adaptive receive-window autotuning. Existing connections
must be re-established with the rebuilt application to negotiate scaling.
Downstream `TCP_SND_BUF` remains 65,535 bytes, and raw-API writes / `tcp_recved`
use bounded 16-bit chunks. Queued upload pbufs remain owned until Winsock accepts
their bytes; only then does `tcp_recved` restore receive capacity. The large
advertised window permits substantial per-flow memory growth under backpressure;
storage is allocated on demand, not eagerly reserved as a 1 GiB buffer. Real
allocation/socket failures and memory exhaustion remain possible.

The `tcp` suite checks scaled and legacy SYN negotiation, unscaled SYN-ACK
windows, post-handshake window accounting, a reordered 2 MiB upload retained
until SOCKS readiness, exact delivery and window reopening, and downstream
progress across all four proxy/target IPv4/IPv6 combinations. It uses only a
memory adapter and loopback SOCKS proxy. These are correctness checks, not a
WAN throughput benchmark or evidence that scaling resolves CPU-load spikes.

## Memory regression tests

`ctest --preset release -R '^memory$'` (and the Debug preset) exercises real
queue/resolver/notification/filter classes without adapters, routes or network
traffic. It accounts for ordinary C++ allocations, leaves a small live remainder
after bursts, checks order/stable addresses and injects allocation failures.
`FormatMessage` output is observed through native-call wrappers while compiling
the actual `common.cpp`, so the exception-path native free is checked directly.
The counters are not process Private Bytes/Working Set measurements.

Release hash-compaction fault injection covers every allocation. MSVC Debug
allocates iterator proxies inside an internal `noexcept` hash-vector constructor;
that STL failure terminates instead of propagating `bad_alloc`, as it does in
ordinary Debug container construction. Debug hash fault injection therefore
targets initial/grown bucket arrays, not those proxies. Other compaction failure
tests and the native error-buffer test run in both configurations. This does not
remove the general resource-exhaustion/termination limitation stated above.

## Local-only verification

`tests/local_proxy.py` starts a SOCKS5 fixture on an ephemeral `127.0.0.1` port.
It accepts only numeric documentation destinations `198.51.100.7:18080` and
`[2001:db8::7]:18080`, and reflects data locally. It never resolves or connects
to the claimed remote targets and is not a general-purpose relay. Authentication
uses fixed, nonsecret fixture credentials when `--auth` is selected.

Run **elevated from the repository root, serially**. The test creates a real
Wintun adapter, source-bound IPv4/IPv6 clients and low-priority routes; it does
not request a preferred default or require an external proxy. The official
architecture-matched `wintun.dll` must be beside the executable. CMake copies a
DLL present in the project root at configure time into the executable directory;
the fixture also reads the root DLL to record its hash. When using `--executable`,
keep any DLL beside that executable identical to the root DLL so the recorded
hash identifies the Wintun version actually used.

Build and run the in-memory/unit and shutdown suites first:

```powershell
cmake --build --preset release --parallel
```

```powershell
ctest --preset release
```

```powershell
cmake --build --preset debug --parallel
```

```powershell
ctest --preset debug
```

A repeatable Release workload with 256 TCP and 256 UDP flows, 32 MiB of bulk TCP
per family, and 64 rounds of 3016-byte UDP payloads (unfragmented at MTU 9000):

```powershell
python -I -W error::SyntaxWarning .\tests\local_proxy.py --config Release --flows 256 --bytes 33554432 --udp-rounds 64 --seconds 3 --label measurement
```

Debug authentication/backpressure and larger fanout checks:

```powershell
python -I -W error::SyntaxWarning .\tests\local_proxy.py --config Debug --auth --read-delay 0.25
```

```powershell
python -I -W error::SyntaxWarning .\tests\local_proxy.py --config Release --flows 1024 --udp-rounds 16 --auth
```

Separate ordinary/fragmented UDP measurements, with equal echo counts per case
and independent IPv4/IPv6 phases. Start a fresh process for each payload size:

```powershell
foreach ($size in 64,512,1400,3016,9016) { python -I -W error::SyntaxWarning .\tests\local_proxy.py --config Release --flows 256 --bytes 1048576 --udp-rounds 256 --seconds 1 --udp-matrix --udp-payload-sizes $size --label "udp-$size"; if ($LASTEXITCODE) { throw "UDP case failed: $size" } }
```

`--flows 256` creates 128 UDP associations per family (plus 256 idle TCP flows).
Each matrix case warms its selected flows with 8 unmeasured rounds, then measures
32,768 datagram echoes. A single echo includes one request and its reply.
Sizes are application payload bytes: 64, 512, 1400 and 3016 fit without tunnel
IP fragmentation for either family at the independently checked MTU of 9000;
9016 does not. External SOCKS5 UDP transport can still fragment at its own path
MTU. A preserved `--executable` baseline uses its measured interface MTUs instead
of requiring 9000. Historical results below used MTU 1500 and are not directly
comparable with the new tunnel MTU.
The isolated-size procedure prevents earlier sizes' buffer/fragment history from
entering a later case. Within each process, IPv4 precedes IPv6. UDP handshakes,
TCP warmup, bulk TCP and adapter setup are outside every UDP phase, while the
256 established TCP flows remain idle; this is not a UDP-only process workload.
The fixture also
accepts multiple sizes in one process, but combined long runs exposed a receive
timeout, now traced on the new host to Wintun's upstream missed-wakeup defect
(see [UDP_DIAGNOSIS.md](UDP_DIAGNOSIS.md)); isolated measurements do not certify
those runs as reliable. Exact payload and round
identity are checked for every reply. The original mixed-family `udp_fanout`
phase remains the default when `--udp-matrix` is absent.

`--app wintun-socks` selects the console application. `--executable` selects a
preserved baseline executable; its working directory is still the repository
root. `--flows`, `--bytes`, `--udp-rounds`, `--udp-payload-sizes` and `--seconds`
control test workloads and measurement intervals, **not application quotas**.
Matrix result rows include per-case process CPU, kernel/user time, wall time,
private commit/working set and microseconds of CPU per echo. Result metadata
records executable and fixture SHA-256, Windows build and Python version.

The fixture checks TCP payload/order and half-close, IPv4/IPv6 UDP including
fragmentation when `--udp-matrix` includes oversized payloads, bursts larger than
one receive fairness batch, ICMP delivery
when a UDP control session closes, readiness/stop events and graceful exit.
It checks that the temporary adapter and named events disappear and that
NetworkList keys/values match the pre-test snapshot. Silent executables must
produce no stdout/stderr; console output is drained during the run so a full
pipe cannot distort measurements.

## Historical measured results (previous hardware, obsolete)

Host: Windows 11 Enterprise x64, build 26300; Visual Studio 2026/MSVC Release,
static runtime, silent executable. The baseline is the preserved pre-optimization
executable from this working tree, not a claim that a different revision of lwIP
was used. Both binaries ran serially through the same local fixture and workload:
256 TCP + 256 UDP flows, 32 MiB TCP per family, 64 UDP rounds and 3-second idle
measurement intervals. These are three repetitions per version; ranges show the
variation rather than a selected best run.

| Measurement | Baseline range (median) | Optimized range (median) |
| --- | --- | --- |
| Bulk TCP process CPU, seconds | 1.500–1.531 (1.500) | 0.234–0.297 (0.266) |
| Fragmented UDP fanout process CPU, seconds | 0.781–0.844 (0.797) | 0.859–0.906 (0.906) |
| Private commit after TCP warmup, MiB | 23.71–24.44 (24.25) | 12.81–13.10 (12.97) |
| Warm idle process CPU over 3 seconds | 0.000–0.078 (0.016) | 0.016–0.047 (0.031) |
| Bulk TCP wall time, seconds | 1.774–1.938 (1.934) | 1.995–2.358 (2.090) |
| UDP fanout wall time, seconds | 3.346–3.545 (3.361) | 3.066–3.140 (3.115) |

For this workload, median bulk TCP CPU fell by about **82%**, and warm private
commit fell by about **47%**. This is a CPU/memory improvement, **not** an
across-the-board throughput or idle-CPU improvement: TCP wall time was longer in
these repetitions, and the short idle samples are too coarse for a small-CPU
claim. Fragmented UDP still cost about **14% more process CPU** than baseline.
That remaining regression is explicitly retained as a measured trade-off, not
hidden as a UDP optimization result. The earlier experimental level-notification
and clustered-hash versions used substantially more UDP CPU and were not kept.

The 1,024 TCP + 1,024 UDP authentication run also passed without changing
application flow/queue limits. Private commit after warming those TCP flows was
15.60 MiB; that sample is not a memory upper bound.

Result directories under `build/`:

- Baseline: `local-proxy-20261208-135052-final-baseline-1`,
  `local-proxy-20261208-135132-final-baseline-2`,
  `local-proxy-20261208-141904-comparison-baseline-3`.
- Optimized: `local-proxy-20261208-142721-final-release-1`,
  `local-proxy-20261208-142742-final-release-2`,
  `local-proxy-20261208-142802-final-release-3`.

Executable SHA-256 at measurement time:

- Baseline: `97AA8EB9EAD8983A02E9C7F92EAC27FB2E250567BBED052905DB5E4FA86D151C`.
- Optimized: `B69634B8A968FE85B348358ED0D9F84BB29A6B9BD33C0E75DBC582000DE7715F`.

## Historical separate UDP measurements (previous hardware, obsolete)

The earlier +14% figure applies only to its short, mixed-family fragmented
workload. It is not a result for ordinary UDP. Additional tests distinguish
64-, 512- and 1400-byte nonfragmented payloads from 3016-byte fragmented payloads
and time IPv4 and IPv6 separately. The measured application executables are
unchanged; only the local test fixture and documentation were extended.

### Isolated-size results

All 24 predetermined isolated runs completed successfully: four payload sizes,
two unchanged executables, three repetitions per version. Each process measured
IPv4 then IPv6 with 128 UDP flows per family, 256 measured rounds (32,768 echoes
per row per repetition), and 8 unmeasured warmup rounds. This gives 48 completed
measurement phases and 1,572,864 measured request/reply echoes in total. Version
order was baseline/current in repetitions 1 and 3 and current/baseline in
repetition 2. No failed isolated run was retried or replaced.

CPU values are **process kernel+user seconds**, shown as median [min–max], not
wall time, CPU percentage or whole-system cost. Python/fixture CPU is excluded.

| Payload bytes | Family | Baseline CPU seconds | Current CPU seconds | Current / baseline median |
| --- | --- | --- | --- | --- |
| 64 | IPv4 | 0.438 [0.406–0.953] | 1.656 [1.469–1.688] | 3.79× |
| 64 | IPv6 | 0.516 [0.188–0.719] | 1.531 [1.516–1.781] | 2.97× |
| 512 | IPv4 | 0.203 [0.125–0.875] | 1.641 [1.500–1.766] | 8.08× |
| 512 | IPv6 | 0.281 [0.250–0.328] | 1.547 [1.500–1.609] | 5.50× |
| 1400 | IPv4 | 0.125 [0.094–0.266] | 1.609 [1.609–1.750] | 12.88× |
| 1400 | IPv6 | 0.328 [0.047–0.906] | 1.594 [1.531–1.797] | 4.86× |
| 3016 | IPv4 | 0.328 [0.250–0.328] | 1.859 [1.734–1.875] | 5.67× |
| 3016 | IPv6 | 9.609 [9.516–9.906] | 1.797 [1.703–2.094] | 0.19× |

**Ordinary UDP regressed substantially:** at 64–1400 bytes, current median process
CPU is about **3–13 times baseline**, despite lower private memory. Baseline
samples vary widely in several cases, so the ratios are descriptive medians,
not universal constants or a significance/confidence claim. The current cases'
median kernel CPU alone is about 1.36–1.44 seconds; process-time components do
not establish which function or Windows API caused that cost. A sampled CPU
profile was unavailable and was not run.

For ordinary UDP, median private commit at phase end was about 24.1–24.7 MiB
baseline versus 13.0–13.1 MiB current. Wall-time medians were approximately
4.36–5.56 versus 4.65–5.21 seconds; throughput did not improve consistently.
Memory savings therefore do not establish the desired CPU/memory balance.

Fragmented IPv4 also regressed in this isolated workload. Fragmented IPv6 at
32,768 echoes improved strongly, unlike the earlier shorter mixed-family
workload. Fragment-state history, phase length and family isolation differ;
these results must not be substituted into that earlier +14% comparison or
averaged together as a generic UDP result. The older linear fragment handling
and current hash-based handling have different scaling, but exact cost
attribution remains unprofiled.

The input fixture SHA-256 was
`66969dbff860ad245e48d1a4174d94f8cf6b846aa9f7e1cccd8241fb4f3e6516` throughout
all 24 runs. Both executable hashes match those recorded for the earlier
measurements. The aggregate, including every source-result path, CPU/kernel/user
samples, wall time and memory ranges, is in
`build/udp-isolated-comparison-20261208/comparison.json`; its readable companion
is `comparison.md`. Individual directories are named
`build/local-proxy-<timestamp>-udp-isolated-<size>-<baseline|optimized>-<1|2|3>/`.
All successful isolated runs verified empty silent output, graceful exit,
adapter/event removal and exact NetworkList snapshot restoration.

### Failures in the extended combined workload

Two combined-size attempts did not complete on the current binary:

- 512 rounds/family/size: baseline completed all eight cases; current completed
  both families at 64 and 512 bytes, then timed out receiving 1400-byte IPv4.
- 256 rounds/family/size: baseline completed all eight cases; current again
  timed out in the 1400-byte IPv4 phase, at round 110, client index 127.

These are retained failures, not successful repetitions. Neither command
continued its remaining repetition loop. Their root cause was **unverified at
that stage**; idle expiry was initially considered but was not established.
The subsequent current-host investigation identified the matching upstream
Wintun ring race; see [UDP_DIAGNOSIS.md](UDP_DIAGNOSIS.md).
Subsequent isolated-size measurements do not establish that the combined
workload is reliable. The failed-run adapters and named events were independently
confirmed absent afterward; exact NetworkList snapshot restoration was not
checked by the fixture's normal success path on those exceptional exits.

Artifacts: `local-proxy-20261208-144230-udp-matrix-baseline-1`,
`local-proxy-20261208-144420-udp-matrix-optimized-1`,
`local-proxy-20261208-144848-udp-256-baseline-1`, and
`local-proxy-20261208-144949-udp-256-optimized-1`, under `build/`. Incomplete runs
retain `udp-matrix-progress.json`, not a successful `results.json`.

## Historical verification outcome

Both applications built in Release and Debug without compiler warnings. CTest
`unit` and `shutdown` passed in both configurations, including 20 consecutive
Release repetitions and 10 Debug repetitions. The unit executable passed
**23,106 checks** in each configuration and checks
pbuf ownership/order, delayed Wintun/stop wakeups, ready-queue cancellation,
more than 600 socket registrations and IPv6 fragment identity/expiry behavior.
No Wintun adapter or network traffic is created by those C++ suites.

The final live matrix passed serially:

- Release silent: three 256+256-flow benchmark repetitions, plus
  1,024 TCP + 1,024 UDP flows with authentication.
- Debug silent: 256+256 flows with authentication and delayed TCP readers.
- Release and Debug console: 64+64 flows; Debug included authentication.
- Every live run checked IPv4/IPv6 TCP/UDP payloads, half-close, fragmentation,
  receive bursts, ICMP control-failure delivery, graceful exit, adapter/event
  removal and NetworkList restoration. Silent live runs had empty stdout/stderr.
- Release/Debug silent `--help` returned 0 and an invalid option returned 1,
  both without stdout/stderr.
- Isolated Python syntax validation and `git diff --check` passed. The lwIP
  submodule, port/options and generated adaptation inputs remain unchanged.

## Measurement methodology and limitations

Artifacts, stdout/stderr and `results.json` are saved in
`build/local-proxy-<timestamp>-<label>/`. CPU is the difference of the tested
bridge process's kernel+user execution time from `GetProcessTimes`; newer result
files also report the two components separately. Python, the local SOCKS fixture
and other processes are **not** included. Memory values are end-of-phase private
commit (`PrivateUsage`) and working set, not peaks or whole-system RAM usage.

Phases are empty idle, idle with all flows established, 32 KiB of echo on every
TCP flow, warm idle, bulk TCP echo with half-close, then UDP fanout. With 256 UDP
flows and 64 rounds, the measured fanout sends and receives 16,384 datagrams;
each has a 3,016-byte application payload and exercises IP fragmentation at the
adapter's 1,500-byte MTU.

Run several serial baseline/optimized repetitions on the same machine, binary
configuration and workload. Process times are quantized (about 15.625 ms in these
runs), so a zero in a short idle phase does not prove zero CPU. For short UDP
phases, one or two ticks are also a material fraction of baseline CPU; interpret
reported ratios with the repeated-sample ranges, not as precise percentages. The Python
reflector, client scheduling, Windows services, allocator reuse and background
load affect wall time and memory. In particular, loopback results are not a WAN
throughput or latency claim. No sampled CPU profiler was used for these
historical measurements. Current-host profiling and function attribution are
recorded separately in [UDP_DIAGNOSIS.md](UDP_DIAGNOSIS.md). Kernel/user
process-time components alone do not identify a
particular Windows API or callback as the source of a regression.

The test does not exhaust system resources and does not establish behavior at
arbitrarily large flow counts. Preferred-default routing and real Windows
logoff/shutdown are separate test scenarios, not covered by this fixture.
