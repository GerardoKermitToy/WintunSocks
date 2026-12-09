# UDP CPU and timeout investigation — current hardware

## Status

The hardware changed during 2026-12-08. Previous-host measurements in
[PERFORMANCE.md](PERFORMANCE.md) are historical and are **not current performance
claims**. In particular, the old 3–13× ordinary-UDP CPU regression does not
reproduce as that comparison on this host.

No speculative C++ optimization from this investigation is retained: the
original IOCP data plane was restored after the measured candidates failed to
provide a balanced improvement. Existing TCP copy/memory optimizations and
dynamic UDP/fragment indexing remain unchanged.

Three experiments were rejected rather than kept as hidden trade-offs:

- Removing the post-progress drain pass reduced empty iterations but did not
  provide a balanced CPU improvement in the combined matrix. The original
  event-loop logic was restored; see the second candidate's measurements below.

- Batching Wintun publication in allocation order improved some ordinary UDP
  cases, but increased fragmented IPv4 CPU. The batch implementation and its unit
  tests were removed from the working tree; artifacts remain under ignored
  `build/udp-rejected-batching/` and the associated measurement directories.
- Queuing every UDP send until the Wintun input drain completed did not eliminate
  the stall and added allocations. The established-flow shared-buffer fast path
  was restored.

There are no new timers, payload queues, threads or count/byte quotas.

The timeout is **diagnosed but not eliminated in this investigation**.
It is a confirmed missed-wakeup defect in the supplied Wintun 0.14.1 DLL/driver.
The DLL, signed driver, lwIP submodule, port/options and generated adaptations
were not replaced or modified. No production code inspects opaque Wintun session
fields. No keepalive, fake packet, receive retry-until-success, timeout inflation,
busy wait or periodic all-socket polling was added to hide the defect.

This investigation does **not** claim that the user's requested UDP regression
fix has been delivered: the old-host comparison is no longer applicable, no
balanced new CPU change survived verification, and the independently confirmed
timeout requires a corrected signed Wintun dependency.

## Current environment and comparison inputs

- Windows 11 Enterprise x64, build 26300.
- CPU: 8 cores / 16 logical processors.
- Visual Studio 2026, MSVC 19.51; optimized x64 Release, static runtime.
- Python 3.14.6; loopback-only SOCKS reflector, never an external proxy.
- Both Wintun interface MTUs independently checked at 1500.
- Supplied `wintun.dll`: Authenticode valid, signer WireGuard LLC;
  SHA-256 `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce`.
- CPU = tested process kernel + user time; Python/reflector CPU is excluded.
  Private commit and working set are end-of-phase samples, not peaks.

Preserved executables:

| Version | SHA-256 |
| --- | --- |
| Original pre-optimization baseline | `97aa8eb9ead8983a02e9c7f92eac27fb2e250567bbed052905db5e4fa86d151c` |
| IOCP version before this investigation | `b69634b8a968fe85b348358ed0d9f84bb29a6b9bd33c0e75dbc582000de7715f` |

Each result records executable/fixture/Wintun SHA-256, CPU model, logical CPU
count, Windows build, Python version, PID and monotonic phase timestamps. Profiled
runs also identify the WPR profile. Old result files without CPU-model metadata
must not be automatically combined with current-host results.

### Initial same-host control (512-byte payload)

Three fresh-process repetitions per executable; 128 UDP associations per family,
256 measured rounds = 32,768 request/reply echoes per family. IPv4 precedes IPv6;
256 established TCP flows remain idle. No profiler or diagnostic relay counters
were enabled. Version order was reversed in repetition 2. The candidate here included output batching, which was subsequently rejected.
Its symbolized Release binary differs from the final standard Release series.

| Version | IPv4 CPU seconds, median [min–max] | IPv6 CPU seconds, median [min–max] |
| --- | --- | --- |
| Original baseline | 3.047 [2.359–3.250] | 2.844 [2.438–2.891] |
| Before this investigation | 1.594 [1.234–1.672] | 1.500 [1.438–2.062] |
| First candidate | 1.281 [1.250–1.328] | 1.219 [1.172–1.297] |

All nine control runs passed payload/burst/ICMP checks, silent output, graceful
exit, adapter/events removal and exact NetworkList snapshot restoration. These
controls show why the old host's ratios must not be reused. They do not certify
combined-size workloads as reliable. Ranges are material; median differences are
not a statistical significance or a WAN throughput claim.

Artifacts: `build/udp-new-comparison-20261208-155420/ledger.json` and
`build/local-proxy-*-udp-new-<original|before|candidate>-<1|2|3>/results.json`.

The rejected batching version's extended comparison is retained under
`build/udp-final-comparison-20261208-161856/`. It completed two of three combined
runs per version; the other two attempts timed out (one before, one candidate).
For completed fragmented IPv4 phases, candidate CPU median rose from 1.508 to
2.008 seconds (+33.2%). That result overruled its smaller-packet improvements;
it is not the final implementation or a successful reliability fix.

### Second candidate: drain-pass removal, also rejected

A second standard-Release series removed only the post-progress drain pass,
without output batching. These are **candidate evaluation numbers, not the
current restored application's measurements**. Three of three candidate combined
runs completed; two of three before runs completed, while before repetition 2
failed at 64-byte IPv4 round 205, flow 127. The matching completed phase samples
are retained, with their unequal sample counts explicitly reported.

| Payload | Family | Before CPU s, median [range], n=2 | Candidate CPU s, median [range], n=3 |
| --- | --- | --- | --- |
| 64 | IPv4 | 1.094 [0.922–1.266] | 1.250 [1.094–1.438] |
| 64 | IPv6 | 1.195 [1.125–1.266] | 1.422 [1.266–1.453] |
| 512 | IPv4 | 1.320 [1.266–1.375] | 1.422 [1.172–1.594] |
| 512 | IPv6 | 1.320 [1.094–1.547] | 1.594 [1.578–1.625] |
| 1400 | IPv4 | 1.508 [1.344–1.672] | 1.578 [0.938–1.594] |
| 1400 | IPv6 | 1.391 [1.234–1.547] | 1.594 [1.266–1.734] |
| 3016 | IPv4 | 1.789 [1.531–2.047] | 1.906 [1.703–1.953] |
| 3016 | IPv6 | 1.898 [1.828–1.969] | 1.609 [1.547–1.750] |

The wide ranges, unequal sample counts and unsuccessful run prohibit a universal
or statistically significant percentage claim. Nonetheless, this series did not
justify retaining the proposed CPU optimization. Passing its three candidate
runs does not negate the separately confirmed Wintun race.

Artifacts: `build/udp-final-comparison-20261208-162907/verified-comparison.json`.
The independently verified ledger selects the exact timestamped run directories,
checks executable/fixture/Wintun/environment identities and retains every failure.
The draft `ledger.json`/`summary.json` in that directory selected older similarly
named directories and **must not be used**; `verified-comparison.json` is the
corrected source of truth. No workload runs were retried for that correction.

## CPU profiling

An initial WPR `CPU` recording included context-switch/ready-thread stack walks.
The sampled stacks exposed significant profiler cost (`EtwpTraceStackWalk` and
related routines); its timings are **not** used to claim application performance.
The retained `tests/udp_cpu.wprp` records process/thread/image rundown and sampled
CPU stacks only, without per-context-switch stack collection.

The lightweight before-fix trace, resolved using matching local application PDBs
and public Microsoft symbols, attributed approximately these inclusive sample
shares across the recorded UDP interval:

| Call path | Inclusive sampled share |
| --- | ---: |
| `send` / `WSPSend`, mostly kernel loopback UDP send/receive work | 42.0% |
| `SocketNotifications::wait` | 13.4% |
| `GetQueuedCompletionStatusEx` | 9.9% |
| `recv` | 7.5% |
| `transport_checksum` | 3.7% |
| Wintun `SetEvent` output path | 2.0% |

Inclusive entries overlap and must **not** be summed. The profile is for local
loopback traffic, not an estimate of production WAN costs. No evidence supported
blaming `ProcessSocketNotifications` registration as the dominant steady-state
cost. The measured candidates were not retained; the event-driven design and its
post-progress drain pass remain unchanged.

Artifacts: `build/local-proxy-20261208-154519-sampled-before/cpu.etl`,
`build/udp-sampled-before-resolved.html`. The trace/export remains local. Private
project binaries, PDBs and traces were not uploaded; only standard Windows symbol
identities were sent to Microsoft's public symbol server.

To reproduce with function symbols, configure a separate optimized build:

```powershell
cmake -S . -B build/profile -G "Visual Studio 18 2026" -A x64 '-DCMAKE_CXX_FLAGS_RELEASE=/O2 /Ob2 /DNDEBUG /Zi' '-DCMAKE_C_FLAGS_RELEASE=/O2 /Ob2 /DNDEBUG /Zi' '-DCMAKE_EXE_LINKER_FLAGS_RELEASE=/DEBUG /INCREMENTAL:NO /OPT:REF /OPT:ICF'
```

```powershell
cmake --build build/profile --config Release --parallel
```

```powershell
python -I -W error::SyntaxWarning .\tests\local_proxy.py --executable .\build\profile\Release\wintun-socksw.exe --udp-matrix --udp-payload-sizes 512 --udp-rounds 256 --bytes 1048576 --seconds 1 --cpu-profile --label cpu-samples
```

WPR uses a unique instance name and stops only its own successful recording. A
failed start does not cancel another recording. ETL generation runs only around
the UDP phase; adapter setup, TCP warmup and cleanup are outside it. Dynamic PDB
generation at merge is skipped. Comparative timing must run separately, without
`--cpu-profile` or `--diagnostics`.

## Confirmed timeout mechanism

The failure reproduced on both IPv4 and IPv6 and at 64 and 512 bytes, not just
1400-byte IPv4 or fragmentation. Reordering UDP work into a queue and batching
Wintun output did not eliminate it; the queue experiment was not retained.

Evidence during the reproduced 64-byte IPv6 stall:

- The local SOCKS reflector received and reflected the complete workload.
- Application counters remained `udp_up=130048`, `udp_down=130048`; the affected
  relay socket had no unread datagram. The bridge continued its maintenance
  passes, so this was not an application event-loop deadlock.
- The Wintun input ring was empty (`Head=Tail=3947424`).
- The output/driver-receive ring remained **nonempty** for the client's full
  20-second receive timeout: `Head=3909992`, `Tail=3910108`, `Alertable=1`.
  The 116-byte difference is exactly the aligned slot for a 64-byte IPv6 UDP
  reply: 40 + 8 + 64 packet bytes + 4 ring-header bytes.
- On the receiving Windows client, `FIONREAD=0` and `select` reported no readable
  data: the original response was not already buffered at the client.
- A single unrelated request on another flow released the **original matching
  response** immediately. The test stayed failed; recovery was diagnostic only.

Read-only ring probes were compiled only into an isolated diagnostic build for
the verified x64 0.14.1 DLL, then removed from the source tree. They are not a
supported API, production workaround or dependency on an opaque structure.

Reproduction artifacts:

- `build/local-proxy-20261208-161439-udp-ring-diagnostic/` — stable nonempty ring,
  counters and client recovery; IPv6 64 bytes, measured round 485, flow 127.
- `build/local-proxy-20261208-160342-udp-stall-diagnostic/` — IPv4 64 bytes,
  warmup round 1, flow 127; same recovery pattern.
- Earlier failures and successful diagnostic runs remain under `build/`; no
  failed run was converted into a success or replaced by retries.

This matches the upstream Wintun fix
[`ec0a6b98456fe1ba52567bb2add4bbf5f64315a1`](https://git.zx2c4.com/wintun/commit/?id=ec0a6b98456fe1ba52567bb2add4bbf5f64315a1):
**“driver: fix missed-wakeup race in ring buffer Alertable signaling.”** The patch
adds a full memory barrier between the producer's Tail store and Alertable load,
and between the driver's Alertable store and Tail load. Without both sides'
store/load ordering, each can observe the other's old state and the driver can
sleep with no pending notification despite a published packet.

As checked on 2026-12-08, [the official download page](https://www.wintun.net/)
still advertises the signed 0.14.1 package; it does not advertise a newer signed
release containing this commit. A permanent fix requires a trusted signed Wintun
DLL **and driver** containing the upstream correction. Rebuilding only this
application, adding a fence outside the DLL, increasing receive timeouts or
changing socket readiness cannot establish that fix. Installing unsigned kernel
code, patching executable memory or reaching into the opaque session was not
attempted. **Combined-workload reliability remains blocked on that dependency.**

## Verification

These restored IOCP sources were rebuilt and checked again after rejecting the
candidates. The rebuilt silent executable SHA-256 is
`071185d1083c277614ac3d72880a8bc7d9ac63887fb7a6bc188e82824bea5354`; its `.text`
and `.data` section hashes exactly match the preserved before executable, even
though the whole PE hash changes on rebuild. This is not a new CPU-fix binary.

Release and Debug builds complete without warnings; both `unit` and `shutdown`
pass ten consecutive repetitions per configuration. `unit-tests` passes **23,106
checks**; no batching implementation or extra ring capacity remains in the final
application. The fixture helper suite passes five tests without adapters or
network traffic.
It checks exact payload/round identity, error context, local-only relay
validation/counters and recorder ownership/failure paths.

The fixture now saves `run.json`, application stdout/stderr and optional relay
counters on exceptional exits, and still verifies graceful shutdown and exact
NetworkList restoration; only fully successful runs create `results.json`.
Exceptions/cleanup errors are never counted as successful repetitions. Some
initial WPR runs (before `-skipPdbGen`) failed adapter-removal cleanup and remain
recorded as failures, not silently discarded successful measurements. The three
profiles left by those runs were subsequently removed through the application's
normal stale-owner checks, not a registry-name sweep. Before/after snapshots
verified that only those three profiles and three corroborating unmanaged
signatures changed; unrelated records were identical. Artifacts:
`build/udp-owned-profile-cleanup/`.

Additional live checks passed serially:

- Restored final Release silent: 128 TCP + 128 UDP flows, authentication, 8 MiB
  TCP per family and 32 mixed-family fragmented UDP rounds; exact cleanup and
  empty stdout/stderr verified (`local-proxy-20261208-163711-restored-final`).
- Before the candidate was rejected, Debug silent authentication/backpressure
  (256+256 flows) and Release console authentication/backpressure (64+64 flows,
  32 MiB TCP per family) passed. Those are candidate checks, not a replacement
  for testing the restored final executable.
- The bundled sampled-only WPR profile with a unique instance passed a live
  smoke test at 64+64 flows and saved its ETL without dynamic PDB generation
  (`local-proxy-20261208-163438-final-profile-smoke`). This short recorded run is
  a tooling check, not a performance comparison.

At the end, no test bridge processes/adapters or packet-monitor filters remained.
The Wintun DLL hash/signature and lwIP inputs were unchanged; `git diff --check`
and local Markdown-link validation passed. Successful short tests do not certify
combined UDP reliability with the unfixed driver.
