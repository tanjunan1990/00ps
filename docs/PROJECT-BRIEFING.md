# volatile-tripwire (userspace tool) — project briefing

> **Historical, marked 2026-09-25.** This describes the **obsolete userspace
> tool**, which was built on bcc/eBPF and ran as a process. It was superseded by
> the kernel module `tripwire_lkm.c`, which uses no eBPF and has no userspace
> component. Nothing described here is on the current build path.
>
> Kept because its audit findings, and the LiME result in
> [HISTORICAL-VALIDATION.md](HISTORICAL-VALIDATION.md), remain relevant to the
> problem. For current state read [REQUIREMENTS.md](REQUIREMENTS.md) and
> [IMPLEMENTATION-BASELINE.md](IMPLEMENTATION-BASELINE.md); for the map of all
> documents see [README.md](README.md).

> Scope clarification, 2026-09-23: the project owner's intended objective is
> **accurate detection and deterrence of volatile data acquisition**, not only
> detection and alerts. This is an intended outcome, not a verified capability.
> See [requirements and scope record](REQUIREMENTS.md). The implementation
> description and limitations below remain distinct from that objective.

> Updated detection: coverage defaults to 10%; a separate successful-read rule
> detects ≥5 external process targets across ≥3 known lineage groups, with
> ≥64 KiB distinct bytes per PID and ≥1 MiB total within 60 seconds.
> See [partial-memory detection](PARTIAL-MEMORY-DETECTION.md) for current behavior,
> limitations and validation. Older timing and batching examples below predate this change.

Source-audited 2026-09-20. Application version: `1.0.0`; event record version: `3`.
This describes the implementation in `volatile-tripwire/`, including its limits.
The supplied briefs are project design notes; no university marking rubric or
original assignment handout was found in this code workspace.

Read [BEGINNER-GUIDE.md](BEGINNER-GUIDE.md) for the lesson and presentation script,
[SOURCE-AUDIT.md](SOURCE-AUDIT.md) for discrepancies and code pointers, and the
[README](../../code/volatile-tripwire/README.md) for operation. Earlier EC2 measurements
are preserved separately in [HISTORICAL-VALIDATION.md](HISTORICAL-VALIDATION.md).

## 1. Purpose and assignment framing

The research question is: **can a Linux host recognize acquisition-like activity
without knowing the collector's program name?**

The tool observes selected routes to memory, process information and network
connection state. It records who accessed them, how much memory was covered and
which rules fired. It does not collect a memory image or analyze one.

It can be presented as an anti-forensic awareness experiment: an investigator's
live collection can itself be observed. Its defensive use is auditing unexpected
bulk access to volatile information on a monitored Linux server. By default it
logs only; optional CPU throttling interferes with execution but does not erase
evidence. It cannot infer whether an investigator or administrator is authorized.
Targeted theft of a small secret is outside its bulk-acquisition focus.

## 2. What is distinctive, and what is not established

The proposed contribution is the combination of:

1. Memory coverage normalized to a modeled real extent, including kcore layout
   reconstruction instead of its misleading apparent file size.
2. Attribution to a session root so helper programs can contribute together.
3. Three evidence tiers: unusual open, streaming projection and weighted coverage.
4. Explainable records containing the measured evidence and active thresholds.

Do not claim that eBPF, behavioral detection, or watching kcore is itself new.
Aqua already documents a [Tracee kcore-read rule](https://avd.aquasec.com/tracee/privilege-escalation/trc1021/).
This is a defensible project contribution, not a verified claim of worldwide
research novelty. A literature comparison and broader evaluation are still needed.
Microsoft's [AVML](https://github.com/microsoft/avml) uses the three whole-machine
interfaces this project watches, giving the experiment a concrete use case.

## 3. Architecture

```text
collector opens a recognized path / makes a watched syscall
    ↓
eBPF probes: classify, track descriptors, attach session root, count returns
    ↓  perf buffer (memory reads usually batched at 4 MiB)
Python Runner: convert timestamps and dispatch events
    ↓
Engine → identity check / streaming arithmetic / periodic category scoring
    ↓
JSONL log + optional terminal or systemd journal output
```

`bpf/probes.c` contains 35 tracepoint declarations and one separately attached
setsid return probe. Missing syscall tracepoints are pruned and reported at
startup, so the active count depends on the host. The detector excludes its own
TGID. bcc compiles and loads the C at runtime; Python holds the policy.

Paths are classified from the syscall's supplied string, not a resolved kernel
file identity. Only recognized absolute spellings count. Relative paths,
aliases and descriptor inheritance/duplication are important limitations.

## 4. Observations versus conclusions

| Category | Observation actually collected |
|---|---|
| Memory | Positive returned byte counts from watched reads/transfers on tracked descriptors; also requested mmap ranges at syscall entry |
| Process | Successful readable opens of selected metadata; readlink attempts at entry, even if they fail |
| Network | First positive read of each tracked table descriptor; send attempts on tracked SOCK_DIAG sockets |
| Module | init_module/finit_module attempts, not verified successful loads |

The four memory path families are `/dev/mem`, `/dev/crash`, `/proc/kcore` and
`/proc/<pid>/mem`. These are **not all Linux memory-acquisition routes**.
For example, [process_vm_readv](https://man7.org/linux/man-pages/man2/process_vm_readv.2.html)
and [ptrace](https://man7.org/linux/man-pages/man2/ptrace.2.html) can read another
process's memory and have no probes here. Kernel-module acquisition is another gap.
Partial memory captures can be useful evidence. The detector now uses 10% coverage
and a separate cross-process successful-read rule; neither proves malicious intent.

## 5. The three tiers

### Early: unusual whole-machine memory open

A successful readable open of `/dev/mem`, `/dev/crash` or `/proc/kcore` is sent
to Python. If enabled, Python optionally throttles the leaf first, then resolves
`/proc/<leaf>/exe`, hashes it and checks the allowlist. Unknown or unidentifiable
executables produce `volatile_acquisition_suspected`, tier `early`.

Pinned entries require canonical path and SHA-256. Path-only entries are also
accepted, with a startup warning. Matching says nothing about authorization of a
particular invocation. For a script, the executable can be its interpreter.
Allowlisting suppresses only this tier; it does not suppress the next two.
The event is asynchronous: zero bytes read before notification is not guaranteed.
Checks are deduplicated per root, leaf and door until that lineage is removed,
not retried on the normal alert cooldown.

### Streaming: a projection from observed memory ranges

For each actor and whole-machine target, `StreamTracker` merges unique byte
ranges in a burst. It fires inline during event handling when all hold:

- Unique bytes ≥ min(64 MiB, target extent).
- Merged disjoint ranges ≤ 8.
- Projected full-target time ≤ 60 seconds by default.

```text
rate = unique burst bytes / (last event time − first event time)
projected time = target extent / rate
```

Zero elapsed time passes the projection test. A gap **greater than** 2 seconds
between recorded ranges resets the burst on the next record. The tier emits
`volatile_acquisition_in_progress`, tier `streaming`, with one event per
actor/target/cooldown. It does not require a second category.

The run count describes the merged result, not temporal read order: backwards
or out-of-order adjacent reads can also count as one run. Fast legitimate partial
reads can meet the rule. mmap requests feed this tier too, so it is not proof of
successful copying. The tier has no independent maximum burst duration.

### Confirmed: weighted evidence at the periodic tick

| Category | Hit condition | Weight |
|---|---|---|
| Memory | ≥10% modeled coverage of any one whole-machine target | 2 |
| Memory | ≥10% modeled coverage of a process memory target, with no whole-machine hit | 1 |
| Process | Breadth ≥70% AND at least one sensitive artifact, OR ≥20 deep PIDs | 1 |
| Network | ≥2 distinct table types OR ≥1 SOCK_DIAG send event, even unconfirmed | 1 |

Memory contributes once, not once per target. At a default one-second tick,
weight ≥2 emits `volatile_acquisition_detected`, tier `confirmed`.
`--sensitive` lowers required weight to 1. “Confirmed” names a threshold result,
not proof of malicious intent or a successfully saved forensic image.
Confidence labels are fixed policy labels, not calibrated probabilities.

The normal window and confirmed/streaming cooldowns default to 60 seconds.
**Memory expiry is approximate:** contiguous journal appends refresh the timestamp
of the entire run. Old bytes can remain counted beyond 60 seconds. Process
breadth divides distinct touched PIDs by max(current live count, touched count, 1),
which avoids ratios above 100% but is not a full census of the historical population.

## 6. Memory sizes and interval arithmetic

`/proc/iomem` supplies top-level System RAM ranges for `/dev/mem` and `/dev/crash`.
For process memory, `/proc/<pid>/maps` is snapshotted when the first memory event
for that actor/target is handled, not at open. It is retained thereafter.

For kcore, the code parses little-endian ELF64 PT_LOAD headers. It hypothesizes
`K = segment virtual start − physical RAM range start`. Under each K, a segment
contributes only if at least 99.9% of it fits System RAM. The best hypothesis
must explain at least 90% of RAM. Accepted pieces are translated to file offsets:

```text
file offset = segment file offset + (physical address + K − segment virtual start)
```

This avoids choosing a huge unrelated segment merely because it overlaps RAM.
It is a layout heuristic, not a universal proof about every kernel. On failure,
kcore falls back to unique offsets divided by total RAM and can over-report.
Confirmed target evidence marks degradation; streaming evidence currently does not.

Intervals are half-open: `[0,100)` means 100 bytes. Reading `[0,100)` then
`[50,150)` covers 150 unique bytes, not 200. Known extents clip away holes.
Targets remain separate to avoid adding the same RAM accessed through two doors.

## 7. Attribution, logging and response

Startup walks the process tree to the nearest session-leader ancestor; fork
inherits the root and successful setsid makes a new root. Missing setsid attachment
warns and degrades attribution. A root is a grouping heuristic, not a person:
unrelated commands in one session can be combined. Root names are captured when
an event record is first built, so short-lived roots can already be gone.

The event includes timestamp, tier, actor, reasons, evidence and configuration.
JSONL logging appends one object per line, flushes and fsyncs it. The logfile is
mode 0600; this is not tamper-proof evidence against root. `--foreground` adds
terminal output, `--plain` changes rendering, and `--tail` reads then exits.
The installed service echoes detections to the systemd journal too.

With `--throttle`, a shared cgroup gets `cpu.max = 5000 100000` at defaults:
5% of one CPU shared by its members. The leaf is moved before identity checking
and released if allowlisted. Expiry and restoration depend on Python continuing
to run; a crash or SIGKILL can leave processes capped indefinitely. Descendants
inheriting the cgroup are not individually tracked for restoration. This is
neither a read blockade nor root-resistant containment. See the
[kernel cgroup documentation](https://docs.kernel.org/admin-guide/cgroup-v2.html).

## 8. Validation status and remaining work

The 2026-09-20 local review read every maintained source file, test and packaging
script. All **96** existing pure-logic tests passed. Small synthetic checks
reproduced approximate expiry, reverse-order streaming, unconfirmed SOCK_DIAG
scoring, mmap-to-streaming routing and retained expired network state.
Live BPF attachment, acquisition timing and cgroup operation were not rerun on
this macOS workspace. Earlier EC2 results remain historical reports.

Before presenting measured accuracy or latency, preserve a reproducible Linux
run: kernel/tool versions, effective config, raw logs, workload commands and
repeated timings. Include benign bulk reads as well as acquisition, and explain
that threshold labels cannot determine permission or intent.

Priority limitations to disclose: unobserved paths/APIs; attempted operations
counting as successful evidence; approximate memory expiry; incomplete descriptor
lifecycle tracking; PID/thread attribution races; degraded kcore over-reporting;
state cleanup gaps; asynchronous latency; and crash-unsafe throttle cleanup.
See the audit for exact source locations and verified examples.
