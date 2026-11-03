# volatile-tripwire — history

> **Historical.** Everything below describes `volatile-tripwire`, the **obsolete
> userspace tool** — Python plus bcc/eBPF probes, run as an ordinary process. It
> was superseded by the kernel module `tripwire_lkm` (`tw_main.c`,
> `tw_policy.h`, `tw_attrib.c`, `tw_canary.c` in the repository root). Stealth
> decided it: the userspace tool ran as a process and appeared in `ps`.
>
> The seven documents condensed here — `PROJECT-BRIEFING.md`, `SOURCE-AUDIT.md`,
> `PARTIAL-MEMORY-DETECTION.md`, `HISTORICAL-VALIDATION.md`, `BEGINNER-GUIDE.md`
> and the two design specifications under `superpowers/specs/` — were removed
> from the working tree. Their **full text remains in git history**, in the
> commit immediately before this file was added. The proposal, the full
> validation notes and the briefing are also preserved as primary sources under
> [`history/`](history/README.md), so the report can cite them without leaving
> this repository.

## What the tool was

Source-audited 2026-09-20; application version `1.0.0`, event record version `3`.
The research question: can a Linux host recognise acquisition-like activity
without knowing the collector's program name? It declared 35 tracepoints plus a
separately attached `setsid` return probe, and wrote JSONL records; log-only by
default, with optional experimental CPU throttling.

It watched four memory path families — `/dev/mem`, `/dev/crash`, `/proc/kcore`,
`/proc/<pid>/mem` — plus process metadata and network state. Those four are
**not** all Linux memory-acquisition routes: `process_vm_readv` and ptrace had no
probes, and kernel-module acquisition never traversed them. Its three tiers were:

- **early** — a readable open of a rare door by an executable not on the
  allowlist;
- **streaming** — a burst of unique ranges: ≥ min(64 MiB, target extent), ≤ 8
  merged runs and a projected full-target time ≤ 60 s;
- **confirmed** — weighted categories at the periodic tick; whole-machine memory
  weighs 2, other categories 1.

## Experimental results (EC2)

> These are **reported prior EC2 observations, not measurements reproduced in the
> 2026-09-20 review**. No raw benchmark dataset and no complete run
> configurations are present in this checkout. **Keep the original logs,
> commands, binary versions, kernel version and configurations with the
> assignment if these claims are made.**
>
> All runs below were on a live Ubuntu EC2 instance with ~2 GiB RAM and kernel
> 6.17.0-1017-aws (the 2026-09-18 specification records 1.94 GiB). Figures are
> quoted as the sources state them.

### LiME — NOT CAUGHT (the motivating result)

On the EC2 test box, the LiME acquisition tool was **not caught**. LiME is a
kernel module: it copies memory from inside the kernel and never uses
any of the four watched interfaces, so nothing passed the observation point.
Loading a kernel module and doing nothing else produced no report and no record
at all; the load surfaced only as a footnote on a report that fired for another
reason. The machine retained structural traces (tainted flag 12288, out-of-tree
and unsigned bits set; lime still resident; loaded outside `/lib/modules/`) and
LiME's own source uses `kernel_write` and `kernel_sendmsg`, both observable, so
the gap was judged closable. That gap is the substance of the current project.

### AVML — CAUGHT

```
actor lineage : pid 44836  sudo ./avml acquire memory.lime
worked by     : pid 44837  avml    memory    405 event(s)
HIT memory:
    /proc/kcore   coverage 0.806  (1682567167 of 2086596608 bytes, 2 runs)
```

A real third-party tool, never referenced anywhere in the code, detected purely
by measurement. It cleared the 0.80 threshold by 0.006 — the validation notes
call this the strongest available argument that the default threshold was too
tight, and the kind of thing only a test against a real tool reveals. The
"skipped about 19%" reading of this record is not established; see the
corrections below.

### The built-in self-test — CAUGHT, all three categories

```
coverage 1.000  (2086596608 of 2086596608 bytes, 4 runs)
breadth 1.000   (124 of 124 processes, 124 deep)
network: 6 tables + 1 confirmed sock_diag dump
```

Three separate short-lived helper processes, all correctly attributed to the
single shell that launched them, confirming lineage attribution. Coverage of
exactly 100% confirms the interval arithmetic was exact, including across four
discontinuous chunks read out of order.

### needrestart — FALSE POSITIVE under `--sensitive`

```
namespaces hit : process  (1 of 1 required)
actor lineage  : sudo apt install -y git build-essential linux-headers-...
worked by      : needrestart   process   900 event(s)
breadth 0.985  (133 of 135 processes), 133 deep
```

`needrestart` runs automatically after package installs and inspects every
running process, reading `exe`, `environ`, `cmdline`, `status`, `stat` and `cwd`.
That is structurally indistinguishable from harvesting the process list: the
behaviour is the same act, only intent differs, and intent is not visible from
the kernel. Verified silent under the default 2-of-3 rule and firing under
`--sensitive`.

### AVML against the rare-door allowlist — CAUGHT EARLIER

With the allowlist empty, under default settings, the early warning fired on the
**open** — before AVML had read a single byte — naming program `avml`
(PID 123209) running `/home/ubuntu/avml-test/avml`, and under the default 2-of-3
rule that previously missed AVML entirely. Adding AVML to the allowlist
(`volatile-tripwire --hash ./avml`) and repeating it produced **zero early
warnings**, while leaving it fully subject to the completeness rule.

### The throttle, against real AVML

```
baseline:            9.19 seconds
with --throttle:    33.77 seconds        (3.7x slower)
```

Afterwards the throttle cgroup was removed cleanly with nothing left capped. The
gap between this and the 24x measured on a synthetic pure-read loop is
instructive: AVML also writes a 2 GB file to disk, and a CPU quota does nothing
about I/O. Only the CPU-bound part can be throttled, so the effect against a real
tool is smaller than a microbenchmark suggests.

### The shape rule, against real AVML — CAUGHT AT 3.25% INSTEAD OF 86%

Run 2026-09-18 on the same box, with AVML added to the allowlist on purpose so
that the rare-door flag stays quiet and only the shape rule can speak.

| | Before | After |
|---|---|---|
| First record | none — AVML hit only memory, and memory alone did not fire | **in-progress tier at 0.106 s** |
| Memory taken at that point | — | **3.25%** (67,760,127 of 2,086,596,608 bytes) |
| What was observed | — | 2 unbroken runs, 638 MB/s, projecting 3.27 s to take all of it |
| Confirmed alert | missed entirely | fires at 11.1 s, 86.3% coverage, weight 2 |

The in-progress record arrives **105× earlier** than the confirmed one. The
confirmed alert firing at all is the weighting change, not the shape rule:
whole-machine memory is worth two, so it reaches the threshold alone. Under full
default settings all three tiers fire in order — early at the open, in-progress
102 ms later, confirmed 10.5 s after that.

### The false-positive checks — all four silent

| Case | What it did | Result |
|---|---|---|
| Scattered reader | 400 MB of kcore in random 1 MiB pokes — **6× more than the amount that flagged AVML** | silent |
| Slow sequential reader | 200 MB of kcore, contiguous, at ~5 MiB/s | silent |
| `ps aux` | broad routine process sweep | silent |
| `needrestart` | breadth 1.0, 115 deep pids | silent |

The scattered reader is the important one: it read six times the volume that
triggered the AVML alert and stayed quiet, because volume is not what the rule
measures. The `needrestart` check was verified not to be vacuous — the same run
under `--sensitive` fires with weight 1, proving it did perform the full process
sweep and that the weighting is what keeps it silent at the default.

### The splice bypass — found to be real, then closed

Before this work, `splice()` could move memory out of a watched file descriptor
without issuing a single `read()` syscall, so the byte accounting saw nothing.

```
64 MiB spliced out of /proc/kcore, zero read() calls
caught by the in-progress tier in 41 ms, at 1.63 GB/s
```

`sendfile` and `copy_file_range` turned out **not** to be usable routes on this
kernel — `sendfile` returns `EOVERFLOW` at kcore's high file offsets and
`EINVAL` on `/dev/mem`. Their probes were kept because they share the accounting
path and
cost nothing, but only `splice` closed a hole that was demonstrably open, and the
documentation should say so rather than implying three.

## Interpretation corrections

- An alert at 80.6% does not establish the final amount AVML captured; it is a
  snapshot when evaluated. The earlier conclusion that AVML skipped 19% is
  **not** established by that record alone.
- An open event is generated after a successful open. Asynchronous delivery and
  executable hashing mean the warning is **not guaranteed to arrive before
  reads**.
- The 390 ms synthetic read and the roughly 9–11 second AVML runs are different
  workloads; neither timing is a universal detection latency.
- A few silent examples do not establish a false-positive rate or zero false
  positives. Legitimate acquisition can satisfy every behavioral rule.
- "All four silent" cannot mean all tiers under an empty allowlist for programs
  opening kcore. The memory readers must be allowlisted, the early tier disabled,
  or the result limited to the streaming and confirmed tiers. The saved prose
  does not supply enough configuration detail to settle which.
- The old flat-count results predate weighted scoring; whole-machine memory hits
  now carry weight 2.
- A full memory self-test can trigger independently of process/network lineage
  correlation, so inspect root IDs and evidence rather than treating an alert as
  proof that all helpers were correctly grouped.
- Proposed kernel-output monitoring remains unimplemented and unvalidated; the
  presence of observable output functions does not prove reliable detection.

## Behavioral limitations found in the code

- **The memory window was not a strict sliding window.** Contiguous journal
  appends took the newest timestamp for the whole run with no age check, so
  400 bytes read at time 0 plus an adjacent 400 at time 70 reported 800 bytes
  inside a 60-second window; long runs kept much older evidence.
- **Streaming was a compactness/rate heuristic.** It stored no read direction,
  so descending adjacent records merged into one run; the rate used event
  timestamps rather than syscall durations, and a single timestamp passed the
  projection test automatically. A gap strictly greater than 2 seconds reset the
  burst; `mmap` could trigger streaming with **no successful byte reads**.
- **Path and descriptor tracking were incomplete.** Classification used the
  supplied absolute pathname rather than a resolved identity, so dirfd, relative
  paths, symlink aliases, alternate proc mounts and mount namespaces were missed.
  Descriptor maps were not inherited, updated on duplication or seeded for
  already-open descriptors, so PID/FD reuse could yield stale classification.
  `process_vm_readv`, ptrace, `preadv2` and io_uring had no probes.
- **Attribution and state lifetime had limits.** The session root could combine
  unrelated commands; PID reuse was not guarded by start time; the leaf list was
  capped at 256; expired network and module state was filtered at scoring but
  never removed from its deque; `_rare_checked` never expired and the hash cache
  never evicted.
- **Identity and throttling proved neither authorization nor containment.**
  readlink, stat and hash could race with exit or exec; only hash length was
  checked, not hexadecimal content. The shared throttle cgroup capped members
  together, children inherited it untracked, failed restoration was not retried,
  and a crash left processes capped.
- **Operator output and validation were narrower than their labels.**
  `render_plain` could call a process-memory percentage "the computer's memory"
  or label an early open as reading; `confidence: high` was a policy label, not a
  probability. Config loading was not schema validation, and `selftest.sh`
  continued after child failures.

## What the audit corrected

| Earlier claim | Actual implementation |
|---|---|
| Exactly four routes to memory; kernel monitoring cannot be bypassed from userspace | Four path families were watched, not all memory APIs or path spellings |
| Partial memory evidence is useless | Partial capture can be useful; near-completeness is a chosen heuristic |
| Two categories required | The confirmed score is weighted: whole-machine memory 2, other categories 1 |
| Two tiers and weighting were only proposed | Three tiers and weighting were implemented |
| Disabling one early feature restores all old behavior | Early and streaming switches are independent; flat scoring separately needs weight 1 |
| Program identity is never considered | Behavioral scoring ignores tool-name signatures; the early tier checks executable identity |
| Path and hash are always both mandatory | An omitted hash allows a weaker path-only entry, with a warning |
| Forward-moving read order is required | Run count is the number of merged disjoint intervals, independent of order |
| The warning arrives before any bytes are read | The open event is emitted first, but delivery, hashing and logging are asynchronous |
| Every affected kcore record is marked degraded | Confirmed memory targets carry `degraded`; streaming records do not |
| Process maps are snapshotted at open | Snapshot at the first handled memory event per actor/target |
| Metadata was read / the socket dump succeeded / the module loaded | Some signals represent attempts or opens, not successful content acquisition |

## The last behavior change — 2026-09-22

The detector stopped waiting for 80% coverage. `memory_coverage_threshold`
defaulted to **0.10** instead of 0.80, and a separate successful-read rule was
added: within one actor lineage and a 60-second window, at least **5 external
process targets across at least 3 known lineage groups**, with at least **64 KiB
distinct bytes per PID** and **1 MiB total**. Byte totals are distinct
virtual-address bytes per PID, not unique physical RAM. Both are behavioral
rules: **executable names, paths and hashes neither select nor exempt a reader.**
The rule fires on the next tick as `trigger.rule = cross_process_memory_reads`,
medium confidence, and never invokes identity matching or throttling.

The thresholds are initial policy choices, not calibrated rates. Legitimate
multi-process readers can qualify; reads below the floors, spread beyond the
window, split across sessions or aimed at too few groups still evade the rule.
On macOS 110 tests passed; Linux integration was not run.

## Design specifications (superseded)

The 2026-09-14 and 2026-09-18 specifications are **superseded design documents
for the same obsolete tool**. The first set the original frame: tool-agnostic
detection that never matches process names or command lines, attributing evidence
to a lineage root defined as the nearest session-leader ancestor. Its non-goals
included hiding from the examiner — the property that later decided its
replacement. The second added the streaming tier, the weighted whole-machine
memory score, and probes for `splice`, `sendfile` and `copy_file_range`.

## Teaching material (superseded)

`BEGINNER-GUIDE.md` was teaching material for the same obsolete tool, including a
presentation script. It covered Linux and live-forensics concepts, the watched
interfaces, coverage arithmetic and the three tiers. Its explanations remain
sound; the tool they describe does not.

## What was and was not verified

The 2026-09-20 review read every maintained source file; all **96** pure-logic
tests passed, and synthetic checks reproduced approximate expiry, reverse-order
streaming and retained expired network state. Live BPF attachment, Linux
installation, acquisition timing and cgroup operation were not rerun on the
macOS workspace. Before presenting measured accuracy or latency, preserve a
reproducible Linux run: versions, config, raw logs, commands and repeated
timings.
