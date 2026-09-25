# Volatile-Acquisition Tripwire — Design

> **Historical design, annotated 2026-09-20.** This records earlier design
> intent and reported experiments, not the current implementation contract.
> The documents it pointed to are themselves historical now. See
> [the documentation index](../../README.md) for what is current. Current code has three tiers,
> weighted confirmed scoring, 35 declared tracepoints and 96 logic tests.
> Memory maps are sampled on first handled memory activity; mmap/readlink/
> module/netlink entry events do not establish syscall success. Memory window
> expiry is approximate, streaming does not enforce forward read order, and
> independent switches control early/streaming/weighted behavior. Claims below
> of universal coverage, zero false positives, guaranteed early latency or
> guaranteed LiME-gap closure are design hypotheses, not established results.
> Earlier EC2 measurements were not rerun during this audit.

**Date:** 2026-09-14
**Status:** Approved for implementation
**Target platform:** Ubuntu Linux on EC2, run as root, bcc/BPF available
**Deliverable:** `sudo python3 tripwire.py` plus README and self-test

---

## 1. Purpose

Detect, from inside a running Ubuntu host, that someone is performing **live
acquisition of volatile data** — physical memory, the running process set, and
network connection state — and fire a non-destructive, log-only notification.

This is a proof of concept for an anti-forensic tripwire. It is built to be
*defensible and readable*, not fast and not stealthy.

### Non-goals

- No destructive or evasive response. Ever. The response hook is log-only by
  default and the interface is deliberately narrow.
- Not a rootkit. It makes no attempt to hide itself from the examiner.
- Not a performance-tuned production sensor. Where clarity and speed conflict,
  clarity wins.

---

## 2. Detection principle

Detection is **behavioural and tool-agnostic**. The tool never matches on
process names, tool signatures, or command lines. In a real deployment you do
not know what the examiner will run, and any signature list is one `cp` away
from useless.

Instead it detects the *structural act of acquisition*:

> systematic, near-complete, read-only enumeration of a volatile namespace by a
> single actor within a short time window.

There are a finite number of kernel interfaces through which volatile data can
leave a live host. The design watches **the interfaces**, not the tools.

Three namespaces are monitored. Each has a small, enumerable set of kernel
interfaces and a measurable notion of "how much of it did this actor take".

---

## 3. Actor attribution

### 3.1 Problem

Real live-response collectors are usually a shell script orchestrating many
short-lived child tools. `collect.sh` might invoke `cat`, `ss`, `ps`, and a
memory dumper as separate processes, each living milliseconds. Attributing
evidence per-pid would see four unrelated actors, each below every threshold,
and would miss the collection entirely.

Evidence must therefore be attributed to a **lineage root**, not a leaf pid.

### 3.2 Definition

**The lineage root of a process is its nearest session-leader ancestor.**

The session is the natural boundary for "one actor doing one thing": an
interactive SSH login is a session, a cron job is a session, a systemd service
is a session. Using the session leader prevents the two failure modes at either
extreme — per-pid attribution (too granular, misses orchestrators) and
walking all the way to pid 1 (too coarse, merges every actor on the box into
one).

### 3.3 Maintenance

The `pid -> lineage_root` map lives in a BPF hash and is maintained by four
mechanisms:

| Event | Action |
|---|---|
| startup seeding | Userspace walks `/proc`, resolves each live pid's root by following ppid chains until it reaches a pid where `pid == sid` (field 6 of `/proc/<pid>/stat`), and populates the map. |
| `sched_process_fork` | `map[child] = map[parent] ?: parent` |
| `sched_process_exec` | Root unchanged. Cached comm is refreshed. |
| kprobe `ksys_setsid` (on success) | `map[pid] = pid` — the process just became a session leader, so it starts a **new** lineage. |
| `sched_process_exit` | Entry removed. |

The `setsid` hook is not optional. Startup seeding is only correct for
processes that already exist; without the `setsid` hook, a new SSH login
forked from the long-lived `sshd` master would inherit `sshd`'s lineage root,
and every concurrent login on the box would be merged into a single actor.

### 3.4 Short-lived children

Every event is stamped **in the kernel, at event time** with:

- `root_pid` — the lineage root
- `leaf_pid`, `leaf_comm` — the process that actually did the work

This means a child that exits three milliseconds after it runs is still
attributed correctly; userspace never has to race to inspect `/proc` for it.

Userspace additionally caches `(root_pid -> comm, cmdline, first_seen)` the
first time it sees a lineage, so a fire record is still informative if the root
itself has since exited.

**Known limitation:** pid reuse within a single window can misattribute
evidence. Accepted for a PoC; documented in the README.

---

## 4. Namespace 1 — Physical memory

### 4.1 Interfaces

Read-only access to:

- `/dev/mem`
- `/dev/crash`
- `/proc/kcore`
- any `/proc/<pid>/mem`

### 4.2 Signal

A single lineage reads a near-complete fraction of the target's **real
extent**. The apparent file size of these nodes is never used — it is
meaningless for all four.

### 4.3 The countable extent

For each target, the tool computes a **countable extent**: a set of byte
intervals, in *that file's own offset space*, that correspond to real backing
data. The denominator is the total length of the countable extent. Every
observed read interval is clamped to the countable extent before being counted,
so the numerator can never exceed the denominator.

**`/dev/mem` and `/dev/crash`** — offsets in these nodes *are* physical
addresses. The countable extent is exactly the set of `System RAM` ranges
parsed from `/proc/iomem`, and the denominator is their sum (`ram_bytes`).

**`/proc/<pid>/mem`** — offsets are virtual addresses in the target's address
space. The countable extent is the union of mapped ranges from that pid's
`/proc/<pid>/maps`, snapshotted at `open()` time. Racy by nature: the target's
mappings can change under us. Documented, accepted.

**`/proc/kcore`** — the subtle one, and the one most likely to be got wrong.

kcore exposes the *kernel virtual* address space. It is enormous and almost
entirely sparse; the great majority of it is unbacked and reads as zero.
Computing coverage against kcore's apparent size produces numbers that mean
nothing.

The countable extent is derived from kcore's own ELF64 program headers:

1. Read kcore's ELF header and program header table.
2. The kernel direct map is a 1:1 mapping of physical memory, so for a
   direct-map segment `virtual = physical + K` for one constant `K`
   (`PAGE_OFFSET`). KASLR randomises `K`, so it must not be hardcoded. Recover
   it from the data: each (segment, RAM range) pair is a hypothesis for `K`.
3. Score each hypothesis by how much physical RAM it explains, counting **only
   segments that land essentially entirely inside System RAM** (99.9%, to
   absorb page-alignment slop).
4. Translate the RAM ranges through the winning `K` into kcore file offsets.

> **Correction, made during implementation.** This section originally said
> "select the `PT_LOAD` with the largest `p_filesz`". That is wrong: on x86_64
> the vmalloc region is a 32 TiB window and dwarfs the direct map, so the
> largest segment is vmalloc, not RAM.
>
> The first scoring function written here was wrong too, for a subtler reason.
> Scoring a hypothesis by "how many bytes of RAM do the segments cover under
> `K`" is won by *any* hypothesis that drags the 32 TiB vmalloc segment across
> the RAM ranges — a blanket that large covers all of RAM wherever you anchor
> it — so a wrong `K` ties with the right one and the winner is whichever the
> loop happened to see first. Requiring a segment to *fit inside* RAM rather
> than merely *overlap* it fixes this: a direct-map segment fits by
> construction, and vmalloc, vmemmap and kernel text never can.

The consequences are the point of the exercise:

- Bytes read from the vmalloc, vmemmap, or kernel-text segments contribute
  **zero to both numerator and denominator**.
- A tool that reads kcore end to end still scores ≈ 1.0, because it necessarily
  covers the RAM-backed intervals along the way.
- A tool that only pokes around in the vmalloc region scores ≈ 0.

**Degraded mode:** if program-header parsing fails (unexpected layout,
non-x86_64 memory model), the tool falls back to
`numerator = all bytes read, denominator = ram_bytes` and prints a loud
`DEGRADED` warning at startup. It does not silently produce a meaningless
number.

### 4.4 Coverage accounting

Coverage is a **merged byte-interval set per (lineage_root, target)**:
`coverage = covered_bytes / extent_bytes`.

A **memory namespace hit** occurs when *any single target* crosses the
threshold for a lineage. Coverage is never aggregated across targets: reading
40% of `/dev/mem` and 40% of `/proc/kcore` is not 80% of anything, and summing
them would double-count the same physical bytes reached by two paths.

Intervals are inserted with binary search and coalesced with their neighbours,
maintaining a running covered total. This handles both access patterns without
assuming anything about ordering:

- sequential `read()` — position advances implicitly
- `pread`/`lseek` — explicit, arbitrary, possibly descending offsets

### 4.5 Read accounting mechanics

File descriptors are classified into a namespace bucket **at `open()` time**,
so reads are pre-tagged and no path string matching happens on the read path.

- `openat` / `openat2` / `open` exit → classify the path in-kernel (bounded
  prefix match, plus a `/proc/<digits>/<artifact>` parse) → store
  `(tgid, fd) -> {bucket, target, pos, flags}`.
- Buckets are only counted when the fd was opened without `O_WRONLY`. Writing
  to `/dev/mem` is not acquisition. Flags are recorded in the evidence.
- `read` exit → interval `[pos, pos + ret)`, then `pos += ret`.
- `pread64` / `preadv` exit → interval `[off, off + ret)`, `pos` unchanged.
- `lseek` exit → `pos = return value` (the resulting absolute offset, so
  `SEEK_CUR` and `SEEK_END` need no special handling).
- `close` exit and process exit → entry removed.

The syscall **exit** return value is used everywhere. Never the requested
count — a short read would otherwise inflate coverage.

**`mmap` on a tracked fd** contributes `[offset, offset + length)` to coverage.
`mmap(/dev/mem) + memcpy` issues no read syscalls at all and would otherwise be
a silent hole. This is deliberately *optimistic*: it counts mapped extent, not
touched pages. Documented in the README as such.

### 4.6 Supplementary signal — kernel module load

`init_module` / `finit_module` are watched as a **weak supplementary
indicator**.

LKM-based memory acquisition (LiME and similar) dumps physical RAM from kernel
space and never issues a userspace read against any device node. The
read-coverage signal **cannot see it**. This is a known, documented blind spot,
not an oversight.

A module load concurrent with other acquisition-shaped activity is logged as
supplementary evidence on the lineage. It is deliberately **not** sufficient to
constitute a namespace hit on its own — package installs and driver loads are
routine, and over-weighting this would make the tool useless.

---

## 5. Namespace 2 — Running process set

### 5.1 Interface

Reads of `/proc/<pid>/*` metadata across many pids.

### 5.2 Signal — two dimensions

**Breadth** = distinct pids touched within the window / live pid count.

The live pid count is re-counted from `/proc` on each evaluation tick, and
breadth uses the most recent count. "Snapshot at window start" is not
well-defined under a sliding window, and using a stale count would let breadth
drift as processes come and go.

**Depth** = variety of sensitive per-pid artifacts touched. Artifacts are
classified into two tiers:

- *Sensitive:* `environ`, `maps`, `smaps`, `fd/`, `exe`
- *Routine:* `stat`, `statm`, `status`, `cmdline`

A pid is **deep** if the actor touched any sensitive artifact for it.
`depth_variety` is the count of distinct sensitive artifact classes seen across
the whole lineage.

`cmdline` is classified as *routine*, not sensitive, despite appearing in the
requirement's list of per-pid artifacts. Plain `ps` reads `cmdline` for every
process on the box; treating it as sensitive would make any `ps aux` a deep
sweep. It is still recorded in the evidence, it just does not make a pid deep.

### 5.3 Hit rule

```
hit = (breadth >= 0.7 AND depth_variety >= 1) OR (deep_pids >= 20)
```

This is a **deliberate refinement** of a tension in the original requirement,
which specified `breadth >= 0.7 OR depth across >= N pids` while also
requiring that depth be weighted heavily enough that a metrics collector does
not trip the detector.

Those two statements conflict: a routine monitoring agent reading `/stat` for
every process scores breadth 1.0 and would fire under the literal `OR`. The
rule above satisfies both:

- A pure `stat`/`statm` sweep → breadth 1.0, `depth_variety` 0 → **no hit**.
- A broad sweep that also reads `environ` or `maps` → **hit**.
- A narrow but deep sweep of 20+ processes' `environ` → **hit** on its own.

---

## 6. Namespace 3 — Network connection state

Both acquisition paths are covered, because different tools use different ones
and covering only one leaves an obvious gap.

**`/proc/net` reads:** `tcp`, `tcp6`, `udp`, `udp6`, `unix`, `raw`. Counted as
distinct protocol tables opened and read by the lineage within the window.

**`sock_diag` netlink:** `socket(AF_NETLINK, *, NETLINK_SOCK_DIAG /* 4 */)`
followed by a send on that fd. This is what modern `ss`-style tools use, and it
never touches `/proc/net` at all.

The tool attempts to confirm `NLM_F_DUMP` by reading the `nlmsghdr` via
`bpf_probe_read_user` where the buffer is directly reachable (`sendto`,
`write`). Where it is not — `sendmsg` iovecs — the send is counted anyway. A
netlink socket opened specifically with the `SOCK_DIAG` protocol number has
essentially one purpose.

### Hit rule

```
hit = (distinct_proc_net_tables >= 2) OR (sock_diag_dumps >= 1)
```

---

## 7. Windowing and trigger

### 7.1 Sliding window

Default 60 s, configurable, evaluated on a 1 s tick.

Each `(lineage, target)` keeps a journal of `(ts, start, end)` records, where a
contiguous append coalesces into the previous record and updates its timestamp.
A sequential reader therefore collapses to a single growing entry. On each
tick, records older than the window are expired and the merged `IntervalSet` is
rebuilt from what remains.

Rebuilding is O(n log n) per tick, but n is tiny for the realistic access
patterns. The journal is capped per lineage and the cap is documented. Clarity
over speed, per the PoC constraint.

### 7.2 Trigger

- **Namespace hit** = one lineage crosses the threshold for one namespace
  within the window.
- **Default trigger:** hits in **≥ 2 of the 3** namespaces within one window.
  Cross-namespace sweeping is what live-response collection looks like and what
  a single-purpose monitoring agent does not do. This is the lower-false-positive
  default.
- **`--sensitive`:** fire on a single namespace hit.

### 7.3 Re-fire cooldown

After a lineage fires, further fires for that lineage are suppressed for
`refire_cooldown` (default: one window). Without this, a collector that runs
for ten minutes writes ~600 near-identical records and the log becomes useless.

---

## 8. Configuration

JSON config file, all values overridable, every default documented with its
rationale in both the config template and the README.

| Key | Default | Rationale |
|---|---|---|
| `window_seconds` | 60 | Long enough to span a scripted collection sequence, short enough that unrelated routine activity does not accumulate into a false hit. |
| `eval_interval_seconds` | 1 | Tick granularity. Cheap; bounds detection latency. |
| `memory_coverage_threshold` | 0.8 | Acquisition takes *everything*. Partial reads of memory are normal (debuggers, profilers); near-complete reads are not. 0.8 tolerates the unreadable holes real dumpers skip. |
| `process_breadth_threshold` | 0.7 | A collector enumerates nearly all processes. 0.7 tolerates pids that appear or exit mid-sweep. |
| `process_deep_pids_threshold` | 20 | Number of processes whose *sensitive* artifacts were read, sufficient on its own. Well above what a debugger or a single `ps` invocation touches. |
| `network_tables_threshold` | 2 | Reading one table is routine (a health check reads `/proc/net/tcp`). Reading several protocol families in a burst is enumeration. |
| `trigger_namespaces_required` | 2 | Cross-namespace sweeping is the live-response signature. `--sensitive` sets this to 1. |
| `refire_cooldown_seconds` | = window | Log-volume control. |
| `logfile` | `/var/log/volatile-tripwire.log` | |

---

## 9. Response

The response is a **pluggable hook** with a deliberately narrow interface:

```python
class ResponseHook(ABC):
    @abstractmethod
    def fire(self, event: dict) -> None: ...
```

Default implementation is `JsonlLogHook` — append-only, log-only. **No
destructive action, ever.**

The tool never daemonizes — it always runs as a foreground process, and is
expected to be backgrounded by the operator (`systemd`, `nohup`, `tmux`) if
that is wanted. `--foreground` does not change that; it attaches an additional
`StdoutHook` that echoes a human rendering of each fire to the terminal, on top
of the logfile. Without it the tool is silent after the startup banner.

### 9.1 Event record

Strict JSONL — one JSON object per fire, one line per record. Each record
contains:

- `timestamp` (ISO 8601, plus monotonic ns)
- `trigger` — which namespaces hit, and the metric values that crossed
  threshold
- `actor` — lineage root pid, comm, cmdline (if still available); and
  `leaves`: every process in the lineage that contributed inside the window,
  each with the namespaces it touched and its event count. (Revised during
  implementation from "the leaf pid that did the work": with a script driving
  four children, one leaf is both uninformative and frequently the wrong
  one to name.)
- `evidence` — per-namespace detail: per-target coverage fractions and extent
  sizes; pids touched and artifact classes; tables read and sock_diag dumps;
  any supplementary module-load records

### 9.2 Reading the log

`sudo python3 tripwire.py --tail` pretty-prints the log human-readably. The
logfile path is printed prominently at startup along with the exact command to
read it. `sudo jq . /var/log/volatile-tripwire.log` also works, since the
format is strict JSONL.

---

## 10. Layout

```
volatile-tripwire/
  tripwire.py              entry point: args, banner, BPF load, event loop
  bpf/probes.c             the eBPF C
  tripwire/
    config.py              defaults, JSON loader, rationale strings
    extents.py             /proc/iomem, kcore ELF phdrs, /proc/<pid>/maps
    intervals.py           IntervalSet merge math
    lineage.py             userspace lineage cache, /proc seeding
    namespaces.py          per-namespace evidence accumulators and scoring
    engine.py              sliding window, trigger logic
    response.py            ResponseHook ABC, JsonlLogHook, StdoutHook
  selftest.sh
  selftest.py
  tripwire.conf.example
  README.md
```

Each module has one clear purpose and is testable in isolation. `intervals.py`,
`extents.py`, and `namespaces.py` in particular are pure logic with no BPF
dependency, and are unit-testable on any machine.

---

## 11. Self-test

`selftest.sh` exercises each namespace detector purely to smoke-test that the
eBPF plumbing and coverage accounting work end to end.

It runs the three probes as **separate child processes** under one shell, so
that the lineage-attribution path is what gets validated — not merely the
coverage arithmetic within a single process.

- *memory* — reads the RAM-backed extent of `/proc/kcore` (read-only, chunked).
  A cheap `self-mem` variant reads its own `/proc/self/mem` mapped extent for a
  fast validation run.
- *process* — walks `/proc/<pid>/` reading `status`, `cmdline`, `environ`,
  `maps`, `exe`, `fd/` across all pids.
- *network* — reads the six `/proc/net` tables and issues a real `sock_diag`
  netlink dump.

**This is plumbing validation, NOT tuning.** The detection logic must remain
general, and must not reference the self-test in any way. This constraint is
stated explicitly in comments in both the self-test and the detector.

---

## 12. Assumptions

- Runs as root on Ubuntu, x86_64, with bcc/bpfcc and matching kernel headers
  installed. Fails loudly with an actionable message if not.
- The examiner's tooling runs on the host itself, in userspace, through the
  documented kernel interfaces.
- The tool starts before the acquisition does.
- The host is not already compromised at a level below this tool.

---

## 13. Known limitations

Stated in the README rather than hidden.

1. **LKM blind spot.** LiME-style kernel-module acquisition never issues a
   userspace read and cannot be seen by the coverage signal. `init_module` /
   `finit_module` is logged as a weak supplementary indicator only.
2. **`mmap` optimism.** Mapped extent is counted, not touched pages. An actor
   that maps all of `/dev/mem` and reads one page scores full coverage.
3. **Deep-inspecting monitoring agents are a plausible false positive.** An
   APM or security agent that reads `environ` and `maps` across the process
   table will look acquisition-shaped. The ≥2-namespace default exists
   precisely to reduce this; `--sensitive` reintroduces it.
4. **kcore extent derivation is x86_64-oriented** and assumes the direct map is
   exposed as a single large `PT_LOAD`. Degraded fallback is loud, not silent.
5. **Pid reuse** within a window can misattribute evidence.
6. **The tool does not hide.** An examiner who looks will find it, and can stop
   it before acquiring. This is a detection PoC, not an evasion one.
7. **Kernel-version sensitivity.** `ksys_setsid` and some tracepoint argument
   layouts vary across kernels. Probe attachment failures are reported
   individually at startup rather than aborting the whole tool.

---

## 14. Implementation order

1. `intervals.py` + `extents.py` — pure logic, unit-testable off-box.
2. `config.py`, `response.py` — no dependencies.
3. `bpf/probes.c` — lineage tracking first, then open/read accounting, then
   network.
4. `lineage.py`, `namespaces.py`, `engine.py` — userspace consumers.
5. `tripwire.py` — wiring, banner, flags.
6. `selftest.py` / `selftest.sh`.
7. README.
