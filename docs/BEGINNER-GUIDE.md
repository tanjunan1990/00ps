# Understanding volatile-tripwire, from the beginning

> **Historical, marked 2026-09-25.** Teaching material for the **obsolete
> userspace tool**, including its presentation script. The Linux and forensics
> explanations remain sound; the tool they describe does not. For the current
> kernel module see [IMPLEMENTATION-BASELINE.md](IMPLEMENTATION-BASELINE.md).

> Updated detection: coverage defaults to 10%; a separate successful-read rule
> detects ≥5 external process targets across ≥3 known lineage groups, with
> ≥64 KiB distinct bytes per PID and ≥1 MiB total within 60 seconds.
> See [partial-memory detection](PARTIAL-MEMORY-DETECTION.md) for current behavior,
> limitations and validation. Older timing and batching examples below predate this change.

This lesson describes the code reviewed on 2026-09-20. Read it in order, then
practice the questions at the end. The [source audit](SOURCE-AUDIT.md) separates
implemented behavior, limitations and historical claims.

## 1. What you built, in one sentence

**You built a Linux alarm that watches selected ways programs access live system
information and records when the activity looks like bulk collection.**

You did not build the program that copies memory. Your program watches programs
that might be doing that. A memory acquisition tool makes an image; a memory
analysis tool interprets an image; your tripwire observes acquisition activity.

Think of a librarian watching a photocopier. Knowing that somebody opened a book
is one clue. Knowing that they copied most of its pages is another. Seeing them
copy pages quickly suggests where they might be heading. None of those facts
alone tells the librarian whether the person had permission.

## 2. The Linux ideas you need

| Term | Meaning for this project |
|---|---|
| Linux / Ubuntu | Linux is the operating-system kernel; Ubuntu is a distribution supplying the kernel and surrounding software. |
| Kernel | The privileged part that manages memory, processes, devices and access permissions. |
| User space | Where ordinary applications and this project's Python process run. |
| Process / PID | A running program and its numeric identifier. One program can have multiple threads. |
| Thread / TID / TGID | A thread is one execution stream. Linux gives threads IDs; TGID identifies their process group of threads. |
| Shell | The program that interprets terminal commands and launches other programs. |
| Root / sudo | Root is the privileged account; sudo runs an authorized command with elevated privileges. |
| System call | An application's request to the kernel, such as opening or reading a file. |
| File descriptor (FD) | A small integer handle returned by open. Later reads use that handle, not the filename. |
| Offset | A byte position in a file or memory interface. |
| `/proc` | A virtual filesystem exposing live kernel and process information. Its entries often are not ordinary disk files. |
| `/dev` | Where device interfaces are commonly exposed as files. Availability and permissions depend on the host. |
| Session | A Linux grouping of processes. This tool uses its session-leader ancestry as an approximation of one actor. |
| eBPF | Small verified programs attached to selected kernel events. Here they observe and emit summaries. |
| bcc | The toolkit Python uses to compile and load those eBPF programs. |
| systemd | The service manager that can start and restart the detector. |
| JSONL | A logfile with one structured JSON object on each line. |

A “namespace” in this project's scoring code means one of its three evidence
categories. It does **not** mean a Linux container namespace. The tool is not a
complete container-aware monitor.

## 3. Why live forensics matters

A disk contains persistent files. RAM is working memory: active programs can
hold decrypted data, connection state and secrets there. A live process and a
currently open connection are also changing facts. Shutting down destroys the
current running state, although some information may survive elsewhere in logs,
swap or saved captures.

An investigator may collect this information before shutdown. An intruder may
also read memory to obtain secrets. Your detector observes behavior common to
both; it cannot decide permission or intent.

The relevant modern use case is auditing unexpected bulk memory access on a
Linux server or demonstrating that live forensic collection is observable.
Microsoft's [AVML](https://github.com/microsoft/avml) provides a concrete example
of a collector using the whole-machine interfaces watched here. Small targeted
secret reads are a different problem and can escape these thresholds.

## 4. The “doors” it watches

| Door | What it represents |
|---|---|
| `/dev/mem` | A physical-memory device interface, subject to kernel restrictions. |
| `/dev/crash` | A memory interface available on some systems. |
| `/proc/kcore` | An ELF view of the kernel's virtual address space. Its apparent size is not the amount of RAM. |
| `/proc/1234/mem` | Virtual memory belonging to process 1234. |
| `/proc/1234/status`, `maps`, etc. | Information about process 1234. |
| `/proc/net/tcp`, `udp`, etc. | Tables describing connection state. |
| SOCK_DIAG netlink | A message interface for querying socket information, used by tools such as ss. |

These are the doors implemented in this project. Linux also provides other
memory APIs, including [process_vm_readv](https://man7.org/linux/man-pages/man2/process_vm_readv.2.html)
and [ptrace](https://man7.org/linux/man-pages/man2/ptrace.2.html), which it does not
watch. Running a probe inside the kernel does not automatically cover everything
the kernel can do.

## 5. Follow one memory read through the code

Imagine a collector opens `/proc/kcore`, receives FD 7, and begins reading.

1. **The C probe sees the open.** It examines the supplied path and labels it
   `B_KCORE`. On success it stores an entry like `(process 501, FD 7) → kcore`.
   This saves repeatedly matching a pathname for every read.
2. **It records the actor.** The event includes the current worker and the
   session root inherited through the process tree.
3. **It reports the unusual open.** kcore is one of the three “rare doors,” so
   Python checks executable identity for an early warning.
4. **Read exits supply actual byte counts.** If the collector requests 1 MiB but
   gets 512 KiB, the probe counts 512 KiB. An ordinary read advances its tracked
   offset; pread supplies an explicit offset.
5. **The kernel batches adjacent ranges.** It normally emits a summary at 4 MiB,
   or flushes pending bytes on a discontinuity, successful seek or explicit close.
   This reduces traffic from the kernel to Python.
6. **Python merges unique ranges.** It clips them to modeled memory and checks
   the streaming rule immediately. It evaluates confirmed scoring on its tick.
7. **A rule match becomes a record.** The record explains the actor, target,
   evidence, tier and active settings. Optional terminal output makes it readable.

The buffer between the kernel and Python is asynchronous. The collector keeps
running while Python processes the event. “We observed its open” is different
from “we warned before it read anything.”

A special caveat: mmap is observed at entry using the requested mapping length.
It is counted even if the call fails or the program never reads those pages.

## 6. How to explain coverage without formulas first

Suppose a book has 100 real pages. Somebody copies pages 1–60, then 41–80.
They made 100 photocopies, but only covered 80 distinct pages. Your interval set
performs that same deduplication for byte ranges.

```text
coverage = unique counted bytes / modeled target bytes
```

If a modeled target has 2 GiB and the actor covers 1.6 GiB, coverage is 80%.
Repeatedly reading the same 100 MiB does not eventually become 2 GiB of coverage.
Reads through different target interfaces are not added together as if they were
different RAM.

An interval `[100,200)` includes byte positions 100 through 199: 100 bytes.
Adjacent intervals merge. That makes tracking a long sequential read efficient.
The arithmetic is exact for the supplied intervals; its accuracy in practice
still depends on correct observations, offsets, extents and expiry.

## 7. Why kcore is the technically interesting part

A process uses **virtual addresses**. These are its address-space coordinates,
not necessarily physical positions in the RAM chips. The kernel also has a
virtual address layout. kcore describes that layout as an ELF file, with headers
that describe segments.

Imagine a building directory with room numbers ranging into the millions but
only a few thousand actual rooms. Dividing occupied rooms by the largest room
number is meaningless. Similarly, dividing memory read by kcore's apparent file
size gives a misleadingly tiny percentage.

Your code uses two maps: `/proc/iomem` says where physical RAM lies, and kcore's
ELF headers describe virtual segments and file offsets. For the direct map it
looks for a constant translation:

```text
kernel virtual address = physical address + K
```

It tries candidate K values derived from segment and RAM starts. A segment only
scores if at least 99.9% fits actual RAM. The winner must explain at least 90% of
RAM. This prevents an enormous unrelated segment winning simply by overlapping
everything. Accepted RAM pieces become the file-offset ranges to count.

If the model fails, the program warns `DEGRADED` and uses a weaker fallback that
can overestimate coverage. Explain this as a modeled extent, not an infallible
measurement of every kernel layout.

## 8. The three warning levels

| Tier | Plain question | Default rule |
|---|---|---|
| Early | “Who opened a rare memory interface?” | A readable open by an executable not matched by the allowlist. |
| Streaming | “Does this burst look like rapid bulk reading?” | At least 64 MiB unique coverage, at most 8 merged ranges, projected whole-target time at most 60 s. Floor is capped to the target size. |
| Confirmed | “Has enough measured evidence accumulated?” | Total category weight at least 2 on the periodic tick. |

For streaming, suppose 64 MiB of a 2 GiB target arrives over 0.1 seconds. The
estimated rate is 640 MiB/s; 2048 / 640 projects 3.2 seconds for the full target.
That satisfies the 60-second projection. It is a forecast from a burst, not a
promise the program will actually finish copying.

“Runs” means merged ranges, not forward read order. Reading adjacent ranges
backwards still produces one run. A gap greater than two seconds resets the burst
when the next range arrives. mmap and degraded input can make the estimate wrong.

Confirmed weights work like this:

| Evidence reaching its category threshold | Points |
|---|---:|
| ≥10% of a whole-machine memory target | 2 |
| ≥10% of a process memory target only | 1 |
| Broad/deep process inspection | 1 |
| Network enumeration signal | 1 |

One whole-machine memory hit is enough. Process plus network is also enough.
Process alone normally is not. `--sensitive` changes the required score to one.
Memory is one category; multiple memory targets do not each add a point.

Process inspection needs 70% breadth plus at least one sensitive artifact, or
sensitive artifacts for 20 PIDs. `stat/status/cmdline` are routine; `environ/maps/
smaps/fd/exe` are sensitive. That helps ordinary process listings stay quiet.
Network needs two table types or one observed SOCK_DIAG send attempt.

The normal window is intended to be 60 seconds, but contiguous memory journal
entries refresh the whole range's timestamp. That known bug can keep old bytes
counting. The labels “confirmed” and “high confidence” describe rule outcomes,
not certainty that a crime occurred.

## 9. Why group helper programs?

A collection script might run one child for processes and another for sockets.
Each child supplies weak evidence; together their behavior is more informative.
The kernel therefore records their common session root.

```text
session root
  ├─ helper A: process inspection → 1 point
  └─ helper B: connection query   → 1 point
                                  total 2 → confirmed record
```

The actual Linux session matters. A shell script launched inside an existing
session does not automatically become its leader. PID reuse and short-lived
processes create races, and unrelated commands in one session can get combined.
A new setsid session starts a new attribution root.

## 10. Allowlist, throttle and logs

The early tier resolves the running executable through `/proc/<pid>/exe` and
hashes its bytes using SHA-256. Pinned entries need both path and hash to match;
path-only entries are supported but weaker. Allowlisting an interpreter means
trusting that executable for early warnings, not proving each script is safe.
An allowlisted collector still faces streaming and confirmed scoring.

Throttling is off by default. With `--throttle`, Python moves the observed leaf
into a cgroup with a CPU budget, then checks identity and releases recognized
executables. At default settings members share 5% of one CPU. This can slow
CPU-heavy copying; it does not directly cap disk or network bandwidth.

The intended release is after 30 seconds, performed by the detector's event
loop. If it crashes, Linux does not independently remove the quota after 30
seconds. Descendants and failed restoration also have cleanup limitations.
This is an experimental response, not a guarantee that acquisition stops.

Each logged JSON record contains `tier`, `actor`, `trigger`, `evidence` and
`detector.thresholds`. Read `trigger.reasons` for the explanation. The log saves
metadata and counts, not copied memory contents. It is flushed and fsynced, but
root can alter it; local logging does not establish a tamper-proof chain of custody.

## 11. Where to look in the code

All paths below are relative to `volatile-tripwire/`.

| File | Job | Start with |
|---|---|---|
| `tripwire.py` | Wires the program together | `main`, `Runner.on_event`, `Runner.run` |
| `bpf/probes.c` | Observes selected kernel events | `classify`, `open_exit`, `read_exit`, `fill` |
| `tripwire/constants.py` | Shared event and category numbers | `EV_*`, `B_*`, tier names |
| `tripwire/config.py` | Defaults, JSON and overrides | `DEFAULTS`, `load` |
| `tripwire/intervals.py` | Counts unique byte ranges | `IntervalSet.add`, `overlaps` |
| `tripwire/extents.py` | Models target sizes | `kcore_countable_extent`, `for_bucket` |
| `tripwire/lineage.py` | Seeds roots and describes them | `resolve_root`, `seed_bpf_map` |
| `tripwire/identity.py` | Executable hash and allowlist | `resolve`, `Allowlist.check` |
| `tripwire/namespaces.py` | Stores and scores evidence | `TimedCoverage`, the three evidence classes |
| `tripwire/trajectory.py` | Estimates streaming behavior | `StreamTracker.record`, `evaluate` |
| `tripwire/engine.py` | Chooses tiers and builds records | `handle_event`, `_weigh`, `tick` |
| `tripwire/response.py` | Persists and displays reports | `JsonlLogHook`, `MultiHook` |
| `tripwire/throttle.py` | Applies/restores CPU restriction | `apply`, `expire`, `release` |
| `selftest.py`, `selftest.sh` | Generates controlled collection activity | Four probe functions and shell modes |
| `tests/test_logic.py` | Tests arithmetic and policy without Linux | Interval, scoring and engine test classes |
| `install.sh`, `packaging/` | Installs command/service and rotates logs | Service `ExecStart`, build script |

## 12. A presentation demonstration

Use the intended Ubuntu lab machine. These commands are instructions, not tests
performed during the macOS documentation review. Start in the source directory
containing `tripwire.py`; do not run a second detector if the service is active.

```bash
python3 tripwire.py --show-config
sudo python3 tripwire.py --show-extents
sudo python3 tripwire.py --foreground --plain --logfile /tmp/tripwire-demo.jsonl
```

The first command shows defaults and their explanations. The second checks the
memory model. The third starts observation and displays reports. If using an
edited config, add `--config /path/to/tripwire.conf` explicitly.

In another terminal:

```bash
sudo setsid bash ./selftest.sh --full
```

`setsid` gives the test a fresh session boundary. The script prints helper PIDs;
compare those with `actor.leaves` and check the common root. Multiple tiers can
produce multiple records, and an early confirmed record may precede later
helpers because the memory hit already has weight 2. Missing helpers in that
first record alone do not prove broken attribution. The script can continue
after a child error, so inspect its individual exit messages.

Inspect the structured evidence afterwards:

```bash
sudo python3 tripwire.py --tail --logfile /tmp/tripwire-demo.jsonl
sudo jq '{tier, actor, trigger, evidence}' /tmp/tripwire-demo.jsonl
```

Use the technical JSON to qualify the simplified display: it sometimes says
“computer memory” even for a single process or describes attempts as completed
reads. Stop the detector with Ctrl-C. Reusing the logfile appends records, so
correlate timestamps and PIDs when repeating the demo.

A successful self-test proves only selected plumbing on that host. Also test a
real collector and benign workloads with recorded config. Broad claims about
false positives, overhead and latency require repeatable measurements.

## 13. What to say to your professor

> “My project is a behavioral tripwire for live acquisition on Linux. It watches
> selected memory, process and socket interfaces using eBPF and analyzes the
> observations in Python. It groups related helper programs by session and counts
> unique memory ranges against a modeled real extent, rather than using tool
> names or misleading file sizes. It has an early unusual-open warning, a burst
> projection warning and a weighted threshold alert. The distinctive part is
> combining those measurements into explainable acquisition evidence. It logs by
> default, cannot determine authorization, and has documented gaps such as kernel
> module acquisition, unobserved APIs and approximate memory-window expiry.”

**“What is novel?”**
The combination and evaluation of extent-aware coverage, session correlation and
progressive warnings is your proposed contribution. Basic kcore detection already
exists in [Tracee](https://avd.aquasec.com/tracee/privilege-escalation/trc1021/).
Do not claim a world first without a wider prior-art review.

**“Why eBPF?”**
It sees selected operations at kernel observation points independently of program
names and can batch events cheaply. The chosen probes still determine coverage.

**“Why not alert whenever memory is opened?”**
That is the early tier for unusual whole-machine interfaces. Coverage and
streaming add context. Legitimate collectors can still trigger all three.

**“Why 10%, 70%, 20 PIDs or 64 MiB?”**
They are explicit configurable heuristic defaults, not learned or statistically
optimal values. The intent is bulk acquisition with tolerance for gaps; empirical
calibration needs more workloads and hosts.

**“Is this forensic or anti-forensic?”**
It demonstrates an anti-forensic capability to notice live collection. In its
default form it is also a defensive auditing sensor. It does not hide or destroy
evidence. Optional throttling can interfere with timing and is experimental.

**“Does it stop an attacker with root?”**
No. Root can stop the sensor, change the log or undo its CPU quota. Detection and
local evidence are its goals, not enforcement against a stronger adversary.

**“What did you actually validate?”**
The current review ran 96 pure-logic tests successfully and reproduced several
limitations. Prior EC2 timings are reported historical results, not rerun here.
Use the historical validation file and original logs when discussing those numbers.

**“What would you improve first?”**
Measurement correctness: validate syscall success, correct memory expiry, and
complete descriptor tracking. Then improve attribution/cleanup and broaden
coverage, followed by repeatable benign-versus-acquisition evaluation.
