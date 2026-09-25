# Source and documentation audit — 2026-09-20

> **Historical, marked 2026-09-25.** This audits the **obsolete userspace tool**
> (bcc/eBPF), not the current kernel module. Its line-level findings are accurate
> for the code it examined and are not claims about `tripwire_lkm.c`. See
> [README.md](README.md) for which documents describe which implementation.

Scope: all maintained Python, C, shell, service, logrotate and configuration
files; all tests; README, project briefing, both design specifications and local
reference copies. Archives and bytecode are generated artifacts, not the current
source of truth. No assignment rubric was present in the workspace.

Documentation and documentation-generation changes only. Detector behavior has
not been changed. This audit records bugs as bugs rather than rewriting their
behavior as intended guarantees.

## Evidence and verification

- `python3 -m unittest discover -s tests -v` in `volatile-tripwire/`: **96 passed**.
- Source contains 35 `TRACEPOINT_PROBE` declarations and a setsid kretprobe;
  runtime attachment count depends on pruning and attachment success.
- Synthetic Python checks below reproduced key scoring limitations without Linux.
- BPF compilation, tracing correctness, Linux installation, cgroups and prior
  EC2 benchmarks were not rerun locally. Unit tests do not validate these.
- No raw historical acquisition logs or benchmark harness were found in this
  checkout. Earlier numbers are preserved with provenance caveats in
  [HISTORICAL-VALIDATION.md](HISTORICAL-VALIDATION.md).

## Corrected descriptions

| Earlier claim | Actual implementation / correction | Source |
|---|---|---|
| Exactly four routes to memory; kernel monitoring cannot be bypassed in userspace | Four path families are watched, not all memory APIs or path spellings | `bpf/probes.c:classify` and probe declarations |
| Partial memory evidence is useless | Partial capture can be useful; near-completeness is a chosen heuristic | Project framing correction |
| Two categories required | Confirmed score is weighted; whole-machine memory contributes 2, other categories 1 | `engine.py:_weigh`, `tick` |
| Two tiers / weighting proposed | Three tiers and weighting are implemented | `engine.py`, `trajectory.py` |
| Disabling one early feature restores all old behavior | Early and streaming switches are independent; flat scoring separately needs weight 1 | `config.py`, `engine.py` |
| Program identity is never considered | Behavioral scoring ignores tool-name signatures; the early tier checks executable identity | `identity.py`, `engine.py:_handle_rare_open` |
| Both path and hash always mandatory | Omitted hash enables a weaker path-only entry with warning | `identity.py:Allowlist` |
| Forward-moving read order is required | Run count is the number of merged disjoint intervals, independent of order | `trajectory.py:StreamTracker` |
| Warning arrives before any bytes are read | Open event is emitted first, but delivery, hashing and logging are asynchronous | `probes.c:open_exit`, `Runner`, `Engine` |
| Every affected kcore record is marked degraded | Confirmed memory targets have `degraded`; streaming records do not | `namespaces.py`, `engine.py:_build_streaming_event` |
| Snapshot process maps at open | Snapshot at first handled memory event per actor/target; not refreshed on reopen | `MemoryEvidence._target`, `MemoryExtents.for_bucket` |
| Metadata was read / socket dump succeeded / module loaded | Some signals represent attempts or opens rather than successful content acquisition | See observation table below |
| Throttle expires even if the detector dies | Timer is Python state; Linux CPU quota has no 30-second expiry here | `throttle.py:expire`, `Runner.run` |
| One self-test record, always rooted at the shell script | Multiple tiers can fire; the root is the session leader, not automatically that script | `selftest.sh`, `lineage.py`, `engine.py` |
| AVML alert at 80.6% proves it skipped 19.4% | The record is a snapshot, not a final capture total | Historical evidence interpretation |
| 77 tests / ~29 tracepoints | 96 tests / 35 declared tracepoints, plus setsid return probe | Current source and test run |
| Installed config is automatically used by direct command | Only `--config` loads it; the service passes that flag explicitly | `tripwire.py:parse_args`, service unit |
| `_comment` must be deleted | All JSON keys starting `_` are ignored | `config.py:load` |
| Source bundle is complete | Generator omitted identity, throttle, trajectory, package version and deployment files; generator now includes them | `docs/make-code-bundle.sh` |

## What the probes really measure

| Event | Observation point | Consequence |
|---|---|---|
| Rare open | Successful `open/openat/openat2` exit, readable mode | No proof that bytes were subsequently read; `O_RDWR` counts too |
| Memory reads/transfers | Positive return count | Actual returned bytes, but offsets depend on incomplete descriptor tracking |
| mmap | Syscall entry with requested length | Even a failed mapping or unread mapping can inflate coverage and streaming |
| Process metadata | Successful open; readlink at entry | Open need not lead to read; readlink need not succeed |
| Network table | First positive read per descriptor | Even a partial table read marks the table; later reads on the same FD do not refresh it |
| SOCK_DIAG | sendto/write/sendmsg entry | Failed sends and non-dump requests count; `NLM_F_DUMP` flag is extra detail, not required |
| Kernel module | init_module/finit_module entry | Attempt only; supplementary and does not trigger alone |

## Behavioral limitations found in code

### 1. The memory window is not a strict sliding window

`TimedCoverage._append` joins contiguous records and assigns the newest timestamp
to the entire combined range. There is no age check before joining. At time 70,
400 bytes read at time 0 plus an adjacent 400 read at time 70 are reported as
800 bytes inside a 60-second window. A continuously extended run can retain much
older evidence. This can overstate recent coverage and invalidate blanket claims
that every sufficiently slow reader will evade the confirmed rule.

### 2. Streaming is a compactness/rate heuristic

`StreamTracker` does not store read direction or count temporal discontinuities.
Sixteen descending adjacent 4 MiB records merge into one 64 MiB run and fire.
The rate uses event timestamps, not syscall durations: the first batched read's
time is omitted, and a single timestamp passes the rate test automatically.
A gap strictly greater than 2 seconds resets on the next recorded range; exactly
2 seconds does not. There is no separate 60-second lifetime for the burst.
Legitimate contiguous partial reads can trigger; “no false positives” is unsupported.
`EV_MEM_MMAP` enters the same `record_read` method and can trigger streaming with
no successful byte reads. Degraded kcore input can also inflate streaming and its
record lacks the confirmed target's `degraded` flag.

### 3. Path and descriptor tracking are incomplete

`classify` reads the user-supplied absolute pathname. It does not resolve dirfd,
relative paths, symlink aliases, alternate proc mounts or mount namespaces.
The maps use `(TGID, FD)`; they are not copied for inherited child descriptors,
updated on dup/dup2/dup3/fcntl duplication, or seeded for already-open descriptors.
The exit hook removes lineage only. Implicit close leaves FD entries for LRU
eviction; PID/FD reuse can therefore cause stale classification. Closing is
handled at syscall entry, and shared file positions or concurrent threads can
race with the shadow position. `close_range` and descriptor passing are not modeled.
A process exiting without explicit close can lose a pending run smaller than
4 MiB **per tracked FD**, which matters for small targets and boundary cases.

No `process_vm_readv`, ptrace, preadv2 or io_uring acquisition probes are present.
This is a source-level coverage inventory, not a claim that every API works on
every memory interface or a measured bypass rate. Kernel-module and external VM
memory capture do not traverse these watched user-space read paths.

### 4. Attribution and state lifetime have limits

The session root is useful for helper aggregation but can combine unrelated
commands. New sessions split attribution. PID reuse is not guarded by process
start time. Events carry both TID (`leaf_pid`) and TGID (`leaf_tgid`), but Runner
passes only the former to Python; multithreaded identity/cgroup handling needs
Linux validation. Root descriptions are cached only when building a report, not
on ingestion. The leaf list is capped at 256 and keeps lifetime event counts
for retained leaves, filtered by last activity, rather than exact per-window counts.

Expired `NetworkEvidence._dumps` and memory `module_loads` are filtered during
scoring but not removed from their deques. Their `empty` properties remain false,
preventing lineage GC after such events. Deques are bounded per lineage, but the
number of retained lineages and dedupe entries can still grow. `_rare_checked`
has no cooldown expiry; a live retained lineage can suppress rechecking the same
leaf/door indefinitely, even after executable changes or PID reuse. Executable
hash cache has no eviction either. These are unresolved implementation issues.

### 5. Identity and throttling do not prove authorization or containment

Hashing the executing file is stronger than `comm`, but readlink/stat/hash are
separate operations and can race with exit/exec. Cache metadata is not a
cryptographic freshness guarantee against a privileged adversary. The code
checks hash length, not that every character is hexadecimal. A trusted interpreter
can run different scripts; hash matching is not a certificate of benign behavior.

A single shared throttle cgroup caps its members together. Only explicit leaf
PIDs are stored for restoration; children can inherit membership. Release pops
state before trying restoration and does not retry failed restoration on future
ticks. Normal termination attempts cleanup; SIGKILL/crashes skip it. Service
restart does not reconstruct the old `_active` timers. A nonleader thread ID may
not be suitable for `cgroup.procs`. Startup quota setup occurs before BPF loading
and outside Runner's cleanup block. Use opt-in throttling only with awareness of
these operational limits; this audit did not exercise cgroups.

### 6. Operator output and validation are narrower than some labels

`render_plain` can call a process-memory percentage “the computer's memory,”
describe an mmap request as copying, and label an early open as reading. Use JSON
fields and this guide when explaining evidence. `confidence: high` is a policy
label, not a measured probability. Confirmed records have no new throttle action;
a prior throttle can still be active when a later record says “recorded only.”

Config rejects unknown keys but is not full schema validation (some numeric
bounds, finite values, booleans and allowlist entry types are not checked).
The unit suite checks selected behavior and string patterns, not every branch or
all kernel constants: the constant regex skips definitions with trailing comments.
`selftest.sh` prints child failures but continues, so its final exit is not a
reliable all-probes-passed result. Its legacy “ONE record” guidance is stale.

BTF existence passes the startup prerequisite check; it is not proof this bcc
installation can compile the header-dependent source. The `.deb` puts its README
under `/usr/share/doc/volatile-tripwire/`, while the shared service Documentation
field points to `/opt/volatile-tripwire/README.md`. These runtime/packaging issues
are documented here; operational code was not changed.

## Reproduce the principal arithmetic findings

Run from the repository's `volatile-tripwire` directory; no root needed:

```python
from tripwire.config import load
from tripwire.intervals import IntervalSet
from tripwire.namespaces import TimedCoverage, NetworkEvidence
from tripwire.trajectory import StreamTracker

c = TimedCoverage(IntervalSet([(0, 1000)]), 1000, 100)
c.record(0, 0, 400)
c.record(70, 400, 800)
print(c.evaluate(70, 60))  # (0.8, 800, 1): old 400 bytes remain

t = StreamTracker(1 << 30, load())
for i in reversed(range(16)):
    t.record((15-i)*0.01, i*(4 << 20), (i+1)*(4 << 20))
print(t.evaluate()[0])  # True: reverse order still becomes one run

n = NetworkEvidence()
n.record_sock_diag(1, False)
print(n.evaluate(2, load())[0])  # True: dump flag not required
n.evaluate(1000, load())
print(n.empty)  # False: expired dump remains stored
```

## External references checked for the explanation

- [Linux process_vm_readv manual](https://man7.org/linux/man-pages/man2/process_vm_readv.2.html): another process-memory route.
- [Linux ptrace manual](https://man7.org/linux/man-pages/man2/ptrace.2.html): process inspection and memory access.
- [Kernel cgroup v2 documentation](https://docs.kernel.org/admin-guide/cgroup-v2.html): CPU bandwidth quotas and membership.
- [Microsoft AVML](https://github.com/microsoft/avml): contemporary acquisition using the watched memory sources.
- [Aqua Tracee kcore rule](https://avd.aquasec.com/tracee/privilege-escalation/trc1021/): prior art for basic kcore access detection.

These references support platform concepts and project positioning. They do not
validate this detector's accuracy or establish its originality against all prior art.
