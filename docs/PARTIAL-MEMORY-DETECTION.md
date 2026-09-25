# Partial memory detection — 2026-09-22

> **Historical, marked 2026-09-25.** The last behavior change made to the
> **obsolete userspace tool**. The current kernel module uses a different
> detection model; see [IMPLEMENTATION-BASELINE.md](IMPLEMENTATION-BASELINE.md).

The detector no longer waits for 80% coverage. The default modeled coverage
threshold is **10%**, and a separate rule catches successful small reads across
many process targets without needing any target's mapping size. These are
behavioral rules. Executable names, paths and hashes do not select or exempt
readers from either rule. The existing rare-door identity check is separate.

## What the probes can establish

| Observation | Meaning and use |
|---|---|
| Positive return from tracked `read`, `readv`, `pread64`, `preadv`, `splice`, `sendfile64`, `copy_file_range` | Actual byte count, tracked offset, target PID, actor lineage and leaf. Partial returns count only their returned bytes; zero/failed reads do not count. |
| Target's entry in the existing kernel lineage map | Snapshot of known session-ancestry group at emission. Zero means unknown. The new rule requires known groups. |
| `/proc/<pid>/mem` small read | Now emitted after every positive watched syscall return, without waiting for close or the 4 MiB batching threshold. Whole-machine interfaces retain batching. |
| mmap entry | Requested range only: neither successful mapping nor access is proven. Still part of legacy coverage, excluded from the new successful-read rule. |
| Metadata open/readlink, network send, module-load attempt | Context with the existing semantics; none by itself establishes memory capture. |

There are no probes for `process_vm_readv` or ptrace memory reads. Adding syscall
entry probes alone would be inadequate: successful return values and remote
ranges would also need accounting, especially for partial vectored transfers.
This change does not claim to cover those APIs. It also cannot tell whether read
bytes were saved, transmitted, inspected interactively, or discarded.

## Rules and rationale

All cross-process gates must hold for one actor lineage within the configured
window (60 seconds by default):

| Setting | Default | Purpose |
|---|---:|---|
| `memory_cross_process_min_pids` | 5 | Require several external target processes, beyond a single debuggee. |
| `memory_cross_process_min_groups` | 3 | Require known target lineage groups beyond a single process family/session. |
| `memory_cross_process_min_bytes_per_pid` | 65,536 (64 KiB) | Exclude tiny incidental reads; count distinct offsets rather than repeated polling. |
| `memory_cross_process_min_total_bytes` | 1,048,576 (1 MiB) | Require meaningful aggregate volume from qualifying targets. |
| `memory_coverage_threshold` | 0.10 | Lower the independent per-target coverage rule from 80% to 10%. |

For example, 256 KiB from each of five processes in three or more known groups
qualifies even if each process maps gigabytes. Five targets with 64 KiB each do
not meet the total-volume gate. Four large targets do not meet the PID gate.
Repeated reads of the same offsets cannot multiply the unique-byte total.
Targets in the reader's lineage, direct self-reads, and unknown target lineages
are excluded from the new rule. Different actor lineages never pool evidence;
helpers in the same actor lineage do pool evidence.

Byte totals are the sum of distinct virtual-address bytes **per PID**, not a
measure of globally unique physical RAM: processes may share backing pages.
Successful-read accounting works even when the target's maps cannot be read.
Per-target mapping coverage remains the existing separate measurement.

A cross-process hit contributes weight 2; it can log on its own at the default
required weight 2. Memory contributes once if both coverage and breadth qualify.
Setting required weight to 3 requires further context. One process's coverage
has weight 1 and still needs another namespace by default. Inspecting its maps
alone does not supply that namespace: broad metadata scoring now requires at
least two PIDs, even when the live-PID denominator is very small. `--sensitive`
or deliberately lowered configuration gates can make a single debugger alert.

The new rule logs on the next evaluation tick (default one second), with normal
per-actor cooldown (default 60 seconds), `trigger.rule = cross_process_memory_reads`,
medium confidence and `evidence.memory.cross_process` containing qualifying PIDs,
groups, byte totals and gates. Both text renderers describe the breadth evidence.
It only calls the logging hook; it never invokes identity matching or throttling.
For a log-only deployment, do not pass the existing optional `--throttle` flag,
which applies to the separate rare-door open path.

These thresholds are initial policy choices, not empirically calibrated rates.
Compared with coverage alone, byte-plus-breadth detection catches targeted sweeps
on large processes. Compared with flagging every memory access, the volume and
group gates keep ordinary single-process inspection quiet. Compared with rate or
sequential-shape detection, it also catches scattered, slower reads inside the
window. The existing whole-machine streaming rule still catches rapid large reads
using its 64 MiB floor and projection; no projection is required for process sweeps.

## Legitimate triggers and remaining gaps

- Endpoint security scanners, multi-process profilers, diagnostic/support bundles,
  checkpoint tools and authorized forensic collectors may read enough memory
  across enough groups to qualify. They are real captures with legitimate intent.
- A debugger attaching to many processes can qualify. One debugger can also alert
  under the independent coverage rule if it reads at least 10% of a target and
  supplies qualifying network or broad metadata evidence in the same window.
- Lowering whole-machine coverage to 10% increases sensitivity to legitimate bulk
  readers. Legacy mmap accounting includes failed or untouched mapping attempts;
  it is not proof of transferred bytes, even though it can trigger coverage.
- Session ancestry only approximates relationships. Unrelated applications in one
  session can be merged; related applications in separate sessions can be split.
  Fork/setsid tracking and startup seeding have races. Unknown target groups are
  excluded conservatively. PID reuse in the same group can conflate identities;
  a changed group resets the PID's successful-read evidence.
- Reads below the floors, spread beyond the window, split over actor sessions,
  or directed at too few groups can evade the new rule. This includes small
  targeted secret reads. A log-only sensor cannot prevent completion.
- Relative/aliased paths, inherited/duplicated/passed descriptors, untracked APIs,
  kernel-module capture and perf-buffer loss remain blind spots. Emitting every
  process-memory read increases perf traffic; watch the lost-event warning under
  heavy workloads. No Linux overhead benchmark has been run for this change.
- Journals merge only equal-timestamp adjacent records: a new read no longer
  refreshes old bytes indefinitely. Oldest records are dropped at the configured
  cap, conservatively undercounting. Whole-machine kernel batches still carry
  emission timestamps, so their timing is approximate. Other retained state and
  descriptor lifecycle issues from the earlier source audit remain unresolved.

## Verification and Linux procedure

On the development host (macOS), 110 tests pass:

```sh
cd volatile-tripwire
python3 -m unittest discover -s tests -v
```

New cases cover coverage boundaries, all breadth gates, duplicate reads, actor
separation, target groups, unknown groups, mmap exclusion, missing maps, expiry,
cooldown, single-debuggee behavior including tiny live-PID counts, rendering and
JSONL output, overlapping memory weights, and log-only response. A native C harness compiles the actual `account_read` helper with a
recording sink: a 4 KiB process read emits immediately, zero bytes do not emit,
short reads preserve their actual length, and whole-machine batching remains.
The harness fails against the old helper and passes against the updated one.
This is **not** a BPF verifier or attachment test.

Linux integration has not been run for this change. On an isolated Ubuntu/bcc
host, run the detector with default configuration, without `--throttle`:

```sh
sudo python3 tripwire.py --foreground
```

In another terminal, from the same project directory:

```sh
sudo setsid python3 tests/linux_partial_memory.py --targets 1
sudo setsid python3 tests/linux_partial_memory.py --targets 5 --same-session
sudo setsid python3 tests/linux_partial_memory.py --targets 5
```

The fixture reads 256 KiB from a buffer in each child it creates, discards the
contents, and holds descriptors open three seconds before cleanup. Each target
allocates 8 MiB so these reads remain below 10% coverage. The first two runs should
stay quiet for the new rule. The last should produce a cross-process record with
five targets, five groups and 1,310,720 bytes, before close. Use fresh sessions
as shown to avoid previous evidence/cooldown. Check sensor startup for missing
probes and the runtime for lost events; inspect actual JSONL evidence rather than
assuming the expected result. Run the existing selftests for the other probe paths.
