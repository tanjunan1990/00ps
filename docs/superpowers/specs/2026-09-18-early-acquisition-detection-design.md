# Early acquisition detection — design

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

**Date:** 2026-09-18
**Status:** built and validated on the EC2 box, 2026-09-18. Measured results in section 5.
**Supersedes nothing.** Extends the detection logic described in
`docs/PROJECT-BRIEFING.md` sections 6 and 7.

---

## 1. The problem

The confirmed tier fires when one actor reads **80%** of a memory target's real
extent inside a 60-second window (`tripwire/config.py:12`, checked at
`tripwire/namespaces.py:148`), **and** a second category is also hit
(`tripwire/engine.py:256`).

Two things are wrong with that.

**It speaks too late.** By the time coverage reaches 0.80 the acquisition is
essentially complete. On the test machine a full dump takes about 390 ms; the
alert lands after roughly 310 ms of it has already been copied. The record is
accurate and useless.

**It does not speak at all for memory alone.** A whole-machine dump hits only
the memory category, and the default rule needs two. This is why AVML was
missed in testing. The `--sensitive` setting fixes that by lowering the bar to
one category, but then `needrestart` — which legitimately inspects every
running process after a package install — becomes a false alarm. The two
settings fail in opposite directions.

**Lowering 0.80 does not fix either problem.** It is a one-for-one trade:
every legitimate partial reader that sat safely below the line moves above it.
The number is not the defect. The *quantity being measured* is.

---

## 2. The central idea

The current rule measures **how much has been taken**. That question cannot be
answered early, by construction.

The new rule measures **the shape of the taking**, which can be answered almost
immediately. Within the first few megabytes an acquisition is already
distinguishable from every legitimate reader:

- its reads are **contiguous and forward-moving** — a few large runs, not
  scattered pokes
- it is **sustained** at a rate that would consume the whole target quickly

A debugger reads small regions and stops. A profiler samples. A crash handler
takes one region. None of them stream a memory device end to end at line rate.

So the new rule asks: **is this on track to take everything?**

That is deliberately the *same claim* the 80% rule makes. It is simply reached
from the slope instead of from the total.

### Why the rate bar is a projection, not a number

Hardcoding "100 MB/s is suspicious" would be wrong on a different-sized
machine. Instead the bar is:

> at the current rate, would this consume the target's entire real extent
> within the window?

This scales itself. On the 2 GiB test box that bar is about 35 MB/s. On a
512 GiB server the same rule demands about 8.5 GB/s before it will fire. No
per-machine tuning, and the threshold means the same thing everywhere.

### Why this does not cost specificity

It is worth being explicit, because "detect earlier" normally means "accept
more false positives" and here it does not.

The 80% threshold exists to exclude legitimate partial readers. The new rule
excludes them too, on a different and *stricter* axis — they fail the run-count
test and the projection test regardless of how many bytes they read. A tool
that reads 90% of kcore in ten thousand scattered small reads over fifty
seconds trips the old rule and not the new one. That is the correct answer in
both cases; the new rule just also catches the dump at 3%.

Phase 1 restricts the rule to the three whole-machine doors, where the
false-positive risk is near zero and an allowlist already exists as a release
valve.

---

## 3. What gets built

Three parts, all in phase 1.

### Part 1 — the trajectory tier

A third tier, between the existing two:

| | Early | **Trajectory (new)** | Confirmed |
|---|---|---|---|
| Asks | do I recognise this program? | is this on track to take everything? | how much was taken? |
| Fires on | the `open` | a few MB in | 80% of the extent |
| Latency | ~0.08 ms | ~2–10 ms into a dump | after the fact |
| Bytes taken | possibly none | ~1–3% | ~80% |
| Evades it by | being allowlisted | reading slowly or scattered | reading under 80% |

**Scope:** `/dev/mem`, `/dev/crash`, `/proc/kcore` only. `/proc/<pid>/mem` is
phase 2 — it needs an extra discriminator because gdb, criu and checkpoint
tools read it legitimately.

**Where it runs:** inline in `Engine.handle_event`, beside `_handle_rare_open`.
Not in `tick()`. A dump finishes in ~390 ms, so a one-second evaluation
interval cannot respond in time. The kernel already coalesces contiguous reads
and emits an event every 4 MiB (`FLUSH_BYTES`, `bpf/probes.c:86`), so the check
runs roughly 500 times across a full dump and is pure arithmetic each time.
**No kernel changes are needed for this part.**

**New module:** `tripwire/trajectory.py`, holding one class, `StreamTracker`.
It keeps the burst state for one (actor, target) pair and answers one question.
Small and independently testable, matching the existing module layout.

**State it keeps**, per (actor, target):

- an `IntervalSet` for the current burst — reusing the existing, well-tested
  primitive. `IntervalSet.add()` returns newly-covered bytes, so re-reading the
  same region cannot inflate the total, and `len()` gives the run count for
  free.
- first and last timestamp of the burst

A burst ends after `trajectory_gap_seconds` of silence; the next read starts a
fresh one. This is what makes slow, patient reading fail the rule — see
section 6.

**It fires when all three hold:**

1. newly-covered bytes ≥ `min(trajectory_floor_bytes, extent_bytes)`
2. run count ≤ `trajectory_max_runs`
3. at the burst's observed rate, the whole extent would be consumed within
   `trajectory_projection_seconds`

Condition 1 is an evidence floor — never judge on a trickle. Condition 2 is the
shape test. Condition 3 is the projection.

If the burst's elapsed time is zero (everything arrived within one timestamp),
condition 3 passes: that is as fast as reading gets.

**Deduplication:** one trajectory event per (actor, target) per
`refire_cooldown_seconds`, matching the existing `_rare_checked` pattern. A dump
must not produce one record per 4 MiB flush.

**Record:** `event: "volatile_acquisition_in_progress"`, `tier: "streaming"`,
confidence `high`. The JSONL format is extended, not changed — existing
consumers keep working.

### Part 2 — let whole-machine memory count as its own alarm

Replace the flat count of hit categories with weights.

| Category | Weight |
|---|---|
| memory, when a **whole-machine** target crossed | `memory_whole_machine_weight` (default 2) |
| memory, `/proc/<pid>/mem` only | 1 |
| process | 1 |
| network | 1 |

Fire when the total weight ≥ `trigger_namespaces_required` (still 2).

Consequences:

- a whole-machine memory dump fires **alone** — the AVML case
- a process-only sweep still does **not** fire — the `needrestart` case stays
  silent, exactly as today
- `--sensitive` (required = 1) keeps its current meaning
- setting `memory_whole_machine_weight: 1` restores today's behaviour precisely

This is briefing item 1. It resolves the tension the testing exposed, which no
single threshold value can.

Confidence in the confirmed record becomes `high` when total weight ≥ 2, rather
than when two categories were hit — so a whole-machine dump is reported as
high confidence, which it is.

### Part 3 — close the bypass the new rule opens

The read accounting watches `read`, `readv`, `pread64`, `preadv`. Bytes can
also leave a tracked file descriptor through `splice`, `sendfile` and
`copy_file_range`, which issue **no read syscall at all**. Today those paths are
invisible to both the 80% rule and the new trajectory rule.

This is the same class of gap `sock_diag` was for the network category, and it
becomes a more attractive route precisely because the read path is now better
watched.

Three probe pairs in `bpf/probes.c`, each reading the **input** descriptor and
feeding the existing `read_enter` / `read_exit` accounting:

- `sys_enter_splice` / `sys_exit_splice`
- `sys_enter_sendfile64` / `sys_exit_sendfile64`
- `sys_enter_copy_file_range` / `sys_exit_copy_file_range`

All three take an optional offset pointer. When it is non-NULL the kernel does
not advance the file position, which is exactly `pread` semantics — so the
existing `has_off` path handles it with no new logic. The exit return value is
the byte count actually transferred, which is what `read_exit` already uses.

`prune_missing_probes` (`tripwire.py:172`) already drops probes for tracepoints
a kernel lacks, so no availability handling is needed.

---

## 4. Configuration

All new keys, with defaults:

| Key | Default | Meaning |
|---|---|---|
| `enable_trajectory_tier` | `true` | Master switch. `false` restores previous behaviour exactly. |
| `trajectory_floor_bytes` | 67108864 (64 MiB) | Evidence floor before any judgement. ~3% of the test machine's RAM. |
| `trajectory_max_runs` | 8 | Maximum discontiguous pieces. A sequential sweep lands in 1; the test machine's kcore has 4 real chunks, so a full legitimate-shaped read of it is 4. |
| `trajectory_projection_seconds` | `null` → `window_seconds` | The projection horizon. Same meaning as the confirmed window. |
| `trajectory_gap_seconds` | 2.0 | Silence that ends a burst. |
| `memory_whole_machine_weight` | 2 | Weight of a whole-machine memory hit. 1 restores previous behaviour. |

Every one carries an entry in `RATIONALE`, enforced by the existing
`test_defaults_documented`.

---

## 5. Testing

**Unit** (`tests/test_logic.py`, no root, no kernel):

- a fast sequential sweep fires at the floor, not at 80%
- scattered small reads never fire, however many bytes they total
- a slow trickle never fires — it fails the projection
- re-reading the same region repeatedly never fires — newly-covered bytes stay
  flat
- a burst that goes quiet and resumes starts over
- one dump produces one trajectory record, not one per flush
- `enable_trajectory_tier: false` produces none
- weighted trigger: whole-machine memory alone fires; process alone does not
- `memory_whole_machine_weight: 1` reproduces the old behaviour
- the existing "no tool names in the detection path" and "no self-test
  reference" tests must still pass

**On the EC2 box** — run 2026-09-18, kernel 6.17.0-1017-aws, 1.94 GiB RAM.
All 96 unit tests pass there as well as locally, and the eBPF program compiles
and attaches with the three new probes and none dropped.

**AVML, allowlisted, so only the shape rule can speak:**

| | Old behaviour | New |
|---|---|---|
| First record | none — AVML hit only memory, and memory alone did not fire | **streaming tier at 0.106 s** |
| Memory taken at that point | — | **3.25%** (67,760,127 of 2,086,596,608 bytes) |
| Shape observed | — | 2 runs, 638 MB/s, projecting 3.27 s to take all of it |
| Confirmed alert | missed entirely under 2-of-3 | fires at 11.1 s, 86.3% coverage, weight 2 |

The confirmed alert firing at all is the weighting change: memory alone now
reaches the threshold. The streaming record arrives **105× earlier** than it.

**AVML under full default settings** — all three tiers fire in order: early at
the open, streaming 102 ms later, confirmed 10.5 s after that.

**False positives — all four silent under default settings:**

| Case | What it did | Result |
|---|---|---|
| Scattered reader | 400 MB of kcore in random 1 MiB pokes — **6× more than the amount that flagged AVML** | silent |
| Slow sequential reader | 200 MB of kcore, contiguous, at ~5 MiB/s | silent |
| `ps aux` | broad routine process sweep | silent |
| `needrestart` | breadth 1.0, 115 deep pids — the known false positive | silent |

The scattered-reader result is the one that matters: it read six times the
volume that triggered the alert on AVML and stayed quiet, which is the
specificity claim in section 2 demonstrated rather than argued. The
`needrestart` check was verified not to be vacuous — the same run under
`--sensitive` fires with weight 1, confirming it did perform the full sweep
and that the weighting is what keeps it silent.

**The splice bypass, demonstrated and then closed:** 64 MiB moved out of
`/proc/kcore` via `splice()` with **zero `read()` syscalls issued** — caught by
the streaming tier in 41 ms at 1.63 GB/s. Without the new probe this would have
been invisible to both rules.

`sendfile` and `copy_file_range` turned out **not** to be viable routes on this
kernel: `sendfile` returns `EOVERFLOW` at kcore's high file offsets and
`EINVAL` on `/dev/mem`. Their probes are kept because they cost nothing and
share the same accounting path, but only `splice` closed a demonstrable hole,
and the documentation should say so rather than imply three.

One existing test changes meaning and must be updated deliberately rather than
quietly: `test_single_namespace_does_not_fire_by_default` currently asserts
that a whole-machine memory hit alone stays silent. Part 2 makes that fire on
purpose. The test is rewritten to assert the new, sharper claim — memory alone
fires, process alone does not — which is the actual behaviour being bought.

---

## 6. What this does not fix

Stated plainly, because a tripwire whose gaps are unknown is worse than none.

1. **Kernel-module acquisition is still invisible.** LiME never passes any
   watched interface. That is briefing item 3 — watching the exits rather than
   the entrances — and remains unbuilt.

2. **Slow acquisition gets *worse*, not better.** The projection rule
   explicitly rejects anything not on track to finish quickly, and the burst
   gap resets state after a pause. An attacker taking 1% a minute defeats this
   tier entirely and is still judged only by the 80%-in-60-seconds rule, which
   they also defeat. This is a real trade made knowingly: the tier buys
   earliness against fast acquisition and gives up nothing it previously had,
   but it does not extend coverage to the patient case. A long-horizon
   accumulator would be the answer and is not in scope here.

3. **`/proc/<pid>/mem` has no early tier yet.** Phase 2. Credential harvesting
   from another process's memory is still judged only at 80% plus weight.

4. **The trajectory tier is evadable by anyone who reads this document.**
   Scatter the reads, or pause every two seconds. The honest claim is that it
   raises the cost and catches every tool that is not specifically avoiding it
   — which today is all of them.

5. **Nothing here prevents acquisition.** The response stays log-only; the
   `--throttle` tier is untouched. That was a deliberate choice: the project's
   stated principle is that it observes and does not interfere.

---

## 7. Phase 2 (not in scope)

- extend the trajectory rule to `/proc/<pid>/mem`, with distinct-target-count
  and "is the target outside the actor's own process family" as the extra
  discriminators against gdb and criu
- a `process_vm_readv` probe — it reads another process's memory without
  opening anything, the same class of hole as `splice`
- a long-horizon accumulator for the patient-attacker case
