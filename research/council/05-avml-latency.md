# 05 — Detection-to-scrub latency for an allowed AVML `/proc/kcore` open

**Status:** research note (t1), 2026-11-29. Read-only; no code edit or host run.
Local tree `8950f6d` (nuke-only); the `nuke_on_channel_open` patch exists only on
the GCP, so claims about it are [future]. Labels: [direct] checked,
[reasoned] analytic, [future] needs host.

**Verdict.** For an *allowed* AVML open that queues the one-shot nuke at the
open kprobe:

| Milestone | Typical | Worst |
|---|---|---|
| (a) worker starts | **0.02–0.3 ms** | 1–10 ms |
| (b) first scrub write | **1.3–3.1 ms** | 0.4 s; or **never** (scrub skipped) |
| (c) last scrub write | **(b) + P×9.4 µs** | seconds (swap/COW/THP) |

`P` = in-scope pages of the **armed victim**, not AVML. At the LiME
`P=15,911` this gives **150.3–152.1 ms** (observed 151.571). The walk is
~98–99 % of (c); the STOP-verify poll is 50–90 % of (b).

## Assumptions

- Clock starts on entry to `tw_pre_open` [direct: tw_main.c:1185]; the patch
  queues after `cls == TW_OPEN_MEM_DEV` [direct: tw_main.c:1026-1065], before
  `tw_record` and the open's return.
- ALLOW is a real change: at HEAD `poison=0` *denies* the open
  [direct: tw_main.c:1064; tw_policy.h:462-469], so without an explicit allow
  bit AVML falls back to another source and this budget is for the wrong route.
- The nuke target is the operator-armed victim (the LiME run's Electrum PID),
  not AVML; the collector is not stopped [direct: tw_main.c:594-688]. If AVML
  were armed, `P` is its anon footprint (~4,096 pages for the 16 MiB buffer, if
  not THP-excluded). Each extra target adds a poll and walk serially.

## Stage budget (µs)

| Stage | Mechanism | Typical | Worst |
|---|---|---|---|
| A detect→queued | user copies, `tw_attrib_fill`, classify, spinlocks, `tw_policy_nuke`, `cmpxchg`, `queue_work` [direct: 1148-1224, 2118-2132] | 3–12 | 20–80 |
| B queued→worker | bound per-CPU wq [direct: 2375]; worker on the collector's CPU can't run in the kprobe | 20–300 | 1,000–10,000 |
| C snapshot+guard+STOP | 16-target copy, `get_pid_task`, `tw_guard_from_task`, `kill_pid(SIGSTOP)` [direct: 546-617] | 5–15 | 30–80 |
| D stop delivered | pending group stop at victim's next return-to-user; D-state/long syscall defers it | 20–200 | 2,000–400,000 |
| E `task_is_stopped` poll | immediate check, then `usleep_range(1000,2000)`, `wait_ms += 1` each sleep, 200 iterations [direct: 637-651] | 1,000–2,100 | 200,000–400,000, then **skip** |
| F mm + read lock | `get_task_mm`, uncontended `mmap_read_lock` [direct: 652-658] | 1–5 | 100–1,000 |
| G1 first chunk | GUP of 64 pages returns before the first `kmap`/fill | 250–450 | 1,000+ (fault/swap) |
| G total | `P` × (GUP + `kmap_local_page` + `tw_fill_bytes` + `kunmap` + `put_page` + policy) [direct: 276-325] | `P`×9.4 | `P`×(9.4–47) + swap-in |

## Arithmetic

- (a) = A+B = **23–312 µs**; worst 1–10 ms (tick preemption / busy pool).
- (b) = A+B+C+D+E+F+G1 = **1.3–3.1 ms**; if already stopped at the first check,
  subtract E: **0.3–1.0 ms**.
- (c) = (b) + (P−64)×9.4 µs: P=4,096 → 0.038 s; 15,911 → **0.150 s**; 32,768 →
  0.308 s; 100,000 → 0.94 s; 1,000,000 → 9.4 s.

Calibration: 151.571 ms / 15,911 pages = 9.53 µs/page including pre-scrub
stages; minus ~2 ms → **9.40 µs/page = 106 K pages/s ≈ 410 MB/s** [reasoned
from the given dmesg stamps; one unarchived module-notifier run]. The worst case
for E is not a long latency but **no scrub**: the loop expires after 200 sleeps
(200–400 ms of wall clock), the target is not written, and it is still SIGKILLed
[direct: 646-651].

## Dominant term

- **To completion:** the walk, 9.4 µs/page; GUP/pin and the 4 KiB fill
  dominate. The fill is ~60 runs/page of `xorshift`/`memcpy` (~2–3 µs), so GUP
  and the page-table walk are plausibly 50–70 % [reasoned, split unmeasured].
- **To first write:** the 1–2 ms poll — polling a stop usually visible in
  microseconds. A `TASK_STOPPED` wait and a true-elapsed-time bound remove the
  largest avoidable latency.
- **To worker start:** the bound workqueue ties the worker to the collector's
  CPU [direct: 2375]; an unbound wq or `queue_work_on` a housekeeping CPU
  decouples it. A design lever, not a code change.

## The race this buys

AVML 0.21.0 opens `/proc/kcore` twice before reading a data byte — a
`can_open` probe in `is_kcore_ok()`, then the real `Image::new` source, then
output creation and ELF parsing [direct: avml v0.21.0 `src/snapshot.rs`,
`src/image.rs`; version confirmed in `results/2026-11-15-avml/result.md`]. It
then reads **4 KiB per `read`** into a 16 MiB buffer. The pending SIGSTOP lands
at an early return-to-user boundary, so the leak is AVML's progress during (b):
~10–450 pages at 100–150 K pages/s. But AVML keeps reading at a comparable rate,
so the 150 ms window is itself a race.

## Only the host can settle

1. Whether STOP is delivered before AVML's first data read — the actual leak,
   set by preempt model, HZ and load.
2. Real `usleep_range` wake latency and poll count (nominal 1–2 ms; the
   "200 ms" bound is 200–400 ms of wall clock).
3. SIGSTOP delivery for the victim's real state (sleeping/running/D-state; 10 µs
   or >400 ms and a skipped scrub).
4. `P` and its pathologies: THP (`!thp` excludes a whole 2 MiB page
   [direct: tw_policy.h:506-517]), KSM/`mapcount>1`, GUP-faulted pages, COW.
5. The per-page split of 9.4 µs (GUP vs fill vs kmap/put_page).
6. Workqueue wake under the target config and printk cost on the open record
   (serial console: ms, delaying AVML and helping STOP).

## What this does not establish

No measurement was made. 151.571 ms is one unarchived LiME-route run used only
to calibrate µs/page; the AVML trigger has never fired on any build [future].
(a)–(c) need the V2 measurement in [03](03-verification-plan.md).
