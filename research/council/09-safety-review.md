# 09 — Safety review of the allow-race plan

**Status:** review of [07](07-allow-race-design.md) against this tree; the
predecessor `nuke_on_channel_open` is already present [direct: `tw_main.c:271`,
`:1070-1079`]. No code edit, no host run. `[direct]` here, `[reasoned]`
analytic, `[future]` host.

**Verdict.** Direction is right — one shared one-shot, ALLOW as a third
posture, no new lock inversion — but not loadable as planned: six MUST-FIX,
3–20 lines each; M1 and M2 undercut the POC's claim.

## MUST-FIX

| # | Hazard | Fix | Diff |
|---|---|---|---|
| M1 | **STOP-verify is per-thread.** The scrub loop polls `task_is_stopped` on the signalled PID; group stop lands per thread, so a multi-threaded target (Electrum) can still have readers of the same `mm`. FIX-NUKE §11's "removes the write-vs-running race" is then false and V3 can throw a false negative. [direct `:648-655`; reasoned] | Require every `for_each_thread()` thread stopped before scrubbing that `mm`; else skip and say so. | +14 |
| M2 | **Kill-time `operator_ancestor` is vacuous.** `tw_guard_from_task()` walks from `current`; at kill time that is the nuke kworker (kthreadd→init), never the operator, so FIX-NUKE §10's "replaced by the operator's shell … never killed" is false. [direct `:393-426`, `:689`] | Reword §10 to "identity + crit-comm at kill time", or walk from the stored arming task. | +2 doc / +15 |
| M3 | **Re-arm reset is unsafe and unnecessary.** `flush_workqueue` then `atomic_set(tw_nuked,0)` under `tw_pid_set_lock` deadlocks (worker takes it, `:562`); a `pid_register` write racing `rmmod` races `destroy_workqueue` (`:2614-2618`) and NULL `tw_nuke_wq` is dereffed (`:714`). The flush buys nothing: the worker copies and refs targets. [reasoned] | Drop the flush; publish under the lock, `atomic_set(0)` after release (if kept: outside the lock + a `tw_exiting` guard). Add `if (!tw_nuke_wq) return;`. | +6 / −1 |
| M4 | **Dry-run consumes the shot.** The cmpxchg precedes the `nuke_dry_run` branch (`:571`), so V0 burns V1. [direct] | `nuke_dry_run` `0444`; skip the cmpxchg when dry; re-check the guard in the dry branch. | +6 |
| M5 | **Setter error leaves the old arm live.** A refused PID returns `-EPERM` "arming nothing", but the previous set stays armed and still fires. [direct `:491-536`] | `tw_pid_set_clear()` on `out_err`. | +3 |
| M6 | **GUP faults under `mmap_read_lock`, unbounded.** `FOLL_WRITE\|FOLL_FORCE` instantiates swap/page-cache pages, `present_write` is hardcoded `true` (`:316`) so it selects nothing, and there is no budget or `cond_resched` (`:293-334`) — L1-ROOT-CAUSE blocker #1 reopened; 1 M pages ≈ 9.4 s delays `rmmod`. [direct] | Skip non-resident pages (`FOLL_NOWAIT`/`follow_pte`), add `TW_NUKE_MAX_PAGES` + `cond_resched`, derive `present_write` from the PTE. [future: flag support on 7.0.0-gcp] | +12 |

## SHOULD-FIX

| # | Hazard | Fix | Diff |
|---|---|---|---|
| S1 | **Pre-open trigger fires on failed opens.** Unprivileged `dd if=/proc/kcore` gets `-EACCES` and still kills the target — a kill switch, not an accident. [direct; 07 §7 declares only the accident] | Fire on the open **return** path (`tw_open_entry`/`tw_open_ret`, kretprobe armed in ALLOW) when `ret >= 0`; still pre-read. No `capable()` in the kprobe (LSM hooks may sleep). Log "attempted", never "ALLOWED". | +20 |
| S2 | A target refused at kill time stays SIGSTOPped forever. [direct `:690-695`] | `SIGCONT` on the skip path. | +3 |
| S3 | Bound wq (`alloc_workqueue(...,0,1)`, `:2410`) pins the worker to the opener's CPU. | `WQ_UNBOUND` (optional `WQ_HIGHPRI`); `max_active=1` keeps serialization. | 1 |
| S4 | `poison` stays `0644` while action is snapshotted; the manifest can lie. | `poison` `0444`, or derive every decision and the manifest from `tw_action`. | +4 |
| S5 | ALLOW with `tw_nuke_wq == NULL` must fail the load (07 §5); `tw_init` also leaks the wq on the open-hook error path. | Fail before `tw_canary_init`; `destroy_workqueue` there. | +7 |

## DECLARED-LIMIT / accepted

- **ALLOW disarms the read binding and every redirect refusal**: no open
  kretprobe, no binding, no `mmap`/`splice`/`sendfile`/`copy_file_range`/
  `io_read` refusal, no junking. `tw_file_is_channel` would still match channel
  inodes, but arming it would refuse the route V5 measures. Print `redirect
  guards NOT ARMED (ALLOW)`; name each route in `result.md`.
- **One shot per armed epoch, reset only by a successful `pid_register` write.**
  A trigger that read `already_nuked` first can burn the fresh shot (µs window);
  a nuke flushed by re-arm runs against the old set.
- **Unload kills.** `tw_exit` unregisters hooks before `flush_workqueue`, so no
  new trigger, but a pending nuke *executes* during `rmmod`; do not use
  `cancel_work_sync` (abandoning a scheduled destroy is worse).
- **Multi-PID ordering is correct:** STOP-all → SCRUB-all → KILL-all, with
  `snap`+`get_pid` under one lock closing the ref race. [direct `:562-568`]
- **Atomic context is fine:** the trigger is cmpxchg + `queue_work` + printk;
  keep `get_task_mm`/`capable`/allocs out. (0)
- **io_uring `OPENAT` has no trigger; a pre-opened/mmap'd channel is never
  retriggered** (07 §7). `allow_race=1` with empty `pid_register` is a silent
  no-op — warn at load. (+3)

## Unsafe or unnecessary plan steps

1. **Cut the re-arm `flush_workqueue`** (M3): no gain, the only new lock/unload
   hazard.
2. **Cut the pre-open trigger** (S1): ~1–5 µs for a kill switch.
3. **Do not arm redirects in ALLOW** — it would refuse the measured route.
4. **Amend 03's V7.** "Re-registered PID not nuked" contradicts 07 §3's
   reset-on-write; grade "one nuke per armed epoch, reset only by an explicit
   write".

**Sequencing.** M4, M5, M3, S5 (≈15 lines, host-free) → M1, M6, S2 (≈30) → S1
plus the ALLOW posture (07 §2, ≈80) → `make test` postures (≈60 test lines) →
V0/V1 on a disposable boot.
