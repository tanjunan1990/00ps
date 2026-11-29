# 08 — Implementation plan: allow-race (ALLOW / POISON / DENY)

**Status:** plan only; no code changed, no host run. Base `2d4f011` (HEAD =
`origin/main`). `[direct]` checked here; `[reasoned]`; `[future]` needs a host.
Line numbers are post-`2d4f011`; [07](07-allow-race-design.md)'s are pre-patch.

**Verdict.** Build on `2d4f011`: it **already imports the GCP
`nuke_on_channel_open` mechanism** (param `tw_main.c:266-274`, predicate
`tw_policy.h:541-559`, shared `tw_nuke_schedule` `:712-716`, pre-open trigger
`:1066-1079`, notifier caller `:2154-2168`). [07](07-allow-race-design.md)
was written at `8950f6d` minutes earlier; its "only on GCP" premise is stale.
`[direct]`

## 0. Prerequisite — import/adapt the GCP work

1. On GCP, `git -C ~/nuke-boundary-verify diff > /tmp/gcp.diff`; compare with
   `git show 2d4f011` and port only missing hunks. If the GCP tree is a subset,
   `2d4f011` is authoritative. `[direct]`
2. Its "Verified on df-proj" message is a claim, not a `results/` run
   (`AGENTS.md`). Copy `env.txt`, `dmesg.txt`, hashes and `result.md` from
   `~/nuke-boundary-verify` to `results/2026-11-29-nuke-on-channel-open/`, add
   one `INDEX.md` row, label the AVML/LiME/dd triggers as first-cut evidence.
   `[direct/future]`
3. Adapt, don't preserve: replace the bool `nuke_on_channel_open` with
   `allow_race`; fold its predicate into one `tw_policy_nuke`. Removing the old
   param is intentional; update scripts (insmod rejects it). `[direct/reasoned]`

## 1. `tw_policy.h` (first; unit-testable alone)

| Edit | Target |
|---|---|
| Add `enum tw_channel_action { TW_CHANNEL_DENY = 0, TW_CHANNEL_POISON, TW_CHANNEL_ALLOW }` and `tw_policy_channel_action(bool allow_race, bool poison)` → ALLOW > POISON > DENY | near `:457`, before `tw_policy_deny_open` |
| Replace `tw_policy_deny_open(cls, poison_mode, detect_only)` with `(cls, action)`; deny iff `cls == TW_OPEN_MEM_DEV && action == TW_CHANNEL_DENY`. `detect_only` is dead (caller passes `false`; no test) | `:462-470` |
| `struct tw_nuke_in`: add `channel_open_flagged`, `channel_allowed`; predicate `(module_load_flagged \|\| (channel_open_flagged && channel_allowed)) && pid_armed && !already_nuked` | `:530-539` |
| Delete `struct tw_nuke_open_in` / `tw_policy_nuke_on_open` (keeping both invites drift) | `:541-559` |

**Unit tests** (`tests/test_policy.c`): delete `test_policy_nuke_on_open`
(`:354-385`); add `test_policy_channel_action` (00→DENY, 01→POISON, 10→ALLOW,
11→ALLOW) and a `tw_policy_deny_open` matrix (3 actions × mem/non-mem). Extend
`test_policy_nuke` (`:334-352`): allowed channel open + armed fires; flagged but
`channel_allowed=false` does not; module-or-channel fires; `already_nuked`
suppresses both. Update `main()` (`:522-524`). 69 → ~87 checks. `[direct]`

## 2. `tw_main.c`, in this order

1. **Params/state:** replace `nuke_on_channel_open` (`:266-274`) with
   `allow_race` (bool, **0444**, default 0); `nuke_dry_run` → 0444 (`:262`); add
   `static enum tw_channel_action tw_action = TW_CHANNEL_DENY;` near `:256`;
   update the header's "two responses" comment (`:40-55`).
2. **`tw_observe_open` `:1048`:** signature gains `enum tw_channel_action action,
   bool *mem_open`; `*mem_open = false` at entry, `true` in `TW_OPEN_MEM_DEV`
   (`:1064`); delete the trigger at `:1066-1079` (observation only); deny
   `:1100` → `tw_policy_deny_open(cls, action)`.
3. **`tw_pre_open` `:1221-1261`:** pass `tw_action`, `&mem_open`; after
   `tw_policy_decide`, if `mem_open` build `tw_nuke_in { .channel_open_flagged =
   true, .channel_allowed = tw_action == TW_CHANNEL_ALLOW, .pid_armed,
   .already_nuked }`; on `tw_policy_nuke()` log the trigger (path, pid, comm,
   route=channel) and call `tw_request_nuke(TW_ROUTE_CHANNEL)`. Atomic context:
   only `atomic_read`, `cmpxchg`, `queue_work`, `printk`.
4. **`tw_nuke_schedule` `:712-716` → `tw_request_nuke(enum tw_nuke_route)`**
   (`TW_ROUTE_MODULE`, `TW_ROUTE_CHANNEL`, near `:254`), the only
   cmpxchg/queue/log site: `if (!tw_nuke_wq) return; if (nuke_dry_run ||
   atomic_cmpxchg(&tw_nuked,0,1)==0) { tw_info("... route=%s"); queue_work(...); }`.
5. **Notifier `:2154-2168`:** `tw_nuke_in` with `module_load_flagged` (channel
   fields false); on true call `tw_request_nuke(TW_ROUTE_MODULE)`; drop its
   separate "scheduling" print.
6. **Init `:2397`:** provisional `tw_action = tw_policy_channel_action(allow_race,
   poison)`; `:2409-2414` `alloc_workqueue("tripwire-nuke", WQ_UNBOUND, 1)` and
   **fail load** (`-ENOMEM`, before canary, no cleanup) if `!tw_nuke_wq &&
   allow_race`; `:2441-2448` arm poison only `if (tw_action ==
   TW_CHANNEL_POISON)`, arming failure sets `tw_action = TW_CHANNEL_DENY` (never
   ALLOW); redirects stay gated on `tw_poison_armed` `:2453`; snapshot final here
   (later `poison` writes ignored).
7. **Manifest `:2557-2565`:** effective action (`ALLOW (real reads; nuke on
   memory-channel open)` / `POISONED` / `DENIED`), plus `tw_nuke_wq`,
   `tw_modprobe_armed`, pid_register availability.

## 3. One-shot, re-arm reset, dry-run

- **Re-arm reset** in `tw_pid_register_set` (`:441-537`): parse first, then
  `tw_pid_set_clear(); if (tw_nuke_wq) flush_workqueue(tw_nuke_wq);
  atomic_set(&tw_nuked, 0);` then publish and set `armed` (replacing
  `:508-521`). Disarm before flush closes the stale-trigger window; never flush
  under `tw_pid_set_lock`. `"0"` only disarms; the next arm resets.
  Never reset from worker, notifier or a trigger. `[reasoned]`
- **Dry-run** (`tw_nuke_run` `:570-601`): fix is in `tw_request_nuke` above —
  dry-run bypasses the cmpxchg but still queues, so V0 counts and does not
  consume the shot; `0444` stops a queued count being flipped real. `[reasoned]`

## 4. Workqueue and STOP wait (both in this change)

- `WQ_UNBOUND` (above) decouples worker start from the collector's CPU; one
  line, low risk [05 §Dominant term]. `[reasoned]`
- Replace the iteration-counted STOP loop (`:647-661`; 200 sleeps of 1–2 ms =
  200–400 ms wall) with a true elapsed bound:
  `unsigned long deadline = jiffies + msecs_to_jiffies(TW_NUKE_STOP_WAIT_MS);`
  `while (time_before(jiffies, deadline)) { if (task_is_stopped(task)) ...;
  usleep_range(1000,2000); }`. Keep skip-scrub-then-kill. `[direct/reasoned]`
- **Deferred:** event-based `TASK_STOPPED` wait — needs a new wait primitive and
  is riskier than the corrected poll. `[future]`

## 5. Tests and evidence (`[future]` until directories exist)

1. Host-free: `make test` (69→~87).
2. New `tests/host/nuke_allow_test.sh` + `allow_race_target.c` (one unique
   32-byte token per 4 KiB, `mlock`, `MADV_NOHUGEPAGE`, prints PID/addr):
   - A0 dry-run control (`allow_race=1 poison=0 nuke_dry_run=1`, `dd
     if=/proc/kcore`): `nuke dry-run: would scrub N`, `/proc/T` alive;
   - A1 real (`nuke_dry_run=0`, AVML): `route=channel`, `nuke scrubbed N`,
     `/proc/T` gone; scan tokens per [06 §3] for `f_pre`/`f_race`;
   - A2 POISON comparator (`allow_race=0 poison=1`): junk reads, no nuke; A3
     DENY (both 0): `-EACCES`, no nuke;
   - A4 one-shot: AVML open then LiME load → exactly one nuke; A5 benign
     openers (`dd`, `gdb`) armed → record the kill as a false positive, not a
     pass;
   - fresh boot per run; `results/2026-11-29-allow-race/<case>/<n>/` with
     `env.txt`, `dmesg.txt`, `scan/`, `result.md`, one `INDEX.md` row.
3. Docs: `FIX-NUKE-ONLY.md` §15 (add `allow_race` 0444, `nuke_dry_run` 0444,
   net 10) + §9; `USER-MANUAL.md` §5/§8; `RUNBOOK-HOST.md` §3/§5;
   `PROJECT-MAP.md` deny_open row.

## 6. Sequencing, size, deferrals

Branch `codex/allow-race` off `2d4f011`; two commits: (1) `tw_policy.h` +
`tests/test_policy.c` + `make test`; (2) `tw_main.c` + docs; host script and
`results/` follow separately. Estimated core diff: `tw_policy.h` +35/−30,
`test_policy.c` +45/−28, `tw_main.c` +110/−60, docs +25, host script ~250 lines
— **≈310 changed lines across 3 core files**.
**Defer:** event-based STOP wait; per-page fill tracepoint for exact `C_k`
([06 §3]); io_uring-`OPENAT`/`mmap`/`splice` triggers; gcore/PVM/eBPF/ioctl
routes; COW/THP scope; runtime `poison` re-posture; `max_active > 1`; the guard,
destroy scope and nuke order.

**Safety gates `[direct/reasoned]`:** defaults unchanged (`allow_race=0`,
`poison=1`, `nuke_dry_run=0`, empty `pid_register`); ALLOW turns every covered
open (`dd`, gdb, monitoring) into a destructive false positive while armed —
documented, never defaulted; never arm poison in ALLOW; load fails rather than
pretend to ALLOW without a workqueue.
