# 07 — Allow-race design: destroy + allow for AVML

**Status:** design only; no code changed, no host run. HEAD `8950f6d`.
`[direct]` line-checked here; `[reasoned]` analytic; `[future]` needs a host run.

**Verdict.** The POC adopts **destroy + allow**, not destroy + refuse. With
`allow_race=1`, AVML's `/proc/kcore` open succeeds unmodified and unpoisoned
and queues the same one-shot STOP→SCRUB→SIGKILL pass as LiME. The target dies
while AVML reads; the image is genuine — real up to the scrub, filler after it.
The POC measures that leak; it does not prevent it.
`[direct: current semantics; reasoned: design]`

## 1. Three channel postures

| Posture | Params | Open | Reads | Nuke route |
|---|---|---|---|---|
| DENY | `poison=0 allow_race=0` | `-EACCES` | none | module |
| POISON | `poison=1 allow_race=0` | succeeds | junked | module |
| **ALLOW** | `allow_race=1` | **succeeds** | **real** | **open + module** |

`poison=0` denies through `tw_policy_deny_open()`
([`tw_main.c:1064`](../../tw_main.c), [`tw_policy.h:462`](../../tw_policy.h));
`poison=1` allows the open but binds it and junks read buffers
([`tw_main.c:1296-1304`](../../tw_main.c)). ALLOW is neither: no deny, no
binding, no read hooks. `[direct]`

## 2. Smallest change set

**`tw_policy.h`** — add `enum tw_channel_action { TW_CHANNEL_DENY,
TW_CHANNEL_POISON, TW_CHANNEL_ALLOW }`, chosen by
`tw_policy_channel_action(allow_race, poison)` as ALLOW > POISON > DENY, and
`tw_policy_deny_open(cls, action)` denying iff `MEM_DEV && DENY`. Extend
`tw_nuke_in` with `channel_open_flagged` and `channel_allowed`; return
`(module_load_flagged || (channel_open_flagged && channel_allowed)) &&
pid_armed && !already_nuked`. Both routes share one predicate.

**`tw_main.c`** — one parameter, one helper:

1. `allow_race` (bool, `0444`, default **0**). Snapshot once at init:
   `tw_action = tw_policy_channel_action(allow_race, poison);` and use it
   everywhere, so later `poison` writes cannot drift the response.
2. `tw_observe_open(..., bool *mem_open)` reports `TW_OPEN_MEM_DEV`; it stays
   observation. `tw_pre_open` calls `tw_request_nuke(route)` when `mem_open &&
   tw_action == TW_CHANNEL_ALLOW`.
3. `tw_request_nuke(route)` is the only `atomic_cmpxchg(&tw_nuked,0,1)` +
   `queue_work()` + trigger log. The module notifier
   ([`tw_main.c:2118-2133`](../../tw_main.c)) becomes a caller; the open hook is
   the second. Atomic context permits only `atomic_read/cmpxchg`, `queue_work`,
   `printk`.
4. Do not arm the poison engine in ALLOW: `if (tw_action ==
   TW_CHANNEL_POISON) tw_arm_poison();` — redirect guards already depend on
   `tw_poison_armed` ([`tw_main.c:2406-2419`](../../tw_main.c)). Arming failure
   forces `tw_action = TW_CHANNEL_DENY`; never an accidental ALLOW.
5. If `allow_race=1` but `tw_nuke_wq` failed to allocate, fail the load: ALLOW
   without a destroy path is a false posture.

LiME's module-taint trigger, the destroy scope, STOP-verify, filler, kill and
guard are unchanged. `make test` gains the three postures and both routes,
host-free. This supersedes the GCP `nuke_on_channel_open` bool: same pre-open
call site, gated by `allow_race`, one shared one-shot. `[direct/future]`

## 3. One-shot, dry-run, reset

`tw_nuked` is set at queue time and never cleared
([`tw_main.c:2128`](../../tw_main.c), init `:2374`): the first trigger of either
route wins, so a channel open burns the shot for a later LiME load and vice
versa. Exactly one nuke per armed epoch. `[direct]`

Reset it only on a successful `pid_register` write: before publishing the new
set, `flush_workqueue(tw_nuke_wq)` then `atomic_set(&tw_nuked, 0)`. Re-arming
is the operator's sole authority; a second open, module load, or worker
completion must not reset it. Repeated real tests need a fresh target and a
re-arm. `[reasoned]`

Dry-run consumes the shot today because the `cmpxchg` precedes the worker's
`nuke_dry_run` branch ([`tw_main.c:561-591`](../../tw_main.c)). Fix: make
`nuke_dry_run` `0444` (a queued count cannot be turned real by a later write)
and skip the `cmpxchg` when dry-running (a rehearsal never consumes the shot).
Consequence: V0 dry-run and V1 real are separate loads/boots, per the
fresh-boot matrix; same-load V0→V1 is not chosen. `[reasoned]`

## 4. What the kill does; what the image contains

The worker snapshots the armed targets, re-checks PID identity and the critical
guard, `SIGSTOP`s, waits ≤200 ms for `task_is_stopped`, fills every private
writable anonymous `mapcount==1`, non-THP present page selected by
`tw_policy_destroy_scope()` ([`tw_policy.h:506-517`](../../tw_policy.h)), then
`SIGKILL`s. `[direct]`

AVML therefore gets a real physical-memory image; `keep_bytes` is irrelevant
because no read is rewritten. Per target page: copied before its scrub →
original RAM; copied after → `tw_fill_bytes` filler; never read → absent.
Outside the target's in-scope set everything stays intact: page-cache frames
(including wallet ciphertext), still-shared pages, THP, child mms, swap,
kernel/client buffers, earlier dumps. A COW'd private page with `mapcount==1`
is in scope and is scrubbed. Pages read after `SIGKILL` may be freed and
reused, so they hold unrelated data, not target secrets. "Real RAM minus the
target pages scrubbed before AVML read them" is exact; "contained" is not.
`[direct scope; reasoned composition]`

## 5. Logging and manifest

- Load manifest prints the effective posture: `memory channels: ALLOW (real
  reads; nuke on memory-channel open)`, replacing the `POISONED/DENIED` binary
  at [`tw_main.c:2525`](../../tw_main.c), plus module-route and `pid_register`
  availability.
- On trigger: `memory-channel open /proc/kcore by pid N (comm) -- ALLOWED;
  scheduling nuke (route=channel)`. Existing `nuke dry-run`, `nuke scrubbed N
  pages`, and skip lines stand.
- `result.md`: commit, all four posture params, effective action, route,
  re-arm/reset history, N, dump SHA-256, per-anchor scan. `[reasoned]`

## 6. Defaults

`allow_race=0`, `poison=1`, `nuke_dry_run=0`, `block_modules=0`, empty
`pid_register`: today's defaults, non-destructive until armed. The AVML run
uses `insmod tripwire_lkm.ko allow_race=1 pid_register=<target>`. ALLOW must
not ship as default: any attempt to open a covered channel (`dd if=/proc/kcore`,
gdb, monitoring) would kill the armed target. Update `FIX-NUKE-ONLY` §15
(10 params, `nuke_dry_run` `0444`), `USER-MANUAL`, `RUNBOOK-HOST`. `[direct: arm
state; reasoned: false-positive]`

## 7. Claims and declared limits

**May claim now:** with `allow_race=1` the `/proc/kcore` open is allowed
unmodified; both routes share one one-shot nuke; kill/scrub semantics are
unchanged. `[direct]`

**May claim after runs:** "on n boots, AVML opened `/proc/kcore`, the nuke was
queued at the open, the target was STOPped/scrubbed/killed in X ms, and the
image contained f of its private pages", citing t1/t2. `[future]`

**May not claim:** contained; "no target memory captured"; "the secret is
absent"; "AVML produced a fake dump"; "destroy beats the acquisition";
"universal"; or any figure without a `results/` run. The headline is destroy +
allow with measured leak — never destroy + refuse. `[direct/reasoned]`

**Declared limits:** the trigger is the open kprobe, before permission checks,
so any covered `TW_OPEN_MEM_DEV` attempt — `dd`, gdb, `gcore`, monitoring, even
one that fails — is a destructive false positive while armed; one nuke per arm;
only private anon `mapcount==1` non-THP pages are scrubbed; page cache, shared
pages, THP, children, swap, kernel buffers and earlier dumps survive; signed/
in-tree or pre-loaded collectors do not trigger; io_uring `OPENAT`, mmap/splice/
`process_vm_readv` have no open trigger and ALLOW disarms the redirect
refusals; arming the collector makes its first open self-terminating.
`[direct/reasoned]`
