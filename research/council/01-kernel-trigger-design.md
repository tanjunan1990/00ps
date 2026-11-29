# 01 — Kernel trigger design: one policy, per-route observation

**Verdict.** Universal destroy-only is achievable at the **policy** layer, not
the **guarantee** layer. One predicate and response can serve every route;
observation stays per-route, and a deferred nuke cannot be synchronised with
the collector's first read. The honest posture is therefore **destroy +
synchronous refuse/hold at the triggering call**: one destructive response,
with an overt refusal as the timing fix. Pure "allow the dump, kill afterwards"
leaks. [reasoned]

## (a) Universal policy, per-route hooks

Today `tw_policy_nuke()` takes only `module_load_flagged`
([`tw_policy.h:530-539`](../tw_policy.h)), because the only trigger is the
module notifier ([`tw_main.c:2118-2133`](../tw_main.c)). Universal = every
route populates the same `struct tw_nuke_in { u32 routes; bool route_relevant;
bool pid_armed; bool already_nuked; }` and the same `tw_request_nuke()` runs
`cmpxchg` + `queue_work`. Hooks classify and test relevance; they make no
decision. Response timing differs by route (notifier: before init; kprobes:
atomic), so "one response" means one **queue+predicate**, not one call site.
[direct for current shape; reasoned for the abstraction]

## (b) Minimum trigger set

| Route | Hook today | Covers | Relevance test | When |
|---|---|---|---|---|
| Module load | `tw_module_notify`, COMING ([`tw_main.c:2102`](../tw_main.c)) | LiME, any insmod collector | taint OOT\|UNSIGNED | before collector `init` |
| Channel open | `tw_pre_open` / open-ret ([`tw_main.c:1232`](../tw_main.c), `:1290`) | AVML `/dev/crash`, `/proc/kcore`, `/dev/mem`, dd, crash | `TW_OPEN_MEM_DEV`, non-self | at open |
| io_uring open | **none** — syscall-path only; inode learned later ([`tw_main.c:727`](../tw_main.c)) | `IORING_OP_OPENAT` | learned inode | after open — **late** |
| ptrace | `tw_pre_ptrace` ([`tw_main.c:2213`](../tw_main.c)) | PEEK on the target | tracee tgid armed | per call |
| process_vm_readv | `tw_pre_pvm_readv` ([`tw_main.c:2304`](../tw_main.c)) | bulk read of target | victim tgid armed | per call |
| bpf | **none** | arbitrary kernel read | read-capable prog load/attach | [future] |
| ioctl | none generic | only bound-channel fds | fd bound | optional |

Minimum shippable set: module, channel open, ptrace, process_vm_readv. Export
hooks (`kernel_write`/`kernel_sendmsg`) are post-read, not primary. io_uring
open and bpf are declared gaps until hooked (`vfs_open`/`do_dentry_open`,
`__sys_bpf`). [direct gaps; reasoned set]

## (c) The race

The nuke is deferred: `cmpxchg` + `queue_work`, up to 200 ms STOP-wait, then a
GUP+filler walk ([`tw_main.c:546-694`](../tw_main.c)) — ~0.1-1.7 s for a 50 MB
target [reasoned]. LiME copies 25-40 K pages/s, so pages copied before their
scrub leak: expected ~1-7 % of target pages, P(≥1 of 5-20 secrets) ≈ 2.5-26 %
[reasoned]. Removing the `poison=1` junk reads means AVML now leaks in that
window instead of receiving noise [direct].

| Option | Effect | Verdict |
|---|---|---|
| Deny at trigger (-EACCES on open; on ptrace/pvm only when aimed at an armed target) | Race closed with probability 1; overt | **Default** |
| Delay: module notifier waits on nuke completion | Collector `init` runs after scrub; notifier is blocking and may sleep | **Default, bounded 2 s** |
| Block reads while nuking | Per-route, misses mmap/splice/io_uring/already-open fds | Reject as primary |
| Accept leak | Operator opt-in; document the odds | `nuke_allow=1` escape hatch |

An open kretprobe runs with preemption disabled and cannot wait; a sleepable
return override is possible but riskier than denying. [reasoned]

## (d) Constraints

- **Atomic:** hooks may only `cmpxchg` + `queue_work` — no allocation, no
  `mmap_read_lock`, no GUP. The nuke stays on the workqueue. [direct]
- **One-shot:** `tw_nuked` is never reset, so after a dry-run or benign module
  load, re-arming can never fire ([`tw_main.c:256`](../tw_main.c)). Reset it in
  `pid_register` — operator write is the only re-arm authority. [direct]
- **Multi-PID:** 16 explicit tgids; threads share mm and the group kill; fork
  children keep COW copies, unwalked. No tree expansion — unbounded blast
  radius and a fork race. [direct cap; reasoned tree limit]
- **Guard bug:** `tw_guard_from_task`'s ancestor test compares against
  `current`, which at kill time is the nuke kworker, so `operator_ancestor` is
  vacuous then ([`tw_main.c:402-416`](../tw_main.c), `:679`). Snapshot at arm;
  split arm-time and kill-time predicates. Also refuse a target that is the
  module loader itself before waiting. [direct]
- **Blocker:** the scrub still uses faulting
  `get_user_pages_remote(...FOLL_WRITE|FOLL_FORCE)` under `mmap_read_lock`
  ([`tw_main.c:290`](../tw_main.c)); default-on destroy turns a false trigger
  into OOM/hang. Replace with a PTE walk before shipping. [direct]

## (e) Minimum changes

`tw_policy.h`: route mask + relevance in `tw_nuke_in`; split
`tw_policy_arm_refuse` (ancestry) from `tw_policy_kill_refuse`; add
`enum tw_channel_action { ALLOW, DENY }` so channel behaviour is an explicit
bit instead of the deny-on-`poison=0` conflation
([`tw_policy.h:462-470`](../tw_policy.h)). Unit tests for `tw_policy_nuke` need
the new field. [direct]

`tw_main.c`: one `tw_request_nuke(route, relevant)` called from the four hooks;
delete `junkify`, read/pread/readv kretprobes, `keep_bytes`, `junk_random`, and
the `poison` junk-read branch — keep channel binding for deny/record; add
`completion` + `nuke_wait_ms` for the notifier; reset `tw_nuked` on arm only
when no nuke is in flight; fix the kill guard; re-point open observation at
`vfs_open`; replace the GCP `nuke_on_channel_open` bool with `nuke_routes`.
Params after: `pid_register`, `nuke_routes`, `nuke_wait_ms`, `nuke_dry_run`,
`block_traces`, `block_modules`; `poison`/`keep_bytes`/`junk_random` gone.
[reasoned estimate]

## (f) Recommendation and defaults

Ship **destroy-and-refuse**, not destroy-and-allow:

- `channel_action=DENY` (memory-channel open refused), `poison`/deceive removed;
- `nuke_routes=module|channel|ptrace|pvm`, one mask, no per-collector flags;
- module route: notifier queues the nuke and waits ≤ `nuke_wait_ms=2000`, then
  lets the load proceed (collector's `init` finds scrubbed pages);
- `pid_register` empty by default, explicit tgids only, one-shot reset on arm;
- `nuke_dry_run=0`, `block_modules=0`.

Honest failure modes: any OOT module (DKMS, vendor) kills the armed process;
a signed/in-tree or already-loaded collector does not trigger; io_uring-open
and bpf bypass until hooked; fork children, page cache, THP, and freed frames
survive; a 2 s wait stalls all module loads; one benign first trigger consumes
the only response. These are stated limits, not passes. [reasoned]
