# L1 copy-hook deceive leg and nuke workqueue — static review

Scope: `tw_main.c` `tw_copy_return()` (L1 deceive leg + nuke trigger),
`tw_pid_set_contains()`, `tw_pid_set_armed()`, `tw_nuke_run()`, and the
`tw_init()`/`tw_exit()` L1 wiring. Static review only; no host was touched.

Reviewed symbols and lines (this checkout):

| Symbol | Location |
|---|---|
| `tw_pid_set`, `tw_pid_set_lock`, `tw_nuke_wq`, `tw_nuke_work`, `tw_nuked` | `tw_main.c:319-343` |
| `tw_pid_set_contains` | `tw_main.c:703-725` |
| `tw_pid_set_armed` | `tw_main.c:727-730` |
| `tw_pid_set_clear` | `tw_main.c:734-754` |
| `tw_pid_register_set` | `tw_main.c:774-910` |
| `tw_nuke_run` | `tw_main.c:927-979` |
| `tw_copy_entry` / `tw_copy_return` | `tw_main.c:2921-2935` / `2937-3076` |
| L1 deceive leg | `tw_main.c:3014-3028` |
| nuke trigger | `tw_main.c:2987-2997` |
| `tw_init` L1 wiring | `tw_main.c:3523-3528` |
| `tw_exit` L1 wiring | `tw_main.c:3773-3780` |
| `tw_policy_nuke` | `tw_policy.h:617-626` |
| `tw_policy_layer_redact` | `tw_policy.h:564-575` |
| `tw_fill_masked` | `tw_fill.h:187-210` |

Default flags matter for severity: `deceive = true` (`tw_main.c:2508`),
`redact = false` (`tw_main.c:261`). The **nuke trigger runs in the default
build** (it is outside the `if (redact)` block); the **L1 deceive leg runs only
with `redact=1`**.

---

## Summary of findings

| ID | Question | Severity | Verdict |
|---|---|---|---|
| BUG-1 | (4) No guard against arming/killing a critical PID | **blocker** | must fix before shipping L1 nuke |
| BUG-2 | (2) Deceive leg corrupts non-LiME `copy_mc_to_kernel` callers | **high** (redact=1 only) | must fix before enabling `redact` with `pid_register` |
| BUG-3 | (4) `SIGSTOP` is fire-and-forget; "STOP removes the data race" is false | medium | fix |
| BUG-4 | (4) Nuke scrub is a sleeping, non-cancellable walk of a stopped mm; `tw_exit` blocks on it | medium (hang risk) | fix / bound |
| OBS-1 | (3) `atomic_cmpxchg` + `queue_work` trigger | low | correct; one-shot is never re-armed |
| OBS-2 | (5) `tw_exit` flush/destroy ordering | info | correct |
| OBS-3 | init failure paths leak `tw_nuke_wq` | low | fix |
| — | (1) `tw_pid_set_contains` in atomic context | info | safe; no deadlock |

---

## (1) `tw_pid_set_contains` — spinlock + bsearch in the kretprobe handler

**Answer: safe.** No defect found.

- The kretprobe return handler runs with **preemption disabled but local IRQs
  enabled** on x86_64. `spin_lock_irqsave(&tw_pid_set_lock, flags)` is therefore
  the correct primitive (plain `spin_lock` would also be legal today because no
  IRQ handler takes this lock, but `irqsave` is the defensible choice).
- The search is a bounded binary search over a sorted `u64[]`
  (`TW_PID_SET_MAX = 262144`, so ≤ 18 comparisons), no sleeping. Hold time is
  nanoseconds.
- The array is only ever freed **after** the lock is dropped (`kvfree(oldpfns)`
  at `tw_main.c:752` and `889-890`), so the pointer read under the lock is
  always either valid or `NULL`. No use-after-free from a concurrent clear /
  re-register.

**Lock ordering vs `tw_pid_register_set` / `tw_pid_set_clear`:** there is a
single spinlock (`tw_pid_set_lock`) and it is never nested with another lock.

- `tw_pid_register_set` takes `mmap_read_lock(mm)` (`tw_main.c:850`) **before**
  it takes the spinlock (`:875`), and releases it first (`:852`); the two are
  never held together.
- `tw_pid_set_clear` and `tw_nuke_run` take only this spinlock, and `tw_nuke_run`
  releases it before `kill_pid()` / `get_task_mm()` / `mmap_read_lock()`.
- `get_pid()` / `put_pid()` under the spinlock are atomic-safe (`refcount_inc` /
  `refcount_dec_and_test` → `kmem_cache_free`, `put_pid_ns` → RCU). No sleeping.

Minor note (not a bug): `tw_pid_set_clear()` (`:740-750`) and the publish block
in `tw_pid_register_set` (`:877-887`) call `put_pid()` and `memset()` of the
16-entry target array while holding the spinlock with IRQs off. `put_pid()` can
cascade into `kmem_cache_free` + `put_pid_ns` (RCU), so the hold is a little
longer than the "nanoseconds" comment at `:700-702` implies — but it is
process-context-only and off the hot path.

---

## (2) Deceive leg: `tw_fill_masked(args->dst, …)` on every matching copy

**Answer: yes — this can corrupt a non-LiME caller. Blast radius is every
page-sized `copy_mc_to_kernel(dst, src, PAGE_SIZE)` issued by a user task whose
`src` is the direct-map alias of a registered page.**

The gate before the L1 write (`tw_main.c:3014-3028`) is:

```c
if (redact) {
    ...
    if (tw_pid_set_armed() && args->src &&
        virt_addr_valid(args->src) && !is_vmalloc_addr(args->src)) {
        struct tw_layer_in lin = { .layer = TW_LAYER_PROCESS,
                                   .pid_in_set = tw_pid_set_contains(
                                       page_to_pfn(virt_to_page(args->src))),
                                   .anon_user_page = false };
        if (tw_policy_layer_redact(&lin))
            tw_fill_masked(args->dst, args->dst, good, tw_fill_seed_next());
    }
}
```

The predicate is **only** "source PFN is in the registered set". It is **not**
"the caller is LiME" and it is **not** "this is a confirmed acquisition".

Problems:

1. **No caller-identity check.** The hook identifies LiME by proxy — `size ==
   PAGE_SIZE` (`tw_copy_entry`, `tw_main.c:2926-2933`) plus `task_kind ==
   TW_TASK_USER` (`:2959`) — not by who called `copy_mc_to_kernel`. The module's
   own documentation concedes the proxy is unsound:
   `docs/ACQUISITION-METHODS.md:212` "Caveat: `copy_mc_to_kernel` has other
   in-tree callers." `copy_mc_to_kernel()` is the generic machine-check-safe
   copy and has in-tree users beyond LiME (the pmem/DAX read paths,
   `drivers/nvdimm/pmem.c` → `copy_mc_to_kernel(buf, nsio->addr + offset,
   size)`, and `fs/dax.c`, per the upstream `memcpy_mcsafe` → `copy_mc_to_kernel`
   renovation). Those run in the context of a user task doing `read()`.

2. **The destination is the caller's own buffer.** `args->dst = (void
   *)regs->di` is argument 1 of `copy_mc_to_kernel`. Rewriting it silently
   corrupts whatever the caller is about to consume (a dump's bounce buffer for
   LiME, but *any* kernel buffer for anyone else). There is no downstream
   self-consistency property to mask the corruption, as there is for LiME's
   hash/deflate (the whole reason the copy hook is placed "before deflate").

3. **The leg drops the confirmation/actor gate that the shipped path keeps.**
   The non-`redact` path only rewrites when `tw_policy_sanitize_copy(marked,
   s.content)` is true, i.e. `actor_marked || content == PRESENT`
   (`tw_policy.h:411-415`). The L1 leg rewrites on PFN membership alone, so it
   fires even when no canary has confirmed and the actor is not marked. That is
   intentionally broader for "redact the registered page before the first canary
   page", but it is exactly what widens the blast radius past the confirmed
   dumper.

Concrete non-LiME corruption example (narrow but real): any user-task kernel
path that page-copies a registered process's page through `copy_mc_to_kernel`.
The pmem/DAX readers have *device/DAX* source PFNs, so the PID-set gate will
usually not match them — but the design offers no guarantee, and any in-tree or
third-party caller that copies a *regular RAM* page owned by the registered
process (page-sized, from the direct map) will have its destination silently
rewritten. The identity predicate cannot tell "LiME dumping the target" from
"the kernel legitimately copying the target's page".

Severity: **high** (silent, wrong-target data corruption; crash or wrong results
downstream of the corrupted buffer). Gated behind `redact=1`, so not on in the
default build.

Fix:

- Add a caller-identity gate. Attribution already resolves the caller module via
  `sprint_symbol(buf, regs->ip)` in `tw_attrib_owner()` (`tw_attrib.c:50-86`),
  and the record shows `owner=module:lime` for real dumps. Gate the L1 write on
  `a.owner == TW_OWNER_MODULE && !strcmp(a.module, "lime")` (or, at minimum,
  require `d.confirmed || marked` as the shipped path does). Keep the
  `size == PAGE_SIZE` + direct-map + PFN-set gate as defense in depth.
- If the product intent is "withhold the registered process from *any* dumper",
  then the hook must still identify "dumper" — the caller-module test above is
  the minimum; a full fix is to match LiME's `.text` range / a small allow-list
  of known acquisition primitives rather than the global `copy_mc_to_kernel`.

---

## (3) Nuke trigger: `atomic_cmpxchg` + `queue_work`

**Answer: correct for a one-shot trigger; no harmful race found.**

```c
if (tw_nuke_wq && d.confirmed) {
    struct tw_nuke_in nin = { .acquisition_confirmed = d.confirmed,
                              .pid_armed = tw_pid_set_armed(),
                              .already_nuked = atomic_read(&tw_nuked) != 0 };
    if (tw_policy_nuke(&nin) &&
        atomic_cmpxchg(&tw_nuked, 0, 1) == 0)
        queue_work(tw_nuke_wq, &tw_nuke_work);
}
```

- `atomic_cmpxchg(&tw_nuked, 0, 1) == 0` is a correct single-winner gate: exactly
  one kretprobe instance flips 0→1 and calls `queue_work`, so the single global
  `struct work_struct tw_nuke_work` is queued at most once. No double-queue race.
- The `already_nuked` field in `nin` is only advisory for `tw_policy_nuke`
  (`tw_policy.h:623-626`); the `cmpxchg` is the real serialization. This is
  double-checked locking and is safe even across CPUs.
- `queue_work()` is legal in atomic context (kretprobe handler).

Limitations (low severity, not crashes):

- `tw_nuked` is **never reset**, so the nuke is strictly one-shot for the life of
  the module. Re-arming `pid_register` after a first confirmed acquisition will
  deceive (redact) but will **not** nuke again. If a second nuke is intended
  after a re-registration, `tw_nuked` must be reset in `tw_pid_register_set`
  (only when a fresh, confirmed acquisition should re-trigger).
- `d.confirmed` means "the canary page was seen in a copy" (`tw_policy_decide`,
  `tw_policy.h:495-499`). The canary is a module-owned page in the direct map
  (`tw_canary.c:32-39`), so *any* full-RAM dump confirms — including a legitimate
  or accidental one. The nuke therefore fires on any full-memory acquisition
  once a PID is armed; that is a policy consequence, not a race.

---

## (4) `tw_nuke_run`: SIGSTOP then SIGKILL of the registered PID

### BUG-1 (blocker): no guard against arming a critical PID

`tw_pid_register_set` (`tw_main.c:774-910`) accepts **any** positive PID that
resolves to a task with an mm (`get_task_mm(task)` returning non-NULL rejects
kthreads, `:836-841`, but nothing else). There is no exclusion for:

- PID 1 / init / systemd (host init namespace, or the container init),
- the SSH daemon, kubelet, systemd-journald, or the operator's own shell,
- the very process writing to `/sys/module/tripwire_lkm/parameters/pid_register`.

On a confirmed acquisition, `tw_nuke_run` does, unconditionally:

```c
kill_pid(snap[i].pid, SIGSTOP, 1);   /* :944 */
...
kill_pid(snap[i].pid, SIGKILL, 1);   /* :974 */
```

The third argument `1` is the `priv` flag, which becomes `SEND_SIG_PRIV`
(a *forced*, kernel-initiated signal). Since upstream commit
`3597dfe01d12f` ("signal: Always deliver the kernel's SIGKILL and SIGSTOP to a
pid namespace init", Linux ~4.14/4.19), a pid-namespace init **cannot** ignore a
forced SIGKILL/SIGSTOP. So the kernel's own "you can't kill init" protection does
**not** save PID 1 here:

- Host init-ns PID 1 → host init dies → `Attempted to kill init!` kernel panic
  (machine death).
- Container PID 1 → container init dies → container torn down.
- sshd / the operator's session → access is cut off.
- Any registered daemon → silently scrubbed (its private anonymous pages
  zeroed) and then killed.

The scrub also walks the target's mm and zeroes private writable anonymous pages
before the kill, so the damage is not just the kill; it destroys the process's
data first.

This is default-live: `deceive = true`, the copy kretprobe is armed whenever
`copy_mc_to_kernel` resolves, and the nuke block is outside `if (redact)`.

Fix (required before shipping):

- Refuse to register PIDs that are `is_global_init(task)` / in the initial PID
  namespace's PID 1, or `task->pid == 1`, and refuse kernel threads (already
  rejected) and PF_USER_WORKER/PF_IO_WORKER.
- Add a deny-list / explicit `--i-know` opt-in: e.g. require the operator to
  also pass a non-default `nuke=1` (the nuke is currently enabled merely by
  arming `pid_register`), and/or refuse `pid == 1`, `uid 0` system daemons, and
  the `sshd`/`systemd` comm by default.
- Never treat "operator arms a PID" as license to kill that PID; require a
  separate confirmation for the *destroy* leg, or at least document and gate it
  behind an explicit module parameter that defaults to off.

### BUG-3 (medium): `SIGSTOP` is fire-and-forget — the "STOP removes the data race" comment is false

`kill_pid(snap[i].pid, SIGSTOP, 1)` only *queues* SIGSTOP; the target stops
asynchronously (at its next signal-delivery point). The code does not wait for
the target to reach the stopped state before it begins the scrub loop
(`tw_main.c:941-969`). Consequences:

- The comment at `tw_main.c:924-926` ("STOP before SCRUB removes the data race")
  overstates the guarantee. The scrub (`get_user_pages_remote` + `tw_fill_bytes`)
  can begin while the target is still running, so pages can change after they are
  scrubbed (scrub-then-write → the secret survives) or during the walk (tearing).
- For an mm shared across *processes* (`CLONE_VM` without `CLONE_THREAD`), only
  the registered thread group is signaled; the sibling that shares the mm keeps
  running, so the data race is not removed at all.

Fix: wait for the target to actually stop before scrubbing — e.g. check
`task->state`/`task_is_stopped()` in a bounded loop, or use the cgroup freezer /
`wait_task_inactive()` semantics — and fail/abort the scrub if the target cannot
be quiesced.

### BUG-4 (medium, hang risk): sleeping, non-cancellable mm walk of a forcibly stopped process

`tw_nuke_run` holds `mmap_read_lock(mm)` (`:963`) across `tw_nuke_mm` →
`get_user_pages_remote(..., FOLL_WRITE | FOLL_FORCE, ...)` (`:632-633`), which
can sleep (swap-in, file IO on private file-backed pages that are GUP'd before
the per-page policy filter rejects them). There is no timeout and no re-check.

- `mmap_read_lock` is reentrant for readers, so the nested `mmap_read_lock`
  inside `get_user_pages_remote` does **not** deadlock by itself — I verified
  that specific concern and it is not a bug here.
- The residual hang risk is: the nuke is an unbounded, sleeping walk of an mm
  whose owner was just force-stopped, and `tw_exit` then calls
  `flush_workqueue(tw_nuke_wq)` (`:3776`), so `rmmod` blocks until the walk
  finishes. A target wedged in a fault/IO while stopped (or a sibling holding a
  needed lock) can stall the workqueue and therefore stall unload indefinitely.

Fix: bound the walk (limit scrub to the PFN set already cached at arm time rather
than a full live mm re-walk), add a timeout/batch, and/or make `tw_exit` not
block indefinitely on a hostile target.

---

## (5) `tw_exit` L1 flush/destroy ordering vs a queued nuke

**Answer: correct.** No defect found.

```c
if (tw_copy_armed)
    unregister_kretprobe(&tw_krp_copy);      /* :3714-3715  (earlier) */
...
if (tw_nuke_wq) {
    flush_workqueue(tw_nuke_wq);             /* :3776 */
    destroy_workqueue(tw_nuke_wq);           /* :3777 */
    tw_nuke_wq = NULL;                       /* :3778 */
}
tw_pid_set_clear();                          /* :3780 */
```

- `unregister_kretprobe(&tw_krp_copy)` runs **before** `flush_workqueue`, and
  unregister synchronizes with in-flight handlers, so no new `queue_work()` can
  arrive after the flush begins. That ordering is load-bearing and is currently
  correct.
- `flush_workqueue` drains the single pending/running nuke, and `tw_nuke_run`
  holds its own `get_pid()` refs over the live set, so `tw_pid_set_clear()`
  afterwards is safe (no use-after-free of the pid handles).
- `destroy_workqueue` after `flush_workqueue` is the correct sequence.

---

## OBS-3 (low): `tw_nuke_wq` leaks on `tw_init` failure paths

`alloc_workqueue` succeeds at `tw_main.c:3524`, but `tw_init` returns early
without destroying it when `tw_canary_init` fails (`:3533-3539`) or
`tw_arm_open_hook` fails (`:3546-3551`). A failed `insmod` therefore leaks the
workqueue. Harmless in practice (the load failed), but worth a cleanup.

---

## Fix priority

1. **BUG-1 (blocker)** — guard `tw_pid_register_set` / `tw_nuke_run` against
   critical PIDs and gate the destroy leg behind an explicit opt-in.
2. **BUG-2 (high)** — require caller identity (or confirmation/actor mark) before
   the L1 `tw_fill_masked(args->dst, …)` write.
3. **BUG-3 / BUG-4 (medium)** — make the nuke's STOP synchronous and bound the
   scrub walk so it cannot hang the workqueue (and therefore `rmmod`).
4. **OBS-1 / OBS-3 (low)** — decide/re-document the one-shot semantics and fix
   the init failure-path leak.

Static review only; no changes made to source and no host operations performed.
