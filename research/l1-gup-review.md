# L1 GUP/mmap enumeration — deadlock, hang & memory-bug review

**Status:** static review (read-only). **Author:** reviewer-gup. **Date:** 2026-11-29.
**Scope:** `tw_main.c` (`tw_collect_range`, `tw_pid_collect_mm`, `tw_nuke_range`,
`tw_nuke_mm`, `tw_find_task`, `tw_pid_register_set`, `tw_nuke_run`,
`tw_pid_set_clear`) and `tw_policy.h` (`tw_policy_destroy_scope`,
`tw_policy_pid_match`). Kernel semantics cross-checked against `mm/gup.c`
(Linux v6.6): `get_user_pages_remote`, `__get_user_pages_locked`,
`faultin_page`, `is_valid_gup_args`.

**Evidence discipline (per `AGENTS.md`):** every finding below is a static
reading of source + kernel API contract. Nothing was compiled, loaded, or run;
no measurement is claimed. A verification run that reproduces the arm-time
OOM/hang is **future work** (there is no `results/` row for it).

---

## 0. TL;DR

The "MACHINE BREAKS once L1 is armed+started" report is fully explained by two
interacting design deviations from the architecture spec
([`research/l1-nuke-architecture.md`](../research/l1-nuke-architecture.md) §4.2,
which specified `walk_page_range()` PTE enumeration/scrub):

1. **The code uses `get_user_pages_remote()` instead of a PTE walk.** GUP
   *faults pages in* (swap-in, file read, anonymous COW). Registering a PID —
   and, worse, nuking one — therefore **allocates real memory and does disk/swap
   I/O against the target's mm**, up to the 1 GiB collect cap and *unbounded* for
   the nuke. On a running or partly-swapped process this is an OOM/hang vector.
2. **GUP is called with `locked=NULL` while holding `mmap_read_lock`.** That
   makes GUP run `handle_mm_fault()` *without* `FAULT_FLAG_ALLOW_RETRY`, i.e.
   blocking faults execute while the mmap read lock is still held. Any
   concurrent `mmap_write_lock` user (munmap/mremap/fork/exit) then stalls behind
   us, and an ABBA deadlock is possible if the fault waits on a resource owned by
   a writer.

Both are in the exact paths the operator exercises when arming (`pid_register`)
and when an acquisition confirms (nuke). They are correctable without touching
the host; fixes are in §3.

---

## 1. Summary of findings

| ID | Severity | Location | One-line |
|---|---|---|---|
| GUP-1 | **blocker** | `tw_collect_range:580`, `tw_nuke_range:632` | `get_user_pages_remote` faults in non-present pages → swap-in / file-read / COW allocation = OOM + hang on arm and on nuke |
| GUP-2 | **blocker** | `tw_pid_register_set:850`, `tw_nuke_run:963`, `tw_collect_range:580`, `tw_nuke_range:632` | `locked=NULL` ⇒ `FOLL_UNLOCKABLE` never set ⇒ blocking faults run under `mmap_read_lock` ⇒ stall + ABBA deadlock |
| GUP-3 | **high** | `tw_nuke_run:944` | `SIGSTOP` is asynchronous; scrub runs against a still-live mm — the "STOP removes the data race" claim is false |
| GUP-4 | **high** | `tw_nuke_run:954-960` | `pid_task()` without `rcu_read_lock` and no `get_task_struct()` → use-after-free read of `task` / its mm |
| GUP-5 | **high** | `tw_nuke_mm:673`, `tw_nuke_range:625` | Nuke walk is unbounded (no cap) and `FOLL_WRITE\|FOLL_FORCE` COWs the whole private-file footprint → unbounded anon allocation |
| GUP-6 | medium | `tw_nuke_range:648` | `present_write` is hard-coded `true` instead of `pte_present && pte_write` from a PTE walk |
| GUP-7 | low | `tw_collect_range:587-591` | PFN stored after `put_page` → PFN recycle staleness; shared zero-page PFN inflates the count toward the cap |
| GUP-8 | low | `tw_collect_range:582-584` | On `-EINTR`/`-EFAULT` the loop advances one page per GUP call → slow, bounded, but wasteful walk of a whole VMA |

Verified **not** bugs (see §4): `put_page` balance, `get_task_mm`/`mmput`,
`get_task_struct`/`put_task_struct`, `get_pid`/`put_pid` in the setter and in
`tw_pid_set_clear`, and the 2 MiB `kvmalloc_array`.

---

## 2. Root-cause synthesis (why arming breaks the machine)

### 2.1 `get_user_pages_remote` is a *faulting* API, not a PTE reader

`tw_collect_range()` is documented as "Pin the **present** pages of [start,end)"
(`tw_main.c:566`), and `tw_pid_register_set` as walking "present-page PFNs".
But the implementation does not walk PTEs — it calls

```c
ret = get_user_pages_remote(mm, addr, nr, FOLL_FORCE, pages, NULL);   /* :580 */
```

`get_user_pages_remote()` (and any non-`FOLL_NOWAIT` GUP) **faults in** any
non-present page via `faultin_page()` → `handle_mm_fault()`. With `FOLL_FORCE`
and no `FOLL_WRITE` this is a *read* fault, so:

- a swapped-out anonymous page is **swapped back in** (allocation + swap I/O);
- a non-resident file-backed page is **read from disk** into page cache
  (allocation + I/O);
- an untouched anonymous mapping is **PTE-populated** with the shared zero page
  (page-table allocation churn).

None of that is "collect the PFNs that are already resident." On a daemon with a
large heap/stack reserve or a large mapped file, arming therefore faults in up to
`TW_PID_SET_MAX = 262144` pages (**1 GiB**) of the *target's* memory while the
target is running. That is the arm-time OOM/hang.

### 2.2 `locked=NULL` means GUP cannot drop the mmap read lock

`get_user_pages_remote()` → `is_valid_gup_args()` sets `FOLL_UNLOCKABLE` **only
when `locked` is non-NULL**:

```c
/* mm/gup.c:2243 */
if (locked) {
    if (WARN_ON_ONCE(*locked != 1))
        return false;
    gup_flags |= FOLL_UNLOCKABLE;
}
```

With `locked=NULL`, `FOLL_UNLOCKABLE` is not set, so `faultin_page()` never sets
`FAULT_FLAG_ALLOW_RETRY` (`mm/gup.c:934`), and `__get_user_pages_locked()` takes
the single-pass branch (`mm/gup.c:1510`) that never drops the lock. Result:
**every blocking fault (swap-in, file read, folio-lock wait, driver `->fault()`)
executes to completion while the caller's `mmap_read_lock(mm)` is still held.**

Because the target process (collect leg) is running, its own threads can be in
`mmap_write_lock` users (`mmap`, `munmap`, `mremap`, `fork`, `exit_mmap`) at the
same time. They block behind our read lock; and if the fault we are blocking on
waits on a folio / inode lock held by a writer that needs the write lock, we have
an ABBA deadlock. Even without the deadlock, holding the mmap read lock across
disk/swap I/O stalls the entire process (and can stall the system under memory
pressure).

The fix suggested in the task — *"pass `&locked` and re-check"* — is the correct
API-level fix (it enables `FOLL_UNLOCKABLE`, so GUP can drop/retake the read
lock), **but it is not sufficient on its own**: once GUP drops the lock, the
`vma` and the maple-tree `mas` iterator used by `mas_for_each` are invalid. The
walk must become re-entrant (see §3.2).

---

## 3. Findings and fixes

### GUP-1 — blocker — GUP faults pages in instead of enumerating present pages

**Where:** `tw_collect_range` (`tw_main.c:580`), `tw_nuke_range`
(`tw_main.c:632`); fed by `tw_pid_collect_mm`/`tw_nuke_mm`.

**Problem.** Both the collect leg and the nuke leg substitute GUP for the
specified `walk_page_range()` PTE walk. GUP's contract is "give me the pages
(and *make them present/writable*), possibly by faulting". That is the opposite
of what a "resident-page" enumeration and a "scrub already-present private-anon
pages" operation need.

- Collect leg: `FOLL_FORCE` read faults → swap-in + file read + zero-page PTE
  population, up to 1 GiB, against a **running** target.
- Nuke leg: `FOLL_WRITE | FOLL_FORCE` write faults → **COW of every clean
  private file-backed page** (allocates a new anonymous page per page), swap-in
  of swapped anon, and dirtying — all against a target the operator expects to
  merely scrub.

Both allocate memory and do I/O inside the mmap-read-locked walk. This is the
primary "machine breaks" mechanism.

**Fix.** Replace GUP with a PTE walk, exactly as the architecture doc specified:

- Collect: `mmap_read_lock(mm)` + `walk_page_range(mm, 0, TASK_SIZE,
  &walk_ops, &b)` with `mm_walk_ops.pte_entry` doing
  `pte_present(pte) && !pte_none(pte) && !is_zero_pfn(pte_pfn(pte))` →
  `page = vm_normal_page(vma, addr, pte)` → `page_to_pfn(page)` (no ref needed
  for a snapshot; or `get_page`/`put_page` around the `page_to_pfn` if you want
  to keep the struct page alive for the conversion only). `walk_page_range`
  handles `cond_resched`, hugetlb, and holes.
- Nuke: same `walk_page_range`, but `pte_present(pte) && pte_write(pte)` →
  `vm_normal_page()` → compute `struct tw_destroy_in` from the PTE/VMA (see
  GUP-6) → if `tw_policy_destroy_scope(&in)`: `get_page(page)` →
  `kmap_local_page` → `tw_fill_bytes` → `kunmap_local` → `put_page`.

This touches **only already-resident pages**: no fault, no swap-in, no COW, no
allocation, no I/O. `walk_page_range` is `EXPORT_SYMBOL_GPL` and the module is
GPL, so it links.

---

### GUP-2 — blocker — `locked=NULL` under `mmap_read_lock` ⇒ blocking faults cannot drop the lock

**Where.** `tw_pid_register_set:850-852` and `tw_nuke_run:963-965` hold
`mmap_read_lock(mm)` and call `tw_pid_collect_mm`/`tw_nuke_mm`, which call
`get_user_pages_remote(..., NULL)` (`tw_main.c:580`, `:632`).

**Problem.** As established in §2.2, `locked=NULL` ⇒ no `FOLL_UNLOCKABLE` ⇒
`handle_mm_fault` runs synchronously under the read lock. Consequences:

1. **Stall:** swap-in/file-read under `mmap_read_lock` blocks every
   `mmap_write_lock` waiter in that mm (all threads trying to `mmap`/`munmap`/
   `fork`/exit).
2. **ABBA deadlock:** if the fault waits on a folio/page lock held by a context
   that is itself waiting for the mmap write lock, neither progresses.

Note this is **not** a double-`down_read` bug: `get_user_pages_remote` with
`locked=NULL` passes a `local_locked = 1`, so GUP *asserts* the lock is held and
does **not** re-take it (`mm/gup.c:2335`, `:1482-1489`). The hazard is precisely
that it also **cannot release** it during blocking faults.

**Fix.** Two acceptable options, in order of preference:

- **Preferred:** eliminate GUP (GUP-1). A `walk_page_range` PTE walk never
  faults, so the read lock is never held across a blocking fault in the first
  place.
- **If GUP must be kept:** pass `&locked` (initialized `1`) so `FOLL_UNLOCKABLE`
  is set, and after every call:

  ```c
  int locked = 1;
  mmap_read_lock(mm);
  ret = get_user_pages_remote(mm, addr, nr, flags, pages, &locked);
  if (locked == 0) {
      mmap_read_lock(mm);          /* GUP dropped it */
      locked = 1;
      /* vma and any mas iterator are STALE — re-locate, do not trust them */
  }
  ```

  **And** make the walk re-entrant: with `mas_for_each` you cannot resume the
  iterator after a drop. Re-run `find_vma(mm, addr)` (or restart `mas_for_each`
  from the last committed `addr`) after every re-lock, and re-check
  `vma->vm_start/vm_end/flags`. This is why the PTE-walk option is strongly
  preferred — `walk_page_range` already encapsulates this.

---

### GUP-3 — high — `SIGSTOP` is not awaited; the scrub races a live mm

**Where.** `tw_nuke_run:942-944` (STOP) → `:947-969` (SCRUB).

**Problem.** `kill_pid(pid, SIGSTOP, 1)` queues the signal and returns
immediately. The scrub loop starts right away, so the target can still be
running while `tw_nuke_range` walks and writes its pages. The comment at
`tw_main.c:924-925` ("STOP before SCRUB removes the data race") is therefore not
true as implemented. The architecture spec explicitly required a wait
([`research/l1-nuke-architecture.md`](../research/l1-nuke-architecture.md)
§4.2 item 2: "verify every thread is TASK_STOPPED/TASK_TRACED"); that step was
dropped.

`mmap_read_lock` still protects the VMA *tree* from concurrent munmap/mremap, so
this is not (by itself) a structural corruption; it is a data race on page
contents, and it keeps the GUP-1/GUP-2 hazards live during the window.

**Fix.** Before the SCRUB loop, wait for the group to actually stop:

```c
/* after kill_pid(..., SIGSTOP, 1) */
rcu_read_lock();
for_each_thread(task, t)
    ; /* check task->__state / use wait_task_inactive(task, TASK_STOPPED) */
rcu_read_unlock();
```

Concretely, iterate the thread group under RCU and `wait_task_inactive(t, 0)`
(or loop until every thread is `TASK_STOPPED`/`TASK_TRACED`/already gone), with a
bounded wait and a fallback that skips rather than blocks forever on a thread in
`TASK_UNINTERRUPTIBLE` (as the spec notes).

---

### GUP-4 — high — `pid_task()` without RCU and no `get_task_struct()` → UAF read

**Where.** `tw_nuke_run:954-960`.

**Problem.**

```c
task = pid_task(snap[i].pid, PIDTYPE_PID);   /* no rcu_read_lock */
if (!task) continue;
if (!tw_policy_pid_match(..., task_tgid_nr(task), task->start_boottime))
    continue;
mm = get_task_mm(task);                       /* derefs task->mm */
```

`pid_task()` uses `rcu_dereference_check(..., lockdep_tasklist_lock_is_held())`
— the caller must hold either the RCU read lock or the tasklist lock; here it
holds neither. A `get_pid()` keeps the `struct pid` alive, but **not** the
`struct task_struct` at the other end of the pid hlist. If the process exits
concurrently (it is not yet confirmed stopped, and can receive an external
`SIGKILL`), the task is RCU-freed and `task_tgid_nr(task)`, `task->start_boottime`
and `get_task_mm(task)` become use-after-free reads (and `get_task_mm` on a freed
task dereferences `task->mm`). `tw_find_task()` (`tw_main.c:762-767`) does this
correctly; `tw_nuke_run` does not.

**Fix.** Mirror `tw_find_task`:

```c
rcu_read_lock();
task = pid_task(snap[i].pid, PIDTYPE_PID);
if (task)
    get_task_struct(task);
rcu_read_unlock();
if (!task)
    continue;
if (!tw_policy_pid_match(...))
    goto put;
mm = get_task_mm(task);
...
put:
put_task_struct(task);
```

Keep the `get_task_struct` ref across the whole scrub (it can sleep in the
`walk_page_range`/`cond_resched` path).

---

### GUP-5 — high — nuke is unbounded and `FOLL_WRITE|FOLL_FORCE` COWs the whole private-file footprint

**Where.** `tw_nuke_mm:673-679`, `tw_nuke_range:625-664`.

**Problem.** The nuke leg has **no cap** (the `TW_PID_SET_MAX` bound applies only
to the collect PFN array). `tw_nuke_range` walks every private writable
non-shared VMA to its end and calls GUP with `FOLL_WRITE | FOLL_FORCE`. For a
`MAP_PRIVATE` file mapping, a write fault **COWs** every touched page into a new
anonymous page, even if the process never wrote it. For swapped anonymous pages
it swaps them in. The only thing bounded is the `b.scrubbed` counter, which
increments *after* the policy filter — but the COW/swap-in/allocation happens
*before* the filter, for every page in the VMA.

A target with a large private file mapping (or a large swapped heap) therefore
triggers **unbounded** anonymous allocation at nuke time → OOM. This is a second,
independent machine-breaker, on the *nuke* path rather than the *arm* path.

**Fix.** (a) Bound the nuke walk with a page budget (reuse `TW_PID_SET_MAX` or a
dedicated cap) and stop with a diagnostic when exceeded; and (b) switch to the
PTE-walk scrub (GUP-1) so that only **already-present, already-writable**
anonymous pages are touched and COW is never forced.

---

### GUP-6 — medium — `present_write` hard-coded instead of derived from the PTE

**Where.** `tw_nuke_range:644-652`, `tw_policy.h:587` (field doc:
`pte_present && pte_write`).

**Problem.**

```c
in.present_write = true;   /* unconditional */
```

The field contract says `present_write = pte_present && pte_write`, and the
policy predicate `tw_policy_destroy_scope()` treats it as a *selection* test. By
forcing it true after a `FOLL_WRITE` GUP call, the code has already COW'd/written
the page *before* the policy runs, so the "is this page writable-present?"
decision is computed post-hoc from the mutation instead of observed. This is why
clean private-file pages get COW'd and then scrubbed (they "become" anon +
mapcount-1 as a side effect of the probe).

**Fix.** With the `walk_page_range` scrub (GUP-1), set
`in.present_write = pte_write(pte)` (and `in.zero_page = vm_normal_page() ==
NULL`) from the observed PTE, matching the field contract. This makes the filter
observe the page's state without mutating it.

---

### GUP-7 — low — PFN snapshot staleness and zero-page inflation

**Where.** `tw_collect_range:587-591`, `tw_pid_register_set:867-868`.

**Problem.**

```c
b->pfns[b->count++] = page_to_pfn(pages[i]);
put_page(pages[i]);
```

The PFN is stored after the page ref is dropped, so the PFN may be recycled
before it is used by the copy-hook membership test (`tw_pid_set_contains`). This
is the documented "PFN set drifts" floor, but it is worth flagging because a
recycled PFN can redact the *wrong* (innocent) page. Additionally, every
untouched anonymous mapping resolves to the **shared zero-page PFN**, so a large
untouched region counts toward `b.count`/the cap and can spuriously return
`-E2BIG` before any real page is collected.

**Fix.** Skip the zero PFN (`is_zero_pfn(pfn)` or `page == ZERO_PAGE(0)`) during
collection, and either accept the drift as a documented floor or re-walk before
use. (Not a crash; low priority.)

---

### GUP-8 — low — one-page-at-a-time walk on repeated error

**Where.** `tw_collect_range:582-584`.

**Problem.** On `ret <= 0` the loop does `addr += PAGE_SIZE` and continues. If
the operator's writer gets a fatal signal, `get_user_pages_remote` returns
`-EINTR` for the rest of the walk, so the code performs up to `vma size /
PAGE_SIZE` (≥ 1 GiB worth) GUP calls that each immediately fail — slow, but
bounded and non-fatal.

**Fix.** `break` (or propagate) on `-EINTR` and `-EFAULT`/`-ENOMEM` rather than
continuing page-by-page.

---

## 4. Answers to the four investigation questions

**(1) `mmap_read_lock(mm)` + `get_user_pages_remote(..., locked=NULL)` — correct?**

Not correct, but the mechanism is subtler than "COW/stack-expansion needs the
write lock":

- **Stack expansion:** GUP does **not** expand the stack; a fault below the
  stack VMA finds no VMA (`gup_vma_lookup`) and returns `-EFAULT`. No write-lock
  requirement here.
- **COW that mutates the VMA:** COW (`wp_page_copy`/`do_cow_fault`) runs fine
  under `mmap_read_lock` — that is how ordinary user write faults run. It does
  not need `mmap_write_lock`. No intrinsic write-lock deadlock.
- **The real defect:** `locked=NULL` ⇒ `FOLL_UNLOCKABLE` is never set ⇒ GUP
  cannot drop the read lock during *blocking* faults (swap-in, file read, folio
  lock waits). Blocking faults therefore run while the read lock is held → stall
  and ABBA deadlock with concurrent `mmap_write_lock` holders.
- **Should you pass `&locked` and re-check?** Yes — passing `&locked` (init `1`)
  enables `FOLL_UNLOCKABLE` and lets GUP drop/retake the lock. But you must also
  treat the `vma`/`mas` iterator as stale after a drop and re-locate it. The
  cleanest fix is to stop using GUP here and use `walk_page_range` (GUP-1).

**(2) `FOLL_FORCE`/`FOLL_WRITE` side effects on a RUNNING process.**

| Effect | Which leg | Hazard |
|---|---|---|
| Swap-in of swapped anon | collect (read) + nuke (write) | allocation + swap I/O → OOM/hang |
| Read of non-resident file pages | collect (read) | page-cache allocation + disk I/O |
| COW of clean private-file pages | nuke (`FOLL_WRITE`) | allocation of a new anon page per page (unbounded, GUP-5) |
| Dirtying (`FOLL_TOUCH` + write) | nuke | sets dirty on anon pages (intended here; not a file-writeback corruption because `VM_SHARED` VMAs are skipped at `tw_nuke_mm:674`) |
| PTE population of untouched anon | collect | page-table churn, zero-page PFN inflation |

Writeback **to files** is avoided only because the nuke skips `VM_SHARED` and
`FOLL_WRITE` on `MAP_PRIVATE` COWs (so the page-cache page is left intact). The
OOM/hang effects above are the ones that matter.

**(3) Reference-count correctness.**

- `put_page` balance in `tw_collect_range`/`tw_nuke_range`: **correct**.
  `get_user_pages_remote` with non-NULL `pages` and no `FOLL_PIN` sets
  `FOLL_GET` (`mm/gup.c:1503`), so each returned page carries one ref; the loops
  `put_page()` every returned page, including on the overflow path and for large
  folios (per-subpage refs taken by GUP match per-subpage `put_page`).
- `get_task_mm`/`mmput`: **correct** in `tw_pid_register_set` (all paths) and
  `tw_nuke_run` (the `!mm` path skips `mmput`, which is correct).
- `get_task_struct`/`put_task_struct`: **correct** in `tw_find_task` and in the
  setter; **missing** in `tw_nuke_run` (GUP-4).
- `get_pid`/`put_pid`: **correct** in the setter's success path, error path, and
  `tw_pid_set_clear`; the `tw_nuke_run` snapshot `get_pid`/`put_pid` pair is
  balanced.
- No page leak and no refcount imbalance found in the enumerated GUP paths.

**(4) `mas_for_each` under the read lock, and the 2 MiB `kvmalloc_array`.**

- `mas_for_each(&mas, vma, ULONG_MAX)` over `mm->mm_mt` is valid **as long as
  the mmap read lock is held for the whole iteration** (which the current
  `locked=NULL` GUP does keep held). The 2 MiB `kvmalloc_array(TW_PID_SET_MAX,
  sizeof(u64))` is fine — `kvmalloc` falls back to vmalloc, `GFP_KERNEL` in the
  module-param writer context is legal, and it is `kvfree`d on every path. Not a
  bug.
- **Interaction warning:** if GUP-2 is fixed by passing `&locked`, the read lock
  can be dropped mid-iteration, which invalidates the `mas` iterator and the
  `vma` pointer. That is a correctness trap, and another reason to prefer
  `walk_page_range`.

---

## 5. Recommended minimal change order

1. **Collect leg:** replace `mas_for_each` + `get_user_pages_remote` in
   `tw_pid_collect_mm`/`tw_collect_range` with a `walk_page_range` PTE walk that
   records only present, non-zero-page PFNs (fixes GUP-1, GUP-2, GUP-7 for the
   arm path; no fault, no 1 GiB allocation).
2. **Nuke leg:** replace `tw_nuke_mm`/`tw_nuke_range` GUP with a `walk_page_range`
   PTE walk (`pte_write` + `vm_normal_page` + `get_page`/`kmap`/`fill`/`put_page`),
   add a page budget, and derive `present_write` from the PTE (fixes GUP-1, GUP-5,
   GUP-6).
3. **Nuke task safety:** await `SIGSTOP` before scrubbing (GUP-3) and take a
   `get_task_struct` ref under `rcu_read_lock` in `tw_nuke_run` (GUP-4).
4. Keep the existing `put_page`/`get_pid`/`get_task_mm` discipline as-is; it is
   already balanced.

---

## 6. Verification status

**Not run.** This is read-only static analysis. The fixes above should be
validated on the target host with: `make` (build), then arm a PID against a
process with a large swapped/mapped footprint while watching `free`/`vmstat`
(no OOM, no stall), and a nuke against a process with a large `MAP_PRIVATE` file
mapping (bounded allocation, no COW storm). Each should land as a `results/` row
before the "machine breaks" regression is closed.
