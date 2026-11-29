# destroy-only — does the SYSTEM stay up when only the target dies?

**Status:** research only (read-only static review; no code changed, no host ops).
**Author:** reviewer-system. **Date:** 2026-11-29.
**Scope:** `tw_main.c` (`tw_nuke_run` `:927`, `tw_nuke_mm` `:668`, `tw_nuke_range`
`:618`, `tw_pid_register_set` `:774`, trigger in `tw_copy_return` `:2985-2997`,
`tw_exit` `:3706`) and `tw_policy.h` (`tw_policy_destroy_scope` `:593`), plus the
in-flight private-only scrub fix. That fix is **already present in the tree at
HEAD `c1c9ee7`**: `tw_nuke_mm` skips `VM_SHARED` VMAs (`tw_main.c:674-677`) and
the per-page filter requires `PageAnon` && `folio_mapcount()==1` &&
`!PageCompound` (`tw_main.c:649-651`, enforced by `tw_policy_destroy_scope`,
`tw_policy.h:593-604`). Cross-checks: `research/l1-gup-review.md` (GUP-1…GUP-8),
`research/l1-root-cause.md` (the Rank-1 `walk_page_range` fix, still proposed,
**not** in the tree), `research/l1-nuke-destroy.md` (STOP→SCRUB→KILL contract).

**Evidence discipline (per `AGENTS.md`):** this is static analysis of source plus
kernel-API contracts. Nothing was compiled, loaded, or run; no measurement is
claimed. Every claim that needs a host run is marked **future work** and there is
no `results/` row for it yet.

---

## 0. TL;DR

| Question | Verdict |
|---|---|
| With the private-only filter **applied correctly**, does scrubbing the target's private pages touch any other process or the kernel? | **No.** Every page that passes the filter is exclusively mapped in the target's `mm` (`mapcount==1`), anonymous (`PageAnon`), and not a page-cache/shmem/kernel page. The write is a plain `memset`-class fill of a user page that only the target can ever see again. |
| Does destroy-only keep the **system** running? | **Yes, conditionally** — the filter is necessary but **not sufficient**. In the current tree the probe is `get_user_pages_remote(FOLL_WRITE\|FOLL_FORCE)` (`tw_main.c:632`), which *faults in and COWs* pages before the filter runs, so the nuke can still OOM the host and hang `rmmod` (`flush_workqueue`, `tw_main.c:3776`). Those are the two remaining system-down vectors, and they are fixed by the PTE-walk + budget change already written up in `research/l1-root-cause.md` (not yet applied). |
| What is the **one truly unsafe property** that remains even after the fix? | Two faces of the same property: (a) if the filter is wrong, a scrubbed page-cache/shmem page is written back to disk — **permanent, reboot-surviving on-disk corruption**, the only outcome strictly worse than the acquisition; (b) if the operator arms a **critical PID** (init/sshd/…), the target's death takes the system down — and for PID 1 the kill signal is *not even needed*: the scrub alone corrupts a still-running init and the kernel panics. The critical-PID guard is a **separate fix** and does not exist in the tree. |

---

## 1. Grounding — what the tree actually does (line-level)

1. **Trigger** (`tw_copy_return`, `tw_main.c:2985-2997`): on a confirmed
   acquisition with a PID set armed, `tw_policy_nuke()` +
   `atomic_cmpxchg(&tw_nuked)` queue the work **once** on the dedicated
   workqueue (`alloc_workqueue("tripwire-nuke", 0, 1)`, `tw_main.c:3524`;
   flags 0, `max_active` 1 — ordinary per-CPU pool kworker, not
   `WQ_UNBOUND`, not `WQ_MEM_RECLAIM`).
2. **Snapshot** (`tw_nuke_run`, `tw_main.c:933-939`): copy of the target array
   under `tw_pid_set_lock` with `get_pid()` per entry.
3. **STOP** (`:942-944`): `kill_pid(pid, SIGSTOP, 1)` per target. Group-stop
   signal; **not awaited** — the scrub loop starts immediately (GUP-3).
4. **SCRUB** (`:947-969`): per target, `pid_task()` (no RCU, no
   `get_task_struct` — GUP-4), `tw_policy_pid_match()` start-boottime guard,
   `get_task_mm()`, `mmap_read_lock()`, `tw_nuke_mm()`, unlock, `mmput()`.
5. **The walk** (`tw_nuke_mm`, `:668-680`): `mas_for_each` over `mm->mm_mt`;
   **skip `VM_SHARED` VMAs** (`:674`) and `!VM_WRITE` VMAs (`:676`); then
   `tw_nuke_range` per surviving VMA.
6. **The probe + filter** (`tw_nuke_range`, `:618-665`): chunked
   `get_user_pages_remote(mm, addr, nr, FOLL_WRITE | FOLL_FORCE, pages, NULL)`
   (`:632`) — a *faulting, mutating* probe; per page it builds
   `struct tw_destroy_in` (`:644-652`): `file_backed`/`shared`/`writable` from
   the VMA, `present_write = true` **hard-coded** (`:648`, GUP-6),
   `anon = PageAnon(page)`, `mapcount_one = folio_mapcount(page_folio(page)) == 1`,
   `thp = PageCompound(page)`, `zero_page = false`; if
   `tw_policy_destroy_scope(&in)` (`:654`): `kmap_local_page` +
   `tw_fill_bytes(k, PAGE_SIZE, seed)` + `kunmap_local` (`:655-658`).
7. **The policy predicate** (`tw_policy.h:593-604`):
   `present_write && !shared && writable && anon && mapcount_one && !thp &&
   !zero_page`. `file_backed` is deliberately absent (R3 correction: a COW'd
   private-file page *is* in scope).
8. **KILL** (`tw_main.c:972-974`): `kill_pid(pid, SIGKILL, 1)` per target.
9. **Unload** (`tw_exit`, `:3773-3780`): `flush_workqueue(tw_nuke_wq)` **before**
   `destroy_workqueue` — `rmmod` waits for a running nuke to finish; there is no
   cancellation path and no budget in the nuke walk.

The friend's in-flight fix therefore *is* the filter as committed; what remains
unapplied from `research/l1-root-cause.md` is the PTE walk, the page budget, the
awaited STOP, and the RCU task lookup. Sections 2–4 evaluate the tree with that
distinction kept explicit.

---

## 2. (1) Blast radius with the private-only filter applied correctly

### 2.1 What is in scope (scrubbed), and why each is exclusively the target's

| Region | Filter path that admits it | Why no collateral |
|---|---|---|
| **Heap** (`brk`/malloc anon) | writable private anon VMA; `PageAnon`, `mapcount==1`, non-compound, writable-present | exclusively mapped in the target's `mm` |
| **Stack** (main + thread stacks) | same | same |
| **Anonymous mmaps** (`MAP_PRIVATE\|MAP_ANONYMOUS`) | same | same |
| **COW'd private-file page** (a `MAP_PRIVATE` file page the process wrote to) | `do_cow_fault`/`wp_page_copy` installed an *anonymous* page in the file-backed VMA → `PageAnon` true, writable-present, `mapcount==1` | the page-cache original is untouched; the private copy belongs to the target alone |

### 2.2 What is out of scope (untouched), and which guard excludes it

| Region | Guard that excludes it | What would happen if scrubbed |
|---|---|---|
| **`MAP_SHARED` files, shmem, memfd, SysV/POSIX shm** | VMA-level `VM_SHARED` skip (`tw_main.c:674`) | cross-process + disk corruption via writeback (§4.1) |
| **libc/ld.so/`.so` text and rodata** | `!VM_WRITE` skip (`:676`) for the RX VMAs; for writable data segments of a private lib mapping, the clean pages are **page-cache** pages → `PageAnon` false (`:649`) | the shared `libc.so` page cache holds the file content every process reads; a fill here corrupts the whole system's libc |
| **Clean (never-written) `MAP_PRIVATE` file pages** | page-cache page → `PageAnon` false; and in a correct PTE walk, `!pte_write` | file content + eventual writeback |
| **Page cache generally** (read() buffers, mmap'd data files) | `PageAnon` false (`:649`) | same |
| **The zero page / untouched anon mappings** | a correct PTE walk sees `is_zero_pfn`/`vm_normal_page()==NULL` → `zero_page` rejects | (in the current GUP tree the zero page is *COW'd into a real page first* — allocation, see §3.5, but still target-exclusive) |
| **THP / compound anon pages** | `PageCompound` → `thp` rejects (`:651`, `tw_policy.h:600`) | coverage floor (secret survives in 2 MiB anon THP), zero collateral |
| **COW-shared-with-a-sibling pages** (target forked earlier) | `folio_mapcount() != 1` rejects (`:650`) | the surviving sibling's copy |
| **KSM-merged pages shared with another process** | merged page has `mapcount ≥ 2` → rejected | the other process's data |
| **Kernel pages, vmalloc/driver mappings** | not reachable from a user VMA walk; `PageAnon` false anyway | kernel memory / module state |
| **Swap (non-resident), `VM_IO`/`VM_PFNMAP`/hugetlb** | not present/writable in the PTE walk; `vm_normal_page()==NULL` | — |

### 2.3 Why `mapcount==1 && PageAnon && !shared` is the completeness argument

- **`folio_mapcount()==1`** counts *page-table* mappings of the folio across
  **all** address spaces. Equal to 1 ⇒ the page is mapped by exactly one PTE,
  and the walk is inside the VMA that contains that PTE ⇒ the only CPU-visible
  owner of the bytes is the target. Every legitimate path by which a second
  process gains a PTE mapping of a private anon page — `fork()` COW-sharing
  (`dup_mmap`), `mremap` into a shared VMA, KSM merging — increments mapcount,
  so the test is the invariant that makes "private" *true at the instant of the
  fill*, not merely intended.
- **`PageAnon`** excludes every page with a backing store: page cache, shmem,
  and every kernel page. Anonymous pages never participate in writeback, so a
  fill on an anon page can never reach a file or the disk.
- **`VM_SHARED` skip at VMA level** removes every genuinely-shared region
  *before the walk*, so the per-page tests only ever run inside regions the
  operator already claimed as private.

**Net answer to (1):** with the filter applied correctly, the scrub writes
exactly the set of pages that the dying target exclusively owns. No other
process's address space, no kernel data structure, no page cache, no filesystem
content is modified. The *kernel side effects* of the fill are nil beyond the
ordinary ones of writing a user page through a `kmap_local_page` alias: no page
tables of other mms are touched, `struct page` metadata is untouched, and the
only "other" entities that can ever observe the filler are (a) the acquisition
in flight — which is the *point* — and (b) a kernel buffer the target already
copied the secret into (pipe/`vmsplice`/socket), which is outside the mm walk
and is a coverage floor, not a stability one.

---

## 3. (2) Failure modes that WOULD take the system down

### 3.1 Filter race: `mapcount==1` check vs. a concurrent fork

`folio_mapcount()` is a snapshot. The sequence is *check → fill*, and between
the two the page can gain a second mapping if the target `fork()`s at that
instant: `dup_mmap` COW-protects the parent page, bumps mapcount to 2, and the
child's PTE points at the **same physical frame**. The fill then lands in a
frame the *surviving child* reads. The child is not killed (the nuke kills the
target's tgid only), so it resumes with filler in place of inherited data:
`SIGSEGV` on garbage stack/pointers, or silent corruption that the child later
propagates to disk/network.

- **Severity:** corrupts a *surviving* process — application-level outage, not a
  kernel crash. It becomes system-level if the sibling is a service (a daemon
  that `fork()`ed workers, with one worker armed as the target, leaves the
  master/other workers scribbled).
- **Why the window exists in the tree:** `SIGSTOP` is not awaited (GUP-3), so
  the target can still run `fork()` while `tw_nuke_range` walks; and even a
  fully stopped group has a small in-flight window for a fork syscall already
  past the signal boundary.
- **Closure:** await the group stop (every thread `TASK_STOPPED`/exited) before
  the first fill — a stopped tgid cannot fork, so the window collapses to zero.
  The `walk_page_range` fix also re-checks the PTE at the same instant the page
  is taken, narrowing check-to-fill to the lock-held region.

### 3.2 Scrubbing a shared page by mistake

The three guards (`VM_SHARED` skip, `PageAnon`, `mapcount==1`) are each
load-bearing against a distinct cross-process damage path, and **none is
redundant**:

| Guard dropped | What gets scrubbed | Consequence |
|---|---|---|
| `VM_SHARED` skip | shmem/memfd/`MAP_SHARED` file page | fill lands in a page mapped by other processes **and** owned by the shmem inode/file → other processes see filler, and the dirty page is written back → **on-disk corruption** |
| `PageAnon` | clean page-cache page (e.g. a `libc.so` page) | every process on the system that reads that file sees filler; writeback persists it — the system's shared libraries/databases are corrupted for all time |
| `mapcount==1` | COW-shared fork-sibling page | surviving sibling's memory corrupted (§3.1) |

Two notes specific to the current tree. First, the guards are in the right
*order* conceptually (VMA-level skip, then per-page tests), but the probe
mutates before the filter: `FOLL_WRITE|FOLL_FORCE` COWs a clean private-file
page *into a fresh anon mapcount-1 page* (`tw_main.c:632`), so the filter then
"correctly" admits a page whose anon-ness the probe itself manufactured
(GUP-5/GUP-6). That is an allocation-storm problem (→ §3.5), **not** a
collateral problem — the manufactured page is still exclusively the target's —
but it shows the filter can only be judged against a *non-mutating* probe.
Second, a mistake here is asymmetric in the worst way: every other failure mode
is repaired by a reboot, but a scrubbed page-cache page that reaches writeback
is **permanent on-disk corruption** (§4.1).

### 3.3 SIGSTOP of a multi-threaded process

`kill_pid(pid, SIGSTOP)` is a **group stop**: `do_signal_stop` marks the whole
thread group and each thread stops at its next return-to-user boundary. The
system-level hazards:

- **Unawaited stop (GUP-3).** `kill_pid` returns immediately; the scrub runs
  against a live mm. The `mmap_read_lock` protects the VMA/PTE *structure*, not
  the bytes the target's CPUs are concurrently loading/storing. The content race
  this leaves is the root that keeps §3.1's fork window and the COW-storm
  window open.
- **`TASK_UNINTERRUPTIBLE` threads do not stop** until their wait completes
  (can be seconds: I/O). They are not executing user code, so they do not
  re-introduce the user-page race, but they may be mid-syscall holding
  system-wide resources (file locks, leases, DLM) that other processes wait on.
- **A stopped-but-not-yet-killed group is a resource hostage.** Between STOP
  and KILL the target holds every lock/fd it had. Dependent processes (a pipe
  reader, a service polling the target, an `flock` waiter) block for the whole
  scrub duration. If the workqueue worker ever faults/bugs out between STOP and
  KILL, the target stays stopped forever and the hostage state becomes
  permanent — a wedged service, not a kernel crash.
- **Multi-threaded nuance:** stop delivery is per-thread and asynchronous;
  "SIGSTOP then scrub" without the await is not "the process is frozen" — it is
  "the process will stop eventually, maybe after the walk is over". The comment
  at `tw_main.c:924-925` overstates what the code does.

### 3.4 The workqueue scrub blocking `tw_exit` (`flush_workqueue`)

`tw_exit` calls `flush_workqueue(tw_nuke_wq)` (`tw_main.c:3776`) before
`destroy_workqueue`, and the nuke work has **no cancellation point and no
budget**. Consequences when a nuke is in flight during `rmmod`:

- **Latency:** a large-RSS walk (current GUP version: faulting, unbounded) keeps
  `rmmod` blocked for as long as the walk takes — potentially minutes of
  swap/disk I/O. The kprobes were already unregistered above `:3776`, so
  detection is *off* while the scrub continues: the operator has lost both the
  tripwire and the ability to reload it.
- **Indefinite hang:** the current GUP-under-`mmap_read_lock` pattern
  (`locked=NULL`, GUP-2) can stall in a blocking fault, and an ABBA wait against
  a concurrent `mmap_write_lock` holder of the target's mm can wedge the worker
  forever → `flush_workqueue` waits forever → the module cannot be unloaded,
  and the target's whole thread group stays stalled behind the held read lock.
- **No lock inversion with module state** (the nuke takes `tw_pid_set_lock`
  only briefly at snapshot, and `tw_pid_set_clear` runs *after* the flush), so
  this is a livelock/latency problem, not a deadlock with `tw_exit` itself —
  but "the module you cannot unload that keeps the target's mm locked" is a
  system-down-adjacent outcome by any operator's measure.
- With the Rank-1 fix (PTE walk + budget) the walk becomes non-blocking and
  bounded, and `flush_workqueue` latency collapses to the fill cost of at most
  `budget` pages. The fix is in `research/l1-root-cause.md`, not the tree.

### 3.5 OOM from a huge page walk

The current nuke leg is **unbounded** (the `TW_PID_SET_MAX` cap applies only to
the arm-time PFN collection) and its probe *allocates*:

- `FOLL_WRITE|FOLL_FORCE` **COWs every clean private-file page** it touches —
  one fresh anon page per page of the mapped file, even if the process never
  wrote it (GUP-5);
- it **swaps in** swapped anon pages and **populates** untouched mappings with
  real pages (GUP-1);
- all of this runs under the target's `mmap_read_lock` with `locked=NULL`, so
  the faults cannot drop the lock (GUP-2).

A target with a large `MAP_PRIVATE` file footprint (or a large swapped heap)
therefore makes the nuke allocate gigabytes at acquisition time. **The system
goes down not because the target dies but because the OOM killer fires and
selects its victim by global score — which is a healthy service, not the
stopped, possibly small target.** This is the single most direct "destroy-only
breaks the machine" mechanism left in the tree, and it is exactly what the
PTE-walk replacement removes: a `walk_page_range` scrub touches **only
already-resident, already-writable pages** — zero fault, zero COW, zero
allocation — and the budget turns the walk into a bounded operation.
(The arm leg, `tw_pid_register_set` → `tw_pid_collect_mm`, has the same
fault-in problem capped at 1 GiB — arm-time OOM/stall — and is fixed by the
same change; it is pre-nuke but part of "arming destroy-only must not stress
the system".)

---

## 4. (3) The one truly unsafe property that remains

### 4.1 A wrong filter converts a RAM wipe into permanent storage corruption

Every scrubbed page in scope is anon, and anon pages never reach the disk. The
filter's whole safety argument is therefore "the fill can only ever corrupt
memory that the dying process alone owns". **Break one guard and that argument
inverts:** a fill that lands in a page-cache or shmem page corrupts a file that
every other process — and the filesystem itself — will read, and writeback
persists the filler to disk. That is the *one* outcome strictly worse than the
acquisition it defends against: the dump was going to be a point-in-time copy;
a scrubbed `libc.so` or database page is a **reboot-surviving, system-wide
corruption of the machine's storage**. No other failure mode in this document
survives a reboot. This is why §3.2's table matters more than the OOM items:
OOM and hangs are recoverable by a reboot, wrong-filter writeback is not.

### 4.2 A correct filter + a critical PID = system down anyway

The critical-PID guard does **not exist**: `tw_pid_register_set` accepts any
positive PID that resolves to a task with an mm (`tw_main.c:831-848`); only
kthreads are rejected. Consequences of arming the wrong thing:

- **Host PID 1 (init/systemd).** The kernel protects global init from external
  fatal/stop signals — `kernel/signal.c` `complete_signal()`: *"Global init
  gets no signals it doesn't want"* (fatal and `sig_kernel_only` signals such
  as SIGSTOP/SIGKILL are dropped for `is_global_init(p)`), and if init does
  enter `do_exit`, `kernel/exit.c` panics with *"Attempted to kill init!"*.
  The module's SIGSTOP/SIGKILL are therefore **absorbed** — but the scrub is
  **not absorbed**, and the filter *correctly* puts init's heap/stack in scope.
  So init keeps running (it never stopped) while the workqueue fills its
  active stack and heap with filler; init faults on the corrupted bytes, calls
  `do_exit`, and the kernel **panics**. Arming PID 1 destroys the system
  precisely *because* the filter is working as designed — the only path by
  which a correct-filter destroy-only is fatal.
- **A pid-namespace init (container PID 1).** `SIGNAL_UNKILLABLE` protects it
  only against signals from *inside its own pid namespace*; a SIGKILL from the
  host side kills it, `zap_pid_ns_processes()` kills everything in the
  namespace, and the container's "system" dies as a unit.
- **sshd/udev/dbus/journald/kubelet.** No kernel protection. The scrub corrupts
  their live state (crash), the SIGKILL kills them, and every synchronous
  dependent degrades or dies: killing `sshd` breaks new logins, killing the
  container runtime's shim orphans the container, killing a service holding a
  mount/lease wedges its users. None of this is a kernel crash, but from the
  operator's seat it is "the system went down because I armed the wrong PID".

The guard is a **separate fix** (deny PID 1 / pidns inits / a comm+uid
blacklist at `tw_pid_register_set` time), and until it lands, the
*only* remaining way for a correctly-filtered destroy-only to take the system
down is operator target selection.

---

## 5. Verdict — conditions and residual risks

### 5.1 Destroy-only keeps the system running **iff all of these hold**

1. **C1 — Correct per-page filter, evaluated on a non-mutating probe.**
   `VM_SHARED` skip, `pte_present && pte_write` *observed from the PTE*,
   `PageAnon`, `folio_mapcount()==1`, `!PageCompound`, zero-page excluded.
   (Tree status: filter shape correct — `tw_main.c:644-660`,
   `tw_policy.h:593-604` — but `present_write` is hard-coded true and the GUP
   probe mutates before filtering, so the tree only half-meets C1.)
2. **C2 — No faulting, bounded walk.** PTE walk (`walk_page_range`), page
   budget. Kills the OOM vector (§3.5) and bounds `flush_workqueue` (§3.4).
   (Tree status: **not applied** — GUP with `FOLL_WRITE|FOLL_FORCE`, unbounded.)
3. **C3 — Awaited STOP.** Every thread `TASK_STOPPED`/exited (D-state threads
   flagged) before the first fill. Closes the fork/COW race (§3.1) and the
   content race (§3.3). (Tree status: **not applied**.)
4. **C4 — Non-critical target.** Ordinary application PID; critical-PID guard
   is a separate fix and absent (§4.2).
5. **C5 — Survivable target death.** Nothing else synchronously depends on the
   target; its death is service-topology-safe (§3.3's hostage risk).

Under C1–C5, the scrubbed frames are exactly the exclusively-mapped anonymous
pages of a process that is about to die: **no other process, no kernel
structure, no page cache, and no disk content is touched, so the kernel and
the system keep running and only the target dies.** That is the honest claim
destroy-only can make.

### 5.2 Residual system-level risks even under C1–C5

| # | Residual risk | Class |
|---|---|---|
| 1 | A fork completing in the check-to-fill window (only if C3 is skipped or a stop-verify bug) scribbles a surviving sibling — which may be a service | process corruption, service outage |
| 2 | A scrubbed page-cache/shmem page if the filter regresses ⇒ writeback ⇒ permanent on-disk corruption (§4.1) | persistent, reboot-surviving |
| 3 | Critical-PID arming: init ⇒ panic via scrub-then-fault; container init ⇒ whole namespace dies; sshd/udev/dbus ⇒ dependent-service cascade (§4.2) | system down |
| 4 | PID-reuse / wrong-PID: mitigated by the `start_boottime` guard, but a bug there nukes an innocent (possibly critical) process | system down if critical |
| 5 | Secret already copied into kernel buffers (pipe/`vmsplice`/socket) survives — coverage floor, not a stability risk | coverage |
| 6 | Large-RSS walk burns a CPU core for the scrub duration (bounded by C2's budget, but still linear in budget) | transient load |
| 7 | Any regression that reintroduces allocation (C2 lost) re-arms the OOM killer, which picks a healthy service, not the stopped target (§3.5) | system down |

### 5.3 Bottom line

- **With the filter alone (the tree today):** the *blast radius* is already
  right — the filter as committed scrubs only target-exclusive anon pages —
  but destroy-only still cannot claim "the system stays up", because the
  GUP probe's fault-in/COW allocation and the unawaited STOP keep the OOM
  (§3.5), hang (§3.4), and fork-race (§3.1) vectors live. The fix is the
  Rank-1 `walk_page_range` change in `research/l1-root-cause.md`, not a new
  filter.
- **With C1–C5:** destroy-only keeps the system running; only the target dies,
  and the residual risks are (a) the fork-window sibling corruption, (b) the
  wrong-filter writeback catastrophe, and (c) operator target selection — the
  critical-PID guard being the one missing piece that can still turn a correct
  destroy-only into a panic.

---

## 6. Verification status (future work — no run exists)

Read-only review; nothing executed. Before this analysis can be reported as a
result, the following need host runs with `results/` rows:

- **F1 (blast radius):** arm a benign target holding a planted secret; nuke it;
  verify every other process (`sshd`, a sibling, the kernel's `dmesg` state)
  and the filesystem (checksums of `libc.so`, a mapped data file) are
  bit-identical before/after.
- **F2 (OOM):** nuke a target with a large `MAP_PRIVATE` file mapping while
  watching `free`/`vmstat`/cgroup stats — current tree is expected to COW/alloc;
  the PTE-walk tree must show zero allocation.
- **F3 (fork race):** target forks in a loop while nuked; verify surviving
  children are intact (expect scribbles in the current tree, none after C3).
- **F4 (rmmod):** trigger a nuke on a large-RSS target and `rmmod` concurrently;
  measure `flush_workqueue` latency; expect bounded in the fixed tree.
- **F5 (critical PID):** in a disposable VM only — arm PID 1 and confirm the
  panic/absorbed-signal analysis (§4.2); this is a destructive test and must
  never run on a host the operator needs.

---

## 7. Sources

- This repository's code: `tw_main.c` (`tw_nuke_range` `:618-665`,
  `tw_nuke_mm` `:668-680`, `tw_nuke_run` `:927-979`, trigger `:2985-2997`,
  `alloc_workqueue` `:3524`, `tw_exit` flush `:3773-3780`),
  `tw_policy.h` (`tw_destroy_in` `:582-591`, `tw_policy_destroy_scope`
  `:593-604`, `tw_policy_nuke` `:617-626`), `tw_fill.h` (`tw_fill_bytes`
  `:158`).
- Sibling research: `research/l1-gup-review.md` (GUP-1…GUP-8, §2 root-cause
  synthesis), `research/l1-root-cause.md` (Rank-1 `walk_page_range` fix,
  Rank-3 critical-PID gap), `research/l1-nuke-destroy.md` (STOP→SCRUB→KILL
  contract, 12-rule filter, R3 correction), `research/universal-destroy.md`
  (filter origin).
- Linux kernel contracts (v6.6, cross-referenced): `mm/gup.c`
  (`get_user_pages_remote` faulting semantics, `locked`/`FOLL_UNLOCKABLE`);
  `mm/memory.c` (`do_cow_fault`/`wp_page_copy` install anon pages in
  `MAP_PRIVATE` file VMAs); `mm/rmap.c` (`folio_mapcount` = PTE-mapping count
  across all mms); `mm/pagewalk.c` (`walk_page_range`, `EXPORT_SYMBOL_GPL`);
  `kernel/signal.c` (`complete_signal` global-init guard — *"Global init gets
  no signals it doesn't want"*, `do_signal_stop` group-stop semantics,
  `zap_pid_ns_processes`); `kernel/exit.c` (`do_exit` panic *"Attempted to
  kill init!"*); `kernel/workqueue.c` (`flush_workqueue` semantics).
  Kernel-source claims about `complete_signal`/`do_exit` were cross-checked
  against upstream discussions (LKML/lore threads on the init-panic path) and
  [Bootlin Elixir v6.6](https://elixir.bootlin.com/linux/v6.6/source/kernel/signal.c);
  exact line-level verification of the module against its own build kernel
  headers is **future work** per §6.
