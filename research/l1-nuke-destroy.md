# L1 nuke-destroy — destroy as a strength under "nuking the app is fine"

Status: **research only** (no code changed). Date: 2026-11-28. Author: researcher
(researcher-nuke). Grounds every claim in
[`universal-destroy.md`](universal-destroy.md),
[`universal-architecture.md`](universal-architecture.md),
[`universal-deceive.md`](universal-deceive.md), and the actual code
(`tw_main.c`, `tw_fill.h`). No measurement in this document is a lab result;
anything not yet measured is marked **future work** per
[AGENTS.md](../AGENTS.md).

---

## 0. TL;DR

The operator's threat model has moved from *"withhold the secret without
disturbing the app"* to *"the app may crash or die; the only thing that matters
is that the secret does not survive"*. That single change **reclassifies Layer 1
destroy from a caveat to a primary mechanism**:

| Question | Old verdict (from `universal-destroy.md`) | New verdict under "nuke is fine" |
|---|---|---|
| Is L1 destroy buildable? | yes, structurally safe | **yes, unchanged** |
| Is it data-race safe? | **no** (torn read / corruption / crash) | **the race is removed by construction** — `SIGSTOP` first |
| Is killing the app acceptable? | it was the *downside* to avoid | it is the **goal** |
| Is destroy alone enough? | n/a | **no** — deceive is still required (see §4) |
| Honest claim | "best-effort wipe of a process you are prepared to lose" | "deterministic wipe of a frozen process, then kill it" |

The correct nuke is a three-step, strictly-ordered sequence:

> **STOP → SCRUB → KILL**

1. `SIGSTOP` every thread of the target process (freeze the whole thread group).
2. Walk its `mm` under `mmap_read_lock` + `walk_page_range`, scrubbing every
   qualifying page — private anonymous **and** COW'd private-file pages — through
   the 12-rule scope filter, pinning before each `kmap`.
3. `SIGKILL` every thread (reap).

The order matters in both directions: **stop before scrub** removes the data
race and the coverage gap; **scrub before kill** is what reaches the bytes at
all (a `SIGKILL` frees the pages with their contents intact — see §2.3).

---

## 1. The threat model shift, stated precisely

The old destroy contract (from `universal-destroy.md` §3.4 and
`universal-architecture.md` §4.2) assumed the target process must **survive**,
or at least that its death was a cost to be minimized. Under that contract the
data race was a genuine blocker: overwriting a *running* process's private anon
pages produces, in increasing severity, (1) a torn read, (2) silent corruption
of whatever the torn bytes are used for, and (3) `SIGSEGV`/`SIGBUS` when the
scrubbed page is a stack or allocator metadata. Because stacks and the heap's
metadata are anonymous, "all private anon of a running process" necessarily
included the pages whose loss is fatal — so destroy was honestly framed as
*best-effort wipe of a process you are prepared to lose*.

The new threat model drops the survival requirement. The operator raids/seizes
the machine and is happy to **crash/kill the target app**; the only objective is
that the secret does not survive in RAM. That converts every item on the old
"why this is dangerous" list into a non-issue:

| Old concern (`universal-destroy.md` §3.4) | Status under "nuke is fine" |
|---|---|
| torn read | cannot happen — no thread is running (`SIGSTOP`) |
| silent corruption of a running process | cannot happen — the process never resumes (`SIGKILL`) |
| `SIGSEGV` from a scrubbed stack | cannot happen — the process never resumes (`SIGKILL`) |
| a thread hangs on a garbage futex/mutex | cannot happen — the process is killed, not resumed |
| "it is process destruction, not surgical removal" | **that is the goal**, not a defect |

In other words: **the reason destroy was a caveat was the liveness requirement,
not the mechanism.** Remove the requirement and the mechanism is exactly right.

---

## 2. The correct nuke: STOP → SCRUB → KILL

### 2.1 The recipe

Concrete, grounded in the primitives already identified in
`universal-destroy.md` §3.1/§3.3 and the code:

1. **Freeze the thread group.** `SIGSTOP` the `tgid` (`kill(pid, SIGSTOP)` stops
   every thread in the group via `do_signal_stop`). Verify the stop: iterate the
   thread group and require every task's state to be `TASK_STOPPED` (or
   `TASK_TRACED`) before proceeding. A thread still in uninterruptible sleep
   (`TASK_UNINTERRUPTIBLE`, "D state") is not executing user code and will not
   touch the mm, but flag it (§6.2).
2. **Resolve and pin the address space.** `find_get_task_by_vpid(pid)` →
   `get_task_mm(task)` (takes a ref so the mm survives even if the task exits
   mid-walk), then `put_task_struct(task)`. `get_task_mm()==NULL` ⇒ kernel
   thread ⇒ skip (rule R1).
3. **Walk under the read lock.** `mmap_read_lock(mm)`, then
   `for_each_vma()` + `walk_page_range()` with an `mm_walk_ops.pte_entry`.
   `mmap_read_lock` serializes the walk against `munmap`/`mprotect`/`mremap` and
   against `fork`'s COW-break (which takes the write side), so the VMA set and
   PTEs cannot be structurally reorganized underneath the walk (rule R2).
4. **Scrub each qualifying page** through the 12-rule filter (§3), pinning
   before mapping: `get_page(page)` → `kmap_local_page(page)` →
   `tw_fill_bytes(k, PAGE_SIZE, tw_fill_seed_next())` → `kunmap_local(k)` →
   `put_page(page)` (rule R12). `tw_fill_bytes` (`tw_fill.h:158`) is the
   whole-page plausible filler; the `tw_fill_masked` variant (`tw_fill.h:187`)
   is the alternative when the page's zero-map should be preserved. Do **not**
   `memset(0)` — see `universal-destroy.md` §1.
5. **Release.** `mmap_read_unlock(mm)`; `mmput(mm)`.
6. **Kill.** `SIGKILL` the thread group. `SIGKILL` never writes a core dump
   (its default action is terminate-without-core), so no new on-disk copy of the
   process is produced — unlike the old "let it crash" path, which could emit a
   `SIGSEGV` coredump.

The whole step 2–5 is a long, `cond_resched()`-heavy operation and therefore
**must not** run in the kretprobe handler: it belongs on a workqueue, triggered
by the operator's nuke command (a `pid_destroy` setter) or by a confirmed
acquisition (`d.confirmed`), exactly as `universal-architecture.md` §4.2 and
`universal-destroy.md` §4.3 already require.

### 2.2 Why quiesce-first is now the *right choice*, not a caveat

Previously `SIGSTOP`-first was listed as the "only real fix" for a data race the
operator was assumed to want to avoid (`universal-destroy.md` §4.2 item 1). That
made it a caveat: the fix collided with the liveness goal. Under the new model
there is no collision — freezing and then killing is the point. Quiesce-first is
now *the* mechanism for three distinct reasons, and only the last of them has
anything to do with the app's wellbeing:

1. **It removes the data race** (§6.1). Once every thread is off-CPU and
   stopped, the scrubber's `kmap` writes are the *only* accesses to those pages;
   there is no concurrent reader/writer to tear or corrupt.
2. **It closes the coverage gap**, not just the race. A running target faults in
   new pages after the walk passes and re-materializes the secret
   (`universal-destroy.md` §4.4, F5). A frozen target cannot fault, allocate, or
   write, so the set of resident pages is **stable for the duration of the
   walk**: what you enumerate is what there is.
3. **It keeps `mapcount`/`pte_write` honest.** A frozen target cannot COW-break,
   cannot `fork`, cannot `mprotect`, so the `page_mapcount()==1` and `pte_write`
   tests (R10/R8) are evaluated against a stable structure rather than a moving
   one.

So `SIGSTOP`-first is not a defensive concession; it is what turns destroy from
"best-effort, racy" into "deterministic".

### 2.3 Why scrub must precede kill (not the reverse)

The tempting shortcut — "just `SIGKILL`, the pages are gone anyway" — is wrong,
and understanding why is the core of the nuke:

- On `SIGKILL`, `exit_mmap` unmaps the process and drops the anon pages'
  refcounts. A private anon page whose refcount reaches zero goes back to the
  buddy allocator's free lists via `free_unref_page`.
- **Freeing does not zero.** The bytes are zeroed only on *reallocation*
  (`prep_new_page` + the `clear_user_highpage`/`clear_huge_page` path for user
  pages), not on free. So between kill and reallocation the physical frame still
  contains the secret, and the mm walk can no longer find it (the mapping is
  gone).
- Therefore **kill-then-scrub cannot reach the bytes**, and **kill-without-scrub
  leaves the secret in freed frames** for any later dump to read.

Scrub-then-kill inverts this correctly: the walk scrubs while the pages are
still *mapped* (so they are reachable), and the subsequent `SIGKILL` frees
*filler*, not secret. The order is part of the correctness argument, not a style
preference.

---

## 3. The scope filter — the 12 rules, with one correction for COW private-file pages

The filter is `universal-destroy.md` §3.2, unchanged **except R3**. The task's
phrasing — "every private anon + COW private-file page" — makes the correction
explicit: a COW'd page of a `MAP_PRIVATE` file mapping is an **anonymous** page
(`PageAnon` true, `page->mapping` is an `anon_vma`, set by `do_cow_fault` /
`wp_page_copy` in `mm/memory.c`) that lives inside a VMA whose `vm_file != NULL`.
The original VMA-level R3 ("skip `vma->vm_file != NULL`") would skip that VMA
entirely and thereby **wrongly exclude the very pages that hold the process's
private version of the secret**. A COW'd private-file page is exactly where a
process puts a modified copy of a file it read and then altered in memory — a
prime secret location.

The correction: do not reject a VMA on `vm_file` alone. The per-page tests
already do the real selection:

| Rule | Filter | Effect under the correction |
|---|---|---|
| R1 | user `mm` only (`get_task_mm` non-NULL) | skip kernel threads |
| R2 | `mmap_read_lock` held for the walk | VMA/PTE set stable; `fork` COW-break excluded |
| **R3** | **do not skip a `MAP_PRIVATE` file VMA on `vm_file` alone** | a COW'd private-file page is anon and holds the secret; the not-yet-COW'd page-cache pages inside the same VMA are excluded by R8+R9 below |
| R4 | skip `VM_SHARED` | shmem/memfd/SysV shared — would corrupt other mappings; genuinely shared, not the process's private copy |
| R5 | skip `!VM_WRITE` | read-only/executable regions are not private data |
| R6 | skip `VM_IO` / `VM_PFNMAP` / `VM_HUGETLB` | device MMIO / no `struct page` / hugetlb special-casing |
| R7 | `vm_normal_page()` non-NULL | the zero page and special mappings |
| R8 | `pte_present` **and** `pte_write` | skip absent/swap; **a not-yet-COW'd private-file page is read-only and skipped here** |
| R9 | `PageAnon(page)` | **the COW'd private-file page passes; the still-shared page-cache page fails**; also excludes every kernel page (the self-scrub gate, `tw_main.c:745`) |
| R10 | `page_mapcount(page) == 1` | skip a page COW-shared with a sibling after `fork` (mapcount ≥ 2) |
| R11 | skip `PageTransCompound` / `PageTransHuge` | THP handled as a folio or split in a later version — **a v1 coverage floor**, see §5.2 |
| R12 | pin (`get_page`) before `kmap`, unpin (`put_page`) after | no use-after-free if reclaim races the walk |

The net scope is therefore: **present, writable, private, anonymous pages with a
single mapping — anonymous heap/stack/`mmap` pages *and* COW'd private-file
pages — resident in the target's `mm`.** Kernel pages, the zero page, shared
mappings, still-shared page-cache pages, THP, and COW-shared-with-a-sibling
pages are all excluded, each for a specific reason.

`universal-destroy.md` §3.3's pseudo-approach (`tw_destroy_pte`) carries over
verbatim apart from the R3 change, so it is not repeated here; the module's own
pages need no special case because they are kernel pages (fail R9) and never
appear in a user `mm`.

---

## 4. Why deceive is still needed (the division of labor, precisely)

The shift to "nuke is fine" does **not** retire deceive. The two mechanisms
operate on **different time-bases and different artifacts**, and confusing them
is the one error that would lose the secret.

### 4.1 LiME copies in real time; a live scrub races the dump

LiME acquires by copying each physical frame into a one-page bounce buffer with
`copy_mc_to_kernel(dst, src, PAGE_SIZE)`, *then* hashing/compressing/writing it
(`tw_main.c:2430-2437`). The module's `tw_copy_return` kretprobe
(`tw_main.c:2466`) fires **synchronously, per page, after the copy and before
LiME consumes the buffer**. That is the only moment in the entire acquisition
where the module can edit the bytes *that LiME is about to persist*.

The whole-process nuke is, by construction, **not** that moment. It cannot run
in the atomic kretprobe (it walks the entire mm, holds `mmap_read_lock`, and
`cond_resched()`s — `universal-destroy.md` §4.3), so it is deferred to a
workqueue and runs **after** the dump is detected, i.e. after some pages have
already been copied and written. Live-scrubbing the *source* after LiME has
already copied it changes nothing about the copy already in flight: the
`copy_mc_to_kernel` read happened before the scrub, and the bytes LiME hashed
and wrote are the pre-scrub bytes. A live-scrub alone therefore **races the
dump**: it is guaranteed to lose the race for every page LiME copied before the
nuke ran.

### 4.2 The two guarantees, and which mechanism owns each

| Guarantee | Artifact | Time-base | Owned by |
|---|---|---|---|
| the dump never contains the secret | the LiME file/stream in flight | **synchronous, per copy** (runs at the exact instant the page is copied, before hash/compress/write) | **deceive** — `tw_redact_copy` / `tw_redact_value` / `tw_redact_marker` in `tw_copy_return` (`tw_main.c:2518-2526`), i.e. the Layer-1 PFN-set / Layer-2 `PageAnon` per-copy rewrite |
| live RAM is clean afterward | the machine's memory going forward | **asynchronous, whole process** (runs after detection, on a workqueue) | **nuke** — the STOP→SCRUB→KILL pass of §2 |

Neither alone suffices:

- **Deceive alone** leaves live RAM holding the secret. The dump is clean, but
  the operator's goal is "protect the secret", not "protect this one dump": the
  next dump, a later acquisition, or any route deceive does not cover (a second
  LiME run, a different tool, a raid *after* the first dump) reads the secret
  straight out of live RAM.
- **Nuke alone** leaves the in-flight dump dirty. Every page LiME copied before
  the deferred scrub ran was persisted with the secret intact. Nuke cleans RAM
  *afterward* but cannot un-write what LiME already wrote.

This is the precise statement the team has been circling: **deceive is the
synchronous per-copy redaction that guarantees the dump artifact; nuke is the
asynchronous whole-process wipe that guarantees the live RAM afterward. They
compose, not compete.** The already-shipped `redact=1 scrub=1` mode is exactly
this composition for Layer 0: per-copy deceive (`tw_redact_copy`) plus a
same-hook, single-page live scrub (`tw_scrub_source`/`tw_scrub_value`,
`tw_main.c:2535-2536`). Layer 1 generalizes the *deceive* half to a PFN set
(still synchronous, per copy) and the *destroy* half to the deferred whole-mm
nuke of §2 (asynchronous, because a whole mm cannot be scrubbed atomically).
The Layer-0 live scrub being synchronous is a special case: it is a single
already-mapped page, so it fits in the kretprobe. The Layer-1 nuke is a whole
address space, so it cannot — and that is precisely why the dump guarantee must
stay with deceive rather than migrating to the nuke.

### 4.3 The threat-model consequence

"Crash is acceptable" relaxes **only** the destroy side — it lets the nuke stop
and kill the process (§2). It does nothing to make an asynchronous wipe
synchronous. The dump is still captured in real time by LiME, so the dump
guarantee still requires the synchronous per-copy hook. The operator who reads
"nuke is fine" as "deceive is now optional" would ship a mechanism that leaves
the one artifact the analyst actually exfiltrates — the dump — containing the
secret.

---

## 5. What nuke guarantees, and what it does not

### 5.1 Guaranteed

- After the STOP→SCRUB→KILL completes, every **resident, present, writable,
  private anonymous page (and COW'd private-file page) with a single mapping** in
  the named process's `mm` contains plausible filler, not the secret — and the
  subsequent `SIGKILL` frees *filler*, so even the freed frames are clean
  (§2.3).
- The process is **dead** (`SIGKILL`, no core dump), so it cannot re-materialize
  the secret from any surviving source.

### 5.2 Not guaranteed (the floors — honest, unchanged in kind from `universal-destroy.md` §7)

| # | Floor | Why it survives | Reachable? |
|---|---|---|---|
| 1 | **Child / `fork` copies** | a sibling mm holds its own copy; `mapcount==1` only selects the target's private page. A page still COW-shared (mapcount ≥ 2) is *skipped* by R10 and remains accessible via the child | close it by nuking the **whole process tree** (every mm that could hold a copy), not one PID |
| 2 | **File-backed shared pages** | `VM_SHARED`/page-cache mappings are excluded (R3/R4/R9) | **assumed not to hold the secret** — under the standard posture the secret lives in private anon (heap/stack/private mmap/COW'd private-file). If the app ever wrote the secret into a `MAP_SHARED` memfd, tmpfs, or a file, nuke does not reach it and it survives in the page cache / on disk. This is an *assumption about the app*, not a guarantee of the tool. |
| 3 | **Non-resident pages** | `pte_none` / `!pte_present` skipped (R8). With no swap, the main routes are `MADV_FREE`/`MADV_DONTNEED` and THP collapse | narrow on this host, but real; frozen target cannot fault anything new in during the walk |
| 4 | **Swap** | `!pte_present` skipped (R8) | **absent on this host** — documented as a floor for portability, not a live risk here |
| 5 | **THP pages** | R11 skips compound pages in v1 | **real coverage gap**: a THP-backed anon page *does* hold the secret and survives. A complete nuke must split/handle THP as a folio — marked **future work**, and the largest in-scope gap in the current filter |
| 6 | **Earlier dumps** | anything acquired *before* the nuke (and before deceive was armed, or that escaped deceive) still contains the secret | nuke is forward-only; it is not retroactive |
| 7 | **The analyst's observation of a dead process** | the process is gone; its exit/absence is visible | **acceptable under this threat model** — the operator's only goal is the secret, not the fiction that the app was alive. Note the corpse itself is *not stealthy*: a whole-process wipe + `SIGKILL` is overt |

Two of these deserve emphasis against the new model:

- **Floor 1 is the biggest operational trap.** "Nuke the app" protects the
  secret only if *every process that holds a copy* is nuked. A service that
  `fork()`ed workers has duplicated the secret into each worker's mm; nuking the
  master leaves the workers' copies in live RAM. The nuke is **per-mm**, so
  "protect the secret" must be read as "nuke the mm *set*" (process tree /
  comm-matched set), not "nuke one PID".
- **Floor 2 restates the deployment contract.** The tool protects *private
  anonymous* memory. It is the operator's job to keep the secret there. A secret
  that has been written to a file, a socket, a pipe, or a shared mapping is
  outside the nuke's reach before the nuke even starts.

---

## 6. Failure modes under "crash is acceptable", and how SIGSTOP removes the race

### 6.1 The data race, removed

The old failure table (`universal-destroy.md` §6, F1–F3) is a data race between
the scrubber's `kmap` writes and the target's CPU loads/stores through the same
writable PTE. `mmap_read_lock` and the PTE lock protect *structure*, not the
*bytes* the CPU is already moving. `SIGSTOP` changes the terms:

- Once every thread is `TASK_STOPPED`, no thread is executing user-mode
  loads/stores against the mm. The scrubber's writes are the only accesses to
  those pages for the duration of the walk.
- With no concurrent reader, there is no torn read; with no concurrent writer,
  there is no half-overwritten value to be *used* later; and because the process
  is then `SIGKILL`ed, it never resumes to dereference the scrubbed stack or
  allocator metadata at all.

So `SIGSTOP` does not "reduce the window" — it **eliminates the concurrent
access** that defined the race. The residual caveat is the kernel side, not the
user side:

- **A thread in `TASK_UNINTERRUPTIBLE` ("D") state** does not stop at the
  `SIGSTOP` boundary until its wait completes. It is off-CPU and not touching
  user pages, so it does not re-introduce the *user-page* race; but if it is
  blocked inside a syscall that has already copied the secret into a **kernel
  buffer** (a pending `write`/`send`), that copy is outside the mm walk and the
  secret has already begun leaving the process. This is the same boundary as
  floor 2 (§5.2): once the secret crosses into kernel/file/network space, nuke
  cannot reach it.
- The scrubber itself must still take `mmap_read_lock` + pin (R2/R12): quiesce
  removes the *content* race, not the *structural* hazards (`munmap`/exit during
  the walk, page reclaim under an unpinned `kmap`).

### 6.2 Consolidated failure table, re-read under the new model

| # | Failure mode | Old status | New status |
|---|---|---|---|
| F1 | torn read / silent corruption | blocker (data race) | **removed** — `SIGSTOP`, process never resumes |
| F2 | `SIGSEGV` from scrubbed stack | blocker | **removed** — `SIGSTOP` + `SIGKILL` |
| F3 | allocator metadata → crash/hang | blocker | **removed** — `SIGKILL` |
| F4 | sibling copy survives | floor | **floor, now prominent** — nuke the mm *set*, not one PID (§5.2) |
| F5 | non-resident page faulted in later | coverage gap | **closed** — frozen target cannot fault/write |
| F6 | secret in swap survives | floor | floor, **absent on this host** |
| F7 | THP survives | floor | floor — **largest remaining gap**, needs folio/split handling |
| F8 | scrubber UAF | mitigated by R12 | unchanged — still pin before `kmap` |
| F9 | wrong process (PID reuse) | mitigated by `start_boottime` guard | unchanged — reuse the guard (`tw_attrib.c:126`) |
| F10 | self-scrub of module `.bss` | prevented by R9 | unchanged — `PageAnon` gate |
| F11 | system hang/panic (Category C) | reject C | unchanged — nuke is **per-process (A)**, never scorched-earth |
| F12 | deadlock in kretprobe | deferred to workqueue | unchanged — nuke is workqueue-only |

Every blocker (F1–F3) falls out because the process is frozen then killed; the
survivors are **coverage floors** (F4, F7, and on swap-capable hosts F6), not
races. That is the substantive re-evaluation: the threat model converts a
mechanism whose failure modes were "it might corrupt or crash the thing you were
told you must preserve" into a mechanism whose failure modes are "it might not
reach a copy you did not nuke".

---

## 7. Verdict

**Reclassify Layer 1 destroy from "dangerous, defer, quiesce-gated caveat" to
"the primary live-RAM protection under the nuke threat model."** Concretely:

1. The nuke is **STOP → SCRUB → KILL**, workqueue-only, with the 12-rule filter
   corrected so COW'd private-file pages are in scope (drop the VMA-level R3 in
   favor of the per-page R8+R9+R10 tests).
2. Quiesce-first is **the mechanism**, not a caveat: it removes the data race
   and the coverage gap, and the app's death — formerly the cost — is now the
   goal.
3. **Deceive is still required.** Deceive is the synchronous per-copy guarantee
   that the dump artifact is clean; nuke is the asynchronous guarantee that live
   RAM is clean afterward. They protect different artifacts on different
   time-bases and **neither alone suffices**.
4. The honest claim is bounded: *"after nuke, the named process's resident
   private anon + COW private-file pages are filler and the process is dead —
   for every mm the operator actually nuked."* Child copies, THP (v1), shared/
   file-backed pages, non-resident pages, and earlier dumps are documented
   floors, and "nuke the app" must be read as "nuke the mm *set*" to cover
   forks.

Open items to fold into the build plan (future work, no run exists yet):

- THP/folio handling to close floor F7 (split or folio-aware whole-page fill).
- A `pid_destroy`-set vs `pid_destroy`-one distinction so "nuke the process
  tree / comm-matched set" is a first-class operation, not a loop the operator
  runs by hand.
- A host run under `results/` proving the STOP→SCRUB→KILL pass leaves no
  resident copy of a planted secret in the target's mm (per the AGENTS.md
  evidence rule).

---

## 8. Sources

- Researcher deliverables (this directory):
  [`universal-destroy.md`](universal-destroy.md) (12-rule filter §3.2, data-race
  verdict §3.4, quiesce/SIGSTOP §4.2, failure table §6) ·
  [`universal-architecture.md`](universal-architecture.md) (§4.2 L1 destroy
  deferred/quiesce-gated) ·
  [`universal-deceive.md`](universal-deceive.md) (§1.1 copy-hook context, §2.2
  `PageAnon` ⇒ COW'd private-file page).
- Code: `tw_main.c` (`tw_scrub_source` `:514`, `tw_scrub_value` `:718` with
  `PageAnon` gate `:745`, `tw_redact_copy` `:550`, `tw_redact_value` `:688`,
  `tw_copy_return` `:2466` and its redact/scrub branch `:2514-2536`, the
  LiME-copy ordering comment `:2430-2437`); `tw_fill.h` (`tw_fill_bytes` `:158`,
  `tw_fill_masked` `:187`); `tw_attrib.c` (PID-recycle guard `:126`).
- Upstream Linux MM behavior relied on for the R3 correction and the
  scrub-before-kill argument: `do_cow_fault` / `wp_page_copy` install anonymous
  pages inside a `MAP_PRIVATE` file VMA (`mm/memory.c`); freed anon pages return
  to the buddy allocator without zeroing (`free_unref_page`) and are cleared on
  reallocation (`prep_new_page` + `clear_user_highpage`). Linked from the parent
  documents' Sources sections; not re-fetched for this note.
