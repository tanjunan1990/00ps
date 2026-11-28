# Universal destroy — research

Status: **research only** (no code changed). Date: 2026-11-28.
Scope: generalize the live-scrub path from *"one registered value, one page"*
to *"a category of pages"*, and find the safe limits of that generalization.

## TL;DR

- Today's destroy is **content-scoped and one-page**: [`tw_scrub_value()`](../tw_main.c)
  rewrites a single page *wherever the registered bytes occur*, and it is gated
  to `PageAnon()` pages only. That gate exists to stop the module scrubbing its
  own `.bss` (where `tw_value.bytes` lives).
- Generalizing to **category coverage** is mechanically easy, but the safety
  picture inverts: you stop asking *"is this page the secret?"* and start
  asking *"is this page safe to overwrite while the owner runs?"*. For
  private anonymous pages the honest answer is **no, not in general**.
- **A (per-process private-anon)** is implementable and can be made
  *structurally* safe (no use-after-free, no cross-process corruption) with a
  strict scope filter: `PageAnon && page_mapcount(page)==1 && pte_write` on a
  writable private VMA, walking the target `mm`. It is **not data-race safe**:
  the target's threads can read/write the same bytes concurrently, so it will
  crash or silently corrupt a running process. It is only "safe" if the target
  is quiesced, already dead, or its death is acceptable.
- **B (timing/safety)** — scrub **once** on a dump-confirmed trigger, from a
  workqueue (the current kretprobe context cannot sleep and cannot GUP/fault).
  Continuous scrub is a standing DoS footgun and never converges because a live
  service re-materializes its secrets.
- **C (all-user-space scorched earth)** is feasible as ~30 lines over the same
  per-process loop, but it is a **self-inflicted system crash**: it zeroes every
  process's stack and allocator metadata and deadlocks/panics the host. Reject
  as a containment mechanism; if "erase everything" is the goal, the correct
  primitive is process teardown/unmapping, not live content zeroing.

---

## 1. Grounding — what the current destroy actually does

The live-destroy path is the last two lines of the redact branch of
[`tw_copy_return()`](../tw_main.c) (a kretprobe handler on `copy_mc_to_kernel`):

```c
scrubbed  = tw_scrub_source(args->src);   /* registered page identity  */
scrubbed += tw_scrub_value(args->src, good); /* registered value content */
```

[`tw_scrub_value()`](../tw_main.c#L718-L762) (abridged, comments preserved):

```c
static size_t tw_scrub_value(const void *src, size_t good)
{
	...
	if (!scrub || !src || is_vmalloc_addr(src) || !virt_addr_valid(src))
		return 0;
	/* snapshot the registered bytes under tw_value_lock */
	...
	page = virt_to_page((void *)src);
	/* Only descendant (anonymous) pages are rewritten.  A kernel page is
	 * copied and its *copy* is redacted by tw_redact_value(), but it is
	 * never written back: the registered pattern itself lives in this
	 * module's .bss, so scrubbing the copy of that page would erase the
	 * very bytes every later page is matched against, and a kernel stack
	 * page holds the scan snapshot while it runs.  The destroy target is a
	 * process heap, which is anonymous. */
	if (!PageAnon(page))
		return 0;
	k = kmap_local_page(page);
	while (i + plen <= good) {           /* scan the LIVE page for the bytes */
		...
		tw_fill_masked((u8 *)k + i, (u8 *)k + i, plen, tw_fill_seed_next());
		...
	}
	n += tw_value_edges(k, good, pat, plen);
	kunmap_local(k);
	return n;
}
```

Three facts matter for the generalization:

1. **It is content-scoped.** It only writes `plen` bytes where the *exact
   registered bytes* already appear. It never rewrites a whole page.
2. **It is single-page and atomic.** It runs in the kretprobe handler (preempt
   disabled, no sleeping), so it can only use `kmap_local_page()` on a page that
   is already present and already referenced by the copy in flight. It cannot
   fault pages in, and it cannot hold any sleeping lock.
3. **`PageAnon()` is the safety gate.** The comment records the self-scrub bug:
   `tw_value.bytes` sits in the module's `.bss`, which is a *kernel* page, and
   an early version scrubbed the live copy of that page and erased the pattern
   mid-acquisition (see [PHASE-1-VALUE-REGISTER.md](../docs/PHASE-1-VALUE-REGISTER.md),
   bug (b), and [the phase-1 result](../results/2026-11-28-phase1-value/result.md)).
   Kernel pages — the `.bss` frame and the scan buffer's own kernel-stack page —
   are copied and their **copy** redacted, but never written back.

The fill itself is [`tw_fill_masked()`](../tw_fill.h#L187-L210): plausible filler
that **preserves the source's zero map** (a zero stays zero; a decoy byte that
would be zero is forced to `0x41`). That keeps the dump statistically plausible
instead of leaving an all-`0x00` hole, which is why a category-level wipe should
still use the filler, not `memset(0)`.

---

## 2. What "universal destroy" means here

Three categories, from the narrowest to the broadest:

| Category | Scope | Question it answers |
|---|---|---|
| **A** | All **private anonymous** pages of one designated PID | "blank *this process's* private data" |
| **B** | *When* A runs (once vs continuous) and its concurrency safety | "is it safe to run A while the process lives?" |
| **C** | All private anonymous pages of **every** user process | "scorched earth: blank all of user space" |

The current tool is none of these; it is **identity/content** destroy. A–C are
**category** destroy: the trigger no longer needs to know the address or the
bytes, only "which process" (A) or "all processes" (C).

---

## 3. Category A — per-process private-anon destroy

### 3.1 Mechanism

Resolve a PID to an `mm_struct`, walk its VMAs, and for each page that satisfies
the scope filter, write the page's kernel mapping with `tw_fill`-style filler.

The correct kernel primitives, in order:

1. `find_get_task_by_vpid(pid)` → `struct task_struct *` (takes a ref).
2. `get_task_mm(task)` → `struct mm_struct *` (takes a ref on the address space);
   `put_task_struct(task)` after. Kernel threads return `NULL` here, which is a
   free "skip kernel threads" gate.
3. `mmap_read_lock(mm)` around the VMA walk. This serializes the walk against
   `munmap`/`mprotect`/`mremap` and against `fork` (which COW-breaks the parent's
   private pages under the write side), so the VMA set and its PTEs cannot be
   structurally reorganized underneath us. See
   [process_addrs.rst](https://docs.kernel.org/mm/process_addrs.html) for the
   lock/terminology contract.
4. Enumerate pages. Two defensible idioms:

   - **PTE walk** — `walk_page_range()` + `mm_walk_ops` (`.pte_entry`), taking
     the page from the PTE with `vm_normal_page()`/`pte_page()`, then
     `get_page()` → `kmap_local_page()` → fill → `kunmap_local()` → `put_page()`.
     Resident-only by construction: `pte_none`/`!pte_present` PTEs are skipped.
   - **GUP snapshot** — snapshot the candidate `(addr, len)` ranges under the
     read lock, drop the lock, then `pin_user_pages_remote(mm, addr, 1,
     FOLL_WRITE | FOLL_ANON | FOLL_NOWAIT, ...)`. `FOLL_NOWAIT` returns `0` for
     any page that is not already present-and-writable, so it skips non-resident
     pages without faulting or sleeping, and the pin keeps the `struct page`
     alive across the `kmap`. See
     [pin_user_pages() and related calls](https://docs.kernel.org/core-api/pin_user_pages.html).

   The GUP idiom is the safer of the two because the pin also pins the page in
   place (it cannot be freed or swapped out while we hold it), which the PTE-walk
   idiom must reproduce manually with `get_page()`.

5. `mmap_read_unlock(mm)`; `mmput(mm)`.

### 3.2 Safe-scoping rules (the checklist)

These are the non-negotiable filters. Each one exists to remove a specific
corruption vector:

| Rule | Filter | What it prevents |
|---|---|---|
| R1 | Only user `mm`s | `get_task_mm()` returns `NULL` for kernel threads — never scrub a kworker |
| R2 | `mmap_read_lock` held for the walk | VMA/PTE set changing under the walk; `fork` COW-break racing the scrub |
| R3 | Skip `vma->vm_file != NULL` | file-backed pages (executable text, mmap'd files, vDSO, shared libs) |
| R4 | Skip `VM_SHARED` | shmem/memfd/System-V shared pages — would corrupt other mappings |
| R5 | Skip `!VM_WRITE` | read-only/executable regions; they are not "private data to wipe" |
| R6 | Skip `VM_IO` / `VM_PFNMAP` / `VM_HUGETLB` | device MMIO, no `struct page`, hugetlb special-casing |
| R7 | `vm_normal_page()` non-NULL | the zero page and special mappings (it returns `NULL` for them) |
| R8 | `pte_present` **and** `pte_write` | skip swapped/absent; a read-only COW-shared PTE is *not* private yet |
| R9 | `PageAnon(page)` | the exact gate that fixed the self-scrub bug; also excludes any kernel page |
| R10 | `page_mapcount(page) == 1` | skip a page COW-shared after `fork` (mapcount 2+) — never corrupt a sibling |
| R11 | Skip `PageTransCompound` / `PageTransHuge` | THP must be split or handled as a folio; out of scope for v1 |
| R12 | Pin before `kmap`, unpin after | no use-after-free if the target unmaps/reclaims concurrently |

`page_mapcount()` counts page-table mappings: a private anon page mapped by one
process reports `1`, and the same physical page after `fork` reports `2` until
one side writes (COW-break). Requiring `== 1` is the "private, not shared"
test — but see §3.4 for why it is necessary and not sufficient.

The module's own pages need **no special case** here: they are kernel pages and
fail R9 (`PageAnon`), and they are never in the target's `mm` anyway.

### 3.3 Pseudo-approach (A)

```c
/* research sketch — not compiled; primitives per the current target kernel. */
struct tw_universal_ctx {
	struct mm_struct *mm;
	size_t pages_done, pages_skipped, bytes_done;
};

static int tw_destroy_pte(pte_t *pte, unsigned long addr,
			  unsigned long next, struct mm_walk *walk)
{
	struct tw_universal_ctx *c = walk->private;
	struct page *page;
	void *k;

	if (pte_none(*pte) || !pte_present(*pte) || !pte_write(*pte))
		return 0;                                /* R8: absent/swap/COW-readonly */

	page = vm_normal_page(walk->vma, addr, *pte);
	if (!page)                                    /* R7: zero page / device */
		return 0;
	if (!PageAnon(page))                          /* R9 */
		return 0;
	if (PageTransCompound(page))                  /* R11: skip THP in v1 */
		return 0;
	if (page_mapcount(page) != 1) {               /* R10: private, not COW-shared */
		c->pages_skipped++;
		return 0;
	}

	get_page(page);                               /* R12 */
	k = kmap_local_page(page);
	tw_fill_bytes(k, PAGE_SIZE, tw_fill_seed_next()); /* whole-page plausible */
	kunmap_local(k);
	put_page(page);

	c->pages_done++;
	c->bytes_done += PAGE_SIZE;
	return 0;
}

static const struct mm_walk_ops tw_destroy_ops = {
	.pte_entry = tw_destroy_pte,
};

static int tw_universal_destroy_one(pid_t pid)
{
	struct task_struct *t = find_get_task_by_vpid(pid);
	struct mm_struct *mm;
	struct tw_universal_ctx ctx = { .mm = NULL };
	VMA_ITERATOR(vmi, NULL, 0);
	struct vm_area_struct *vma;

	if (!t)
		return -ESRCH;
	mm = get_task_mm(t);
	put_task_struct(t);
	if (!mm)
		return -ESRCH;                            /* kernel thread / gone */

	ctx.mm = mm;
	mmap_read_lock(mm);                            /* R2 */
	vmi = (VMA_ITERATOR){ .mm = mm, .index = 0 };
	for_each_vma(vmi, vma) {
		if (vma->vm_file)      continue;         /* R3 */
		if (vma->vm_flags & (VM_SHARED | VM_IO |
				     VM_PFNMAP | VM_HUGETLB))  /* R4/R6 */
			continue;
		if (!(vma->vm_flags & VM_WRITE)) continue; /* R5 */
		walk_page_range(mm, vma->vm_start, vma->vm_end,
				&tw_destroy_ops, &ctx);
	}
	mmap_read_unlock(mm);
	mmput(mm);

	tw_info("tripwire: universal destroy pid=%d pages=%zu skipped=%zu bytes=%zu\n",
		pid, ctx.pages_done, ctx.pages_skipped, ctx.bytes_done);
	return ctx.pages_done ? 0 : -ENOENT;
}
```

The trigger stays out of the kretprobe handler: the handler only *schedules*
`tw_universal_destroy_one()` on a workqueue, because GUP/`walk_page_range` under
`mmap_read_lock` is a long, `cond_resched()`-heavy operation and the handler
runs preempt-disabled (§4.3).

### 3.4 The hard limit of A: structural safety ≠ data-race safety

Every rule above buys **structural** safety: no wrong process is touched, no
shared/file-backed/THP page is corrupted, and the walk never dereferences a
freed page. It does **not** buy **data-race** safety.

The target process's threads read and write page *contents* without taking any
lock the scrubber holds. `mmap_read_lock` and the PTE lock protect the *address
space structure and the PTE*, not the *bytes* the CPU is loading/storing through
an already-writable PTE. So while the scrubber `tw_fill_bytes()` a page, a
target thread can be halfway through a `memcpy` out of that same page, or about
to read a pointer/return address that is now plausible filler. Consequences, in
increasing severity:

1. **Torn read** — the thread sees half-original/half-filler bytes.
2. **Silent corruption** — the torn bytes are *used* (a length, a key, a fd), so
   the process does the wrong thing and keeps running. This is worse than a
   crash for the operator: it is an integrity failure, not a clean wipe.
3. **Crash** — the page is a thread's stack or the allocator's metadata, and the
   next instruction dereferences filler → `SIGSEGV`/`SIGBUS`.

Because **stacks are anonymous** (`[stack]` is a private writable anon VMA) and
**the heap's allocator metadata is anonymous**, "all private anon pages of a
running process" necessarily includes the pages whose loss is fatal. A is
therefore **process destruction with plausible-filler**, not surgical secret
removal. It is defensible only in two cases: the process is already dead/being
reaped (erase its residue), or the operator has first quiesced every thread
(`SIGSTOP` all of them, or the trigger fires on process exit).

---

## 4. Category B — timing, ordering, and concurrency safety

### 4.1 Once on trigger vs continuously

| | Scrub once (on dump detection) | Scrub continuously |
|---|---|---|
| **Trigger** | `tw_copy_return()` already detects the acquisition; schedule one deferred pass | a kthread/periodic work item re-walks forever |
| **Coverage** | what is resident at that instant | converges to "whatever is resident at each tick", but never *stays* gone |
| **Risk** | one racy pass | a standing, unbounded race + CPU/lock overhead + repeated faults |
| **Convergence** | n/a | **does not converge**: a live service re-reads its config, re-derives keys, and re-materializes the secret after every pass, so "continuous destroy" is a treadmill |
| **Verdict** | **use this** | **reject** — it is a self-DoS with no endpoint |

Recommendation: **one deferred pass per confirmed acquisition** (the same
`d.confirmed` gate the existing scrub uses), not a timer.

### 4.2 Crash risk and why "once" is still not "safe"

The crash risk is the data race in §3.4. A single pass reduces the *window*, not
the *consequence*. The mitigations, in order of effectiveness:

1. **Quiesce the target first** (freeze or `SIGSTOP` every thread, or run the
   scrub from a process-exit hook when nothing can run the mm anymore). This is
   the only real fix; everything below is partial.
2. **Exclude the stacks and the brk/heap metadata** by VMA shape
   (`VM_GROWSDOWN` for stacks; leave `[heap]`'s first pages) — reduces the
   *guaranteed-crash* surface but turns "all private anon" into "some private
   anon" and still leaves the data race.
3. **Scrub only a registered sub-range** — that is the existing
   [`scrub_register`](../tw_main.c#L303-L358) path, i.e. *not* category coverage.

### 4.3 Ordering and locking

- **Refcount order:** `find_get_task_by_vpid` → `get_task_mm` → drop the task
  ref → walk → `mmput`. Holding `mm` keeps the address space alive even if the
  task exits mid-walk.
- **Lock order:** `mmap_read_lock(mm)` *before* any PTE access; never take a
  sleeping lock (page alloc, GUP fault) under it. If the GUP idiom is used,
  snapshot ranges under the read lock, **release it**, then GUP each range —
  `pin_user_pages_remote()` takes its own locks and may sleep. This is the
  classic "collect under lock, act outside" pattern, and a range that vanished
  between the two steps simply GUP-fails to `0` pages (skip it).
- **Page lock / PTE lock:** neither prevents a running thread's data access.
  They only serialize PTE mutation and page state. Do not over-rely on them.
- **What `mmap_read_lock` does *not* exclude:** page faults (they take the read
  side too), swap-out of an unpinned anon page (`kswapd` walks rmaps under the
  read lock and the page lock), and ordinary loads/stores. So a page the walk
  found can, in principle, be swapped out behind a *pinned* page is not; that is
  exactly why the GUP idiom pins before `kmap` (R12). An unpinned PTE-walk page
  can race swap-out → use-after-free unless `get_page()` is taken first.

### 4.4 Multi-threaded processes and pages faulted in during scrub

- **Multi-threaded:** each thread is an independent `task_struct` sharing one
  `mm`; none of them takes `mmap_lock` to touch data. All their stacks are anon,
  so A blanks all of them → every thread can die at its next step. A thread may
  also hold a lock (futex, mutex) whose memory we just filled → a different
  thread then blocks forever on garbage, and the process hangs rather than
  crashing.
- **Page faulted in during the scrub:** with `FOLL_NOWAIT` / `pte_present`-only,
  a page that is *not* resident when the walk passes is simply skipped. If the
  target faults it in a moment later, it survives the pass (a **coverage gap**,
  not a crash). The set of pages is a moving target; a single pass can never
  guarantee "all of it".
- **Page COW-broken during the scrub:** `fork` needs the write side of
  `mmap_lock`, which our read lock excludes, so the *target's* pages cannot be
  COW-shared out from under the walk. But the child of an earlier `fork` already
  holds its own copy (mapcount back to 1 on each side) — A scrubs the target's
  copy and the sibling's copy survives (a coverage gap, and a reminder that the
  secret was already duplicated).

**Bottom line for B:** defer to a workqueue, run once per confirmed dump, pin
every page, and treat the operation as "best-effort wipe of a process you are
prepared to lose". Do not promise liveness.

---

## 5. Category C — all-user-space scorched earth

### 5.1 Feasibility

Mechanically trivial over A:

```c
for_each_process(t) {
	if (t->flags & PF_KTHREAD)
		continue;
	tw_universal_destroy_one(task_tgid_nr(t));   /* A on every user process */
}
```

`for_each_process()` enumerates every task; `PF_KTHREAD` (or `get_task_mm()==NULL`)
skips kernel threads. So "feasible as code" is ~10 lines on top of A. The hard
part is not enumeration, it is what the code *does*.

### 5.2 System-stability risk: certain, and total

Category C writes plausible filler over **every** process's stack and heap:

- **init/systemd dies or is corrupted** → the host panics or wedges within
  moments; PID 1 is not special-cased and its stack/heap are anon.
- **The scrubber's own workqueue worker** has `mm == NULL` (kernel thread), so
  it does not scrub itself — but every process it depends on (the shell, `sshd`,
  the login session, `systemd-journald`) does, so there is nobody left to
  observe or log the wipe.
- **Every userspace lock holder is corrupted** → processes that do not segfault
  hang on garbage futexes/mutexes → a soft-locked machine rather than a clean
  shutdown.
- **It still does not erase everything.** File-backed page cache (the on-disk
  secret is still on disk), `tmpfs`/`shmem`/memfd shared mappings (R4 skips
  them), swap (R8 skips swapped-out pages), THP (R11 skips them), and GPU/DMA
  buffers all survive. Scorched-earth destroys the *system* but leaves a large
  fraction of the *evidence* intact — the worst possible trade.

**Verdict: reject as a containment mechanism.** If the operator genuinely wants
"nothing left of user space", the correct primitive is not content zeroing; it
is teardown — `kill` every process, or unmap/`mmu_notifier`-invalidate their
ranges, then let the kernel reclaim. Live content-zeroing of a running system is
a self-inflicted crash, not a wipe.

### 5.3 Pseudo-approach (C) — for completeness only

```c
static void tw_universal_destroy_all(void)
{
	struct task_struct *t;

	rcu_read_lock();
	for_each_process(t) {
		if (t->flags & PF_KTHREAD)
			continue;
		get_task_struct(t);
		/* schedule per-task work, or run A inline if already in a
		 * sleepable workqueue context */
		rcu_read_unlock();
		tw_universal_destroy_one(task_tgid_nr(t));
		put_task_struct(t);
		rcu_read_lock();
	}
	rcu_read_unlock();
}
```

Do not ship this. It is documented only to make the stability argument concrete.

---

## 6. Failure modes (consolidated)

| # | Failure mode | Category | Cause | Mitigation |
|---|---|---|---|---|
| F1 | Target thread torn read / silent corruption | A, C | data race (§3.4) | quiesce target, or accept |
| F2 | `SIGSEGV` from scrubbed stack | A, C | stacks are private anon | exclude `VM_GROWSDOWN`, or accept death |
| F3 | Allocator metadata scrubbed → crash/hang | A, C | heap metadata is anon | none for "all anon"; narrow to a sub-range |
| F4 | Sibling copy survives | A | earlier `fork` gave the child its own copy | out of scope — document |
| F5 | Non-resident page faulted in after the walk survives | A | coverage window | repeat pass; never fully closed |
| F6 | Secret in swap survives | A, C | `!pte_present` skipped | disable swap / `swapoff`, out of scope |
| F7 | THP page survives | A, C | R11 skips compound pages | split/handle folio in a later version |
| F8 | Scrubber UAF | A | page reclaimed under an unpinned walk | R12: pin/`get_page` before `kmap` |
| F9 | Wrong process scrubbed (PID reuse) | A, C | PID alone is ambiguous | reuse the `start_boottime` guard already in [`tw_attrib_task()`](../tw_attrib.c#L89-L129) |
| F10 | Self-scrub of module `.bss` | A, C | (regression risk) | keep R9 `PageAnon` gate; never scrub kernel pages |
| F11 | System hang / panic | C | every process corrupted at once | reject C |
| F12 | Deadlock in kretprobe context | A, B | handler cannot sleep | defer to workqueue (§4.3) |

---

## 7. Recommendations

1. **Do not build C.** It is a denial-of-service against the operator's own host
   and leaves most durable evidence intact.
2. **A is buildable but must be framed honestly**: it is *"best-effort
   private-anon wipe of a process the operator is prepared to kill"*, not
   *"safe secret deletion"*. Ship it behind an explicit `pid_destroy` parameter
   (distinct from the deceive-only `pid_register` proposed in
   [REAL-WORLD-TARGETING-PLAN.md](../docs/REAL-WORLD-TARGETING-PLAN.md), which
   correctly says *"never feed it to live-scrub"*).
3. **Trigger once, deferred.** Schedule A on `d.confirmed` from a workqueue, not
   inline in the kretprobe handler; never run continuously.
4. **Keep the scope filter as a single, testable predicate** and unit-test it in
   user space the way `tw_policy.h` is tested: `anon && !shared && !file &&
   writable && present && mapcount==1 && !THP`.
5. **Document the floors** exactly as the current tool does: swap, shared memory,
   page cache, child copies, earlier dumps, and out-of-guest acquisition all
   survive a category wipe; and a running target is likely to crash or corrupt.

---

## 8. Sources

- [pin_user_pages() and related calls — The Linux Kernel documentation](https://docs.kernel.org/core-api/pin_user_pages.html) — `FOLL_PIN`, `FOLL_WRITE`, pin-vs-ref semantics.
- [Process Addresses — The Linux Kernel documentation](https://docs.kernel.org/mm/process_addrs.html) — `mmap_lock`, VMA lock, and the stability contract for traversing/zapping ranges.
- [Transparent Hugepage Support — The Linux Kernel documentation](https://docs.kernel.org/mm/transhuge.html) — GUP on a THP returns head/tail pages; compound-page handling.
- [Long-term get_user_pages() and truncate(): solved at last? — LWN](https://lwn.net/Articles/796000/) — why a pin must outlive the walk and block reclaim/migration.
- [Copy On Write, Get User Pages, and Mysterious Counters — LPC 2022](https://lpc.events/event/16/contributions/1267/attachments/963/1918/Copy%20On%20Write%2C%20Get%20User%20Pages%2C%20and%20Mysterious%20Counters%20%28LPC%202022%29.pdf) — mapcount, COW, and the "mysterious counters" the R10 filter depends on.
- In-tree: [`tw_main.c`](../tw_main.c) (`tw_scrub_value`, `tw_scrub_source`, `scrub_register`), [`tw_fill.h`](../tw_fill.h) (`tw_fill_masked`, `tw_fill_bytes`), [`tw_attrib.c`](../tw_attrib.c) (PID-recycle guard), [`docs/PHASE-1-VALUE-REGISTER.md`](../docs/PHASE-1-VALUE-REGISTER.md) (the self-scrub bug), [`docs/REAL-WORLD-TARGETING-PLAN.md`](../docs/REAL-WORLD-TARGETING-PLAN.md) (PID targeting must stay deceive-only).
