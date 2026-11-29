# L1 machine-break — ranked root-cause synthesis and fix plan

**Status:** root-cause synthesis (2026-11-29). **Author:** architect-rootcause
(task t4). **No code changed, no host touched, no run taken.** This document
synthesizes the three prior static reviews
([`l1-gup-review.md`](l1-gup-review.md),
[`l1-hook-nuke-review.md`](l1-hook-nuke-review.md),
[`l1-evidence-review.md`](l1-evidence-review.md)) plus direct reads of
`tw_main.c`, `tw_policy.h`, `tw_attrib.c`, the architecture doc
([`l1-nuke-architecture.md`](l1-nuke-architecture.md) §4.2) and the design note
([`docs/DESIGN-L1-NUKE.md`](../docs/DESIGN-L1-NUKE.md)).

**Evidence discipline (per `AGENTS.md`):** every claim carries a label —
`[direct]` = read from this checkout's source/history; `[inherited]` = taken
from a cited reviewer deliverable; `[reasoned]` = analytic judgment over direct
evidence; `[future]` = needs a host run that has not been made. No measurement
is fabricated; there is no `results/` L1 row, so every "L1 is crash-free" or
"L1 breaks the machine" statement is explicitly not a measured result.

---

## 0. TL;DR — one paragraph

The reported "MACHINE BREAKS once L1 is armed+started" is **~95% a
misattribution**: the observed GCP hang was a per-byte `TWDBG scrub PREFIX`
printk flood from a **stale debug build** loaded before the L1 feature even
existed (flood 2026-11-28 17:15:46+08 vs L1 commits 22:32/22:50+08; the string
exists nowhere in source or any committed history) `[inherited]`. Independently
of that incident, the **current L1 code is genuinely unsafe and must not be
loaded on a shared host as-is**: it replaces the specified PTE walk with
`get_user_pages_remote()` (`[direct]`, `tw_main.c:580/632`), so arming (and
nuking) faults in up to 1 GiB (and unbounded) of a running target's pages under
`mmap_read_lock` — an OOM/hang/ABBA-deadlock vector `[inherited]`; and the nuke
unconditionally `SIGSTOP`s then `SIGKILL`s the registered PID with
`SEND_SIG_PRIV`, with **no critical-PID guard** — registering PID 1 kills init
and panics the box `[inherited]`. Refcounts were reviewed and found balanced
(`[inherited]`, not a cause). The safe next step is **static fixes first, then a
guarded re-test on a sacrificial process with a small dump** (§6), never a
bare-metal re-run of the current `.ko`.

---

## 1. Framing — two questions, one report

The three reviews answer two different questions; the ranking below keeps them
explicit so "most likely" is never a guess dressed as a measurement:

- **(Q1) Forensic — what actually broke the GCP host on 2026-11-28?** → stale
  build (`[inherited]` from `l1-evidence-review.md`, ~95%).
- **(Q2) Code — what in the current L1 code would break a host if genuinely
  armed+started?** → GUP fault-in (blocker), unguarded critical-PID nuke
  (blocker), then the redact-gated copy-hook wrong-target (high).

A hypothesis that is #1 for Q1 can be dead last for Q2; the table states each
axis separately.

---

## 2. Ranked hypothesis list

Rank ordered by **overall root-cause likelihood for the reported symptom**
(Q1 weight first, Q2 severity as tiebreak). Confidence is a `[reasoned]`
analytic judgment, not a measurement.

| Rank | Hypothesis | P(Q1 observed) | Q2 severity | One-line |
|---|---|---|---|---|
| 1 | **Stale/debug build — `TWDBG` printk flood** | **≈95%** `[inherited]` | n/a (not in current source) | per-byte scrub `printk` floods the console/ring buffer and wedges the box; predates L1 |
| 2 | **GUP fault-in + `locked=NULL` → arm/nuke OOM-hang-ABBA** | ≈1% `[inherited]` | **blocker** `[inherited]` | `get_user_pages_remote` faults in swap/file/COW pages under `mmap_read_lock`; up to 1 GiB arm / unbounded nuke |
| 3 | **Nuke kills a wrong/critical PID** | ≈1% `[inherited]` | **blocker** `[inherited]` | `SIGSTOP`→`SIGKILL` with `SEND_SIG_PRIV`, no PID-1/init/sshd guard → init-kill panic / machine death |
| 4 | **Copy-hook deceive leg corrupts a non-dump caller** | <1% `[reasoned]` | **high** (redact-gated) `[inherited]` | PFN membership alone rewrites `args->dst`; off by default (`redact=0`) |
| 5 | **Refcount / `put_page` imbalance** | <1% `[reasoned]` | **ruled out** `[inherited]` | all GUP/pid/mm/task refs verified balanced; not a cause |

Sub-findings folded into the rows above (not separate ranks): `SIGSTOP` is not
awaited before the scrub `[direct]` (`tw_main.c:944` vs `:963`); `pid_task()`
without RCU + no `get_task_struct()` in `tw_nuke_run` `[direct]` (`:954-960`);
nuke walk unbounded `[direct]` (`tw_nuke_mm:668-680`); `present_write` forced
`true` `[direct]` (`tw_nuke_range:648`).

---

## 3. Hypothesis detail, evidence, and minimal fix

### Rank 1 — stale/debug build; `TWDBG` printk flood (Q1 ≈95%)

**Evidence.**
- The flood string `TWDBG scrub PREFIX pfn=… off=… src=…` appears **nowhere** in
  the current tree or in any committed history (`grep` + `git log -S` empty)
  `[inherited]`.
- Flood timestamp 2026-11-28 17:15:46+08 **predates** the L1 feat commit
  (`c2e46a7`, 22:32+08) and build-fix commit (`c1c9ee7`, 22:50+08) by ~5h
  `[inherited]`.
- The current build's three L1 lines — manifest (`tw_main.c:3697`), `pid_register
  armed` (`:894`), `nuke scrubbed` (`:967`) — are all absent from `kern.log`
  `[inherited]`; under a genuine L1 crash the manifest + armed lines would be
  present `[reasoned]`.
- The flood's `PREFIX/off/src` shape matches the L0/D2 *value*-scrub edge code
  being developed in that window (feat 16:44, boundary-fix 19:21+08), i.e. a
  removed debug macro in the working tree `[reasoned]`.

**Confidence.** ≈95% that the observed breakage was this, not L1 `[inherited]`
(`l1-evidence-review.md` A/B/C = 95/1/4).

**Minimal fix — host-side disambiguation (no source change needed; the source
is already clean):**
```sh
# decisive: fingerprint every .ko on disk for the debug string
sudo find / -name 'tripwire_lkm.ko' 2>/dev/null
strings /path/to/tripwire_lkm.ko | grep -aE 'TWDBG|PREFIX|watch_pfn'
grep -ac TWDBG /path/to/tripwire_lkm.ko      # >0 ⇒ stale build confirmed

# compare against a fresh build of HEAD
make clean && make
modinfo tripwire_lkm.ko | grep -E 'srcversion|vermagic'
md5sum tripwire_lkm.ko /path/to/old/tripwire_lkm.ko
```
Then **delete/isolate any `.ko` whose binary contains `TWDBG`** and never load
it. This is a build-hygiene fix, not a code fix.

---

### Rank 2 — GUP fault-in + `locked=NULL` under `mmap_read_lock` (Q2 blocker)

**Evidence (all `[direct]` from this checkout unless noted).**
- `tw_collect_range` calls
  `get_user_pages_remote(mm, addr, nr, FOLL_FORCE, pages, NULL)` (`tw_main.c:580`)
  and `tw_nuke_range` calls it with `FOLL_WRITE | FOLL_FORCE` (`:632`). GUP is a
  **faulting** API: it swap-ins, file-reads, and COWs non-present pages; the
  spec (`l1-nuke-architecture.md` §4.2) required `walk_page_range` PTE
  enumeration/scrub instead `[inherited]`.
- The calls run under `mmap_read_lock(mm)` held in `tw_pid_register_set:850` and
  `tw_nuke_run:963`; `locked=NULL` means `FOLL_UNLOCKABLE` is never set, so
  blocking faults execute while the read lock is held → stall + ABBA deadlock
  with `mmap_write_lock` holders `[inherited]` (kernel `mm/gup.c` contract).
- Arm path is bounded by `TW_PID_SET_MAX = 262144` (1 GiB, `:320`) but still
  faults in up to 1 GiB of a **running** target; the nuke path (`tw_nuke_mm:668`,
  `tw_nuke_range:625`) is **unbounded** and `FOLL_WRITE` COWs the whole
  private-file footprint before the per-page policy filter `[inherited]`.
- `present_write` is hard-coded `true` (`:648`) instead of `pte_present &&
  pte_write`, so clean private-file pages get COW'd/scrubbed as a side effect of
  the probe `[inherited]`.

**Minimal fix — replace GUP with `walk_page_range` (both legs).** Add
`#include <linux/pagewalk.h>` and:

```c
/* collect leg: record only already-present, non-zero PFNs; no fault, no ref */
static int tw_pfn_pte_entry(pte_t *pte, unsigned long addr,
			    unsigned long next, struct mm_walk *walk)
{
	struct tw_pfn_build *b = walk->private;
	struct page *page;
	pte_t p = *pte;

	if (pte_none(p) || !pte_present(p))
		return 0;
	if (is_zero_pfn(pte_pfn(p)))          /* skip shared zero page (GUP-7) */
		return 0;
	page = pte_page(p);
	if (b->count < b->cap)
		b->pfns[b->count++] = page_to_pfn(page);
	else
		b->overflow = true;
	return 0;
}
static const struct mm_walk_ops tw_pfn_walk_ops = { .pte_entry = tw_pfn_pte_entry };

static int tw_pid_collect_mm(struct mm_struct *mm, struct tw_pfn_build *b)
{
	return walk_page_range(mm, 0, TASK_SIZE, &tw_pfn_walk_ops, b);
}
```
(delete `tw_collect_range` and the `mas_for_each` loop; keep the caller's
`mmap_read_lock`/`mmap_read_unlock` — `walk_page_range` does not fault, so the
read lock is never held across a blocking fault.)

```c
/* nuke leg: derive present_write from the PTE, scrub only resident writable anon */
static int tw_nuke_pte_entry(pte_t *pte, unsigned long addr,
			     unsigned long next, struct mm_walk *walk)
{
	struct tw_nuke_build *b = walk->private;
	struct vm_area_struct *vma = walk->vma;
	struct tw_destroy_in in;
	struct page *page;
	void *k;
	pte_t p = *pte;

	if (pte_none(p) || !pte_present(p) || !pte_write(p))
		return 0;
	page = vm_normal_page(vma, addr, p);
	if (!page)                            /* zero/special page */
		return 0;
	if (b->scrubbed >= b->budget)         /* bound the walk (GUP-5) */
		return -E2BIG;

	memset(&in, 0, sizeof(in));
	in.file_backed = vma->vm_file != NULL;
	in.shared = (vma->vm_flags & VM_SHARED) != 0;
	in.writable = (vma->vm_flags & VM_WRITE) != 0;
	in.present_write = pte_write(p);      /* observed, not forced (GUP-6) */
	in.anon = PageAnon(page);
	in.mapcount_one = folio_mapcount(page_folio(page)) == 1;
	in.thp = PageCompound(page);
	in.zero_page = false;

	if (!tw_policy_destroy_scope(&in))
		return 0;
	get_page(page);
	k = kmap_local_page(page);
	tw_fill_bytes(k, PAGE_SIZE, tw_fill_seed_next());
	kunmap_local(k);
	put_page(page);
	b->scrubbed++;
	return 0;
}
static const struct mm_walk_ops tw_nuke_walk_ops = { .pte_entry = tw_nuke_pte_entry };
```
`tw_nuke_mm` becomes `walk_page_range(mm, 0, TASK_SIZE, &tw_nuke_walk_ops, b)`
with `b.budget` set (e.g. `TW_PID_SET_MAX`), and `tw_exit`/`rmmod` gets a
bounded walk (fixes GUP-4's hang-on-unload surface too).

Also fold in the two nuke-safety fixes that belong to this path:

```c
/* tw_nuke_run: RCU + get_task_struct around pid_task (GUP-4), mirror tw_find_task */
rcu_read_lock();
task = pid_task(snap[i].pid, PIDTYPE_PID);
if (task)
	get_task_struct(task);
rcu_read_unlock();
if (!task) continue;
if (!tw_policy_pid_match(snap[i].tgid, snap[i].start_boottime_ns,
			 task_tgid_nr(task), task->start_boottime))
	goto put;
mm = get_task_mm(task);
...
put:
put_task_struct(task);
```

```c
/* after kill_pid(..., SIGSTOP, 1): wait for the group to actually stop (GUP-3) */
/* bounded loop: for_each_thread(t) under RCU until every thread is
 * TASK_STOPPED/TASK_TRACED/exited; abort (skip scrub) on TASK_UNINTERRUPTIBLE. */
```

This is the primary code fix. It removes the fault-in/OOM/hang/deadlock vector
entirely; `walk_page_range` is `EXPORT_SYMBOL_GPL` and the module is GPL
`[inherited]`.

---

### Rank 3 — nuke kills a wrong/critical PID (Q2 blocker)

**Evidence.**
- `tw_pid_register_set` accepts any positive PID that resolves to a task with an
  mm (`:831-841`); the only rejection is kthreads via `get_task_mm == NULL`.
  No exclusion for PID 1 / init / sshd / kubelet / the operator's shell
  `[direct]`.
- `tw_nuke_run` then does `kill_pid(snap[i].pid, SIGSTOP, 1)` (`:944`) and
  `kill_pid(snap[i].pid, SIGKILL, 1)` (`:974`); the third arg `1` = `SEND_SIG_PRIV`
  (forced), which modern kernels deliver even to a pid-namespace init (commit
  `3597dfe01d12f`) → host init dies → `Attempted to kill init!` panic
  `[inherited]`.
- `SIGSTOP` is fire-and-forget (`:944`), so the "STOP removes the data race"
  claim at `:924-925` is false as implemented `[direct]`.

**Minimal fix — refuse critical PIDs + gate the destroy leg behind an opt-in.**

```c
/* in tw_pid_register_set, right after `task = tw_find_task(...)` succeeds: */
if (is_global_init(task) || task->pid == 1 ||
    task == task_active_pid_ns(task)->child_reaper ||   /* any pid-ns init */
    (task->flags & PF_KTHREAD)) {
	put_task_struct(task);
	ret = -EPERM;
	goto out_err;
}
```

```c
/* new module param: the destroy leg is OFF until the operator opts in */
static bool nuke = false;
module_param(nuke, bool, 0600);
MODULE_PARM_DESC(nuke, "allow L1 destroy (SIGSTOP->SCRUB->SIGKILL) on confirmed acquisition");

/* in tw_copy_return: gate the trigger on nuke (currently only wq+confirmed+armed) */
if (nuke && tw_nuke_wq && d.confirmed) { ... }
```

```c
/* re-check in tw_nuke_run before every kill, never trust the snapshot: */
if (!nuke || is_global_init(task) || task->pid == 1)
	continue;   /* and skip its SIGSTOP/SIGKILL */
```

This is the difference between "a targeted daemon dies" and "the host panics".

---

### Rank 4 — copy-hook deceive leg corrupts a non-dump caller (high, redact-gated)

**Evidence.**
- The L1 deceive write (`tw_main.c:3014-3028`) fires on `tw_pid_set_armed() &&
  args->src && virt_addr_valid(args->src) && !is_vmalloc_addr(args->src) &&
  tw_pid_set_contains(page_to_pfn(virt_to_page(args->src)))` — **PFN membership
  only**, no caller-identity or confirmation gate `[direct]`.
- `copy_mc_to_kernel` has in-tree users besides LiME (pmem/DAX read paths); a
  page-sized copy of a regular RAM page owned by a registered process would have
  its destination silently rewritten `[inherited]`.
- **Gated behind `redact=1`** (`redact = false` default, `tw_main.c:261`), so it
  is **off in the default build**; the nuke trigger is outside the `if (redact)`
  block and *is* live by default `[inherited]`.

**Minimal fix — require caller identity before the L1 write.** `a` is already
filled at `tw_main.c:2958` via `tw_attrib_fill(&a, regs->ip)` and
`tw_attrib_owner()` sets `a.owner == TW_OWNER_MODULE` + `a.module` for module
callers (`tw_attrib.c:80-85`) `[direct]`. Tighten the gate at `:3014`:

```c
if (tw_pid_set_armed() && args->src &&
    a.owner == TW_OWNER_MODULE && a.module[0] &&
    strcmp(a.module, "lime") == 0 &&
    virt_addr_valid(args->src) && !is_vmalloc_addr(args->src)) {
```

(If the product intent is "withhold from *any* dumper", the hook must still
identify "dumper"; the module test is the minimum, an allow-list of known
acquisition primitives the full fix `[inherited]`.)

---

### Rank 5 — refcount / `put_page` imbalance (ruled out)

**Evidence.**
- `put_page` balance in `tw_collect_range`/`tw_nuke_range`: **correct** — every
  GUP-returned page (incl. large-folio subpages) is `put_page`d on all paths,
  including the overflow path `[inherited]` (`[direct]` at `:591`/`:661`).
- `get_task_mm`/`mmput`: **correct** in `tw_pid_register_set` and `tw_nuke_run`
  `[inherited]`.
- `get_pid`/`put_pid`: **correct** in the setter success/error paths,
  `tw_pid_set_clear`, and the `tw_nuke_run` snapshot pair `[inherited]`.
- `get_task_struct`/`put_task_struct`: **correct** in `tw_find_task` and the
  setter; the one gap is the **missing** `get_task_struct` in `tw_nuke_run`
  (`:954-960`) — a lifetime/UAF defect, not a leak, folded into Rank 2's fix
  `[inherited]`.
- 2 MiB `kvmalloc_array` (`:802`): fine; `kvmalloc` falls back to vmalloc,
  `GFP_KERNEL` is legal in the param-writer context, `kvfree`d on every path
  `[inherited]`.

**Minimal fix — none for a leak.** The only action is the Rank-2
`get_task_struct`/RCU fix in `tw_nuke_run`. This hypothesis is listed because it
was a required candidate; it is **eliminated** by direct review.

---

## 4. Cross-cutting fix order (minimal, no host)

1. **Collect leg** → `walk_page_range` PTE enumeration (Rank 2). No fault, no
   1 GiB allocation, no `locked=NULL` hazard.
2. **Nuke leg** → `walk_page_range` PTE scrub with `present_write = pte_write`,
   `vm_normal_page`, a page budget (Rank 2).
3. **Nuke safety** → `get_task_struct` under `rcu_read_lock`; wait for the group
   to actually stop before scrubbing (Rank 2).
4. **Critical-PID guard + `nuke=0` opt-in** (Rank 3).
5. **Caller-identity gate on the L1 deceive write** (Rank 4).
6. **Build + unit test:** `make && make -C tools -j4 && make test` (no root; the
   policy predicates are user-space tested). **Do not `insmod` on the shared
   host yet.**
7. **Host-side artifact audit** (Rank 1): fingerprint every `.ko` for `TWDBG`
   and remove stale artifacts.

Nothing above requires touching the host; steps 1–6 are pure source/build/test.

---

## 5. Recommended safe next action (does NOT risk the shared host)

**Static fixes first, then a guarded re-test — never a bare re-run of the
current `.ko`.**

1. Land the §4 code fixes and pass `make test` (rootless).
2. On a **separate, rebootable instance** (not the shared host), or only after
   the fixes are in place:
   ```sh
   sudo dmesg -n 1                      # keep console quiet so no flood re-wedges
   sudo insmod ./tripwire_lkm.ko
   sudo dmesg | tail -30                # expect L1 manifest, no TWDBG
   # sacrificial target: small, throwaway, NOT pid 1/sshd/shell
   sleep 300 & TARGET=$!
   echo $TARGET | sudo tee /sys/module/tripwire_lkm/parameters/pid_register
   sudo dmesg | grep -E 'pid_register armed'   # MUST appear
   # small dump only (LiME region-limited), then:
   sudo dmesg | grep -E 'nuke scrubbed|confirmed=1'
   ```
   Acceptance: manifest + `pid_register armed` present, **no `TWDBG`/`PREFIX`
   line**, the sacrificial process (not the host) is the only thing stopped/
   scrubbed/killed, the box does not hang, and a `results/` row is written for
   the run.
3. Record the run under `results/` (first L1 host validation); until then all
   "L1 is fixed" statements remain `[future]`.

---

## 6. Evidence-discipline ledger

| Claim | Label | Basis |
|---|---|---|
| Current tree/history has no `TWDBG`/`PREFIX`/`watch_pfn` | `[inherited]` | `l1-evidence-review.md` §1 (grep + `git log -S` empty) |
| Flood predates L1 commits by ~5h | `[inherited]` | `l1-evidence-review.md` §2 (timestamps) |
| A/B/C = 95/1/4 | `[inherited]` | `l1-evidence-review.md` §0 |
| GUP used at `tw_main.c:580/632`, not `walk_page_range` | `[direct]` | `tw_main.c:567-597`, `:618-665` |
| `locked=NULL` under `mmap_read_lock` (`:850`, `:963`) | `[direct]` | `tw_main.c:850-852`, `:963-965` |
| GUP faults-in ⇒ OOM/hang/ABBA (kernel `mm/gup.c` contract) | `[inherited]` | `l1-gup-review.md` §2 |
| Nuke has no critical-PID guard; `SEND_SIG_PRIV` (`:944`, `:974`) | `[direct]` + `[inherited]` | `tw_main.c:944/974`; `l1-hook-nuke-review.md` BUG-1 |
| Deceive leg gated on PFN membership only, behind `redact=1` | `[direct]` | `tw_main.c:2999-3028`, `:261` |
| Refcounts balanced; only gap is missing `get_task_struct` in `tw_nuke_run` | `[inherited]` | `l1-gup-review.md` §4(3), GUP-4 |
| No `results/` L1 run exists | `[direct]` | `results/` glob: no `pid_register`/`nuke`/L1 row |
| All §2 confidences | `[reasoned]` | analytic rubric over the above; not measured |
| Current L1 build is crash-free on host | `[future]` | requires the §5 guarded run |

---

## 7. Sources

- Reviewer deliverables: [`l1-gup-review.md`](l1-gup-review.md),
  [`l1-hook-nuke-review.md`](l1-hook-nuke-review.md),
  [`l1-evidence-review.md`](l1-evidence-review.md).
- Design: [`l1-nuke-architecture.md`](l1-nuke-architecture.md) §4.2,
  [`docs/DESIGN-L1-NUKE.md`](../docs/DESIGN-L1-NUKE.md).
- Code (this checkout): [`tw_main.c`](../tw_main.c),
  [`tw_policy.h`](../tw_policy.h), [`tw_attrib.c`](../tw_attrib.c).
