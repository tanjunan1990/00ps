# L1 nuke architecture — re-scored L0 vs L1, and the Electrum L1 implementation plan

**Status:** design / decision analysis (2026-11-28). **Author:** architect
(architect-nuke, task t3). **No code changed, no host touched, no run taken.**
This document re-scores the prior L0-vs-L1 verdict under the *"nuking the app is
fine"* threat model and then turns the re-scored verdict into a concrete Layer-1
implementation plan for the Electrum demo.

Every score is a **rubric score (a reasoned 0–10 judgment), not a measurement**,
and is labelled `[direct]` / `[inherited]` / `[future]` per the evidence rule in
[`AGENTS.md`](../AGENTS.md). Every test-matrix row is **future work** because no
Layer-1 run exists under `results/`. Nothing here fabricates a measurement, and
no "not run" result is folded into a clean number.

Inputs read for this task: [`l1-nuke-destroy.md`](l1-nuke-destroy.md),
[`electrum-l1-walkthrough.md`](electrum-l1-walkthrough.md),
[`l0-vs-l1-evaluation.md`](l0-vs-l1-evaluation.md),
[`universal-architecture.md`](universal-architecture.md),
[`docs/DESIGN-UNIVERSAL.md`](../docs/DESIGN-UNIVERSAL.md), plus the shipped
source (`tw_main.c`, `tw_policy.h`, `tw_fill.h`, `tw_attrib.c`).

---

## 0. TL;DR

| Question | Answer |
|---|---|
| Does "nuke is fine" change the verdict? | Yes — it flips the one cell where L1 was losing, and it de-weights the one cell where L0 was winning. |
| New totals | **L0 29 / L1 57** (was **32 / 49**). The gap widens from 17 to 28. |
| Is L1 now the **unqualified** primary? | **Yes.** L0 retains no decisive advantage. |
| What happens to L1 destroy? | Reclassified from a 2/10 data-race caveat to an 8/10 **primary live-RAM protection** (`STOP → SCRUB → KILL`). |
| What still keeps L0? | Only **stealth against the dump** (8 vs 4) and the fact that L0 is the only *shipped, measured* end-to-end path today. Neither is decisive. |

---

## 1. Why the rubric has to be re-anchored, not just re-added

The prior rubric (`l0-vs-l1-evaluation.md` §3) scored dimension **(e) "destroy
safety"** with the note *"higher = safer/narrower"*. That scale was correct only
under the old survival contract: a destroy that might crash the app was a
*liability*, so L0's narrow `PageAnon`-gated value scrub scored **7** and L1's
whole-process destroy scored **2**.

The nuke threat model removes the survival requirement
([`l1-nuke-destroy.md` §1](l1-nuke-destroy.md)). Safety is no longer a virtue —
**completeness of live erasure is**. Keeping the old "safer/narrower" scale
would score "the thing that fully erases live RAM" *below* "the thing that
erases one known value", which is the opposite of what the operator now wants.
So the honest move is to **rename cell (e) to "live-erasure capability"** (higher
= more complete live erasure) and re-score it, while leaving the other six cells
as the same dimensions so the totals stay comparable with the prior 32/49.

That single reframe is the whole story: it flips (e) from *L0 7 vs L1 2* to
*L0 4 vs L1 8*, and it de-weights (c) stealth — because under nuke-is-fine the
operator **accepts overtness**, so L0's stealth win stops being decisive even
though L0 still wins the cell.

---

## 2. Re-scored rubric

Scale 0–10 per dimension, higher = better for the operator. Cells are compared
against the prior numbers (in parentheses). Labels per cell are the honest
provenance; changed cells are flagged.

| Dimension | L0 (old → new) | L1 (old → new) | What changed and why |
|---|---|---|---|
| **(a) Robustness if found (self-leak)** | 2 · `[direct]` | 9 · `[inherited]` | Unchanged. The nuke does not touch what a found module reveals; L0 still stores the secret plaintext in `.bss`, L1 still stores only PID/comm + PFNs. |
| **(b) Coverage / universality** | 3 · `[direct]` | 8 · `[inherited]` | Unchanged. Region coverage (deceive) is orthogonal to the destroy posture. |
| **(c) Stealth against the dump** | 8 · `[inherited]` | **4 · `[inherited]`** | L0 unchanged (value-only still parses as legitimate). L1 kept at its measured/inherited 4; the nuke *adds a dead-process tell on top*, so the deployed figure is expected to be no better and likely a bit worse — noted, not re-scored because no nuke run exists `[future]`. |
| **(d) Effectiveness vs real secrets (Electrum)** | 3 · `[inherited]` | **9 → 10 · `[future]`** | L1 now denies the six secrets on **both** axes (deceive for the dump, nuke for live RAM), not just the dump. +1 over the deceive-only 9; still `[future]` because the nuke is unmeasured. |
| **(e) Live-erasure capability (was "destroy safety")** | **7 → 4 · `[direct]`** | **2 → 8 · `[future]`** | **The decisive flip.** L0's shipped destroy erases *one registered byte-exact value* only — narrow, and inoperative for the Electrum target (no stable plaintext to register). L1's `STOP→SCRUB→KILL` erases every resident private-anon + COW'd private-file page and kills the process; it is correct and race-free by construction, but unbuilt, and the documented floors (fork copies, THP v1, shared/file-backed pages) cap it below 10. |
| **(f) Operational burden** | 4 · `[inherited]` | 8 · `[inherited]` | Unchanged. |
| **(g) Threat-model fit** | 5 · `[inherited]` | **9 → 10 · `[future]`** | Under nuke-is-fine, "name the process, withhold and erase all of it, kill it" is the model's *direct* realization. +1 over 9 because the one residual the old model penalized — liveness — is now explicitly waived. |
| **Total (of 70)** | **32 → 29** | **49 → 57** | gap 17 → **28** |

### 2.1 The weighted view (a) and (d) doubled, as the user instructed

The user asked to weight self-leak and Electrum effectiveness. Under the same
double-weighting used in the prior doc, the gap widens further:

| | (a)·2 | (b) | (c) | (d)·2 | (e) | (f) | (g) | Total (of 90) |
|---|---|---|---|---|---|---|---|---|
| L0 | 4 | 3 | 8 | 6 | 4 | 4 | 5 | **34** |
| L1 | 18 | 8 | 4 | 20 | 8 | 8 | 10 | **76** |

L1's two best cells are exactly the two weighted cells; L0's two worst cells are
the same two. The reframe does not manufacture the verdict — it removes the one
artifact (a survival-oriented "safety" cell) that was holding L1's total down.

---

## 3. Verdict

**Layer 1 (process targeting) is now the unqualified primary mechanism under the
nuke-is-fine threat model.** Layer 0 is demoted from "specialist with a decisive
stealth/safety edge" to "the precision instrument and the only already-shipped,
already-measured path" — a *rollout* advantage, not a *strategic* one.

### 3.1 Does L0 retain ANY decisive advantage? No.

The two things L0 used to win on are gone or non-decisive:

1. **Safe-destroy is no longer a differentiator.** L0's destroy "advantage" was
   that it did not crash the app. Under nuke-is-fine, not crashing is not a goal;
   erasing the secret *is*. L0's destroy erases one known value; L1's nuke
   erases the whole process. On the criterion that now matters, L1 wins (e).
2. **Stealth-against-the-dump is no longer decisive.** L0 still wins the cell
   (8 vs 4): a value-only dump can still pass as a legitimate image, while an
   L1 dump is hollow (and, with nuke, shows a dead process). But the operator's
   goal under this model is **nuke, not stealth** — the dead process is
   *explicitly acceptable* (`l1-nuke-destroy.md` §5.2 floor 7). A non-goal
   cannot decide the primary slot. Stealth is now a *tiebreaker to prefer L0
   only when the operator also needs the image to look untouched*, which is a
   different and narrower requirement than "deny the secret".

L1 wins the two user-weighted dimensions (a) and (d), the reframed (e), and (g)
by decisive margins; L0 wins only (c). That is an unqualified L1 primary.

### 3.2 The one honest caveat on "unqualified"

"Unqualified primary" is a statement about **which layer the design treats as
the primary mechanism**, not "L1 is already working". The `[future]` labels on
L1's (d), (e), and (g) are load-bearing: the nuke is **specified but unbuilt**,
and L0 remains the **only shipped, measured** end-to-end path
(`results/2026-11-28-phase1-value`). So the build order is: **L1 deceive first
(it reuses the shipped hook), then L1 nuke (new workqueue)** — exactly what the
plan below specifies. Until the nuke is built and a `results/` run exists, L1's
lead is a design lead, not a measured one.

### 3.3 What L0 keeps (the loser's role, restated)

- the **precision instrument** for a stable, byte-exact secret (ASCII C2 token,
  API key, raw Tor key) where "leave the image looking legitimate" still matters;
- the **only shipped+measured live-destroy** (`value_register` + `scrub=1`);
- the **least-detectable fallback** — 8/10 dump stealth, value-only.

---

## 4. L1 implementation plan (Electrum demo)

Target: `pid_register <daemon-pid>` arms the deceive leg; a confirmed acquisition
triggers the nuke leg. Both legs compose: **deceive** guarantees the in-flight
dump is clean, **nuke** guarantees live RAM is clean afterward
([`l1-nuke-destroy.md` §4](l1-nuke-destroy.md)). No code is changed by this
document; this is the exact change list for the implementer.

### 4.1 Policy additions to `tw_policy.h` (pure predicates only)

Append a new section before the closing `#endif` (after the existing
`tw_policy_deny_redirect`, currently `tw_policy.h:535`). Six predicates from the
team's own spec ([`universal-architecture.md` §8](universal-architecture.md))
plus one nuke-trigger predicate specific to this plan:

```c
/* ------------------------------------------------------------------ */
/* §10 — universal coverage: which REGION a response may touch.        */
/* ------------------------------------------------------------------ */
enum tw_layer {
	TW_LAYER_VALUE = 0,   /* Layer 0 — named value / page identity (shipped) */
	TW_LAYER_PROCESS,     /* Layer 1 — every resident page of a PID/comm      */
	TW_LAYER_ALL_USER,    /* Layer 2 — every anonymous user page              */
};

struct tw_layer_in {
	enum tw_layer layer;
	bool pid_in_set;       /* Layer 1: page's PFN is in the registered set    */
	bool anon_user_page;   /* Layer 2: PageAnon(page) && !PageReserved(page)  */
};

/* Deceive: should the *copy* be rewritten at this layer?  Layer 0 is NOT
 * answered here — it keeps the shipped identity/content path. */
static inline bool tw_policy_layer_redact(const struct tw_layer_in *in)
{
	switch (in->layer) {
	case TW_LAYER_ALL_USER:
		return in->anon_user_page;
	case TW_LAYER_PROCESS:
		return in->pid_in_set;
	case TW_LAYER_VALUE:
	default:
		return false;
	}
}

/* Destroy scope (Layer 1 nuke, deferred one-pass only).  The 12-rule filter
 * from research/universal-destroy.md, with the R3 correction: do NOT reject a
 * VMA on vm_file alone — a COW'd private-file page is anon and holds the
 * secret.  The per-page tests (present_write, anon, mapcount_one) select it;
 * the still-shared page-cache page fails `anon`/`present_write`. */
struct tw_destroy_in {
	bool file_backed;      /* vma->vm_file != NULL   (NOT a rejection by itself) */
	bool shared;           /* VM_SHARED                                        */
	bool writable;         /* VM_WRITE                                          */
	bool present_write;    /* pte_present && pte_write                          */
	bool anon;             /* PageAnon(page)                                    */
	bool mapcount_one;     /* page_mapcount(page) == 1                          */
	bool thp;              /* PageTransCompound / PageTransHuge                 */
	bool zero_page;        /* vm_normal_page() returned NULL (zero/special)     */
};

static inline bool tw_policy_destroy_scope(const struct tw_destroy_in *in)
{
	return in->present_write &&
	       !in->shared &&
	       in->writable &&
	       in->anon &&
	       in->mapcount_one &&
	       !in->thp &&
	       !in->zero_page;
	/* NOTE: file_backed is deliberately absent from the conjunction — a
	 * COW'd private-file page is anonymous and must be IN scope (R3 fix). */
}

/* PID-recycle guard: the id alone is ambiguous across time; the process start
 * time disambiguates it (same fields tw_attrib_task() already records). */
static inline bool tw_policy_pid_match(s32 reg_tgid, u64 reg_start_boottime,
				       s32 cur_tgid, u64 cur_start_boottime)
{
	return reg_tgid == cur_tgid &&
	       reg_start_boottime == cur_start_boottime;
}

/* Nuke trigger: run the STOP→SCRUB→KILL pass exactly once, only when the
 * operator armed a PID and an acquisition is confirmed. */
struct tw_nuke_in {
	bool acquisition_confirmed;
	bool pid_armed;
	bool already_nuked;
};

static inline bool tw_policy_nuke(const struct tw_nuke_in *in)
{
	return in->acquisition_confirmed && in->pid_armed && !in->already_nuked;
}
```

`tw_main.c` stays the observation/response layer: it computes the kernel-only
booleans (`pid_in_set`, `present_write`, `PageAnon`, `page_mapcount`,
`vm_normal_page` non-NULL, `thp`, the PTE flags) and fills bytes with the
shipped `tw_fill_masked()` / `tw_fill_bytes()`; it makes **no** layer or scope
decision of its own.

### 4.2 `tw_main.c` changes

**1. `struct tw_pid_set` — the bounded PFN cache.** Sibling of `tw_scrub_reg`
(`tw_main.c:258`) and `tw_kreg` (`:271`):

```c
#define TW_PID_SET_MAX 262144   /* cap: 1 GiB of 4 KiB pages, configurable */

struct tw_pid_set {
	spinlock_t lock;
	u64       *pfns;            /* sorted u64[]; membership = bsearch O(log n) */
	size_t     count;
	size_t     cap;             /* TW_PID_SET_MAX */
	s32        tgid;
	char       comm[TW_COMM_LEN];
	u64        start_boottime_ns;
	struct pid *pid;            /* stable handle for kill_pid(); get/put_pid */
	bool       armed;
};
static struct tw_pid_set tw_pid_set;
```

PFNs — not `struct page *` — are the cache key because LiME hands the copy hook
a direct-map VA and the natural per-copy key is `page_to_pfn(virt_to_page(src))`
([`universal-deceive.md` §3.2](universal-deceive.md)).

**2. `pid_register` setter** (`module_param_cb`, `0200`), mirroring
`tw_value_ops`/`tw_scrub_register_set` (`tw_main.c:303`, `:508`). Runs in the
writer's (operator's) process context — the PID resolves in the operator's PID
namespace, matching how the same shell names the daemon:

```c
static int tw_pid_register_set(const char *val, const struct kernel_param *kp)
{
	/* parse decimal pid; "0" clears the set and put_pid()s the handle */
	/* find_get_task_by_vpid(pid) -> get_task_mm(task)                 */
	/* record task_tgid_nr(task), task->comm, task->start_boottime     */
	/* get_pid(task_pid(task))                                         */
	/* mmap_read_lock(mm); walk_page_range() collecting present-PTE    */
	/*   PFNs into a bounded sorted array; mmap_read_unlock(mm)        */
	/* mmput(mm); put_task_struct(task);                               */
	/* publish under tw_pid_set.lock                                    */
}
```

The sleepy reverse-map walk happens **here** (normal process context), never in
the copy hook — the hook is atomic (`current` is LiME's loader, and the rmap
`anon_vma` rwsem sleeps).

**3. Per-copy membership check in `tw_copy_return`'s `redact` branch**
(`tw_main.c:2514`). Compute the PFN once, feed the pure predicate, and fill when
true — alongside the shipped `tw_redact_copy`/`tw_redact_marker`/
`tw_redact_value` calls:

```c
if (redact) {
	unsigned long pfn = page_to_pfn(virt_to_page(args->src));
	struct tw_layer_in in = {
		.layer        = TW_LAYER_PROCESS,
		.pid_in_set   = tw_pid_set_contains(pfn),
		.anon_user_page = false,
	};

	/* ... existing tw_redact_copy/tw_redact_marker/tw_redact_value ... */

	if (tw_policy_layer_redact(&in))
		poisoned += tw_fill_masked(args->dst, args->dst, good,
					   tw_fill_seed_next());

	/* on d.confirmed (or first pid_in_set hit): tw_mark_deceptive + nuke */
}
```

This is the "deceive" leg: LiME hashes/compresses/writes the *fake* page, so the
container and `sha256` sidecar stay self-consistent by construction.

**4. Nuke workqueue (the "destroy" leg), triggered on acquisition.** New module
state and a work item:

```c
static struct workqueue_struct *tw_nuke_wq;      /* alloc_workqueue in tw_init */
struct tw_nuke_work { struct work_struct work; };
static struct tw_nuke_work tw_nuke_work;
static atomic_t tw_nuked;                        /* once-only guard */
```

In `tw_copy_return`, after the deceive fill and the `d.confirmed` /
`tw_mark_deceptive` block, fire once:

```c
{
	struct tw_nuke_in nin = {
		.acquisition_confirmed = d.confirmed,
		.pid_armed            = tw_pid_set.armed,
		.already_nuked        = atomic_read(&tw_nuked) != 0,
	};
	if (tw_policy_nuke(&nin) && atomic_cmpxchg(&tw_nuked, 0, 1) == 0)
		queue_work(tw_nuke_wq, &tw_nuke_work.work);
}
```

The nuke itself runs on the workqueue (process context; may sleep, `cond_resched`,
GUP) — **never inline in the kretprobe**:

```c
static void tw_nuke_run(struct work_struct *work)
{
	/* 1. Re-resolve under the recycle guard: pid_task(pid, PIDTYPE_PID);
	 *    abort unless tw_policy_pid_match(tgid, start_boottime, cur...). */

	/* 2. STOP: kill_pid(pid, SIGSTOP, 1); then verify every thread is
	 *    TASK_STOPPED / TASK_TRACED (iterate the thread group under RCU);
	 *    a thread in TASK_UNINTERRUPTIBLE is off-CPU — flag, do not block. */

	/* 3. SCRUB: get_task_mm -> mmap_read_lock -> walk_page_range with an
	 *    mm_walk_ops.pte_entry that, per PTE:
	 *      - vm_normal_page() non-NULL (R7)
	 *      - fill struct tw_destroy_in (file_backed = vma->vm_file != NULL,
	 *        shared = VM_SHARED, writable = VM_WRITE,
	 *        present_write = pte_present && pte_write, anon = PageAnon,
	 *        mapcount_one = page_mapcount==1, thp = compound, zero_page)
	 *      - if tw_policy_destroy_scope(&in): get_page(page) ->
	 *        kmap_local_page -> tw_fill_bytes(k, PAGE_SIZE,
	 *        tw_fill_seed_next()) -> kunmap_local -> put_page (R12)
	 *    mmap_read_unlock; mmput. */

	/* 4. KILL: kill_pid(pid, SIGKILL, 1) — no core dump. */
}
```

The order is correctness, not style: **stop before scrub** removes the data race
and the coverage gap; **scrub before kill** reaches the bytes at all, because a
`SIGKILL` frees pages with their contents intact
([`l1-nuke-destroy.md` §2.3](l1-nuke-destroy.md)).

**5. `tw_init` / `tw_exit` bookkeeping.**
- `tw_init`: `alloc_workqueue("tripwire-nuke", 0, 1)`; add `pid_register` /
  nuke lines to the capability manifest (`tw_main.c:3148-3188`).
- `tw_exit` (`tw_main.c:3191`): `flush_workqueue`/`destroy_workqueue` (or
  `cancel_work_sync`), free `tw_pid_set.pfns`, `put_pid(tw_pid_set.pid)`, clear
  `armed`. Mirror the existing `tw_scrub_reg`/`tw_kreg` teardown blocks
  (`:3235-3256`).

**6. `comm_register` convenience (Phase 2, defer).** Resolves every PID whose
`comm` matches at walk time, unions their PFN sets, re-resolves on re-walk. Not
needed for the single-daemon Electrum demo; listed so the "nuke the mm *set*"
floor ([`l1-nuke-destroy.md` §5.2 floor 1](l1-nuke-destroy.md)) has a landing
spot.

### 4.3 Build order and why

1. **Policy predicates** (4.1) → unit-test in `tests/test_policy.c` (no root).
2. **`pid_register` + PFN set + per-copy membership** (4.2 items 1–3) = the
   deceive leg, reusing the shipped hook unchanged.
3. **Nuke workqueue** (4.2 items 4–5) = the destroy leg, a genuinely new
   primitive (workqueue + `kill_pid` + whole-mm walk).
4. **`comm_register`** (4.2 item 6) — separate, later.

The deceive leg is a small, safe increment over shipped code; the nuke leg is a
different risk class (live process destruction) and lands after deceive is
proven.

---

## 5. Test matrix — control vs deployed (Electrum demo)

All rows are **future work**: no L1 run exists under `results/`. The control
side is the shipped runbook baseline
([`docs/ELECTRUM-RECOVERY-RUNBOOK.md`](../docs/ELECTRUM-RECOVERY-RUNBOOK.md)
§5.2); the deployed side is the L1 deceive+nuke path above. Grade method =
`strings`/YARA over the six secrets + PFN→dump-offset compare + a second
post-nuke dump.

| # | What is measured | Control expectation (module absent) | Deployed expectation (`pid_register <daemon>` armed) | Proves | Status |
|---|---|---|---|---|---|
| N1 | arm | — | `pid_register` returns 0; `dmesg` shows a populated PFN set + owner `tgid`/`comm`/`start_boottime`; `echo 0` clears it | registration works | `[future]` |
| N2 | control recovery | analyst recovers on-chain `zprv` via `password + keystore.xprv blob → sha256d → AES-256-CBC`, and direct-hits `lightning_xprv`/`zpub` | (baseline established) | the runbook's ground truth is reproducible | `[future]` |
| N3 | **deceive — dump clean** | dump contains all six secrets | **dump has 0 daemon pages**: six secrets absent; container full-size and parseable; `sha256` sidecar matches; every daemon PFN maps to zero-preserving filler | L1 deceive withholds the whole process from the dump | `[future]` |
| N4 | **nuke — live RAM clean** | second dump (or freed-frame scan) still finds the secret; process alive | after acquisition: process `SIGSTOP`ped → private-anon + COW'd private-file pages scrubbed → `SIGKILL`ed; second dump/freed-frame scan shows filler not secret; `pslist` shows the process dead | L1 nuke erases live RAM, not just the dump | `[future]` |
| N5 | negative control | an *unregistered* process holding the same secret | **survives** — scope is exactly the named PID, no over-broad coverage | scope precision | `[future]` |
| N6 | floor — fork child | — | a child `fork`ed before arming keeps its COW copy (survives; documented) | honest staleness, no false "complete" | `[future]` |
| N7 | floor — THP | — | a THP-backed anon page survives (v1 gap, largest in-scope floor) | honest THP gap | `[future]` |

**The decisive pair is N3 + N4:** N3 proves the in-flight dump is clean
(deceive), N4 proves live RAM is clean afterward (nuke). Together they are the
falsifiable form of the nuke-is-fine claim — and the reason neither leg alone
suffices ([`l1-nuke-destroy.md` §4](l1-nuke-destroy.md)).

---

## 6. Honest floors (state in the report, never violate)

The defensible sentence, now with the nuke leg included:

> On a host the operator has **armed in advance**, the module withholds a
> **named process's resident private pages** from an in-guest LiME/AVML dump
> (deceive) **and**, on a confirmed acquisition, **scrubs those pages in live
> RAM and kills the process** (nuke) — leaving a full-size, container-valid
> image with none of the process's bytes, and live RAM with filler where the
> secret was.

It does **not** claim:

- **undetectability** — the hollow dump *and the dead process* are visible;
  L1 is 4/10 on the dump, and the nuke makes the tell louder, not quieter;
- **out-of-guest immunity** — hypervisor snapshot / DMA / cold boot / kdump
  read live memory at every layer;
- **completeness of destroy** — fork children, THP (v1), shared/file-backed
  pages, non-resident pages, swap, and earlier dumps survive the nuke;
- **process liveness** — the nuke is `SIGSTOP → SCRUB → SIGKILL`; the app dies
  by design, and that is the point under this threat model;
- **staleness-free coverage** — the PFN set is a snapshot that drifts on
  COW/fork/munmap/migration/exit until the next re-walk.

---

## 7. Evidence-discipline ledger

| Claim / score | Label | Basis |
|---|---|---|
| Prior totals L0 32 / L1 49, with (e) 7 vs 2 | `[inherited]` | [`l0-vs-l1-evaluation.md` §3](l0-vs-l1-evaluation.md) |
| L1 destroy reclassified: STOP→SCRUB→KILL, R3 correction, deceive still required | `[inherited]` | [`l1-nuke-destroy.md`](l1-nuke-destroy.md) |
| Electrum six secrets + runbook recovery chain | `[inherited]` | [`electrum-l1-walkthrough.md` §1](electrum-l1-walkthrough.md), [`docs/ELECTRUM-RECOVERY-RUNBOOK.md`](../docs/ELECTRUM-RECOVERY-RUNBOOK.md) §5.2 |
| `pid_register`/`tw_pid_set`/`pid_destroy`/`tw_policy_layer_redact` absent from shipped source | `[direct]` (absence) | grep of `tw_main.c`/`tw_policy.h`: identifiers appear only under `docs/` and `research/` |
| Shipped deceive engine (copy hook + `tw_fill_masked`/`tw_fill_bytes` + `tw_fill_seed_next` `:220`) | `[direct]` | [`tw_main.c:2450-2582`](../tw_main.c), [`tw_fill.h:158-210`](../tw_fill.h) |
| L0 value scrub is shipped and measured "gone" | `[direct]` | [`results/2026-11-28-phase1-value/result.md`](../results/2026-11-28-phase1-value/result.md) |
| L0 stealth 8/10, L1 stealth 4/10 | `[inherited]` | [`stealth-detection.md` §5](stealth-detection.md) |
| L1 changed cells (d)=10, (e)=8, (g)=10 | `[future]` | the nuke is specified but unbuilt; no L1 run exists |
| Test matrix N1–N7 | `[future]` | no `results/` run backs any Layer-1 row |

No score in §2 is a new lab measurement; the rubric is analytic over the cited
sources. The only genuinely measured numbers cited are the existing
`results/` runs, attributed to their directories.

---

## 8. Sources

- Researcher deliverables: [`l1-nuke-destroy.md`](l1-nuke-destroy.md),
  [`electrum-l1-walkthrough.md`](electrum-l1-walkthrough.md),
  [`l0-vs-l1-evaluation.md`](l0-vs-l1-evaluation.md),
  [`universal-architecture.md`](universal-architecture.md),
  [`universal-destroy.md`](universal-destroy.md),
  [`universal-deceive.md`](universal-deceive.md),
  [`stealth-detection.md`](stealth-detection.md).
- Design/plan: [`docs/DESIGN-UNIVERSAL.md`](../docs/DESIGN-UNIVERSAL.md),
  [`docs/ELECTRUM-RECOVERY-RUNBOOK.md`](../docs/ELECTRUM-RECOVERY-RUNBOOK.md),
  [`docs/REAL-WORLD-TARGETING-PLAN.md`](../docs/REAL-WORLD-TARGETING-PLAN.md).
- Code: [`tw_main.c`](../tw_main.c) (`tw_fill_seed_next` `:220`, `tw_scrub_reg`
  `:258`, `tw_kreg` `:271`, `tw_value` `:292`, `tw_scrub_register_set` `:303`,
  `value_register` param `:508`, `tw_redact_copy` `:550`, `tw_redact_marker`
  `:625`, `tw_redact_value` `:688`, `tw_scrub_value` `:718`, `tw_copy_entry`
  `:2450`, `tw_copy_return` `:2466` redact branch `:2514-2543`, kretprobe
  `:2576`, capability manifest `:3148-3188`, `tw_exit` `:3191`);
  [`tw_policy.h`](../tw_policy.h); [`tw_fill.h`](../tw_fill.h);
  [`tw_attrib.c`](../tw_attrib.c) (PID-recycle guard `:126`).
