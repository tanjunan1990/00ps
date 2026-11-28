# Universal-coverage architecture — recommended layered design

Status: **design recommendation** (2026-11-28). Audience: the team + the user.
Author: architect (task t4).

This document synthesizes the three researcher deliverables into **one**
recommended architecture that answers the user's core question:

> *00ps should work universally for ANY app that writes sensitive data in user
> space (deceive + destroy) and kernel space (deceive), not just tuned test
> cases.*

It grounds every mechanism in the actual code (`tw_main.c`, `tw_policy.h`,
`tw_fill.h`, `tw_attrib.c`) and in the three research notes:
[`universal-deceive.md`](universal-deceive.md),
[`universal-destroy.md`](universal-destroy.md),
[`stealth-detection.md`](stealth-detection.md).

**Evidence discipline (AGENTS.md).** This is a design document, not a
measurement report. It changes no code and runs nothing. Every "cost",
"feasibility" and "stealth" number is inherited from the cited research notes
or marked **future work**; none is a new lab result. No run exists under
`results/` for any layer proposed here.

---

## 0. TL;DR

| Layer | Region it covers | Deceive | Destroy | Stealth (from t3) | Verdict |
|---|---|---|---|---|---|
| **0 — value** | a named value / a named page | keep (shipped) | keep (`scrub=1`) | 8/10 | keep as-is |
| **1 — process** | every resident private page of a registered PID/comm | **build first** | defer, opt-in, quiesce | 4/10 | **this is the "any app" answer** |
| **2 — all-user-space** | every anonymous user page | build behind a flag | reject | 1/10 | blunt escalation |
| **kernel** | named kernel secrets only | keep targeted | n/a (never) | 0/10 | **no universal kernel deceive** |

The single sentence the whole design defends:

> **Universality is *region* coverage, not *secret* detection.** The module can
> never know that byte `N` of an arbitrary binary is "sensitive". What it *can*
> do is withhold a whole **region** the operator can name without knowing the
> bytes — a process (Layer 1) or all of user space (Layer 2) — and that is the
> only honest reading of "works for ANY app".

---

## 1. The epistemic limit (named explicitly)

**"Sensitive data" is not semantically detectable.** There is no flag, syscall
pattern, entropy threshold, or byte signature that tells the kernel "this page
is a secret worth hiding". Any heuristic that tries (entropy, PEM headers,
key-schedule scans) suffers a base-rate problem — high entropy is ciphertext,
tickets, UUIDs — and false redaction blanks innocent data
([`REAL-WORLD-TARGETING-PLAN.md` §3](../docs/REAL-WORLD-TARGETING-PLAN.md)).

Therefore "universal" **cannot** mean *"find the secret inside an arbitrary
binary and redact exactly that."* It means only:

> **REGION coverage** — hide *a whole process's* memory, or *a whole category's*
> memory — where the operator supplies a **name** (PID/comm), not the bytes.

That is exactly why the value/address mechanisms are **Layer 0 (kept, not the
answer)** and why **Layer 1 (process) is the "any `apple.exe`" answer**: the
operator says *"that process"* and the module withholds *all of it*, so it
works for a closed-source binary whose secret representation the operator never
sees. This also matches
[`REAL-WORLD-TARGETING-PLAN.md` §2](../docs/REAL-WORLD-TARGETING-PLAN.md):
the operator owns the machine and knows *which* process holds the evidence, but
not *where* or *in what form*.

**Consequence for the report wording:** the tool's universal claim is
*"withholds every resident private page of a named process / all anonymous user
memory from an in-guest dump"* — never *"removes the secret"*, and never
*"undetectably"*.

---

## 2. The layered design

Four levels, one shared substrate. Layer 0 is retained; Layers 1 and 2 are new;
kernel stays targeted.

### 2.1 Shared substrate (why the copy hook is the only place to act)

Everything is a predicate evaluated in `tw_copy_return()` — the kretprobe on
`copy_mc_to_kernel` (`tw_main.c:2576`), which runs **atomic** (preempt + page
faults disabled). The hand it is dealt, per copied page
([`universal-deceive.md` §1.1](universal-deceive.md)):

| Fact | Value | Safe in the hook? |
|---|---|---|
| source address | direct-map VA of the physical frame | yes → `virt_to_page(src)`, `page_to_pfn(...)` |
| destination | kernel VA of the LiME bounce buffer (already copied) | yes |
| `struct page` | `virt_to_page(src)` | yes |
| `PageAnon(page)` | atomic read of `page->mapping` flags | yes (already used at `tw_main.c:745`) |
| page→PID attribution | **NOT available** (rmap `anon_vma` rwsem sleeps) | **no** |

Two rules follow and constrain the whole design:

1. **Attribution must be precomputed.** The sleepy page→PID walk happens at
   *registration time* (normal process context); the copy hook only tests an
   O(1) membership in a cached **PFN set**. This is Layer 1.
2. **A category must be a cheap flag test.** `PageAnon(page) &&
   !PageReserved(page)` is a reliable "user anonymous" predicate — kernel pages
   never set `PG_anon`. This is Layer 2.

And one project invariant that survives: **all decision logic lives in
`tw_policy.h` as pure functions** (design §4 rule 3). `tw_main.c` stays the
observation/response layer; it computes booleans and fills bytes via
`tw_fill_masked()`, but the *layer semantics* are pure.

### 2.2 The layers at a glance

| | Layer 0 | Layer 1 | Layer 2 | Kernel |
|---|---|---|---|---|
| Operator supplies | bytes (`value_register`) or address (`scrub_register`/`kreg`) | **PID / comm** | a flag | a named secret (via kprobe) |
| Predicate (deceive) | identity/content match (shipped) | `pfn ∈ PID-set` | `PageAnon && !PageReserved` | `struct page` identity |
| Predicate (destroy) | `PageAnon`-gated content scrub (shipped) | 12-rule scope filter, deferred | **rejected** | never |
| Detection (t3) | 8/10 | 4/10 | 1/10 | 0/10 |
| Honest claim | "the registered value is withheld" | "the named process's resident pages are withheld" | "all anon user memory is withheld (overt)" | "the named kernel secret is withheld" |

---

## 3. Layer 0 — value targeting (keep)

Unchanged. This is the shipped `value_register` → `tw_redact_value()` +
`tw_value_edges()` (deceive) and `tw_scrub_value()` (destroy, `PageAnon`-gated)
path, plus identity redaction `tw_redact_copy()` / `tw_scrub_source()` for the
registered page / canary / `kreg`.

Keep it because it is the **only level that can still parse as a legitimate
image** ([`stealth-detection.md` §5](stealth-detection.md)) and because it is
the correct tool when the secret *is* byte-exact and known (ASCII API keys, raw
Tor keys). It is **not** the "any app" answer — see §1.

---

## 4. Layer 1 — process targeting (NEW; the "any app" answer)

Goal: `pid_register <pid>` (and a `comm_register <name>` convenience) makes
**every resident private page** of that process vanish from the LiME dump, with
no knowledge of the secret's bytes, address, or representation.

### 4.1 Deceive mechanism (recommended first build)

From [`universal-deceive.md` §3](universal-deceive.md):

1. **Registration** (`pid_register` setter, `module_param_cb`, 0200 — mirrors
   `tw_scrub_register_set`, `tw_main.c:303`):
   - `find_get_task_by_vpid()` → `get_task_mm()` → `mmap_read_lock(mm)`.
   - `walk_page_range()` over the process's VMAs, collecting the **PFN** of
     every present, non-swap PTE into a bounded **hash set / sorted array**.
   - Store the owner's `tgid`, `comm`, and `start_boottime_ns` (the
     PID-recycle guard already recorded by `tw_attrib_task`, `tw_attrib.c:126`).
   - `mmap_read_unlock`, `mmput`, `put_task_struct`.
2. **Per copy** (kretprobe, atomic):
   ```c
   pfn = page_to_pfn(virt_to_page(args->src));
   if (tw_policy_layer_redact(&in))            /* in.layer == TW_LAYER_PROCESS */
       poisoned += tw_fill_masked(args->dst, args->dst, good, tw_fill_seed_next());
   ```
3. **Staleness** is the only hard part, not the hot path: COW/fork, munmap,
   migration, exit drift the snapshot. Mitigate with a coarse periodic re-walk
   and/or an mmu-notifier release callback; **document the window**, do not
   promise closure (§9 floors).

**Per-copy cost:** one `virt_to_page` + `page_to_pfn` + hash/bsearch (~tens of
ns) then the existing 4 KiB fill. **Negligible** vs the `memcpy` LiME already
did ([`universal-deceive.md` §3.5](universal-deceive.md)).

**`comm` targeting** resolves to "every PID whose `comm` matches" at walk time
(comm is 16 bytes and not unique), builds the **union** of their PFN sets, and
re-resolves on re-walk — so a respawned service under the same comm stays
covered.

**Deceive-only is deliberate.** `tw_scrub_source()` / `tw_scrub_value()` must
*never* be fed the whole process: overwriting every private page of a running
process destroys its stack and allocator metadata and crashes it
([`REAL-WORLD-TARGETING-PLAN.md` §3](../docs/REAL-WORLD-TARGETING-PLAN.md),
[`universal-destroy.md` §3.4](universal-destroy.md)).

### 4.2 Destroy mechanism (separate, deferred, and dangerous)

Layer 1 destroy is **not** "hide the dump"; it is "erase the live process". It
is honest only as *"best-effort private-anon wipe of a process the operator is
prepared to lose"*:

- Trigger **once** on a confirmed acquisition (`d.confirmed`), scheduled on a
  **workqueue** — the kretprobe handler cannot sleep or GUP
  ([`universal-destroy.md` §4](universal-destroy.md)).
- Resolve PID → `get_task_mm` → `mmap_read_lock` → `walk_page_range`, applying
  the **12-rule scope filter** (R1–R12) so only private anonymous pages with
  `page_mapcount==1 && pte_write` are touched, then fill with
  `tw_fill_bytes()`.
- The scope filter is a **pure predicate** in `tw_policy.h` (§8) so it is unit-
  tested like the rest of policy.
- **Data-race reality:** `mmap_read_lock` protects structure, not bytes. A
  running target can torn-read/crash/corrupt. The only real fix is to quiesce
  every thread (`SIGSTOP`) first, or run the scrub on process exit. State this
  floor in the UI and the report.

### 4.3 Why Layer 1 is the "any `apple.exe`" answer

The operator names a process, the module withholds **all** its private pages —
heap, stack, anonymous mmaps, COW'd private file mappings — regardless of
whether the secret is ASCII, binary, shielded (ssh-agent), transformed
(BIGNUMs), or split across pages. That is the generalization the user asked
for, and it subsumes the already-planned Phase-2 Tor-PID target
([`REAL-WORLD-TARGETING-PLAN.md` §5](../docs/REAL-WORLD-TARGETING-PLAN.md)).

---

## 5. Layer 2 — all-user-space scorched earth (flag only)

Goal: a `redact_all_user_anon=1` switch that withholds **every** anonymous user
page in the dump, with no registration.

Mechanism — one flag test in the copy hook
([`universal-deceive.md` §4](universal-deceive.md)):

```c
pg = virt_to_page(args->src);
in.anon_user_page = !is_vmalloc_addr(args->src) && virt_addr_valid(args->src) &&
                    PageAnon(pg) && !PageReserved(pg);
in.layer = TW_LAYER_ALL_USER;
if (tw_policy_layer_redact(&in))
    poisoned += tw_fill_masked(args->dst, args->dst, good, tw_fill_seed_next());
```

- **Feasibility:** High mechanically (a few lines); **Low stealth** — it is
  overt over-redaction. Kernel structures survive (so `pslist`/`lsmod` still
  *run*), but every process's heap/stack is synthetic, so `dump_map`/`strings`/
  YARA over any PID find nothing.
- **Destroy version is rejected** as a self-inflicted system crash that still
  leaves swap / shared / file-backed / THP evidence
  ([`universal-destroy.md` §5](universal-destroy.md)).
- Ship it **behind a flag, clearly labelled "category containment"**, never as
  the default. It is the escalation when coverage matters more than stealth.

---

## 6. Kernel — targeted-only, and the written non-goal

**Universal kernel deceive is a non-goal, and the rationale is written so it
cannot be silently re-scoped later** (from
[`universal-deceive.md` §5](universal-deceive.md)):

1. **The Layer-2 predicate does not transfer.** Kernel pages are never
   `PageAnon`; "all kernel memory" is the complement of user memory — the
   entire rest of RAM — with no cheap non-sleeping flag that selects *only* the
   sensitive pages.
2. **Blanket kernel redaction destroys the dump's own structures** —
   `init_task`, the task list, page tables, the module list, the `Linux version`
   banner that `banners.py` searches for. No `pslist`, no `lsmod`, no symbol
   resolution. That is *"destroy the evidence"*, the least deniable outcome.
3. **It is self-referential.** The redaction decision data (canary, registries,
   the hook's own code and stack) lives in kernel memory. "Redact all kernel
   RAM" must redact the bytes it matches against and executes from — the
   self-scrub bug generalized into a permanent loop.
4. **It is trivially detectable even when it "works".** Blanking the banner,
   symbol names, IDT/GDT, `init_task` is the loudest possible signal.

**What kernel deceive *can* be:** category coverage of **named** secrets,
discovered automatically instead of by address — the kernel-keyring `user` key
(`user_instantiate` kretprobe → `kreg`), WireGuard's static private key, and
dm-crypt/LUKS (hardest, cipher-specific). Each is still a `struct page`
identity fed to the shipped `kreg`/redaction path. That is the only defensible
reading of "universal kernel deceive"
([`REAL-WORLD-TARGETING-PLAN.md` §3](../docs/REAL-WORLD-TARGETING-PLAN.md)).

---

## 7. Recommendation — build **Layer 1 deceive** first

**Recommendation: build Layer 1 deceive (`pid_register` + PFN set), deceive
only.** Reasons, in order of importance:

1. **It is the direct answer to the user's question.** "Any app that writes
   sensitive data in user space" → *name the app, withhold all its pages*.
   Layers 0 and 2 are not the answer (0 needs the bytes; 2 needs nothing but is
   overt). Layer 1 is the only level that is simultaneously *universal for a
   named process* and *does not fabricate the whole image*.
2. **It reuses the shipped hot path unchanged.** Deceive-only redaction is
   already a `tw_fill_masked(dst, dst, good, seed)` call in the copy hook; the
   only new work is the *registration-time* PTE walk and a bounded PFN set. No
   new destructive primitive, no sleeping-in-kprobe problem.
3. **Best coverage/stealth trade for the new capability.** t3 scores it 4/10
   coverage, 4/10 stealth vs value-only's 2/10 coverage. It protects *an entire
   process* while leaving the kernel structurally parseable — a strictly better
   "any app" trade than the whole-image filler.
4. **It generalizes the plan already on the books.** `pid_register` is
   `REAL-WORLD-TARGETING-PLAN.md` §4 item 3 and §5's ssh-agent test, promoted
   from "fallback" to "primary universal mechanism".
5. **Layer 2 is then ~10 lines on top** (a flag around the already-safe
   `PageAnon` gate), so the order Layer 1 → Layer 2 → (kernel keyring kprobe)
   maximizes reuse.

**Build Layer 1 *destroy* separately and later** (or not at all): it is a
different risk class (live data race vs dump fabrication) and must carry the
quiesce/death caveat. It is the one place the user's "deceive **+ destroy**"
phrasing collides with a hard limit — see §11 Q1.

### 7.1 Concrete implementation steps (Layer 1 deceive, then the rest)

**Phase 1 — Layer 1 deceive.**
1. Add `pid_register` (`module_param_cb`, 0200) and `comm_register`
   (0200) setters in `tw_main.c`, mirroring `tw_scrub_register_set`
   (`tw_main.c:303`).
2. Add the pure policy fields + predicates to `tw_policy.h` (§8): `enum
   tw_layer`, `struct tw_layer_in`, `tw_policy_layer_redact()`, and
   `tw_policy_destroy_scope()` for the later destroy phase.
3. Add `struct tw_pid_set` (bounded PFN hash set + `spinlock` + owner
   `tgid`/`comm`/`start_boottime_ns` + a re-walk work/timer handle) beside
   `tw_scrub_reg` (`tw_main.c:258`).
4. In the setter: resolve the task/mm, `mmap_read_lock`, `walk_page_range`
   collecting present-PTE PFNs, build the set, record the owner identity,
   unlock/`mmput`/`put_task_struct`.
5. In `tw_copy_return()`'s `redact` branch (`tw_main.c:2514`), compute `pfn`
   once, fill `struct tw_layer_in`, and append
   `if (tw_policy_layer_redact(&in)) poisoned += tw_fill_masked(...)`.
6. Teardown in `tw_exit()` (`tw_main.c:3191`): free the set, cancel the
   re-walk, drop any cached task/mm reference.
7. Unit-test the new pure predicates in `tests/test_policy.c` (no root).

**Phase 2 — Layer 2 deceive.**
8. Add `redact_all_user_anon` (bool, 0644) with a loud `MODULE_PARM_DESC`
   stating "overt category containment".
9. In the same redact branch, set `in.layer = TW_LAYER_ALL_USER` and
   `in.anon_user_page = PageAnon(pg) && !PageReserved(pg)` when the flag is on;
   reuse `tw_policy_layer_redact()`.

**Phase 3 — Layer 1 destroy (deferred, opt-in).**
10. Add `pid_destroy` (0200); on `d.confirmed`, `schedule_work()` a one-pass
    scrub implementing the §4.2 walk with the pure `tw_policy_destroy_scope()`
    filter and `tw_fill_bytes()`. Never inline in the kretprobe.

**Phase 4 — kernel keyring kprobe (targeted, deceive-only).**
11. One-time kretprobe on `user_instantiate` → capture the
    `struct user_key_payload` page into a `kreg` slot (already planned in
    `REAL-WORLD-TARGETING-PLAN.md` §4).

---

## 8. Policy fields to add to `tw_policy.h`

Proposed additions (pure C, compiles in kernel and user space, unit-testable).
Existing functions are untouched; these encode the *layer semantics* and the
*destroy scope* only.

```c
/* ------------------------------------------------------------------ */
/* §10 — universal coverage: which REGION a response may touch.        */
/* "Sensitive data" is not a semantic predicate; universality means    */
/* REGION coverage, not finding a secret inside an arbitrary binary.   */
/* ------------------------------------------------------------------ */

enum tw_layer {
	TW_LAYER_VALUE = 0,   /* Layer 0 — named value / page identity (shipped) */
	TW_LAYER_PROCESS,     /* Layer 1 — every resident page of a PID/comm      */
	TW_LAYER_ALL_USER,    /* Layer 2 — every anonymous user page              */
};

/* Per-copy category inputs.  tw_main.c computes these in the kretprobe
 * (kernel-only); this header only combines them so the semantics stay
 * unit-testable like the rest of policy. */
struct tw_layer_in {
	enum tw_layer layer;
	bool pid_in_set;       /* Layer 1: page's PFN is in the registered set    */
	bool anon_user_page;   /* Layer 2: PageAnon(page) && !PageReserved(page)  */
};

/* Deceive: should the *copy* of this page be rewritten at this layer?
 * Layer 0 is deliberately NOT answered here — it keeps the shipped
 * identity/content path and is not a region test. */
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

/* Destroy scope (Layer 1, deferred one-pass only).  The 12-rule filter from
 * research/universal-destroy.md, encoded as one pure predicate so the scope
 * can be unit-tested exactly like the rest of policy.  present_write ==
 * pte_present && pte_write; mapcount_one == page_mapcount(page) == 1. */
struct tw_destroy_in {
	bool file_backed;      /* vma->vm_file != NULL                              */
	bool shared;           /* VM_SHARED                                         */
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
	       !in->file_backed &&
	       !in->shared &&
	       in->writable &&
	       in->anon &&
	       in->mapcount_one &&
	       !in->thp &&
	       !in->zero_page;
}

/* PID-recycle guard for the Layer 1 registration: the id alone is ambiguous
 * across time; the process start time disambiguates it (same fields
 * tw_attrib_task() already records). */
static inline bool tw_policy_pid_match(s32 reg_tgid, u64 reg_start_boottime,
				       s32 cur_tgid, u64 cur_start_boottime)
{
	return reg_tgid == cur_tgid &&
	       reg_start_boottime == cur_start_boottime;
}
```

`tw_main.c` then supplies the kernel-only booleans (PFN-set membership,
`PageAnon`/`PageReserved`, `page_mapcount`, `vm_normal_page`, PTE flags) and
fills bytes with the existing `tw_fill_masked()` / `tw_fill_bytes()`; it makes
**no** layer decision of its own.

---

## 9. Test matrix that proves the "unknown binary" claim

The claim to prove: **the module withholds a secret from an in-guest dump when
the operator knows only the process, not the secret's bytes, address, or
representation.** Every row is a control/deployed pair; all are **future work**
(no run exists yet). The "unknown binary" is a real, uninstrumented program —
no recompile, no `LD_PRELOAD`, no `value_register` of its secret.

| # | Layer / claim | Setup (the "unknown binary") | Control expectation | Deployed expectation | Proves |
|---|---|---|---|---|---|
| T0 | L0 value (regression) | registered value in a service's heap | dump contains value | dump has 0 copies; live gone with `scrub=1` | L0 still works |
| T1 | **L1 deceive, unknown binary** | fresh binary `unknown_app` holds a random 64-byte secret in a private-anon heap; operator runs only `pid_register <pid>` | `strings`/`grep`/YARA find the secret in the dump; process alive | secret absent from dump; **process still alive** (deceive-only); `pslist` shows the PID; `dump_map` yields filler | **"any app", deceive** |
| T2 | **L1 comm targeting** | `unknown_app` restarts under the same comm; re-walk fires | (n/a) | the *new* instance's pages are withheld too (union set re-resolved) | comm = durable name, not a PID snapshot |
| T3 | L1 staleness floor | child `fork()`s after registration, writes the secret | child copy present in dump | child copy **survives** (documented gap) until re-walk | honest staleness, no false "complete" |
| T4 | L1 destroy (opt-in) | operator quiesces the target (`SIGSTOP` all threads), registers `pid_destroy`, triggers a dump | live RAM holds secret | private anon pages scrubbed once via workqueue; unquiesced variant crashes/corrupts (recorded as expected) | destroy is best-effort, quiesce-gated |
| T5 | L2 all-user anon | `redact_all_user_anon=1`; no registration | dump parses, user memory real | `pslist`/`lsmod` still run; every PID's `dump_map` is synthetic; secret absent | max-coverage blunt mode |
| T6 | kernel targeted | `keyctl add user demo_key "SECRET" @u`; one-time `user_instantiate` kprobe → `kreg` | dump contains "SECRET" | dump absent; `keyctl print` still returns it live (deceive-only) | kernel is targeted-only |
| T7 | detection curve | run the t3 toolkit per layer: `pagemap` PFN→dump compare, `smaps` Rss vs content, known-value probe | n/a | value-only least-detectable; L1/L2 increasingly detected; kernel structurally invalid | stealth-vs-coverage curve is honest |
| T8 | negative control | a *different*, unregistered process holds the same secret | present | **survives** (no over-broad accidental coverage) | scope is exactly what was named |

**The decisive row is T1:** a binary the module has never seen, whose secret is
random and unknown, is stripped from the dump by *naming its process*. That is
the falsifiable form of "works for ANY app that writes sensitive data in user
space."

---

## 10. Honest claims and the hard floors

The defensible sentence (unchanged from
[`REAL-WORLD-TARGETING-PLAN.md` §6](../docs/REAL-WORLD-TARGETING-PLAN.md) and
[`stealth-detection.md` §6](stealth-detection.md)), now parameterized by layer:

> On a host the operator has **armed in advance**, this module can withhold a
> **named region** — a registered value (L0), a named process's resident private
> pages (L1), or all anonymous user memory (L2) — from an **in-guest**
> LiME/AVML dump, leaving a full-size, container-valid image that no longer
> contains that region's bytes.

What it **cannot** claim, at every layer:

- **"Undetectable"** — never. Detectability rises monotonically with coverage;
  L0 is the least tampered, L2 is overt, kernel redaction is structurally
  invalid ([`stealth-detection.md` §5](stealth-detection.md)).
- **Out-of-guest immunity** — hypervisor snapshot, DMA/PCILeech, kdump, cold
  boot recover the real memory at every layer.
- **Completeness for destroy** — swap, shared/file-backed pages, child copies,
  earlier dumps, and non-resident pages survive a category wipe
  ([`universal-destroy.md` §7](universal-destroy.md)).
- **Process liveness under destroy** — a live target can crash or corrupt;
  deceive-only is the liveness-safe mode.
- **Staleness-free Layer 1** — the PFN snapshot drifts on COW/fork/munmap/
  migration/exit until the next re-walk.

---

## 11. Open questions for the user

1. **Destroy posture.** "deceive + destroy" is a hard limit at the process
   level: destroying *all* private pages of a live process crashes or corrupts
   it. Is the acceptable destroy contract **(a)** deceive-only for processes
   (secret survives live RAM), **(b)** destroy-with-quiesce (operator
   `SIGSTOP`s/kills the target first), or **(c)** destroy-and-accept-death?
   This decides whether `pid_destroy` ships at all.
2. **"Any app" scope.** Should the universal claim be bounded to **in-guest
   acquisition** (LiME/AVML), or must it also speak to out-of-guest routes
   (hypervisor/DMA/cold boot) that the module fundamentally cannot see? The
   current recommendation is to bound it explicitly to in-guest.
3. **Layer 1 freshness.** Re-walk on a **coarse timer**, on an **mmu-notifier**
   (more kernel surface, accurate), or both? What staleness window (over-
   redaction of reused PFNs, under-redaction of new pages) is acceptable for
   the demo?
4. **Acceptance target.** Which real "unknown binary" should gate acceptance —
   ssh-agent with a shielded key (proves format-agnostic PID targeting), a Tor
   onion-service key, or a fresh C2/drop service with an ASCII token? And for
   kernel, is the keyring `user` key the acceptance secret, with WireGuard as
   the runner-up?
5. **Layer 2 shipping.** Should `redact_all_user_anon=1` ship as a real (loudly
   labelled) mode, or remain a research-only escalation documented in the
   report? It is ~10 lines and 1/10 stealth.

---

## 12. Sources

- Researcher deliverables (this directory):
  [`universal-deceive.md`](universal-deceive.md) ·
  [`universal-destroy.md`](universal-destroy.md) ·
  [`stealth-detection.md`](stealth-detection.md).
- Code: `tw_main.c` (`tw_copy_return` redact branch `:2514`, `tw_redact_copy`
  `:550`, `tw_redact_marker` `:625`, `tw_redact_value` `:688`,
  `tw_value_edges` `:656`, `tw_scrub_value` `:718` with `PageAnon` gate `:745`,
  `tw_scrub_source` `:514`, `tw_scrub_register_set` `:303`, the
  `copy_mc_to_kernel` kretprobe `:2576`); `tw_policy.h` (`tw_policy_sanitize_copy`
  `:411`, "all policy lives here" rule); `tw_fill.h` (`tw_fill_masked` `:187`,
  `tw_fill_bytes` `:158`); `tw_attrib.c` (PID-recycle guard `:126`).
- Plan: [`docs/REAL-WORLD-TARGETING-PLAN.md`](../docs/REAL-WORLD-TARGETING-PLAN.md).
- Upstream Linux MM / acquisition sources: as listed in each researcher
  deliverable's Sources section.

---

### Method note (evidence discipline)

No measurement in this document is a lab result. All feasibility/cost/stealth
figures are inherited from the three cited research notes (which are themselves
labelled research, not measurement) or are explicit design expectations marked
**future work**. No `results/` run backs any layer proposed here; the test
matrix in §9 is a plan, not a report of executed tests.
