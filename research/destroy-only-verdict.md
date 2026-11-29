# Destroy-only verdict — "drop deceive, keep destroy" — the user's question, answered

**Status:** synthesis (read-only; no code changed, no host touched). **Date:** 2026-11-29.
**Author:** architect-verdict (task t4). Inputs: the three sibling reviews
([`destroy-only-race.md`](destroy-only-race.md),
[`destroy-only-system.md`](destroy-only-system.md),
[`destroy-only-detection.md`](destroy-only-detection.md)) plus
[`l1-nuke-destroy.md`](l1-nuke-destroy.md),
[`l1-nuke-architecture.md`](l1-nuke-architecture.md),
[`stealth-detection.md`](stealth-detection.md),
[`docs/DESIGN-L1-NUKE.md`](../docs/DESIGN-L1-NUKE.md). Every pivotal line
citation in the reviews was re-checked against the tree at HEAD for this
document (`tw_main.c:2949`, `:2987-2996`, `:632-633`, `:674`, `:944`, `:3776`;
`tw_policy.h:593-599`; `tw_canary.c:32-47` — all present).

**Evidence discipline:** nothing in this document is a new measurement. Labels:
`[direct]` = line-checked against the tree in this task; `[inherited]` = taken
from a sibling review/doc that did the grounding; `[reasoned]` = analytic
estimate or rubric judgment, not a run; `[future]` = needs a host run under
`results/` per [AGENTS.md](../AGENTS.md).

---

## 0. TL;DR — the answer in one table

> **"We drop deceive, we just destroy the target's private pages (e.g.
> Electrum) — my system can still run AND the analyst cannot get Electrum's
> data — possible?"**

| Half of the question | Verdict | Conditions |
|---|---|---|
| **"my system can still run"** | **YES — conditionally.** With the private-only filter evaluated on a non-mutating probe, an awaited STOP, a bounded PTE walk, a non-critical target, and a survivable target death, the scrub touches only pages the dying target exclusively owns, and the kernel/system keep running. | C1–C5 of [`destroy-only-system.md`](destroy-only-system.md) §5.1. Two of the five are **not yet true of the tree**: the probe is faulting GUP (`tw_main.c:632-633` → OOM vector) and the STOP is unawaited (`:944`); the **critical-PID guard does not exist at all** (arming PID 1 = scrub corrupts a still-running init → `do_exit` panic). Residual risk even after the fixes: fork-window sibling scribble, and the one irreparable outcome — a wrong filter scrubs a page-cache/shmem page and writeback persists filler to disk. |
| **"the analyst cannot get Electrum's data"** | **MOSTLY — but NOT deterministically, and in the shipped visible build it is *deterministically false*.** The first dump leaks ≈ **74 %** of the target's in-scope pages in expectation (47–100 %), and P(at least one of the six secret pages leaks) ≈ **99.9 %** `[reasoned]`. A region-limited dump that skips the dmesg-disclosed canary disables the trigger and leaks **100 %** with the process left alive `[direct + reasoned]`. | The leak is dominated by **trigger timing** (the content-gated trigger fires ≈ 73 % of the way through the dump), not by the scrub race. The race adds only ≈ 1–7 %. Dump #2 is not clean either: THP/sibling/page-cache survivors (the wallet's keystore ciphertext in page cache), write-after-scrub residues, one-nuke-per-load. |
| **The compound "AND"** | **No — not possible as asked.** The system-side half is achievable; the containment half is the one that fails. Dropping deceive is removing the *only* mechanism that acts synchronously, per copy, at the one instant in the acquisition where the dump's bytes can still be changed. | Deceive is what makes the dump clean with probability **1** instead of probability *f*. Under nuke-is-fine its role is **containment, not stealth** ([`destroy-only-detection.md`](destroy-only-detection.md) §5). |

**Recommendation (decisive):** ship **destroy-primary with deceive retained as
the small synchronous backstop** — i.e. the C design (deceive + nuke). Do not
ship destroy-only. See §5.

---

## 1. Why the two halves are different kinds of claim

The question is a conjunction of a **stability** claim and a **containment**
claim, and the reviews show they have different truth values:

- **Stability is a design property.** Whether the scrub can touch anything but
  the target's own pages is decided by the filter and the probe, and can be
  made true by construction (C1–C5). It is hard, but it is a property of *our*
  code alone `[inherited]`.
- **Containment is a race against the analyst's tool.** Whether the secret is
  in the dump is decided by where the analyst's LiME sweep has gotten when our
  deferred workqueue scrub runs. That ordering is a **placement lottery** — it
  depends on the canary PFN, the target's PFN set, VMA order, and scheduling,
  none of which the design controls `[inherited, destroy-only-race.md §6]`.

Destroy-only can therefore honestly promise the first half and cannot honestly
promise the second. Everything below unpacks both.

---

## 2. Half 1 — does the system keep running? YES, iff C1–C5 hold

### 2.1 What is already right

With the private-only filter applied correctly, the scrub's blast radius outside
the target is **zero** `[inherited]`. Every admitted page satisfies
`VM_SHARED`-skip (`tw_main.c:674`) `[direct]`, `PageAnon`,
`folio_mapcount()==1`, `!PageCompound`, zero-page excluded
(`tw_policy.h:593-599`) `[direct]` — the `mapcount==1` test is the exclusivity
invariant: it is true only when exactly one PTE in the whole system maps the
frame, so no other process, no page cache, no kernel structure, and no disk
content can observe the fill. Heap, stack, anon mmaps and COW'd private-file
pages are in scope; libc/`.so`, shared/shmem, page-cache/file-backed, THP,
fork-shared and kernel pages are each excluded by a named guard
([`destroy-only-system.md`](destroy-only-system.md) §2).

### 2.2 The five conditions, and the tree's status against them

| # | Condition | Tree status | Consequence if skipped |
|---|---|---|---|
| C1 | Correct per-page filter, evaluated on a **non-mutating** probe | filter shape right; probe is `get_user_pages_remote(FOLL_WRITE\|FOLL_FORCE)` (`tw_main.c:632-633`) `[direct]` — faults in and COWs *before* the filter runs | COW/swap-in storm during the nuke |
| C2 | PTE walk + page budget (no faulting, bounded) | **not applied** (Rank-1 fix in `l1-root-cause.md`) | **OOM killer fires and picks a healthy service**, not the stopped target; unbounded `flush_workqueue` (`:3776`) hangs `rmmod` |
| C3 | Awaited STOP (every thread `TASK_STOPPED`) before the first fill | `kill_pid(SIGSTOP)` sent, never awaited (`:944`) `[direct]` | fork race: `mapcount==1` check vs concurrent `fork()` scribbles a **surviving sibling**; write-after-scrub residues |
| C4 | Non-critical target — critical-PID guard | **absent**; `tw_pid_register_set` accepts any PID with an mm | arming PID 1: signals absorbed by `complete_signal`, **scrub is not** — init faults on filler, `do_exit` panics "Attempted to kill init!"; pidns-init/sshd/udev = cascading system down |
| C5 | Survivable target death | operator's choice | stopped-but-unkilled group holds locks/fds hostage; dependent services wedge |

`[inherited: destroy-only-system.md §5.1]`

### 2.3 The two residuals that never go away

1. **Wrong filter = permanent corruption.** Every in-scope page is anon, so the
   fill normally can never reach disk. Break one guard (e.g. drop `PageAnon`)
   and a scrubbed page-cache/shmem page is written back — **reboot-surviving,
   system-wide on-disk corruption**, the only outcome strictly worse than the
   acquisition it defends against. The three guards are each load-bearing;
   none is redundant `[inherited]`.
2. **Fork window.** Even with C3, a fork already past the signal boundary can
   complete between the mapcount check and the fill; a surviving child resumes
   on filler. Application-level corruption unless the sibling is a service
   `[inherited]`.

**Net:** *"my system can still run"* = **YES** — achievable, conditional, and
the conditions are specific, mostly-written-up fixes (C1–C3 are the Rank-1
`walk_page_range` change from `research/l1-root-cause.md`; C4 is a small new
guard at `tw_pid_register_set`). It is **not** true of the tree as it stands
today, because C1–C4 are unmet `[direct]`.

---

## 3. Half 2 — can the analyst get the data? Mostly, and in one route, always

### 3.1 The trigger-timing problem (the dominant leak)

The nuke is content-gated: it fires only when the copy hook scans the 32-byte
canary (`d.confirmed`, trigger at `tw_main.c:2987-2996`) `[direct]`. The canary
is a `GFP_KERNEL` allocation, which on the 8.6 GB lab host lands in ZONE_NORMAL
(≥ 4 GB), i.e. at expected dump quantile **≈ 0.73** (range 0.47–1.0)
`[reasoned]`. LiME copies frames in physical order, so **in expectation ≈ 73 %
of the dump — including ≈ 73 % of the target's pages — is already written
before the destroy even starts** (≈ 38–61 s of the 50–90 s dump). A source
scrub cannot un-write a copy LiME already hashed and persisted
([`l1-nuke-destroy.md`](l1-nuke-destroy.md) §4.1). And in the default visible
build the module **prints the canary address to dmesg**
(`tw_canary.c:46-48`) `[direct]`: a root analyst converts it to a PFN and runs
LiME in two region-limited passes excluding that PFN — the trigger never fires,
**both dumps are 100 % real, and the process is left alive** to dump again at
leisure `[reasoned; measurement F4]`.

### 3.2 "A few pages in a race" or "potentially everything if the trigger is late"? — The honest answer is the second one

The question's two candidate framings are both partially right, and the
decomposition matters:

- **The race itself is the small half.** The nuke is a deferred workqueue walk;
  plausible-filler scrub ≈ 30–100 K pages/s vs LiME ≈ 25–40 K pages/s gives a
  **≈ 0.3–2 s window** (not ~ms) for an Electrum-sized target, in which LiME
  copies ≈ 10–45 K pages — **≈ 1–7 % additional target-page leak** `[reasoned]`.
- **The pre-trigger leak is the potentially-everything half.** ≈ 47–100 %
  (E ≈ 73 %) of the target's pages leak with probability 1, before the destroy
  starts at all. Total expected dump-#1 leak ≈ **74 %**; P(≥ 1 of six secret
  pages) ≈ **99.9 %** (best-case placement model still ≈ 12–40 %)
  `[reasoned, destroy-only-race.md §3-4]`.

So: **not "a few pages" — potentially everything, decided by an allocator
accident (where the canary PFN landed), and made deterministic (100 %) by a
region-limited dump in the visible build.** Earlier triggers exist — a
PFN-set trigger or a module-load trigger brings the pre-trigger leak to ≈ 0 —
but both convert a near-zero-FP *content confirmation* into a **destructive
heuristic**: any non-LiME `copy_mc_to_kernel` of a target page, or any OOT
module load, would scrub and kill the registered app with no acquisition at all
(BUG-2 class self-DoS) `[inherited, destroy-only-race.md §3.4]`.

### 3.3 It is not one-shot — the leak modes at a glance

| # | Mode | Expected quantity | Notes |
|---|---|---|---|
| L1 | pre-trigger dump leak | **≈ 73 %** (47–100 %) | canary below the page; placement lottery |
| L2 | race-window leak | ≈ 1–7 % | 0.3–2 s scrub-vs-copy window |
| L3 | trigger-disabled region dump | **100 %** | dmesg discloses the canary PFN (visible build) |
| L4 | no-trigger routes | 100 % | kworker copier, no-`copy_mc_to_kernel` collectors; also: in the shipped tree `deceive=0` returns at `tw_main.c:2949` before the trigger — destroy-only is not even a config flip, it is a re-plumb |
| L5 | dump-#2 survivors | THP / fork-siblings / page cache: 100 % of those | **the wallet file's page-cache ciphertext survives the nuke entirely** and is decryptable with the in-dump password |
| L6 | write-after-scrub freed frames | per-page | unawaited STOP: scrubbed page re-written, freed with contents intact |
| L7 | second acquisition never re-nuked | 100 % | `tw_nuked` set once, never reset |
| L8 | earlier dumps / out-of-guest | 100 % | nuke is forward-only, in-guest only |

`[inherited, destroy-only-race.md §7]`. Layer 0 deserves its own line: there
the scrub runs **after** the copy inside the same hook (`tw_main.c:3034-3036`)
`[direct]`, so destroy-only at L0 is *f = 1* — the dump is dirty
**deterministically**, not probabilistically
([`destroy-only-detection.md`](destroy-only-detection.md) §2.2).

### 3.4 Detectability does not rescue the design — it makes it worse

The torn image is **more** detectable than the uniformly hollow one: the real
pages are a free intra-dump baseline, the real/filler boundary and the
zero-map asymmetry of the nuke filler are visible on the first pass, and the
real fraction may contain the secret itself (score ≈ 2/10 vs deceive's 4/10 on
the same dump axis). The dead process dominates the *stealth* tell for both B
and C — so under nuke-is-fine, deceive's stealth contribution is genuinely
moot — **but deceive's containment contribution is not**: it is the only
synchronous per-copy guarantee the dump is clean `[inherited,
destroy-only-detection.md §3-5]`.

---

## 4. What deceive actually adds (and what it costs)

**In one paragraph:** *Deceive is the only mechanism that acts at the one
synchronous instant in the entire acquisition — the per-page kretprobe on
`copy_mc_to_kernel`, after LiME's copy and before LiME hashes/compresses/writes
the buffer. It therefore owns the dump artifact deterministically: from
page 1 of the dump, independent of trigger timing, independent of where the
canary PFN landed, independent of scrub rate and workqueue scheduling — every
copied target page is filler, with probability 1, closing the scrub race that
destroy-only can never win by construction (a deferred source-scrub cannot
un-write an already-persisted copy). The nuke keeps live RAM clean afterward;
deceive keeps the dump clean always. Without it, containment is a coin flip
weighted ~3:1 in the analyst's favor — and 100:0 in the visible build.*

**Is it worth the extra code?** Yes — decisively, on both cost and risk. The
deceive leg reuses the shipped hook and filler verbatim: a PFN-membership
check in `tw_copy_return`'s redact branch plus `tw_fill_masked`
([`DESIGN-L1-NUKE.md`](../docs/DESIGN-L1-NUKE.md) items 1–3). The alternative
routes to earlier containment — PFN-set or module-load triggers — are
*more* code and *more* risk (destructive false positives on unconfirmed
heuristics). Note also that in the shipped tree the entire copy handler,
including the nuke trigger, sits behind `if (!deceive …) return 0`
(`tw_main.c:2949`) `[direct]`: "dropping deceive" is not removing code, it is
re-plumbing the hook to run the scan + trigger without the rewrite — and then
paying the whole §3 bill for the privilege of deleting ~20 lines.

---

## 5. Recommendation (decisive)

**Ship destroy-primary with deceive retained as a small synchronous backstop —
i.e. the C design (deceive + nuke). Do not ship destroy-only.**

Reasoning, in one line each:

1. Destroy-only fails the user's own compound claim on the containment half,
   with a ~74 % expected first-dump leak and a deterministic 100 % route in the
   visible build (§3). No amount of scrub tuning fixes that — the leak is
   trigger-timing, not scrub speed.
2. Deceive is the *smallest* component of the whole L1 plan and the only one
   that makes the containment claim true; it is already the shipped hook plus a
   membership check (§4). Dropping the cheap, decisive leg to keep the
   expensive, insufficient leg is the wrong trade.
3. The system-side conditions (C1–C4) are required by **both** B and C — they
   are shared, not saved, by dropping deceive. Destroy-only buys no
   simplification of the hard part.
4. The only role destroy-only could play is as a *fallback posture* (e.g.
   deceive disabled because a leg broke) — and even there it should be
   documented as "reduced protection: dump expected ~3/4 real", not as a design
   option.

Rollout order stays as [`DESIGN-L1-NUKE.md`](../docs/DESIGN-L1-NUKE.md) §4.3:
deceive leg first (proves N3), nuke leg second (proves N4), with C1–C4 folded
into the nuke work. If a compromise were forced, the cut would be *"ship
deceive-only and skip the nuke"* (fails the live leg, but the dump is clean)
— never *"ship nuke-only and skip deceive"* (fails the dump leg, and the dump
is the artifact the analyst exfiltrates).

---

## 6. The honest claim, exactly as it may be stated

> On a host the operator armed in advance, against an in-guest LiME/AVML
> acquisition of a non-critical, pre-registered process: the dump contains no
> page of the target (deceive, per copy, from page 1), and on confirmation the
> process is stopped, its exclusively-mapped private anonymous pages are
> scrubbed, and it is killed (destroy) — the system keeps running and only the
> target dies, provided C1–C5 hold.

And what it may **never** say: "undetectable" (the hollow dump and the dead
process are visible); "everything" (fork children, THP, shared/file-backed
pages, page cache — including the wallet ciphertext — swap, non-resident pages
and earlier dumps survive); "works without deceive" (the dump then leaks
≈ 74 % expected, 100 % in the visible build).

---

## 7. Evidence-discipline ledger

| Claim | Label | Basis |
|---|---|---|
| Deceive gate encloses the whole copy handler incl. the nuke trigger | `[direct]` | `tw_main.c:2949-2950`, `:2987-2996` read for this doc |
| Nuke trigger: `d.confirmed`, `atomic_cmpxchg(&tw_nuked)`, `queue_work`, once-only | `[direct]` | `tw_main.c:2987-2996`, `:343`, `:3523` |
| Scrub probe mutates before the filter: GUP `FOLL_WRITE\|FOLL_FORCE` | `[direct]` | `tw_main.c:632-633` |
| `VM_SHARED` VMA skip; STOP unawaited; `flush_workqueue` in `tw_exit` | `[direct]` | `tw_main.c:674`, `:944`, `:3776` |
| Scope filter predicate (anon, mapcount==1, !compound, !shared, present_write) | `[direct]` | `tw_policy.h:593-599` |
| Canary allocation class + visible dmesg print | `[direct]` | `tw_canary.c:32-47` |
| L0 scrub runs after the copy (f = 1 deterministic) | `[direct]` | `tw_main.c:3034-3036` comment |
| Leak quantities q_C ∈ [0.47,1.0] E≈0.73; race ≈1-7 %; total ≈74 %; P(6 secrets) ≈99.9 % | `[reasoned]` | analytic model of [`destroy-only-race.md`](destroy-only-race.md) §2-4; labelled `[analytic]` there; no run exists |
| L3 determinism (region dump excludes disclosed canary) | `[reasoned]` | `tw_canary.c:46-48` + LiME range semantics; unmeasured (F4) |
| C1–C5 system conditions, init-panic path, wrong-filter writeback | `[inherited]` | [`destroy-only-system.md`](destroy-only-system.md) §3-5 |
| Torn > hollow detectability; ~2/10 vs 4/10; dead-process tell dominance; deceive = containment not stealth under nuke-is-fine | `[inherited]` | [`destroy-only-detection.md`](destroy-only-detection.md) §3-5; 4/10 row inherited from [`stealth-detection.md`](stealth-detection.md) §5 |
| 8.6 GB host / 50-90 s dump / 25-40 K pages/s LiME | `[inherited]` | [`control-demo-plan.md`](control-demo-plan.md):63 via `destroy-only-race.md` §2.1 |
| 2-of-3 LiME runs leaked with one canary page | `[inherited]` | `tw_canary.h:29-31` code comment |
| Everything numbered F* below | `[future]` | no `results/` row exists; AGENTS.md forbids reporting it as measured |

## 8. Future work (the measurements that would turn this verdict into a result)

| # | Measurement | Replaces |
|---|---|---|
| F1 | record all 64 canary PFNs + target PFN set + canary dump offset on the lab host | the zone/cluster model behind q_C ≈ 0.73 |
| F2 | time `tw_fill_bytes` per page and a full `tw_nuke_run` | the s ≈ 30-100 K pages/s and T_nuke table |
| F3 | one LiME run per trigger option (canary gate / PFN-set / module-load), six planted secrets | the entire §3.2 probability table |
| F4 | region-limited dump excluding the disclosed canary PFN | L3's 100 %-determinism claim |
| F5 | second dump after nuke (secrets incl. page-cache keystore + fork child) | L5 survivors |
| F6 | blast-radius run: nuke a benign target; verify all other processes + filesystem bit-identical | C1 zero-collateral claim |
| F7 | OOM run: large `MAP_PRIVATE` footprint target, watch allocation | C2 / the faulting-probe claim |
| F8 | fork-loop race run | C3 / sibling-scribble claim |
| F9 | torn-dump run (`redact=0` + nuke) + paired `redact=1` control, measuring real fraction *f* and texture boundaries | the ≈ 2/10 vs 4/10 dump-axis scores |
| F10 | critical-PID test in a disposable VM only | the PID-1 panic path (destructive; never on a needed host) |

Until F1–F10 exist under `results/`, this verdict is a synthesis of
line-checked code facts and analytic estimates, not a measured claim.

---

## 9. Sources

- Reviews synthesized: [`destroy-only-race.md`](destroy-only-race.md) (t1),
  [`destroy-only-system.md`](destroy-only-system.md) (t2),
  [`destroy-only-detection.md`](destroy-only-detection.md) (t3).
- Corpus read directly: [`l1-nuke-destroy.md`](l1-nuke-destroy.md),
  [`l1-nuke-architecture.md`](l1-nuke-architecture.md),
  [`stealth-detection.md`](stealth-detection.md),
  [`docs/DESIGN-L1-NUKE.md`](../docs/DESIGN-L1-NUKE.md).
- Code spot-checked for this doc: `tw_main.c` (`:2949`, `:2987-2996`, `:343`,
  `:3523`, `:632-633`, `:674`, `:944`, `:3034-3036`, `:3776`), `tw_policy.h`
  (`:582-599`), `tw_canary.c` (`:32-47`).
