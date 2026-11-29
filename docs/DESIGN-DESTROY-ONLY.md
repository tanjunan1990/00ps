# DESIGN-DESTROY-ONLY — the "drop deceive, keep destroy" question

**Status:** design summary (2026-11-29). Full writeup:
[`research/destroy-only-verdict.md`](../research/destroy-only-verdict.md),
which synthesizes the three reviews
([`research/destroy-only-race.md`](../research/destroy-only-race.md),
[`research/destroy-only-system.md`](../research/destroy-only-system.md),
[`research/destroy-only-detection.md`](../research/destroy-only-detection.md)).
No code changed, no host touched; all quantities are labelled
`[direct]`/`[inherited]`/`[reasoned]`/`[future]` — nothing here is a new
measurement.

## The question

> We drop deceive, we just destroy the target's private pages (e.g. Electrum) —
> my system can still run AND the analyst cannot get Electrum's data —
> possible?

## The one-sentence answer

> **Half possible: the system can keep running (conditionally) — but dropping
> deceive forfeits the dump, and the analyst gets Electrum's data in the very
> dump that triggered the wipe: ≈ 74 % of the target's pages in expectation,
> ≈ 99.9 % chance at least one of the six secret pages leaks, and a
> deterministic 100 % route in the visible build. So the compound claim is
> NO — it is only possible if you keep deceive.**

## Half 1 — system still runs: YES, iff C1–C5 hold

With the private-only filter correct, the scrub touches **only** pages the
dying target exclusively owns (`PageAnon && mapcount==1`, `VM_SHARED` skipped,
`tw_policy.h:593-599`, `tw_main.c:674`) — blast radius zero, system up, only
the target dies. Conditions (from the system review):

- **C1** correct filter on a **non-mutating** probe — tree today uses faulting
  GUP (`tw_main.c:632-633`);
- **C2** PTE walk + page budget — else OOM killer picks a healthy service;
- **C3** awaited STOP — else a concurrent fork scribbles a surviving sibling;
- **C4** non-critical target — **the guard does not exist**; arming PID 1 =
  scrub corrupts a running init → kernel panic;
- **C5** survivable target death.

Residual forever: a wrong filter scrubs a page-cache/shmem page and writeback
persists filler to disk — permanent, reboot-surviving corruption.

## Half 2 — analyst cannot get the data: MOSTLY, NOT deterministically

The nuke fires only when the canary page is copied (`d.confirmed`,
`tw_main.c:2987`), and the canary sits in ZONE_NORMAL (≥ 4 GB) — **≈ 73 % of
the dump is copied before the destroy starts** (≈ 38–61 s). The race adds only
≈ 1–7 % (0.3–2 s window). Total first-dump leak ≈ **74 %**; P(≥ 1 of six
secrets) ≈ **99.9 %**. It is *not* "a few pages in a race" — it is
"potentially everything if the trigger is late". Worse, the visible build
prints the canary address to dmesg (`tw_canary.c:46-48`): a region-limited dump
excluding that PFN never triggers the nuke and leaks 100 %. Dump #2 is not
clean either (THP/siblings/page-cache — the wallet's keystore ciphertext — plus
one-nuke-per-load). The torn dump is also *more* detectable than a hollow one
(~2/10 vs 4/10).

## What deceive adds

Deceive is the only mechanism acting at the one synchronous instant in the
acquisition — the per-page copy hook, after LiME's copy, before it hashes and
writes. It makes the dump clean **from page 1, with probability 1, independent
of trigger timing**, closing the race the deferred nuke can never win. The
nuke keeps live RAM clean afterward; deceive keeps the dump clean always.
Worth the code: yes — it is the shipped hook plus a PFN-membership check
(~20 lines); the earlier-trigger alternatives are more code and add destructive
false positives.

## Recommendation (decisive)

**Ship destroy-primary with deceive retained as a small synchronous backstop
(design C, deceive + nuke). Do not ship destroy-only.** Destroy-only fails the
containment half with a ~74 % expected leak and a 100 % deterministic route;
deceive is the cheap leg that makes the claim true, and C1–C4 are required by
both designs anyway. Build order unchanged: deceive leg first, nuke leg second.

## Hard floors (state in the report, never violate)

- Never "undetectable": the hollow dump *and* the dead process are visible.
- In-guest only: hypervisor/DMA/cold boot/kdump unaffected; earlier dumps survive.
- Destroy is incomplete: fork children, THP, shared/file-backed pages, page
  cache, non-resident pages, swap survive.
- The app dies by design (`SIGSTOP → SCRUB → KILL`); that is the point.
- Without deceive, the dump leaks: ≈ 74 % expected, 100 % in the visible build.

## Evidence status

All leak/system numbers are analytic or inherited estimates; the decisive
measurements (canary PFN placement, scrub vs LiME race, torn-dump real fraction
*f*, blast-radius and critical-PID runs) are **future work** — F1–F10 in
[`research/destroy-only-verdict.md`](../research/destroy-only-verdict.md) §8 —
and none exists under `results/` yet.
