# 11 — Scope, effort and execution order (allow-race + destroy-only POC)

**Status:** estimate only, 2026-11-29. No code changed, nothing run. Labels:
`[direct]` checked here, `[reasoned]` analytic, `[future]` needs a host.

**Verdict.** The kernel fix is small; the *evidence* is the project. A defensible
demo is **~10–14 h engineering + ~1.5 h host** — about **1.7× the GCP
channel-open patch**. A reportable measurement adds **~13–16 h + 3 fresh boots**;
the 20-boot campaign is out of scope. `[direct size; reasoned hours]`

## 0. Starting point (corrects 05/07)

`[direct]` HEAD **is** `2d4f011` (`== origin/main`), so the patch is committed
here, not "uncommitted/GCP-only": **99+/6−** (`tw_main.c +51`, `tw_policy.h
+20`, `tests/test_policy.c +34`). It already has the pre-open trigger
(`tw_main.c:1066-1079`) and the shared one-shot (`:712-716`). It has **no allow
posture**: `poison=1` passes the open but junk-reads it; `poison=0` **denies**
it (`:1100`, `tw_policy.h:462-470`). That conflation, not the trigger, is the
work. `[direct]`

## 1. (a) Minimal demo change

| Item | Files | Δ lines | Person | Host | Risk |
|---|---|---|---|---|---|
| A1 `enum tw_channel_action` + chooser, `deny_open(cls,action)`, `channel_*` in `tw_nuke_in` | `tw_policy.h` | +25/−26 | 1.5 h | — | M: `allow_race` and `nuke_on_channel_open` can disagree → allowed open, no destroy |
| A2 `allow_race` param; snapshot `tw_action` **after** the poison fallback; skip `tw_arm_poison`/`tw_arm_redirects`; move the open trigger | `tw_main.c` | +45/−30 | 2.5–3 h | — | **H**: miss the poison gate and AVML gets a genuine-*looking* junk image — silent and fatal to the demo |
| A3 three postures × two routes | `tests/test_policy.c` | +40 | 1–1.5 h | `make test` | L |
| A4 params/posture docs | `FIX-NUKE-ONLY §15`, `USER-MANUAL`, `RUNBOOK-HOST` | +40 | 1 h | — | L |

**≈5–7 h, no host.** Deliverable: `allow_race=1` opens `/proc/kcore`
unmodified, unpoisoned, unbound, and queues the same nuke as LiME.

## 2. (b) Safety fixes required before the demo can be trusted

| Item | Files | Δ lines | Person | Host | Risk |
|---|---|---|---|---|---|
| B1 one-shot reset on a **successful** `pid_register` write (`flush_workqueue` → `atomic_set`; today only init clears it, `:2409`) | `tw_main.c` | +7 | 1 h | 1 re-arm | M: outside the spinlock only, never from the worker |
| B2 dry-run must not burn the shot: `nuke_dry_run` `0644→0444`, skip the `cmpxchg` (`:571-601` vs `:714`) | `tw_main.c` | +6/−2 | 0.5–1 h | 1 insmod | M: else V0 makes V1 impossible in that boot |
| B3 `allow_race=1` without `tw_nuke_wq` must fail the load (today warns, `:2411`) | `tw_main.c` | +5 | 0.5 h | 1 insmod | L |
| B4 channel log `scheduling nuke (route=channel)` + ALLOW manifest line (`:2557-2565`) | `tw_main.c` | +15/−6 | 1 h | 1 insmod | L: no `T_s`, no leak attribution (06 §3) |
| B5 unbound wq `WQ_UNBOUND` (`:2410`) | `tw_main.c` | +1/−1 | 15 min | — | L: a bound wq runs the worker on the collector's CPU, where the kprobe holds it |

**≈3.5–4 h.** Keep the arm-time critical-PID guard and bounded STOP-verify;
they separate "scrubbed" from "raced a running target" (`:604-661`). `[direct]`

## 3. (c) Measurement / evidence

| Item | Files | Δ lines | Person | Host |
|---|---|---|---|---|
| C1 token harness: 32 B/4 KiB, `mlock`, `MADV_NOHUGEPAGE` | `tools/` | +100–150 | 5–6 h | — |
| C2 STOP + `pagemap`/`smaps`, token→PFN, 8.6 GB scanner | `tools/`, `tests/host/` | +80–120 | 4 h | — |
| C3 fill timestamps (`noinline` + ftrace) or δ-sweep | `tw_main.c` + scripts | +2 | 1–2 h | ftrace |
| C4 R0/R1/R2 cells, `result.md`/`INDEX.md` | `results/` | 0 | 3–4 h | ~1.5 h, 3 boots |

**≈13–16 h + 1.5 h host** for one defensible run (`f_pre`, `f_race`, `f`, `T_s`,
`T_e`); the 20-boot CI campaign adds 2–3 days. `[reasoned]`

## 4. Critical path and cheapest order

**A1→A2→A3** (`make && make test`) → **B2/B3/B4** (insmod posture check) →
**C1/C2** → **R0 dry-run** → **R1 real** → **C4**. B1 joins the path as soon as
R0 and R1 share a boot; otherwise each trigger costs a reboot. B5 and C3 are
parallel one-liners. B6 (true-elapsed STOP bound instead of 200 × 1 ms) and B7
(kill-time ancestry, vacuous because `current` is the kworker) are **off** it.

Cheapest order: posture (**~1 day**) → dry-run host check (**30 min**) → harness
+ two runs (**~1.5 days**). No harness first; a wrong posture invalidates every
image.

## 5. Deferrable vs not

**Defer:** PTE-walk scrub (faulting GUP is a declared residual; an `mlock`ed
single-threaded victim makes it low-risk), false-positive budget, multi-PID/tree
expansion, THP/COW/swap coverage, B6/B7, C3 if δ-sweep suffices, 20-boot
statistics, io_uring/bpf routes, removing `poison`. `[reasoned]`

**Cannot defer:** the ALLOW action and **poison/binding gating** (A1/A2 — else
you measure junk); **one-shot reset** (B1) and the guard (arm-time refuse,
kill-time recheck); **unbound wq + bounded STOP-verify** (B5, `:648-661` — a
queued trigger that cannot run, or writes a running task, is not destroy-only
evidence); **dry-run not consuming the shot** (B2); **ALLOW-without-wq fails
load** (B3); **channel log** (B4). First trigger of either route wins
(`:709-715`). `[direct/reasoned]`

## 6. Compared to the GCP patch

| | GCP `nuke_on_channel_open` | Allow-race POC (a+b) |
|---|---|---|
| Code | 99+/6−, 3 files | ~150–170+/−60, 3 files |
| Docs | none | ~40 lines, 3 files |
| Person | one sitting | **9–11 h (≈1.5 days)** |
| Host | one session | two short sessions |
| Evidence | dmesg lines | **+13–16 h** harness/runs |

Trigger and one-shot are already paid for; the delta is posture plumbing,
one-shot/dry-run semantics (~18 lines), and a harness the GCP patch never had:
**1.7× the code, 3–5× the work** once measurement counts. `[direct/reasoned]`

## 7. Go / no-go

**GO**, with four gates: (1) `allow_race=1` never denies and never arms
poison/binding — asserted in tests and printed in the manifest; (2) it refuses
to load without a nuke wq; (3) `tw_nuked` resets only on a successful arm;
(4) every run archived under `results/` with dmesg, tokens and `f`. Headline
stays "destroy + allow, measured leak ≈0.2 %", never "contained". **NO-GO** on
default `allow_race=1`, on any containment claim, or on shipping while the
poison-gate bug is reachable. `[reasoned]`

## 8. Three-step execution order

1. **~1 day:** A1–A3 + B1–B5, one commit; `make && make test`; dry-run insmod:
   manifest `ALLOW`, count 15,911 ±1, target alive, shot not consumed.
2. **~0.5 day:** C1/C2 harness; R0 dry-run AVML dump; token→PFN verified against
   `pagemap`.
3. **~1 day:** fresh boot; R1 triggering dump + R2 post-nuke; scan → `f`;
   `result.md` with `f_pre`/`f_race`, `T_s`/`T_e`, declared limits.
