# 10 — Test and acceptance plan for the allow-race change

**Status:** plan only, 2026-11-29; no code change, no host run. Allow-race
behaviour is **[future]** until runs exist under `results/`. **[direct]** read
in the tree, **[reasoned]** analytic.

**Verdict.** Two gates: `make test` (policy layer, host-free) and one host
session of **6 fresh boots** (posture works, nothing regressed). Neither
supports a containment or leak-rate claim; that needs [03](03-verification-plan.md)'s
20-boot run.

## 1. Unit tests — `make test`, `tests/test_policy.c` **[direct]**

No root, no kernel. The `tw_action` snapshot in `tw_main.c` and the atomic
`cmpxchg` are not unit-testable — H1/H3 are their only check.

| # | Test | Pass criteria |
|---|---|---|
| U1 | `channel_action_precedence` | `(0,0)→DENY`, `(0,1)→POISON`, `(1,0)→ALLOW`, `(1,1)→ALLOW`; ALLOW > POISON > DENY |
| U2 | `deny_open_only_on_deny` | deny iff `MEM_DEV && DENY`; no deny under POISON/ALLOW; no deny for meta/net/other |
| U3 | `policy_nuke_routes` (extends `:334`) | true for module-only, channel-only, both; false for neither, unarmed, `already_nuked`, and `channel_open_flagged && !channel_allowed` (POISON/DENY never nukes) |
| U4 | `nuke_one_shot_both_routes` | `already_nuked` suppresses each route, and each route suppresses the other (policy half of first-route-wins) |
| U5 | `dry_run_does_not_consume` | rehearsal predicate true (queues, prints count), consumption helper false, so a later real trigger in the same load still fires |
| U6 | `nuke_refuse` | unchanged; guard blocks arm and kill **[direct: `tw_policy.h:570`]** |

**Testability [reasoned]:** U5 needs the shot decision as a pure function
(`tw_policy_nuke_consumes(dry_run)` → `!dry_run`); as an `if` around
`atomic_cmpxchg` in `tw_main.c` it has no test and regresses silently. The 23
existing cases must pass unchanged except the two nuke tests; `TW_DONE()`
derives the plan count.

## 2. Host matrix — new `tests/host/run_allow.sh`

Do not extend `tests/host/run.sh`: its fixture `insmod`s seven times
**[direct: `:133,…289`]**, each an OOT load that would trip the module route.
Keep `run.sh` unarmed as the poison regression. Every case:
`block_modules=0 loud=1`, dmesg cleared, `skip` is not a pass
**[direct: `run.sh:385-388`]**.

| # | Case (armed target T unless stated) | Pass criteria |
|---|---|---|
| H1 | Manifest ×3: `allow_race=1`; `poison=1`; `poison=0` | prints ALLOW / POISON / DENY, both routes; `nuke_dry_run` `0444`, write fails |
| H2 | AVML, `allow_race=1 poison=1` | exit 0; valid `EMiL` image, 8.5 GB band; ≥2 memory-channel opens; no deny; **real reads**: page-cache token (out of scope) present |
| H3 | Nuke at the open | `...ALLOWED; scheduling nuke (route=channel)` then `nuke scrubbed N pages`; `T_s` before AVML exit; exactly one nuke |
| H4 | Target state | `/proc/T` gone ≤2 s after `T_s`; N ≥1, ±10 % of asserted `VmRSS/4096`; no zombie |
| H5 | R1 triggering dump | token table: present/absent, PFN, read time; `f` computed, labelled estimate; never "0 anchors" |
| H6 | R2 post-nuke (same boot) | no second nuke; tokens at scrubbed PFNs absent; survivors named THP/page-cache/`mapcount>1`/child, never folded |
| H7 | LiME, `poison=1 allow_race=0` | triggers STOP/scrub/KILL before `init`; one nuke; same shape as pre-change |
| H8 | `poison=1 allow_race=0`, unarmed | `dd if=/proc/kcore` returns junk (two reads differ); no nuke; stable |
| H9 | `poison=0 allow_race=0`, unarmed | open refused `EACCES`; no nuke, no kill |
| H10 | One-shot, then re-arm | R2's open: no nuke; new T2 + `pid_register` (flush+reset) → next open nukes T2 |
| H11 | Benign openers, armed — **expected FP** | `dd if=/proc/kcore`, `gdb -p T`, `dd if=/proc/T/mem` each kill T, opener named; re-arm + fresh T before each |
| H12 | Same openers unarmed | T alive, no nuke, no host effect |
| H13 | Stability | no oops/WARN/extra taint; SSH alive; walk completes; no OOM |
| H14 | Unload | `rmmod` after a nuke and idle returns; queue drained; `lsmod` clean; reload nukes |

H0 = R0, own boot: `nuke_dry_run=1` → `would scrub N` ≥1, T alive, full real
image. Dry-run and real are different boots (design §3).

## 3. Minimum POC demo

One `make test`, **6 boots**, 15 cases: A=H0; B=H2–H6+H10+H14; C=H7;
D=H8+precedence; E=H9; F=H11–H14. Floor for "works, no regression", not a sample.

## 4. Artifacts

`results/2026-12-<dd>-allow-race/`: `env.txt` (uname, taint, params, HEAD,
instance), `session.txt`, per-case `NN/` with `cmd.txt`, `dmesg.txt`,
`timing.txt`, `host-stability.txt`, `scan/`, `result.md`. `result.md`:
expected (pre-written), observed, verdict `pass|fail|skip`; commit, four posture
params, effective action, route, re-arm history; open count; nuke record
(`T_s`, `T_e`, N, time-to-scrub); dump size + SHA-256; R1/R2 token table; FP
openers; limits; deviations. Images out of git (path/size/SHA-256); one
`INDEX.md` row per case; failed runs stay.

## 5. Effort **[reasoned]**

Unit 2–3 h; harness/fixture/scan tooling 4–6 h; session 4–6 h (6 boots ×
25–40 min + preflight). ≈1.5–2 engineer-days; the 20-boot leak run adds 3–5.

## 6. Claims supported / not

**Can, with runs:** "`allow_race=1` lets the `/proc/kcore` open succeed with
real reads and queues the single nuke"; "on n boots the target was STOPped,
scrubbed, killed in X ms"; "LiME, POISON and DENY unchanged"; "one shot
per arm, reset on re-arm"; "armed ALLOW kills `dd`/`gdb`/`/proc/pid/mem` — a
declared FP"; "unload clean".

**Cannot:** contained, "no target memory captured", any leak fraction or CI
(one boot per cell; 0/3 FP trials bounds only ≈63 % at 95 %), p95/timing
distribution (printk stamps, n=1), stability beyond one session, per-token race
attribution without R0 PFN mapping plus read timestamps, universality, or
"destroy beats the acquisition". Dry-run N equals real N only because the
fixture asserts its page count — say so, do not imply it.
