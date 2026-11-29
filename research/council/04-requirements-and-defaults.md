# 04 — Requirements, claims and default-posture safety

**Verdict.** Destroy-only is defensible as the *only destructive response*, not
yet safe as a *default posture*. Recommend: `poison` default `1→0`, poison kept
default-off, no containment claim. Refusal conditions in §9.

## 1. Requirements

[direct] HEAD `8950f6d` is nuke-only, 9 parameters. `REQUIREMENTS-POC.md` still
defines the phase as containing the artifact (§1) and grades P-CON, P-DEC,
P-SCRUB and P-LEG against `deceive`/`redact`/`plausible`/`scrub` — deleted by
that commit. Under destroy-only the dump is real minus what the deferred scrub
outran; those requirements cannot be MET.

[direct] Every containment row in `results/INDEX.md` (LiME 3/3, AVML,
P-PLAUSIBLE, P-SCRUB) used that build — the newest run still passes `deceive=1
redact=1 scrub=1` — and none exists for `8950f6d`; per `AGENTS.md` those are
historical, not validation. Re-issue POC v4: "destroys the registered target;
does not contain the dump"; drop D2/D3; add P-DES (arm, dry-run, one-shot,
re-arm), P-FP, P-LAT.

## 2. Operator workflow

[direct] `insmod` alone arms nothing (`armed` false, `:349-362`); `pid_register`
is root-only `0200` write-only (`:538`); the critical-PID guard runs at arm and
kill (`:431-527`, `:594-688`; `tw_policy.h:550`); `nuke_dry_run` counts pages
without signals (`:561`). The risk is "armed, then something unexpected loaded",
not "loaded": the honest default is observe-only plus opt-in destroy, and
"destroy-only by default" names the response class, not a running system. The
guard removes suicidal targets, not false positives.

## 3. Destructive false positives

[direct] The trigger is taint-based: any OOT or unsigned module load while armed
(`:2118-2132`; `tw_policy.h:536`; `FIX-NUKE-ONLY.md` §9 accepts it). A DKMS
driver, an unsigned rebuild, or the project's own harness — it `insmod`s
`tools/tw_fixture.ko` seven times (`tests/host/run.sh:133,…289`) — kills the
app; the matrix cannot run armed.

[reasoned] "Universal across LiME, AVML and other routes" is not what the code
does: AVML opens `/proc/kcore` and loads no module, so it has none.
Universalising means firing on channel detection (`:1203-1220`); then any root
`dd if=/proc/kcore`, monitoring agent or debugger opening `/proc/<pid>/mem`
kills the app with no acquisition, and gcore adds `ptrace` and breaks every
debugger (`:2159-2162`). The ask is over-constrained: pick default + safe, or
universal + a measured FP budget.

## 4. One-shot trade

[direct] `tw_nuked` is a per-load `cmpxchg` set when the work is queued
(`:2128`), before it runs, cleared only at load (`:2374`). A benign load burns
the shot and kills the app; a dry-run trigger burns it too, so V0 rehearsal
makes the same load's V1 impossible; a second acquisition is never destroyed;
re-arming means reload, and the app does not return. Irreversible kill plus
spent shot, with no "was it real?" check — the content trigger went with the
copy hook (`FIX-NUKE-ONLY.md` §4).

## 5. Conflict

`DESIGN-DESTROY-ONLY.md` recommends deceive + nuke and says do not ship
destroy-only: ≈74% expected dump leak, P(≥1 secret) ≈ 99.9%, a deterministic
100% route. All [reasoned], no `results/` row (F1–F10). Its "deceive is ~20
lines" understates: the crashed class *is* that code, and C1–C4 apply to deceive
too. [direct] FIX §2 removed deceive because the PFN copy fill rewrote a COW'd
libc GOT page and every new process died before `main`, host-wide. A deceive
backstop re-lands the crashed class with unmeasured hardening. The user's
decision overrides the local recommendation on containment; it does not refute
it, and the report must say so.

[direct] HEAD also fails L1-ROOT-CAUSE blockers 1 and 3: the probe faults
(`FOLL_WRITE|FOLL_FORCE`, `:290-292`), `present_write` is asserted not read
(`:306`), no page budget (`:330`). "The system keeps running" is not claimable
either.

## 6. Claims

**May:** detection/attribution on the hooked routes, measured on `8950f6d`; "an
armed operator's process is STOPped, its private anon pages filled, and killed
once when an OOT/unsigned module loads, before that module's init runs" —
[direct code], [future] until V1–V3; "taint-based trigger; a benign OOT load is
a declared destructive false positive".

**May not:** contained, "secret absent from the dump", P-CON, R-COV, R-DEC,
"undetectable", "universal", "system unaffected", or any claim backed by removed
parameters. Retitle: not "Deceiving Live Memory Acquisition".

## 7. Parameter, default and documentation moves

- `poison` default `1→0` (`:174`); manifest prints the posture, not "POISONED"
  (`:2525-2526`).
- Define it: `poison=0` today *denies* opens (`:1064`, `:1203`), breaking
  AVML/dd/monitoring. "No poison by default" must mean observe-only, or add
  `block_channels=0`; otherwise the name lies.
- Reset `tw_nuked` on arming (or in the worker) so dry-run does not consume it;
  document one-shot and re-arm.
- Move: `README.md`, `USER-MANUAL.md` (params/posture tables), `REPORT-DRAFT.md`
  + `report/*`, `REQUIREMENTS-POC.md` (v4), `REQUIREMENTS-MATRIX.md`,
  `REQUIREMENTS.md:324-335`, `IMPLEMENTATION-BASELINE.md`, `RUNBOOK-HOST.md`,
  `tests/host/run.sh`, `tw_main.c:32-52`; tag `PROJECT-MAP`, `PROJECT-PLAN`,
  `HANDOFF`, `ROADMAP`, `GAP-REVIEW`, the destroy-only research historical.

## 8. Release blockers

1. No run on `8950f6d`; containment evidence is for removed code.
2. Requirements, README, manual and report still assert deception/containment.
3. FP rate unmeasured (benign OOT load, blast radius, critical-PID,
   AVML/dd/monitoring armed).
4. Dry-run consumes the one-shot; no re-arm without reload.
5. Trigger→STOP latency vs collector init unmeasured.
6. Faulting scrub probe, no page budget — unsafe to default.
7. `report/*.docx|pdf` still framed around deception.

## 9. Recommended default posture

Destroy-only *response class*: `poison=0` observe-only, `block_modules=0`,
`block_traces=0`, `pid_register` empty, guard on, one-shot reset on re-arm. Keep
poison default-off, labelled "deception/containment build — not the default, no
default claim". Do not remove it before submission: removal deletes the only
evidence-backed containment result and leaves the report with no measured
artifact, while default-off already gives the requested safety property. Removal
is a post-submission simplification once the report and evidence are re-issued.

**Refuse to ship** if poison stays default `1`; destroy fires on a non-module
route without a measured FP budget; a containment claim survives; the dry-run
one-shot bug or the faulting GUP walk is unfixed; the report still claims
deception; or arming bypasses the guard or lacks a documented re-arm.
