# Documentation index

Last updated: 2026-11-27.

There have been **two implementations** under this project name, and confusing
them will mislead you.

| | Userspace tool | Kernel module |
|---|---|---|
| Name | `volatile-tripwire` | `tripwire_lkm` |
| Form | Python + bcc/eBPF, run as a process | Loadable kernel module |
| Where | `../../code/volatile-tripwire/` (outside this workspace) | `../tw_main.c`, `../tw_policy.h`, `../tw_attrib.c`, `../tw_canary.c` |
| Status | **Obsolete.** Appeared in `ps`, so it was superseded. | **Current.** |

## Current documents

| Document | What it is |
|---|---|
| [PROJECT-MAP.md](PROJECT-MAP.md) | **Orientation.** How the files, layers and functions fit together, and how one event becomes one record. Start here if the code is new to you. |
| [REQUIREMENTS.md](REQUIREMENTS.md) | **The governing document.** Scope, rules, what counts as done, and the single list of open items. |
| [REQUIREMENTS-MATRIX.md](REQUIREMENTS-MATRIX.md) | **Requirement-by-requirement status.** IDs, test method, pass criterion, measured state — including deception, stealth and persistence (2026-11-18, extends REQUIREMENTS.md). |
| [REQUIREMENTS-POC.md](REQUIREMENTS-POC.md) | **Phase scope (27 Nov).** LiME + AVML only: what is in, what is out, the filler and scrub requirements, acceptance bands, and the 00ps corrections. Read before changing code or claims. |
| [GAP-REVIEW-2026-11-18.md](GAP-REVIEW-2026-11-18.md) | **Verification of the 12-row external gap review.** Which claims are real, which are already recorded, which are scope boundaries, and the evidence for each. Read with the matrix, not instead of it. |
| [IMPLEMENTATION-BASELINE.md](IMPLEMENTATION-BASELINE.md) | What the code does today, and exactly where its gaps are. |
| [PLANNING.md](PLANNING.md) | The plan in plain language. |
| [DESIGN-NOTES.md](DESIGN-NOTES.md) | Decision record: what each section decided, what was rejected, and why. The spec defers here for reasoning. |
| [LITERATURE-REVIEW.md](LITERATURE-REVIEW.md) | Prior art, per design topic, with sources. Thirteen findings. |
| [ACQUISITION-METHODS.md](ACQUISITION-METHODS.md) | The coverage record: acquisition as methods with phases, and what is observable at each. |
| [PRECAPTURE-ANALYST-RESEARCH.md](PRECAPTURE-ANALYST-RESEARCH.md) | **Pre-capture analyst path (D5).** The standards, the live-response collectors (UAC/Velociraptor/osquery/rkhunter), the command inventory, and why the load event is logged before `mod->init()`. |
| [PRECAPTURE-REQUIREMENTS-VERIFICATION.md](PRECAPTURE-REQUIREMENTS-VERIFICATION.md) | **Verification of the D5 requirement set.** Goal traceability, surface coverage, contradiction review, and the verdict that `B_PRE` is bounded. |
| [superpowers/specs/2026-11-03-final-design.md](superpowers/specs/2026-11-03-final-design.md) | **The final design.** What gets built, and what it deliberately does not do. Supersedes the 2026-09-25 spec where they differ. |
| [superpowers/specs/2026-09-25-tripwire-lkm-design.md](superpowers/specs/2026-09-25-tripwire-lkm-design.md) | The 2026-09-25 design spec and the reasoning record. |
| [superpowers/plans/2026-09-25-p1-detection-core.md](superpowers/plans/2026-09-25-p1-detection-core.md) | The P1 implementation plan. P2–P6 are planned later. |
| [PROJECT-PLAN.md](PROJECT-PLAN.md) | **The project plan.** Dates, owners, cut lines and deliverables to 29 November 2026. |
| [RUNBOOK-HOST.md](RUNBOOK-HOST.md) | The ordered procedure for a validation session, including the containment test and its control run. |
| [REPORT-OUTLINE.md](REPORT-OUTLINE.md) | The IEEE report plan: page budget, section argument, figures, citation plan and claims discipline. |
| [REPORT-DRAFT.md](REPORT-DRAFT.md) | Draft prose for sections 1–4; abstract and evaluation wait for numbers. |
| [USER-MANUAL.md](USER-MANUAL.md) | Draft operator manual: build, load, parameters, records, limits, troubleshooting. |
| [MERGE-NOTES.md](MERGE-NOTES.md) | P1 port map: what v0.5 contributes, what is deliberately left behind, and the risks. |
| [VIDEO-SCRIPT.md](VIDEO-SCRIPT.md) | The 5–10 minute demo script, including the control run that must not be cut. |
| [AI-USE-STATEMENT.md](AI-USE-STATEMENT.md) | Draft generative-AI disclosure for submission. |
| [SUBMISSION-CHECKLIST.md](SUBMISSION-CHECKLIST.md) | What must exist before 29 November, the clean-clone checks, and the traps. |

Evaluation artifacts live in [`../results/`](../results/README.md), indexed by
[`../results/INDEX.md`](../results/INDEX.md). No number goes in the report
unless it traces to a run directory there.

If you read only one thing, read the final design and `PROJECT-PLAN.md`
together. If you are implementing, read the 2026-09-25 spec for the P1 detail it
still governs.

## History

[HISTORY.md](HISTORY.md) covers the **obsolete userspace tool**: what it was, the
EC2 experimental results — including the motivating one, **LiME was not caught** —
the behavioral limitations found in its code, and the corrections the 2026-09-20
audit made.

The proposal, the full validation notes and the project briefing are preserved
as primary sources in [history/](history/README.md). The proposal describes the
userspace detector, not the kernel module; the report has to explain that pivot.

Seven documents were folded into it and removed from the working tree on
2026-09-25: `PROJECT-BRIEFING.md`, `SOURCE-AUDIT.md`,
`PARTIAL-MEMORY-DETECTION.md`, `HISTORICAL-VALIDATION.md`, `BEGINNER-GUIDE.md`,
and the 2026-09-14 and 2026-09-18 design specs. `make-code-bundle.sh`, which
regenerated a source dump of the obsolete tool, went with them.

This **is** a git repository, so nothing is lost. To recover a removed file:

```sh
git log --diff-filter=D --oneline -- docs/PROJECT-BRIEFING.md   # find the commit
git show <commit>^:docs/PROJECT-BRIEFING.md                     # print it as it was
```
