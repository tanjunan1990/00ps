# Documentation index

Last updated: 2026-09-25.

There have been **two implementations** under this project name, and confusing
them will mislead you. This page says which is which and which documents to
trust.

| | Userspace tool | Kernel module |
|---|---|---|
| Name | `volatile-tripwire` | `tripwire_lkm` |
| Form | Python + bcc/eBPF | Loadable kernel module |
| Where | `../../code/volatile-tripwire/` (outside this workspace) | `../tw_main.c`, `../tw_policy.h`, `../tw_attrib.c`, `../tw_canary.c` |
| Status | **Obsolete.** Superseded, kept as history. | **Current.** The thing being built on. |
| Docs | `PROJECT-BRIEFING.md` and the four below it | `IMPLEMENTATION-BASELINE.md` |

The userspace tool is obsolete for one reason: it is a process, so it appears in
`ps`. The kernel module is not. Stealth was the deciding factor.

## Read these (current)

| Document | What it is |
|---|---|
| [REQUIREMENTS.md](REQUIREMENTS.md) | **The governing document.** Scope, rules, what counts as done, and the single list of open items. |
| [IMPLEMENTATION-BASELINE.md](IMPLEMENTATION-BASELINE.md) | What `tripwire_lkm.c` v0.4 actually does today, and exactly where its gaps are. |
| [PLANNING.md](PLANNING.md) | The plan in plain language, for the project owner. |
| [DESIGN-NOTES.md](DESIGN-NOTES.md) | Running record of design decisions and why they were made. All eight sections approved 2026-09-25. |
| [LITERATURE-REVIEW.md](LITERATURE-REVIEW.md) | Prior art, per design topic, with sources. Thirteen findings. |
| [superpowers/specs/2026-09-25-tripwire-lkm-design.md](superpowers/specs/2026-09-25-tripwire-lkm-design.md) | **The design spec.** The implementation contract, assembled from the four above. |
| [superpowers/plans/2026-09-25-p1-detection-core.md](superpowers/plans/2026-09-25-p1-detection-core.md) | **The P1 implementation plan.** Attribution, classification, and the split of observation from policy. P2–P6 are planned later, after P1 is tested on the host. Not yet executed. |

If you read only one thing, read `REQUIREMENTS.md`. If you read two, add
`IMPLEMENTATION-BASELINE.md`. If you are implementing, read the 2026-09-25 spec.

## History (accurate, but about the old implementation)

These describe the **obsolete userspace tool**. They are kept because its audit
findings and validation results are still partly true of the problem, and
because the LiME result below is the reason this project exists. None of them
describes the current code.

| Document | What it is |
|---|---|
| [PROJECT-BRIEFING.md](PROJECT-BRIEFING.md) | Design and limits of the userspace tool. |
| [SOURCE-AUDIT.md](SOURCE-AUDIT.md) | Line-level audit of the userspace tool, with the behavioral limitations found in its code. |
| [PARTIAL-MEMORY-DETECTION.md](PARTIAL-MEMORY-DETECTION.md) | The last behavior change made to the userspace tool. |
| [HISTORICAL-VALIDATION.md](HISTORICAL-VALIDATION.md) | EC2 experiments. **Contains the motivating result: LiME was not caught.** |
| [BEGINNER-GUIDE.md](BEGINNER-GUIDE.md) | Teaching material for the userspace tool, including a presentation script. |
| [2026-09-14](superpowers/specs/2026-09-14-volatile-tripwire-design.md) and [2026-09-18](superpowers/specs/2026-09-18-early-acquisition-detection-design.md) specs | **Superseded** by the 2026-09-25 spec. Both describe the userspace tool. Kept for the record. |

## Removed 2026-09-25

Two files were deleted, on the project owner's instruction:

| File | Why it went |
|---|---|
| `CLAUDE-CONTEXT.md` | 1,026 lines: the four history documents above stapled together. The originals are present individually, and it had no generator script, so it drifted out of date. |
| `CODE-BUNDLE.md` | 7,103 lines: a source dump of the obsolete userspace tool. That source also lives outside this workspace. |

What remains:

| File | State |
|---|---|
| `make-code-bundle.sh` | Regenerates `CODE-BUNDLE.md` if it is ever wanted again. Its source path was wrong and has been fixed; it reads the userspace tool from outside this workspace. |

`make-code-bundle.sh` bundles the **obsolete** tool and says so in the file it
produces. It is kept for the record, not as part of the build.

Note that this workspace is **not a git repository**, so the two deletions cannot
be undone from here. That is why they were asked about rather than assumed.
