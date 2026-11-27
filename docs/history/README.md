# Historical source material

Copied into this repository on 2026-11-03 from the `code/` tree, which is a
separate repository (`vestige`) and is not part of the deliverable. They are
kept here so the report can cite them without reaching outside this checkout,
and so they survive if `code/` is ever deleted.

None of these describes the current implementation.

These are **unedited copies**. Internal links in them point at the `code/` tree
and are not maintained here; a broken relative link in one of these files is
expected, not a defect in this repository.

| File | What it is |
|---|---|
| `HISTORICAL-VALIDATION.md` | The userspace tool's EC2 experiments and the corrections the 2026-09-20 audit made to them. This is where the motivating result lives: **LiME was not caught**. |
| `PROJECT-BRIEFING.md` | Design and limitations of the userspace tool, including the three detection tiers and the false positives measured against real tools. |

The condensed, current version of the same history is
[`../HISTORY.md`](../HISTORY.md). Read that first; these are the primary
sources behind it.

**These files describe the userspace detector, not the current kernel module.**
The current design (00ps) is the anti-forensics tool the proposal (PA-G8)
specifies; the sources above are the earlier userspace eBPF detector. The report
states the *userspace → kernel module* move once in the introduction.
