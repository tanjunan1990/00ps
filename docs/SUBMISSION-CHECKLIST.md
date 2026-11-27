# Submission checklist

**Deadline:** Sunday 29 November 2026, end of day.
**Submit:** two copies of the report (Word **and** PDF) to the dropbox, the
repository on GitHub, the video on YouTube, and the generative-AI statement.

This is the one page to read in the last week. If an item is not ticked, it is
not submitted.

---

## 1. Deliverables

| Requirement | Artifact | Where | Owner | State |
|---|---|---|---|---|
| Proposal | `Forensics Proposal.docx` (PA-G8, 00ps anti-forensics) | repo root | — | **confirm it was submitted** |
| Source code | `tw_main.c`, `tw_policy.h`, `tw_attrib.c`, `tw_canary.c`, `Makefile`, `tools/`, `tests/` | repository root | A | in tree |
| Binaries | a `.ko` built for the named kernel, attached to a **GitHub Release**, labelled non-portable | [v0.4.0](https://github.com/tanjunan1990/vestige/releases/tag/v0.4.0) | A | published (7.0.0-1014-gcp only) |
| User manual | [USER-MANUAL.md](USER-MANUAL.md) (export to PDF if required) | `docs/` | A | draft |
| Report, Word + PDF | IEEE conference template, 6–10 pages including references | `report/` | B | draft built: 6 A4 pages, two-column, references resolved; needs the course template re-run |
| References | ≥10, ≥70% journals/conferences | report | B | 12 planned, 9 peer-reviewed |
| Video | 5–10 min, ≥1920×1080, subtitled, YouTube (unlisted allowed) | YouTube | B | [script](VIDEO-SCRIPT.md) only |
| AI-use statement | signed by both members | upload | both | [draft](AI-USE-STATEMENT.md) |
| Repository README | build, load, run, known limits | repo root | A | written 2026-11-03; review before submit |

**"Binaries" note.** The project distributes source because Linux refuses a
module whose `vermagic` does not match the running kernel; a `.ko` built for
`7.0.0-1012-aws` will not load on `1013-aws`. Attaching one labeled build to a
Release satisfies the wording without pretending it is portable, and the report
explains the constraint.

## 1a. Inputs still needed

- [ ] **The IEEE report template** (`report-template-a4.docx`). It is not in
      this workspace; fetch it from the module page before formatting. Drafting
      can proceed in plain text, but the final page count depends on the real
      template.
- [ ] The marker's dropbox link and the exact file-naming convention.
- [ ] A GitHub remote and collaborator access.

## 2. Pre-submission verification

Run these from a **clean clone**, not the working tree.

```sh
git clone <repo> /tmp/submit && cd /tmp/submit
make clean && make && make test
make -C tools
bash -n tests/host/run.sh
git status --short            # must be empty
git log --oneline -5
```

Then:

- [ ] The manual is followed by **someone who did not write it**, on a clean VM,
      start to finish, without asking a question.
- [ ] `grep -rn "TODO\|FIXME\|XXX"` in the repository returns nothing that is
      shipped.
- [ ] No `.ko`, `.lime`, `.img`, secret or host IP is committed.
- [ ] `LICENSE` present and compatible with the GPL-2.0 `MODULE_LICENSE`.
- [ ] Report page count checked in **both** Word and PDF; they differ with the
      same content because of font substitution.
- [ ] Every reference has author, title, venue, year and pages; DOIs resolve.
- [ ] No claim in the abstract exceeds the claims-discipline table in the
      [report outline](REPORT-OUTLINE.md).
- [ ] Video: `ffprobe -show_entries stream=width,height -show_entries
      format=duration` reports ≥1920×1080 and 300–600 s; subtitles visible with
      sound off.
- [ ] AI statement signed and consistent with what each member actually did.
- [ ] Both report files are the same content; the PDF is exported from the final
      Word, not from an earlier draft.

## 3. Final week

| Date | Work | Owner |
|---|---|---|
| 24 Nov | Numbers frozen; Table II generated from `results/INDEX.md` | both |
| 25 Nov | Report in the IEEE template; Word and PDF exported | B |
| 26 Nov | Proofread by the person who did not write each section; overclaims cut | both |
| 27 Nov | Video recorded and subtitled; repository README; Release `.ko` | A + B |
| 28 Nov | Clean-clone verification; manual walkthrough; buffer | both |
| 29 Nov | Submit; keep the confirmation receipts | both |

## 4. Traps

- **Page count.** The IEEE template's two columns and 10 pt text make an
  overlong draft look shorter in Word than in PDF. Check the PDF.
- **The proposal and the code are one project, two mechanisms.** The proposal
  (PA-G8) is the anti-forensics tool; the code moved the detector from userspace
  eBPF into a kernel module. State that move once in the introduction so a
  marker comparing the proposal to the code sees the same intent, only a form
  change.
- **"Defeats all tools"** never appears unqualified. The coverage table is the
  claim.
- **A failed run is a result.** If a tool could not be exercised, the report
  says which and why; it does not omit the row.
- **The video is evidence, not marketing.** The control run is the segment that
  proves the claim; cut anything else first.
- **Do not commit the dump images.** They are large and may contain host data;
  the hashes and the secret's grep counts are the evidence.

## 5. Sign-off

| Item | Checked by | Date |
|---|---|---|
| Repository builds from a clean clone | | |
| Manual followed by a non-author | | |
| Report numbers match `results/` | | |
| Video length, resolution, subtitles | | |
| AI statement signed | | |
| Both report formats uploaded | | |
