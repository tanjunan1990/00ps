# Project plan — 3 November to 29 November 2026

**Deadline:** Sunday 29 November 2026.
**Design:** [`superpowers/specs/2026-11-03-final-design.md`](superpowers/specs/2026-11-03-final-design.md).
**Team:** two people (referred to here as A and B; fill in names).
**Time actually available:** assume 15 productive days across the two of you, not
26. Other modules exist.

This plan replaces the undated six-stage sketch in `PLANNING.md`. The stages are
still the right order; they now have dates, owners and a cut line.

---

## Status, 2026-11-16

| Phase | State |
|---|---|
| P0 freeze and consolidate | **done** — one repo, docs committed, v0.5 archived, pushed |
| P1 merge and build | **done** — readv family, task-mem alias, builds on the host |
| P2 path routes | **done for AVML and gcore** — 3/3 AVML, gcore contained after the alias fix |
| P3 export route | **done** — pre-arm, header-preserving rewrite, 3/3 LiME, control runs |
| P4 concealment | **no-go**, provisional (2026-11-16) |
| P5 evaluation | **partial** — 3 paired runs per tool, overhead measured; ten-repetition matrix not run |
| P6 deliverables | report built (6 pp A4), manual drafted, video script ready; template and recording outstanding |

The date-based phases below are kept for the plan's logic; the state above is
what is actually true.

## Ground rules

1. **One repository, one spine.** `ja-poc` becomes the deliverable repository.
   `wf-new-poc` is harvested and archived; `code/` stays as the historical
   userspace tool and is linked from the report, not shipped as the solution.
2. **Every report claim maps to a coverage row and a run in `results/`.** If it
   has no run, it is written as future work.
3. **Host access is the critical path.** Book it on day 1, not the week before
   the deadline.
4. **The report is written continuously.** A section per week, not a sprint at
   the end. Draft numbers are replaced by measured ones.
5. **No scope expansion after 20 November.** Anything new goes to "future work".

---

## Phases

| Phase | Dates | Outcome | Owner |
|---|---|---|---|
| **P0 Freeze and consolidate** | 3–5 Nov | One repo, one design, doc debt paid, both people agreed | both |
| **P1 Merge and build** | 6–10 Nov | v0.5 mechanics in the spine; builds on the host; 39+ unit tests green | A |
| **P2 Path routes on the host** | 11–15 Nov | Deception validated for `/proc/kcore`, `/dev/mem`, `/proc/<pid>/mem`, `readv`/splice; decoy corpus v1 | A + B |
| **P3 Export route** | 16–19 Nov | LiME disk-mode dump contains no real secret; digest ordering verified; network export detected | A |
| **P4 Concealment go/no-go** | 20 Nov | Either a concealed build or a documented visible one — not a half-hidden one | A + B |
| **P5 Evaluation** | 21–24 Nov | Full matrix, numbers frozen, figures produced | B |
| **P6 Deliverables** | 25–27 Nov | Report (docx + pdf), user manual, video, AI statement | both |
| **Buffer** | 28 Nov | Integration, re-run a failing case, package | both |
| **Submit** | 29 Nov | — | both |

Concealment (P4) runs inside P2–P3 as a branch, not as a separate phase with
its own days. The 20 November date is a decision point, not a start date.

---

## P0 — Freeze and consolidate (3–5 Nov)

**Decision meeting, 30 minutes, both people.** Agenda, in this order:

1. Accept the spine (`ja-poc`) and the harvest-then-archive of `wf-new-poc`.
2. Accept "deceive memory, detect the rest".
3. Accept the concealment go/no-go.
4. Split ownership A/B and agree the two branch names.
5. Pick the project name used everywhere: **Volatile Tripwire**, module
   `tripwire_lkm`. "vestige" is retired from report and repo naming.

**Then, in the repository:**

- [x] Commit the pending doc consolidation properly: `git add docs/HISTORY.md`
      **before** committing (done 2026-11-03, `babbc98`).
- [x] Fix the stale status paragraph in `docs/REQUIREMENTS.md` (done, and the
      2026-11-03 decisions recorded below it).
- [x] Add `PROJECT-PLAN.md` and the final design to `docs/README.md`.
- [ ] Create the GitHub repository for the deliverable, push `main`, add B as a
      collaborator. `ja-poc` currently has **no remote**; the assignment
      requires one. **Blocked: needs a remote and credentials.**
- [x] Tag `v0.1-p1` so the pre-merge state is recoverable.
- [x] Archive `wf-new-poc` on branch `archive/wf-v0.5`, tag `archive-wf-v0.5`,
      with a README that credits what it contributed and records what it lacked.
- [x] Copy the proposal and the old tool's evaluation notes into `docs/history/`.

The decision meeting is the one P0 item that cannot be ticked by working on the
repository; it is recorded here as outstanding until both people confirm.

**Exit:** one repository, one design document, both people named on the
decision, remote reachable.

---

## P1 — Merge and build (6–10 Nov)

Harvest from `wf-new-poc/tripwire_lkm.c`, adapting to the spine's layers — do
not paste the file in.

- [ ] `d_path`-based channel identification, replacing string matching. This
      closes relative paths, symlinks, `dirfd` opens and bind mounts.
- [ ] Binding by `struct file`, not by fd number, released at `__fput`.
      This closes `dup()`, fork inheritance and re-open.
- [ ] `readv` / `preadv` / `preadv2` in the poison family.
- [ ] `splice` / `sendfile` diversion on a bound fd.
- [ ] `process_vm_readv` detection (detect only).
- [ ] io_uring read path where the headers allow it; compile out with a
      load-time notice where they do not.
- [ ] Wire every new hook into the capability manifest with required/optional
      classification.
- [ ] Build green against the target headers; `make test` green; no warnings
      from project source.

**Exit:** the module builds, loads and unloads on the host; the manifest names
every hook.

---

## P2 — Path routes on the host (11–15 Nov)

- [ ] Run the existing C1–C8 matrix against the merged tree; fix what fails.
- [ ] Add cases for `readv`, `dup`, relative-path open, and `process_vm_readv`.
- [ ] Decoy corpus v1 (§7.3): four page classes, per-acquisition seed.
- [ ] Measure the corpus against a real LiME image: entropy, ASCII ratio,
      zero-page fraction. Record in `results/`.
- [ ] Containment test: plant a 64-byte secret in a file, force it into page
      cache and process memory, acquire, grep. It must be absent.
- [ ] Negative controls: `ps`, `top`, package install, backup, compile — the
      host must behave normally.

**Exit:** a userspace collector gets a full-size, format-valid, secret-free dump;
the host is unbroken.

---

## P3 — Export route (16–19 Nov)

- [ ] Verify, in LiME source, where `digest=` is computed relative to the write.
- [ ] Hook the page-copy primitive; rewrite the collector's destination buffer
      after the copy and before the digest.
- [ ] Gate on a confirmed classification. Detect-only remains the default until
      the case matrix is green.
- [ ] LiME disk-mode run: dump is format-valid, full-size, secret-free.
- [ ] LiME TCP-mode run: detected and recorded (deception is P2+ scope; do not
      promise it).
- [ ] Failure test: with the hook disabled, the same dump *does* contain the
      secret. That is the control that proves the hook is what did the work.

**Exit:** the motivating case — LiME was not caught — is now caught and
contained, with a control run proving it.

---

## P4 — Concealment go/no-go (decision 20 Nov)

- [ ] Branch `concealment`, four days maximum.
- [ ] Close, in order: `/proc/modules`, `/sys/module`, `dmesg`, taint.
- [ ] Attempt: kallsyms and `/sys/kernel/debug/kprobes/list`.
- [ ] Authenticated status read, or accept losing concealment.
- [ ] **20 Nov decision:** if the ordinary vectors are not all closed, ship the
      visible build and write the limitation. Do not ship a half-hidden module.

**Exit:** one of two builds, chosen deliberately and recorded.

**Decision 2026-11-16 (provisional): no-go.** Concealment is not built; the
visible build ships and the report states the limitation. Revisit at the
20 November review only if the report, manual and video are already on
schedule.

**Revisit 2026-11-27: superseded by D4.** Stealth is in scope as a measured,
all-or-none phase; the visible build remains the fallback if the live surfaces
are not all closed. See `REQUIREMENTS-POC.md` §5.7/§5.8 and
`STEALTH-RESEARCH.md`.

---

## P5 — Evaluation (21–24 Nov)

- [ ] Freeze the metric targets from the design §11 **before** the runs.
- [ ] 10 runs per positive case, 10 per negative, randomised order.
- [ ] Tools: LiME (disk, TCP, compress), AVML, `dd`, `gcore`,
      `process_vm_readv`, fixture, `/proc` sweep.
- [ ] Record: detection, containment, latency, overhead, crashes, lost events.
- [ ] Produce the report's two tables and one figure from `results/`, not by
      hand.
- [ ] Re-run any case that failed once; report the rate, not the best run.

**Exit:** numbers frozen and traceable to logs.

---

## P6 — Deliverables (25–27 Nov)

- [ ] Report, IEEE conference template, 6–10 pages, Word **and** PDF.
- [ ] At least 10 references, 70% journal/conference. Start from
      `LITERATURE-REVIEW.md`; the proposal's six references are already
      reputable.
- [ ] User manual: install, load, parameters, reading the status, known
      limitations. Test it on a clean VM.
- [ ] Video, 5–10 minutes, 1920x1080, subtitled: load, LiME run, worthless
      dump, record shown, negative control.
- [ ] Generative-AI statement.
- [ ] README at the repository root with build and run instructions.

**Exit:** every item on the assignment's deliverable list exists.

---

## Cut lines, in order

Cut from the top. Never cut from the bottom.

1. Concealment (P4) — biggest risk, least provable. Cut first.
2. eBPF attempt detection — document as a gap.
3. `kernel_sendmsg` detection — document as a gap.
4. Tool count in evaluation: 4 tools to 3.
5. Runs per case: 10 to 5, but never fewer than 3.
6. Decoy corpus sophistication: four page classes to two.
7. **Never cut:** host validation, the containment test with its control,
   the negative cases, the report.

---

## Deliverables checklist

| Deliverable | Due | Owner | State |
|---|---|---|---|
| Source + manual on GitHub | 29 Nov | A | not started |
| Report, Word + PDF | 29 Nov | B | not started |
| Video, FHD, subtitled | 29 Nov | B | not started |
| AI-use statement | 29 Nov | both | not started |
| Evaluation logs | 24 Nov | B | not started |
| Demo script | 27 Nov | both | not started |

---

## Risks

| Risk | Likelihood | Response |
|---|---|---|
| Host access lost or delayed | high | Book EC2 on day 1; keep a local VM image; Docker compile check as a floor |
| Concealment destabilises the kernel | high | Go/no-go on 20 Nov; visible build is a valid outcome |
| Two people editing the same file | high | A owns the module, B owns harness/docs; merge daily, never a week |
| "Defeat all tools" pulls scope wider | high | The coverage table is the contract; anything outside it is future work |
| Report written at the end | medium | One section per phase, reviewed by the other person |
| Merge loses B's work | medium | Tag `archive/wf-v0.5` before touching anything |

---

## Definition of done

1. Builds and loads on the named kernel; `make test` green; no project warnings.
2. The host matrix passes, with the containment control.
3. A real LiME disk dump is full-size, format-valid, and contains no planted
   secret; the same run with the hook disabled does contain it.
4. The report's numbers match `results/` exactly.
5. The manual works on a clean VM, followed by someone who did not write it.
6. Every coverage row is labelled delivered, planned or unobservable.
