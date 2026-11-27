# Report outline — IEEE conference format

**Status:** draft plan, 2026-11-03. Target 6–10 pages including references;
aim for 9. Word and PDF must both be submitted, and the template is the one
supplied with the assignment — do not deviate from it.

This outline fixes the argument, the page budget and the evidence each claim
needs **before** the evaluation runs, so the runs produce the tables rather than
the tables being assembled from whatever the runs happened to show.

**Draft prose for §§1–4 is in [REPORT-DRAFT.md](REPORT-DRAFT.md).** The outline
remains the plan for what is still missing, and the place where the evidence
each claim needs is recorded.

---

## Working title

Option A: *Volatile Tripwire: Deceiving Live Memory Acquisition in the Linux
Kernel.*

Option B: *Preventing Successful Volatile-Data Acquisition: A Kernel-Level
Deception and Concealment Approach.*

A is more concrete and names the mechanism. Use A unless the marker's framing
pushes toward B.

## Thesis, in one sentence

A loadable Linux kernel module can make in-guest memory acquisition **succeed**
while returning structurally plausible but worthless data, attribute the
attempt, and — when concealed — remove the examiner's reason to retry; the
contribution is the measured pairing of kernel-export detection with a
deceptive response, not any single hook.

## Abstract skeleton (150–200 words, five sentences)

1. Volatile data is the most perishable evidence, and in-guest acquisition tools
   are the standard way to take it.
2. Existing detection either observes interfaces the strongest collectors never
   touch, or blocks them and reveals itself.
3. We present a kernel module that observes acquisition as a set of **routes**,
   confirms it with a content canary, and rewrites the exported bytes at the
   page-copy primitive so the collector's own output is self-consistent junk.
4. Against LiME, AVML and path-based readers on kernel `<version>`, the module
   detected `<n>/<m>` runs, contained `<n>/<m>` dumps (planted secret absent,
   size and format intact), with `<x>`% overhead and p95 latency `<y>` ms; the
   same run with the hook disabled leaked the secret, which is the control.
5. The limits are stated: a known-content validation detects the deception, and
   DMA, hypervisor and inlined direct-map copies are out of reach.

Numbers are placeholders until P5. Do not write the abstract before the
evaluation is frozen; write it last, from the numbers.

---

## Page budget

| Section | Pages | State |
|---|---|---|
| Abstract | 0.2 | skeleton above |
| 1 Introduction | 1.0 | writable now |
| 2 Background and related work | 1.5 | writable now |
| 3 Threat model and scope | 0.6 | writable now |
| 4 Design | 1.8 | writable now |
| 5 Implementation | 1.2 | writable after P1 merge |
| 6 Evaluation | 1.8 | waits for P5 |
| 7 Discussion and limitations | 0.7 | writable now |
| 8 Conclusion | 0.2 | last |
| References | 0.8 | citation plan below |
| **Total** | **~9.0** | |

If it overruns, cut §2 first (it is the most compressible), then §5's hook table
into a figure. Never cut §7.

---

## Section plans

### 1. Introduction (1 page)

- Volatile data is not one thing: RAM, process memory, process metadata,
  network state, kernel state. Table 1 of the final design is the source.
- The motivating result, stated as prior work of this project: a userspace
  eBPF detector measured on EC2 caught AVML but **did not catch LiME**, because
  LiME copies RAM inside the kernel and never touches a watched path.
- Why detection alone is insufficient here: blocking is visible, and a visible
  block tells the examiner to try another route.
- Contributions, four bullets:
  1. Acquisition modelled as routes with observable phases, not as a tool list.
  2. A confirmation rule based on content (canary) rather than volume.
  3. Deception at the read primitive, ordered so the collector's digest stays
     self-consistent.
  4. A measured evaluation against real tools with a control run, and a named
     list of what the tool cannot do.

### 2. Background and related work (1.5 pages)

Four paragraphs, not a catalogue:

- **Acquisition:** Latzo et al.'s taxonomy [ref] for method space; LiME and AVML
  as the tools that matter; LEMON for the eBPF route.
- **Detection:** Tracee's TRC-1021 already detects readable `/proc/kcore`
  opens; provenance systems (CamFlow) show correlation is valuable; eBPF
  rootkit detection is established. Say plainly what is **not** novel — the
  novelty table is the defence.
- **Anti-forensics and deception:** the SoK; DecMS and MAYAVI as prior
  deception; the canary/honeytoken patents; the gap is the pairing with a
  kernel export primitive.
- **Concealment:** cross-view detection (Nagy et al.) is the published
  countermeasure; this is why partial concealment is worse than none.

End with a two-column table: "Prior art" / "What this work adds" — four rows max.

### 3. Threat model and scope (0.6 page)

- Examiner has root; sensor loads first; kernel not hostile.
- The claim is **prevent successful acquisition**, not prevent the attempt.
- Out of scope, named: DMA/Thunderbolt/PCIe, hypervisor snapshot, firmware/SMM,
  cold boot, inlined direct-map copies, CPU registers.
- The five-minute examiner model from design §3, compressed to a sentence.

Putting the limits here, early, is deliberate: it makes §6's numbers read as
evidence for a bounded claim instead of an overclaim waiting to be caught.

### 4. Design (1.8 pages)

- **Routes, not tools.** One paragraph; the coverage table is Table I.
- **Architecture** (Fig. 1): hooks → attribution → signals → policy → response
  → evidence. The policy layer is pure C and unit-tested off-host; say why that
  matters when the sensor needs a kernel to run.
- **Signals:** content confirms; boundary records an attempt; context never
  confirms. The 2-of-3 rule is retained only as context and why it was demoted
  (base-rate argument, one sentence with a citation).
- **Attribution** (Fig. 2 optional): four questions, `sprint_symbol` as the only
  exported resolver on the target, unknown recorded as unknown.
- **Deception:** the digest-ordering argument is the technical centrepiece.
  Explain that rewriting at the export wrapper (`kernel_write`) leaves the collector's sidecar hash
  computed over real bytes, so the file proves tampering; rewriting one layer
  earlier makes the hash cover the junk. Include the constraint table (size,
  format, digest, content, variation, timing, containment).
- **Concealment:** all-or-none, the cross-view counter, and the go/no-go.

### 5. Implementation (1.2 pages)

- Hook table: symbol, mechanism, job, required/optional. Put it in the paper as
  a compact table; the full inventory stays in the repository.
- The capability manifest: a blind sensor must not read as a clean host.
- Canary: 32 random bytes in an order-0 page, planted before any hook arms.
- Decoy corpus: four page classes, per-acquisition seed; say what it is not
  (not indistinguishable from real memory).
- Build and portability: source-distributed, vermagic, the kernel refuses a
  prebuilt `.ko`; one sentence each. This is a real engineering point, not an
  excuse.

### 6. Evaluation (1.8 pages)

- **Protocol:** kernel and `uname -r`; 10 runs per case; randomised order;
  fresh state; ground truth is the fixture and the planted secret, never the
  alert; every run's commands and logs retained.
- **Cases:** positives — LiME (disk, TCP, `compress=1`), AVML, `dd if=/dev/mem`,
  `/proc/kcore` reader, `gcore`, `process_vm_readv`, fixture, `/proc` sweep.
  Negatives — `ps`/`top`, `systemd`, package install, backup, compile,
  hibernation where enabled, `kexec`, failed module loads.
- **Table II — detection and containment:** tool, route, runs, detected,
  contained, latency. The containment column is the one that matters.
- **The control run:** same dump with the hook disabled, secret present. This
  single row is what makes the containment claim causal; describe it in prose,
  not as a footnote.
- **Table III — cost:** overhead on a named benchmark, load/unload stability,
  lost events.
- **Comparison:** Tracee's rule (scope-matched), the earlier userspace detector,
  and a coverage-only baseline. Do not claim to beat a platform; compare the
  specific rules.
- **Negative results:** report the false positives that occurred, especially
  `needrestart`-class behaviour, and the compressed-LiME gap.

### 7. Discussion and limitations (0.7 page)

The design §10 list, in prose, with the two that a marker will test:

- A validation-aware examiner can detect tampering — they cannot get the memory,
  but they know. Say it in the sentence that states the deception claim.
- Direct-map, inlined copies are invisible at every stage. This is a property of
  in-guest observation, not a missing hook.

Then: what a defender should do with the tool (authorized collection, incident
response), and the dual-use/authorization statement.

### 8. Conclusion (0.2 page)

What was built, what was measured, what remains. No new claims.

---

## Figures and tables

| ID | Item | Source | When |
|---|---|---|---|
| Table I | Coverage: route × response × status | design §5 | now |
| Fig. 1 | Architecture, four layers | design §6 | now (draw) |
| Fig. 2 | Export deception: where the rewrite happens and the digest ordering | design §7 | now (draw) |
| Table II | Detection and containment by tool | evaluation runs | P5 |
| Table III | Overhead, latency, stability | evaluation runs | P5 |
| Table IV | Prior art vs this work | literature review §novelty | now |
| Table V | Hook inventory: symbol, mechanism, job, required/optional | source at submission | P1 merge |

Two figures is enough for a 9-page paper. Do not add a screenshot of `dmesg`;
put the record format in a short listing instead.

---

## Claims discipline

Every claim in the abstract, introduction and conclusion must appear here with
its evidence. If it has no evidence, it does not go in the paper.

| Claim | Evidence | State |
|---|---|---|
| Detects acquisition on covered routes | Table II | pending P5 |
| Deception contains the dump | Table II, containment column + control run | pending P5 |
| The collector's digest stays valid | source reading of LiME + a dump that passes its sidecar check | pending P3 |
| Overhead is bounded | Table III | pending P5 |
| Attribution names the task and session | host records from C1/C2 | pending host |
| Concealment works (if shipped) | cross-view checklist run | pending P4 |
| Known-content validation defeats deception | a deliberate negative test | pending P5 |
| DMA/hypervisor are out of scope | argument, no experiment | now |

---

## Citation plan

Twelve references; nine peer-reviewed (75%), three tool/standard sources. Full
IEEE entries for the first six are already in the proposal
([`../Forensics Proposal.docx`](../Forensics Proposal.docx)).

| # | Source | Supports | Status |
|---|---|---|---|
| 1 | Stüttgen & Cohen, *Anti-forensic resilient memory acquisition*, DFRWS 2013 | acquisition vs anti-forensics framing | full citation in proposal |
| 2 | Stüttgen & Cohen, *Robust Linux memory acquisition with minimal target impact*, DFRWS 2014 | why path-only detection cannot cover every method | full citation in proposal |
| 3 | Pasquier et al., *Practical whole-system provenance capture*, SoCC 2017 | correlation over isolated syscalls | full citation in proposal |
| 4 | Vömel & Stüttgen, *An evaluation platform for forensic memory acquisition software*, DFRWS 2013 | independent ground truth, correctness metrics | full citation in proposal |
| 5 | Latzo, Palutke & Freiling, *A universal taxonomy and survey of forensic memory acquisition techniques*, Digital Investigation 2019, doi 10.1016/j.diin.2019.01.001 | method taxonomy; correctness attack vocabulary | DOI verified 2026-09-25 |
| 6 | Nagy et al., *Hidden modules*, DFRWS US 2025 | cross-view detection; concealment is all-or-none | resolve page/DOI |
| 7 | *Hi-Fi*, ACSAC 2012, doi 10.1145/2420950.2420989 | attribution cannot be done at the syscall layer | resolve pages |
| 8 | King & Chen, *Backtracking intrusions*, TOCS 2005, doi 10.1145/1047915.1047918 | causality/attribution background | resolve pages |
| 9 | Chen et al., *CLARION*, USENIX Security 2021 | namespace/container attribution | resolve pages |
| 10 | LEMON, DFRWS EU 2026 | eBPF acquisition route | resolve volume/pages |
| 11 | LiME source, `src/main.c`, `src/disk.c`, `src/tcp.c` | the collector's actual path; the digest question | tool source, accessed date |
| 12 | Tracee TRC-1021 / `__kernel_write` event docs | what is prior art, scope-matched comparison | tool docs, accessed date |

Also cite AVML's source for the path-reader case if room allows (tool source).
Do **not** cite Wikipedia, blogs, or GitHub issues as evidence for a technical
claim; the literature review's link list is a research trail, not a reference
list.

---

## The proposal → code evolution — state it in §1, once

The submitted proposal (PA-G8) already specifies **00ps** as a stealth-oriented
anti-forensics tool that poisons acquisition. The only thing that changed
between the proposal and this report is the **mechanism**: the prototype was a
userspace eBPF detector; the deliverable moved into the kernel. Do not hide the
form change and do not over-apologise. One sentence does the work:

> The proposal specified 00ps as an anti-forensics tool that detects and poisons
> volatile-data acquisition; the implementation moved that detection from a
> userspace eBPF program into a kernel module so it could observe kernel-module
> acquisition such as LiME.

Then continue with the work as it stands. The marker can follow a stated
evolution; they cannot follow a silent one.

---

## Writing schedule

| Date | Work |
|---|---|
| 21 Nov | §1–§4 drafted from the design docs; Tables I and IV; Figures 1–2 |
| 22–23 Nov | §6 written from frozen numbers; Table II and III generated from `results/` |
| 24 Nov | Abstract, §7, §8; captions; reference list resolved |
| 25 Nov | IEEE template applied; page count checked; Word and PDF exported |
| 26 Nov | Proofread by the person who did not write the section; fix overclaims |
| 27 Nov | Final check against this outline; submit copy held for the 29th |

## Risks in the writing

- **Overclaim.** The phrase "defeats all tools" must never appear unqualified.
  Use "all tools on the covered routes" and point at Table I.
- **Page overflow.** The related-work section will try to grow. Cut it, not the
  limitations.
- **Numbers not ready.** If P5 slips, the paper reports the cases that ran and
  says which did not; it does not invent a rate.
- **Proposal mismatch.** Handled once, in §1, as above.
