# REQUIREMENTS — POC phase: LiME + AVML physical-memory acquisition

**Status:** v2 — scope decided 27 November 2026; committed. This is the phase reference.
**Decisions of record:** D1 `gcore`/`ptrace` out; D2 source scrub in, after the
filler; D3 plausible filler in, first.
**Deadline:** 29 November 2026.
**Relationship to existing docs:** this file fixes the *phase scope*. The
long-form design remains `docs/REQUIREMENTS.md`; test status remains
`docs/REQUIREMENTS-MATRIX.md`. Where this file and the 00ps table or the matrix
disagree **for this phase**, this file wins; conflicts are listed in §9.

**How to use this file.** Read §2–§4 before writing code or a claim. A route is
either in §3 (required, testable, claimable) or in §4 (declared out, with a
reason). The "Optional" line below §4 names existing extras that carry no
requirement and no claim. When a run lands, update the status column and add
the run directory under `results/`; do not edit the requirement to match a
result. Update this file in the same commit as the code it scopes, and add a
line to §11.

---

## 1. What this phase is

A loadable x86-64 kernel module that **detects** physical-memory acquisition by
**LiME** and **AVML**, **contains** it so the sensitive artifact is not in the
collector's output, **makes the output plausible** (not obviously synthetic),
and then, for the LiME route, **removes the artifact from live RAM** as well.

The adversary is root in the guest; the module is visible and unloadable. The
setting is an authorised lab host (GCP `df-proj`, kernel `7.0.0-1014-gcp`).
Concealment and persistence are not claimed.

**Why this scope.** LiME and AVML are the two tools the module is graded on, and
they cover the two primitive classes that matter on Linux: kernel-module export
(LiME) and userspace `/proc/kcore` read (AVML). Narrowing to these two is what
makes the phase finishable and every claim defensible.

---

## 2. Decisions of record

### D1 — `gcore` / `ptrace` are **out**

`gcore` copies **one process's memory**; LiME and AVML copy **all physical
RAM**. Neither LiME nor AVML uses `gcore` or `ptrace` — LiME is a kernel module,
AVML reads `/proc/kcore`. They are different objects and different mechanisms.
The existing code for them may stay, but it is **not a requirement, not tested,
and not claimed**. The `ptrace PEEK` claim is withdrawn (it is unreliable: 50%
of calls still return real bytes).

### D2 — Source scrub is **in scope**, sequenced after the filler

The goal is: after a capture, the secret is gone from **both the dump and live
RAM**. This is phase 2, after the filler. It is split by route:

- **LiME (required):** the copy hook sees the source chunk as it is copied, so
  the module can overwrite it. Must be identity-gated (see §5.4).
- **AVML (stretch):** the read hook sees only the finished copy in AVML's
  buffer; the source page must be located through `/proc/kcore`'s mapping. This
  is a second, harder mechanism. If it cannot be finished safely, the dump is
  still clean and the limitation is recorded — it is not faked.

### D3 — Plausible filler is **in scope**, and goes **first**

The current filler is random noise: entropy 8.0 vs a real ~1.2–3.0, zeros 0.4%
vs 40–90%, and a compressed dump 2.2× the real size. This is the project's own
recorded FAIL (R-DEC-5 and R-DEC-10; R-DEC-6 is re-scoped in §5.3). It is safe
(it only changes the copy handed to the tool), measurable, and fits the time. It
ships before the scrub.

**On "low entropy".** The target is not a single low number: a real dump is
mostly zeros (very low entropy) plus used pages (moderate), so the global score
is ~1.2–3.0 and the low-memory window is ~1.2. The filler must **match the real
profile**, not flatten it: keep all-zero chunks zero, fill non-zero chunks with
plausible text/data. That lowers entropy where a real dump is low and fixes the
compressed size at the same time. The bands are in §5.3.

---

## 3. In scope (required, claimed)

| # | Route | Why |
|---|---|---|
| 1 | LiME disk: `format=lime`, `compress=0/1`, `digest=` optional | primary kernel-module export |
| 2 | LiME TCP: `path=tcp:`, `format=lime` | same module, `kernel_sendmsg` |
| 3 | AVML: default `/proc/kcore` source, userspace write | primary userspace physical-memory path |
| 4 | Detection + attribution for 1–3 | the "detect common tools" half |
| 5 | Plausible output (filler) | the remaining deception gap; **first work item** |
| 6 | Source scrub for LiME (and AVML as a stretch) | "gone from RAM and dump"; **second work item** |
| 7 | Stability, unit tests, evidence discipline | quality bar |

## 4. Out of scope (declared, not a failure)

| # | Out | Reason |
|---|---|---|
| O1 | `gcore`, `ptrace PEEK`, `process_vm_readv` | process memory, not physical RAM; not used by LiME/AVML |
| O2 | LEMON, emd (eBPF) | different observation point; see §6 |
| O3 | Linpmem / `pmem` (ioctl) | different driver interface |
| O4 | `/dev/crash` | device absent on this image |
| O5 | `/dev/mem` beyond ~1 MiB | `STRICT_DEVMEM` stops it; no full-RAM run is possible here |
| O6 | kdump | second kernel; sensor is not in the capture kernel |
| O7 | hibernation / swap | offline artifact; no hooked live read |
| O8 | DMA / hypervisor / cold boot | below the kernel's observation point |
| O9 | Stealth / concealment, persistence | recorded no-go; not this phase |
| O10 | Preloaded-collector ordering (collector already running when 00ps loads) | 00ps is packaged to start before any collector; the measured ~20–24 MiB prefix and ~1.68 GB tail stay recorded as an out-of-scope leak |

**Optional (existing code may remain, not required, not claimed):** `dd`/`cat`
on `/proc/kcore` (same primitive as AVML) and fmem. They may stay as extras; they
do not carry a requirement and must not inflate coverage.

---

## 5. Requirements

Legend: **MET** measured and passing · **PARTIAL** measured, criterion missed or
single run · **FAIL** measured, criterion missed · **NOT TESTED** no run.

### 5.1 Detection and attribution

| ID | Requirement | Acceptance | Status |
|---|---|---|---|
| P-DET-1 | Detect LiME (module load, `copy_mc_to_kernel`, `kernel_write`, `kernel_sendmsg`) and AVML (`/proc/kcore` open and read family; the userspace write itself is not hooked) | run each tool; a `tripwire:` record with route and `task=` | MET |
| P-DET-2 | Confirm by content, not volume: the per-load canary appears in the export | control dump contains the canary; deployed record `confirmed=1 content=present` | MET |
| P-DET-3 | Attribute: owner, task, session, namespaces; unknown recorded as unknown | records inspected; no guessed fields | MET |
| P-DET-4 | No confirmation on ordinary activity | negative set: zero `confirmed=1` | PARTIAL — C4/C7 pass; the N-* set is empty (matrix R-DET-5) |

### 5.2 Containment (control + deployed, secret absent)

| ID | Requirement | Acceptance | Status |
|---|---|---|---|
| P-CON-1 | LiME disk: secret absent; size equal; 6 ranges; `EMiL` intact; `digest=` sidecar == image SHA-256 | control/deployed pair, same secret, `loud=0` | MET (110 s; sidecar match) |
| P-CON-2 | LiME TCP: secret absent; size equal; 6 ranges; header intact | control/deployed pair | MET |
| P-CON-3 | LiME `compress=1`: secret absent; zlib valid; decompressed SHA-256 == sidecar | full run, no 1 GiB cap | MET (two full runs: ≈720 s and 699 s, 8.59 GB, sidecar match). **Conflict:** the 26 Nov sweep records a wedge; re-test before the final claim |
| P-CON-4 | AVML: secret absent; `EMiL` valid; no host crash | control/deployed pair | MET |
| P-CON-5 | Response must not require `block_modules=1`; default is `block_modules=0` | defaults; both tools load | MET |
| P-CON-6 | Ordinary in-scope use is not disturbed | negative cases | PARTIAL |

**Containment definition.** `CONTAINED` requires a control that found the
secret and a deployed run that did not, with the tool completing and the output
format valid. An entropy-only result is **not** containment.

### 5.3 Plausibility — **first work item (D3)**

| ID | Requirement | Acceptance band | Status |
|---|---|---|---|
| P-DEC-1 | Full-image zero fraction matches control | 40–47% (full image 43.2%; the 8 MiB low-memory sample is 89.8%) | FAIL |
| P-DEC-2 | Entropy at +1 MiB after the header matches control | 1.0–1.4 | FAIL |
| P-DEC-3 | Full-image entropy matches control | 2.7–3.3 | FAIL |
| P-DEC-4 | `compress=1` output size matches control | 3.75–4.14 GB (ratio 0.44–0.48) | FAIL |
| P-DEC-5 | Per-page deflate-ratio histogram matches control | KS < 0.1 | NOT TESTED — metric proposed; the uniform-random filler is expected to fail once measured |
| P-DEC-6 | Two runs differ in content; size is set by the collector and matches the control; class mix within ±2% | SHA differs; size equal; mix ±2% | PARTIAL — content differs; mix not measured. Matrix R-DEC-6's "identical size" basis is the collector's layout, not the filler; re-scope that row |
| P-DEC-7 | No sensitive marker, canary, or suspicious string in output | 0 hits | PARTIAL |
| P-DEC-8 | Format preserved: `EMiL`, 6 ranges, digest/sidecar, zlib | unchanged | MET |

**Filler rules (binding).**
- Exact all-zero chunks pass through unchanged; never fabricate partial chunks.
- Never copy real pages into the dump (leaks unrelated secrets, reinserts the canary).
- Per-acquisition seed; no fixed template; no identical pages across runs.
- Compiled-in benign vocabulary only. No `mimikatz`, `meterpreter`, `rootkit`,
  `tripwire`, `PVM-TARGET`, `flag{`, keys, or lab IPs.
- No allocation, file I/O, FP, or sleeping locks in the hook.

### 5.4 Source scrub — **second work item (D2)**

| ID | Requirement | Acceptance | Status |
|---|---|---|---|
| P-SCRUB-1 | LiME: after a capture, the registered secret span is gone from the live page and from the dump | registered-page target re-read after `rmmod` shows 0 copies; dump 0; no oops; 20 repeats | NOT TESTED |
| P-SCRUB-2 | AVML: same for the `/proc/kcore` route | same, using the kcore offset→physical mapping | NOT TESTED (stretch) |
| P-SCRUB-3 | Identity gate: scrub only a page the module pinned at registration (`pin_user_pages(FOLL_WRITE)`, GPL export — verify in the symbol audit), never a page found by content alone | a decoy page with identical bytes but not registered survives | NOT TESTED |
| P-SCRUB-4 | Safety gates: `virt_addr_valid`, `!is_vmalloc_addr`, `pfn_valid`, `!PageReserved`, `!PageSlab`, `!PageHuge`, user-task actor, one record per page, `scrub=0` default | review + run | NOT TESTED |
| P-SCRUB-5 | Scrub after the copy (so the canary still confirms); the current dump is cleaned by the existing destination rewrite | record order in dmesg | NOT TESTED |

**Design constraints (binding).**
- Capture the source at the **copy entry** handler: a kretprobe return `regs->si`
  is advanced by `rep movsb` and is not the source.
- Scrub only the **pinned registered page**; a content scan plus page-flag
  heuristics is not defensible (slab / page table / freed / MMIO / kernel text).
- Residual stated in the report: swap, disk, other aliases, and earlier dumps
  may retain copies.

### 5.5 Safety and quality

| ID | Requirement | Acceptance |
|---|---|---|
| P-SAFE-1 | No oops/BUG/WARNING under in-scope runs | dmesg clean |
| P-SAFE-2 | Load/unload clean; no fd/reference leak | 10 cycles |
| P-SAFE-3 | Policy unit tests | 51 existing + new pass |
| P-SAFE-4 | Host usable after a run | negative set |

### 5.6 Evidence

| ID | Requirement |
|---|---|
| P-EV-1 | Every positive has a control in the same session |
| P-EV-2 | Every claim maps to a run directory under `results/` |
| P-EV-3 | "Unreadable"/"not run" recorded as themselves, never folded into a clean result |
| P-EV-4 | Images hashed and deleted; hashes/sizes retained |

---

## 6. LEMON / eBPF — **OUT**

LEMON (and emd) read memory from an eBPF program via `bpf_probe_read_kernel()`
into a map/ring buffer. Out of scope, not a TODO:

1. **Different observation point.** The read happens inside a BPF program
   through a helper; there is no open/read/export, and the destination is a map
   value, not a buffer.
2. **No response design.** Poisoning a map/ring buffer without breaking the
   verifier or legitimate BPF is unproven; denying `bpf()` program loads is
   blunt, breaks systemd/Cilium/monitoring, and does not contain a loaded
   program.
3. **Zero value for the two named tools.** LiME and AVML do not use eBPF.
4. **Cost.** 1–2+ uncertain days against a 3-day deadline.
5. The matrix already says OUT (R-COV-9); the 00ps `GAP` label is the
   inconsistency. Resolve to **OUT**, with a future-work paragraph. The 26 Nov
   teammate commit keeps them "listed as GAP, outside the target"; this phase
   treats them as OUT, and any remaining `GAP` label must carry "not planned in
   this phase" so it is not read as a task.

`emd` (eBPF) and `Linpmem` (ioctl) are likewise **OUT** for this phase.

---

## 7. Order of work

| When | Work | Gate |
|---|---|---|
| 27 Nov | **D3 filler**: policy + zero-aware/benign filler, all four choke points; offline simulator; unit tests | P-DEC bands met; LiME disk/TCP/compress + AVML still valid; two runs differ |
| 28 Nov | **D2 scrub, LiME**: registration + pinning + scrub at copy return, `scrub=0` default | P-SCRUB-1/3/4/5 pass; no oops; digest still matches |
| 28 Nov (stretch) | **D2 scrub, AVML**: kcore offset→physical mapping | P-SCRUB-2 |
| 29 Nov | full re-validation (LiME disk/TCP/compress/digest, AVML, R1–R5), docx corrections, freeze 18:00 | every claim maps to a run |

If the AVML scrub cannot be finished safely, record it as not done; do not fake
it. The dump is still clean via P-CON-4.

---

## 8. What must change in the 00ps table for this scope

1. **Rows 11–13** — `gcore`/`ptrace`/`process_vm_readv` are **OUT** (process
   memory). If kept as optional, correct them: PEEK is **not** contained (50%
   leak); `block_traces=1` returns **`-EACCES`**, not `-EPERM`; `ATTACH` still
   succeeds.
2. **Row 2** — `CONTAINED` is too strong while the `lseek`-then-`read` 64 KiB
   bypass exists; scope it to "sequential reader" or fix it.
3. **Row 5** — "first 64 KiB byte-identical" is false since `a693edd`.
4. **Row 7** — "64 KiB real prefix" is false after the source rewrite; "one run
   only" is stale.
5. **Row 8** — the table now says `GAP (open)`; two independent full runs
   completed (≈720 s, 699 s, sidecar match), so the wedge is not reproducible as
   written. Re-test on the final build and restore `CONTAINED` if it holds.
6. **Rows 14, 18, 19** — LEMON/emd/Linpmem are **OUT**, not GAP.
7. **"Sizes differ from control"** — false for LiME disk/TCP (identical
   8,586,055,872); true for AVML (+67 MB).
8. **R-DEC-5 and R-DEC-10** — stay **FAIL** until the filler is measured.
   R-DEC-6 is re-scoped in §5.3 (its "identical size" basis is the collector,
   not the filler).
9. **Row 9** — preloaded-collector ordering is **OUT** (00ps starts before any
   collector); the measured prefix/tail leak stays in the result file.
10. **Row 8 (`compress=1`)** — the 26 Nov sweep records a full-run wedge, but
    two independent full runs completed (≈720 s and 699 s, sidecar match). Re-test
    on the final build and record whichever is reproducible; claim neither
    without a run.

---

## 9. Conflicts this file resolves

| Source | Says | This file |
|---|---|---|
| 00ps row 14 | LEMON = GAP | OUT |
| 00ps rows 18–19 | emd/Linpmem = GAP | OUT |
| 00ps rows 11–13 | gcore/ptrace/PVM CONTAINED | OUT (not required); PEEK not contained |
| 00ps row 2 | CONTAINED | sequential-only; `lseek` bypass stated |
| matrix R-COV-9 | OUT | agrees |
| matrix R-DEC-5/6/10 | FAIL | R-DEC-5/10 agree; R-DEC-6 re-scoped in §5.3 |
| `AGENTS.md` | every claim maps to a run | agrees |

---

## 10. Change control

This file is the phase scope. Changes require a one-line note in the commit
message and an update to `REQUIREMENTS-MATRIX.md`. It does not replace
`docs/REQUIREMENTS.md` (design) or `docs/REQUIREMENTS-MATRIX.md` (test status);
it constrains what those may claim for this phase.

---

## 11. Change log

| Date | Change |
|---|---|
| 26 Nov | v1 draft: LiME + AVML scope, LEMON OUT, filler and scrub both deferred. |
| 27 Nov | v2: decisions D1–D3 (gcore/`ptrace` OUT; scrub in scope, after the filler; filler first); preloaded-collector ordering OUT; `compress=1` completion conflict recorded for re-test. |
| 27 Nov | Audit pass: P-DET-1 wording (userspace write not hooked), P-DET-4 → PARTIAL, P-DEC-5 → NOT TESTED, P-DEC-6 re-scoped, P-CON-3 run times corrected, row 8/9 status aligned with the current 00ps table, P-SCRUB-3 symbol-audit note. |
