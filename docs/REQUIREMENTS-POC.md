# REQUIREMENTS — POC phase: LiME + AVML physical-memory acquisition

**Status:** v5 — D5 pre-capture implemented and measured 27 November 2026. This is the phase reference.
**Decisions of record:** D1 `gcore`/`ptrace` out; D2 source scrub in, after the
filler; D3 plausible filler in, first; D4 stealth + dump legitimacy in, measured,
all-or-none; D5 pre-capture live-text concealment in, opt-in experiment, default
off, `B_PRE` only.
**Deadline:** 29 November 2026 for the submission; the stealth phase (D4) is
time-boxed separately and may run past it.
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

The adversary is root in the guest; the module is unloadable. The setting is an
authorised lab host (GCP `df-proj`, kernel `7.0.0-1014-gcp`). **Persistence is
not claimed.** Concealment is claimed only as a measured, all-or-none result
against named analyst bundles on this kernel (D4); no partial concealment ships.

**Use-case boundary (27 Nov).** The analyst-path research
([`ACQUISITION-ANALYST-PATH-RESEARCH.md`](ACQUISITION-ANALYST-PATH-RESEARCH.md))
records the surfaces an analyst controls: the module is visible on the live host
(`lsmod`, `/sys/module/.../parameters`, `dmesg`, taint 12288, kprobe list), the
disk retains the `.ko`, build tree, logs and shell history, and hypervisor
snapshots, cloud NMI crash dumps, PCIe DMA and cold boot bypass the guest
entirely. The dump's structural validity is a second, independent tell. The
stealth phase (D4) measures what can be closed and records the rest; the honest
claim is a **measured S(B) matrix**, never "undetectable".

**D4 scope (27 Nov 2026).** Stealth and dump legitimacy are in scope as a
measured, all-or-none phase. Goal: maximise S(B) for `B_UNPRIV`, `B_ROOT`,
`B_IMAGE`, `B_DISK` on `7.0.0-1014-gcp` and make the dump Volatility-parseable
(L2). Not claimed: `B_OUT` (hypervisor/DMA/kdump/cold boot) = 0; `/proc/kcore`
invisibility for root; L3 expert-indistinguishability; off-host copies; other
kernels. If the live surfaces are not all closed, the visible build ships with
the measured residual (P4 all-or-none rule).

**D5 scope (27 Nov 2026).** A separate, **opt-in** experiment targets the live
text surfaces an analyst reads **before** capture: `lsmod` / `/proc/modules`,
`/sys/module` and its parameters/sections, `dmesg` and the taint read,
`/proc/kallsyms`, `/sys/kernel/debug/kprobes/list`, `/proc/vmallocinfo`, and
process/thread. Call this bundle **`B_PRE`**. The claim is only `B_PRE`: the
named live checks return no sensor marker (the probe's control-relative
criterion), not byte-identical text — a filtered line is left as a blank line.
It is **not** a claim that the load event left no trace. `B_LOG` (`journalctl -k`,
`/var/log/kern.log`, auditd `KERN_MODULE`, GCE serial/Cloud Logging) is written
by kernel code that runs before the module's `init`, and `B_DISK`/`B_OUT`
(`/proc/kcore`, `.ko`, build tree, hypervisor/DMA/cold boot) remain open. The
default build is unchanged and visible; `precapture=1` is explicit, and a
partial arm must fail loudly rather than ship half-hidden. Research:
[`PRECAPTURE-ANALYST-RESEARCH.md`](PRECAPTURE-ANALYST-RESEARCH.md).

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

The old filler was random noise: entropy 8.0 vs a real ~1.2–4.0, zeros 0.4% vs
40–90%, and a compressed dump 2.2× the real size. That was the project's
recorded FAIL (R-DEC-5 and R-DEC-10; R-DEC-6 is re-scoped in §5.3). The
replacement is implemented and measured in §5.3; it is safe (it only changes the
copy handed to the tool) and ships before the scrub.

**On "low entropy".** The target is not a single low number: a real dump is
mostly zeros (very low entropy) plus used pages (moderate), so the global score
is ~1.2–3.0 and the low-memory window is ~1.2. The filler must **match the real
profile**, not flatten it: keep all-zero chunks zero, fill non-zero chunks with
plausible text/data. That lowers entropy where a real dump is low and fixes the
compressed size at the same time. The bands are in §5.3.

### D4 — Stealth and dump legitimacy are **in scope**, measured, all-or-none

**Decision 27 Nov 2026 (supersedes the provisional P4 no-go of 2026-11-16).**
Stealth is in scope as a **measured** property against named analyst bundles on
`7.0.0-1014-gcp`, and the dump must be made **Volatility-parseable (L2)** where
possible. The goal is not "undetectable"; it is a per-bundle S(B) matrix.

- **Live surfaces:** `/proc/modules`, `/sys/module`, `dmesg`, taint, kallsyms,
  kprobes, and the 6.4+ layout structures; close all or record the residual.
- **Logs/disk:** journal, sudo/audit, history, `.ko`/build tree; partial.
- **Dump:** structural exemption + targeted redaction; L2, not L3.
- **All-or-none:** if the ordinary live surfaces are not all closed, the build
  ships visible and the limitation is reported; a half-hidden module is not
  shipped.
- **Not claimed:** `B_OUT` (hypervisor/DMA/kdump/cold boot) = 0; `/proc/kcore`
  invisibility for root; L3; off-host copies; other kernels.

### D5 — Pre-capture concealment is an **opt-in experiment**, `B_PRE` only

**Decision 27 Nov 2026.** The analyst-path research
([`PRECAPTURE-ANALYST-RESEARCH.md`](PRECAPTURE-ANALYST-RESEARCH.md)) shows that
the live text triage happens before capture and that stock collectors run the
taint/dmesg/sysfs checks, not only `lsmod`. It also shows why the load event is
structurally unclosable: `audit_log_kern_module()` and
`module_augment_kernel_taints()` run before `mod->init()`, and journald/auditd/
the serial console keep their copy. Therefore:

- **In scope, measured:** `B_PRE` — the live text surfaces read at triage,
  manual and stock-collector forms. The goal is no sensor marker for each named
  command; a filtered line is left as a blank line, which is recorded as a
  residual rather than presented as byte-equality.
- **Default off:** `precapture=0`; the shipped build is the visible build. The
  experiment is explicit and separate from the default.
- **All-or-none inside `B_PRE`:** if a required surface cannot be armed, the
  load fails loudly; there is no half-concealed mode.
- **Not claimed:** `B_LOG` (journal, kern.log, audit, serial/Cloud Logging),
  `B_DISK` (`.ko`, build tree, history), `B_OUT` (`/proc/kcore`, hypervisor,
  DMA, cold boot), and "undetectable". These are recorded residuals, not gaps
  that a later filter closes.
- **No taint/dmesg contradiction by default:** clearing the taint and filtering
  `dmesg` while the journal still has the loader line is the P-STL-9 anomaly.
  The experiment may measure that mode, but it must report the contradiction
  and must not present it as concealment of the log bundle.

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
| 8 | **Stealth (D4):** live surfaces, logs/disk, measured S(B) | "harder to notice"; all-or-none |
| 9 | **Dump legitimacy (D4):** structural exemption + targeted redaction; Volatility parse (L2) | the photos pass the standard check |
| 10 | **Pre-capture (D5):** live text surfaces `B_PRE`, opt-in `precapture=1` | "not noticed at triage"; measured, default off |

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
| O9 | **Persistence**; and the stealth residuals (`B_LOG`: journal/kern.log/audit/serial, `B_OUT`, `/proc/kcore`, L3, off-host copies) | stealth is in scope as measured (D4) and pre-capture `B_PRE` as an opt-in experiment (D5); these residuals are not claimed |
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

The filler is implemented in `tw_fill.h` (`plausible=1` default): an all-zero
block passes through unchanged, and a non-zero block **keeps its exact zero
map** while only its non-zero bytes are replaced with benign text/pointer/data
runs. Preserving the zero map is what keeps the structural signal an analyst
uses; the content is compiled-in and benign.

**Legitimacy note (27 Nov).** These are first-order **statistical** checks, not
legitimacy. The current whole-image filler is structurally invalid: there is no
real `init_task`/`task_struct`, the corpus itself manufactures the kernel banner
(Volatility found 16,356 copies in the deployed dump vs 2,743 in the control,
with concatenated runs), and the first 64 KiB is real while the rest is
synthetic. The container is valid (LiME headers/ranges/digest) but the content
is not a Linux memory image; `linux.pslist` cannot run on it (and cannot run on
the control either without an exact ISF for this kernel). The evidence, the
L1/L2/L3 framing and the proposed P-FMT/P-LEG requirements are in
[`FAKE-DUMP-LEGITIMACY-RESEARCH.md`](FAKE-DUMP-LEGITIMACY-RESEARCH.md). The only
path to a legitimate image is a design change — leave the structural pages
real and redact only named artifacts (P-LEG-2) — not a better filler.

Measured 27 Nov on two pairs (page cache dropped before each 8.59 GB LiME disk
dump; the earlier absolute bands were state-dependent — see the page-cache
note below):

| Measure | Control | Deployed | Result |
|---|---|---|---|
| full-image zeros | 59% | 58% | within 1 point |
| +1 MiB 64 MiB sample entropy | 3.967 | 3.723 | −0.24 |
| deflate ratio (gzip -6, full image) | 0.2805 | 0.3186 | **1.14× control** (was 1.005×) |
| image size | 8,586,055,872 | 8,586,055,872 | equal |
| `digest=sha256` | n/a | sidecar == image | pass |
| fixture canary page | 99.22% zeros | 99.22% zeros, canary gone | pass |
| AVML +1 MiB zeros / entropy | 52.72% / 4.286 | 55.14% / 4.023 | secret 3 → 0 |
| **LiME `compress=1` size** | **1,367,154,996 B** | **1,204,255,506 B** | **0.881× control** (was 2.19×) |
| **compressed pair full-image zeros / entropy** | 76.19% / 2.614 | 82.14% / 1.884 | order-confounded; see note |
| **compressed pair +1 MiB zeros / entropy** | 81.55% / 1.961 | 81.55% / 1.938 | **match (0.00 pts, 0.023 bits)** |
| **per-page ratio (21,611 pages)** | mean 0.1695 | mean 0.1451 | KS **0.093**; tail differs |

**Page-cache confounder (method note).** Two dumps 20 minutes apart differed by
16 points of zeros (73% vs 57%) with no change to the filler, because the dumps
themselves fill the page cache. The compressed pair shows the same order effect:
the control ran first, its 1.37 GB file sat in the page cache, and the
deployed's cache drop freed it, so the deployed dump saw more free (zero) pages
— 82.14% vs 76.19% full-image — while the +1 MiB window (low memory, unaffected
by the page cache) matches to 0.00 points and 0.023 bits. A full-image pair must
interleave the controls (control, deployed, control) or equalise the cache
state; the +1 MiB window and the compressed size are the order-robust measures.
The absolute bands in v1 (40–47%, 1.0–1.4, 2.7–3.3) were from a different state.

| ID | Requirement | Acceptance | Status |
|---|---|---|---|
| P-DEC-1 | Full-image zero fraction matches a control | within ±3 points | **PARTIAL** — uncompressed 58 vs 59%; compressed full-image 82.14 vs 76.19 (order-confounded); +1 MiB 81.55 both |
| P-DEC-2 | Entropy at +1 MiB (64 MiB sample) matches control | within ±0.5 | **MET** — 3.723 vs 3.967; compressed +1 MiB 1.938 vs 1.961 (0.023) |
| P-DEC-3 | Full-image entropy matches control | within ±0.5 | **PARTIAL** — compressed full-image 1.884 vs 2.614 (0.73, order-confounded); +1 MiB matches |
| P-DEC-4 | Deflate ratio ≤1.2× a control; LiME `compress=1` size | ≤1.2× control | **MET** — 1,204,255,506 vs 1,367,154,996 (0.881×); decompressed sidecars match |
| P-DEC-5 | Per-page deflate-ratio histogram matches control | KS < 0.1 | **PARTIAL** — KS 0.093 passes, but the tail differs: control 8.0% at 0.9–1.1 vs deployed 0%; deployed 21.3% at 0.4–0.8 vs 5.4% |
| P-DEC-6 | Two deployed runs differ in content; size set by the collector | SHA differs; size equal | PARTIAL — seeded per load; not measured across two full runs |
| P-DEC-7 | No sensitive marker or canary in output | 0 hits | **MET** for the fixture page and the planted secret; no broad string scan |
| P-DEC-8 | Format preserved: `EMiL`, 6 ranges, digest/sidecar, zlib | unchanged | **MET** (sidecar == image on the 27 Nov run) |

**Filler rules (binding).**
- An all-zero block passes through; a non-zero block keeps its exact zero map,
  and only its non-zero bytes are replaced. Never fabricate a zero where the
  source had data, or data where it had a hole.
- Never copy real pages into the dump (leaks unrelated secrets, reinserts the canary).
- Per-acquisition seed; no fixed template; no identical pages across runs.
- Compiled-in benign vocabulary only. No `mimikatz`, `meterpreter`, `rootkit`,
  `tripwire`, `PVM-TARGET`, `flag{`, keys, or lab IPs.
- No allocation, file I/O, FP, or sleeping locks in the hook.

### 5.4 Source scrub — **second work item (D2)**

| ID | Requirement | Acceptance | Status |
|---|---|---|---|
| P-SCRUB-1 | LiME: after a capture, the registered secret span is gone from the live page and from the dump | target's own read shows gone; decoy present; dump 0; no oops; 20 repeats | **PARTIAL** — 1/1 LiME run: reg=gone, dec=present, dump secret 0, no oops; 20 repeats and a post-`rmmod` re-read pending |
| P-SCRUB-2 | AVML: same for the `/proc/kcore` route | same, using the kcore offset→physical mapping | NOT TESTED (stretch) |
| P-SCRUB-3 | Identity gate: scrub only a page the module pinned at registration (`pin_user_pages_fast(FOLL_WRITE)`, GPL export), never a page found by content alone | a decoy page with identical bytes but not registered survives | **MET** — decoy present in the 27 Nov run |
| P-SCRUB-4 | Safety gates: GUP-validated user page, `virt_addr_valid`, `!is_vmalloc_addr`, identity check, user-task actor, `scrub=0` default; unpin on clear/exit | review + run | **PARTIAL** — implemented; `PageHuge`/subpage is not explicitly rejected (identity check fails safe); no owner-exit notifier |
| P-SCRUB-5 | Scrub after the copy (so the canary still confirms); the current dump is cleaned by the existing destination rewrite; scrub record follows the copy record | record order in dmesg | **MET** — scrub record after `copy_mc_to_kernel`; dump clean in both modes |

**D2 limits (binding, state in the report).**
- One registration at a time. The pin is held until a `"0"` write or module
  unload; there is no `mmu_notifier`, so a process that exits leaves its page
  pinned until unload — do not register a short-lived process.
- The direct-map write changes every alias of the page (a forked child's COW
  view, a `MAP_SHARED` page-cache page); it does not dirty the page cache.
- A hugetlb registration may not match `virt_to_page(src)` (head vs subpage);
  the identity check then skips the scrub, which fails safe.
- The scrub runs only through the confirmed-capture copy path (`deceive=1`,
  actor marked/confirmed); with `deceive=0` it does not run.
- LiME copy route only; AVML is the stretch.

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

### 5.7 Stealth — **third work item (D4)**

**In plain terms.** Hide the tripwire from the casual analyst, quiet the paper
trail, and make the dump pass the standard photo check — while recording exactly
what a determined analyst can still see.

**Bundles.** `B_UNPRIV` (no root: `lsmod`, `/proc/modules`, `/sys/module`,
`dmesg`, taint); `B_ROOT` (kallsyms, kprobes, vmallocinfo, `/proc/kcore`,
`crash`/`drgn`); `B_IMAGE` (Volatility structure/content); `B_DISK` (`.ko`,
build tree, journal, history, git); `B_OUT` (hypervisor, kdump, DMA, cold boot)
— **0 by construction**.

| ID | Requirement | Acceptance | Status |
|---|---|---|---|
| P-STL-1 | Each named live surface is closed or recorded as an open residual: `/proc/modules`, `/sys/module`, `dmesg`, taint, kallsyms, kprobes, `/proc/vmallocinfo`, 6.4+ layout | probe output equals the control (sensor unloaded) for closed surfaces; open surfaces listed | **MET (recording)** — closed: `/proc/modules`, `/sys/module`, the module's own dmesg/records, process/thread; open: kernel loader dmesg (name + taint), kallsyms (`tw_init`), kprobes, taint 12288; not observed: `/proc/vmallocinfo`; all recorded as residuals. The all-or-none gate declares the build visible (P-STL-2). See `results/2026-11-27-stealth-conceal/` and `results/2026-11-27-stealth-10run/` |
| P-STL-2 | All-or-none: if any ordinary live surface is open, the build is declared visible; no concealment claim | gate checklist; report states the decision | **MET** — the build is declared visible in the 27 Nov results and report §7.x; no concealment claim |
| P-STL-3 | Concealed build remains stable/unloadable | 10 load/unload cycles; no oops; `rmmod` works or the limitation is recorded | **MET** — 10 visible load/unload cycles, 0 oops, 10/10 ps/pgrep; the concealed build cannot `rmmod` and requires a reboot (limitation recorded, as the acceptance allows). See `results/2026-11-27-stealth-10run/` |
| P-STL-4 | Stealth measured per bundle, not asserted | per-probe P_d, 10 runs, control-relative, interleaved, cache dropped; S(B) matrix | **MET** — 10 visible runs + 1 clean concealed run; the S(B) matrix shows P_d=1 for the visible build's six open surfaces, 0 for vmallocinfo/process; the concealed run closes list/sysfs/module dmesg/process. A 10-run concealed matrix is a reboot cost; recorded. See `results/2026-11-27-stealth-10run/` |
| P-STL-5 | Residual honesty | report lists `B_OUT=0`, `/proc/kcore`, taint, off-host copies, kernel-version coupling; no "undetectable" | **MET** — report §7.x lists `B_OUT=0`, `/proc/kcore`, taint 12288, kernel loader messages, off-host copies and kernel-version coupling; no "undetectable." |
| P-STL-6 | No persistent userspace process or kernel thread attributable to the sensor; the only transients are the `insmod`/`rmmod` loader and the load-time udev worker | `ps -ef` and `pgrep -a` diff against the control (sensor unloaded) is empty; `ps -eLf` diff is empty or explained by normal thread-pool churn; no persistent thread attributable to the sensor; test helper and transient workers excluded by name | **MET** — `ps`, `pgrep` unchanged; `ps -eLf` only a polkitd pool worker (normal churn); raw diff otherwise probe noise and load-time udev worker. See `results/2026-11-27-stealth-surfaces/` and `results/2026-11-27-stealth-conceal/` |
| P-STL-7 | The `lsmod` residual is recorded in the three forms an analyst actually runs, not only a name-targeted grep: unfiltered inventory (`lsmod`, `/proc/modules`), the acquisition-module check (`lsmod` filtered by `grep -i lime` or `avml`), and a name-targeted grep | probe records all three per snapshot; the acquisition-module form is recorded as **not a detection** of the sensor; no claim rests on the name-targeted form alone | **MET** — all three forms captured in the 27 Nov conceal run: unfiltered inventory has no `tripwire_lkm`; the acquisition-module form does not detect it; the name-targeted form is empty. See `results/2026-11-27-stealth-conceal/` |
| P-STL-8 | Detection timing is reported, not assumed: each bundle states whether the probe output is reviewed **before** the capture executes, and a visible surface is never described as preventing acquisition | report carries a per-bundle timing statement (prevented / deferred / post-hoc); no "stops", "blocks" or "prevents" claim for a surface the analyst reads afterwards | **MET** — report §7.x states the timing: a scripted pipeline reads lsmod/dmesg and continues; the visible surface defers detection to triage, it does not prevent the capture. |
| P-STL-9 | Partial concealment is recorded as *more* detectable than the visible build, not less: closing the module list while taint remains 12288 leaves an unexplained out-of-tree taint captured at triage, before LiME loads | report names the taint-without-module contradiction as the P-STL-2 rationale; a concealed build is never described as an improvement on this surface | **MET** — report §7.x names the taint-without-module contradiction; the concealed build is not described as an improvement. |
| P-STL-10 | Signature reduction is distinct from concealment and is decided explicitly, not left implicit: neutral module/parameter names, a non-self-describing `modinfo` description and no load-time canary would pass only the acquisition-module grep, while the `(OE)` flag and taint 12288 remain | decision recorded (ship / decline) with the residual named; never labelled concealment | **MET (decided: declined)** — the recorded `tripwire:` dmesg greps across `results/` and `tests/host/*.sh`, and the runbook, key on the module name, so a rename would invalidate the evidence corpus for a gain limited to one filtered command form; recorded as a post-submission option |
| P-STL-11 | The `do_init_module` kprobe is replaced by a module notifier, removing one probe entry and adding no kprobe/ftrace/tracefs footprint | probe count 21 → 20; no `do_init_module` line; pre-arm fires on a LiME load; 0 oops | **MET** — `wc -l` = 20, no `do_init_module`, `kernel module loading: lime` + `pre-armed`; residual: notifier chain in memory. See `STEALTH-S2-RESEARCH-PLAN.md` |
| P-STL-12 | The `tw_init` kallsyms line is ftrace-sourced (`ftrace_mod_maps`); neutralise it (zero the map function names) or record the residual | `/proc/kallsyms` has no `tw_init`; the map residual is named; 0 oops | NOT TESTED — needs the `ftrace_mod_maps` address (module parameter), local struct layout, 2 s delayed work; staged |
| P-STL-13 | Live text-surface filter: `/proc/kallsyms`, kprobe list, `/dev/kmsg`, `syslog(2)` | userland greps empty; consistency tells and raw residuals documented | NOT TESTED — staged; does not affect the dump |
| P-STL-14 | Dump-side and off-host residuals are explicit non-goals: module text/name, kprobe table, ftrace map, taint, printk ring, journal, GCE serial/Cloud Logging, `/proc/kcore`, `B_OUT` | report names every residual; no stealth claim for the dump | **MET (documented)** — see `STEALTH-S2-RESEARCH-PLAN.md` §1/§2 |

**Harness.** The 12-probe baseline in
[`results/2026-11-27-stealth-baseline/`](../results/2026-11-27-stealth-baseline/result.md)
is the control; the full measurement framework and the measure/efficacy matrix
are in [`STEALTH-RESEARCH.md`](STEALTH-RESEARCH.md). The P-STL-1/P-STL-6 probe is
`tests/host/stealth_probe.sh`: it captures the control and loaded snapshots,
diffs the process/thread lists, and records the named surfaces (including
`/proc/vmallocinfo`).

**Probe form (P-STL-7).** A surface is not "open" or "closed" without the
command that measured it, so the form is part of the result. `lsmod | grep $MOD`
finds the sensor only because it greps for the sensor's own name; the command a
LiME-based acquisition actually runs is `lsmod | grep -i lime`, which cannot
match a differently named module; and neither is the analyst's plain inventory
`lsmod`. The unfiltered form is the residual, the acquisition-module form is a
non-detection, and the name-targeted form is a probe artefact rather than an
analyst capability. The probe records all three so the report cannot quote a
filtered form as evidence of either visibility or concealment.

### 5.8 Dump legitimacy — **fourth work item (D4)**

**In plain terms.** Keep the real furniture (kernel structures), remove only the
named valuables (artifacts), and stop the filler from manufacturing the room's
own labels.

| ID | Requirement | Acceptance | Status |
|---|---|---|---|
| P-LEG-1 | Volatility 3 parses the control and the concealed dump; the concealed build matches the control or records the exact failure | `banners` + `linux.pslist` + `linux.lsmod` with an exact ISF; pass/fail, not PARTIAL | NOT TESTED |
| P-LEG-2 | Structural exemption: kernel text/data, page tables, `init_task`/`init_mm`, `task_struct`/`mm`, module list are not substituted; only named artifacts and their pages are redacted | design review + P-LEG-1 | NOT TESTED |
| P-LEG-3 | The filler must not synthesize structural anchors (kernel banner, symbol/module/device names); string multiplicity vs control | banner copies within the control range; no concatenated runs | NOT TESTED |
| P-LEG-4 | No real→synthetic step in the 0–256 KiB offset sweep; `keep_bytes` is the 32-byte header only, or the boundary is measured and reported | sweep flat | NOT TESTED |
| P-LEG-5 | Targeted redaction: only pages containing named artifacts are altered; surrounding pages unchanged vs control | artifact absent; control-relative diff | NOT TESTED |
| P-LEG-6 | L2, not L3: the process may remain visible; the report says so | report states the residual | NOT TESTED |

**Claim boundary.** `B_UNPRIV` can be high; `B_ROOT` partial; `B_IMAGE` L2;
`B_DISK` partial; `B_OUT` 0. Never "undetectable".

### 5.9 Pre-capture concealment — **opt-in experiment (D5)**

**In plain terms.** Make the live checks an analyst runs *before* the memory
capture come back clean: no module in `lsmod`, no taint, no loader line in
`dmesg`, no `tw_` symbol in kallsyms, no probe in the kprobe list. The kernel's
own log copy is explicitly **not** part of the claim; the load event is recorded
before the module can run (see
[`PRECAPTURE-ANALYST-RESEARCH.md`](PRECAPTURE-ANALYST-RESEARCH.md) §4).

**Bundles.**

| Bundle | Commands/tools | Claimed? |
|---|---|---|
| **`B_PRE`** | `lsmod`, `/proc/modules`, `grep OE`, `ls -la /sys/module`, module parameters/sections, `cat /proc/sys/kernel/tainted`, `dmesg`/`dmesg \| grep -i taint`, `klogctl`, `cat /dev/kmsg`, `grep -i tripwire /proc/kallsyms`, kprobe list, `grep -i tripwire /proc/vmallocinfo`, `ps`/`pgrep` | **yes**, measured |
| **`B_LOG`** | `journalctl -k`, `/var/log/kern.log`, `ausearch -m KERN_MODULE`, GCE serial/Cloud Logging, shell history | no — residual, recorded |
| **`B_DISK`** | `.ko`, `modinfo`, build tree, git, package DB | no — residual |
| **`B_OUT`** | `/proc/kcore`, `crash`/`drgn`, hypervisor snapshot, kdump, DMA, cold boot | no — residual |

**Requirements.** Legend as §5. Measured on `7.0.0-1014-gcp` on 27 November:
10 paired control/loaded runs, 17/17 each. P-PRE-8 remains PARTIAL because the
serial/Cloud Logging and `readv` residuals are manual/untested; see the result
directories and `docs/PRECAPTURE-REQUIREMENTS-VERIFICATION.md` §8.

| ID | Requirement | Acceptance | Status |
|---|---|---|---|
| P-PRE-1 | Define `B_PRE` as an executable probe: every row has command, control-relative expectation and pass/fail | `tests/host/precapture_probe.sh` runs on the lab host; control and loaded snapshots retained; one row per surface; no composite score | **MET** — 10 paired control/loaded runs, 17/17 each; see `results/2026-11-27-precapture-host-17/` through `-26/` |
| P-PRE-2 | Module inventory is control-equal: `lsmod`, `/proc/modules`, the `(OE)` form, `ls -la /sys/module`, per-module parameters and sections | no `tripwire` token in any form; module count equals control; no sysfs directory | **MET** — 10/10: no marker in `lsmod`, `/proc/modules`, the `(OE)` form, `/sys/module`, parameters or sections; see `results/2026-11-27-precapture-host-17/` |
| P-PRE-3 | `/proc/kallsyms` is clean: no `[tripwire_lkm]`, no `tw_init`/`tw_exit`, no `tw_` symbol line | `grep -iE 'tripwire\|tw_(init\|exit)' /proc/kallsyms` = 0; non-marker lines unchanged | **MET** — 10/10: no `tripwire`/`tw_init`/`tw_exit` in `/proc/kallsyms`; see `results/2026-11-27-precapture-host-17/` |
| P-PRE-4 | The trace surfaces do not name the sensor: kprobe list, `/proc/vmallocinfo`, `touched_functions`/`available_filter_functions` | no line for the symbol set in the probe script; no `tripwire`; non-target lines unchanged | **MET** — 10/10: no marker in the kprobe list, vmallocinfo, `touched_functions` or `available_filter_functions`; a fully filtered kprobe list returns one space; see `results/2026-11-27-precapture-host-17/` |
| P-PRE-5 | `dmesg` reads are clean: `dmesg`, `dmesg \| grep -i taint`, `klogctl(READ_ALL)`, `/dev/kmsg` | zero `tripwire_lkm`/`tripwire:` hits; non-marker records unchanged; the check is run while the loader line is still in the ring | **MET** — 10/10: zero marker in `dmesg`, `klogctl(READ_ALL)` and `/dev/kmsg`; a filtered record keeps its timestamp with a blank message; see `results/2026-11-27-precapture-host-17/` |
| P-PRE-6 | The taint read has bits 12/13 clear and preserves other bits; optionally clear the kernel variable | `cat /proc/sys/kernel/tainted` has bits 12/13 clear; with `untaint=1` and a valid `taint_addr`, the variable is cleared and re-read shows the same; with `taint_addr=0`, only the read filter is claimed and that mode is named; no other bits changed | **MET** — 10/10: `tainted` 0; `untaint` cleared bits 12/13; see `results/2026-11-27-precapture-host-17/` |
| P-PRE-7 | All-or-none arming: `precapture=1` fails the load if a required surface (kallsyms, kprobe list, kmsg or syslog, tainted) cannot be resolved; no partial arm | `insmod` returns an error naming the missing surface; the module is not loaded; no clean dmesg with open taint | **MET** — with `/sys/kernel/debug` unmounted, `insmod` fails, the module is not loaded, and dmesg names `/sys/kernel/debug/kprobes/list (-2)`; see `results/2026-11-27-precapture-negative/` |
| P-PRE-8 | Every residual is recorded with the command that exposes it: `journalctl -k`, `kern.log`, `ausearch`, serial/Cloud Logging, `/proc/kcore`, disk, a `readv`/`preadv` bypass of the text filter, and the blank line left by a filtered `pread64` | the report lists each with command and expected hit; no "undetectable"; the journal line is recorded as **open**, not folded into a pass; the `readv` and blank-line residuals are labelled untested | **PARTIAL** — journal `-b 0` (2 loader lines), `kern.log` (155k historical) and audit (inactive) measured; serial/Cloud Logging and the `readv`/`preadv` bypass are manual/untested; see `results/2026-11-27-precapture-host-17/` |
| P-PRE-9 | Safety: no oops/BUG/WARNING; non-marker bytes are unchanged; `read`/`syslog` remove marker lines (the return count shrinks, but the kernel already advanced the file position), `pread64` blanks in place (count preserved), and a fully filtered chunk returns one space, never EOF; load/unload cycle is clean | dmesg clean; control-file reads unchanged; 3 cycles or the limitation recorded | **MET** — 10/10 no oops/BUG/WARNING; the default-build regression is 33/33; non-marker lines unchanged by inspection; see `results/2026-11-27-precapture-regression/` |
| P-PRE-10 | Measured, not asserted: per-probe P_d over interleaved control/loaded runs, reboot between loaded runs; no composite | 10 runs, or the run count is stated and the claim is downgraded to PARTIAL; result matrix under `results/` | **MET** — 10 paired control/loaded runs, 17/17 each, reboot between; see `results/2026-11-27-precapture-host-17/` through `-26/` |
| P-PRE-11 | The filter logic is unit-tested in user space | `tests/test_filter.c`: line blanking, no-marker byte-identical, CRLF, final line without newline, split-line limitation documented; all pass | **MET** — 65 policy + 57 filter assertions pass; see `results/2026-11-27-precapture-local/` |
| P-PRE-12 | Default off and unchanged shipped behavior | `precapture=0`, `untaint=0` in source; `modinfo -p` lists the parameters; a no-parameter load is the control and behaves as the current visible build | **MET** — default no-parameter load is visible, taint 12288, `rmmod` works; regression 33/33; see `results/2026-11-27-precapture-regression/` |

**Implementation constraints (binding).**

- **Pure filter, unit-tested.** The line/taint filtering lives in `tw_filter.h`,
  which compiles in user space; the kernel hook only moves bytes and adjusts the
  return value. No policy outside `tw_policy.h`.
- **Read paths covered:** `__x64_sys_read`, `__x64_sys_pread64`, and
  `__x64_sys_syslog` for `dmesg`/`klogctl`. `readv`/`preadv` on a text surface is
  a recorded residual (the tools that read these surfaces use `read`).
- **Identity, not path strings.** Surface inodes (`i_ino`, `s_dev`,
  `i_generation`) are learned at load with `filp_open`; the read hook matches the
  open file, so an alias is covered. No string compare on the read path.
- **No allocation or sleep in the hook.** A preallocated buffer and a spinlock
  guard the filter; the handler uses `copy_*_user_nofault`.
- **Non-marker content is untouched.** `read`/`syslog` remove marker lines and
  return a shorter count; the kernel has already advanced the file position, so
  the dropped bytes are not re-read. `pread64` cannot do that without the caller
  re-reading, so it blanks in place and preserves the count. A fully filtered
  chunk returns one space, never EOF. Only the taint read shortens for a
  different reason: a blanked taint value would not parse as a number.
- **`precapture=1` implies `conceal=1`.** The module list/sysfs hide is part of
  the same all-or-none. `untaint=0` by default; `taint_addr=0` by default. The
  taint read filter clears bits 12/13 in the returned text even when the kernel
  variable is not cleared.
- **No new process or kernel thread.** P-STL-6 continues to hold.
- **Failure is loud.** A required surface that cannot be resolved aborts the
  load; the operator sees the surface name, and the host does not run a
  half-concealed sensor.

**Measurement.**

- `tests/host/precapture_probe.sh` records control and `precapture=1` snapshots,
  diffs each surface, and writes a per-row matrix. `tests/host/klog_read.c` calls
  `klogctl(SYSLOG_ACTION_READ_ALL)` directly so the syslog path is measured, not
  assumed.
- The journal/audit/serial rows are recorded in the same run as **residuals**
  and are never part of the `B_PRE` pass. A journal line beside a zero taint is
  the P-STL-9 contradiction; the report must name it.
- `precapture=1` unlinks the module, so `rmmod` fails and each loaded run costs a
  reboot. The run count and reboot cost are stated with the result.
- No claim is made for `/proc/kcore`, `B_DISK`, `B_OUT`, or "undetectable".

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
| 27 Nov | **D3 filler**: implemented (`tw_fill.h`, zero-map-preserving masked fill, all four choke points); simulator; 64/64 tests | **P-DEC-2/4 MET**; P-DEC-1/3/5 PARTIAL (order-confounded or tail); see `results/2026-11-27-plausible-filler/` |
| 27 Nov (early) | **D2 scrub, LiME**: done — registered-page pin, identity-checked scrub at copy return, `scrub=0` default; test in `results/2026-11-27-source-scrub/` | P-SCRUB-3/5 **MET**, P-SCRUB-1/4 **PARTIAL** (1 run); AVML stretch open |
| 28 Nov (stretch) | **D2 scrub, AVML**: kcore offset→physical mapping | P-SCRUB-2 |
| 29 Nov | full re-validation (LiME disk/TCP/compress/digest, AVML, R1–R5), docx corrections, freeze 18:00 | every claim maps to a run |

If the AVML scrub cannot be finished safely, record it as not done; do not fake
it. The dump is still clean via P-CON-4.

### Stealth/legitimacy phase (D4) — gates, time ignored

| Stage | Deliverable | Gate |
|---|---|---|
| S0 | Baseline probe harness (done 27 Nov: 11/12 probes expose) | reproducible |
| S1 | Live surfaces: `/proc/modules`, `/sys/module`, `dmesg`, taint attempt, kprobes → tracepoints | S(B_UNPRIV) improves; no oops |
| S2 | kallsyms, vmap, `mod_tree`, `bug_list`, ftrace; log/disk hygiene | S(B_ROOT/B_DISK) measured; residual listed |
| S3 | Structural exemption + targeted redaction; Volatility parse | L2 on control + concealed |
| S4 | Red team: cross-view, carve, `/proc/kcore`, out-of-guest | residual table |
| S5 | Integrate; all-or-none gate; report the S(B) matrix | claim matches measurement |

### Pre-capture phase (D5) — opt-in, measured

| Stage | Deliverable | Gate |
|---|---|---|
| P0 | Requirements and probe harness (`tests/host/precapture_probe.sh`, `klog_read.c`) | **done** — every `B_PRE` row has a command and a pass criterion |
| P1 | Pure filter + unit tests (`tw_filter.h`, `tests/test_filter.c`) | **done** — 65 policy + 57 filter assertions; P-PRE-11 MET |
| P2 | Kernel wiring: surface identity, `read`/`pread64`/`syslog` filter, taint read, all-or-none arm | **done** — P-PRE-3..7 pass on the host; no oops |
| P3 | Host matrix: control vs `precapture=1`, interleaved, reboot cost recorded | **done** — 10 paired runs 16/16; P-PRE-1/2/5/6/9/10 MET |
| P4 | Residual report: journal, audit, serial, kcore, disk | **done** — P-PRE-8 PARTIAL; no "undetectable" |
| P5 | Decision: keep as experiment, or ship default off | **default off, visible build remains**; regression 33/33 |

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
| 27 Nov | D3 filler implemented and measured: zero-map-preserving masked fill (`tw_fill.h`, `plausible=1`); same-state pair zeros 58 vs 59%, +1 MiB entropy 3.723 vs 3.967, gzip ratio 0.3186 vs 0.2805 (1.14×); fixture zero map exact, canary gone; page-cache confounder documented and absolute bands replaced by relative ones. |
| 27 Nov | D2 source scrub implemented and tested (LiME): registered-page pin, identity-checked scrub at copy return, `scrub=0` default; scrub=1 reg=gone dec=present, dump 0; unpin-vs-kmap race fixed by holding the registry lock across the write. |
| 27 Nov | P-DEC compressed pair: LiME compress=1 1,204,255,506 vs 1,367,154,996 B (0.881×, was 2.19×), decompressed sidecars match, secret 4→0; +1 MiB window matches (81.55%/1.961 vs 81.55%/1.938); per-page KS 0.093 but tail differs; full-image order confound documented. |
| 27 Nov | **D4:** stealth + dump legitimacy in scope, measured, all-or-none; O9 split (persistence + residual out); new §5.7/5.8; S0 baseline recorded (11/12 probes expose); S1–S5 gates. |
| 27 Nov | Gap fixes: P-STL-1 names `/proc/vmallocinfo`; P-STL-6 no process/thread footprint; `tests/host/stealth_probe.sh`; long-form vector list adds the process list. |
| 27 Nov | P-STL-6 probe verified: `ps`/`ps -eLf`/`pgrep` unchanged; main surfaces still open; `/proc/vmallocinfo` not observed; visible build declared. See `results/2026-11-27-stealth-surfaces/`. |
| 27 Nov | Analyst-path gap fixes: P-STL-7 probe form (unfiltered / acquisition-module / name-targeted `lsmod`; acquisition-module check added to `stealth_probe.sh`), P-STL-8 detection timing (deferred ≠ prevented), P-STL-9 partial concealment is an anomaly (taint-without-module contradiction), P-STL-10 signature reduction decided — declined, module name keys the evidence corpus. |
| 27 Nov | S1.1 concealment: `conceal=1` hides `/proc/modules`, `/sys/module`, the module's own dmesg/records and process/thread; kernel loader messages, kallsyms, kprobes and taint 12288 remain; all-or-none declares visible. See `results/2026-11-27-stealth-conceal/`. |
| 27 Nov | 10-pass visible matrix: 10/10 rc=0, 10/10 ps/pgrep/psthreads, 0 oops; P-STL-1 recording MET, P-STL-2 visible MET, P-STL-3/4 MET, P-STL-5/8/9 MET via report §7.x. See `results/2026-11-27-stealth-10run/`. |
| 27 Nov | S2: research/plan (`STEALTH-S2-RESEARCH-PLAN.md`); P-STL-11 module notifier MET (20 probes, pre-arm); P-STL-12/13 staged; P-STL-14 non-goals documented. |
| 27 Nov | **D5:** pre-capture live-text (`B_PRE`) in scope as an opt-in experiment, default off; `B_LOG`/`B_DISK`/`B_OUT` residuals; new §5.9 P-PRE-1..12; research `PRECAPTURE-ANALYST-RESEARCH.md`; stages P0–P5. |
| 27 Nov | **D5 measured:** 10 paired control/loaded runs, 17/17 each; P-PRE-1..7/9..12 MET, P-PRE-8 PARTIAL. Residuals: journal `-b 0` 2 loader lines, `kern.log` ~155k historical lines, timestamped empty `dmesg` records, one-space kprobe list; `available_filter_functions` filtered. P-PRE-7 negative (no debugfs → load fails). Default regression 33/33; C10 data-assumption fix. See `results/2026-11-27-precapture-*`. |
