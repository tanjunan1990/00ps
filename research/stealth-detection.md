# Stealth vs. coverage — how an analyst notices redacted memory

**Date:** 2026-11-28 · **Author:** researcher-detection (task t3) · **Audience:** architect + team

**Question.** The tripwire removes "the secret" from an acquisition at several
possible *coverage levels*. A skilled forensic analyst is the adversary: what
does a redacted LiME dump look like, which tools reveal the holes, and how does
detectability change as coverage widens?

**Bottom line (the claim the architect must ship).**

- **"The analyst cannot recover these secrets" is a *containment* claim, not a
  stealth claim.** It is true only at a named coverage level, only for secrets
  the operator **registered in advance**, only against **in-guest** acquisition
  (LiME/AVML), and only when the **live copy is also destroyed** (`scrub=1`).
  With deceive-only (`redact=1 scrub=0`) the secret is still in live RAM and is
  recovered by a live read or any out-of-guest route.
- **Detectability rises monotonically with coverage.** The more pages you
  redact, the more of the image you have to fabricate, and every fabricated
  page is a place an analyst can catch you. This is the stealth-vs-coverage
  curve: **value-only is the only level where the dump can plausibly be
  legitimate (L2); all-user-space and kernel redaction are structurally invalid
  (L1/L0) and are detected on the first pass.**
- **No level is undetectable.** At every level the module is visible on the live
  host (`lsmod`, `dmesg`, taint 12288, kallsyms, kprobe list), and out-of-guest
  acquisition (hypervisor snapshot, DMA, cold boot, kdump) is unaffected. The
  honest position is *selective containment of a named, pre-armed secret*, never
  "undetectable".

---

## 1. The four coverage levels, mapped to the code

"Coverage level" here means **the set of pages the operator asks the tripwire to
alter**. The four levels below are a ladder of increasing redaction footprint,
not a single knob; each one maps to a concrete mechanism in the current tree.

| Level | What is altered | Mechanism in this tree | Real memory destroyed? |
|---|---|---|---|
| **value-only** | only the registered secret's bytes, wherever they appear in the copied pages | `value_register` → `tw_redact_value()` + `tw_value_edges()` (deceive); `tw_scrub_value()` (destroy, anonymous pages only) | a handful of pages, only if `scrub=1` |
| **per-process** | all anonymous pages of one named process | `scrub_register addr:len` / `pid_register` (deceive-only; never live-scrub — it would crash the app) | one process's user pages |
| **all-user-space** | every non-zero user page in the export stream | whole-image filler `tw_fill.h` (`plausible=1`) over the confirmed capture | essentially every non-zero page |
| **kernel** | kernel pages / kernel secrets in addition to user pages | `kreg va:len`, keyring/`WireGuard` one-shot kprobe (deceive-only); or the filler left unbounded so kernel structure is also replaced | kernel text/structs, page tables, module list |

Two things to notice, because they drive the whole matrix:

1. **The current shipped filler is actually "kernel-and-everything", not
   "all-user-space".** `tw_rewrite()`/`junkify()` fill every non-zero block on a
   confirmed route with no structural exemption, so `init_task`, the page tables,
   the module list and the kernel banner are all replaced too. That is why the
   measured dump is L1, not L2 — see
   [`docs/FAKE-DUMP-LEGITIMACY-RESEARCH.md`](../docs/FAKE-DUMP-LEGITIMACY-RESEARCH.md).
2. **Value-only is the only level with a path to L2.** Redact only named
   artifacts and leave the structural pages real (P-LEG-2), and the dump can
   parse again. Every wider level destroys structure that Volatility needs.

Source for the mechanisms:
[`docs/PHASE-1-VALUE-REGISTER.md`](../docs/PHASE-1-VALUE-REGISTER.md),
[`docs/REAL-WORLD-TARGETING-PLAN.md`](../docs/REAL-WORLD-TARGETING-PLAN.md),
[`docs/REQUIREMENTS-POC.md`](../docs/REQUIREMENTS-POC.md) §5.3/5.4/5.8.

---

## 2. What the analyst is actually looking at

### 2.1 A LiME dump is a container, not a hash

LiME packs a 32-byte header before each System RAM range: magic `0x4C694D45`
(`EMiL`), version 1, inclusive start/end, zeroed reserved
([`lime.h`](https://github.com/504ensicsLabs/LiME/blob/master/src/lime.h)).
Volatility's `LimeLayer` checks magic, version, ordering, overlap, and
`size == Σ(32 + len)` **exactly** — but it does **not** check reserved bytes,
page alignment, real System RAM, or the digest
([lime layer](https://volatility3.readthedocs.io/en/latest/_modules/volatility3/framework/layers/lime.html)).
`digest=sha256` hashes the stream LiME is about to write and emits a
`path.sha256` sidecar; it is **transport integrity** ("unchanged since
acquisition"), not authenticity of the memory
([`hash.c`](https://github.com/504ensicsLabs/LiME/blob/master/src/hash.c)).

So the tripwire's trick — rewrite *before* LiME hashes — makes the container and
sidecar self-consistent by construction. An analyst who only checks size, magic
and sidecar is satisfied. An analyst who checks *content* is not.

### 2.2 The cross-view surfaces that expose redaction

The dump is one view. The analyst has at least five more, and any disagreement
between two views is the detection:

| Live surface | What it answers | How it exposes a redacted page |
|---|---|---|
| `/proc/iomem` | the real System RAM ranges | header range vector must equal it; a fabricated or missing range is a tell |
| `/proc/kcore` | the live kernel address space as an ELF core | module text, `struct module`, task list are dumpable *regardless* of which lists were edited — `/proc/kcore` registers `MODULES_VADDR` as `KCORE_VMALLOC` |
| `/proc/<pid>/mem` | a process's bytes | a page that is resident and private-dirty but reads blank or synthetic is inconsistent |
| `/proc/<pid>/smaps` | per-mapping `Rss`, `Private_Dirty`, `Shared` | `Rss` says resident; the dump's physical page says empty → mismatch |
| `/proc/<pid>/pagemap` | VA→PFN, bit 63 present, bit 55 soft-dirty | map a virtual page to its PFN, read that physical page from the dump, compare |

The pagemap semantics are stable and documented: bits 0–54 are the page frame
number, bit 55 is soft-dirty, bit 63 is present
([`pagemap.rst`](https://www.kernel.org/doc/html/latest/admin-guide/mm/pagemap.html)).
The decisive detection recipe is therefore:

1. `pslist` → PID of the process that should hold the secret.
2. `smaps`/`pagemap` → the PFNs of its anonymous, resident, private-dirty pages.
3. Read those PFNs out of the LiME dump.
4. Compare against `/proc/<pid>/mem` (live) or a trusted baseline.

If the dump's physical page disagrees with the live page, or is blank where the
mapping is resident and dirty, the image has been altered. Note the tripwire
also hooks `/proc/<pid>/mem` and `/proc/kcore` reads (deceive), so the *live*
leg of step 4 is itself poisoned — but `process_vm_readv`, `ptrace PEEK` and a
small direct-map reader are only detected (or 50% leaking), and out-of-guest
routes are untouched. The cross-view comparison still converges on a mismatch.

---

## 3. The analyst's toolkit

### 3.1 Volatility 3 Linux plugins

The task names the Volatility 2 names; Volatility 3 equivalents are in
parentheses. All are documented in the
[Linux tutorial](https://volatility3.readthedocs.io/en/stable/getting-started-linux-tutorial.html)
and the
[linux plugin tree](https://github.com/volatilityfoundation/volatility3/tree/develop/volatility3/framework/plugins/linux).

| Plugin (Vol2 name) | What it does | What it reveals about redaction |
|---|---|---|
| `linux.pslist` (`linux_pslist`) | walks `init_task.tasks`; PID/PPID/COMM/UID/CREATION | empty or garbage task list = structural redaction; a process present-but-blank = per-process redaction |
| `linux.pstree` | parent/child tree | orphaned/absent subtrees |
| `linux.lsmod` / `linux.check_modules` | loaded modules from `struct module` | 0 modules = kernel redaction; module present in one source but not another = DKOM |
| `linux.malfind` | rwx anonymous mappings, disassembly | injected/hidden code, and *absent* expected code |
| `linux.vmayarascan` (`linux_yarascan`) / `yarascan.YaraScan` | YARA over a process's VMAs / the whole image | a known structure/string that should be there is gone, or appears in impossible places |
| `linux.dump_map` / `linux.vadinfo` (`linux_memmap`, `linux_proc_maps`, `linux_dump_map`) | process memory maps + dump | a process's heap/stack dumps to zeros or synthetic filler |
| `linux.hidden_modules` | carves cacheline-aligned `struct module` in module allocation bounds (does **not** walk the list) | list-cleaning does not defeat it; catches the tripwire module even if `/proc/modules` is scrubbed |
| `linux.elfs`, `linux.bash`, `linux.lsof` | mapped ELFs, history, fds | all fail on synthetic pages (no valid `mm.pgd`) |

The empirical anchor from this project: `banners` returned **16,356** rows on the
deployed dump vs **2,743** on the control (6.0×), with concatenated
non-NUL-terminated runs, because the filler corpus manufactures
`"Linux version 7.0.0-1014-gcp"`; `linux.pslist`/`linux.lsmod` fail on the
whole-image filler because there is no real `init_task`/`struct module`. See
[`docs/FAKE-DUMP-LEGITIMACY-RESEARCH.md`](../docs/FAKE-DUMP-LEGITIMACY-RESEARCH.md)
§3 and
[`results/2026-11-27-plausible-filler/`](../results/2026-11-27-plausible-filler/result.md).

### 3.2 YARA and known-structure scans

- A **known-value probe is the single strongest detection**: the analyst plants
  a unique string, acquires, greps. If it is absent from the dump but the page
  is present in RAM, the image is fake. This defeats *any* content-rewriting
  deception — the design already concedes it
  ([final design §3](../docs/superpowers/specs/2026-11-03-final-design.md)).
- **YARA for expected structures** (e.g. an SSL/TLS key-schedule pattern, an
  agent's build string, a known library) flips the direction: instead of
  searching *for* the secret, it searches for the *furniture* that must be
  present. Missing furniture = redaction. `aeskeyfind`-style key-schedule scans
  are the canonical instance for dm-crypt/LUKS keys
  ([Halderman et al. 2008](https://www.usenix.org/conference/usenixsecurity08/lest-we-remember-cold-boot-attacks)).
- **String multiplicity** is a cheap, powerful check: a real kernel has a small
  number of banner/symbol copies at distinct offsets; a fabricated image has
  thousands in arbitrary contexts (the 6× banner result above).

### 3.3 Zero-fill, entropy and checksum anomalies

- **Zero-fill anomalies.** Real RAM is mostly zeros in the free regions but has
  used pages with structure; a redaction that blanks a page turns a
  should-be-dirty page into zeros. AVML even **elides all-zero blocks**, so a
  zero-filled secret page changes the AVML layout/size
  ([AVML image.rs](https://docs.rs/avml/latest/src/avml/image.rs.html)).
- **Entropy.** Uniform random filler reads as ~8.0 bits/byte (impossible for
  real used memory); blank/zeroed regions read <2.0. The plausible filler was
  built to fix exactly this, but a single entropy number is gameable and
  order-sensitive — the repo measured a 16-point zero-fraction shift between two
  dumps of identical filler (page-cache order effect), and a per-page
  deflate-ratio tail that still differs from control
  ([`results/2026-11-27-plausible-filler/`](../results/2026-11-27-plausible-filler/result.md),
  [`docs/REQUIREMENTS-POC.md`](../docs/REQUIREMENTS-POC.md) §5.3).
- **Checksums/digest.** The collector's own digest is transport integrity only
  (§2.1). A *second, independent* hash of the same physical pages taken through
  a different route (e.g. `/proc/kcore` vs LiME) is the check that detects
  tampering. The acquisition literature's own forward-looking proposal is
  **inline self-verifying acquisition that hashes each page during capture** —
  the named countermeasure against this whole class of deception
  ([LITERATURE-REVIEW.md](../docs/LITERATURE-REVIEW.md) Finding 9).

### 3.4 Page-fault and access forensics

The **destroy** path (`scrub=1`) writes to live pages, and that write is
observable independently of the dump:

- **Soft-dirty bit** (pagemap bit 55) is set when a tracked page is written
  since the bit was last cleared; CRIU-style memory tracking uses exactly this
  ([CRIU memory-changes tracking](https://criu.org/Memory_changes_tracking)).
  A page the operator "registered" and scrubbed becomes dirty at a time no
  legitimate writer touched it.
- **`/proc/<pid>/stat` `min_flt`/`maj_flt`** and the `page-faults` perf
  tracepoint record the fault. A scrub that triggers a write fault on an
  otherwise idle process is a fingerprint.
- **Pinning leaves a trace.** `pin_user_pages_fast(FOLL_WRITE)` raises the
  page's refcount; `/proc/kpagecount`/`/proc/kpageflags` expose it. The
  phase-1 live scrub restricted itself to `PageAnon()` after it accidentally
  scrubbed the module's own `.bss` — the very class of side effect an analyst
  would find as an access anomaly
  ([`docs/PHASE-1-VALUE-REGISTER.md`](../docs/PHASE-1-VALUE-REGISTER.md)).

---

## 4. How existing anti-forensics / memory-hiding tools were caught

The purpose of this section is to show that **the detection techniques are
already deployed and already work** — the analyst is not inventing them against
this project.

### 4.1 Hidden kernel modules (DKOM) → cross-view, 55/55

Nagy et al. (DFRWS US 2025) evaluated 55 dumps across 27 kernel versions. The
module sources never communicate: module list, kset (`/sys/module`),
`module_bug_list`, `vmap_area` list/tree, the 6.4+ module layout tree, and
`ftrace_mod_maps` each keep an independent copy of a module's existence.

- List-vs-kset alone caught **23/55**.
- A seven-source cross-view plugin caught **55/55**, including rootkits that had
  cleaned the lists.
- Of 20 wild DKOM rootkits, **10 tampered with the module list only, 10 with the
  list + kset, and none touched anything else** — so the untouched sources are
  exactly where a determined analyst looks.

This is the project's own measured reason that partial concealment is a
fingerprint, and it applies to *this* tripwire as a module just as it applies to
rootkits.
([Nagy et al. PDF](https://www.crysys.hu/~rnagy/publications/files/Nagy2025DFRWSUS.pdf) ·
[ModXRef](https://github.com/CrySyS/ModXRef) ·
[Volatility `hidden_modules`](https://volatility3.readthedocs.io/en/stable/_modules/volatility3/plugins/linux/malware/hidden_modules.html) ·
[KoviD, Phrack 71](https://phrack.org/issues/71/finding-hidden-kernel-modules-extrem-way-reborn.html))

### 4.2 DKOM / syscall-hooking rootkits

Representative, publicly documented, and all detectable by the same structural
and cross-view checks:

- **Diamorphine** — DKOM (`module_hide`), process hiding, syscall hooking;
  caught by module-list vs kset/`vmap` mismatch and by `linux.check_modules`.
  ([Diamorphine](https://github.com/m0nad/Diamorphine))
- **Reptile** — file/process/network hiding, port-knock C2; caught by
  `linux.check_fop`/`check_afinfo` table diffs and hidden-files checks.
  ([Reptile](https://github.com/f0rb1dd3n/Reptile))
- **Suterusu** — syscall-table hooking; caught by diffing the syscall table
  against `System.map`.
  ([Suterusu](https://github.com/mncoppola/suterusu))

The lesson for the tripwire: the techniques the analyst uses against these
(kallsyms table diffs, `check_fop`, module carve) are the same ones that find a
module that is loaded but trying not to be seen.

### 4.3 Hypervisor-based and below-the-OS hiding

- **Styx** (DFRWS EU 2018) hides a process from *software* acquisition using a
  VT-x/EPT split-view; the authors state it is undetectable by software
  acquisition. Its counter is **VMI / hypervisor-level introspection**, which is
  exactly the out-of-guest route this project cannot see.
  ([Styx](https://dfrws.org/sites/default/files/session-files/2018_EU_paper_styx-countering_robust_memory_acquisition.pdf))
- **DMA / PCILeech** reads physical RAM from a device beside the CPU; the guest
  kernel never executes. The mitigation is IOMMU, not any in-guest hook.
  ([PCILeech](https://github.com/ufrisk/pcileech))
- **`memtest`-style / pre-OS and second-kernel tools** (memtest86, kdump, a
  hypervisor snapshot, cold boot) run where the module is not loaded or has no
  observation point. None of them is affected by any redaction level.

The generalization is `S(B_OUT) = 0` by construction — already the project's
recorded position
([`docs/STEALTH-RESEARCH.md`](../docs/STEALTH-RESEARCH.md) §2,
[`docs/ACQUISITION-ANALYST-PATH-RESEARCH.md`](../docs/ACQUISITION-ANALYST-PATH-RESEARCH.md) §3).

### 4.4 Anti-acquisition and tampered-image detection (the direct counter)

- **Pagani & Balzarotti, USENIX Sec '19** — measuring how robustly memory
  acquisition tools behave under a hostile target; the origin of "acquire twice,
  compare, distrust the first."
  ([paper](https://www.usenix.org/conference/usenixsecurity19/presentation/pagani))
- **Stüttgen & Cohen, DFRWS 2013** — anti-forensic *memory* manipulation and
  detection, the earliest systematic treatment of tampered-memory acquisition.
  ([paper](https://www.sciencedirect.com/science/article/pii/S1742287613000583))
- **Ratcliffe et al. 2022** — detecting anti-forensics *inside* an acquired
  image; the vocabulary matches this project but the object is the dump, not the
  act.
- **SoK: Anti-Forensics Evolution (DFRWS US 2026)** — surveys the field and
  concludes detection solutions "remain immature" — i.e. the analyst's toolkit
  is real but not automatic; a determined analyst still wins.
  ([SoK](https://dfrws.org/presentation/sok-anti-forensics-evolution-platform-coverage-and-mobile-residual-evidence/))

---

## 5. The detection matrix

Scores are **subjective**, on the dump-analysis axis only: **stealth = how hard
it is for an image-only analyst to notice the redaction** (10 = undetectable,
0 = instantly obvious), and **coverage = how much of "the secret" is protected**
(10 = everything, 0 = nothing). They are deliberately separate from the
**live-host visibility** of the module, which is *constant and currently ~0*
(see §6). Do not collapse them into one number.

| Level | Coverage (what is protected) | Detection signals an image-only analyst sees | Stealth (0–10) | Coverage (0–10) |
|---|---|---|---|---|
| **value-only** (`value_register`, deceive) | the registered value(s) only | dump looks structurally real; value absent. Detected only by a **known-value probe**, a **trusted baseline diff**, a **second route** read, or a **cross-view of the PFN** | **8** | 2 |
| **value-only** (`value_register`, deceive+scrub) | the value, in dump **and** live RAM | as above **plus** live tells: the process's own read flips to "gone", soft-dirty/`min_flt` on an idle page, refcount/pin residue | **7** (destroy adds live tells) | 3 |
| **per-process** (`pid_register`/`scrub_register`, deceive-only) | one process's anonymous pages | `linux.pslist` shows the process; `linux.dump_map`/memdump of its heap/stack yields zeros or filler; `smaps` `Rss`/`Private_Dirty` says resident but content is blank; strings/YARA on the PID find nothing | **4** | 4 |
| **all-user-space** (whole-image filler, no exemption) | all user pages (and, as shipped, kernel pages too) | `linux.pslist`/`linux.lsmod` empty or error; `banners` 6× with concatenated runs; a real→synthetic step at the `keep_bytes` boundary; duplicate-page/entropy/deflate-tail anomalies | **1** | 7 |
| **kernel** (`kreg`/keyring/WireGuard/LUKS, or filler over kernel text) | kernel secrets / kernel structure | no kernel text, no `init_task`, no page tables, no banner → Volatility cannot even identify the kernel; `linux.lsmod` = 0 modules; DTB/automagic fails | **0** | 9 |

**Reading the matrix as a curve:** coverage and stealth are in opposition. The
only level that can still *parse* as a legitimate image is value-only (with
P-LEG-2 structural exemption). Per-process breaks one process and is visible to
`pslist`+`dump_map`; all-user-space and kernel destroy the structure every
forensic tool dereferences, so they are detected on the first command.

---

## 6. The honest claim, scoped level by level

This is the paragraph the report must carry verbatim-shaped. The phrase
**"the analyst cannot recover these secrets"** is true **if and only if** all of
the following hold, and the coverage level fixes how much "these secrets"
means:

| Scope | Where it is true |
|---|---|
| **Acquisition route** | in-guest only (LiME disk/TCP, AVML). Hypervisor snapshot, DMA/PCILeech, kdump, cold boot recover the real memory at **every** level. |
| **Live vs dump** | the secret is truly unrecoverable only when the **live copy is also destroyed** (`scrub=1`). With deceive-only the secret is still in RAM and a live read (or the next out-of-guest dump) recovers it. |
| **What was armed** | only secrets the operator **registered in advance** (by value, address, PID, or the kernel-keyring kprobe). Unregistered copies in page cache, swap, child processes, or earlier dumps survive. |
| **Coverage level** | "these secrets" = the registered value(s) at value-only; one process's memory at per-process; all user secrets at all-user-space; kernel secrets at kernel. Each level protects more, and each level is more detectable. |
| **Detectability of the act** | **never zero.** Even value-only redaction is detectable by a known-value probe or a trusted baseline; the module is visible on the live host; the dump-side tampering is a separate, independent tell. |

**The defensible sentence** (from
[`docs/REAL-WORLD-TARGETING-PLAN.md`](../docs/REAL-WORLD-TARGETING-PLAN.md) §6):

> On a host the operator has **armed in advance**, this module can withhold a
> **named, currently-resident** secret from an **in-guest** LiME/AVML dump —
> the examiner completes a full-size, container-valid image that does not
> contain the registered bytes (and, with source-scrub, the live RAM copy too).

That is the whole claim. It does **not** say the analyst is unaware, does **not**
say the dump is legitimate, and does **not** survive a second route. The honest
use of the coverage matrix is to choose the **narrowest** level that still
protects the real secret, because narrower redaction is both more defensible and
less detectable.

### 6.1 The live-host tell is orthogonal and currently zero

Regardless of coverage level, the module is visible to a live analyst before any
dump: `lsmod`/`/proc/modules`, `/sys/module/tripwire_lkm/parameters`,
`dmesg`, taint **12288** (out-of-tree + unsigned, sticky after `rmmod`),
kallsyms symbols, and the kprobe list. Measured baseline: **11 of 12 probes
expose the tool**. This is recorded in
[`results/2026-11-27-stealth-baseline/`](../results/2026-11-27-stealth-baseline/result.md)
and is the reason the build is declared **visible**
([`docs/STEALTH-RESEARCH.md`](../docs/STEALTH-RESEARCH.md) §3). Concealment, if
ever attempted, is the all-or-none cross-view problem of §4.1 — not part of the
coverage-level question, and not something any redaction level solves.

### 6.2 Recommendation to the architect

1. **Ship the claim scoped to value-only + `scrub=1` + in-guest + pre-armed.**
   That is the only combination where "cannot recover" is simultaneously true
   and the dump remains the least tampered.
2. **Do not market per-process / all-user-space / kernel redaction as stealth.**
   Each is more detectable, and the current whole-image filler is already
   structurally invalid (L1). Present them as *containment breadth*, with the
   detectability cost stated in the same cell.
3. **Never write "undetectable".** Write the matrix. The architect's deliverable
   is the scoped claim plus the curve, not a stealth score by itself.

---

## 7. Sources

**Volatility 3**
- [Linux tutorial (plugins, pslist/pstree/malfind/vmayarascan)](https://volatility3.readthedocs.io/en/stable/getting-started-linux-tutorial.html)
- [linux plugin tree](https://github.com/volatilityfoundation/volatility3/tree/develop/volatility3/framework/plugins/linux)
- [`linux.hidden_modules`](https://volatility3.readthedocs.io/en/stable/_modules/volatility3/plugins/linux/malware/hidden_modules.html)
- [`lime` layer](https://volatility3.readthedocs.io/en/latest/_modules/volatility3/framework/layers/lime.html) ·
  [`avml` layer](https://volatility3.readthedocs.io/en/latest/_modules/volatility3/framework/layers/avml.html)
- [banners.py](https://github.com/volatilityfoundation/volatility3/blob/develop/volatility3/framework/plugins/banners.py)

**LiME / AVML**
- [LiME `lime.h`](https://github.com/504ensicsLabs/LiME/blob/master/src/lime.h) ·
  [LiME `hash.c`](https://github.com/504ensicsLabs/LiME/blob/master/src/hash.c)
- [AVML](https://github.com/microsoft/avml) ·
  [AVML `image.rs`](https://docs.rs/avml/latest/src/avml/image.rs.html)

**Kernel interfaces**
- [`/proc/pid/pagemap` — kernel docs](https://www.kernel.org/doc/html/latest/admin-guide/mm/pagemap.html)
- [CRIU memory-changes tracking (soft-dirty)](https://criu.org/Memory_changes_tracking)

**Detection of hidden modules / anti-forensics**
- [Nagy et al., DFRWS US 2025 (PDF)](https://www.crysys.hu/~rnagy/publications/files/Nagy2025DFRWSUS.pdf) ·
  [ModXRef](https://github.com/CrySyS/ModXRef)
- [KoviD — finding hidden kernel modules, Phrack 71](https://phrack.org/issues/71/finding-hidden-kernel-modules-extrem-way-reborn.html)
- [Pagani & Balzarotti, USENIX Sec '19](https://www.usenix.org/conference/usenixsecurity19/presentation/pagani)
- [Stüttgen & Cohen, DFRWS 2013](https://www.sciencedirect.com/science/article/pii/S1742287613000583)
- [Styx, DFRWS EU 2018](https://dfrws.org/sites/default/files/session-files/2018_EU_paper_styx-countering_robust_memory_acquisition.pdf)
- [Halderman et al., cold boot, USENIX Sec '08](https://www.usenix.org/conference/usenixsecurity08/lest-we-remember-cold-boot-attacks)
- [SoK: Anti-Forensics Evolution, DFRWS US '26](https://dfrws.org/presentation/sok-anti-forensics-evolution-platform-coverage-and-mobile-residual-evidence/)
- [PCILeech (DMA)](https://github.com/ufrisk/pcileech)

**Rootkit writeups (representative)**
- [Diamorphine](https://github.com/m0nad/Diamorphine) ·
  [Reptile](https://github.com/f0rb1dd3n/Reptile) ·
  [Suterusu](https://github.com/mncoppola/suterusu)

**Repo (evidence + design)**
- [`docs/PHASE-1-VALUE-REGISTER.md`](../docs/PHASE-1-VALUE-REGISTER.md) ·
  [`docs/REAL-WORLD-TARGETING-PLAN.md`](../docs/REAL-WORLD-TARGETING-PLAN.md)
- [`docs/REQUIREMENTS-POC.md`](../docs/REQUIREMENTS-POC.md) (§5.3/5.4/5.8)
- [`docs/FAKE-DUMP-LEGITIMACY-RESEARCH.md`](../docs/FAKE-DUMP-LEGITIMACY-RESEARCH.md)
- [`docs/STEALTH-RESEARCH.md`](../docs/STEALTH-RESEARCH.md) ·
  [`docs/ACQUISITION-ANALYST-PATH-RESEARCH.md`](../docs/ACQUISITION-ANALYST-PATH-RESEARCH.md)
- [`docs/LITERATURE-REVIEW.md`](../docs/LITERATURE-REVIEW.md)
- [`docs/superpowers/specs/2026-11-03-final-design.md`](../docs/superpowers/specs/2026-11-03-final-design.md)
- `results/2026-11-27-stealth-baseline/`, `results/2026-11-27-plausible-filler/`,
  `results/2026-11-28-phase1-value/`

---

### Method note (evidence discipline)

This is a **research** document, not a measurement report. Numbers quoted as
measured (banner 6×, 64 KiB prefix, taint 12288, 11/12 probes, phase-1 0-copy /
live-gone) come from the `results/` directories named above and are attributed
to them; nothing here invents a run. Where a technique is asserted from the
literature, it is cited to the paper/doc above and is prior art, not a new
measurement. No "unreadable"/"not run" result has been folded into a clean
claim.
