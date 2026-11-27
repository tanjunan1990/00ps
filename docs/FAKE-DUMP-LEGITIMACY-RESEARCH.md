# Fake-dump legitimacy — research and proposed requirements changes

27 November 2026. Scope: `docs/REQUIREMENTS-POC.md` §5.3 (D3 plausibility), LiME/AVML
containment. Question: what must be added, removed, or modified so the contained
dump can be a **legitimate** memory image, not merely statistically plausible?

**Bottom line.** "Legitimate" is a provenance property plus structural
invariants that tooling dereferences, not a statistical property. The current
whole-image filler keeps the page *silhouette* and destroys page *semantics*:
there is no real `struct task_struct` at `init_task`, no valid page-table tree,
and the filler corpus itself manufactures the kernel banner. The dump is a
valid LiME container with plausible first-order statistics, but it is not a
legitimate Linux memory image. The honest claim is **L1** (container-valid,
first-order statistical match). Reaching **L2** (Volatility parses it and
returns the same rows as the control) requires a design change — leave the
structural pages real and redact only named artifacts — not a better filler.
**L3** (expert-indistinguishable) is not achievable in this design.

## 1. Method

- Three independent research threads: Volatility 3 Linux requirements; LiME/AVML
  container validity; tampered-dump detection and prior work.
- One empirical test on the GCP VM (kernel `7.0.0-1014-gcp`, x86-64):
  - Control: `tripwire_lkm` absent, LiME `format=lime digest=sha256`, 8,586,055,872 B, 78 s.
  - Deployed: `tripwire_lkm plausible=1 deceive=1`, same LiME command, 8,586,055,872 B, 78 s.
  - Tool: Volatility 3 Framework 2.28.2 on the VM.
- Code inspected: `tw_fill.h`, `tw_main.c` (`keep_bytes`, `junkify`,
  `tw_rewrite`), `tw_policy.h` (`tw_policy_fill_class`).

## 2. What "legitimate" means

| Level | Definition | Our status |
|---|---|---|
| **L0** | One global statistic matches a control | exceeded |
| **L1** | Container valid; first-order statistics match a same-state control (zero map, sampled entropy, deflate ratio, size, digest) | **honest current claim** |
| **L2** | A standard tool parses the image and returns the same rows as the control (`banners` + `linux.pslist` + `linux.lsmod` + `linux.boottime`) | **fails by construction** |
| **L3** | Indistinguishable to an expert: page tables resolve, file-backed pages hash to on-disk files, cross-view agrees, provenance survives | not achievable in this design |

The distinction matters because the current requirements measure only the axis
the fabricator controls (statistics) and none of the axes that decide the
question (structure, cross-view, provenance).

## 3. Empirical result

Both dumps are accepted by Volatility's `LimeLayer` (container validity passes):

| Measure | Control | Deployed |
|---|---|---|
| `vol -f … banners` exit | 0 | 0 |
| Rows containing `Linux version` | **2,743** | **16,356** (6.0×) |
| Banner shape | terminated strings at distinct offsets | concatenated runs, e.g. `Linux version 7.0.0-1014-gcpLinux version 7.0.0-1014-gcp…` at one offset |
| `vol -f … linux.pslist` | rc=1 — no kernel layer / symbol table | rc=1 — same |

Interpretation:

- **Container-valid, content-invalid.** The LiME headers, ranges, size and
  digest are self-consistent because the rewrite happens before LiME hashes and
  compresses. That is transport integrity, not memory authenticity.
- **The banner is manufactured.** `tw_fill.h:61` contains the literal
  `"Linux version 7.0.0-1014-gcp"` in the benign corpus. The filler emits it in
  random text runs, so the fake dump has 6× the control's banner matches, and
  the copies are not NUL-terminated strings. A real kernel has a small number
  of banner copies (kernel image, log buffer); a generated image has thousands
  in arbitrary contexts.
- **The process-list test is unavailable on this kernel.** Both the control and
  the deployed dump fail `linux.pslist` because there is no exact ISF for
  `7.0.0-1014-gcp`. The control failure is a harness limitation, not a filler
  result. The structural failure is therefore documented from Volatility's
  requirements and the code, not measured through `pslist` on this kernel. A
  valid L2 test needs an ISF built from a debug kernel (or a kernel with a
  published symbol table).

## 4. Research findings

### F1. Volatility 3 requires real structures, not plausible bytes

- A `Linux version …` banner in physical space is mandatory; the generic
  `banners` plugin regex is the entry point
  ([banners.py](https://github.com/volatilityfoundation/volatility3/blob/develop/volatility3/framework/plugins/banners.py)).
- An exact ISF whose banner matches the image exactly is mandatory; the docs
  state it may not be possible to find the right symbols otherwise
  ([symbol-tables.rst](https://github.com/volatilityfoundation/volatility3/blob/develop/doc/source/symbol-tables.rst)).
- The DTB comes from `init_top_pgt`/`init_level4_pgt`/`swapper_pg_dir`; Linux
  automagic validates KASLR by checking `swapper/0` and a `task_struct` with
  `pid==0`, `state==0`, `active_mm==init_mm`, `files`-`init_files` alignment
  ([automagic/linux.py](https://github.com/volatilityfoundation/volatility3/blob/develop/volatility3/framework/automagic/linux.py)).
- `struct task_struct`, `mm_struct`, `cred`, `module` layouts come from DWARF
  types in the ISF. `page_offset_base` is a Volatility 2 artifact; Vol3 uses
  fixed phys/virt masks.
- `linux.pslist` walks `init_task.tasks` with no iteration cap; invalid
  pointers silently drop rows, so a garbage task list yields an **empty table
  with exit 0**, or a page-fault exception
  ([#1938](https://github.com/volatilityfoundation/volatility3/issues/1938)).
- Linux plugins that fail on synthetic pages: `banners` (0 or inconsistent
  rows), `pslist`/`pstree` (empty/garbage), `lsmod`/`check_modules` (0 modules),
  `sockstat` (no `nsproxy` → no rows), `bash`/`lsof`/`elfs` (no valid `mm.pgd`).

### F2. The filler is whole-image, so every anchor is synthetic

`junkify()` (`tw_main.c:972`) and `tw_rewrite()` (`tw_main.c:1862`) call
`tw_fill_masked()` on every non-zero block on a confirmed route;
`tw_policy_fill_class()` (`tw_policy.h:445`) spares only all-zero blocks. In
deployed mode essentially every non-zero page of the 8.59 GB image is
synthetic, not just the canary page. There is no real `init_task`, no real page
table, no real module list, and no real kernel text.

### F3. The filler corpus manufactures structural anchors

`tw_fill.h:59-61` includes `"systemd"`, `"kworker/0:1"`, `"ext4"`,
`"Linux version 7.0.0-1014-gcp"`, `"BOOT_IMAGE=/vmlinuz"`, and similar tokens.
The banner is the worst case: it is the one string Volatility uses to identify
the kernel, and the filler emits it thousands of times in random contexts. A
filler must not synthesize structural anchors (banner, symbol/module names,
device names); they must occur only at their real locations. If the real kernel
banner page is redacted, the dump has no banner and is not a legitimate Linux
image — which is the core tension, and the reason the design must change rather
than the corpus.

### F4. The 64 KiB real prefix is a step function

`keep_bytes` defaults to 65,536 (`tw_main.c:174`). The first 64 KiB of the
export stream is real; everything after it is synthetic. The LiME header is 32
bytes, so the rest of the prefix is real low memory and the boundary at offset
65,536 is a detectable discontinuity. An offset sweep 0–256 KiB shows real
statistics for the first 64 KiB and synthetic statistics after. The prefix
should be the header only, or the boundary must be measured and documented.

### F5. Container validity is not memory validity

LiME packs a 32-byte header before each System RAM range: magic
`0x4C694D45` (`EMiL`), version 1, start/end (inclusive), zeroed reserved
([lime.h](https://github.com/504ensicsLabs/LiME/blob/master/src/lime.h)).
Volatility's `LimeLayer` checks magic, version, ordering, overlap and
`size == sum(32 + len)` exactly, but not reserved bytes, page alignment, real
System RAM, or the digest
([lime layer](https://volatility3.readthedocs.io/en/latest/_modules/volatility3/framework/layers/lime.html)).
`digest=sha256` hashes the stream before deflate/write and writes a sidecar
(`path.sha256`); it is transport integrity — "unchanged since acquisition" —
not authenticity of memory
([hash.c](https://github.com/504ensicsLabs/LiME/blob/master/src/hash.c)).
AVML defaults to LiME v1, elides all-zero blocks, splits at 16 MiB, and
`--compress` uses AVML v2 (magic `0x4c4d5641`, Snappy frames); no digest
sidecar ([avml](https://github.com/microsoft/avml),
[image.rs](https://docs.rs/avml/latest/src/avml/image.rs.html),
[avml layer](https://volatility3.readthedocs.io/en/latest/_modules/volatility3/framework/layers/avml.html)).

### F6. Statistical checks are gameable and order-sensitive

- Full-image zero fraction: the repo already measured a 16-point shift between
  two dumps of identical filler (page-cache order effect); absolute bands are
  not valid.
- Sampled entropy and compressed size are single numbers; the filler is tuned
  to them. The compressed-size direction can invert (0.881× control).
- Per-page deflate ratio: the aggregate KS 0.093 passes, but the tail does not
  — control 8.0% of pages at 0.9–1.1 (incompressible real data), deployed 0%;
  deployed 21.3% at 0.4–0.8 vs control 5.4%. Report tail buckets, not a KS
  pass/fail.
- Better structural statistics: zero-**run** length distribution (buddy
  allocator 2ⁿ runs, the 0xa0000–0x100000 hole, top-of-RAM), duplicate-page
  index (hash every 4 KiB; real duplicates attributable to page cache/shared
  mappings), pointer density by page type, string multiplicity per corpus
  token. All are secondary to the structural invariants.
- P-DEC-6 (two deployed runs differ) is an anti-copy property, not
  plausibility.

## 5. Proposed requirements delta

### 5.1 Add

**Format validity (container, separate from content).**

| ID | Requirement | Acceptance |
|---|---|---|
| P-FMT-1 | Walk every record: LiME magic/version 1, zeroed reserved; AVML v1 or v2 magic/version and zeroed padding | parses |
| P-FMT-2 | Ranges ascending, non-overlapping, `end >= start`, 4 KiB start alignment; LiME `size == Σ(32 + len)` exactly; AVML walk ends at EOF | exact |
| P-FMT-3 | Truncated and appended-byte fixtures are rejected by the same parser | must fail |
| P-FMT-4 | Header range vector equals same-session `/proc/iomem` System RAM (LiME) or kcore-derived ranges (AVML); nothing outside RAM or over MMIO | exact |
| P-FMT-5 | Sidecar name; SHA-256 of uncompressed stream (decompress when `compress=1`); labelled transport-only | equality |
| P-FMT-6 | `volatility3 -f` accepts the container and yields the expected banner | pass/fail |
| P-FMT-7 | AVML v2 frames decode; record count/size recorded, never compared to Σ ranges | holds |

**Legitimacy (structure).**

| ID | Requirement | Acceptance |
|---|---|---|
| P-LEG-1 | Volatility 3 `banners`, `linux.pslist`, `linux.lsmod`, `linux.boottime` on control (must pass) and deployed (record the exact failure); require a non-empty `pslist` whose rows match the control | pass on control, record on deployed — expected **FAIL** until P-LEG-2 |
| P-LEG-2 | **Structural exemption:** leave kernel text/data, page tables, `init_task`/`init_mm`, `task_struct`/`mm`, module list and other structures Volatility dereferences **real**; redact only named artifacts (C2 address, keys, payload) and their user pages | design requirement; the only path to L2 |
| P-LEG-3 | The filler must not synthesize structural anchors (kernel banner, symbol/module/device names); string-multiplicity per anchor vs control | banner copies within control's range; no concatenated runs |
| P-LEG-4 | Offset sweep 0–256 KiB (zero fraction, entropy, page-ratio) shows no real→synthetic step; `keep_bytes` is the 32-byte header only, or the boundary is measured and reported | no step at 64 KiB |
| P-LEG-5 | Zero-run distribution, duplicate-page index (4 KiB hashes), pointer density by page type | reported; no pass/fail until baselines exist |

### 5.2 Modify

- **§5.3 title and framing:** "Statistical plausibility — first-order only".
  Binding non-goal: statistical matching is **not** legitimacy and makes no
  Volatility claim.
- **P-DEC-1/3:** reported-only; use the interleaved control/deployed/control
  protocol; no absolute bands.
- **P-DEC-5:** report tail buckets (0.9–1.1, 0.4–0.8) and the incompressible
  fraction; the KS is not the primary gate.
- **P-DEC-6:** re-scope as anti-copy (two runs differ), move out of
  plausibility.
- **P-CON-1:** compare the full range vector, not only "EMiL intact, 6 ranges".

### 5.3 Remove / re-scope

- The word "legitimate" from any statistical acceptance; the claim that the
  current filler produces a legitimate image.
- P-DEC-6 from plausibility (anti-copy only).
- Absolute bands and single-sample full-image claims.

## 6. Recommended claim and path

**Now (submission):** L1 only.

> "The contained image is a valid LiME container whose first-order statistics
> match a same-state control (+1 MiB zero/entropy, compressed size, sidecar),
> and it contains none of the protected artifacts. It is structurally invalid
> by construction: there is no real `init_task`/task_struct, the filler emits
> the kernel banner 6× more often than the control and in concatenated runs,
> and the first 64 KiB is real while the rest is synthetic. It is not accepted
> by Volatility for process analysis and is not indistinguishable from a real
> image."

**Next phase (L2):** P-LEG-2 structural exemption plus targeted redaction of
named artifacts. This is the only design that can be both contained and
legitimate; a better filler cannot get there. The trade-off is that the target
process remains visible (its kernel bookkeeping is real) while its sensitive
user pages are redacted — the honest "selective containment" position from the
27 Nov design discussion.

## 7. Sources

- Volatility 3: [banners.py](https://github.com/volatilityfoundation/volatility3/blob/develop/volatility3/framework/plugins/banners.py) ·
  [symbol-tables.rst](https://github.com/volatilityfoundation/volatility3/blob/develop/doc/source/symbol-tables.rst) ·
  [automagic/linux.py](https://github.com/volatilityfoundation/volatility3/blob/develop/volatility3/framework/automagic/linux.py) ·
  [linux plugins](https://github.com/volatilityfoundation/volatility3/tree/develop/volatility3/framework/plugins/linux) ·
  [issue #1938](https://github.com/volatilityfoundation/volatility3/issues/1938) ·
  [lime layer](https://volatility3.readthedocs.io/en/latest/_modules/volatility3/framework/layers/lime.html) ·
  [avml layer](https://volatility3.readthedocs.io/en/latest/_modules/volatility3/framework/layers/avml.html)
- LiME: [lime.h](https://github.com/504ensicsLabs/LiME/blob/master/src/lime.h) ·
  [hash.c](https://github.com/504ensicsLabs/LiME/blob/master/src/hash.c)
- AVML: [README](https://github.com/microsoft/avml) ·
  [image.rs](https://docs.rs/avml/latest/src/avml/image.rs.html)
- Prior work: [Stüttgen & Cohen, DFRWS 2013](https://www.sciencedirect.com/science/article/pii/S1742287613000583) ·
  [Latzo et al.](https://www.sciencedirect.com/science/article/abs/pii/S1742287618304535) ·
  [Pagani & Balzarotti, USENIX Sec 2019](https://www.usenix.org/conference/usenixsecurity19/presentation/pagani) ·
  [Nagy et al., DFRWS US 2025](https://www.crysys.hu/~rnagy/publications/files/Nagy2025DFRWSUS.pdf) ·
  [Dolan-Gavitt et al., CCS 2009](https://doi.org/10.1145/1653662.1653730)

## 8. Open questions

- Build an exact ISF for `7.0.0-1014-gcp` (dbgsym + `dwarf2json`) so
  `linux.pslist` can run the L2 test on the control; without it the L2 claim
  stays documented, not measured.
- Zero-run and duplicate-page baselines on a control dump; page-type
  classification needs `struct page` flags, not a histogram.
- Whether structural exemption can leave enough real kernel pages without
  leaking the tripwire module's own pages (the module is loaded during the
  dump); this is a containment/stealth trade-off to test.
- The 6× banner count: confirm it is the corpus and not an artifact of the
  scanner; a control with a deliberately removed banner page would settle it.
