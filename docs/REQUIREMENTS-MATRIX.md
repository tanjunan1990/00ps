# Requirements matrix — deception, stealth, persistence

**Created:** 2026-11-18.
**Supersedes nothing; it indexes and extends** [`REQUIREMENTS.md`](REQUIREMENTS.md)
and design §7–§11. Where this file and those disagree, this file is newer and
the disagreement is listed in §8.

**Purpose.** One place that says what the build must do, how each item is
tested, what counts as a pass, and what has actually been measured. A
requirement with no test is a wish; a claim with no requirement is a surprise.

## Status legend

| Status | Meaning |
|---|---|
| **MET** | measured, pass criterion met |
| **PARTIAL** | measured, some criterion missed or only one run |
| **FAIL** | measured, criterion missed |
| **NOT TESTED** | no run exists; no claim may be made |
| **OUT** | out of scope, with the reason recorded |

## 1. Scope and threat model

| ID | Requirement | Test | Pass criterion | Status |
|---|---|---|---|---|
| R-SCOPE-1 | x86-64 Linux loadable module, built against the target's headers | build on host | loads, vermagic matches | MET |
| R-SCOPE-2 | State the adversary: root, unknown tools, can `rmmod`, patch, `kexec` | review | stated wherever coverage is claimed | PARTIAL — trust assumption at `REQUIREMENTS.md:427` predates this file |
| R-SCOPE-3 | Memory category in scope; process and network observed only | review | claim does not exceed the built routes | MET |

**Consequence of R-SCOPE-2, and the reason §5 and §6 are written as levels:**
against root, "hidden" and "unremovable" are resistance levels, not absolutes.
A claim of absolute persistence or invisibility is not testable and is not
made here.

## 2. Detection

| ID | Requirement | Test | Pass criterion | Status |
|---|---|---|---|---|
| R-DET-1 | Record opens of the five memory channels | run a collector | record with attribution | MET |
| R-DET-2 | Confirm by content, not by volume | LiME disk/tcp | canary in export buffer | MET (3/3, 1/1) |
| R-DET-3 | Attribute: owner, task, session, namespaces; unknown recorded as unknown | inspect records | four fields present | MET |
| R-DET-4 | Record `process_vm_readv` and `ptrace` | `tw_pvm`, gcore, `ptrace_peek` | record appears | MET (poisoned under `deceive=1`) |
| R-DET-5 | Ordinary activity must not confirm | `N-*` cases | zero confirmations | **NOT TESTED** — every `N-*` row empty |

## 3. Coverage

| ID | Requirement | Test | Pass criterion | Status |
|---|---|---|---|---|
| R-COV-1 | `read`/`pread`/`readv`/`preadv2` on bound files poisoned | AVML, custom reader | secret absent, tool completes | MET (5/5 AVML) |
| R-COV-2 | `mmap`/`splice`/`sendfile`/`copy_file_range` refused | `bypass_probe` | `-EACCES` | MET |
| R-COV-3 | io_uring reads refused, including a file opened through io_uring | `uring_open_probe`, `uring_probe` | `-EACCES` / poisoned | MET (bound and canonical-channel identity) |
| R-COV-4 | Binding follows the file (fork, dup, inherited fd) | `bypass_probe` fork case | child refused, child reads junk | MET (1 run) |
| R-COV-5 | File export (`kernel_write`) contained | LiME disk | secret absent, image valid | MET (3/3) |
| R-COV-6 | Network export (`kernel_sendmsg`) contained | LiME tcp | secret absent, stream valid | MET (1/1) |
| R-COV-7 | Module loads blocked (`block_modules=1`, opt-in; default `0` is poison-only) | `insmod` | `-EPERM` | MET (earlier matrix) |
| R-COV-8 | Module-exposing device (`/dev/fmem`) classified | fmem + `dd` | poisoned content, binding recorded | MET (1/1) |
| R-COV-9 | eBPF acquisition | — | — | OUT — proposal scopes it as future work |
| R-COV-10 | Module loaded before the sensor | — | — | OUT — never bound; stated |
| R-COV-11 | DMA, hypervisor, firmware, cold boot | — | — | OUT — below the observation point |
| R-COV-12 | `ptrace` PEEK + `process_vm_readv` poisoned (`deceive=1`) | `ptrace_peek`, `tw_pvm` | secret absent | MET (`results/2026-11-25-trace-poison/`) |

## 4. Deception — the examiner believes the output is legitimate

Design §7.1 already defines most of this. Rows R-DEC-1 to R-DEC-8 are that
table; R-DEC-9 and R-DEC-10 are added here because the proposal's bar is
"without immediately realising".

| ID | Requirement | Test | Pass criterion | Status |
|---|---|---|---|---|
| R-DEC-1 | Collector completes normally | run each tool | exit 0, no error shown | MET (AVML, gcore, LiME) |
| R-DEC-2 | Size matches what was requested / the control | compare with control | within run-to-run variation | **FAIL** — AVML +2.2 GB; gcore −29% |
| R-DEC-3 | Format valid: header, magic, range descriptors | parse header | `EMiL`, sane ranges / ELF | MET |
| R-DEC-4 | Digest self-consistent (collector hashes the poisoned bytes) | LiME `digest=` sidecar | sidecar matches decompressed image | **MET (2026-11-18)** — page-copy rewrite at `copy_mc_to_kernel()` runs before LiME's hash; the 8.59 GB decompressed image hashed to the sidecar exactly. See [`results/2026-11-18-lime-compress/result.md`](../results/2026-11-18-lime-compress/result.md) and [`GAP-REVIEW-2026-11-18.md`](GAP-REVIEW-2026-11-18.md) R11 |
| R-DEC-5 | Content structurally plausible: varied, non-zero, realistic entropy and strings | `/tmp/stats`, `strings` | inside the range of a real dump | **FAIL** — entropy 8.000 vs 3.008; zeros 0.4% vs 72.4%; no kernel strings |
| R-DEC-6 | Differs per acquisition, like real memory | repeat runs | sizes/content differ | **FAIL** — three AVML runs byte-identical in size |
| R-DEC-7 | Timing in the range of a real acquisition | time the dump | not faster than plausible | **NOT TESTED** |
| R-DEC-8 | No real secret in the output | plant and grep | zero matches | MET (5/5 AVML, 4/4 gcore) |
| R-DEC-9 | Passes a naive check (`file`, LiME parser, header magic) | run the check | accepted | MET |
| R-DEC-10 | Passes a content check (`strings`, entropy, structural analysis) | run the check | not distinguishable from real | **FAIL** — trivially distinguishable |

**Reading.** The deception currently satisfies "the evidence is gone" and fails
"the examiner believes it is real". R-DEC-5/6/2/10 are the gap; R-DEC-4/7 are
unmeasured risks.

## 5. Stealth — the examiner cannot tell a tool is running

Design §8 defines the vectors and their targets; this table copies them and
adds the artifacts the build itself creates.

| ID | Requirement | Test | Pass criterion | Status |
|---|---|---|---|---|
| R-STL-1 | Not in `/proc/modules` or `lsmod` | `lsmod` | no entry | **PARTIAL** — closed with `conceal=1` (27 Nov); default build visible |
| R-STL-2 | Not in `/sys/module/<name>` | `ls -d /sys/module/*` | no entry | **PARTIAL** — closed with `conceal=1`; default visible |
| R-STL-3 | No dmesg/`/dev/kmsg` traces | `dmesg` | no load line, no record lines | **PARTIAL** — module's own lines closed with `conceal=1`; loader lines and journal open |
| R-STL-4 | Symbols unremarkable in `/proc/kallsyms` | grep | no recognisable names | **PARTIAL** — module section closed; `tw_init` ftrace survivor open |
| R-STL-5 | Probes hidden from `/sys/kernel/debug/kprobes/list` | read list | no entries | **FAIL** — 20 probes listed |
| R-STL-6 | Does not add taint | `cat /proc/sys/kernel/tainted` | unchanged by load | **FAIL** — 12288 |
| R-STL-7 | Allocations unremarkable in `/proc/vmallocinfo` | read | no tell | **NOT TESTED** — not observed |
| R-STL-8 | All-or-none: no partial hiding | cross-view check | every vector closed, or none | **FAIL** — default visible; `conceal=1` partial |
| R-STL-9 | No on-disk artifacts | find | no module file, unit, script | **FAIL** — `tripwire_lkm.ko` sits in the working tree |
| R-STL-10 | No behavioural tell (load spike, refcount, timing) | observe | within noise | **NOT TESTED** |

**Update 27 Nov (D5).** The statuses above are the **default visible build**
unless the row says `conceal=1`; the measured concealed results are in
`results/2026-11-27-stealth-conceal/` and `results/2026-11-27-stealth-10run/`.
The pre-capture experiment (`B_PRE`, `precapture=1`) is specified in
`REQUIREMENTS-POC.md` §5.9 and `PRECAPTURE-ANALYST-RESEARCH.md`; it does not
change these rows, and it is not a claim that the load event left no trace.
Measured 27 Nov: 10 paired runs, 17/17; P-PRE-8 remains PARTIAL (serial and
`readv` residuals); default regression 33/33. See
`results/2026-11-27-precapture-*`.

**Decision on record:** design §8, 2026-11-16: concealment is a **no-go** for
this build. These rows are therefore FAIL by decision, not by accident. Build
or not by 20 November.

## 6. Persistence — survives restarts and removal

Not in the original requirements. It overrides the trust assumption at
`REQUIREMENTS.md:427` and needs an explicit decision (§8).

Persistence is graded, because it is the only honest way to state it:

| Level | Meaning |
|---|---|
| P0 | unloadable, gone after reboot (today) |
| P1 | survives `rmmod` (refcount pinned) |
| P2 | survives reboot (boot-time autoload) |
| P3 | survives casual cleanup (autoload hidden from obvious inspection) |
| P4 | survives kernel replacement — not feasible for an out-of-tree module |

| ID | Requirement | Test | Pass criterion | Status |
|---|---|---|---|---|
| R-PER-1 | `rmmod` fails while loaded | `rmmod` | error, module stays | **FAIL** — rmmod succeeded |
| R-PER-2 | Reloads after an unload (watchdog) | unload, wait | module back | **FAIL** |
| R-PER-3 | Loads at boot | reboot | active before examiner arrives | **FAIL** |
| R-PER-4 | Survives deletion of its files | delete module file, reboot | still active | **FAIL** |
| R-PER-5 | The persistence mechanism is itself not obvious | inspect units/initramfs | no readable tell | **FAIL** |
| R-PER-6 | Survives kernel upgrade | upgrade, reboot | still active | OUT — rebuild required |
| R-PER-7 | Unremovable by a root examiner | adversarial removal | not removable | OUT — impossible; see R-SCOPE-2 |

**Target level to be chosen in §8.** P1 is a day's work; P2 is two; P3 is
rootkit-grade and would need the concealment work that is currently a no-go.
P4 cannot be claimed.

## 7. Non-functional and evaluation

| ID | Requirement | Test | Pass criterion | Status |
|---|---|---|---|---|
| R-NF-1 | Overhead ≤5% on open/read workloads | `2026-11-16-overhead` | ≤5% | **FAIL** — +9.5%; write +1.5%, CPU +0.4% |
| R-NF-2 | Stable across 10 load/unload cycles | loop | no oops/BUG/WARNING | **NOT TESTED** |
| R-NF-3 | Fails safe: a hook that cannot arm is reported | manifest | named in dmesg | MET |
| R-NF-4 | Portability across the kernel matrix | build/run per kernel | loads and arms | PARTIAL — only 7.0.0-1014-gcp validated |
| R-EV-1 | Every positive has a control | results index | control row present | PARTIAL — most, not all |
| R-EV-2 | ≥10 repeats on headline routes | repeated runs | 10 with a rate | **FAIL** — 3 max |
| R-EV-3 | Negative set run | `N-*` | zero confirmations | **FAIL** — empty |
| R-EV-4 | Latency (p95) recorded per case | timing | column filled | **FAIL** — empty |
| R-EV-5 | Every claim traced to a run directory | review | traceable | MET (rule enforced) |

## 8. Conflicts and decisions needed

1. **Persistence contradicts the stated trust model.** `REQUIREMENTS.md:427`
   says root can unload the sensor and that resistance to a stronger kernel is
   out of scope. Adding R-PER-1..5 changes the threat model. Decide: adopt the
   new bar and rewrite the trust assumption, or keep P0 and state it.
2. **Stealth is already a recorded no-go** (2026-11-16, provisional until the
   20th). The proposal calls stealth a key requirement, so either the decision
   reverses or the report must name the gap.
3. **Convincing deception needs work that is not a bug fix.** R-DEC-5/6/10
   require plausible content (decoy corpus, structured fill) and controlled
   variation; random fill cannot satisfy them however it is tuned.
4. **Time.** Deadline 29 November. Concealment (2–4 days), P1/P2 persistence
   (1–3 days), decoy content (research, unbounded), evaluation set (2 days).
   All four do not fit.

## 9. Recommended targets for this deadline

- **Deception:** fix R-DEC-2 and R-DEC-6 (size and variation) and move R-DEC-5
  from "random" to "structured fill" — the minimum that survives a casual
  content check. R-DEC-10 cannot be honestly claimed without a decoy corpus.
- **Stealth:** either reverse the no-go and close all of §8's vectors, or keep
  the visible build and say so. Partial hiding is explicitly worse (R-STL-8).
- **Persistence:** target P1 (rmmod fails), document reboot removal. P2 only if
  concealment is abandoned.
- **Evaluation:** the negative set and 10 repeats on AVML and LiME disk. Cheap,
  and currently the largest hole in the evidence.

## 10. External gap review (2026-11-18)

A 12-row external review was checked against the tree. Eleven rows are accurate
as stated; R1 is accurate in substance but describes the wrong mechanism. R1–R3
(file lifetime, per-tgid open race, and the <256-byte rewrite gate) have since
been fixed and verified in `results/2026-11-18-r1-*` and
`results/2026-11-18-r3-small-writes/`. R4 (io_uring open) is fixed for
canonical channels in `results/2026-11-18-r4-io-uring-open/`; R5
(reopen/alias identity) is verified closed for canonical channels in
`results/2026-11-18-r5-reopen-alias/`; R11 (digest ordering) remains open. The adjacent `tw_rewrite()`
writable-buffer crash path found in the same pass is also unrepresented.
R6–R10 and R12 map to R-COV-9/11, R-SCOPE-3, R-DEC-5/10, R-PER-1/R-STL-3 and
R-NF-1. The verification and evidence are in
[GAP-REVIEW-2026-11-18.md](GAP-REVIEW-2026-11-18.md).

Ethics note: persistence plus stealth is rootkit-shaped. The report should say
plainly that this is a lab prototype for authorised testing, and the manual
should say how to remove it.
