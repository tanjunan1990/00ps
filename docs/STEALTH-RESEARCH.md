# Stealth research — measures, measured efficacy, and a measurement plan

27 November 2026. Scope: the `tripwire_lkm` POC (LiME/AVML in-guest acquisition).
Question: if stealth is a project goal, which concealment measures actually work,
what do they buy, what still detects them, and how should we measure that?

**Bottom line.** Full stealth is **not achievable** for this tool. Every measure in
the published set is documented as detectable, and the combination that survives a
seven-source cross-view check has never been published on kernel ≥ 6.4. The
project's **provisional no-go on concealment (P4, 2026-11-16)** was correct; the
research sharpens the reason: it is not only time, it is that partial concealment
is itself a fingerprint, and a root analyst can always read the module's memory
(`/proc/kcore`) or capture from outside the guest. The honest deliverable is a
**measured stealth analysis**, not a concealed build.

## 1. What the plan and proposal say

- `docs/PLANNING.md`: “Plus one more thing … **hide ourselves**, so the person
  dumping memory does not find us and stop us”; “Does it hide: **Yes, fully**.”
- `docs/PROJECT-PLAN.md` P4: 20 Nov go/no-go; close `/proc/modules`, `/sys/module`,
  `dmesg`, taint; attempt kallsyms and the kprobe list; “**Either a concealed
  build or a documented visible one — not a half-hidden one.**”
- **Decision 2026-11-16 (provisional): no-go.** Concealment is not built; the
  visible build ships and the report states the limitation. Revisit only if the
  report, manual and video are already on schedule.
- `docs/REQUIREMENTS.md` §Concealment: requested posture “fully concealed”;
  all-or-none; open item “how far concealment must go.”
- `docs/REQUIREMENTS-POC.md` O9: concealment and persistence are **out** of the
  POC; the module is visible and unloadable.

So the user’s memory is right — stealth was in the plan — but the recorded
decision was a **provisional no-go**, and this research tests that decision.

## 2. Operational definition

Stealth is not a property of the build; it is a property of *(build, analyst
probe bundle)*. Fix five bundles:

| Bundle | Analyst capability |
|---|---|
| **B_UNPRIV** | live host, no root: `lsmod`, `/proc/modules`, `/sys/module`, `dmesg` (if unrestricted), taint |
| **B_ROOT** | root: kallsyms, vmallocinfo, kprobe list, `modinfo`, ftrace module maps, `/proc/kcore` |
| **B_IMAGE** | image only: Volatility `linux.lsmod`, `hidden_modules`, `check_modules`, structural checks |
| **B_DISK** | disk only: `.ko`, build tree, journal, history, package DB, git |
| **B_OUT** | out-of-guest: hypervisor snapshot, kdump second kernel, PCIe DMA, cold boot |

Define **S(B) = 1 − P(detect | B)**. Do not collapse the five into one score.
`S(B_OUT) = 0` by construction: a second kernel or a DMA read observes module
memory the guest cannot filter. The measurement is conditional, per bundle.

## 3. Measured baseline — the visible build (27 Nov, before any concealment)

Sensor loaded with `loud=0`; probes run as root; sensor unloaded afterwards. Raw
output: `results/2026-11-27-stealth-baseline/analyst-view.txt`.

| # | Probe | Result | Exposes |
|---|---|---|---|
| 1 | `lsmod` | `tripwire_lkm 86016 0` | name, size, refcount |
| 2 | `/proc/modules` | `tripwire_lkm 86016 0 - Live 0x0000000000000000 (OE)` | same, plus out-of-tree flag |
| 3 | `/sys/module/tripwire_lkm/parameters/` | `block_modules`, `block_traces`, `deceive`, `junk_random`, `keep_bytes`, `loud`, `plausible`, `poison`, `scrub`, `scrub_register` | intent and controls |
| 4 | `dmesg` | capability manifest, canary line, open-hook line, records | name, canary, routes |
| 5 | `/proc/sys/kernel/tainted` | **12288** | out-of-tree + unsigned; sticky after `rmmod` |
| 6 | kprobe list | `copy_mc_to_kernel`, `do_init_module`, `kernel_sendmsg`, `kernel_write` (4 shown; ~9 registered) | hook surface |
| 7 | `/proc/kallsyms` | `tw_scrub_register_get`, `poison_bump`, `tw_context_add`, … `[tripwire_lkm]` | module symbols |
| 8 | `modinfo` | “Kernel-space anti-acquisition tripwire…” | description, srcversion, unsigned |
| 9 | `/sys/module/tripwire_lkm/sections/` | `.bss`, `.call_sites`, … | loaded sections |
| 10 | `/proc/vmallocinfo` | no `tripwire` match observed | not a reliable surface here (permissions/layout) |
| 11 | disk | `tripwire_lkm.ko`, `.tripwire_lkm.ko.cmd` | build path, compile line |
| 12 | journal | same `tripwire:` lines as dmesg | persistent copy |

**Baseline: 11 of 12 probes expose the tool.** `S(B_UNPRIV) = 0`,
`S(B_ROOT) ≈ 0`, `S(B_DISK) = 0`, `S(B_IMAGE)` fails for a different reason (the
dump is structurally invalid; see §5.7), `S(B_OUT) = 0`. This matches the plan's
no-go and the code's own “deliberately does NOT hide itself.”

## 4. Measure catalogue and efficacy

### 4.1 Module inventory

| Measure | Hides | Residual detection | Efficacy |
|---|---|---|---|
| `list_del_init(&THIS_MODULE->list)` + scrub `LIST_POISON` | `/proc/modules`, `lsmod` | kset, `mod_tree`, vmap list/tree, `bug_list`, ftrace maps, memory carve | hides one source; list-vs-kset caught 23/55 rootkits alone |
| `kobject_del()` / kset unlink | `/sys/module` | module list, `mod_tree`, vmap, ftrace | half-measure |
| kallsyms removal (implicit via list unlink) | `[tripwire_lkm]` tags in the **module section** | the **ftrace section** still emits the module's init symbol via `ftrace_mod_maps` (host-conditional; the module's own ftrace kprobes create it); symbols resolve to bare addresses in traces (anomaly); `/proc/kcore` | “free” for the module section, not for the ftrace line — corrected 27 Nov |
| kprobe hiding | kprobe list | `kprobe_table`, `__builtin__kprobes`, callback pointers in module text | no supported way; unregister = lose the hook |

**The decisive result:** Nagy et al. (DFRWS US 2025) evaluated 55 dumps across 27
kernel versions. Volatility’s list-vs-kset check alone caught 23/55; a
seven-source cross-view plugin caught **55/55**, including rootkits that had
cleaned the lists. Almost none of 35 open-source rootkits hid from the bug list,
module layout tree or `ftrace_mod_maps`. Hiding every source is undocumented
work, per kernel version, with crash risk.

### 4.2 Taint

Out-of-tree (4096) + unsigned (8192) = **12288**. `proc_taint()` only ORs bits
(“taint values can only be increased”), so the sysctl cannot clear it; writing
`tainted_mask` directly is an exploit, not a feature, and the load-time dmesg
lines and journald copies remain. `rmmod` does not clear it. **Not concealable.**

### 4.3 Kernel 6.4+ layout

6.4 replaced `module_layout` with `struct module_memory`; 6.9 replaced
`vmap_area_list`/`vmap_area_root` with per-node `vmap_nodes`. A concealment
would have to unlink `mod_tree`, `bug_list`, the vmap node, and the ftrace maps
— undocumented on this kernel, with `vfree` correctness at stake. The published
rootkits mostly do not attempt it. **High risk, no published recipe.**

### 4.4 The root analyst and `/proc/kcore`

`/proc/kcore` registers the entire `MODULES_VADDR` range as `KCORE_VMALLOC`, so
module text, rodata and the `struct module` are dumpable regardless of which
lists were edited. Volatility’s `linux.malware.hidden_modules` carves
cacheline-aligned `struct module` objects inside module allocation bounds — it
does not walk the list, so list cleaning does not defeat it. `crash`/`drgn`
`search`/`rd` work on a dump. **There is no configuration in which cleaned lists
hide code that is still executing.**

### 4.5 Logs and disk

| Artifact | Removable? | Residual detection | Efficacy |
|---|---|---|---|
| dmesg ring (`dmesg -C`) | yes | journald `ReadKMsg` copy; boot clear | none alone |
| journald / rsyslog | only if FSS absent | `journalctl --verify`, seal, remote ship | low |
| auditd `KERN_MODULE` | root-editable in a race | off-box audit, STIG rules | low |
| bash history | yes | sudo syslog `COMMAND=`, timestamp gaps | low |
| `.ko` / build tree | yes | git history, `.cmd` build path, ctime | medium |
| git repo / reflog / public remote | push-rewrite only | GitHub, reflog, forks/caches | very low |
| taint | **no** | sticky for the boot | **none** |
| ctime | no (kernel sets it) | any inode change | **none** |

Cleanup **converts silence into evidence**: a cleared ring beside a tainted
kernel and a journal copy is a contradiction; an untouched tainted host is merely
noisy. The repo’s own runbook already does `dmesg -C` before `insmod`
(`RUNBOOK-HOST.md:111`), so the gap is already part of the record.

### 4.6 Timing and behaviour

The hooks add work on every copy/export; the dump is measurably slower in some
runs (83 s vs 45 s uncompressed; 230 s vs 283 s compressed in another state —
timing is noisy and state-dependent). A rigorous timing comparison needs the
same-state/interleaved protocol. The analyst can compare against a baseline; a
large overhead is a behavioural tell even if every list is clean.

### 4.7 The image itself

Stealth of the **host** does not make the **dump** legitimate. The current
whole-image filler is structurally invalid: 16,356 banner matches vs 2,743 in a
control (6×, concatenated), no real `init_task`/task list, a 64 KiB real prefix.
Even a perfectly hidden module produces a dump that fails a structural check.
The path to a parseable dump is structural exemption + targeted redaction
(P-LEG-2), which is a separate, larger design — and still not L3.

## 5. Measurement plan

### 5.1 Metrics

- **Surface coverage** `C = closed/n` per bundle (necessary, not sufficient).
- **Per-probe detection probability** `P_d(p)` over repeated trials.
- **Time-to-detect**, as an ordinal index in RFC 3227 order (live → memory →
  disk → logs), not wall-clock seconds.
- **Cost** (person-days, LOC, kernel-version coupling) and **risk** (UAF,
  refcount, `rmmod` crash, lockup).
- **Residual detection**: probes that cannot be closed at any effort (taint,
  module layout tree, `/proc/kcore`, out-of-guest).
- **Admissibility rule:** a concealment claim is valid only if the weakest probe
  in the named bundle is closed, and every open probe is listed. No weighted
  score.

### 5.2 Harness (one row per probe, control-relative)

| Probe | Command | Pass (hidden) |
|---|---|---|
| module list | `grep -c . /proc/modules` | count equals control; name absent |
| sysfs | `ls /sys/module/` | no entry |
| dmesg | `dmesg \| grep -i tripwire` | zero lines from boot |
| taint | `cat /proc/sys/kernel/tainted` | unchanged vs control (note: LiME taints too) |
| kallsyms | `grep -i tripwire /proc/kallsyms` | zero |
| kprobes | kprobe list | equals control; no unnamed entries |
| vmallocinfo | `grep -i tw_ /proc/vmallocinfo` | no match |
| disk | `find /lib/modules -name 'tw*'`; `modinfo` | empty |
| image inventory | `vol -f x lime linux.hidden_modules` | empty |
| image structure | `linux.lsmod` | module count matches disk |
| image content | zeros/entropy/gzip/digest | same-state control band |
| egress | `tcpdump` on the TCP route | no image bytes |

### 5.3 Experimental design

- Cells: visible baseline; `dmesg-quiet`; list-hide; sysfs-hide; kallsyms-hide;
  all-live; all-live + filler.
- Cross two known confounds: **sensor-before-tool vs tool-before-sensor**, and
  **cache state** (drop caches before each dump).
- Controls: sensor unloaded; sensor loaded `poison=0`; a benign out-of-tree
  module (`tw_fixture.ko`) to calibrate the out-of-tree tell.
- 10 runs per cell, interleaved control/deployed/control, randomised order.
- Log git SHA, `uname -r`, all module params, full probe output, dmesg
  before/after, exit codes.
- Report the rate, not the best run.

## 6. Verdict

| Bundle | Visible build (measured) | After a hypothetical all-live concealment | After P-LEG-2 |
|---|---|---|---|
| B_UNPRIV | 0 | ~1 (if every live source closed) | ~1 |
| B_ROOT | ~0 | <1 (kprobe list, `/proc/kcore`, traces) | <1 |
| B_IMAGE | 0 (invalid structure) | 0 (still synthetic) | partial (L2; not L3) |
| B_DISK | 0 | 0 (unless disk cleaned) | 0 |
| B_OUT | 0 | 0 | 0 |

- **Full stealth is not achievable.** The cross-view result (55/55), the
  `/proc/kcore` view of `MODULES_VADDR`, the sticky taint, and the out-of-guest
  routes each independently defeat it.
- **Partial concealment is worse than none** — the plan’s all-or-none rule is
  supported by the published rootkit evaluations.
- **The provisional no-go was correct**, and the reason is stronger than time:
  the measures do not survive a competent analyst.

## 7. Recommendation

1. **Keep the visible build for the 29th.** Do not start a concealment branch
   now; the plan’s own rule says a half-hidden module is not shippable, and a
   four-day branch would not close B_IMAGE or B_OUT anyway.
2. **Ship the stealth analysis as the contribution**: the measured baseline, the
   bundle framework, the measure/efficacy matrix, and the 55/55 cross-view
   result. That demonstrates understanding and gives a falsifiable reason for
   the no-go.
3. **If the marker requires a stealth attempt**, scope it after submission as a
   time-boxed, all-or-none branch: `/proc/modules` → `/sys/module` → `dmesg` →
   taint → kallsyms → kprobes, with the go/no-go rule “all ordinary vectors or
   visible build.” Expect it to still fail B_IMAGE and B_OUT.
4. **Low-risk signature reduction** (optional, not “stealth”): neutral module
   name and parameter names, no canary print, tracepoints instead of nine
   kprobes, and state the 12288 taint that cannot be removed. The measured
   probes will still detect it; do not call it concealed.

## 8. Sources

- [Nagy et al., DFRWS US 2025 (PDF)](https://www.crysys.hu/~rnagy/publications/files/Nagy2025DFRWSUS.pdf) ·
  [ModXRef](https://github.com/CrySyS/ModXRef)
- [Volatility 3 `hidden_modules`](https://volatility3.readthedocs.io/en/stable/_modules/volatility3/plugins/linux/malware/hidden_modules.html)
- [KoviD / Phrack 71](https://phrack.org/issues/71/finding-hidden-kernel-modules-extrem-way-reborn.html) ·
  [KoviD](https://github.com/carloslack/KoviD)
- [Tainted kernels](https://docs.kernel.org/admin-guide/tainted-kernels.html) ·
  [journald.conf](https://www.freedesktop.org/software/systemd/man/latest/journald.conf.html) ·
  [module-signing](https://www.kernel.org/doc/html/v4.19/admin-guide/module-signing.html)
- [fs/proc/kcore.c](https://raw.githubusercontent.com/torvalds/linux/master/fs/proc/kcore.c) ·
  [kernel/module/kallsyms.c](https://raw.githubusercontent.com/torvalds/linux/master/kernel/module/kallsyms.c)
- [Pagani & Balzarotti, USENIX Sec ’19](https://www.usenix.org/conference/usenixsecurity19/presentation/pagani) ·
  [Styx, DFRWS EU ’18](https://dfrws.org/sites/default/files/session-files/2018_EU_paper_styx-countering_robust_memory_acquisition.pdf) ·
  [Harris, anti-forensics consensus](https://dfrws.org/sites/default/files/session-files/2006_USA_paper-arriving_at_an_anti-forensics_consensus_-_examining_how_to_define_and_control_the_anti-forensics_problem.pdf) ·
  [SoK: Anti-Forensics Evolution, DFRWS US ’26](https://dfrws.org/presentation/sok-anti-forensics-evolution-platform-coverage-and-mobile-residual-evidence/)
- Repo: `docs/PROJECT-PLAN.md` P4, `docs/PLANNING.md`, `docs/REQUIREMENTS.md`
  §Concealment, `docs/REQUIREMENTS-POC.md` O9, `docs/LITERATURE-REVIEW.md`
  Findings 3–4, `results/2026-11-27-stealth-baseline/`.
