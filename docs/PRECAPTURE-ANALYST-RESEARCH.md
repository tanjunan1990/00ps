# Pre-capture analyst path — research

27 November 2026. Question: **what does an analyst do, run and read *before*
memory capture, and can the tripwire be undetected at that moment?**

This is research, not a requirement or a claim. It extends
[`ACQUISITION-ANALYST-PATH-RESEARCH.md`](ACQUISITION-ANALYST-PATH-RESEARCH.md)
(which covers the whole path, step 2 in one row) by expanding the pre-capture
window into commands, tools and timing. It does not supersede
[`STEALTH-RESEARCH.md`](STEALTH-RESEARCH.md) or
[`STEALTH-S2-RESEARCH-PLAN.md`](STEALTH-S2-RESEARCH-PLAN.md); those own the
measure catalogue and the S2 surfaces.

**Evidence labels.** `[measured]` = a run under `results/` on the lab kernel;
`[source]` = read from upstream kernel source (URL in §10); `[tool]` = read from
the tool's published policy/artifacts; `[inference]` = reasoning from those.

---

## 1. What "before capture" actually is

It is a window with three clocks, not one moment:

| Clock | What happens | Can the loaded module change it? |
|---|---|---|
| **T-load** | `init_module` runs. The kernel logs the module name, taints, signs, audits, uevents *before* `mod->init()` executes. | **No** — the code is not running yet (§6). |
| **T-triage** | Analyst runs live commands and collectors; may take minutes to hours. | **Partly** — this is the window a concealment can act in. |
| **T-capture** | LiME/AVML reads memory. | Yes — that is the existing containment work. |

A requirement phrased "undetected before capture" therefore has two different
meanings, and they are not interchangeable:

1. **No trace was created at T-load.** Not achievable by a loadable module on a
   kernel with module-signature verification and journald/auditd/serial enabled
   (§6). Only an in-tree/built-in sensor, or a signed module with an enrolled
   key, avoids the load trace.
2. **No *live* surface read at T-triage reveals it.** Achievable for a named set
   of text surfaces, provided the analyst does not read the persisted log copy
   (`journalctl -k`, audit log, serial console) or raw memory (§7).

The project must say which one it is claiming. "Undetectable" unqualified is
false for (1) on this architecture.

**Why T-triage exists at all.** The standards put kernel state and memory in the
same volatility tier, and require volatile evidence first:

- RFC 3227 §2.1: registers/cache; then **routing table, ARP cache, process
  table, kernel statistics, memory**; then temporary filesystems; disk; remote
  logs; topology; archives. §5 also warns: "modern rootkits may be installed
  through loadable kernel modules, you should consider that your tools might not
  be giving you a full picture" ([RFC 3227](https://www.rfc-editor.org/rfc/rfc3227.txt)).
- NIST SP 800-86 integrates the same sources and treats live response as a
  first-class collection problem ([NIST](https://csrc.nist.gov/pubs/sp/800/86/final)).
- ISO/IEC 27037 fixes identify → collect → acquire → preserve
  ([ISO](https://www.iso.org/standard/44381.html)).

Because process/module/kernel state is *as volatile as memory*, a competent
analyst reads it **before** the capture, even though the standard groups the two.
That is the window this request is about.

---

## 2. Tools that run in the pre-capture window

| Tool | What it collects before memory | Source |
|---|---|---|
| **UAC** (Unix-like Artifacts Collector) | `ir_triage` profile: process (`ps`, `lsof`, `procfs_information`, `procstat`, `pstree`), network, **system** (`lsmod`, `ls -la /sys/module`, per-module `parameters`, `kernel_tainted_state`, `journalctl --list-boots`, `auditctl`, `bpftool`, `ebpf`), `chkrootkit`, `osquery`; logs and files. Memory acquisition is a separate, optional artifact (`artifacts/memory_dump/avml.yaml`). The README states it "adheres to the order of volatility". | [UAC](https://github.com/tclahr/uac), [`ir_triage.yaml`](https://raw.githubusercontent.com/tclahr/uac/master/profiles/ir_triage.yaml) |
| **Velociraptor** | `Linux.Proc.Modules` (reads `/proc/modules`), `Linux.Sys.Pslist`, `Linux.Sys.Users`, `Linux.Sys.Services`, `Exchange.Generic.Collection.UAC`; Linux live-analysis notes explicitly recommend `cat /proc/modules`, `cat /proc/modules | grep OE`, `/sys/module/`, `cat /proc/sys/kernel/tainted`, `dmesg | grep taint`. | [Linux live analysis](https://w0-0p.github.io/Linux-Forensics/Live_Analysis/Live_Analysis.html), [Velociraptor](https://github.com/Velocidex/velociraptor) |
| **osquery** | `kernel_modules` table; its fuzz path is `/proc/modules`, so a list-hidden module is invisible to it. | [`kernel_modules.table`](https://raw.githubusercontent.com/osquery/osquery/master/specs/linux/kernel_modules.table) |
| **rkhunter** | Reads `/proc/modules` for loaded modules and compares the loaded set against available `.ko` files; has a bad-LKM-name list. | [rkhunter source](https://sourceforge.net/p/rkhunter/rkh_code/ci/7d038a906063d39690d1fee9498750e9687ce767/tree/files/rkhunter) |
| **chkrootkit** | LKM test; UAC's `ir_triage` runs it. | [chkrootkit](https://github.com/everstake/chkrootkit) |
| **auditd** | `-a always,exit -F arch=b64 -S init_module,delete_module`, and `AUDIT_KERN_MODULE` records. MITRE DC0031 lists this as the Linux collection measure for module load. | [MITRE DC0031](https://attack.mitre.org/datacomponents/DC0031/) |
| **journald** | Reads `/dev/kmsg` continuously; `journalctl -k` is the persisted kernel log. | [journald.conf(5)](https://www.freedesktop.org/software/systemd/man/latest/journald.conf.html) |
| **EDR / eBPF** | Falco, Tracee, bpftrace, auditd `KERN_MODULE`, module-load alerts; continuous, at T-load. | [Linux live analysis](https://w0-0p.github.io/Linux-Forensics/Live_Analysis/Live_Analysis.html), [MITRE DC0031](https://attack.mitre.org/datacomponents/DC0031/) |
| **Volatility / ModXRef** | Image-side only, but defines the cross-view check the live analyst is imitating: modules from list, kset, tree, bug list, ftrace, exit, taint; 7 sources. | [ModXRef](https://github.com/CrySyS/ModXRef), [Nagy 2025](https://www.crysys.hu/~rnagy/publications/files/Nagy2025DFRWSUS.pdf) |

**The practical point.** The open-source IR collectors do **not** stop at
`lsmod`. UAC's `kernel_tainted_state.yaml` is three commands:

```sh
cat /proc/sys/kernel/tainted
dmesg | grep -i taint
grep "(.*)" /proc/modules
```

and `kernel_modules.yaml` is:

```sh
ls -la /sys/module
ls -la /sys/module/<module>/parameters   # for every module
```

A concealment that closes `lsmod` but leaves taint, `dmesg` or `/sys/module`
fails the stock UAC profile. This is a stronger bar than the project's current
12-probe harness, which does not run UAC's cross-checks.

---

## 3. The command inventory and what it reveals

Grouped by the order an analyst actually runs them. "Current build" is the
`conceal=1` build as measured on `7.0.0-1014-gcp` (see
`results/2026-11-27-stealth-conceal/result.md` and
`results/2026-11-27-stealth-10run/`).

| # | Command | Reveals | Current build |
|---|---|---|---|
| 1 | `uname -a`, `/proc/version`, `date`, `uptime`, `/proc/cmdline` | environment, boot time | no tell |
| 2 | `cat /sys/kernel/security/lockdown`, `mokutil --sb-state` | whether unsigned modules can load / whether the analyst should distrust the host | context, not a tell |
| 3 | `lsmod` | name, size, refcount | **closed** `[measured]` |
| 4 | `cat /proc/modules` | same, plus `(OE)` flag and base | **closed** `[measured]` |
| 5 | `cat /proc/modules \| grep OE` | out-of-tree/unsigned modules, by design | **closed** `[measured]` |
| 6 | `ls -la /sys/module` | module tree | **closed** `[measured]` |
| 7 | `ls -la /sys/module/<m>/parameters` | `poison`, `deceive`, `keep_bytes`, `plausible`, `scrub`, `conceal` — intent and controls | **closed** for the sensor `[measured]` |
| 8 | `cat /sys/module/<m>/sections/*` | loaded sections | **closed** with the sysfs dir `[measured]` |
| 9 | `cat /proc/sys/kernel/tainted` | 12288 = OOT 4096 + unsigned 8192 | **open** `[measured]` |
| 10 | `dmesg \| grep -i taint` | `tripwire_lkm: loading out-of-tree module taints kernel` and the signature warning | **open** `[measured]` |
| 11 | `dmesg`, `/dev/kmsg`, `klogctl(2)` | capability manifest, canary, records | **open** (loader lines); module's own records closed `[measured]` |
| 12 | `journalctl -k` | persisted copy of 10/11 | **open** `[inference]` (journald reads `/dev/kmsg`; not re-measured in the 27 Nov probe) |
| 13 | `ausearch -m KERN_MODULE` / `auditctl -l` | module name at load, if auditd/rule present | **untested** `[inference]` |
| 14 | `grep -i tripwire /proc/kallsyms` | `tw_init [tripwire_lkm]` survives the list unlink via `ftrace_mod_maps` | **open** `[measured]` |
| 15 | `cat /sys/kernel/debug/kprobes/list` | 20 probes by symbol (`kernel_write`, `kernel_sendmsg`, `copy_mc_to_kernel`, ...) | **open** `[measured]` |
| 16 | `grep -i tripwire /proc/vmallocinfo` | module vmalloc areas; the probe found no name match, so either the areas do not carry the name or the sample missed them | **not observed** `[measured]` |
| 17 | `bpftool prog list`, `perf`, `trace-cmd`, `available_filter_functions`, `touched_functions` | trace/kprobe footprint | **untested** `[inference]` |
| 18 | `ps auxf`, `ps -eLf`, `pgrep -a` | process/thread footprint | **closed** `[measured]` |
| 19 | `find /lib/modules -name '*tripwire*'`, `modinfo` | the `.ko` on disk and its description | **open** `[measured]` |
| 20 | `journalctl`, `/var/log/kern.log`, shell history, git tree | disk/paper trail | **open** `[measured]/[inference]` |
| 21 | serial console / Cloud Logging | the same kernel log, off-host | **open by construction** `[inference]` |
| 22 | `/proc/kcore`, `crash`, `drgn` | raw module text/name in `MODULES_VADDR` | **open** `[inference]`, `/proc/kcore` is readable to root |
| 23 | Volatility on the captured image | `linux.lsmod`, `hidden_modules`, `mod_xref` cross-view | **dump-side**, separate problem |

**Observation.** The measured 12-probe harness undercounts the analyst. It does
not include `journalctl -k`, auditd, the serial console, or the cross-view
comparison that ModXRef formalises. Any requirement set must be built from the
analyst's commands (this table), not from the harness's existing rows.

---

## 4. The load event is logged before the module can act

This is the structural finding. `[source]`

1. `load_module()` calls `audit_log_kern_module(info->name)` and then
   `module_augment_kernel_taints(mod, info)` **before** `do_init_module()` calls
   `mod->init()` (`kernel/module/main.c`, lines 3499–3509, 3613).
2. `module_augment_kernel_taints()` prints
   `%s: loading out-of-tree module taints kernel` and
   `%s: module verification failed: signature and/or required key missing`
   (same function, lines 2593–2633).
3. `journald` reads `/dev/kmsg` continuously, so the line reaches the journal
   before or while `tw_init()` runs.
4. On GCP, the serial console and Cloud Logging retain the kernel log off-host;
   the guest cannot retract it.
5. `audit_log_kern_module` sets an `AUDIT_KERN_MODULE` record in the current
   syscall's audit context; with auditd and the `init_module` rule it is written
   to `audit.log`.
6. The taint bits are sticky: `proc_taint()` only ORs bits; `rmmod` does not
   clear them.

**Can the module suppress the line?** Three source-level facts matter.

- **`intree=Y` spoof.** `module_augment_kernel_taints()` skips the OOT taint and
  message when `get_modinfo(info, "intree")` is non-NULL. `modpost` adds that tag
  only for in-tree builds (`scripts/mod/modpost.c:1885`), but a module can add
  `MODULE_INFO(intree, "Y")` itself. That removes the OOT half (4096 and the
  "loading out-of-tree" line). It is a deliberate false statement in the module's
  metadata, not a supported mechanism. `[source]`
- **The unsigned half remains.** The signature check happens before init. Without
  a valid signature from a key the kernel trusts, `mod->sig_ok` is false, the
  verification notice is printed once per boot and `TAINT_UNSIGNED_MODULE` (8192)
  is set. A module cannot sign itself at load time, and enrolling a key is the
  recorded Secure Boot blocker (`REQUIREMENTS.md` §Portability). `[source]`
- **The messages are `once`/conditional.** The OOT line prints only if the OOT
  bit is not already set; the unsigned notice is `pr_notice_once`, so it prints
  once per boot globally. On a host that is already tainted 12288 at boot, a
  later sensor load may print **neither** line — but the taint value is still
  12288, and any earlier line is still in the journal. This is why a clean
  "no dmesg line" result can coexist with a detecting taint value. `[source]`

**Consequence.** At T-load, the module's name and/or a taint bit are recorded by
kernel code that runs before the module. A loaded module cannot un-record them
from journald, auditd or the serial console. Only a build that is genuinely
in-tree (or signed and trusted) has no such record.

**Clearing the taint is possible but not sufficient.** `tainted_mask` is a
`static unsigned long` in `kernel/panic.c` (line 59), not `__ro_after_init`, so a
module with its address could `clear_bit(TAINT_OOT_MODULE)` and
`clear_bit(TAINT_UNSIGNED_MODULE)`. But the journal/audit/serial line remains;
clearing the bit while the line remains creates the exact contradiction the
project already calls out as *more* detectable than a visible module
(`REQUIREMENTS-POC.md` P-STL-9). `[source]/[inference]`

---

## 5. What the module can close, and what it cannot

| Surface | Closeable by the loaded module? | How | Residual |
|---|---|---|---|
| `/proc/modules`, `lsmod` | yes | `list_del_init(&THIS_MODULE->list)`; measured | `mod_tree`, kset, bug list, dump |
| `/sys/module` | yes | `kobject_del`; measured | `struct module` in memory |
| module's own dmesg | yes | `tw_info` gate; measured | earlier lines before the gate |
| process/thread | yes (no process/thread) | measured | `insmod` transient |
| `/proc/kallsyms` | **partly** | module section follows the list and is gone; the ftrace `tw_init` line survives via `ftrace_mod_maps` | filter the read, or neutralise the map |
| kprobe list | **only by read filter** | the dispatcher needs the entry; unregistering loses the hook | `kprobe_table`, `touched_functions` |
| `/proc/vmallocinfo` | **not observed** | no name match in the probe; may need an address-range scan | address-range scan |
| taint value | **read filter only** | clear `tainted_mask` and filter the proc read | journal/audit/serial, other kernel readers |
| `dmesg`/`/dev/kmsg`/`klogctl` | **read filter only** | rewrite loader lines out of the returned buffer | journald already read them; serial |
| journal / kern.log | **no** (without deleting logs) | — | deleting is destructive and itself a tell |
| auditd | **no** | — | `audit.log`, off-box audit |
| serial console / Cloud Logging | **no** | — | off-host |
| `/proc/kcore` | **no** | — | root can read module text |
| disk `.ko` / build tree / history | **no** (without cleanup) | — | attribution |
| hypervisor / DMA / cold boot | **no** | — | `B_OUT = 0` |

**The all-or-none trap.** If the module clears taint and filters `dmesg` but the
journal still has the loader line, the analyst sees a clean live host and a log
that says an OOT module loaded. That is a *stronger* signal than a visible
module, because it shows intent. The project's P-STL-2/P-STL-9 rule already
states this. Any pre-capture concealment must therefore be evaluated as a bundle,
and the journal/audit/serial rows must either be closed (not possible for a
module) or explicitly excluded from the claim.

---

## 6. Candidate bundles

| Bundle | Commands/tools | What a pass would mean |
|---|---|---|
| **B_PRE_MANUAL** | `lsmod`, `/proc/modules`, `/sys/module`, `dmesg`, taint, kallsyms, kprobes, `ps` | the manual live checklist is clean |
| **B_PRE_SCRIPTED** | UAC `ir_triage` system artifacts, Velociraptor `Linux.Proc.Modules`, osquery `kernel_modules`, rkhunter/chkrootkit | the stock IR collector's live artifacts are clean |
| **B_LOG** | `journalctl -k`, `/var/log/kern.log`, `ausearch -m KERN_MODULE`, shell history | persisted load event |
| **B_DISK** | `.ko`, `modinfo`, build tree, git, package DB | attribution |
| **B_OUT** | serial/Cloud Logging, hypervisor snapshot, DMA, cold boot, `/proc/kcore` | off-host/raw |

A defensible claim is **B_PRE_MANUAL + B_PRE_SCRIPTED**, with B_LOG/B_DISK/B_OUT
named as residuals. "Undetected before capture" then means: *the analyst's live
pre-capture checks did not reveal the sensor; the load event is still in the
logs and off-host.* It never means no trace exists.

---

## 7. Measurement design

- **Control-relative, interleaved.** Same kernel, same boot state; control
  snapshot with the sensor unloaded, then loaded, then unloaded/rebooted.
- **Per-probe, binary pass.** For each row, the exact command and the exact
  expected output. No composite score.
- **Timing.** Each bundle states whether the output is read before capture
  (prevented/deferred) or after (post-hoc). This is P-STL-8 extended to the
  pre-capture window.
- **Repeats.** A concealed build that unlinks the module cannot be `rmmod`ed
  (measured: reboot required). Ten repeats means ten reboots; record that cost,
  or run a reversible "surface filter only" mode for the matrix and the
  all-or-none run separately.
- **Log bundle is separate.** `journalctl -k | grep -i taint` is expected to
  **fail** (find the line). Recording that as a residual is the honest result;
  do not fold it into a clean pass.

---

## 8. Options

| Option | What it delivers | Cost/risk | Honest claim |
|---|---|---|---|
| **A. B_PRE live-text concealment** | module list, sysfs, kallsyms, kprobe list, dmesg reads, taint read, process/thread | read filters + taint clear; risk of corruption/oops; journal residual; reboot to unload | "B_PRE clean; B_LOG/B_DISK/B_OUT open" |
| **B. Signature reduction only** | neutral name/description, no canary print, fewer probes; leave taint/log | low risk; still detected by taint/log/list | "reduced signature, not concealment" |
| **C. No concealment, measure and report** | current visible build + analyst-path matrix | lowest risk; no stealth claim | "containment + attribution, not stealth" |
| **D. In-tree/built-in sensor** | no OOT taint, no load line; genuinely hidden from B_PRE | kernel rebuild, different deliverable, deployment blocker | only path to "no trace at T-load" |
| **E. Full undetectability** | — | impossible: serial/Cloud Logging, journald, `/proc/kcore`, DMA/hypervisor | must not be claimed |

**Recommendation.** If the goal is a *measurable* pre-capture claim on the
current architecture, take **A**, define it as B_PRE_MANUAL+B_PRE_SCRIPTED, and
report B_LOG/B_DISK/B_OUT as residuals. Do not clear the taint unless the dmesg
filter and the journal decision are settled together; a clean `tainted` beside a
journal line is worse than taint. If the goal is "no trace at T-load", the only
honest answer is **D**, which is a different project.

**Measured 27 Nov 2026.** Option A was built as `precapture=1` and measured on
`7.0.0-1014-gcp`: 10 paired runs, 16/16 `B_PRE` checks each; P-PRE-1..7 and
9..12 MET, P-PRE-8 PARTIAL. The load event remained in `journalctl -k -b 0`
(two lines), `/var/log/kern.log` (~155k historical lines) and the serial/
Cloud Logging surface; `dmesg` showed two timestamped empty records and the
kprobe list one space. The result supports `B_PRE`, not "undetectable".

---

## 9. Open questions this research does not settle

1. Does the target host run auditd with an `init_module` rule? If yes, the name
   is in `audit.log` regardless of any live filter. (Not measured.)
2. Is journald persistent (`/var/log/journal`) or volatile (`/run/log/journal`)
   on the target? Either way `journalctl -k` has the line for the current boot;
   persistence only changes how long it survives. (Not measured.)
3. Is `KALLSYMS_ALL` enabled on `7.0.0-1014-gcp`? It decides whether
   `tainted_mask` has an address the operator can pass. (Not measured.)
4. Is GCE serial/Cloud Logging enabled for the lab instance? If yes, `B_OUT`
   contains the load line. (Not measured.)
5. Which of B_PRE_MANUAL/B_PRE_SCRIPTED/B_LOG is the project actually claiming?
   This is a user decision, not a research result.

---

## 10. Sources

- Standards: [RFC 3227](https://www.rfc-editor.org/rfc/rfc3227.txt) ·
  [NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final) ·
  [ISO/IEC 27037](https://www.iso.org/standard/44381.html)
- Tools: [UAC](https://github.com/tclahr/uac) ·
  [`ir_triage.yaml`](https://raw.githubusercontent.com/tclahr/uac/master/profiles/ir_triage.yaml) ·
  [`kernel_modules.yaml`](https://raw.githubusercontent.com/tclahr/uac/main/artifacts/live_response/system/kernel_modules.yaml) ·
  [`kernel_tainted_state.yaml`](https://raw.githubusercontent.com/tclahr/uac/main/artifacts/live_response/system/kernel_tainted_state.yaml) ·
  [`lsmod.yaml`](https://raw.githubusercontent.com/tclahr/uac/main/artifacts/live_response/system/lsmod.yaml) ·
  [Velociraptor Linux live analysis](https://w0-0p.github.io/Linux-Forensics/Live_Analysis/Live_Analysis.html) ·
  [osquery `kernel_modules`](https://raw.githubusercontent.com/osquery/osquery/master/specs/linux/kernel_modules.table) ·
  [rkhunter](https://sourceforge.net/p/rkhunter/rkh_code/ci/7d038a906063d39690d1fee9498750e9687ce767/tree/files/rkhunter) ·
  [chkrootkit](https://github.com/everstake/chkrootkit)
- Load-time telemetry: [MITRE DC0031](https://attack.mitre.org/datacomponents/DC0031/) ·
  [journald.conf(5)](https://www.freedesktop.org/software/systemd/man/latest/journald.conf.html)
- Kernel source (upstream `master`, read 27 Nov 2026):
  [`kernel/panic.c`](https://raw.githubusercontent.com/torvalds/linux/master/kernel/panic.c) ·
  [`kernel/module/main.c`](https://raw.githubusercontent.com/torvalds/linux/master/kernel/module/main.c) ·
  [`kernel/trace/ftrace.c`](https://raw.githubusercontent.com/torvalds/linux/master/kernel/trace/ftrace.c) ·
  [`kernel/auditsc.c`](https://raw.githubusercontent.com/torvalds/linux/master/kernel/auditsc.c) ·
  [`scripts/mod/modpost.c`](https://raw.githubusercontent.com/torvalds/linux/master/scripts/mod/modpost.c)
- Cross-view: [ModXRef](https://github.com/CrySyS/ModXRef) ·
  [Nagy, DFRWS US 2025](https://www.crysys.hu/~rnagy/publications/files/Nagy2025DFRWSUS.pdf)
- Repo: `results/2026-11-27-stealth-conceal/`, `results/2026-11-27-stealth-10run/`,
  `results/2026-11-27-stealth-surfaces/`, `docs/STEALTH-RESEARCH.md`,
  `docs/STEALTH-S2-RESEARCH-PLAN.md`, `docs/REQUIREMENTS-POC.md` §5.7.
