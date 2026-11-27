# Acquisition path and the real use case of the tripwire

27 November 2026. Question: if the tripwire removes the suspicious content
during capture, does it matter that the dump is not a legitimate memory image —
given that stealth is the point? What path does an analyst actually take, and
what does that do to this tool's use case?

**Short answer.** Removing the content protects the **containment** goal. It does
not protect **stealth**. The module is visible on the live host by design
(`tw_main.c`: "deliberately does NOT hide itself"), the acquisition leaves disk
traces that RAM redaction cannot scrub, and an analyst who suspects the kernel
can re-acquire from outside the guest — hypervisor snapshot, DMA, cold boot —
where the module is structurally blind. The dump's non-legitimacy is a **second,
independent tell**, not the main one. This phase already declares concealment
out of scope (O9); the honest claim is containment and attribution, not stealth.

## 1. The analyst's path

The standards are consistent on sequencing. RFC 3227 orders collection by
volatility: registers/cache → process table and kernel statistics → **memory** →
temporary filesystems → **disk** → remote logs → network topology → archival
media ([RFC 3227](https://www.rfc-editor.org/rfc/rfc3227.txt)). NIST SP 800-86
integrates the data sources ([NIST](https://csrc.nist.gov/pubs/sp/800/86/final));
ISO/IEC 27037 fixes identification → collection → acquisition → preservation
([ISO](https://www.iso.org/standard/44381.html)); SWGDE lists system and
application memory as acquisition targets ([SWGDE](https://www.swgde.org/wp-content/uploads/2024/03/2023-06-15-SWGDE-Best-Practices-for-Computer-Forensic-Acquisitions-17-F-002-2.0.pdf)).

| # | Analyst step | What they use | What it does to this tool |
|---|---|---|---|
| 1 | Triage, authorise, record clock drift and who did what | Notebook, static tools | Outside the guest; nothing to hook |
| 2 | Volatile state from read-only media | `lsmod`, `/proc/modules`, `dmesg`, `/proc/sys/kernel/tainted`, kprobe list, `/proc/kallsyms` | **Sees `tripwire_lkm`**, the parameter directory, the capability manifest and the 12288 taint — before any dump |
| 3 | Memory capture, two routes where possible | LiME (module), AVML (`/proc/kcore`) | Both are in-guest; the module covers both; the captured content is contained |
| 4 | Validate the image | Hash, LiME headers, `volatility3 … banners`, exact ISF, `pslist` | Clean hash is transport integrity only; the fake has 6× the banner rows, no task list, and a 64 KiB real→synthetic step |
| 5 | Disk image and logs | `dd`/`dc3dd`/Guymager/FTK behind a write blocker; journal, `kern.log`, bash history, `/lib/modules` | `insmod`, the `.ko`, the build tree and the log lines are on disk; RAM redaction does not touch them |
| 6 | Correlate memory vs disk vs logs | Volatility + timeline + package DB | A dump with no processes/modules contradicts the disk; the mismatch is the finding |
| 7 | Escalate / re-acquire | Hypervisor snapshot, DMA, cold boot, another host | The module cannot see any of these; the real memory, including the C2, is captured |

RFC 3227 itself warns the analyst: "Don't trust the programs on the system …
modern rootkits may be installed through loadable kernel modules, you should
consider that your tools might not be giving you a full picture." An in-kernel
tripwire is exactly the case that sentence describes. The analyst is told, by
the standard, to distrust the host's own acquisition path.

## 2. Write blockers — the common misconception

A write blocker sits between the examiner and a **storage device**; NIJ CFTT's
requirement is that it must not transmit a command that modifies the protected
device ([NIJ CFTT](https://www.nist.gov/itl/ssd/software-quality-group/computer-forensics-tool-testing-program-cftt)).
It protects disks, not RAM.

RAM is not a block device. A live host's only path to its own memory is code
running **inside the kernel under audit** — an LKM or a `/proc/kcore` read.
There is no external "memory write blocker" in the normal live-response kit; the
memory-image equivalents are a hash, acquisition-tool metadata and a documented,
trusted method. Demanding a write blocker for RAM is a category error.

Consequence for this tool: a write blocker on the disk does not stop the memory
hook, but the disk image it protects is exactly where the module's `.ko`, build
tree, logs and bash history live. The blocker preserves the evidence that
attributes the tool.

## 3. Coverage: where the module can and cannot reach

Adapted from the acquisition-level taxonomy (Latzo et al.: UL/KL/HL/SML/ADL)
and the tool survey.

| Acquisition method | Module can influence? | Why |
|---|---|---|
| LiME file / TCP | **Yes** | in-guest module; `kernel_write`/`kernel_sendmsg` hooks |
| AVML `/proc/kcore`, `/dev/crash`, `/dev/mem`, `fmem` | **Yes** | in-guest userland reads; open/read hooks |
| `gcore`/`ptrace`/`process_vm_readv` | **Yes** (not this phase's scope) | in-guest kernel paths |
| Hibernation image | Theoretically, **not implemented** | same kernel writes the image; no hook for it here |
| kdump / cloud NMI crash dump | **No** | second kernel reads `/proc/vmcore`; module not loaded there |
| VMware/QEMU/Xen host snapshot | **No** | host reads guest physical RAM; no guest code runs |
| PCIe DMA / PCILeech | **No** | device reads RAM directly; IOMMU is the mitigation |
| Cold boot | **No** | power off, read DRAM remanence |
| Any route taken before module load | **No** | no hook yet |
| Disk image | Not memory | but disk artifacts attribute the tool |

Two practical consequences:

- **A second in-guest tool is not independent evidence.** If both LiME and AVML
  run through the same kernel, the same module poisons both, so their agreement
  proves nothing. Independence requires a route outside the guest (snapshot,
  DMA, cold boot) or a capture before the module loads.
- **The in-guest lane is the only lane this tool owns.** The moment the analyst
  steps outside it, the fabrication is irrelevant.

## 4. What the analyst actually sees

**Live host (step 2).**

- `lsmod` / `/proc/modules`: `tripwire_lkm`, size, base address.
- `/sys/module/tripwire_lkm/parameters/`: `plausible=`, `deceive=`,
  `block_modules=`, `keep_bytes=` — a self-documenting sabotage switch.
- `dmesg`: capability manifest, canary address, hook-armed lines, and failure
  lines. `dmesg -C` clears the ring only; journald/rsyslog copies persist.
- `/proc/sys/kernel/tainted`: out-of-tree (4096) + unsigned (8192) = **12288**,
  and it persists after `rmmod`.
- `/sys/kernel/debug/kprobes/list`: the registered probes by symbol.
- `/proc/kallsyms`, `modinfo`: the module's symbols and lack of signature.
- Cross-view (`/proc/modules` vs `/sys/module` vs kallsyms) is the standard
  rootkit check; partial hiding is what catches real rootkits.

Any one of these ends the "analyst doesn't know" premise before the dump is
opened.

**Image (step 4).**

- `banners`: control 2,743 rows; deployed 16,356, with concatenated,
  non-NUL-terminated runs — because the filler corpus contains the banner.
- `pslist` / `lsmod`: no real `init_task`/`task_struct`/`struct module`; zero
  processes, zero modules. A Linux host with no modules is impossible; the tell
  is total absence, not a mismatch.
- 0–256 KiB offset sweep: real for the first 64 KiB (`keep_bytes=65536`), then
  synthetic.
- 4 KiB duplicate-page hashes: clustered duplicates from the small corpus.
- The digest sidecar matches because the rewrite happens before LiME hashes and
  compresses. That is transport integrity, not authenticity.

**Disk (step 5).**

- The `.ko` and its build tree (`.tripwire_lkm.ko.cmd` records the compile
  command), the git repository, `results/`, runbooks.
- `/var/log/kern.log` or the journal with "loading out-of-tree module taints
  kernel" and every `tripwire:` record.
- Bash history with `insmod`/`dmesg -C`.
- No `modules-load.d` unit and no `dpkg -S` owner: manual root load, which is
  itself a lead.

The memory redaction cannot remove any of this. The tool is attributable from
the disk alone.

## 5. Does the dump's legitimacy matter?

It depends on which goal is being claimed. The question conflates three:

| Goal | What it needs | Does the dump's legitimacy matter? |
|---|---|---|
| **Containment** | the secret is not in the captured bytes | **No.** A structurally invalid dump can still have the secret removed. |
| **Stealth** | the analyst does not know the tool is running | **Yes, but it is not the main problem.** The module is visible on the live host, the disk attributes it, and out-of-guest acquisition bypasses it. |
| **Evidence trust** | the analyst accepts the dump as a legitimate image | **Yes.** The current dump fails structural checks; P-LEG-2 (structural exemption + targeted redaction) is the path. |

The phase's own scope already answers the stealth question: "the module is
visible and unloadable … concealment and persistence are not claimed" (O9).
The tool is a **containment and attribution** mechanism, not a stealth
mechanism. Claiming otherwise would contradict both the code and the scope.

Removing the suspicious content does not make the dump "matter less" — it
converts a *content* problem into an *inconsistency* problem. A dump with no
processes, 6× the banner copies, and a 64 KiB real prefix is itself evidence of
interference, and the disk/log correlation turns it into attribution. The
deception becomes evidence of intent.

## 6. The realistic use case

The tool is useful only in a narrow, cumulative window:

1. the analyst captures memory **in-guest** with LiME or AVML;
2. only once, and does not run a second out-of-guest route;
3. does not inspect the live host's modules, taint, dmesg or kprobes;
4. does not image or correlate the disk and logs;
5. validates the image by hash/format/first-order statistics only;
6. the host is not a VM/cloud instance with a hypervisor snapshot, and no DMA
   or cold-boot acquisition is used.

A competent analyst breaks at least one of these at step 2, 5, 6 or 7 of the
path. The dump's realism buys time only against an image-only pipeline that
stops at format and statistics — and even then the banner count and the 64 KiB
step catch it.

## 7. Recommendation

- **Keep O9.** State the claim as containment + detection/attribution, not
  stealth. The report should include the analyst-path table and the coverage
  matrix as the use-case boundary.
- **Do not chase "legitimate" for stealth.** P-LEG-2 (structural exemption +
  targeted redaction) is worth doing for the **image-only/evidence-trust**
  scenario, and for the honest L2 claim; it will not make the tool invisible to
  a live-host, disk, hypervisor or DMA investigation.
- **If stealth is a required goal, scope it separately** — module concealment
  across every cross-view source, journal/log scrubbing, disk-artifact cleanup,
  anti-VMI/DMA — and state that it is still not guaranteed. That is a different
  project, not a requirement tweak.

## 8. Sources

- [RFC 3227](https://www.rfc-editor.org/rfc/rfc3227.txt) ·
  [NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final) ·
  [ISO/IEC 27037](https://www.iso.org/standard/44381.html) ·
  [SWGDE 17-F-002-2.0](https://www.swgde.org/wp-content/uploads/2024/03/2023-06-15-SWGDE-Best-Practices-for-Computer-Forensic-Acquisitions-17-F-002-2.0.pdf)
- [NIJ CFTT](https://www.nist.gov/itl/ssd/software-quality-group/computer-forensics-tool-testing-program-cftt) ·
  [Guymager](https://guymager.sourceforge.io/)
- [LiME README](https://sources.debian.org/data/main/l/lime-forensics/1.8.1-1/README.md) ·
  [AVML](https://github.com/microsoft/avml) ·
  [Volatility 3 Linux tutorial](https://volatility3.readthedocs.io/en/latest/getting-started-linux-tutorial.html)
- [Tainted kernels](https://docs.kernel.org/admin-guide/tainted-kernels.html) ·
  [LKM-Rootkit-Detector](https://github.com/ZTMY0/LKM-Rootkit-Detector) ·
  [journald evidence](https://www.dfn-cert.de/documents/102/collection_of_other_evidence.pdf)
- [QEMU QMP](https://manpages.ubuntu.com/manpages/jammy/man7/qemu-qmp-ref.7.html) ·
  [Xen xl(1)](https://xenbits.xen.org/docs/unstable/man/xl.1.html) ·
  [kdump](https://www.kernel.org/doc/html/latest/admin-guide/kdump/kdump.html) ·
  [PCILeech](https://github.com/ufrisk/pcileech) ·
  [cold boot](https://www.usenix.org/conference/usenixsecurity08/lest-we-remember-cold-boot-attacks)
- [FSI:D 2025 acquisition inconsistencies](https://dfrws.org/wp-content/uploads/2025/03/A-scenario-based-quality-assessment-of-memory-_2025_Forensic-Science-Interna.pdf)
- Repo: `docs/ACQUISITION-METHODS.md` §5, `docs/REQUIREMENTS-POC.md` §1 and O9,
  `docs/FAKE-DUMP-LEGITIMACY-RESEARCH.md`.
