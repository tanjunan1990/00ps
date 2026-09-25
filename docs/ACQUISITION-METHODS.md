# Acquisition methods, and what this sensor can see of each

This document exists because "which kernel functions can we hook" is not the
same question as "how is memory acquired". The first produces a list of routes.
The second produces a set of *methods*, each with prerequisites, each running
through the same lifecycle, and each observable at some phases and invisible at
others. Only the second tells you where your coverage actually is.

`REQUIREMENTS.md`'s "Covered surface" section is the first kind of list. It
enumerates eighteen routes with a response column, and the column does not
distinguish what is delivered from what is planned. It reads as coverage the
project does not have. This document is the second kind, and it is what that
section now points at.

Provenance: the project already committed to this rewrite. `LITERATURE-REVIEW.md`
line 534 records the ACM survey on memory acquisition methods (doi
`10.1145/3759487`) as "the strongest taxonomy citation found for enumerating
routes in `REQUIREMENTS.md`, and replaces the current unsourced list". It was
never done.

---

## 1. The method space

### 1.1 Prerequisites, not preferences

The single most useful axis is **what has to already be true** for the method to
work. Two methods with different prerequisites fail in different environments,
and a sensor's coverage is only as good as the environments it runs in.

| Prerequisite | What it gates | Blocks on the target environment |
|---|---|---|
| Root (CAP_SYS_ADMIN) | Everything below. Both tools in scope need it. | Nothing — on a cloud guest the operator usually arrives with root already (stolen key, SSRF to IMDS, exploited service). The credential phase is often *absent*; a sensor watching only for kernel exploits sees nothing. |
| Ability to load an unsigned module | The LiME route, and this sensor | Secure Boot with module signature enforcement; `kernel.modules_disabled=1`; lockdown integrity mode (`LOCKDOWN_MODULE_SIGNATURE` = "unsigned module loading") |
| `/dev/mem` present and not restricted | The `/dev/mem` route | `CONFIG_STRICT_DEVMEM`, which makes `devmem_is_allowed()` return 0 for System RAM so read/write on RAM is "effectively disabled"; lockdown integrity mode (`LOCKDOWN_DEV_MEM`) |
| An unprivileged-friendly eBPF path | The LEMON route | Lockdown **confidentiality** mode (`LOCKDOWN_BPF_READ_KERNEL` = "use of bpf to read kernel RAM"). Not integrity mode. |
| The sensor's own substrate | kprobes, tracepoints, ftrace | Lockdown confidentiality mode denies `/proc/kcore` (`LOCKDOWN_KCORE`), kprobes (`LOCKDOWN_KPROBES`), tracefs and perf. **Integrity mode does not.** |

The lockdown split is the reason this table is worth reading twice. In
`security/security.c`, `lockdown_reasons[]` is divided by the sentinel
`LOCKDOWN_INTEGRITY_MAX`: entries up to it are denied in integrity mode, entries
above it only in confidentiality mode. `/dev/mem`, unsigned module loading,
kexec and hibernation are in the **integrity** tier. `/proc/kcore`, kprobes,
tracefs and perf are in the **confidentiality** tier.

Ubuntu and Debian both default to integrity, not confidentiality, when Secure
Boot is on — Debian changed to `LOCKDOWN_INTEGRITY_MAX` "as Ubuntu, RedHat and
SUSE did recently", explicitly because confidentiality "restricts a lot of
useful features, even security ones (like monitoring via BPF)".

**[inference]** So on the target environment two things follow. The observables
this sensor depends on survive, because integrity mode does not touch them. And
the acquisition method most likely to be *blocked* there is the module route —
which is a signing problem, not an observability problem, and it is exactly the
pressure that pushed the field toward the eBPF route.

One nuance, verified only on master and flagged for the target: the commit that
added `LOCKDOWN_KPROBES` ("Lock down tracing and perf kprobes when in
confidentiality mode", `a94549dd87f5ea4ca50fee493df08a2dc6256b53`) put the check
in `__register_trace_kprobe()` in `kernel/trace/trace_kprobe.c` — the *tracefs*
path — with the stated rationale that it "continues to allow the use of kprobes
from signed modules". `kernel/kprobes.c` contains no `security_locked_down` call
at all, and `register_kprobe` is a plain `EXPORT_SYMBOL_GPL`. **[inference]** A
module calling `register_kprobe()` directly does not appear to be gated by
`LOCKDOWN_KPROBES`. This must be verified on the target kernel before it is
relied on, because the design rests on it.

### 1.2 The methods in scope, concretely

| Method | Prerequisite | How it reads | How it exports |
|---|---|---|---|
| **LiME** (module) | unsigned module load | walks `iomem_resource`, tests each range, `pfn_to_page()` then `kmap_local_page()`, copying each page into a one-page bounce buffer. Never opens `/proc/kcore`, `/dev/mem` or `/proc/<pid>/mem`; never calls `ioremap`, `__va` or `page_address`. | `kernel_write` to disk, or `kernel_sendmsg` to network |
| **LEMON** (eBPF) | bpf() + confidentiality mode off | parses `/proc/kallsyms` for the region-list head and `page_offset_base`, then reads each 2 MiB huge page with `bpf_probe_read_kernel()` | eBPF map → userspace retrieves → *userspace* `write()`/`send()` |
| **`/dev/mem`** | STRICT_DEVMEM off, lockdown integrity off | `read_mem` / `mmap_mem` through `mem_fops` | userspace |
| **`/proc/kcore`** | lockdown not confidentiality | `read_kcore` through the proc file | userspace |
| **`/proc/<pid>/mem`, ptrace, `process_vm_readv`** | ptrace permission or same-uid | `mem_rw`, `access_process_vm`, `process_vm_rw` | userspace |
| **kdump / `/proc/vmcore`** | crash kernel | `read_from_oldmem`, `copy_oldmem_page` | userspace |
| **Hypervisor-side** | control of the host | snapshot, live migration, VMI, balloon | not in the guest |

The first two are the tools the requirements name. The rest are the routes the
project's earlier userspace POC was meant to cover, or that the covered-surface
table lists.

---

## 2. The lifecycle, phase by phase

Acquisition is not an event, it is a sequence. Seven phases; the observability
is different at each.

### Phase 1 — Privilege escalation

Often absent (see 1.1). Where it happens, the observation points are ordinary
functions (`commit_creds`, `prepare_kernel_cred`, `cap_capable`), the LSM hook
functions for the relevant transitions, and the syscall tracepoints. The
published prior art is **LKRG**, which watches for unauthorised changes to
process credentials and kernel code/metadata; it is explicitly bypassable by
design and expects occasional false positives.

**P1 observes: nothing.** **[inference]** This is a deliberate non-goal, and the
value of the phase to this project is attribution correlation, not detection.

### Phase 2 — Module load

The LiME route, and therefore the one this project's requirement is about.
Observation points, in firing order: the `init_module`/`finit_module` syscalls;
`security_kernel_read_file` and `security_kernel_module_request` (the LSM hook
*functions*, which a module can kprobe — loading a real LSM from a module is not
possible, because `security_add_hooks` is not exported and is `__init`);
`find_module_sections`, where the kernel parses module sections; `do_init_module`;
and `load_module`, which fires earliest and is the only point that can block the
load before it happens.

**P1 observes:** `do_init_module` and `load_module`, both as kprobes. This is the
one phase P1 covers well and for the right reason.

Prior art that matters: Tetragon traces `security_kernel_read_file`,
`security_kernel_module_request`, the `modprobe` exec and `find_module_sections`,
and exposes the module's path. auditd's `-S init_module,finit_module,delete_module`
rule fires at attempt time with audit identity. IMA's `func=MODULE_CHECK`
measures the module file. **None of them can see a kernel-initiated action** —
which is precisely the gap that made this project use kprobes.

Lockdown does not detect here, it prevents: `LOCKDOWN_MODULE_SIGNATURE` and
`kernel.modules_disabled` close the route. Prevention is not coverage, and the
distinction belongs in the report.

### Phase 3 — Acquiring a read channel

Where the routes diverge most, and where the project's coverage is weakest.

**(a) LiME has no channel.** It reads the direct map directly. There is no open,
no `mmap`, no `/proc/kcore` access to observe. Every path-based and open-based
signal is structurally blind to it.

**(b) LEMON reads `/proc/kallsyms`** for the region-list head and
`page_offset_base`, and calls `bpf()` with `BPF_PROG_LOAD`. Both are observable
(file read; syscall), and neither is hooked today.

**(c) `/dev/mem` is fully call-mediated** — `mem_fops` wires `open_mem`,
`read_mem`, `write_mem`, `mmap_mem`, `memory_lseek`, `get_unmapped_area_mem`.
Everything is observable, and hooking `read_mem`/`mmap_mem` would yield the
*exact physical range requested*, which is a far sharper signal than anything
available for LiME.

**(d) `/proc/kcore`** is observable at the open (Tracee's TRC-1021
`proc_kcore_read` does exactly this, through BPF-LSM). `LOCKDOWN_KCORE` exists as
a first-class reason string, so the kernel itself treats this as
confidentiality-relevant. Its problem is not detectability but its large
legitimate population: drgn (`drgn -c /proc/kcore`), Oracle's `corelens`, gdb and
crash all read it routinely.

**(e) `/proc/<pid>/mem`, ptrace, `process_vm_readv`** are all call-mediated and
cheap to add.

**P1 observes:** the open of `/dev/mem`, `/dev/crash`, `/proc/kcore` and
`/proc/<pid>/mem`, with a same-tgid exclusion so that reading one's own memory is
not acquisition. **P1 does not observe** `/proc/vmcore`, `/dev/vmcore`,
`/proc/<pid>/pagemap`, `/dev/kmem`, `/dev/port` — those paths fall through
`tw_path_class()` to `TW_OPEN_OTHER` and are not recorded at all, despite being
rows in the covered-surface table. Nor does it observe `process_vm_readv`,
ptrace, `mmap` or `/proc/kallsyms`.

### Phase 4 — Enumerating physical memory ranges

| Route | Observable? |
|---|---|
| Read `/proc/iomem` or `/sys/firmware/memmap` | **Yes** — an ordinary file read. Not classified or recorded today. |
| Walk `iomem_resource` in-kernel (LiME) | **No** — a data traversal, not a call. |
| Walk the direct map at fixed strides (LEMON) | **Yes, as a pattern** — uniform 2 MiB strides across a large range. This is the §8 stride signal, and the project records that it has no prior art. |

The honest summary: the *writing* of the range list is unobservable, the
*reading of the standard interfaces* is observable, and the *use* of the ranges
is observable only insofar as the reads that follow are call-mediated.

### Phase 5 — Reading frames

**This phase is the one that decides whether a collector is visible at all.**

- **A frame read is observable only when the collector calls a hookable function
  to do it.** LiME calls `copy_mc_to_kernel()` per page (kernels ≥ 5.8), or
  `copy_page()` on the fallback path. LEMON calls `bpf_probe_read_kernel()` per
  2 MiB page. Both are calls; both are observable. **[inference]** LiME's is
  roughly one probe hit per 4 KiB — of the order of a million hits for a 4 GiB
  dump, which is itself a shape signal, at roughly 0.14 s of probe overhead per
  GiB at 137 ns per hit. Caveat: `copy_mc_to_kernel` has other in-tree callers,
  so this is a rate-and-shape signal, not a specific one.
- **If the read is a plain load or an inlined copy, it is not observable at
  all.** No call, no tracepoint, no LSM hook, and **no page fault**. That last
  one is worth being exact about, because it is the intuitive fix and it does not
  work: a fault-based observation needs the sensor to control the mapping, and on
  x86_64 the linear map is a fixed, present, writable mapping of all RAM. The
  kernel cannot un-present it without breaking itself. (A *user* mapping, or
  `mmap` of `/dev/mem` through `mmap_mem`, can be made to fault and is
  observable.)
- **kprobes cannot watch a data access.** A kprobe sits at an instruction
  boundary and probes code; there is no instruction that means "an acquisition
  happened". This was asked and answered on LKML in 2005 and is why watchpoint
  probes were pursued as a separate mechanism using hardware debug registers.
- **Hardware watchpoints are the only remaining CPU mechanism**, and they cover
  four addresses: `HBP_NUM` is 4 (DR0–DR3), the types are EXECUTE / WRITE / RW
  with no read-only type, the lengths are 1/2/4/8 bytes, and registration fails
  with `-ENOSPC` when no register is free. They are evictable by a user process's
  ptrace request. **[inference]** That is a tripwire capability, not a monitor:
  it can watch a specific page — which is what the canary idea exploits — and it
  cannot watch a range.

**P1 observes:** the `read()`/`pread64()` of file descriptors the sensor has
marked, through kretprobes on `__x64_sys_read` and `__x64_sys_pread64`. So for
the *userspace* channels P1 tracks, frame reads are observed at the syscall
boundary. For the *kernel-side* channels — LiME, LEMON — P1 observes nothing at
this phase.

### Phase 6 — Exporting data

The best-covered phase, and the one the project already builds on.

| Export route | Observation point | In P1? |
|---|---|---|
| File, kernel-initiated (LiME disk) | `__kernel_write` kprobe | **Yes** |
| Network, kernel-initiated (LiME tcp) | `kernel_sendmsg` | No — P2 |
| eBPF map / ring buffer (LEMON) | `bpf_map_update_elem`, `bpf_ringbuf_reserve`/`_submit` | No — P3 |
| Userspace file write (LEMON's final step) | `sys_enter_write`/`sys_exit_write` tracepoints | No |
| Kernel log | `printk`, `/dev/kmsg` | No |

Prior art here is Tracee's `__kernel_write` event (kprobe + kretprobe, with
pathname, inode, count and position; rootkit detection is its stated use case),
and Tetragon/Falco on the syscall side. The syscall side misses kernel-initiated
egress, which is why this project uses a kprobe.

The phase is time-critical: the CloudTaser figure the project already records is
a ~5 ms window with up to ~50 MB out through one `sendfile`. A post-hoc response
cannot work; the response must be synchronous at entry.

### Phase 7 — Cleaning up

- `delete_module` → `__x64_sys_delete_module`. **Not hooked.**
- LiME does not clean up: its cleanup function is an empty body, so a successful
  acquisition leaves the module loaded until an operator removes it.
  **[inference]** The *absence* of an unload after a large export is therefore
  itself a signal worth recording.
- LEMON: userspace exit, program teardown.
- **DKOM concealment is unobservable.** `list_del(&THIS_MODULE->list)` and
  `kobject_del()` are direct object manipulation with no call to hook. Detecting
  it is the cross-view job — comparing the module list against the module kobject
  list — which is what Nagy et al. (DFRWS US 2025) and Volatility's
  `linux_check_modules` do, and which the project's §9 concealment requirement is
  in tension with.

---

## 3. Coverage, derived

Three states, and the middle one is the honest one:

- **observed** — P1 has a hook that fires
- **planned** — a hook exists in the design, assigned to a stage
- **unobservable** — no hook can fire, and the reason is structural

| Phase | Method / route | State |
|---|---|---|
| 1 Escalation | all | — (not a goal) |
| 2 Module load | LiME-style module | **observed** (P1: `do_init_module`, `load_module`) |
| 2 Module load | LEMON (no module) | planned P3 |
| 3 Read channel | `/dev/mem`, `/dev/crash`, `/proc/kcore`, `/proc/<pid>/mem` | **observed** (P1 open hook) |
| 3 Read channel | `/proc/vmcore`, `/dev/vmcore`, `/proc/<pid>/pagemap`, `/dev/kmem`, `/dev/port` | unobserved — **a gap, and a cheap one**: paths only, one classifier change |
| 3 Read channel | LiME (no channel) | unobservable at this phase |
| 3 Read channel | LEMON: `/proc/kallsyms`, `bpf()` | planned P3 |
| 3 Read channel | `process_vm_readv`, ptrace | planned |
| 4 Enumeration | `/proc/iomem`, `/sys/firmware/memmap` | unobserved — cheap |
| 4 Enumeration | in-kernel `iomem_resource` walk | **unobservable** |
| 4 Enumeration | direct-map stride | planned P3 (§8 shape signal) |
| 5 Frames | userspace reads on tracked fds | **observed** (P1 read kretprobes) |
| 5 Frames | LiME `copy_mc_to_kernel` per page | unobserved — candidate; rate-and-shape signal |
| 5 Frames | plain load / inlined copy | **unobservable** |
| 5 Frames | LEMON `bpf_probe_read_kernel` per 2 MiB | planned P3 |
| 5 Frames | `mmap` + `memcpy` | unobservable at frame level |
| 6 Export | kernel-initiated file write | **observed** (P1 `__kernel_write`) |
| 6 Export | kernel-initiated network | planned P2 |
| 6 Export | eBPF map / ringbuf | planned P3 |
| 6 Export | userspace `write`/`send` after a map drain | unobserved — and unlinkable to the acquisition without provenance |
| 7 Cleanup | `delete_module` | unobserved — cheap |
| 7 Cleanup | DKOM unlink | **unobservable** (cross-view job) |

**P1 observes four of these rows.** The covered-surface table lists eighteen
routes with a "detect + poison" response and does not say so.

---

## 4. The coverage assumption this creates

Phase 5 is not a gap that better hooks close. It is a **precondition on the
collector**, and the design must state it as one:

> This sensor detects a collector that *calls* a hookable function to read
> memory, or that exports through a kernel primitive it hooks. A collector that
> dereferences the direct map in a plain load, or whose copy is inlined, is not
> detectable by this sensor at all, at any stage, by any mechanism available to
> a loadable kernel module.

That is a stronger and more useful statement than "row 14 is not directly
observable". It names the adversary property the sensor depends on, so a reader
can judge whether the sensor applies to their threat model — and it is exactly
what the current table fails to say.

The same caution applies to inlining generally: a fully inlined function is
absent from `System.map` entirely, so there is no symbol to probe. The project's
§15 already records this risk for the eBPF stage ("under the BPF JIT, some helper
functions may be inlined rather than called") and it must be verified on the
target kernel before that stage is committed to.

---

## 5. The guest boundary, stated precisely

The observation domain is: **ring-0 code executing in this kernel, plus the
hardware facilities that code explicitly registers for.** Four things sit
outside, and no hook closes any of them:

1. **The CPU's execution of a data load.** There is no architectural
   notification for a load. This is not a Linux limitation — there is no kernel
   API to add, because the event never reaches software.
2. **A device's DMA read of guest RAM.** The device reads host physical memory
   directly. IOMMU/VT-d is the intended control, but it is commonly not enabled
   by default and bypasses exist (PCIe ATS, DMA before IOMMU setup, trusted
   devices, IOMMU cache bugs).
3. **The hypervisor.** Guest-physical ≠ host-physical is enforced by EPT.
   Snapshot (`dump_guest_memory`), live migration, VMI and ballooning all read
   guest RAM with no guest involvement — the virtio spec makes host access
   explicit, documenting that inflate means "memory is taken from the guest and
   given to the host".
4. **SMM, BMC, firmware, cold boot, JTAG** — already out of scope in the design
   specification §14.

The side-channel work is real but crosses a different boundary: Tuzel et al.
(DFRWS 2018) detect hypervisor introspection from inside an unprivileged guest
using cache and intercession timing. That detects *the hypervisor looking at this
VM*, not a module dumping this kernel's memory — and the counter is published
(Cosseron et al., EuroSec '24, mask VMI pauses by manipulating the clock).

---

## 6. False positives: the legitimate operations that look like acquisition

Every hook in this design fires on healthy systems. The one that matters most:

| Legitimate operation | Why it looks like acquisition |
|---|---|
| **Hibernation (swsusp)** | `swsusp_save()` copies valid pages and `swsusp_write()` writes the image to swap. The closest legitimate analogue to "read all RAM, write it out". Blocked by lockdown integrity mode (`LOCKDOWN_HIBERNATION`). |
| **kdump** | The capture kernel reads the dead kernel's physical memory via `/proc/vmcore`; `read_from_oldmem`/`copy_oldmem_page` map and copy physical pages. Different kernel, so the sensor is not loaded there — but the shape is identical. |
| **Page migration / compaction / hotplug** | `migrate_pages()` copies page contents at scale. |
| **KFENCE** | Deliberately places objects on guarded pages so that any access faults — the same mechanism a tripwire would use, in-tree and legitimate. |
| **Legitimate `/proc/kcore` readers** | drgn, Oracle `corelens`, gdb, crash. |
| **Legitimate module loads** | DKMS rebuilds (NVIDIA, VirtualBox, ZFS). |
| **Ballooning, DMA drivers** | Read guest RAM from outside. |
| **Legitimate `kernel_write` callers** | Any in-tree driver writing a file from kernel context. |

**[inference]** Hibernation is the strongest single argument for the canary: it
is a bulk read plus a bulk write, it is legitimate, and volume alone cannot
separate it from LiME. Lockdown already disables it on hardened hosts, which
improves the picture on the target environment specifically — another point in
favour of stating the environment rather than claiming a general rate.

**Is the false-positive rate quantified anywhere? Not for kernel read or export
monitoring. Nothing found.** The nearest measured analogue is **FlipShield**
(DRAMSec 2026), a PMC-based Rowhammer detector: at a low threshold all 8 of 8
benign workloads were misclassified (FPR = 1.00); at a higher threshold FPR =
0.00 with TPR = 1.00. Its lesson transfers directly — threshold-separating
"memory-intensive" from "attack" fails on benign workload classes, because
`memcpy`, sequential read/write and random access all look like the attack.
**[inference]** That is this project's base-rate problem, measured on a
neighbouring problem, and it is the reason the design confirms on content rather
than on volume.

Note also that the canary's own low-false-positive property is an *argument*, not
a measured result: the near-zero-FP claim appears in practitioner deployment
guides, while peer-reviewed work (the NORMA thesis; DTU's honeytoken
fingerprinting work) treats decoy false positives as a real concern.

---

## 7. Confirmation: the state of the art

**No published technique confirms acquisition in the act from inside the guest.**

In order of closeness:

1. **Canary/honeytoken content evidence** is the only mechanism class that turns
   suspicion into near-certainty, and its prior art is memory *scraping*, not
   acquisition. US20150381655A1 describes a honeytoken manager that monitors
   memory for access to a token, alerts, and then scans memory for the token's
   signature "to determine where a copy was moved or transmitted". **[inference]**
   The mechanism is prior art; the target is not.
2. **Hardware debug-register tripwires.** A 2007 anti-forensics presentation
   describes watchpoints in memory pages (DR0–DR3) that fire a #DB when an
   inspector hits the watched location, and lists "multiple (continuous) memory
   reads" as a behavioural signature of a forensic tool. Stüttgen & Cohen's own
   limitations section concedes that a debug-register hook could detect their
   Port I/O route, and that a page-fault handler plus read-only page tables could
   detect direct PTE modification. **[inference]** The mechanism of a confirming
   tripwire is therefore published — but as a remark inside an acquisition paper
   and an attacker-side counter-detection note, never built or evaluated as a
   detector.
3. **Side-channel detection of hypervisor introspection** (Tuzel et al.) — real,
   but a different boundary, and the counter is published.
4. **Self-verifying acquisition** — the acquisition literature's own
   forward-looking countermeasure, per the ACM survey: inline self-verifying
   acquisition that hashes each page during capture, plus provenance metadata and
   kernel-invariant cross-checks. **[inference]** This is the collector checking
   its own dump, the inverse of a defender confirming acquisition — and it is the
   named defence against the poisoning half of this design, so it belongs beside
   the trust assumption as a stated limitation.

**[inference]** Two consequences for this project. First, post-hoc confirmation
is what ships today: for LiME the evidence available is circumstantial (the
module is visible to cross-view comparison, the export byte counts are
anomalous), and only the canary-in-the-dump is genuine confirmation — after the
fact. Second, the confirmation claim is this project's **most defensible
novelty**, more so than the export hook, because Tracee already ships an
`__kernel_write` event and the project's Finding 9 correctly downgrades its own
novelty there.

---

## 8. What this changes

1. **`REQUIREMENTS.md`'s covered-surface table is replaced by a reference to
   this document plus a delivered/planned column.** Its route list is not wrong
   so much as incomplete in a misleading direction: it reads as coverage.
2. **Five cheap gaps close in P1**, all of them classifier changes, not new
   hooks: `/proc/vmcore` and `/dev/vmcore`, `/proc/<pid>/pagemap`, `/dev/kmem`
   and `/dev/port` in `tw_path_class()`; `/proc/iomem` and
   `/sys/firmware/memmap` as enumeration sources; and `delete_module` on the
   existing module-load path.
3. **The coverage assumption in §4 is stated in the design specification**, next
   to the trust assumption, because it bounds what the sensor claims.
4. **Phase 5's kernel-side observability becomes a named candidate**: hooking
   `copy_mc_to_kernel` and `bpf_probe_read_kernel` is the only route to seeing
   LiME's and LEMON's reads as they happen, and it is a rate-and-shape signal
   rather than a specific one. It is not P1's to add.
5. **The lockdown finding becomes a deployment requirement**: on a
   confidentiality-locked host neither the collector's eBPF route nor this
   sensor's kprobe substrate can run, so the sensor's coverage statement must be
   conditioned on the lockdown mode rather than presented as universal.

---

## Sources

Method and mechanism claims in this document come from a sourced research report
(53 KB, "What is observable, from inside a running Linux guest, at each phase of
memory acquisition"), retained at
`.superpowers/sdd/2026-09-25-p1-detection-core/`, whose primary sources are:

**Kernel source** — `kernel/kprobes.c`, `kernel/tracepoint.c`,
`kernel/trace/ftrace.c`, `security/security.c` (the `lockdown_reasons[]` split),
`arch/x86/include/asm/hw_breakpoint.h` (`HBP_NUM 4`), `drivers/char/mem.c` and
`lib/devmem_is_allowed.c`, `fs/proc/vmcore.c`, `Documentation/dev-tools/kfence.rst`.

**Kernel lists and docs** — the lockdown kprobe commit
`a94549dd87f5ea4ca50fee493df08a2dc6256b53`; the loadable-LSM patch thread (Sept
2024) and Paul Moore's reply; Rostedt's 2009 NAK on `register_ftrace_function_probe`
as "not module safe"; `EXPORT_TRACEPOINT_SYMBOL_GPL`; OLS 2006 kprobes paper
("Watchpoint probes") and the 2005 LKML thread on memory-access watchpoints; OLS
2009 hardware breakpoints; the 2005 OLS kdump and memory-hotplug papers.

**Distribution** — Ubuntu Launchpad bug 2132344 (live `none [integrity]
confidentiality`); Debian kernel-team MR 230 (`LOCKDOWN_INTEGRITY_MAX`).

**Tools** — Tracee `proc_kcore_read` (TRC-1021) and its `__kernel_write` event;
Tetragon's kernel-module use case and its `security_file_open` kprobe target;
Falco kernel events; LKRG.

**Literature** — Stüttgen & Cohen, DFRWS USA 2013
(doi 10.1016/j.diin.2013.06.012); Palutke et al., DFRWS USA 2020; HyperLeech
(RAID 2020); Styx (DFRWS EU 2018); Tuzel et al., DFRWS 2018; Wang et al. 2015;
Cosseron et al., EuroSec '24; HITB 2007 anti-forensics tripwires;
US20150381655A1; DCEPT; the ACM survey `10.1145/3759487`.

**False-positive quantification** — FlipShield, DRAMSec 2026; Syairozi & Arizal
2025; the NORMA thesis and DTU honeytoken fingerprinting work.

**Project documents** — `REQUIREMENTS.md` (LiME internals verified from source at
commit `7511bffe`, lines 455–511), `LITERATURE-REVIEW.md` (Findings 3, 7, 8, 9,
10, 13), the design specification (§4, §6, §7, §8, §11, §14, §15), and
`tw_main.c` / `tw_policy.h` as they stand.
