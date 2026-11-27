# Project requirements and scope record

Updated: 2026-09-25.

## Stated project objective

The project owner's intended objective is to **accurately detect and deter
volatile data acquisition on Linux**, rather than merely detect and alert.
This records the requested scope; it is not a claim that either accuracy or
deterrence has been demonstrated. A detection-only proposal does not fully
represent the owner's intended project.

The original framing includes anti-forensics use by threat actors. This document
records that context but does not specify mechanisms for obstructing forensic
examination, concealing evidence, or destroying volatile data.

## Required capability: accurate kernel-mode acquisition detection

The tool must accurately detect memory acquisition performed by Linux kernel
code, including acquisition modules that copy RAM and export it to a file or
network connection without reading through the currently watched userspace
memory interfaces. This is a required project capability, not optional future
work. Its implementation and accuracy have not yet been demonstrated.

Functional and evidence requirements:

- Detection must be based on evidence of acquisition behavior. A module-load
  attempt, successful module load, module name, or generic disk/network activity
  alone must not be classified as confirmed kernel-mode acquisition.
- Cover acquisition during module initialization and acquisition initiated later
  by an already-loaded module, including one loaded before the sensor starts.
  Observe acquisition occurring after monitoring begins; retrospective detection
  of a completed capture is not implied.
- Include kernel-to-file and kernel-to-network acquisition paths in the supported
  evaluation. Detection must not require a userspace read of `/dev/mem`,
  `/dev/crash`, `/proc/kcore`, or `/proc/<pid>/mem`.
- Report the observed evidence, acquisition route, timestamps, and responsible
  module or execution context where attribution is supported. Mark unknown
  attribution explicitly, including work performed by kernel workers.
- Distinguish attempts, successful operations, and inferred acquisition. Do not
  report requested lengths as successfully acquired bytes or infer successful
  image creation solely from an alert.
- Expose missing probes, unsupported acquisition paths, and event loss as
  visibility limitations; do not present unavailable monitoring as a clean result.

Acceptance and validation requirements:

- Define a reproducible matrix of supported Linux kernels, acquisition methods,
  collector versions, and configurations before claiming this requirement met.
- Exercise module-initialization capture, delayed capture by an already-loaded
  module, file output, network output, and partial/slow acquisition. Include a
  controlled test whose capture bypasses all currently watched memory interfaces.
- Compare against ordinary module loading/unloading, driver activity, and bulk
  disk/network workloads that do not acquire a memory image. Include failed
  module-load attempts as negative cases.
- Establish ground truth independently of the tripwire alert. Report true/false
  positives and negatives, precision, recall, detection latency, event loss, and
  overhead across repeated runs, retaining commands, configurations, and logs.
- Set numerical accuracy and latency acceptance targets before evaluation and
  report results against them. No numerical target or achieved accuracy is
  asserted by this scope update.

The implementation design must explicitly state its trust assumptions. Detecting
kernel-mode collectors does not by itself establish resistance to a kernel that
actively tampers with the sensor. Hypervisor-, DMA-, and firmware-based acquisition
are separate coverage questions and must not be claimed as supported without
their own design and validation.

**Current status: detection implemented and measured; containment implemented
on the covered routes; the full evaluation matrix is not yet complete.** The
tree in this workspace is [`tw_main.c`](../tw_main.c), with the policy,
attribution and canary layers. It now:

- classifies every open through the policy layer (`tw_policy.h`) and poisons
  reads across the read family — `read`, `pread64`, `readv`, `preadv`,
  `preadv2` — including the `/proc/<pid>/task/<tid>/mem` alias;
- records the export boundary at `kernel_write` (falling back to
  `__kernel_write`), rewrites confirmed exports, and pre-arms the response when
  an out-of-tree or unsigned module loads, before that module's init exports
  anything;
- attributes code owner through `sprint_symbol()` and records the four
  attribution questions, with `unknown` where the kernel cannot answer.

Measured on `7.0.0-1014-gcp` (2026-11-15/16): LiME contained in 3 of 3 paired
runs (controls found 3-5 copies), AVML in 3 of 3 (controls 4), `gcore`
contained after the task-alias fix; the negative set produced no confirmations
and no oops; 43/43 unit tests and 33/33 host assertions pass. The evidence is
in [`results/`](../results/).

It does **not** yet:

- observe `kernel_sendmsg`, so kernel-to-network acquisition is invisible;
- see a copy that calls nothing hookable — direct-map dereference, or a copy the
  compiler inlined;
- contain `process_vm_readv` or `ptrace`, which are recorded but not poisoned;
- bind by `struct file`: a duplicated descriptor escapes, and path aliasing
  beyond the task alias is still string-matched;
- conceal itself: it appears in `lsmod`, in `dmesg`, and prints its canary
  address at load (decision 2026-11-16: no-go);
- meet every evaluation target: the open-heavy workload costs +9.5% against a
  5% target, and ten-repetition rates are not yet run.

The requirement is therefore **partly met and measured**, not complete.

Module-load logging and module-load blocking do not satisfy this requirement.
They act on a module's entry and not on its behaviour, and neither observes a
copy or an export. Module-load telemetry is supplementary evidence at best.

What the baseline does do, and every gap read off its source, is recorded in
[IMPLEMENTATION-BASELINE.md](IMPLEMENTATION-BASELINE.md).

## Documentation and evaluation requirements

- Distinguish intended capabilities, implemented behavior, and experimentally
  verified outcomes throughout the proposal and report.
- Define the supported Linux environment and the acquisition methods included
  in any evaluation. Do not imply universal coverage.
- Treat accuracy as an empirical question. Report false positives and false
  negatives against clearly labeled acquisition and ordinary administrative
  workloads, with reproducible configurations and retained results.
- Report detection latency separately from classification accuracy. An alert
  does not establish that collection was prevented.
- Keep detection and deterrence claims separate. Existing response behavior or
  a change in runtime does not by itself establish successful deterrence.
- Explain that observed behavior alone does not establish a collector's intent
  or authorization.
- Preserve historical measurements as historical evidence, rather than claiming
  they validate the current version.

## Scoping decisions, 2026-09-25

Recorded from a design conversation. These define requested scope for the next
iteration. None is an implemented or verified capability, and none changes the
status statements above.

### Target environment

- Development and validation host: **x86_64 Ubuntu on EC2**, matching the
  historical validation host. Migration to a local Ubuntu VM is expected later.
- **No arm64 port.** x86_64 syscall conventions and symbol names remain the
  implementation target. Portable anchors are preferred where they cost nothing,
  so the later VM move is cheap.
- The current development host is arm64 macOS. It cannot *load* a kernel module,
  but it can now *compile* one: Docker runs amd64 containers, which build the
  module against real x86_64 Ubuntu kernel headers in about forty seconds. This
  is a compile/modpost check only — it catches undefined symbols, `kbuild`
  naming rules, type errors and API mismatches before they reach a host. It
  exercises nothing at runtime and its output is never loadable, because
  vermagic binds it to the headers it was built against. Updated 2026-09-25.
- A Linux host is now in use: an EC2 instance running Ubuntu 26.04, kernel
  `7.0.0-1012-aws`. Note this is **Linux 7.0**, released mid-April 2026, and
  eight major versions newer than the 5.15 headers the Docker compile check
  uses. The two are not interchangeable and the host is the authority.

### Portability and distribution

Requested 2026-09-25: *"the tool should be able to run on different machines the
same way."* Recorded here because it is a scope decision with a real boundary,
and because two other sections are wrong without it.

**What is distributed is the source: the C files, the `Makefile`, and any
supporting files. Users build it themselves on their own machine.** No compiled
`.ko` is shipped as the artefact. This is the DKMS model, and it is what every
comparable project does.

- **The requirement.** The source builds on any x86_64 Linux machine and gives
  the same behaviour, within a **named and tested kernel matrix**. The user
  never selects a version of the tool for their kernel. Where a machine falls
  outside the matrix, or a hook cannot be installed on it, the tool says so —
  it never silently does less.
- **A `.ko` cannot be the artefact, and this is not a design choice.** Linux
  enforces it: `check_modinfo()` in `kernel/module/main.c` compares the module's
  `vermagic` string against the running kernel's and returns `-ENOEXEC` on
  mismatch. `vermagic` embeds the **full `uname -r`, including the distribution's
  own localversion**. Worked example on the actual target: Ubuntu's AWS kernel
  string is `7.0.0-1012-aws`, and the archive already ships `1013`. A module
  built for `1012` therefore fails on `1013` — **the same Ubuntu release, the same
  upstream kernel, one ABI bump apart.** Any claim that a prebuilt module is
  portable is false on its face.
- **Behavioral parity is scoped to the matrix, and the matrix is named.** An
  honest breadth claim is a list, never the phrase "any kernel version". For
  reference, OpenZFS — the most portable out-of-tree module there is — supports
  Linux 4.18 through 7.0 via roughly five hundred automatic compile tests, and
  still lags each new major release by weeks to months. NVIDIA and VirtualBox
  do the same and still break on new Ubuntu kernels. This project's claim must
  be smaller than theirs and stated the same way.
- **A gap must be loud.** Every hook is classified in source as *required* or
  *optional*. A required hook that fails to install aborts the load with the
  symbol name and errno in the message. An optional hook that fails logs a
  warning, records the failure in module state, and is surfaced. Matching is on
  `-ENOENT` specifically, not on `return != 0`, because the kernel treats
  `-ENOENT` as "the symbol may appear later" and defers, while any other error
  is final. LKRG is the published precedent for the required/optional split.
- **The reporting mechanism is a capability manifest**, printed at load, naming
  each hook and whether it armed. Two machines' manifests can be diffed. This
  makes "same behaviour on every machine" checkable rather than aspirational,
  and it is what keeps a blind sensor from reading as a clean host. This is the
  same principle as `TW_CONTENT_UNREADABLE` never being reported as
  `TW_CONTENT_ABSENT`, extended from a failed scan to a failed install.
- **Hook symbols must be audited on the target before the design is frozen.**
  `__module_address` was the attribution primitive P1's design called directly;
  LKRG failed to load on a real distribution with
  `Unknown symbol __module_address (err -2)`, and the audit below found the same
  symbol unexported on this project's own target — so the design no longer uses
  it. This is the requirement working as intended, not a defect found late. The
  `EXPORT_SYMBOL_FOR_MODULES()`
  mechanism (introduced 6.16 as `EXPORT_SYMBOL_GPL_FOR_MODULES`, renamed 6.17)
  narrows a symbol to named modules only; a symbol so narrowed is unlinkable to
  any other module. `__kernel_write` is narrowed to `"autofs4"` from 7.2. An
  unexported symbol is still reachable **by kprobe**, because kprobes resolve
  through kallsyms rather than the export table — so each symbol needs a recorded
  answer: exported, namespaced, or kprobe-only. P1's own fallback to
  `TW_OWNER_UNKNOWN` does not cover a missing symbol, because the failure happens
  before the module loads.

  **This distinction is what keeps P1's export-boundary hook portable.** P1 does
  not link `__kernel_write`; it names the string in `.symbol_name` and lets kprobe
  resolve it. The 7.2 export narrowing therefore does not touch P1 at all, and
  neither would a future narrowing of any other hook. Only a symbol the module
  *references* is at risk — and after the audit, exactly one was.

  **Settled on the target, 2026-09-25 (`7.0.0-1012-aws`).** `__module_address`,
  `__module_text_address`, `kallsyms_lookup`, `kallsyms_lookup_name`,
  `kallsyms_on_each_symbol`, `module_address_lookup` and `lookup_symbol_name` are
  all present in kallsyms and **not one of them is exported**. Of every function
  that answers "whose code is this address", exactly one is available to a module:
  **`sprint_symbol()`** (`EXPORT_SYMBOL_GPL`). It writes
  `<func>+<off>/<size> [<modname>]` for module code, and the same string without
  the bracket for core kernel, so the trailing bracket *is* the answer. The format
  is byte-identical in 5.15, 6.12 and 7.0, which makes it both the only option and
  a stable one. Its module lookup never sleeps — RCU in 7.0,
  `preempt_disable()` in 5.15 — so it is legal from a kprobe. **P1 therefore
  attributes with `sprint_symbol()` and references no unexported symbol at all.**
  `copy_from_kernel_nofault` is likewise exported and is the safe-read primitive.
  The general lesson, worth keeping: when a lookup function is unavailable, look
  for an *exporter* of the same information that has a reason to be public —
  `sprint_symbol()` exists for oops printing, which is why it survives when the
  primitives it wraps do not.

- **Not every hookable-looking name is a symbol.** Some names in the kernel are
  `static inline` functions or macros in a header, and so appear nowhere in
  kallsyms and cannot be probed in **any** kernel version — while remaining
  perfectly **callable** from a module, because the compiler copies the body into
  the caller. `audit_get_loginuid()` and `audit_get_sessionid()` are in this
  category; P1 calls them, which is correct, and does not probe them. `kmap_local_page()`
  is likewise inline (the real symbols are `__kmap_local_page_prot` and
  `kunmap_local_indexed`). A name missing from kallsyms is therefore not evidence
  that functionality is missing — the audit must report "not a symbol" separately
  from "not exported", or a clean result will be misread as a gap.

- **A type can be hidden as well as a symbol, and this one is invisible to both
  the audit and the linker.** `struct mnt_namespace` is not declared in any
  public header — its definition is in `fs/mount.h`, which nothing outside the
  tree may include, and `linux/mnt_namespace.h` carries only a forward
  declaration. So `current->nsproxy->mnt_ns->ns.inum` cannot compile from a
  module even though `struct ns_common` is public and the `.ns` member exists.
  This is a third kind of unavailable, after "not exported" and "not a symbol":
  no `Module.symvers` entry, no `kallsyms` entry, no load-time error — only a
  compile error in the one file that touches it. **Process consequence: the
  compile step must genuinely compile each new file.** kbuild builds only the
  objects named in `<module>-y`, so a source file missing from that list is not
  compiled at all, and a "does it compile" step passes without having looked at
  the file. That is a false green, which is worse than a failure; two tasks in a
  row hit it. The pattern used for the mount namespace: read the value through a
  *public* struct at a layout position the kernel guarantees — the first member,
  verified in 5.15, 6.12 and 7.0 — and keep the field diagnostic, so a future
  layout change degrades a recorded identifier and never a verdict. The other
  three namespaces need no such treatment: `struct pid_namespace`, `struct net`
  and `struct ipc_namespace` are each defined in a public header.

**Two blockers are recorded as unsupported scope, not as problems to solve.**
Enrolling a Secure Boot signing key requires an interactive reboot per host and
does not scale; and immutable or ostree hosts (Silverblue, Kinoite, CoreOS)
provide no DKMS path at all. The EC2 validation host sidesteps both, and that is
stated as a scope assumption rather than left implicit.

**The underlying limit is the kernel's, not this project's.**
`Documentation/process/stable-api-nonsense.rst` is the kernel's own statement
that no stable in-kernel API exists. Source-level portability plus a rebuild step
is the strongest thing available; "every kernel ever, with no upkeep" is not
achievable by anyone and must not appear as a requirement.

### Implementation approach

Requested posture, recorded 2026-09-25:

- The sensor is a **loadable kernel module**. It is not a userspace program and
  it is not eBPF-based. The previous userspace POC was built on bcc and eBPF;
  that approach is not carried forward. "eBPF was used by the previous POC" is
  not a reason to use it here.
- It uses **three observation mechanisms, for different jobs**: tracepoints and
  kprobes for payload access and export-boundary interception, and **LSM hooks
  for attribution**, because kernel-initiated actions never appear at a syscall
  tracepoint. Both halves are required; neither substitutes for the other. See
  Section 1 of [DESIGN-NOTES.md](DESIGN-NOTES.md) for why.

**eBPF-based acquisition is a detection target.** This is a separate matter from
the point above, and the two must not be conflated. LEMON (DFRWS EU 2026)
acquires volatile memory through eBPF without loading any kernel module, without
code signing, and while bypassing Secure Boot and Kernel Lockdown integrity
checks, writing the standard LiME image format to local storage or over the
network. Its stated motivation is that module-based tools such as LiME and AVML
are no longer viable on hardened systems because module loading is restricted.

Three consequences are recorded because they contradict assumptions carried from
the earlier POC:

- Blocking module loads does not affect this route. There is no module to block.
- Concealment from `/proc/modules` and `/sys/module/` does not hide the sensor
  from this route.
- Code-owner attribution via `__module_address` attributes nothing, because no
  module executes the reads.

An eBPF program reading kernel memory is, by construction, kernel code performing
memory acquisition, and therefore falls inside the required capability stated at
the top of this document. It is assigned **its own work stage**, not treated as
an edge case or a documented gap.

**Risk to verify before commitment:** under the BPF JIT, some helper functions
may be inlined rather than called, leaving no function entry to hook. The shape
of this stage depends on that answer, and it can only be settled on the target
kernel.

### Response model: deceptive, not overt

Acquiring software must appear to succeed. The call must return success, the
output must have the expected size and a plausible structure, and the acquired
bytes must be worthless. Where a collector stages memory in a buffer and then
exports it, the source buffer is rewritten at export entry so the kernel copies
junk in place of RAM.

- Overt denial is a **fallback**, used only where poisoning is not mechanically
  possible. It is visible to the collector, and is a deviation from the requested
  posture rather than an equivalent to it.
- This generalises the existing `poison` module parameter from memory-channel
  opens to the whole covered surface.

**Proposed, not yet ratified.** Poison is gated behind a confirmed acquisition
classification and never fires on a suspicion, with detect-only as a
first-class mode. The reason is asymmetric cost: a false positive on the
userspace tool ruins one dump that was going to be worthless anyway, while a
false positive at a kernel export primitive corrupts legitimate kernel data on
its way to disk. Under this model, specificity is a safety property and not only
an accuracy metric.

### Covered surface

**See [ACQUISITION-METHODS.md](ACQUISITION-METHODS.md).** That document is the
coverage record: it sets out acquisition as a lifecycle with prerequisites, maps
each phase to what is observable from inside a guest, and states which rows this
project has delivered, which are assigned to a stage, and which are structurally
unobservable.

The table that stood here was a list of eighteen routes with a response column
and no delivered-versus-planned distinction, so it read as coverage the project
does not have. It was replaced rather than annotated, because the defect was the
shape of the list rather than its entries: a route is not a method, and a method
is observable at some phases and invisible at others. The project had already
committed to the replacement — `LITERATURE-REVIEW.md` recorded an ACM survey as
"the strongest taxonomy citation found for enumerating routes in
`REQUIREMENTS.md`, and replaces the current unsourced list". That survey's DOI
(`10.1145/3759487`) does not resolve and was wrong; the taxonomy source it
should have named is Latzo, Palutke & Freiling (2019), doi
`10.1016/j.diin.2019.01.001`, now cited in `ACQUISITION-METHODS.md` §9.

The phase column below is `ACQUISITION-METHODS.md`'s own construct, not a
published framework — §9 of that document records the search for one and the
absence of a result.

Coverage in one table. **Delivered** means a hook fires today; **stage** names
the plan that adds it; **unobservable** means no hook can fire, for a structural
reason recorded in the source document.

| Phase | Method | State |
|---|---|---|
| Escalation | all | not a goal |
| Module load | LiME-style module | delivered (P1) |
| Module load | LEMON (no module to load) | P3 |
| Read channel | `/dev/mem`, `/dev/crash`, `/proc/kcore`, `/proc/<pid>/mem` | delivered (P1) |
| Read channel | `/proc/vmcore`, `/dev/vmcore`, `/proc/<pid>/pagemap`, `/dev/kmem`, `/dev/port` | **gap** — classifier-only, no new hook |
| Read channel | `/proc/kallsyms`, `bpf()` | P3 |
| Read channel | `process_vm_readv`, `ptrace`, `gcore` | unassigned |
| Read channel | LiME (no channel to observe) | unobservable |
| Enumeration | `/proc/iomem`, `/sys/firmware/memmap` | **gap** — classifier-only |
| Enumeration | in-kernel `iomem_resource` walk | unobservable |
| Enumeration | direct-map stride (LEMON) | P3 |
| Reading frames | userspace reads on tracked fds | delivered (P1) |
| Reading frames | LiME `copy_mc_to_kernel` per page | candidate — rate-and-shape signal |
| Reading frames | LEMON `bpf_probe_read_kernel` per 2 MiB | P3 |
| Reading frames | plain load, inlined copy, `mmap` + `memcpy` | **unobservable — see the assumption below** |
| Export | kernel-initiated file write | delivered (P1) |
| Export | kernel-initiated network (`kernel_sendmsg`) | P2 |
| Export | eBPF map / ring buffer | P3 |
| Export | userspace `write`/`send` after a map drain | unassigned, and unlinkable without provenance |
| Cleanup | `delete_module` | **gap** — classifier-only |
| Cleanup | DKOM unlink | unobservable (cross-view job) |

Removed from this table and not replaced, because they were misclassifications
rather than gaps: `splice`/`sendfile`/`copy_file_range` and `io_uring` reads are
*transfer* mechanisms, not read channels, and they are observable only as the
phase-6 export of whatever channel produced the data — the `SCM_RIGHTS` and fd
inheritance rows likewise describe descriptor handling, not acquisition. The
`crash` driver module row is the phase-2 module-load hook. `walk_system_ram_range`
and `kexec` remain genuine detect-only routes with no hook and no assigned stage.

**The coverage assumption this rests on.** Phase 5 is not a gap that better hooks
close; it is a precondition on the collector. This sensor detects a collector
that *calls* a hookable function to read memory, or that exports through a kernel
primitive the sensor hooks. A collector that dereferences the direct map in a
plain load, or whose copy is inlined by the compiler, is not detectable by this
sensor at all — at any stage, by any mechanism available to a loadable kernel
module. This belongs beside the trust assumption below, because it bounds what
the sensor claims rather than describing work left to do.

**Deployment condition.** On a host locked down in *confidentiality* mode the
observables this sensor depends on are denied (`LOCKDOWN_KCORE`,
`LOCKDOWN_KPROBES`, `LOCKDOWN_TRACEFS`, `LOCKDOWN_PERF`) — as is the collector's
eBPF route. Ubuntu and Debian default to *integrity* mode instead, where those
observables survive. A coverage claim is therefore conditioned on the lockdown
mode, not universal.

Out of scope, and to be labelled as such wherever coverage is described:
hypervisor or VM introspection, DMA and PCIe devices, firmware, SMM and BMC,
cold boot, and JTAG. These sit above the sensor's observation point and require
their own design and validation before any claim is made.

Stated trust assumption: an adversary with root can unload the sensor, patch the
kernel, or `kexec` past it. Detection and local evidence are the goals; this is
not resistance to a stronger kernel.

### Concealment

**Status (27 Nov 2026): in scope for the stealth phase, measured, all-or-none
(D4 in `REQUIREMENTS-POC.md`).** The provisional P4 no-go (2026-11-16) is
superseded. The goal is a measured S(B) matrix for `B_UNPRIV`, `B_ROOT`,
`B_IMAGE`, `B_DISK` on `7.0.0-1014-gcp`, with `B_OUT = 0` (hypervisor, kdump,
DMA, cold boot), `/proc/kcore` readable to root, and L3/off-host copies not
claimed. If the ordinary live surfaces are not all closed, the visible build
ships and the residual is reported.

**Pre-capture (D5, 27 Nov 2026).** A separate, **opt-in** experiment targets
the live text surfaces an analyst reads *before* capture — `lsmod` /
`/proc/modules`, `/sys/module`, `dmesg` and the taint read, `/proc/kallsyms`,
the kprobe list, `/proc/vmallocinfo`, process/thread. Call this `B_PRE`. It is
default-off and measured; the claim is only that `B_PRE` returns control-equal
output at triage. It is **not** a claim that no trace was created: the kernel
logs and taints the module before `mod->init()`, and `journalctl -k`, the audit
log, the GCE serial console, `/proc/kcore`, the disk artifacts and out-of-guest
acquisition remain open. Those are named residuals (`B_LOG`, `B_DISK`,
`B_OUT`), not gaps a later filter closes. The research, the bundle and the
P-PRE requirements are in
[`PRECAPTURE-ANALYST-RESEARCH.md`](PRECAPTURE-ANALYST-RESEARCH.md) and
`REQUIREMENTS-POC.md` §5.9. No "undetectable" claim is made.

**Measured 27 Nov 2026.** 10 paired control/loaded runs on `7.0.0-1014-gcp`,
17/17 live-text checks each. P-PRE-1..7 and P-PRE-9..12 are MET; P-PRE-8 is
PARTIAL because serial/Cloud Logging and the `readv` bypass are manual or
untested. Residuals that remain visible to a root analyst: `journalctl -k -b 0`
retains both loader lines, `/var/log/kern.log` retains the historical
`tripwire:` records, `dmesg` shows two timestamped empty records at the load
moment, a fully filtered kprobe list returns one space, and
`available_filter_functions` is filtered by the module tag. The default build
regression is 33/33; D5 is inert at `precapture=0`. Evidence:
`results/2026-11-27-precapture-*`.

Requested posture (overall): **fully concealed**; the phase claims only the
measured subset above and states the residual. The sensor must not be discoverable
through the ordinary inspection surfaces an examiner would use. This is a
deliberate design requirement. It is also the one part of the project that the
2026-09-23 scope clarification above declined to specify, so it is recorded here
as new scope.

Concealment is a spectrum, and the design must enumerate which inspection vectors
are closed and which remain open. Candidates include `/proc/modules` and
`lsmod`, the `/sys/module/` tree, `dmesg` and `/dev/kmsg`, `/proc/kallsyms`,
`/sys/kernel/debug/kprobes/list` — which lists registered kprobes, including the
sensor's own — `/proc/vmallocinfo`, the process list (`ps`, `pgrep`, `ps -eLf`)
and kernel threads, and the kernel taint flag. The sensor ships **no persistent
process or kernel thread** (P-STL-6); the process-list probe is a negative check
against a control, and the transient `insmod`/`rmmod` loader and the load-time
udev worker are recorded as residuals. Unclosed vectors are recorded as gaps, consistent with the reporting
requirement above.

This conflicts with the requirement that missing probes and unavailable
monitoring be reported rather than silently absent: a concealed sensor that
failed to attach a probe is indistinguishable from a clean host. The proposed
resolution is an **authenticated status channel** — the sensor reports its own
attachment status and its gaps, but only to a caller presenting a secret
established at load time. Not silently absent; absent unless asked correctly.
This is proposed, not ratified.

**Which command, and when it is read.** A concealment claim is only as strong as
the probe form that measured it and the moment that output is read. `lsmod |
grep -i lime` — the check a LiME-based acquisition actually runs — cannot match a
differently named module, and the analyst's plain `lsmod` inventory is a different
question again; a surface must therefore be reported in the form that measured
it, and a filtered form proves neither visibility nor concealment. Detection at
triage is also **deferred rather than prevented**: a scripted live-response
pipeline writes `lsmod` to a file and continues to the capture, so a visible
module still does not stop the acquisition — it only guarantees later
attribution. Partial concealment is worse than none: closing the module list
while the kernel remains tainted 12288 leaves an unexplained out-of-tree taint
captured *before* LiME loads, which is a stronger signal than a visible module
and is the reason the all-or-none rule in P-STL-2 is not merely procedural.
Renaming the module and scrubbing its `modinfo` description is **signature
reduction, not concealment**; it is declined for this submission because the
`tripwire:` dmesg records and the host-test assertions key on the name, and it
would leave the `(OE)` flag and the taint flag untouched. See P-STL-7..P-STL-10.

### Ground truth and fixtures

Validation requires a controlled collector that bypasses every watched interface,
as demanded above. Requested approach, in order:

1. A minimal purpose-built **fixture module** under project control, walking
   physical RAM and exporting to both a file and a socket. It supplies the
   parameterised cases the evaluation matrix needs — init-time versus delayed
   capture, file versus network output, fast versus partial — and its behaviour
   is the ground truth.
2. Microsoft LiME as an **external-validity confirmation**, not as the primary
   fixture. It is not controllable, and it does not naturally exercise the
   already-resident-module case.

Negative cases are part of the same work: ordinary module load and unload,
driver activity, benign bulk disk and network writes, and failed module loads.

### Decisions recorded 2026-11-03

Recorded when the design was frozen. These are not new scope; they settle
questions this document had left open, and the final design
[`superpowers/specs/2026-11-03-final-design.md`](superpowers/specs/2026-11-03-final-design.md)
carries them in full.

1. **One spine.** `ja-poc` is the deliverable tree. `wf-new-poc` v0.5 is
   harvested for its read-path mechanics and archived; `code/` remains the
   historical userspace tool and is not shipped as the solution. Port map:
   [`MERGE-NOTES.md`](MERGE-NOTES.md).
2. **Junk content.** Zeros are rejected: AVML elides all-zero blocks, so a
   zero-filled body can collapse the dump to an empty file. Until the decoy
   corpus exists, the default is non-zero output; the target is structurally
   plausible pages.
3. **Concealment is time-boxed.** The ordinary vectors are either all closed or
   the build is visible; the go/no-go is 20 November. A half-hidden sensor is
   the cross-view fingerprint the literature says is worse than none.
4. **The claim is bounded.** "All tools" means all tools on covered routes;
   uncovered routes are named in the coverage table and in the report. It does
   not mean universal coverage.
5. **"Prevent" means prevent successful acquisition**, not prevent the attempt.
   The attempt is recorded; the output is worthless.

### Open items

**This is the single list.** Other documents point here rather than repeating
it. An item leaves this list when the decision is recorded above, not when it is
discussed.

Unresolved decisions:

1. **How behaviour is classified as acquisition.** The hardest question in the
   project, and design §3. The baseline's 2-of-3 namespace rule is inherited and
   unvalidated; it is a starting point, not an answer.
2. **How far concealment must go.** Hiding from `/proc/modules` and
   `/sys/module/` alone is the exact fingerprint that catches every wild DKOM
   rootkit in the cross-view literature. Closing the remaining structures raises
   both effort and the risk of kernel instability. Undecided whether to close
   all of them or close the practical ones and document the rest.
3. **Whether junk should be zeros or random bytes.** *Resolved 2026-11-03 — see
   Decisions recorded 2026-11-03, item 2.* Zeros are rejected (AVML elides
   all-zero blocks); the default is non-zero output until the decoy corpus.
4. **What numbers the evaluation commits to.** Target precision, recall,
   latency, and overhead, to be fixed *before* measurement.
5. **The form of the deliverable.** No deadline was set on 2026-09-25, so scope
   is fixed by this document rather than by a date.
6. **Whether the baseline's overt module-load blocking is kept.** It returns
   `-EPERM` to every later module load, which is visible to the caller and
   contradicts the deceptive response model. It also blocks legitimate modules,
   which is a wide false-positive surface. Keeping, replacing, or dropping it are
   all open.

Unverified assumptions, each of which changes a design section if wrong:

7. **Whether a directly registered tracepoint is invisible to tracefs.** The
   concealment strategy rests on this, and it is a spine test.
8. **Whether BPF helper functions remain individually hookable under the BPF
   JIT.** If they are inlined, the eBPF stage changes shape.
9. **Poison-safety constraint — adopted 2026-09-25.** Poison is gated behind a
   confirmed classification, and detect-only is a first-class mode. Adopted when
   the design sections were approved, because every section touching the response
   assumes it; previously recorded here as proposed. The reason is asymmetric
   cost: a false positive at a kernel export primitive corrupts legitimate kernel
   data on its way to disk. `confirmed` is defined in the design spec and is
   never a suspicion, a single signal, or a volume threshold.

Known gaps carried into the design:

10. Read-path coverage in the baseline is `read` and `pread64` only. `readv`,
    `splice`, `sendfile`, `copy_file_range`, and `mmap` bypass the deceptive
    response entirely.
11. Kernel-mode acquisition detection remains **unmet**. It is the substance of
    the design that follows.
12. **The canary was blind to compressed LiME.** Added 2026-09-25, from source
    verification (below): LiME's `compress=1` zlib-deflates each page before it
    is written, so the bytes crossing the export boundary were compressed and a
    scan for the plaintext marker found nothing. **Addressed 2026-11-18** by
    rewriting earlier: a kretprobe on `copy_mc_to_kernel()` replaces LiME's
    one-page bounce buffer after the copy and before `write_vaddr()` hashes and
    deflates it. The canary is visible there; the zlib stream and the LiME
    `digest=` sidecar are then produced from the substituted page and stay
    self-consistent. Verified end to end on `7.0.0-1014-gcp` with LiME
    `compress=1 digest=sha256`: the compressed image decompressed cleanly, its
    decompressed SHA-256 matched the sidecar, and the export hook recorded zero
    rewrites of compressed bytes. Evidence:
    `results/2026-11-18-lime-compress/result.md`.
    Scope that remains: this build hooks `copy_mc_to_kernel()` (LiME 5.8+);
    `copy_page()` on older kernels is not hooked, a compressed collector that
    reaches memory some other way still cannot be content-confirmed, and a
    LiME dump that finished before the sensor loaded is not containable.

13. **Concealment cannot be claimed from a filtered probe.** Added 2026-11-27,
    from the analyst-path research rather than from a measured run. The `lsmod`
    residual was measured with `lsmod | grep $MOD`, which greps for the sensor's
    own name; the form a LiME-based acquisition actually runs is `lsmod | grep
    -i lime`, and the analyst's inventory is plain `lsmod`. Closing one form does
    not close the others; detection at triage is deferred rather than prevented
    in a scripted pipeline; and hiding the module list while the taint remains
    12288 leaves a contradiction rather than removing one. Recorded as
    P-STL-7..P-STL-10.

### Acquisition tool internals, verified from source

Recorded 2026-09-25. Verified by reading the source, not inferred from
documentation. LiME: `504ensicsLabs/LiME` master at commit
`7511bffe797df9d87ae4db853ef123745cc5bc2c`. These facts constrain which
detection signals can work at all, so they belong in the requirements record
rather than in a design section.

- **LiME's main source file is `src/main.c`, not `src/lime_main.c`.** That path
  has never existed in the repository. Any citation must use `src/main.c`.
- **LiME reads memory without touching the filesystem.** It walks
  `iomem_resource`, tests each range for System RAM, and for each page calls
  `pfn_to_page()` then `kmap_local_page()`, copying into a single one-page
  bounce buffer allocated with `__get_free_page(GFP_NOIO)`. It never opens
  `/proc/kcore`, `/dev/mem`, or `/proc/<pid>/mem`, and never calls `ioremap`,
  `__va`, or `page_address`. **Every path-based or open-based detection signal
  is structurally blind to it**, including the baseline's entire open-hook
  surface. Only the export boundary and content signals can reach it.
- **LiME writes with `kernel_write` (disk) and `kernel_sendmsg` (network)** —
  the exported wrappers. **Settled by audit on `7.0.0-1012-aws`:
  `kernel_sendmsg_locked` does not exist** — absent from kallsyms and absent
  from `Module.symvers`, so no name to hook. `kernel_sendmsg` is present and
  exported and is the hook target. This resolves the 2026-09-25 report in its
  favour on this point. Hooking the wrapper is enough to catch LiME; there is no
  inner function left below it to be more specific about. The `vfs_write` +
  `set_fs(KERNEL_DS)` form is compiled out on kernels at or above 4.14.
- **On kernels from 5.8, LiME reads each page with `copy_mc_to_kernel()`, not
  `copy_page()`** — the machine-check-tolerant copy, chosen so a bad frame does
  not panic the acquisition. It is `EXPORT_SYMBOL_GPL`, so it links and probes
  normally, and so does `copy_page` on the fallback path. This matters only to a
  later poisoning stage, not to P1: it means the memory-read primitive is itself
  an interposable boundary, which is a broader interception point than the write
  side that P1 observes. Recorded now because it is a design option the
  requirements should not lose.
- **LiME does not hide and does not self-unload.** No `delete_module()`, no
  unlinking from the module list, no evasion of `/proc/modules`. Its cleanup
  function is an empty body, so a successful acquisition leaves the module
  loaded until an operator removes it. Its forensic claim rests on minimising
  kernel/userspace interaction, not on concealment — it is trivially
  detectable by cross-view comparison. This is relevant to Open item 6: the
  baseline's module-load blocking is a genuine defence against LiME in the
  ordering where the tripwire loads first, and is not redundant with the export
  boundary, which covers the ordering where LiME loaded first.
- **LiME runs the entire acquisition synchronously in the `insmod` process
  context** — no kthread, no workqueue, no process-flag changes. During a LiME
  dump `current` is therefore the operator's real task, and attribution yields
  a real login uid and session id. LiME is the best-attributed member of the
  acquisition set, not the worst; the unknown-actor case that the design's
  `PF_KTHREAD` branch describes does not arise for it.
- **LiME's `format` parameter does not change the write path.** `raw`, `lime`,
  and `padded` differ only in the bytes emitted around each range, so one
  boundary hook covers all three. `digest=<alg>` writes a second sidecar
  through the same function; `compress=1` is handled at the page copy described in gap 12.
- **LiME makes no attempt to detect or defeat kernel hooks** — no kprobe
  awareness, no integrity self-check, no CR0/WP manipulation. It does not need
  to: it evades read-side hooks by never calling hooked read paths. Its own
  output calls are ordinary exported functions and are fully hookable.

## Status and related documents

[HISTORY.md](HISTORY.md) covers the obsolete userspace tool: its design and
limitations, the EC2 experimental results, and the audit that distinguishes
reviewed behavior from earlier reported experiments. For the current
implementation see [IMPLEMENTATION-BASELINE.md](IMPLEMENTATION-BASELINE.md), and
for the map of all documents see [README.md](README.md).

The implementation contract is the
[2026-11-03 final design](superpowers/specs/2026-11-03-final-design.md), which
supersedes the 2026-09-25 spec where the two differ. The dated plan to the
29 November deadline is [PROJECT-PLAN.md](PROJECT-PLAN.md).

This is a scope and evaluation requirements record, not a completed functional
specification for deterrence. No implementation changes accompany this update.
