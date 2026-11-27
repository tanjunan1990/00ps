# Report draft — sections 1–4

**Status:** draft, 2026-11-03. Sections 1–4 only; the abstract, evaluation and
conclusion wait for frozen numbers. Written in IEEE conference register but in
Markdown, to be pasted into `report-template-a4.docx` (not yet in this
workspace).

Citation keys are `[n]`.

---

## Volatile Tripwire: Deceiving Live Memory Acquisition in the Linux Kernel

*A. Author, B. Author*
*Singapore Institute of Technology*

### Abstract

Live memory is the most perishable evidence on a running Linux host, and
in-guest acquisition is how it is usually taken. Existing detection either
watches interfaces the strongest collectors never touch, or blocks them and
reveals itself. We present Volatile Tripwire, a loadable kernel module that
treats acquisition as a set of routes rather than a list of tools, confirms it
with a random marker planted in kernel memory, and, for the covered routes,
lets the acquisition succeed while replacing the exported bytes with data the
collector believes. The response is armed before a module's own init when that
module is tainted out-of-tree, and otherwise on content confirmation. On
`7.0.0-1014-gcp`, against LiME in three paired runs, the response off left 3–5
copies of a planted 24-byte secret in the image and the response on left zero,
at identical image size; AVML showed 4 versus 0. The limits are stated beside
the claim: a module resident before the sensor keeps a real prefix, a
validation-aware examiner can detect the tampering, and DMA and hypervisor reads
are below the sensor.

---

### 1. Introduction

Volatile data is the part of a system's state that changes or disappears as it
runs: physical memory, process memory, process metadata, network state, kernel
state, and the swap that holds pages evicted from RAM. It is also the evidence
most likely to be lost first, which is why live acquisition — capturing memory
from a running host — is a standard step in incident response and in forensic
examination [1], [2].

On Linux, the common collectors take one of two shapes. Path-based tools read a
memory interface such as `/proc/kcore` or `/dev/mem` from userspace; AVML is the
best-known example [15]. Kernel-based tools load a module, walk the direct map
or `iomem_resource`, copy pages inside the kernel, and export them to a file or
socket; LiME is the reference implementation [11].
More recently, LEMON acquires memory through an in-kernel eBPF program without
loading any module at all, writing the standard LiME image format and bypassing
the module-loading restrictions that motivated it [10].

An earlier iteration of this work built a userspace detector for this problem.
It observed the memory interfaces, grouped reads by session, and computed
distinct-byte coverage and cross-process breadth. Evaluated on a live Ubuntu
instance, it caught AVML: a real third-party tool, detected by measurement
rather than by name. It did not catch LiME. LiME copies memory inside the
kernel and never opens a watched path, so from the detector's observation point
nothing happened. That negative result is the starting point of this paper.

The obvious response is to block acquisition. We argue that blocking is the
wrong response for this problem, for two reasons. First, a block is a signal:
an `-EACCES` on `/proc/kcore`, or a refused `insmod`, tells the examiner that
something is defending the host, and an examiner who knows that can change
route — to a network export, to a hardware acquisition, to a different host.
Second, blocking cannot be complete: the interfaces that can be refused are a
subset of the routes that can be used. A defender who blocks the paths has
moved the problem rather than solved it.

This paper takes the opposite posture. Acquisition is allowed to succeed. The
bytes are replaced with data that is consistent with the collector's own
expectations — the right size, the right format, a matching digest — but
worthless. The attempt is recorded with enough attribution to identify the
task and session that made it. Where concealment is enabled, nothing on the
host tells the examiner to try again by another route. The examiner leaves with
one image, believes it, and does not escalate.

The contributions are:

1. **Acquisition modelled as routes, not tools.** A route is a sequence of
   kernel operations; a tool is one program that uses it. Covering routes covers
   tools that do not exist yet, and makes the coverage claim falsifiable.
2. **Content-based confirmation.** A random marker planted in kernel memory is
   the only signal that confirms acquisition; volume and boundary observations
   are recorded but never confirm. This avoids the base-rate problem that makes
   threshold tuning fail [17].
3. **Deception ordered around the collector's integrity check.** The rewrite
   happens at the page-copy primitive, before the collector computes its output
   digest, so the collector's own hash covers the substituted bytes. Rewriting
   at the export wrapper produces a file whose digest proves tampering.
4. **A measured evaluation with a control.** The containment claim is supported
   by running the same acquisition with the sensor disabled and showing the
   planted content present. Reports of security tools rarely include the run
   that would falsify them; we make it a required case.

> **Claim check (2026-11-18, updated).** Contribution 3 is now implemented for
> LiME's page-copy primitive (`copy_mc_to_kernel()`) and measured: the
> compressed image decompressed cleanly and the decompressed SHA-256 matched
> the sidecar. See
> [results/2026-11-18-lime-compress/result.md](../results/2026-11-18-lime-compress/result.md).
> It does not cover a collector that never exposes a page-copy primitive, or a
> dump completed before the sensor loaded.

We also state what the tool does not do. A validation-aware examiner who plants
a known string and searches the image will find it absent, and will know the
image was altered — though they will not recover the memory. DMA, hypervisor
snapshots, firmware and cold boot happen below a kernel module and are out of
scope. A collector that copies the direct map in an inlined loop calls nothing
that can be hooked, at any layer. These are properties of in-guest observation,
not missing features, and they bound the claim.

---

### 2. Background and related work

#### 2.1 Acquisition methods

Latzo, Palutke and Freiling classify acquisition techniques by where the
highest-privileged code that touches the memory runs, and by whether the
acquisition terminates the running system [5]. The classification matters here
because it predicts observability: a method whose privileged code runs in the
kernel and never calls a hookable function is invisible to a sensor that
observes calls, regardless of how many tools implement it.

LiME is the reference kernel-level collector. It walks `iomem_resource`, maps
each System RAM page, copies it into a bounce buffer, and writes the buffer to
a file with `kernel_write()` or to a socket with `kernel_sendmsg()` [11]. It
never opens `/proc/kcore`, `/dev/mem` or `/proc/<pid>/mem`. AVML reads the path
interfaces from userspace [15]. LEMON replaces the module with an eBPF program
that reads kernel memory through BPF helpers and exports through a map or ring
buffer [10]. The three exercise different routes, which is the reason a
tool-list approach to coverage fails.

#### 2.2 Detection

Tracee ships TRC-1021, a rule that fires on a readable open of `/proc/kcore`,
implemented against an LSM file-open hook [12]. This is prior art for the
simplest detection case, and we do not claim it. Whole-system provenance
systems such as CamFlow show the value of relating events rather than scoring
them independently [3]; our use of session and task grouping is a weaker,
cheaper version of the same idea, chosen because the sensor must stay small
enough to sit in a kernel module.

Detection of malicious eBPF is an established area with shipping tools and
academic detectors. Detecting eBPF specifically as an *acquisition* vector is
not, to our knowledge, covered; we treat it as future work rather than claim it.

#### 2.3 Anti-forensics and deception

Deception is established in memory security, in two forms. DecMS migrates
evidence away from an attacker who tries to destroy it, and lets the attacker
believe the destruction succeeded [13]. MAYAVI redirects memory reads in
hardware, to honey or random data, and evaluates the effect on ransomware and
spyware [14]. ForensicGuard uses deception in the opposite direction: a
honeypot access triggers acquisition, rather than spoiling one. Canary and
honeytoken content in memory is also prior art, aimed at detecting memory
scraping.

Our claim is narrower than any of these and is a pairing rather than an
invention: a software, in-kernel deception applied at the acquisition export
boundary, so that a collector's image completes and is worthless. DecMS inverts
the beneficiary; MAYAVI is the hardware analogue; neither is this.

#### 2.4 Concealment

Hiding a module conventionally means unlinking it from the module list and
removing its sysfs entries. Nagy et al. show that this is detectable by cross-view
comparison — the module is absent from one view and present in another — and
that the technique generalises across several kernel structures [6]. This is
why we treat concealment as all-or-none: a partial job is the fingerprint the
countermeasure looks for. It also means concealment is not a contribution of
this work; it is a deployment property, and it is time-boxed in our plan.

#### 2.5 What is not novel

The project's literature review separates the prior art
from the claim. The honest headline is that no single element is new: kcore
detection is Tracee's, export-boundary observation is shipped by Tracee as a
rootkit event, content canaries are patented, and cross-view concealment
detection is published. The contribution is the measured combination —
kernel-export observation with a deceptive response, ordered around the
collector's integrity check — plus a coverage model that states its own holes.

---

### 3. Threat model and scope

**Adversary.** An examiner with root on the host, using ordinary tools: LiME,
AVML, `dd`, `gcore`, Volatility. The examiner is competent but not omniscient;
they run an acquisition, check that it produced a plausible image, and move on.
The interesting case is the one who validates.

**Trust assumptions.** The sensor is loaded before the acquisition starts, and
the kernel is not actively hostile to it. Root can unload the module, patch the
kernel, or read memory by DMA; this work is not resistance to a stronger
kernel, and the report does not claim it is.

**Claim.** The tool prevents *successful* acquisition on the covered routes: the
operation succeeds, the output is worthless, and the attempt is recorded. It
does not prevent the attempt.

**The five-minute model.** After a dump lands, an examiner typically checks its
size against RAM, checks the format, opens it in a parser, and may grep for a
string they know is in memory. The design is built against that sequence. Size
and format are preserved, the content is structurally plausible, and two dumps
differ as real memory would. The known-string check is the one that succeeds
against us, and §7 says so.

**Out of scope**, named wherever coverage is described: DMA and PCIe devices,
hypervisor snapshots, firmware and SMM, cold boot, CPU registers, and inlined
direct-map copies that call nothing hookable. The tool is x86_64 only and is
evaluated on a named kernel matrix, not on "Linux".

---

### 4. Design

#### 4.1 Routes, not tools

A route is a set of kernel operations that together move host memory to the
collector. The design enumerates routes, assigns each one an observable phase
and a response, and reports the result in a coverage table with three states:
delivered, planned, or structurally unobservable. The table is the claim. It
also makes the claim falsifiable: a reader can check a route we did not list.

The routes that are covered by deception are the path-based memory channels
(`/proc/kcore`, `/dev/mem`, `/dev/crash`, `/dev/fmem`, `/proc/<pid>/mem`) and, in the
planned stage, the kernel export boundary. Routes that are observed but not
deceived — process metadata, network state, kernel state — are detect-only,
because faking `/proc` globally breaks `ps`, `systemd` and monitoring, and the
resulting outage is itself a signal.

#### 4.2 Architecture

The module has four processing layers, in the order an event flows through
them — hooks, attribution, policy, response — with an evidence layer behind
them all.

![Fig. 1. The processing layers. Hooks observe; every decision lives in `tw_policy.h`; the response is one of pass, rewrite or deny.](figures/fig1-architecture.png)

The hooks observe and never decide. They read the arguments, build a
`struct tw_signals`, and hand it on. Every decision lives in a single header
(`tw_policy.h`) written as pure C that compiles in both kernel and user space,
so the rules are unit-tested on a development machine rather than only against
a live kernel. This is not stylistic: the project's development machine cannot
load a module, and a rule that cannot be tested is a rule that will be wrong on
the host.

Attribution answers four questions — whose code ran, which task, which login
session, which namespaces — and records `unknown` where the kernel cannot
answer. A kprobe's instruction pointer names the probed function, not its
caller, so the export hook can say "a kernel write happened" and cannot say
"this module called it" without a stack unwind; the record says that rather
than guessing.

The evidence layer is an in-memory ring buffer with a lost-event counter. The
design deliberately does not export evidence over the network: it adds a
failure mode and buys nothing the local buffer does not.

#### 4.3 Signals and confirmation

Three signal types are recorded, ranked by what they prove.

*Content* is a 32-byte random marker planted in an order-0 page at load, so it
is present in a physical image rather than only in a path-read image. If bytes
crossing an export boundary contain the marker, those bytes are host memory.
This is the only signal that confirms.

*Boundary* records that an export primitive was entered by non-self kernel
code. It is categorical — presence, not amount — but it is not proof of
acquisition: ordinary kernel writes reach the same function.

*Context* retains the earlier prototype's volume and breadth measures, demoted
to grouping and ranking. They never confirm. At low prevalence a small
false-positive rate produces mostly false alarms [17], and a volume threshold
low enough to catch a small transfer also catches ordinary activity.

The confirmation rule is therefore narrow: a record is a success if and only if
content is present. Everything else is an attempt, and an unreadable scan is
recorded as `unreadable`, never as `absent`.

#### 4.4 Deception

A deceptive response has to satisfy several constraints at once: the output
must have the requested size, a valid header and format, a digest that matches
its contents, plausible structure, variation between acquisitions, and no host
secret. The digest constraint determines where the rewrite happens.

LiME computes its `digest=` sidecar over the uncompressed page before it
deflates and writes it (`write_vaddr()` calls `ldigest_update()` before
`try_write()`; verified in `src/main.c`). Rewriting the buffer at the export
wrapper, `kernel_write()`, would make the sidecar disagree with the contents:
the examiner would see proof of tampering before they see the image. The build
therefore rewrites one layer earlier, at the page-copy primitive that fills the
collector's bounce buffer, so the collector hashes the substituted bytes and
emits a self-consistent image. The same reasoning applies to any collector that
validates its own output.

> **Status (2026-11-18).** This paragraph describes where the rewrite should
> happen, not where it does. The build rewrites at the `kernel_write` wrapper,
> after LiME has hashed, so the sidecar covers the real bytes and the file is
> tamper-evident. The page-copy rewrite is still P3 in the design. See
> [GAP-REVIEW-2026-11-18.md](GAP-REVIEW-2026-11-18.md) R11.

The content of the substitution is not zeros. Zeros are a fingerprint in
themselves, and some collectors elide all-zero blocks [15], which can collapse
a dump to an empty file. Uniform random bytes are a statistical fingerprint too.
The design target is a small corpus of synthetic page classes — pointer-dense,
string-dense, slab-like — selected per page and seeded per acquisition. The
evaluation reports entropy, ASCII ratio and zero-page fraction against a real
image rather than claiming indistinguishability.

The content response is gated on a confirmed classification. The module-load
pre-arm is the one exception, labelled as a heuristic rather than a
confirmation, and `deceive=0` disables both. A false positive at a kernel export
primitive corrupts legitimate data on its way to disk; specificity is therefore
a safety property, not only an accuracy metric.

#### 4.5 Concealment

Concealment is what makes the one-shot strategy work: an examiner who does not
know the sensor exists does not try a second route. It is also all-or-none. The
build either closes the ordinary vectors — module list, sysfs, logging, taint —
or ships visible and says so; a half-hidden module is the cross-view signature
described in §2.4.

The design has a known conflict here: a concealed sensor that failed to arm a
probe is indistinguishable from a clean host, which violates the requirement
that missing monitoring be visible. The proposed resolution is an authenticated
status channel, readable only by a caller who presents a secret established at
load. If that is not built in time, the capability manifest goes to the log and
concealment is reported as partial.

---

### 5. Implementation

The sensor is a single out-of-tree module, `tripwire_lkm`, built from four
translation units. `tw_main.c` holds the hooks and the response wiring;
`tw_policy.h` holds every decision as pure C that compiles in both kernel and
user space; `tw_attrib.c` answers the attribution questions; `tw_canary.c`
plants and scans the marker. kbuild builds only the objects named in
`tripwire_lkm-y`, and a source file missing from that list is not compiled at
all. The project hit that false green twice, which is why the build itself is
now the check.

**Hooks.** Table I lists the probe set. Each hook is classified in source as
*required* or *optional*. A required hook that fails to register aborts the
load with the symbol name and the error; an optional hook that fails warns,
records the failure in module state, and is surfaced in the manifest. The
distinction is not cosmetic: `-ENOENT` means the symbol is absent from
kallsyms, which is a different fact from "registration was refused", and the
two are reported separately.

*[Table I — hook inventory: symbol, mechanism, job, required/optional, state.
Generated from the source at submission; the table below is the current set.]*

| Symbol | Mechanism | Job | State |
|---|---|---|---|
| `do_sys_openat2` (fallback: `__x64_sys_openat`, `__x64_sys_open`) | kprobe + kretprobe | classify and bind | implemented |
| `__x64_sys_read`, `__x64_sys_pread64` | kretprobe | rewrite the caller's buffer | implemented |
| `__x64_sys_readv`, `preadv`, `preadv2` | kretprobe | rewrite iovecs | implemented |
| `kernel_write` (fallback `__kernel_write`) | kprobe | file export boundary, rewrite | implemented, deceptive (pre-armed) |
| `kernel_sendmsg` | kprobe | network export boundary, rewrite | implemented, deceptive (stream window) |
| `__x64_sys_mmap`, `splice`, `sendfile64`, `copy_file_range` | kprobe | refuse mapping / kernel-side copy of a bound or learned channel | implemented (`-EACCES`) |
| page-copy primitive | kprobe | export deception | planned |
| `do_init_module`, `load_module` | kprobe | module-load evidence, blocking | implemented |
| `__x64_sys_process_vm_readv` | kretprobe (+kprobe refuse) | poison returned iovecs (`deceive=1`), refuse (`block_traces=1`) | implemented, deceptive |
| `__x64_sys_ptrace` (PEEKDATA/PEEKTEXT) | kretprobe (+kprobe refuse) | poison the returned word (`deceive=1`), refuse (`block_traces=1`) | implemented, deceptive |
| `io_read` | kprobe | io_uring reads | refuse when the file is bound or its inode is a learned channel (EACCES) |
| `bpf()` / LSM program load | kprobe / LSM | eBPF attempt | planned |

**A design assumption the host falsified.** The 2026-09-25 design armed the
observation hook on `__kernel_write`, on the belief that `kernel_write()` called
it and that the inner function was the broader target. On 7.0 it does not:
`kernel_write()` routes through `__kernel_write_iter()`, and a tracer showed a
`kernel_write()` export hitting `kernel_write` once and `__kernel_write` zero
times, while 17 concurrent userspace writes hit neither. The hook was on a
symbol no collector reaches, and every positive case failed — no boundary
record, no canary match, no confirmation. The hook now arms on `kernel_write`,
with `__kernel_write` as fallback; the handler is symbol-independent because
both share `(file, buf, count, pos)` in `rdi`, `rsi`, `rdx`, `rcx`. This is the
strongest evidence in the paper that a source reading is not a measurement: the
original reasoning was plausible, matched the documentation, and was still
wrong on the target.

**Capability manifest.** At load the module prints which hooks armed and which
did not. This exists because the concealment requirement conflicts with the
reporting requirement: a concealed sensor that failed to arm is otherwise
indistinguishable from a clean host. The manifest is the smallest thing that
resolves the conflict without concealment — a human at load time can see the
sensor's actual surface, and two machines' manifests can be compared. It is
printed before concealment is applied, so the concealed build retains it only
through the authenticated channel described in §4.5.

**Marker.** `tw_canary` allocates one order-0 page at load and fills its first
32 bytes with random data. The page is in the direct map, so it is present in a
physical image and not only in a path-read image. The module plants the marker
before arming any hook and refuses to load if the allocation fails: a sensor
whose only confirming signal cannot fire must not run and report a clean host.
The address is printed for the test fixture; the concealed build removes that
line, and the test then learns the address through the authenticated channel.

**Policy tests.** The decision rules are covered by 39 unit tests that run on
any machine with a C compiler. This is what makes the design testable at all:
the development host is arm64 macOS and cannot load a module, so a rule that
was not unit-tested would be exercised for the first time on the validation
host. The tests cover path classification, the keep-window arithmetic, the
signal-accumulation rule, the attempt/success distinction, and the rule that an
unreadable scan is never reported as absent.

**Ground truth.** The fixture module, `tw_fixture.ko`, is built separately from
the sensor and shares no code with it. It copies from a caller-supplied kernel
address, or exports a buffer of unrelated bytes, in one write or in chunks,
immediately or from a workqueue. It exists so that a positive case can be
constructed without LiME, and so that the expected result is the fixture's
behaviour rather than the sensor's own record.

**Portability.** The module is distributed as source. Linux refuses a module
whose `vermagic` string does not match the running kernel's, so a prebuilt
`.ko` is not portable even across an ABI bump of the same distribution; the
build happens on the target. A Docker compile check against older headers
catches undefined symbols and API mismatches but exercises nothing at runtime,
and the paper does not present it as validation. The supported environment is a
named kernel matrix, not "Linux".

---

### 6. Evaluation

The protocol: repeated runs per case, randomised order, fresh state, on the
named kernel; ground truth is the fixture and a planted secret, never the alert;
every positive case has a control run; the negative set is ordinary
administration, and its false positives are reported rather than suppressed.
This section reports the first completed route. The remaining rows are marked
as pending rather than estimated.

#### 6.1 Export route: LiME to a file

LiME was built from source on the target kernel (`7.0.0-1014-gcp`) and run
with `format=lime`, defaults otherwise. The secret was a random 24-byte token,
present both in page cache and in a sleeping process. Each dump was
8,586,055,872 bytes. A copy in the image is the ground truth; the sensor's
record is not.

**Repeats first, because one run is not a rate.** The first response design
waited for content confirmation, with a single marker page. Three paired runs
showed it was not reliable:

| Pair | `deceive=0` copies | `deceive=1` copies |
|---|---|---|
| 1 | 4 | 1 |
| 2 | 4 | 0 |
| 3 | 3 | 2 |

Whether a secret's pages are exported before or after the marker is a
physical-placement accident. The single zero we first observed was placement,
not containment. This is the reason the protocol requires repeats.

**Two changes.** The marker is now planted in 64 pages, not one, so the first
hit arrives much earlier in a frame-order walk. And the module-load hook
pre-arms the loader's task when the module is tainted out-of-tree or unsigned,
which happens before the module's init exports anything. After both, three
paired runs:

| Pair | `deceive=0` copies | `deceive=1` copies | pre-armed |
|---|---|---|---|
| 1 | 3 | **0** | 1 |
| 2 | 5 | **0** | 1 |
| 3 | 4 | **0** | 1 |

The case that previously leaked — the secret allocated before the sensor — now
reports 0 copies. The sensor's record for a contained run reports the first
confirmed export and the rewritten length:

```
tripwire: kernel_write [success] confirmed=1 kind=success sig=0x03
content=present boundary=1 ... poisoned=4096
```

The 32-byte LiME range header and LiME's hex digest sidecar are passed through
because they are recognised as metadata, not because of their size; every other
export write is rewritten, including sub-page chunks. The image keeps its
`EMiL` magic and the sidecar remains a valid hex file; the payload stays
contained. The sidecar still does not match the image (R11), and a forged
metadata write remains a residual.

The dump took 45 s with the response off and 57 s with it on — a 27% increase
on this host, reported as an observation, not as the overhead result.

**The residual is stated.** The pre-arm is a heuristic, not a content
confirmation: a legitimate out-of-tree module that writes through
`kernel_write` during init would have that write replaced, and `deceive=0`
disables it. A module loaded *before* the sensor is never pre-armed; it is
still caught by content, so its prefix remains real — the old leak window
applies to that ordering only.

#### 6.2 Path route: AVML and gcore

The control is the same sensor with `keep_bytes=10000000000`, so the whole read
passes through; the test uses the default 64 KiB window. Three paired runs:

| Pair | Control copies | Test copies | Control size | Test size |
|---|---|---|---|---|
| 1 | 4 | 0 | 8,535,511,040 | 8,586,072,192 |
| 2 | 4 | 0 | 8,535,511,040 | 8,586,072,192 |
| 3 | 4 | 0 | 8,535,511,040 | 8,586,072,192 |

The control is consistently about 50 MB smaller. That is expected: AVML elides
all-zero blocks, and real memory has zero pages while the random junk does not.
The "same size" invariant holds for LiME; it does not hold for a collector that
elides zeros, and the report does not generalise it.

The path response acts at read time, so it has no confirmation window and no
dependence on the pre-arm. Three of three test runs contained the secret; three
of three controls found it.

`gcore` was not contained on its first run, and the reason is worth recording.
It reads the target through `/proc/<pid>/task/<tid>/mem`, not
`/proc/<pid>/mem`; the classifier parsed the process id and then saw a `task/`
segment it did not know, so the descriptor was never bound and the secret
survived. After adding the task alias to the classifier, the same run contained
the secret at zero copies and the sensor recorded the bound descriptor
(`poisoning reads on fd 11`). The general lesson is that a path classifier is
only as good as its alias list, and the list was found by tracing the tool, not
by reading its documentation.

#### 6.3 Cost

Three workloads, three warm runs each, medians:

| Workload | Sensor off | Sensor on | Delta |
|---|---|---|---|
| open+read 81,673 files | 1,914 ms | 2,096 ms | **+9.5%** |
| write 512 MiB | 3,252 ms | 3,301 ms | +1.5% |
| CPU loop | 2,450 ms | 2,460 ms | +0.4% |

The open-heavy case misses the 5% target set before measurement. The cost is
the per-open path classification that the response depends on; the write and
CPU workloads are inside the target. The number is reported as a failed target
rather than explained away, and the optimization (a cheaper pre-filter before
the path copy) is future work.

#### 6.4 Negative set

With the sensor loaded, `ps`, `top`, a 64 MB `dd`, and a package reinstall were
run. The sensor produced zero confirmations and zero `kernel_write` successes,
`dmesg` contained no oops, BUG or warning, and the module unloaded cleanly. The
full case matrix, including the chunked and containment cases, passed 33 of 33
assertions.

#### 6.5 Trace routes (ptrace PEEK / process_vm_readv)

These routes read another process's memory without opening a path, so the path
response cannot see them. Under `deceive=1` the sensor now poisons the returned
bytes instead of only recording them: a `ptrace` PEEK word is replaced in the
syscall's return register, and `process_vm_readv`'s local buffers are junked
after the kernel fills them. A target process holding a known secret was read
with both a minimal `process_vm_readv` tool and a minimal PEEK tracer: the
secret was present in the control (sensor absent) and absent with `deceive=1`,
and present again with `deceive=0` (detect-only). Poisoning these routes also
breaks debuggers/profilers that read memory through them; `deceive=0` restores
detect-only and `block_traces=1` refuses them outright (see §7).

#### 6.6 Pending

Ten repetitions per case are not yet run; the three paired runs in §6.1 and
§6.2 are the current rate. The overhead benchmark is in §6.3. The ptrace/PVM
poison is a single paired run (`results/2026-11-25-trace-poison/`), not yet
repeated ten times, and its overhead is not yet measured.

### 7. Discussion and limitations

The claim this paper makes is deliberately narrow, and the limits are part of
it rather than an appendix.

**A module that loaded before the sensor keeps the prefix window.**
Confirmation is retrospective: the sensor knows an export is host memory only
when it sees the marker, and by then the pages before it have been written. The
pre-arm closes this for a module that loads while the sensor is resident, but a
module that was already resident is never pre-armed. The leak window is that
prefix, not the whole image.

**A validation-aware examiner defeats the deception.** If the examiner writes a
unique string into memory, acquires, and searches the image, the string is
absent. They learn that the image is not the host's, though they do not recover
the memory. No content-substitution scheme can avoid this: the only defence
would be to pass through the page containing their string, and the sensor
cannot know which page that is. The tool's value is therefore against routine
collection, and against an examiner who does not validate — which is the common
case, but not all of it.

**Some routes are invisible by construction.** A collector that dereferences
the direct map in a plain load, or whose copy is inlined, calls nothing that can
be hooked. On x86_64 the linear map is present and writable, and the kernel
cannot un-present it without breaking itself. This is a property of in-guest
observation, not a missing probe, and no additional hooking mechanism changes
it.

**The sensor is below the adversary, not above it.** Root can unload the
module, patch the kernel, or disable kprobes. DMA and PCIe devices, hypervisor
snapshots, firmware and cold boot all read memory below the kernel. The tool
detects and deceives within a trust boundary it states; it is not resistance to
a stronger kernel.

**Compressed acquisition cannot be content-confirmed.** A collector that
deflates each page before export presents bytes that do not contain the marker,
so the content signal cannot fire and the run is recorded as an attempt. The
export-boundary signal still records it. This is a documented gap, not a
covered case.

**Threats to validity.** The fixture is written by the same team as the sensor,
so it may overstate detection; LiME is the external confirmation. The
evaluation is one kernel family on x86_64, so the matrix is named and the claim
is bounded to it. Prevalence on a real host is unknown, so every operating
point is conditional, and the base-rate argument in §4.3 says the false-positive
rate matters more than the true-positive rate at low prevalence. Instrumentation
heavy enough to change the collector's behaviour would invalidate its own
measurements; the overhead table is the check.

**Concealment is not shipped.** The design describes an all-or-none
concealment layer, and the decision on 16 November was not to build it: with the
remaining time it would have put the report and the demonstration at risk, and
it is the claim hardest to prove. The evaluated build is visible in `lsmod`,
`dmesg`, the module tree and the kprobe list, and its canary address is printed
at load for the test fixture. The deception results do not depend on
concealment; the "examiner does not retry" argument does, and the report does
not make that argument as a measured claim.

**Dual use.** The same behaviour that protects a host from unauthorised
collection obstructs a legitimate examiner. The tool makes no attempt to judge
intent, and a record is evidence of behaviour rather than of wrongdoing. Its
appropriate use is on systems the operator owns or is authorised to modify, as
part of a defensive posture; the report does not present it as a way to obstruct
an investigation one is not party to.

---

### 7.x Stealth posture (measured; no stealth claim)

The stealth phase is a recorded, all-or-none measurement, not a delivered
concealment. The visible build leaves every named live surface open: the module
appears in the unfiltered `lsmod` inventory and `/proc/modules`, its sysfs
parameters are present, and its own `dmesg`/records name it. The kernel's loader
also prints `tripwire_lkm: loading out-of-tree module taints kernel`, and the
taint is 12288. The 10-run visible matrix found `ps`/`pgrep` unchanged in 10/10
runs (P-STL-6); the six open surfaces were detected in 10/10.

The opt-in `conceal=1` build closes the module list, `/sys/module`, the module's
own dmesg/records and the process/thread surface. It does **not** close the
kernel's loader messages, `/proc/kallsyms` (`tw_init`), the kprobe list or the
permanent taint 12288. The all-or-none gate therefore declares the build
**visible**; no concealment claim is made.

Detection timing (P-STL-8): a scripted live-response pipeline reads
`lsmod`/`dmesg` and continues to the capture, so a visible surface **defers**
detection to triage; it does not prevent the acquisition. Partial concealment is
worse than the visible build (P-STL-9): hiding the module list while the taint
remains leaves an unexplained out-of-tree module at triage.

Residuals (P-STL-5): `B_OUT = 0` (hypervisor, kdump, DMA, cold boot);
`/proc/kcore` remains readable to root; the taint and the kernel's own loader
messages are not suppressible by the module; off-host logs and the build record
remain; kernel-version coupling. The claim is **containment + attribution**, not
stealth.

### 8. Conclusion

This paper presented a kernel-level approach to preventing successful volatile
memory acquisition: the acquisition is allowed to complete, the exported bytes
are replaced by the sensor, and the attempt is attributed and recorded. Against
LiME on `7.0.0-1014-gcp`, three paired runs contained every run with the
response on and none with it off; AVML gave the same directional result on the
path route. The result is narrow, repeatable and bounded by what in-guest
observation can see, and those bounds are stated rather than deferred.

Three things remain open and are named as future work: a module resident before
the sensor keeps a real prefix, a first process-memory open through an alias
still escapes the pre-learned identity set, and eBPF acquisition is detected
only where the program load is visible. Descriptor duplication and canonical
path aliases are covered by the file-identity check.

---

### References (working list — verify before submission)

[1] J. Stüttgen and M. Cohen, "Anti-forensic resilient memory acquisition,"
*Digital Investigation*, vol. 10, suppl., pp. S105–S115, 2013, doi:
10.1016/j.diin.2013.06.012.

[2] J. Stüttgen and M. Cohen, "Robust Linux memory acquisition with minimal
target impact," *Digital Investigation*, vol. 11, suppl. 1, pp. S112–S119,
2014, doi: 10.1016/j.diin.2014.03.014.

[3] T. Pasquier *et al.*, "Practical whole-system provenance capture," in
*Proc. ACM Symp. Cloud Computing (SoCC)*, 2017, pp. 405–418, doi:
10.1145/3127479.3129249.

[4] S. Vömel and J. Stüttgen, "An evaluation platform for forensic memory
acquisition software," *Digital Investigation*, vol. 10, suppl., pp. S30–S40,
2013, doi: 10.1016/j.diin.2013.06.004.

[5] T. Latzo, R. Palutke, and F. Freiling, "A universal taxonomy and survey of
forensic memory acquisition techniques," *Digital Investigation*, vol. 28,
pp. 56–69, 2019, doi: 10.1016/j.diin.2019.01.001.

[6] R. Nagy *et al.*, "Detecting hidden kernel modules in memory snapshots,"
in *Proc. DFRWS USA*, 2025.

[7] D. J. Pohly, S. McLaughlin, P. McDaniel, and K. Butler, "Hi-Fi:
Collecting high-fidelity whole-system provenance," in *Proc. 28th Annual
Computer Security Applications Conference (ACSAC)*, 2012, pp. 259–268, doi:
10.1145/2420950.2420989.

[8] S. T. King and P. M. Chen, "Backtracking intrusions," *ACM Trans. Comput.
Syst.*, vol. 23, no. 1, pp. 51–76, 2005, doi: 10.1145/1047915.1047918.

[9] X. Chen, H. Irshad, Y. Chen, A. Gehani, and V. Yegneswaran, "CLARION:
Sound and clear provenance tracking for microservice deployments," in *Proc.
30th USENIX Security Symposium*, 2021, pp. 3989–4006.

[10] A. Oliveri *et al.*, "LEMON: A universal eBPF-based volatile memory
acquisition tool for modern Android devices and hardened Linux systems," in
*Proc. DFRWS EU*, 2026.

[11] 504ensics Labs, "LiME — Linux Memory Extractor," source repository,
`src/main.c`, `src/disk.c`, `src/tcp.c`. Accessed: Nov. 3, 2026. [Online].
Available: https://github.com/504ensicsLabs/LiME

[12] Aqua Security, "Kcore memory file read," Tracee signature TRC-1021.
Accessed: Nov. 3, 2026. [Online]. Available:
https://avd.aquasec.com/tracee/privilege-escalation/trc1021/

[13] C. Gutierrez, E. H. Spafford, and S. Bagchi, "Deceptive memory systems:
Countering anti-forensics with deception," Purdue University, CERIAS, 2016,
poster. [Online]. Available:
https://www.cerias.purdue.edu/assets/symposium/2016-posters/0C6-886.pdf

[14] P. Derasari, K. Gogineni, and G. Venkataramani, "MAYAVI: A
cyber-deception hardware for memory load-stores," in *Proc. ACM Great Lakes
Symposium on VLSI (GLSVLSI)*, 2023, pp. 563–568, doi:
10.1145/3583781.3590272.

[15] Microsoft, "AVML — Acquire Volatile Memory for Linux," source repository.
Accessed: Nov. 3, 2026. [Online]. Available:
https://github.com/microsoft/avml

[16] U. Okoye, R. Karim, A. R. Onik, and I. Baggili, "SoK: Anti-forensics
evolution, platform coverage, and mobile residual evidence," *Forensic Science
International: Digital Investigation*, vol. 57, art. 302127, 2026, doi:
10.1016/j.fsidi.2026.302127.

[17] S. Axelsson, "The base-rate fallacy and the difficulty of intrusion
detection," *ACM Trans. Inf. Syst. Secur.*, vol. 3, no. 3, pp. 186–205, 2000,
doi: 10.1145/357830.357849.
