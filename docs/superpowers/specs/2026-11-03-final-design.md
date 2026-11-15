# Volatile Tripwire — final design

**Status:** proposed 2026-11-03. Supersedes
`2026-09-25-tripwire-lkm-design.md` wherever the two differ. The earlier spec
remains the record of how the eight sections were reasoned; this document is
what gets built.

**Scope:** ICT3215 final deliverable, due 2026-11-29.

**One line:** make volatile-data acquisition on a protected Linux host
*succeed*, return worthless data, and leave no sign that a sensor is present —
while recording the attempt for the host owner.

---

## 1. What the tool does

Acquisition is a **route**, not a tool. A collector — LiME, AVML, `dd`, `gcore`,
a custom module, an eBPF program — is only ever a particular sequence of kernel
operations. Cover the operations and every tool that uses them is covered,
including tools written after this one ships. That is the only version of
"defeats all tools" that is both true and provable, and it is the thesis of the
design.

The sensor does five things, in this order:

1. **Observes** the routes described in §5.
2. **Attributes** each observation: whose code ran, which task, which session,
   which namespaces.
3. **Deceives** where deception is mechanically safe: the operation succeeds,
   the data is worthless, and the collector's own integrity checks still pass.
4. **Conceals** itself, so the examiner does not learn that a second attempt by
   another route is needed.
5. **Records** the attempt locally for the host owner.

**"Prevent" means prevent successful acquisition**, not prevent the attempt.
Absolute prevention is not available to a loadable kernel module: root can
unload it, DMA and hypervisor reads happen below it, and a collector that copies
the direct map in an inlined loop calls nothing that can be hooked. The report
states this in the same paragraph as the claim, not in a footnote.

---

## 2. What counts as volatile data

Volatile state is the state that changes or disappears as the machine runs.
It spans several classes, and they are **not equally safe to alter**:

| Class | Examples | Acquisition route | Response |
|---|---|---|---|
| Physical RAM | kernel text, page tables, task structs, slab | `/proc/kcore`, `/dev/mem`, `/dev/crash`, LiME/AVML module, DMA | **deceive** (path routes), **deceive** (export route, §7) |
| Process memory | heap, stack, mappings | `/proc/<pid>/mem`, `process_vm_readv`, ptrace, `gcore` | **deceive** path reads; **detect** the rest |
| Process metadata | `maps`, `smaps`, `environ`, `cmdline`, `status`, `fd/*` | `/proc/<pid>/*`, `ps`, `lsof` | **detect only** |
| Network state | sockets, conntrack, ARP, routing | `/proc/net/*`, netlink, `ss` | **detect only** |
| Kernel state | symbols, module list, logs, sysctl | `/proc/kallsyms`, `/sys`, `dmesg` | **detect only** |
| Swap | pages evicted from RAM | block device / swap file | **not covered** (v1) |
| CPU registers / cache | the most volatile state there is | ptrace, hypervisor | **not covered** |

**Why the tiers differ.** Faking RAM breaks nothing legitimate: no normal
process reads `/proc/kcore` or `/dev/mem`. Faking `/proc/<pid>/*` or
`/proc/net/*` globally breaks `ps`, `top`, `systemd`, monitoring agents and the
package manager. A sensor that does that has traded a forensic problem for an
operational outage, and the outage is itself a signal that something is wrong.
Detection is the honest response there.

**Definition used in the report:** a route is *covered* when the sensor both
observes the acquisition and, where the table says "deceive", alters its result.
Everything else is *detected*, *planned* or *out of reach*, and is labelled as
such wherever coverage is claimed.

---

## 3. Who the examiner is, and what they do next

Threat model: an examiner with root on the host, using ordinary tooling —
LiME, AVML, `dd`, `gcore`, Volatility. Trust assumption: the sensor is loaded
before the acquisition starts, and the kernel is not actively hostile to it.

The strategy in §1 depends on what happens **after** the dump lands. The
five-minute model this design is built against:

| The examiner does | What they see | What we must have done |
|---|---|---|
| Checks file size against RAM size | equal | never truncate or pad the output |
| Runs `file`, checks the LiME header / magic | valid | pass the header through untouched |
| Opens it in Volatility, or greps for strings | parses, plausible content | structurally plausible pages, not zeros |
| Compares two dumps | they differ like real memory | per-acquisition variation, not a fixed pattern |
| **Plants a known string, greps the dump** | **absent** | **nothing — this defeats deception** |
| Cross-checks `lsmod`, `/sys/module`, `dmesg`, taint | nothing unusual | concealment (§8) |
| Re-acquires by another route | — | concealment made them stop |

**The honest boundary.** A targeted known-content validation defeats any
content-rewriting deception. The examiner writes a unique string into a page,
acquires, and greps. The string is gone, so they know the image is not the
host's. No amount of plausible filler fixes that: the only defence would be to
pass through the page containing their string, and we cannot know which page
that is.

So the claim is bounded, and the report says so: **this defeats acquisition
tools that do not validate content, and it defeats a validation-aware examiner
only in the sense that they cannot recover the real state — they can still
detect that the state is fake.** That is a deliberate trade: the examiner may
learn they were deceived, but they never get the memory. Stealth exists to make
that detection unlikely, not to make it impossible.

What defeats the sensor outright, and is therefore out of scope: root unloading
it, DMA/Thunderbolt/PCIe, a hypervisor snapshot (which is how EC2 itself
works), firmware/SMM, cold boot, and an inlined direct-map copy that calls
nothing hookable.

---

## 4. Principles

1. **Routes, not tools.** A tool name is never a detection input.
2. **Deceive; block only as a fallback.** A failed open is a signal. It is used
   only where deception is mechanically impossible, and every use is recorded.
3. **Conceal, or do not claim concealment.** A half-hidden sensor is a
   cross-view fingerprint. Go/no-go, not partial (§8).
4. **Never corrupt real state.** Only buffers on their way out are rewritten.
   The source page is never modified.
5. **Poison only on a confirmed classification.** Never on a suspicion, a
   single signal, or a volume threshold.
6. **Host integrity outranks deception.** If the classification is uncertain,
   pass through and record. A false positive that corrupts a legitimate kernel
   write is worse than a missed detection.
7. **Unknown is recorded as unknown.** Never guessed, never left blank.
8. **Honest coverage.** Every route is *delivered*, *planned* or
   *unobservable*, and the report carries the table.

---

## 5. Coverage

Statuses: **delivered** = a hook exists in the current tree (not yet validated
on a host); **merge** = implemented in the v0.5 tree and being brought across;
**planned** = assigned to a phase in `docs/PROJECT-PLAN.md`; **out** = no hook
can fire, for the reason given.

| Class | Route | Observed by | Response | Status |
|---|---|---|---|---|
| RAM | open + read of `/proc/kcore`, `/dev/mem`, `/dev/crash`, `/proc/<pid>/mem` | open/read hooks | deceive | delivered |
| RAM | module reads pages, writes a file | canary + `kernel_write` | deceive (from first confirmation) | delivered |
| RAM | same, with deception before the collector's digest | page-copy primitive | deceive | planned (P3) |
| RAM | module to network (`kernel_sendmsg`) | export hook | detect | planned (P3, detect only) |
| RAM | eBPF (LEMON) | `bpf()` program load + map creation | detect attempt | planned (stretch) |
| RAM | DMA / hypervisor / firmware | nothing | — | out |
| Process memory | `/proc/<pid>/mem` | open/read hooks | deceive | delivered |
| Process memory | `process_vm_readv` | kprobe | detect | merge |
| Process memory | `readv`/`preadv`/splice/sendfile on a poisoned fd | read-family hooks | deceive | merge |
| Process memory | ptrace `PEEKDATA` | no hook | detect | planned (stretch) |
| Process metadata | `/proc/<pid>/*` sweeps | open counting | detect | delivered (context) |
| Network state | `/proc/net/*` | open counting | detect | delivered (context) |
| Kernel state | `/proc/kallsyms`, `/sys`, `dmesg` | no hook | detect | planned (stretch) |
| Swap | block I/O | no hook | — | out |
| Registers | ptrace / hypervisor | no hook | — | out |

---

## 6. Architecture

Four layers, in the order the observation flows. The rule that makes the design
testable: **hooks observe, policy decides.**

```
hooks (kprobes, tracepoints, LSM)
    -> attribution   struct tw_attrib
    -> signals       struct tw_signals
    -> policy        tw_policy_decide()      <- the only place a verdict exists
    -> response      pass through | deceive | deny
    -> evidence      ring buffer, authenticated read
```

| File | Responsibility |
|---|---|
| `tw_main.c` | module init/exit, probe arming, hook handlers, response wiring |
| `tw_policy.h` | path classification, signal rules, confirmation, response choice. Pure C, compiles in kernel and user space, unit-tested on the laptop |
| `tw_attrib.c` | the four attribution questions |
| `tw_canary.c` | plant and scan the content marker |
| `tests/test_policy.c` | the policy rules, no kernel needed |
| `tools/tw_fixture.c` | controlled collector, ground truth |
| `tests/host/run.sh` | the on-host case matrix |

**Hook inventory** (target set; per-route status is §5). Each hook is classified
*required* or *optional* in source.
A required hook that fails aborts the load with its name and errno; an optional
one warns, records the failure, and is surfaced in the capability manifest
printed at load. A blind sensor must never read as a clean host.

| Hook | Mechanism | Job |
|---|---|---|
| open (`do_sys_openat2` / fallback) | kprobe | classify and bind |
| `__x64_sys_read`, `pread64`, `readv`, `preadv` | kprobe | deceive bytes on a bound fd |
| `__x64_sys_close` / `__fput` | kprobe | release the binding at last reference |
| `kernel_write` (fallback `__kernel_write`) | kprobe | export boundary, detect |
| page-copy primitive (`copy_mc_to_kernel` / `copy_page`) | kprobe | export deception, planned |
| `do_init_module`, `load_module` | kprobe | module-load evidence |
| `process_vm_readv` | kprobe | detect |
| `bpf()` / `security_bpf_prog` | kprobe / LSM | eBPF attempt detection, stretch |

**Attribution** answers four questions, each explicitly or as unknown: whose
code ran (`sprint_symbol`, the only resolver exported on the target kernel),
which task (`PF_KTHREAD`/`PF_IO_WORKER` handled), which login session (`auid`,
`ses`), which namespaces. PID recycling is guarded with the process start time.

**The canary** is 32 random bytes in an order-0 page, planted at load, so it is
present in a physical image rather than only in a path-read image. It is the
only signal that *confirms*; the export boundary alone records an attempt.

---

## 7. Deception

### 7.1 What a fake image must satisfy

| Property | Requirement | Failure mode if wrong |
|---|---|---|
| Size | byte-identical to what the collector requested | size mismatch is an instant tell |
| Format | header, magic and range descriptors valid | `file`/LiME parser rejects it |
| Digest | the collector's own hash matches the poisoned bytes | sidecar mismatch proves tampering |
| Content | structurally plausible, varied, non-zero | zeros/random are obvious |
| Variation | differs per acquisition, like real memory | two identical dumps are impossible |
| Timing | throughput in the range of a real acquisition | suspiciously fast dump |
| Containment | no real host secret appears in the output | the dump still leaks what matters |

### 7.2 Where the rewrite happens

- **Path reads** (`/proc/kcore`, `/dev/mem`, `/dev/crash`, `/proc/<pid>/mem`):
  after the kernel has filled the caller's buffer, before the syscall returns.
  This is what the current tree does for `read`/`pread64`.
- **Kernel export** (a module copying pages then writing them): at the
  **page-copy primitive**, after the copy into the collector's bounce buffer
  and **before** the collector computes its digest. Not at `kernel_write`.
  The reason is §7.1's digest row: LiME's `digest=` sidecar is computed over
  the data it is about to write, so rewriting at the write wrapper produces a
  file whose digest disagrees with its contents — a tampering tell. Rewriting
  one layer earlier makes the collector hash the junk and produce a
  self-consistent image. *(Verify the exact ordering in LiME's `src/main.c`
  and `src/disk.c` before implementing; this is an inference from its output
  path, not a measured fact.)*

  **Correction, 2026-11-04, from the target kernel.** The observation hook was
  armed on `__kernel_write` on the belief that `kernel_write()` called it. On
  7.0 it does not: `kernel_write()` routes through `__kernel_write_iter()`, and
  function tracing showed a `kernel_write()` export hitting `kernel_write` once
  and `__kernel_write` zero times, while userspace writes hit neither. The hook
  sat on a symbol no collector reaches, and every positive case failed. It now
  arms on a candidate list, `kernel_write` first and `__kernel_write` as
  fallback, and the manifest prints which one armed. The deception target is
  unchanged — the page-copy primitive — because the digest ordering argument
  still requires rewriting before the collector hashes. A caller that invokes
  `__kernel_write` directly is not observed while the hook is on
  `kernel_write`; no such caller is in the evaluation set, and this is recorded
  as a gap rather than claimed covered.
- **Never at the source page.** Real RAM is not modified. The rewrite happens
  to a copy, on its way out.
- **Small writes are metadata.** Writes below 256 bytes are passed through:
  LiME's image header is 32 bytes, and randomising it makes the image fail its
  own magic check — a louder tell than the one deception avoids. Payload pages
  are 4 KiB and are rewritten.

### 7.3 What the fake bytes are

Neither zeros nor uniform random bytes. Both are statistical fingerprints.

The v1 technique is a **decoy corpus**: a small set of synthetic page classes
generated at load and selected per page —

- pointer-dense pages (canonical `0xffff...` values, page-table-like),
- ASCII/string pages (path fragments, symbol-like identifiers),
- slab-like pages (repeated small structs),
- a small fraction of zero pages, because real memory has some.

The corpus is seeded per acquisition, so two dumps differ. The evaluation
measures entropy, ASCII ratio and zero-page fraction against a real LiME image
and reports the comparison; it does not claim indistinguishability from real
memory.

### 7.4 Safety gate

Deception is gated behind a confirmed classification and a per-route kill
switch. Detect-only is a first-class mode, not a debug flag. If the
classification is not confirmed, the bytes pass through untouched and the
record says why.

**Implemented, and the repeats changed it, 2026-11-16.** The first response
waited for content confirmation with a single marker page. Three paired LiME
runs showed that was not reliable: 2 of 3 runs leaked 1-2 copies of a secret
whose pages happened to precede the marker. Physical placement is not a rate.

Two changes. The marker is now planted in 64 pages (256 KiB), so the first hit
arrives much earlier in a frame-order walk. And `do_init_module` pre-arms the
loader's task when the module is tainted out-of-tree or unsigned — before the
module's init exports anything. After both: 3/3 paired runs contain (controls
3-5 copies), and the pre-sensor-secret case that leaked 1 copy now contains.

The pre-arm is a **heuristic, not a confirmation**, and it is labelled as one:
a legitimate out-of-tree module that writes through `kernel_write` during init
would have that write replaced, and `deceive=0` disables it. A module already
resident when the sensor loads is never pre-armed; it is caught by content, and
its prefix remains real. That is the only ordering in which the leak window
survives.

---

## 8. Concealment

Concealment is what makes the one-shot strategy work: an examiner who does not
know the sensor exists does not try a second route. It is also the riskiest
part of the build, because a partial job is a cross-view fingerprint.

| Vector | What an examiner checks | Target |
|---|---|---|
| `/proc/modules`, `lsmod` | module list | hidden |
| `/sys/module/<name>` | sysfs tree | hidden |
| `dmesg` / `/dev/kmsg` | load and record lines | suppressed |
| `/proc/kallsyms` | our symbols | hidden or unremarkable |
| `/sys/kernel/debug/kprobes/list` | registered probes | hidden |
| taint flag | out-of-tree/unsigned | not set by us |
| `/proc/vmallocinfo` | our allocations | unremarkable |

**All-or-none rule.** The build either closes the ordinary vectors or ships
visible. A module missing from `lsmod` but present in `/sys/module` is the
classic DKOM signature and is worse than no concealment at all.

**Time-box and go/no-go.** Concealment gets four working days (plan P4). On
2026-11-20 the team decides: concealed build, or visible build with the
limitation stated in the report. The visible build still deceives; it only
loses the "they never retry" property.

**Reporting conflict.** A concealed sensor that failed to arm a probe is
indistinguishable from a clean host. Resolution: an authenticated status
channel — a read-only entry that reports the capability manifest and any lost
events, readable only by a caller presenting a secret established at load. If
that is not built in time, the manifest goes to `dmesg` and concealment is
reported as partial, which is a deviation the report names.

**Decision, 2026-11-16 (lead, provisional): no-go.** Concealment is not built.
With the remaining time, building it would put the report, manual and video at
risk, and its claim is the hardest of the set to demonstrate. The visible build
ships and the report says so in its limits. The decision is provisional until
the 20 November review and is reversible, but only by trading deliverable time
for it.

---

## 9. Evidence and reporting

- A fixed-size in-memory ring buffer. Overwrite oldest; increment a lost
  counter that the status read exposes. Event loss is reported, never claimed
  as zero.
- Read through one authenticated entry when concealed; through `dmesg` when
  visible.
- Each record carries: timestamp, route, signal bits, verdict, attribution
  (owner/module, task kind, tgid/comm/start time, auid/ses, namespace inodes),
  bytes requested and bytes poisoned as separate figures, and any visibility
  limitation (`unreadable`, `unsupported`, `lost`).
- No network export in v1. It adds a failure mode and buys nothing the local
  buffer does not.

---

## 10. Limits — to appear in the report verbatim

- A validation-aware examiner can detect that an image was altered, though not
  recover the real memory.
- Direct-map copies that call nothing hookable are invisible at every stage.
- Root can unload the sensor; the kernel can be tampered with.
- DMA, hypervisor snapshots, firmware and cold boot are below the sensor.
- Compressed LiME (`compress=1`) cannot be content-confirmed; it is recorded as
  an attempt unless deception is applied at the read primitive.
- One kernel family, x86_64, named matrix only.
- The canary is prior art, strippable, and an authorized examiner trips it
  identically.
- Concealment is **not shipped** (decision 2026-11-16). The sensor is visible in
  `lsmod`, `/sys/module`, `dmesg` and the kprobe list, and the canary address is
  printed at load for the test fixture.

---

## 11. Evaluation

Run on the named target kernel (`7.0.0-1012-aws`), and on a second kernel if one
is available; every result records `uname -r`.

**Positive cases:** LiME (disk, TCP, `compress=1`), AVML, `dd if=/dev/mem`,
direct `/proc/kcore` read, `gcore`, `process_vm_readv`, the fixture module
(init-time, delayed, chunked, network), a `/proc` sweep.

**Negative cases:** `ps`/`top`, `systemd`, package installation, backup,
compilation, hibernation where enabled, `kexec`, failed module loads.

**Metrics, with targets fixed before measurement:**

| Metric | Target |
|---|---|
| Detection on covered positive routes | >= 9/10 runs per tool |
| Containment: a planted 64-byte secret absent from every deceived dump | 100% |
| Indistinguishability checklist (size, header, entropy, ASCII ratio, zero fraction, per-run variation) | passes on every deceived dump; known-content validation expected to fail, and reported |
| Latency, first export to record | p95 <= 2 s |
| Overhead on a defined benchmark | <= 5% |
| Host stability | 10 load/unload cycles, no oops/BUG/WARNING |
| False positives under the negative set | no host breakage; record count reported |
| Event loss | reported with the lost counter |

Ground truth is the fixture's behaviour and the planted secret, never the
alert. Every run keeps its command line, configuration and log.

---

## 12. Not in this build

eBPF **deception** (attempt detection only if time), swap, CPU registers, DMA,
hypervisor, firmware, cold boot, network evidence export, `kernel_sendmsg`
deception, `/proc/kallsyms` gating, and the entire `code/` userspace tool.

---

## 13. Decisions taken in this document

These are my calls, made because the team asked for a decision rather than
another question. Each is reversible; each has a cost.

1. **The spine is `ja-poc`.** Its layered policy/attribution/canary design is
   the only one of the three trees that can carry a coverage matrix and be
   tested off-host. `wf-new-poc` is harvested for its read-path mechanics
   (`d_path`, `__fput`, `readv`, splice/sendfile, `process_vm_readv`,
   io_uring) and then archived. `code/` is retired to history.
2. **Deceive memory, detect the other fields.** Faking `/proc` globally breaks
   the host; detection is the honest response outside memory.
3. **Poison at the read primitive, not the export wrapper.** Otherwise the
   collector's digest is computed over real bytes and proves tampering.
4. **Concealment is time-boxed with a go/no-go.** No partial-concealment
   claims.
5. **No network evidence export in v1.**
6. **"All tools" means all tools on covered routes**, with the uncovered
   routes named. The report never says "defeats all tools" unqualified.

---

## 14. Open questions for the team

1. Which kernels and hosts are available for validation, and from when?
2. Does the second team member accept this spine and the merge of v0.5 into it?
3. What is the risk appetite on concealment — ship it if it is imperfect, or
   drop it?
4. Is the report framed as anti-forensics with a defensive use case (my
   recommendation), and does it need an authorization/ethics statement?
