# tripwire_lkm — design specification

**Date:** 2026-09-25
**Status:** Approved for implementation planning. All eight design sections
approved 2026-09-25.
**Target platform:** x86_64 Ubuntu on EC2. No arm64.
**Deliverable:** `tripwire_lkm.ko`, a fixture collector module, an evaluation
harness, and the report.
**Supersedes:** the 2026-09-14 and 2026-09-18 specs, which describe the obsolete
userspace tool.

> **Provenance.** Assembled from four documents, which remain the sources of
> record: [`REQUIREMENTS.md`](../../REQUIREMENTS.md) for scope and rules,
> [`DESIGN-NOTES.md`](../../DESIGN-NOTES.md) for the eight approved sections,
> [`LITERATURE-REVIEW.md`](../../LITERATURE-REVIEW.md) for the thirteen findings
> and their citations, and
> [`IMPLEMENTATION-BASELINE.md`](../../IMPLEMENTATION-BASELINE.md) for what
> `tripwire_lkm.c` v0.4 does today. Where this document gives a reason, the
> reasoning and its citations live in those files; this document states the
> contract.

---

## 1. What this is

A Linux kernel module that **detects volatile-memory acquisition on the host it
runs on, and feeds the collector worthless data instead of RAM.**

Two properties define it:

1. **The response is deceptive, not overt.** The collector's calls succeed, the
   output has the expected size and shape, and the bytes are junk. Overt denial
   is a fallback used only where poisoning is mechanically impossible.
2. **The sensor is concealed.** It is not discoverable through the inspection
   surfaces an examiner would use, and consequently cannot be unloaded by the
   thing it is watching.

The problem it solves: both major acquisition tools now work this way and the
existing prototype catches neither.

| Tool | How it exports | Caught by v0.4? |
|---|---|---|
| LiME | Kernel module → `kernel_write` / `kernel_sendmsg` | No |
| LEMON | eBPF → eBPF map → **its own user process** → `write` / `send` | No |

Neither is detected, and neither is deceived. This specification changes both.

---

## 2. Baseline: what exists, and what changes

The prototype is [`tw_main.c`](../../../tw_main.c) — the same file as
`tripwire_lkm.c` v0.4, renamed by P1 because kbuild will not let a module share
a name with one of its sources. It is a kernel module — the obsolete userspace
`volatile-tripwire` is **not** built on.

**Keep:**

- The **poison engine** — `keep_bytes`, `junk_random`, `junkify()`. A working
  deceptive response already exists; what changes is *where it fires*.
- **Rule 4's pattern** — reading success at return rather than entry.
- **Rule 2's pattern** — every probe attaching independently with its own error
  path, so one failure does not take the sensor down.

**Change:**

| # | Baseline behaviour | This design |
|---|---|---|
| 1 | kprobe-only, no tracepoints | Tracepoints first; kprobes only where there is no alternative (§4) |
| 2 | `tw_classify()` decides from inside the probe | Hooks observe; policy sits in one place (§4) |
| 3 | `task_tgid_nr(current)` only | Four attribution questions (§5) |
| 4 | Inherited unvalidated 2-of-3 namespace rule | Three signal types (§6) |
| 5 | No probe on any export primitive | Two inner-function choke points (§7) |
| 6 | Nothing watches eBPF | Three probes on the eBPF route (§8) |
| 7 | Module visible; no concealment | The whole cross-view set closed (§9) |
| 8 | `dmesg` logging as the only output | In-memory records, exported on confirmation (§10) |
| 9 | No systematic validation recorded | A borrowed, prevalence-aware protocol (§11) |

**Gaps in the baseline carried forward as work:**

- Read-path poisoning covers `read` and `pread64` only. `readv`, `preadv`,
  `splice`, `sendfile`, `copy_file_range` and `mmap` bypass it — and §8 depends
  on the user-space path being covered.
- fd tables are direct-mapped and collide; offset tracking assumes sequential
  reads.
- The `tw_score(0)` branch in the `/proc/<pid>/net/` case is dead code.
- Module-load blocking (`load_module` → `-EPERM`) is visible to the caller and
  contradicts the deceptive posture. Its fate is Open item 6.

---

## 3. Architecture

The layer order is fixed. Policy lives in exactly one layer.

```
            ┌──────────────────────────────────────────┐
            │  Hook layer (§4)                         │
            │  tracepoints, kprobes, LSM hooks         │
            │  OBSERVES ONLY — decides nothing         │
            └───────────────┬──────────────────────────┘
                            │  raw observations
            ┌───────────────▼──────────────────────────┐
            │  Attribution (§5)                        │
            │  code owner · task · audit identity ·    │
            │  namespace · (causality, later)          │
            └───────────────┬──────────────────────────┘
                            │  attributed observations
            ┌───────────────▼──────────────────────────┐
            │  Classifier (§6)                         │
            │  content · boundary · context signals    │
            │  THE ONLY PLACE POLICY LIVES             │
            └───────────────┬──────────────────────────┘
                            │  verdict + evidence
            ┌───────────────▼──────────────────────────┐
            │  Evidence sink (§10)                     │
            │  in-memory ring buffer,                   │
            │  off-host export on confirmation          │
            └──────────────────────────────────────────┘
                            │
            ┌───────────────▼──────────────────────────┐
            │  Poison engine (§7, §8)                  │
            │  hangs off the classifier — acts only on  │
            │  a confirmed verdict                      │
            └──────────────────────────────────────────┘
```

**Three observation mechanisms, three jobs.** Neither substitutes for the other:

| Mechanism | Job | Why it, and not the others |
|---|---|---|
| Tracepoints | Payload access, high-frequency events | Cheapest per hit (~15–99 ns against ~137 ns for a kprobe) |
| kprobes / kretprobes | Payload access where no tracepoint exists; export-boundary interception | Only these give the return value and argument control that poisoning needs |
| LSM hooks | Attribution, including kernel-initiated actions | Kernel-initiated actions never appear at a syscall tracepoint |

**The poison engine acts only on a confirmed classification, never on suspicion.**
This is a safety property before it is an accuracy metric: a false positive at
`__kernel_write` corrupts legitimate kernel data on its way to disk. Detect-only
is a first-class mode, not a debugging aid.

---

## 4. Section 1 — The hooking substrate

### The five rules

1. **Tracepoints first; kprobes only where there is no alternative.** Now priced:
   a kprobe hit is roughly 137 ns against 15–99 ns for a tracepoint, so this is a
   measurement rather than a preference.
2. **Every probe attaches independently and reports individually.** One probe
   failing must not take the sensor down, and must be recorded — a concealed
   sensor that failed to attach is otherwise indistinguishable from a clean host.
3. **The hook layer observes; it never decides.** All policy sits in the
   classifier.
4. **Success is read at return, never at entry.** Two documented exceptions: the
   open hook, which must stop an open before it happens; and the export-boundary
   rewrite, which must run at entry (§7).
5. **The export boundary is the choke point, for both detection and faking.**

### Mechanisms

| Job | Mechanism |
|---|---|
| Payload access, export-boundary interception | Tracepoints and kprobes |
| Attribution, including kernel-initiated actions | LSM hooks |

LSM cannot poison — it does not carry syscall arguments, they are TOCTOU-vulnerable,
and an interpreter hides the payload entirely. It is used for attribution only,
which is the job it is uniquely able to do.

### Mechanism assignment, per hook

Rule 1 says tracepoints first, so every kprobe below needs a stated reason.
"Needs return or argument control" means the tracepoint interface cannot do the
job — poisoning requires writing to an argument buffer or reading the return
value, which only the kprobe interface exposes.

| Hook | Mechanism | Rule 1 justification |
|---|---|---|
| `open` / `openat`, `read`, `pread64`, `close` | syscall tracepoints | None needed — tracepoints exist |
| `__sys_bpf` (`BPF_PROG_LOAD`) | syscall tracepoint | None needed |
| `do_init_module` | kprobe | The `module_load` tracepoint is not exported on all kernels (see the comment on the `do_init_module` kprobe in `tw_main.c`) |
| `load_module` | kprobe | Needs argument control to halt the load before it happens |
| `__kernel_write` | kprobe | No tracepoint exists; needs argument control to rewrite the buffer |
| `kernel_sendmsg_locked` | kprobe | No tracepoint exists; needs argument control |
| `bpf_probe_read_kernel` | kretprobe | Needs return control to rewrite the destination buffer |
| `bpf_map_update_elem`, `bpf_ringbuf_reserve` / `_submit` | kprobe | Needs argument control |
| LSM hooks | LSM | Attribution only |

**The baseline is 7 kprobes and no tracepoints.** This table is where §2's first
change actually lands. The syscall hooks are the ones rule 1 moves, and they are
the cheapest to move.

### "Confirmed" has one definition

Used throughout this document, **confirmed** means exactly this and nothing
weaker: the classifier (§6) has returned positive under the accumulating-signal
rule, and the record carries which signals fired. It is never a suspicion, a
single signal, or a volume threshold. The poison engine and the off-host export
(§10) both key off it, so the term carries weight and is not to be loosened.

### Consequence to carry

Rules 3 and 5 pull in opposite directions from the baseline, which fuses
observation, policy and response inside `tw_classify()`. Both changes must land
together, or policy ends up split between the export hook and the existing
classifier.

---

## 5. Section 2 — Attribution

Four questions, each answered or explicitly recorded as unknown. Never guessed.

| # | Question | Source | Notes |
|---|---|---|---|
| 1 | **Whose code ran?** | `__module_address(regs->ip)` | Never called in the baseline. A non-self module means kernel-mode: blame the module |
| 2 | **Which task?** | `current`, with corrections | See below |
| 3 | **Which login session?** | `auid` (loginuid), `ses` | Survives `su` and `sudo`. `4294967295` means unset — record as unknown |
| 4 | **Which namespace?** | PID, mount, network, IPC namespaces | `task_tgid_nr()` returns a *global* PID, which is the wrong identifier for an examiner inside a namespace |

**Question 2 is weaker than it looks.** `current` is not the actor under
workqueues, under io_uring, or when a kthread has borrowed a user `mm`. The
kernel's own fixes name the traps: check `PF_KTHREAD` and `PF_USER_WORKER`, and
read `req->task` rather than `current` for io_uring. The baseline checks none of
these and would name a worker thread.

**The baseline uses only question 2**, via `task_tgid_nr(current)` and
`current->comm`. Question 1 is new work.

### Complications the design must handle

1. **One collector is often several programs.** Group by session so helpers pool
   evidence. When grouping fails, say so.
2. **Processes exit too fast to inspect afterwards.** Capture at event time.
3. **Module initialisation.** While a module is starting up its name may not
   resolve — and this is a case `REQUIREMENTS.md` specifically demands.
4. **Threads vs processes.** Attribute to the process.
5. **Self-exclusion and a recursion trap.** Per-CPU guard, not a task check,
   because the sink can run in any context.
6. **PID recycling.** Record the process start time alongside the ID.
7. **Genuinely unknown cases.** Record as unknown.

**Code-owner attribution for the eBPF route attributes nothing** — there is no
module. §8 replaces it. This is not a gap; it is a different question.

---

## 6. Section 3 — Deciding what counts as acquisition

### Why the inherited rule cannot be tuned

The baseline fires when one actor touches 2 of 3 namespaces inside 10 seconds.
That is a fixed threshold on **how much behaviour happened**, and that axis does
not tune:

- **Base-rate arithmetic.** At low prevalence a small false-positive rate
  produces mostly false alerts, and lowering it strictly lowers the true-positive
  rate. They are one curve, not two dials.
- **Same-dimension tuning fails.** A volume threshold low enough to catch a small
  transfer also catches ordinary traffic. The needed threshold is not a smaller
  number in the same dimension.

**The inherited rule survives as context only, never as the trigger.**

### Three signal types, ranked by what they prove

**1. Content evidence — the canary.** A synthetic marker in kernel memory at load
time. If bytes leaving through an export primitive carry it, those bytes are host
memory. Near-conclusive, and *content* rather than volume.

Limits, stated: it proves memory was exported, not that anyone meant harm — an
authorized examiner trips it identically. A knowing adversary can strip or plant
it. **The mechanism is prior art**; only the target differs.

**2. Boundary evidence — the export primitive.** Was a memory-image export
function entered, by non-self kernel code, with a buffer that is memory?
Categorical: presence, not amount.

**3. Context evidence — volume, rate, shape.** The inherited measures, demoted to
grouping and ranking. They do not raise an alert alone.

**§8 adds a fourth, sharper than any of these: uniform 2 MiB strides across the
direct map.** A pattern rather than an amount, so it does not inherit the
base-rate problem. It is the strongest single signal in the design.

### Rules

- **Signals accumulate; none alerts on its own.** A record carries its evidence
  and the rule that fired, never a bare verdict.
- **Attempt, success and inferred acquisition are recorded separately.**
- **Unknown is recorded as unknown.**
- **Baselines are entity-relative, not global**, with a stale-baseline guard.
- **Accuracy is an operating point**, with a prevalence assumption stated before
  measurement.

---

## 7. Section 4 — The export boundary

### Hook the inner function

`kernel_write()` calls `__kernel_write()`; `kernel_sendmsg()` calls
`kernel_sendmsg_locked()`. **Hooking the wrapper is bypassable** by calling the
inner function directly.

| Hook | Covers | Reaches |
|---|---|---|
| `__kernel_write` | `kernel_write`, `__kernel_write` | LiME's `write_vaddr_disk()` (`src/disk.c`) |
| `kernel_sendmsg_locked` | `kernel_sendmsg`, `kernel_sendmsg_locked` | LiME's `write_vaddr_tcp()` (`src/tcp.c`) |

Two hooks, four names, no bypass.

**Verify on the target kernel:** both inner symbols exported and separately
hookable. Inlining or LTO would collapse a pair and remove the property.

### Rewrite at entry

A hook that reacts rather than rewrites leaves a window in which roughly 50 MB
can leave through a single `sendfile(2)`. So: **at entry, before the function
body runs, the source buffer is rewritten in place.** The kernel then copies junk
by construction, and there is no race.

`O_DIRECT` needs no special case — the same buffer reaches the same function, and
the rewrite has already happened.

### The hook asks; it does not decide

`__kernel_write` is a hot path — every kernel log line, every filesystem metadata
update. Sequence:

1. **Recursion guard first.** The evidence sink writes through `__kernel_write`.
   Per-CPU, not per-task.
2. **Self-check.** Is this the sensor's own write? Pass through untouched.
3. **Attribution** (§5), recorded regardless of outcome.
4. **Ask the classifier** (§6).
5. **Confirmed:** rewrite the buffer. Record requested bytes and poisoned bytes
   as **separate** figures. **Not confirmed:** record and pass through,
   byte-for-byte untouched.

Detect-only mode short-circuits step 5 to the pass-through branch.

### Open

- **The network iterator.** `kernel_sendmsg_locked()` receives an `msghdr` whose
  data sits in `msg->msg_iter`, an iterator possibly spanning several segments.
  Rewriting in place is not obviously safe; substitution changes semantics. **The
  largest open question in this section.**
- Buffer confirmation — §6's signal 2, which gates an action here.
- Hot-path cost of the step-4 check. Unmeasured.
- Probe count rises to 9, against a published analytic that flags more than 10
  kprobe events in 5 minutes.

---

## 8. Section 5 — eBPF acquisition

Required scope. LEMON never calls §7's functions at all: it reads through
`bpf_probe_read_kernel()` into an **eBPF map**, and its **user-space process**
writes the image out.

### Two halves, each needing coverage

**Kernel half — three probes:**

| What | Where | Role |
|---|---|---|
| Program load | `__sys_bpf` / `BPF_PROG_LOAD` | **Supplementary only.** eBPF loading is not evidence of acquisition |
| The read | kprobe/kretprobe on `bpf_probe_read_kernel` and friends | Where the acquisition act happens |
| The output | `bpf_map_update_elem`, `bpf_ringbuf_reserve` + `bpf_ringbuf_submit` | The BPF-side export boundary — where the poison goes |

**User half:** the actual file or socket write — an ordinary syscall, falling to
the user-space routes. **This makes the baseline's read-path gap load-bearing**:
today, LEMON's output file would come out clean.

### The shape signal is the detector

LEMON walks System RAM in **uniform 2 MiB strides**. Nothing legitimate does.
Stride is a different dimension from volume, so it does not inherit the
base-rate problem. It still obeys §6's rules — carries a record, does not alert
alone.

### Attribution, rebuilt

1. **`current`** — genuinely useful here, unlike the module case: LEMON triggers
   its BPF program through a uprobe on its *own* user-space function, so the
   reading code runs in LEMON's own process context.
2. **The BPF program id**, where it can be recovered.
3. **Unknown**, recorded as unknown.

### Poison

**kretprobe on the read helper**, rewriting the destination buffer — §7's
mechanism on the BPF-side buffer. The junk then propagates through the
collector's own pipeline: helper → map → user space → disk.

### Limits

- **The base-rate problem is worse here than for modules.** eBPF is legitimately
  everywhere.
- **Kernel lockdown in confidentiality mode already blocks this route**, because
  it denies `bpf_probe_read_kernel`. A hardened host is immune before we act.
  Credit it; do not count it as our detection.
- **eBPF will not be blocked.**

### Verify before commitment

- `bpf_probe_read_kernel` resolves as a hookable symbol on the target kernel.
  (x86_64 should be fine — helper inlining is an ARM64/RISC-V/LoongArch feature —
  but a fully inlined function is absent from `System.map`.)
- Hot-path cost of hooking a helper legitimate tools call system-wide.
- Whether the BPF program id is recoverable.
- Whether rewriting the destination buffer disturbs the verifier or program.
- Whether LEMON's map is an array map reachable by `mmap` — a second uncovered
  retrieval route.

---

## 9. Section 6 — Concealment

### The rule: all or none

Cross-view detection compares independent lists that never talk to each other.

| Posture | Verdict |
|---|---|
| Hide from **none** | Consistent — not flagged |
| Hide from **all** | Consistent — not flagged |
| Hide from **some** | **Inconsistent — flagged** |

Measured against 20 wild rootkits: 10 hid from the module list only, 10 from the
list and the kset, **none touched anything else**. Checking one list caught 10;
checking all caught 20.

**Partial concealment is worse than none**, because hiding nothing leaves no
inconsistency to find. **Decide the set first, then close the whole set or none
of it.**

### The set

Six cross-view sources, which must move together:

| Surface | Decision |
|---|---|
| Module list (`/proc/modules`, `lsmod`) | Close |
| Module kset (`/sys/module/`) | Close |
| Bug list | Close |
| `vmap_area` list and tree | Close |
| Module layout tree | Close |
| `ftrace_mod_maps` | Close |

Individual surfaces that name the sensor:

| Surface | Decision |
|---|---|
| Kernel taint flag | Close — taint **plus an empty module list is itself a pair** |
| `dmesg`, `/dev/kmsg` | Close |
| `/proc/kallsyms` | Close |
| `/proc/vmallocinfo` | Close |
| `/sys/kernel/tracing/enabled_functions` | Close |
| `/sys/kernel/debug/kprobes/list` | **Unresearched** — no published method found |

### The reporting conflict, resolved

`REQUIREMENTS.md` requires that missing probes and unavailable monitoring be
reported rather than silently absent. A concealed sensor that failed to attach is
indistinguishable from a clean host.

Resolution: the **authenticated status channel** (§10). Not silently absent;
absent unless asked correctly.

### Why concealment, beyond stealth

A module that can be seen can be **unloaded** — one `rmmod`. Concealment is what
stops the thing being watched from switching the sensor off. This is
self-preservation, and it holds even against an examiner with nothing to hide.

### Limits

- **Nothing here is novel.** Singularity does most of it, including clearing the
  taint mask from a background thread. Implement and cite; do not claim.
- Every closed surface is kernel state being modified, and each is a place to
  destabilise the kernel.
- The bar is set by Singularity, and matching it is substantial work.

### Fallback, decided in advance

If a vector cannot be closed, **close none — not most.** Recorded now so the
decision is made by evidence rather than under pressure.

### Open

- Is `/sys/kernel/debug/kprobes/list` concealable at all?
- Does clearing the taint mask have side effects on tools that read it?
- Do plain kprobes register in `ftrace_mod_maps`, or only ftrace-based hooks? If
  the latter, one member of the set is free.
- Who conceals the concealer — the module must hide itself while hiding itself.

---

## 10. Section 7 — Evidence and reporting

### The governing constraint

Both collectors require root, so the sensor's evidence is written by a host the
collector controls, and can be erased inside the window between writing and
safety.

**This is not solved.** The strongest published designs put the log below the OS
with a key the host never sees. A kernel module is the host. What this section
does is **bound the window and refuse to overclaim.**

### The record

| Field | Source |
|---|---|
| Route | Coverage table, `REQUIREMENTS.md` |
| Event type — attempted / succeeded / inferred, separate | §6 |
| Which signals fired, and **which rule fired on them** | §6 |
| Attribution: code owner, task, `auid`/`ses`, namespace — present or explicitly unknown | §5 |
| Bytes **requested** and bytes **poisoned**, never conflated | §6 |
| Probes that failed to attach; paths not covered | `REQUIREMENTS.md` |
| Timestamps, with **which clock** (monotonic and wall, labelled) | RFC 3227 |

### The sink is memory

Any file on disk is discoverable, undoing §9, and would be written through
`__kernel_write`, re-entering §7's own hook.

Primary sink: an **in-memory ring buffer** — invisible, free, no artifact. Cost:
**lost on unload or reboot.** Accepted, because the requirement covers acquisition
*during* monitoring.

**The recursion guard from §7 belongs to this sink.** Per-CPU.

### Bounding the window

**On a confirmed classification, the record is exported off-host immediately.**
Confirmed only — a continuous export is itself a visible signal and would leak
more than it protects. Out-of-band reporting is established technique (VoidLink,
Singularity use ICMP channels); the design picks a channel rather than inventing
one.

### The status channel, and the secret with nowhere to live

Module parameters appear under `/sys/module/<name>/parameters/` — one of §9's
closed surfaces — and kernel command-line parameters appear in `/proc/cmdline`.
**Delivering the secret through either leaks the existence the channel protects.**

Candidate approaches, **none yet chosen**:

- Compiled in at build time, never passed at load.
- Read at load from a file that is then unlinked.
- Not a query channel at all — evidence encrypted to an operator key, so the
  sensor only emits and never answers.

### What this section refuses to claim

- **Local evidence is not tamper-proof.** State it beside the trust assumption.
- **The sensor does not survive a root adversary** who chooses to unload it.
  Concealment makes that harder, not impossible.
- **A failed export is recorded as failed**, not silently dropped.

### Open

- Which channel the off-host export uses.
- How the status-channel secret is delivered without leaking.
- Ring-buffer size, and which records are dropped when full — a dropped record is
  a visibility limitation and must be reported as one.

---

## 11. Section 8 — Measurement and evaluation

### The protocol

| Practice | Why |
|---|---|
| Powered-off VM snapshot as the common starting state | Removes boot-to-boot variation |
| 10 repetitions per arm | Single runs are not evidence |
| Boot, then wait 10 minutes for idle | Avoids measuring boot churn |
| Identical AMI, kernel and security groups across arms | A fair comparison |
| Metrics: acquisition time, dump size, success rate, detection latency | Plus classification metrics |
| Interpretation via timeliness, completeness, operational cost | Keeps numbers tied to a purpose |

### Ground truth, and the threat inside it

Ground truth is the **fixture module's own record** of what it acquired,
independent of any alert.

**The fixture and the detector are both ours.** Testing a detector against a
collector from the same hand risks overstating detection. Recorded as a **threat
to validity**, mitigated by running LiME as external confirmation and by stating
the limitation in the results.

**The standard we fall short of:** the LEMON paper establishes ground truth by
pausing a VM and taking a QEMU/KVM `dump_guest_memory` snapshot for a byte-level
diff. **EC2 has no equivalent.** Named as a shortfall.

### The prevalence rule

**Precision measured on a balanced test set is never reported.** 99% detection at
1% false positives is under 10% precision when the target is rarer than one in a
hundred.

- Every operating point carries its **stated prevalence assumption**.
- Precision, recall and the PR curve are reported. **Accuracy alone is not.**
- Detection latency is reported **separately** from classification accuracy.

### Metrics

Confusion matrix counts, precision, recall, detection latency, event loss, and
overhead. Event loss matters more than usual: a concealed sensor that drops
records has no visible symptom.

### Overhead, measured properly

Permutation testing (10,000 resamples, p=0.01); three gates — significance, a
minimum absolute effect, and a ~5% noise floor; single-tenant pinned execution;
at least two data points per series. Every number carries its machine and
configuration.

**The design's likeliest failure is here.** A kprobe hit is ~137 ns against ~15 ns
for a BTF tracepoint, and this design is kretprobe-heavy on paths §8 identified
as hot. If overhead makes the sensor unusable on a busy host, that is a
measurement result, not a surprise.

### The matrix

| Axis | Values |
|---|---|
| Kernel | The specific EC2 Ubuntu kernels tested, listed. Not "Linux" |
| Collector | Fixture (init-time, delayed, file, network, fast, partial), LiME, LEMON |
| Configuration | Poison on, poison off (detect-only), varying `keep_bytes` |
| Negative | Ordinary module load and unload, driver activity, bulk disk and network writes, failed module loads |

**A host requirement the matrix depends on.** LEMON cannot run with kernel
lockdown in confidentiality mode, because that mode denies
`bpf_probe_read_kernel`. §8's arms therefore need lockdown off — which is a
**configured test condition, not a default host**, and the report must say so
rather than implying LEMON is catchable on every machine.

Two consequences for the matrix:

- The lockdown-off condition is recorded as a **column in the results**, so a
  reader can see which arms ran under it.
- The lockdown-on case is still worth running: it establishes that the route is
  closed by configuration, which is a **defence to credit**, not a detection of
  ours.

### The numbers are not set here, deliberately

No Linux host is available yet, so inventing targets would mean inventing numbers
we cannot stand behind. **Fixed now:** the protocol, the metrics, and the rule
that targets are recorded before the first measurement and never revised. The
numbers are set at the start of evaluation, in writing, before any result exists.

---

## 12. Data flow, end to end

```
  collector acts
        │
        ├─ kernel module path ──────────────────────────────┐
        │   __kernel_write / kernel_sendmsg_locked          │
        │                                                   │
        ├─ eBPF path ───────────────────────────────────────┤
        │   bpf_probe_read_kernel → map / ringbuf           │
        │                                                   │
        └─ user-space path ─────────────────────────────────┤
            read, preadv, splice, sendfile, mmap, ...       │
                                                            ▼
                                        ┌───────────────────────────────┐
                                        │ hook fires (observe only)     │
                                        │ 1. per-CPU recursion guard    │
                                        │ 2. self-check                 │
                                        └───────────────┬───────────────┘
                                                        ▼
                                        ┌───────────────────────────────┐
                                        │ attribution (§5)              │
                                        │ four questions, unknowns kept │
                                        └───────────────┬───────────────┘
                                                        ▼
                                        ┌───────────────────────────────┐
                                        │ classifier (§6)               │
                                        │ content · boundary · context  │
                                        │ + 2 MiB stride (§8)           │
                                        └───────────────┬───────────────┘
                                                        │
                              ┌─────────────────────────┴──────────────────┐
                              ▼                                            ▼
                ┌──────────────────────────┐              ┌──────────────────────────┐
                │ NOT confirmed            │              │ CONFIRMED                │
                │ pass through untouched   │              │ rewrite buffer (§7, §8)  │
                │ record the evidence      │              │ record req. vs poisoned  │
                └──────────────────────────┘              │ export off-host now (§10)│
                                                          └──────────────────────────┘
                                                          │
                                                          ▼
                                        ┌───────────────────────────────┐
                                        │ in-memory ring buffer (§10)   │
                                        │ read via authenticated status │
                                        │ channel only                  │
                                        └───────────────────────────────┘
```

---

## 13. Error handling and degradation

| Condition | Behaviour |
|---|---|
| A probe fails to attach | Sensor continues; the failure is recorded and reported as a visibility limitation |
| A symbol is absent or inlined | Recorded as unsupported, not silently absent |
| The evidence sink's write re-enters the export hook | Per-CPU recursion guard stops it |
| The status channel is queried with a wrong secret | No response — indistinguishable from an absence |
| The ring buffer is full | Oldest records dropped, and the drop count is itself reported |
| Off-host export fails | Recorded as failed, never silently dropped |
| A concealment vector cannot be closed | Per §9's pre-decided fallback: close none rather than some |

---

## 14. Trust assumptions and out of scope

**Trust assumption.** An adversary with root can unload the sensor, patch the
kernel, or `kexec` past it. Detection and local evidence are the goals; this is
not resistance to a stronger kernel. **Local evidence is not tamper-proof** — a
root adversary can erase it inside the window §10 describes.

**Coverage assumption.** The sensor detects a collector that *calls* a hookable
function to read memory, or that exports through a kernel primitive the sensor
hooks. A collector that dereferences the direct map in a plain load, or whose
copy the compiler inlines, is not detectable at all — at any stage, by any
mechanism available to a loadable kernel module. On x86_64 there is no fault to
catch, because the linear map is fixed, present and writable and the kernel
cannot un-present it without breaking itself; and a kprobe cannot watch a data
access, since a kprobe sits on an instruction and there is no instruction that
means "an acquisition happened". This is a bound on the claim, not a gap to
close, and it is derived phase by phase in
[ACQUISITION-METHODS.md](../../ACQUISITION-METHODS.md). That document is also
where the coverage table lives: acquisition as a lifecycle with prerequisites,
each phase mapped to what is observable from inside the guest.

**Deployment condition.** On a host locked down in *confidentiality* mode the
observables this design depends on are denied (`LOCKDOWN_KCORE`,
`LOCKDOWN_KPROBES`, `LOCKDOWN_TRACEFS`, `LOCKDOWN_PERF`), as is the collector's
eBPF route. Ubuntu and Debian default to *integrity* mode, where those
observables survive, so the coverage claim is conditioned on the lockdown mode.

**Out of scope, and labelled so wherever coverage is described:** hypervisor and
VM introspection, DMA and PCIe devices, firmware, SMM and BMC, cold boot, and
JTAG. These sit above the sensor's observation point — Styx below via the
hypervisor, HyperLeech beside it via DMA — and require their own design and
validation before any claim.

**Not in scope:** arm64. x86_64 only.

---

## 15. Open items

Carried in one place in [`REQUIREMENTS.md`](../../REQUIREMENTS.md); the
section-level detail is above. Those that **block implementation**:

| # | Item | Blocks |
|---|---|---|
| 1 | Is `/sys/kernel/debug/kprobes/list` concealable? | §9's all-or-none decision |
| 2 | How is the status-channel secret delivered without leaking? | §10 |
| 3 | Can `kernel_sendmsg_locked`'s iterator be rewritten safely? | §7's network path |
| 4 | Is `bpf_probe_read_kernel` hookable on the target kernel? | §8 entirely |
| 5 | Whether the poison-safety constraint is adopted | §3's policy layer |

**A reconciliation this spec makes.** `REQUIREMENTS.md` Open item 9 carries the
poison-safety constraint — poison gated behind a confirmed classification, with
detect-only as a first-class mode — as *proposed, not ratified*. This spec
**adopts it as a rule** (§3), because every section that touches the response
assumes it. `REQUIREMENTS.md` should be updated to record it as adopted rather
than proposed, or the two documents disagree.

### Scope: this is several plans, not one

The eight sections are one coherent design but **not one implementation unit**.
Building all of it under a single plan would produce a plan too large to execute
or verify. Recommended decomposition, in dependency order:

| Plan | Contents | Depends on |
|---|---|---|
| **P1 — Detection core** | §5 attribution, §6 classification, §4's split of observation from policy, on the existing kprobe paths | Nothing |
| **P2 — Export boundary** | §7's two hooks and the entry rewrite | P1 (needs the classifier) |
| **P3 — eBPF route** | §8's three probes and the stride signal | P1; the hookability test (§15 item 4) must pass first |
| **P4 — Concealment** | §9's whole set | Nothing structurally, but touches every other plan's probes |
| **P5 — Evidence and status channel** | §10, including the unresolved secret delivery | P1 |
| **P6 — Evaluation** | §11's matrix, fixture, harness | P1–P5 |

**P1 is the critical path.** P4 is deliberately last-but-one because §9's
all-or-none rule means it must be done once, completely, after the probe set is
final — doing it early means doing it again.

Those that do not block but change scope: concealment completeness, junk
contents, evaluation targets, deliverable form, and the fate of module-load
blocking.

---

## 16. Threats to validity

- A self-written fixture may overstate detection.
- No atomic ground truth is available on EC2.
- Prevalence on a real host is unknown; every operating point is conditional.
- Instrumentation heavy enough to change the collector's behaviour invalidates
  its own measurements.
- One kernel family, x86_64 only.
- Concealment makes a failed sensor silent — mitigated by the status channel,
  which is itself unresolved.
- The canary is prior art, is strippable, and an authorized examiner trips it
  identically.
- The code-owner attribution mechanism is unverified against prior art.

---

## 17. Evidence base

Thirteen findings in [`LITERATURE-REVIEW.md`](../../LITERATURE-REVIEW.md), with
sources. The ones this design leans on most:

| Finding | What it settles |
|---|---|
| 7 | Attribution is four questions, not two clues; LSM cannot poison but can attribute |
| 8 | Threshold tuning cannot work; the base-rate result |
| 9 | The export choke point is the inner function; the hook is prior art; rewrite at entry |
| 10 | eBPF bypasses §7 entirely; the 2 MiB stride signal; hookability is an ARM64 problem |
| 11 | Concealment is all-or-none; partial is worse than none |
| 12 | Local evidence is erasable; RFC 3227 puts RAM at step 2 of 7 |
| 13 | The evaluation protocol; balanced-set precision is meaningless; kprobe costs ~137 ns |
