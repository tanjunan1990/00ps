# Design notes — running record

Started 2026-09-25. This is where the design conversation is written down, so
nothing decided in chat gets lost. The finished spec will be assembled from it.

Related: [LITERATURE-REVIEW.md](LITERATURE-REVIEW.md) for prior art,
[REQUIREMENTS.md](REQUIREMENTS.md) for the rules, [PLANNING.md](PLANNING.md) for
the simple plan.

**The eight sections below were assembled into the design spec on 2026-09-25:**
[`superpowers/specs/2026-09-25-tripwire-lkm-design.md`](superpowers/specs/2026-09-25-tripwire-lkm-design.md).
That spec is the implementation contract. This file is the record of how each
section was arrived at, including the versions that were rejected.

## Section status

| § | Topic | Status |
|---|---|---|
| 1 | Architecture and hooking substrate | Approved 2026-09-25; **reopened and amended 2026-09-25** — LSM restored for attribution only |
| 2 | Attribution | **Approved 2026-09-25**, as revised — four questions plus causality |
| 3 | Deciding what counts as acquisition | **Approved 2026-09-25** — three signals, none alerting alone |
| 4 | The export boundary | **Approved 2026-09-25** — inner-function choke points, rewrite at entry, classifier-gated |
| 5 | eBPF acquisition | **Approved 2026-09-25** — three probes, stride pattern as detector, poison at the read helper |
| 6 | Concealment | **Approved 2026-09-25** — all-or-none rule; close the whole set |
| 7 | Evidence and reporting | **Approved 2026-09-25** — memory sink, off-host export on confirmation |
| 8 | Measurement and evaluation | **Approved 2026-09-25** — protocol now, numbers at evaluation time |

**All eight sections approved 2026-09-25. The spec is assembled from them.**

## Section 1 — Architecture and hooking substrate

**Approved 2026-09-25. Reopened and amended 2026-09-25** after the Section 2
literature review. The amendment narrows the LSM rejection; the five rules stand
unchanged.

Five rules:

1. Tracepoints first; kprobes only where there is no alternative.
2. Every probe attaches independently and reports individually.
3. The hook layer observes; it never decides — all policy sits in one place.
4. Success is read at return, never at entry. (`mmap` is the documented
   exception and stays labelled optimistic.)
5. The export boundary is the choke point, for both detection and faking.

Layering: hooks → attribution → classifier → evidence sink, with the poison
engine hanging off the classifier.

### Amendment 2026-09-25: LSM is back, for one job only

The original Section 1 rejected LSM hooks outright, on the grounds that they
cannot see payload bytes and therefore cannot poison. That reasoning is correct
and is unchanged: LSM hooks do not carry the originating syscall, syscall
arguments are TOCTOU-vulnerable, and an interpreter hides the payload entirely
(Finding 7 documents all three).

But it is the wrong conclusion for the other job. Hi-Fi (ACSAC 2012) shows that
**attribution cannot be done at the syscall layer at all**, because
kernel-initiated actions never appear there — a module copying RAM and exporting
it does not make a syscall. LSM mediates access to kernel objects, so it sees
those actions where a syscall hook structurally cannot.

Both are used, for different jobs:

| Mechanism | Job | Why it, and not the other |
|---|---|---|
| Tracepoints and kprobes | Payload access, export-boundary interception | Only these see the bytes, which poisoning requires |
| LSM hooks | Attribution coverage, including kernel-initiated actions | Only these see kernel-initiated actions, which syscall hooks miss |

This adds a second observation mechanism alongside rules 1–5 rather than
changing them. Rule 2's "every probe attaches independently and reports
individually" now covers LSM hooks as well.

### Baseline correspondence — checked against `tripwire_lkm.c` v0.4

Recorded 2026-09-25 after being asked whether the design sections were built from
the documentation alone or from the prototype source. They were built from the
source: the prototype is [`tripwire_lkm.c`](../tripwire_lkm.c), read in full and
written up in [IMPLEMENTATION-BASELINE.md](IMPLEMENTATION-BASELINE.md). This
table makes the relationship explicit, because the five rules above read as
generic principles and do not say which of them the prototype already satisfies.

| Rule | Prototype | Status |
|---|---|---|
| 1. Tracepoints first | Registers **no tracepoints** — 7 kprobes and kretprobes. But one of them is a *reasoned* kprobe: the comment at `tripwire_lkm.c:679` says the `module_load` tracepoint "is not exported on all kernels", so it kprobes `do_init_module` instead | **Partly matches.** That one probe is exactly rule 1's escape clause. The other six (open, read, `pread64`, close, `load_module`) do have syscall tracepoints available and use kprobes instead — a real departure, and with a reason: poisoning needs the return value, which the kretprobe interface hands over directly. Concealment (`/sys/kernel/debug/kprobes/list`) is a *further* reason, not the only one |
| 2. Probes attach independently | Each probe registered separately, each with its own error path; a failure warns and continues | **Matches**, in spirit. But "reports individually" is only `dmesg` warnings — there is no per-probe status record, which the concealment work will need |
| 3. Hooks observe, policy sits in one place | `tw_classify()` is called from inside the probe and returns the deny decision; `tw_pre_open` then diverts execution | **Departure.** Observation, policy and response are fused in the probe |
| 4. Success read at return | Read and `pread64` read `regs_return_value` at return. The open hook decides at **entry**, because it must stop the open before it happens | **Matches**, with a second documented exception: the open hook |
| 5. Export boundary is the choke point | Nothing touches `kernel_write` or `kernel_sendmsg`. Poisoning happens at the read return instead | **Departure, and it is the project's substance** |

Two things this table makes clear:

- **The poison engine is not new work.** `keep_bytes`, `junk_random` and
  `junkify()` already implement a working deceptive response for the simple read
  path. What changes is *where it fires* — the export boundary, not the read
  return.
- **Rule 5 and rule 3 pull in opposite directions from the prototype.** Rule 5
  adds a mechanism the prototype lacks; rule 3 removes a coupling the prototype
  has. Both must be done together, or policy ends up split between the export
  hook and the existing classifier.

**Assumption to verify on the target kernel, not to trust:** that a tracepoint
registered via `tracepoint_probe_register` leaves no entry in tracefs, while a
kprobe appears in `/sys/kernel/debug/kprobes/list`. The concealment strategy
rests on this, so it is a spine test. The amendment adds a second concealment
question: whether an LSM hook leaves any entry at all, and where.

## Section 2 — Attribution

**Revised 2026-09-25 after the literature review. Awaiting approval.** The first
two versions of this section were proposed without the prior-art search the
project's own process requires. When that was pointed out, the search was done —
Finding 7 in [LITERATURE-REVIEW.md](LITERATURE-REVIEW.md) — and it changed the
section.

The original material is kept below, followed by what the review changed. The
short version: it is **four questions, not two clues**, one of those questions
the kernel already answers, and a fifth question from the provenance literature
that is a different kind of thing altogether.

**Baseline correspondence.** The prototype uses only the first clue: every
record is built from `task_tgid_nr(current)` and `current->comm`. The second
clue — code owner via `__module_address(regs->ip)` — **is never called in
`tripwire_lkm.c` at all.** So the code-owner idea is new work over the prototype,
and Finding 7's correction to the task clue applies directly to code the
prototype already has.

**Original framing.** The two clues are the core idea; seven complications sit
on top of them. This is recorded here because the simple version alone would be
misleading.

The two clues:

- **Execution context** — which task acted (`current`): tgid, tid, comm, session
  root. Fails when a kernel worker does the work, because every module's workers
  share meaningless names like `kworker/u8:2`.
- **Code owner** — whose code was executing (`__module_address(regs->ip)`).
  Succeeds exactly where the first clue fails, because the instructions belong to
  a specific module even when the worker is anonymous.

Rule: code owner is a non-self module → kernel-mode, blame the module. Otherwise
→ blame the execution context.

**Attribution is not detection.** Many legitimate modules write files — every
filesystem, every driver that logs. Naming therefore happens only *after*
behaviour has already flagged something. `REQUIREMENTS.md` requires this: module
name and module load must not be a basis for a confident classification.

The seven complications:

1. **One collector is often several programs.** Group them by session so helper
   programs pool evidence. The grouping can fail; when it does, say so.
2. **Processes exit too fast to inspect afterwards.** Details must be captured at
   event time, not looked up later.
3. **Module initialisation.** While a module is still starting up its name may
   not resolve yet — and this is a case `REQUIREMENTS.md` specifically demands.
4. **Threads vs processes.** Attribute to the process, not the thread that
   happened to run.
5. **Self-exclusion and a recursion trap.** If the evidence sink writes through
   `kernel_write`, it triggers the very hook that watches for kernel-mode
   export. Needs a per-CPU recursion guard, not a task check, because the sink
   can run in any context.
6. **Process IDs are recycled.** Record the process start time alongside the ID,
   so a reused ID is distinguishable rather than silently conflated.
7. **Genuinely unknown cases.** Record them as unknown. Do not guess.

### What the review changed

**1. The task clue is weaker than stated.** `current` is not the actor under
workqueues, under io_uring, or when a kthread has borrowed a user `mm`. The
kernel's own fixes name the traps: check `PF_KTHREAD` and `PF_USER_WORKER`, and
read `req->task` rather than `current` for io_uring. The baseline checks none of
these and would name a worker thread.

**2. A third question: which login session?** The kernel maintains `auid`
(loginuid) and `ses`, assigned at login and surviving `su` and `sudo`. The
"session root" idea above is a homemade, event-time approximation of `auid` that
breaks on fork/setsid races. Read the kernel's value instead. Caveat: `auid` is
4294967295 when unset and is often unavailable, so unknown is recorded as
unknown, never guessed.

**3. A fourth question: which namespace?** `task_tgid_nr()` returns a *global*
PID, while an examiner inside a namespace sees a different number — so reporting
the global PID reports the wrong identifier to them. Mount namespaces also alias
paths: `/etc/passwd` in a container is not the host's. Per CLARION, PID, mount,
network and IPC namespaces affect attribution; cgroup, user, time and UTS do not.

**4. A fifth, different question: what led here?** Not "who ran this" but "what
chain produced it" — BackTracker's backward causality from a detection point.
Complementary to the other four, not a replacement for them.

**5. Module attribution by behaviour appears unpublished.** Prior art attributes
to modules by inventory: module lists, `/sys/module/`, and syscall or
file-operation table diffs against a clean image. It does not appear to attribute
a *runtime action* to a module. The code-owner clue is that, and it needs fuller
verification before any novelty claim.

### Consequence for Section 1 — it needs reopening

Section 1 rejected LSM outright. The review shows that rejection was correct for
the **poison engine** (LSM cannot see payload bytes — Finding 7 documents the
limits) and **wrong for attribution**: Hi-Fi's whole point is that syscall
interception cannot see kernel-initiated actions, which is exactly this project's
problem, and LSM is the published answer to it.

The rejection should be narrowed to "LSM cannot poison", and Section 1 reopened
to say so. **Not changed unilaterally, because Section 1 was approved.**

## Section 3 — Deciding what counts as acquisition

**Approved 2026-09-25**, after the literature review (Finding 8). Three signals
— content, boundary, context — with none of them alerting on its own.

This is the hardest section and the one the project turns on. The baseline's
answer is inherited: fire when one actor touches 2 of 3 namespaces inside 10
seconds.

### Why the inherited rule cannot be tuned into an answer

It is a fixed threshold on one axis — how much behaviour happened. Finding 8 says
that axis cannot be tuned:

- **Base-rate arithmetic.** At low prevalence, even a small false-positive rate
  produces mostly false alerts, and lowering the false-positive rate strictly
  lowers the true-positive rate. They are one curve, not two dials.
- **Same-dimension tuning fails.** A volume threshold low enough to catch a small
  transfer also catches ordinary traffic. The literature's phrasing: the needed
  threshold "is not a smaller number in the same dimension; it requires a
  different dimension entirely."

So the inherited rule survives as **context**, never as the trigger.

### Three kinds of signal, ranked by what they actually prove

**1. Content evidence — the canary.** A synthetic marker is placed in kernel
memory at load time. If bytes leaving through an export primitive carry the
marker, those bytes are host memory. Near-conclusive, and *content* rather than
volume — the different dimension above.

Limits the design must respect, stated plainly:

- It proves memory was exported. It does not prove anyone meant harm. An
  authorized examiner dumping the same host trips it too. This is consistent with
  the requirement that behaviour alone does not establish intent.
- An adversary who knows the marker can strip it, or plant it to frame someone.
- **The mechanism is prior art** — honeytokens in memory, including a patent
  aimed at memory-reading malware. Only the target differs: acquisition, not
  scraping. Must be positioned as such.

**2. Boundary evidence — the export primitive.** Was a memory-image export
function entered at all, by non-self kernel code, with a buffer that is memory?
Categorical: presence, not amount. **Open:** how the buffer is confirmed to be
memory rather than a legitimate large write.

**3. Context evidence — volume, rate and shape.** The inherited coverage,
breadth, rate and projection measures, plus shape. Kept, but demoted: they group
and rank candidates. They do not raise the alert alone.

### Rules

- **Signals accumulate; none alerts on its own.** A record carries its evidence
  and the rule that fired, never a bare verdict.
- **Attempt, success and inferred acquisition are recorded separately.** A
  completed export call is not bytes written.
- **Unknown is recorded as unknown** — unattributable work, an absent loginuid,
  an unreadable buffer.
- **Baselines are entity-relative, not global**, with a stale-baseline guard.
  A global threshold sized for a busy server never sees the workstation.
- **Accuracy is an operating point**, with a stated prevalence assumption, fixed
  before measurement — not a single number claimed after.

### What this does not yet answer

- How a buffer is confirmed to hold memory rather than ordinary data (signal 2).
- Where the canary lives so it survives a physical dump intact, and whether it
  can be made non-forgeable.
- What prevalence `p` to assume on the target host, which the operating point
  depends on.

## Section 4 — The export boundary

**Approved 2026-09-25**, after the literature review (Finding 9).

This is the project's substance: the requirement the baseline does not meet at
all, and the one place a deceptive response is mechanically possible.

### The choke point is the inner function

`kernel_write()` calls `__kernel_write()`; `kernel_sendmsg()` calls
`kernel_sendmsg_locked()`. Hooking the wrapper leaves the inner function open to
anyone who calls it directly, so **the design hooks the inner function of each
pair.** Two hooks cover four names, and neither can be stepped around:

| Hook | Covers | Reaches |
|---|---|---|
| `__kernel_write` | `kernel_write`, `__kernel_write` | LiME's `write_vaddr_disk()` (`src/disk.c`), and anything else kernel-side writing to a file |
| `kernel_sendmsg_locked` | `kernel_sendmsg`, `kernel_sendmsg_locked` | LiME's `write_vaddr_tcp()` (`src/tcp.c`), and anything else kernel-side sending on a socket |

**To verify on the target kernel:** both inner symbols exported and separately
hookable. Inlining or LTO would collapse a pair back into one and remove the
bypass-closing property, which would need recording rather than assuming away.

### The rewrite happens at entry, because entry is the only place it works

Finding 9 puts a number on the alternative: a kprobe that reacts rather than
rewrites has about a **5 ms window in which ~50 MB can leave**. That is fine for
an alert and useless for deception.

So the response is: **at entry, before the function body runs, the source buffer
is rewritten in place.** The kernel then copies junk by construction. There is no
race to lose, because the collector is never ahead of anything — it asked for
bytes and got the bytes that were in the buffer when the call was made.

`O_DIRECT` needs no special case: LiME's `dio=<0|1>` path still presents the same
buffer to the same function, and the rewrite has already happened before the call
resolves to either path.

### The hook does not decide — it asks

`__kernel_write` is a hot path. Every kernel log line, every filesystem metadata
update and every legitimate driver write passes through it. Rewriting blindly
would corrupt the system, and this is precisely the asymmetric cost recorded in
`REQUIREMENTS.md`: a false positive here damages real data on its way to disk.

So the entry hook follows rule 3. It classifies nothing itself; it asks the
classifier Section 3 defines, and acts only on a confirmed answer:

1. **Recursion guard first.** The evidence sink may itself write through
   `__kernel_write`, which would re-enter this hook. Per-CPU, not per-task,
   because the sink can run in any context (Section 2, complication 5).
2. **Self-check.** Is this the sensor's own write? Pass through untouched.
3. **Attribution.** Who is calling (Section 2) — recorded regardless of outcome.
4. **Classification.** A confirmed acquisition, on Section 3's signals?
5. **Confirmed:** rewrite the buffer, and record requested bytes and poisoned
   bytes as **separate** figures. **Not confirmed:** record and pass through,
   byte-for-byte untouched.

Detect-only mode short-circuits step 5 to the pass-through branch, and is a
first-class mode rather than a debugging aid.

### Two hooks, not an enumeration

The coverage table in `REQUIREMENTS.md` listed `kernel_write` and
`__kernel_write` as two routes, and `kernel_sendmsg` and `kernel_sendmsg_locked`
as two more. Finding 9 corrects that: they are two routes, each with one choke
point. The table should be rewritten to match.

### What this does not yet settle

- **The network iterator.** `kernel_sendmsg_locked()` receives an `msghdr` whose
  data sits in `msg->msg_iter`, an iterator rather than a flat buffer, possibly
  spanning multiple kernel or user segments. Rewriting it in place is not
  obviously safe. The candidate approach — copy to a private buffer, rewrite,
  substitute the iterator — changes semantics and needs its own reasoning. **This
  is the largest open question in the section.**
- **Confirming the buffer holds memory.** Signal 2 of Section 3, restated here
  because this is where it gates an action rather than a score.
- **Hot-path cost.** Whatever check runs before step 5 runs on every
  `__kernel_write` in the system. Unmeasured.
- **Concealment cost.** These two hooks take the probe count to 9. Finding 9
  records a published analytic that flags more than 10 kprobe events in 5
  minutes as kernel tampering.

## Section 5 — eBPF acquisition

**Approved 2026-09-25**, after the literature review (Finding 10).

Required scope, not an edge case: `REQUIREMENTS.md` assigns eBPF acquisition its
own stage and states that it falls inside the required capability, because an
eBPF program reading kernel memory *is* kernel code performing acquisition.

### Why it cannot be folded into Section 4

LEMON never calls `__kernel_write` or `kernel_sendmsg_locked`. It reads through
`bpf_probe_read_kernel()` into an **eBPF map**, and then **its user-space
process** writes the image out. Section 4's two hooks are silent throughout.

Different surface, different probes, different failure modes — so a separate
section, as the requirements already anticipated.

### The route has two halves and each needs its own coverage

**Kernel half — three probes:**

| What | Where | Role |
|---|---|---|
| Program load | `__sys_bpf` / `BPF_PROG_LOAD` | **Supplementary only**, exactly as module load is. eBPF loading is not evidence of acquisition and is never a basis for classification |
| The read | kprobe/kretprobe on `bpf_probe_read_kernel` and friends | Where the acquisition act happens |
| The output | `bpf_map_update_elem`, `bpf_ringbuf_reserve` + `bpf_ringbuf_submit` | The BPF-side export boundary — where the poison goes |

**User half:** the actual file or socket write, which is an ordinary syscall and
falls to the user-space routes. **This makes Known gap 10 load-bearing.** The
baseline poisons `read` and `pread64` only; LEMON's user space does not use
those, so today the file it writes would come out clean even with everything else
in place. Section 5 depends on the user-space route work, and that dependency is
recorded rather than discovered later.

### The shape signal is the detector, not the volume

LEMON walks System RAM in **uniform 2 MiB strides**, because it reads one huge
page at a time. Nothing legitimate does that.

This is the answer to the question Section 3 left open about signal 3. Volume
failed because a smaller number in the same dimension still fires on ordinary
traffic. **Stride is a different dimension** — a pattern rather than an amount —
so it does not inherit the base-rate problem. It is the strongest single signal
found for any stage so far.

It still obeys Section 3's rules: it carries a record, and does not alert alone.

### Attribution has to be rebuilt for this section

Section 2's code-owner clue is `__module_address()`. With no module, it attributes
nothing — the requirements already flag this as one of three assumptions LEMON
invalidates.

Replacements, in order of reliability:

1. **`current`** — and here it is genuinely useful, unlike the module case. LEMON
   triggers its BPF program through a uprobe on its *own* user-space function, so
   the reading code runs in the context of LEMON's own process. The task clue
   that Finding 7 weakened for modules works for this route.
2. **The BPF program id** — which program is executing, reported where it can be
   recovered.
3. **Unknown**, recorded as unknown, where neither resolves.

### Where the poison goes

A **kretprobe on the read helper**, rewriting the destination buffer — the same
mechanism as Section 4, applied to the BPF-side buffer rather than a write buffer.

The useful property: the collector's own pipeline carries the falsehood outward.
Helper → map → user space → disk. Nothing downstream needs to be intercepted.

### Limits this section must state, not bury

- **The base-rate problem is worse here than for modules.** eBPF is legitimately
  everywhere on a modern system, so "eBPF is running" is nearly information-free.
- **An existing defence already closes this route.** LEMON requires kernel
  lockdown *not* to be in confidentiality mode, since that mode denies
  `bpf_probe_read_kernel`. A hardened host is immune before we do anything, and
  that must be credited rather than counted as our detection working.
- **eBPF will not be blocked.** It would break far more than it would stop.

### Before Stage D is committed

- Whether `bpf_probe_read_kernel` resolves as a hookable symbol on the target
  kernel. (x86_64 should be fine — helper inlining is an ARM64/RISC-V/LoongArch
  feature — but a fully inlined function is absent from `System.map`, so this is
  tested, not assumed.)
- The hot-path cost of hooking a helper called system-wide.
- Whether the responsible BPF program id can be recovered from the helper hook.
- Whether rewriting the helper's destination buffer disturbs the verifier or the
  program. (Expected not to — that buffer is runtime data, not verifier state.)
- Whether LEMON's map is an array map reachable by `mmap`, which would be a
  second uncovered retrieval route.

## Section 6 — Concealment

**Approved 2026-09-25**, after the literature review (Finding 11). Posture: close
the whole set.

Requested posture is **fully concealed** (`REQUIREMENTS.md`). The review found
that the interesting question is not *how much* to conceal but *whether the set
is complete*, and that this is a decision with an evidence-backed answer rather
than a preference.

### The rule: all or none

Cross-view detection works by comparing independent lists that never talk to each
other. A module appears in all of them or it has removed itself from one.

| Posture | Cross-view verdict |
|---|---|
| Hide from **none** | **Consistent — not flagged** |
| Hide from **all** | **Consistent — not flagged** |
| Hide from **some** | **Inconsistent — flagged** |

**This settles Open item 2, and it rejects one of its options.** The item asked
whether to "close all of them or close the practical ones and document the
rest." The evidence says closing the practical ones is the *worst* available
answer — measured against 20 wild rootkits, partial hiding is precisely what
caught all 20.

So the design rule is: **decide the set first, then close the whole set or none
of it.** Half-closing is not a smaller commitment; it is the failure mode.

### The set

The six cross-view sources must move together. The rest are individual surfaces
that name the sensor, and are closed or documented on their own merits.

| Surface | What it reveals | Decision |
|---|---|---|
| Module list (`/proc/modules`, `lsmod`) | The module exists | Close — set member |
| Module kset (`/sys/module/`) | The module exists | Close — set member |
| Bug list | The module exists | Close — set member |
| `vmap_area` list and tree | The module's memory | Close — set member |
| Module layout tree | The module exists | Close — set member |
| `ftrace_mod_maps` | Our trace hooks, attributed to us | Close — set member |
| Kernel taint flag | An out-of-tree module loaded | Close |
| `dmesg`, `/dev/kmsg` | Names the module and the taint | Close |
| `/proc/kallsyms` | Our symbols | Close |
| `/sys/kernel/debug/kprobes/list` | Every probe we registered | **Unresearched** — see below |
| `/proc/vmallocinfo` | Our name in brackets | Close |
| `/sys/kernel/tracing/enabled_functions` | Our ftrace hooks | Close |

The taint flag is counted as a surface rather than as noise, because **taint plus
an empty module list is itself a pair that implies a hidden module.** Clearing it
is not cosmetic.

### The conflict with honest reporting, and its resolution

`REQUIREMENTS.md` requires that missing probes and unavailable monitoring be
reported rather than silently absent. A concealed sensor that failed to attach a
probe is indistinguishable from a clean host — which is a worse failure than
being detected.

The resolution is the **authenticated status channel** already proposed in the
requirements: the sensor reports its own attachment status and its gaps, but only
to a caller presenting a secret established at load time. Not silently absent;
absent unless asked correctly. **Section 6 ratifies it as the mechanism that
makes concealment compatible with the reporting requirement**, rather than
leaving the two in conflict.

### Visibility costs more than secrecy

A module that can be seen can be **unloaded** — one `rmmod`, and the sensor is
gone. Concealment is therefore self-preservation as much as stealth: it is what
stops the thing being watched from switching the sensor off. This is the
strongest argument for the fully-concealed posture, and it holds even against an
examiner who has nothing to hide.

### Limits this section must state

- **Nothing here is novel.** Singularity does most of it, including clearing the
  taint mask, and it is malware. This is a technique to implement and cite, not a
  contribution to claim.
- **Every closed surface is kernel state we modify**, and each one is a place the
  kernel can be destabilised. A partially-hidden sensor is a reliability risk as
  well as a detection one.
- **`/sys/kernel/debug/kprobes/list` concealment was not found documented
  anywhere.** Finding 4 identified it as a known problem; the review found no
  solution. It stays flagged as unresearched, not solved.
- **The bar is high and the cost is real.** Singularity is the reference
  implementation, and matching it is substantial work.

### The fallback, decided in advance

If a vector in the set cannot be closed, the evidence says **fall back to closing
none of them** — not to closing most. Recording that now means the decision is
made by the evidence rather than under pressure during implementation.

### Open sub-questions

- Is `/sys/kernel/debug/kprobes/list` concealable at all?
- Does clearing the taint mask have side effects on tools that read it?
- Do plain kprobes register in `ftrace_mod_maps`, or only ftrace-based hooks? If
  the latter, that one member of the set may be free.
- Who conceals the concealer? The module doing all this is the module being
  hidden, and it must hide itself while it does so.

## Section 7 — Evidence and reporting

**Approved 2026-09-25**, after the literature review (Finding 12).

### The governing constraint

Both acquisition tools in scope require root. The sensor's evidence is therefore
written by a host the collector already fully controls, and there is a window
between a record being created and being safe in which it can be erased.

**This section does not solve that.** Finding 12's ceiling — enforcement below
the OS, with a key the host never sees — is not available to a kernel module,
because a kernel module *is* the host. What this section does is **bound the
window and refuse to overclaim**.

### The record

One record per event, carrying its evidence rather than a verdict. Fields:

| Field | Source |
|---|---|
| Route | The coverage table in `REQUIREMENTS.md` |
| Event type — attempted, succeeded, or inferred acquisition, kept separate | §3 |
| Which signals fired, and **which rule fired on them** | §3 |
| Attribution: code owner, task, `auid`/`ses`, namespace — each present **or explicitly unknown** | §2 |
| Bytes **requested** and bytes **poisoned**, never conflated | §3, `REQUIREMENTS.md` |
| Probes that failed to attach, and paths not covered | `REQUIREMENTS.md` |
| Timestamps, with **which clock** (monotonic and wall, labelled) | Finding 12, RFC 3227 |

The last row is new here and comes from the standard: a record that cannot say
whether its time is the system clock or UTC is weaker than one that can.

### The sink is memory, not disk

Any file on disk is discoverable, which would undo Section 6. It would also be
written through `__kernel_write`, re-entering Section 4's own hook.

So the primary sink is an **in-memory ring buffer**: invisible, free, and leaving
no artifact. Its cost is honest — **it is lost on unload or reboot.**

That cost is accepted because the requirement covers acquisition *during*
monitoring, not retrospective recovery. Evidence only has to outlive the
monitoring session.

**The recursion guard from Section 4 belongs to this sink.** Per-CPU, not
per-task, because the sink can run in any context (§2, complication 5).

### Bounding the window

A ring buffer that dies with the module is not enough on its own, since unloading
the sensor is exactly what a root adversary would do.

So: **on a confirmed classification, the record is exported off-host
immediately.** Confirmed only, never on every record — a continuous export is
itself a visible signal, and would leak the sensor's existence more than it
protects it. A bounded burst on the one event that matters is a far smaller
surface.

Out-of-band reporting is established technique rather than invention — VoidLink
and Singularity both use ICMP-triggered channels (Finding 12). The design picks a
channel rather than designing one.

### The status channel, and the secret with nowhere to live

Concealment and the reporting requirement conflict: a concealed sensor that
failed to attach a probe looks identical to a clean host. The **authenticated
status channel** from `REQUIREMENTS.md` is the resolution — the sensor reports its
own gaps, but only to a caller who presents the right secret.

**The open problem:** module parameters are exposed under
`/sys/module/<name>/parameters/`, one of the surfaces Section 6 closes, and kernel
command-line parameters appear in `/proc/cmdline`. **Delivering the secret through
either leaks the existence the channel exists to protect.**

Candidate approaches, none yet chosen:

- Compiled in at build time, so it is never passed at load and never stored.
- Read at load from a file that is then unlinked.
- Not a query channel at all — evidence encrypted to an operator key, so the
  sensor only ever emits and never answers.

This is recorded as unresolved rather than deferred.

### What this section refuses to claim

- **Local evidence is not tamper-proof.** A root adversary can erase it. The
  report states this beside the trust assumption, not as a footnote.
- **The sensor does not survive a root adversary** who chooses to unload it.
  Concealment (§6) makes that harder, not impossible.
- **An export that fails is recorded as failed**, not silently dropped — the same
  reporting rule the requirements apply to probes.

### Open sub-questions

- Which channel the off-host export uses.
- How the status-channel secret is delivered without leaking (above).
- Whether the ring buffer size is fixed or sampled when full, and which records
  are dropped when it is — a dropped record is a visibility limitation and must
  be reported as one.

## Section 8 — Measurement and evaluation

**Proposed 2026-09-25, after the literature review (Finding 13). Awaiting
approval.**

This closes the design. It fixes **how** the tool is judged; it does not fix the
numbers, because those cannot honestly be set without a host to measure on.

### The protocol is borrowed, not invented

| Practice | Adopt | Why |
|---|---|---|
| Snapshot a powered-off VM as the common starting state | Yes | Removes boot-to-boot variation |
| 10 repetitions per arm | Yes | Single runs are not evidence |
| Boot, then wait 10 minutes for idle | Yes | Avoids measuring boot churn |
| Identical AMI, kernel and security groups across arms | Yes | The comparison has to be fair |
| Metrics: acquisition time, dump size, success rate, detection latency | Yes | Plus the classification metrics below |
| Interpretation via timeliness, completeness, operational cost | Yes | Keeps the numbers tied to a purpose |

### Ground truth, and the threat built into it

Ground truth is the **fixture module's own record** of what it acquired —
independent of any alert the sensor raised, as the requirements demand.

**But the fixture is ours, and so is the detector.** Testing a detector against a
collector written by the same hand risks overstating detection, because the two
may have been shaped to fit each other without anyone intending it.

That is recorded as a **threat to validity**, not a footnote. Two mitigations:

- **LiME runs as external confirmation**, as the requirements already specify.
- The limitation is **stated in the results**, not left for a reader to notice.

**The standard we fall short of:** the LEMON paper establishes ground truth by
pausing a VM and taking a QEMU/KVM `dump_guest_memory` snapshot. **EC2 has no
equivalent**, so a byte-level diff against an atomic image is not available to
us. Named as a shortfall rather than quietly skipped.

### The prevalence rule

**Precision measured on a balanced test set is not reported at all.** A set that
is half acquisition and half benign measures a world that does not exist, and the
arithmetic is unforgiving — 99% detection at 1% false positives is under 10%
precision when the target is rarer than one in a hundred.

- Every operating point is reported **with its stated prevalence assumption**.
- Precision, recall and the PR curve are reported. **Accuracy alone is not.**
- Detection latency is reported **separately** from classification accuracy.

### Metrics

Confusion matrix counts, precision, recall, detection latency, event loss, and
overhead — plus the four from the ACM study. Event loss matters more than usual
here: a concealed sensor that drops records has no visible symptom, so the count
is the only evidence that visibility was lost.

### Overhead, measured properly

Permutation testing (10,000 resamples, p=0.01), three gates — significance, a
minimum absolute effect, and a ~5% noise floor — single-tenant pinned execution,
and at least two data points per series. Every number carries the machine and
configuration it came from; the literature's own figures are order-of-magnitude
and hardware-dependent, and ours are no better.

**The design's likeliest failure is here.** Finding 13 prices a kprobe hit at
roughly 137 ns against ~15 ns for a BTF tracepoint, and this design is
kretprobe-heavy on paths Section 5 specifically identified as hot. If overhead on
a busy host makes the sensor unusable, that is a measurement result, not a
surprise.

### The matrix

| Axis | Values |
|---|---|
| Kernel | The specific EC2 Ubuntu kernels tested, listed. Not "Linux" |
| Collector | Fixture module (init-time, delayed, file, network, fast, partial), LiME, LEMON |
| Configuration | Poison on, poison off (detect-only), varying `keep_bytes` |
| Negative | Ordinary module load and unload, driver activity, bulk disk and network writes, failed module loads |

### The numbers are not set here, deliberately

The requirements say acceptance targets must be fixed **before** evaluation. No
Linux host is available yet, so inventing numbers now would mean inventing numbers
we cannot stand behind.

What is fixed now is the part that can be: **the protocol, the metrics, and the
rule that targets are recorded before the first measurement and never revised
afterwards.** The numbers themselves are set at the start of evaluation, in
writing, before any result exists.

### Threats to validity, stated

- A self-written fixture may overstate detection.
- No atomic ground truth is available on EC2.
- Prevalence on a real host is unknown, so every operating point is conditional.
- Instrumentation heavy enough to change the collector's behaviour invalidates
  its own measurements.
- One kernel family, x86_64 only; no arm64.
- Concealment makes a failed sensor silent — mitigated by the status channel,
  which is itself unresolved (Section 7).

## Decisions from the literature review (2026-09-25)

Details and sources in [LITERATURE-REVIEW.md](LITERATURE-REVIEW.md).

### eBPF: two different roles, and they were conflated

The name "eBPF" appears in two unrelated places in this project, and treating
them as one question would misdirect the whole design.

- **eBPF as our implementation.** The previous userspace POC was built on bcc and
  eBPF, which is part of why it is obsolete. **Decision: our sensor does not use
  eBPF.** It is a kernel module using kprobes and tracepoints. Nothing about the
  sensor needs eBPF to build.
- **eBPF as the attack.** LEMON (DFRWS EU 2026) dumps memory using eBPF with no
  kernel module at all, no signing, bypassing Secure Boot and Kernel Lockdown.
  This is a thing done *to* the machine, not a tool we build with. **Decision: it
  is in scope as a detection target.**

Not building with eBPF is not the same as ignoring eBPF as a threat. They are
separate questions that happen to share a name.

### Plan change: eBPF acquisition becomes its own stage

Revised stages: A frame, B userspace routes, C kernel-module routes,
**D eBPF acquisition**, E remaining odd routes, F measurement.

It gets its own stage rather than being folded into C because catching it needs a
different kind of watching. Module acquisition is caught at the export functions
(`kernel_write`, `kernel_sendmsg`). eBPF acquisition is caught inside the eBPF
subsystem — the kernel's own memory-reading and output helpers. Different
surface, different probes, different failure modes.

Note also that LEMON invalidates three assumptions carried from the old POC:
module-load blocking does not touch it, `/proc/modules` concealment does not hide
us from it, and code-owner attribution (`__module_address`) attributes nothing,
because there is no module. Whose code the reads belong to is a different
question in this stage.

**Risk to verify:** with the BPF JIT, some helpers may be inlined rather than
called, leaving nothing at a kprobe to hook. If so, this stage changes shape.
Marked for testing before commitment.

### Concealment scope is still open

Cross-view analysis compares the module list against the module kset, the bug
list, the module layout tree, virtual-memory structures and ftrace mappings.
Hiding from `/proc/modules` and `/sys/module/` alone is the fingerprint that
catches every wild DKOM rootkit tested. Concealing properly means handling
several more structures, raising both the work and the risk of kernel
instability. Undecided: whether we close all of them, or close the practical
ones and document the rest.

## Open questions

Recorded in one place: the **Open items** section of
[REQUIREMENTS.md](REQUIREMENTS.md). Section 3 — what makes behaviour count as
acquisition — is the next one to work on, and it is the hard one.

## Where the design starts from

The code baseline is [`tripwire_lkm.c`](../tripwire_lkm.c) v0.4, written up in
[IMPLEMENTATION-BASELINE.md](IMPLEMENTATION-BASELINE.md). That document lists
twelve gaps read off the source. Four of them map onto design sections directly,
and are the reason Sections 1, 2 and 3 exist at all:

| Baseline gap | Design section that addresses it |
|---|---|
| kprobe-only, no tracepoints | §1 Architecture and hooking substrate |
| No code-owner attribution | §2 Attribution |
| Inherited, unvalidated 2-of-3 heuristic | §3 Classification |
| No export-boundary probe | §4 onward — the project's substance |

One correction to carry forward: the baseline already has a working deceptive
response for the simple read path, so the poison engine is not new work. What is
new is *where* it fires — the export boundary, not the read return.
