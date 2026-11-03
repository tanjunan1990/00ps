# Design notes — decision record

Started 2026-09-25. The eight sections were assembled on 2026-09-25 into the design spec
[`superpowers/specs/2026-09-25-tripwire-lkm-design.md`](superpowers/specs/2026-09-25-tripwire-lkm-design.md),
which was the implementation contract until the
[2026-11-03 final design](superpowers/specs/2026-11-03-final-design.md) superseded
it where the two differ, and which restates every section in full. This file is the
rationale store behind it: why each decision went the way it did, the alternatives
rejected and why, what `tripwire_lkm.c` v0.4 does against each rule, and what remains
open. Related: [LITERATURE-REVIEW.md](LITERATURE-REVIEW.md),
[REQUIREMENTS.md](REQUIREMENTS.md), [PLANNING.md](PLANNING.md).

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

## Section 1 — Architecture and hooking substrate

**Approved 2026-09-25. Reopened and amended 2026-09-25** after the Section 2 literature
review. The amendment narrows the LSM rejection; the five rules stand unchanged and spec
§4 carries them in full. Layering: hooks → attribution → classifier → evidence sink, the
poison engine hanging off the classifier.

### Amendment 2026-09-25: LSM is back, for one job only

The original Section 1 rejected LSM hooks outright, on the grounds that they cannot see
payload bytes and therefore cannot poison. That reasoning is correct and unchanged: LSM
hooks do not carry the originating syscall, syscall arguments are TOCTOU-vulnerable, and
an interpreter hides the payload entirely (Finding 7 documents all three).

But it is the wrong conclusion for the other job. Hi-Fi (ACSAC 2012) shows that
**attribution cannot be done at the syscall layer at all**, because kernel-initiated
actions never appear there — a module copying RAM and exporting it does not make a
syscall. LSM mediates access to kernel objects, so it sees those actions where a syscall
hook structurally cannot. So both are used, for different jobs: tracepoints and kprobes
see the bytes, which poisoning requires; LSM hooks see kernel-initiated actions, which
syscall hooks miss. **LSM still cannot poison** — the rejection is narrowed to exactly
that — and the mechanism is added alongside rules 1–5 rather than changing them, so rule
2's independent attach-and-report now covers LSM hooks too.

### Baseline correspondence — checked against `tripwire_lkm.c` v0.4

Recorded 2026-09-25, after being asked whether the design sections were built from the
documentation alone or from the prototype source. They were built from the source: the
prototype is [`tw_main.c`](../tw_main.c) — `tripwire_lkm.c` v0.4, renamed by P1 — read in
full and written up in
[IMPLEMENTATION-BASELINE.md](IMPLEMENTATION-BASELINE.md). The table says which of the five
rules it already satisfies.

| Rule | Prototype | Verdict |
|---|---|---|
| 1. Tracepoints first | Registers **no tracepoints** — 7 kprobes and kretprobes. But one is a *reasoned* kprobe: the comment at `tripwire_lkm.c:679` says the `module_load` tracepoint "is not exported on all kernels", so it kprobes `do_init_module` instead | **Partly matches.** That probe is exactly rule 1's escape clause. The other six (open, read, `pread64`, close, `load_module`) do have syscall tracepoints available and use kprobes instead — a real departure, with a reason: poisoning needs the return value, which the kretprobe interface hands over directly. Concealment (`/sys/kernel/debug/kprobes/list`) is a *further* reason, not the only one |
| 2. Probes attach independently | Registered separately, each with its own error path; a failure warns and continues | **Matches**, in spirit. But "reports individually" is only `dmesg` warnings — no per-probe status record, which the concealment work will need |
| 3. Hooks observe, policy sits in one place | `tw_classify()` is called from inside the probe and returns the deny decision; `tw_pre_open` then diverts execution | **Departure.** Observation, policy and response are fused in the probe |
| 4. Success read at return | Read and `pread64` read `regs_return_value` at return. The open hook decides at **entry**, because it must stop the open before it happens | **Matches**, with a second documented exception: the open hook |
| 5. Export boundary is the choke point | Nothing touches `kernel_write` or `kernel_sendmsg`; poisoning happens at the read return instead | **Departure, and it is the project's substance** |

Two things this makes clear: **the poison engine is not new work** — `keep_bytes`,
`junk_random` and `junkify()` already implement a working deceptive response for the
simple read path, and only *where* it fires changes — and **rules 3 and 5 pull in opposite
directions from the prototype**, since rule 5 adds a mechanism it lacks while rule 3
removes a coupling it has, so both must land together or policy ends up split.

### Assumptions to verify on the target kernel, not to trust

- A tracepoint registered via `tracepoint_probe_register` leaves no entry in tracefs,
  while a kprobe appears in `/sys/kernel/debug/kprobes/list`. The concealment strategy
  rests on this, so it is a spine test.
- Added by the amendment: whether an LSM hook leaves any entry at all, and where.

## Section 2 — Attribution

**Revised 2026-09-25 after the literature review (Finding 7); approved.** Decision: **four
questions plus a fifth of a different kind** — whose code ran, which task, which login
session, which namespace, and what chain led here. Each is answered or recorded as
unknown, never guessed.

**Rejected: the original two-clue framing** — execution context (`current`) plus code owner
(`__module_address(regs->ip)`), with the rule "code owner is a non-self module → blame the
module, otherwise blame the execution context." Four grounds:

- **The task clue is weaker than stated.** `current` is not the actor under workqueues,
  under io_uring, or when a kthread has borrowed a user `mm`; the kernel's own fixes name
  the traps (`PF_KTHREAD`, `PF_USER_WORKER`, `req->task` for io_uring), and the baseline
  checks none of them, so it would name a worker thread.
- **A third question was missing — which login session.** "Session root" was a homemade,
  event-time approximation of the kernel's `auid`/`ses`, which are assigned at login and
  survive `su` and `sudo`; it breaks on fork/setsid races, so read the kernel's value
  instead. Where `auid` is unset (4294967295) or unavailable, unknown stays unknown.
- **A fourth — which namespace.** `task_tgid_nr()` returns a *global* PID, the wrong
  identifier for an examiner inside a namespace, and mount namespaces alias paths
  (`/etc/passwd` in a container is not the host's). Per CLARION, PID, mount, network and
  IPC namespaces affect attribution; cgroup, user, time and UTS do not.
- **A fifth, different question — what led here.** Not "who ran this" but "what chain
  produced it": BackTracker's backward causality from a detection point, complementary to
  the other four rather than a replacement.

**Baseline correspondence.** The prototype uses only the task question
(`task_tgid_nr(current)`, `current->comm`); `__module_address(regs->ip)` **is never called
in `tripwire_lkm.c` at all**, so the code-owner question is new work — and Finding 7's
correction to the task clue applies to code the prototype already has.

**Attribution is not detection.** Many legitimate modules write files — every filesystem,
every driver that logs — so naming happens only *after* behaviour has flagged something,
which `REQUIREMENTS.md` requires.

**Novelty is not yet claimable.** Prior art attributes to modules by inventory — module
lists, `/sys/module/`, syscall or file-operation table diffs against a clean image — not by
a *runtime action*, which is what the code-owner question does. It needs fuller
verification first. This review is what reopened Section 1.

## Section 3 — Deciding what counts as acquisition

**Approved 2026-09-25** (Finding 8). Decision: three signal kinds — content, boundary,
context — none alerting on its own. This is the hardest section and the one the project
turns on.

- **Rejected: the inherited rule as the trigger.** The baseline fires when one actor
  touches 2 of 3 namespaces inside 10 seconds — a fixed threshold on one axis, how much
  behaviour happened, and Finding 8 says that axis cannot be tuned. At low prevalence even
  a small false-positive rate produces mostly false alerts, and lowering it strictly
  lowers the true-positive rate: one curve, not two dials. The literature's phrasing is
  that the needed threshold "is not a smaller number in the same dimension; it requires a
  different dimension entirely." The rule survives as **context, never as the trigger.**
- **Content evidence — the canary, the different dimension.** A synthetic marker in kernel
  memory at load time; if bytes leaving through an export primitive carry it, those bytes
  are host memory. Near-conclusive, and content rather than volume. It proves memory was
  exported, not that anyone meant harm — an authorized examiner trips it identically — and
  a knowing adversary can strip it or plant it. **The mechanism is prior art** (honeytokens
  in memory, including a patent aimed at memory-reading malware); only the target differs,
  so it must be positioned as such.
- **Boundary evidence** — was a memory-image export function entered, by non-self kernel
  code, with a buffer that is memory? Categorical: presence, not amount.
- **Context evidence** — volume, rate and shape, demoted: they group and rank candidates
  and never raise the alert alone.
- **Two accumulating-signal rules (spec §6) carry reasoning here:** baselines are
  **entity-relative, not global**, with a stale-baseline guard, because a global threshold
  sized for a busy server never sees the workstation; and accuracy is an **operating
  point** fixed before measurement, never a single number claimed after.
- **Open** (spec §6 lists them): how a buffer is confirmed to hold memory rather than
  legitimate data; where the canary lives so it survives a physical dump intact, and
  whether it can be made non-forgeable; and what prevalence `p` to assume on the host.

## Section 4 — The export boundary

**Approved 2026-09-25** (Finding 9). The project's substance: the requirement the baseline
does not meet at all, and the one place a deceptive response is mechanically possible.

- **Rejected: hooking the wrapper.** `kernel_write()` calls `__kernel_write()`;
  `kernel_sendmsg()` calls `kernel_sendmsg_locked()`. A caller using the inner function
  directly bypasses a wrapper hook, so the design hooks the inner function of each pair —
  two hooks, four names, no bypass. `__kernel_write` reaches LiME's `write_vaddr_disk()`
  (`src/disk.c`); `kernel_sendmsg_locked` reaches `write_vaddr_tcp()` (`src/tcp.c`). The
  `REQUIREMENTS.md` coverage table listed those four as four routes; Finding 9 corrects it
  to two routes with one choke point each, and the table should be rewritten to match.
- **Rejected: reacting instead of rewriting.** Finding 9 puts a number on it: a kprobe that
  reacts rather than rewrites has about a **5 ms window in which ~50 MB can leave** — fine
  for an alert, useless for deception. The rewrite is therefore **at entry, before the
  function body runs**, and there is no race to lose: the collector asked for bytes and got
  those the buffer held when the call was made. `O_DIRECT` needs no special case — LiME's
  `dio=<0|1>` path presents the same buffer, and the rewrite has already happened.
- **Rejected: letting the hook decide.** `__kernel_write` is a hot path — every kernel log
  line, every filesystem metadata update — so rewriting blindly would corrupt the system.
  That is the asymmetric cost recorded in `REQUIREMENTS.md`: a false positive here damages
  real data on its way to disk. The hook follows rule 3 and asks the classifier Section 3
  defines (sequence in spec §7). The recursion guard comes **first** and is per-CPU rather
  than per-task, because the sink can run in any context; requested and poisoned bytes are
  recorded as **separate** figures.
- **Assumption to verify on the target kernel:** both inner symbols exported and separately
  hookable. Inlining or LTO would collapse a pair back into one and remove the
  bypass-closing property, which would then need recording rather than assuming away.
- **Open** (spec §7 lists them): **the network iterator is the largest** —
  `kernel_sendmsg_locked()` receives an `msghdr` whose data sits in `msg->msg_iter`, an
  iterator possibly spanning several segments, and rewriting it in place is not obviously
  safe (the candidate substitution changes semantics and needs its own reasoning); plus
  buffer confirmation, which here gates an action rather than a score; the unmeasured
  hot-path cost of the check on every `__kernel_write`; and concealment, since these hooks
  take the probe count to 9 against a published analytic that flags more than 10 kprobe
  events in 5 minutes as tampering.

## Section 5 — eBPF acquisition

**Approved 2026-09-25** (Finding 10). Required scope, not an edge case: an eBPF program
reading kernel memory *is* kernel code performing acquisition, so `REQUIREMENTS.md` gives
it its own stage.

- **Why it cannot be folded into Section 4.** LEMON never calls `__kernel_write` or
  `kernel_sendmsg_locked`: it reads through `bpf_probe_read_kernel()` into an **eBPF map**,
  and then **its user-space process** writes the image out, so Section 4's hooks are silent
  throughout. Different surface, probes and failure modes. **This makes Known gap 10
  load-bearing:** the baseline poisons `read` and `pread64` only, LEMON's user space uses
  neither, so today the file it writes would come out clean even with everything else in
  place. Section 5 depends on the user-space route work, recorded rather than discovered
  later.
- **Why each probe sits where it does** (the probes are in spec §8). Program load is
  **supplementary only**, as module load is, because eBPF loading is not evidence of
  acquisition and is never a basis for classification. The read helper is where the act happens, so it is
  where the poison goes, and the collector's own pipeline then carries the falsehood
  outward with nothing downstream intercepted. The output helpers are the BPF-side export
  boundary.
- **The shape signal is the detector, not the volume.** LEMON walks System RAM in uniform
  2 MiB strides because it reads one huge page at a time; nothing legitimate does that.
  This answers the question Section 3 left open about signal 3: volume failed because a
  smaller number in the same dimension still fires on ordinary traffic, whereas **stride is
  a different dimension** — a pattern, not an amount — so it does not inherit the base-rate
  problem. It is the strongest single signal found for any stage so far, and it still
  carries a record and does not alert alone.
- **Attribution is rebuilt here.** Section 2's code-owner clue is `__module_address()`,
  which attributes nothing with no module — one of the three assumptions LEMON invalidates.
  In order of reliability: `current`, genuinely useful here because LEMON triggers its BPF
  program through a uprobe on its *own* user-space function, so the reading code runs in
  LEMON's process and the task clue Finding 7 weakened for modules works; the BPF program
  id, where recoverable; and unknown.
- **Limits** (spec §8): the base-rate problem is worse here, since eBPF is legitimately
  everywhere; lockdown in confidentiality mode already closes the route, which is a defence
  to credit rather than our detection; and eBPF will not be blocked, because it would break
  far more than it would stop.
- **Before Stage D is committed** (spec §8): whether `bpf_probe_read_kernel` resolves as a
  hookable symbol — x86_64 should be fine, since helper inlining is an
  ARM64/RISC-V/LoongArch feature, but a fully inlined function is absent from `System.map`,
  so this is tested rather than assumed; the hot-path cost of hooking a helper called
  system-wide; whether the BPF program id is recoverable; whether rewriting the destination
  buffer disturbs the verifier or program (expected not to — that buffer is runtime data);
  and whether LEMON's map is an array map reachable by `mmap`, a second uncovered retrieval
  route.

## Section 6 — Concealment

**Approved 2026-09-25** (Finding 11). Posture: close the whole set. `REQUIREMENTS.md` asks
for **fully concealed**, and the review found the interesting question is not *how much* to
conceal but *whether the set is complete*, with an evidence-backed answer rather than a
preference. Concealment is also self-preservation: a visible module can be unloaded with
one `rmmod`, which would switch the sensor off.

- **The rule: all or none.** Cross-view detection compares independent lists that never
  talk to each other. Hide from none → consistent, not flagged; hide from all → consistent,
  not flagged; hide from some → **inconsistent, flagged.**
- **Rejected: "close the practical ones and document the rest"** — one of the two options
  in Open item 2, and the evidence says it is the *worst* available answer: against 20 wild
  rootkits, partial hiding is precisely what caught all 20 (checking one list caught 10,
  checking all caught 20). So decide the set first, then close the whole set or none of it;
  half-closing is not a smaller commitment, it is the failure mode. **This settles Open
  item 2.**
- **The set** (spec §9): six cross-view sources move together — module list
  (`/proc/modules`, `lsmod`), module kset (`/sys/module/`), bug list, `vmap_area` list and
  tree, module layout tree, `ftrace_mod_maps` — while the surfaces that name the sensor
  individually are closed on their own merits. Two of them matter to the reasoning here:
  `/sys/kernel/debug/kprobes/list` is **unresearched** (Finding 4 named it as a known
  problem, the review found no solution), and the taint flag counts as a surface rather
  than as noise, because **taint plus an empty module list is itself a pair that implies a
  hidden module.**
- **The reporting conflict, resolved.** `REQUIREMENTS.md` requires that missing probes and
  unavailable monitoring be reported rather than silently absent, but a concealed sensor
  that failed to attach is indistinguishable from a clean host — a worse failure than being
  detected. The **authenticated status channel** resolves it: gaps reported only to a
  caller presenting a secret established at load time. Section 6 ratifies it as what makes
  concealment compatible with the reporting requirement.
- **Limits** (spec §9): nothing here is novel — Singularity does most of it, including
  clearing the taint mask, and it is malware — so implement and cite, do not claim; and
  every closed surface is kernel state we modify, so each is a place to destabilise the
  kernel.
- **Fallback, decided in advance:** if a vector in the set cannot be closed, fall back to
  closing **none** of them — not most — so the decision is made by the evidence rather than
  under pressure during implementation.
- **Open** (spec §9): is `/sys/kernel/debug/kprobes/list` concealable at all; does clearing
  the taint mask affect tools that read it; do plain kprobes register in `ftrace_mod_maps`,
  or only ftrace-based hooks — if the latter, one member of the set is free; and who
  conceals the concealer, since the module doing all this is the module being hidden and
  must hide itself while it does so.

## Section 7 — Evidence and reporting

**Approved 2026-09-25** (Finding 12).

- **The constraint, and what the section refuses to do.** Both acquisition tools in scope
  require root, so the evidence is written by a host the collector already fully controls,
  with a window between a record being created and being safe in which it can be erased.
  **Not solved:** Finding 12's ceiling — enforcement below the OS, with a key the host
  never sees — is unavailable to a kernel module, because a kernel module *is* the host.
  The section **bounds the window and refuses to overclaim.**
- **The record** (fields in spec §10). One is new here and comes from the standard
  (RFC 3227): timestamps must say **which clock** they came from, monotonic or wall,
  labelled — a record that cannot say whether its time is the system clock or UTC is
  weaker than one that can.
- **The sink is memory, not disk.** A file would be discoverable, undoing §6, and would be
  written through `__kernel_write`, re-entering §4's own hook. An **in-memory ring buffer**
  is invisible, free and leaves no artifact; its cost is honest — **lost on unload or
  reboot** — and accepted, because the requirement covers acquisition *during* monitoring,
  not retrospective recovery. §4's recursion guard belongs to this sink, per-CPU.
- **Bounding the window.** On a **confirmed** classification, and only then, the record is
  exported off-host immediately (spec §10), because a continuous export is itself a visible
  signal and would leak the sensor's existence more than it protects it. Out-of-band
  reporting is established technique (VoidLink and Singularity use ICMP-triggered channels,
  Finding 12), so the design picks a channel rather than designing one.
- **The secret with nowhere to live.** Module parameters are exposed under
  `/sys/module/<name>/parameters/`, a surface §6 closes, and `/proc/cmdline` is visible, so
  **delivering the secret through either leaks the existence the channel protects.**
  Candidates, none chosen: compiled in at build time, never passed at load; read at load
  from a file then unlinked; or not a query channel at all, with evidence encrypted to an
  operator key so the sensor only ever emits. Recorded as unresolved rather than deferred.
- **Refuses to claim** (spec §10): local evidence is not tamper-proof; the sensor does not
  survive a root adversary who unloads it, and concealment only makes that harder; and a
  failed export is recorded as failed, never silently dropped.
- **Open** (spec §10): which channel the off-host export uses; the secret delivery above;
  and which records are dropped when the ring buffer is full — a visibility limitation that
  must be reported as one.

## Section 8 — Measurement and evaluation

**Approved 2026-09-25** (Finding 13). It fixes **how** the tool is judged, not the numbers,
because those cannot honestly be set without a host to measure on.

- **The protocol is borrowed, not invented** — spec §11 carries it with the reason for each
  practice (powered-off VM snapshot, 10 repetitions per arm, 10 minutes idle after boot,
  identical AMI, kernel and security groups, the metric set, interpretation through
  timeliness, completeness and operational cost).
- **Ground truth, and the threat built into it.** Ground truth is the fixture module's own
  record of what it acquired, independent of any alert. But the fixture is ours and so is
  the detector, so testing one against the other risks overstating detection — recorded as
  a **threat to validity**, mitigated by running LiME as external confirmation and by
  stating the limitation in the results. **The standard we fall short of:** LEMON
  establishes ground truth by pausing a VM for a QEMU/KVM `dump_guest_memory` snapshot, and
  **EC2 has no equivalent**, so no byte-level diff against an atomic image. Named as a
  shortfall rather than quietly skipped.
- **The prevalence rule.** Precision measured on a balanced test set is not reported at
  all: 99% detection at 1% false positives is under 10% precision when the target is rarer
  than one in a hundred. Every operating point carries its **stated prevalence
  assumption**; precision, recall and the PR curve are reported, accuracy alone is not;
  detection latency is reported **separately** from classification accuracy.
- **Overhead, measured properly** (spec §11): permutation testing, three gates
  (significance, a minimum absolute effect, a ~5% noise floor), single-tenant pinned
  execution, and every number carrying its machine and configuration, since the
  literature's figures are order-of-magnitude and ours are no better. **The likeliest
  failure is here:** roughly 137 ns per kprobe hit against ~15 ns for a BTF tracepoint
  (Finding 13), on a kretprobe-heavy design over the paths §5 calls hot — if overhead on a
  busy host makes the sensor unusable, that is a measurement result, not a surprise. Event
  loss matters more than usual for the same reason: a concealed sensor that drops records
  has no visible symptom.
- **The matrix** — kernel, collector, configuration and negative axes, with the lockdown-off
  condition it depends on — is in spec §11. **The numbers are not set here, deliberately:**
  the requirements say acceptance targets must be fixed before evaluation, no Linux host is
  available yet, and inventing numbers now means inventing numbers we cannot stand behind.
  Fixed now is what can be: **the protocol, the metrics, and the rule that targets are
  recorded before the first measurement and never revised.** Threats to validity: spec §16.

## Decisions from the literature review (2026-09-25)

Details and sources in [LITERATURE-REVIEW.md](LITERATURE-REVIEW.md).

### eBPF: two different roles, and they were conflated

The name "eBPF" appears in two unrelated places in this project, and treating them as one
question would misdirect the whole design.

- **eBPF as our implementation.** The previous userspace POC was built on bcc and eBPF,
  which is part of why it is obsolete. **Decision: our sensor does not use eBPF.** It is a
  kernel module using kprobes and tracepoints; nothing about the sensor needs eBPF to
  build.
- **eBPF as the attack.** LEMON (DFRWS EU 2026) dumps memory using eBPF with no kernel
  module at all, no signing, bypassing Secure Boot and Kernel Lockdown. This is a thing
  done *to* the machine, not a tool we build with. **Decision: it is in scope as a
  detection target.**

Not building with eBPF is not the same as ignoring eBPF as a threat: separate questions
that happen to share a name.

### Plan change: eBPF acquisition becomes its own stage

Revised stages: A frame, B userspace routes, C kernel-module routes, **D eBPF
acquisition**, E remaining odd routes, F measurement. It gets its own stage rather than
being folded into C because catching it needs a different kind of watching: module
acquisition is caught at the export functions (`kernel_write`, `kernel_sendmsg`), while
eBPF acquisition is caught inside the eBPF subsystem — the kernel's own memory-reading and
output helpers. Different surface, probes and failure modes.

LEMON also invalidates three assumptions carried from the old POC: module-load blocking
does not touch it, `/proc/modules` concealment does not hide us from it, and code-owner
attribution (`__module_address`) attributes nothing, because there is no module — whose
code the reads belong to is a different question in this stage.

**Risk to verify:** with the BPF JIT, some helpers may be inlined rather than called,
leaving nothing at a kprobe to hook. If so, this stage changes shape. Marked for testing
before commitment.

## Open questions

Recorded in one place: the **Open items** section of
[REQUIREMENTS.md](REQUIREMENTS.md). Section 3 — what makes behaviour count as acquisition
— is the hard one.

## Where the design starts from

The code baseline is [`tw_main.c`](../tw_main.c) — `tripwire_lkm.c` v0.4, renamed by P1 —
written up in
[IMPLEMENTATION-BASELINE.md](IMPLEMENTATION-BASELINE.md), which lists twelve gaps read off
the source. Four map onto design sections directly and are the reason Sections 1, 2 and 3
exist at all: kprobe-only with no tracepoints → §1; no code-owner attribution → §2; the
inherited, unvalidated 2-of-3 heuristic → §3; and no export-boundary probe → §4 onward, the
project's substance. One correction to carry forward: the baseline already has a working
deceptive response for the simple read path, so the poison engine is not new work — what is
new is *where* it fires, at the export boundary rather than the read return.
