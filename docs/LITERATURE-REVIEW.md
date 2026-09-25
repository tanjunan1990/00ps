# Literature review

Started 2026-09-25. One section per design topic, searched before the design for
that topic was proposed. This is what the project's own briefing asked for: "a
literature comparison and broader evaluation are still needed", and novelty must
not be claimed without a prior-art review.

**Method and caveat.** Findings come from web search summaries of published
papers, tool documentation and project pages, not from reading every source in
full. Anything load-bearing is marked as needing direct verification. Sources
are listed at the end.

## Finding 1 — The acquisition landscape has moved, and our plan is aimed at the old one

**LEMON** (DFRWS EU 2026, Best Paper) is described as the first eBPF-based
volatile memory acquisition tool, covering hardened Linux and modern Android.

- It uses **no kernel module**. It is a userspace binary plus an in-kernel eBPF
  program.
- It requires no kernel source, no code signing and no prior deployment, and it
  bypasses Secure Boot and Kernel Lockdown integrity checks.
- It supports x86_64 and ARM64, kernels from 5.5.
- It writes the standard LiME forensic file format, to local storage **or over
  the network**.
- Its stated motivation is precisely that LiME and AVML are "no longer viable"
  on hardened systems because module loading is restricted.

**Why this matters to us more than anything else in this document.** Our design
is anchored on a kernel module copying RAM and exporting it — the LiME route.
LEMON exists *because that route is closed*. So:

- A sensor built only around module export would miss LEMON entirely.
- Blocking module loads, which the current POC does and which we carried
  forward as the deterrent, is irrelevant to LEMON.
- Concealing ourselves from `/proc/modules` is irrelevant to LEMON.
- eBPF output primitives (perf buffers, maps, and the helpers that push bytes
  out) are export routes in their own right and belong at the same choke point
  as `kernel_write`.

**On the name "eBPF".** This finding is about eBPF as an *attack* — something an
adversary does to the machine. It is not an argument for building our sensor
with eBPF. Those are separate questions that share a name, and the answer to the
second is no: our sensor is a kernel module using kprobes and tracepoints. The
old userspace POC used bcc and eBPF, and that is part of why it is obsolete.

**Consequence for the plan.** eBPF acquisition was scoped as stage D,
"leftovers". That is the wrong shelf. Revised stages are A frame, B userspace,
C kernel-module, **D eBPF acquisition**, E odd routes, F measurement. It is a
first-class target and arguably the primary one.

## Finding 2 — Basic acquisition detection already exists

Aqua's **Tracee** ships `proc_kcore_read` (TRC-1021), a built-in rule that fires
on attempts to read `/proc/kcore`, implemented against the BPF-LSM
`security_file_open` hook. This is already documented in the project's own
briefing as prior art, and it remains the correct citation. It detects the
*open*, which is why our coverage-and-shape approach is a different claim rather
than a duplicate one.

## Finding 3 — The planned concealment is detectable, and there is a named technique for catching it

**Nagy et al., "Detecting hidden kernel modules in memory snapshots" (DFRWS US
2025)** is the most directly relevant paper to our concealment decision.

Hiding a module conventionally means removing it from the module list
(`list_del(&THIS_MODULE->list)`) and from sysfs
(`kobject_del(&THIS_MODULE->mkobj.kobj)`). Cross-view detection works by
comparing independent kernel structures and flagging mismatches. The sources it
uses:

- the module list (`/proc/modules`)
- the module **kset** (`/sys/module/`)
- the **bug list** (`module_bug_list`)
- **virtual-memory structures**: `vmap_area_list`, `vmap_area_tree`
- the **module layout tree** (module memory structures from 6.4)
- **ftrace module mappings** (`ftrace_mod_maps`)

Findings relevant to us:

- Of 35 open-source rootkits studied, all used DKOM; **almost none hid from the
  module layout tree, the bug list, or ftrace mappings.**
- Hiding from the module list and kset alone is caught by a simple count
  comparison — the `ZTMY0/LKM-Rootkit-Detector` project demonstrates exactly
  this, with no signatures and no kernel changes.
- Cross-view detected **all 20** wild DKOM rootkits tested, where Volatility's
  stock check found only half.
- Stated limits: cross-view fails if a module is hidden from *every* source
  examined, and it cannot see eBPF-based rootkits at all, because those use no
  module.

**Consequence for us:** "fully concealed" is not one action, it is a list of
structures. Hiding from `/proc/modules` and `/sys/module/` while leaving the
bug list, the module layout tree and `ftrace_mod_maps` alone reproduces exactly
the fingerprint that catches every wild rootkit. Also note the kernel-version
sensitivity: at 6.4 module layouts became module memory structures, and at 6.9
`vmap_area_list` and `vmap_area_root` were replaced by a `vmap_nodes` array. We
target 6.17, so the older recipes do not apply unchanged.

## Finding 4 — Hiding kprobes specifically

`/sys/kernel/debug/kprobes/list` lists registered kprobes, with flags such as
`[FTRACE]` and `[DISABLED]`. Practices found:

- KernelSU/SusFS ship a "hide kprobe" feature, and their own issue tracker
  records it as **flaky** — detectors still flagged the environment.
- Common rootkit approach: hook reads of kernel pseudo-files and strip your own
  lines from `/proc/kallsyms`, `/dev/kmsg`, `/proc/modules` and
  `/sys/kernel/tracing/enabled_functions`.
- A defender's bypass is to read kernel memory through a path *not* on the
  filter list — for example `/proc/kcore`. Worth noting that the acquisition
  route and the anti-concealment tool are the same file.

This supports keeping kprobes to a minimum for concealment reasons, but it does
**not** confirm that a directly registered tracepoint is invisible to tracefs.
That remains an assumption to test.

## Finding 5 — Export-boundary detection: little direct prior art

Searched specifically for detection of `kernel_write` and `kernel_sendmsg` as
acquisition or exfiltration primitives. **No direct discussion was found of
`kernel_write` as a detection target.** The nearest prior art:

- kprobes on `sys_sendto`/`sys_sendmsg` for UDP exfiltration (US11106800).
- BPF-LSM `socket_sendmsg` and `socket_connect` hooks for network egress
  (FG-RCA).
- `tcp_sendmsg_locked` / `udpv6_sendmsg` as the points where socket buffers are
  created (Cross-Layer Telemetry, netdevconf).
- `do_init_module` and `kernel_module_request` for module telemetry.

So the *shape* of the idea exists — watch the kernel function that moves bytes
outward — but the specific application to memory-acquisition export, bound to a
module identity and paired with a deceptive response, does not appear to be
published. **Marked as needing fuller verification** before any novelty claim,
since absence in a search summary is weak evidence.

## Finding 6 — Deception: related work exists and must be cited

Deception in memory security is an established area, in two forms:

- **DecMS, "Deceptive Memory Systems: Countering Anti-Forensics with
  Deception"** (Gutierrez, Spafford, Bagchi — Purdue/CERIAS). Defends against
  anti-forensic evidence *destruction*: when an attacker tries to purge or
  modify evidence, the system migrates the evidence away and **tricks the
  adversary into believing the destructive action succeeded**. Same principle as
  ours — deceive rather than block — but the goal is protecting evidence, not
  spoiling a collection.
- **MAYAVI** (GWU) is a hardware deception engine in the processor's load/store
  unit. Its "Honey Mode" redirects memory reads to honey addresses, and a
  "random mode" redirects to random data, evaluated against ransomware and
  spyware. This is the closest published mechanism to our poison idea, but it is
  hardware-level and aimed at malware generally, not at acquisition tools, and
  not implemented in the kernel.
- **ForensicGuard** is a deception-based EDR where honeypot access triggers
  automatic memory capture — deception used as a *trigger* for acquisition
  rather than as a response to it.

**What appears to be ours:** making an acquisition tool's dump complete
successfully while filling it with false content, so the resulting image is
worthless — implemented in software, in the kernel, at the export boundary.
DecMS inverts the beneficiary; MAYAVI is the hardware analogue. Neither is the
same claim.

## Finding 7 — Attribution: four questions, and the kernel already answers one

Searched 2026-09-25, for Section 2. This is the review that should have preceded
Section 2 and did not.

### The framing was wrong

Section 2 proposed two clues — execution context (`current`) and code owner
(`__module_address(regs->ip)`) — with seven complications on top. The literature
says attribution is **four questions**, one of which the kernel already answers
and which we were about to reinvent:

1. **Whose code is running?** — code owner.
2. **Which task is running?** — execution context. `current` lies in more places
   than the section admitted.
3. **Which login session did this come from?** — the kernel's own audit identity.
4. **Which namespace is this in?** — namespace and container identity.

A fifth question from the provenance literature is a different kind of question,
not a fifth clue: *what chain of events led here?*

### Hi-Fi: syscall interception cannot see kernel-initiated actions — our exact problem

**Hi-Fi: Collecting High-Fidelity Whole-System Provenance** (Pohly, McLaughlin,
McDaniel, Butler — ACSAC 2012) states the problem in the same terms:
system-call interception "cannot produce a complete record, since *the kernel
itself does not use system calls*." Kernel-initiated actions are invisible at the
syscall layer.

That is precisely this project's gap: a module copying RAM and exporting it is a
kernel-initiated action. Hi-Fi's answer is **LSM hooks**, because LSM mediates
access to kernel objects and so gives *complete mediation* — "every access is
handled, whether initiated by an application or by the kernel."

**Consequence: Section 1's rejection of LSM was too broad.** It was right for the
poison engine, which needs payload bytes, and wrong for attribution, where LSM is
the published answer to exactly this question. The rejection should be narrowed
to "LSM cannot poison", not "LSM is out".

### The task clue is unreliable, and the kernel's own fixes name the traps

The kernel has hit this failure repeatedly and fixed it by checking a specific
flag each time:

- **Workqueues anonymise workers.** `probe_kthread_data()` exists because
  converting threadpools to workqueues "anonymizes each worker". ftrace's
  workqueue tracer stopped using `tracing_record_cmdline()`, a `task->comm`
  cache, because it returned stale names — showing `tail`, `git`, `ls` for
  workqueue threads.
- **`kthread_use_mm()` breaks the `current->mm` test.** The `rss_stat` event set
  `curr` wrongly because a kthread borrowing a user process's `mm` makes
  `current->mm == mm` true. The fix checks `PF_KTHREAD`.
- **io_uring workers are neither.** `io_identity_cow()` had to be changed to use
  `req->task` rather than `current`, and `PF_USER_WORKER` exists because io
  workers are not `PF_KTHREAD` yet are not the submitting task either.

The stated common theme: attribution logic that assumes the running task
identifies the logical work breaks down with pooled, reused workers. "Execution
context" as stated in Section 2 is exactly that assumption. The baseline checks
none of these flags and would name a worker thread.

### The kernel already maintains login-session identity

Linux audit maintains **`auid` (loginuid)** and **`ses` (session id)**. `auid` is
assigned at login and inherited by every descendant; it **survives `su` and
`sudo su -`**. Practitioner literature calls it the "golden thread" and warns
against "chasing the uid", which resets to 0 on escalation.

The baseline walks the process tree to the nearest session-leader ancestor. That
is a homemade, event-time approximation of `auid` that breaks on fork/setsid
races and merges unrelated processes in one session. `audit_get_loginuid(current)`
is the kernel's answer and costs nothing.

**Caveat, and it matters:** `auid = 4294967295` means *unset* — audit rules
exclude it with `-F auid!=4294967295`. Audit context is only allocated when
auditing is enabled or a loginuid was set, so `auid` is frequently unavailable.
The requirement to record unknown rather than guess applies directly.

### Namespace identity is required, not optional

**CLARION** (USENIX Security 2021) documents the soundness problems namespace
virtualisation causes for attribution:

- **PID namespace:** a `clone` event's `pid` is in host context while its return
  value is a container-virtual PID. An event reporting PID 10 and one reporting
  PID 3030 may be the same process.
- **Mount namespace:** `/etc/passwd` in a container is not the host's; container
  paths need the storage prefix to resolve.
- **Network namespace:** two containers can listen on the same virtual IP and
  port, so a socket alone identifies nothing.
- **IPC namespace:** identical object IDs appear in different containers.

CLARION's finding that **cgroup, time, UTS and user namespaces do *not* affect
provenance dataflow** is a useful scoping line. **PACED** (IC2E 2022) adds
cross-namespace "privileged flow" detection.

**Consequence:** `task_tgid_nr()` returns a *global* PID, while an examiner
inside a namespace sees a different number. Reporting the global PID reports the
wrong identifier to whoever is working in that namespace. The baseline has no
namespace handling at all.

### Causality: a question not asked

**Backtracking Intrusions** (King & Chen, SOSP 2003 / TOCS 2005) is the canonical
attribution work. BackTracker logs dependency-causing events and objects —
process/process (fork, clone), process/file (read, write), process/filename —
and from a detection point traverses **backward in time** to the entry point.

This is not the question Section 2 asked. Section 2 asked whose instructions run
now; BackTracker asks what chain produced this. Complementary, not competing.

### Module attribution appears inventory-based, not behavioural

Searched specifically for attribution of an action to a module. **No mechanism
was found that attributes a runtime action to a module through a task field.**
The prior art attributes to modules by:

- **bookkeeping** — module list, `/sys/module/`, Volatility's
  `linux_check_modules`, which catches a rootkit hidden from `/proc/modules`;
- **function-pointer tables** — `linux_check_fop`, `linux_check_afinfo`,
  diffing syscall and file-operation tables against a clean image;
- **symbol tables** against the original `System.map`.

All *inventory*: which modules exist, which tables were tampered with. None says
"this module performed this action."

**Consequence:** `__module_address(regs->ip)` at the moment of an export is
*runtime behavioural* attribution, which the prior art does not appear to do.
That is a novelty signal. **Marked as needing fuller verification** — absence in
a search summary is weak evidence, the same caveat as Finding 5.

### LSM cannot replace kprobes, and the limits are documented

This confirms the narrow rejection while refuting the broad one:

- **LSM hooks do not carry the originating syscall.** Tracee issue #2392 exists
  to add it to every hook.
- **Syscall arguments are TOCTOU-vulnerable.** Datadog's eBPF experience:
  capturing them "relies on luck — or the ability to control or guess when the
  kernel reads the content of an argument."
- **Interpreters hide payloads.** A `#!/bin/curl` script is visible as an
  execution; the payload is not in the syscall arguments.
- **Hook ordering can hide arguments**, converting input "from malicious to
  benign before the checking and revert it after."
- **Coverage gaps:** io_uring, `maxactive` exhaustion, and modules that can be
  removed and reloaded.

So: **LSM for attribution coverage, kprobes for payload access.** Two mechanisms,
two jobs. Section 1 needs reopening to say that.

## Finding 8 — Classification: tuning thresholds cannot work, and a canary can

Searched 2026-09-25, for Section 3 — what makes behaviour count as acquisition.
Section 3 had not been designed yet and this review precedes it, as the process
requires.

### The base-rate fallacy governs this section

Axelsson's base-rate result, restated in the detection literature:

```
Pr[acquisition | alert] = (p · TPR) / (p · TPR + (1 − p) · FPR)
```

where `p` is how common acquisition actually is. When `p` is small — and on a
normal host it is near zero — **even a very low false-positive rate yields mostly
false alerts.** And for a fixed detector, lowering the false-positive rate
strictly lowers the true-positive rate: the trade-off is a curve, not a setting.

**Consequence for the baseline.** Its "2 of three namespaces inside 10 seconds"
rule is a fixed threshold. The review says it cannot be tuned into a good
detector: moving the numbers along one axis buys sensitivity at the cost of
alerts, because both live on the same curve. `REQUIREMENTS.md` requires accuracy
targets to be fixed before measurement; the honest form of that is **an operating
point on a curve**, with the prevalence assumption stated, not a single number.

### A smaller number in the same dimension does not work

From the low-and-slow exfiltration literature, stated bluntly: lowering a volume
threshold far enough to catch small transfers "also catches the overwhelming
majority of ordinary application traffic, telemetry, and legitimate small file
transfers, producing an alert volume that is operationally unusable." The
required threshold "is not a smaller number in the same dimension; it requires a
different dimension entirely."

**Consequence:** the design must add a *different kind* of signal, not a lower
percentage. Volume, rate and shape stay useful as context; none of them can be
the trigger. This is consistent with Finding 5 — the export boundary is a
categorical signal (was an export primitive entered at all), not a volumetric
one.

### Canary content: a near-zero-false-positive signal, already applied to memory

The relevant prior art is **honeytokens in memory**:

- **US20150381655A1** describes a "honey token manager" that monitors memory for
  access to a honeytoken mimicking legitimate data that memory malware monitors.
  It raises an alert on access, **scans memory for the token's signature to
  determine where a copy was moved or transmitted**, and logs the process ID for
  forensic tracking.
- **DCEPT** caches credentials in memory that "would only be known by someone
  extracting them from memory", each uniquely tied to a workstation and time
  window, giving a forensic timeline. Detection is near-zero-false-positive
  because legitimate users never touch the decoy.

**Why this matters here.** A synthetic marker placed in RAM converts
classification from probabilistic to near-certain: an acquisition must carry the
marker out with everything else, and nothing legitimate exports bulk memory. It
is **content evidence, not volume evidence** — the different dimension the
previous section demands.

**Honest limits, to be carried into the design:**

- A full physical dump necessarily contains the marker, so it confirms *that
  memory was exported*, not that the exporter meant harm. This is consistent with
  the requirement that behaviour alone does not establish intent or
  authorization.
- A **legitimate** authorized examiner dumping the same host trips it too. The
  signal detects acquisition, which is what the requirement asks for and no more.
- An adversary who knows the marker could strip it, or plant it to frame another
  party. The marker is evidence of content provenance, not proof.
- **The mechanism is not novel.** Honeytokens in memory are prior art, including
  a patent, aimed at memory-reading malware. What differs is the target:
  acquisition rather than scraping. The application must be positioned as such,
  not claimed as a new mechanism.

**Also relevant to Finding 6:** US20150381655A1 lists "altering the data" among
its responses. That is prior art for deception as a response, narrower than
DecMS or MAYAVI, and closer to our poison. Finding 6 should be read with it.

### Every signal is evidence, not an alert

The exfiltration literature converges on the same operational shape:
"treat surviving candidates as **evidence, not alerts**, with a combinator
deciding when multiple deviations warrant attention." Supporting techniques:

- **entity-relative baselines** — EWMA mean + n·σ, or a robust z-score using
  median and MAD (threshold around 3.5), because one extreme value inflates an
  ordinary mean and standard deviation;
- **multiple window lengths** rather than one;
- **staleness and seasonality guards**, keying baselines by asset and hour band;
- **cumulative/peer-relative scoring** to turn several weak signals into one
  composite.

The failure mode is stated directly: "legitimate bulk transfers (backups, CI
artifact pushes, cloud sync) look identical to exfil by volume alone."

This corroborates the tiered-evidence model carried over from the userspace tool,
and the requirement to distinguish attempts, successes, and inferred acquisition.

### Detecting the acquisition act itself appears to be an open area

Next to no prior art was found for the responder-side question this project
asks — *someone is acquiring this host's memory right now*. What exists instead:

- **hiding acquisition from the target** — HyperLeech (DMA/PCIe), StealthProbes,
  both explicitly concerned with "avoiding alerting malware";
- **hiding from acquisition** — Styx (DFRWS EU 2018), a VT-x/EPT hypervisor the
  authors state is undetectable by software acquisition, and Zhang et al.
  manipulating physical address layout;
- **detecting anti-forensics inside an acquired image** — Ratcliffe et al. 2022,
  which shares our title's vocabulary but examines the dump, not the act;
- **memory-layout verification against tampering** while acquiring — cross-
  validating layout three ways, responding to API hooking and one-byte
  modification. Defensively similar in spirit to cross-view detection;
- **acquisition as incident-response procedure** — FOR502's module on
  anti-acquisition techniques;
- survey work concluding the field's detection solutions "remain immature"
  (SoK: Anti-Forensics Evolution, DFRWS US 2026).

**Consequence:** the project's central claim appears to sit in an open area,
which is the strongest positioning found so far. **Marked as needing fuller
verification** — a search summary is weak evidence of absence, the same caveat as
Findings 5 and 7.

**Boundary confirmation:** Styx and HyperLeech both operate below our
observation point — one below via the hypervisor, one beside it via DMA. Neither
is detectable by a kernel module and both stay in the out-of-scope list, with a
citation now.

## Finding 9 — The export boundary: narrower than assumed, already prior art, and a race we cannot win late

### What LiME actually calls, read off its source

Not from documentation — from the two files that do the work:

| Path | File | The call |
|---|---|---|
| File | `src/disk.c`, in `write_vaddr_disk()` | `kernel_write(f, v, is, &pos)` (`vfs_write` on kernels below 4.14) |
| Network | `src/tcp.c`, in `write_vaddr_tcp()` | `kernel_sendmsg(accept, &msg, &iov, 1, is)` |

Two things this settles. `__kernel_write` is **not referenced** in `disk.c`, and
`kernel_sendmsg_locked`, `sock_sendmsg` and `tcp_sendmsg` are **not referenced**
in `tcp.c`. The assumed route list was wider than the real one.

### The choke point is the inner function, and that is a security property

`kernel_write()` calls `__kernel_write()`; `kernel_sendmsg()` calls
`kernel_sendmsg_locked()`. So **hooking the wrapper is bypassable** — a collector
calling the inner function directly walks past a hook on the outer one. Hooking
the **inner** function covers both the wrapper and every direct caller: one hook
instead of two, and it cannot be stepped around.

This inverts the coverage table's framing, which listed `kernel_write` and
`__kernel_write` as two separate routes. They are one route with one choke point,
and the narrower name is the correct anchor. **To verify on the target kernel:**
that both symbols are exported and remain separately hookable — inlining or LTO
would collapse them.

### The mechanism is prior art, and it ships

Tracee ships a `__kernel_write` event implemented as **kprobe + kretprobe**,
capturing pathname, device, inode, count and position, with rootkit detection —
"identify unusual kernel-level file modifications" — as a stated use case.

**Hooking `__kernel_write` to catch kernel-initiated writes is therefore not a
contribution.** It is a shipping feature of an existing tool. The novelty claim
must narrow to the *response*, which is where it already sat.

### Detection at a kprobe is reactive; poisoning cannot afford to be

CloudTaser quantifies the gap: a kprobe paired with SIGKILL has a **roughly 5 ms
data-leak window**, in which up to about **50 MB** can leave through a single
`sendfile(2)` call. That is acceptable for an alert and fatal for a deceptive
response.

The consequence is a hard design constraint rather than a preference: **the
source buffer must be rewritten at export entry, before the function body reads
it.** Anything later is a race against a collector that has no reason to lose it.
This is the mechanical justification for the response model in
`REQUIREMENTS.md`, which until now was asserted without one.

The same source notes `CONFIG_BPF_KPROBE_OVERRIDE=y` gives synchronous denial
with a zero-length window, which matters if the overt fallback is ever needed on
a path where rewriting is impossible.

### Our own sensor is detectable by an analytic that already exists

Splunk ships "Cisco Isovalent – Kprobe Spike": **more than 10 kprobe events
within 5 minutes** is flagged as possible kernel tampering, privilege escalation
or container escape.

The baseline registers 7 probes at load. Section 4 adds more. **Every probe the
design adds moves it toward a published detection threshold**, and the count is
observable in exactly the place Finding 4 already identified. This is a
concealment cost of the kprobe strategy, and it belongs with Open item 2, not
buried here.

### Correlation of read to send is patented

US20240086558A1 claims in-kernel instrumentation applying **temporal correlation
rules** that link read operations to connect and network-send calls to determine
whether data is "surreptitiously transmitted".

That is Section 3's context signal, in a patent. Section 3 already demotes it to
supporting evidence — this is now a second reason to keep it there, and a
citation to record for any commercial framing.

### The countermeasure against us is named

The acquisition literature's own forward-looking proposals include **inline,
self-verifying acquisition that hashes each page during capture**, plus
provenance metadata and kernel-invariant cross-checks.

A collector that hashes memory as it reads it detects that the bytes it exported
are not the bytes it read. **Our deception works against collectors that do not
self-verify, and this is a stated limitation rather than a gap to close later.**
It belongs in the report beside the trust assumption, not omitted.

### For the coverage matrix

The strongest taxonomy citation found for enumerating routes in
`REQUIREMENTS.md` is **Latzo, Palutke & Freiling, *A universal taxonomy and
survey of forensic memory acquisition techniques*, Digital Investigation 28
(2019) 56–69, doi `10.1016/j.diin.2019.01.001`**. It replaces the current
unsourced list.

**Correction (2026-09-25):** this entry previously named doi `10.1145/3759487`
as that survey. That DOI does not exist — `doi.org` returns HTTP 404 and
Crossref returns "Resource not found", while control DOIs resolve normally in
the same test. The Latzo DOI above was verified by hand against Crossref
(title, authors, journal, volume, pages all match). `ACQUISITION-METHODS.md`
§9 now carries the taxonomy itself.

Also relevant, and easy to mis-state: doi `10.1145/3764580` is a real 2025
ACM Computing Surveys article (Dehfouli & Habibi Lashkari, *Memory Analysis for
Malware Detection: A Comprehensive Survey Using the OSCAR Methodology*, CSUR
58(4), article 86), but it is **not** a successor to the Latzo taxonomy. Its
reference list cites Latzo et al., and its subject is memory analysis for
malware detection, not acquisition taxonomy.

## Finding 10 — eBPF acquisition bypasses Section 4 completely, but it has a shape no legitimate code produces

### How LEMON actually acquires, read off the paper

1. Parses `/proc/kallsyms` for two things: the head of the in-kernel list of
   physical memory regions, and the **direct-mapping base** (`page_offset_base`).
   Because the direct map is a 1:1 linear mapping, any physical page is reachable
   at `virtual = physical + base`.
2. Loads its eBPF program and attaches it with a **uprobe on one of its own
   user-space functions.** That is only the trigger — calling the function fires
   the BPF program.
3. The program walks the region list, keeps System RAM, and reads each **2 MiB
   huge page** with **`bpf_probe_read_kernel()`**.
4. The bytes land in an **eBPF map**. User space retrieves them, and *user space*
   writes the LiME-format image to disk or sends it over the network.

### The consequence: every Section 4 hook is silent

| | Export path | Caught by §4? |
|---|---|---|
| LiME | module → `kernel_write` / `kernel_sendmsg` | **Yes** |
| LEMON | eBPF → eBPF map → **user space** → `write()` / `send()` | **No** |

LEMON never calls `__kernel_write` or `kernel_sendmsg_locked`. The kernel-side
write it performs is a **map update**, and the file or socket write happens in
its own user-space process through ordinary syscalls.

So Section 4 covers one of the two named acquisition tools. The eBPF route needs
its own choke point on the BPF side, and its user-space half falls to the
user-space syscall routes — where the baseline poisons `read` and `pread64` only
(Known gap 10).

### Detecting malicious eBPF is well-trodden ground

Recorded plainly, because it caps any novelty claim here. Established techniques:

- **Enumeration** — `bpftool prog list`, `bpftool link list`, pinned objects under
  `/sys/fs/bpf`, and `bpftool prog dump xlated`.
- **Syscall monitoring** — watch the `bpf()` syscall, `BPF_PROG_LOAD`. Shipping
  policies in Tetragon and Falco do this.
- **Sensitive-helper alarms** — Elastic logs kernel messages when
  `bpf_probe_write_user` or `bpf_override_return` are used. Note that
  **`bpf_probe_read_kernel` is not among the alarmed helpers** — reading kernel
  memory draws no alert, which is the gap LEMON sits in.
- **Memory forensics** — a Volatility plugin extracts eBPF programs from a dump
  and counts helpers, classifying by which are used.
- **Static information-flow** — **BPFFlow** builds a control-flow graph of the
  bytecode, propagates taints through registers, and rejects at load time if data
  from a sensitive helper reaches an untrusted sink, under a deny-by-default
  policy.

**BPFFlow is the closest prior art in this whole review**: it is automatic
detection of *sensitive kernel data flowing to an output*, which is
conceptually this project's question, though static, at load time, and scoped to
eBPF rather than to acquisition.

### The hookability risk resolves in our favour, for an architecture reason

The earlier "risk to verify" — that JIT inlining might leave nothing to hook —
turns out to be architecture-specific:

- **`bpf_jit_inlines_helper_call()` exists on LoongArch, ARM64 and RISC-V.**
  x86_64 is not in that set.
- On x86_64 the verifier rewrites the call offset in `bpf_do_misc_fixups()`, so
  the JIT emits a **real call** to the helper function. A kprobe on it fires.

**To verify on the target kernel regardless:** that `bpf_probe_read_kernel` exists
as a distinct symbol. The general hazard is documented — LPC's "Kernel func
tracing in the face of compiler optimization" notes that a fully inlined function
is absent from `System.map` entirely. Marked as a spine test for Stage D, not
assumed. (If arm64 is ever revisited, this inverts — the requirements currently
exclude arm64, so it is a note, not a risk.)

### The shape signature: uniform 2 MiB strides

LEMON iterates every 2 MiB huge page across System RAM, computing each address as
`base + offset`. **Uniform 2 MiB strides across a large address range is not a
pattern legitimate kernel code produces.** Real workloads read scattered pages,
or a contiguous run, or a file — not the direct map in fixed 2 MiB hops.

This makes Section 3's third signal concrete and much sharper than volume: it is
a **pattern**, not an amount, so it does not inherit the base-rate problem that
defeated threshold tuning. It is the strongest signal found for this stage.

### A second, narrower signal: a uprobe on itself

LEMON's trigger is a process attaching a **uprobe to its own user-space
function**. A process that registers a uprobe against its own executable and then
begins reading the direct map is doing something distinctive and narrow. Worth
recording as a candidate signal even though it is defeatable by changing the
trigger mechanism — defeating it costs the attacker real work.

### Where the poison goes

At a **kretprobe on `bpf_probe_read_kernel`**, rewriting the destination buffer
— the same mechanism as Section 4, applied to the BPF-side buffer instead of a
kernel-write buffer. The junk then propagates on its own: helper → map → user
space → disk. The collector's own pipeline carries the falsehood out.

### Honest limits

- **The base-rate problem is worse here than for modules.** eBPF is legitimately
  everywhere on a modern system — networking, observability, systemd, security
  tooling — so "eBPF is running" carries almost no information.
- **An existing defence already blocks this route.** LEMON requires kernel
  lockdown *not* to be in confidentiality mode, because that mode denies
  `bpf_probe_read_kernel`. A hardened host is already immune. This must be
  credited rather than presented as our detection working.
- **Both routes need root**, as does the sensor.
- **Blocking eBPF is not an option.** It would break the system far more than it
  would stop a collector, which is the module-load-blocking mistake at a larger
  scale.

### Before Stage D is committed

- Does `bpf_probe_read_kernel` resolve as a hookable symbol on the target kernel?
- What is the hot-path cost of hooking a helper that legitimate tools call
  system-wide?
- Can the responsible **BPF program id** be recovered from the helper hook? The
  requirement asks for attribution, and "no module" means Section 2's code-owner
  clue attributes nothing here.
- Does rewriting the helper's destination buffer disturb the verifier or the
  program? (It should not — that buffer is runtime data, not verifier state.)
- If LEMON's map is an array map reachable by `mmap`, the retrieval path is a
  second uncovered route.

## Finding 11 — Concealment is all-or-nothing, and partial concealment is worse than none

### The sources a module appears in

Nagy et al. (DFRWS US 2025) enumerate them, with the kernel version each
appeared in:

| Source | Since |
|---|---|
| Module list — what `/proc/modules` and `lsmod` read | 2.6.12 |
| Bug list | 2.6.20 |
| Module **kset** — what `/sys/module/` is built from | 2.6.25 |
| **`vmap_area`** structures, list and tree | 2.6.28 |
| Module layout tree | 4.2 |
| **`ftrace_mod_maps`** — trace hooks mapped to modules | 4.15 |

The property that makes cross-view detection work: **these sources never
communicate with each other.** A module registered normally appears in all of
them. A module missing from one and present in another is a module that removed
itself from one — which is the entire detection signal.

### What real rootkits actually do, and what caught them

This is measured, not theoretical:

- Across **35 open-source rootkits**, most hid by direct object manipulation;
  only 4 used function hooking.
- Across **20 rootkits found in the wild**, **10 tampered with the module list
  only**, **10 with the module list and the kset**, and **none touched anything
  else.**
- Checking the module list alone caught the 10. Checking **all** the sources
  caught **all 20**.

So the sources beyond the module list and the kset are, in practice, untouched
ground — which is exactly why they are worth watching, and exactly why an
examiner who knows this will watch them against us.

### The rule this produces

There are two consistent states and one inconsistent one:

| Posture | Appears in | Cross-view verdict |
|---|---|---|
| Hide from **none** | every source | **Consistent — not flagged** |
| Hide from **all** | no source | **Consistent — not flagged.** Cross-view is documented as helpless here |
| Hide from **some** | one but not another | **Inconsistent — flagged.** This is the signal |

**Partial concealment is not a weaker version of concealment. It is worse than
doing nothing at all**, because doing nothing produces no inconsistency to find.

This is recorded before any concealment code is written, because the failure mode
is choosing the wrong subset and becoming obvious.

### Our own module will announce itself in ways the baseline does not handle

- **The taint flag.** Loading an out-of-tree module sets `TAINT_OUT_OF_TREE` and
  prints `loading out-of-tree module taints kernel`. This is a documented
  detection signal, with a shipping EQL rule behind it. The baseline does
  nothing about it.
- **`/proc/vmallocinfo`.** Sandfly's decloaking script works by finding a module
  name in brackets there and checking whether it also appears in
  `/proc/modules`. The pairing is the detection. Modern kernels obscure the
  addresses as `(____ptrval____)`, but the name in brackets is the part that
  matters.
- **`ftrace_mod_maps`.** Since 4.15 this maps trace hooks to the module that
  registered them. The review found that **no known rootkit hides its trace hooks
  and no detection solution had previously used this list** — meaning it is an
  unexploited vector that an examiner could still turn on us.
- **`kprobe_ftrace_handler`.** Since kprobes are implemented over ftrace where
  available, hooking this function is how hides bypass kprobe-based detectors
  such as LKRG.
- **`/sys/kernel/debug/kprobes/list`.** The search found **no documented method
  for concealing it.** That is either because nobody has needed to or because it
  is hard; either way it is recorded as unresearched rather than solved.

### The state of the art is a rootkit, and it is thorough

Singularity hides via module-list unlink and `kobject_del`, **clears the kernel
taint mask from a background thread**, and filters kernel and journal output for
the keywords `taint`, `journal` and `kallsyms_lookup_name`. It also hooks
`write`/`writev`/`pwrite` to block ftrace control, and blocks legitimate module
loading.

Two consequences. First, most of what Section 6 proposes is **prior art from
malware**, so it is a technique to implement and cite, not a contribution to
claim. Second, it establishes a realistic completeness bar — this is what a
careful implementation looks like.

### Visibility costs more than secrecy

A module that can be seen can be **unloaded**. `rmmod` is a single command, and
concealment is what prevents it. The argument for concealment is not only that an
examiner should not know the sensor exists, but that **the sensor must not be
removable by the thing it is watching.** That reframes the requirement as
self-preservation rather than stealth alone, and it is the strongest argument
found for the fully-concealed posture.

## Finding 12 — Local evidence is erasable by the thing it accuses

### The problem is named, and it is ours exactly

An audit log is written by the same host an attacker may already control, so
there is a **race window between a record being created and it becoming
immutable** — and a host-root adversary can delete or rewrite it inside that
window (Print-Time Audit-Log Integrity, HotStorage 2026).

Both acquisition tools in scope require root. So the sensor's evidence is written
by a host that the collector already fully controls. This is not a caveat to add
at the end; it is the governing constraint of the evidence design.

### The established defences, in increasing order of strength

| Approach | What it buys | Reference |
|---|---|---|
| **Forward integrity** | Records made before a key compromise stay verifiable | Bellare & Yee 1997, on Schneier & Kelsey and Logcrypt |
| **Tamper evidence** | Any modification is detectable | The same line |
| **WinSeal** | Tamper *prevention* over eBPF, with cache flushing cutting the window to **milliseconds** | WinSeal, on eAudit and Custos |
| **HardLog** | Critical records sent **synchronously, before execution proceeds**; key held in a dedicated audit device | HardLog (S&P 2022) |
| **Print-time integrity** | Enforcement moved **below the OS** to a DPU, with a key **the host never sees** | HotStorage 2026 |

**The last row is the ceiling.** It defines our honest limit rather than a
feature to adopt: the strongest available design puts the log somewhere the host
cannot reach. A kernel module is the host. Therefore:

**Our evidence is trustworthy against a non-root observer, and against a root
adversary only if it has left the host before they act.** That belongs in the
report beside the existing trust assumption, sharpened.

### The ordering principle our sensor sits inside

RFC 3227 (BCP 55) ranks evidence by how fast it decays, and puts **RAM at step 2
of 7** — cleared on reboot, churning constantly while running. That is precisely
where this sensor watches.

Two borrowings. First, the framing for the report: **the sensor monitors the
point in the incident-response process where memory is collected.** Second, a
concrete rule worth adopting — RFC 3227 requires noting the difference between
the system clock and UTC and labelling which each timestamp uses. An evidence
record that cannot say which clock it used is weaker than one that can.

### Reporting off-host is prior art, and it is malware that does it

VoidLink and Singularity both use **ICMP-triggered covert channels** for command
and control, and VoidLink additionally performs **module masquerading** — naming
itself something plausible rather than hiding.

Recorded for two reasons: an out-of-band reporting channel is a known technique
rather than an invention, and **masquerading is a documented third posture**
alongside hiding everything and hiding nothing.

### The shared secret has nowhere obvious to live

The authenticated status channel needs a secret established at load time. But
module parameters are exposed under `/sys/module/<name>/parameters/` — which is
one of the surfaces Section 6 closes — and kernel command-line parameters appear
in `/proc/cmdline`.

**The secret cannot be delivered through either, or the channel leaks the very
existence it is meant to protect.** This is a real constraint the design has to
solve, not a detail to defer.

## Finding 13 — Evaluation: a protocol to copy, and a trap that makes balanced-set results meaningless

### The protocol already exists, and one study ran on EC2

Not invented from scratch — borrowed. The LEMON paper and an ACM cloud-VM study
supply a directly reusable protocol, and the cloud study ran on **Amazon Linux 2
`t3.small` instances in AWS**, which is this project's target environment.

| Practice | Source | Adopt? |
|---|---|---|
| Snapshot a **powered-off** VM as the common starting state | LEMON | Yes |
| **10 repetitions**, boot, wait 10 minutes for idle | LEMON | Yes |
| Two guests: minimal and a desktop simulating user activity | LEMON | Yes, scaled to budget |
| Identical AMI, kernel and security groups across arms | ACM cloud study | Yes |
| Metrics: acquisition time, dump size, success rate, **detection latency** | ACM cloud study | Yes |
| Interpretation: timeliness, completeness, operational cost | ACM cloud study | Yes |

### Ground truth for acquisition is an atomic VM snapshot

The LEMON paper's method is the strong one: pause the VM and take a
**QEMU/KVM `dump_guest_memory`** snapshot, then diff each tool's output against it
at the byte level.

**We cannot do that on EC2** — there is no pause-the-instance facility. So our
ground truth comes from the fixture instead (below), and the atomic-snapshot
method is recorded as **the standard we fall short of**, not as something
silently absent. A named public benchmark dataset for this does not appear to
exist, so ours is built, not borrowed.

### The trap: precision measured on a balanced set is meaningless

The base-rate result from Finding 8 has a measurement consequence that is easy to
walk into:

**A detector with a 99% detection rate and a 1% false-positive rate has precision
**below 10%** when the thing it looks for is rarer than one in a hundred.** The
source states plainly that reported accuracies above 99% on standard benchmarks
are "systematically misleading."

Two rules follow, and they are requirements rather than choices:

1. **Never report precision from a balanced test set.** A test set that is half
   acquisition and half benign measures a world that does not exist.
2. **Every reported operating point carries its stated prevalence assumption.**
   This is already Section 3's rule; the review confirms it independently.

Accuracy is "nearly uninformative" under the extreme imbalance of a real host.
Precision, recall, and the PR curve are reported; a bare accuracy figure is not.

### The pitfalls, with frequencies, because they are common

- **Sampling bias — partly present in 90% of surveyed papers.**
- **Data snooping — 73%.**
- **Inappropriate performance measures — over 50%.**
- **Lab-only evaluation** that never meets real-world diversity.
- **Threat models that ignore adversarial manipulation.**
- **Benchmark overfitting, dated datasets, concept drift.**

One number makes the leakage risk concrete: a single controlled violation — fitting
a transform globally instead of per fold — **raised F1 by 0.28, larger than any
real effect measured in that study.** Whatever we measure, a methodology error can
easily exceed it.

### Overhead is quantifiable, and it justifies a Section 1 rule

Per-hit cost of an empty probe, single core:

| Mechanism | Cost |
|---|---|
| `tp_btf` (BTF raw tracepoint) | ~15 ns |
| `fentry`/`fexit` (BPF trampoline) | ~24 ns |
| tracepoint | ~63–99 ns |
| **kprobe** | **~137 ns** |
| **kretprobe** | slower still — a trap on both entry and return |
| **uprobe** | worst by far, two context switches, up to ~200% under I/O load |

The sources' standing recommendation is **`tp_btf` > tracepoint > `fentry`/`fexit`
> kprobe, and no uprobes on hot paths.**

**This converts Section 1's rule 1 from a preference into a measurement.** "Tracepoints
first; kprobes only where there is no alternative" now has a price on it, and the
price of the alternative is roughly 2–9× per hit.

Two consequences for the current design:

- **The design is kretprobe-heavy**, and kretprobes are the expensive variant of
  the expensive mechanism. Section 4's poison-at-entry and Section 5's
  poison-at-return both sit there.
- **Section 5 hooks a helper that legitimate tools call system-wide.** The
  overhead question flagged there is now quantified and is the likeliest place
  this design becomes unusable on a busy host.

### No standard harness exists

Reported overhead figures across the literature are described as
**order-of-magnitude and hardware-dependent**, with no cross-target, low-observer-effect
harness built as of 2025–2026. So our numbers are ours alone and mean nothing
without the machine and configuration attached to them — which is what the
"retain commands, configurations and logs" requirement is for.

The statistical practice recommended: **permutation testing (10,000 resamples,
p=0.01), three gates — significance, minimum absolute effect, and a ~5% noise
floor — single-tenant pinned execution, and at least two data points per metric
per series.** Single-run numbers are not evidence.

### The observer effect can invalidate the thing being measured

Documented consequence: instrumentation overhead can prevent exploits that depend
on tight race conditions from running at all (given as CVE-2022-46395), and can
introduce Heisenbugs.

**A sensor heavy enough to change the collector's behaviour invalidates its own
measurements** — the detection rate would describe a collector we perturbed, not
the one that exists. This belongs in the threats to validity.

## Novelty assessment so far

| Claim | Status after review |
|---|---|
| Combining coverage, session correlation and tiered warnings | Existing defensible contribution, unchanged |
| Detecting `/proc/kcore` access | **Not novel** — Tracee TRC-1021 |
| Detecting kernel module export at `kernel_write` / `kernel_sendmsg` | **Prior art found — downgraded.** Tracee ships a `__kernel_write` kprobe/kretprobe event for rootkit detection. The hook is not a contribution |
| Deceptively poisoning acquisition output | **Related work exists** (DecMS, MAYAVI); the specific software/kernel/acquisition-targeted claim appears distinct |
| Concealing the sensor | **Established technique** with a published counter (cross-view); not a contribution, and a liability if done partially |
| Attributing a runtime action to a kernel module | **No prior art found**; prior art is inventory-based. Needs fuller verification |
| Session-root grouping for attribution | **Not novel** — a weaker reimplementation of audit `auid`/`ses` |
| Deceptive response at the export boundary | **No prior art found** for this pairing; unchanged from Finding 6 |
| Detecting the act of acquisition itself | **Appears to be an open area.** Prior art is evasion *of* or hiding *from* acquisition. Needs fuller verification |
| Canary content in RAM to confirm acquisition | **Mechanism is prior art** (US20150381655A1, DCEPT); only the target differs |
| Threshold tuning as the classification basis | **Not a novelty question** — the base-rate result says it does not work |
| Detecting malicious eBPF generally | **Established area** — shipping tooling (Tetragon, Falco, Elastic) and academic detectors (BPFFlow). Not a contribution |
| Detecting eBPF as a **memory-acquisition** vector specifically | **No prior art found.** Existing eBPF detection targets rootkits, persistence and privilege escalation, not acquisition. Needs fuller verification |
| Stride shape as the acquisition signal (uniform 2 MiB direct-map walk) | **No prior art found.** Appears distinct from volume-based approaches, and from the base-rate problem |

The honest headline: our strongest novel claim looks like the **pairing** of
kernel-export detection with a deceptive response, not any single element.

## Sources

- LEMON: [ScienceDirect](https://www.sciencedirect.com/science/article/pii/S2666281726000028) · [DFRWS PDF](https://dfrws.org/wp-content/uploads/2026/03/LEMON-A-universal-eBPF-based-volatile-memory-acq_2026_Forensic-Science-Inte.pdf) · [EURECOM PDF](https://s3.eurecom.fr/docs/dfrwseu26_oliveri.pdf) · [code](https://github.com/eurecom-s3/lemon/)
- Tracee `proc_kcore_read`: [documentation](https://aquasecurity.github.io/tracee/v0.23/docs/events/builtin/signatures/proc_kcore_read/)
- Hidden modules, cross-view: [Nagy et al. DFRWS US 2025 PDF](https://www.crysys.hu/~rnagy/publications/files/Nagy2025DFRWSUS.pdf) · [ScienceDirect](https://www.sciencedirect.com/science/article/pii/S2666281725000678) · [Volatility 3 hidden_modules](https://volatility3.readthedocs.io/en/revert-1566-develop/volatility3.plugins.linux.hidden_modules.html) · [nitara2](https://github.com/ksen-lin/nitara2) · [LKM-Rootkit-Detector](https://github.com/ZTMY0/LKM-Rootkit-Detector)
- kprobe concealment: [KernelSU-Next issue #302](https://github.com/KernelSU-Next/KernelSU-Next/issues/302) · [Elastic Security Labs, Linux rootkits](https://www.elastic.co/fr/security-labs/linux-rootkits-1-hooked-on-linux) · [FIRST Amsterdam 2025, Linux Rootkits](https://www.first.org/resources/papers/amsterdam25/FIRST_Amsterdam_2025_Linux_Rootkits.pdf)
- Export detection: [Cross-Layer Telemetry (netdevconf)](https://netdevconf.org/0x16/papers/25/paper.pdf) · [FG-RCA](https://mdpi-res.com/d_attachment/IoT/IoT-07-00003/article_deploy/IoT-07-00003.pdf)
- Deception: [DecMS](https://www.cerias.purdue.edu/assets/symposium/2016-posters/0C6-886.pdf) · [Gutierrez thesis](https://engineering.purdue.edu/dcsl/publications/thesis/2017/thesis_chris_gutierrez.pdf) · [MAYAVI](http://www2.seas.gwu.edu/~GuruV/glsvlsi23.pdf) · [ForensicGuard](https://zenodo.org/records/20830110)
- eBPF rootkits, ATT&CK mapping: [Cylab](https://cylab.be/publications/90/download/2026-analyzing-ebpf-rootkits-through-the-mitre-attck-framework.pdf)
- Attribution, whole-system provenance: [Hi-Fi (ACSAC 2012)](https://dl.acm.org/doi/abs/10.1145/2420950.2420989) · [provenance survey](https://ar5iv.labs.arxiv.org/html/2107.01678)
- Attribution, causality: [Backtracking Intrusions (TOCS 2005)](https://dl.acm.org/doi/epdf/10.1145/1047915.1047918) · [multi-host causality](https://dev.ndss-symposium.org/wp-content/uploads/2017/09/Enriching-Intrusion-Alerts-Through-Multi-Host-Causality-Morley-Mao.pdf)
- Attribution, audit identity: [SUSE security guide](https://documentation.suse.com/zh-cn/sles/15-SP4/pdf/book-security_zh_cn.pdf) · [Red Hat security hardening](https://docs.redhat.com/zh-cn/documentation/red_hat_enterprise_linux/9/pdf/security_hardening/red_hat_enterprise_linux-9-security_hardening-en-us.pdf) · [reading audit logs during an intrusion](https://linuxsecurity.com/howtos/learn-tips-and-tricks/read-audit-logs-linux-intrusion)
- Attribution, namespaces and containers: [CLARION (USENIX Sec 2021)](https://www.usenix.org/system/files/sec21-chen-xutong.pdf) · [PACED (IC2E 2022)](http://www.csl.sri.com/users/gehani/papers/IC2E-2022.PACED.pdf)
- Attribution, worker and task traps: [probe_kthread_data](https://android.googlesource.com/kernel/msm/+/cd42d559e45e3563c74403e453f8954b593db69d%5E%21/include/linux/kthread.h) · [ftrace workqueue tracer fix](https://gitlab.arm.com/linux-arm/linux-iv/-/commit/c3ffc7a40b7e94b094efe1c8ab4e24370a782b65) · [rss_stat PF_KTHREAD](https://lkml.org/lkml/2026/2/19/1119) · [perf PF_USER_WORKER](https://lkml.org/lkml/2026/1/26/1266) · [io_uring req identity](https://lkml.org/lkml/2022/7/27/942)
- LSM limits: [Tracee issue #2392](https://github.com/aquasecurity/tracee/issues/2392) · [Datadog eBPF troubles](https://lpc.events/event/17/contributions/1582/attachments/1328/2673/Troubles%20and%20Tidbits%20from%20Datadog%E2%80%99s%20eBPF%20Journey%20v2.pdf) · [hook ordering](https://www.virusbulletin.com/uploads/pdf/conference/vb2025/papers/Evading-in-plain-sight-how-adversaries-beat-user-mode-protection-engines-for-over-a-decade.pdf)
- Module attribution: [Volatility check_modules](https://www.enisa.europa.eu/topics/training-and-exercises/trainings-for-cybersecurity-specialists/online-training-material/documents/advanced-artifact-handling-toolset) · [hidden module analysis (Nagy thesis)](https://www.crysys.hu/publications/files/setit/thesis_bme_Nagy21msc.pdf)
- Classification, base rate and thresholds: [low-and-slow exfiltration](https://www.indjcst.com/archiver/archives/detecting_low_and_slow_data_exfiltration_a_behavioural_and_cumulative_signal_approach_to_identifying_slow_moving_data_extraction.pdf) · [DNS exfiltration heavy hitters](https://ar5iv.labs.arxiv.org/html/2307.02614) · [per-asset baselines](http://tenzir.com/blog/per-asset-baselines-for-detection-over-streaming-ocsf.md) · [query misuse detection / base-rate fallacy](https://github.com/samyama-ai/dbms_research/blob/fa2f8afb108c38b9564e8a0c8cf1a2d4624437a4/topics/23-database-security/query-misuse-detection.md)
- Canaries in memory: [US20150381655A1](http://patentimages.storage.googleapis.com/e0/fc/79/aaef736778be90/US20150381655A1.pdf) · [DCEPT](https://github.com/leezp/dcept) · [honeytokens under shared memory](https://arxiv.org/html/2608.11436v1)
- Export boundary, LiME source: [`src/disk.c`](https://github.com/504ensicsLabs/LiME/blob/master/src/disk.c) · [`src/tcp.c`](https://github.com/504ensicsLabs/LiME/blob/master/src/tcp.c) · [Debian packaging, `disk.o`/`tcp.o` split](https://sources.debian.org/data/main/l/lime-forensics/1.7.5-1~bpo8%2b1/doc/README.md)
- Export boundary, prior art on the hook: [Tracee `__kernel_write` event](https://aquasecurity.github.io/tracee/dev/docs/events/builtin/man/misc/__kernel_write/) · [Tetragon `monitor-kernel-modules` and the BPFENCE paper](https://export.arxiv.org/pdf/2609.13930) · [synguard / synapse_kmod on reactive vs synchronous enforcement](https://github-wiki-see.page/m/velle999/SYNAPSE/wiki/synguard-and-synapse_kmod)
- Export boundary, the leak window: [CloudTaser tier-2 enforcement](https://docs.cloudtaser.io/security/tier2-enforcement/)
- Our own detectability as kprobe users: [Splunk "Cisco Isovalent – Kprobe Spike"](https://raw.githubusercontent.com/splunk/security_content/refs/heads/develop/detections/endpoint/cisco_isovalent___kprobe_spike.yml) · [Linux kernel forensics, kprobe abuse](https://bbs.kanxue.com/upload/attach/202007/767964_J5AKCEMWBFUQ655.pdf) · [eBPF rootkits, MITRE ATT&CK mapping](https://cylab.be/publications/90/download/2026-analyzing-ebpf-rootkits-through-the-mitre-attck-framework.pdf)
- Correlation of read to send, patented: [US20240086558A1](https://patents.google.com/patent/US20240086558A1/en)
- The countermeasure against our deception: [Latzo, Palutke & Freiling, A universal taxonomy and survey of forensic memory acquisition techniques](https://doi.org/10.1016/j.diin.2019.01.001) · [viability of memory forensics in compromised environments](https://d-nb.info/1076120490/34) · [Palutke, countering anti-forensics with virtualization](https://net.cs.uni-bonn.de/fileadmin/user_upload/boes/Oberseminar/2021_palutke.pdf)
- Acquisition-side prior art: [Ratcliffe et al. 2022](https://researchr.org/publication/RatcliffeBOZ22/references) · [Styx (DFRWS EU 2018)](https://dfrws.org/sites/default/files/session-files/2018_EU_paper_styx-countering_robust_memory_acquisition.pdf) · [memory layout verification](https://www.mdpi.com/2079-9292/10/12/1380) · [SoK: Anti-Forensics Evolution (DFRWS US 2026)](https://dfrws.org/wp-content/uploads/2026/04/DFRWS_USA_2026_Camera_Ready_Paper_78.pdf) · [viability of memory forensics in compromised environments](https://d-nb.info/1076120490/34)
