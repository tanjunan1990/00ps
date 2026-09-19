# volatile-tripwire — project briefing

**A self-contained explanation of what this project is, why it is built the way
it is, what happened when it was tested against real tools, and what is still
wrong with it.**

Written to be handed to someone — or to an AI assistant — who needs to
understand and explain this project without having watched it being built.
Everything needed is in this one file. The source code lives alongside it in
`volatile-tripwire/`, and `docs/make-code-bundle.sh` will gather it into a
single `CODE-BUNDLE.md` for uploading; you do not need that bundle to explain
the concepts, only to discuss the implementation.

Last updated: 2026-09-16. Status: working, deployed and tested on an Ubuntu
EC2 instance against real acquisition tools. Several known gaps, listed at
the end, deliberately not yet fixed.

---

## 1. What problem this addresses

Some evidence on a computer exists only while the power is on:

- the contents of **memory** — passwords, encryption keys, decrypted documents,
  what programs are actually doing
- the set of **running programs**
- the set of **open network connections**

Cut the power and it is gone permanently. Anyone who wants it must therefore
take it *from a running machine*. In forensics this is called **live
acquisition**.

The question this project answers is:

> **Can a running machine notice that its volatile data is being harvested,
> while it is happening, without being told in advance what tool is doing it?**

This matters in both directions. An investigator should know their acquisition
may be observed and recorded. A machine's owner would very much like to be told
that someone just copied all of memory — which is also exactly what an attacker
harvesting credentials looks like.

The response is deliberately **log-only and non-destructive by default**. This
is a detection proof of concept: it never blocks, kills, or deletes. One
opt-in exception exists — `--throttle`, which reversibly slows an unrecognised
program that opens a rare memory interface (section 7.4). It is off unless
explicitly requested, so the default behaviour matches the original principle
exactly.

---

## 2. Why the obvious approach fails

The instinctive design is a blocklist: *if someone runs LiME or AVML, alarm.*

That fails immediately. Rename the binary. Write your own in fifty lines. Use
something nobody has published. A list of tool names is a list of things you
already knew about, and it is worth nothing against anything else.

**So this tool never looks at what a program is called.** There is a unit test
(`TestNoSelfTestCoupling`) that fails the build if a tool name ever appears in
the detection path, and a second one that fails if the detector ever references
its own self-test. Those tests exist to keep a future maintainer honest: the
moment detection depends on a name, the whole claim of the design collapses.

---

## 3. The three core concepts

Everything else follows from these. If you can explain these three, you can
explain the tool.

### Concept 1 — the interfaces are finite

To copy memory, a program **must** ask the kernel for it, and there are exactly
four ways to do so:

```
/dev/mem      /dev/crash      /proc/kcore      /proc/<pid>/mem
```

Not "the common ones" — the complete set. The same is true of the other two
categories: process information comes from `/proc/<pid>/…`, and connection
state comes from `/proc/net/…` or from a kernel interface called `sock_diag`.

So rather than guessing who might be an acquirer, **watch the interfaces**. It
does not matter what the program is called, because it cannot get the data any
other way.

> This concept has a hole in it, which is section 9. It is true *for programs
> running in user space*. Code running inside the kernel is already past the
> interfaces.

### Concept 2 — completeness is the signature

Ordinary software touches these interfaces constantly. A system monitor reads
the process list. A crash handler reads memory. A health check reads the
connection table. Alarming on *access* would alarm every second.

Acquisition differs in one measurable way: **it takes all of it.** That is what
acquisition means — a partial copy of memory is useless as evidence.

So the tool does not ask "did you access this?" It asks **"what fraction of it
did you take?"**

This is the central move of the whole design, and the one worth emphasising:
it converts a judgement about *intent*, which software cannot make, into
arithmetic about *completeness*, which it can.

**But completeness can only speak late** — by the time the fraction is large
the copying is finished. So a second question is asked alongside it, and that
one is answerable almost immediately: **"is this on track to take everything?"**
See section 6.5.

### Concept 3 — a fraction needs a true denominator

"You read 2 GB" means nothing alone. 2 GB out of what?

So for every target the tool first establishes the real size:

| Target | How the true size is found |
|---|---|
| `/dev/mem`, `/dev/crash` | Sum of the `System RAM` ranges in `/proc/iomem` |
| `/proc/<pid>/mem` | Sum of that process's mapped regions from `/proc/<pid>/maps` |
| `/proc/kcore` | Parsed from kcore's own ELF program headers |

The apparent file size is **never** used, because it is meaningless for all
four.

`/proc/kcore` is where the real difficulty lives, and it is worth understanding
because it is the part most likely to be got quietly wrong.

---

## 4. The `/proc/kcore` problem (the hardest part)

`/proc/kcore` presents the kernel's *virtual* address space as an ELF file. It
appears to be hundreds of terabytes, and almost all of that is empty — unbacked
regions that read as zeros.

Three ways to get this wrong:

1. **Measure against the apparent size.** Someone who takes literally all of
   memory scores a coverage of about 0.00001%. Useless.
2. **Pick the largest segment inside kcore and call it RAM.** On x86-64 the
   largest segment is the *vmalloc* region — a 32 TiB window that dwarfs actual
   memory. Wrong segment.
3. **Score candidate memory layouts by how much RAM they appear to cover.** This
   is subtler and it was an actual bug during development. Any guess that drags
   that 32 TiB segment over the RAM ranges "covers" all of RAM — a blanket that
   large covers everything wherever you put it — so a wrong answer ties with the
   right one and whichever was tested first wins.

What it actually does:

The kernel keeps a 1:1 map of physical memory at some virtual address. So for
segments belonging to that map, `virtual = physical + K` for a single constant
`K`. Modern kernels randomise `K` at boot (a security feature called KASLR), so
it cannot be hardcoded.

The tool recovers `K` from the data itself. Every pairing of a segment with a
memory range is a hypothesis for `K`. Each hypothesis is scored — but a segment
only counts if it lands **entirely inside** real memory, not merely overlapping
it. A genuine memory segment does that by construction. The vmalloc blanket
never can, because it is far larger than the memory it would have to fit
inside. That one change makes the right answer win unambiguously.

If no hypothesis explains at least 90% of memory, the tool **refuses to guess**
— it prints a loud `DEGRADED` warning and says its kcore numbers cannot be
trusted. A wrong model is worse than an admitted unknown.

**On the test machine this worked:** RAM is 1.94 GiB, and the tool
independently derived 1.94 GiB of real content inside kcore across 4 chunks,
recovering `PAGE_OFFSET = 0xffff8f0b80000000` — a randomised value, not the
textbook default.

---

## 5. Two more problems, and their solutions

### Counting bytes without double-counting

A program reading memory does not proceed neatly front to back. It jumps
around, re-reads, skips gaps, and may use system calls that specify an explicit
position rather than reading sequentially.

The tool tracks **which byte ranges** have been taken, as a merged set of
intervals — like a photocopier logging page numbers rather than counting sheets
fed. Copy page 5 twice, it counts once. Read backwards, the total is identical.
Read 1–100 then 101–200 and the two merge into one range of 200, so a
sequential reader costs one entry rather than millions.

Every range is clipped to the real content first, so the fraction can never
exceed 100% no matter what is read.

### Attributing to the right actor

Real collection is not one program. It is a script that runs several small
tools — one for memory, one for the process list, one for connections — each
alive for a second or two.

Counted individually, you see three harmless programs, none of which did enough
to be suspicious. **The collection hides in the gaps between them.**

So the tool tracks process lineage and attributes all activity to the **nearest
session-leader ancestor** — roughly, the login session or the command the user
actually typed. One session, one actor.

The lineage map is maintained inside the kernel, and every event is stamped with
the actor at the moment it happens, so a helper that exits three milliseconds
later is still attributed correctly. `setsid` is also hooked, because otherwise
every SSH login inherits the parent SSH daemon's identity and all concurrent
users merge into one actor.

---

## 6. The decision rule

Over a sliding 60-second window, per actor:

| Category | Hit when | Weight |
|---|---|---|
| **Memory** | Coverage ≥ 0.80 of any single target's real extent | **2** if the target is whole-machine (`/dev/mem`, `/dev/crash`, `/proc/kcore`), else 1 |
| **Processes** | Breadth ≥ 0.70 of running processes **and** at least one sensitive artifact, **or** sensitive artifacts on ≥ 20 processes | 1 |
| **Network** | ≥ 2 protocol tables read, **or** any `sock_diag` dump | 1 |

Then: **fire when the weight reaches 2.** `--sensitive` lowers that to 1.

### Why two, and why memory is worth two on its own

One category alone is usually ambiguous — plenty of legitimate software does
exactly one of these things all day. Doing *several* within the same minute is
what collection looks like and what single-purpose software does not do.

The exception is taking **all of physical memory**. That is not a hint of
acquisition, it *is* acquisition, and it needs no corroboration. Requiring a
second category is precisely what missed AVML in testing (section 9), because a
memory dump only ever hits memory. Weighting it at 2 fixes that case without
touching the others: a broad process sweep is still worth one and still stays
silent alone, which is what keeps `needrestart` quiet.

This is the "strong and weak signals" split that section 11 listed as the most
valuable small change, and it resolves the tension in the table at the end of
section 9 — a tension that no single threshold value could fix.

### The deliberate asymmetry in the process rule

Per-process artifacts are split into two tiers:

- **Routine:** `stat`, `statm`, `status`, `cmdline`
- **Sensitive:** `environ`, `maps`, `smaps`, `fd/`, `exe`

Reading *names* across every process is what `ps` does. Reading *environment
variables and memory layout* across every process is not. Breadth alone never
fires — there must be at least one sensitive artifact in the mix. This exists
specifically so a metrics collector reading `/proc/<pid>/stat` for everything
scores 100% breadth and still stays silent.

`cmdline` is classified routine, not sensitive, despite being private-ish,
because plain `ps` reads it for every process on the machine.

### 6.5 Measuring the shape, not just the total

Coverage answers *how much has been taken*, which cannot be answered early. On
the test machine a full dump takes about 390 ms, so an alert at 0.80 lands
after roughly 310 ms of it is already copied. Accurate and useless.

So the reads are also judged on their **shape**, which is visible within the
first few megabytes:

- are they **contiguous and forward-moving** — a few large runs, not thousands
  of scattered pokes?
- are they **sustained** at a rate that would consume the whole target quickly?

A debugger reads small regions and stops. A profiler samples. A crash handler
takes one region. None of them stream a memory device end to end at line rate.

**The rate bar is a projection, not a number.** Hardcoding "100 MB/s is
suspicious" would be wrong on a machine of a different size. What is asked
instead is: *at the current rate, would this consume the target's entire real
extent within the window?* That scales itself — roughly 35 MB/s on the 2 GiB
test box, roughly 8.5 GB/s on a 512 GiB server, with no threshold changed
between them.

**Why this does not cost specificity.** Detecting earlier normally means
accepting more false positives. Here the filter changed axis rather than
loosening: the legitimate partial readers that the 0.80 threshold exists to
exclude fail the run-count and projection tests too, however many bytes they
eventually read. Something reading 90% of a target in ten thousand scattered
reads over fifty seconds trips the completeness rule and not this one. Both
answers are right; this one also catches the dump at 3%.

It applies to the three whole-machine doors only. Reading all of *one
process's* memory is what a debugger or a checkpoint tool does routinely, so
that stays with the completeness rule.

**The plumbing was already there.** The kernel half coalesces contiguous reads
and reports every 4 MiB, and userspace holds the event 0.08 ms later. So the
judgement runs about 500 times across a full dump and is pure arithmetic each
time. Nothing in the kernel needed to change for this; the decision rule was
simply looking at the wrong quantity, one second too late.

**What it gives up, stated plainly.** A burst ends after two seconds of
silence, and the projection rejects anything not on track to finish quickly. An
actor who reads slowly, or pauses every couple of seconds, defeats this tier
completely. It buys earliness against fast acquisition and takes nothing away
from the completeness rule, but it does not extend cover to the patient case.

### 6.6 Closing the quiet door into the same data

The read accounting watches `read`, `readv`, `pread64` and `preadv`. Bytes can
also leave a tracked file descriptor through `splice`, `sendfile` and
`copy_file_range`, which issue **no read syscall at all** — so a dump written
that way was invisible to the byte accounting, and therefore to both rules.

This is the same class of gap `sock_diag` was for the connection tables, and it
becomes a more attractive route precisely because the read path is now watched
more closely. All three are now probed, feeding the same accounting: each takes
an optional offset pointer, and when it is non-NULL the kernel leaves the file
position alone, which is exactly `pread` semantics.

Tested on the box (section 9), **`splice` was a genuinely open hole and is now
closed.** The other two turn out not to be usable against a memory target on
this kernel — `sendfile` returns `EOVERFLOW` at kcore's high file offsets and
`EINVAL` on `/dev/mem`. Their probes are kept because they cost nothing and use
the same code path, but the honest claim is one hole closed, not three.

---

## 7. The rare-door allowlist, and the throttle

Added after the original design, in response to a gap the testing exposed:
the completeness rule can only speak once most of the damage is done.

### 7.1 Why three interfaces can have an allowlist and the others cannot

Two of the three categories are busy. Dozens of legitimate programs read
`/proc` and the network tables; a list of everything permitted to would be
endless and instantly stale.

But `/dev/mem`, `/dev/crash` and `/proc/kcore` are different in kind. On a
normal system **essentially nothing opens them at all.** They are fire exits:
always present, almost never used.

That rarity makes a question viable here that is hopeless elsewhere — *do I
recognise this program?* So the allowlist covers **only those three**, and the
process and network categories keep the completeness logic unchanged.

### 7.2 Identity is the executable, not the name

A program's name proves nothing: `comm` is 15 characters and freely set, and
the command line is whatever the process claims. Both are attacker-controlled.

So the tool asks the kernel which file is actually executing —
`/proc/<pid>/exe`, which the process cannot forge — and takes the SHA256 of
its contents.

**Both the path and the hash must match**, because each alone is defeated:

| Checking only | Defeated by |
|---|---|
| the hash | copying the trusted binary somewhere else and running it there |
| the path | overwriting the file at that path with something else |

Unidentifiable executables **fail closed**. A program that cannot be
identified while opening `/dev/mem` is more suspicious than a merely
unrecognised one, not less.

### 7.3 Three tiers

|  | **Early warning** | **In progress** | **Alert** (original) |
|---|---|---|---|
| Asks | do I recognise this program? | is this on track to take everything? | how much was actually taken? |
| Fires on | an unrecognised program *opening* a rare door | the shape of the read, a few MB in | completeness thresholds crossed |
| Bytes taken so far | possibly none | ~1–3% | ~80% |
| Latency | ~0.08 ms after the open | ~10 ms into a dump | after the evidence accumulates |
| Response available | log, optionally throttle | log | log |
| Evaded by | being allowlisted | reading slowly or scattered | reading under 80% |
| False-positive source | an unrecognised but legitimate tool | none observed | the `needrestart` case |

The original 80%/70% correlation rule is **untouched** in what it measures; only
its weighting changed (section 6). The two earlier tiers sit in front of it. Setting `flag_unallowlisted_rare_door: false` restores the
previous behaviour exactly. Being on the allowlist exempts a program from the
early flag only — it is still measured against completeness like anything else.

### 7.4 The throttle, and the three mechanisms that do not work

The intent was to *slow down* an unrecognised actor, not block it. Most of the
obvious routes turn out to be unavailable, and establishing that is itself a
result worth reporting.

**BPF-LSM: present, compiled in, and silently inert.** `CONFIG_BPF_LSM=y`, but
`bpf` is absent from the active LSM stack
(`lockdown,capability,landlock,yama,apparmor,ima,evm`). A program that denies
*every* file open for a test binary was loaded and attached with no error
reported — and the binary ran perfectly normally:

```
program loaded and attached.
  canary exit code : 0
  canary stdout    : 'ip-172-31-11-75'
```

**It attaches successfully and is never consulted.** Building on that without
testing enforcement would have produced a control that appears to work and does
nothing. Enabling it requires a kernel boot parameter and a reboot.

**In-kernel delay is impossible on any kernel.** eBPF has no sleep or delay
helper, because programs must terminate promptly — that is the verifier's core
guarantee, not a configuration option. This is not a limitation of this kernel;
it is the design of eBPF.

**Truncating the returned byte count is unavailable.** `bpf_override_return`
only works on functions explicitly marked error-injectable, and the native
64-bit read entry points are not among them (only 32-bit compatibility
variants appear in the kernel's list).

**Periodic `-EAGAIN` would not behave as backpressure.** `EAGAIN` on a blocking
read of a regular file is not something tools expect; `dd` and AVML treat it as
an I/O error and abort. That is intermittent failure, not slowdown.

### 7.5 What does work: a CPU quota

Memory dumping is a `memcpy` out of kernel memory — CPU-bound, not disk-bound.
So a cgroup v2 CPU quota throttles it directly. Two measurements made the
approach viable:

```
open() -> userspace holding the event   0.08 ms median, 0.56 ms worst
a full memory dump                      ~390 ms
```

The reaction lands 0.02% into the dump, so a userspace response — which is far
easier to reason about and to undo than anything in the kernel — is
comfortably in time.

**Order of operations: throttle first, verify second.** Hashing an executable
takes milliseconds; reacting takes a fraction of one. Verifying first would let
an unrecognised actor run at full speed for the duration of the check. So the
actor is capped the moment the door opens, identified, and released
immediately if allowlisted. A recognised tool loses a few milliseconds.

**It is off unless `--throttle` is passed.** The project's stated principle is
that it observes and does not interfere. A throttle interferes — gently and
reversibly, but it interferes — so the default behaviour is unchanged and the
banner states which mode is active.

**It is not containment.** The actor is root: they can read
`/proc/self/cgroup`, find the quota and move out of it. The honest claim is
that it raises the cost and buys time to observe.

Safety rails: refuses PID 1, kernel threads and the tool itself; expires
automatically; releases everything on exit.

### 7.6 Plain-language display

`--plain` answers four questions — who, what, why, how sure — for someone
reading over your shoulder who does not know the tool's internals. The origin
("a remote SSH login", "a scheduled job") is derived from the same process
family tree that attributes evidence.

**The JSONL log format is unchanged.** This is a view, not a replacement; the
log remains the evidence trail. A unit test fails if jargon such as "breadth",
"coverage" or "lineage" leaks into the plain view.


## 8. How it watches — the technology

**eBPF**, via the `bcc` toolkit: small, kernel-verified programs that run
inside the operating system kernel.

Two reasons this matters:

1. **Complete coverage.** Every file access passes through the kernel. There is
   no opting out and nothing to bypass in user space.
2. **It sits below what it watches.** A tool cannot evade observation by being
   clever above the kernel, because the observation happens beneath it.

**The kernel half only reports facts** — "this actor read these bytes of this
target". No thresholds, no scoring, no names. All judgement lives in the Python
half, in `engine.py` and `namespaces.py`, where it can be read and argued with.
That separation is deliberate: the policy is the part that must be defended, so
it lives where a human can inspect it.

Performance work that was necessary: a 4 GiB sequential dump in 4 KiB reads is
a million system calls. Contiguous reads are therefore merged **inside the
kernel** and reported every 4 MiB, turning a million events into about a
thousand. If the kernel drops events anyway, the tool says so explicitly on
exit — a drop means coverage was under-counted, so a miss becomes possible, and
that is not something to hide.

---

## 9. What was actually tested, and what happened

All on a live Ubuntu EC2 instance, ~2 GiB RAM, kernel 6.17.0-1017-aws.

### AVML (Microsoft's memory acquisition tool) — CAUGHT

```
actor lineage : pid 44836  sudo ./avml acquire memory.lime
worked by     : pid 44837  avml    memory    405 event(s)
HIT memory:
    /proc/kcore   coverage 0.806  (1682567167 of 2086596608 bytes, 2 runs)
```

A real third-party tool, never referenced anywhere in the code, detected purely
by measurement.

**Important finding: it cleared the 0.80 threshold by 0.006.** AVML skipped
about 19% of memory. On a slightly different machine it could fall under the
line and be missed. This is the strongest available argument that the default
threshold is too tight, and it is the kind of thing only a test against a real
tool reveals.

### The built-in self-test — CAUGHT, all three categories

```
coverage 1.000  (2086596608 of 2086596608 bytes, 4 runs)
breadth 1.000   (124 of 124 processes, 124 deep)
network: 6 tables + 1 confirmed sock_diag dump
```

Three separate short-lived helper processes, all correctly attributed to the
single shell that launched them — confirming lineage attribution works.
Coverage of exactly 100% confirms the interval arithmetic is exact, including
across four discontinuous chunks read out of order.

### needrestart (via `apt install`) — FALSE POSITIVE under `--sensitive`

```
namespaces hit : process  (1 of 1 required)
actor lineage  : sudo apt install -y git build-essential linux-headers-...
worked by      : needrestart   process   900 event(s)
breadth 0.985  (133 of 135 processes), 133 deep
```

`needrestart` runs automatically after package installs to determine which
services need restarting. To do that it inspects every running process, reading
`exe`, `environ`, `cmdline`, `status`, `stat` and `cwd`.

That is **structurally indistinguishable from harvesting the process list.**
There is no behavioural way to tell them apart, because behaviourally they are
the same act. Only intent differs, and intent is not visible from the kernel.

Verified: silent under the default 2-of-3 rule, fires under `--sensitive`.

### LiME — NOT CAUGHT

LiME is a kernel module. It is loaded *into* the kernel and copies memory from
the inside, never using any of the four interfaces. Nothing passes the
observation point, so nothing is measured.

Verified separately: loading a kernel module and doing nothing else produces
**no report and no record at all**. The module load is noticed internally but
only ever surfaces as a footnote attached to a report that fired for some other
reason.

**However** — the machine retained three structural traces afterwards:

```
kernel tainted flag = 12288   (bit 12 = out-of-tree, bit 13 = unsigned)
lime still resident in the kernel
loaded from /home/ubuntu/LiME/src/lime-*.ko, not /lib/modules/
```

And LiME's own source uses `kernel_write` and `kernel_sendmsg` to emit the
dump — both of which are observable kernel functions. **The gap is closable**
(see section 11, item 3); the original assessment that it was structurally
impossible was wrong.

### AVML again, against the rare-door allowlist — CAUGHT EARLIER

With the allowlist empty, under **default settings**:

```
[EARLY WARNING] Something is reading this computer's memory
  Who:  program "avml" (PID 123209)
     running: /home/ubuntu/avml-test/avml
     started from an interactive shell session
  What: opened /proc/kcore, the direct window onto the computer's memory
  Why flagged: almost nothing on a normal computer opens this, and this
               program is not on the approved list
  Confidence:  high  (an early warning -- it may not have taken much yet)
```

This fired on the **open**, before AVML had read a single byte — and under the
default 2-of-3 rule, which previously missed AVML entirely.

Adding AVML to the allowlist (`volatile-tripwire --hash ./avml`) and repeating
it produced **zero early warnings**, while leaving it fully subject to the
completeness rule.

### The throttle, against real AVML

```
baseline:            9.19 seconds
with --throttle:    33.77 seconds        (3.7x slower)
```

Afterwards the throttle cgroup was **removed cleanly** with nothing left
capped.

Note the gap between this and the 24x measured on a synthetic pure-read loop.
The difference is honest and instructive: AVML also writes a 2 GB file to
disk, and a CPU quota does nothing about I/O. **You can only throttle the part
that is CPU-bound**, so the effect against a real tool is smaller than a
microbenchmark suggests.

### The shape rule, against real AVML — CAUGHT AT 3.25% INSTEAD OF 86%

Run 2026-09-18 on the same box. AVML was **added to the allowlist on purpose**,
so the rare-door flag stays quiet and the only thing that can speak is the new
shape rule.

| | Before | After |
|---|---|---|
| First record | none — AVML hit only memory, and memory alone did not fire | **in-progress tier at 0.106 s** |
| Memory taken at that point | — | **3.25%** (67,760,127 of 2,086,596,608 bytes) |
| What was observed | — | 2 unbroken runs, 638 MB/s, projecting 3.27 s to take all of it |
| Confirmed alert | missed entirely | fires at 11.1 s, 86.3% coverage, weight 2 |

Two separate things to notice.

The **in-progress record arrives 105× earlier** than the confirmed one — 0.106
seconds into the read rather than 11.1 seconds.

And the **confirmed alert now fires at all**, which it did not before. That is
the weighting change, not the shape rule: whole-machine memory is worth two, so
it reaches the threshold alone. Under the old flat count this exact run produced
nothing.

Under full default settings all three tiers fire in order: early at the open,
in-progress 102 ms later, confirmed 10.5 s after that.

### The false-positive checks — all four silent

| Case | What it did | Result |
|---|---|---|
| Scattered reader | 400 MB of kcore in random 1 MiB pokes — **6× more than the amount that flagged AVML** | silent |
| Slow sequential reader | 200 MB of kcore, contiguous, at ~5 MiB/s | silent |
| `ps aux` | broad routine process sweep | silent |
| `needrestart` | breadth 1.0, 115 deep pids | silent |

The scattered reader is the important one. It read **six times the volume** that
triggered the alert on AVML and stayed quiet, because volume is not what the
rule measures. That is the specificity claim demonstrated rather than argued —
detecting earlier did not come at the cost of more false alarms.

The `needrestart` check was verified not to be vacuous: the same run under
`--sensitive` fires with weight 1, which proves it did perform the full process
sweep and that the weighting is what keeps it silent at the default.

### The splice bypass — found to be real, then closed

Before this work, `splice()` could move memory out of a watched file descriptor
**without issuing a single `read()` syscall**, so the byte accounting saw
nothing and neither rule could speak. Demonstrated and then caught:

```
64 MiB spliced out of /proc/kcore, zero read() calls
caught by the in-progress tier in 41 ms, at 1.63 GB/s
```

`sendfile` and `copy_file_range` turned out **not** to be usable routes on this
kernel — `sendfile` returns `EOVERFLOW` at kcore's high file offsets and
`EINVAL` on `/dev/mem`. Their probes are kept because they share the same
accounting path and cost nothing, but only `splice` closed a hole that was
demonstrably open, and it is worth saying that rather than implying three.

### The key tension these tests expose

| | Categories touched | Default (2 of 3) | `--sensitive` (1 of 3) |
|---|---|---|---|
| AVML — real acquisition | memory only | missed | caught |
| needrestart — routine | process only | silent | false alarm |

Neither setting is right. They fail in opposite directions. This is not
fixable by adjusting a number — it requires treating the categories as having
different evidential weight.

**This is now fixed.** Weighting whole-machine memory at 2 resolves both rows
at once, and it was verified on the box: AVML fires under default settings,
`needrestart` stays silent under the same settings.

| | Categories touched | Old default | Old `--sensitive` | **New default** |
|---|---|---|---|---|
| AVML — real acquisition | memory only | missed | caught | **caught, at 3.25%** |
| needrestart — routine | process only | silent | false alarm | **silent** |

---

## 10. Known limitations

State these plainly; a tripwire whose gaps are unknown is worse than none.

1. **Kernel-module acquisition is not detected** (LiME). Structural, and the
   central assumption's blind spot. Closable — see section 11.
2. **Slow acquisition evades it, and the in-progress tier makes that gap
   sharper rather than smaller.** Judgement is over a 60-second window; 10%
   every ten minutes never accumulates. The shape rule additionally rejects
   anything not on track to finish quickly, and a two-second pause resets its
   state. So a patient actor defeats both rules. This is the honest cost of
   detecting early and it is not mitigated; a long-horizon accumulator would
   be the answer and is not built.
3. **Deep-inspecting legitimate software causes false positives.** Demonstrated
   with `needrestart`. The 2-of-3 default mitigates it; `--sensitive` restores
   it.
4. **`mmap` is counted optimistically** — mapped extent, not pages actually
   touched. Without it, `mmap` + copy would be a silent hole; with it, someone
   who maps everything and reads one page scores full coverage.
5. **It must be running first.** It cannot score reads that happened before it
   started.
6. **It does not hide.** Anyone who looks will find it and can stop it.
7. **Process IDs can be reused** within a window, causing misattribution.
8. **Per-thread metadata is not classified** (`/proc/<pid>/task/<tid>/…`).
9. **Overhead is not optimised** — a map lookup happens on every read, write and
   open on the system. Clarity was prioritised over speed, by design.
10. **kcore extent derivation is x86-64 oriented**, and degrades loudly rather
    than silently elsewhere.
11. **The throttle is not containment.** The actor is root and can move out of
    the CPU quota in one command. It raises cost and buys observation time; it
    does not stop anyone.
12. **The throttle is weakest where the work is I/O-bound.** Measured 3.7x
    against AVML, which spends much of its time writing to disk, versus 24x
    against pure memory reading.
13. **If the tool dies while a process is throttled**, that process stays
    capped until the quota is removed or it exits. Mitigated by automatic
    expiry and release-on-exit; it is the main operational reason the feature
    is off by default.
14. **The allowlist needs maintaining.** Every legitimate update to an
    allowlisted binary changes its hash and must be re-added, or it starts
    producing early warnings.

---

## 11. Proposed enhancements — NOT BUILT

Listed in the order they would be worth doing. None of this is implemented.

**1. ~~Split signals into strong and weak.~~ BUILT.** Whole-machine memory
capture now carries a weight of 2 and fires alone; everything else stays at 1
and still needs a partner. See section 6. This closes the
recognised-but-malicious case the allowlist could not: a tool on the allowlist
that takes only memory is now reported by the confirmed tier rather than
missed.

**2. ~~Lower the memory threshold from 0.80.~~ ADDRESSED, but not by lowering
it.** AVML cleared 0.80 by 0.006, so the margin was real. Lowering the number
would have been a one-for-one trade — every legitimate partial reader that sat
below the line moves above it. Instead a second question is asked about the
*shape* of the reading, which separates acquisition from legitimate partial
reads at about 3% taken and on a stricter axis than the threshold used. See
section 6.5. The 0.80 threshold itself is unchanged and still the final word on
completeness.

**3. Watch the exits, not just the entrances.** Hook the kernel's file-write and
network-send functions and measure how much leaves in one burst against RAM
size. This closes the LiME gap: a kernel module never *reads* through a watched
interface, but it must still push the data out somewhere. LiME's dump was
1.5 GB on a 2 GB machine. Medium size, untested, and now the most valuable
remaining item.

> Unrelated to this, the `splice`/`sendfile`/`copy_file_range` bypass of the
> read accounting is now closed (section 6.6). That was a hole on the *entrance*
> side, not the exit side, and does nothing for LiME.

**4. Extend the shape rule to `/proc/<pid>/mem`.** Phase 1 covers the three
whole-machine doors only. Harvesting credentials out of another process's
memory is still judged only at 80% coverage plus weight. It needs an extra
discriminator, because gdb, criu and checkpoint tools read that interface
legitimately — most likely the count of distinct target processes, plus whether
the target sits outside the actor's own process family. Small, and the obvious
next step.

**5. A `process_vm_readv` probe.** That syscall reads another process's memory
without opening anything at all, so it is invisible today. Same class of hole
as `splice` was, and it pairs naturally with item 4.

**6. Check where a loaded module came from.** Normal modules live in
`/lib/modules/<kernel>/`; LiME's came from a home directory. Small. Proves odd
code loaded, not that memory was taken.

**7. Watch the kernel tainted flag** for out-of-tree/unsigned bits. Small, but
legitimate drivers (NVIDIA, VirtualBox) trip it too.

**8. Warn at startup if the kernel is already tainted.** Covers the window
before the tool started. On the test machine it would immediately report that
unvouched code had been loaded and `lime` was still resident. Tiny.

**9. Always record module loads.** They currently leave no trace whatsoever
unless something else fires. Tiny.

**10. Address the slow-acquisition gap.** Now the largest hole, and wider
than it was: the in-progress tier deliberately ignores anything not on track to
finish quickly, so a patient actor evades every rule the tool has. The likely
answer is a second, much longer coverage window at a high threshold — cheap,
because the interval sets already merge, and it costs nothing in false
positives since the threshold stays high.

### Considered and declined

- **Active alerting** (login banner, phone push). The tool records; nothing
  notifies. Declined for now.
- **Removing the bcc dependency** via CO-RE/libbpf. Would remove the runtime
  compiler requirement and one class of portability bug. Declined — the brief
  specified bcc.

---

## 12. Layout

```
volatile-tripwire/
├── tripwire.py          entry point: flags, checks, BPF load, main loop
├── bpf/probes.c         the eBPF programs — attribution and fact gathering
├── tripwire/
│   ├── constants.py     values mirrored from probes.c (a test checks they agree)
│   ├── config.py        thresholds, each with its documented rationale
│   ├── intervals.py     merged byte-interval set — the coverage core
│   ├── extents.py       /proc/iomem, kcore ELF parsing, /proc/<pid>/maps
│   ├── lineage.py       actor attribution and identity caching
│   ├── identity.py      executable identity (sha256 of /proc/<pid>/exe) + allowlist
│   ├── throttle.py      cgroup v2 CPU quota; opt-in, reversible, time-limited
│   ├── namespaces.py    per-category evidence and scoring rules
│   ├── engine.py        sliding window, trigger logic, event records
│   └── response.py      pluggable response hook + JSONL/stdout implementations
├── tests/test_logic.py  77 tests of the pure logic, runnable anywhere
├── selftest.py/.sh      exercises each category to validate the plumbing
├── install.sh           installs to /opt, /usr/local/bin, systemd, logrotate
└── packaging/           .deb builder, systemd unit, logrotate config
```

Design documents live in `docs/superpowers/specs/`. The README covers
installation and operation.

---

## 13. Glossary

| Term | Meaning here |
|---|---|
| **Volatile data** | Evidence that exists only while powered on: memory, running processes, network connections |
| **Live acquisition** | Copying volatile data from a running machine |
| **Coverage** | Fraction of a target's real content that one actor read |
| **Extent** | The true size of a target, computed rather than taken from the file size |
| **Actor / lineage** | A process and all its descendants, credited to the session that started them |
| **Breadth** | Fraction of running processes whose metadata was read |
| **Depth** | Whether *sensitive* per-process artifacts were read, not just names |
| **Namespace** | One of the three categories: memory, processes, network |
| **eBPF** | Kernel-verified programs run inside the kernel to observe system behaviour |
| **LKM** | Loadable kernel module — code loaded into the kernel itself |
| **Tainted** | A kernel flag recording that unvouched-for code was loaded |
| **Rare door** | One of the three whole-machine memory interfaces: `/dev/mem`, `/dev/crash`, `/proc/kcore`. Named for how seldom anything legitimate opens them |
| **Allowlist** | Programs permitted to open a rare door, identified by path **and** SHA256 of the executable |
| **Early tier** | A warning raised when an unrecognised program opens a rare door, before any completeness threshold is reached |
| **Confirmed tier** | The original alert, raised when the coverage/breadth thresholds are crossed |
| **Throttle** | An opt-in cgroup CPU quota that reversibly slows an unrecognised actor |
| **BPF-LSM** | A kernel facility for making security decisions in eBPF. Compiled in on the test machine but not active, so its programs attach and are never called |
