# volatile-tripwire — project briefing

**A self-contained explanation of what this project is, why it is built the way
it is, what happened when it was tested against real tools, and what is still
wrong with it.**

Written to be handed to someone — or to an AI assistant — who needs to
understand and explain this project without having watched it being built.
Everything needed is in this one file. The source code is a separate upload
(`CODE-BUNDLE.md`); you do not need it to explain the concepts, only to discuss
the implementation.

Last updated: 2026-09-15. Status: working, deployed and tested on an Ubuntu
EC2 instance. Several known gaps, listed at the end, deliberately not yet
fixed.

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

The response is deliberately **log-only and non-destructive**. This is a
detection proof of concept. It never blocks, kills, deletes, or interferes.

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

> This concept has a hole in it, which is section 8. It is true *for programs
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

| Category | Hit when |
|---|---|
| **Memory** | Coverage ≥ 0.80 of any single target's real extent |
| **Processes** | Breadth ≥ 0.70 of running processes **and** at least one sensitive artifact, **or** sensitive artifacts on ≥ 20 processes |
| **Network** | ≥ 2 protocol tables read, **or** any `sock_diag` dump |

Then: **fire when ≥ 2 of the 3 categories are hit by one actor.** `--sensitive`
lowers that to 1.

### Why two

One category alone is ambiguous — plenty of legitimate software does exactly
one of these things all day. Doing *several* within the same minute is what
collection looks like and what single-purpose software does not do.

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

---

## 7. How it watches — the technology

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

## 8. What was actually tested, and what happened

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
(see section 10, item 3); the original assessment that it was structurally
impossible was wrong.

### The key tension these tests expose

| | Categories touched | Default (2 of 3) | `--sensitive` (1 of 3) |
|---|---|---|---|
| AVML — real acquisition | memory only | missed | caught |
| needrestart — routine | process only | silent | false alarm |

Neither setting is right. They fail in opposite directions. This is not
fixable by adjusting a number — it requires treating the categories as having
different evidential weight (section 10, item 1).

---

## 9. Known limitations

State these plainly; a tripwire whose gaps are unknown is worse than none.

1. **Kernel-module acquisition is not detected** (LiME). Structural, and the
   central assumption's blind spot. Closable — see section 10.
2. **Slow acquisition evades it.** Judgement is over a 60-second window; 10%
   every ten minutes never accumulates.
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

---

## 10. Proposed enhancements — NOT BUILT

Listed in the order they would be worth doing. None of this is implemented.

**1. Split signals into strong and weak.** Whole-machine memory capture fires
alone; everything else still needs two categories. Fixes both the AVML miss and
the needrestart false positive simultaneously. Small, high confidence, provable
against both real tools.

**2. Lower the memory threshold from 0.80.** AVML cleared it by 0.006.

**3. Watch the exits, not just the entrances.** Hook the kernel's file-write and
network-send functions and measure how much leaves in one burst against RAM
size. This closes the LiME gap: a kernel module never *reads* through a watched
interface, but it must still push the data out somewhere. LiME's dump was
1.5 GB on a 2 GB machine. Medium size, untested, and the most valuable item
here.

**4. Check where a loaded module came from.** Normal modules live in
`/lib/modules/<kernel>/`; LiME's came from a home directory. Small. Proves odd
code loaded, not that memory was taken.

**5. Watch the kernel tainted flag** for out-of-tree/unsigned bits. Small, but
legitimate drivers (NVIDIA, VirtualBox) trip it too.

**6. Warn at startup if the kernel is already tainted.** Covers the window
before the tool started. On the test machine it would immediately report that
unvouched code had been loaded and `lime` was still resident. Tiny.

**7. Always record module loads.** They currently leave no trace whatsoever
unless something else fires. Tiny.

**8. Address the slow-acquisition gap.** No approach chosen; options are a
longer window or a slow-moving cumulative total.

### Considered and declined

- **Active alerting** (login banner, phone push). The tool records; nothing
  notifies. Declined for now.
- **Removing the bcc dependency** via CO-RE/libbpf. Would remove the runtime
  compiler requirement and one class of portability bug. Declined — the brief
  specified bcc.

---

## 11. Layout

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
│   ├── namespaces.py    per-category evidence and scoring rules
│   ├── engine.py        sliding window, trigger logic, event records
│   └── response.py      pluggable response hook + JSONL/stdout implementations
├── tests/test_logic.py  55 tests of the pure logic, runnable anywhere
├── selftest.py/.sh      exercises each category to validate the plumbing
├── install.sh           installs to /opt, /usr/local/bin, systemd, logrotate
└── packaging/           .deb builder, systemd unit, logrotate config
```

Design documents live in `docs/superpowers/specs/`. The README covers
installation and operation.

---

## 12. Glossary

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
