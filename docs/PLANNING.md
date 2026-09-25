# Planning — simple version

Last updated: 2026-09-25.

This is the plain-language plan. The detailed technical design lives in
`docs/superpowers/specs/`. The rules the project must follow live in
[REQUIREMENTS.md](REQUIREMENTS.md).

## The goal in one sentence

Build a Linux kernel module that notices when someone is copying the computer's
live memory, and feeds them fake data instead of the real thing.

Three parts to that, and all three matter:

1. **Notice it.** Someone is dumping memory.
2. **Name them.** Say who or what did it.
3. **Fool them.** Let the dump finish successfully, but fill it with junk.

Plus one more thing that is not in the requirements doc but was decided on
2026-09-25: **hide ourselves**, so the person dumping memory does not find us
and stop us.

## The plan, in six stages

Do them in this order. Each stage ends with something that demonstrably works.

| Stage | What it is | How we know it works |
|---|---|---|
| **A. The frame** | The skeleton. Hooks, the fake-data engine, the log, the hiding. Everything else plugs into this. | It handles **one** route all the way through: opens `/proc/kcore`, fakes the data, writes a record, unloads cleanly. |
| **B. User-side routes** | Every way an ordinary program can grab memory. | Every route has a test that catches it, plus a test proving normal work is left alone. |
| **C. Kernel-module routes** | The way a hidden kernel module grabs memory. **This is the piece your requirements say is missing today.** | Our own test module tries it and we catch it, in both the "writes to a file" and "sends over the network" versions. |
| **D. eBPF routes** | The modern attack. A tool can dump memory using eBPF **without loading any module at all**, which is how it beats hardened systems. | Our own eBPF dumper tries it and we catch it. |
| **E. Odd routes** | The leftovers — io_uring, kexec, ftrace. | Listed honestly. Some are only *detected*, not faked. |
| **F. Measurement** | Proving the tool actually works, with numbers. | A table of catches vs. misses, measured against targets agreed **before** measuring. |

**Note on a name collision.** "eBPF" means two unrelated things here and they
must not be confused:

- **eBPF as how we build it.** The old userspace POC used bcc and eBPF. **We do
  not.** Our sensor is a kernel module using kprobes and tracepoints.
- **eBPF as the attack.** LEMON (2026) dumps memory through eBPF with no module
  at all. This is a thing done *to* the machine, and it is stage D.

Not building with eBPF does not mean ignoring eBPF as a threat.

## Why this order

- **A first** because it locks in the design. If the tricky decision inside A is
  wrong, everything built after it gets rebuilt.
- **B before C** because B is easier and proves the frame works.
- **C and D are the actual assignment.** If we run out of everything else, these
  are the ones that must be finished. C catches the old attack, D catches the
  current one.
- **F last** because you can only measure a tool that exists.

## Decisions already made

| Decision | What we chose |
|---|---|
| Where it runs | Linux on an x86_64 machine (EC2 for now, a local VM later). Not ARM. |
| How it responds | Fool them, don't block them. The dump must look successful. |
| What it covers | Everything we can list, with the gaps written down honestly. |
| Does it hide | Yes, fully. |
| Deadline | None set, so the requirements decide the scope. |

## Not decided yet

The full list lives in one place: the **Open items** section of
[REQUIREMENTS.md](REQUIREMENTS.md). It is not repeated here, so the two can
never disagree.

The big three, in plain words:

- **How we tell an acquisition apart from normal activity.** The hardest part of
  the project, and the next thing to work out.
- **How far the hiding has to go.** Hiding from `lsmod` alone is exactly what
  gets a hidden module caught.
- **What "success" means**, in numbers, agreed before we measure.

## How we work

Each design section gets a literature check **before** it gets a design, so we
do not invent something that is already published, and do not claim novelty we
cannot support. Findings are recorded in
[LITERATURE-REVIEW.md](LITERATURE-REVIEW.md), and the design decisions and their
reasons in [DESIGN-NOTES.md](DESIGN-NOTES.md).

## What is built today

One thing: **`tripwire_lkm.c` v0.4**, the earlier kernel-module proof of concept.
It watches for userspace dumping and can feed it junk, but it cannot see a kernel
module doing the dumping — which is the whole point of the project. What it does
and does not do is written up in
[IMPLEMENTATION-BASELINE.md](IMPLEMENTATION-BASELINE.md). Nothing new has been
built yet.

## What I need from you

A Linux machine we can load kernel modules on. Nothing can be built or tested
until this exists, because this Mac cannot run the code at all.
