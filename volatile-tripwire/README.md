# volatile-tripwire

A proof-of-concept anti-forensic tripwire for Ubuntu Linux. It detects **live
acquisition of volatile data** — physical memory, the running process set, and
network connection state — and fires a **non-destructive, log-only**
notification when it sees it.

Built with [bcc](https://github.com/iovisor/bcc): Python userspace, embedded C
for the eBPF programs.

```
sudo python3 tripwire.py --foreground
```

Everything it detects gets appended to **`/var/log/volatile-tripwire.log`**.

```
sudo python3 tripwire.py --tail          # pretty-printed
sudo jq . /var/log/volatile-tripwire.log # raw JSONL
```

---

## Table of contents

- [The detection model, in plain English](#the-detection-model-in-plain-english)
- [Install](#install)
- [Uninstall](#uninstall)
- [Running it](#running-it)
- [Reading the log](#reading-the-log)
- [Configuration](#configuration)
- [The rare-door allowlist](#the-rare-door-allowlist)
- [The throttle (opt-in)](#the-throttle-opt-in)
- [Plain-language output](#plain-language-output)
- [Self-test](#self-test)
- [Unit tests](#unit-tests)
- [How it works](#how-it-works)
- [Writing your own response hook](#writing-your-own-response-hook)
- [Assumptions](#assumptions)
- [Known limitations](#known-limitations)
- [File map](#file-map)

---

## The detection model, in plain English

**The tool never looks at what program is running.** No process names, no tool
signatures, no command-line matching. In a real deployment you do not know what
the examiner will use, and any signature list is one `cp /usr/bin/dd
/tmp/x` away from useless.

What it looks for instead is the *shape* of acquisition:

> **systematic, near-complete, read-only enumeration of a volatile namespace by
> a single actor within a short time window.**

There are only so many doors through which volatile data can leave a live host.
The tool watches **the doors**, not the people walking through them.

### Three namespaces, three questions

| Namespace | The doors | The question asked |
|---|---|---|
| **Physical memory** | `/dev/mem`, `/dev/crash`, `/proc/kcore`, `/proc/<pid>/mem` | Did one actor read *nearly all* of the target's real extent? |
| **Running process set** | `/proc/<pid>/*` metadata | Did one actor read metadata for *nearly every process*, and did it read the *sensitive* parts? |
| **Network connection state** | `/proc/net/{tcp,tcp6,udp,udp6,unix,raw}` **and** `sock_diag` netlink | Did one actor sweep *several protocol tables*, or issue a socket dump? |

### Why "coverage" and not "did they open it"

Opening `/proc/kcore` is not interesting. Lots of things do. **Reading 92% of
it** is interesting, because nothing does that except acquisition.

So for each memory target the tool measures a fraction:

```
coverage = bytes read inside the target's real extent / size of that extent
```

The apparent file size is never used — it is meaningless for all four targets.
Real extents come from `/proc/iomem` (physical RAM), `/proc/<pid>/maps` (a
process's mapped memory), and, for `/proc/kcore`, from parsing its own ELF
program headers. See [How it works](#how-it-works) for why kcore needs special
handling.

### Why completeness alone speaks too late, and what is measured instead

Coverage answers "how much was taken". That question cannot be answered early:
by the time the fraction is large, the acquisition is finished and the record
is accurate and useless. On the test machine a full dump takes about 390 ms, so
an alert at 80% lands after roughly 310 ms of it has already been copied.

So a second thing is measured alongside coverage — the **shape** of the
reading, which is answerable within the first few megabytes:

* are the reads **contiguous and forward-moving** — a few large runs rather
  than thousands of scattered pokes?
* are they **sustained** at a rate that would consume the whole target quickly?

A debugger reads small regions and stops. A profiler samples. A crash handler
takes one region. None of them stream a memory device end to end at line rate.

**The rate bar is a projection, not a number.** Hardcoding "100 MB/s is
suspicious" would be wrong on a different-sized machine, so what is asked
instead is: *at the current rate, would this consume the target's entire real
extent within the window?* That scales itself — about 35 MB/s on a 2 GiB box,
about 8.5 GB/s on a 512 GiB server, with no threshold changed between them.

This detects a dump at roughly **3% taken instead of 80%**, and it does so
without loosening the filter: the legitimate partial readers that the 0.80
threshold exists to exclude fail the run-count and projection tests too,
regardless of how many bytes they eventually read.

It applies to the three whole-machine doors only (`/dev/mem`, `/dev/crash`,
`/proc/kcore`). Reading all of *one process's* memory is what a debugger or a
checkpoint tool does routinely, so it stays with the coverage rule.

**What it gives up, plainly:** a burst ends after a couple of seconds of
silence, and the projection rejects anything not on track to finish quickly. An
actor who reads slowly, or pauses every two seconds, defeats this tier
completely. It buys earliness against fast acquisition and takes nothing away
from the coverage rule, but it does not extend cover to the patient case.

### Why one actor means a whole process tree

Real live-response collection is a shell script driving short-lived child
tools — `cat` here, a memory dumper there, something for the sockets. Each
child lives milliseconds and, on its own, crosses no threshold at all. Counting
per-pid would see four unrelated innocents and miss the collection entirely.

So all evidence is attributed to a **lineage root**: the nearest session-leader
ancestor of whatever process did the work. One SSH login is one actor. One cron
job is one actor. The kernel stamps the lineage root onto every event at the
moment it happens, so a child that exits immediately is still counted.

### Why it takes two namespaces to fire — and the one exception

By default the tool fires only when one lineage reaches a **weight of two**
inside the window. Sweeping *across* namespaces is what live response looks
like; a single-purpose monitoring agent stays in its lane. That choice trades
some sensitivity for a much lower false-positive rate.

Weight is not a flat count, because the categories are not equally telling:

| What was hit | Weight |
|---|---|
| Memory, on a **whole-machine** target (`/dev/mem`, `/dev/crash`, `/proc/kcore`) | **2** — fires alone |
| Memory, on one process's `/proc/<pid>/mem` | 1 |
| Running process set | 1 |
| Network connection state | 1 |

Taking *all of physical memory* needs no corroboration — it is the thing being
looked for, not a hint of it. Requiring a second category is exactly what let a
memory-only acquisition pass unreported in testing. Everything else stays at
one, because each has routine explanations and only becomes telling in
combination, which is what keeps a broad-but-legitimate process sweep silent.

Set `memory_whole_machine_weight` to 1 to restore the flat count.

`--sensitive` fires on a weight of one.

### The false positive it is explicitly built to avoid

A metrics collector reads `/proc/<pid>/stat` for every process on the box. That
is 100% breadth. Firing on breadth alone would make every monitoring agent on
Earth a detection.

So breadth only counts when at least one **sensitive** artifact
(`environ`, `maps`, `smaps`, `fd/`, `exe`) is in the mix — and a narrow but
*deep* sweep, dozens of processes' `environ`, counts on its own no matter how
small a fraction of the process table it is. `cmdline` is treated as routine,
not sensitive, because plain `ps` reads it for everything.

---

## Install

### Prerequisites

- Ubuntu (tested target: Ubuntu on EC2), x86_64
- Root
- A kernel with `CONFIG_FTRACE_SYSCALLS` (every stock Ubuntu kernel has it)
- Kernel headers matching the running kernel, **or** BTF at
  `/sys/kernel/btf/vmlinux`

### bcc / bpfcc

```bash
sudo apt-get update
sudo apt-get install -y bpfcc-tools python3-bpfcc libbpfcc \
                        linux-headers-$(uname -r)
```

On EC2, Ubuntu's AWS-tuned kernel sometimes needs the metapackage instead:

```bash
sudo apt-get install -y linux-headers-aws
```

Verify the install before running anything else:

```bash
python3 -c "import bcc; print('bcc ok', bcc.__file__)"
sudo python3 /usr/share/bcc/tools/execsnoop   # ctrl-c after a second
```

> **Virtualenv warning.** `python3-bpfcc` installs into the *system* Python's
> `dist-packages`. If you run the tripwire inside a virtualenv it will not find
> `bcc` unless the venv was created with `--system-site-packages`. Simplest fix:
> do not use a venv.

### Installing it

Three ways, depending on what you want.

#### 1. As a Debian package (recommended)

This is what makes it a real system tool: `apt` owns the files, the bcc
dependency is *declared* rather than documented, `apt remove` cleans up after
itself, and your config in `/etc` is a registered conffile that survives
upgrades.

```bash
cd volatile-tripwire
./packaging/build-deb.sh                          # build it on the target box
sudo apt install ./volatile-tripwire_1.0.0_all.deb
```

You then have a `volatile-tripwire` command on `PATH`, a systemd unit, and
logrotate wired up:

```bash
sudo volatile-tripwire --show-extents     # check the memory maths first
sudo volatile-tripwire --foreground
sudo systemctl enable --now volatile-tripwire
sudo volatile-tripwire --tail
```

The package deliberately does **not** start the service on install — it runs as
root and loads eBPF programs, so that is your decision to make, not the
installer's.

#### 2. With the installer script

Same result without building a package. Installs dependencies, puts the code in
`/opt/volatile-tripwire`, links the command into `/usr/local/bin`, installs the
systemd unit and logrotate config, and finishes by checking the extent maths on
your kernel.

```bash
sudo ./install.sh
sudo ./install.sh --uninstall    # removes everything except config and logfile
```

> The `.deb` installs the command to `/usr/bin` and `install.sh` uses
> `/usr/local/bin`. That is deliberate: `/usr/local` is reserved for what the
> administrator installs by hand, which is exactly what `install.sh` is.

#### 3. Straight from the source directory

No install step at all. Everything works in place.

```bash
sudo python3 tripwire.py --show-extents
sudo python3 tripwire.py --foreground
```

### What gets installed where

| Path | What |
|---|---|
| `/opt/volatile-tripwire/` | the code |
| `/usr/bin/volatile-tripwire` (deb) or `/usr/local/bin/…` (install.sh) | the command |
| `/etc/volatile-tripwire/tripwire.conf` | config, preserved across upgrades |
| `/lib/systemd/system/volatile-tripwire.service` | the service unit |
| `/etc/logrotate.d/volatile-tripwire` | weekly rotation, 52 kept, compressed |
| `/var/log/volatile-tripwire.log` | the evidence. Never removed by uninstall or purge |

The service unit is **not** hardened with `ProtectProc=`, `ProcSubset=` or
`PrivateTmp=`. Every one of those hides exactly the interfaces this tool exists
to watch — it would blind the detector silently rather than fail loudly, which
is the worst possible outcome for a tripwire.

Logrotate sends `SIGHUP` and the tool reopens its logfile. `copytruncate` is
deliberately not used: it loses anything written between the copy and the
truncate, and losing a detection record is the one failure this design will not
accept.

---

## Running it

```bash
sudo python3 tripwire.py --foreground
```

The startup banner prints the logfile path and the exact command to read it.
Leave it running; `ctrl-c` to stop.

### Flags

| Flag | Meaning |
|---|---|
| `-c, --config PATH` | JSON config file (see `tripwire.conf.example`) |
| `-l, --logfile PATH` | Where event records go (default `/var/log/volatile-tripwire.log`) |
| `-w, --window SECONDS` | Sliding burst window (default 60) |
| `--sensitive` | Fire on a **weight of one** instead of two (see [weighting](#why-it-takes-two-namespaces-to-fire--and-the-one-exception)) |
| `-f, --foreground` | Also echo fires to stdout |
| `--tail` | Pretty-print the logfile and exit |
| `--show-extents` | Print computed memory extents and exit (no eBPF) |
| `--show-config` | Print effective config with rationale and exit |
| `--verbose` | Dump BPF compiler output on a load failure |
| `--plain` | Show detections in plain language instead of the technical view (display only — the logfile is unchanged) |
| `--throttle` | Also slow down an unrecognised program that opens a rare memory door. **Off by default** — the one feature that interferes rather than only observing |
| `--hash BINARY` | Print a ready-to-paste allowlist entry for a binary and exit |
| `--version` | Print the version and exit |

**`--foreground` does not mean "do not daemonize"** — the tool never
daemonizes, it always runs in the foreground. The flag only adds the stdout
echo. To run it as a background service use `systemd`, `nohup` or `tmux`.

### Running it as a service

```bash
sudo systemctl enable --now volatile-tripwire
sudo systemctl status volatile-tripwire
sudo journalctl -u volatile-tripwire -f        # startup banner and warnings
```

The unit starts early (`Before=sysinit.target`), because the tool cannot score
reads that happened before it was watching — the sooner it is up, the smaller
its blind window.

---

## Reading the log

The logfile is **strict JSONL**: one JSON object per line, one line per fire.

```bash
sudo python3 tripwire.py --tail            # human-readable rendering
sudo cat /var/log/volatile-tripwire.log    # raw
sudo jq . /var/log/volatile-tripwire.log   # raw, formatted
sudo jq -r '.trigger.reasons[]' /var/log/volatile-tripwire.log   # just the why
```

A rendered record looks like this:

```
========================================================================
VOLATILE ACQUISITION DETECTED  2026-09-15T07:39:00.918411Z
========================================================================
  namespaces hit : memory, process, network  (3 of 2 required)
  actor lineage  : pid 4127  bash
                   -bash
  worked by      : 4 process(es) in this lineage
                     pid 4205    insmod           -                      1 event(s)
                     pid 4201    netcollect       network                7 event(s)
                     pid 4200    walker           process                1744 event(s)
                     pid 4193    dumper           memory                 3 event(s)
  HIT memory:
        /proc/kcore        coverage 0.998  (4118798336 of 4127195136 bytes, 3 run(s))
  HIT process:
        breadth 0.982  (218 of 222 live pids)
        deep pids 218   sensitive artifacts: environ, exe, fd, maps, smaps
        routine artifacts: cmdline, stat, status
  HIT network:
        /proc/net tables read: raw, tcp, tcp6, udp, udp6, unix
        sock_diag dumps: 1 (1 with NLM_F_DUMP confirmed)
  supplementary (weak, not scored):
        kernel module load by pid 4205 (insmod) -- LKM acquisition cannot be seen by read coverage
========================================================================
```

Each JSON record contains:

- `timestamp`, `epoch`
- `trigger` — which namespaces hit, how many were required, and a
  human-readable `reasons` array naming the metrics that crossed threshold
- `actor` — `root_pid`, `root_comm`, `root_cmdline` (if still available), and
  `leaves`: **every** process in the lineage that contributed inside the
  window, each with the namespaces it touched and how many events it produced.
  A collector is a script driving several short-lived children, so naming only
  whichever acted last would tell you almost nothing — and would often name the
  least interesting one
- `evidence` — full per-namespace detail: per-target coverage fractions and
  extent sizes, pids touched and artifact classes, tables read, sock_diag
  dumps, and any supplementary module loads
- `detector` — the complete threshold set in force at the time, so a record is
  interpretable later without knowing how the tool was configured

The logfile is created mode `0600`.

---

## Configuration

```bash
cp tripwire.conf.example tripwire.conf
sudo python3 tripwire.py --config tripwire.conf
sudo python3 tripwire.py --show-config      # effective values + rationale
```

Unknown keys are a hard error rather than a silent no-op, so a typo cannot
leave you running on a default you believe you changed. Keys beginning with
`_` are treated as comments.

| Key | Default | Why |
|---|---|---|
| `window_seconds` | `60.0` | Long enough to span a scripted collection sequence (dump memory, walk `/proc`, read the tables); short enough that unrelated routine activity does not accumulate into a hit. |
| `eval_interval_seconds` | `1.0` | Evaluation tick. Bounds detection latency; cheap, because evaluation is arithmetic over small structures. |
| `memory_coverage_threshold` | `0.8` | Acquisition takes *everything*. Partial memory reads are normal — debuggers, profilers, crash handlers. 0.8 leaves room for the unreadable holes and reserved regions real dumpers skip. |
| `process_breadth_threshold` | `0.7` | A collector enumerates nearly the whole process table. 0.7 tolerates processes starting or exiting mid-sweep. |
| `process_deep_pids_threshold` | `20` | Processes whose *sensitive* artifacts were read — enough on its own, because reading `environ`/`maps`/`fd` across dozens of processes has no routine explanation. Well above what a debugger or a single `ps` touches. |
| `network_tables_threshold` | `2` | Reading one table is routine (a health check reads `/proc/net/tcp`). Several protocol families in a burst is enumeration. A `sock_diag` dump counts on its own. |
| `trigger_namespaces_required` | `2` | Cross-namespace sweeping is the live-response signature, and is what a single-purpose agent does not do. `--sensitive` sets this to 1. |
| `memory_whole_machine_weight` | `2` | What a memory hit on `/dev/mem`, `/dev/crash` or `/proc/kcore` counts toward the trigger. 2 means it fires alone, which is correct: taking all of memory needs no corroboration, and requiring a partner is what let a memory-only acquisition pass. Set to 1 for a flat count. |
| `enable_trajectory_tier` | `true` | Judge the **shape** of a read as well as its total, so a dump is flagged a few megabytes in rather than at 80%. `false` relies purely on completeness. |
| `trajectory_floor_bytes` | `67108864` (64 MiB) | Evidence floor before the shape is judged at all — never conclude from a trickle. About 3% of a 2 GiB machine, reached a few milliseconds into a real dump. |
| `trajectory_max_runs` | `8` | Maximum discontiguous pieces the bytes may have arrived in. Acquisition sweeps; a debugger pokes. A target genuinely split into several chunks lands in that many, so this sits just above. |
| `trajectory_projection_seconds` | `null` (= window) | Fire only if the observed rate would consume the target's **whole** extent within this long. A projection rather than a byte rate, so the rule sizes itself to the machine instead of needing per-host tuning. |
| `trajectory_gap_seconds` | `2.0` | Silence that ends a burst and resets the shape. This is what puts slow, paused reading outside this tier — a known, deliberate gap. |
| `refire_cooldown_seconds` | `null` (= window) | Without it, a collector running for ten minutes writes hundreds of near-identical records. |
| `logfile` | `/var/log/volatile-tripwire.log` | |
| `max_journal_records` | `20000` | Cap on retained coverage records per (lineage, target). Sequential readers coalesce to a handful. On overflow the **oldest** are dropped, which can only ever *under*-report coverage. |
| `lineage_idle_gc_seconds` | `300.0` | Forget quiet lineages, bounding memory on a long-running sensor. |
| `rare_door_allowlist` | `[]` | Programs permitted to open `/dev/mem`, `/dev/crash` or `/proc/kcore`, as `{path, sha256}`. These three only — an allowlist for `/proc` or the network tables would be endless. |
| `flag_unallowlisted_rare_door` | `true` | Whether opening a rare door without being allowlisted is itself suspicious, regardless of how much was read. Justified because essentially nothing legitimate opens these three. |
| `throttle_cpu_percent` | `5.0` | CPU cap applied to an unrecognised actor. Only used with `--throttle`. |
| `throttle_duration_seconds` | `30.0` | How long a throttle lasts before automatic release, so a mistake self-corrects. |

---

## The rare-door allowlist

Three of the watched interfaces are different in kind from the rest:

```
/dev/mem      /dev/crash      /proc/kcore
```

On a normal system **essentially nothing opens these.** They are fire exits —
always present, almost never used. That rarity makes a question viable here
that would be hopeless for `/proc` or the network tables, where dozens of
legitimate tools are active: *do I recognise this program?*

So for these three only, the tool can hold an allowlist. Anything opening one
of them that is not on it is flagged **immediately, at the moment of opening**,
before a single byte has been read — well ahead of the 80% completeness rule.

```bash
sudo volatile-tripwire --hash /usr/bin/some-tool
```

That prints an entry to paste into `rare_door_allowlist` in your config:

```json
{
  "path": "/usr/bin/some-tool",
  "sha256": "a97c50d34f912a5ada...",
  "comment": "added 2026-09-16"
}
```

**Both the path and the hash must match**, because each alone is defeated:

| Checking only | Defeated by |
|---|---|
| the hash | copying the trusted binary elsewhere and running it from there |
| the path | overwriting the file at that path with something else |

Identity comes from `/proc/<pid>/exe` — the kernel's own record of which file
is executing, which the process cannot forge. Not the process name, not the
command line; both are attacker-controlled.

An executable that cannot be identified **fails closed**: something
unidentifiable opening `/dev/mem` is more suspicious, not less.

Being allowlisted exempts a program from this early flag **only**. It is still
measured against the completeness rule like anything else.

To disable the whole mechanism, set `flag_unallowlisted_rare_door: false` — the
tool then behaves exactly as it did before this feature existed.

---

## The throttle (opt-in)

With `--throttle`, an unrecognised program that opens a rare door is capped to
a small share of one CPU for 30 seconds. Measured against real AVML:

```
baseline:            9.19 seconds
with --throttle:    33.77 seconds
```

**This is off unless you ask for it.** The tool's principle is that it observes
and does not interfere; a throttle interferes, gently and reversibly, so it
requires an explicit flag and the startup banner states which mode is active.

### Why a CPU quota, and not something in the kernel

The obvious approach — make the kernel delay or refuse the read — does not
work, and finding that out is worth recording:

- **eBPF cannot delay anything, on any kernel.** There is no sleep helper;
  programs must terminate promptly. That is the verifier's core guarantee, not
  a setting.
- **Refusing the read needs BPF-LSM.** On Ubuntu's kernel `CONFIG_BPF_LSM=y`
  but `bpf` is *not in the active LSM stack*, so LSM programs **load, attach,
  report success, and are never called.** A silent no-op is worse than an
  error. Enabling it needs a kernel boot parameter and a reboot.
- **Truncating the byte count** needs `bpf_override_return`, which only works
  on error-injectable functions. The native 64-bit read entry points are not.

What does work is a cgroup v2 CPU quota, because memory dumping is a `memcpy`
and therefore CPU-bound.

### Throttle first, verify second

Hashing an executable takes milliseconds; reacting to the open takes ~0.08 ms,
against a dump that completes in ~390 ms. Verifying first would let an
unrecognised actor run at full speed during the check. So the actor is capped
at once, identified, and released immediately if allowlisted — a recognised
tool loses a few milliseconds.

### What it is not

**Not containment.** The actor is root: they can read `/proc/self/cgroup`, find
the quota, and move out of it. The honest claim is that it raises the cost and
buys time to observe.

It is also weakest where the work is I/O-bound — 3.7× against AVML, which
spends much of its time writing to disk, versus 24× against pure memory
reading. You can only throttle the part that is CPU-bound.

Safety rails: refuses PID 1, kernel threads and the tool itself; expires
automatically; releases everything on exit.

---

## Plain-language output

```bash
sudo volatile-tripwire --foreground --plain
sudo volatile-tripwire --tail --plain
```

```
[EARLY WARNING] Something is reading this computer's memory
  When: 2026-09-16T10:19:01Z
  Who:  program "avml" (PID 123209)
     running: /home/ubuntu/avml-test/avml
     started from an interactive shell session
  What: opened /proc/kcore, the direct window onto the computer's memory
  Why flagged: almost nothing on a normal computer opens this, and this
               program is not on the approved list
  Confidence:  high  (an early warning -- it may not have taken much yet)
  Action taken: none -- recorded only
```

**The logfile format is unchanged.** This is purely a display mode; the JSONL
log remains the evidence trail.

---

## Self-test

> **This is plumbing validation, not tuning.** It proves the eBPF machinery and
> the coverage accounting work end to end. It proves nothing about false
> positive or false negative rates against real tooling, and **the detector
> contains no reference to it whatsoever** — there is a unit test that enforces
> exactly that (`TestNoSelfTestCoupling`).

In terminal 1:

```bash
sudo python3 tripwire.py --foreground
```

In terminal 2:

```bash
sudo ./selftest.sh              # cheap: self-mem, proc, net   (~10 seconds)
sudo ./selftest.sh --full       # also reads ALL of kcore's RAM extent
```

`selftest.sh` runs each probe as a **separate short-lived child process** under
one shell. That is deliberate: the thing being validated is not just the
interval arithmetic but the *lineage attribution* path. If attribution were
broken, each child would score below every threshold alone and nothing would
fire — which is exactly the failure this shape catches.

Expect one record whose `actor.root_pid` is the `selftest.sh` shell, not any of
the children.

Individual probes can be run directly:

```bash
sudo python3 selftest.py mem-kcore --fraction 1.0
sudo python3 selftest.py mem-self
sudo python3 selftest.py proc
sudo python3 selftest.py net
```

Everything the self-test does is read-only. It modifies nothing, signals
nothing, and loads no modules.

### If nothing fires

1. The tripwire must be running **before** the self-test starts. It cannot
   score reads it never saw.
2. The cheap run does `mem-self`, whose extent is small; if the process's
   mappings changed mid-read, coverage can land under 0.8. Try `--full`.
3. Check the banner for a `DEGRADED` warning or a list of dropped probes.
4. Try `--sensitive` to confirm individual namespaces are scoring at all.

---

## Unit tests

The pure-logic half — interval merging, the kcore extent derivation, and every
scoring rule — is tested without root, eBPF, or even Linux:

```bash
python3 -m unittest discover -s tests -v
```

These include the false-positive cases the thresholds exist to exclude (a
`stat`-only metrics collector, `ps aux`, a debugger on one process), and a
structural test asserting the detector never mentions the self-test or matches
on any tool name.

---

## How it works

### Bucket classification at `open()`

Path strings are expensive to match, and a read-path string comparison on every
`read()` on the system would be absurd. So a file is classified **once**, at
`open()`, into a namespace bucket, and the result is cached in a
`(tgid, fd) -> {bucket, target, position}` map. Reads are then pre-tagged.

Classification is a bounded prefix match in eBPF, plus a `/proc/<digits>/…`
parse. `/proc/self/` and `/proc/thread-self/` resolve to the calling tgid.

### Read accounting

The syscall **exit** return value is used everywhere — never the requested
count, which would inflate coverage on every short read.

| Syscall | Interval recorded |
|---|---|
| `read`, `readv` | `[pos, pos + ret)`, then `pos += ret` |
| `pread64`, `preadv` | `[off, off + ret)`, `pos` untouched |
| `lseek` | sets `pos` to the return value (so `SEEK_CUR`/`SEEK_END` are free) |
| `mmap` | `[offset, offset + length)` — see limitations |
| `splice`, `sendfile64`, `copy_file_range` | same as `pread`/`read`, on the **input** descriptor |

The last row exists because those three move bytes out of a descriptor
**without issuing any read syscall at all**. Without them, a dump written with
`splice()` would be entirely invisible to the byte accounting, and therefore to
both the coverage rule and the shape rule — the same class of gap `sock_diag`
was for the connection tables. All three take an optional offset pointer; when
it is non-NULL the kernel leaves the file position alone, which is exactly
`pread` semantics, so no new accounting logic is needed.

Measured on the test box: `splice` was a real, open bypass — 64 MiB moved out of
`/proc/kcore` with zero `read()` calls — and is now caught. `sendfile` and
`copy_file_range` could not be made to reach a memory target at all
(`EOVERFLOW` at kcore's high offsets, `EINVAL` on `/dev/mem`); their probes are
kept because they share the same path and cost nothing, but only `splice` closed
a hole that was demonstrably open.

`/proc/<pid>/exe` and `/proc/<pid>/fd/N` are read via `readlink`, not `open`, so
those are probed separately. Without that, an `ls -l` sweep of every
`/proc/<pid>/exe` would be invisible.

### Kernel-side coalescing

A 4 GiB sequential dump in 4 KiB reads is one million syscalls. Emitting one
perf event each would drown the ring buffer. Contiguous reads are therefore
merged **in the kernel** into runs and flushed every 4 MiB, turning a million
events into about a thousand. Userspace coalesces further.

If the kernel does drop perf samples anyway, the tool says so explicitly on
exit — a drop means coverage was *under*-counted, so a miss becomes possible,
and that is not something to swallow silently.

### Interval merging

Coverage is a merged, sorted, non-overlapping byte-interval set per
`(lineage, target)`. Adjacent intervals coalesce, so `[0,100)` then `[100,200)`
becomes one interval of 200 — not two. Re-reading the same bytes adds nothing.
Order is irrelevant, so `pread` at descending offsets works identically to a
sequential walk.

Every interval is clamped to the target's countable extent before counting, so
the numerator can never outrun the denominator no matter what an actor reads.

### The `/proc/kcore` problem

This is the part most likely to be got quietly wrong, so it is worth stating.

`/proc/kcore` exposes the whole kernel *virtual* address space. It is enormous
and almost entirely sparse — most of it is unbacked and reads as zero.
Measuring coverage against kcore's apparent size produces a number that means
nothing at all.

Worse, the obvious fix — "find the biggest `PT_LOAD` segment, that must be
RAM" — is also wrong: on x86_64 the **vmalloc** region is a 32 TiB window and
dwarfs the direct map.

What the tool does instead:

1. Parse kcore's own ELF64 program headers.
2. The kernel direct map is a 1:1 mapping of physical memory, so for a
   direct-map segment, `virtual = physical + K` for one constant `K`
   (`PAGE_OFFSET`). KASLR randomises `K`, so it must not be hardcoded.
3. Recover `K` from the data: each (segment, RAM range) pair is a hypothesis.
   Score each by how much physical RAM it explains, counting **only segments
   that land essentially entirely inside System RAM**. A direct-map segment
   does, by construction. vmalloc, vmemmap and kernel text never can — which is
   why a 32 TiB blanket cannot win by simply covering everything.
4. Translate the RAM ranges into kcore file offsets through the winning
   hypothesis. That set is the countable extent.

The results are what you want:

- Reads of vmalloc, vmemmap or kernel text contribute **zero to both numerator
  and denominator**.
- A tool reading kcore end to end still scores ≈ 1.0.
- A tool poking around only in vmalloc scores ≈ 0.

If no hypothesis explains at least 90% of RAM, the tool refuses to guess: it
prints a loud `DEGRADED` warning at startup, falls back to
`all bytes read / total RAM` for kcore only, and flags every affected record.
A wrong model is worse than an admitted unknown.

### Lineage tracking

| Event | Action |
|---|---|
| startup | Userspace walks `/proc` and seeds `pid -> root` for every live pid, resolving each root by following ppids to the nearest session leader |
| `sched_process_fork` | `map[child] = map[parent] ?: parent` |
| `sched_process_exec` | root unchanged |
| `ksys_setsid` (kretprobe) | `map[pid] = pid` — a new session starts a new lineage |
| `sched_process_exit` | entry removed |

The `setsid` hook matters: without it a fresh SSH login forked from the
long-lived `sshd` master would inherit `sshd`'s root, merging every concurrent
login into one actor. If the symbol is missing on your kernel, the tool warns
and keeps going with degraded attribution rather than refusing to start.

### Kernel module loads

`init_module` / `finit_module` are recorded as **weak supplementary evidence**
and shown in the record, but they are deliberately *not* enough to constitute a
namespace hit. See the LKM blind spot below.

---

## Writing your own response hook

The response is pluggable and the interface is one method:

```python
from tripwire.response import ResponseHook

class MyHook(ResponseHook):
    def fire(self, event):
        # `event` is the same dict that gets serialised to the logfile.
        requests.post("https://siem.internal/alert", json=event)
```

Wire it in beside `JsonlLogHook` in `main()` in `tripwire.py`. A hook that
raises is caught, reported on stderr, and the other hooks still run — one bad
hook cannot take the sensor down.

**The contract is that `fire()` observes and reports.** It does not kill
processes, unmount volumes, wipe keys, or interfere with the machine or with an
examiner's work. This is a detection PoC. Nothing in it is destructive and
nothing in it should be made destructive.

---

## Assumptions

- Root, on Ubuntu x86_64, with bcc and matching kernel headers (or BTF).
- The examiner's tooling runs on the host itself, in userspace, through the
  documented kernel interfaces.
- **The tripwire starts before the acquisition does.** It cannot score reads it
  never saw.
- The host is not already compromised below the level this tool operates at.

---

## Known limitations

These are stated here rather than hidden, because a tripwire whose gaps you do
not know is worse than no tripwire.

1. **The LKM blind spot.** LiME-style acquisition loads a kernel module that
   dumps physical RAM *from kernel space*. It never issues a userspace read
   against any device node, so the coverage signal **cannot see it at all**.
   Module loads are logged as weak supplementary evidence, deliberately not
   weighted enough to fire on their own — driver and package installs are
   entirely routine, and over-weighting this would make the tool useless. This
   is a real, documented gap, not an oversight.

2. **`mmap` is counted optimistically.** `mmap(/dev/mem) + memcpy` issues no
   read syscalls, so without an `mmap` probe it would be a silent hole. The
   probe counts the *mapped extent*, not the pages actually touched — an actor
   that maps everything and reads one page scores full coverage.

3. **A deep-inspecting monitoring agent is a plausible false positive.** An APM
   or security agent that reads `environ` and `maps` across the process table
   genuinely looks acquisition-shaped. The weighting exists mostly to reduce
   this — a process sweep is worth one and still needs a partner, so it stays
   silent on its own; `--sensitive` reintroduces the problem. Tune
   `process_deep_pids_threshold` upward if you run such an agent.

4. **Slow acquisition evades the shape rule by construction.** The projection
   rejects anything not on track to finish inside the window, and a two-second
   pause resets the burst. An actor taking a little at a time defeats this tier
   entirely and is judged only by the coverage rule — which they also defeat,
   since coverage is measured over the same window. This is the honest cost of
   detecting early, and it is not mitigated.

5. **The kcore extent derivation is x86_64-oriented.** It assumes the direct
   map appears as `PT_LOAD` segments that map 1:1 onto physical RAM. On an
   unexpected layout it degrades loudly rather than silently.

6. **Pid reuse** within a single window can misattribute evidence.

7. **A process that exits without `close()`** loses up to one flush window
   (4 MiB) of its pending read run, because an implicit close at exit raises no
   `close` syscall. Irrelevant against an 80%-of-RAM threshold.

8. **`/proc/<pid>/mem` extents are racy.** The target's mappings are snapshotted
   when the actor opens the file and can change while it is being read.

9. **Per-thread metadata is not counted.** `/proc/<pid>/task/<tid>/…` is not
   classified.

10. **Kernel-version sensitivity.** Syscall tracepoints vary. The tool checks
   tracefs at startup and drops probes for tracepoints this kernel lacks,
   listing them in the banner — the paths they covered are then unwatched.

11. **The tool does not hide.** An examiner who looks will find it and can stop
    it before acquiring. This is a detection PoC, not an evasion one.

12. **Overhead is not optimised.** A hash lookup happens on every `read`,
    `write` and `open` on the system. Correctness and readability were
    prioritised over speed, per the PoC brief.

13. **The throttle is not containment**, is weakest against I/O-bound work,
    and leaves a process capped if the tool dies mid-throttle (mitigated by
    automatic expiry and release-on-exit). This is why it is off by default.

14. **The allowlist needs maintaining.** Updating an allowlisted binary
    changes its hash, and it will start producing early warnings until the
    entry is refreshed.

---

## Uninstall

```bash
sudo apt remove volatile-tripwire        # if installed from the .deb
sudo ./install.sh --uninstall            # if installed with the script
```

Neither removes `/var/log/volatile-tripwire.log`. It is evidence, and a tool
that deletes evidence on uninstall would be a strange thing to call a forensic
tripwire. Remove it yourself if you want it gone.

---

## File map

```
volatile-tripwire/
├── tripwire.py              entry point: flags, prereq checks, BPF load, loop
├── bpf/probes.c             the eBPF programs (attribution + fact gathering)
├── tripwire/
│   ├── constants.py         values mirrored from probes.c, in one place
│   ├── config.py            defaults, documented rationale, JSON loading
│   ├── intervals.py         merged byte-interval set (the coverage core)
│   ├── extents.py           /proc/iomem, kcore ELF phdrs, /proc/<pid>/maps
│   ├── lineage.py           lineage seeding and the root-identity cache
│   ├── identity.py          executable identity + rare-door allowlist
│   ├── throttle.py          opt-in cgroup CPU quota, reversible
│   ├── namespaces.py        per-namespace evidence and scoring rules
│   ├── engine.py            sliding window, trigger logic, event records
│   └── response.py          ResponseHook interface + JSONL/stdout hooks
├── tests/test_logic.py      unit tests for everything that is pure logic
├── install.sh               install to /opt + /usr/local/bin + systemd
├── packaging/
│   ├── build-deb.sh         builds a .deb with a declared bcc dependency
│   ├── volatile-tripwire.service
│   └── volatile-tripwire.logrotate
├── selftest.py              per-namespace probes (plumbing validation)
├── selftest.sh              runs them as separate children (attribution test)
└── tripwire.conf.example
```

The kernel side gathers facts and attributes them. It makes no judgements —
no thresholds, no scoring, no names. All policy lives in `engine.py` and
`namespaces.py`, in userspace, where it can be read and argued with.
