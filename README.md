# Volatile Tripwire

A loadable Linux kernel module that detects live volatile-data acquisition,
records who attempted it, and — for the covered memory routes — makes the
acquisition succeed while returning data that is worthless to the examiner.

**Status: research prototype.** The detection core (policy layer, attribution,
canary, export-boundary observation) is implemented and unit-tested. Path-route
deception is implemented. Host validation, export-path deception and
concealment are planned — see [PROJECT-PLAN.md](docs/PROJECT-PLAN.md). No
accuracy, latency or overhead measurement has been made on a host yet; the
report says so.

Acquisition is treated as a set of **routes**, not a list of tools: cover the
route and every tool that uses it is covered, including ones written later. The
coverage table, with what is delivered, planned and structurally out of reach,
is §5 of the [final design](docs/superpowers/specs/2026-11-03-final-design.md).

## What it does

- **Observes** opens and reads of the path-based memory channels
  (`/dev/mem`, `/dev/crash`, `/dev/fmem`, `/proc/kcore`, `/proc/<pid>/mem`
  and its `task/<tid>` alias), the kernel export boundary, and module loads.
- **Attributes** each event: whose code ran, which task, which login session,
  which namespaces — with `unknown` recorded as unknown.
- **Deceives** reads on the path-based memory channels: the open succeeds and
  the bytes past a header window are replaced.
- **Confirms and deceives exports**: the canary is scanned in `kernel_write`
  and `kernel_sendmsg` buffers, so LiME's disk *and* tcp formats are rewritten
  once the actor is confirmed or pre-armed — the stream keeps its header and
  the memory pages become garbage.
- **Refuses** the routes that never fill a buffer for the read response to
  poison: `mmap`, `splice`, `sendfile`, `copy_file_range`, and io_uring reads
  (`io_read`) of a bound file. The answer is `-EACCES`, and the check is on the
  bound file, so ordinary files are untouched.
- **Prevents the evidence**, deception-first: a collector finishes with a
  full-size dump that contains no genuine volatile data (see *Scope of
  prevention* below). Opt-in refusal mode, `poison=0 block_traces=1`, makes the
  channel opens, `ptrace` and `process_vm_readv` fail instead; it exists for
  hosts where a failed acquisition is preferred to a deceived one, and
  `block_traces` breaks every debugger and profiler on the host.
- **Records** the attempt in `dmesg` (an in-memory ring buffer is planned).
- **Conceals** itself — planned, time-boxed, and not claimed in this version.

## Scope of prevention

The goal is not to stop the attempt. It is to stop the investigator from
obtaining genuine volatile evidence — the deception-first scope: acquisition
tooling should finish normally with a full-size dump containing garbage, and
the manipulation should not be obvious.

A route counts as **prevented** when either outcome holds:

| Outcome | What it looks like | Where it applies |
|---|---|---|
| **Deception** (primary) | the tool exits 0, writes a full-size dump with valid headers, and the planted evidence is absent | routes that fill a user buffer the response can overwrite |
| **Blocking** (fallback) | the call fails and no dump is produced | routes with no buffer to poison: `mmap`, `splice`, `sendfile`, `copy_file_range`, module loads |

Judgement is on the collector's output, not on the syscall: a completed
full-size image with no recoverable evidence is a prevention success, and a
failed acquisition is only acceptable where deception is not available.

Out of scope for this version: eBPF acquisition (future work), and prevention
for the process-information and network-state categories — those are observed
as context and are not poisoned.

## What it does not do

- It does not prevent the attempt, and under the scope above it does not need
  to: it prevents the *evidence*. Absolute prevention is not available to a
  loadable module — root can unload it, and DMA and hypervisor reads happen
  below it.
- It does not cover every route. Direct-map copies that call nothing hookable,
  eBPF acquisition, swap, DMA, firmware and cold boot are out of reach or
  unbuilt, and are named as such.
- It does not contain `process_vm_readv` or `ptrace` in the default deception
  mode — both are recorded, and both still return real memory, because
  poisoning them would break every debugger and profiler. `block_traces=1`
  refuses them; that is the prevention mode, and the trade is stated. An fd
  opened before the module loaded, and a module that exposes a device node
  under some other name, are also outside the binding.
- It does not survive a validation-aware examiner: a planted known string will
  be absent from a deceived dump. The examiner can detect the tampering; they
  cannot recover the memory.
- It does not decide intent. A record is evidence of behaviour, not wrongdoing.

## Build

The deliverable is source, not a prebuilt `.ko`: Linux refuses a module whose
`vermagic` does not match the running kernel. Build on the target. A convenience
build for `7.0.0-1014-gcp` is attached to the
[v0.4.0 release](https://github.com/tanjunan1990/vestige/releases/tag/v0.4.0);
it loads only on that kernel and is labelled as such.

```sh
sudo apt-get install -y "linux-headers-$(uname -r)" build-essential
make            # tripwire_lkm.ko
make -C tools   # tw_fixture.ko, the ground-truth collector
make test       # policy unit tests; no kernel required
```

`make check` compares the built module's vermagic against the running kernel.

## Run

```sh
sudo insmod tripwire_lkm.ko                   # poison-only; modules are not blocked
sudo dmesg | tail -20                         # capability manifest
sudo bash tests/host/run.sh                   # the case matrix
sudo rmmod tripwire_lkm
```

Parameters and record fields are documented in the
[user manual](docs/USER-MANUAL.md). `block_modules` defaults to `0`: the tool
poisons, it does not block. Set it to `1` only for the overt posture that
rejects every later module load, including the test fixture.

## Repository layout

| Path | What |
|---|---|
| `tw_main.c` | hooks, probe arming, response wiring |
| `tw_policy.h` | every decision; pure C, compiles in kernel and user space |
| `tw_attrib.c` | the four attribution questions |
| `tw_canary.c` | the content marker |
| `tests/` | policy unit tests and the on-host case matrix |
| `tools/tw_fixture.c` | controlled collector used as ground truth |
| `results/` | evaluation artifacts and their index |
| `docs/` | design, plan, manual, literature, runbook |

## Documentation

Start at [docs/README.md](docs/README.md). The two documents to read first are
the [final design](docs/superpowers/specs/2026-11-03-final-design.md) and the
[project plan](docs/PROJECT-PLAN.md). The 2026-11-18 external gap review and
what was verified from it are in
[docs/GAP-REVIEW-2026-11-18.md](docs/GAP-REVIEW-2026-11-18.md).

## Requirements

x86_64 Linux; root; `CONFIG_MODULES`, `CONFIG_KPROBES`, `CONFIG_KALLSYMS`;
Secure Boot off or the module signed; lockdown in *integrity* mode (Ubuntu's
default) — *confidentiality* mode denies kprobes and kcore and the sensor
cannot work.

## Ethics

This module interferes with forensic collection. Use it only on systems you own
or are authorised to modify. It is dual-use: the same behaviour that protects a
host from unauthorised collection obstructs a legitimate examiner. See
[USER-MANUAL.md §12](docs/USER-MANUAL.md).

## License

GPL-2.0-only. The module must be GPL-compatible because it uses GPL-only kernel
symbols (`sprint_symbol` is `EXPORT_SYMBOL_GPL`). See [LICENSE](LICENSE).

## Authors

Course project for ICT3215 Digital Forensics, Singapore Institute of Technology.
Names and the generative-AI disclosure are in
[docs/AI-USE-STATEMENT.md](docs/AI-USE-STATEMENT.md).
