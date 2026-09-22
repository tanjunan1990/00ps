# volatile-tripwire

A proof-of-concept Linux tripwire for acquisition-like access to live memory,
process information and network connection state. eBPF probes gather observations;
Python groups them by session and emits explainable JSONL records.

**Log-only by default.** `--throttle` optionally applies an experimental CPU quota.
This is neither a memory-imaging tool nor proof of malicious intent. It watches
selected interfaces and has known false-positive and false-negative cases.

Source-audited 2026-09-20. Application version `1.0.0`; event schema marker `3`.

- [Beginner lesson and professor Q&A](../docs/BEGINNER-GUIDE.md)
- [Current project briefing](../docs/PROJECT-BRIEFING.md)
- [Detailed source audit and unresolved limitations](../docs/SOURCE-AUDIT.md)
- [Reported historical EC2 results](../docs/HISTORICAL-VALIDATION.md)

## Detection model

The behavior rules do not match acquisition-tool names or command lines. The
separate early tier checks executable identity against an allowlist.

| Tier | Default trigger | Event name |
|---|---|---|
| `early` | Successful readable open of `/dev/mem`, `/dev/crash` or `/proc/kcore` by an executable not matched by the allowlist | `volatile_acquisition_suspected` |
| `streaming` | Whole-machine target: ≥min(64 MiB, extent) unique bytes, ≤8 merged ranges, projected full-target time ≤60 s | `volatile_acquisition_in_progress` |
| `confirmed` | Category weights total ≥2, evaluated on the default one-second tick | `volatile_acquisition_detected` |

Early and streaming decisions run inline in Python event handling. This is
asynchronous with the observed program; an early record is not guaranteed to
arrive before its first read. Streaming run count measures the merged spatial
coverage, not forward read order. It can flag a legitimate partial bulk reader.
A gap strictly greater than 2 seconds resets streaming state on the next range.

### Partial memory collection (2026-09-22)

Coverage now defaults to **10%**, down from 80%. A separate cross-process rule
also detects smaller targeted reads without any process reaching 10%. It uses
successful read bytes, excludes the reader's own lineage and unknown target
lineages, and requires all four gates in the table below. Target groups use the
existing session-ancestry map; they approximate unrelatedness, not prove it.
The rule logs with `trigger.rule = cross_process_memory_reads`, medium confidence,
per-target byte evidence, normal cooldown and no response beyond logging.
A debugger inspecting one process and its metadata stays quiet at default settings.

[Signals, threshold rationale, false positives and Linux validation procedure](../docs/PARTIAL-MEMORY-DETECTION.md).

### Confirmed scoring

| Category | Hit rule | Weight |
|---|---|---:|
| Memory, any whole-machine target | Coverage ≥0.1 of its modeled real extent | 2 |
| Memory, process target only | Coverage ≥0.1 of `/proc/<pid>/mem` mapped extent | 1 |
| Memory, cross-process reads | ≥5 external PIDs, ≥3 known target lineage groups, ≥64 KiB distinct bytes/PID and ≥1 MiB total in 60 s | 2 |
| Process | ≥2 PIDs and breadth ≥0.7 with ≥1 sensitive artifact, OR ≥20 deep PIDs | 1 |
| Network | ≥2 distinct table types OR ≥1 observed SOCK_DIAG send attempt | 1 |

Memory contributes once, even if multiple targets cross the threshold.
`--sensitive` changes required weight to 1. A process-only sweep is normally
silent; whole-machine memory coverage can fire alone. Early and streaming tiers
are independent of the confirmed weight threshold.

Process artifacts classified as routine: `stat`, `statm`, `status`, `cmdline`.
Sensitive: `environ`, `maps`, `smaps`, `fd`, `exe`. Process metadata signals are
successful opens or readlink attempts, not verified complete reads. Breadth uses
`distinct touched PIDs / max(current live PIDs, touched PIDs, 1)`.

Network tables: `tcp`, `tcp6`, `udp`, `udp6`, `unix`, `raw`, `raw6`, including
recognized per-process procfs views. A first positive read marks a table even if
partial. SOCK_DIAG sends count at entry; the dump flag is reported when observed
but is not required to score a hit. Successful replies are not checked.

“Confirmed” means the rule was met. Confidence labels are policy labels, not
calibrated probabilities or proof that an image was saved.

## Install

Target: Ubuntu x86-64 with root, bcc and compatible kernel tracing support.
The earlier project notes report testing on EC2 kernel `6.17.0-1017-aws`.
The 2026-09-20 review did not repeat Linux integration tests.

Install dependencies on the target host:

```bash
sudo apt-get update
sudo apt-get install -y bpfcc-tools python3-bpfcc libbpfcc linux-headers-$(uname -r)
python3 -c "import bcc; print('bcc ok', bcc.__file__)"
```

The startup check accepts matching kernel headers or `/sys/kernel/btf/vmlinux`,
but BTF presence alone does not prove this bcc build can compile the source.
Use the system Python that can import `bcc`; an isolated virtualenv may not see
Ubuntu's `python3-bpfcc` package.

### From source

Run inside the directory containing `tripwire.py`:

```bash
python3 tripwire.py --show-config
sudo python3 tripwire.py --show-extents
sudo python3 tripwire.py --foreground --plain
```

### Installer script

```bash
sudo ./install.sh
```

Installs dependencies, source, a command symlink, config, service unit and
logrotate configuration. `--no-deps` skips package installation but still checks
that bcc imports. The script preserves an existing config and does not start
the service automatically.

### Debian package

Build on Debian/Ubuntu with `dpkg-deb`:

```bash
./packaging/build-deb.sh
sudo apt install ./volatile-tripwire_1.0.0_all.deb
```

The package also leaves starting the service to the operator.

| Item | Installer script | Debian package |
|---|---|---|
| Code | `/opt/volatile-tripwire/` | Same |
| Command | `/usr/local/bin/volatile-tripwire` | `/usr/bin/volatile-tripwire` |
| Config | `/etc/volatile-tripwire/tripwire.conf` | Same, registered conffile |
| Service | `/etc/systemd/system/volatile-tripwire.service` | `/lib/systemd/system/volatile-tripwire.service` |
| README | `/opt/volatile-tripwire/README.md` | `/usr/share/doc/volatile-tripwire/README.md` |
| Rotation | `/etc/logrotate.d/volatile-tripwire` | Same |

The package service's Documentation field still points to the installer README
location; repository documentation links are intended for the source checkout.

## Run and read reports

```bash
sudo python3 tripwire.py --foreground --plain
sudo python3 tripwire.py --tail
sudo jq . /var/log/volatile-tripwire.log
```

The default logfile is `/var/log/volatile-tripwire.log`. Each record is appended,
flushed and fsynced; file mode is set to 0600. It remains mutable by root.

**Config is not auto-discovered.** Direct invocation uses defaults unless you
pass `--config`. To use the installed configuration interactively:

```bash
sudo volatile-tripwire --config /etc/volatile-tripwire/tripwire.conf --foreground
```

The installed service already passes that configuration path and `--foreground`:

```bash
sudo systemctl enable --now volatile-tripwire
sudo systemctl status volatile-tripwire
sudo journalctl -u volatile-tripwire -f
```

The journal includes detections, startup messages and warnings. Run a single
instance for a demo. Logrotate requests SIGHUP to reopen the logfile; it rotates
weekly and keeps 52 archives. SIGHUP does not reload configuration.

| Flag | Meaning |
|---|---|
| `-c, --config PATH` | Load JSON configuration explicitly |
| `-l, --logfile PATH` | Override logfile path |
| `-w, --window SECONDS` | Set evidence window; default 60 |
| `--sensitive` | Required confirmed weight 1 instead of 2 |
| `-f, --foreground` | Echo detections; the application never daemonizes |
| `--plain` | Simplify display; JSON records stay unchanged |
| `--tail` | Render existing log and exit; does not follow new entries |
| `--show-extents` | Print modeled memory ranges; requires root, loads no BPF |
| `--show-config` | Print effective configuration and rationale |
| `--hash BINARY` | Print an allowlist entry; does not save it |
| `--throttle` | Enable experimental CPU response to rare opens |
| `--verbose` | Enable additional BPF diagnostics |
| `--version` | Print application version |

The plain renderer sometimes overstates evidence, including calling a
process-memory target “the computer's memory.” Consult `evidence` and the source
audit when explaining precise results.

## Configuration

```bash
cp tripwire.conf.example tripwire.conf
python3 tripwire.py --config tripwire.conf --show-config
sudo python3 tripwire.py --config tripwire.conf --foreground
```

Keys starting `_` are comments and can stay. Unknown keys are rejected. Validation
is partial rather than a complete schema; use sensible finite positive values.

| Key | Default | Meaning |
|---|---|---|
| `window_seconds` | 60.0 | Intended evidence horizon; whole-machine kernel batching timestamps remain approximate |
| `eval_interval_seconds` | 1.0 | Periodic confirmed evaluation and throttle expiry |
| `memory_coverage_threshold` | 0.1 | Per-target modeled coverage threshold |
| `memory_cross_process_min_pids` | 5 | Qualifying external target PIDs |
| `memory_cross_process_min_groups` | 3 | Known target lineage groups |
| `memory_cross_process_min_bytes_per_pid` | 65536 | Distinct successful read bytes per PID |
| `memory_cross_process_min_total_bytes` | 1048576 | Sum across qualifying PIDs |
| `process_breadth_threshold` | 0.7 | Broad process inspection fraction |
| `process_deep_pids_threshold` | 20 | Sensitive-artifact PID count alternative |
| `network_tables_threshold` | 2 | Distinct table types for network hit |
| `trigger_namespaces_required` | 2 | Required confirmed weight, despite the legacy key name |
| `memory_whole_machine_weight` | 2 | Weight of a whole-machine memory hit |
| `enable_trajectory_tier` | true | Enable streaming; disabling does not disable early warnings |
| `trajectory_floor_bytes` | 67108864 | 64 MiB, capped to target extent |
| `trajectory_max_runs` | 8 | Maximum merged disjoint ranges |
| `trajectory_projection_seconds` | null → window | Maximum projected full-target duration |
| `trajectory_gap_seconds` | 2.0 | A larger gap resets burst on next range |
| `refire_cooldown_seconds` | null → window | Confirmed per-actor and streaming per-actor/target suppression |
| `logfile` | `/var/log/volatile-tripwire.log` | JSONL destination |
| `max_journal_records` | 20000 | Per-target journal cap; oldest records dropped on overflow |
| `lineage_idle_gc_seconds` | 300.0 | Intended idle cleanup delay; retained dump/module state can prevent cleanup |
| `rare_door_allowlist` | [] | Pinned `{path, sha256}` or weaker path-only entries |
| `flag_unallowlisted_rare_door` | true | Early checks; false also skips throttle application |
| `throttle_cpu_percent` | 5.0 | Shared fraction of one CPU; implementation minimum quota is 1% |
| `throttle_duration_seconds` | 30.0 | Intended release interval, enforced by Python |

To disable the early and streaming tiers, disable both `flag_unallowlisted_rare_door` and
`enable_trajectory_tier`; coverage and cross-process rules still run. Set `memory_whole_machine_weight` to 1 separately if
reproducing the old flat confirmed count.

Some embedded `--show-config` rationale strings retain older, stronger claims.
The behavior and limitations above take precedence over that explanatory prose.

## Allowlist and optional throttle

```bash
volatile-tripwire --hash /absolute/path/to/approved-binary
```

Paste the generated object into `rare_door_allowlist` and explicitly load the
config. The resolver hashes `/proc/<leaf>/exe`. Pinned entries require path and
hash; path-only entries warn but are accepted. Identity failure produces an early
warning rather than a match. Allowlisting exempts only the early tier.

With `--throttle`, the observed leaf is moved into a shared cgroup **before**
hashing, then released immediately if matched. At defaults, `cpu.max` is
`5000 100000`, a shared budget of 5% of one CPU. The CPU quota does not directly
limit disk or network throughput and does not prevent acquisition.

The detector attempts restoration after 30 seconds and on orderly shutdown.
A crash/SIGKILL can leave the quota active indefinitely; descendant membership and
failed restores are not fully handled. The quota is not an independently expiring
lease and a restarted service does not recover old timers. See the audit before
using this experimental option. If setup fails, detection continues with a warning
and throttling disabled.

## How the implementation works

`tripwire.py` loads config, models memory extents, constructs log/identity/response
objects, compiles C through bcc, attaches setsid, seeds lineage and polls a perf
buffer. Missing syscall probes and degraded memory models are reported at startup.

`probes.c` classifies supplied absolute paths into `(TGID, FD)` map entries.
It accounts for positive returns from `read`, `readv`, `pread64`, `preadv`,
`splice`, `sendfile64`, and `copy_file_range`; `lseek` updates its shadow offset.
Whole-machine reads are batched around 4 MiB. Process-memory reads emit on each
positive syscall return, including small reads without an explicit close. Events
include the known target lineage. mmap requests remain separate entry events and
do not count toward the cross-process rule.
35 tracepoints are declared, plus the separately attached setsid return probe.

Python merges intervals per actor/target, applies streaming arithmetic inline,
and periodically scores memory/process/network evidence. Known extents clip
ranges to meaningful offsets. Physical RAM comes from `/proc/iomem`; process
maps are captured on the first handled memory event. kcore's ELF64 segments are
matched to RAM under a candidate direct-map translation. If no model explains
≥90% of RAM, the fallback counts offsets against RAM and may over-report.

Lineage is seeded from procfs session ancestry, inherited on fork, changed on
successful setsid and removed on process exit. Names can be unavailable if the
root exits before its first report. This is session grouping, not user identity.

Response hooks provide JSONL and optional stdout output. `MultiHook` reports and
isolates hook failures. A custom hook implements `fire(event)` and can be wired
into `main`; keep external delivery off the callback's critical path if latency
matters. No external notification integration is shipped.

## Validation and self-test

Pure logic, runnable without root or Linux:

```bash
python3 -m unittest discover -s tests -v
```

**96 existing tests passed** during the historical 2026-09-20 review.
The partial-memory change adds portable regression tests and a compiled C helper test. They do not prove Linux
probe correctness, production accuracy or universal absence of false positives.

On the intended Ubuntu host, start the detector first, then in a second terminal:

```bash
sudo setsid bash ./selftest.sh              # self memory, processes, network
sudo setsid bash ./selftest.sh --full       # kcore, processes, network
sudo setsid bash ./selftest.sh --memory-only
```

A fresh session makes attribution easier to inspect. Expect related helpers to
share a root; do **not** require the script's PID to be root unless it is the
session leader. Multiple warning tiers are expected, especially for `--full`.
A memory-only confirmed hit does not establish cross-helper correlation. Records
are snapshots: later helpers may not appear in an earlier alert during cooldown.
The shell driver retains legacy “ONE record” messaging and continues after child
errors, so inspect child exit messages and actual records.

Individual probes: `sudo python3 selftest.py mem-kcore --fraction 1.0`,
`mem-self`, `proc`, `net`. They read data and issue queries without saving a memory
image. Observation and testing still consume resources and change live state.

## Known limitations

- Selected absolute paths only; aliases, relative paths and alternative memory
  APIs are not fully covered. Kernel-module acquisition is not detected by read
  coverage. Module attempts only appear as supplementary confirmed evidence.
- Descriptor inheritance, duplication, passing and implicit-close cleanup are
  incomplete; stale entries and shared-position races can distort accounting.
- mmap requests, readlink attempts and SOCK_DIAG sends can count even when they
  fail. mmap also feeds the streaming tier.
- Userspace journal entries retain their timestamps; whole-machine kernel
  batching still timestamps a run at emission. Journal overflow drops oldest
  evidence. Small process reads increase event volume and potential perf loss.
- Streaming measures merged range count and estimated rate, not temporal order,
  intent, successful capture or guaranteed future behavior.
- Extents can become stale; kcore fallback can over-report. Streaming records
  currently omit an explicit degraded marker.
- PID reuse, session grouping and TID/TGID handling limit attribution. State GC
  and identity cache limits are incomplete.
- Missing probes, event loss, hash/logging latency and workload overhead affect
  observation. Perf loss is reported at shutdown, not continuously in records.
- The detector must run before relevant opens/reads. It is visible and stoppable
  by root, and the local logfile is not protected from root tampering.
- Legitimate collection and broad monitoring can trigger. Thresholds are
  heuristics; benchmark results and “high confidence” are not accuracy guarantees.
- Throttle crash cleanup and descendants remain operational risks.

Details and reproductions: [SOURCE-AUDIT.md](../docs/SOURCE-AUDIT.md).

## Uninstall

```bash
sudo apt remove volatile-tripwire        # package installation
sudo ./install.sh --uninstall            # script installation
```

Use the method matching your installation. The script keeps config and log;
package removal keeps config, while purge can remove it. The log is deliberately
retained by both methods.

## Source map

```text
tripwire.py                 CLI, startup and event loop
bpf/probes.c                kernel observations and attribution
tripwire/__init__.py        application version
tripwire/constants.py       event/category IDs shared with C
tripwire/config.py          defaults and JSON loader
tripwire/intervals.py       merged unique ranges
tripwire/extents.py         memory target models
tripwire/lineage.py         startup session mapping and descriptions
tripwire/identity.py        executable hash and allowlist
tripwire/trajectory.py      burst projection rule
tripwire/namespaces.py      per-category evidence and scores
tripwire/engine.py          tier dispatch, weights and event records
tripwire/response.py        log and display hooks
tripwire/throttle.py        opt-in shared CPU cgroup
selftest.py / selftest.sh   live test workloads
 tests/test_logic.py        pure-logic tests
install.sh / packaging/    installation, service and log rotation
tripwire.conf.example      commented JSON configuration
```
