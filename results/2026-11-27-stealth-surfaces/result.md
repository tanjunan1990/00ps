# P-STL-1 / P-STL-6 probe — 27 November 2026

**Question.** Does the sensor add a persistent process or kernel thread that a
pre-acquisition `ps`/`pgrep` would catch (P-STL-6)? And which of the named live
surfaces are open or closed (P-STL-1)?

**Method.** `tests/host/stealth_probe.sh` run on `df-proj` as root. It takes a
control snapshot with the module unloaded, loads `tripwire_lkm.ko loud=0`,
waits 2 s for the load-time udev worker to settle, takes the loaded snapshot,
unloads, and diffs the steady-state process/thread lists. Raw snapshots are kept
in this directory.

## Result

| Check | Result |
|---|---|
| `ps -eo pid,ppid,user,comm` (filtered steady state) | **unchanged** |
| `ps -eLo pid,ppid,user,comm` (threads) | **unchanged** |
| `pgrep -a tripwire_lkm` | unchanged (empty) |
| `pgrep -af tripwire_lkm` | unchanged (empty) |
| `/proc/vmallocinfo` | **not observed** |
| `lsmod` / `/proc/modules` | **open** — `tripwire_lkm` listed |
| `/sys/module/tripwire_lkm/parameters/` | **open** — 10 parameters |
| `dmesg` | **open** — manifest, canary, open-hook lines |
| taint | **open** — 12288 |
| kallsyms | **open** — `tw_* [tripwire_lkm]` |
| kprobes | **open** — four instrumented symbols |

## What the raw diff contains

The **raw** `ps`/thread diff is not empty. It contains only:

- the probe's own `ps`/`awk` processes (different PIDs each run);
- normal kernel worker renames (`events` ↔ `events_freezable`, `writeback` ↔
  `pm`);
- a transient `(udev-worker)` triggered by the module's sysfs creation.

None is a persistent process or thread attributable to the sensor. The filtered
steady-state view is unchanged. The transient loader and udev worker are
recorded as residuals, as P-STL-6 allows.

## Assessment against the requirements

| ID | Status | Evidence |
|---|---|---|
| **P-STL-6** | **MET** | `ps`, `ps -eLf`, `pgrep` unchanged; no kthread/workqueue/daemon; transients recorded |
| **P-STL-1** | **PARTIAL** | process/thread closed and vmallocinfo probed; `lsmod`, sysfs, dmesg, taint, kallsyms, kprobes remain open |
| **P-STL-2** | **PARTIAL** | the build is declared **visible** (open surfaces above); report statement pending |
| **P-STL-3** | NOT TESTED | 10 load/unload cycles pending |
| **P-STL-4** | PARTIAL | S0 baseline + this probe; 10-run S(B) matrix pending |
| **P-STL-5** | PARTIAL | residual list exists in `STEALTH-RESEARCH.md`; report statement pending |

**Good enough?** For the two gaps: **yes**. The process/thread surface is now a
named, tested requirement, and `/proc/vmallocinfo` is explicitly probed. For the
stealth scope as a whole: **no** — the build is still visible on the main
surfaces, which is exactly what P-STL-2 requires us to declare. The next work is
S1 (live-surface concealment); the gap fixes do not conceal the module.

## Limits

- One boot, one run; the probe is deterministic but the raw diff has the noise
  listed above.
- The steady-state filter excludes the probe’s own processes and transient
  workers by name; a sensor that named a persistent process `kworker` or
  `bash` would evade it. This is a named test limitation, not a pass claim.
- `/proc/vmallocinfo` is root-only and allocator-dependent; “not observed” is a
  result for this run, not proof of absence.
- The transient `insmod` loader and the load-time udev worker cannot be hidden
  by an in-guest module; they are recorded residuals.
