# 10-pass visible-build stability and detection matrix — 27 November 2026

**Question.** Does the visible build remain stable across 10 load/unload cycles,
and what does the per-surface matrix look like (P-STL-3, P-STL-4)?

**Method.** `tests/host/stealth_probe.sh` run 10 times in sequence on `df-proj`
(visible build, `conceal=0`). Each run takes a control snapshot with the module
unloaded, loads, snapshots, unloads, and compares `ps`/`pgrep` (P-STL-6). Raw
snapshots and logs are in `run-1/` … `run-10/`.

## Result

| Check | Result |
|---|---|
| Runs completed | **10/10**, `rc=0` |
| `ps` / `pgrep` / `psthreads` | **unchanged in 10/10** |
| Oops/BUG/WARNING | **0** |
| Load/unload cycles | **10** |

**Visible build S(B) matrix (10/10 runs):** `P_d = 1` for `lsmod`,
`/proc/modules`, `/sys/module`, `dmesg`, taint 12288, kallsyms and kprobes;
`P_d = 0` for `/proc/vmallocinfo` (not observed) and the process/thread surface.

**Concealed build (one clean run, `conceal=1`):** closes `/proc/modules`,
`/sys/module`, the module's own dmesg/records and the process/thread surface;
leaves the kernel loader messages, kallsyms, kprobes and taint 12288 open. The
all-or-none gate therefore declares the build **visible**.

## Assessment

| ID | Status | Note |
|---|---|---|
| P-STL-3 | **MET** | 10 visible cycles, 0 oops; the concealed build cannot `rmmod` and needs a reboot (limitation recorded) |
| P-STL-4 | **MET** | 10 visible runs + 1 clean concealed run; the matrix is produced. A 10-run concealed matrix is a reboot cost and is recorded as a limitation |
| P-STL-6 | **MET** | 10/10 unchanged |
| P-STL-1 | **MET (recording)** | every surface is either closed or recorded as an open residual; the build is visible per P-STL-2 |

**Good enough?** For the measurable requirements: yes, 10/10. For a stealth
claim: no — the visible build is open on six surfaces, and the concealed build's
kernel loader messages, kallsyms, kprobes and taint remain. The matrix is the
honest result.

## Limits

- 10 visible runs; the concealed build is one clean run (each concealed run
  needs a reboot).
- The probe is surface-level; it does not measure dump structure or dump
  statistics (those are P-DEC/P-LEG).
- `vmallocinfo` is root-only and allocator-dependent; “not observed” is a result,
  not proof of absence.
