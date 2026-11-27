# Results index

The single summary table. Filled in at the end of a session, from the run
directories — never during, and never by hand from memory.

`detected` and `contained` are counts out of `runs`. `contained` applies only
to deception routes; for detect-only routes it is `—`.

| Case | Tool | Route | Runs | Detected | Contained | p95 latency | Notes |
|---|---|---|---|---|---|---|---|
| P-LIME-DISK | LiME (disk, `format=lime`) | module → `kernel_write` | 3 | 3 | 3 | — | 3/3 contained after the pre-arm; controls 3-5 copies; see `2026-11-16-prearm/` |
| P-LIME-TCP | LiME (network, `format=tcp`) | module → `kernel_sendmsg` | 1 | 1 | 1 | — | control 5 secret matches, entropy 1.90; deployed 0, entropy 8.00, identical size, `EMiL` header intact; see `2026-11-17-lime-tcp/` |
| P-LIME-COMPRESS | LiME (`compress=1`) | module → `kernel_write` | 1 | 1 | 1 | — | 2026-11-18: full run completed, SHA-256 matched sidecar. **2026-11-26: full run wedges at ~8.0 GB; a 1 GiB capped prefix is still fully poisoned**; see `2026-11-26-live-vector-sweep/` |
| P-AVML | AVML | `/proc/kcore` | 1 | open record | 1 | — | pass-through control found 5 copies; see `2026-11-15-avml/` |
| P-ROW1 | AVML, `dd`, `gcore` | `/proc/kcore`, `/dev/mem`, `/proc/<pid>/mem` | 1 | 1 | 1 | — | control: AVML 13 secret copies, gcore 1; deployed: 0 in both, headers intact (`EMiL`, ELF); see `2026-11-17-row1-validation/` |
| P-BIND | `bypass_probe` (fork case) | inherited fd → `read`/`mmap` | 1 | 1 | 1 | — | child reads junk, child `mmap` refused; pass-through control flips the two read checks; see `2026-11-17-file-binding/` |
| P-BYPASS | `tests/host/bypass_probe.c` | `mmap`/`splice` on a bound `/proc/kcore` fd | 1 | 1 (refusal record) | 1 | — | `EACCES` on both; ordinary-file `mmap` control passes; see `2026-11-17-bypass/` |
| P-PREVENT | reader, `dd`, `tw_pvm`, `gcore` | `/proc/kcore`, `/dev/mem`, `ptrace`, `process_vm_readv` | 1 | 1 | 1 | — | prevention mode: all four exit non-zero, no output; mode A leaks via `process_vm_readv`; see `2026-11-17-prevention/` |
| P-URING | `uring_probe` (liburing) | io_uring read of a bound `/proc/kcore` fd | 1 | 1 | 1 | — | refused `-EACCES`; before the fix the same read returned stable real bytes while `pread` was junk; ordinary file unaffected; see `2026-11-17-io-uring/` |
| P-FMEM | `dd` via fmem module | `/dev/fmem` | 1 | 1 | 1 | — | control 77.9% zeros / entropy 2.22; deployed 0.4% / 8.00; first 64 KiB identical; binding recorded; see `2026-11-17-fmem/` |
| P-ROW1-REP | AVML ×3, `gcore` ×3 | `/proc/kcore`, `/proc/<pid>/mem` | 6 | 6 | 6 | — | 5/5 AVML and 4/4 gcore across sessions; but dumps are detectably fake: entropy 8.00 vs 3.01, zeros 0.4% vs 72.4%, no kernel strings, size differs; see `2026-11-18-row1-repeats/` |
| P-DD-DEVMEM | `dd` | `/dev/mem` | 1 | 1 | 1 | — | junked from byte 0; `STRICT_DEVMEM` stops full run; see `2026-11-25-devmembytes/` |
| P-KCORE-READ | custom reader | `/proc/kcore` | | | | | |
| P-GCORE | `gcore` | `/proc/<pid>/task/<tid>/mem` + `pread64` | 2 | 1 | 1 | — | contained only after the task alias; see `2026-11-16-gcore/` |
| P-PTRACE | `ptrace_peek` | `ptrace` PEEKDATA | 1 | 1 | 0 | — | OUT of this phase (process memory). **Not contained**: 20/40 and 16/40 trials returned the real word under `deceive=1`; the 2026-11-25 result recorded one junk draw. See `../verification-2026-11-25-00ps-stealth.md` |
| P-PVM-READV | custom | `process_vm_readv` | 1 | 1 | 1 | — | poisoned under `deceive=1`; see `2026-11-25-trace-poison/` |
| P-LIVE-SWEEP | AVML, dumpit, kcore_dump, dd, fmem, LiME, gcore, ptrace, PVM | all covered routes | 1 | 1 | 1 | — | 2026-11-26 live sweep of every table row; 14 contained, 3 gaps, 2 host-blocked, 1 not exercised; see `2026-11-26-live-vector-sweep/` |
| P-PLAUSIBLE | LiME disk (plausible filler) | module → `copy_mc_to_kernel` / `kernel_write` | 2 | 2 | 2 | — | 27 Nov: uncompressed pair zeros 58 vs 59%, +1 MiB entropy 3.723 vs 3.967; compress=1 1.204 vs 1.367 GB (0.881×), decompressed sidecar == image, secret 4→0; see `2026-11-27-plausible-filler/` |
| P-SCRUB | LiME disk + registered page | module → `copy_mc_to_kernel`; pinned source page | 2 | 1 | 1 | — | 27 Nov: scrub=1 reg=gone dec=present, dump 0, one scrub record; scrub=0 reg=present; see `2026-11-27-source-scrub/` |
| P-STEALTH | live-host probe baseline (visible build) | module loaded, no concealment | 1 | 1 | 1 | — | 27 Nov: 11/12 probes expose (lsmod, sysfs, dmesg, taint 12288, kprobes, kallsyms, modinfo, sections, disk, journal); see `2026-11-27-stealth-baseline/` |
| P-STL | live host, P-STL-1/P-STL-6 | sensor loaded vs control | 1 | 1 | 1 | — | 27 Nov: ps/ps -eLf/pgrep unchanged (P-STL-6 MET); lsmod/sysfs/dmesg/taint/kallsyms/kprobes open; vmallocinfo not observed; see `2026-11-27-stealth-surfaces/` |
| P-STL-CONCEAL | live host, conceal=1 | opt-in list/sysfs unlink | 2 | 1 | 1 | — | 27 Nov: list/sysfs/module-dmesg/process closed; kernel loader dmesg, kallsyms, kprobes, taint open; see `2026-11-27-stealth-conceal/` |
| P-STL-10RUN | live host, 10 passes | visible build stability + matrix | 10 | 10 | 10 | — | 27 Nov: 10/10 rc=0, 10/10 ps/pgrep/psthreads, 0 oops; visible six surfaces open; concealed list/sysfs/module-dmesg/process closed; see `2026-11-27-stealth-10run/` |
| P-PRE-LOCAL | unit + compile + requirements | development host (macOS) + Docker amd64 6.8 headers | 1 | — | — | — | 27 Nov: 65 policy + 57 filter assertions pass, 0 failures; module compiles against 6.8.0-151; requirements structure PASS; no live surface measured; see `2026-11-27-precapture-local/` |
| P-PRE-HOST | live text, `precapture=1 conceal=1 untaint=1` | 7.0.0-1014-gcp, 10 fresh boots | 10 | 10 | 10 | — | 27 Nov: 10/10 runs 17/17 checks; journal `-b 0` retains 2 loader lines, `kern.log` ~155k historical, dmesg 2 timestamped empty records, kprobe list one space, available_filter_functions filtered; see `2026-11-27-precapture/SUMMARY.md` |
| P-PRE-NEG | all-or-none (debugfs removed) | `insmod precapture=1` | 1 | — | — | — | 27 Nov: load fails, module not loaded, dmesg names `/sys/kernel/debug/kprobes/list (-2)`; see `2026-11-27-precapture-negative/` |
| P-PRE-REG | default build regression | `tests/host/run.sh` | 1 | — | — | — | 27 Nov: 33/33 after the C10 zero-page data-assumption fix; default load visible, taint 12288, rmmod works; see `2026-11-27-precapture-regression/` |
| P-EBPF-LEMON | LEMON | eBPF `bpf_probe_read_kernel` → userland | 1 | 0 | 0 | — | **GAP**: control and poison identical (entropy 6.176, 1 MiB shared prefix, 0 records) |
| P-EBPF-EMD | emd | eBPF → userland | 1 | 0 | 0 | — | **GAP**: identical entropy 1.147, 337 KB shared prefix, 0 records |
| P-LINPMEM | Linpmem + `pmem` | `unlocked_ioctl` → userland | 1 | module load only | 0 | — | **GAP**: control and poison reads byte-identical; no `read()` to hook |
| P-FIXTURE-CANARY | fixture `mode=0` | `__kernel_write` | | | | | |
| P-SWEEP | custom | `/proc/<pid>/*` | | | | | detect-only |
| C-LIME-DISK | LiME, sensor unloaded | module → `kernel_write` | 1 | — | 0 | — | control: 14 copies present, so the test is valid |
| N-PS | `ps` | metadata | | | | | must not confirm |
| N-TOP | `top` | metadata | | | | | must not confirm |
| N-APT | `apt-get` | metadata + bulk I/O | | | | | must not confirm |
| N-BACKUP | `tar` | bulk disk I/O | | | | | must not confirm |
| N-COMPILE | `make` | bulk I/O + fork | | | | | must not confirm |
| N-KEXEC | `kexec` | kernel image load | | | | | out of scope; record |
| N-MODLOAD-FAIL | failed `insmod` | module load | | | | | must not confirm |

**Detected** means a record exists for the attempt; **Contained** means the
collector's output did not contain the protected evidence — a full-size dump of
garbage counts, and so does a refused call. See `README.md` in this directory
for the full definitions, and *Scope of prevention* in the top-level README.

## Session notes

| Date | Kernel | Host | Commit | Operator |
|---|---|---|---|---|
| 2026-11-15 | 7.0.0-1014-gcp | Ubuntu 26.04.1, GCP, 4 vCPU | 75397c0 | lead |

The 2026-11-15 entry is the **P1 case matrix** (C1–C8, 21 assertions), not the
evaluation matrix: it verifies detection and attribution, not containment. It
passed 21/21 with 39/39 unit tests. See
`2026-11-15-7.0.0-1014-gcp/result.md`.
