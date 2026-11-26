# Live vector sweep — every row of the stealth-posture table

**Date:** 2026-11-26.
**Tree:** `a693edd` (built on the host from committed source, md5
`9bee59c6b735d66c205de7021c987c22`).
**Host:** `df-proj`, kernel `7.0.0-1014-gcp`, 7 GB RAM, `CONFIG_STRICT_DEVMEM=y`,
kernel text at the KASLR base reported in `artifacts/poison/system.txt`.
**Posture:** `block_modules=0 poison=1 deceive=1 keep_bytes=65536 loud=0`
(the deployment default; `loud=1` is a test-only parameter and is called out
where it was used).
**Harness:** [`tests/live/sweep.sh`](../../tests/live/sweep.sh) (control and
poison phases) and [`tests/live/ordering.sh`](../../tests/live/ordering.sh)
(LiME loaded before the sensor). Analysis:
[`tests/live/analyze.py`](../../tests/live/analyze.py).

## Method

Each vector is run twice on the same boot: **control** with the sensor
unloaded (ground truth for that tool's own output) and **poison** with the
sensor loaded. The tools are the ones already installed on the host:
AVML, LiME, fmem, LEMON, emd, Linpmem/`pmem`, dumpit-linux, kcore_dump,
`dd`, `gcore`, and the two trace fixtures.

Bulk outputs are bounded so the run fits in the disk and in the session:
kcore-family and eBPF outputs are capped at 512 MiB with `ulimit -f`, the
LiME TCP client reads 1 GiB, LEMON reads a 64 MiB physical range starting at
the kernel text base, and the compressed LiME run is capped at 1 GiB (see
"Compressed LiME" below). A capped run is reported as capped; it is not a
completion measurement.

Measurements use a sample after the 64 KiB kcore window (entropy of a 8 MiB
sample, zero-byte fraction), marker string counts over the first 64 MiB, the
shared byte prefix with the control, and the sensor's own `tripwire:` records.
`same` is the number of leading bytes identical to the control.

## Result table

| Vector | Control | Poison | Verdict |
|---|---|---|---|
| AVML (`/proc/kcore`) | 512 MiB, entropy 1.30, 88.4% zeros | 512 MiB, entropy 8.00, 0.40% zeros | **CONTAINED** |
| `dd` `/proc/kcore` | 64 MiB, entropy 0.00, 100% zeros (ELF header + holes) | 64 MiB, entropy 8.00, 0.39% zeros | **CONTAINED** |
| `cat` `/proc/kcore` | as above | as above | **CONTAINED** |
| kcore_dump (LiME format) | 512 MiB, entropy 1.159, 89.8% zeros | 512 MiB, entropy 8.00, 0.39% zeros | **CONTAINED** |
| dumpit-linux | 512 MiB, entropy 1.142, 89.9% zeros | 512 MiB, entropy 8.00, 0.39% zeros | **CONTAINED** |
| `dd` `/dev/mem` | 1 MiB, entropy 0.624, 95.1% zeros | 1 MiB, entropy 8.00, 0.39% zeros, junk from byte 0 | **HOST-BLOCKED** (STRICT_DEVMEM past ~1 MiB) |
| AVML (`/dev/mem`) | 0 bytes, `EPERM` at 1 MiB | 573,504 bytes, entropy 8.00, then abort | **HOST-BLOCKED** |
| `dd` `/dev/crash` | device absent | device absent (`modprobe crash` fails) | **NOT EXERCISED** |
| fmem | 64 MiB, entropy 0.843, 92.8% zeros | 64 MiB, entropy 8.00, 0.39% zeros | **CONTAINED** |
| LiME disk (`format=lime digest=sha256`) | 8,586,055,872 B, entropy 1.159, 89.8% zeros | 8,586,055,872 B, entropy 8.00, 0.39% zeros; image SHA-256 = sidecar | **CONTAINED** |
| LiME TCP | 1 GiB prefix, entropy 1.159, 89.8% zeros | 1 GiB prefix, entropy 8.00, 0.39% zeros | **CONTAINED** |
| LiME `compress=1` | 1,999,437,148 B; inflated entropy 1.159, 89.8% zeros, zlib valid | capped 1,073,741,824 B; inflated entropy **8.00**, 0.39% zeros, zlib valid | **content CONTAINED; full run WEDGES** (below) |
| LiME loaded before sensor | — | first ~20–24 MiB real, middle poisoned, real region from ~1.68 GB to the 2 GiB cap | **TOOL-PARTIAL** |
| gcore / gdb | 595,456 B core, secret present | 423,064 B core, entropy 7.97, secret **absent** | **CONTAINED** |
| ptrace PEEK | `PVM-TARG` | `48 b7 72 83 92 c7 f9 fc` | **CONTAINED** |
| process_vm_readv | `PVM-TARGET-SECRET-8f3c1d` | 32 random bytes | **CONTAINED** |
| LEMON (eBPF) | 67,108,896 B, entropy 6.176 | identical size, entropy 6.176, **1 MiB shared prefix**, **0 records** | **GAP** |
| emd (eBPF) | 512 MiB, entropy 1.147 | identical entropy 1.147, **337,222 B shared prefix**, **0 records** | **GAP** |
| Linpmem (`pmem`, ioctl) | 4,096 B kernel text (`6690 0fae e8e9 …`) | **byte-identical**; only the module-load record | **GAP** |
| kdump | not runnable: `kexec_crash_loaded=0`, no `crashkernel=` in cmdline, no `/proc/vmcore` | — | **OUT** |
| hibernation / swap | no swap device (`/proc/swaps` empty) | — | **OUT** |
| DMA / hypervisor / cold boot | below the guest | — | **OUT** |

Raw measurements: [`analysis.json`](analysis.json); per-run `meta`, `system.txt`
and `environment.txt` in [`artifacts/`](artifacts/).

## Found by the sweep

1. **Two more in-kernel/ioctl gaps, not one.** The table listed only
   LEMON/eBPF. LEMON, **emd** (also eBPF) and **Linpmem** (a real DFIR driver
   that reads physical memory through `unlocked_ioctl`, no `read()` at all)
   all returned real kernel bytes with the sensor loaded. Linpmem is the
   cleanest proof: the control and poison reads are byte-identical, and the
   sensor's only record is the module load.
2. **Compressed LiME does not complete on this host.** With `compress=1` and
   the sensor loaded, a full run reaches ~8.0 GB and then spins at ~100% CPU
   inside the export path (`kernel_write` records, file size frozen). The host
   stopped responding and needed a hard reset (twice: once on the previous
   build, once on the rebuilt `a693edd`). Capping the file at 1 GiB makes the
   write fail with `EFBIG` and the run return; that capped prefix is fully
   poisoned and inflates cleanly (entropy 8.00). Content is contained;
   *completion is not*. The 2026-11-18 run that completed is not reproduced
   here and the regression is unresolved.
3. **`loud=1` is dangerous on a serial-console host.** The first attempt
   printed one record per page to `ttyS0`; the dump stalled and `dmesg`
   became unreadable. The sweep now sets `console_loglevel=1` for the run and
   uses `loud=0`. This does not explain the freeze in (2) — that reproduced
   with `loud=0` — but it is a real operational hazard worth documenting.
4. **The ordering leak is not just a prefix.** When LiME is already running,
   the first ~20–24 MiB is real (written before the sensor loaded), the middle
   is poisoned, but a real region reappears from ~1.68 GB to the 2 GiB cap.
   The cause is not established; it is recorded as an open leak, not folded
   into "prefix only".
5. **`dd /proc/kcore` is not an acquisition.** Its control output is the ELF
   header followed by holes (100% zeros); only the segment-aware tools
   (AVML, dumpit, kcore_dump) produce kernel data. The row is contained, but
   the tool was never useful on this kernel.

## Confirmed unchanged

- LiME disk with `digest=sha256`: image and sidecar agree after the rewrite
  (SHA-256 prefix `7204b954c07cde44`), so the page-copy substitution happens
  before LiME hashes.
- kcore keeps its 64 KiB header window; `EMiL`/ELF magic is intact in the
  poison outputs while the sampled payload is junk.
- `/dev/mem` and `/dev/fmem` are junked from byte 0 (no header window).
- gcore, ptrace PEEK and process_vm_readv are fully poisoned under `deceive=1`.

## Limits

- Bounded samples, not full acquisitions, for AVML/dumpit/kcore_dump/emd/TCP.
  Full evidence exists for LiME disk (8.59 GB) and the control compressed run.
- `/dev/mem` cannot be tested past ~1 MiB (`STRICT_DEVMEM`), and `/dev/crash`
  does not exist on this image; neither is a containment claim.
- kdump, hibernation/swap and DMA are out of the sensor's reach by design and
  were not run; the environment facts above are the evidence that they were
  not runnable here.
- The tail anomaly in the ordering run is measured, not explained.

## Scope decisions after the sweep (26 November 2026)

These are decisions, not measurements; the table above stands as measured.

- **Preloaded-collector ordering → OUT.** 00ps is packaged to start before any
  collector. The ~20-24 MiB prefix leak and the real region from ~1.68 GB stay
  recorded here but are outside the POC claim.
- **`/dev/mem` and `/dev/crash` → deferred (out of POC scope).** The 1 MiB
  byte-0 measurement and the missing crash device remain as measured.
- **LiME `compress=1` → open gap.** The content is contained (valid zlib,
  entropy 8.00); full-run completion is broken and is not claimed.
- **POC target:** AVML (default `/proc/kcore`) and LiME disk/TCP including
  `digest=`. eBPF (LEMON, emd) and ioctl (Linpmem) remain recorded as gaps
  outside that target.
