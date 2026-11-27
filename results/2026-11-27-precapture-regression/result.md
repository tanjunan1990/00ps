# Pre-capture regression — default build, 27 November 2026

**Expected.** With `precapture=0` (the default), the build behaves as before:
it loads, is visible in `lsmod`/`/sys/module`, prints its manifest/records,
taints the kernel, and `rmmod` works. The P1 host case matrix should stay
green; the D5 read/syslog hooks must not change the default path.

**Observed.**

| Check | Result |
|---|---|
| `insmod` default | exit 0; `tripwire_lkm` visible in `lsmod` |
| taint | 12288 (OOT + unsigned), as before |
| dmesg | manifest/records present |
| `rmmod` | exit 0; module gone |
| `tests/host/run.sh` | **33 passed, 0 failed, 0 skipped** (`run.out`) |

**C10 note.** The first two regression runs failed C10
("two poisoned preadv runs returned identical bytes"). The cause was the test's
data assumption, not the sensor: at `1 MiB`, `/proc/kcore` returned an all-zero
page, and the zero-preserving filler correctly passes all-zero blocks through,
so two poisoned runs are identical. At offset 0 the source is the non-zero ELF
header; with `keep_bytes=0` the two poisoned `preadv` runs differ, confirming
the hook fires. `tests/host/run.sh` now uses offset 0 for the poisoned pair and
records why. The final run is 33/33.

**Verdict.** **PASS** for the default-build regression. D5 is inert at
`precapture=0`; the refusal/preadv paths still work. The final build (with the
`available_filter_functions` surface) was re-checked separately: default load
visible, taint 12288, `rmmod` works (`final-default.out`).
