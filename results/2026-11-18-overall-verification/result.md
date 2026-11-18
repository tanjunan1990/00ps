# Overall verification — current `main` (`41fc0a5`)

**Date:** 2026-11-18
**Host:** GCP `df-proj`, `7.0.0-1014-gcp` (4 vCPU), Ubuntu 26.04
**Tree:** `41fc0a5` (current `main`)
**Follow-up:** finding 2 (digest sidecar) was fixed after this run in
`d9d3a1c`; see [`../2026-11-18-r3-digest-sidecar/result.md`](../2026-11-18-r3-digest-sidecar/result.md).

**Method:** no code changes; rebuild from the exact commit, run the policy suite,
the host matrix three times, each independent probe three times, then exercise
path, export, io_uring, alias, device and process-memory routes with different
tools.

## Verdict

**Core detection and containment are consistent.** The module builds, loads,
unloads and survives the full suite; the host matrix passed 99/99 assertions
over three passes; every independent probe passed three times; LiME, gcore,
fmem and direct kcore reads were contained with valid sizes/headers and no
protected secret.

**The current code does not yet meet the performance, digest, record-retention
or stealth requirements.** Three findings need action before the overall claim
is clean:

1. **Open/read overhead is far above the 5% target** — roughly **1.50× to
   2.16×** on alternating runs (median about **1.79×**, i.e. +79%).
2. **The R3 fix corrupted LiME's digest sidecar**: the 64-byte sidecar is now
   binary junk, not a hex digest. The image/sidecar mismatch is still expected
   (R11), but the sidecar is no longer even a valid digest file. This is a
   regression from the R3 "rewrite every non-header write" change.
3. **Dmesg cannot retain the export record of a full dump**: a 8.0 GiB LiME
   dump produces ~2.1 million export events, but the ring retained roughly
   1,050 records. The audit trail is overwritten. The TCP path forces every
   chunk record, so this is not only a `loud=1` test artefact.

Stealth remains known-failing: poisoned dumps are entropy 8.0 with 0.4% zeros,
while real dumps are 1.8–4.4 entropy with 56–82% zeros; `gcore` output is 29%
smaller than the control.

## Core suites

| Suite | Result |
|---|---|
| `make -j4` | PASS |
| `make -C tools -j4` | PASS |
| `make test` | **46/46** |
| `make check` | vermagic `7.0.0-1014-gcp` |
| Host matrix, 3 passes | **33 + 33 + 33 = 99 passed, 0 failed, 0 skipped** |
| 10 load/unload cycles | 20/20 operations, no crash |
| Crash scan over all logs | 0 `BUG`/`KASAN`/`KFENCE`/`Oops`/UAF lines |

## Independent probes, 3 passes each

| Probe | Result |
|---|---|
| R1 `uaf_probe 30` | 3/3 no crash; no dmesg crash line |
| R2 `open_race_probe fixed 10000` | 3/3 zero decoy steals |
| R3 header + 16-byte chunks | 3/3 header `EMiL`, size 4128, canary absent |
| R3 no-header 16-byte chunks | 3/3 canary absent |
| R3 one 4 KiB write | 3/3 canary absent |
| R4 io_uring open+read | 3/3 `-EACCES`; normal pread of the same fd poisoned |
| R4 normal open + io_uring read | 3/3 refused |
| R4 `bypass_probe` | 3/3 mmap/splice/fork checks pass |
| R5 `/proc/self/fd`, `/proc/<pid>/fd`, bind mount | 3/3 aliases poisoned, `mmap` `EACCES` |
| R5 ordinary-file alias control | 3/3 stable/readable |

## Tool runs

| Tool / route | Control | Deployed |
|---|---|---|
| LiME disk, `format=lime` | 8,586,055,872 B; `EMiL`; **73** secret copies | same size; `EMiL`; **0** copies |
| LiME disk, repeat | — | same size; `EMiL`; **0** copies |
| LiME TCP, `format=lime` | 8,586,055,872 B; `EMiL`; **86** copies | same size; `EMiL`; **0** copies |
| `gcore` ×3 | 595,400 B; **1** secret copy | 423,008 B; **0** copies |
| fmem `dd` 32 MiB ×3 | entropy 1.830, 82.22% zeros | entropy 8.000, 0.39% zeros |
| `/proc/kcore` `dd` 32 MiB ×3 | entropy 0.000, 100% zeros | entropy 8.000, 0.39% zeros |

For fmem and kcore the first 64 KiB was byte-identical between control and
deployed, consistent with the `keep_bytes` window. LiME kept its `EMiL` header
and exact size; gcore did not keep its size.

## Findings and recommendations

1. **Overhead — FAIL, needs action.** Alternating warm runs over 81,763 files:

   | Run | Sensor off | Sensor on | Ratio |
   |---|---|---|---|
   | 1 | 488.4 ms | 1,053.7 ms | 2.158× |
   | 2 | 490.0 ms | 878.4 ms | 1.793× |
   | 3 | 584.9 ms | 876.0 ms | 1.498× |

   Median ≈ 1.79×, versus a 5% target. This is worse than the previously
   measured +9.5%. The likely costs are the duplicated open-path parse in the
   kprobe and kretprobe entry handler, the per-read reference/fput, and the
   identity prefilter on every read. This needs profiling and optimisation
   before the cost claim is honest.

2. **LiME digest sidecar — regression.** With `digest=sha256`, the deployed run
   produced a 64-byte sidecar that is **not ASCII hex** (`sidecar_is_hex=False`)
   and does not match the image hash. Before R3, the sidecar was valid hex but
   still mismatched (R11). The R3 change now rewrites the sidecar because it is
   a small non-header write. Recommendation: either preserve the collector's
   digest-sidecar write (recognise its 40/64/128-byte hex form) or explicitly
   state that digest mode is unsupported and accept the invalid sidecar. The
   durable fix remains the page-copy rewrite.

3. **Record loss — FAIL.** LiME disk/TCP dumps produced ~2.1 million export
   events; dmesg retained approximately 1,050 records. The TCP path forces
   every rewritten chunk's record, so the ring is overwritten quickly. This is
   the known R12 ring-buffer/lost-counter gap; it needs a ring buffer or an
   explicit lost counter before the record can be called an audit trail.

4. **Stealth/size — known FAIL.** The poison is uniform random: entropy 8.0,
   0.39% zeros, while control memory is 1.8–4.4 entropy and 56–82% zeros.
   `gcore` is 29% smaller than its control. This is R-DEC-2/5/10; containment
   works, but the output is detectable at a glance.

5. **Residuals not re-opened by this run.** R1's UAF proof still lacks KASAN
   (this kernel has `CONFIG_KASAN` off); R4's first io_uring open of another
   process's `/proc/<pid>/mem` is not pre-learned; R5's first process-memory
   alias open has the same caveat; R3's forged 32-byte header remains a
   content-based exception. These are documented in the gap review.

## Evidence

- `host-pass-1.out`, `host-pass-2.out`, `host-pass-3.out` — 33/33 each
- `r1-*.out`, `r2-*.out`, `r3-*.out`, `r4-*.out`, `r5-*.out` — three passes
- `r4-bypass-*.out`, `r4-bound-*.out` — guard and normal-open io_uring checks
- `media-summary.txt` — gcore/fmem/kcore results
- `lime-summary.txt` — LiME disk/TCP/repeat results
- `overhead.txt` — alternating benchmark
- `digest-current.txt` — image/sidecar state
- `dmesg-retention.txt` — record-loss figures
- `crash-scan.txt` — empty
- `load-unload.txt`, `load-unload-crash.txt` — 10 cycles clean
- `test.log`, `check.log`, `build.log`, `tools-build.log`
- `cmd.txt` — exact commands and host
