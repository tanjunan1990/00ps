# R5 fix check — reopen through an alias is covered by file identity

**Date:** 2026-11-18
**Host:** GCP `df-proj`, `7.0.0-1014-gcp` (4 vCPU), Ubuntu 26.04
**Fix:** `6a9e0bc` — the R4 learned-inode identity table. **No additional R5
production code was needed**; this run verifies that the same identity match
closes the reopen/bind-mount case.
**Tested tree:** `b2e9e15`
**Pre-fix tree:** `02cee3a` (before the identity table)
**Gap:** R5 — binding keyed to one `struct file`, so a reopened alias is
unprotected ([`docs/GAP-REVIEW-2026-11-18.md`](../../docs/GAP-REVIEW-2026-11-18.md) R5)

## Source of the issue

`poison_is_channel()` required `e->file == file`, i.e. the exact same open-file
object. `/proc/self/fd/N`, `/proc/<pid>/fd/N` and a bind mount all create a new
`struct file` for the same inode. The path classifier also sees the alias path,
not `/proc/kcore`, so the new file was never bound and its reads were real.

The R4 identity table already changed the relevant lookup: a learned channel is
matched by `i_ino` + superblock device + `i_generation`, not by the open-file
pointer. The read paths (`read`/`pread`, the `readv` family, io_uring) and the
mmap/splice/sendfile/copy guards all use `tw_file_is_channel()`, so an alias is
recognised at first use even though it was not bound at open.

## Tests

`tests/host/reopen_probe.c` reads an alias past `keep_bytes` (64 KiB) twice.
Identical reads mean the alias is unprotected; different reads mean it was
poisoned. It also calls `mmap` and records the errno.

| Test | Pre-fix `02cee3a` | Fixed `b2e9e15` |
|---|---|---|
| `/proc/self/fd/N` alias | stable reads; `mmap` `EIO` (5) | **poisoned**, `mmap` `EACCES` (13) |
| `/proc/<pid>/fd/N` alias | — | **poisoned**, `mmap` `EACCES` |
| bind mount of `/proc/kcore` | stable reads; `mmap` `EIO` | **poisoned**, `mmap` `EACCES` |
| canonical `/proc/kcore` | bound, `mmap` `EACCES` | bound, `mmap` `EACCES` |
| ordinary file via `/proc/self/fd` | stable | stable (control unaffected) |

The fixed dmesg shows the alias being bound at read time:

```
tripwire: learned 3 channel inode(s) for identity checks
tripwire: poisoning reads on fd 3 by pid ... (reopen_probe)
```

### Regression

| Check | Result |
|---|---|
| `make test` | 46/46 |
| `make check` | vermagic `7.0.0-1014-gcp` |
| `tests/host/run.sh` | 33 passed, 0 failed, 0 skipped |
| R4 io_uring open | refused |
| R2 decoy race | 0 steals / 10,000 |
| R1 UAF probe | 30 s, no crash |
| R3 header + 16-byte chunks | header `EMiL`, size 4128, canary absent |

## Verdict

**R5 is closed for canonical channels.** A reopened `/proc/kcore` via
`/proc/self/fd/N`, `/proc/<pid>/fd/N` or a bind mount is poisoned on read and
refused on `mmap`; ordinary files through the same alias mechanism remain
unaffected. This is the same inode-identity fix introduced for R4, so no new
production change was required for R5.

**Residual:** a first open of another process's `/proc/<pid>/mem` through an
alias, with no prior normal open, is not pre-learned; `/dev/fmem` loaded after
the sensor has the same first-alias caveat. The identity table currently
pre-learns the canonical proc/device channels and records every normal channel
open.

## Evidence

- `prefix-self.out`, `prefix-bind.out` — pre-fix aliases stable
- `fixed-self.out`, `fixed-pid.out`, `fixed-bind.out` — aliases poisoned/refused
- `fixed-ordinary.out` — ordinary-file control unaffected
- `fixed-dmesg.txt` — learned identity and alias binding records
- `host-matrix.out`, `test.log`, `check.log`, `build.log`, `tools-build.log`
- `r1-regression.out`, `r2-regression.out`, `r3-regression.out`,
  `r4-regression.out`, `dmesg-check.txt`
- `cmd.txt` — exact commands and host
