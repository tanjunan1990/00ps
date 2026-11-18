# R4 fix — io_uring-open channels recognised at read time

**Date:** 2026-11-18
**Host:** GCP `df-proj`, `7.0.0-1014-gcp` (4 vCPU), Ubuntu 26.04
**Fix commit:** `6a9e0bc` — `fix(r4): recognise learned channel inodes at read time`
**Pre-fix code:** `02cee3a` (R3 fix, no identity table)
**Gap:** R4 — io_uring can open `/proc/kcore` without the normal open hook
([`docs/GAP-REVIEW-2026-11-18.md`](../../docs/GAP-REVIEW-2026-11-18.md) R4)

## What changed

The old io_uring read hook only refused a file that the normal open hook had
already bound. `IORING_OP_OPENAT` does not pass that hook, so the file was never
bound and `io_read` treated it as ordinary.

The fix adds a learned channel-identity table:

- at module init, before any hook is armed, `tw_learn_channel_inodes()` uses
  `filp_open()` to learn the inodes of `/proc/kcore`, `/dev/mem`,
  `/dev/crash` and `/dev/fmem` (if present);
- every normal channel open also records its inode identity;
- the read guards now use `tw_file_is_channel()` = bound **or** learned
  identity; the io_uring read, normal `read`/`pread`, `readv` family,
  `mmap`/`splice`/`sendfile`/`copy_file_range` guards all use it.

Identity is `i_ino` + superblock device + `i_generation`, so aliases and
reopens match, and inode reuse is rejected by the generation check. The
canonical-channel pre-learn is why a first open through io_uring is still
recognised.

## Tests

`tests/host/uring_open_probe.c` opens `/proc/kcore` with
`IORING_OP_OPENAT`, reads it with `IORING_OP_READ`, then reads the same fd with
ordinary `pread`.

| Test | Pre-fix `02cee3a` | Fixed `6a9e0bc` |
|---|---|---|
| io_uring open of kcore | succeeds (`KCORE_OPEN=4`) | succeeds (`KCORE_OPEN=4`) |
| io_uring read of that fd | `256/256`, **stable** | **`-13/-13` — refused** |
| normal `pread` of that fd | `256/256`, **stable** | `256/256`, **not stable** (poisoned) |
| ordinary file via io_uring | `CONTROL_READ=64` | `CONTROL_READ=64` |

The dmesg record:

```
tripwire: learned 3 channel inode(s) for identity checks
tripwire: io_uring read: refused on a channel file
tripwire: io_uring [attempt] ... task=user:... (uring_open_prob)
```

`uring_probe` (normal open, io_uring read) still refuses: `res=-13`.
`bypass_probe` still passes all checks (ordinary mmap, bound mmap/splice,
forked child reads junk, inherited mmap refused).

### Regression

| Check | Result |
|---|---|
| `make test` | 46/46 |
| `make check` | vermagic `7.0.0-1014-gcp` |
| `tests/host/run.sh` | **33 passed, 0 failed, 0 skipped** |
| R2 decoy race | 0 steals / 10,000 |
| R1 UAF probe | 30 s, no crash |
| R3 header + 16-byte chunks | header `EMiL`, size 4128, canary **absent** |

## Verdict

**R4 is closed for the canonical channels on the target kernel.** A file opened
and read entirely through io_uring is refused, and a normal read of a file that
io_uring opened is poisoned. The ordinary-file control works, so the guard is
not simply refusing io_uring reads.

**Residual:** the pre-learn covers the canonical proc and device channels.
`/proc/<pid>/mem` is learned when a normal open sees it; a **first** open of
another process's mem through io_uring, with no prior normal open, is still not
covered. `/dev/fmem` loaded after the sensor is learned on its first normal
open; a first io_uring open of it would miss until then. The durable fix is the
same identity check applied to a broader set of proc dentries, or a hook on
`io_openat` itself; the current fix prioritises the reviewed `/proc/kcore`
route.

## Evidence

- `prefix-uring.out` — pre-fix: io_uring read stable, normal pread stable
- `fixed-uring.out` — fixed: io_uring read `-EACCES`, normal pread poisoned
- `fixed-uring-read.out` — existing normal-open + io_uring read still refused
- `fixed-bypass.out` — mmap/splice/fork guard still passes
- `fixed-dmesg.txt` — learned identities and io_uring refusal records
- `host-matrix.out` — 33/33 host assertions
- `r1-regression.out`, `r2-regression.out`, `r3-regression.out`
- `build.log`, `base-build.log`, `tools-build.log`, `test.log`, `check.log`
- `dmesg-check.txt` — empty: no crash lines
- `cmd.txt` — exact commands and host
