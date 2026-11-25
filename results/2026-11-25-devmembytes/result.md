# Raw-device keep_bytes (junk /dev/mem from byte 0), 2026-11-25

**Change.** `keep_bytes` (64 KiB header pass-through) now applies only to
`/proc/kcore`. Raw channels — `/dev/mem`, `/dev/crash`, `/dev/fmem` — and
`/proc/<pid>/mem` have no header, so they are junked from byte 0.

**Before:** the first 64 KiB of a raw-device read was passed through real.

## Measurement (`dd if=/dev/mem`, 512 KiB, kernel `7.0.0-1014-gcp`)

| Region | Before | After |
|---|---|---|
| First 64 KiB | identical to control (real leak) | **junked** — control `53ff00f0…` vs poison `ea44fa3c…` |
| 64 KiB → 512 KiB | junked (entropy 8.00) | junked (entropy 8.00) |
| Whole 512 KiB entropy / zeros | — | 8.00 / 0.4% |

The poison is confirmed by the sensor record:
`tripwire: poisoning reads on fd 3 by pid (dd)`.

`STRICT_DEVMEM` returns `-EPERM` past ~1 MiB, so only the first 512 KiB can be
read here; the full-RAM run stays `HOST-BLOCKED`.

## `/proc/kcore` header regression

`dd if=/proc/kcore` with the sensor loaded still returns the ELF magic
(`7f454c46…`): the header window is preserved for kcore only. (Two sensor-absent
kcore reads already differ from offset 1456, so the header is stable while the
live-memory tail is not.)

## Regression

| Check | Result |
|---|---|
| `make test` | 51/51 |
| `tests/host/run.sh` | 33 passed, 0 failed, 0 skipped |
