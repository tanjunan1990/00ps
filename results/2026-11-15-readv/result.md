# Read-family merge — readv / preadv / preadv2

**Date:** 2026-11-15.
**Tree:** `03bb1eb` + the read-family patch committed with this result.
**Host:** `7.0.0-1014-gcp`.

## What was added

The poison engine covered `read` and `pread64`. A collector that reads a
poisoned channel through iovecs bypassed it with one syscall choice. The
read-family hooks now cover `readv`, `preadv` and `preadv2`, with the
`keep_bytes` window applied to the byte stream across the iovec array rather
than per iovec.

## Test (C10)

- **Control:** same reader, `keep_bytes=100000000`, `preadv` at 1 MiB, compared
  against `dd` at the same offset. They agree byte-for-byte, so the reader and
  the pass-through path are correct.
- **preadv test:** default window, two runs at 1 MiB. The two outputs differ,
  which can only happen if the iovec buffers were rewritten.
- **Sequential readv test:** two 64 KiB `readv` calls. The first is inside the
  window and kept; the second is past it and rewritten, so two runs differ.

Matrix: **33 passed, 0 failed, 0 skipped**.

## Not covered by this merge

- `dup()` of a poisoned descriptor: binding is still keyed on `(tgid, fd)`, so a
  duplicated descriptor is not bound. v0.5's `struct file` binding plus
  `__fput` release is the fix and is still outstanding.
- Path aliasing (symlink, relative path, bind mount): channels are still matched
  by the string passed at open, not the resolved path.
- `splice` / `sendfile`: no diversion in this tree yet.
- `preadv2` is armed and its offset decoding is implemented, but C10 does not
  exercise it separately.

These are stated so the report's coverage table does not imply more than the
tests show.
