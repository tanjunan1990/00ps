# File-keyed binding — fork and inherited fds

**Date:** 2026-11-17.
**Tree:** `f0e5b30`.
**Host:** `7.0.0-1014-gcp`, Ubuntu 26.04, 4 vCPU.
**Module settings:** defaults (`poison=1`, `keep_bytes=65536`, `loud=0`),
`block_modules=0`.

## The hole this closes

The response bound a channel to the `(tgid, fd)` pair that opened it. `fork()`
copies the fd table, so the child held the same open file under a new tgid and
the lookup missed it: the child's `read()` returned real memory, and `mmap` or
`splice` on the inherited fd was allowed. A collector only had to open the
channel in a parent and do the reading in a child.

The binding is now the `struct file` itself plus its inode, resolved from the
fd at entry. A child, a `dup()`, and an fd passed over a unix socket are the
same binding, because they are the same open file.

## Results — `tests/host/bypass_probe.c`

| Check | Expected | Observed |
|---|---|---|
| `mmap` of an ordinary file (parent) | succeeds | succeeded |
| `mmap` of an ordinary file (forked child) | succeeds | succeeded |
| `open("/proc/kcore")` in poison mode | succeeds | succeeded |
| `mmap` of the bound channel | `EACCES` | `EACCES` |
| `splice` off the bound channel | `EACCES` | `EACCES` |
| two `pread`s at offset 65536, parent | differ (junk) | differed |
| two `pread`s at offset 65536, child | differ (junk) | differed |
| `mmap` of the inherited channel in a child | `EACCES` | `EACCES` |

8/8; the probe exited 0. The child's refusal is recorded under its own pid,
which is the evidence that the binding followed the file and not the parent:

```
tripwire: mmap [attempt] ... task=user:94805(bypass_probe) ...
```

## Negative control

The same probe with `keep_bytes=10000000000` (whole read passes through)
returned the kcore bytes unchanged, and **exactly the two read checks
failed** while `mmap`/`splice` stayed refused. That shows the read checks
measure the poison and not merely "two reads differ".

```
FAIL read past the window returned stable bytes
FAIL fork: child read past the window was not poisoned
# 2 check(s) failed
```

## Limits

- **One run.** Existence, not a rate.
- **Only `/proc/kcore`.** `/dev/mem` and `/proc/<pid>/mem` share the binding
  and the lookup but were not exercised.
- **fd passing over a unix socket** is covered by the same mechanism and is
  not tested here.
- **Stale entries are not stress-tested.** No reference is held on the file;
  an entry is trusted only when both the address and the inode match, which is
  argued in the code comment rather than measured under slab reuse.
- **Read poisoning is sampled at one offset**, not swept.
