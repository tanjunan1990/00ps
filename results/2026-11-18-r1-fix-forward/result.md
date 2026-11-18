# R1 fix-forward — buildable and stress-clean on 7.0.0-1014-gcp

**Date:** 2026-11-18
**Host:** GCP `df-proj`, `7.0.0-1014-gcp` (4 vCPU), Ubuntu 26.04
**Fix commit:** `c92da40` — `fix(r1): pin the fd lookup with the 7.0 file-ref API`
**Base:** `5eabf0a` (includes the teammate's `a0d3596` R1 change)
**Gap:** R1 — unreferenced `struct file` lookup / close race
([`docs/GAP-REVIEW-2026-11-18.md`](../../docs/GAP-REVIEW-2026-11-18.md) R1)

## What changed

The teammate's `a0d3596` used `atomic_long_inc_not_zero(&file->f_count)` and
called `fput()` without including `<linux/file.h>`. Neither exists in the 7.0
headers: `struct file` has `file_ref_t f_ref`, and `fput()` is declared in
`<linux/file.h>`. The fix commit:

- adds `#include <linux/file.h>`;
- replaces the `f_count` increment with `get_file_rcu(&fdt->fd[fd])`, the
  kernel's RCU-safe file lookup, inside the existing RCU section;
- removes the now-unused `<linux/atomic.h>` include.

The `fput()` calls already in the teammate's change are otherwise unchanged:
the reference is pinned at entry and dropped at the read/iovec return, or
immediately after the check for the `mmap`/`splice`/`sendfile`/copy guards.

## Build

| Check | Result |
|---|---|
| `make -j4` | **PASS** (`r1-api-build.log`) |
| `make -C tools -j4` | **PASS** (`r1-api-tools-build.log`) |
| `make test` | **PASS — 46/46** (`r1-api-test.log`) |
| `make check` | **PASS** — vermagic `7.0.0-1014-gcp` (`r1-api-check.log`) |

## Runtime

`tests/host/uaf_probe.c`, 60 s of open/close/read races:

```
uaf_probe: 60 s of open/close/read races, no crash
```

`dmesg` had no `BUG:`, `KASAN`, `KFENCE`, `Oops`, general-protection or
use-after-free line (`r1-api-dmesg-check.txt` is empty). The `filp` slab was
unchanged before and after (`r1-api-filp-before.txt`, `r1-api-filp-after.txt`).

A 256-thread read stress ran for 10 s to probe the `maxactive = 64` kretprobe
limit and the new reference lifetime:

```
many_readers: 256 threads, 10 s, no crash
```

`filp` was unchanged before and after (`r1-many-before.txt`,
`r1-many-after.txt`), so the reference is not being leaked when more readers
are active than kretprobe instances.

## Verdict

**R1 is closed for build and normal-kernel stress.** The fixed module builds
on the target kernel, loads, survives 60 s of the close/read race and 10 s of
256 concurrent readers, and shows no file-slab growth.

**Residual, stated rather than hidden:** this host has no KASAN
(`# CONFIG_KASAN is not set`). KFENCE was enabled at `sample_interval=100` and
did not report on either the baseline or the fixed tree, so the absence of a
KASAN report is still the missing proof that the original UAF is gone. A
KASAN-built kernel is the next check if one is available. The binding table
still holds no long-lived reference and has no close hook; stale entries remain
a false-positive risk under slab reuse, but they are only compared, never
dereferenced.

## Evidence

- `r1-api-build.log` — module build
- `r1-api-tools-build.log` — tools build
- `r1-api-test.log` — 46/46 policy tests
- `r1-api-check.log` — vermagic check
- `r1-api-probe.out` — 60 s UAF probe
- `r1-api-dmesg-check.txt` — empty: no crash lines
- `r1-api-filp-before.txt`, `r1-api-filp-after.txt` — no file-slab growth
- `r1-many.out` — 256-thread stress
- `r1-many-before.txt`, `r1-many-after.txt` — no file-slab growth
- `cmd.txt` — exact commands and host
