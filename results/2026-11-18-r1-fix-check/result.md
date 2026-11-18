# R1 fix check — `a0d3596` does not build on the target kernel

**Date:** 2026-11-18
**Host:** GCP `df-proj`, `7.0.0-1014-gcp` (4 vCPU), Ubuntu 26.04
**Commit under test:** `a0d3596` ("Push Fix #1")
**Baseline:** `335ef4c`
**Gap under test:** R1 — the unreferenced `struct file` lookup / close race
(`docs/GAP-REVIEW-2026-11-18.md` R1).

**Follow-up:** the API failure was fixed forward in `c92da40`; see
[`../2026-11-18-r1-fix-forward/result.md`](../2026-11-18-r1-fix-forward/result.md)
for the build, 60 s UAF probe and 256-thread stress result.

## Verdict

**NOT CLOSED as pushed.** The fix does not compile on the target kernel, so it
cannot be loaded and cannot be tested against the gap. The baseline `335ef4c`
builds on the same host; the failure is introduced by `a0d3596`.

`make` fails at `tw_main.c:204` and `tw_main.c:653`:

```
tw_main.c: In function ‘tw_fd_file_ref’:
tw_main.c:204:51: error: ‘struct file’ has no member named ‘f_count’
  204 |         if (file && atomic_long_inc_not_zero(&file->f_count))
      |                                                   ^~
tw_main.c: In function ‘tw_ret_open’:
tw_main.c:653:25: error: implicit declaration of function ‘fput’; did you mean ‘iput’?
  653 |                         fput(file);
      |                         ^~~~
      |                         iput
```

`7.0.0-1014-gcp` has `struct file { ... file_ref_t f_ref; ... }`
(`/usr/src/linux-headers-7.0.0-1014-gcp/include/linux/fs.h:1297`), not
`f_count`. `fput()` is declared in `<linux/file.h>` and is exported
(`Module.symvers`), but `tw_main.c` does not include that header.

## Build matrix

| Tree | Command | Result |
|---|---|---|
| `335ef4c` baseline | `make -j4` | **PASS** (see `base-build.log`) |
| `a0d3596` pushed fix | `make -j4` | **FAIL** (see `fixed-build.log`) |
| `a0d3596` + local API patch | `make -j4` | **PASS** (see `patched-build.log`) |

The local API patch was only for analysis: it adds `#include <linux/file.h>`
and replaces `atomic_long_inc_not_zero(&file->f_count)` with
`file_ref_get(&file->f_ref)`. It is **not** the pushed commit and is not a
substitute for a corrected push.

## Runtime probe

With the local API patch, `tests/host/uaf_probe.c` ran for 30 s against the
patched module:

```
uaf_probe: 30 s of open/close/read races, no crash
```

`dmesg` contained no `BUG:`, `KASAN`, `KFENCE`, `Oops`, general-protection or
use-after-free line (`patched-dmesg-check.txt` is empty), and the `filp` slab
count was unchanged before/after (`filp-before.txt`, `filp-after.txt`). The
baseline probe also ran for 60 s with no dmesg report (`base-dmesg-check.txt`
is empty).

This is **not** proof that the pushed fix closes R1. It only says the intended
approach builds and survives the probe once the 7.0 API is used. Runtime
detection of the original UAF is inconclusive on this host because
`CONFIG_KASAN` is not enabled and KFENCE did not sample the race in 60 s. A
KASAN kernel is still the required runtime check for R1.

## What the teammate needs to change

1. Include `<linux/file.h>` for `fput()` (it is exported, but not declared by
   the headers already included).
2. Use the 7.0 file-reference API instead of `f_count`. `get_file_rcu()` is
   the RCU-lookup helper and is exported GPL; `file_ref_get(&file->f_ref)` also
   works. The current `atomic_long_inc_not_zero(&file->f_count)` does not.
3. Rebuild with `make && make -C tools -j4 && make test` on
   `7.0.0-1014-gcp`, then push. Re-run the UAF probe on a KASAN kernel if one
   is available.

## Evidence

- `fixed-build.log` — pushed commit build failure
- `base-build.log` — baseline builds
- `patched-build.log` — local API patch builds
- `patched-probe.out` — 30 s probe on the patched copy
- `patched-dmesg-check.txt`, `base-dmesg-check.txt` — empty: no crash lines
- `filp-before.txt`, `filp-after.txt` — no file-slab growth
- `cmd.txt` — exact commands and host
