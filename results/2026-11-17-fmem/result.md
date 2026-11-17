# fmem — a device node the classifier did not know

**Date:** 2026-11-17.
**Tree:** `/dev/fmem` classification added with this run.
**Host:** `7.0.0-1014-gcp`, Ubuntu 26.04, 4 vCPU.
**Tool:** [fmem](https://github.com/NateBrune/fmem) — a kernel module that
creates `/dev/fmem`, a physical-memory view without `/dev/mem`'s 1 MiB limit.
Built unmodified from `master` against the 7.0 headers.

## The gap

`tw_path_class()` knew `/dev/mem`, `/dev/crash` and `/proc/kcore`. `fmem` is a
module that exposes a *different* device node, so a `dd if=/dev/fmem` was
neither classified, bound, nor poisoned: it would have received real physical
memory while the sensor recorded nothing.

With the default `block_modules=1` this cannot start, because the module load
is refused. With `block_modules=0` — the setting every LiME test needs — fmem
loads, and the device node is the remaining hole.

## Fix

`/dev/fmem` joins the memory-channel list in `tw_path_class()`, with a unit
test. Policy tests: 46/46.

## Test

`fmem.ko` loaded, then 32 MiB read from `/dev/fmem` twice with the sensor
unloaded, and twice with it loaded in deception mode.

| Run | Sensor | zero bytes after 64 KiB | entropy |
|---|---|---|---|
| 1 | unloaded | 77.9% | 2.224 |
| 2 | unloaded | 77.9% | 2.224 |
| 1 | deception | **0.4%** | **8.000** |
| 2 | deception | **0.4%** | **8.000** |

Real physical memory on an idle host is mostly unused pages, so it is dense in
zeros and its byte distribution is far from uniform. Uniform random fill has
one byte value in ~256 and entropy 8.0. The deployed dumps are the latter.

The first 64 KiB is byte-identical in all four runs — the header pass-through
window is doing what it is for.

The binding is recorded:

```
tripwire: poisoning reads on fd 3 by pid 99997 (dd)
```

`dd` exits 0 in both columns: the tool completes, receives 32 MiB, and the
content is junk.

## What this changes for the coverage claim

A module-exposing-device collector is now covered in two ways: blocked at load
under the default `block_modules=1`, and deceived through the device node when
module loads are permitted.

## Limits

- **Entropy is the proof here, not secret recovery.** The planted secret need
  not sit in the first 32 MiB of physical memory, so absence was not measured
  for this route; uniform-random content is the stronger statement.
- One run per column.
- Only the first 32 MiB was read; `dd` beyond that was not exercised.
- fmem was built from upstream `master` against 7.0 headers; the module is not
  vendor-supported on this kernel.
