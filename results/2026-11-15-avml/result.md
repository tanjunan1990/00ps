# Path route — AVML against read poisoning

**Date:** 2026-11-15.
**Tree:** `03bb1eb` (path poison unchanged; `junk_random=1`).
**Host:** `7.0.0-1014-gcp`.
**Collector:** AVML 0.21.0, `acquire` (LiME image format), default source.

## Design of the comparison

The control is the **same sensor**, loaded with `keep_bytes=10000000000` so the
whole read passes through untouched. That isolates the response from every
other variable: same module, same hooks, same collector, same session. The test
uses the default `keep_bytes=65536`.

The secret was a random 24-byte token, held in page cache and in a sleeping
process. `grep` needs `sudo`: AVML writes its output root-only.

## Results

| Run | Sensor | `keep_bytes` | Image size | Secret copies |
|---|---|---|---|---|
| A (control) | loaded | 10,000,000,000 | 8,535,511,040 | **5** |
| B (test) | loaded | 65,536 | 8,586,072,192 | **0** |

The sensor recorded 17 classified opens in the test run, all of them opens of
the memory channel; AVML reaches `/proc/kcore` through the path the hook
classifies.

## The size difference is expected, and it supports an earlier decision

A is about 50 MB **smaller** than B. That is not a failure of either run: AVML
elides all-zero blocks when it writes, and real memory contains zero pages.
The control passes real memory through, so its image is smaller; the test
passes random bytes, so it has no zero blocks to elide and is full size.

This is the empirical form of the 2026-11-03 decision to reject zeros as junk:
a zero-filled body would have shrunk the image, not merely looked artificial.
It also means "same size" is not a valid invariant for a zero-eliding collector
— the report must state size comparison per collector, not globally.

## What this does and does not establish

- Establishes: a userspace path reader gets a full-size image with the planted
  secret absent, while the same reader with the same sensor in pass-through
  mode finds it.
- Does not establish: detection/attribution for this route beyond the open
  record; AVML is not "confirmed" by content, and the path response is not
  gated on confirmation (it acts at read time).
- Not covered: `readv`-based readers, `process_vm_readv`, ptrace. Those are the
  P1 merge items and are untested here.
