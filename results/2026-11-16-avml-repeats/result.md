# AVML repeats — path route

**Date:** 2026-11-16. **Host:** `7.0.0-1014-gcp`. **Collector:** AVML 0.21.0.

Control is the same sensor with `keep_bytes=10000000000` (the whole read passes
through); test is the default 64 KiB window. Same secret per pair, created
after the sensor load, held in page cache and in a sleeping process.

| Pair | Control copies | Test copies | Control size | Test size |
|---|---|---|---|---|
| 1 | 4 | 0 | 8,535,511,040 | 8,586,072,192 |
| 2 | 4 | 0 | 8,535,511,040 | 8,586,072,192 |
| 3 | 4 | 0 | 8,535,511,040 | 8,586,072,192 |

The control is consistently ~50 MB smaller because AVML elides all-zero blocks
and real memory has zero pages; the random junk has none. That is expected, not
a size mismatch: the invariant "same size" holds for LiME, not for a collector
that elides zeros.

**Result: 3/3 contained, 3/3 controls find the secret.** The path response acts
at read time, so it has no confirmation window and no pre-arm dependency.
