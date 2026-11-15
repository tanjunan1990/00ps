# Overhead — three workloads

**Date:** 2026-11-16. **Host:** `7.0.0-1014-gcp`, 4 vCPU. **Tree:** `7a7870d`.

Wall-clock, three runs each, median reported. Sensor loaded with defaults
(`poison=1`, `deceive=1`, `block_modules=0`); the "off" state has the module
unloaded.

| Workload | Off (ms) | On (ms) | Delta |
|---|---|---|---|
| open+read 81,673 files under `/usr` | 1,914 | 2,096 | **+9.5%** |
| write 512 MiB to disk | 3,252 | 3,301 | +1.5% |
| CPU, 20M-iteration loop | 2,450 | 2,460 | +0.4% |

The first run of each suite was discarded as cold-cache; the table uses the
three warm runs.

## Reading

The open-heavy workload misses the 5% target set in the outline. The cost is
the per-open path classification the response depends on: every open is copied
from userspace and classified so the memory channels can be bound. Write and
CPU work are within the target.

This is reported as a failed target, not explained away. If the number matters
more than the coverage, the open hook is the thing to optimize (a cheaper
pre-filter, or binding only opens under `/proc` and `/dev` after a first-byte
check), and that is future work.
