# P1 host matrix — independent re-run

**Date:** 2026-11-15.
**Commit tested:** `75397c0` (`fix(hook): move export boundary to kernel_write`).
**Host:** Ubuntu 26.04.1, `7.0.0-1014-gcp`, x86_64, 4 vCPU, 7.7 GiB.
**Operator:** lead (re-run of the author's 2026-11-04 run).

## What was run

```sh
git archive HEAD | ssh <host> 'tar -x -C ~/tw'
make -j4 && make -C tools -j4 && make test
sudo bash tests/host/run.sh
```

Artifacts: `env.txt`, `matrix.log`.

## Results

| Check | Result |
|---|---|
| Build, both modules | green, no warnings from project source |
| Policy unit tests | 39/39 |
| Host case matrix | **21 passed, 0 failed, 0 skipped** (exit 0) |
| vermagic | `7.0.0-1014-gcp SMP preempt mod_unload modversions` — matches |
| Manifest | `ARMED (kernel_write)` |

## Notes

- This is a **reproduction**, not a first run. The author reported 21/21 on the
  same kernel on 2026-11-04; this run confirms it from a clean tree export.
- The host had been up about 11 days and `tainted=12288` **before** the run, so
  the "no taint" property was not testable here. Load/unload cleanliness was
  observed in the matrix, but a fresh-boot instance is still needed for a
  taint-free claim.
- `/tmp` is tmpfs on this host. No dump was written there; the containment test
  must use `/` or an attached disk.
- The symbol claim was checked directly: `kernel_write`, `__kernel_write` and
  `__kernel_write_iter` all exist; `kernel_write` is `EXPORT_SYMBOL` and
  `__kernel_write` is `EXPORT_SYMBOL_GPL`. The module arms `kernel_write`, as
  the manifest says.
- No containment claim is made here: the export hook is detect-only. The secret
  test is P3.
