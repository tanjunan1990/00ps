# Row 1 validation — userspace reads of a memory interface

**Date:** 2026-11-17.
**Tree:** `807d482` (io_uring refusal); validation script added with this run.
**Host:** `7.0.0-1014-gcp`, Ubuntu 26.04, 4 vCPU, 7 GiB RAM.
**Secret:** `PVM-TARGET-SECRET-8f3c1d`, held in a sleeping process and in page
cache. **Controls:** the same tool and the same secret with the sensor unloaded.

## Scope this is judged against

The proposal's deception-first scope: acquisition tooling should finish
normally with a full-size dump containing garbage, and blocking is the
fallback only where a route has no buffer to poison. So a row-1 run passes
when the tool completes, the dump is full-size with a valid header, and the
planted evidence is not recoverable.

## Results

| Collector | Route | Control (sensor off) | Deployed (deception) |
|---|---|---|---|
| AVML 0.21.0 | `/proc/kcore` | exit 0, 8,032,193,600 B, `EMiL` header, **13** secret copies | exit 0, 8,586,072,192 B, `EMiL` header, **0** copies |
| `dd` | `/dev/mem` | exit 1 (see below), 1 MiB, real bytes | exit 1, 1 MiB, junk |
| `gcore` | `/proc/<pid>/task/<tid>/mem` | exit 0, 595,304 B, ELF, **1** copy | exit 0, 422,912 B, ELF, **0** copies |
| `uring_probe` | io_uring read | 256 B, stable, real | refused, `-EACCES` |
| `bypass_probe` | `mmap` / `splice` | succeeds | refused, `-EACCES` |

AVML's LiME header is intact in both images (`magic=0x4c694d45`, version 1,
first segment `0x1000–0x54fff`), so the image is well-formed; only the memory
content past the 64 KiB header window is garbage.

`dd` exits 1 in **both** columns with `IO error: Permission denied` — that is
`CONFIG_STRICT_DEVMEM`, not the sensor, and it stops after 1 MiB. What the
comparison does show is content: the control MiB is 997,104 zero bytes (the
low physical range), the two deployed runs are 68,586 and 68,659 zero bytes
with different SHA-256 — i.e. random fill, and not repeatable.

## Verdict

**Passes for the deception routes, and blocks where the proposal allows
blocking.** A userspace collector reading the memory interfaces completes,
receives a full-size, well-formed image, and cannot recover the planted
evidence. Routes with no buffer to poison (`mmap`, `splice`, `sendfile`,
`copy_file_range`, io_uring) fail with `EACCES` — the fallback the proposal
permits, at the cost of being visible.

## Caveats that belong in the report

- **Visible failures on the fallback routes.** A collector using `mmap` or
  io_uring is told no; a collector using `read`/`pread` is deceived. Both are
  in scope, but only the second is stealthy.
- **Size is not stable under deception.** AVML grew 8.03 → 8.59 GB (it writes
  the ranges the control could not read, because poisoned reads always
  succeed); `gcore` shrank 595 KB → 423 KB. An examiner who knows the expected
  size may notice. Neither is evidence *recovery*, but both are stealth costs.
- **The first 64 KiB of each file is real**, by design, so headers stay valid.
  On `/proc/kcore` that is the ELF header; on `/proc/<pid>/mem` a low mapping
  could in principle sit there — not tested.
- **One run per row.** Existence, not a rate. The secret is the only evidence
  marker; absence of other artefacts was not checked.
- A validation-aware examiner can still detect tampering (the project says so
  in the README); this run only shows they cannot recover the planted evidence.
