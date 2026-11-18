# R3 fix — LiME header exception, every other export write rewritten

**Date:** 2026-11-18
**Host:** GCP `df-proj`, `7.0.0-1014-gcp` (4 vCPU), Ubuntu 26.04
**Fix commit:** `ee8b21a` — `fix(r3): rewrite every export write except a full LiME header`
**Pre-fix code:** `21f1ed4` (R2 fix, old 256-byte rewrite gate)
**Gap:** R3 — sub-256-byte export writes were passed through
([`docs/GAP-REVIEW-2026-11-18.md`](../../docs/GAP-REVIEW-2026-11-18.md) R3)

## What changed

The old response gate was `count >= TW_MIN_REWRITE` (256 bytes), intended to
protect LiME's 32-byte header. That treated every small payload write as
metadata, so a collector could send a dump 16 bytes at a time.

The fix removes the size gate. After the actor is marked or content confirms:

- a **complete 32-byte LiME range header** (`EMiL`, version 1) is passed
  through;
- every other write is rewritten, including 1–31-byte and 16-byte chunks.

The header check is `tw_is_lime_range_header()` in `tw_main.c`. The test fixture
now has a `lime_header=1` mode so the test can write a real 32-byte header
followed by 16-byte payload writes.

## Tests

The canary page is written as `[32-byte LiME header][4096-byte canary page]`.
The control run uses `deceive=0` so the same sensor and canary produce an
untouched file; the deployed run uses `deceive=1`.

| Case | Result |
|---|---|
| Control: header + 16-byte payload, `deceive=0` | 4128 B; header `EMiL`; canary **present** |
| Pre-fix: header + 16-byte payload, `deceive=1` | 4128 B; header `EMiL`; canary **present** (`prefix-summary.txt`) |
| Fixed: header + 16-byte payload, `deceive=1` | 4128 B; header `EMiL`; canary **absent** (`fixed-summary.txt`) |
| Fixed: 16-byte payload, no header | 4096 B; canary **absent** |
| Fixed: one 4 KiB payload write | 4128 B; canary **absent**; `poisoned=4096` |
| Full host matrix | **33 passed, 0 failed, 0 skipped** (`host-matrix.out`) |
| `make test` | 46/46 (`test.log`) |
| `make check` | vermagic `7.0.0-1014-gcp` (`check.log`) |
| R2 race regression | 0 decoy steals / 10,000 (`r2-regression.out`) |
| R1 UAF regression | 30 s, no crash (`r1-regression.out`) |

The fixed dmesg shows `poisoned=16` on the 16-byte payload writes and
`poisoned=4096` on the single-page write; the header was preserved in the file
(`EMiL`). See `fixed-dmesg.txt` and `prefix-dmesg.txt`.

## Verdict

**The described 16-byte payload bypass is closed.** A real LiME header still
passes; a payload written in any chunk size below 256 bytes is now rewritten,
and a normal 4 KiB write is unchanged. The image keeps its magic and size.

**Residual, stated rather than hidden:** the exception is content-based, so a
collector can forge a valid 32-byte `EMiL` header before a payload. That header
write itself would be passed; a determined collector could use forged headers
to leak small controlled pieces. The durable fix is to rewrite at the page-copy
primitive before the collector forms its output (the R11 design target), which
removes both the header-forgery and digest-ordering problems. The current fix
closes the specified write-size bypass, not every possible format-aware
adversary.

The `kernel_sendmsg` path is unchanged: it already rewrites after the
`keep_bytes` window and had no 256-byte gate.

## Evidence

- `prefix-summary.txt`, `prefix-dmesg.txt` — pre-fix header + 16-byte test
- `fixed-summary.txt`, `fixed-dmesg.txt` — fixed header/no-header/one-write tests
- `host-matrix.out` — 33/33 host assertions
- `test.log`, `check.log`, `build.log`, `tools-build.log`
- `r2-regression.out`, `r1-regression.out`, `dmesg-check.txt`
- `cmd.txt` — exact commands and host
