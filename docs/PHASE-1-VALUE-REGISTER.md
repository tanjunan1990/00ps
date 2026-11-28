# Phase 1 status — value-based targeting (`value_register`)

Date: 2026-11-28.

## What was built

A new write-only module parameter `value_register` (hex bytes) that targets a
secret **by its content** instead of by address:

- `tw_value_set()` — decodes a hex string into a bounded byte pattern
  (`TW_VALUE_MAX = 256`), stored in `struct tw_value` under `tw_value_lock`.
- `tw_redact_value()` — content-scan of each copied page (the LiME bounce buffer):
  rewrites every whole occurrence of the registered value with `tw_fill_masked()`
  (deceive). Generalizes the existing `tw_redact_marker()` canary scan.
- `tw_scrub_value()` — the same content-scan against the **live** source page,
  so `scrub=1` also destroys the secret in live RAM (identity-gated destroy by
  content, mirroring `tw_scrub_source()`).
- Wired into the `redact=1` branch of `tw_copy_return()`, so `redact=1 scrub=1`
  gives deceive + destroy for the registered value.

## What is verified

`tests/host/phase1_value_min.sh` — a single anonymous page of a 64-byte marker
(no `.rodata`/argv copies), targeted by `value_register`:

| | marker in dump | live |
|---|---|---|
| control (unloaded) | 192 | present |
| deployed (`redact=1 scrub=1` + `value_register`) | **0** | **gone** |

→ deceive (dump clean) and destroy (live scrubbed) both hold for a single-page
secret. The copy hook fires, the value is registered, and the scan redacts it.

## Open issue — the Python C2/drop-site fixture

`tests/host/c2_drop.py` + `tests/host/phase1_value.sh` now hex-decode the secret
and hold it in a single `bytearray` (no `.rodata`/argv/temporary copies). This cut
the stray copies from ~16 → 5 in control, and the deployed residual from ~12 → 1:

| | copies in dump | live |
|---|---|---|
| control (unloaded) | 5 | present |
| deployed (`redact=1 scrub=1` + `value_register`) | 1 | present |

The remaining single copy is the **live `bytearray`** itself (held in a Python
`pymalloc` pool page), which the content-scan is not scrubbing even though it
scrubs the other (freed) copies. The minimal single-page test proves the scan +
redaction are correct; the residual is specific to the live Python heap object
(shared pool page), and needs further investigation before the real C2-service
demo is fully clean. Not yet marked passing.

## Files

- `tw_main.c` — `value_register` param, `tw_redact_value()`, `tw_scrub_value()`.
- `tests/host/phase1_value_min.sh` — minimal single-page verify (passing).
- `tests/host/c2_drop.py`, `tests/host/phase1_value.sh` — real C2 service (in progress).
