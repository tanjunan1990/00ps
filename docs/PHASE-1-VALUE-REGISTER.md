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

`tests/host/c2_drop.py` + `tests/host/phase1_value.sh` do **not** yet fully
pass: the secret (`C2-AUTH-TOKEN-…`, 46 bytes) appears in ~16 places (the `.py`
source page-cache, the service's `bytearray`, its `co_consts`, the `.sh` harness,
freed temporaries), and the deployed dump still shows ~12 copies with the live
`bytearray` intact.

The minimal test proves the *scan + redaction* is correct; the remaining gap is
multi-copy coverage — the secret leaks into several pages and some are not
redacted. This is the same "stray copy" problem solved earlier for user-space
identity targeting by hex-decoding the secret and holding it in one place; the
fixture needs the same treatment (hex-decode, no temporaries) before the real
C2-service demo is clean. Not yet committed as passing.

## Files

- `tw_main.c` — `value_register` param, `tw_redact_value()`, `tw_scrub_value()`.
- `tests/host/phase1_value_min.sh` — minimal single-page verify (passing).
- `tests/host/c2_drop.py`, `tests/host/phase1_value.sh` — real C2 service (in progress).
