# Phase 1 status — value-based targeting (`value_register`)

Date: 2026-11-28.

## What was built

A write-only module parameter `value_register` (hex bytes) that targets a
secret **by its content** instead of by address:

- `tw_value_set()` — decodes a hex string into a bounded byte pattern
  (`TW_VALUE_MAX = 256`), stored in `struct tw_value` under `tw_value_lock`.
- `tw_redact_value()` — content-scan of each copied page (the LiME bounce
  buffer): rewrites every whole occurrence of the registered value with
  `tw_fill_masked()` (deceive). Generalizes the existing `tw_redact_marker()`
  canary scan.
- `tw_value_edges()` — the page-boundary half of the same scan. A value split
  between two physical pages is whole in neither page copy, so a whole-value
  scan finds it in neither; the edge scan replaces the longest prefix of the
  value at the page tail and the longest suffix at the page head (16 bytes
  minimum), so the two halves can never be rejoined into the value.
- `tw_scrub_value()` — the same content-scan against the **live** source page,
  so `scrub=1` also destroys the secret in live RAM (destroy by content,
  mirroring `tw_scrub_source()`). It rewrites **anonymous pages only**: see
  bug (b) below.
- Wired into the `redact=1` branch of `tw_copy_return()`, so `redact=1 scrub=1`
  gives deceive + destroy for the registered value.

## Two bugs found while testing the real fixture

**(a) A value split across a page boundary survived.** A 46-byte token with
32 bytes at the end of one physical page and 14 at the start of the next is
whole in neither copy, so a whole-value scan redacted neither. Fixed by the
edge scan above; a boundary copy found in a dump at page offset 4064 was the
observed instance.

**(b) The module scrubbed its own registered pattern.** `tw_value.bytes` lives
in this module's `.bss`, and the live scrub rewrote the *source* page of every
match — including the copy of the `.bss` page. That erased the pattern
part-way through an acquisition, so every page dumped after it went unmatched,
and the reported result depended on the order pages were dumped: the earlier
runs showed a 1–12 copy residual and `live=present`. Fixed by restricting the
live scrub to `PageAnon()` pages. Kernel pages (the module's `.bss`, kernel
stacks holding the scan snapshot) are still copied and their **copy** redacted
by `tw_redact_value()`, but they are never written back.

## What is verified

`tests/host/phase1_value_min.sh` — a single anonymous page of a 64-byte marker
(no `.rodata`/argv copies), targeted by `value_register`:

| | marker in dump | live |
|---|---|---|
| control (unloaded) | 192 | present |
| deployed (`redact=1 scrub=1` + `value_register`) | **0** | **gone** |

`tests/host/phase1_value.sh` + `tests/host/c2_drop.py` — a minimal command-and-
control / drop-site service whose auth token exists as one 46-byte `bytearray`,
hex-decoded so the plaintext never appears as a `.rodata` literal, in argv, in
a file, or in a `bytes()` temporary. Three consecutive runs after the fixes
(2026-11-28-104858, -105152, -105437):

| run | control (unloaded) | deployed (`redact=1 scrub=1` + `value_register`) | live |
|---|---|---|---|
| 104858 | 3 copies | **0 copies**, banner 1 | **gone** |
| 105152 | 2 copies | **0 copies**, banner 1 | **gone** |
| 105437 | 4 copies | **0 copies**, banner 1 | **gone** |

→ deceive (token absent from the dump, rest of the image intact — the LiME
banner still parses) and destroy (the live service's own hash check flips to
"gone") both hold for the Phase-1 target. Control counts vary (2–4) because
the service's self-report creates short-lived temporaries; the deployed dump
is 0 in every run.

## Known limitation

A value must be **contiguous in RAM** to be found; a value that is encrypted,
hashed, or split by the target itself is out of reach, and the operator must
know its exact bytes. Values of 32 bytes or fewer are only matched whole (the
16-byte edge minimum needs a value longer than 32 to guarantee one half is
found).

## Files

- `tw_main.c` — `value_register` param, `tw_redact_value()`,
  `tw_value_edges()`, `tw_scrub_value()`.
- `tests/host/phase1_value_min.sh` — minimal single-page verify.
- `tests/host/c2_drop.py`, `tests/host/phase1_value.sh` — real C2 service.
