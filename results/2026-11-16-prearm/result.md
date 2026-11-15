# Repeats, the leak they exposed, and the module-route pre-arm

**Date:** 2026-11-15/16. **Host:** `7.0.0-1014-gcp`.

## What the repeats found

Three paired LiME runs with the confirmation-only response (one canary page)
did **not** contain reliably:

| Pair | `deceive=0` copies | `deceive=1` copies |
|---|---|---|
| 1 | 4 | 1 |
| 2 | 4 | 0 |
| 3 | 3 | 2 |

Whether a secret's pages are exported before or after the canary page is a
physical-placement accident. A single run that showed 0 was not a rate; it was
a lucky placement. This is exactly why single runs are not a result.

## Fix 1: many marker pages

`TW_CANARY_PAGES = 64` — the same 32-byte magic in 64 order-0 pages, so the
first hit arrives much earlier in a frame-order walk (256 KiB held for the
module's lifetime). Repeats improved to 2/3 runs clean; one copy still leaked.

## Fix 2: pre-arm on the module load

`do_init_module` already records the module and its taint. If the module is
tainted out-of-tree or unsigned, the loader's task is marked before the module's
init runs — which is before the first page is exported. This is a heuristic,
not a content confirmation, and it is labelled as one in the code and in the
report; `deceive=0` disables it with the rest of the response.

Three paired runs after the pre-arm:

| Pair | `deceive=0` copies | `deceive=1` copies | pre-armed |
|---|---|---|---|
| 1 | 3 | **0** | 1 |
| 2 | 5 | **0** | 1 |
| 3 | 4 | **0** | 1 |

The pre-sensor-secret case that leaked 1 copy with confirmation-only now
reports **0** with the pre-arm: every exported page follows the mark.

## Matrix

`matrix.log`: **33 passed, 0 failed, 0 skipped** — the pre-arm did not disturb
the negative cases, the chunked cases, or C9's control (`deceive=0`).

## Residual, stated

- A module loaded **before** the sensor is never pre-armed. It is still caught
  by content confirmation, so its prefix is real — the old leak window applies
  to that ordering only.
- A legitimate out-of-tree module that writes through `kernel_write` during its
  init would have that write replaced. Uncommon; the alternative is the
  measured prefix leak.
