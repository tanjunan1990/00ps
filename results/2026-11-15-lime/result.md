# Export deception — first measured result, and its boundary

**Date:** 2026-11-15.
**Commit:** `75397c0` + the export-response patch in this session.
**Host:** Ubuntu 26.04.1, `7.0.0-1014-gcp`, 4 vCPU, 7.7 GiB.
**Collector:** LiME, built from `504ensicsLabs/LiME` master on this kernel
(`lime-7.0.0-1014-gcp.ko`), `format=lime`, default (no digest, no compress).

## Runs

| Run | Sensor | Deceive | Secret allocated | Dump size | Secret hits |
|---|---|---|---|---|---|
| control | not loaded | — | before dump | 8,586,055,872 | 14 |
| A | loaded | `0` | after sensor load | 8,586,055,872 | **16** |
| B | loaded | `1` | after sensor load | 8,586,055,872 | **0** |
| C | loaded | `1` | **before** sensor load | 8,586,055,872 | **1** |

A is the causal control for B: same sensor, same kernel, same tool, same size,
and the only difference is the response. B is the containment result.

The confirmation record for B:

```
tripwire: kernel_write [success] confirmed=1 kind=success sig=0x03
content=present boundary=1 ... poisoned=4096
```

`poisoned=4096` is one rewritten page per `kernel_write`; after the first
confirmation the actor's later exports are rewritten too, which is why the
whole image loses the secret rather than one page of it.

## The boundary this run found, and it must be reported

Run C places the secret **before** the sensor is loaded, so its page sits at a
lower physical frame than the canary page. LiME walks ranges in address order.
The secret is exported before the marker page is reached, so no confirmation
has happened yet and no rewrite can have occurred: **one copy survives.**

The correct statement is therefore:

> Deception begins at the first confirmation. Pages exported before the canary
> page are real memory; every page after it is rewritten. The leak window is the
> part of the dump that precedes the marker, not the whole dump.

This is a property of content-based confirmation, not a bug in the response.
It is the strongest argument for planting the marker early in the dump (or in
several pages), which is future work, not a claim made here.

## Validity notes

- The secret was a random 24-byte token, held both in page cache and in a
  sleeping process, so it was in mapped memory in every run. The control run
  proves it is findable.
- Dumps are not committed; only sizes and hit counts are. `/var/tmp` is on the
  root filesystem (65 GB free), not tmpfs.
- The host was already tainted (`12288`) before this session, so no no-taint
  claim is made.
- `loud=1` was not used for these runs; detected confirmations are now printed
  without the rate limiter, which is why the B record is visible. Attempt
  records remain rate-limited, so record counts are not used as detection
  counts here.
