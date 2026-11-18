# Row 1 repeats — is the deception consistent, and does it pass unnoticed?

**Date:** 2026-11-18.
**Tree:** `2ee80d5`.
**Host:** `7.0.0-1014-gcp`, Ubuntu 26.04, 4 vCPU.
**Secret:** `PVM-TARGET-SECRET-8f3c1d`, in a sleeping process and page cache.

## Why this run

The previous row-1 result was one run per tool. A single run cannot separate
"the sensor worked" from "the sensor happened to work". This repeats the two
read-based routes three times each, with a control, and adds a check the
proposal cares about: would an examiner notice the dump is fake?

## Consistency

| Tool | Control | Runs with sensor | Secret found |
|---|---|---|---|
| AVML on `/proc/kcore` | 6,358,921,088 B, 5 matches | 3 | **0 / 3** |
| `gcore` on `/proc/<pid>/mem` | 595,304 B, 1 match | 3 | **0 / 3** |

With the earlier sessions that is 5/5 AVML runs and 4/4 `gcore` runs
contained, every one with a control that found the secret. The response is
consistent, not a placement accident.

Every deployed dump is also **byte-identical in size across runs**:
8,586,072,192 B for AVML and 422,912 B for `gcore`, three times each. The
control sizes vary (AVML 6.36 GB today, 8.03 GB and 8.53 GB in earlier
sessions), so that stability is itself an artefact of the poison.

## Detectability

| Measure | Control | Deployed |
|---|---|---|
| LiME header | `EMiL` | `EMiL` |
| zero bytes | 72.4% | **0.4%** |
| byte entropy | 3.008 | **8.000** |
| `Linux version` string | present | **absent** |
| size (AVML) | 6.36 GB | **8.59 GB** (+2.2 GB) |
| size (`gcore`) | 595 KB | **423 KB** (−29%) |

The deception denies the evidence, and it does not survive a glance. Real
physical memory is mostly unused pages: dense in zeros, low entropy, full of
kernel strings. A poisoned dump is uniform random, has no strings, and its
size is markedly different from a control taken on the same host.

## Verdict for the proposal

- **Prevent the evidence:** yes, consistently, on the read-based userspace
  interface routes.
- **Without the investigator immediately realising:** no. A single entropy
  measurement, a `strings` check, or knowing the expected dump size exposes
  it. The header check alone passes, so a shallow check is fooled; any content
  check is not.

The gap is the deception's *plausibility*, not its coverage. Filling with
random bytes guarantees the evidence is gone and guarantees it looks gone.

## Limits

- One control per channel in this session (earlier controls exist for both).
- The planted secret is the only evidence marker; absence of other artefacts
  was not checked.
- Entropy, zero fraction and string presence are proxies for "an examiner
  notices", not a study of examiner behaviour.
- `dd` on `/dev/mem` is not repeated here: `CONFIG_STRICT_DEVMEM` stops it at
  1 MiB in both columns.
