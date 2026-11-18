# R2 fix — per-open binding, verified against a decoy-open race

**Date:** 2026-11-18
**Host:** GCP `df-proj`, `7.0.0-1014-gcp` (4 vCPU), Ubuntu 26.04
**Fix commit:** `1820f68` — `fix(r2): bind each open from its own kretprobe instance`
**Pre-fix tree:** `e553cd2`
**Gap:** R2 — the per-tgid pending mark at open entry, stolen by a decoy open
([`docs/GAP-REVIEW-2026-11-18.md`](../../docs/GAP-REVIEW-2026-11-18.md) R2)

## What changed

The old path marked `pends[tgid % 64]` in the open kprobe and let any open
return in that tgid consume it in `tw_ret_open()`. A decoy open in a sibling
thread could consume the channel's mark.

The fix removes the pending table entirely and gives `tw_krp_open` its own
per-invocation state:

- a shared `tw_open_read_args()` reads the path/flags once for the kprobe and
  the kretprobe entry handler;
- `tw_open_entry()` classifies this invocation and stores `ctx->channel`;
- `tw_ret_open()` binds the returned fd only when **that same invocation's**
  `ctx->channel` is set.

A decoy open has `ctx->channel == 0`, so its return cannot touch the channel's
binding. The channel open's return sees its own flag regardless of which
thread returns first.

## Tests

### The race probe

`tests/host/open_race_probe.c` runs one `/proc/kcore` open and one decoy open
(`/tmp/tw-r2-decoy`, 256 KiB of `0x41`) in separate threads, synchronised
per iteration. It reads both fds past `keep_bytes` (64 KiB). The decoy is a
static file, so if its reads differ, the decoy was bound and poisoned. That is
the hit: the wrong open consumed the channel's mark.

| Tree | Command | Result |
|---|---|---|
| `e553cd2` pre-fix | `open_race_probe gap 20000` | **19,999 / 20,000 hits** (`prefix-race.out`) |
| `1820f68` fixed | `open_race_probe fixed 20000` | **0 / 20,000 hits** (`fixed-race.out`) |
| `1820f68` fixed | `open_race_probe fixed 100000` | **0 / 100,000 hits** (`fixed-race-100k.out`) |
| sensor unloaded | `open_race_probe fixed 5000` | 0 hits; both fds stable (`control-race.out`) |

The channel's own reads are reported but are not the verdict: `/proc/kcore`
changes under a live kernel (`channel_changed=100000` on the fixed tree;
`channel_stable=0`). The static decoy is the reliable signal: it was poisoned
19,999 times before the fix and never after.

### Regression

| Check | Result |
|---|---|
| `make -j4` | PASS (`build.log`) |
| `make -C tools -j4` | PASS (`tools-build.log`) |
| `make test` | PASS — 46/46 (`test.log`) |
| `make check` | PASS — vermagic `7.0.0-1014-gcp` (`check.log`) |
| `tests/host/run.sh` | PASS — 33 passed, 0 failed, 0 skipped (`host-matrix.out`) |
| `uaf_probe` 30 s (R1 regression) | No crash; dmesg check empty (`fixed-uaf.out`, `fixed-dmesg-check.txt`) |

## Verdict

**R2 is closed on the target kernel.** The decoy-open race that hit 19,999 of
20,000 iterations before the change hit 0 of 20,000 and 0 of 100,000 after it.
The full host matrix and the R1 UAF probe still pass. The binding remains
file-keyed, so fork/dup/inherited-fd behaviour is unchanged.

Residual from R1 remains: this kernel has no KASAN, so the absence of the
original UAF is still not proved by KASAN; the stress and dmesg checks are
clean.

## Evidence

- `prefix-race.out` — pre-fix race: 19,999 hits / 20,000
- `fixed-race.out` — fixed: 0 / 20,000
- `fixed-race-100k.out` — fixed: 0 / 100,000
- `control-race.out` — sensor unloaded control
- `host-matrix.out` — 33/33 host assertions
- `build.log`, `tools-build.log`, `test.log`, `check.log`
- `fixed-uaf.out`, `fixed-dmesg-check.txt` — R1 regression check
- `cmd.txt` — exact commands and host
