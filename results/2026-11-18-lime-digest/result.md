# LiME `digest=` — the deception is provable

**Date:** 2026-11-18.
**Tree:** `335ef4c` (no code change; this is a measurement of the existing
response).
**Host:** `7.0.0-1014-gcp`.
**Tool:** LiME built from `~/LiME` (`make debug`), `path=/var/tmp/dig_X.lime
format=lime digest=sha256`. LiME appends the algorithm name to the image path,
so the sidecar is `dig_X.lime.sha256`.

## Why this matters

Design §7.2 warned that rewriting at `kernel_write` could break a collector's
own digest: if the collector hashes the data before the write, and the write is
what gets rewritten, the sidecar and image disagree — which proves tampering
even though the memory cannot be recovered.

LiME's source shows exactly that ordering: in `write_vaddr()` the call to
`ldigest_update(v, is)` precedes `try_write(v, is)`, and on the disk path `v`
is the mapped original page — there is no bounce buffer that could be
rewritten after the hash.

## Result

| Run | Image SHA-256 | Sidecar SHA-256 | Match |
|---|---|---|---|
| Control (sensor unloaded) | `b98d7733…978276` | `b98d7733…978276` | **yes** |
| Test (sensor loaded, deception) | `f0cdaac9…bd3db3` | `940615c5…12e317` | **no** |

Both images were 8,586,055,872 bytes with an `EMiL` header, so the format is
fine and the size is plausible. The hash disagrees because the sidecar covers
real memory and the image covers junk.

## Consequence

A collector that asks LiME for a digest defeats the deception by accident: the
operator does not need to inspect content, only to compare the sidecar with the
image. This is a **detection** failure, not a **containment** one — no
evidence is recovered — but the proposal's "without immediately realising" is
lost.

It is recorded rather than papered over. Rewriting before the hash would mean
modifying the source page, which §7.2 forbids and which real memory must not
tolerate. The only mitigation is a tool-specific hook on LiME's digest
primitive, which breaks the boundary model and is future work.

## Reproduction

`cmd.txt` in this directory. The image and sidecar files are deleted after
analysis (17 GB); the hashes are the evidence.
