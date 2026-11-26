# Plausible filler — first measured pair, 27 November 2026

**Question.** Can the contained LiME image stop being statistically obvious —
matching a real dump's zero fraction, entropy and compressibility — without
losing containment or the digest?

**Answer.** Yes for the measured metrics on a same-state pair. Full-image zeros
59% → 58%, +1 MiB sample entropy 3.967 → 3.723, deflate ratio 0.2805 → 0.3186
(1.14× control, down from 1.005× for the old random fill), size identical,
`digest=sha256` sidecar equal to the image, planted secret absent.

## Method

- Host `df-proj`, kernel `7.0.0-1014-gcp`, tree `twv27` built from the
  `plausible` branch of the working tree (module manifest: `filler: PLAUSIBLE`).
- **Same-state pair.** The page cache was dropped before *each* 8.59 GB LiME
  disk dump. Without this, the first dump's own 8.59 GB of page-cache pages
  change the next dump's zero fraction by up to 16 points (73% vs 57%), which
  is a measurement artefact, not the filler.
- Control: sensor absent, `format=lime`. Deployed: sensor loaded (defaults
  `block_modules=0 poison=1 deceive=1 plausible=1`), `format=lime digest=sha256`.
- Full-image zeros: streaming `tr -d '\0' | wc -c`. Entropy: 64 MiB sample at
  +1 MiB and at +2000 MiB. Deflate ratio: `gzip -6` over the full image.

## Result

| Measure | Control | Deployed |
|---|---|---|
| Dump time | 45 s | 83 s |
| Size | 8,586,055,872 | 8,586,055,872 |
| Full-image zeros | 59% | 58% |
| +1 MiB 64 MiB entropy / zeros | 3.967 / 57.55% | 3.723 / 59.33% |
| gzip -6 ratio | 0.2805 | 0.3186 (1.14×) |
| `digest=sha256` | n/a | sidecar == image (`7d95cf…1749`) |
| Planted secret | (not planted in this pair) | 0 in a separate pair (`TW-MASK-…`: secret 0, sidecar match) |

### Fixture (known canary page, within-page proof)

| Measure | Control (`deceive=0`) | Deployed (`deceive=1`) |
|---|---|---|
| Size | 4096 | 4096 |
| Zeros | 99.22% | **99.22%** |
| Entropy | 0.104 | 0.094 |
| First 16 bytes | canary | `sdat1 ro console=` (benign corpus) |

The canary is gone and the page's zero map is unchanged — the masked fill keeps
every zero hole and replaces only non-zero bytes.

## What this proves and does not

- **Proves:** the zero map is preserved exactly (fixture); at image level the
  zero fraction, sample entropy and deflate ratio are within the stated bands of
  a same-state control; containment and the digest still hold.
- **Does not prove:** full-image entropy (sample only), per-page deflate-ratio
  distribution, LiME `compress=1` output size (the gzip ratio is a proxy), or two
  full deployed runs differing (the per-load seed makes it true by construction,
  not measured).
- **Cost:** the dump took 83 s vs 45 s (1.84×); the zero test and masked fill add
  work. This is a known tell (P-DEC timing) and an optimisation target.
- **Not fixed:** the AVML path's read-side zero map is preserved by the same
  masked fill (`junkify`), but no AVML pair was re-run in this measurement.

## Evidence

`tests/test_policy.c` (64/64) includes the zero-map test; `tw_fill.h` is the
filler; `tools/tw_fill_sim.c` predicts decoy-only zeros 21.45%, entropy 6.770,
ratio 0.6508 for tuning. Raw images were deleted after measurement; the hashes
and sizes above are retained.

## AVML pair (same session, caches dropped)

| Measure | Control | Deployed |
|---|---|---|
| Size | 8,535,511,040 | 8,535,511,040 |
| Planted secret | 3 copies | **0** |
| +1 MiB 64 MiB zeros / entropy | 52.72% / 4.286 | **55.14% / 4.023** |
| Dump time | 45 s | 52 s |

The full-image zero count for this pair could not be read back (the AVML files
are root-only and the shell redirection ran as the unprivileged user); the
64 MiB sample is the evidence. The filler applies to the read path via
`junkify`, and the deployed sample is within 2.4 points of zeros and 0.26 bits
of entropy of the control.

## Compressed pair (LiME `compress=1 digest=sha256`, caches dropped before each)

| Measure | Control | Deployed |
|---|---|---|
| Compressed size | 1,367,154,996 B | **1,204,255,506 B** (0.881× control; old random fill was 2.19×) |
| Dump time | 230 s | 283 s |
| Decompressed size | 8,586,055,872 | 8,586,055,872 |
| Decompressed SHA-256 vs sidecar | **equal** | **equal** |
| Planted secret (decompressed) | 4 | **0** |
| Full-image zeros / entropy | 76.19% / 2.614 | 82.14% / 1.884 |
| +1 MiB 64 MiB zeros / entropy | **81.55% / 1.961** | **81.55% / 1.938** |
| Per-page deflate ratio, mean | 0.1695 | 0.1451 |

**Per-page deflate-ratio histogram** (21,611 sampled pages, stride 97, buckets
0.0–1.1): KS distance **0.093** (threshold < 0.1), but the shapes differ in the
tail — the control has **8.0%** of sampled pages at ratio 0.9–1.1 (incompressible
real data); the deployed has **0%** there and **21.3%** at 0.4–0.8 vs the
control's 5.4%. The aggregate KS passes; a tail-sensitive check would not.

**Order confounding (method note).** The control ran first and left its 1.37 GB
file in the page cache; the deployed run's cache drop then freed it, so the
deployed dump saw more free (zero) pages. That explains most of the 5.95-point
full-image zero gap and the 0.73-bit entropy gap. The +1 MiB window — low memory,
unaffected by the page cache — matches to 0.00 points of zeros and 0.023 bits.
The full-image comparison needs an interleaved control (control, deployed,
control) or an equal cache state; it is not a filler defect on this evidence.

**P-DEC status on this pair:** P-DEC-2 **MET**; P-DEC-4 **MET** (0.881×);
P-DEC-5 **PARTIAL** (KS 0.093 passes, tail differs); P-DEC-1 **PARTIAL**
(full-image order-confounded, +1 MiB matches); P-DEC-3 **PARTIAL** (same
confound); P-DEC-7/8 **MET** (secret 4→0; sidecar == image).
