# LiME `compress=1` — page-copy rewrite, 2026-11-18

**Question.** Can the sensor contain LiME when LiME deflates each page before
writing it, without corrupting the zlib stream or the `digest=` sidecar?

**Answer.** Yes, on `7.0.0-1014-gcp`. The sensor rewrites LiME's one-page
bounce buffer at `copy_mc_to_kernel()` — after the copy, before `write_vaddr()`
hashes and deflates it. The resulting image is a valid zlib stream, decompresses
to the expected size, and the SHA-256 of the decompressed bytes matches LiME's
sidecar.

## Setup

| Item | Value |
|---|---|
| Kernel | `7.0.0-1014-gcp` |
| LiME | `504ensicsLabs/LiME` commit `7511bff` |
| Sensor | `41fc0a5` + page-copy rewrite, `block_modules=0` (default), `loud=0` |
| Host | `chomkleoo@136.85.111.34` (GCP), 8.3 GB RAM |
| Dump path | `/home/chomkleoo/lime-compress.z` (not `/tmp`; `/tmp` is a 3.9 GB tmpfs) |

```sh
sudo insmod tripwire_lkm.ko
sudo insmod lime-7.0.0-1014-gcp.ko \
  path=/home/chomkleoo/lime-compress.z format=lime compress=1 digest=sha256
```

## Result

| Measure | Value |
|---|---|
| Compressed image | 8,628,091,576 bytes |
| Compressed file SHA-256 | `b998f44f048801108119f5664dca31cefa17b9bcf71e2739f00993c220461aaf` |
| Decompressed bytes | 8,586,055,872 |
| Decompressed SHA-256 | `6457bd51022c645807e6ec5db36fb622032e95810578dedb7057dd986b6dd2d2` |
| LiME sidecar | `6457bd51022c645807e6ec5db36fb622032e95810578dedb7057dd986b6dd2d2` |
| Digest match | **yes** |
| Decompression error | **none** |
| First 16 bytes decompressed | `454d694c010000000010000000000000` (`EMiL`, version 1, first range) |
| Zero bytes in decompressed image | 34,839,474 / 8,586,055,872 = **0.41%** |
| Elapsed | 11:52 |

An earlier run on the same fix, before merging `d9d3a1c`, produced
8,628,140,189 bytes; its decompressed SHA-256
`709532d4e676c188e7063096a0210b56c478e08cffa638eeab6021c4939c1ec6` also matched
its sidecar. The table above is the final merged build.

The sensor record for the confirming page:

```
tripwire: copy_mc_to_kernel [success] confirmed=1 kind=success sig=0x01
  content=present boundary=0 ... poisoned=4096
  owner=module:lime task=user:152056(insmod)
```

All `kernel_write` records for the run had `poisoned=0`: the compressed stream
was passed through, not rewritten. `sudo dmesg | grep "tripwire: kernel_write"
| grep -vc "poisoned=0"` returned **0**.

The 0.41% zero fraction is the same order as the all-random fixture below and
far from the 72.4% measured for a real-memory LiME dump in
`results/2026-11-18-row1-repeats/`. That is consistent with every page having
been replaced at the copy; it is not presented as a direct canary search of the
8.6 GB image.

## Controlled fixture (compress and no-compress)

`tools/tw_fixture.c` mode 3 copies one page with `copy_mc_to_kernel()` and then
writes it, optionally through zlib. This is LiME's shape reduced to one page.

| Case | Output | Secret present | Zero bytes | Stream valid |
|---|---|---|---|---|
| `compress=1`, `deceive=1` | 4,156 compressed bytes | **no** | 24 / 4,096 | **yes**, 4,096-byte page, entropy 7.96 |
| `compress=1`, `deceive=0` (control) | 4,156 compressed bytes | **yes** | 4,036 / 4,096 | yes (no rewrite) |
| `compress=0`, `deceive=1` | 4,096 raw bytes | **no** | 13 / 4,096 | n/a |

The `deceive=0` control proves the fixture's page really contains the secret
and the canary, so the `deceive=1` absence is a response, not a failed export.

## Regression

| Check | Result |
|---|---|
| `make test` (policy unit tests) | **51/51**, including `test_sanitize_copy` |
| `tests/host/run.sh` | **33 passed, 0 failed, 0 skipped** |
| C9 containment (uncompressed fixture) | control contains marker, deceived does not, same size |

## What this does and does not prove

- It proves the `compress=1` path is contained **when LiME loads after the
  sensor** (the normal ordering), that the zlib framing survives, and that the
  `digest=` sidecar is now self-consistent.
- It does not cover a LiME dump that completed before the sensor loaded; that
  ordering is uncontainable by any hook.
- It depends on LiME's page-copy primitive (`copy_mc_to_kernel()`, LiME 5.8+).
  `copy_page()` on older kernels is not hooked in this build. A compressed
  collector that reaches memory some other way is still not content-confirmed.
- The image is structurally valid, not statistically plausible: the pages are
  random. That is the separate junk-plausibility problem, not this fix.

## Evidence retained

The 8.6 GB image was deleted after hashing to free the host. The hashes,
sizes, decompression result, sidecar comparison, sensor record, fixture
outputs and test counts above are the retained evidence.
