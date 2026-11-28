# Phase 1 result — value-based targeting (`value_register`), C2 drop-site token

Host: df-proj (GCP), kernel 7.0.0-1014-gcp, x86_64, 8.1 GB RAM, no swap.

## Commands

```sh
# build + unit tests
make && make -C tools -j4 && make test          # 65/65 pass

# real fixture: a 46-byte C2 auth token held as one bytearray
sudo bash tests/host/phase1_value.sh            # control + deployed

# minimal single-page check (regression)
sudo bash tests/host/phase1_value_min.sh
```

`phase1_value.sh` runs two dumps: control with the module unloaded, and
deployed with `tripwire_lkm block_modules=0 poison=1 deceive=1 plausible=1
redact=1 scrub=1 loud=0` plus
`value_register` = the token's hex. Each run drops caches, dumps with LiME
(`format=lime`), counts raw token occurrences in the image, and reads the
service's own self-report ("present"/"gone").

## Result

| run | control copies in dump | deployed copies in dump | banner | live |
|---|---|---|---|---|
| 2026-11-28-104858 | 3 | **0** | 1 | **gone** |
| 2026-11-28-105152 | 2 | **0** | 1 | **gone** |
| 2026-11-28-105437 | 4 | **0** | 1 | **gone** |

Minimal single-page check (regression, same build):

| | marker in dump | live |
|---|---|---|
| control | 192 | present |
| deployed | **0** | **gone** |

Deceive: the token is absent from the deployed image while the image still
parses (LiME banner found). Destroy: the service's in-place hash of the
bytearray flips to "gone" during the acquisition.

## Notes

- Control counts vary (2–4) because the service's one-second self-report makes
  short-lived copies; the deployed image is 0 in every run.
- Two defects were found and fixed during this work: a value split across a
  physical page boundary was invisible to a whole-value scan
  (`tw_value_edges()` now redacts each half), and the live scrub rewrote the
  module's own `.bss` copy of the pattern, erasing it part-way through the
  acquisition (`tw_scrub_value()` now rewrites `PageAnon()` pages only).
- Raw run output: `run.out` in this directory.
