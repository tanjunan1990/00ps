# R3 checksum-sidecar regression — fixed

**Date:** 2026-11-18
**Host:** GCP `df-proj`, `7.0.0-1014-gcp` (4 vCPU), Ubuntu 26.04
**Fix commit:** `d9d3a1c` — `fix(r3): preserve LiME's hex digest sidecar`
**Base:** `41fc0a5`
**Problem:** the R3 “rewrite every non-header write” change also rewrote
LiME’s 64-byte hex digest sidecar, turning it into binary garbage.

## Cause

LiME writes `digest=<alg>` as one ASCII-hex `kernel_write` to
`<dump-path>.<alg>` after the dump. The module’s R3 response rewrote every
small non-header write, so the sidecar became 64 random bytes.

## Fix

`tw_pre_kernel_write()` now preserves a write only when **both** conditions
hold:

- the target file name ends in a known digest suffix (`.md5`, `.sha1`,
  `.sha224`, `.sha256`, `.sha384`, `.sha512`, `.sha3-*`);
- the write is one of the digest lengths (32/40/56/64/96/128 bytes) and is
  entirely ASCII hex.

The 32-byte LiME range header exception is unchanged; every other write,
including 16-byte payload chunks, is still rewritten. The image/sidecar hash
mismatch remains **R11**; this fix restores the sidecar’s format, not its
integrity.

## Verification

### Digest sidecar

| Item | Result |
|---|---|
| Image size | 8,586,055,872 B |
| Image SHA-256 | `040ea4bd6af8241ee69155b752191214d17019cf01a3670894c2fcae278e47b8` |
| Sidecar size | **64 B** |
| Sidecar | `839153be44022c90878e72ab4c78c98f6d4095ef9bc001f43f66cd514094749d` |
| Sidecar is ASCII hex | **yes** |
| Image/sidecar match | **no** — R11 remains open |

The sidecar is a valid digest file again. It still does not match because LiME
hashes before `kernel_write`; that is the known R11 limitation.

### LiME disk regression

| Item | Result |
|---|---|
| Size | 8,586,055,872 B |
| Header | `EMiL` |
| Secret copies | **0** |

### Regression suite

| Check | Result |
|---|---|
| `make test` | 46/46 |
| `make check` | vermagic `7.0.0-1014-gcp` |
| Host matrix | 33/33 |
| R3 header + 16-byte chunks | header `EMiL`, size 4128, canary absent |
| R2 decoy race | 0 steals / 10,000 |
| R1 UAF probe | 30 s, no crash |
| R4 io_uring open | refused |
| R5 alias reopen | poisoned, `mmap` `EACCES` |

## Verdict

**The checksum-file regression is fixed.** LiME’s sidecar is valid hex and the
expected 64 bytes again; the dump remains contained. The image/sidecar mismatch
is unchanged and still R11.

**Residual:** the exception is content- and name-based, so a collector can
forge a `.sha256` file and write hex-encoded data to it. The durable fix is the
page-copy rewrite; this fix restores LiME’s metadata without claiming a
format-proof binding.

## Evidence

- `digest-fix.txt` — image hash, sidecar size/content, match flag
- `digest-fix.lime.sha256` — the restored 64-byte sidecar
- `lime-regression.txt` — LiME disk size/header/secret check
- `host-matrix.out`, `test.log`, `check.log`, `build.log`, `tools-build.log`
- `r1.out`, `r2.out`, `r3.out`, `r4.out`, `r5.out`, `dmesg-check.txt`
- `cmd.txt` — exact commands and host
