# Test 1 — User-space secret: DECEIVE (selective redaction)

Date: 2026-11-28 · Host: GCP `7.0.0-1014-gcp` (x86_64) · Tool: LiME `format=lime` (disk)

## 1. What is being protected

- **Sensitive data:** a **user-space secret** held in a running process's memory — in the
  test it is a full anonymous page filled with the marker byte `0x9A`, standing in for a
  cryptographic key, wallet seed, or credential that only exists in RAM.
- **Where it lives:** an `mmap(MAP_ANONYMOUS)` page of a user process, written in-place
  (never via argv / file / string literal, so it has no stray copies), and `mlock`ed.
- **Registration:** the owning process writes its own `addr:len` to
  `/sys/module/tripwire_lkm/parameters/scrub_register` (`pin_user_pages_fast` in the
  writer's mm), which is the identity gate.
- **A decoy page** (filled with `0x1B`, *not* registered) proves the response is
  identity-gated rather than a content scan.

## 2. Method of acquisition (the attack)

- **Tool:** LiME — a loadable kernel module that reads all physical RAM and writes a
  `format=lime` dump.
- **Route:** kernel-module export — `copy_mc_to_kernel` (per-page bounce buffer) →
  `kernel_write`. This is the exact path `tripwire_lkm` hooks.

## 3. Outcome

| Check | Control (module unloaded) | Deployed (`redact=1`) |
|---|---|---|
| secret (`0x9A` page) in dump | **64** (present) | **0** (absent) |
| decoy (`0x1B` page) in dump | present | present → **selective**, not whole-image |
| `Linux version` banner | 1 (real) | 1 (real) → rest of image genuine |
| live secret (target self-report) | `present` | `present` → **deceive only** |

**Result:** the analyst's LiME dump is full-size and format-valid, but the secret is
gone from it, while the rest of the image remains genuine and the live process still
holds the secret (deceive, not destroy). `dmesg` shows
`copy_mc_to_kernel [success] confirmed=1 … poisoned=32` (canary confirmed and redacted)
plus `pre-armed for pid N` (no leak window before the first canary page).

## 4. Reproduce

```sh
sudo bash tests/host/phase1_user.sh deceive
```

Key commands inside the harness:
```sh
# control
cc -O2 -o tests/host/redact_scrub_target tests/host/redact_scrub_target.c
tests/host/redact_scrub_target > ctl.log &     # holds 0x9A page + 0x1B decoy, self-registers
insmod "$LIME" path=control.lime format=lime   # secret present in dump

# deployed
insmod tripwire_lkm.ko block_modules=0 poison=1 deceive=1 plausible=1 redact=1 scrub=0 loud=0
tests/host/redact_scrub_target > dep.log &
insmod "$LIME" path=deployed.lime format=lime  # secret absent; decoy + banner still present
```

## 5. Files

- `tests/host/redact_scrub_target.c` — secret + decoy holder, self-registering, self-reporting.
- `tests/host/phase1_user.sh` — the `deceive` / `destroy` harness.

## 6. Honest limits

- Selective redaction removes the *registered* page's bytes, not the process's presence:
  the target process and its bookkeeping remain visible (the "selective containment"
  trade-off).
- A validation-aware examiner who knows the secret's exact bytes could still detect its
  absence; the claim is "not recovered from the dump", not "undetectable".
