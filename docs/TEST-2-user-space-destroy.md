# Test 2 — User-space secret: DESTROY (deceive + live scrub)

Date: 2026-11-28 · Host: GCP `7.0.0-1014-gcp` (x86_64) · Tool: LiME `format=lime` (disk)

## 1. What is being protected

- Same user-space secret as Test 1: a full anonymous page of the marker byte `0x9A`
  (standing in for a crypto key / wallet seed), held in a running process, written
  in-place, `mlock`ed, and self-registered by the owning process.
- A **decoy** page (`0x1B`, *not* registered) proves the response is identity-gated.

## 2. Method of acquisition (the attack)

- **Tool:** LiME (`format=lime`), reading all physical RAM via `copy_mc_to_kernel`.
- **Route:** kernel-module export — the same path as Test 1.

## 3. Outcome

| Check | Control (module unloaded) | Deployed (`redact=1 scrub=1`) |
|---|---|---|
| secret (`0x9A`) in dump | **64** (present) | **0** (absent) — deceived |
| decoy (`0x1B`) in dump | present | present → selective |
| `Linux version` banner | 1 (real) | 1 (real) |
| live secret (self-report) | `present` | **`gone`** — **destroyed** |
| live decoy (self-report) | `present` | `present` → identity-gated, not a content scan |
| dmesg `scrub` record | — | `scrub [attempt] … poisoned=4096` |

**Result:** the analyst's LiME dump no longer contains the secret (deceive), *and* the
secret is also erased from live RAM (destroy) — so even a later, uncovered acquisition
of that live page finds nothing. The untouched decoy page proves the scrub was keyed to
the registered page identity, not to the secret's content.

`dmesg` evidence: `copy_mc_to_kernel [success] confirmed=1 … poisoned=32` (canary
confirmed) followed by `scrub [attempt] … poisoned=4096` (the 4096-byte registered page
overwritten in live RAM).

## 4. Reproduce

```sh
sudo bash tests/host/phase1_user.sh destroy
```

The only difference from Test 1 is the module flag `scrub=1`:
```sh
insmod tripwire_lkm.ko block_modules=0 poison=1 deceive=1 plausible=1 redact=1 scrub=1 loud=0
```

## 5. Files

- `tests/host/redact_scrub_target.c` — secret + decoy holder, self-registering, self-reporting.
- `tests/host/phase1_user.sh` — the `deceive` / `destroy` harness.

## 6. Honest limits

- Destroy scrubs the registered page from **live RAM and its in-RAM aliases** (the direct
  map), but not copies on disk / in swap / in a core file — total only for a RAM-only secret.
- It is LiME-specific: the scrub fires in the `copy_mc_to_kernel` path, so AVML's
  `/proc/kcore` read route can *deceive* but not *destroy* (documented as P-SCRUB-2).
- The process (and its kernel bookkeeping) stays visible; only the secret's bytes are gone.
