# Test 3 — Kernel-space secret: DECEIVE (selective kernel-page redaction)

Date: 2026-11-28 · Host: GCP `7.0.0-1014-gcp` (x86_64) · Tool: LiME `format=lime` (disk)

## 1. What is being protected

- **Sensitive data:** a **kernel-space secret** — in the test, one full `kmalloc`'d
  kernel page filled with the marker `0x11 0x22 0x33 0x44`, standing in for a secret the
  kernel holds in a slab page (e.g. a keyring payload or an encryption key schedule).
- **Where it lives:** kernel heap (a `kmalloc(4096)` object), not a user process.
- **Registration:** the module's `kreg` parameter — `echo "<kernel_va_hex>:<len>" >
  /sys/module/tripwire_lkm/parameters/kreg` — records the kernel page by `struct page`
  identity (GUP-free: kernel pages are always resident, and we never write them).

## 2. Method of acquisition (the attack)

- **Tool:** LiME (`format=lime`), reading all physical RAM via `copy_mc_to_kernel`.
- **Route:** kernel-module export — LiME copies the slab page into its bounce buffer,
  exactly where `tw_redact_copy()` matches it by `struct page` identity.

## 3. Outcome

| Check | Control (module unloaded) | Deployed (`redact=1` + `kreg`) |
|---|---|---|
| kernel secret in dump | **128** (present) | **0** (absent) — deceived |
| `Linux version` banner | 1 (real) | 1 (real) → rest of image genuine |

**Result:** the analyst's LiME dump no longer contains the kernel secret, while the rest
of the image stays genuine (selective, not whole-image). The live kernel page is
**never touched** — this is deceive-only: the key stays in RAM so the kernel keeps
working (a real disk-encryption key can't be scrubbed without unmounting the disk).

`dmesg` shows `tripwire: kreg registered 4096 bytes at 0x…`.

## 4. Reproduce

```sh
sudo bash tests/host/phase1_kreg.sh
```

The harness builds a tiny fixture (`kreg_target.ko`) that `kmalloc`s a page, fills it with
the marker, and prints its kernel address; that address is then registered via `kreg`
before LiME runs.

## 5. Files

- `tests/host/phase1_kreg.sh` — builds the fixture, runs control + deployed.
- `tw_main.c` — `kreg` param, `tw_kreg` registry, `tw_redact_copy` match.

## 6. Honest limits

- **Deceive-only, never destroy:** a kernel secret (disk-encryption key, keyring) must
  stay live, so it can only be faked in the dump, not scrubbed from RAM.
- **Address discovery is version-fragile:** the primitive (`virt_to_page` match) is
  stable, but finding *where* the secret lives (a slab object) is kernel-version-specific.
- **Page-level redaction removes the bytes, not the semantics:** the live host still shows
  the key/device (`/proc/keys`, `dmsetup table`), so cross-view is a documented residual.
