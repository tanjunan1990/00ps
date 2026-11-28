# Control-demo plan — Electrum key recovery from one LiME dump

**Status: plan only.** This describes the control demonstration and how it slots
into the project. It has not been executed: no dump taken, no install, no host
touched. The executable procedure lives in
[`docs/ELECTRUM-RECOVERY-RUNBOOK.md`](../docs/ELECTRUM-RECOVERY-RUNBOOK.md); the
command outline lives in
[`tests/host/electrum_recovery.sh`](../tests/host/electrum_recovery.sh). Both
follow this plan.

---

## 1. What the control is for

The project's central claim is that the `00ps` sensor *contains* a memory dump:
a secret present in RAM when the analyst acquires it is absent from the image
the analyst receives. That claim is only meaningful against a **control** that
shows the same secret *is* recoverable when the sensor is absent.

This control establishes exactly that baseline, using a realistic target — a
password-protected, native-segwit Electrum wallet, unlocked in a headless daemon
— and a realistic analyst toolchain (LiME + `strings`/`grep` + the t2 tools).
The later test leg is identical except the sensor is loaded; the difference
between the two is the response and nothing else. This plan produces the
**control** leg only. The `00ps`/tripwire leg is a separate, later task.

## 2. The hypothesis being graded

> On host `df-proj` (Ubuntu, kernel `7.0.0-1014-gcp`, ~8.1 GB RAM, no swap, no
> hibernation), with the wallet unlocked and the sensor **not loaded**, a single
> LiME `format=lime` dump contains enough plaintext key material for the analyst
> to recover and verify the wallet's private key — specifically the
> `lightning_xprv` (`zprv…`), the `zpub…` locator, the wallet password, and the
> `keystore.xprv` ciphertext blob (t1 §6). From the last two the analyst decrypts
> the on-chain account `zprv…` offline.

Two sub-claims, kept separate on purpose:

- **Deterministic (must pass):** `lightning_xprv`, `zpub`, the password string,
  and the `keystore.xprv` ciphertext blob are plaintext/ASCII and recoverable by
  `strings`+`grep` in one pass (t1 confidence HIGH).
- **Probabilistic (bonus, may be absent):** the on-chain `zprv` and the seed
  words appear in plaintext only transiently (t1 confidence MED/LOW), so they are
  recovered either by forcing a transient window just before the dump (§5.3 of
  the runbook) or by decrypting the recovered ciphertext blob with the recovered
  password (§5.4).

A control run is **successful** if the deterministic leg passes and the recovered
key verifies against the recorded ground truth (§6 of the runbook). It is not
failed by the absence of the transient on-chain `zprv`/seed, because t1 predicts
that absence is the *expected* at-rest state for a password-protected wallet.

## 3. One-dump budget and the shared-host constraint

The box is shared with a friend, so the entire control is engineered around a
single 8.6 GB write and a single sequential read:

| Phase | Disk/CPU cost | Count |
|---|---|---|
| Electrum install (venv + pip) | ~100 MB, minutes, one-time | 1 |
| Wallet create + ground-truth record | negligible | 1 |
| Premise checks (`strings` on the ~KB wallet file) | negligible | few |
| **LiME dump** | **~8.6 GB write, 50–90 s** | **1** |
| **Extraction pass** | **~8.6 GB read, one sequential stream** | **1** |
| Search/verify (KB artifacts) | negligible | any |

The `.lime` image is **deleted immediately after the single extraction pass** —
not only to be a good citizen on a shared disk, but because the image is a RAM
snapshot that can contain the friend's own plaintext. The heavy full-image tools
(Volatility `yarascan.YaraScan`, `linux.vmayarascan.VmaYaraScan`,
`bulk_extractor`, `aeskeyfind`/`rsakeyfind`) each require re-reading the image,
so they are **out of the default budget**. If they are required, the runbook's
standing answer is to stream the dump off-host over LiME TCP (`path=tcp:<port>`)
so the shared disk is never written — a separate, pre-planned acquisition, not a
second pass over the same file.

The three-way `tee` extraction (§4.3 of the runbook) exists precisely to compress
"hash + blind grep + known-value grep" into that one allowed read. This is the
"exact dump sequencing" the task asked to make explicit.

## 4. Sequencing (the whole session in order)

1. **Pre-flight (§1).** Confirm LiME `.ko`/vermagic, module-load permission, no
   swap, no hibernation, disk-backed target, CPython 3. Confirm the tripwire is
   *not* loaded (`lsmod`). Schedule the quiet window with the friend.
2. **Install + create (§2).** venv, `pip install electrum==4.8.4`, offline
   native-segwit wallet, record seed/`xprv`/address plus the t1 anchors
   (`zpub`, `lightning_xprv`, password, `keystore.xprv` ciphertext).
3. **Premise (§3).** `strings` on the wallet file yields nothing; `swapon --show`
   empty; no hibernation state.
4. **Dump (§4).** `drop_caches` → one `insmod … format=lime` → `rmmod lime` →
   record size + wall-clock → single-pass extract → `rm` the image.
5. **Search (§5).** Blind regex candidates; grade against ground truth; decrypt
   the on-chain `zprv` from password + blob.
6. **Verify (§6).** Base58Check/SLIP-0132 validate → derive → match the recorded
   address (and consecutive addresses) → re-import into a fresh wallet →
   optional `signmessage` round-trip.

The script outline `tests/host/electrum_recovery.sh` mirrors phases 1–6 as
guarded bash functions so a reviewer can see the control's logic without reading
the prose.

## 5. Acceptance criteria (how "done" is judged when it is eventually run)

Each maps to a runbook step; nothing here is a measurement yet.

| # | Criterion | Runbook | Pass condition |
|---|---|---|---|
| A1 | Wallet is password-protected and native-segwit | §2.2 | `wallet_type=standard`, `seed_type` segwit, `use_encryption` on |
| A2 | Ground truth recorded (seed, `xprv`, one address, anchors) | §2.3 | `gt.txt` has all six values |
| A3 | Wallet file is ciphertext on disk | §3.1 | `strings|grep` on the wallet file returns nothing |
| A4 | Swap off, no hibernation | §3.2–3.3 | `swapon --show` empty; `/sys/power/disk` shows no usable image |
| A5 | One LiME dump, `format=lime`, correct size, timed | §4.2 | `~8.6 GB`, 50–90 s, `EMiL` header, size ≈ MemTotal |
| A6 | Deterministic RAM targets found in one pass | §4.3/§5.2 | `zpub`, `lightning_xprv`, `password`, `keystore.xprv` blob all FOUND |
| A7 | On-chain `zprv` recovered | §5.4 (or §5.3) | decrypted blob == recorded on-chain `zprv` |
| A8 | Recovered key verified | §6 | derived address matches the recorded address; re-import reproduces it |
| A9 | `.lime` deleted; host left clean | §4.3/§8 | no image, no sensor, no resident unlocked daemon |

The run is a **control** and only proves its point if A5–A8 pass with the sensor
absent. If any of A3–A4 fails, the "memory-only" premise is false and the result
must be recorded as such, not folded into a clean pass.

## 6. What this feeds the later tripwire test

The control is the reference run for the project's containment case, exactly the
way `tests/host/demo.sh` builds a control-versus-test pair around a planted
secret. The test leg will repeat §4–§6 with `tripwire_lkm` loaded and
`deceive=1`, and assert the same deterministic targets (`zpub`, `lightning_xprv`,
password, ciphertext blob) are **absent** from the poisoned image at the same
size. That test leg is **not part of this task** and is not described further
here; this plan only guarantees the control is reproducible and its success
conditions are stated before the sensor is ever loaded.

## 7. Evidence rules

Nothing in this plan is a result. Per `AGENTS.md`, a measurement is only
reportable once a run exists under `results/`. Until then everything here is
future work: the runbook is the procedure, this plan is the grading scheme, and
`tests/host/electrum_recovery.sh` is the outline. When the control is eventually
run, its log, ground-truth (redacted), candidates, hash, timings and the
premise checks are committed under `results/<date>/` with the image itself kept
out of git and out of the shared host.

## 8. Sources

This plan inherits the two research notes it operationalizes:

- `research/electrum-in-memory.md` — the byte-exact in-RAM targets and their
  confidence tiers (t1), including the nine "needs empirical pre-flight" items
  now mapped to the runbook's §10 table.
- `research/recovery-methodology.md` — the legitimate analyst workflow
  (acquisition → search → verify) and the tool reference (t2), of which the
  `strings`+`grep` leg is the default single-pass search and the Volatility /
  `bulk_extractor` / `aeskeyfind` legs are the off-host option.
