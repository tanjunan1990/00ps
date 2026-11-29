# Electrum POC — YARA anchor presence

**Date:** 2026-11-28.
**Host:** GCP `df-proj`, kernel `7.0.0-1014-gcp`, Ubuntu 26.04.1, x86_64.
**Tool:** Electrum wallet (password-protected, disposable, no funds).
**Anchors:** five exact byte strings: the wallet password, the 12-word seed, the
on-chain private key, the public key and the Lightning private key. The rules
live in a private `anchors.yar` held outside the repository, because the bytes
are secret-equivalent and are not committed.

## Method

1. **Control.** With 00ps unloaded, capture memory with LiME (`format=lime`) and
   AVML, then run the private YARA rule file over each image:

   ```sh
   yara anchors.yar <image>
   ```

2. **Deployed.** Load 00ps, register the Electrum process through
   `pid_register`, capture again with the same two tools, and run the same rule
   file over each image.

## Result

| Capture | `anchors.yar` hits |
|---|---|
| Control (LiME / AVML, 00ps unloaded) | 5 (all five rules) |
| AVML (00ps running) | 0 |
| LiME (00ps running) | 0 |

Raw YARA output is in `control.out`, `avml.out` and `lime.out`. Only rule names
were captured; `-s` was not used, so the matched bytes were never printed.

## Interpretation

In the control run a normal forensic workflow recovered every anchor from the
wallet. In the deployed runs none of the five anchors was present, so 00ps
removed the wallet's secrets from live memory before either collector captured
them, on both the user-space and kernel-space routes.
