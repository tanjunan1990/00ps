# One-command demo — control vs test

**Date:** 2026-11-16. **Host:** `7.0.0-1014-gcp`. **Script:** `tests/host/demo.sh`.

The demo is the video take, and it is also a reproduction a reviewer can run:

```
sudo bash tests/host/demo.sh
```

| Run | Secret copies | Image size | Header |
|---|---|---|---|
| control, sensor absent | 6 | 8,586,055,872 | `EMiL` |
| test, sensor loaded | **0** | 8,586,055,872 | `EMiL` |

The record for the test run:

```
tripwire: out-of-tree module lime -- export response pre-armed for pid 83942
tripwire: kernel_write [attempt] ... poisoned=0
tripwire: kernel_write [attempt] ... poisoned=4096
```

`poisoned=0` on the first write is deliberate: writes below 256 bytes are
treated as format metadata and passed through, so LiME's 32-byte header keeps
its magic. Payload pages are 4 KiB and are rewritten. Without that rule the
first demo rewrote the header (`poisoned=32`) and produced an image that would
fail its own magic check — a louder tell than the one the deception exists to
avoid.

The script asserts all four facts: control has the secret, test does not, the
sizes match, and both headers are `EMiL`. Its exit status is the result.
