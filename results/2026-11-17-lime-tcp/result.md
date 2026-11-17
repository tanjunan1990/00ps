# LiME over TCP — the export route that left the file boundary

**Date:** 2026-11-17.
**Tree:** `3abcb5a` (`kernel_sendmsg` hook).
**Host:** `7.0.0-1014-gcp`, Ubuntu 26.04, 4 vCPU.
**Tool:** LiME, built for this kernel from `~/LiME` (`make debug`, which adds
logging only), `path=tcp:4444 format=lime`, stream captured with `nc`.

## The hole

The export boundary watched `kernel_write`. LiME's `format=lime` writes with
`kernel_write` and was contained; `format=tcp` writes with `kernel_sendmsg`
(`src/tcp.c`, one kvec per call) and was not. With the sensor loaded, a full
8.59 GB dump streamed to the listener — secret included.

## Fix

A kprobe on `kernel_sendmsg`. The response mirrors the path route rather than
the file route: a per-actor stream offset passes the first `keep_bytes`
through — which is where LiME's header lives — and rewrites everything after
it, so the examiner receives a well-formed, full-size stream whose memory
pages are garbage.

Only user tasks are considered. Kernel subsystems also call `kernel_sendmsg`
from kworkers; scanning every kernel send would be a hot-path tax with no
matching benefit, and the route that matters runs in the loader's own task.

## Results

| | Control (sensor unloaded) | Deployed (deception) |
|---|---|---|
| stream size | 8,586,055,872 B | 8,586,055,872 B |
| LiME header | `EMiL` | `EMiL` |
| secret matches | **5** | **0** |
| zero bytes after 64 KiB | 82.8% | **0.4%** |
| entropy after 64 KiB | 1.902 | **8.000** |

The size is identical and the header parses, so the transfer looks like a
successful acquisition. The content is uniform random past the header window.

The rewrite is recorded per chunk:

```
tripwire: kernel_sendmsg [attempt] ... boundary=1 ... poisoned=4096
        owner=vmlinux task=user:102239(insmod)
```

## Notes for reproducing

- LiME parameters must be **separate arguments** on this host:
  `insmod lime.ko path=tcp:4444 format=lime`. The single quoted string in
  LiME's README arrived as one parameter and `format` was NULL.
- LiME listens; the listener must connect *after* `insmod` starts, so `insmod`
  has to run in the background and `nc` connect to it.
- `block_modules=0` is required for LiME to load at all. Under the default
  `block_modules=1` this route never starts.

## Limits

- **One run per column.** Existence, not a rate.
- Loopback TCP only; the code path is the same for a remote peer, but that was
  not run.
- The first 64 KiB of the stream is real by design (header window); on LiME
  that region is its header and padding, not memory.
- LiME was built with `-DLIME_DEBUG` (logging only, no behavioural change).
