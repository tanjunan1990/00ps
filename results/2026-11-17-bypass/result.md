# Bypass guard — `mmap` and `splice` of a bound channel

**Date:** 2026-11-17.
**Tree:** `fcf4cf9`; `tw_main.c` sha256 `9d9dbb8b41b9ce74…caf33f3`, checked on the
host against the local file, so the tested source is the committed source.
**Host:** `7.0.0-1014-gcp`, Ubuntu 26.04, 4 vCPU.
**Module settings:** defaults — `poison=1`, `deceive=1`, `loud=0` — with
`block_modules=0`.

## What this checks

The path response poisons the buffer a `read()` fills. `mmap()` installs page
tables instead, and `splice()` moves pages kernel-side, so neither ever hands
the read path a buffer to overwrite. The guard added in `8733c00` refuses a
`mmap`/`splice`/`sendfile`/`copy_file_range` whose source fd is one the open
hook already bound.

`tests/host/bypass_probe.c` opens `/proc/kcore` (which must succeed in poison
mode), then tries to map and split it. The control runs first: an ordinary
file must still map, or a broken `mmap` would look exactly like a working
guard.

## Results

| Check | Expected | Observed |
|---|---|---|
| `mmap` of `/etc/os-release` (control) | succeeds | succeeded |
| `open("/proc/kcore")` in poison mode | succeeds | succeeded |
| `mmap` of the bound fd | `EACCES` | `EACCES` |
| `splice` off the bound fd | `EACCES` | `EACCES` |

All four checks passed; `bypass_probe` exited 0.

The manifest reports all four hooks armed on this kernel:

```
tripwire: bypass guard (refuse on a bound fd): mmap armed, splice armed, sendfile armed, copy_file_range armed
```

Each refusal is recorded, with the attribution §5 asks for:

```
tripwire: mmap [attempt] confirmed=0 kind=attempt sig=0x00 content=absent boundary=0 ctx=0(0x0) poisoned=0 owner=vmlinux task=user:94119(bypass_probe) ns:94119 auid=1001 ses=480 ns=4026531836/4026531832/4026531833/4026531839
tripwire: splice [attempt] confirmed=0 kind=attempt ... task=user:94119(bypass_probe) ...
```

## The first run found a record-loss bug

The guard worked on the first attempt, but at default settings **no record
appeared**: `tw_record` shares one rate-limit state across every record, and
the host's open-event volume had exhausted it (`tw_record: 28 callbacks
suppressed`). The refusal happened and left no evidence — which reads exactly
like a clean host, the failure §13 forbids for a confirmation and, on the same
argument, for a refusal.

`fcf4cf9` makes a refusal force the record, as a confirmation already does.
The run above was repeated after that change, at defaults, and both records
appeared.

## Limits of this run

- **One run.** No repetitions, so this is a existence result, not a rate.
- **`splice` has one confound.** `/proc/kcore` need not support `splice`; an
  unguarded call could return `EINVAL` for its own reasons. The guard diverts
  before the syscall body runs, so `EACCES` shows the hook fired; it does not
  show what an unguarded kernel would have returned. No unguarded `splice`
  control was taken.
- **Only `/proc/kcore`.** `/dev/mem` and `/proc/<pid>/mem` use the same binding
  and the same check, but were not exercised here.
- **Not covered by this test:** fork inheritance, `io_uring`, and the
  detect-only `process_vm_readv`/`ptrace` routes.
