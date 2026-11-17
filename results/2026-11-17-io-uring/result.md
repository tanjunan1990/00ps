# io_uring reads — the syscall-level bypass

**Date:** 2026-11-17.
**Tree:** `807d482`.
**Host:** `7.0.0-1014-gcp`, Ubuntu 26.04, 4 vCPU.
**Probe:** `tests/host/uring_probe.c` (liburing), reading `/proc/kcore` at
offset 65536, twice, and comparing.

## The hole, measured

Two reads at the same offset of a bound channel. Poisoned reads are random,
so identical bytes mean the sensor never saw the read.

| Sensor | Route | result | stable |
|---|---|---|---|
| unloaded (control) | io_uring | 256 | yes |
| unloaded (control) | pread | 256 | yes |
| loaded, deception | **io_uring** | 256 | **yes — real bytes** |
| loaded, deception | pread | 256 | no — junk |

`io_uring` reads never enter `__x64_sys_read`, so none of the read hooks ran:
the collector received real memory while the same offset through `pread`
returned junk. One syscall change defeated the deception.

## Fix

A kprobe on `io_read()`, the single issue function behind `IORING_OP_READ`,
`READV`, `READ_FIXED` and `READ_MULTISHOT`. When the request's file is bound,
the hook refuses with `-EACCES`.

Refusal, not poisoning, is deliberate: the buffer is filled asynchronously, so
at `io_read()` return there may be nothing to overwrite yet. Refusing the
issue is correct rather than hopeful — and the project's scope allows blocking
where deception is not feasible.

## After the fix

```
io_uring channel: res=-13 stable=0 (refused)
pread channel:    res=256 stable=0
io_uring ordinary file: res=64
```

The refusal is recorded with attribution:

```
tripwire: io_uring [attempt] ... task=user:97909(uring_probe) ...
```

The manifest reports the hook when it arms:

```
tripwire: io_uring read: refused on a bound file
```

## Limits

- **One run.** Existence, not a rate.
- **Blocking fallback**, so an io_uring collector sees an error rather than a
  plausible dump — a stealth cost that the poisoning routes do not have.
- Only `/proc/kcore` was exercised; the check is on the bound file, which the
  path routes all bind.
- `READ_FIXED` and `READ_MULTISHOT` share the issue function but were not
  exercised individually.
- An io_uring ring created *before* the module loaded still issues through
  `io_read()`, so the refusal applies there too; not tested.
