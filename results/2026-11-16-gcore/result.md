# gcore — the route that hid behind `/task/<tid>/mem`

**Date:** 2026-11-16. **Host:** `7.0.0-1014-gcp`. **Tool:** `gcore` (gdb).

## First run: not contained

A target process held a random 24-byte secret. `gcore` produced a 5.7 MB core
in both control and test, and the secret was present in both. The sensor
recorded no `poisoning reads on fd` line, so no memory descriptor had been
bound.

Tracing gcore showed the route:

```
openat(AT_FDCWD, "/proc/81222/task/81222/mem", O_RDWR|O_CLOEXEC) = 11
pread64(11, ...)        x49
openat(AT_FDCWD, "/proc/self/mem", ...) = 14
pread64(14, ...)        x45
```

It reads the target through `/proc/<pid>/task/<tid>/mem`, not
`/proc/<pid>/mem`. The classifier parsed `/proc/<pid>/` and then saw
`task/<tid>/mem`, which matched none of its cases, so the descriptor was never
bound. `ptrace` was used only for ATTACH/GETREGS; the memory itself moved
through `pread64`.

## Fix

`tw_path_class()` now parses a `/task/<tid>/` segment and applies the same
rules behind it. Four unit tests cover the alias, the malformed segment and the
self case. Unit tests: 43/43.

## After the fix

| Run | Secret copies | Size |
|---|---|---|
| before | 1 | 5,713,936 |
| after | **0** | 5,303,736 |

The sensor records the bound descriptor:

```
tripwire: poisoning reads on fd 11 (pid 81804 gdb)
```

The size differs between runs; gcore's output size depends on the target's
mapped content and the response changed it. Size is not used as an invariant
for this route.

## Residuals

- `process_vm_readv` and `ptrace` PEEK/POKE are **detected only** (hooks added
  2026-11-16, recorded but not poisoned). Poisoning them would break debuggers.
- A descriptor duplicated after the open still escapes the `(tgid, fd)`
  binding.
