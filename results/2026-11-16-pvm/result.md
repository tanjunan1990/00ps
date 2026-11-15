# process_vm_readv — detection-only, confirmed

**Date:** 2026-11-16. **Host:** `7.0.0-1014-gcp`. **Tool:** `tests/host/tw_pvm.c`.

A target process held a 32-byte secret in a `create_string_buffer`; the tool read
it with `process_vm_readv`, which never opens a path.

| Check | Result |
|---|---|
| secret in the read output | **yes** (1 copy) |
| `process_vm_readv` record | **yes** (1) |
| poisoned | no — expected, this route is detect-only |

The record:

```
tripwire: process_vm_readv [attempt] confirmed=0 kind=attempt sig=0x00
content=absent boundary=0 ... task=user:84732(tw_pvm)
```

This is the documented posture, not a failure: poisoning `process_vm_readv`
would break every profiler and debugger, and the same is true of `ptrace`
PEEK/POKE. The `ptrace` hook is armed on the same basis; no tool in the
evaluation set exercised it, because `gcore` reads through
`/proc/<pid>/task/<tid>/mem` with `pread64` (see `2026-11-16-gcore/`).

The route is therefore **detected, not contained**, and the report says so.
