# ptrace PEEK + process_vm_readv poison, 2026-11-25

**Question.** Can the sensor contain the two trace routes that read another
process's memory without opening a path — `ptrace(PTRACE_PEEKDATA/PEEKTEXT)` and
`process_vm_readv` — instead of only recording them?

**Answer.** Yes, under `deceive=1` (the default). Both now poison the returned
bytes; `deceive=0` keeps the old detect-only record and `block_traces=1` keeps
the overt refusal.

## Mechanism

- `ptrace` PEEK returns the read word as the **syscall return value** (the
  `data` argument is not written on this kernel/glibc), so the kretprobe
  replaces `regs->ax` with a random word on a successful read.
- `process_vm_readv` writes into the caller's local iovecs; the kretprobe
  junkifies those buffers after the kernel fills them, up to the returned byte
  count. No `keep_bytes` window is applied (there is no header to preserve).

Both are gated by `deceive`; a negative `ptrace` return (error) is left alone.

## Environment

| Item | Value |
|---|---|
| Kernel | `7.0.0-1014-gcp` |
| Sensor | `6a732dd` + trace-poison patch |
| Fixtures | `tests/host/ptrace_peek.c`, `tests/host/tw_pvm.c`, `tests/host/pvm_target.c` |
| Secret | `PVM-TARGET-SECRET-8f3c1d` |

## Result

| Phase | ptrace first 8 bytes | process_vm_readv bytes | Verdict |
|---|---|---|---|
| Control (sensor absent) | `50564d2d54415247` (`PVM-TARG`) | `PVM-TARGET-SECRET-8f3c` | real memory read |
| `deceive=1` | `b8965335729307c7` (random) | binary junk | **contained** |
| `deceive=0` | `50564d2d54415247` (`PVM-TARG`) | `PVM-TARGET-SECRET-8f3c` | detect-only (real bytes, by design) |

Sensor records (deployed):

```
tripwire: ptrace [attempt] ... poisoned=8 ... task=user(ptrace_peek)
tripwire: process_vm_readv [attempt] ... poisoned=22 ... task=user(tw_pvm)
```

`block_traces=1` still refuses: `process_vm_readv: Permission denied`, with
`poisoned=0`.

## Regression

| Check | Result |
|---|---|
| `make test` | 51/51 |
| `tests/host/run.sh` | 33 passed, 0 failed, 0 skipped |
| `tests/host/trace_test.sh` | control / poison / detect-only all as expected |

## Caveat

Poisoning these routes also makes any debugger or profiler that reads memory
through `ptrace` PEEK or `process_vm_readv` see junk. That is the price of
containing them; `deceive=0` restores detect-only and `block_traces=1` refuses.
