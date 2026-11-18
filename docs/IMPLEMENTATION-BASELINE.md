# Implementation baseline — `tripwire_lkm.c` v0.4

Written 2026-09-25 by reading `../tripwire_lkm.c` in full. This describes what
the code **does**, not what it is meant to do. Anything not listed here as
implemented should be assumed absent.

This is the baseline the new design builds on. It is a proof of concept: its
detection heuristic is carried over from the userspace tool, and its gaps are
listed below rather than glossed.

## What it is

A loadable kernel module, x86_64 only, requiring `CONFIG_KPROBES` and syscall
tracepoints. Roughly 800 lines, entirely self-contained — no userspace
component, so there is no process to see in `ps`.

Everything in it is a **kprobe or kretprobe**. There are no tracepoints.

## What it hooks

| Hooked symbol | Type | Purpose |
|---|---|---|
| `do_sys_openat2`, or `__x64_sys_openat`, or `__x64_sys_open` | kprobe | Classify every open; deny or mark for poisoning |
| Same symbol as above | kretprobe | Bind the freshly allocated fd for poisoning |
| `__x64_sys_read` | kretprobe | Overwrite reads on poisoned fds |
| `__x64_sys_pread64` | kretprobe | Same, with the absolute offset tracked |
| `__x64_sys_close` | kprobe | Drop the poison binding |
| `do_init_module` | kprobe | Log every module load by name |
| `load_module` | kprobe | Reject all later module loads with `-EPERM` |

The open hook tries three symbols in order of preference and records which one
it got. If it lands on `__x64_sys_open` (the last resort), `openat()` calls are
**not covered**, and the module warns about it at load time.

## Detection model

Carried over unchanged from the userspace tool: a per-actor scoreboard with
three namespaces and a 2-of-3 rule.

| Namespace | Set when |
|---|---|
| `NS_MEM` | Opens `/dev/mem`, `/dev/crash`, `/proc/kcore`, or `/proc/<pid>/mem` |
| `NS_PROC` | ≥50 opens of `/proc/<pid>/{maps,smaps,environ,cmdline,status,stat,statm,fd,fd/*}` |
| `NS_NET` | ≥3 *distinct* tables opened under `/proc/net/` (`tcp`, `tcp6`, `udp`, `udp6`, `unix`, `raw`, `raw6`) |

Two namespaces within a 10-second window raises one alert. 512 actor slots,
indexed by tgid. Alerts go to `dmesg` through a rate limiter.

Self-reads (`/proc/self`, `/proc/thread-self`, and the actor's own tgid) are
excluded. Write-only opens are ignored.

## Response model

Two behaviors, selected by a module parameter.

**Poison (default).** The open *succeeds*. At open entry the task is marked
pending; at open return the new fd is bound. Every later `read`/`pread64` on
that fd is left alone for the first `keep_bytes` of the file, then overwritten
in place with junk before the caller sees it.

Real RAM is never modified — the kernel writes real data into the tool's buffer,
and the module overwrites that buffer afterwards. The tool gets a full-size,
correctly-shaped dump of zeros.

| Parameter | Default | Meaning |
|---|---|---|
| `poison` | `1` | `1` = junk reads; `0` = deny opens with `-EACCES` |
| `keep_bytes` | `65536` | Bytes per fd passed through unmodified, so file headers stay valid |
| `junk_random` | `0` | `0` = zeros (reads as unmapped memory); `1` = random bytes |
| `block_modules` | `0` | Overt option: reject all later module loads with `-EPERM` |

**Block mode (`poison=0`).** Opens of the four memory paths fail with `-EACCES`,
including for root. The module falls back to this automatically if the read-path
hooks cannot be armed.

**Module-load blocking.** A kprobe on `load_module` diverts execution to a stub
returning `-EPERM`. Because `tw_init()` runs after its own load has completed,
the module does not lock itself out.

## Where the gaps are

Ordered by how much they matter. These are read off the source, not inferred.

**1. Poisoning only covers `read` and `pread64`.** There is no probe on `readv`,
`preadv`, `preadv2`, `splice`, `sendfile`, `copy_file_range`, or `mmap`. A
collector that moves bytes with any of those gets real memory and no junk. This
is the largest single gap: the deceptive response works only if the collector
happens to use the simple read path.

**2. No detection of kernel-internal copying or export.** There is no probe on
`kernel_write`, `__kernel_write`, `kernel_sendmsg`, or `kernel_sendmsg_locked`.
A module that copies RAM and writes it to a file or socket is invisible to this
code. This is the gap `REQUIREMENTS.md` names as the project's substance.

**3. No code-owner attribution.** `__module_address(regs->ip)` is never called.
Every record names a task, never a module, so work done by an anonymous kernel
worker cannot be attributed at all.

**4. The fd tables are direct-mapped and collide.** Pending opens go to
`tgid % 64`; poisoned fds to `(tgid ^ fd) % 256`. On collision a pending entry
can bind the wrong fd — the wrong file's reads get junked. An evicted poisoned
fd is treated as junked in full, which is the safe direction.

**5. Offset tracking assumes sequential reads.** `poison_bump` advances a
counter by the returned length. A collector that seeks backwards or re-reads
drifts out of sync with `keep_bytes`. `pread64` is tracked correctly because it
carries its own offset; plain `read` is not.

**6. Implicit close is not tracked.** A process exiting without calling `close`
leaves a stale binding, cleared only by a later collision.

**7. The 2-of-3 heuristic is inherited, not validated.** It is the previous
tool's rule. Its false-positive and false-negative rates on this code have not
been measured here.

**8. Alerts are rate-limited.** `tw_rs` is 5 seconds with burst 10. Beyond that,
records are silently dropped. A collector that triggers many events produces
fewer records than events.

**9. Everything is visible.** The module appears in `lsmod`, `/proc/modules`,
`/sys/module/`, `dmesg`, and `/sys/kernel/debug/kprobes/list`. This is
deliberate — the source says so — and it conflicts with the requested
concealment posture.

**10. Module-load blocking is overt and indiscriminate.** It returns `-EPERM`,
which the caller can see, and it blocks every module, including legitimate ones.
It contradicts the deceptive response model, which asks for no visible failure.

**11. Partial path coverage.** `/proc/<pid>/pagemap`, `/dev/kmem`, `/dev/port`,
and `/proc/vmcore` are not classified. Paths are matched as strings, so relative
paths, aliases, and inherited or passed file descriptors are not handled.

**12. One dead branch.** In the `/proc/<pid>/net/<table>` case, `tw_score(0)` is
called, contributing no namespace bit. The line has no effect.

## Validation status

There is **no systematic validation recorded in this workspace**. The source
comments record one real failure — the open hook silently did nothing on
6.17-aws until the kernel-pointer read was fixed — which shows the code was
exercised there at least once. That is not a test result and is not reported as
one.

Nothing here has been run against LiME or any other real collector.

## What the design must therefore change

Recorded here so the connection to the design sections is explicit:

- Move from kprobe-only to tracepoints where they exist (design §1).
- Add attribution by code owner (design §2).
- Replace the inherited heuristic with a defined classification (design §3).
- Cover the read-path variants named in gap 1, or state them as uncovered.
- Add the export-boundary probes that gap 2 names — the project's substance.
