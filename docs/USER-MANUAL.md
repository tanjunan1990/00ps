# Volatile Tripwire — user manual

**Version:** draft 0.1, 2026-11-03.
**Applies to:** the `ja-poc` tree before the P1 read-path merge. Parameters and
paths will change; this file is regenerated before submission.

---

## 1. What this is

`tripwire_lkm` is a loadable Linux kernel module. It watches for live-memory
acquisition and, for the path-based memory channels, makes the acquisition
succeed while returning junk instead of host memory.

It is **not** a memory imager, and it does not decide whether a collector is
authorised. Acquiring memory is a normal forensic act; this tool cannot tell
an incident responder from an attacker, and does not try.

It is also **not** invisible in this version. It appears in `lsmod`, writes to
`dmesg`, and prints its canary address at load. Concealment is a separate,
time-boxed piece of work (project plan P4).

## 2. Requirements

| Requirement | Value |
|---|---|
| Architecture | x86_64 only |
| Kernel | the named test matrix; developed against Ubuntu `7.0.0-1012-aws` and compile-checked against 6.8 and 5.15 headers |
| Privileges | root, to load and unload |
| Kernel config | `CONFIG_MODULES`, `CONFIG_KPROBES`, `CONFIG_KALLSYMS`; `CONFIG_PROC_KCORE` for the kcore test case |
| Secure Boot | must be off, or the module signed. An unsigned module will not load |
| Lockdown | *integrity* mode (Ubuntu/Debian default) keeps kprobes and kcore; *confidentiality* mode denies them and the sensor cannot work |
| Headers | `linux-headers-$(uname -r)` and `build-essential` to build |

## 3. Build

The deliverable is **source**, not a prebuilt `.ko`. Linux refuses a module
whose `vermagic` does not match the running kernel, so a binary built for
`7.0.0-1012-aws` will not load on `1013-aws` — same Ubuntu release, one ABI bump.

On the target host:

```sh
make            # builds tripwire_lkm.ko for the running kernel
make -C tools   # builds the test fixture, tw_fixture.ko
make test       # 39 policy tests; runs anywhere with a C compiler
```

`make check` compares the built module's vermagic with the running kernel and
exits non-zero on a mismatch.

To compile-check without a loadable kernel (for example on macOS with Docker):

```sh
docker run --platform linux/amd64 -v "$PWD:/w" -w /w ubuntu:24.04 \
  sh -c 'apt-get update -qq && apt-get install -y -qq linux-headers-generic \
         build-essential >/dev/null && make'
```

That output is **never loadable** — it is bound to the headers it was built
against. It catches undefined symbols, type errors and API mismatches only.

## 4. Load

```sh
sudo insmod tripwire_lkm.ko
```

The default posture is poison-only, so the fixture and LiME can load after
the sensor.

If you explicitly load with `block_modules=1`, **every later `insmod` fails
with `-EPERM`**, including legitimate ones, and the only way out is
`sudo rmmod tripwire_lkm` or a reboot. That overt refusal is kept for
comparison; it is not the default.

Check what armed:

```sh
sudo dmesg | tail -20
```

Expected:

```
tripwire: canary planted at <addr> len 4096 pages 64
tripwire: open hook armed on do_sys_openat2
tripwire: capability manifest -- export boundary (optional, ...): ARMED (kernel_write)
tripwire: trace routes: ptrace armed, process_vm_readv armed (poisoned)
tripwire: read family: read pread64 readv preadv preadv2
tripwire: export response: DECEIVE (confirmed actor, random bytes)
tripwire: loaded (detect + resist; memory channels POISONED (junk reads))
```

If a hook did **not** arm, the manifest says so. A missing optional hook is
reported, never silently absent. If the canary cannot be planted, the module
refuses to load: a sensor whose only confirming signal cannot fire must not run
and report clean.

## 5. Parameters

Pass at load time: `sudo insmod tripwire_lkm.ko <param>=<value> ...`

| Parameter | Default | Meaning |
|---|---|---|
| `poison` | `1` | `1` = the open succeeds and reads are junked; `0` = opens of the memory channels fail with `-EACCES` |
| `keep_bytes` | `65536` | Bytes of `/proc/kcore` passed through before junk, so its ELF header stays valid. Raw devices (`/dev/mem`, `/dev/crash`, `/dev/fmem`) and `/proc/<pid>/mem` are junked from byte 0 |
| `junk_random` | `1` | `1` = random bytes (default; zeros can be elided by a collector, collapsing the dump); `0` = zeros |
| `deceive` | `1` | `1` = rewrite confirmed exports, poison `ptrace` PEEK and `process_vm_readv`, and pre-arm out-of-tree module loads; `0` = detect only |
| `loud` | `0` | test only: print every record without the printk rate limiter |
| `block_modules` | `0` | `1` = reject every later module load with `-EPERM` (overt; off by default) |
| `block_traces` | `0` | `1` = deny `ptrace` and `process_vm_readv` outright (overt `-EPERM`). Poisoning under `deceive=1` is the deceptive alternative |

Notes:

- `keep_bytes` is per open file, not per read. A collector that seeks backwards
  with plain `read` drifts the sequential counter; a collector that reopens the
  file creates a new file object that is not bound at all (see §9).
- `junk_random=1` looks like memory smear and is more obviously artificial than
  zeros. Neither is structurally plausible; the decoy corpus replaces both.
- If the read-path hooks cannot be armed, the module falls back to block mode
  and warns. It never silently does less.

## 6. Verify it is working

### The test fixture

The fixture is a controlled collector, separate from the sensor, so a detection
can be checked against an independent expectation.

```sh
# Read the canary address from dmesg BEFORE clearing it
CANARY=$(sudo dmesg | grep -o 'canary planted at [0-9a-f]*' | tail -1 | awk '{print $4}')

# Positive: copy 4 KiB of host memory from the canary page and export it
sudo insmod tools/tw_fixture.ko mode=0 ptr="0x$CANARY" len=4096 delay_s=0
sudo dmesg | tail -3
sudo rmmod tw_fixture
```

Expected: one `kernel_write` record with `confirmed=1`, `kind=success`,
`content=present`.

```sh
# Negative: export a buffer of unrelated bytes
sudo insmod tools/tw_fixture.ko mode=1 len=65536 delay_s=0
sudo dmesg | tail -3
sudo rmmod tw_fixture
```

Expected: `kind=attempt`, `content=absent`, never `confirmed=1`.

### The case matrix

```sh
sudo bash tests/host/run.sh
```

Eleven cases (C1–C8, C6b, C9, C10), each stating its expectation before it looks and asserting against
the sensor's record. It exits non-zero if any case fails, and refuses to exit
clean if no case ran.

## 7. Reading a record

Records go to `dmesg` and look like:

```
tripwire: kernel_write [attempt] confirmed=0 kind=attempt sig=0x02
content=absent boundary=1 ctx=0(0x0) owner=vmlinux task=user:4242(insmod) ns:0
auid=unset ses=4294967295 ns=...
```

| Field | Meaning |
|---|---|
| `where` | the hook that produced the record |
| `confirmed` | `1` only when the content signal fired; never a suspicion |
| `kind` | `attempt`, `success` (content confirmed) or `inferred` (shape only) |
| `sig` | bitmask: `0x01` content, `0x02` boundary, `0x04` context, `0x08` stride |
| `content` | `absent`, `present`, `unreadable`. `unreadable` is **not** `absent` |
| `boundary` | an export primitive was entered |
| `poisoned` | bytes rewritten in this export; `0` means passed through |
| `ctx` | context hits and namespace bits; context never confirms |
| `owner` | `vmlinux`, `module:<name>`, `self` or `unknown` |
| `task` | `user`, `kthread`, `io_worker` or `user_worker`, with tgid and comm |
| `auid`, `ses` | audit identity; `unset` is recorded as unset, never as `0` |
| `ns` | pid/mnt/net/ipc namespace inode numbers |

Records are rate-limited to 10 per 5 seconds. When the limiter suppresses
records, the kernel prints a `N callbacks suppressed` line — event loss is
visible, not silent.

## 8. Modes

| Mode | How | Behaviour |
|---|---|---|
| Poison (default) | `poison=1` | the open succeeds, reads past `keep_bytes` are junk |
| Block | `poison=0` | memory-channel opens fail with `-EACCES` |
| Prevention | `poison=0 block_traces=1` | channel opens, `ptrace` and `process_vm_readv` all fail; no dump is produced |
| Deception off | `deceive=0` | record exports and trace reads, never rewrite or poison them. Path poisoning (`poison=`) is unaffected |

Block mode is **overt**: the collector sees the failure and knows something is
there. It is a fallback, not the intended posture.

## 9. Known limitations (this version)

The evidence for this list, including code references and the 2026-11-18
external review, is in
[GAP-REVIEW-2026-11-18.md](GAP-REVIEW-2026-11-18.md). This section is the
operator-facing summary; where the two differ, the review has the detail.

- Read poisoning covers `read`, `pread64`, `readv`, `preadv` and `preadv2`.
  `mmap`, `splice`, `sendfile` and `copy_file_range` on a bound fd are
  **refused**, not poisoned. `io_uring` reads of a bound or learned channel are also refused.
- The binding follows the `struct file` and its inode, so `fork()`, `dup()` and
  an fd passed over a unix socket are covered. A **reopen** through
  `/proc/self/fd/N`, `/proc/<pid>/fd/N`, a bind mount or a symlinked path is
  also recognised for canonical channels, because the read/mmap guard matches
  the learned inode identity even though the new file object was not bound at
  open. Path classification is still string-based; a first open of another
  process's `/proc/<pid>/mem` through an alias, with no prior normal open, is
  the residual.
- The open-to-binding handoff is per-tgid: one pending bit in a 64-entry table.
  Two concurrent opens in the same thread group can race — a decoy open that
  returns first consumes the mark, and the channel fd is never bound. This is a
  containment bypass, not just a missed record.
- The binding table holds raw file pointers without a reference and has no
  close hook. A sibling thread that closes the fd can free the file between the
  fd lookup and the inode test (a use-after-free window); stale entries are
  never cleared. No oops has been observed, and the window is not
  stress-tested.
- Export deception normally begins at the **first confirmation**. For a module
  that loads while the sensor is resident, an out-of-tree or unsigned module
  load pre-arms the response before its init runs, so every exported page is
  covered. For a module already resident, only content confirmation applies
  and the pages before the first marker page are real.
- A collector exporting from a **workqueue** is detected but not contained: the
  worker is not the actor, and marking it would corrupt unrelated writes.
- `ptrace` PEEK and `process_vm_readv` are poisoned under `deceive=1`: the
  returned word/buffer is junk, so an acquisition that reads another process's
  memory without opening `/proc/<pid>/mem` is contained. This also means a
  debugger or profiler that reads memory through these syscalls sees junk;
  `deceive=0` restores detect-only and `block_traces=1` refuses them outright.
- The module-load pre-arm is a heuristic, not a confirmation: a legitimate
  out-of-tree module writing through `kernel_write` during init would have that
  write replaced. `deceive=0` disables the pre-arm with the rest of the
  response.
- Path reads of `/proc/kcore` pass the first `keep_bytes` (64 KiB) through
  untouched; raw devices (`/dev/mem`, `/dev/crash`, `/dev/fmem`) and
  `/proc/<pid>/mem` are junked from byte 0. The TCP export path uses its own
  64 KiB window. On the `kernel_write` disk export there is no fixed 64 KiB
  window: the leak is the pages before the first marker page.
- The only export writes passed through after confirmation are a complete
  **32-byte LiME range header** (`EMiL`, version 1), LiME's ASCII-hex
  **digest sidecar** (recognised by its digest suffix and hex content), and a
  marked actor's **deflate framing** while the page-copy hook is armed. Every
  other write is rewritten, including 16-byte chunks; the canary is also
  detected across chunks.
- `io_uring` can **open** a channel without the open hook. The read guard now
  also recognises learned channel inode identities, so a canonical channel
  opened and read through io_uring is refused. A process-memory inode first
  opened through io_uring, with no prior normal open, is still a residual.
- With `digest=<alg>`, LiME hashes the uncompressed page before
  `kernel_write`. The page-copy rewrite happens before that hash, so the
  sidecar covers the substituted page and matches the decompressed image
  (verified on `7.0.0-1014-gcp`). If the copy hook cannot arm, the export
  rewrite happens after the hash and the mismatch is a tamper tell; do not
  claim a matching digest in that build.
- `compress=1`: the canary is not searchable in deflate output, so
  confirmation happens at the page copy, before deflate. Loaded after the
  sensor, the zlib stream stays valid and the digest is self-consistent. A
  dump that finished before the sensor loaded is not containable.
- No eBPF, kdump/vmcore, swap, DMA or hypervisor coverage.
- No concealment: `lsmod`, `/sys/module`, `dmesg` and the kprobe list all show
  it; the canary address is printed at load for the test fixture; and the
  parameters are root-writable by design, so root can disable the response or
  `rmmod` the module.
- Evidence lives only in `dmesg`; there is no ring buffer yet. Ordinary attempt
  records are rate-limited to 10 per 5 seconds. Confirmations and refusals are
  forced; the kernel prints the suppressed count.

These are stated here because a manual that hides them teaches the operator to
over-trust the tool.

## 10. Unload

```sh
sudo rmmod tripwire_lkm
```

If it reports "Module is in use", a task still holds an open file on a poisoned
channel; close it, or reboot. Unload **before** removing the kernel headers or
rebuilding.

## 11. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `Unknown symbol ...` | a symbol the module links is not exported on this kernel | check the symbol audit; use a kernel in the named matrix |
| `Operation not permitted` | Secure Boot, lockdown confidentiality, or `block_modules=1` was explicitly set | check `mokutil --sb-state`, `/sys/kernel/security/lockdown`, unload the module |
| `insmod`: `Invalid module format` | vermagic mismatch | rebuild on the target (`make`) |
| No canary line in dmesg | the load failed earlier | read the full dmesg; `tail -1` hides the first error |
| Fixture `insmod` returns `-EPERM` | sensor loaded with `block_modules=1` | reload without it (default is poisoning) |
| No record for a case that should fire | printk rate limit | wait 6 seconds between cases, as `run.sh` does |
| `content=unreadable` | the scan could not read the buffer | do not read it as "no canary"; it is a visibility gap |
| `confirmed=0` on a real LiME dump | a route that is not covered, or the page-copy rewrite did not arm | see the limitations |

## 12. Safety and authorisation

This module interferes with forensic collection. Use it only on systems you own
or are authorised to modify, and never against an investigation you are not
party to. It is dual-use: the same behaviour that protects a host from
unauthorised collection also obstructs a legitimate examiner.

The sensor makes no attempt to judge intent. A record is evidence of behaviour,
not of wrongdoing.
