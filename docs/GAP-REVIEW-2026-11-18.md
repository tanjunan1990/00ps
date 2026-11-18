# External gap review — verification and disposition

**Date:** 2026-11-18
**Tree:** `335ef4c` (`main`, clean working tree when this review started)
**Input:** the 12-row review table supplied by the operator on 2026-11-18.
**Status of this document:** an audit record. It does **not** replace
[`REQUIREMENTS-MATRIX.md`](REQUIREMENTS-MATRIX.md) as the status of record, and
it does not create new requirements. It records what is real in the review,
what was already known, and what remains open at this commit.

## How this was verified

- Source read in full: `tw_main.c`, `tw_policy.h`, `tw_canary.c`,
  `tw_attrib.c`, `tests/host/uring_probe.c`, `tests/host/bypass_probe.c`, and
  the C6 chunked-export case in `tests/host/run.sh`.
- Cross-checked against every result directory named below and against
  `REQUIREMENTS-MATRIX.md`, `USER-MANUAL.md`, `DESIGN-NOTES.md`,
  `REPORT-DRAFT.md`, and the final design.
- LiME's digest ordering was checked against upstream source, not assumed:
  [`src/main.c`](https://github.com/504ensicsLabs/LiME/blob/master/src/main.c),
  [`src/disk.c`](https://github.com/504ensicsLabs/LiME/blob/master/src/disk.c),
  [`src/hash.c`](https://github.com/504ensicsLabs/LiME/blob/master/src/hash.c),
  and [`src/lime.h`](https://github.com/504ensicsLabs/LiME/blob/master/src/lime.h)
  (upstream `master`, fetched 2026-11-18).
- **No new host run was made for this review.** This workspace is macOS; the
  module builds only on x86-64 Linux. Claims marked "confirmed" are confirmed
  by the code path or by an existing run in `results/`, not by a new
  experiment. Race claims are code-inspection results and still need the host
  tests named at the end.

## Bottom line

All twelve rows identify a real behaviour or a real scope boundary. One row
(R1) describes the mechanism incorrectly even though the underlying bug is
real. The rest are accurate as written.

Verdicts: **open** means present at this commit; **documented** means already
in `results/` or the docs; **scope** means a deliberate boundary; **restate**
means the problem is real but the stated mechanism is not.

| # | Claim, shortened | Verdict | Already recorded? | Remaining work |
|---|---|---|---|---|
| R1 | A closed file is remembered; a close races the read hook; oops | **Fixed — restate** | Yes: `2026-11-18-r1-fix-*` | KASAN proof still outstanding |
| R2 | Protection is per process, not per open; a decoy open steals it | **Fixed** | Yes: `2026-11-18-r2-open-race` | — |
| R3 | Export writes below 256 B are never rewritten | **Fixed** | Yes: `2026-11-18-r3-small-writes` | Forged-header residual |
| R4 | io_uring can open a channel without the open hook | **Fixed — canonical channels** | Yes: `2026-11-18-r4-io-uring-open` | Process-mem first-open residual |
| R5 | Reopen via `/proc/self/fd/N` or a bind mount is unprotected | **Fixed — canonical channels** | Yes: `2026-11-18-r5-reopen-alias` | Process-mem first-alias residual |
| R6 | eBPF, kdump/vmcore, DMA/hypervisor, hibernation/swap unhooked | **Confirmed — scope** | Yes: matrix R-COV-9/11; `ACQUISITION-METHODS.md` | Label only |
| R7 | `/proc/<pid>` sweeps and `ss`-over-netlink are context, not acquisition | **Confirmed — scope** | Yes: matrix R-SCOPE-3 | Label only |
| R8 | Export from a worker; LiME before sensor; first 64 KiB are leaks | **Confirmed — documented** | Yes: report §7; `2026-11-15-lime`; `2026-11-17-lime-tcp`; `2026-11-17-fmem` | State the prefix/window; optional output mark |
| R9 | The fake dump is statistically obvious | **Confirmed — measured** | Yes: `2026-11-18-row1-repeats`; matrix R-DEC-5/10 | Decoy corpus, or keep the stated limitation |
| R10 | Root can disable it; canary address is printed | **Confirmed — documented** | Yes: matrix R-PER-1, R-STL-3 | Cheap hardening, or label |
| R11 | LiME `digest=` sidecar proves tampering | **Fixed — page-copy rewrite** | Yes: `2026-11-18-lime-compress` (8.59 GB decompressed, SHA-256 matches sidecar) | Residual: only collectors using `copy_mc_to_kernel()`; preloaded LiME |
| R12 | +9.5% open overhead; rate limiter drops records | **Confirmed — measured** | Yes: `2026-11-16-overhead`; matrix R-NF-1 | Move attribution after classification; ring buffer later |

Count: eleven rows identify a real gap as described; R1 is accurate in
substance but wrong about the mechanism. The six fix-now containment/safety
rows (R1–R5 and R11) now have fixes and independent verification, with residuals
stated in their sections. R6–R10 and R12 are already recorded or are deliberate
scope boundaries.

On the original "When" column: R1–R5 were fix-now; all are now implemented and
verified. R11 is now implemented and measured as well; the report must cite the
new `digest=` run instead of the old "matching digest" claim. R10 is cheap
hardening; R12 is later; R6–R9 are label/limitation work. R9 is a "decide" row: either build the decoy corpus
or keep the stated limitation — do not claim indistinguishability in the
meantime.

---

## R1 — Crash risk: real UAF, but not the stated mechanism

**Claim.** The module can remember a file after it is closed. Close it from
another thread while the read hook still holds it; the host can oops. Keep a
safe reference to the file/inode.

**What the code does.** `struct poison_entry` stores a raw `struct file *` and
`struct inode *` (`tw_main.c:197-205`). No reference is taken, and there is no
close hook at all, so entries are never removed on close. That part of the
review is right.

**Where the wording is wrong.** The remembered pointer is **never
dereferenced**. `poison_is_channel()` and `poison_bump()` compare the stored
pointer against the *current* `file` argument, then dereference the current
file to read its `f_inode` (`tw_main.c:255-268`, `274-290`). A freed-and-reused
file address therefore cannot oops by itself; it either fails the address
comparison or fails the inode comparison. The claim that the hook "still holds
it" is the opposite of the truth: the design deliberately takes no reference.

**The real bug is the same missing reference, one layer earlier.**
`tw_fd_file()` looks up `current->files->fd[fd]` under `rcu_read_lock()`,
unlocks, and returns the raw pointer (`tw_main.c:177-195`). Callers then
dereference `file->f_inode` (`tw_main.c:255-268`, `680-693`). A sibling thread
that closes the same fd in that window can drop the last reference and free the
file; the dereference is then a use-after-free. `struct read_ctx` also stores
the raw `file` across the syscall (`tw_main.c:673-692`) and uses it at return in
`poison_bump()` after the kernel's own `fdget` reference is gone. These are
KASAN-class kernel memory-safety bugs. An oops is possible; it has not been
observed. The file-binding result says stale entries are not stress-tested
(`results/2026-11-17-file-binding/result.md`, "Limits"), and no close-race test
exists at all.

There is a second, lower-probability consequence: a stale entry can match a
new file if **both** the `struct file` address and the `struct inode` address
are recycled (the comparison is against the inode pointer, not `i_ino`). That
would poison an ordinary file. It is a correctness risk, not a crash, and is
also untested under slab reuse. A separate, unrelated crash path in the export
rewrite is recorded in "Adjacent finding" below.

**Disposition.** Confirmed as a real bug; restate the claim. Take a reference
for the duration of the hook (`get_file_rcu()`/`get_file()` plus `fput()` on
the bound path), or do the inode comparison entirely inside the RCU read-side
section and never use the raw pointer afterwards. Store a stable identity
(`i_ino` + `i_sb->s_dev` + `i_generation`) rather than an inode pointer if
entries are meant to outlive the open. Add a close hook to clear the entry. Test with a
sibling thread closing the fd while another thread reads it, ideally under
KASAN, and with slab-reuse pressure.

**Status 2026-11-18:** the teammate's `a0d3596` did not build on
`7.0.0-1014-gcp` (`f_count` no longer exists in `struct file`, and `fput` was
not declared by the included headers). Fix-forward `c92da40` uses
`get_file_rcu()` and includes `<linux/file.h>`; it builds, passes 46/46 policy
tests, and survives a 60 s close/read race plus a 256-thread read stress with
no crash and no `filp` slab growth. **KASAN is not enabled on this host, so the
runtime absence of the original UAF is still not proved.** See
[`../results/2026-11-18-r1-fix-check/result.md`](../results/2026-11-18-r1-fix-check/result.md)
for the broken build and
[`../results/2026-11-18-r1-fix-forward/result.md`](../results/2026-11-18-r1-fix-forward/result.md)
for the fixed build and stress run.

## R2 — Race: the pending mark is per tgid, not per open

**Claim.** Protection is attached to the process, not to the specific open. Open
`/proc/kcore` in one thread and a decoy file in another; the decoy steals the
protection and kcore stays real.

**Confirmed.** The two-stage design is still keyed by task, not by open:

- `pends` has 64 entries, each a single `{tgid, set}` pair, indexed
  `tgid % PEND_SLOTS` (`tw_main.c:197-236`).
- `tw_observe_open()` calls `poison_mark_pending(me)` for any classified memory
  channel (`tw_main.c:405-451`).
- `tw_ret_open()` is registered on **every** open return and calls
  `poison_take_pending(tgid)` unconditionally (`tw_main.c:628-648`).

So the sequence is: thread A enters `open("/proc/kcore")` and sets the one
pending bit; thread B opens any file (not necessarily a channel) and returns
first; B's return consumes the bit and binds B's fd; A's return finds no pending
bit, so A's kcore fd is never bound. The channel that the attacker actually
reads is then unprotected, and B's ordinary file is now bound, so its reads are
poisoned — a false positive on unrelated data as well as a bypass. The
file-keyed binding fixed fork/dup/inherited-fd
(`2026-11-17-file-binding`), but it does not fix this entry-to-return handoff.
The 64-slot `tgid % PEND_SLOTS` table also lets unrelated processes evict one
another's pending marks.

**Disposition.** Confirmed; open. Carry the decision in the kretprobe
instance rather than in a per-tgid table: give `tw_krp_open` an
`entry_handler` that classifies this invocation and writes a flag into
`ri->data`, then bind only when that instance's flag is set. That is per-open by
construction and removes the cross-process collision as well. Test with two
threads, a decoy open forced to return first, and a control where the channel
open is not raced.

**Status 2026-11-18:** fixed in `1820f68`. `tw_krp_open` now has an
`entry_handler` and per-instance `struct open_ctx`; the per-tgid `pends`
table is gone. The decoy-open race hit **19,999 / 20,000** iterations before
the change and **0 / 20,000**, then **0 / 100,000**, after it. Full host
matrix 33/33 and R1's 30 s UAF probe pass. See
[`../results/2026-11-18-r2-open-race/result.md`](../results/2026-11-18-r2-open-race/result.md).

## R3 — Small writes: 256-byte rewrite gate

**Claim.** For kernel exports, only writes of 256 bytes or more are rewritten.
Write the dump 16 bytes at a time; every chunk is real memory.

**Confirmed.** Detection and response use different filters:

- `tw_policy_scan_write()` accepts **every** non-zero write, including a
  16-byte one, so the streaming canary matcher can still detect the marker
  across chunks (`tw_policy.h:380-398`; C6/C6b in `tests/host/run.sh`).
- The response gate is `count >= TW_MIN_REWRITE`, with
  `TW_MIN_REWRITE 256` (`tw_main.c:1219-1224`, `1334-1340`). A marked actor's
  16-byte writes are therefore scanned and — whether confirmed or merely
  marked — **not rewritten**.

The C6 case proves detection ("a canary split across 16-byte writes is still
found"); it does not prove containment. A collector that writes LiME's payload
in sub-256-byte pieces receives real memory after the canary is found. LiME's
own header is 32 bytes and its payload pages are 4 KiB, which is why the
threshold was chosen, but the threshold is a property of the current
collectors, not of the route.

**Disposition.** Confirmed; open. Replace the size threshold with a
format-aware exception: pass through a write that is recognisably LiME's
32-byte `EMiL` range header (`LIME_MAGIC 0x4C694D45`) and rewrite every other
write once the actor is marked. Test a 16-byte-chunk export of a page
containing a planted secret and assert zero copies with the header still valid.

**Status 2026-11-18:** fixed in `ee8b21a`. The 256-byte gate is gone; only a
complete 32-byte LiME range header is passed, and every other write is
rewritten. With a real header followed by 16-byte payload writes, the canary
was present before the fix and absent after it; the header stayed `EMiL` and
the size stayed 4128. A no-header 16-byte payload and a single 4 KiB write were
also contained. Host matrix 33/33; R1/R2 regressions pass.

A follow-up (`d9d3a1c`) preserves LiME's ASCII-hex digest sidecar as well; the
sidecar is valid 64-byte hex again. Residual: forged header or forged digest
metadata is still a content/name exception; the page-copy rewrite (R11) now
provides the durable fix for collectors that use the copy primitive. See
[`../results/2026-11-18-r3-small-writes/result.md`](../results/2026-11-18-r3-small-writes/result.md).

## R4 — io_uring open: only reads of already-bound files are refused

**Claim.** io_uring can open `/proc/kcore` without the normal open hook. Open
and read kcore entirely through io_uring; the read hook sees an unprotected
file.

**Confirmed.** `tw_pre_io_read()` checks `poison_is_channel(req->file)`
(`tw_main.c:927-944`), and a file becomes a channel only through
`poison_add()` at the syscall open return (`tw_main.c:628-648`). An
`IORING_OP_OPENAT`/`OPENAT2` does not return through `tw_ret_open()`, and there
is no `io_openat` hook. A file opened and read entirely through io_uring is
therefore never bound, so `poison_is_channel()` is false and `io_read()` is
allowed. The existing io_uring result shows this boundary clearly: its probe
opens the fd with ordinary `open()` before issuing the io_uring read
(`tests/host/uring_probe.c:52-57`), so it exercises the read-path fix, not the
io_uring open path. The manifest wording is accurate but narrow: "refused on a
bound file".

**Disposition.** Confirmed; open. Hook the io_uring open issue function
(`io_openat`/`io_openat2`) and bind the returned file, or maintain a
known-channel inode identity that `io_read` checks (the same identity work as
R5). Test `IORING_OP_OPENAT` of `/proc/kcore` followed by `IORING_OP_READ`, with
a planted secret and an ordinary-file control. The existing result also notes
that `READ_FIXED` and `READ_MULTISHOT` were not exercised individually.

**Status 2026-11-18:** fixed in `6a9e0bc` for the canonical channels. The module
learns `/proc/kcore`, `/dev/mem`, `/dev/crash` and `/dev/fmem` inode identities
before arming hooks, and records every normal channel open; the read and guard
paths use `tw_file_is_channel()` (bound or learned). io_uring open+read now
returns `-EACCES`; a normal read of an io_uring-opened kcore is poisoned;
ordinary io_uring files still work. Host matrix 33/33; R1/R2/R3 regressions
pass. Residual: a first io_uring open of another process's `/proc/<pid>/mem`
is not pre-learned. See
[`../results/2026-11-18-r4-io-uring-open/result.md`](../results/2026-11-18-r4-io-uring-open/result.md).

## R5 — Reopen/alias: binding is per `struct file`, classification is per path string

**Claim.** Protection remembers the open file, not the underlying device.
Reopen kcore via `/proc/self/fd/N` or a bind mount; the new file object is
unprotected.

**Confirmed, with one clarification.** `poison_is_channel()` requires
`e->file == file`, i.e. the *same* `struct file`, plus the inode match
(`tw_main.c:255-268`). A reopen creates a new `struct file`, so it misses even
though the underlying inode is the same. The path classifier is purely
string-based (`tw_policy.h:167-229`):

- `/proc/self/...` and `/proc/thread-self/...` are `TW_OPEN_OTHER`
  (`tw_policy.h:186-187`), so `/proc/self/fd/N` is not classified.
- `/proc/<pid>/fd/N` falls into the `fd/` meta branch and is `TW_OPEN_PROC_META`,
  never `TW_OPEN_MEM_DEV` (`tw_policy.h:139-146`, `226-227`).
- A bind mount has an arbitrary path such as `/mnt/kcore`; it is
  `TW_OPEN_OTHER`.

A fresh `open("/proc/kcore")` by the same path **is** caught; the gap is the
alias/reopen, not the canonical path. The manual now records the reopen/alias
case in §9; that is a statement of the gap, not a file-identity fix.

**Disposition.** Confirmed; open. Store a stable identity for a known channel
when it is first classified — `i_ino` + `i_sb->s_dev` + `i_generation`, not a
bare inode pointer — and match every open/read against that set. Resolving the
final path at open return would fix the `/proc/self/fd` case but not a bind
mount; inode identity covers both, provided the channel was seen once. A
stronger fix identifies the channel inode intrinsically (proc superblock +
dentry name + inode) so a first open through an alias is caught too. Test a
reopen through `/proc/self/fd/N` and a bind mount, each followed by a read of a
planted secret.

**Status 2026-11-18:** fixed in effect by the R4 identity table (`6a9e0bc`);
no additional production code was needed. A reopen through `/proc/self/fd/N`,
`/proc/<pid>/fd/N` or a bind mount now matches the learned kcore inode: the
alias read is poisoned and `mmap` returns `EACCES`; the ordinary-file control
stays readable. See
[`../results/2026-11-18-r5-reopen-alias/result.md`](../results/2026-11-18-r5-reopen-alias/result.md).
Residual: a first open of another process's `/proc/<pid>/mem` through an alias,
with no prior normal open.

## R6 — Unhooked routes: confirmed as scope

**Claim.** Some acquisition routes have no hook at all: eBPF (LEMON),
kdump/vmcore, DMA/hypervisor, hibernation/swap.

**Confirmed.** There is no BPF hook, no `/proc/vmcore`/`/dev/vmcore`
classification, no block-I/O/swap hook, and no observation point below the
kernel for DMA or a hypervisor. The project already labels these:

- `REQUIREMENTS-MATRIX.md` R-COV-9 (eBPF, OUT), R-COV-11 (DMA/hypervisor/
  firmware/cold boot, OUT).
- `ACQUISITION-METHODS.md` lists LEMON, `/proc/vmcore`, hibernation and the
  hypervisor tier, and calls `/proc/vmcore` a cheap classifier addition rather
  than a new hook.
- `USER-MANUAL.md` §9 says there is no eBPF, swap, DMA or hypervisor coverage.

**Disposition.** Confirmed; this is a scope boundary, not a defect. Keep the
label. If there is time, `/proc/vmcore` and `/dev/vmcore` are path-classifier
additions; eBPF needs the P3/stretch work, and DMA/hypervisor/swap are below the
observation point.

## R7 — Process and network state: context only, netlink unseen

**Claim.** Process information and network state are context-only. `/proc/<pid>`
sweeps and `ss` over netlink are not treated as acquisition; netlink is not seen
at all.

**Confirmed.** `tw_path_class()` classifies `/proc/<pid>/{maps,smaps,environ,
cmdline,status,stat,statm,fd,fd/*}` as `TW_OPEN_PROC_META` and
`/proc/net/<table>` as `TW_OPEN_PROC_NET` (`tw_policy.h:139-158`, `226-227`).
`tw_observe_open()` only increments context counters and sets namespace bits;
it never denies or poisons those classes (`tw_main.c:405-451`). Context cannot
confirm (`tw_policy.h:422-455`). `ss`'s default socket enumeration is
`NETLINK_SOCK_DIAG`; no netlink socket creation or userspace `sendmsg` is
hooked, so that route produces no record. If a tool falls back to `/proc/net`,
that is context-only, not acquisition.

**Disposition.** Confirmed as design; label it detect-only/context. No
containment is intended. `REQUIREMENTS-MATRIX.md` R-SCOPE-3 already says the
claim does not exceed the built routes.

## R8 — Partial leak on a covered route: confirmed and already stated

**Claim.** Even on watched routes the protection is partial: export from a
kernel worker; LiME loaded before the sensor; read the first 64 KiB. Mark the
output file; state the prefix and window limits.

**Confirmed, with three distinct mechanisms that should not be conflated:**

1. **Kernel-worker export.** `tw_pre_kernel_write()` scans and records for any
   task, but rewrites only when `a.task_kind == TW_TASK_USER` and the tgid is
   known (`tw_main.c:1334-1340`). A kworker export is detected, not contained.
   This is stated in the code comment (`tw_main.c:1204-1210`) and in
   `USER-MANUAL.md:237-238`.
2. **Module loaded before the sensor.** There is no pre-arm for a module that
   was already resident when the sensor loaded. If the dump completes before
   the sensor loads, nothing can catch it; if it is still running, content
   confirmation catches the pages at and after the marker, and the pages before
   it are real. Run C in `results/2026-11-15-lime/result.md` measures the
   prefix half (a secret placed before the sensor survived once); it does not
   measure the module-ordering half. `REPORT-DRAFT.md` §7 states the prefix
   bound.
3. **First 64 KiB.** Path reads pass `keep_bytes = 65536` through unmodified
   (`tw_main.c:159-162`); the TCP export path uses the same `keep_bytes` window
   (`tw_main.c:1415-1434`). `results/2026-11-17-fmem/result.md` confirms the
   first 64 KiB is byte-identical across control and deployed runs;
   `results/2026-11-17-lime-tcp/result.md` says the first 64 KiB is real by
   design. On the **kernel_write disk export** there is no fixed 64 KiB window:
   the leak is the pages before the first marker page, which is a different
   bound.

**Disposition.** Confirmed; already documented. The report should keep saying
"pages before the marker page" for the export route and "first `keep_bytes`"
for the path/TCP routes. Marking the output file (for example an extended
attribute or a sidecar) is not implemented and is not required to make the
coverage claim honest.

## R9 — Plausibility: confirmed and measured

**Claim.** The fake dump does not look like real memory: entropy 8.0 vs 3.0,
0.4% vs 72% zeros, no kernel strings, wrong dump size.

**Confirmed, with the exact numbers already in a run directory.**
`results/2026-11-18-row1-repeats/result.md` records 8.000 vs 3.008 entropy,
0.4% vs 72.4% zero bytes, `Linux version` absent from the deployed dump, and
AVML size +2.2 GB / gcore −29%. `REQUIREMENTS-MATRIX.md` R-DEC-5 and R-DEC-10
are **FAIL**, and R-DEC-2 (size) and R-DEC-6 (variation) also fail. The dumps
are byte-identical in size across runs, which is itself an artefact.

**Disposition.** Confirmed; already measured and stated. Filling with realistic
decoy pages is a research task (design §7.3), not a quick fix; until it is
built, the report cannot claim "without immediately realising". Keep the
limitation explicit.

## R10 — Root can switch it off: confirmed and already stated

**Claim.** Root can see and disable the tool: write `deceive=0`, `rmmod`, read
`dmesg`, and use the printed canary address.

**Confirmed.** All module parameters are created with mode `0644`
(`tw_main.c:149-174`, `1211-1214`, `1578-1586`), so root can write
`/sys/module/tripwire_lkm/parameters/deceive` (disabling export rewrite and
pre-arm), `poison` (switching to block mode), `keep_bytes`, `block_modules`, and
`block_traces`. `rmmod` succeeds: `REQUIREMENTS-MATRIX.md` R-PER-1 is **FAIL**.
The module is visible in `/proc/modules`, `/sys/module` and `dmesg`
(R-STL-1/2/3 **FAIL**); the kprobe list is R-STL-5, expected FAIL and not
tested. `tw_canary_init()` prints the canary address with `%px` for the test
fixture (`tw_canary.c:41-46`). Root does not even need the canary address to
disable the tool; the address is an additional stealth leak.

**Disposition.** Confirmed; already documented as a trust-model boundary. Cheap
hardening: create the parameters read-only (or remove the store path) and gate
the canary print behind a test-only parameter. Do **not** claim that this stops
root: root can still unload, patch memory, or use a route below the sensor.
Surviving `rmmod` by pinning the module refcount is persistence level P1 and is
a separate decision with rootkit-shaped consequences (`REQUIREMENTS-MATRIX.md`
§6 and §8); it is not a bug fix.

## R11 — Digest: confirmed, and the report currently claims the opposite

**Claim.** LiME's hash will not match a rewritten dump. Run LiME with
`digest=`; the sidecar proves tampering. Test it; rewrite before hashing, or say
"digest not supported".

**Confirmed, from LiME source.** LiME's `write_vaddr()` calls
`ldigest_update(v, is)` **before** `try_write(v, is)`; `try_write()` calls
`write_vaddr_disk()`, which calls `kernel_write()`
([`src/main.c`](https://github.com/504ensicsLabs/LiME/blob/master/src/main.c),
[`src/disk.c`](https://github.com/504ensicsLabs/LiME/blob/master/src/disk.c)).
The module rewrites the buffer in the `kernel_write` pre-handler
(`tw_main.c:1280-1352`), i.e. **after** LiME has hashed it. The sidecar therefore
covers the original real bytes, while the file contains the substituted bytes:
the digest will not match, and the mismatch is proof of tampering. LiME's
32-byte header and its hex digest sidecar are preserved by the R3 exceptions,
so the file's structure and sidecar are intact — which makes the mismatch easy
to check.

This is an ordering argument for a synchronous hash, which is what the
evaluated x86 host uses. An asynchronous crypto backend could still be reading
the buffer when the handler rewrites it, so the `digest=sha256` run is still
needed to settle the actual bytes; the point here is that the build cannot
claim a matching digest from the current ordering.

This is not a new discovery in the abstract: `REQUIREMENTS-MATRIX.md` R-DEC-4
says **NOT TESTED** and points at design §7.2, and `USER-MANUAL.md:253-256`
already says the collector hashes before `kernel_write` and the sidecar
disagrees. What is new is the **conflict in the report draft**:
`REPORT-DRAFT.md:89-92` (contribution 3) says the rewrite happens "before the
collector computes its output digest" and the digest matches; §4.4 repeats it.
The final design is explicit that the page-copy primitive is the target and
marks it "planned (P3)"
(`docs/superpowers/specs/2026-11-03-final-design.md:226-254`), and the build
rewrites at `kernel_write` instead. The report must not claim a matching digest
until the page-copy rewrite exists.

**Disposition.** Confirmed; highest priority, because it is a claim-integrity
problem, not only a coverage gap. Two honest options:

1. **Implement the design's target:** rewrite at the page-copy primitive
   (`copy_mc_to_kernel()`/`copy_page()`) after the copy into LiME's bounce
   buffer and before `write_vaddr()` hashes it. Then the collector hashes the
   substituted bytes and the sidecar is self-consistent.
2. **Do not claim it:** state that `digest=` is not supported and that a
   rewritten export is tamper-evident. Still run `digest=sha256` and record the
   mismatch, so the limitation is measured rather than inferred.

**Update 2026-11-18.** Option 1 is implemented and measured. The compressed
image decompressed cleanly to 8,586,055,872 bytes; the SHA-256 of the
decompressed bytes (`709532d4…c9c1ec6`) matched the sidecar exactly; the export
hook rewrote zero compressed bytes. See
`results/2026-11-18-lime-compress/result.md`. The report should cite that run,
not the earlier "matching digest" claim, which was false for the old build.

Until one is done, remove "matching digest" and "the collector's own hash
covers the substituted bytes" from the report. The adjacent `compress=1` case
is already project "Known gap 12" in `REQUIREMENTS.md`: compressed output cannot
be content-confirmed at all, so it is a separate, pre-existing gap and should
not be confused with this row's numbering.

## R12 — Cost and lost records: confirmed and measured

**Claim.** +9.5% on open-heavy work (target 5%); `dmesg` rate limiting drops
records. Move attribution after classification; add a ring buffer/lost counter.

**Confirmed.** `results/2026-11-16-overhead/result.md` records 1,914 ms →
2,096 ms, **+9.5%**, and `REQUIREMENTS-MATRIX.md` R-NF-1 is **FAIL**. The code
calls `tw_attrib_fill()` before `tw_observe_open()` for every open that reaches
the hook (`tw_main.c:560-568`), including ordinary opens that
`tw_observe_open()` immediately classifies as `TW_OPEN_OTHER` and returns from.
Attribution does `sprint_symbol()`, audit lookups and namespace reads
(`tw_attrib.c:196-208`), so moving it after classification is a real
optimisation, although the existing result attributes the cost primarily to the
per-open path copy and classification. It has not been measured separately.

Record loss is also real: `tw_record()` rate-limits ordinary attempts
(`tw_main.c:461-493`) to 10 per 5 seconds; confirmations and refusals are forced
since `fcf4cf9`, so the critical records are protected, but ordinary attempt
volume is dropped. The kernel prints its own "N callbacks suppressed" line
(`USER-MANUAL.md:192-194`), and `loud=1` bypasses the limiter for tests. There
is no ring buffer and no per-record lost counter; P5 is planned.

**Disposition.** Confirmed; performance/evaluation work. Move attribution after
classification and re-measure; add a ring buffer and an explicit lost counter
later. Keep the +9.5% as a failed target until a new measurement replaces it.

---

## Adjacent finding, not in the review

**The export rewrite assumes the caller's buffer is writable.** `tw_rewrite()`
writes with `memcpy()` into the caller's export buffer (`tw_main.c:1263-1276`).
The `kernel_write` path calls it for a marked or confirmed user task with a
write of at least 256 bytes (`tw_main.c:1334-1340`); the `kernel_sendmsg` path
calls it without the size gate (`tw_main.c:1484-1497`).
The code comment already concedes the risk: "a caller that passed a read-only
mapping would fault, and no such caller is in the evaluation set"
(`tw_main.c:1257-1262`). That assumption is not safe under the module-load
pre-arm: a legitimate out-of-tree module that writes a static (rodata) string
of 256 bytes or more through `kernel_write` during init would be pre-armed and
then fault in the kernel. It is a false-positive crash path, the same class as
R1 but a different mechanism.

**Disposition.** Confirmed by code inspection; not in the review. Rewrite with
a fault-safe primitive (`probe_kernel_write()` or
`copy_to_kernel_nofault()` where available) or only rewrite buffers that are
known to be writable bounce buffers; a failed probe should pass through and
record, per design rule 6. Add a negative test: an out-of-tree module writing a
>=256-byte rodata buffer through `kernel_write` while pre-armed must not oops.

---

## What is new, and what was already known

**New or not previously tracked as an open item:**

- R1: the raw-pointer/UAF window in `tw_fd_file()` and `read_ctx` (the
  file-binding result notes stale entries are untested, but not the UAF).
- R2: the per-tgid pending race against a decoy open.
- R3: the 256-byte response gate as a containment bypass (the design records
  the trade-off, but no requirement row treats it as a bypass). Fixed in
  `ee8b21a`; the residual is a forged 32-byte header.
- R4: the io_uring **open** path. Fixed in `6a9e0bc` for canonical channels;
  the residual is a first io_uring open of another process's mem.
- R5: reopen/alias identity. Covered for canonical channels by the R4 identity
  table; the residual is a first process-memory alias open.
- R11: the report's old digest claim contradicted the implementation. The
  page-copy rewrite is now implemented and measured; the report must cite
  `results/2026-11-18-lime-compress/`, not the old matching claim.
- Adjacent, not in the review: `tw_rewrite()` `memcpy`s into a caller buffer
  that may be read-only; the pre-arm can turn a legitimate out-of-tree module's
  rodata export into a kernel fault.

**Already recorded, no new gap:**

- R6 (matrix R-COV-9/11; acquisition-methods), R7 (R-SCOPE-3), R8 (report §7;
  lime/tcp/fmem results; manual), R9 (row1-repeats; R-DEC-5/10), R10
  (R-PER-1, R-STL-3; manual), R12 (overhead result; R-NF-1).

## Suggested host tests, in order

| Test | Rows | Minimum check |
|---|---|---|
| Close-race probe under KASAN | R1 | Sibling closes the fd while reads run; no UAF/oops; then slab-reuse check |
| Two-thread open race | R2 | Decoy returns first; channel fd must still be bound/poisoned |
| 16-byte chunked export | R3 | Planted secret absent; LiME header still valid |
| io_uring openat + read | R4 | Secret absent or `-EACCES`; ordinary-file control works |
| Reopen `/proc/self/fd/N` and bind mount | R5 | Secret absent; no false positive on ordinary files |
| LiME `digest=sha256` | R11 | Sidecar compared with `sha256sum`; result recorded either way |
| Attribution-after-classification build | R12 | Re-run the open/read benchmark; report the new delta |

## Documentation drift found while verifying

- `USER-MANUAL.md` §9 used to say `mmap`, `splice`, `sendfile`, `dup` and
  inherited descriptors were not covered and that the binding was keyed on
  `(tgid, fd)`, and that `kernel_sendmsg` was not hooked. All three statements
  are stale at `335ef4c`: the redirect guard refuses `mmap`, `splice`,
  `sendfile` and `copy_file_range` on a bound fd; the binding follows the
  `struct file` for fork/dup/inherited fd; and `kernel_sendmsg` is hooked
  (commit `3abcb5a`). That section has been updated with this review's findings.
- `REQUIREMENTS.md` lines 90-101 still contain the same stale
  `kernel_sendmsg`/`dup` statements; the newer `REQUIREMENTS-MATRIX.md` is the
  status of record. This review flags the drift rather than rewriting the
  governing requirements document.
- `REPORT-DRAFT.md` contribution 3 / §4.4 is the R11 conflict above;
  claim-check notes were added in place on 2026-11-18. The old "matching digest"
  sentence is still wrong for the old build; cite the new run instead.
- "Known gap 12" in `REQUIREMENTS.md` was **compressed LiME**, not row 12 of
  this review (operations). It is now addressed by the copy-time rewrite in
  `results/2026-11-18-lime-compress/`. Use `R1`–`R12` when referring to this
  document to avoid the collision.

## Limits of this review

- No host run and no new measurement; macOS cannot build or load the module.
  "Confirmed" means the code path or an existing run supports the claim.
- Line numbers are for `335ef4c` and will drift.
- The race claims (R1, R2) are code-inspection results. They need the host
  tests above before being reported as observed failures.
- LiME ordering was read from upstream `master` on 2026-11-18; pin the commit
  if the report cites it.
- This document does not decide whether to implement the fixes, only whether
  the review's claims are true and where the record already covers them.
