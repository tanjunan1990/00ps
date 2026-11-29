# 02 — Collector coverage and leaks under destroy-only

**Status:** research review (t2), read-only. **Date:** 2026-11-29.
**Author:** adversary. Labels: `[direct]` line-checked/measured; `[reasoned]`
analytic; `[future]` needs a host run.

Posture: destroy-only by default — the nuke (`STOP → SCRUB → KILL` on the
`tripwire-nuke` workqueue) is the only response, path poison is off, and the
collector's act is the trigger. HEAD `8950f6d` still poisons path reads and
triggers **only** on an out-of-tree/unsigned module load `[direct:
tw_main.c:2102-2135]`.

## Bottom line

1. **The module-load trigger is not universal.** AVML, `dd`, `gcore`,
   `process_vm_readv`, `io_uring` and eBPF load no module `[direct]`; only
   synchronous poison/refusal contains them.
2. **Only the module route gives destroy a head start.** Every read-start
   trigger fires while the collector is reading; the deferred nuke races and
   loses copied pages `[direct/reasoned]`.
3. **Universal destroy-only is achievable as triggers, not as containment.**

## Route coverage

| Route | Observable event today | Destroy beats the read? | Leaks if the target dies | Status |
|---|---|---|---|---|
| **LiME (module)** | module notifier on OOT/UNSIGNED; `load_module` block `[direct: tw_main.c:2102-2135]` | **Partly** — trigger precedes init; queue + STOP + scrub races the copy `[direct/reasoned]` | Triggering-dump window; THP/siblings/page-cache/swap | Hookable; best case |
| **AVML `/proc/kcore`** | open `TW_OPEN_MEM_DEV`; read family `[direct: tw_policy.h:173-177; 2026-11-15-avml]` | **No** — async nuke; the first `pread` wins | Triggering dump; file-backed ciphertext | Losing → **gap** |
| **gcore / ptrace PEEK** | `/proc/<pid>/task/<tid>/mem` open; ptrace record-only `[direct: 2026-11-16-gcore]` | **No** — `pread` beats attach-trigger | Core file; pre-kill pages | Losing → **gap** |
| **`process_vm_readv`** | syscall entry/kretprobe, record-only unless `block_traces=1` `[direct: tw_main.c:2286-2349]` | **No** — copy completes inside the syscall | Returned iovecs `[direct: 2026-11-16-pvm]` | Losing → **gap** |
| **`/dev/mem`, `/dev/fmem`** | open classified; junked from byte 0 `[direct: 2026-11-25-devmembytes]` | fmem: **yes via module load**; `/dev/mem`: **no** | `/dev/mem` window; pre-loaded fmem | Split |
| **`io_uring`** | `io_read` hook, poison mode only; learned inode `[direct: 2026-11-17-io-uring]` | **No** — asynchronous | Reads before STOP; OPENAT bypass | **Gap** if poison dropped |
| **`mmap`/`splice`/`sendfile` of kcore** | four syscall hooks refuse a bound fd `[direct: tw_main.c:1749-1852]` | **No** — PTEs/faults; splice in-kernel | Mapped pages; no post-mmap event | Post-mmap **gap** |
| **eBPF LEMON/emd** | **none** — 0 records, identical output `[direct: live-vector-sweep]` | **No** | Whole map dump | **Declared gap** |
| **Linpmem ioctl `/dev/pmem`** | module load only; ioctl unhooked `[direct: live-vector-sweep]` | Load yes if OOT/unsigned; ioctl **no** | ioctl RAM; pre-loaded leaves no trigger | ioctl **gap** |
| **kdump** | `kexec_*` unhooked; separate kernel `[reasoned]`; un-runnable `[direct: live-vector-sweep]` | **No at dump time**; pre-crash heuristic | Whole crashed-kernel image | Dump-time **gap** |
| **Pre-loaded before sensor** | no module event; fds unbound; export hook late `[direct: live-vector-sweep; 2026-11-17-prevention]` | **No** — first bytes left | Prefix (~20–24 MiB real; ~1.68 GB region); whole dump if poison off | **Declared gap** |
| **Second attempt after one-shot nuke** | `tw_nuked` one-shot `[direct: tw_main.c:256, 2128-2131]` | N/A — target dead | THP/siblings/page-cache/swap/earlier dumps; restart never nuked | Design limit |

## Destroy is asynchronous; the read is not

`tw_nuke_run` is a workqueue item `[direct: tw_main.c:546-694]`: STOP, verify
(≤200 ms), then scrub at ~30–100 K pages/s `[reasoned]`. A copied page is won;
a source scrub cannot un-write it. The prior analytic race is ≈1–7 % of the
target's pages `[reasoned: destroy-only-race §4.2]`; the module trigger removes
the 73 % pre-trigger leak but not this window. The commit's "0 of 5 anchors" is
a **second, post-nuke** dump `[direct: docs/FIX-NUKE-ONLY.md §13 V3]`, not the
triggering dump; that leak is unmeasured `[future]`.

## Evidence status

The sweep measured **poison containment**, not destroy `[direct:
results/2026-11-26-live-vector-sweep]`. No `results/` row exists for the
nuke-only build `[direct: results glob]`; the first needed measurements are the
triggering-dump leak and second-dump survivors (THP, fork child, page-cache
keystore) `[future]`.

## Minimum universal trigger set

1. **Module notifier** on OOT/UNSIGNED taint (shipped).
2. **Memory-channel open classifier**, extended to `/dev/kmem`, `/dev/port`,
   `/proc/vmcore`, `/dev/vmcore`, `/proc/<pid>/pagemap` `[direct:
   tw_policy.h:173-177 omits them]`.
3. **Pathless process-memory entry**: `ptrace` PEEK*/POKE*,
   `process_vm_readv`.
4. **Kernel export boundary**: `kernel_write`, `kernel_sendmsg`.
5. **Anti-bypass**: learned channel-inode check on `io_read` / `mmap` /
   `splice` / `sendfile`, for pre-opened, inherited or `IORING_OP_OPENAT` fds.

(1)–(4) are the minimum for *triggering*; (5) guards an open that bypassed the
hook. `bpf()` load and `kexec_file_load` are heuristic additions.
**All can refuse synchronously; only (1) can destroy before the read** —
(2)–(5) are detect-and-race.

## Leaks no destroy-only design can remove

- **The triggering dump.** Any read or copy in flight; destroy cannot un-read.
  For userspace routes this is the acquisition itself `[reasoned]`.
- **File-backed carriers and page cache.** The filter requires `PageAnon` and
  skips `VM_SHARED` `[direct: tw_policy.h:506-517]`; the wallet's page-cache
  ciphertext survives and decrypts with the in-dump password `[reasoned]`.
- **Kernel/client buffers.** Pipe, socket/`sk_buff`, `vmsplice` and the
  collector's buffer are outside the mm walk; freeing does not zero
  `[direct: l1-nuke-destroy §2.3]`.
- **THP, COW siblings, child mms.** `!thp` and `mapcount==1` skip them; a
  child's mm is never walked `[direct: tw_policy.h:506-517]`. One PID is not the
  process tree.
- **Swap/hibernation and earlier dumps.** The GUP probe faults swapped pages in,
  at the OOM/hang cost `[direct: tw_main.c:290-292]`; a PTE walk would skip
  them. Pre-nuke images survive.
- **Out-of-guest routes.** Hypervisor snapshot, DMA, cold boot and the kdump
  capture kernel `[direct: live-vector-sweep]`.
- **The death tell.** The target disappears — visible and accepted `[direct]`.
