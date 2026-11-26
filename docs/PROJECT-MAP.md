# Project map — volatile tripwire

*State as of commit `335ef4c`, 2026-11-18. This maps the code. Where a document
and the code disagree, the code wins; one stale document is called out in
§11 so it does not mislead.*

**What this is.** A loadable Linux kernel module (`tripwire_lkm`) that notices
when someone copies the host's live memory, records who did it, and — on the
routes it covers — lets the acquisition finish with a full-size dump that
contains no real memory. It is not a userspace program: there is no process to
find in `ps`. The older Python/eBPF tool with the same name is history (§11).

**The rule that explains the layout.** `tw_main.c` *observes*: it hooks kernel
functions, copies facts into two structs, applies a response, and logs.
`tw_policy.h` *decides*: every "is this acquisition?" and "may this go ahead?"
lives there as plain C, so it can be tested on a laptop with no kernel. A
decision written anywhere else is the bug that split exists to prevent.

## 1. The 30-second picture

```
                    insmod tripwire_lkm.ko  (or modprobe)
                                 |
                         tw_init() arms probes
                                 |
     +--------------+------------+-------------+---------------+
     |              |            |             |               |
  open path     read path    export path   module load    trace routes
  /dev/mem      read          kernel_write  do_init_module ptrace
  /dev/crash    pread64       kernel_sendmsg load_module   process_vm_readv
  /dev/fmem     readv/preadv       |             |
  /proc/kcore   preadv2            |             |
  /proc/<pid>/mem  iovecs          |             |
     |              |            |             |               |
  mmap/splice/sendfile/copy_file_range -> refuse    (no buffer to poison)
     |              |            |             |               |
     +--------------+------------+-------------+---------------+
                                 |
              tw_attrib_fill()  +  signals (content / boundary / context)
                                 |
                    tw_policy_decide()   <-- the only decider
                                 |
        +------------------------+------------------------+
        |                        |                        |
   junkify()                tw_rewrite()           -EACCES / -EPERM
   path reads               export buffers        no buffer, or a policy
   (past keep_bytes)        (confirmed actor)     decision to refuse
        |                        |                        |
        +------------------------+------------------------+
                                 |
                 tw_record() -> one line in dmesg
```

Two layers, one direction of control: hooks never decide; the policy header
never touches a buffer, a lock, or `printk`.

## 2. One event, step by step

The example is an open of `/proc/kcore`; the read and export routes reuse the
same middle steps.

1. **Hook fires.** The kernel is about to run `do_sys_openat2` (or, on older
   shapes, the `openat`/`open` syscall wrapper). The kprobe `tw_pre_open()`
   runs first.
2. **Read the arguments.** The path is copied out of user memory; the open
   flags are decoded from the `open_how` struct or the syscall registers.
3. **Attribute.** `tw_attrib_fill()` (`tw_attrib.c`) answers the four
   questions: whose code (instruction pointer -> symbol/module), which task
   (tgid, name, start time), which login session (auid/ses), which namespaces
   (pid/mnt/net/ipc inode numbers).
4. **Observe.** `tw_observe_open()` classifies the path with
   `tw_path_class()` (`tw_policy.h`), bumps the per-actor context counters, and
   marks the task as pending so the new fd can be bound after the open.
5. **Decide.** `tw_policy_decide()` turns the filled signals into
   `{confirmed, fired, kind}` — and tells the caller nothing about *how*.
6. **Respond.** Either allow and remember the file (kretprobe `tw_ret_open()`
   calls `poison_add()`), or divert execution to `deny_open_ret()`, which
   returns `-EACCES` as if the kernel had refused.
7. **Record.** `tw_record()` formats one line and prints it with `pr_warn`.
   Confirmations and forced refusals are never rate-limited; ordinary attempts
   are.
8. **Afterwards.** Reads on the bound fd pass through `tw_read_ret()`, which
   keeps the first `keep_bytes` and replaces the rest. An export through
   `kernel_write` is scanned for the canary and, once the actor is confirmed or
   pre-armed, rewritten.

## 3. The decision rule

Every record carries these signals. Only one of them is allowed to confirm.

| Signal | Produced by | Can it confirm? |
|---|---|---|
| **content** — the canary | `tw_canary_scan_stream()` in `tw_policy.h`, marker planted by `tw_canary.c` | **Yes, alone.** It proves host memory left the host. |
| **boundary** — an export primitive was entered | every export hook sets it (`kernel_write`, `kernel_sendmsg`) | No. `boundary` without `content` is an *incomplete* boundary, recorded as an attempt. |
| **context** — `/proc/<pid>` sweep + `/proc/net` tables | `tw_context_bits()` from the per-actor counters | Never. It is recorded, not weighed. |
| **stride** — reserved | nothing yet (P3) | No. Reserved so a later phase does not renumber verdicts. |

Rules that follow from the table, and are all unit-tested:

- `content = present` -> `confirmed = true`, `kind = success`.
- `content = absent` or `unreadable` + `boundary` -> `kind = attempt`.
  `unreadable` is a distinct value, never folded into "absent" — a failed scan
  must not read as a clean host.
- `context` alone -> `attempt`; context never stacks with boundary. Two weak
  signals are not one strong one.
- `owner = self` -> nothing fires; the sensor's own activity is not
  acquisition, and not an attempt either.
- `stride` -> `kind = inferred` (inference, not proof).

## 4. What each file does

### 4.1 The module (built into `tripwire_lkm.ko`)

| File | Form | What it does |
|---|---|---|
| [`tw_main.c`](../tw_main.c) | C, ~1,870 lines | Observation layer. Owns every probe, the per-actor counters, the channel bindings, the responses, and the record sink. No decisions. |
| [`tw_policy.h`](../tw_policy.h) | C header, ~490 lines, no kernel includes | Every decision: path classification, canary matching, the confirm rule, the deny rules. Compiles unchanged in kernel and user space. |
| [`tw_attrib.c`](../tw_attrib.c) / [`tw_attrib.h`](../tw_attrib.h) | C | The four attribution questions, filled from the kernel. Marks what it cannot answer as unknown instead of guessing. |
| [`tw_canary.c`](../tw_canary.c) / [`tw_canary.h`](../tw_canary.h) | C | Plants the content marker: a random 32-byte string copied into 64 kernel pages (256 KiB) held for the module's lifetime. |
| [`Makefile`](../Makefile) | kbuild | Builds the module from `tw_main.o`, `tw_canary.o`, `tw_attrib.o`; target list in §9. |

### 4.2 Tests and ground-truth tools

| File | Form | What it does |
|---|---|---|
| [`tests/test_policy.c`](../tests/test_policy.c) | user-space C | 16 test functions, 46 assertions over the policy header. Runs anywhere with a C compiler; no kernel needed. |
| [`tests/tap.h`](../tests/tap.h) | header | Minimal TAP output (`ok` / `not ok`) with no dependencies. |
| [`tools/tw_fixture.c`](../tools/tw_fixture.c) | separate kernel module | Controlled collector used as ground truth, independent of the sensor. `mode=0` exports bytes from a given kernel address, `mode=1` exports unrelated bytes, `mode=2` does mode 0 from a workqueue; parameters for address, length, chunking, padding, delay and output file. |
| [`tools/Makefile`](../tools/Makefile) | kbuild | Builds `tw_fixture.ko` on the host. |
| [`tools/build_report.py`](../tools/build_report.py) | Python | Renders `docs/REPORT-DRAFT.md` into the two-column report `.docx` (python-docx). |
| [`tests/host/run.sh`](../tests/host/run.sh) | bash | On-host case matrix C1–C10 (including C6b). Every case states its expectation before it looks. |
| [`tests/host/demo.sh`](../tests/host/demo.sh) | bash | The narrated control-versus-deployed demonstration: plant a secret, run LiME without the sensor, run it with the sensor. |
| [`tests/host/validate_row1.sh`](../tests/host/validate_row1.sh) | bash | Validates row 1 of the coverage table (userspace memory interfaces): full-size dump, valid header, evidence absent. |
| [`tests/host/tw_readv.c`](../tests/host/tw_readv.c) | user-space C | Collector that reads `/proc/kcore` through `readv`/`preadv`, to prove the iovec hooks work and the read family agrees. |
| [`tests/host/tw_pvm.c`](../tests/host/tw_pvm.c) | user-space C | Minimal `process_vm_readv` reader for the detect-only trace route. |
| [`tests/host/bypass_probe.c`](../tests/host/bypass_probe.c) | user-space C | Checks that `mmap`/`splice` on a bound channel are refused and that the binding follows the open file into a forked child. |
| [`tests/host/uring_probe.c`](../tests/host/uring_probe.c) | user-space C | Checks that an io_uring read of a bound channel is refused (it never enters the `read(2)` path). |
| [`tests/host/pvm_target.c`](../tests/host/pvm_target.c) | user-space C | A process holding a known string; prints its address and sleeps, so a reader can be aimed at it. |

### 4.3 Documentation, evidence and build output

| Path | What it is |
|---|---|
| [`results/`](../results/README.md) | One directory per dated run session, never overwritten; [`INDEX.md`](../results/INDEX.md) is the summary table. The only source of numbers for the report. |
| [`report/`](../report/README.md) | Rendered report (`.docx`, `.pdf`), built by `tools/build_report.py`. |
| [`docs/`](README.md) | Design, requirements, plan, manual, runbook and the historical record. Index in §10. |
| [`dist/`](../dist/) | One convenience build for kernel `7.0.0-1014-gcp`; it loads only on that kernel. The deliverable is source. |
| [`README.md`](../README.md) | Top-level overview, scope of prevention, build and run. |
| [`LICENSE`](../LICENSE) | GPL-2.0-only, required because the module uses GPL-only symbols. |

## 5. Functions, by subsystem

### 5.1 The spine: open, attribute, record

| Function | What it does |
|---|---|
| `tw_pre_open()` | kprobe on the open path. Copies the path, fills signals and attribution, calls the policy, records, and diverts the open when denied. Handles two register shapes (`MODE_OPENAT2`, `MODE_WRAPPER`). |
| `tw_observe_open()` | Classifies the path, bumps the context counters, marks the task pending for poisoning. Returns the one thing the policy asked for: deny or allow. |
| `tw_ret_open()` | kretprobe at open return. If the task was pending, resolves the new fd's `struct file` and binds it (`poison_add`). |
| `tw_attrib_fill()` | Fills all four attribution answers in one call. |
| `tw_attrib_owner()` | Instruction pointer -> `vmlinux`, `module:<name>`, `self`, or `unknown`, via `sprint_symbol`. |
| `tw_attrib_task()` | Task kind (`user`, `kthread`, `io_worker`, `user_worker`), global and namespace tgid, name, start time (PID-recycle guard). |
| `tw_attrib_audit()` | Login session (`auid`, `ses`); unset stays unset, never 0. |
| `tw_attrib_namespaces()` | pid / mount / net / IPC namespace inode numbers. |
| `tw_mntns_inum()` | Reads the mount namespace inode through the public first member of `struct mnt_namespace`. |
| `tw_attrib_format()` | The single-line attribution half of a record. |
| `tw_owner_name()`, `tw_task_name()` | Enum-to-text helpers for the record. |
| `tw_record()` | Formats and prints one record. Bypasses the rate limiter for confirmations, refusals and `loud=1`. |
| `deny_open_ret()` | Stub returning `-EACCES`, jumped to instead of the real open. Marked `NOKPROBE`. |
| `tw_arm_open_hook()` | Tries `do_sys_openat2`, then `__x64_sys_openat`, then `__x64_sys_open`; warns when only `open()` is covered. |

### 5.2 Channel binding (which fds are poisoned)

| Function | What it does |
|---|---|
| `tw_fd_file()` | fd -> `struct file`, by walking `current->files` inline (`fget` is not exported and would take a reference). |
| `tw_poison_slot()` | Hash bucket for a file pointer. |
| `poison_mark_pending()` | Marks a tgid at open entry, before an fd exists. |
| `poison_take_pending()` | Consumes that mark at open return. |
| `poison_add()` | Binds the file address, its inode, and a zero read offset. |
| `poison_is_channel()` | Is this file bound? Requires the same file address *and* the same inode. |
| `poison_bump()` | Advances the sequential read offset and returns the start offset; an evicted entry returns "unknown", so the read is junked in full. |

The binding is a **hint**, not a reference: no refcount is taken, there is no
close hook, and a freed-and-reused address will not match because the inode is
checked too. A child inherits the binding through the shared file, not through
its tgid.

### 5.3 Context counters (signal 3)

| Function | What it does |
|---|---|
| `tw_actor_roll()` | Resets an actor slot after a 10-second window or a tgid reuse. |
| `tw_meta_inc()` | Counts opens of another process's `/proc/<pid>/{maps,environ,...}` in the window. |
| `tw_netmask_inc()` | Sets one bit per distinct `/proc/net/` table seen in the window. |
| `tw_context_add()` | ORs a namespace bit into the actor's slot. |
| `tw_context_read()` | Copies the bits and the meta count out for the record. |

These used to raise the "2 of 3 namespaces" alert. They now only accumulate;
`tw_context_bits()` in the policy header turns the numbers into bits, and no
bit can confirm anything.

### 5.4 Read poisoning (the path response)

| Function | What it does |
|---|---|
| `junkify()` | Overwrites a user buffer with random bytes (or zeros if `junk_random=0`), in 256-byte pieces, using the no-fault copy helpers. |
| `tw_read_entry_common()` | Entry handler: if the fd is bound, stashes buffer, file and offset; otherwise skips the return handler entirely. |
| `tw_read_entry()`, `tw_pread_entry()` | Per-syscall entry wrappers: sequential offset vs the explicit offset from `pread64`. |
| `tw_read_ret()` | Return handler: works out where this read started, keeps bytes inside `keep_bytes`, junks the rest. |
| `junkify_iov()` | Same job for an iovec list, treating all the iovecs as one byte stream so a window crossing two buffers still splits correctly. |
| `tw_iov_entry_common()`, `tw_readv_entry()`, `tw_preadv_entry()`, `tw_preadv2_entry()`, `tw_iov_ret()` | The iovec equivalents of the four functions above. |
| `tw_arm_poison()` | Registers the open/read/pread kretprobes and the optional readv family and `io_read` hook. If the core registrations fail, the module drops to block mode rather than pretending. |

### 5.5 Refusals (routes with no buffer to poison)

| Function | What it does |
|---|---|
| `tw_deny_redirect()` | Records the refusal, then diverts the syscall to the stub. |
| `deny_redirect_ret()` | Stub returning `-EACCES`. |
| `tw_pre_mmap()`, `tw_pre_splice()`, `tw_pre_sendfile()`, `tw_pre_copy_file_range()` | Check that the *source fd* is bound; an ordinary file is untouched. |
| `tw_pre_io_read()` | io_uring: refuse a read whose file is bound. The buffer need not be filled yet when the issue function returns, so there is nothing safe to overwrite. |
| `tw_arm_redirects()` | Registers the four bypass hooks, only when poison mode actually armed. Each failure is reported with the route it leaves open. |

### 5.6 Export, module and trace routes

| Function | What it does |
|---|---|
| `tw_mark_deceptive()` | Marks a tgid for 300 seconds after a confirmation — or after a pre-arm. |
| `tw_is_deceptive()` | Is that actor still marked? |
| `tw_rewrite()` | Replaces *n* bytes of a kernel buffer with random bytes. |
| `tw_pre_kernel_write()` | kprobe on `kernel_write`: recursion guard, chunked canary scan with per-CPU carry-over state, decide, mark the actor, rewrite buffers of at least 256 bytes, record. The 256-byte floor protects LiME's 32-byte header. |
| `tw_arm_export_hook()` | Tries `kernel_write` first, then `__kernel_write`; remembers which symbol actually armed. |
| `tw_send_window()` | Per-actor stream offset for `kernel_sendmsg`; returns how many bytes of this send fall inside `keep_bytes`. |
| `tw_pre_kernel_sendmsg()` | The same idea for LiME's tcp format: user tasks only, scan the kvecs, rewrite past the window, record only on confirmation or rewrite. |
| `tw_pre_module_load()` | kprobe on `do_init_module`: logs every module by name and pre-arms the response when the module is tainted out-of-tree or unsigned. |
| `tw_pre_load_module()` | kprobe on `load_module`: diverts every later load to `-EPERM` when `block_modules` is on. |
| `deny_module_ret()` | Stub returning `-EPERM`. |
| `tw_pre_ptrace()` | Records the memory-moving `ptrace` requests; refuses all `ptrace` when `block_traces=1`. |
| `tw_pre_pvm_readv()` | Records `process_vm_readv`; refuses it when `block_traces=1`. |

### 5.7 The policy header (the decisions)

| Function | What it does |
|---|---|
| `tw_is_meta()` | Is this `/proc/<pid>` file one of the metadata files an examiner sweeps (`maps`, `environ`, `fd/`, ...)? |
| `tw_net_table_bit()` | One bit per `/proc/net/` table name. |
| `tw_path_class()` | Classifies a path: other, memory device, process metadata, process network. Excludes `/proc/self`, `/proc/thread-self`, the caller's own tgid, and handles the `/proc/<pid>/task/<tid>/` alias. |
| `tw_popcount8()` | Counts set bits. |
| `tw_context_bits()` | 50+ metadata opens -> PROC bit; 3+ distinct net tables -> NET bit. |
| `tw_memcmp_eq()` | Byte comparison used by the canary scan. |
| `tw_canary_state_init()` | Zeroes the streaming carry-over state. |
| `tw_canary_scan_stream()` | Finds the marker inside one buffer *or* across the join with the previous one, at every alignment. Returns `present`, `absent`, or `unreadable`. |
| `tw_policy_scan_write()` | "Must this write be scanned?" Always yes when non-empty: skipping a short write drops the bytes a split marker needs. |
| `tw_policy_decide()` | The confirmation rule in §3, in one function. |
| `tw_policy_deny_open()` | Detect-only -> allow; poison mode -> allow; block mode -> deny, and only for memory devices. |
| `tw_policy_deny_redirect()` | Refuse when the fd is bound; an unbound fd is an ordinary file. |

### 5.8 The canary

| Function | What it does |
|---|---|
| `tw_canary_init()` | Generates a fresh random 32-byte marker, allocates 64 pages, copies the marker into each, prints the first address, and refuses to load if it cannot. |
| `tw_canary_exit()` | Frees the pages. |
| `tw_canary_match()` | Runs the streaming scan with this module's marker. |

### 5.9 Lifecycle

| Function | What it does |
|---|---|
| `tw_init()` | Plants the canary first, then arms open, poison, bypass guards, export, network export, module logging, module blocking, and the trace routes — in that order. Optional hooks warn and continue; the capability manifest says what actually armed. |
| `tw_exit()` | Unregisters every armed probe and frees the canary. |

## 6. Route -> hook -> response

Default posture is deception: `poison=1`, `deceive=1`, `block_modules=1`,
`block_traces=0`.

| Examiner's action | Hooked symbol | Hook kind | Default response |
|---|---|---|---|
| open `/dev/mem`, `/dev/crash`, `/dev/fmem`, `/proc/kcore`, `/proc/<pid>/mem` | `do_sys_openat2` (fallbacks: `__x64_sys_openat`, `__x64_sys_open`) | kprobe + kretprobe | open **succeeds**, fd is bound; later reads are junk past the window |
| `read()` / `pread64()` on a bound fd | `__x64_sys_read`, `__x64_sys_pread64` | kretprobe pair | bytes past `keep_bytes` replaced |
| `readv()` / `preadv()` / `preadv2()` | `__x64_sys_readv`, `__x64_sys_preadv`, `__x64_sys_preadv2` | kretprobe pair | same, iovec-aware |
| `mmap()` of a bound fd | `__x64_sys_mmap` | kprobe | `-EACCES` |
| `splice()` / `sendfile()` / `copy_file_range()` from a bound fd | `__x64_sys_splice`, `__x64_sys_sendfile64`, `__x64_sys_copy_file_range` | kprobe | `-EACCES` |
| io_uring read of a bound fd | `io_read` | kprobe | `-EACCES` |
| LiME disk format / AVML / any module exporting by file | `kernel_write` (fallback `__kernel_write`) | kprobe | canary scan; buffers of a confirmed or pre-armed actor are rewritten |
| LiME tcp format | `kernel_sendmsg` | kprobe | scan; stream rewritten past `keep_bytes` |
| `insmod` LiME | `do_init_module` | kprobe | logged; out-of-tree/unsigned module pre-arms the export response |
| any later module load | `load_module` | kprobe | `-EPERM` (`block_modules=1`) |
| gdb / `ptrace` PEEK | `__x64_sys_ptrace` | kprobe | recorded only; `-EACCES` when `block_traces=1` |
| `process_vm_readv` | `__x64_sys_process_vm_readv` | kprobe | recorded only; `-EACCES` when `block_traces=1` |

Two modes change the right-hand column: `poison=0` makes the memory-channel
opens fail instead of being poisoned, and `deceive=0` turns the export rewrite
into detection only. Prevent mode is `poison=0 block_traces=1`.

## 7. The record format

One event = one `dmesg` line. The shape is fixed by `tw_record()`:

```
tripwire: kernel_write [success] confirmed=1 kind=success sig=0x03
content=present boundary=1 ctx=0(0x0) poisoned=4096 owner=vmlinux
task=user:1234(lime) ns:1234 auid=unset ses=4294967295 ns=4026531/.../.../...
```

Example shape only, not a run. Fields:

| Field | Meaning |
|---|---|
| `where` | Which route: `open`, `mmap`, `io_uring`, `kernel_write`, `kernel_sendmsg`, `ptrace`, `process_vm_readv`. |
| `confirmed` | `1` only when `content=present`. |
| `kind` | `attempt`, `success`, or `inferred` (the reserved stride pattern). |
| `sig` | Bitmask of signals that fired: `0x01` content, `0x02` boundary, `0x04` context, `0x08` stride. |
| `content` | `absent`, `present`, or `unreadable`. Unreadable is a fact, not a clean result. |
| `boundary` | `1` when the event is an export primitive or a refused route. |
| `ctx` | Metadata-open count in the window, with the namespace bits in hex. |
| `poisoned` | Bytes rewritten or junked by this event. |
| `owner` | `vmlinux`, `module:<name>`, `self`, `unknown`. |
| `task` | Kind and identity: `user:<tgid>(comm) ns:<name-space tgid>`, `kthread`, `io_worker`, `user_worker`; tgid may be `-` when unknown. |
| `auid`, `ses` | Login session. `unset` is recorded as unset, never as 0. |
| `ns` | pid / mount / net / ipc namespace inode numbers. |

Volume is bounded by a printk rate limiter. A confirmation and a forced
refusal are never suppressed — a suppressed confirmation would read as a clean
host. `loud=1` is a test-only switch that removes the limiter so a harness can
count records.

## 8. Parameters

| Parameter | Default | Effect | Turning it over |
|---|---|---|---|
| `poison` | `1` | Serve junk reads on memory channels. | `0` denies the opens with `-EACCES` (block mode). |
| `keep_bytes` | `65536` | Bytes per bound fd left real, so headers and the first pages survive. | Larger keeps more real data; smaller makes a dump obviously wrong sooner. |
| `junk_random` | `1` | Fill with kernel random bytes. | `0` fills with zeros (reads as unmapped/swap, but some collectors elide zero blocks). |
| `deceive` | `1` | Rewrite export buffers after confirmation or pre-arm. | `0` is detect-only for exports. |
| `block_traces` | `0` | Deny `ptrace` and `process_vm_readv`. | `1` breaks every debugger and profiler on the host. |
| `block_modules` | `1` | Reject every later module load with `-EPERM`. | `0` is required in a lab so the test fixture can load. |
| `loud` | `0` | Print every record without rate limiting. | `1` is for test harnesses only. |

## 9. Build, test and evidence

| Command | What it does | Needs |
|---|---|---|
| `make` | Builds `tripwire_lkm.ko`; first checks the kernel headers exist. | Linux headers, `build-essential` |
| `make -C tools` | Builds `tw_fixture.ko`, the ground-truth collector. | same |
| `make test` | Compiles and runs the policy unit tests: 16 functions, 46 assertions. | any C compiler, no kernel |
| `make check` | Compares the module's vermagic with the running kernel. | built module |
| `make load` / `unload` / `reload` | `insmod` / `rmmod` / rebuild and reload. | root |
| `make dmesg` | Last 20 tripwire lines. | root |
| `sudo bash tests/host/run.sh` | Case matrix C1–C10 (incl. C6b); each case asserts against the sensor's own record. | root, target host, built modules |
| `sudo bash tests/host/demo.sh` | Control-vs-deployed LiME demonstration, the one the video records. | root, LiME built |
| `sudo bash tests/host/validate_row1.sh` | Row 1: userspace memory interfaces, full-size dump with valid header and no evidence. | root |
| `python3 tools/build_report.py` | Renders `docs/REPORT-DRAFT.md` into `report/Volatile-Tripwire-Report.docx`. | python-docx |

**What each test layer proves.** `tests/test_policy.c` proves the *decisions*
(the part most likely to be wrong) on any machine. `tests/host/run.sh` proves
the *behaviour* on the target kernel. `tools/tw_fixture.c` provides ground
truth that does not depend on the sensor: it exports known bytes by a known
route, so a case that expects "no alert" passes because the export happened and
was missed, not because nothing ran.

**Evidence chain.** A claim in the report maps to a case ID in
[`results/INDEX.md`](../results/INDEX.md), which maps to a dated run directory
under [`results/`](../results/). No number goes in the report unless it traces
to a run directory. A skipped or unreadable case is not a pass.

## 10. Where the documents fit

| Document | Question it answers |
|---|---|
| [REQUIREMENTS.md](REQUIREMENTS.md) | What the project must do, and what counts as done. The governing document. |
| [REQUIREMENTS-MATRIX.md](REQUIREMENTS-MATRIX.md) | Requirement by requirement: test method, pass criterion, measured status. Newer than REQUIREMENTS.md. |
| [superpowers/specs/2026-11-03-final-design.md](superpowers/specs/2026-11-03-final-design.md) | The final design: coverage, architecture, deception, limits. §4 principles, §5 coverage, §6 signals, §7 deception. |
| [PROJECT-PLAN.md](PROJECT-PLAN.md) | Phases P0–P6, dates, cut lines, definition of done. |
| [RUNBOOK-HOST.md](RUNBOOK-HOST.md) | The ordered procedure for a validation session. |
| [USER-MANUAL.md](USER-MANUAL.md) | Build, load, parameters, record fields, troubleshooting, ethics. |
| [DESIGN-NOTES.md](DESIGN-NOTES.md) | Why each design choice was made, and what was rejected. |
| [LITERATURE-REVIEW.md](LITERATURE-REVIEW.md) | Prior art per topic, with sources. |
| [ACQUISITION-METHODS.md](ACQUISITION-METHODS.md) | Acquisition as methods/phases, and what is observable at each. |
| [REPORT-OUTLINE.md](REPORT-OUTLINE.md) / [REPORT-DRAFT.md](REPORT-DRAFT.md) | Report structure and draft prose. |
| [HISTORY.md](HISTORY.md) | The obsolete userspace tool: what it was and why it was replaced. |
| [SUBMISSION-CHECKLIST.md](SUBMISSION-CHECKLIST.md) | What must exist before 29 November. |

## 11. Do not confuse these

- **[IMPLEMENTATION-BASELINE.md](IMPLEMENTATION-BASELINE.md) is a snapshot of
  the old `tripwire_lkm.c` v0.4 baseline, not of this tree.** It predates the
  export hooks, lists `junk_random=0` (current default is 1), and describes a
  `close` kprobe that no longer exists. Its gap list was the design input, not
  the current status. Read the code or
  [REQUIREMENTS-MATRIX.md](REQUIREMENTS-MATRIX.md) for status.
- **`../code/`** is an older clone of the repository and holds the userspace
  Python/eBPF tool (`volatile-tripwire`). **`../wf-new-poc/`** is the archived
  v0.5 tree. Neither is the deliverable.
- **The `userspace-v1.0.0` branch** is the historical userspace version; it is
  kept, not deleted. `main` is the kernel module.
- **`docs/README.md` is dated 2026-09-25** and predates the P2/P3 work; use it
  to find documents, not to judge status.
- **Planned is not built.** Concealment, eBPF acquisition, swap/DMA/cold-boot
  coverage and the in-memory record ring are future work. A record is evidence
  of behaviour, not proof of intent.

## 12. Glossary

| Term | Meaning here |
|---|---|
| **route** | The kernel mechanism a tool uses (open a path, call `kernel_write`, `ptrace`, ...), not the tool. Cover the route and every tool using it is covered. |
| **actor** | The task whose behaviour is recorded, keyed by tgid. |
| **kprobe / kretprobe** | A breakpoint on a kernel function, at entry / at return. The handler can read registers and, for a kprobe, divert execution. |
| **binding** | The hint that a particular open file is a poisoned channel; matched by file address plus inode. |
| **keep window** | `keep_bytes`: the prefix of a bound fd (or of an export stream) left unmodified so headers stay valid. |
| **canary** | The random marker planted in kernel memory; if it appears in an export buffer, that buffer is host memory. |
| **boundary** | Entry into an export primitive (`kernel_write`, `kernel_sendmsg`). Real, but not confirming on its own. |
| **context** | The demoted "/proc sweep + net tables" counters; recorded, never alerting. |
| **pre-arm** | Marking an actor deceptive before the canary is seen — here, when an out-of-tree or unsigned module loads. A heuristic, recorded as one. |
| **deception** | The primary response: the tool succeeds, the dump is full-size, the evidence is absent. |
| **blocking** | The fallback response: the call fails and no dump is produced (routes with no buffer to poison). |
| **detect-only** | Recorded, no response. Applies to `ptrace` and `process_vm_readv` unless `block_traces=1`. |
| **§4 / §5 / §6 / §7** | Sections of the final design: principles, attribution, signals/confirmation, deception. |
| **P1–P6** | Project phases in [PROJECT-PLAN.md](PROJECT-PLAN.md). |
| **ground truth** | What the fixture actually exported, as opposed to what the sensor reported. |

## 13. Look here first

| Question | Where |
|---|---|
| Is a decision being made somewhere it should not be? | [`tw_policy.h`](../tw_policy.h) |
| What exactly is hooked on this kernel? | `tw_init()` in [`tw_main.c`](../tw_main.c) and the manifest in `dmesg` |
| What does this record field mean? | §7 above, and [USER-MANUAL.md](USER-MANUAL.md) |
| Is route X covered, planned, or out of reach? | Design §5 and [RESULTS INDEX](../results/INDEX.md) |
| What has actually been measured? | [results/INDEX.md](../results/INDEX.md), [REQUIREMENTS-MATRIX.md](REQUIREMENTS-MATRIX.md) |
| How do I run a session? | [RUNBOOK-HOST.md](RUNBOOK-HOST.md) |
| Why was this designed this way? | [DESIGN-NOTES.md](DESIGN-NOTES.md) |
| What do I demo? | [VIDEO-SCRIPT.md](VIDEO-SCRIPT.md), [`demo.sh`](../tests/host/demo.sh) |

**Reading order for a newcomer:** this map, then [`README.md`](../README.md),
then design §4–§7, then the user manual. Build from source on the target —
never copy a `.ko` to another kernel.
