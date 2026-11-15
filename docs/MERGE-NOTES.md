# Merge notes — v0.5 read-path mechanics into the spine

**Status:** plan for P1, 2026-11-03; readv/preadv/preadv2 ported 2026-11-15
(commit `56963fc`, matrix C10). The `struct file` binding, `d_path` and
`splice`/`sendfile` items remain outstanding.
**Sources:** `archive/wf-v0.5/tripwire_lkm.c` (branch `archive/wf-v0.5`) and
`ja-poc/tw_main.c`, `tw_policy.h`.

The two trees solve different halves of the same problem. v0.5 has the read
path right and the detection spine absent; the spine has the detection spine
and the read path naive. This note is the port map, so the merge is a set of
small decisions rather than a file paste.

---

## 1. What is taken, and where it goes

| v0.5 construct | Target | Action |
|---|---|---|
| `struct poison_entry` + 512 buckets + 2048 slot pool, keyed on `struct file *` | `tw_main.c` (poison section) | Port as-is. Replaces the `(tgid ^ fd) % 256` table. |
| `poison_add` / `poison_has` / `poison_del` | same | Port. Keep the "table full is reported, never silent" rule. |
| `tw_fd_is_poisoned` | read entry handlers | Port. `fget` → `poison_has` → `fput`. |
| `tw_fpos` (reads `f->f_pos` at entry) | `read` / `readv` entry | Port. It replaces `poison_bump`, and it is what makes `lseek` and re-reads correct. |
| `tw_norm_path` (`//`, `/./`) | `tw_policy.h` | Port as a pure helper. It is a pre-filter for block mode only. |
| `tw_is_memory_path` (resolved path) | `tw_policy.h` | Port as a pure predicate. |
| `tw_ret_open` with `fget` + `d_path` | open kretprobe | Port. Binding uses the resolved path, not the string. |
| `junkify` | `tw_main.c` | Port; unchanged. |
| `junkify_iov` | `tw_main.c` | Port; the `keep_bytes` window is over the byte stream, not per iovec. |
| `readv` / `preadv` / `preadv2` kretprobes | `tw_main.c` | Port, each optional, each in the manifest. |
| `sendfile` / `splice` diversion to `-EINVAL` | `tw_main.c` | Port as the deny fallback; record that it is a fallback. |
| `process_vm_readv` kprobe | `tw_main.c` | Port as detect-only, but emit a `tw_record()` — not v0.5's `tw_alert()`. |
| `__fput` kprobe | `tw_main.c` | Port. **Required**, not optional: without it the pool fills and coverage silently degrades. |
| `io_read` kprobe behind `TW_HAVE_IO_URING_TYPES` | `tw_main.c` | Port behind the compile guard; optional; warn at load when absent. |
| `tw_reg_kretprobe_opt` / `tw_reg_kprobe_opt` | `tw_main.c` | Port into the capability-manifest accounting. |
| `tw_score` and its `>= 2 namespaces` alert | — | **Do not port.** The spine demoted that rule to context; §6 says it cannot confirm. |
| `tw_alert` and its private ratelimit | — | **Do not port.** All records go through `tw_record()`, which uses `pr_warn_ratelimited()` and whose suppression count is visible. |
| `tw_handle_memory_channel` | — | **Do not port.** It fuses classification, alerting and response; the spine's `tw_policy_deny_open()` is the decision. |

## 2. The three arguments the merge has to settle

### 2.1 File identity, not fd number

The spine keys poisoning on `(tgid, fd)` in a 256-entry direct-mapped table. A
`dup()`, a forked child, a second open of the same channel, or a re-used fd all
either escape it or bind the wrong file. v0.5 keys on `struct file *` and
releases at `__fput`, which is the only point where the last reference goes —
`close()` is wrong because a duplicated descriptor may still hold the file.

**Decision: adopt v0.5's model.** Delete `pends`, `poisons`, `poison_bump`,
`poison_add_fd`, `poison_has_fd`, `poison_del_fd`, and the `(tgid ^ fd)`
indexing. The table-full path must print an error naming the path, because a
full table is real memory leaving with no record.

### 2.2 The resolved path, not the string

The spine classifies the string the caller passed. That misses `//proc/kcore`,
`/proc/../proc/kcore`, symlinks, `dirfd`-relative opens and bind mounts. v0.5
classifies at open **return** from `d_path(&f->f_path, ...)`.

**Decision: two-stage.** Keep entry-time string classification for the deny
decision only (block mode has to refuse before the file exists), with
`tw_norm_path` as the pre-filter. Bind at return from the resolved path. The
comment on both sites must say which one is authoritative; the string check is
not.

### 2.3 Zeros, random, or decoy

The spine defaults `junk_random=false` (zeros). v0.5 defaults `true`, with a
reason the spine does not have: **AVML elides all-zero blocks** (`copy_if_nonzero`),
so a zero-filled body can collapse the dump to an empty file — a loud failure,
not a quiet one.

**Decision: the default changes to non-zero output.** This settles
REQUIREMENTS.md open item 3 in the negative: zeros are not "ordinary unmapped
memory" to a collector that skips them. For P1 the default is random bytes
(`junk_random=true`); the decoy corpus (§7.3 of the final design) replaces
random later. Record the change in REQUIREMENTS.md.

## 3. Porting risks, in the order they are likely to bite

1. **`fget`/`fput` and `d_path` from a kretprobe.** v0.5 does both in atomic
   context. `fget` is RCU-based and does not sleep; `fput` may defer its final
   work, but this must be verified on the target rather than assumed. `d_path`
   takes `rename_lock` and writes into a `GFP_ATOMIC` buffer. If either is
   unsafe at the probe point, the fallback is to bind at `do_sys_openat2`
   return with the file pointer already available, or to keep the string path
   as a best-effort binder and say so.
2. **`preadv2` offset decoding.** v0.5 builds the offset from `r10` (low) and
   `r8` (high), and treats `-1` as "use `f_pos`". Verify the x86_64 syscall ABI
   against `fs/read_write.c` before relying on it; a wrong decode junks from the
   wrong window, which is a correctness bug, not a coverage gap.
3. **`__fput` availability.** It is not exported, but kprobes resolve through
   kallsyms, so it should arm. Confirm with the host symbol audit. If absent,
   the binding leaks and coverage degrades to the pool size — the failure must
   be loud, so it is classified required.
4. **`io_uring_types.h`.** On a headers-only build the file may be absent; the
   guard compiles the hook out and the load-time warning says io_uring reads are
   not covered. Do not let that warning be the only place it appears; put it in
   the manifest too.
5. **Attribution at the read hook.** Binding is per file, but the record is
   attributed to `current` at read time. That is correct for behaviour ("who is
   reading now"), and it means a forked child inheriting the descriptor is
   attributed to the child, not the opener. Say so in the design note.
6. **Stack budget.** `junkify_iov` copies up to eight iovecs to the stack.
   kretprobe handlers have no separate stack, so keep the array small and never
   recurse; the current 8 is fine.
7. **Rate limiting.** A `/proc` sweep produces thousands of opens. Every new
   record must go through `tw_record()`; v0.5's `tw_alert()` has its own
   ratelimit and would double-print.

## 4. Policy-layer changes (pure, unit-tested)

Add to `tw_policy.h`, each with tests:

- `tw_path_normalize(char *path, size_t len)` — squeeze `//`, drop `/./`.
  Tests: idempotent; `//proc/kcore` → `/proc/kcore`; does not shorten `/..`.
- `tw_path_is_memory(const char *resolved, s32 caller_tgid)` — the d_path
  predicate. Tests: the four channels; `/proc/<self>/mem` excluded;
  `/proc/<pid>/net/tcp` not memory.
- `tw_keep_window(u64 start, size_t len)` — how many leading bytes pass
  through. Tests: wholly inside the window; straddling it; wholly past it.
- `tw_iov_span_plan(...)` if the byte-stream window logic is non-trivial enough
  to deserve a function; otherwise keep `junkify_iov` in the hook and test the
  arithmetic through the existing policy tests.

**The rule that makes this checkable:** after the merge, no `O_ACCMODE` test may
appear in `tw_main.c` at all (`grep -n O_ACCMODE tw_main.c` must be empty), and
no path literal may appear outside a comment. If either does, policy has leaked
out of `tw_policy.h` again.

## 5. Tests to add before the host session

| Test | What it proves |
|---|---|
| `readv` with the canary split across two iovecs | `junkify_iov` honours the stream window, not per-iovec |
| `dup()` then `close()` the original, read from the duplicate | binding is per file, release is at `__fput` |
| open by relative path and by symlink to `/proc/kcore` | `d_path` binding catches aliases |
| `process_vm_readv` | detect-only record, no poisoning |
| `preadv2` with an explicit offset and with `-1` | offset decode; `-1` uses `f_pos` |
| `sendfile` from a bound fd | diverted to `-EINVAL`, recorded as deny fallback |
| `io_read` (where compiled in) | io_uring read is denied, not silently real |

The first two are the ones that fail against the current spine and pass only
with the port; run them first.

## 6. Order of work

1. Port the file-keyed poison table + `__fput` + `fget`-based read binding.
   Build and run C1–C8; the existing behaviour must not change.
2. Port `tw_fpos` and the read window; delete `poison_bump`.
3. Port `readv`/`preadv`/`preadv2` and `junkify_iov`; add the unit tests.
4. Port `sendfile`/`splice` diversion; record it as a deny fallback.
5. Port `process_vm_readv` as a detect-only `tw_record()`.
6. Port `io_read` behind the guard; add the manifest line.
7. Port `tw_norm_path` and the d_path binder into the policy layer; add tests;
   run the `grep` above.
8. Flip `junk_random` to `true`; note it in REQUIREMENTS.md open item 3.

Stop after each step and run `make test` plus the case matrix subset. A merge
that changes two behaviours at once is not debuggable on a host session you may
only get once.
