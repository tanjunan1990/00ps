# L1 root cause — short note

Full synthesis: [`research/l1-root-cause.md`](../research/l1-root-cause.md).
Static review only; no host run taken. Every claim there is labelled
`[direct]`/`[inherited]`/`[reasoned]`/`[future]` per `AGENTS.md`.

**One line:** the observed "machine breaks when L1 armed+started" is ~95% a
stale debug build (`TWDBG scrub PREFIX` printk flood) that predates L1 — but the
current L1 code is still unsafe and must not be loaded on a shared host as-is.

**Blockers to fix before any host run (in order):**

1. Replace `get_user_pages_remote` with `walk_page_range` PTE
   enumeration/scrub in `tw_collect_range`/`tw_nuke_range` (fault-in → OOM/hang/
   ABBA under `mmap_read_lock`).
2. Guard `pid_register`/`tw_nuke_run` against critical PIDs (PID 1 / init /
   sshd) and gate the destroy leg behind a `nuke=0` opt-in.
3. Gate the L1 deceive write on caller identity (module == lime), not PFN
   membership alone (redact-gated, but must fix before `redact=1`).
4. In `tw_nuke_run`: take `get_task_struct` under `rcu_read_lock`, await
   `SIGSTOP`, and bound the scrub.

**Safe next action:** land the static fixes, `make test` (rootless), then a
guarded re-test on a separate rebootable instance with a sacrificial PID and a
small dump (`dmesg -n 1` first), recording the first L1 `results/` row.
