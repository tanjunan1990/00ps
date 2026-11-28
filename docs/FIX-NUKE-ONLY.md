# FIX-NUKE-ONLY — frozen fix contract

**Status:** FROZEN. This contract is falsifiable: every "removed" and "kept"
row names a symbol or module parameter that can be checked against
`tw_main.c` / `tw_policy.h` after the edit. A row that does not match the
source is a contract violation.

**Baseline:** `ja-poc @ c1c9ee7` (`tw_main.c` 3791 lines, `tw_policy.h` 628
lines, `tw_fill.h` 212 lines). All line numbers below are against this
revision. Root cause: `STATE.md §8a` and `STATE.md §9`.

**Applies to:** `ja-poc/` only. No change to `code/`, `wf-new-poc/`, or any
council/run directory.

---

## 1. Objective

Convert `tripwire_lkm` from "detect + deceive + nuke" to **nuke-only**:

- **Remove ALL deceive** — every code path that rewrites or replaces the
  *content* a collector receives, in both its Layer 0 form (value/canary/page
  copy-time redaction) and its Layer 1 form (per-process PFN dump-rewrite).
- **Keep only the kill+wipe (nuke) leg** — `STOP → scrub → KILL` of the
  `pid_register` targets — as the module's destructive response.
- **Re-trigger the nuke early**: on collector-module load, not on content
  confirmation.
- **Keep the containment surface untouched** — the poison/block probes and
  their overt deny/refuse responses.

The outcome the contract must make falsifiable: after the edit, the only
destructive response left in the module is the nuke, and the nuke fires on an
out-of-tree **or** unsigned module load while `pid_register` is armed.

---

## 2. Why (root cause, restated once)

At `c1c9ee7` the Layer 1 deceive fill is the crash. Arming `pid_register`
cached the PFNs of **every present page of every VMA** of the target
(`tw_collect_range`/`tw_pid_collect_mm` at `tw_main.c:567–611`), including
shared `libc.so.6` page-cache frames. The `copy_mc_to_kernel` kretprobe then
filled the **destination** of any page-sized copy whose source PFN was in that
set (`tw_copy_return`, `tw_main.c:3012–3028`). A later `exec` COW'd libc's
data/GOT page through that primitive, the fill replaced the per-process copy,
and each new process died in glibc before `main` — host-wide.

The minimum fix direction in the prior RCA (`STATE §9`, `FIX-REVIEW.md`) was
"restrict the armed set to private anonymous pages and restrict the hook to
the collector's own copy". This contract goes further and **deletes the whole
deceive class** rather than hardening it, leaving the already-correctly-scoped
nuke as the only response.

---

## 3. Removed — Layer 0 deceive (copy-time redaction)

| Symbol / param | Location (c1c9ee7) | Disposition |
|---|---|---|
| `deceive` (bool param) | `tw_main.c:2508–2512` | DELETE param + `MODULE_PARM_DESC` |
| `redact` (bool param) | `tw_main.c:261–264` | DELETE param + `MODULE_PARM_DESC` |
| `plausible` (bool param) | `tw_main.c:218–221` | DELETE param + `MODULE_PARM_DESC` |
| `scrub` (bool param) | `tw_main.c:252–255` | DELETE param + `MODULE_PARM_DESC` |
| `value_register` (`module_param_cb`, `tw_value_ops`) | `tw_main.c:553` | DELETE |
| `tw_value_set` / `tw_value_get` | `tw_main.c:495–547` | DELETE |
| `struct tw_value`, `tw_value_lock`, `TW_VALUE_MAX`, `TW_VALUE_MIN_EDGE` | `tw_main.c:293–306` | DELETE |
| `kreg` (`module_param_cb`, `tw_kreg_ops`) | `tw_main.c:478` | DELETE |
| `tw_kreg_set` / `tw_kreg_get` | `tw_main.c:419–477` | DELETE |
| `struct tw_kreg`, `tw_kreg_lock` | `tw_main.c:279–286` | DELETE |
| `scrub_register` (`module_param_cb`, `tw_scrub_ops`) | `tw_main.c:414` | DELETE |
| `tw_scrub_register_set` / `tw_scrub_register_get` | `tw_main.c:348–412` | DELETE |
| `struct tw_scrub_reg`, `tw_scrub_lock` | `tw_main.c:266–273` | DELETE |
| `tw_redact_copy` | `tw_main.c:1021–1071` | DELETE (registered-page + canary-page + kreg-page copy rewrite) |
| `tw_redact_marker` (canary-marker redaction) | `tw_main.c:1096–1116` | DELETE |
| `tw_redact_value` | `tw_main.c:1159–1184` | DELETE |
| `tw_value_edges` | `tw_main.c:1127–1153` | DELETE |
| `tw_scrub_source` | `tw_main.c:985–1014` | DELETE (in-place live-page scrub) |
| `tw_scrub_value` | `tw_main.c:1189–1223+` | DELETE (value live-scrub) |
| `tw_fill_masked` | `tw_fill.h:187–210` | DELETE (deceive/scrub-only; the nuke uses `tw_fill_bytes`, which stays) |
| `tw_policy_sanitize_copy` | `tw_policy.h:411–415` | DELETE (deceive gate) |
| `tw_policy_layer_redact` | `tw_policy.h:564–575` | DELETE (L1 deceive gate) |
| `tw_policy_fill_class` / `tw_bytes_all_zero` / `enum tw_fill_class` | `tw_policy.h:430–448` | DELETE (plausible filler decision) |

---

## 4. Removed — Layer 1 deceive (process dump-rewrite)

| Symbol | Location (c1c9ee7) | Disposition |
|---|---|---|
| `tw_pid_set.pfns`, `tw_pid_set.count`, `tw_pid_set.cap` | `tw_main.c:329–336` | DELETE fields (keep `targets`, `ntargets`, `armed`) |
| `TW_PID_SET_MAX` (262144) | `tw_main.c:320` | DELETE |
| `struct tw_pfn_build`, `TW_GUP_CHUNK` | `tw_main.c:557–564` | DELETE |
| `tw_collect_range` | `tw_main.c:567–597` | DELETE (the arming walk that cached shared frames) |
| `tw_pid_collect_mm` | `tw_main.c:600–611` | DELETE |
| `tw_pid_set_contains` | `tw_main.c:703–725` | DELETE (PFN membership) |
| `tw_pfn_cmp` / `tw_pfn_dedup` | `tw_main.c:682–698` | DELETE |
| `tw_copy_return` redact branch + L1 fill | `tw_main.c:2999–3045` | DELETE |
| the `copy_mc_to_kernel` kretprobe `tw_krp_copy` (`tw_copy_entry`, `tw_copy_return`, `tw_copy_args`, `tw_copy_armed`) | `tw_main.c:2915–3084` + init `tw_main.c:3594–3602` + exit `tw_main.c:3714–3715` | DELETE **whole probe** — its only jobs were the deceive fill (removed) and content-confirmed nuke-trigger (superseded by §9) |

---

## 5. Removed — the `deceive` master switch and everything it gated

`deceive` is the master switch for the whole rewrite/poison-response class.
Removing it removes, not just the param, but each deceive-gated branch; the
**probes** that hosted them stay (they are detection/containment, §8).

| Branch | Location (c1c9ee7) | Result after fix |
|---|---|---|
| `tw_deceive` slot machinery: `deceives[]`, `tw_mark_deceptive`, `tw_is_deceptive`, `tw_mark_source_sanitized`, `tw_is_source_sanitized`, `tw_mark_copy_hit`, `tw_is_copy_hit`, `TW_DECEIVE_SLOTS`, `TW_DECEIVE_WINDOW`, `deceive_lock` | `tw_main.c:2514–2621` | DELETE (exists only to drive deceive) |
| `tw_rewrite`, `tw_kernel_is_zero`, `tw_is_zlib_stream`, `tw_is_lime_range_header`, `tw_is_lime_digest_sidecar`, `tw_is_hex`, `tw_has_suffix` | `tw_main.c:2642–2770` | DELETE (deceive-only fill/recognition) |
| `kernel_write` export-boundary rewrite branch (`if (deceive && …) tw_rewrite(…)`) | `tw_main.c:2841–2854` | DELETE the rewrite; the probe stays and **records only** |
| `kernel_sendmsg` deceive rewrite branch | `tw_main.c:3100–3230` (stream-junk response) | DELETE the rewrite; the probe stays and **records only** |
| `ptrace` PEEK return-value poison (`if (deceive && …)`) | `tw_main.c:3411–3417` | DELETE; the `block_traces=1` refuse pre-handler stays |
| `process_vm_readv` buffer poison (`if (deceive && …)`) | `tw_main.c:3484–3487` | DELETE; the `block_traces=1` refuse pre-handler stays |
| module-notifier pre-arm (`tw_mark_deceptive`) | `tw_main.c:3256–3261` | REPLACE with the nuke schedule (§9) |

---

## 6. Kept — the nuke leg

| Symbol | Location (c1c9ee7) | Disposition |
|---|---|---|
| `tw_nuke_run` (STOP → SCRUB → KILL) | `tw_main.c:927–979` | KEEP + harden (§11) |
| `tw_nuke_range` | `tw_main.c:618–665` | KEEP |
| `tw_nuke_mm` | `tw_main.c:668–680` | KEEP |
| `tw_policy_destroy_scope` | `tw_policy.h:593–604` | KEEP untouched (the nuke's page-selection rule) |
| `tw_nuke_work`, `tw_nuke_wq`, `tw_nuked` (atomic) | `tw_main.c:341–343` + init `3523–3528` + exit `3775–3779` | KEEP |
| `tw_pid_target` (tgid, comm, start_boottime, pid ref), `TW_PID_TARGETS_MAX` | `tw_main.c:319–327` | KEEP |
| `tw_pid_set.targets[]`, `tw_pid_set.ntargets`, `tw_pid_set.armed` | `tw_main.c:329–336` | KEEP (the `pfns`/`count`/`cap` fields are removed, §4) |
| `tw_find_task` | `tw_main.c:758–768` | KEEP |
| `tw_pid_set_clear` (target refs only; drop the `kvfree(oldpfns)`) | `tw_main.c:734–754` | KEEP, minus the PFN array |
| `tw_pid_register_set` / `tw_pid_register_get` / `module_param_cb(pid_register, …)` | `tw_main.c:774–921` | KEEP, minus the mm walk (§4); add the guard (§10) |
| `tw_policy_pid_match` (PID-recycle guard) | `tw_policy.h:608–613` | KEEP |
| `tw_fill_bytes` + `tw_fill_block` + `tw_fill_*` corpus + `TW_FILL_*` + `tw_fill_seed`/`tw_fill_seed_next` | `tw_fill.h`, `tw_main.c:225–233` | KEEP (the nuke scrub fill) |

---

## 7. Kept — the trigger (module notifier)

| Symbol | Location (c1c9ee7) | Disposition |
|---|---|---|
| `tw_module_notify` | `tw_main.c:3232–3263` | KEEP, **re-purpose**: replace the `tw_mark_deceptive` pre-arm with the nuke schedule (§9) |
| `tw_module_nb` | `tw_main.c:3265–3267` | KEEP |
| `register_module_notifier(&tw_module_nb)` / `tw_modprobe_armed` | init `tw_main.c:3612–3619`, exit `3710–3711` | KEEP |
| `TAINT_OOT_MODULE` (12) / `TAINT_UNSIGNED_MODULE` (13) defines | `tw_main.c:73–83` | KEEP |
| `tw_policy_nuke` | `tw_policy.h:617–626` | KEEP, **re-shape the input** (§12) |

---

## 8. Kept — containment probes (untouched)

These probes and their **overt** responses stay byte-for-byte as they are. Only
the deceive-gated rewrite/poison branches inside them are removed (§5).

| Probe | Symbol / param | Response kept |
|---|---|---|
| open classification/deny | `tw_kp` (open hook), `poison=0` deny | deny memory-channel opens with `-EACCES` |
| read family | read/pread64/readv/preadv/preadv2 kretprobes, `poison=1` junk-read | serve junk reads on memory channels |
| io_uring read | `tw_kp_io_read` | refuse on a channel file |
| mmap / splice / sendfile64 / copy_file_range | `tw_kp_mmap`, `tw_kp_splice`, `tw_kp_sendfile`, `tw_kp_copy_file_range` | refuse on a bound fd |
| export boundary (file) | `tw_kp_kernel_write` | **record only** (rewrite removed) |
| export boundary (network) | `tw_kp_kernel_sendmsg` | **record only** (rewrite removed) |
| module load | `tw_kp_load_module`, `block_modules=1` | reject later module loads with `-EPERM` |
| ptrace / process_vm_readv | `tw_kp_ptrace`, `tw_krp_ptrace`, `tw_kp_pvm_readv`, `tw_krp_pvm_readv`, `block_traces=1` | refuse the call; return-value poison removed |

Detection/recording layer (observe/attribute/confirm) is **not** in scope of
removal: `tw_canary` (plant/scan/match), `tw_policy_decide`, `tw_record`,
`tw_attrib_fill`, `tw_learn_channel_inodes` stay, because the untouched
containment probes above use them to detect and log. This fix removes the
**response** they used to gate, not the detection.

---

## 9. Nuke trigger spec

**Trigger:** in `tw_module_notify`, on `MODULE_STATE_COMING`, when

```
mod->taints & (BIT(TAINT_OOT_MODULE) | BIT(TAINT_UNSIGNED_MODULE))
```

is non-zero **and** `tw_pid_set_armed()` is true, schedule `tw_nuke_work` once:

```
if (tw_policy_nuke(&(struct tw_nuke_in){
        .module_load_flagged = mod->taints & (BIT(TAINT_OOT_MODULE) | BIT(TAINT_UNSIGNED_MODULE)),
        .pid_armed          = tw_pid_set_armed(),
        .already_nuked      = atomic_read(&tw_nuked) != 0 }))
    if (atomic_cmpxchg(&tw_nuked, 0, 1) == 0)
        queue_work(tw_nuke_wq, &tw_nuke_work);
```

The `atomic_cmpxchg` is the existing one-shot guard: the nuke runs at most once
per load.

**Early**: the notifier fires inside the collector's own `load_module()` call,
before the collector's `init` runs and before it can dump. The nuke worker's
first action is `SIGSTOP` on every target, so the target is stopped before any
dump can read it. The `block_modules` refuse hook is unaffected and stays off
by default (`block_modules=0`), so the collector still loads; the nuke is the
response, not the refusal.

**No self-trigger:** `register_module_notifier` runs in `tripwire_lkm`'s own
`tw_init`, after its own `load_module` returned, so the sensor's own load is
never observed by its own notifier.

### False-alarm tradeoff (stated explicitly)

The trigger is **taint-based, not identity-based**: it fires on *any*
out-of-tree **or** unsigned module load while armed — not just LiME. This
includes a legitimate DKMS/vendor driver or an unsigned in-tree rebuild. The
cost of a false positive is **destructive and immediate**: every armed
`pid_register` target is STOPped, scrubbed, and killed.

This is the deliberate trade for removing the (crashed) content-confirmation
trigger and for acting *early*: the nuke must fire before the collector reads
memory, which leaves no time to wait for content proof. "Minimal false alarms"
is bounded by three structural mitigations, not by collector identification:

1. the nuke fires only while `pid_register` is armed (the operator opts in with
   a specific process list);
2. the critical-PID guard (§10) refuses to arm init/systemd/sshd/sshd-session/
   systemd-udevd/kthreads/no-mm and any ancestor of the operator, so a false
   trigger cannot kill the operator's own session or the boot-critical set;
3. `nuke_dry_run` (§11) lets the operator rehearse the count with zero writes
   before arming for real.

A signed in-tree module load does **not** trigger. The residual, undischarged
risk is a signed collector or an out-of-tree module the operator did not
anticipate — recorded here as a declared limitation, never claimed away.

---

## 10. Critical-PID guard (arm time and kill time)

The guard is a pure predicate in `tw_policy.h` (§12) with the same inputs at
both enforcement points.

**Arm time** (`tw_pid_register_set`): before storing a target, refuse it when
`tw_policy_nuke_refuse(&in)` is true, where `in` is built from the resolved
task:

| Input | Condition |
|---|---|
| `tgid_le_one` | `task_tgid_nr(task) <= 1` (idle / init-systemd) |
| `kernel_thread` | `task->flags & PF_KTHREAD` |
| `no_mm` | `get_task_mm(task) == NULL` |
| `operator_ancestor` | target is `current`, or target is in `current`'s parent chain (`current->real_parent` walk to init) |
| `critical_comm` | `task->comm` equals `init`, `systemd`, `sshd`, `sshd-session`, or `systemd-udevd` |

A refused PID fails the whole setter with `-EPERM` and arms nothing (fail
closed); a partial list does **not** arm.

**Kill time** (`tw_nuke_run`): after snapshotting a target and before
`kill_pid(SIGSTOP)`, re-derive the task from the saved `struct pid`, re-check
`tw_policy_pid_match` (recycle guard, already present) **and**
`tw_policy_nuke_refuse` against the *current* task state. If either fails,
skip STOP/SCRUB/KILL for that target and record a refusal line. This closes the
TOCTOU between arming and firing (a target replaced by `init` or the operator's
shell after arming is never killed).

---

## 11. STOP-verify and dry-run

**STOP-verify** (hardening `tw_nuke_run`): after `kill_pid(SIGSTOP)`, before
the scrub walk, wait bounded for `task_is_stopped(task)`:

- wait up to `TW_NUKE_STOP_WAIT_MS` (200 ms) in 1 ms steps (`usleep_range`),
  re-reading the task under `get_task_struct`;
- proceed to scrub only once `task_is_stopped()` is true;
- if the target never stops within the bound, **do not write** — skip its scrub
  (record `nuke skip: pid T did not stop`), but still `SIGKILL` it.

This removes the write-vs-running data race the current worker leaves open
(`tw_main.c:941–947` sends SIGSTOP then immediately walks `mm`).

**Dry-run** (new): add `nuke_dry_run` (bool, `0644`, default 0). When set,
`tw_nuke_run` performs the snapshot and the scope walk, **counts** the in-scope
pages per target via `tw_policy_destroy_scope` **without** `kmap`/write, and
logs `nuke dry-run: would scrub N pages (pid T)` — it sends **no** SIGSTOP,
writes **nothing**, and sends **no** SIGKILL. This is the non-destructive
rehearsal used by the host acceptance (§13, step 0).

---

## 12. Policy changes (`tw_policy.h`)

Keep `tw_policy_destroy_scope` and `tw_policy_pid_match` untouched. Add/replace:

```c
/* Nuke trigger: run STOP->SCRUB->KILL exactly once, only when an out-of-tree
 * OR unsigned module is loading and the operator armed PIDs. */
struct tw_nuke_in {
    bool module_load_flagged;   /* mod->taints has OOT or UNSIGNED bit */
    bool pid_armed;
    bool already_nuked;
};
static inline bool tw_policy_nuke(const struct tw_nuke_in *in)
{
    return in->module_load_flagged && in->pid_armed && !in->already_nuked;
}

/* Critical-PID refuse list, identical at arm time and kill time. */
struct tw_guard_in {
    bool tgid_le_one;
    bool kernel_thread;
    bool no_mm;
    bool operator_ancestor;
    bool critical_comm;
};
static inline bool tw_policy_nuke_refuse(const struct tw_guard_in *in)
{
    return in->tgid_le_one || in->kernel_thread || in->no_mm ||
           in->operator_ancestor || in->critical_comm;
}
```

The removed policy helpers `tw_policy_sanitize_copy`, `tw_policy_layer_redact`,
`tw_policy_fill_class`, `tw_bytes_all_zero`, `enum tw_fill_class` (§3) are
deleted; `tw_policy_nuke`'s old `acquisition_confirmed` input is replaced by
`module_load_flagged`.

---

## 13. Verification acceptance (host, `df-proj`, Electrum wallet)

Environment: `df-proj`, kernel `7.0.0-1014-gcp`, Electrum 4.8.4 wallet with the
recorded anchors (password, seed/`getseed`, address, `zprv`/`lightning_xprv`).
Anchor set and recovery method per `results/2026-11-28-electrum-control/` and
`STATE.md §3a`.

| # | Criterion | Pass condition |
|---|---|---|
| V0 | Dry-run rehearsal | with `nuke_dry_run=1` and `pid_register=<T>`, the kernel prints `nuke dry-run: would scrub N pages (pid T)` with `N >= 1`, and the daemon **stays alive** (`/proc/T` exists) |
| V1 | Daemon killed | after a real trigger, `/proc/<T>` does not exist |
| V2 | Scrub observed | kernel prints `nuke scrubbed N pages (pid T)` with `N >= 1` |
| V3 | Anchor absence on anon carriers | a second LiME dump (post-nuke) has **zero occurrences of each anchor** on daemon-mapped **anonymous** pages |
| V4 | Declared limit, never a pass | any anchor still recoverable from a **file-backed** carrier (page-cache, mmap'd file, JSON-RPC buffers) is recorded in `result.md` as a declared limit; V3's "pass" is valid only for anonymous carriers |

The trigger for V1–V4 is a real collector-module load (out-of-tree/unsigned)
while `pid_register` is armed, matching §9. V0–V4 must each cite a run directory
under `ja-poc/results/` per `ja-poc/AGENTS.md`; a missing `result.md` is not a
pass.

---

## 14. Out of scope / non-goals

- No change to the observe/attribute/confirm detection layer (§8) beyond
  removing the deceive response it gated.
- No change to `poison`, `keep_bytes`, `junk_random`, `loud`, `conceal`,
  `block_traces`, `block_modules` semantics.
- No change to the read-path poison/block responses (they are containment, not
  deceive, and are explicitly kept untouched).
- No Layer 2 (all-user) work, no persistence, no report/video/doc edits.
- This contract does not itself edit code; it is the frozen spec the
  implementation/verification tasks execute against.
- THP tail pages and COW'd children surviving the wipe remain known residuals
  of the existing nuke walk (recorded, not fixed here unless V3 fails).

---

## 15. Parameter table after the fix

Removed: `deceive`, `redact`, `plausible`, `scrub`, `value_register`, `kreg`,
`scrub_register`.

Kept: `poison`, `keep_bytes`, `junk_random`, `loud`, `conceal`, `block_traces`,
`block_modules`, `pid_register`.

Added: `nuke_dry_run` (bool, `0644`, default 0).

Net: 9 parameters (was 15).
