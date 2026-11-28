# DESIGN-UNIVERSAL — actionable summary

Status: design recommendation (2026-11-28). Full writeup:
[`research/universal-architecture.md`](../research/universal-architecture.md).
This file is the short version the implementer and the user read.

## The question

> 00ps should work universally for ANY app that writes sensitive data in user
> space (deceive + destroy) and kernel space (deceive), not just tuned tests.

## The one-sentence answer

> **Universality is *region* coverage, not *secret* detection.** The module
> cannot know which bytes of an arbitrary binary are "sensitive"; it can
> withhold a whole **region** the operator names — a process, or all of user
> space. Name the process, hide all of it: that is the "any app" answer.

## The layered design

| Layer | Operator supplies | What is withheld | Deceive | Destroy | Build |
|---|---|---|---|---|---|
| **0 — value** | bytes (`value_register`) or address (`scrub_register`/`kreg`) | the named value/page | keep | keep (`scrub=1`) | shipped |
| **1 — process** | **PID / comm** | every resident private page of that process | **build first** | opt-in, quiesce-gated | NEW |
| **2 — all-user** | a flag (`redact_all_user_anon=1`) | every anonymous user page | behind a flag | reject | escalation |
| **kernel** | a named secret (via kprobe) | that secret's page(s) | keep targeted | never | targeted only |

- **Layer 1 deceive** (`pid_register <pid>`) is the recommended first build. It
  needs only the process name — no bytes, no address, no recompile, no
  `LD_PRELOAD` — so it works for a closed-source binary whose secret the
  operator never sees.
- **Layer 2** is ~10 lines on top (a flag around the already-safe `PageAnon`
  gate). It is overt: max coverage, 1/10 stealth.
- **Kernel deceive stays targeted** (keyring `user` key → `kreg`, WireGuard,
  LUKS). Blanket kernel redaction is a non-goal: kernel pages are never
  `PageAnon`, redacting them destroys the dump's own structures, is
  self-referential, and is trivially detectable.

## Why Layer 1 deceive first

1. It is the **direct** answer to "any app" — name the process, withhold all
   its pages.
2. It **reuses the shipped hot path** (a `tw_fill_masked(dst,dst,good,seed)`
   call in the copy hook); only the registration-time PTE walk is new.
3. Best **coverage/stealth trade** for the new capability (4/10 coverage vs
   value-only's 2/10, while leaving the kernel parseable).
4. It **generalizes the planned** Phase-2 Tor-PID/ssh-agent work.

Layer 1 **destroy** is a separate, later, opt-in risk class: overwriting a live
process's private pages crashes/corrupts it. The honest contract is
*"best-effort private-anon wipe of a process the operator is prepared to
lose"*, deferred to a workqueue, run once, with a 12-rule scope filter.

## Implementation (ordered)

**Phase 1 — Layer 1 deceive.**
1. `pid_register` + `comm_register` setters (`module_param_cb`, 0200), mirroring
   `tw_scrub_register_set` (`tw_main.c:303`).
2. Pure policy additions to `tw_policy.h`: `enum tw_layer`, `struct
   tw_layer_in`, `tw_policy_layer_redact()`, `tw_policy_destroy_scope()`,
   `tw_policy_pid_match()` (full C in the research doc §8).
3. `struct tw_pid_set` (bounded PFN set + `spinlock` + owner `tgid`/`comm`/
   `start_boottime_ns`) beside `tw_scrub_reg` (`tw_main.c:258`).
4. Setter: `find_get_task_by_vpid` → `get_task_mm` → `mmap_read_lock` →
   `walk_page_range` collecting present-PTE **PFNs** → build set → unlock/drop.
5. In `tw_copy_return()`'s `redact` branch (`tw_main.c:2514`): compute `pfn`
   once, call `tw_policy_layer_redact()`, fill the copy when true.
6. `tw_exit()`: free the set, cancel re-walk, drop refs.
7. Unit-test the new pure predicates in `tests/test_policy.c`.

**Phase 2 — Layer 2 deceive.** Add `redact_all_user_anon` (0644, loudly
labelled); set `anon_user_page = PageAnon(pg) && !PageReserved(pg)` in the same
branch.

**Phase 3 — Layer 1 destroy (deferred).** Add `pid_destroy` (0200); on
`d.confirmed`, `schedule_work()` a one-pass scrub using `tw_policy_destroy_scope()`
+ `tw_fill_bytes()`. Never inline in the kretprobe.

**Phase 4 — kernel keyring kprobe.** One-time kretprobe on `user_instantiate` →
`kreg` (deceive-only).

## Policy fields to add (see research doc §8 for full C)

`tw_policy.h` gains, all pure and unit-testable: `enum tw_layer`
(`VALUE`/`PROCESS`/`ALL_USER`), `struct tw_layer_in`
(`layer`/`pid_in_set`/`anon_user_page`), `tw_policy_layer_redact()`,
`struct tw_destroy_in` + `tw_policy_destroy_scope()` (the 12-rule filter), and
`tw_policy_pid_match()` (the PID-recycle guard). `tw_main.c` stays the
observation/response layer and makes **no** layer decision.

## Test matrix (proves "unknown binary"; all future work, no run yet)

The decisive row: a fresh, uninstrumented binary holds a random secret in
private-anon memory; the operator runs only `pid_register <pid>`.

| # | Claim | Control | Deployed |
|---|---|---|---|
| T1 | L1 deceive, unknown binary | secret found in dump; process alive | secret absent; process still alive |
| T2 | L1 comm targeting | — | respawned instance also withheld |
| T3 | L1 staleness floor | — | forked child's copy survives (documented) |
| T4 | L1 destroy (opt-in) | live RAM holds secret | private anon scrubbed once (quiesce-gated) |
| T5 | L2 all-user anon | dump parses | `pslist`/`lsmod` run; every `dump_map` synthetic |
| T6 | kernel keyring (targeted) | dump contains key | dump absent; `keyctl print` still live |
| T7 | detection curve | — | L0 least-detectable → kernel structurally invalid |
| T8 | negative control | — | unregistered process's copy survives |

## Hard floors (state in the report, never violate)

- **Never "undetectable."** Detectability rises with coverage; L0 is least
  tampered, L2 is overt, kernel redaction is structurally invalid.
- **In-guest only.** Hypervisor snapshot / DMA / cold boot / kdump unaffected.
- **Destroy is incomplete and unsafe live.** Swap, shared/file-backed pages,
  child copies, earlier dumps survive; a running target can crash.
- **Layer 1 is a snapshot.** COW/fork/munmap/migration drift until re-walk.

## Open questions (ask the user)

1. Destroy posture: deceive-only, quiesce-then-destroy, or destroy-and-accept-
   death?
2. Is "any app" bounded to in-guest acquisition only?
3. Layer 1 freshness: timer re-walk, mmu-notifier, or both — and what
   staleness window is acceptable?
4. Acceptance target: ssh-agent shielded key, Tor onion key, or a fresh C2/drop
   service? Kernel: keyring `user` key?
5. Ship `redact_all_user_anon=1` as a real mode, or keep it research-only?
