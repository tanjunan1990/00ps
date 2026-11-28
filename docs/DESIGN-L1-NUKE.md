# DESIGN-L1-NUKE — the nuke-is-fine verdict and the Electrum L1 build plan

**Status:** design summary (2026-11-28). Full writeup:
[`research/l1-nuke-architecture.md`](../research/l1-nuke-architecture.md). This
file is the short version the implementer and the user read. No code changed, no
host touched; every score is a reasoned rubric judgment labelled
`[direct]`/`[inherited]`/`[future]`, and every test row is **future work**.

## The question

> Re-score L0 vs L1 once "nuking the app is fine", and turn that into the L1
> implementation plan for the Electrum demo.

## The one-sentence answer

> Under nuke-is-fine, **Layer 1 is the unqualified primary**: the one cell L1
> was losing (destroy) flips from a 2/10 safety liability to an 8/10
> live-erasure strength, and the one cell L0 was winning (stealth) stops being
> decisive because overtness is now acceptable. **L0 29 / L1 57** (was 32/49).

## Re-scored rubric (out of 70)

| Dimension | L0 | L1 | L1's label |
|---|---|---|---|
| (a) Robustness if found (self-leak) | 2 | 9 | `[inherited]` |
| (b) Coverage / universality | 3 | 8 | `[inherited]` |
| (c) Stealth against the dump | 8 | 4 | `[inherited]` (+ nuke dead-process tell, `[future]`) |
| (d) Effectiveness vs Electrum | 3 | **10** | `[future]` (was 9) |
| (e) Live-erasure capability | **4** | **8** | `[direct]` / `[future]` (was 7 / 2) |
| (f) Operational burden | 4 | 8 | `[inherited]` |
| (g) Threat-model fit | 5 | **10** | `[future]` (was 9) |
| **Total** | **29** | **57** | gap 28 (was 17) |

The only real change is cell (e): "destroy safety" is re-anchored to
"live-erasure capability" because safety is now irrelevant. L0 retains **no
decisive advantage** — stealth (c) is a non-goal under nuke-is-fine, and L0's
safe-destroy is now a *narrow* destroy, not a better one. L0 keeps only the
precision-instrument role and the fact that it is the sole shipped, measured
path today.

## The mechanism (compose, not compete)

- **Deceive** (synchronous, per copy): the dump never contains the secret.
- **Nuke** (asynchronous, whole process): live RAM is clean afterward.
- **Neither alone suffices** — LiME copies in real time, so a deferred scrub
  races the in-flight dump, and deceive alone leaves the secret in live RAM.

## Implementation plan (Electrum demo)

**`tw_policy.h` (pure predicates, append before `#endif`):**

1. `enum tw_layer` (`VALUE`/`PROCESS`/`ALL_USER`).
2. `struct tw_layer_in` + `tw_policy_layer_redact()` — deceive predicate.
3. `struct tw_destroy_in` + `tw_policy_destroy_scope()` — the 12-rule filter
   **with the R3 correction** (a COW'd private-file page is anon and in scope;
   the per-page `present_write && anon && mapcount_one` tests select it).
4. `tw_policy_pid_match()` — PID-recycle guard.
5. `struct tw_nuke_in` + `tw_policy_nuke()` — run the nuke once, only when
   `acquisition_confirmed && pid_armed && !already_nuked`.

**`tw_main.c`:**

1. `struct tw_pid_set` (sorted bounded `u64` PFN array + `spinlock` + owner
   `tgid`/`comm`/`start_boottime_ns` + `struct pid *` handle) beside
   `tw_scrub_reg` (`:258`).
2. `pid_register` setter (`module_param_cb`, `0200`), mirroring
   `tw_scrub_register_set` (`:303`): `find_get_task_by_vpid` → `get_task_mm` →
   `mmap_read_lock` → `walk_page_range` collecting present-PTE **PFNs** → build
   set → unlock/`mmput`/`put_task_struct`. `echo 0` clears.
3. Per-copy check in `tw_copy_return`'s `redact` branch (`:2514`): compute
   `pfn` once, fill `struct tw_layer_in`, and
   `if (tw_policy_layer_redact(&in)) poisoned += tw_fill_masked(args->dst, args->dst, good, tw_fill_seed_next())`.
4. **Nuke workqueue** triggered on `d.confirmed` (once, atomic-guarded):
   `kill_pid(pid, SIGSTOP, 1)` → verify stopped → `get_task_mm` →
   `mmap_read_lock` → `walk_page_range` applying `tw_policy_destroy_scope` +
   `get_page`/`kmap_local_page`/`tw_fill_bytes`/`kunmap_local`/`put_page` →
   `mmap_read_unlock`/`mmput` → `kill_pid(pid, SIGKILL, 1)`. Never inline in
   the kretprobe.
5. `tw_exit` (`:3191`): flush/cancel the workqueue, free the PFN array,
   `put_pid`, clear `armed`.

**Build order:** policy predicates → deceive leg (items 1–3) → nuke leg
(items 4–5) → `comm_register` (later).

## Test matrix (control vs deployed; all `[future]`)

| # | Claim | Control | Deployed |
|---|---|---|---|
| N1 | arm | — | `pid_register` returns 0; PFN set populated |
| N2 | control recovery | analyst recovers on-chain `zprv` + `lightning_xprv` + `zpub` | baseline established |
| N3 | deceive | dump has six secrets | **dump has 0 daemon pages**, container valid, `sha256` matches |
| N4 | nuke | second dump still finds secret; process alive | process STOP→SCRUB→KILL; live RAM + freed frames = filler; process dead |
| N5 | negative control | — | unregistered process's secret survives |
| N6 | floor — fork child | — | child's COW copy survives (documented) |
| N7 | floor — THP | — | THP page survives (v1 gap) |

The decisive pair is **N3 + N4**: deceive proves the dump is clean, nuke proves
live RAM is clean afterward.

## Hard floors (state in the report, never violate)

- **Never "undetectable."** The hollow dump *and the dead process* are visible.
- **In-guest only.** Hypervisor / DMA / cold boot / kdump unaffected.
- **Destroy is incomplete.** Fork children, THP (v1), shared/file-backed pages,
  non-resident pages, swap, and earlier dumps survive.
- **The app dies by design.** `SIGSTOP → SCRUB → SIGKILL`; that is the point.
- **Layer 1 is a snapshot.** COW/fork/munmap/migration drift until re-walk.
