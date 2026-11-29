# Destroy-only race — can the analyst still get the data if DECEIVE is dropped?

**Status:** research only (no code changed, no host touched). **Date:** 2026-11-29.
**Author:** reviewer (reviewer-race, task t1-race). Grounds every claim in the
shipped code (`tw_main.c`, `tw_canary.c`, `tw_canary.h`, `tw_fill.h`,
`tw_policy.h`) and the research corpus
([`l1-nuke-destroy.md`](l1-nuke-destroy.md),
[`l1-nuke-architecture.md`](l1-nuke-architecture.md),
[`docs/DESIGN-L1-NUKE.md`](../docs/DESIGN-L1-NUKE.md), plus the review
findings [`l1-hook-nuke-review.md`](l1-hook-nuke-review.md),
[`l1-gup-review.md`](l1-gup-review.md), [`l1-root-cause.md`](l1-root-cause.md)).

**Question evaluated:** the user proposes dropping DECEIVE entirely and keeping
only DESTROY — on a confirmed acquisition, scrub the registered process's
private pages and kill it, with no redaction of the dump copies. Can the
analyst still get the data? What leaks into the in-flight dump, and is
destroy-only deterministic?

**Evidence discipline:** no number in this document is a new lab measurement.
Every quantity is an **analytic estimate** from stated parameters (host size,
LiME rate, fill cost) and is labelled `[analytic]`; anything that needs a host
run is listed as **future work** per [AGENTS.md](../AGENTS.md). The one
measured datum quoted (`2 of 3 LiME runs leaked`, `tw_canary.h:29-31`) is
inherited from the code itself and labelled `[inherited]`.

---

## 0. TL;DR

**No. Destroy-only does not withhold the data. The analyst gets the secret with
high probability, and a minimally competent analyst gets it deterministically.**

| Question | Verdict |
|---|---|
| (1) Trigger timing — when does the destroy even start? | Only when the **canary content** is seen (`d.confirmed`), i.e. when LiME's sweep reaches the canary PFN. That PFN is a placement accident; on the 8.6 GB lab host it sits in ZONE_NORMAL (≥ 4 GB), so **~47–100 % of the dump (expected ≈ 73 %) is copied before the trigger** — including, in expectation, ≈ 73 % of the target's pages. The visible build *prints the canary address to dmesg* (`tw_canary.c:46-48`), so the analyst can exclude that PFN and the trigger never fires at all. |
| (2) The race — how much leaks after the trigger? | The nuke is a deferred workqueue walk, not a synchronous per-copy action. Scrub throughput (plausible filler, `tw_fill.h`) is ~30–100 K pages/s, the same order as LiME's 25–40 K pages/s, so the window is **~0.4–2 s** for an Electrum-sized daemon — LiME copies ~10–80 K pages in it. Expected additional leak ≈ **1–7 % of the target's pages**, plus **everything below the canary (≈ 73 %)**. Total expected leak of dump #1 ≈ **74 %** of the target's in-scope pages; probability at least one of the six secret-bearing pages leaks ≈ **99.9 %** (best-case placement model still ≈ 12–40 %). |
| (3) One-shot — is the first-dump leak the only exposure? | **No.** Dump #2 is clean only for exactly the pages the scope filter scrubbed *and* whose STOP had taken effect *and* that were not re-written afterwards. THP pages (R11 skip), fork-sibling copies (`mapcount ≥ 2`), the wallet file's page-cache pages (ciphertext + decryptable with the in-dump password), `BUG-3`'s write-after-scrub residues, and one-nuke-per-load semantics all survive into later dumps. |
| Deterministic? | **No.** The outcome is a deterministic function of (canary PFN, target PFNs, VMA order, scheduling), but all of those are allocator/timing accidents. It is a lottery whose expected loss is ~74 % and whose tail is 100 %. |

**Headline: destroy-only is a lottery with a ~74 % expected leak and a ~100 %
tail; and in the shipped visible build the analyst can read the canary's
address out of dmesg and dump two regions around it, which disables the
trigger — destroy never runs, the dump is 100 % real.**

---

## 1. Configuration reality first: "drop deceive" is not a parameter flip

`tw_copy_return()` begins with

```c
if (!deceive || !args->dst)          /* tw_main.c:2949-2950 */
    return 0;
```

The **entire** copy handler — the canary scan, `d.confirmed`, and the nuke
trigger (`tw_main.c:2985-2997`) — is inside the deceive gate. With
`deceive=0`, the kretprobe fires and returns immediately: **no confirmation,
no nuke, ever**. Destroy-only therefore cannot be reached by configuration in
the shipped build; it requires re-plumbing the hook so the scan + nuke trigger
run while the destination rewrites (`tw_rewrite`, `tw_fill_masked`) do not.
This document evaluates that re-plumbed design (scan + trigger + nuke, no
rewrite), and calls out where the current code would behave worse.

Two further couplings matter:

- The nuke trigger is **content-gated**: `tw_policy_nuke()` requires
  `acquisition_confirmed` (`tw_policy.h:623-626`), and `tw_policy_decide()`
  sets `confirmed` only for `content == TW_CONTENT_PRESENT`
  (`tw_policy.h:495-499`). Destroy-only keeps the content gate by default —
  this is the whole of the trigger-timing problem.
- The trigger exists **only in the copy hook**. The export-boundary hook
  `tw_pre_kernel_write` also computes `d` (`tw_main.c:2835`) but never queues
  the nuke. A collector whose pages arrive at `kernel_write` without
  `copy_mc_to_kernel` (or whose copies run in a kworker — the handler bails on
  `task_kind != TW_TASK_USER` at `tw_main.c:2959`) is never nuked.

---

## 2. The two leak windows, defined against the code

**Window A — pre-trigger (late trigger).** LiME copies frames in physical
order; the nuke is queued only when the copy hook scans a page carrying the
32-byte canary (`tw_copy_return`, scan at `:2970-2981`, trigger at
`:2985-2997`). Every frame LiME copied before the canary frame is already
hashed/written — the nuke scrubs the *source* page after the *copy* exists, and
a source scrub does not un-write LiME's copy (`l1-nuke-destroy.md` §4.1). Pages
below the canary PFN leak with probability 1.

**Window B — post-trigger (the race).** At the trigger, the kretprobe does
`atomic_cmpxchg(&tw_nuked, 0, 1)` + `queue_work(tw_nuke_wq, …)`
(`:2994-2996`). The work item `tw_nuke_run` (`:927-979`) then: sends
`SIGSTOP` (fire-and-forget — `BUG-3`, it is never waited for, `:941-944`),
walks every VMA of the target's mm, and scrubs pages passing
`tw_policy_destroy_scope` (present, writable, anon, `mapcount == 1`, non-THP)
with `kmap_local_page` + `tw_fill_bytes(PAGE_SIZE, …)` (`tw_nuke_range`,
`:654-659`), then sends `SIGKILL` (`:971-974`). While this runs, LiME keeps
copying at its full rate. A target page leaks iff its **copy time < its scrub
time**.

### 2.1 Parameters (the host the docs describe)

| Symbol | Value | Basis |
|---|---|---|
| `M` | ≈ 2.1 M pages (8.6 GB) | `~8.6 GB write, 50–90 s`, size ≈ MemTotal — `research/control-demo-plan.md:63` `[inherited]` |
| `r` | 25–40 K pages/s | 2.1 M pages / 50–90 s = 23–42 K/s; matches the task's stated range `[analytic]` |
| `N` | target's in-scope pages ≈ 12.8 K–128 K (50–500 MB private anon) | Electrum daemon RSS is unmeasured; 50 MiB ≈ 12,800 PTEs per `research/universal-deceive.md:273-274` `[analytic, parameterized]` |
| `q_C` | canary PFN quantile ∈ [0.47, 1.0], E ≈ 0.73 | zone model below `[analytic]` |
| `s` | scrub rate ≈ 30–100 K pages/s | fill-cost estimate §4.1 `[analytic]` |
| `T_q` | queue-to-worker latency ≈ 0.1–1 ms | workqueue wakeup, system scheduling `[analytic]` |

---

## 3. (1) TRIGGER TIMING — the pre-trigger leak, quantified

### 3.1 Where the canary actually sits

`tw_canary_init()` allocates the marker with `__get_free_page(GFP_KERNEL |
__GFP_ZERO)` in a back-to-back loop of `TW_CANARY_PAGES = 64`
(`tw_canary.c:32-39`; `tw_canary.h:32`). Three facts follow:

1. **ZONE model.** On x86_64, `GFP_KERNEL` (no `__GFP_DMA32`) is served from
   ZONE_NORMAL first — physical addresses **above the 4 GB DMA32 boundary** —
   with DMA32/DMA only as fallback under exhaustion. On the 8.6 GB lab host,
   ZONE_NORMAL spans 4–8.6 GB, so the canary PFN quantile is
   `q_C ∈ [0.47, 1.0]`, expected ≈ **0.73** `[analytic; measurement is future
   work F1]`. The module even *prints* the address at load:
   `tripwire: canary planted at %px …` (`tw_canary.c:46-48`, suppressed only
   by `conceal=1`).
2. **Cluster, not 64 tickets.** The 64 pages are allocated back-to-back from
   the per-CPU pagesets, so they form one tight cluster — the comment's claim
   that "sixty-four pages make the first hit arrive much earlier"
   (`tw_canary.h:30-31`) does not follow from the allocation pattern unless
   the pages happen to scatter. Treating them as 64 independent uniform
   samples (first-hit quantile ≈ 1/65 ≈ 1.5 %) is the *best case* for the
   operator, not the expected case `[analytic; future work F1]`.
3. **A second marker location exists.** The magic also lives in the module's
   own `.bss` (`tw_can.magic`), copied by LiME as ordinary RAM
   (`tw_main.c:1073-1095` comment). The trigger is the **first of these frames
   in dump order** — another allocator accident with the same zone property.

### 3.2 The pre-trigger leak

If the target's pages are spread roughly uniformly over physical RAM (true of
a long-running daemon), the **fraction of target pages below the canary is
`q_C`**, and every one of them leaks with probability 1 — the copy already
happened, the scrub scrubs the source, the dump keeps the copy.

| Model of canary placement | `q_C` range | E[pre-trigger leak] | Dump copied before trigger |
|---|---|---|---|
| ZONE_NORMAL, cluster (expected) | 0.47–1.0 | **≈ 73 %** | E ≈ 1.53 M pages ≈ **38–61 s** of the 50–90 s dump |
| ZONE_NORMAL, best placement | 0.47 | ≈ 47 % | ≈ 1.0 M pages ≈ 24–40 s |
| ZONE_NORMAL, tail (`q_C > 0.95`) | — | > 95 % | P(`q_C` > 0.95) ≈ 9 %; P(> 0.9) ≈ 19 % |
| 64 independent samples (best case, contradicts allocation) | ≈ 0.015 | ≈ 1.5 % | ≈ 32 K pages ≈ 0.8–1.3 s |

For an Electrum-sized target (`N` = 25–100 K in-scope pages) the expected
pre-trigger leak is **≈ 18–73 K target pages** (≈ 47 s of copying at 32 K/s).
The inherited measurement agrees: with one canary page, 2 of 3 LiME runs
leaked a secret whose pages sat earlier (`tw_canary.h:29-31`) `[inherited]`.

### 3.3 The analyst does not even need the lottery: the trigger is disclosed

In the default (visible) build the canary's virtual address is printed to
dmesg at load (`tw_canary.c:46-48`). The analyst is root and reads dmesg,
converts the address to a PFN (direct-map arithmetic), and runs LiME with
`start`/`end` ranges in two passes: `[0, canary)` and `(canary, top]`.
Neither pass copies the canary → `d.confirmed` never fires → **the nuke never
runs and both dumps are 100 % real**. The same works against the `.bss` marker
copy, whose address root reads from `/proc/kallsyms` (the visible build also
lists the module there). A region-limited dump is already named as a live
threat in `research/l1-root-cause.md:393`. Under `conceal=1` this specific
vector closes, but the placement lottery of §3.2 remains unchanged.

**Net for (1):** the content gate converts "detect the acquisition" into
"detect the acquisition at an undisclosed-able, randomly-placed page". In
expectation the destroy starts ~73 % of the way through the dump, after the
majority of the target's pages have already been persisted. This is not a
small residual — it is the dominant leak.

### 3.4 Can the trigger be earlier? Yes — two options, each buying the race a different price

**Option A — PFN-set trigger (first copy whose PFN is in the target set).**
The membership machinery already exists: `tw_pid_set_contains()`
(`tw_main.c:703-725`) runs in the copy hook's redact branch (`:3014-3028`).
Triggering the nuke on the first `pid_in_set` hit instead of on `d.confirmed`
changes the trigger point from the canary PFN to the **minimum target PFN**,
which for a well-spread `N`-page target is at expected quantile `1/(N+1)` —
for `N` = 50 K, ≈ 42 pages into the dump instead of ≈ 1.53 M. The pre-trigger
leak drops from ≈ 73 % to ≈ **0** (by construction no target page is copied
before the trigger). The remaining race leak ≈ 0.5–1.5 % (§4.3).

The cost is the false-positive trade the task asks about:

- `copy_mc_to_kernel()` is a generic machine-check-safe copy with in-tree
  users beyond LiME (pmem/DAX read paths) — `BUG-2` in
  `l1-hook-nuke-review.md:84-163` `[inherited]`. The predicate "PFN ∈ target
  set" cannot distinguish LiME from a legitimate caller copying a registered
  process's RAM page.
- For the **deceive** leg that meant silent buffer corruption, gated off by
  `redact=0`. For the **nuke** trigger the false positive is *destructive*: a
  legitimate page-sized copy of a target page — by any in-tree or third-party
  kernel code, at any time, with no acquisition happening — scrubs the app's
  private pages and SIGKILLs it. The in-tree callers copy device/DAX PFNs
  (never in the System-RAM target set), so today's realistic FP probability is
  low; but the consequence is the registered app's death as a self-DoS lever,
  and it fires on an unconfirmed heuristic.
- It also abandons content confirmation: `tw_policy_nuke`'s
  `acquisition_confirmed` conjunct must be rewritten (policy change), and the
  trigger can be spoofed by any kernel path the adversary can arrange.
- Mitigation: AND the trigger with a caller-identity gate — `a.owner ==
  TW_OWNER_MODULE && a.module == "lime"` (the attribution already resolved by
  `tw_attrib_owner()`, per `l1-root-cause.md:315-329`). That re-adds a
  false-negative: a renamed/repacked LiME (module name ≠ "lime") no longer
  triggers.

**Option B — module-load trigger (taint pre-arm).** The module notifier
already marks actors on any out-of-tree/unsigned module load
(`tw_main.c:3256-3261`). Promoting that signal to a nuke trigger starts the
STOP→SCRUB→KILL **before LiME copies a single page** — pre-trigger leak ≈ 0,
total expected leak = the race alone ≈ 0.5–1.5 %. The price: *any* OOT module
load (nvidia, lab fixtures, the operator's own tools) destroys the registered
app with no acquisition at all; it is a heuristic trigger, not a confirmation,
and it fails against already-loaded or in-tree collectors.

| Trigger | Fires at | E[pre-trigger leak of target] | False positive | False negative |
|---|---|---|---|---|
| canary content (current) | canary PFN, E ≈ 73 % through dump | **≈ 73 %** (47–100 %) | ≈ 0 (2⁻²⁵⁶/content per window) | region dump excluding canary; disclosed by dmesg print; kworker copier |
| first target-PFN copy (A) | min target PFN, E ≈ `1/(N+1)` | **≈ 0** | non-LiME `copy_mc_to_kernel` of a target page → app destroyed | caller-gate evasions; region dump excluding the target (nothing to leak from that dump, but no nuke) |
| OOT-module load (B) | before dump starts | **≈ 0** | any OOT module load → app destroyed | already-loaded/in-tree collectors; any non-module route |

**Net for the "earlier trigger" question:** yes, earlier triggers are
implementable in the existing hook points and they remove the placement
lottery, but they convert a content-confirmed (≈ zero-FP) destructive trigger
into a heuristic whose false positive is *destruction of the protected app*.
Under "nuke the app is fine" the operator may accept that — but it must be
recorded as a heuristic destroy, not an acquisition-confirmed one.

---

## 4. (2) THE RACE — what leaks after the trigger, quantified

### 4.1 The nuke is not milliseconds for an Electrum-sized target

The task's "(~ms)" holds only for a tiny target. The per-page cost is the
**plausible filler**, not a `memset`: `tw_fill_bytes` → `tw_fill_block` draws
per-run xorshift steps, pointer-shaped words, text runs and noise
(`tw_fill.h:130-171`), order 10 μs per 4 KiB page, plus `kmap_local_page` and
GUP overhead. Net scrub rate `s` ≈ **30–100 K pages/s** `[analytic; future
work F2]` — the *same order* as LiME's `r` = 25–40 K/s, so the scrub does not
blow past the dump. Worse, the walk is not a PTE walk: `tw_nuke_range` calls
`get_user_pages_remote(…, FOLL_WRITE | FOLL_FORCE, …)` (`tw_main.c:632-634`),
which **faults in** non-resident pages — swap-in/file-read/COW — `GUP-1`
blocker in `l1-gup-review.md:47-57` `[inherited]` — adding unbounded I/O to
the window.

Total time from trigger to the *last* in-scope page scrubbed:

```
T_nuke ≈ T_q (0.1–1 ms) + N / s
```

| N (in-scope pages) | T_nuke (resident, warm) | with fault-in I/O |
|---|---|---|
| 1 K (4 MB) | ≈ 10–30 ms | + I/O, unbounded |
| 12.8 K (50 MB) | ≈ 0.13–0.43 s | + I/O |
| 50 K (200 MB) | ≈ 0.5–1.7 s | + I/O (seconds) |
| 128 K (500 MB) | ≈ 1.3–4.3 s | + I/O (tens of seconds) |

(`SIGSTOP` adds no latency in the current code: it is sent and never waited
for — `BUG-3`, `l1-hook-nuke-review.md:259-277` — which instead breaks the
scrub's correctness, §5.)

### 4.2 How many target pages leak in the window

A target page whose PFN is above the canary is copied at time
`(p − C)/r` after the trigger and scrubbed at `T_q + k/s` (k = its index in
the VMA walk, order uncorrelated with PFN order). It leaks iff
`(p − C)/r < T_q + k/s`. In expectation (`k ≈ N/2`):

- average scrub-completion time for a random target page ≈
  `T_q + N/(2s)` ≈ **0.3–0.9 s** for `N` = 50 K;
- pages LiME copies in that window: `r · (T_q + N/2s)` ≈ **10–45 K pages**
  (at 25–40 K/s);
- the window covers `≈ 2–8 %` of the physical space above the canary
  (`M − C ≈ 0.27 M ≈ 570 K` pages at `q_C = 0.73`), so a specific target page
  above the canary leaks with probability ≈ **2–8 %**;
- expected target pages leaked in the race ≈ `(1 − q_C) · N · P` ≈
  **0.3–2 K pages** for `N` = 50 K (≈ 0.6–4 % of the set) `[analytic]`.

### 4.3 The secret's odds, all models

Let `K` = number of secret-bearing pages (the Electrum six secrets span order
5–20 pages of a 50–200 MB daemon `[analytic]`). Probability at least one
secret page leaks into dump #1: `P = 1 − (1 − p)^K`, with per-page
`p = q_C + (1 − q_C) · P_window`.

| Trigger / placement | per-page `p` | K = 5 | K = 20 |
|---|---|---|---|
| canary gate, ZONE expected (`q_C` = 0.73, window 2–8 %) | **≈ 0.74** | ≈ **99.9 %** | ≈ 100 % |
| canary gate, best ZONE placement (`q_C` = 0.47) | ≈ 0.48–0.50 | ≈ 96 % | ≈ 100 % |
| canary gate, best-case spread model (`q_C` ≈ 0.015) | ≈ 0.02–0.09 | ≈ 12–37 % | ≈ 41–83 % |
| PFN-set trigger (A) | ≈ 0.005–0.015 | ≈ 2.5–7 % | ≈ 10–26 % |
| module-load trigger (B) | ≈ 0.005–0.015 | ≈ 2.5–7 % | ≈ 10–26 % |

The inherited measurement is consistent with the expected model, not the best
case: 2 of 3 runs leaked with a single canary page (`tw_canary.h:29-31`).

**Net for (2):** the race adds ≈ 1–7 % to a pre-trigger leak that is already
≈ 73 % in expectation. The race is the *smaller* half of the leak, and it is
inherent to the deferred-workqueue design — the only synchronous moment in the
whole acquisition is the copy hook, and destroy-only deliberately does not act
there (`l1-nuke-destroy.md` §4.2's division of labor, with the deceive half
removed).

---

## 5. (3) ONE-SHOT — is the first-dump leak the only exposure? No.

"After the scrub the pages are gone, so a second dump is clean" is true only
for the exact pages the filter scrubbed, and only if nothing else touched
them. Enumerating what dump #2 (and the analyst's other options) still
contain:

1. **First-dump leak (dominant, quantified above).** The analyst's *first*
   dump already has ≈ 74 % of the target's in-scope pages (E), including the
   six secrets with ≈ 99.9 % probability. For a single-dump analyst, the game
   is already over.
2. **Trigger-disabled dumps leak 100 %.** A region-limited dump excluding the
   canary (§3.3) produces a fully real dump *and leaves the process alive* —
   the analyst can repeat it at leisure, because the nuke never fired.
3. **Out-of-scope pages survive every later dump.** The scope filter
   (`tw_policy_destroy_scope`, `tw_policy.h:593-604`) skips THP/compound
   pages (R11), `mapcount ≥ 2` sibling pages (R10 — every `fork()`ed child's
   copy), file page-cache and shared mappings (R9/R4). In the Electrum case
   the **page-cache copy of the wallet file survives the nuke entirely**:
   it is file-backed, never scrubbed, stays in page cache until reclaim, and
   is the exact ciphertext the runbook decrypts to the on-chain `zprv` with
   the in-dump password. Dump #2 (or #3) reads it.
4. **Write-after-scrub residues (BUG-3).** SIGSTOP is fire-and-forget
   (`tw_main.c:941-944`); the scrub can start while a thread is mid-write. A
   scrubbed page can be re-written with secret bytes afterwards; SIGKILL then
   frees those frames **with contents intact** (freeing does not zero —
   `l1-nuke-destroy.md` §2.3), so dump #2 reads the secret out of freed
   frames. "Second dump clean" is false even for in-scope pages when the
   stop never actually took effect.
5. **One nuke per module load.** `tw_nuked` is set once and never reset
   (`tw_main.c:2994-2996`, `:3523`; `OBS-1` in `l1-hook-nuke-review.md:41`).
   Re-registering a PID — the app restarted, or a different process — arms
   the (dropped) deceive set but a second confirmed acquisition **will not
   nuke again**. Destroy-only protects exactly one process, once, per load.
6. **No-trigger routes leak forever.** Copies from kworkers
   (`tw_main.c:2959`), collectors that write without `copy_mc_to_kernel`
   (export boundary never triggers the nuke, §1), and non-module collectors
   never fire the nuke; live RAM keeps the secret.
7. **Earlier dumps and out-of-guest routes.** Nuke is forward-only; anything
   acquired before (or via hypervisor/DMA/cold boot) is untouched
   (`l1-nuke-destroy.md` §5.2 floors 6).

So the first-dump leak is the *largest* exposure but not the only one: dump #2
is clean only in the narrowest reading — *the scrubbed-and-frozen-and-not-
rewritten subset of one process's private anon pages*. The keystore
ciphertext, fork children, THP, and any post-scrub re-write are all still in
later dumps.

---

## 6. Determinism — destroy-only is not deterministic, and why

For a *fixed* set of placements the outcome is a deterministic function:
the dump copies in PFN order, the scrub walks in VMA order, each target page
leaks iff copy-time < scrub-time. But every input to that function is an
accident:

1. **Canary PFN** — an allocator accident at load (ZONE_NORMAL, §3.1).
2. **Target PFN set** — the daemon's allocation history; drifts with
   COW/fork/migration (`l1-nuke-architecture.md` §6).
3. **Order correlation** — dump order is physical, scrub order is virtual;
   the two are uncorrelated, so the secret's survival depends on where its
   page sits in *both* orders.
4. **Workqueue scheduling** — `T_q`, CPU load, preemption; ms-to-ms variance.
5. **GUP fault-in I/O** — file reads during the walk, unbounded (`GUP-1`).
6. **Signal-delivery timing** — whether the target has actually stopped
   before each page is scrubbed (`BUG-3`).
7. **The tool's choices** — full dump vs region dump (trigger fires or
   doesn't), LiME vs non-module collector, dump rate, dump format.

The guarantee is therefore probabilistic with a **heavy-tailed, placement-
dependent distribution**: expected leak ≈ 74 % (zone model), floor ≈ 47 % in
the best placement, tail ≈ 100 % (canary above every target PFN, or trigger
disabled by region choice). No bound in the design caps the leak below ~47 %
on this host, because the trigger is content-gated and the canary cannot be
placed below the DMA32 boundary with `GFP_KERNEL`. That is the precise sense
in which destroy-only is **not deterministic**: per-run it is fixed, across
placements it is a lottery, and the house — the analyst — wins ~3 runs in 4.

The honest claim destroy-only could carry, and nothing more:

> After a confirmed full-RAM acquisition, the registered process's resident
> private-anon pages *that the scope filter reaches and that were not
> re-written after scrubbing* are filler in live RAM and the process is dead.
> The dump that triggered the response is expected to contain ~3/4 of those
> pages with their real contents, and everything the filter skips survives in
> every later dump.

---

## 7. Leak modes at a glance

| # | Leak mode | Quantity (expected) | Condition |
|---|---|---|---|
| L1 | pre-trigger dump leak | **≈ 73 %** of target pages (47–100 %) | canary PFN above the page (placement) |
| L2 | race-window dump leak | ≈ 1–7 % of target pages | copy before scrub (0.3–2 s window) |
| L3 | trigger-disabled dump | **100 %** | region dump excludes canary; dmesg discloses it (visible build) |
| L4 | no-trigger routes | **100 %** | kworker copier, no-copy collectors, `deceive=0` config as shipped |
| L5 | second-dump survivors | in-scope: 0; THP/siblings/page-cache: 100 % of those | filter floors; keystore ciphertext in page cache |
| L6 | write-after-scrub freed frames | per-page, non-zero | `BUG-3` STOP not waited |
| L7 | re-armed target never nuked again | 100 % | `tw_nuked` never reset |
| L8 | earlier dumps / out-of-guest | 100 % | nuke is forward-only, in-guest only |

**Answer to "can the analyst still get the data": yes.** L1+L2 alone put the
secret in the analyst's first dump with ≈ 99.9 % probability (six secrets,
expected model); L3 makes it deterministic; L5–L7 keep it available in every
later dump.

---

## 8. Future work (measurements needed — none of the above is a run)

| # | Measurement | What it would replace |
|---|---|---|
| F1 | print/record all 64 canary PFNs and the target's PFN set on the lab host; record the canary's dump offset in a control LiME run | the zone/cluster model of §3.1–3.2 (also settles whether 64 pages scatter or cluster) |
| F2 | time `tw_fill_bytes` for one 4 KiB page and a full `tw_nuke_run` on a sacrificial Electrum-sized target | the `s` ≈ 30–100 K pages/s estimate and the `T_nuke` table |
| F3 | one LiME run per trigger option (canary gate, PFN-set, module-load) on a rebootable instance, grading six planted secrets | the entire §3.2/§4.3 probability table — the decisive rows N3/N4-style per `docs/DESIGN-L1-NUKE.md` |
| F4 | region-limited dump excluding the disclosed canary PFN | L3's determinism claim |
| F5 | second dump after nuke, grepping the six secrets incl. page-cache keystore and a fork child | L5's survivors |

Until F1–F5 exist under `results/`, the numbers above are analytic bounds and
expectations, not measured results.

---

## 9. Sources

- Code: `tw_main.c` (`tw_copy_return` `:2937-3076`, deceive gate `:2949-2950`,
  scan `:2970-2981`, nuke trigger `:2985-2997`, redact branch `:3014-3028`,
  `tw_nuke_run` `:927-979`, STOP `:941-944`, GUP+fill `tw_nuke_range`
  `:632-659`, `tw_nuke_mm` `:668-680`, `tw_nuked` `:343/:3523`, module-notifier
  pre-arm `:3256-3261`, marker-in-.bss comment `:1073-1095`); `tw_canary.c`
  (plant `:32-39`, dmesg print `:46-48`); `tw_canary.h` (64 pages + measured
  2-of-3 note `:26-32`); `tw_fill.h` (`tw_fill_block`/`tw_fill_bytes`
  `:130-171`); `tw_policy.h` (`tw_policy_decide` `:495-499`, `tw_policy_nuke`
  `:623-626`, `tw_policy_destroy_scope` `:593-604`).
- Research/design: [`l1-nuke-destroy.md`](l1-nuke-destroy.md) (§4.1 race
  statement, §5.2 floors, §2.3 free-without-zero);
  [`l1-nuke-architecture.md`](l1-nuke-architecture.md) (trigger design
  `:330-343`, floors §6);
  [`docs/DESIGN-L1-NUKE.md`](../docs/DESIGN-L1-NUKE.md);
  [`l1-hook-nuke-review.md`](l1-hook-nuke-review.md) (`BUG-2` `:84-163`,
  `BUG-3` `:259-277`, `OBS-1` `:41`);
  [`l1-gup-review.md`](l1-gup-review.md) (`GUP-1` `:47-57`);
  [`l1-root-cause.md`](l1-root-cause.md) (region dump `:393`, caller-gate fix
  `:315-329`);
  [`universal-deceive.md`](universal-deceive.md) (§3.5 cost `:273-278`);
  [`control-demo-plan.md`](control-demo-plan.md) (8.6 GB / 50–90 s `:63`).
