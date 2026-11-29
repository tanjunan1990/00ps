# L1 "machine breaks" — host-log vs code correlation

**Status:** forensic review (2026-11-29). **Author:** reviewer-evidence (task t3).
**Scope:** correlate the GCP host evidence (TWDBG flood, reboot, missing L1 log
lines) with the shipped code and git history, rank the A/B/C hypotheses, and
give host-side disambiguation steps. **No host was touched** — this is analysis
over the reported evidence plus the tree in this checkout. Any host command
below is for the operator to run.

---

## 0. One-paragraph verdict

The evidence is consistent with **hypothesis A — a stale-build confound** — and
very hard to reconcile with a genuine L1 crash. The flood string
`TWDBG scrub PREFIX pfn=… off=… src=…` appears **nowhere** in the current source
and **nowhere in any committed history**, the flood's timestamp predates the L1
feature by about 5 hours, and the two L1 log lines that the current build *does*
print (`pid_register armed`, `nuke scrubbed`) are absent from `kern.log`. The
friend almost certainly loaded a `tripwire_lkm.ko` built from an in-progress
working tree that still carried a per-byte scrub `printk`, which flooded the
kernel ring buffer / serial console and wedged the box. **L1 is not the cause of
this breakage**, and there is no host evidence of an L1 bug at all. The one
honest caveat is that L1 is *unvalidated* on a host (no `results/` run exists),
so "no L1 bug" is "no evidence of one", not "proven none".

### Ranked likelihood

| Rank | Hypothesis | Likelihood | Basis |
|---|---|---|---|
| 1 | **A — stale/debug build; TWDBG printk flood hangs the box** | **≈ 95%** | Flood string is absent from source + all history; flood timestamp predates L1; missing L1 lines; classic printk-flood hang signature |
| 2 | **C — stale build explains *this* hang, L1 separately unvalidated/buggy** | ≈ 4% | Possible in principle; no evidence for the L1 half; L1 has no host run yet |
| 3 | **B — genuine L1 bug breaks the machine** | ≈ 1% | Flood fully explains the hang and predates L1; no L1 log lines to implicate it |

---

## 1. Evidence inventory

Reported from the GCP host (kernel `7.0.0-1014-gcp`):

1. **Reboot ~1h before evidence-taking** (uptime `1:02`) → in-dmesg crash state
   is gone; only persisted `/var/log/kern.log` survives.
2. **38 MB `kern.log`, tail = per-byte flood** of
   `TWDBG scrub PREFIX pfn=1726099 off=2121 src=ffff…` at
   `2026-11-28T09:15:46Z`, with **no entries after it until the reboot** — a
   classic printk-flood hang.
3. **No `pid_register armed` and no `nuke scrubbed` lines** anywhere in the log.
4. **Current `tw_main.c` has zero `TWDBG`/`tw_dbg`/`PREFIX`/`watch_pfn` residue.**

Verified in this checkout (direct evidence):

- `grep -nE 'TWDBG|tw_dbg|watch_pfn|scrub PREFIX|PREFIX pfn' .` → **no matches**
  anywhere in the tree (source, headers, tools, tests, docs).
- `git log --all -S"TWDBG" -- '*.c' '*.h'` → **empty**; same for `watch_pfn`,
  `scrub PREFIX`, and `off=` in `tw_main.c`. The debug string was **never
  committed** on any branch.
- The two L1 log strings **do** exist in the current build:
  - `tw_main.c:894` → `tripwire: pid_register armed %zu process(es), %zu pages`
  - `tw_main.c:967` → `tripwire: nuke scrubbed %zu pages (pid %d)`
  - `tw_main.c:3697-3699` → load-time manifest
    `tripwire: process targeting (L1): pid_register available (deceive + nuke on acquisition)`.
- `results/` has **no** `pid_register`/`nuke`/L1 run (grep empty); the L1
  design doc states every L1 test row is future work
  (`docs/DESIGN-L1-NUKE.md`).

---

## 2. Timeline correlation (the decisive fact)

All times in Asia/Singapore (UTC+8, the session/commit timezone), with UTC in
parentheses:

| Event | Time (+0800) | Time (UTC) |
|---|---|---|
| `feat(redact): value_register` (L0 value-scrub) | 2026-11-28 16:44:31 | 08:44:31 |
| **TWDBG flood in kern.log** | **2026-11-28 17:15:46** | **09:15:46** |
| `fix(value): page-boundary splits + stop scrubbing module's own pattern` | 2026-11-28 19:21:40 | 11:21:40 |
| `feat(L1): process targeting — pid_register arms deceive + nuke` (`c2e46a7`) | 2026-11-28 22:32:44 | 14:32:44 |
| `fix(L1): build on 7.0.0-gcp` (`c1c9ee7`, current HEAD) | 2026-11-28 22:50:24 | 14:50:24 |

Two consequences:

1. **The flood predates L1 by ~5h17m–5h35m.** At `09:15:46Z` the committed L1
   feature did not exist yet. A module loaded at flood time *cannot* have been an
   L1 build from this repo's history.
2. **The flood lands inside the L0 value-scrub development window.** The
   `scrub … PREFIX … off=… src=…` shape matches the *value-scrub* prefix/suffix
   edge matching (`tw_scrub_value` / `tw_value_edges` in the current tree, which
   do exactly prefix/suffix page-edge matching) — the very code being worked on
   between `16:44` (feat) and `19:21` (boundary-split fix). `TWDBG` is a debug
   macro the developer used in the working tree and removed before committing.

Interpretation: the friend loaded a `.ko` from an **in-progress working tree**
(carrying `TWDBG` scrub debug) rather than a clean build of a commit. The
"`TWDBG scrub PREFIX`" flood is an L0/D2 scrub-path debug print, **not** an L1
path. "Once L1 is armed and started, the machine breaks" is most plausibly a
**misattribution**: what actually broke the machine was loading the stale `.ko`,
whose scrub path flooded `printk` the moment an acquisition (or any matching
copy) ran.

---

## 3. Missing L1 log lines — what they mean

The current build prints three L1-touching lines that must appear in any real
L1 session:

1. Load-time manifest: `tripwire: process targeting (L1): pid_register available
   (deceive + nuke on acquisition)` (`tw_main.c:3697`).
2. On arming: `tripwire: pid_register armed N process(es), M pages`
   (`tw_main.c:894`) — `pr_info`, unconditional (except under `conceal=1`).
3. On a confirmed acquisition that triggers the nuke: `tripwire: nuke scrubbed M
   pages (pid N)` (`tw_main.c:967`).

None of these appear in `kern.log`. Under hypothesis B ("genuine L1 bug") the
operator *did* arm L1, so line 2 (and line 1, at load) would be present. Their
**total absence** is what A predicts: the loaded module predates the L1 feature
entirely, so it has no such code path to print from. (Line 3 alone would not be
conclusive — it requires a confirmed acquisition — but lines 1 and 2 are
load/arm-time and cannot be skipped.)

The reboot also explains why the crash info is gone: the flood was the *last*
thing on the old boot, and the machine came back on a fresh boot with a clean
ring buffer.

---

## 4. Code correlation — why the current tree cannot produce the flood

- **No `TWDBG`/`PREFIX`/`watch_pfn`** anywhere (verified by grep).
- The only `scrub`-path prints in the current tree are the rate-limited records
  `tripwire: scrub [attempt] … poisoned=… owner=…` (via `tw_record`, line 3043)
  and the one-shot `tripwire: scrub registered …` (line 401). Neither has the
  `TWDBG … PREFIX pfn= off= src=` shape, and `tw_record` is `pr_warn_ratelimited`
  for ordinary attempts — the opposite of a per-byte flood.
- The value-scrub (`tw_scrub_value`, lines 1189–1233) and edge matching
  (`tw_value_edges`, lines 1127–1153) are **printk-free**. A debug print
  inserted there and then removed before commit is exactly the artifact the
  flood string describes.
- Because the string is absent from **every** committed blob, the `.ko` that
  emitted it cannot be reproduced by `make` at any commit in this repo. It is a
  stale/working-tree artifact.

---

## 5. Is there a genuine L1 bug? (focused review, no host evidence)

I reviewed the L1 paths in the current HEAD for crash-grade defects. Findings
are labelled **unconfirmed** — nothing here is a measured host failure, and
none of it can explain the observed flood/hang.

- **Not a bug / correct:** GUP is called under `mmap_read_lock` with
  `locked == NULL` (`tw_pid_collect_mm`, `tw_nuke_range`), which is the
  "caller already holds mmap_lock" contract — no recursive-lock deadlock.
  `comm` copy uses `TW_COMM_LEN == 16 == TASK_COMM_LEN`, so no over-read. The
  nuke runs on a workqueue (process context), and the per-copy L1 redact only
  does a bsearch + spinlock + `tw_fill_masked` (atomic-safe).
- **Operational hazard (by design, not a crash):** `pid_register` + nuke does
  `SIGSTOP → SCRUB → SIGKILL` on the registered PIDs. Registering the wrong PID
  (own shell/sshd/PID 1) kills that process. This "breaks the machine" only in
  the user-visible sense, with **no kernel oops and no printk flood**.
- **Unquantified cost:** `tw_pid_collect_mm` pins every present page of every
  VMA up to a 1 GiB PFN cap (262144 pages). For a huge target this is a long
  stall at *arm* time — again no flood, no crash.
- **Honest gap:** L1 has **zero host runs** (`results/` grep empty). So "L1 is
  crash-free" is not established; the correct statement is "the observed
  breakage is not an L1 crash, and L1 remains unvalidated."

None of these could produce `TWDBG … PREFIX` — the string does not exist in
this build — so B is not supported by any evidence in hand.

---

## 6. Disambiguation steps (operator runs these on the host)

Run in order; each is cheap and decisive.

1. **Fingerprint every `tripwire_lkm.ko` on disk, and grep the binary for the
   debug string (the single most decisive check):**
   ```sh
   sudo find / -name 'tripwire_lkm.ko' 2>/dev/null
   strings /path/to/tripwire_lkm.ko | grep -aE 'TWDBG|PREFIX|watch_pfn'
   grep -ac TWDBG /path/to/tripwire_lkm.ko
   ```
   - `TWDBG` present in the `.ko` → **stale build confirmed** (the current
     source cannot emit it).
   - `TWDBG` absent but the file is old → compare against a fresh `make`.

2. **Compare the artifact against a fresh build of HEAD:**
   ```sh
   make clean && make
   modinfo tripwire_lkm.ko | grep -E 'srcversion|vermagic'
   modinfo /path/to/old/tripwire_lkm.ko | grep -E 'srcversion|vermagic'
   md5sum tripwire_lkm.ko /path/to/old/tripwire_lkm.ko
   ```
   Different `srcversion`/hash + `TWDBG` in the old file = the loaded module
   was not the current tree.

3. **Confirm which module was loaded at crash time.** `kern.log` already shows
   the flood; correlate the boot:
   ```sh
   grep -aE 'Linux version|BOOT_IMAGE' /var/log/kern.log | tail
   journalctl --list-boots
   sudo grep -aE 'tripwire|TWDBG|nuke|pid_register' /var/log/kern.log | tail -40
   ```
   Expect: `TWDBG` flood with **no** `pid_register armed` / `nuke scrubbed` /
   `process targeting (L1)` lines.

4. **Reproduce with the *current* build on a rebootable host** (GCP, so a hard
   hang is recoverable by instance reset). Lower console verbosity first so a
   stray flood cannot re-wedge the console, and watch `/proc/kmsg` live:
   ```sh
   sudo dmesg -n 1                          # keep console quiet
   sudo tail -f /proc/kmsg &                # (root; if dmesg_restrict allows)
   sudo insmod ./tripwire_lkm.ko
   sudo dmesg | tail -30                    # expect the capability manifest,
                                            # incl. "process targeting (L1): pid_register available"
   ```
   Then arm L1 against a throwaway target and run a LiME capture:
   ```sh
   echo 1234 | sudo tee /sys/module/tripwire_lkm/parameters/pid_register
   sudo dmesg | grep -E 'pid_register armed'     # MUST appear now
   # ... run LiME against the host ...
   sudo dmesg | grep -E 'nuke scrubbed|confirmed=1'
   ```
   Success criteria: the manifest and `pid_register armed` appear, **no
   `TWDBG`/`PREFIX` line appears**, and the box does not hang. This both
   disambiguates A-vs-B and is the first L1 host validation (currently a
   `[future]` gap — see §7).

5. **Isolate/hash the stale artifacts** so they are not re-loaded: check shell
   history and build dirs for old `.ko`s, and `md5sum`/`rm` the stale ones.

6. **If you must keep the flood-hang hypothesis airtight**, record the flood
   rate before reboot next time: the per-byte `TWDBG` lines are emitted by the
   *old* build only, so a rate check (`grep -c TWDBG /var/log/kern.log`) is a
   build fingerprint, not a timing artifact.

---

## 7. Evidence-discipline ledger

| Claim | Label | Basis |
|---|---|---|
| Current `tw_main.c`/tree has no `TWDBG`/`tw_dbg`/`PREFIX`/`watch_pfn` | `[direct]` | `grep` over the whole tree |
| `TWDBG`/`watch_pfn`/`scrub PREFIX`/`off=` never committed | `[direct]` | `git log --all -S…` over `*.c`/`*.h` empty |
| Current build prints `pid_register armed` / `nuke scrubbed` / L1 manifest | `[direct]` | `tw_main.c:894`, `:967`, `:3697-3699` |
| Flood string is an L0/D2 scrub-path debug, not an L1 path | `[reasoned]` | shape matches value-scrub prefix/edge code; string absent from source |
| Flood predates L1 | `[direct]` | timestamp vs commit dates (`c2e46a7`/`c1c9ee7`) |
| "A ≈95%, C ≈4%, B ≈1%" | `[reasoned]` | rubric over the evidence above |
| Loaded `.ko` was stale/debug (vs fresh HEAD) | `[future]` | needs step §6.1–§6.2 on the host |
| Current L1 build is crash-free on host | `[future]` | no `results/` L1 run exists |

No measurement here fabricates a host run; the host-side conclusions are
explicitly deferred to the operator (§6) and marked `[future]` where they are.
