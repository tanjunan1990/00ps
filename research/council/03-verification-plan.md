# 03 — Verification plan: universal, default destroy-only

**Status:** plan only (2026-11-29). No code changed, no host run. Tree `8950f6d`
(nuke-only). Labels: **[direct]**, **[reasoned]**, **[future]**.

## 1. What current evidence supports — and does not

**[direct]** One GCP destroy run exists (operator brief, unarchived): Electrum
PID registered, LiME load triggered STOP/scrub/KILL, 15,911 pages, and a
*second* dump had 0 occurrences of the five anchors. **It is not in `results/`**
— no nuke/scrub record or “15,911” in the tree, and the **triggering dump’s
scan does not exist**.

**[reasoned] Supported, only this:** “on one boot, a LiME load killed the
registered PID, scrubbed 15,911 pages, and one later dump was anchor-free.”
Unsupported: universality (no AVML/gcore/PVM/`/dev/mem`/eBPF/ioctl attempt);
triggering-dump leak; the `poison=0` default (nuke-only keeps `poison=1`);
one-shot, false positives, stability, race. **[direct]** The 2026-11-26 sweep
contradicts universality: LEMON, emd and Linpmem returned real bytes with the
sensor loaded. **[inherited]** “2 of 3 LiME runs leaked” is a source comment.

## 2. Experiment matrix

| Case | Route | Trigger under test | Expected [reasoned] |
|---|---|---|---|
| `P-LIME-MOD` | LiME disk | module load (taint) | fires in `load_module`, before LiME `init`; beat plausible |
| `P-AVML-KCORE` | AVML `/proc/kcore` | channel open (`nuke_on_channel_open=1`, GCP patch, [future]) | wins only if STOP+scrub beats AVML’s first target-page read |
| `P-GCORE` | gcore `/proc/pid/mem` | `ptrace` attach / mem-open | attach precedes any PEEK; the kill must beat the first read |
| `P-PVM` | `process_vm_readv` | syscall entry | first `readv` of a secret page is irrecoverable |
| `P-DEVMEM` | `/dev/mem`, `/dev/fmem` | none today | **gap**, expected fail |
| `P-EBPF` | LEMON, emd | `bpf()` load (proposed) | map bytes outlive the loader |
| `P-IOCTL` | Linpmem `/dev/pmem` | `unlocked_ioctl` (proposed) | **gap**; generic ioctl trigger has unbounded FPs |

Per case: `C-<case>` sensor unloaded (scan validity, ground truth), `C-DRY`
`nuke_dry_run=1` (count N, target alive, fully real reference dump), posture
arms `poison=0` (proposal) and `poison=1` (comparator). Each case also runs
benign openers (backup, `gdb -p`, monitoring, `dd` of an ordinary file) with the
target armed, grading **false positives**.

## 3. Per-run criteria (expectations written before the run)

| # | Criterion | Pass condition |
|---|---|---|
| V0 | dry-run | `nuke dry-run: would scrub N pages (pid T)`, N ≥ 1, `/proc/T` exists |
| V1 | target killed | `/proc/T` gone ≤ 2 s after trigger |
| V2 | scrub + timing | `nuke scrubbed N pages`, N ±10 % of V0; **time-to-scrub** = t(scrubbed) − t(scheduling) |
| V3 | **triggering** dump | per anchor: count, carrier, PFNs, leak fraction (§4) — never assumed 0 |
| V4 | post-nuke dump | 0 per anchor on scrubbed **anon** carriers; page-cache, THP, `mapcount>1` survivors recorded separately, never folded |
| V5 | leak fraction | `f = f_pre + f_race` per §4, with N and CI |
| V6 | false positives | 0 kills across the benign set; any kill fails, opener named |
| V7 | stability + one-shot | no oops/WARN, no extra taint, SSH alive; exactly **one** nuke per load; second load → no second nuke; re-registered PID not nuked |

**Destroy-only cannot pass V3 with 0** where a read precedes the trigger. The
honest headline is V4 plus measured V5; a triggering dump containing an anchor
fails “acquisition contained”.

## 4. Race measurement (concrete)

**Markers.** One unique 32-byte token per 4 KiB page in the target’s private
anon heap (N pages, `mlock`ed), plus the real Electrum daemon; per-page tokens
localise presence to one PFN, anchors cannot.

**Freeze.** `SIGSTOP`; snapshot `/proc/T/pagemap` + `smaps` → virtual→PFN and
in-scope sets (PFNs valid only under STOP, CAP_SYS_ADMIN), cross-checked against
the dry-run dump.

**R0 reference:** `nuke_dry_run=1` LiME dump → fully real image; token file
offset → PFN via LiME’s segment table (inventory, confirms N). **R1
triggering:** `nuke_dry_run=0`, same state. **R2 post-nuke:** immediate second
LiME load; one-shot spent.

**Timeline.** printk timestamps give `T_s` (`scheduling nuke`) and `T_e`
(`nuke scrubbed`); `timing.txt` gives `T_0`, size and wall time; the unloaded
control gives `r`. Exact copy times: `ftrace` kprobe on `copy_mc_to_kernel`
over a **bounded PFN window** (target ±64 MiB) — thousands of events, not
2.1 M.

**Attribution, per token:**

| Observation | Attribution |
|---|---|
| present in R1, PFN < `F = r·(T_s − T_0)` | pre-wipe capture (`f_pre`), deterministic leak |
| present in R1, PFN > F, copy time `(p−T_0)/r < T_e` | race win (`f_race`) |
| absent in R1 | scrubbed before copy |
| present R1 and R2, outside pre-scan in-scope set | out-of-scope carrier — declared limit, not a race loss |
| token in R2 at a different PFN, or at a PFN scrubbed in R1 | reuse / write-after-scrub residue (`BUG-3`), not capture |

`F` answers “how much the collector captured before the wipe”, in pages and % of
RAM; per-PFN presence must be monotone around `F` or the model is rejected.
Report `f_pre`, `f_race`, `f`, time-to-scrub.

## 5. Sample sizes

Fresh boot per run (one-shot; GCP restart varies canary/PFN placement). 3 runs
per non-headline cell; 5 for LiME/AVML/gcore/PVM; **20 fresh boots** for the
LiME leak fraction and canary-PFN distribution, as mean + exact
(Clopper–Pearson) CI; 59 boots only for a ≤5 % bound. 20 trials per
benign-opener cell (0 kills ⇒ ≤14 % FP at 95 %); controls n = 3. No pooling:
one nonzero anchor in R1 fails containment.

## 6. Results layout and `result.md` fields

```
results/2026-12-<dd>-destroy-only/
  env.txt  session.txt
  P-LIME-MOD/01/  cmd.txt dmesg.txt hashes.txt timing.txt host-stability.txt
                 scan/  result.md
  .../02, 03 ...     # never overwrite; failures stay
```

`result.md`: **expected** (from the matrix, before the run), **observed**,
**verdict** `pass|fail|skip`; posture (commit, `poison`, `nuke_dry_run`, trigger
patch); anchor table (anchor, R1, R2, carrier, PFNs); nuke record (`T_s`, `T_e`,
N, V1/V2, time-to-scrub); race block (`F`, `f_pre`, `f_race`, reuse); controls;
declared limits; deviations. `env.txt`: uname, taint, params, tool versions,
HEAD, instance id; images stay out of git (path, size, SHA-256). `INDEX.md`
gains one row per case.

## 7. Claims the evidence will and will not support

**[future]** “Universal destroy-only across seven collectors” is expected
**false**: three routes have no trigger; a PVM first read is irrecoverable by
construction. **[reasoned]** Only `P-LIME-MOD` fires before the collector can
read anything; channel-open (AVML) or attach (gcore) wins only if STOP+scrub
completes before the first target-page read — a measurement, not an assumption.
**[direct]** Current evidence supports “one later dump was clean after one
LiME-triggered nuke”; nothing about the triggering dump, other collectors,
defaults or universality. **[future]** The report may claim “post-nuke dump
clean, triggering leak `f` measured on route X, n runs” only once those
directories exist.
