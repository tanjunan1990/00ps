# 06 — AVML race leak: how much survives an allowed open?

**Status:** quantification + measurement design (2026-11-29). No code changed, no
host run. `[direct]` line-checked/measured elsewhere; `[reasoned]` analytic;
`[future]` needs a run under `results/`.

## 0. Answer

Allow-race is the right posture for AVML: triggering at the open moves the nuke
from ≈73 % through an 8.6 GB dump to t≈0. With AVML at ~200 MB/s (~46 K pages/s) and
the 15,911-page scrub at ~150 ms (~106 K pages/s), expected capture
is **≈0.2 % — ~30 pages (~0.12 MiB) of 15,911 — with
P(≥1 of six secret pages) ≈1 %**. Not zero: the tail is layout. If the target's
62 MiB sits in the first ~0.35 s of AVML's scan, 22–80 % of it is captured; and
any secret in a page the scope filter skips (THP, `mapcount>1`, page cache)
survives with probability 1.

## 1. Inputs and the model

| Symbol | Value | Basis |
|---|---|---|
| `M`, `T_d` | 2,096,205 pages (8,586,055,872 B), 42–50 s | size `[direct]`; duration unarchived `[direct/reasoned]` |
| `r` | ≈46 K pages/s (42–51 K) | 200 MB/s ÷ 4 KiB `[direct/reasoned]` |
| `N` | 15,911 pages (62 MiB) | GCP run `[direct/unarchived]` |
| `s` | ≈106 K pages/s | N / 150 ms `[reasoned; F2]` |
| `T_q`, `T_stop` | 0.1–1 ms, 0–200 ms (bound) | queue latency `[reasoned]`; STOP bound `[direct: tw_main.c:544-645]` |
| `T_f`, `C_k`, `T_l` | first scrub write, k-th page completion, last | `T_f=T_q+T_stop+1/s`, `C_k=T_f+(k−1)/s`, `T_l=T_f+N/s` |

AVML reads kcore PT_LOADs in order (direct map ≈ ascending PFN), so read time
≈ physical position ÷ `r` `[reasoned; R0 verifies]`. The scrub walks VMA order
(uncorrelated with PFN), so `C_k` is uniform over `[T_f, T_l]`. A page is
captured iff `read_time < C_k`. For exchangeable target pages,
`p ≈ E[C]/T_d = (T_f + N/2s)/T_d`:

| `T_f` | `p` (T_d 42–50 s) | pages | P(≥1 of 6) |
|---|---|---|---|
| 2 ms | 0.15–0.18 % | 24–29 | 0.9–1.1 % |
| 20 ms | 0.19–0.23 % | 30–36 | 1.1–1.4 % |
| 200 ms | 0.55–0.66 % | 88–104 | 3.3–3.9 % |

**Central estimate 0.19 %, ~30 pages, P6 ≈1 %** (`1−(1−p)^6`; K=1 is 0.15–0.65 %).
Layout moves variance, not the mean: a compact 62 MiB block read over
`N/r`=0.35 s yields `p = E[min(1, C/0.35)]` = **22 % (T_f=2 ms) to ~80 %
(T_f=200 ms)**, P6 78 %→≈100 %, but such a block is in the first 0.35 s of the
dump only ≈0.8 % of the time. Six secrets are correlated, so P6 is an upper
bound. THP caveat: `!thp` and `mapcount==1` are in `tw_policy_destroy_scope`
`[direct: tw_policy.h:506-517]`; a secret in a THP or COW sibling is never
scrubbed — 100 % leak independent of the race.

## 2. First write ≠ per-page completion

`T_f` decides which earliest pages are lost with probability 1; `C_k` decides
each page. Quoting 150 ms as "the window" overstates mean capture ≈2× (mean
completion `T_f+75 ms`, last `T_f+150 ms`); quoting `T_f` understates the tail.
The claim needs `f`, not latency.

## 3. Measurement design (replaces the estimate)

**Setup.** Allow-race: open allowed, nuke queued at the channel open,
one-shot reset on re-arm, `poison=0`. Target: 15,911-page private anon,
`MADV_NOHUGEPAGE`, `mlock`, single thread, SIGSTOP-frozen before each dump; one
unique 32-byte token per 4 KiB page.

**R0 dry-run reference.** `nuke_dry_run=1`, AVML dump: fully real image. Verify
the printed count = 15,911 (±1). Parse the 32-byte `EMiL` headers (magic
0x4C694D45, v1, inclusive start/end) as a segment table; token offset → physical
→ PFN; cross-check a sample against `/proc/T/pagemap` (CAP_SYS_ADMIN, valid
under STOP). This fixes token→PFN for all pages, including pages R1 scrubs
before reading. Reload/re-arm to clear the one-shot; re-verify pagemap unchanged
(mlock, no fork). Without re-arm, R0 is a separate control boot and PFNs come
from pagemap before R1.

**R1 triggering dump.** `nuke_dry_run=0`; AVML's open queues the nuke. Scan for
all tokens: present = captured, absent = scrubbed before the read. Read time:
timestamp AVML's kcore `pread64` calls (strace/ftrace, offset→phys→PFN), not
file offset — AVML elides zero blocks, so offset is an approximate clock
`[reasoned: 2026-11-15-avml]`. Scrub time: ftrace event/kprobe on the in-scope
fill recording `(pfn, ktime)` — requires the fill helper `noinline` or a
tracepoint `[future]`; if unavailable, a δ-sweep (independent debug trigger;
AVML starts 0–300 ms later; fresh boot/re-arm) reconstructs the `C_k` CDF from
token survival. printk `T_s`/`T_e` bound the window.
Attribution: present with read < `T_f` = `f_pre` (≈0 at open); present with
`T_f` ≤ read < `C_k` = `f_race`; absent = scrub win.

**R2 post-nuke dump.** Immediate second AVML dump (one-shot spent). Tokens absent
on scrubbed anon carriers = scrub verified; tokens present at scrubbed PFNs =
write-after-scrub/reuse (BUG-3), not capture; tokens in THP/page-cache/siblings
= out-of-scope carriers, declared, never folded. Report `f_pre`, `f_race`, `f`,
`T_f`, `T_l`, per-token PFNs.

## 4. What may be claimed without R1/R2

**May:** the 2026-11-15 AVML open is observed/classified `[direct]`; allow-race
fires at t≈0 and the filter scopes the scrub to private anon `[direct code]`;
"expected capture ≈0.2 %, ~30 of 15,911 pages, P6 ≈1 %, layout tail 22–80 %" —
labelled an **estimate**, not a result. **May not:** "contained", "clean
triggering dump", any measured `f`, the poison-build 2026-11-15 AVML run or the
unarchived 15,911-page GCP run as evidence. The honest headline: *allow-race
cuts the expected leak from ≈74 % (content-gated trigger
`[reasoned: destroy-only-race §3]`) to ≈0.2 %, with an unmeasured tail.*
