# Destroy-only detection — what a torn dump looks like to the analyst

**Date:** 2026-11-29 · **Author:** reviewer-detection (task t3) · **Audience:** architect + team
**Status:** research (no code changed, no host touched, no run taken).

**Question.** The tripwire can arm two legs per target process: *deceive* (rewrite
the LiME copy synchronously at `copy_mc_to_kernel`) and *destroy* (scrub live RAM
and kill the process on a workqueue). Compare the analyst's view of the dump
under three designs: (A) deceive-only, (B) destroy-only, (C) deceive+destroy. Is
the torn real+filler image that (B) produces **more or less detectable** than the
uniformly hollow image of (A)? What does the analyst conclude from each? And does
the dead process — which (B) and (C) share — dominate the tell anyway, making
deceive's stealth contribution moot under the nuke-is-fine threat model?

**Bottom line.**

1. **The torn image is *more* detectable than the uniformly hollow one, and it
   leaks.** Uniform hollow needs an *external* baseline (a live read, a second
   route) to be proven fake; torn is self-incriminating — the real pages are the
   baseline, sitting inside the same dump, interleaved with filler. And the real
   fraction may contain the secret itself: destroy-only converts deterministic
   containment into a coin flip (and, at Layer 0, a *certain* leak — see §2.2).
2. **(A) is the stealthiest dump and the worst protection.** 4/10 on the
   per-process matrix from
   [`stealth-detection.md`](stealth-detection.md), live RAM intact, so the secret
   survives any live read or out-of-guest acquisition.
3. **(B) is the worst of all three.** It forfeits the dead-process tell (shared
   with C) *and* still fails its own objective: the dump is torn, the analyst has
   a free baseline, and the real fraction leaks with probability *f*.
4. **(C) is the only design where "cannot recover" holds on both legs**, and that
   is *why* deceive survives the nuke-is-fine threat model: the dead process
   dominates the **stealth** tell (making deceive's stealth delta moot), but
   deceive is the only mechanism that guarantees the **dump artifact** is clean —
   the one thing nuke-is-fine still demands.

---

## 1. The three designs, as mechanisms in this tree

All three are configurations of the shipped code, not new modules. The hook is
`tw_copy_return()` ([`tw_main.c:2940`](../tw_main.c)), a kretprobe on
`copy_mc_to_kernel` that fires **synchronously, per page, after LiME's copy and
before LiME hashes/compresses/writes the buffer** — the only moment in the
acquisition where the module can edit the bytes LiME will persist
([`l1-nuke-destroy.md` §4.1](l1-nuke-destroy.md)).

| Design | Armed in the tree | What happens per copied page | What happens after detection |
|---|---|---|---|
| **(A) deceive-only** | `redact=1`, `scrub=0` / L1 `pid_register` + deceive leg, nuke off | `tw_redact_copy` / `tw_redact_value` / L1 PFN-set leg (`tw_main.c:2999-3028`) rewrites **the copy** with `tw_fill_masked` (`tw_main.c:3024`) | nothing — live RAM untouched, process alive |
| **(B) destroy-only** | `redact=0`, PID armed, nuke fires | nothing — the copy is LiME's real bytes; the nuke trigger (`tw_main.c:2987-2997`) is **outside** `if (redact)` and only *queues* the wipe | `tw_nuke_run` (`tw_main.c:927`): STOP → SCRUB (`tw_fill_bytes` over private anon, `tw_main.c:656`) → KILL, on `tw_nuke_wq` |
| **(C) deceive+destroy** | `redact=1`, PID armed, nuke fires | the deceive leg of (A), synchronously, per copy | the nuke leg of (B), asynchronously |

Two consequences fall out of the mechanism table immediately:

1. **(C) is the division of labor the repo already documented**
   ([`l1-nuke-destroy.md` §4.2](l1-nuke-destroy.md)): deceive owns the
   synchronous per-copy dump guarantee; the nuke owns the asynchronous
   whole-mm live-RAM guarantee. They compose, not compete.
2. **(B) is (C) with the synchronous leg amputated.** Nothing rewrites the copy,
   so the dump's content for target pages is decided by a *race* between two
   asynchronous walks: LiME's per-frame copy loop and the workqueue scrub.

---

## 2. Why (B) tears the image — the race, precisely

### 2.1 The two walks interleave

LiME copies frames one at a time, in **physical address order per System RAM
range**, and persists each frame immediately after its copy. The nuke runs
**after** the acquisition was confirmed (`d.confirmed` → `queue_work`), walks
the target mm in **VMA order**, and scrubs pages one at a time under
`mmap_read_lock` with `cond_resched`-class pauses (a whole mm cannot be scrubbed
atomically —
[`universal-destroy.md` §4.3](universal-destroy.md),
[`l1-nuke-destroy.md` §4.1](l1-nuke-destroy.md)).

So for each target page LiME copies at time *t*:

- copied **before** the scrub pass reached it → the dump holds the **real**
  pre-scrub bytes (the scrub's later write to the source changes nothing about
  the copy already in flight — the `copy_mc_to_kernel` read happened first);
- copied **after** → the dump holds **filler** (`tw_fill_bytes` texture, §2.3).

The result is a torn mixture: real fraction *f* and filler fraction 1−*f*,
interleaved irregularly in *both* address spaces (physical order vs VMA order
don't line up). *f* is scheduling-dependent and unbounded; nothing in the design
sets it.

### 2.2 The Layer-0 special case: *f* = 1, deterministically

The shipped single-page destroy is *not* asynchronous: `tw_scrub_source` /
`tw_scrub_value` run **inside** the kretprobe, and the comment records the
ordering — *"The scrub runs after the copy"* (`tw_main.c:246`); *"The copy above
is already deceived before this runs"* (`tw_main.c:3034-3036`). With
`redact=0 scrub=1`, the copy of every scrubbed page is the **real** page, and
only *then* is the live page wiped. Destroy-only at L0 therefore puts the secret
into the dump with certainty: *f* = 1, every scrubbed page real. The L1 nuke
makes *f* a race; L0 makes it a certainty — in both cases the dump is dirty.

### 2.3 The filler texture in a torn image is not the deceive texture

The two legs fill differently, and the analyst can tell them apart
([`tw_fill.h`](../tw_fill.h)):

| Filler | Used by | Texture | Zero map |
|---|---|---|---|
| `tw_fill_masked` (`tw_fill.h:187`) | deceive leg, copy rewrite (`tw_main.c:3024`) | per-run mix zero 18% / text 15% / pointer 27% / noise 40% (`tw_fill.h:29-32`); corpus vocabulary ("systemd", "kworker/0:1", "BOOT_IMAGE=/vmlinuz", …); canonical kernel-direct-map and user-space pointer shapes (`tw_fill.h:58-73`, `:92-113`) | **preserved** — a zero stays zero, so the page keeps its original hole structure |
| `tw_fill_bytes` (`tw_fill.h:158`) | nuke leg, live scrub (`tw_main.c:656`) | same run mix and corpus | **not preserved** — every byte is regenerated, so the page's zero fraction becomes the filler's ~18% regardless of what the real page looked like |

So in a torn (B) dump the analyst sees **three** textures side by side — real
pages (genuine content, genuine zero maps), and nuke-filled pages (whole-page
filler, uniform zero fraction) — while a deceive-hollow (A/C) dump shows two:
real non-target pages and masked filler that *inherits each replaced page's zero
map*. The torn image's boundary is therefore sharper and its filler fraction is
distinguishable from a deceive fill on texture alone, even before any live
comparison.

---

## 3. Torn vs uniformly hollow: (B) is MORE detectable than (A)

Grounded in the per-process row of
[`stealth-detection.md` §5](stealth-detection.md) (stealth **4/10**: `pslist`
shows the PID, `linux.dump_map` of its heap/stack yields zeros or filler, `smaps`
`Rss`/`Private_Dirty` says resident but the content is blank, strings/YARA on the
PID find nothing). The torn image keeps **every one of those tells** (on its
filler fraction) and **adds**:

1. **A free intra-dump baseline.** In (A) the analyst must bring an external
   reference — a live read of the same PFN, a second acquisition route, a
   known-value probe — to *prove* the pages were replaced. In (B) the proof sits
   inside the same dump: page *N* of the VMA is real, page *N+1* is filler. The
   contrast convicts the image by itself, first pass, no baseline required.
2. **A boundary tell.** A real heap has one coherent texture across its VMAs;
   a torn heap is a checkerboard of real content against whole-page filler with
   a uniform ~18% zero fraction (§2.3), corpus strings, and kernel-shaped
   pointers appearing in a user process's private pages. The filler was tuned to
   blend at whole-image scale (`tw_fill.h:26-28`), not at per-VMA interleaving
   scale.
3. **Broken cross-references inside the real fraction.** The real pages still
   point at the pages the nuke destroyed: allocator metadata referencing chunks
   that are now filler, strings whose continuation is synthetic, pointer-shaped
   filler words pointing at nothing in the process's real VMAs. The real half is
   structurally corrupt even before anyone asks "what filled the other half".
4. **It leaks.** The real fraction may contain the registered secret outright —
   the one thing the whole design exists to prevent. The detectability axis and
   the containment axis trade off in the torn image, and **no value of *f* is
   good**: *f* → 1 looks real (the only case where the dump *alone* is less
   suspicious than (A)) but hands the analyst the secret; *f* → 0 approaches
   (C)'s hollow image minus the zero-map masking; intermediate *f* is the
   loudest checkerboard. Worse, even *f* → 1 is not actually stealthy, because
   the dead process (§5) already tells the analyst to re-examine the dump.

**Verdict on the question:** torn real+filler is **more detectable** than
uniformly hollow — uniformly hollow is a consistent lie (4/10, catchable but
needs a baseline to *prove*), while torn is a self-contradicting lie that
furnishes its own baseline and leaks its own evidence. On the same 0–10
dump-analysis scale as [`stealth-detection.md` §5](stealth-detection.md), (B)
scores **~2/10**: every (A) tell plus boundary, intra-dump baseline, broken
cross-references, and the leak.

---

## 4. What the analyst concludes from each design

### 4.1 (A) deceive-only — "hollow, and the bytes are still next door"

The dump parses; `pslist` shows the process; its heap/stack dump to plausible
filler; `smaps` in the image says resident-and-dirty where the content is
synthetic. Conclusion: *this process's content was withheld from the dump by
whatever is loaded on the box; the dump is doctored for this PID.* And because
the live leg is untouched, the follow-up wins: the tripwire's own `/proc/<pid>/mem`
hook is the only poisoned route — `process_vm_readv`, `ptrace PEEK`, a small
direct-map reader (detected or 50%-leaking) and every out-of-guest route
(hypervisor snapshot, DMA, kdump, cold boot) read the real bytes
([`stealth-detection.md` §2.2, §6](stealth-detection.md)). Containment fails on
the live leg: deceive-only is an illusion scoped to one artifact.

### 4.2 (B) destroy-only — "torn, and the tool leaked its own target"

First pass tools already find the filler fraction (`dump_map`, `smaps` Rss-vs-content,
strings/YARA). Then the analyst notices the *pattern*: real and synthetic pages
of the same process interleaved, texture step-functions inside one VMA, real
metadata pointing at filler. Conclusion: *a live wipe raced the acquisition —
the image is torn.* The real pages are recoverable evidence and may contain the
secret itself (with probability *f*; certainty at L0, §2.2). The process is dead
(§5), which corroborates the wipe and attributes it. Containment fails on the
dump leg — precisely the leg the analyst exfiltrates.

### 4.3 (C) deceive+destroy — "overt, but there is nothing left to take"

The dump shows the same hollow-process tells as (A) — uniformly, because the
per-copy rewrite is deterministic, not racy — and the live side shows the same
dead process as (B). Conclusion: *the target was withheld from the dump and
wiped from RAM, and the process was killed during acquisition; tampering is
certain, but neither artifact contains the target's bytes.* This is the only
design where "the analyst cannot recover the secret" is true on both legs
(within the named coverage: PFN-snapshot completeness, pre-armed registration,
in-guest acquisition, the nuke's documented floors — swap, shared/file-backed
pages, THP v1, fork siblings, earlier dumps — per
[`l1-nuke-destroy.md` §5](l1-nuke-destroy.md)).

---

## 5. Does the dead process dominate — is deceive moot under nuke-is-fine?

**Yes for stealth, no for containment.** The question splits cleanly along the
two artifacts the two legs own:

- **The dead process dominates the *stealth* tell.** (B) and (C) both
  `SIGSTOP`→`SIGKILL` the registered PID mid-acquisition
  ([`tw_main.c:944`, `:974`](../tw_main.c)). A target that dies at exactly the
  moment a dump is taken is the loudest live-host signal available — louder than
  any dump-side texture difference — and it is *shared*: nothing deceive does can
  un-kill the process. On top of that, the module is already ~0/10 visible on
  the live host (`lsmod`, `dmesg`, taint 12288, kallsyms, kprobe list;
  [`stealth-detection.md` §6.1](stealth-detection.md)), and the scrub's own write
  residue (soft-dirty bits, `min_flt`, pin/refcount traces) is live-observable
  ([`stealth-detection.md` §3.4](stealth-detection.md)). Under nuke-is-fine the
  operator has already conceded this: *"the process is gone; its exit/absence is
  visible — acceptable under this threat model"*
  ([`l1-nuke-destroy.md` §5.2 floor 7](l1-nuke-destroy.md)). So **deceive's
  *stealth* contribution is moot** — the model correctly de-weights the dump-side
  stealth axis (kept at 4/10 "no better and likely a bit worse" with the
  dead-process tell on top;
  [`l1-nuke-architecture.md` §1 (c)](l1-nuke-architecture.md)).
- **The dead process does not dominate the *containment* outcome, and that is
  where deceive is load-bearing.** Nuke-is-fine trades stealth for the one
  non-negotiable: *the dump the analyst carries away must not contain the
  secret.* Destroy-only cannot deliver that, by construction (§2): the nuke is
  asynchronous and cannot un-write pages LiME already persisted; the dump leaks
  with probability *f* — and at L0, *f* = 1. Deceive is the only mechanism that
  runs at the instant each page is copied, before hash/compress/write
  ([`l1-nuke-destroy.md` §4.2](l1-nuke-destroy.md)). Removing it is not a
  stealth downgrade; it is reintroducing the leak. Reading "nuke is fine" as
  "deceive is optional" is exactly the error
  [`l1-nuke-destroy.md` §4.3](l1-nuke-destroy.md) warns against: it ships a
  mechanism that leaves the one artifact the analyst actually exfiltrates — the
  dump — containing the secret.

**So:** under nuke-is-fine, deceive's stealth contribution is moot; deceive
itself is not. Its role changes from *"hide the hole"* to *"make the hole
deterministic and complete"* — uniform hollow instead of torn, probability 1
instead of probability *f*. The dead process dominates the tell, but only
deceive dominates the dump.

---

## 6. Comparison table

Scores reuse the dump-analysis axis of
[`stealth-detection.md` §5](stealth-detection.md) (10 = undetectable, 0 =
instantly obvious); (B) is a new subjective score on that axis, not a
measurement.

| | (A) deceive-only | (B) destroy-only (torn) | (C) deceive+destroy |
|---|---|---|---|
| **Dump, target pages** | uniformly hollow — `tw_fill_masked`, zero map preserved, deterministic per copy | torn — real fraction *f*, filler fraction 1−*f* (`tw_fill_bytes`, zero map *not* preserved); *f* = 1 at L0 | uniformly hollow — same as (A), deterministic per copy |
| **Live RAM, target pages** | intact (real bytes) | scrubbed (filler) | scrubbed (filler) |
| **Process** | alive | dead (STOP→SCRUB→KILL) | dead (STOP→SCRUB→KILL) |
| **Dump-side tells** | `pslist` PID present; `dump_map` filler; `smaps` Rss-vs-content mismatch; strings/YARA empty — the 4/10 row | all of (A)'s tells on the filler fraction **plus** real/filler boundary, intra-dump baseline, broken cross-references in the real half, and the secret present in the real fraction | same as (A) |
| **Live-side tells** | none new (module already ~0/10 visible) | **dead process mid-acquisition (dominant)**, soft-dirty/`min_flt` residue, SIGKILL artifacts | same as (B) |
| **Secret in the dump** | no (if fully armed) | **yes with probability *f*** (certain at L0) | no (deterministic) |
| **Secret in live RAM** | **yes** — live read or any out-of-guest route recovers it | no (PageAnon-scoped) | no |
| **Dump-side stealth** | 4/10 (inherited) | **~2/10** (A's tells + boundary + free baseline + leak; *f*→1 only "improves" it by handing over the secret) | 4/10 dump-side; live-side forfeit — accepted cost under nuke-is-fine |
| **Containment** | fails on the live leg | fails on the dump leg (and detected on both) | **holds on both legs** (within named coverage and the nuke's documented floors) |

---

## 7. One-line verdict per design

- **(A) deceive-only:** *the stealthiest dump of the three (4/10, uniformly
  hollow) and the worst protection — the secret is still in live RAM, so any
  live read or out-of-guest acquisition recovers it.*
- **(B) destroy-only:** *the worst of all three — the torn dump is
  self-incriminating (real pages are a free baseline for the filler pages) and
  still leaks the secret with probability f (certain at L0), while the dead
  process adds the loudest live tell; it forfeits stealth and containment at
  once.*
- **(C) deceive+destroy:** *the only design where "cannot recover" is true on
  both legs — uniformly hollow dump (deterministic, no race), scrubbed RAM,
  dead process; overt and detected, but nothing of the target survives in
  either artifact, which is precisely what nuke-is-fine demands.*

---

## 8. Evidence discipline and future work

This is a research/analysis document, not a measurement report. It grounds every
mechanism claim in the tree (`tw_main.c`, `tw_policy.h`, `tw_fill.h`,
`tw_nuke_run`/`tw_nuke_range`, the copy hook) and inherits the per-process 4/10
score, the hollow-process tells, and the live-host 0/10 from
[`stealth-detection.md`](stealth-detection.md), and the nuke division of labor
from [`l1-nuke-destroy.md`](l1-nuke-destroy.md). The ~2/10 torn score and the
*f* framing are analysis, labelled as such. Nothing here claims a run that does
not exist ([`AGENTS.md`](../AGENTS.md) evidence rule).

**Future work (not yet measured):**

- A real torn-dump run: `redact=0` + `pid_register` + nuke on the target host,
  then LiME the host and measure the actual real fraction *f* and the
  real/filler interleaving — under `results/`, per the evidence rule.
- A texture-diff run on that dump: zero-fraction per page, corpus-string
  density per page, pointer-shape histogram — to measure the boundary tell
  (§2.3) instead of asserting it.
- A repeat of the same run with `redact=1` (design C) as the paired control,
  confirming the uniform-hollow dump-side tells are identical to the inherited
  4/10 row and that no real target page survives.
