# Electrum L1 walkthrough — process targeting (deceive + nuke), end to end

**Status: design walkthrough / research only (2026-11-28).** No host was
touched, no module was loaded, no LiME dump was taken, and no code was changed
for this document. It is a *timeline walkthrough* of the intended Layer 1
(process targeting) behaviour for the password-protected Electrum wallet,
assembled strictly from material already on disk: the two team findings named in
the task
([`electrum-in-memory.md`](electrum-in-memory.md),
[`docs/ELECTRUM-RECOVERY-RUNBOOK.md`](../docs/ELECTRUM-RECOVERY-RUNBOOK.md)),
the shipped deceive primitives in
[`tw_main.c`](../tw_main.c) and [`tw_fill.h`](../tw_fill.h), and the L1 design
notes ([`universal-deceive.md`](universal-deceive.md),
[`universal-destroy.md`](universal-destroy.md),
[`universal-architecture.md`](universal-architecture.md),
[`stealth-detection.md`](stealth-detection.md),
[`l0-vs-l1-evaluation.md`](l0-vs-l1-evaluation.md),
[`docs/REAL-WORLD-TARGETING-PLAN.md`](../docs/REAL-WORLD-TARGETING-PLAN.md)).

> **Implementation-status caveat — read this first.** Layer 1 is the team's
> chosen **primary** mechanism, but it is **not yet implemented**. The identifiers
> `pid_register` / `tw_pid_set` / `pid_destroy` do **not** appear in the shipped
> source — they occur only under `docs/` and `research/`
> ([`l0-vs-l1-evaluation.md` §5](l0-vs-l1-evaluation.md), "L1 not yet
> implemented … `[direct]` (absence)"). What **is** shipped is the *deceive
> engine* the L1 path rides on: the `copy_mc_to_kernel` kretprobe and the
> filler primitives. What is **not** shipped is (a) the PID→PFN-set registration
> that points that engine at a whole process, and (b) the whole-process destroy
> ("nuke"). Every step below is therefore tagged
> `[shipped]` (code exists today) / `[design]` (specified, not built) /
> `[future]` (not yet measured) per the evidence rule in
> [`AGENTS.md`](../AGENTS.md). This walkthrough describes the *intended*
> timeline; it must not be read as a measurement report.

---

## 0. Cast, premise, and the process being protected

| Role | Actor | What they do |
|---|---|---|
| **Operator** | owns the box, armed in advance | loads `tripwire_lkm` and registers the wallet daemon's PID |
| **Analyst** | seizes the running box | executes the control-side recovery: one LiME dump → search → decrypt |
| **00ps** | the `tripwire_lkm` kernel module | detects the acquisition, redacts the daemon's pages in the dump, then wipes the live process |

**Premise (the "armed in advance" contract).** The operator runs the wallet
*headless* (`electrum daemon -d`), so the wallet graph — `Daemon._wallets →
Wallet.storage (decrypted JSON) → Wallet.keystore → Wallet._password_in_memory`
— lives in **one long-lived daemon process**, not the one-shot CLI
([`electrum-in-memory.md` §1](electrum-in-memory.md),
[`ELECTRUM-RECOVERY-RUNBOOK.md` §2.5](../docs/ELECTRUM-RECOVERY-RUNBOOK.md)).
The wallet is **password-protected** (keystore `use_encryption` on) and
**unlocked** (so `_password_in_memory` is set). The operator has already loaded
the module with deceive enabled (`deceive=1`, and for the selective path
`redact=1`), before the analyst arrives.

The whole point of L1 is that the operator names **a process, not bytes**. The
operator does not need to know the password, the ciphertext layout, the wallet
type, or whether the on-chain `zprv` happens to be materialised at that instant;
they only need the daemon's PID.

---

## 1. The six secrets at stake

From the runbook's ground-truth grading table
([`ELECTRUM-RECOVERY-RUNBOOK.md` §5.2](../docs/ELECTRUM-RECOVERY-RUNBOOK.md))
and the in-memory analysis
([`electrum-in-memory.md` §4, §6](electrum-in-memory.md)):

| # | Secret | At-rest form in RAM | Where it lives (daemon process) | Confidence (t1) |
|---|---|---|---|---|
| 1 | **wallet password** | **plaintext** `str` | `Wallet._password_in_memory` (heap) while unlocked | HIGH |
| 2 | **`keystore.xprv` ciphertext blob** | AES-256-CBC **base64** | `keystore.xprv`, `db.data`, `storage.decrypted` | HIGH presence |
| 3 | **`lightning_xprv`** (`zprv…`) | **plaintext** | `db.data['lightning_xprv']`, `storage.decrypted`, `LNWallet` | HIGH |
| 4 | **`zpub`** (extended public key) | **plaintext** (not secret) | `keystore.xpub`, `db.data`, `storage.decrypted` | HIGH |
| 5 | **on-chain `zprv`** (account/master key) | **ciphertext** at rest; **plaintext transient** during sign/export/`getmasterprivate` | freed heap copies / short-lived locals | MED (transient) |
| 6 | **seed** (12 Electrum-native words) | **ciphertext** at rest (`keystore.seed`); **plaintext transient** in `getseed`/show-seed | `keystore.seed`, freed heap copies | MED/LOW |

The analyst's recovery chain in the runbook is: **password + ciphertext blob →
`sha256d` → AES-256-CBC → on-chain `zprv`**, plus direct hits on the
always-plaintext `lightning_xprv` and `zpub`. All six live **inside the daemon
process's resident private pages** (heap, stack, anonymous mmaps, COW'd private
file pages). That is the single fact L1 exploits.

---

## 2. The L1 mechanism in one paragraph

At *arm* time the operator names the daemon PID. 00ps resolves that PID to its
`mm`, walks its page tables, and caches the **set of physical frame numbers
(PFNs)** the daemon currently maps. At *dump* time, LiME copies each physical
page into a kernel bounce buffer with `copy_mc_to_kernel()`; 00ps's kretprobe on
that symbol fires per page and, for any page whose PFN is in the set, rewrites
the **copy** with plausible filler before LiME hashes/compresses/writes it — so
the dump is full-size and container-valid but contains **none** of the daemon's
pages. Because the predicate is *"is this PFN the daemon's?"* and not *"does
this page contain the secret bytes?"*, every representation of every secret —
plaintext, ciphertext, binary, transient — is withheld uniformly. The destroy
leg ("nuke") then quiesces the process, scrubs its live private-anonymous pages,
and kills it, so the secret also leaves live RAM rather than only the dump.

---

## 3. The timeline

### 3.0 Precondition — daemon resident, unlocked, module armed

The daemon has been running long enough that all six secrets are resident
(§1). The operator loads the module with deceive on. On the target host this is
the headless daemon PID from `pgrep -af electrum`
([`ELECTRUM-RECOVERY-RUNBOOK.md` §2.5](../docs/ELECTRUM-RECOVERY-RUNBOOK.md)).

### 3.1 (1) Arm — `pid_register <electrum-daemon-pid>` `[design]`

The operator writes the daemon PID to a new write-only `pid_register` sysfs
param (`module_param_cb`, mode `0200`), mirroring the existing
`tw_scrub_register_set` pattern
([`tw_main.c:303`](../tw_main.c)). In normal (sleepable) process context the
setter:

1. `find_get_task_by_vpid(pid)` → `get_task_mm(task)` (refcounts the mm so the
   walk is stable), records `tgid` + `comm` + `start_boottime_ns` (the
   PID-recycle guard already captured by `tw_attrib_task`,
   [`tw_attrib.c:89-129`](../tw_attrib.c)).
2. `mmap_read_lock(mm)`, then `walk_page_range()` over the daemon's VMAs,
   collecting the **PFN** of every present, non-swap PTE into a bounded hash
   set / sorted `u64` array (`struct tw_pid_set`, sibling of `tw_scrub_reg` /
   `tw_kreg` at [`tw_main.c:258-278`](../tw_main.c)).
3. `mmap_read_unlock`, `mmput`, `put_task_struct`.

PFNs — not `struct page *` — are the cache key because LiME hands the copy hook
a direct-map VA, so the natural per-copy key is
`page_to_pfn(virt_to_page(src))`; PFNs also survive the `struct page`-array vs
`vmemmap` split and never go stale as pointers
([`universal-deceive.md` §3.2](universal-deceive.md)).

**Why the sleepy work lives here, not in the hook:** in the copy hook `current`
is *LiME's loader/worker*, never the owner of the page being copied, and the
sleepy reverse-map walk (`anon_vma` rwsem) is illegal in a kretprobe's atomic
context. So page→PID attribution is **precomputed** into a PFN set; the hook
only does an O(1)/O(log n) membership test
([`universal-deceive.md` §2.3, §3.1](universal-deceive.md)).

**Staleness (the honest bound):** the PFN set is a snapshot. COW after `fork`,
`munmap`, page migration, and process exit all drift it; new anonymous PFNs
(from a child or a late fault-in) are *not* in the set until a re-walk. The
design mitigates with a coarse periodic re-walk and/or an mmu-notifier release
callback, and documents the window rather than promising closure
([`universal-deceive.md` §3.4](universal-deceive.md),
[`universal-architecture.md` §4.1](universal-architecture.md)).

### 3.2 (2) Raid + acquisition — analyst loads LiME `[shipped]`

The analyst follows the control runbook: confirms no swap/hibernation, drops
page cache, and runs the single LiME acquisition
([`ELECTRUM-RECOVERY-RUNBOOK.md` §4](../docs/ELECTRUM-RECOVERY-RUNBOOK.md)):

```sh
time sudo insmod "./lime-$(uname -r).ko" path="$DUMP" format=lime
sudo rmmod lime
```

LiME walks System RAM and, for each physical frame, copies it into a one-page
kernel bounce buffer with **`copy_mc_to_kernel(dst, src, PAGE_SIZE)`** *before*
it hashes, compresses, or writes the buffer
([`tw_main.c:2430-2437`](../tw_main.c),
[`docs/ACQUISITION-METHODS.md`](../docs/ACQUISITION-METHODS.md)). This is the
exact choke point L1 intercepts.

### 3.3 (3) Detect — the `copy_mc_to_kernel` kretprobe fires on the first copied page `[shipped]`

The module has a kretprobe on `copy_mc_to_kernel`
([`tw_main.c:2576-2582`](../tw_main.c)):

- `tw_copy_entry` (`:2450`) reads the x86-64 ABI registers — `dst = regs->di`,
  `src = regs->si`, `size = regs->dx` — and **ignores any copy that is not
  exactly `PAGE_SIZE`**, so it only touches LiME's per-page bounce buffer.
- `tw_copy_return` (`:2466`) reads the return value `regs->ax`:
  `copy_mc_to_kernel()` returns the **number of bytes it could not copy**, so
  `good = PAGE_SIZE - left` is the valid byte count in `dst`
  (`:2481-2485`). It then has `struct page *pg = virt_to_page(src)` and
  `pfn = page_to_pfn(pg)` in hand.

The "detect" step is therefore attribution-free on the hot path: the handler
does not ask *"whose page is this?"* via a live reverse-map walk — it asks
*"is this PFN in the precomputed daemon set?"*. The acquisition is confirmed
(`d.confirmed`) on the first daemon page (or canary page) seen; every later
daemon page is handled the same way without re-arming
([`universal-deceive.md` §1.1](universal-deceive.md)).

### 3.4 (4) Deceive — every daemon page copy is redacted with filler `[shipped engine]` / `[design predicate]`

Inside the existing `redact` branch of `tw_copy_return`
([`tw_main.c:2514`](../tw_main.c)), the L1 predicate is added alongside the
shipped identity/content redactors:

```c
/* design addition, per universal-deceive.md §3.2 / universal-architecture.md §4.1 */
if (tw_pid_set_contains(page_to_pfn(virt_to_page(args->src))))
    poisoned += tw_fill_masked(args->dst, args->dst, good, tw_fill_seed_next());
```

- **The membership test is the only new piece** (`[design]`). It is a pure
  policy predicate (`tw_policy_layer_redact`, "all policy lives in `tw_policy.h`")
  fed by the kernel-side boolean `pid_in_set`
  ([`universal-architecture.md` §8](universal-architecture.md)).
- **The rewrite is shipped.** `tw_fill_masked()`
  ([`tw_fill.h:187-210`](../tw_fill.h)) overwrites the bounce buffer *in place,
  before LiME hashes/writes it*, with seeded plausible filler that **preserves
  the source page's zero map** (a zero stays zero; a decoy zero becomes `0x41`)
  — so the page reads as data-with-holes rather than an all-`0x00` hole
  ([`universal-deceive.md` §1.2](universal-deceive.md)).
- **Ordering is what makes it "deceive".** LiME itself then hashes, compresses
  and writes the *fake* page, so the container, the deflate stream, and the
  `sha256` sidecar are self-consistent by construction
  ([`tw_main.c:2430-2437`](../tw_main.c),
  [`stealth-detection.md` §2.1](stealth-detection.md)).

Net effect: **every page the daemon maps is replaced in the dump**, regardless
of content. The password, the ciphertext blob, the plaintext `lightning_xprv`,
the `zpub`, the transient on-chain `zprv`, the transient seed — and the entire
decrypted storage JSON, the address book, the parsed DB — are all gone from the
image. None requires the operator to have known its bytes.

> Deceive-only leaves live RAM untouched. That is why the "nuke" leg exists.

### 3.5 (5) Nuke — SIGSTOP, scrub private pages, SIGKILL `[design / deferred]`

The destroy leg is **not** "hide the dump"; it is "erase the live process", and
it is the one place the team's own verdict says **build later, quiesce-gated**
([`l0-vs-l1-evaluation.md` §4](l0-vs-l1-evaluation.md),
[`universal-architecture.md` §4.2](universal-architecture.md),
[`universal-destroy.md` §3](universal-destroy.md)). It is spelled
`pid_destroy`, distinct from the deceive-only `pid_register`, and it runs:

1. **Trigger once, deferred.** On the confirmed acquisition (`d.confirmed`), the
   kretprobe handler only `schedule_work()`s a one-pass scrub — it never scrubs
   inline, because the handler is atomic (cannot sleep, cannot GUP/fault)
   ([`universal-destroy.md` §4.3](universal-destroy.md)).
2. **Quiesce.** The operator (or the trigger path) `SIGSTOP`s every thread of
   the daemon first. Without this, scrubbing a running process's pages is a
   data race: a thread can torn-read a half-filler stack/allocator page and
   crash or silently corrupt
   ([`universal-destroy.md` §3.4](universal-destroy.md)).
3. **Scrub with a scope filter.** `get_task_mm` → `mmap_read_lock` →
   `walk_page_range`, filling **only** pages that pass the 12-rule filter
   (R1–R12): private anonymous, writable, `pte_present && pte_write`,
   `PageAnon(page)`, `page_mapcount(page)==1`, not THP, not the zero page, not
   file-backed/shared — using `tw_fill_bytes()` (whole-page plausible filler,
   [`tw_fill.h:158-171`](../tw_fill.h)). This deliberately **excludes** stacks
   and allocator metadata from *silent* corruption by quiescing first, but
   still *includes* them (they are anonymous), which is why the process is
   treated as disposable. The filter is a pure predicate
   `tw_policy_destroy_scope()`
   ([`universal-architecture.md` §8](universal-architecture.md)).
4. **Kill.** After the wipe, the daemon is `SIGKILL`ed (it cannot be left
   running with scrubbed stacks). This is "process destruction with
   plausible-filler", not surgical secret removal
   ([`universal-destroy.md` §3.4](universal-destroy.md)).

Honest label for this leg: *"best-effort private-anon wipe of a process the
operator is prepared to lose"*. It closes the live-RAM hole that deceive-only
leaves, at the cost of a dead, visibly-crashed wallet process.

### 3.6 (6) Analyst's view — full-size parseable dump, every daemon page missing, dead process `[design expectation]`

The analyst gets:

- **A full-size, container-valid LiME image.** Size ≈ MemTotal + headers;
  `sha256` sidecar matches; Volatility's `LimeLayer` magic/version/ordering/size
  checks pass — because LiME wrote real bytes and the rewrite happened *before*
  the hash ([`stealth-detection.md` §2.1](stealth-detection.md)).
- **No daemon memory.** `strings | grep` for the six secrets finds nothing;
  YARA over the daemon's PID finds nothing. `linux.dump_map` / memdump of the
  daemon yields filler/zeros; `smaps` says `Rss`/`Private_Dirty` resident but
  the dump's content is blank
  ([`stealth-detection.md` §5, per-process row](stealth-detection.md)).
- **A dead wallet process.** The daemon was `SIGSTOP`ped, scrubbed and
  `SIGKILL`ed; its `task_struct` still appears in `pslist`, and the abrupt kill
  is itself a tell. The process is *visibly hollow and visibly gone* — L1 is
  containment, not stealth (**4/10** on the dump)
  ([`stealth-detection.md` §5](stealth-detection.md)).

---

## 4. Deny-map — which of the six secrets are denied, and by which mechanism

All six live in daemon private pages, so the **same region mechanism** denies
all of them. The table separates the two axes:

| # | Secret | Denied from the **dump** by | Denied from **live RAM** by | Residual / note |
|---|---|---|---|---|
| 1 | password (`_password_in_memory`) | **deceive** — anon heap PFN → filler | **nuke** — private-anon scrub | Linchpin: it decrypts both the blob (`sha256d`) and the storage file (PBKDF2/ECIES). Denying it alone breaks the whole chain; L1 also denies the rest. |
| 2 | `keystore.xprv` AES-256-CBC blob | **deceive** (same region) | **nuke** (same region) | The *second* half of the decrypt chain. Ciphertext, but still withheld — the analyst has neither the blob nor the password to decrypt it with. |
| 3 | `lightning_xprv` (`zprv…`) | **deceive** | **nuke** | The one always-plaintext private key. Direct-hit target in the runbook → gone. |
| 4 | `zpub` | **deceive** | **nuke** | Not secret, but the byte-exact locator/fingerprint the runbook uses to orient — withheld too, so the analyst can't even anchor the dump to this wallet. |
| 5 | on-chain `zprv` (transient) | **deceive** — whatever copy is resident at dump time is in a daemon PFN | **nuke** — if still resident | **L1 closes the transient-window problem that defeats L0**: it does not need to catch the plaintext while it lives; it withholds *whatever* is resident, plaintext or not. At rest the `zprv` is ciphertext (covered by #2). |
| 6 | seed (12 words) | **deceive** — `keystore.seed` ciphertext + any transient plaintext, both in daemon pages | **nuke** | At rest ciphertext (withheld); transient `getseed`/show-seed plaintext also withheld by region. |

**Summary:** all six are **denied from the in-guest dump** by the *deceive* axis
(region redaction), and **denied from live RAM** by the *nuke* axis (private-anon
scrub + kill). The mechanism is uniform and format-agnostic — it never inspects
the bytes, so it cannot miss a secret for being ciphertext, binary, split across
pages, or only transiently materialised.

---

## 5. What still leaks (and what the analyst *does* see)

1. **The encrypted wallet file on disk — safe.** The file remains
   storage-encrypted (ECIES) with no plaintext `xprv`/`zprv`/`zpub`/seed in it
   ([`ELECTRUM-RECOVERY-RUNBOOK.md` §3.1](../docs/ELECTRUM-RECOVERY-RUNBOOK.md)).
   The analyst's whole recovery chain depended on getting the *password and
   blob from RAM*; with both denied, the on-disk file is undecryptable by them.
2. **A crashed/killed wallet process.** The daemon is gone, and its
   `SIGSTOP`→scrub→`SIGKILL` end is observable (no clean exit, hollow mappings).
   The analyst learns *"a wallet process existed and was killed while being
   acquired"* — a containment signal, not the funds.
3. **The hollow dump is detectable.** `dump_map`/`strings`/YARA over the daemon
   PID return nothing while `pslist` still lists it and `smaps` claims it
   resident — the classic per-process redaction tell (**stealth 4/10**)
   ([`stealth-detection.md` §5](stealth-detection.md)).
4. **The module is visible on the live host** — `lsmod`, `dmesg`, taint
   **12288**, kallsyms, and the kprobe list (11/12 probes measured). The `.ko`,
   build tree and journal also persist on disk; the tool is attributable
   ([`stealth-detection.md` §6.1](stealth-detection.md),
   [`docs/REAL-WORLD-TARGETING-PLAN.md` §6](../docs/REAL-WORLD-TARGETING-PLAN.md)).
5. **Out-of-guest routes are unaffected by deceive.** A hypervisor snapshot, DMA
   (PCILeech), cold boot, or kdump taken *before* the nuke reads the real live
   memory at every layer. (The nuke reduces this window by scrubbing live RAM,
   but only after detection, and only for pages that pass the scope filter.)
6. **Staleness and sibling copies.** A child process `fork`ed before arming
   keeps its own COW copy; a page faulted in after the PFN walk survives until
   re-walk; swap (none on this host), page cache (dropped in the runbook), and
   any earlier dump survive a category wipe
   ([`universal-destroy.md` §7](universal-destroy.md),
   [`universal-deceive.md` §3.4](universal-deceive.md)).

---

## 6. Honest floors (the scoped claim)

The defensible sentence, parameterised to L1
([`universal-architecture.md` §10](universal-architecture.md)):

> On a host the operator has **armed in advance**, the module withholds a
> **named process's resident private pages** from an **in-guest** LiME/AVML dump,
> leaving a full-size, container-valid image that no longer contains that
> process's bytes.

It does **not** claim: undetectability (the hollow process and the dead
process are visible); out-of-guest immunity; completeness of destroy (stacks
quiesce-gated, sibling copies, non-resident pages survive); process liveness
under destroy (the nuke kills the target); or staleness-free coverage (the PFN
snapshot drifts).

---

## 7. Evidence ledger

| Claim | Tag | Basis |
|---|---|---|
| `copy_mc_to_kernel` kretprobe; entry reads `dst/src/size`, return reads bytes-not-copied | `[shipped]` | [`tw_main.c:2450-2485`](../tw_main.c), `:2576-2582` |
| Redact branch + identity/content redactors + optional source scrub | `[shipped]` | [`tw_main.c:2514-2543`](../tw_main.c) |
| Zero-preserving plausible filler | `[shipped]` | [`tw_fill.h:187-210`](../tw_fill.h); whole-page fill `:158-171` |
| `pid_register` → PFN-set cache; `pid_destroy` → quiesce + scope-filter scrub | `[design]` | [`universal-deceive.md` §3](universal-deceive.md), [`universal-destroy.md` §3](universal-destroy.md), [`universal-architecture.md` §4](universal-architecture.md) |
| L1 not yet implemented (`pid_register`/`tw_pid_set`/`pid_destroy` absent from shipped source) | `[direct]` (absence) | [`l0-vs-l1-evaluation.md` §5](l0-vs-l1-evaluation.md) |
| Electrum six secrets + where they live | `[inherited]` (source-only, commit-pinned) | [`electrum-in-memory.md`](electrum-in-memory.md) |
| Analyst recovery chain (dump → password+blob → decrypt → zprv; direct zprv/zpub hits) | `[inherited]` (plan) | [`docs/ELECTRUM-RECOVERY-RUNBOOK.md`](../docs/ELECTRUM-RECOVERY-RUNBOOK.md) |
| Analyst's view of per-process redaction (hollow process, `pslist` vs `dump_map`/`smaps`) | `[inherited]` | [`stealth-detection.md` §5](stealth-detection.md) |
| No L1 run exists; decisive row T1 unexecuted | `[future]` | [`universal-architecture.md` §9](universal-architecture.md) |

No measurement in this document is a lab result; the only measured numbers in
the repo are the `results/` runs, and none of them exercises L1.

---

## 8. Future work

- Build `pid_register` (PFN-set cache) and unit-test `tw_policy_layer_redact` /
  `tw_policy_destroy_scope` in `tests/test_policy.c` (no root).
- Run the control/deployed pair for the Electrum daemon (the decisive row T1):
  same wallet, same dump procedure, once with the module absent and once with
  `pid_register <daemon-pid>`; grade the six secrets with the runbook's §5.2
  loop and record under `results/`.
- Measure the PFN-set staleness window (RSS churn between arm and dump).
- Decide the destroy posture (`pid_destroy`) with the user's three options:
  deceive-only vs destroy-with-quiesce vs destroy-and-accept-death.

---

## 9. Sources

- Team findings: [`electrum-in-memory.md`](electrum-in-memory.md),
  [`docs/ELECTRUM-RECOVERY-RUNBOOK.md`](../docs/ELECTRUM-RECOVERY-RUNBOOK.md).
- L1 design: [`universal-deceive.md`](universal-deceive.md),
  [`universal-destroy.md`](universal-destroy.md),
  [`universal-architecture.md`](universal-architecture.md),
  [`stealth-detection.md`](stealth-detection.md),
  [`l0-vs-l1-evaluation.md`](l0-vs-l1-evaluation.md),
  [`docs/REAL-WORLD-TARGETING-PLAN.md`](../docs/REAL-WORLD-TARGETING-PLAN.md).
- Shipped code: [`tw_main.c`](../tw_main.c), [`tw_fill.h`](../tw_fill.h),
  [`tw_attrib.c`](../tw_attrib.c).
