# Universal deceive — whole-region and category redaction

Status: research (2026-11-28). Audience: the team. Grounds every claim in the
actual code (`tw_main.c`, `tw_policy.h`, `tw_canary.*`, `tw_fill.h`,
`tw_attrib.c`) and in upstream Linux MM behavior. No measurement in this
document is a lab result; anything not yet measured is labelled **future work**
per the evidence rules in [AGENTS.md](../AGENTS.md).

---

## 0. TL;DR

| Question | Verdict | Mechanism | Feasibility | Cost (per copy) |
|---|---|---|---|---|
| **A** — per-process: redact *every* page of a designated PID | Build it (deceive-only) | Pre-walk the target mm's page tables at registration, cache a **PFN set**, test membership in the copy hook | **High** (mechanics), **Medium** (staleness bookkeeping) | O(1) set lookup + 4 KiB fill |
| **B** — all-user-space: redact *every* anonymous user page | Build it, opt-in | `PageAnon(page)` gate in the copy hook | **High** (mechanics), **Low** (stealth/over-redaction) | one flag test + 4 KiB fill |
| **C** — kernel-space: universal kernel redaction | **Cannot be deceptive** | — | **None** as deception; only *targeted* (named secrets) works | — |

The single most important fact that shapes all three answers: **in the copy
hook, `current` is the *collector* (the LiME loader), never the owner of the
page being copied.** Page → owning-process attribution therefore cannot use
`current->mm`; it must either do a (sleepy) reverse-map walk, or be moved to a
registration-time pre-walk that the copy hook merely queries.

---

## 1. How the current deceive actually works (grounding)

The current selective deceive is **content- and identity-triggered**, not
region-triggered. It only redacts a LiME page copy that **contains a registered
byte pattern** or **matches a registered `struct page` identity**.

### 1.1 The exact hook: `copy_mc_to_kernel` kretprobe

`tw_main.c:2576` registers:

```c
static struct kretprobe tw_krp_copy = {
    .kp.symbol_name = "copy_mc_to_kernel",
    .entry_handler = tw_copy_entry,
    .handler       = tw_copy_return,
    .data_size     = sizeof(struct tw_copy_args),
    .maxactive     = 64,
};
```

LiME copies each physical frame into a one-page bounce buffer with
`copy_mc_to_kernel(dst, src, PAGE_SIZE)` before hashing/compressing/writing it
(see the block comment at `tw_main.c:2427`). The upstream signature is
`unsigned long copy_mc_to_kernel(void *dst, const void *src, unsigned long len)`
([arch/x86/lib/copy_mc.c](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/lib/copy_mc.c)).

- `tw_copy_entry` (`tw_main.c:2450`) reads the x86-64 ABI registers:
  `dst = regs->di`, `src = regs->si`, `size = regs->dx`, and **ignores any copy
  that is not exactly `PAGE_SIZE`** (so it only touches LiME's per-page bounce
  buffer).
- `tw_copy_return` (`tw_main.c:2466`) reads `regs->ax`, the return value:
  `copy_mc_to_kernel()` returns **the number of bytes it could not copy**
  (`tw_main.c:2481`), so `good = PAGE_SIZE - left` is the number of valid bytes
  in `dst`.

**The copy-path context handed to us, therefore, is:**

| Thing | Value | How we get it | Safe in the kretprobe? |
|---|---|---|---|
| destination buffer | kernel VA of the LiME bounce buffer | `args->dst` | yes (kernel memory, just written) |
| source address | **direct-map (linear) VA of the physical frame** | `args->src` | yes |
| copied length | `good = PAGE_SIZE - regs->ax` | `args->size`, `regs->ax` | yes |
| `struct page` | the physical frame LiME is copying | `virt_to_page(args->src)` | yes (direct-map VA → arithmetic) |
| PFN | the frame's physical number | `page_to_pfn(virt_to_page(args->src))` | yes |

`tw_redact_copy()` already relies on exactly this: it rejects `is_vmalloc_addr(src)`
or `!virt_addr_valid(src)` and then does `virt_to_page(src)` (`tw_main.c:557-559`).

### 1.2 The redaction primitives already in the module

- **Identity redaction** — `tw_redact_copy()` (`tw_main.c:550`): matches the
  source `struct page` against the single-slot registries `tw_scrub_reg`
  (user page, pinned) and `tw_kreg` (kernel page, unpinned), and against the
  canary's pages. Rewrites the *copy* only.
- **Content redaction (canary)** — `tw_redact_marker()` (`tw_main.c:625`):
  scans the copied page for the 32-byte canary and rewrites every occurrence.
- **Content redaction (registered value)** — `tw_redact_value()`
  (`tw_main.c:688`): scans the copied page for the operator-registered byte
  pattern (`struct tw_value`, `TW_VALUE_MAX = 256`), plus
  `tw_value_edges()` (`tw_main.c:656`) to catch a value split across a physical
  page boundary (minimum half 16 bytes, `TW_VALUE_MIN_EDGE`).
- **Source scrub (destroy)** — `tw_scrub_source()` and `tw_scrub_value()`
  (`tw_main.c:514`, `tw_main.c:718`). Note `tw_scrub_value()` already gates the
  live write on **`PageAnon(page)`** (`tw_main.c:745`) — proof that the module
  already dereferences `PageAnon` inside this same kretprobe handler safely.

### 1.3 The limitation this research generalizes

All three redaction entry points answer either *"is this a page I planted into /
registered?"* (identity) or *"does this copy carry the registered bytes?"*
(content). None of them answers *"is this page a member of category X?"*
(process memory, all user anon, all kernel). The rest of this document works out
what a **category** predicate can safely be in the `copy_mc_to_kernel`
kretprobe, and what it cannot.

---

## 2. What `struct page` state can and cannot tell us here

This is the shared substrate for (A), (B) and (C). All of it must run in a
kprobe/kretprobe handler, which runs with **preemption disabled and page faults
disabled** (kprobes run in atomic context). "Safe" below means "does not sleep
and does not fault".

### 2.1 Safe and cheap in the hook

- `virt_addr_valid()`, `is_vmalloc_addr()`, `virt_to_page()`, `page_to_pfn()` —
  arithmetic / range checks on the direct map.
- Page flags: `PageAnon()`, `PageReserved()`, `PageSlab()`, `PageTable()`,
  `PageBuddy()`, etc. — atomic reads of `page->flags` (and, for `PageAnon`, of
  `page->mapping`). See
  [include/linux/page-flags.h](https://elixir.bootlin.com/linux/v6.12/source/include/linux/page-flags.h).
- `page_mapcount()` / `folio_mapcount()` — an atomic read of `_mapcount` for anon
  pages; tells us *whether/how many times* it is mapped, not *by whom*.
- `spin_lock_irqsave`/`spin_unlock_irqrestore`, `kmap_local_page()`/`kunmap_local()`
  — the module already uses both in this hook.

### 2.2 `PageAnon` — the one category bit that matters

`PageAnon()` is defined (modern form) as
`((unsigned long)page->mapping & PAGE_MAPPING_FLAGS) == PAGE_MAPPING_ANON`
— the low bit of `page->mapping` is the `PAGE_MAPPING_ANON` tag, and the modern
check tests the whole flag mask so KSM pages are *not* misread as anon
([include/linux/page-flags.h](https://elixir.bootlin.com/linux/v6.12/source/include/linux/page-flags.h),
[patch: "Improve PageAnon() to check the whole PAGE_MAPPING_FLAGS"](https://patchwork.kernel.org/project/linux-mm/patch/1573787903-2023-1-git-send-email-lixinhai.lxh@gmail.com/)).

Crucially, **PG_anon is only ever set when a page is installed into a user
address space** — `do_anonymous_page`, `do_cow_fault`, `wp_page_copy`,
`do_swap_page` in `mm/memory.c`, via the rmap helpers in `mm/rmap.c`
(`page_add_new_anon_rmap`, `__page_set_anon_rmap`). The kernel does **not** use
the anonymous reverse map for its own allocations. So:

> `PageAnon(page)` ⇒ "this resident page is user anonymous memory" (heap,
> stack, anonymous `mmap`, or a COW'd private file mapping), and kernel pages —
> slab (`PageSlab`), buddy-free, reserved, page tables (`PageTable`), and the
> direct-map kernel image — never carry it.

This is the entire basis for (B). It is *not* the basis for (A) or (C).

### 2.3 Reverse mapping (rmap): the tempting but unsafe route

To answer **"which process owns this anon page?"** the kernel walks the
`anon_vma` interval tree. That walk is `anon_vma_interval_tree_foreach()` over
the page's `anon_vma->rb_root`, and it is taken under
`folio_lock_anon_vma_read()` in `mm/rmap.c`, which does
`down_read_trylock(&root_anon_vma->rwsem)` and — when the trylock fails —
**sleeps**:

```c
/* trylock failed, we got to sleep */
```

([mm/rmap.c, `folio_lock_anon_vma_read`](https://elixir.bootlin.com/linux/v6.12/source/mm/rmap.c)).

Two consequences:

1. **rmap cannot run in the copy hook.** A kretprobe handler runs atomic; a
   `down_read` (or even its retry-on-contention path) is illegal there. So "walk
   the rmap per copied page" is **off the table** for the copy path.
2. Even where rmap *is* legal, it answers per page at O(log n)-to-O(mappings)
   with a lock — acceptable for a one-off forensic walk, not for a per-page hot
   path even if it were sleep-safe.

There is a cheap non-sleeping cousin: `page_mapcount()`/`page_mapped()` reads the
atomic `_mapcount`, but that only says *"mapped, N times"*, not *"owned by PID
X"* — it cannot select a designated process
([mm/rmap.c](https://elixir.bootlin.com/linux/v6.12/source/mm/rmap.c)).

**Conclusion for attribution:** the only sound design is to move the sleepy,
lock-taking, page-table-walking work to *registration time* (a sysfs/module-param
write, which runs in normal process context and may sleep), and leave the copy
hook with a cheap, non-sleeping membership test.

---

## 3. (A) Per-process — redact every page of a designated PID/comm

Goal: `pid_register <pid>` (deceive-only) makes every resident page of that
process vanish from the LiME dump, with no per-page rmap and no `current`-based
guess.

### 3.1 Why `current` is not the answer

In `tw_copy_return`, `tw_attrib_fill(&a, regs->ip)` sets `a.tgid =
task_tgid_nr(current)` (`tw_attrib.c:123`). But `current` is the task running
`copy_mc_to_kernel` — **LiME's loader (insmod) or its worker**, not the process
whose page is being copied. The page belongs to some *other* mm, so
`current->mm` is the collector, and any per-process predicate keyed on
`current` selects the wrong thing. Attribution must be page→mm, not
current→mm.

### 3.2 Mechanism: pre-walk the mm once, cache a PFN set

The correct, sleep-safe design:

1. **At registration** (`pid_register` setter, normal process context, may
   sleep):
   - Resolve the pid: `find_get_task_by_vpid()` / `get_pid_task()`, then
     `get_task_mm(task)` (refcounts the mm so the walk is stable).
   - `mmap_read_lock(mm)`.
   - For each `VM_ANON` / non-file-backed (or simply *every* `VM_WRITE`) VMA,
     walk the page tables and record the **PFN of every present, non-swap PTE**
     (via `walk_page_range()` in
     [mm/pagewalk.c](https://elixir.bootlin.com/linux/v6.12/source/mm/pagewalk.c),
     or a hand-rolled `follow_page()` loop). Store PFNs — not `struct page`
     pointers — in a fixed-size hash set or a sorted `u64` array for binary
     search.
   - `mmap_read_unlock(mm); mmput(mm); put_task_struct(task);`
   - Optionally re-walk on a timer or on an mmu-notifier callback (see 3.4).

2. **Per copy** (kretprobe, atomic, non-sleeping):
   ```c
   struct page *pg = virt_to_page(args->src);
   unsigned long pfn = page_to_pfn(pg);
   if (tw_pid_set_contains(pfn))          /* hash / bsearch, O(1)/O(log n) */
       tw_fill_masked(args->dst, args->dst, good, tw_fill_seed_next());
   ```

Why PFNs and not `struct page *`:
- LiME hands us a direct-map VA, so the natural per-copy key is the PFN
  (`page_to_pfn(virt_to_page(src))`).
- PFNs are stable across the direct map, survive the `struct page`-array
  vs `vmemmap` split, and avoid any risk of holding stale `struct page`
  pointers across page reuse.

Why the PTE walk is better than `PageAnon` + `mapping` for (A):
- It is a **snapshot of what the process actually maps**, including file-backed
  page-cache pages and hugetlb pages that `PageAnon` would miss.
- It needs no rmap and no `anon_vma` in the hook.

### 3.3 Exact hooks (concrete wiring)

| Layer | Where | Note |
|---|---|---|
| Registration | new `pid_register` `module_param_cb` (mirror `tw_scrub_register_set`, `tw_main.c:303`) | sleepy work happens here |
| Cache | new `struct tw_pid_set` + `spinlock`, sibling of `tw_scrub_reg`/`tw_kreg` (`tw_main.c:258-278`) | fixed-size, bounded |
| Decision | new pure predicate in `tw_policy.h` (design §4 rule 3: **all policy lives there**) — e.g. `tw_policy_redact_pid(bool in_set)` | keeps the copy hook observation-only |
| Copy hook | `tw_copy_return()` `redact` branch (`tw_main.c:2514`) | add `if (tw_policy_redact_pid(tw_pid_set_contains(pfn))) poisoned += ...` |
| Teardown | `tw_exit()` (`tw_main.c:3191`) | free the set, drop any cached task/mm reference |

Do **not** feed this into `tw_scrub_source()`/`tw_scrub_value()`: scrubbing a
whole live process's pages crashes it. Per-process is **deceive-only**, exactly
as [REAL-WORLD-TARGETING-PLAN.md §3](../docs/REAL-WORLD-TARGETING-PLAN.md)
already concluded.

### 3.4 Staleness and its bounds

The PFN snapshot is correct *at registration time* and drifts:

| Event | Effect | Mitigation |
|---|---|---|
| COW (`fork` + write) | new anonymous PFN not in the set | re-walk on mmu-notifier or periodic re-walk |
| `munmap`/`exit` | PFNs freed and possibly reused by another process | re-walk on notifier; accept bounded over-redaction |
| page migration/compaction | PFN changes | re-walk; or pin pages (heavy — see below) |
| swap-out | page leaves RAM; nothing to redact anyway | none needed (absent from the dump) |
| process exit | task/mm freed | `mmu_notifier` release callback or periodic `pid_is_alive()` re-check drops the set |

Pinning the pages with `pin_user_pages_remote()` would eliminate COW/migration
drift and make the snapshot a real pin — but pinning an *entire* process is
refcount-heavy and defeats the point; the module already pins exactly one page
for the registered-secret path (`tw_main.c:342`). **Recommendation:** snapshot +
re-walk (on a coarse timer and/or mmu-notifier), documented as best-effort
coverage — the honest position for a deceive-only mechanism.

### 3.5 Cost estimate

- **Registration:** O(present PTEs) ≈ one PTE per 4 KiB of RSS. A 50 MiB process
  ≈ 12,800 PTEs, a few milliseconds under `mmap_lock`. Memory ≈ 8 bytes/pfn ⇒
  ~100 KiB for that process. Trivial at module-parameter time.
- **Per copy:** one `virt_to_page` + `page_to_pfn` + hash/bsearch (~tens of ns),
  then the existing 4 KiB fill. **Negligible** relative to the `memcpy` LiME
  already did.

### 3.6 Feasibility rating

**High (mechanically) / Medium (correctness bookkeeping).** This is the
recommended way to generalize to *per-process* category coverage. The cost
center is staleness management, not the copy path.

---

## 4. (B) All-user-space — redact every anonymous user page

Goal: a switch that redacts **all resident anonymous user memory** in the dump,
with no registration and no canary gate.

### 4.1 Mechanism: one flag test in the copy hook

```c
/* in tw_copy_return(), redact branch */
struct page *pg = virt_to_page(args->src);
if (!is_vmalloc_addr(args->src) && virt_addr_valid(args->src) &&
    PageAnon(pg) && !PageReserved(pg))
    tw_fill_masked(args->dst, args->dst, good, tw_fill_seed_next());
```

`PageAnon` is already proven safe in this handler (`tw_scrub_value`,
`tw_main.c:745`). `!PageReserved` is a belt-and-braces guard that also excludes
reserved ranges (kernel image, firmware, ACPI) that are never `PageAnon` anyway.

### 4.2 Distinguishing user anon from "kernel anon" reliably

There is no "kernel anon" in the `PageAnon` sense: the kernel never installs its
own pages in the anonymous reverse map (§2.2). On a stock x86_64 kernel:

| Page kind | `PageAnon` | `PageSlab` | `PageReserved`/reserved | `is_vmalloc_addr` |
|---|---|---|---|---|
| user heap/stack/anon mmap | **yes** | no | no | no |
| COW'd private file page (user) | **yes** | no | no | no |
| shared file page-cache page | no | no | no | no |
| slab / `kmalloc` | no | yes | no | no |
| page tables | no | no (has own `PageTable`) | no | no |
| kernel image text/data/bss (direct map) | no | no | usually reserved / not in buddy (guarded out; `PageAnon` is already false) | no |
| vmalloc region | no | no | n/a | **yes** |

So `PageAnon(page) && !PageReserved(page)` is a **reliable user-anonymous**
predicate. The explicit category boundary is: **file-backed shared pages
(page cache) are not anon and are out of scope** — a secret living in a
`MAP_SHARED` file mapping or in a plain file's page cache is *not* covered by
(B). If that coverage is wanted, it needs the (A) PTE-walk PFN set (which
captures whatever the process maps, anon or not) or a separate page-cache
predicate.

### 4.3 Performance and dump-size impact

- **Per-copy cost:** one `PageAnon` flag test + the existing 4 KiB fill. The
  fill is a memset-class loop (`tw_fill_masked`, `tw_fill.h:187`) and is already
  exercised in the shipped path. No per-page scan, no lock, no allocation.
  **Negligible** vs the copy itself.
- **Dump size:** unchanged (still a full-size LiME container). Content becomes
  synthetic for *all* user anon pages; the filler is seeded per block so pages
  differ (`tw_fill_seed_next`, `tw_main.c:220`).
- **Compressed size:** plausible filler is tuned to control statistics
  (`tw_fill.h:26`), so aggregate numbers stay control-like; but the *distribution*
  shifts because every user page is synthetic (see the structural caveats in
  [FAKE-DUMP-LEGITIMACY-RESEARCH.md](../docs/FAKE-DUMP-LEGITIMACY-RESEARCH.md)).
- **What survives:** kernel text/data, page tables, slab, `init_task`/`task_struct`s,
  module list — so `volatility linux.pslist` / `linux.lsmod` would still *run*
  (unlike the whole-image filler), but every process's heap/stack content is
  gone. This is the "blunt" end of the deceive spectrum and is **not** the
  selective-containment claim.

### 4.4 Feasibility rating

**High mechanically, Low stealth.** It is the cheapest possible category
coverage — one flag test — but it is *overt over-redaction*: an analyst sees an
image with valid kernel structures and zero user memory. Recommend as an opt-in
`redact_all_user_anon=1` mode, clearly labelled "category containment", never as
the default and never as a substitute for the selective identity/content paths.

---

## 5. (C) Kernel-space — why universal kernel redaction cannot deceive

Goal of this section: assess whether kernel deceive can ever be *universal*.

### 5.1 Kernel pages are not `PageAnon`, so (B)'s predicate does not transfer

Kernel pages — slab, buddy, reserved, page tables, direct-map kernel image,
vmalloc — are never `PageAnon` (§4.2). There is **no cheap non-sleeping flag**
that means "kernel page" and also selects *only the sensitive* kernel pages.
"All kernel memory" is the complement of "user memory", and it is the entire
rest of RAM.

### 5.2 Blanket kernel redaction destroys the dump's own structures

The image's kernel structures *are* the content a memory-forensics tool reads:
`init_task`, the task list, `struct mm`, the module list, page tables, the
kallsyms symbol table, and the `Linux version …` banner that `banners.py`
searches for
([Volatility 3 banners.py](https://github.com/volatilityfoundation/volatility3/blob/develop/volatility3/framework/plugins/banners.py)).
Redact all of them and the image fails Volatility immediately and loudly — there
is no `pslist`, no `lsmod`, no symbol resolution. This is not "deceive"; it is
"destroy the evidence", and it is the least deniable outcome possible.

### 5.3 Blanket kernel redaction is self-referential and self-defeating

The redaction decision data lives **in kernel memory**:

- the canary pages (`tw_canary_init`, `tw_canary.c:22`),
- the registries `tw_value.bytes`, `tw_kreg`, `tw_scrub_reg` (module `.bss`),
- the copy hook's own code and the exporting task's kernel stack (which holds
  the scan snapshot, `tw_copy_return`'s `stack`).

"Redact all kernel memory" would have to redact the very bytes the hook is
matching against and executing from. The module already hit exactly this bug in
the *targeted* case: the live scrub erased its own registered pattern
([PHASE-1-VALUE-REGISTER.md bug (b)](../docs/PHASE-1-VALUE-REGISTER.md)), and the
fix was to restrict live writes to `PageAnon`. Universal kernel redaction
generalizes that bug into a permanent loop.

### 5.4 Kernel redaction is trivially detectable even when it "works"

Kernel memory has hard structural anchors that no filler can synthesize without
being obvious: the banner string, symbol names, IDT/GDT, `init_task`, and the
module list. Blanking them is the loudest possible signal — an analyst does not
need first-order statistics to see the image is hollow; it simply will not parse
as a kernel.

### 5.5 So: can kernel deceive ever be universal?

- **As blanket redaction ("redact all kernel RAM"): no.** It is infeasible as
  deception, for the four reasons above. It would at best be overt destruction,
  and even that is self-undermining.
- **As *category coverage of named kernel secrets*: yes, but it remains
  targeted.** "Universal" can only mean *every instance of a named class*, e.g.:
  - **every** kernel-keyring `user` key payload, via a one-time kretprobe on
    `user_instantiate` that auto-fills a `kreg` slot per payload
    (`struct user_key_payload` in `include/keys/user-type.h`);
  - **every** WireGuard static private key, via a kprobe on
    `wg_noise_set_static_identity_private_key`;
  - **every** dm-crypt/LUKS master key schedule — the *hardest*, because the
    schedule layout is cipher-specific, multi-copy and per-CPU
    ([REAL-WORLD-TARGETING-PLAN.md §3](../docs/REAL-WORLD-TARGETING-PLAN.md),
    [TEST-3-kernel-space-deceive.md](../docs/TEST-3-kernel-space-deceive.md)).

  Each of these is still a **named secret resolved to a `struct page` identity**
  (the shipped `kreg`/`value_register` mechanisms), just discovered automatically
  instead of by address. That is the only defensible reading of "universal
  kernel deceive."

### 5.6 Feasibility rating

**Targeted kernel deceive: High (shipped). Category-of-named-secrets: Medium
(one hook per secret type; version-fragile symbol/schema discovery). Blanket
kernel deceive: None — not a deception technique.**

---

## 6. Summary and recommended path

| # | Approach | Hook | Predicate (in hook) | Sleepy work moved to | Feasibility | Honest claim |
|---|---|---|---|---|---|---|
| **A** | per-process PFN set | `copy_mc_to_kernel` kretprobe (`tw_copy_return`) | `tw_pid_set_contains(page_to_pfn(virt_to_page(src)))` | `pid_register` setter (PTE walk) | High / Medium | "the named process's resident pages are withheld" |
| **B** | all-user-anon | same | `PageAnon(pg) && !PageReserved(pg)` | none | High / Low stealth | "all anonymous user memory is withheld" |
| **C** | kernel (targeted only) | same + creation kprobes | `struct page` identity / content | one-time creation kprobe | High (targeted) | "named kernel secrets are withheld" |

Recommended build order (matches the existing plan):

1. **A** — `pid_register` with a bounded PFN-set cache and a pure policy
   predicate in `tw_policy.h`. This is the mechanism that truly generalizes
   "redact whole user-space regions".
2. **B** — `redact_all_user_anon=1` as an opt-in blunt mode (a few lines; it is
   mostly a policy flag around the already-safe `PageAnon` gate).
3. **C** — keep kernel deceive targeted; add the keyring `user_instantiate`
   one-time kprobe as the "category of named kernel secrets" demonstration.

Every category predicate belongs in `tw_policy.h` as a pure function (design
§4 rule 3); `tw_main.c` stays the observation/response layer and only fills
bytes via the existing `tw_fill_masked()`.

---

## 7. Sources

Linux MM documentation and kernel source (paths are version-generic; linked to
v6.12 for stability):

- Anonymous memory / `PageAnon` and `PAGE_MAPPING_ANON`:
  [include/linux/page-flags.h](https://elixir.bootlin.com/linux/v6.12/source/include/linux/page-flags.h) ·
  [PageAnon flag-mask patch](https://patchwork.kernel.org/project/linux-mm/patch/1573787903-2023-1-git-send-email-lixinhai.lxh@gmail.com/)
- Anonymous rmap establishment and reverse-map walk:
  [mm/rmap.c — `folio_lock_anon_vma_read`, `anon_vma_interval_tree_foreach`](https://elixir.bootlin.com/linux/v6.12/source/mm/rmap.c) ·
  [mm/memory.c — anonymous fault paths](https://elixir.bootlin.com/linux/v6.12/source/mm/memory.c)
- Mapcount vs rmap ("how many" vs "who"):
  [mm/rmap.c — `folio_mapcount`/`page_mapped`](https://elixir.bootlin.com/linux/v6.12/source/mm/rmap.c)
- `copy_mc_to_kernel` (the hooked primitive and its return semantics):
  [arch/x86/lib/copy_mc.c](https://elixir.bootlin.com/linux/v6.12/source/arch/x86/lib/copy_mc.c)
- Page-table walk used at registration:
  [mm/pagewalk.c — `walk_page_range`](https://elixir.bootlin.com/linux/v6.12/source/mm/pagewalk.c)
- GUP (the single-page pin already used by `scrub_register`):
  [mm/gup.c — `pin_user_pages_fast`](https://elixir.bootlin.com/linux/v6.12/source/mm/gup.c)
- Linux MM index:
  [docs.kernel.org/mm/index.html](https://docs.kernel.org/mm/index.html)
- Volatility's kernel-structure expectations (why blanking kernel memory is loud):
  [banners.py](https://github.com/volatilityfoundation/volatility3/blob/develop/volatility3/framework/plugins/banners.py) ·
  [LiME layer](https://volatility3.readthedocs.io/en/latest/_modules/volatility3/framework/layers/lime.html)

In-repo grounding:

- `tw_main.c` — `tw_copy_entry`/`tw_copy_return` (`:2450`/`:2466`),
  `tw_redact_copy` (`:550`), `tw_redact_marker` (`:625`), `tw_redact_value`
  (`:688`), `tw_value_edges` (`:656`), `tw_scrub_value` (`:718`, `PageAnon`
  gate `:745`), the `copy_mc_to_kernel` kretprobe (`:2576`).
- `tw_policy.h` — the "all policy lives here" rule and the sanitize-copy decision
  (`tw_policy_sanitize_copy`, `:411`).
- `docs/REAL-WORLD-TARGETING-PLAN.md`, `docs/TEST-1-user-space-deceive.md`,
  `docs/TEST-3-kernel-space-deceive.md`, `docs/PHASE-1-VALUE-REGISTER.md`,
  `docs/FAKE-DUMP-LEGITIMACY-RESEARCH.md`.

---

## Future work (not yet measured)

- Actual overhead measurement of the (A) PFN-set lookup and (B) `PageAnon` gate
  on the target host, following the run-under-`results/` evidence rule.
- A LiME control/deployed pair for `pid_register` (ssh-agent) and
  `redact_all_user_anon=1`, each under `results/2026-11-28-*`.
- Staleness window measurement for the (A) snapshot (how much RSS churn occurs
  between registration and dump on the demo workload).
