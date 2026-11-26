# Source scrub (D2) — LiME, 27 November 2026

**Question.** After a LiME capture, can the sensor erase the registered secret
span from the **live page** as well as from the dump, without touching any
other page?

**Answer.** Yes for a registered, page-owning 4 KB anonymous page. With
`scrub=1` the target's own read shows `reg=gone dec=present`; the dump has 0
secret copies and the scrub record is emitted. With `scrub=0` the same setup
leaves `reg=present` and emits no scrub action. The decoy page holds identical
bytes and survives in both modes, so the result is the identity gate, not a
content scan.

## Mechanism

- The process that owns the page writes `addr:len` (hex address, decimal length)
  to `/sys/module/tripwire_lkm/parameters/scrub_register`. The store runs in
  the writer's context, so `pin_user_pages_fast(addr & PAGE_MASK, 1,
  FOLL_WRITE, &page)` pins the page that process owns.
- `tw_copy_entry` captures `src = regs->si` (the source at return is advanced by
  `rep movsb`).
- At `copy_mc_to_kernel` return, after the canary scan and the destination
  rewrite, `tw_scrub_source(src)` checks `virt_addr_valid`, `!is_vmalloc_addr`,
  and `virt_to_page(src) == registered page`, then holds the registry lock
  across `kmap_local_page` + `tw_fill_masked` + `kunmap_local`. The lock
  prevents a concurrent clear/re-register from unpinning the page between the
  identity check and the write.
- `scrub=0` default. `"0"` or module unload unpins.

## Result (same boot, one run per mode)

| Mode | Target's last read | Dump size | Dump secret | Scrub action record |
|---|---|---|---|---|
| `scrub=0` | `reg=present dec=present` | 8,586,055,872 | **0** | none |
| `scrub=1` | `reg=gone dec=present` | 8,586,055,872 | **0** | 1 (`poisoned=22`, `task=user:insmod`, `owner=module:lime`) |

Deployed record:

```
tripwire: scrub [attempt] confirmed=0 kind=attempt sig=0x00 content=absent
  boundary=0 ctx=0(0x0) poisoned=22 owner=module:lime task=user:16170(insmod)
```

- The dump is contained in **both** modes by the plausible filler, so the dump
  check is containment evidence, not scrub evidence. The scrub evidence is the
  live page (`reg=gone`) plus the record; `dec=present` is the identity control.
- `digest=sha256` was requested; the sidecar was not asserted in this run.

## Limits

- **One registration.** The pin is held until `"0"` or module unload; there is
  no owner-exit notifier, so do not register a short-lived process.
- **Aliases.** The direct-map write changes every alias of the page (a forked
  child's COW view, a `MAP_SHARED` page-cache page); it does not dirty the page
  cache.
- **Huge pages.** A hugetlb registration may not match `virt_to_page(src)`
  (head vs subpage); the identity check fails safe.
- **Gate.** The scrub runs only through the confirmed-capture copy path
  (`deceive=1`, actor marked/confirmed). With `deceive=0` it is inert.
- **Coverage.** LiME copy route only; AVML (kcore offset→physical) is the
  stretch and is not tested.
- **Repeats.** One run per mode. The requirement asks for 20; that is pending.

## Evidence

`tests/host/scrub_target.c`, `tests/host/scrub_test.sh`; the outputs above are
from the 27 Nov run. The target writes its own address, so the pin is its page;
the decoy page is byte-identical and unregistered.
