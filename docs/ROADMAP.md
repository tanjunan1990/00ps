# Roadmap & brainstorm — 00ps (POC)

Scope: academic anti-forensics POC, closed-lab testing only. This file is the
living to-do + idea list; it does not replace `docs/REQUIREMENTS-POC.md`
(committed phase requirements) or `docs/PROJECT-MAP.md`.

Legend: **PATCHED** · **PARTIAL** · **OPEN** · **IDEA**.

## 1. Open items (the "patches")

1. **Live-response coverage — OPEN.** The memory *image* is contained
   (AVML/LiME), but the live-command phase still leaks:
   - process metadata (`/proc/<pid>/stat|status|cmdline|environ|maps|fd`) is
     detect-only, never rewritten;
   - network state: `/proc/net/*` is detect-only, and `NETLINK_SOCK_DIAG`
     (`ss`, `netstat`, `lsof -i`) is **unhooked**.
   Fix: poison the proc-meta seq_file reads and hook the sock_diag dump path.
2. **Stealth / plausible dump — PARTIAL.** Done: plausible zero-map-preserving
   filler, digest self-consistency. Open tells: module visible in `lsmod`,
   `tripwire:` dmesg records, printed canary address, dump timing ~1.84×,
   per-page deflate tail (P-DEC-5), compressed size 0.881×, absent real kernel
   strings.
3. **Anti-removal / persistence — OPEN.** `rmmod` removes the module; a reboot
   loses it; the loader can be killed. Options: pin the module refcount / clear
   the exit function, hook `delete_module`, hide from `lsmod` (kernel symbol
   list + kobject), load from initramfs, refuse `rmmod`.
4. **Selective targeting — IDEA.** Generalise `scrub` from one registered page
   to a chosen set: pick which pid(s), memory regions, or artefacts to erase or
   hide instead of poisoning everything.
5. **Secure-deletion countermeasure (disk) — IDEA.** Different scope from the
   volatile-memory LKM: wipe user-selected files/paths on a trigger (shred,
   journal/SSD/TRIM caveats apply). Research framing only.

## 2. Brainstorm (grounded in proposal §II.A.4 and its cited work)

- **Process hiding (Dementia-style).** Remove a chosen process from `/proc` and
  from the memory image, instead of destroying all process structure.
- **Metadata tamper (Haruyama–Suzuki one-byte; Palutke page tables).** Change
  the structures analysis tools use to interpret memory (PTE/VMA) so a region
  is misrepresented rather than zeroed.
- **Fabricated decoys / memory pollution (NATO CCDCOE).** Inject benign fake
  process/filename/TCP artefacts so a dump looks populated, not empty.
- **Substitution at trusted interfaces (Stüttgen–Cohen).** Already the core
  mechanism; extend to the remaining interfaces (proc-meta, sock_diag).
- **Trigger / countermeasure (the "part 2").** Event triggers: lid close, USB
  removal, failed login, heartbeat timeout, specific keystroke → wipe/scrub a
  predefined set.
- **Credential/key wiping.** Clear in-memory secrets (ssh-agent keys, browser
  session tokens, crypto keys) — the volatile evidence the proposal names.
- **Concealment.** Hide the `.ko` from `getdents`, the sysfs param dir, and the
  module list; strip `tripwire:` strings.

## 3. Priority for this phase (AVML/LiME target, ~29 Nov deadline)

1. Re-test LiME `compress=1` full run (settle the 26 Nov wedge conflict).
2. Stealth: dump plausibility + module concealment + log suppression.
3. Resilience: anti-`rmmod` / persistence.
4. Live-response: process metadata + sock_diag.
5. Selective targeting and disk deletion — later, outside the current
   deliverable.
