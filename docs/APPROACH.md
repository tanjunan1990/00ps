# 00ps — project approach (Layer 1: deceive + nuke)

**Status:** design overview (2026-11-28). Written for a reader new to the
conversation. Technical detail lives in the referenced docs; this file is the
"what are we building and why" version.

---

## 1. What 00ps is

00ps (`tripwire_lkm`) is a Linux kernel module (x86_64, GPL-2.0) that defeats
**volatile-memory forensics**.

When a forensic analyst seizes a machine and dumps its RAM (with LiME, AVML, or
similar) to recover secrets — passwords, keys, tokens, evidence — 00ps sits
between the memory and the dump and makes sure the analyst's copy does **not**
contain the secret.

**The project's one-line goal:** the operator (the "attacker") protects a secret
from a forensic analyst's memory dump.

---

## 2. The threat model (this is the key part, and it just changed)

- The analyst has **already raided** the machine and has it in hand.
- The operator's only goal is to **protect the secret**.
- Therefore **destroying the app is fine** — in fact it's desirable. If the
  analyst is already holding the laptop, crashing the wallet/tool that holds the
  secret costs nothing; the secret surviving is everything.

This is the "**nuke is fine**" premise, and it changes the whole design. Under
this model the answer has two halves:

1. **Deceive** — lie to the dump. While the analyst acquires memory, redact the
   secret's pages in real time so the dump never contains it.
2. **Nuke** — destroy the live copy. In the background, stop the app, wipe its
   private memory, and kill it, so even the *live* machine no longer holds the
   secret.

> **By the time the analyst finds 00ps: (1) the app is already dead, and
> (2) the secret is already gone.** Reverse-engineering the tool afterward
> yields nothing.

---

## 3. The two layers (L0 vs L1)

00ps can be pointed at a secret in two ways:

| | **Layer 0 — value** | **Layer 1 — process** |
|---|---|---|
| You give 00ps | the secret's **exact bytes** | a **process name / PID** |
| It hides | those bytes, wherever they appear | **all** of that process's private memory |
| Needs you to know the bytes? | yes | no |
| Works for any app? | no — only stable, known secrets | **yes — name the app, hide all of it** |

The project started with Layer 0 (a "signature" engine: register a secret, hide
those bytes). The new approach makes **Layer 1 the primary mechanism**, and
Layer 0 a specialist tool.

---

## 4. Why Layer 1 wins (the two deciding factors)

### 4.1 Reverse-engineering / self-leak

To match a secret, Layer 0 must **store a copy of it, in plaintext, inside the
module's own memory**. So if the analyst finds the running tool and reads its
memory, they read the secret right back — **the tool that hides the secret is
also the thing leaking it.**

Layer 1 stores only a **PID and a list of page numbers** — never the secret. A
found tool reveals only *"a process was hidden"* (which the analyst already
knew), not *what* it contained.

### 4.2 Real secrets aren't stable plaintext

A password-protected crypto wallet (e.g. Electrum) does **not** keep its master
key as plaintext in RAM — it stores it AES-encrypted, and the plaintext only
exists transiently during signing. So Layer 0's "type the string" has nothing
stable to register.

Layer 1 doesn't care: hide the whole process, and the encrypted key, the
password, and any transient plaintext all vanish together.

### 4.3 Nuke flips Layer 1's only weakness into a strength

Layer 1's old disadvantage was "destroying a process's memory crashes it." Under
"nuke is fine," crashing is the **goal**. So the destroy step becomes the primary
protection, not a caveat.

**Scored comparison (0–70): Layer 0 = 29, Layer 1 = 57.** Layer 1 is the
unqualified primary. (Full rubric: [`research/l1-nuke-architecture.md`](../research/l1-nuke-architecture.md).)

---

## 5. The mechanism (deceive + nuke, compose not compete)

Both halves are required; neither alone suffices.

- **Deceive — synchronous, per page copy.** LiME writes the dump page by page,
  in real time. 00ps checks every page *as it is copied* and, for pages
  belonging to the target process, overwrites the copy with filler. This
  guarantees the dump never contains the secret — from the very first page.
- **Nuke — asynchronous, whole process.** On detecting the acquisition, 00ps
  schedules a background pass: `SIGSTOP` (freeze the process) → **scrub** every
  private page with filler → `SIGKILL`. This guarantees live RAM is clean
  afterward.

Why deceive alone isn't enough: it leaves the secret in live RAM (a second dump
or a live `/proc/<pid>/mem` read still finds it). Why nuke alone isn't enough:
the dump is being written *concurrently*, so some pages may already have been
copied before the nuke finishes.

Why **scrub before kill** (not just kill): `SIGKILL` frees the process's pages
with their contents **intact** — the bytes stay in physical RAM until the pages
are reused. Killing alone does nothing. You must overwrite the pages *first*,
then kill.

---

## 6. The Electrum demo (the concrete example)

The demonstration target is a password-protected **Electrum** crypto wallet on
the shared GCP host.

**The analyst's side (what we prove first, as the "before" baseline):**

A competent analyst dumps RAM and recovers the wallet's key by two routes:

- direct hits — the wallet **password** and the Lightning key (`zprv`) sit
  plaintext in memory, plus the public key (`zpub`);
- reconstruction — recover the encrypted `keystore.xprv` blob + the password
  from RAM, then decrypt offline (`sha256d(password)` → AES-256-CBC) to get the
  on-chain master key, and verify it by deriving the wallet's addresses and
  signing a message.

**The 00ps side (the "after"):**

1. Operator runs `pid_register <electrum-daemon-pid>` — 00ps walks the daemon's
   page tables and caches the set of physical pages it owns.
2. Analyst dumps RAM → 00ps **deceives**: every daemon page is redacted in the
   copy, so the dump is full-size and parseable but contains **none** of the
   wallet's pages.
3. 00ps **nukes**: `SIGSTOP` → scrub the daemon's private pages → `SIGKILL`.
4. Analyst's view: a clean dump missing the wallet's memory, and a dead wallet
   process. All six secrets (password, ciphertext blob, `zprv`, `zpub`,
   transient key, seed) are gone from both the dump and live RAM.

(Full timeline: [`research/electrum-l1-walkthrough.md`](../research/electrum-l1-walkthrough.md).
Analyst recovery detail: [`docs/ELECTRUM-RECOVERY-RUNBOOK.md`](ELECTRUM-RECOVERY-RUNBOOK.md).)

---

## 7. Honest limits (we state these, we don't hide them)

The design is strong but **not** undetectable or complete:

- **The app dies by design** — the dead process and the hollow dump are visible
  to the analyst. This is anti-forensics, not invisibility.
- **In-guest only** — hypervisor snapshot, DMA (PCILeech), cold boot, and kdump
  all bypass 00ps and read live memory.
- **Not fully complete** — forked children (COW copies), huge/THP pages,
  shared/file-backed pages, non-resident pages, swap, and earlier dumps can
  survive a nuke.
- **The module is visible live** — `lsmod`, kernel taint, and kprobes reveal it.
  We never claim "undetectable."

---

## 8. What happens next (and what this means for the shared host)

1. **Control demo** — install Electrum on the host, do **one** LiME dump, and
   prove the analyst really does recover the key. This is the baseline.
2. **Build Layer 1** — implement `pid_register` + the deceive leg first (it
   reuses the existing dump-redaction hook), then the nuke workqueue.
3. **Deployed demo** — re-run with 00ps armed: dump contains 0 wallet pages,
   live RAM scrubbed, process dead.

**Shared-host note:** all of this is low-impact and sequenced — one dump at a
time, image deleted immediately (it may briefly contain a friend's RAM too),
test wallet only, no funds, and secrets kept in a local `600` file, never
committed.

---

## 9. Where the detail lives

- Layer 1 nuke design + implementation plan: [`docs/DESIGN-L1-NUKE.md`](DESIGN-L1-NUKE.md), [`research/l1-nuke-architecture.md`](../research/l1-nuke-architecture.md)
- L0 vs L1 evaluation (scored): [`research/l0-vs-l1-evaluation.md`](../research/l0-vs-l1-evaluation.md)
- Nuke semantics (scrub-before-kill): [`research/l1-nuke-destroy.md`](../research/l1-nuke-destroy.md)
- Electrum walkthrough: [`research/electrum-l1-walkthrough.md`](../research/electrum-l1-walkthrough.md)
- Analyst recovery runbook: [`docs/ELECTRUM-RECOVERY-RUNBOOK.md`](ELECTRUM-RECOVERY-RUNBOOK.md)
