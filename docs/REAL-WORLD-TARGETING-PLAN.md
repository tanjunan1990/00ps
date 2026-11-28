# Real-world targeting — making the tool protect *real* secrets

Status: research + design (2026-11-28). Audience: the team. This documents the
problem that a planted-marker demo hides, the research findings, what we should
build, and how the test case should be framed so the tool is a *real-world* tool
rather than a lab trick.

---

## Threat model — the "malicious actor" framing

This demo is anti-forensics: the **operator is an actor running an illicit operation**,
and the **examiner is a forensic analyst / law enforcement** who dumps memory to recover
**incriminating evidence**. "The secret" is that evidence — a C2 token, a victim list, an
onion-service key, a wallet seed, a decryption key, a disk-encryption key. The mechanism
is unchanged; only *what the secret is* changes. Keep the dual-use framing honest (see
[README.md "Ethics"](../README.md)): this is a POC of a *detectable* technique, not an
evasion how-to.

---

## 1. The problem we have to solve

Today the module only protects a secret the operator registers **by address**
(`scrub_register addr:len` for a user page, `kreg va:len` for a kernel page), and
the store runs in the writer's own process context (it pins the writer's page).
That works for a *self-instrumented* test program, but **real applications never
do that**:

- **Real apps don't self-register.** `ssh-agent`, `tor`, `nginx`, a web service —
  none of them write their own address to `/sys/.../scrub_register`.
- **Real secrets are usually binary.** SSH/LUKS/WireGuard keys are byte blobs,
  not grep-able ASCII.
- **The address is not known.** ASLR and the heap mean the operator knows *"this
  key / this process"* but not *"the page at 0x…"*.

So the current tests (a page of `0x9A`, a `DEADBEEF` buffer) prove the *redaction
mechanism* but not that the tool can protect anything *real*. The professor is
right to object: a tool that only protects data we planted for the test is not a
real-world tool.

**The gap is targeting, not redaction.** The engine (identity redaction, content
redaction, source scrub, plausible filler) is correct and tested. What is missing
is a way for the operator to *point the engine at a real secret*.

---

## 2. The key insight that unlocks real apps

**The operator owns the machine and knows their own secret.** So the module does
not need to *discover* the secret — it needs the operator to supply **one of three
"somethings"**, and the module resolves that into live pages:

| Something the operator supplies | Precision | Works when | Effort |
|---|---|---|---|
| **the address** (a one-call helper, or an `LD_PRELOAD` shim in the operator's own app) | perfect — the *live, already-transformed* bytes | the app is modifiable or preloadable | low (`scrub_register` is ~80% of this already) |
| **the bytes** (hex; a `value_register` param) | very high, also catches stray copies | the secret is byte-exact in RAM | low |
| **the PID** (blank that process's anonymous pages) | blunt, deceive-only | closed-source app; you can name the process | medium |

For **kernel** secrets the operator doesn't know an address either, so we add a
**one-time kprobe** that captures the secret's page at creation time (e.g. on the
kernel keyring's `user_instantiate`) and feeds it into `kreg` — no address needed.

---

## 3. Research findings (what we evaluated and rejected)

| Mechanism | Verdict | Why |
|---|---|---|
| **Value/pattern registration** (register the secret's bytes; scan each copied page) | **Build it** | ~zero false positives for ≥16-byte keys; the scan already exists (`tw_redact_marker`). Caveat: only matches the *live byte representation*, which ssh-agent/nginx *transform* (parsed into BIGNUMs), so it's best for secrets that stay byte-exact (Tor raw keys, ASCII API keys). |
| **Operator-instrumented call** (helper / `LD_PRELOAD` shim that registers the live buffer) | **Build it (primary)** | The operator owns the software, so this is the most *realistic* "something": perfect precision on the live bytes, zero guessing. |
| **Process/PID targeting** (blank a named process's anonymous pages) | **Build as deceive-only fallback** | Trivial coverage but severe over-redaction (wipes libc/stack/heap metadata); never feed it to live-scrub (would crash the app). |
| **File-read taint tracking** (hook `read` of the key file, track where the bytes go) | **Reject** | A dynamic-taint-analysis research program; breaks the moment the app parses/transforms/copies the key. |
| **Auto-detection heuristics** (entropy / PEM / key-schedule scans) | **Reject** | Base-rate problem: high-entropy matches ciphertext/tickets/UUIDs; a false redaction blanks innocent data; and it's the most expensive to run per page. |

**Kernel secret targeting (from the dm-crypt/WireGuard/keyring research):**

| Secret | How to register | Feasibility |
|---|---|---|
| **Kernel keyring `user` key** (`keyctl add user …`) | one-time kretprobe on `user_instantiate` → capture `struct user_key_payload` page → `kreg` | **lowest** — stable public struct, single verbatim copy, exact page-identity redaction, grep-able |
| **WireGuard static private key** | one-time kprobe on `wg_noise_set_static_identity_private_key`; `static_private` at `si + 32`, len 32 (clamped) | low — one 32-byte key, one stable symbol |
| **LUKS / dm-crypt master key** | kprobe on `crypt_ctr`/`crypt_set_key` → AES key schedule; or `aeskeyfind`-style schedule scan | high fragility — the schedule layout is cipher-specific, multi-copy, per-CPU tfms; the *headline* target but the least robust to automate |

**Conclusion:** ship **address (instrumented) + bytes (value) + PID** for user-space,
and the **keyring user-key kprobe** (with WireGuard as the runner-up) for kernel-space.

---

## 4. What to build

1. **Multi-entry registries.** Turn the single-slot `tw_scrub_reg` / `tw_kreg` into
   small tables (N slots); loop the `struct page` identity match in `tw_redact_copy`.
2. **`value_register`** (hex bytes). Generalize `tw_redact_marker` into
   `tw_redact_values()` over a list of operator-supplied patterns — a 256-way
   first-byte index + the existing `tw_memcmp_eq` + `tw_fill_masked`.
3. **`pid_register`** (deceive-only). `find_task_by_vpid` → `get_task_mm` → walk
   anonymous `VM_WRITE` VMAs → pin each page into the registry. Never feed to
   `tw_scrub_source`.
4. **Operator helper + shims.** A `tw_register(addr, len, destroy)` userspace helper
   plus `LD_PRELOAD` shims for `ssh-agent`/`ssh-add` (interpose the key-load path).
5. **Kernel keyring kprobe.** One-time kretprobe on `user_instantiate` → populate a
   `kreg` slot with the payload page, then disarm.

---

## 5. The test case (real, not injected)

The test must use a **real application with a real secret** the operator genuinely
uses — not a planted marker. The operator's *arming* step (registering the secret)
is a real security action, not a test artifact.

### User-space (deceive + destroy)

**Primary — a real service with a real API secret.** A Python (or Node) service that
loads an API key / JWT signing secret from its own config and actually uses it. The
operator registers the secret's bytes via `value_register`:

1. Start the service (a real, long-lived process holding the key in its heap).
2. Confirm the key is resident: `grep -a -c "$SECRET" /proc/$PID/mem` → ≥1.
3. Arm: load the module `redact=1 scrub=1`, register the secret bytes.
4. Control: module unloaded → LiME dump contains the secret.
5. Deployed: module loaded → LiME dump has **0** copies (deceived), and
   `/proc/$PID/mem` no longer contains it (destroyed).

**Secondary — ssh-agent (PID targeting).** `ssh-add` a real ed25519 key; register
`ssh-agent`'s PID. On OpenSSH ≥8.0 the private key is *shielded* (encrypted in RAM),
so byte-scan can't find it — which is exactly why **PID** targeting is the right
mechanism: the operator doesn't need the bytes, they name the process.

### Kernel-space (deceive only)

**Primary — kernel keyring.** `keyctl add user demo_key "REAL-SECRET-VALUE" @u`.
The one-time kprobe captures the payload page; `redact=1` makes the string vanish
from the dump while `keyctl print` still returns it live (deceive, never destroy —
the kernel needs the key).

**Runner-up — WireGuard** (real VPN identity key). **Stretch — LUKS/dm-crypt** (the
disk key, recovered by `aeskeyfind` in the control and absent when deceived).

### The demo apps (illicit framing)

The "real program" should be the illicit operation itself; the "secret" is the evidence
that ties the actor to it.

| Illicit activity | Real program | Secret the analyst wants (in RAM) | Verify |
|---|---|---|---|
| Dark-web market / C2 | Tor **onion service** | the service private key (`hs_ed25519_secret_key`) | binary → PID-target |
| C2 / botnet | a real **C2 server** | the C2 token, victim list, exfil endpoint | ASCII → value-target |
| Stolen-data exfil | a real **drop-site server** | the stolen credentials held in memory | ASCII → value-target |
| Ransomware / extortion | a **decryptor** holding the key | the decryption key | binary |
| Crypto laundering | a **wallet** | the wallet seed / private key | binary |
| Encrypted comms | Signal / Matrix | session keys / decrypted messages | binary |
| Encrypted evidence disk | **LUKS** (kernel) | the disk-encryption key | `aeskeyfind` |

**Recommended demo stack:** (1) a real **C2 / drop-site service** with a real ASCII
payload (value-targeted, grep-able), (2) a **Tor onion service** (PID-targeted), (3) a
**LUKS-encrypted disk** (kernel, deceive-only). Narrative: *"an analyst seizes the actor's
running machine and dumps memory to recover the C2 token / the market's onion key / the
disk key; the actor's tool lets the dump complete but returns none of it."*

---

## 6. The honest claim (and the hard floors)

> On a host the operator has **armed in advance**, this module can withhold a
> **named, currently-resident** secret from an **in-guest** LiME/AVML dump — the
> examiner completes a full-size, container-valid image that does not contain the
> registered bytes (and, with source-scrub, the live RAM copy too).

What it **cannot** claim, and must state:

- The module is visible (`lsmod`, sysfs, `dmesg`, taint 12288, kprobe list, kallsyms)
  and root can `rmmod` it or set `deceive=0`.
- The `.ko`, build tree, journal and history persist on disk — the tool is
  attributable from disk alone.
- Out-of-guest acquisition (hypervisor snapshot, DMA/PCILeech, cold boot) is
  completely unaffected.
- Only the secrets the operator explicitly registered are protected; copies in
  page cache / swap / child processes / earlier dumps are not.
- The deceived dump is structurally recognizable as tampered (L1, not L3).

The defensible position is **"selective containment of a named, armed-in-advance,
in-guest secret"**, not stealth and not completeness.

---

## 7. Prior art (for the report)

- **Bulygin** — "magic string" memory scanning + hooking kernel→userspace copies to
  scrub marked regions (the exact `value_register` mechanism).
- **Palutke et al., FSIDI 33 (2020)** — hiding process memory from dumps; regions
  are chosen by the attacker (i.e., the operator supplies the location).
- **Halderman et al., USENIX Sec '08 "Lest We Remember"** — cold-boot recovery of
  dm-crypt keys via the AES key schedule (`aeskeyfind`).
- **dm-crypt maintainer (Milan Broz)** — the master key lives in `struct crypt_config`
  and the per-CPU crypto tfm key schedule; `dmsetup table --showkeys` prints it.
- **WireGuard** `struct noise_static_identity` / `struct noise_handshake`
  (`drivers/net/wireguard/noise.h`) — the static private key is clamped Curve25519.
- **Kernel keyring** `struct user_key_payload` (`include/keys/user-type.h`) — inline
  `data[]`, single `kmalloc` object.
- **GOODKIT (OSDI '26)** — kernel-side process/module/VMA traversal is standard, low-risk.

---

## 8. Next steps (implementation order)

1. Multi-entry registries + `value_register` (unblocks the real-service demo).
2. `pid_register` (unblocks ssh-agent).
3. Operator helper + `LD_PRELOAD` shim.
4. Kernel keyring kprobe.
5. Run the full real-app demo (service + ssh-agent + keyring) on the host, document
   each under `docs/TEST-*.md` and `results/`, and push.
