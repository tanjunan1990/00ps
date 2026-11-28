# Recovering a decrypted wallet key from a Linux RAM dump — the forensic analyst's workflow

**Date:** 2026-11-28 · **Author:** researcher-forensics (task t2) · **Audience:** architect + team

**Question.** When a cryptocurrency wallet has been *unlocked* in memory on a
Linux host, what is the real, defensible end-to-end workflow a forensic analyst
follows to acquire the RAM, carve the key material, and **prove** that the
carved bytes are the wallet's actual key — so that our demo reflects a
legitimate analyst rather than an invented one?

**Bottom line.**

- The decrypted key material (BIP-39 mnemonic, BIP-32 extended private key
  `xprv`, or per-address WIF keys) is only recoverable from RAM when **all three
  conditions hold**: (1) the wallet was **unlocked** at or shortly before the
  acquisition and its key material is still resident in the process's heap/stack
  or memory-mapped regions; (2) the process's pages were **not swapped out** to a
  swap file/partition (or the swap is encrypted with a key the analyst cannot
  obtain); and (3) the system was **not hibernated**, because suspend-to-disk
  writes a full-RAM image (including plaintext keys) to the hibernation file.
- Acquisition is done with **LiME** (in-kernel, `format=lime` with a digest
  sidecar, or over TCP) or **AVML** (userland static binary that reads
  `/proc/kcore`, `/dev/crash`, or `/dev/mem`, and writes the same LiME format
  when uncompressed). AVML is preferable on hardened hosts that forbid loading
  an LKM; LiME is preferable when `/proc/kcore` is restricted or the source must
  be the kernel's own view.
- Search is a funnel: **broad `strings`/`grep`** → **Volatility 3 YARA
  (`yarascan.YaraScan` over physical memory, `linux.vmayarascan.VmaYaraScan`
  over process VMAs)** with purpose-built xprv/xpub/mnemonic/WIF rules →
  **`bulk_extractor`** → **`aeskeyfind`/`rsakeyfind`** for symmetric/RSA keys.
- **Carving is not proof.** The analyst proves ownership by (a) validating the
  Base58Check structure and version bytes, (b) deriving the master public key and
  a set of addresses from the candidate, (c) matching those addresses against
  the addresses the wallet actually used (on-chain history), (d) importing the
  `xprv` into a fresh wallet and confirming it reproduces the same receive/change
  addresses, and (e) — the gold standard — signing a challenge message with a
  derived private key whose address holds a UTXO.

This document is **methodology only**: no dump was taken and no host was
touched. There is therefore no measurement to report under the repository's
evidence rule; everything below is cited procedure plus illustrative commands
and rule fragments to be run in the analyst's (air-gapped) analysis environment.

---

## 0. Standing rules for the analyst

These are the constraints that make the rest of the workflow coherent:

1. **Volatility order.** Collect volatile data before touching disk or powering
   down ([RFC 3227](https://www.rfc-editor.org/rfc/rfc3227.txt),
   [NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final)). RAM is step ~3
   of the collection sequence, before filesystem and logs.
2. **Authorisation and chain of custody.** The analyst works under lawful
   authority (incident response, estate recovery, court order, or the owner's
   own recovery). Every copy is hashed and logged.
3. **Air-gapped verification.** Once key material is carved it is a *secret*.
   Derivation/import is done on an isolated, non-networked machine; the material
   is handled as evidence.
4. **Do not trust the host's own tools blindly.** RFC 3227 itself warns that the
   system's programs may be subverted; an analyst records what was run and
   cross-checks the memory view against disk and logs (see
   [`docs/ACQUISITION-ANALYST-PATH-RESEARCH.md`](../docs/ACQUISITION-ANALYST-PATH-RESEARCH.md)).

---

## 1. Why the key is only in RAM when the wallet is *unlocked*, with no swap and no hibernation

A wallet's secret material exists in three states on disk/in memory:

| State | Where the key material is | Recoverable from RAM? |
|---|---|---|
| **Locked / never unlocked** | On disk as ciphertext (e.g. Electrum's AES-256-CBC wallet file) plus, at most, a password verifier / KDF state in memory | No plaintext key in RAM — only a password hash or key-stretching state |
| **Unlocked, resident** | Decrypted seed/mnemonic/`xprv`/WIF keys in the process's anonymous heap and stack (and, briefly, in derived buffers) | **Yes** — the plaintext is in RAM |
| **Unlocked but paged out** | Plaintext moved to swap | No (it is on disk now), unless swap is absent/encrypted |
| **Hibernated (S4)** | Full RAM image written to the hibernation file on disk | No (it is on disk); a post-hibernate resume may leave a stale copy in RAM too |

The three preconditions are therefore each necessary for the *RAM-only* story:

1. **Unlocked.** A locked wallet decrypts its master key only transiently after
   the user supplies the password. Once locked or closed, well-built wallets
   zero the buffers and drop the pages — the Monero study documents exactly this
   behaviour (`epee::mlocked` + zeroization; the key is "only applicable while
   the Monero CLI or GUI is still running and its memory remains resident") — see
   [Advanced Monero wallet forensics](https://www.sciencedirect.com/science/article/pii/S2666281725001283).
2. **No swap.** The Linux kernel may write anonymous pages to swap under memory
   pressure. If the wallet process's pages are swapped, the plaintext key is on
   the disk, not in RAM — so the RAM dump no longer contains it. An analyst
   checks `/proc/swaps`, `swapon -s`, and the fstab before concluding RAM is the
   right source. (Encrypted swap changes the calculus only if the analyst cannot
   obtain the swap key.)
3. **No hibernation.** Suspend-to-disk writes the whole of RAM to the
   hibernation file (`/sys/power/image_size`, `swsusp`). A system that hibernated
   has the key on disk even if it is currently running; a RAM-only dump is then
   the wrong acquisition target.

**Practical consequence for the demo.** The realistic scenario is a
short-lived, deliberately configured test host: swap off (`swapoff -a`, no swap
partition), hibernation disabled, wallet opened and **unlocked**, then the dump
is taken while the wallet is still resident. This is also what prior art did —
see the van der Horst et al. scenario table in [IEEE Access 2017](https://ieeexplore.ieee.org/document/8058429), which distinguishes
"wallet not encrypted" from "wallet encrypted / after unlock / outgoing tx".

---

## 2. Phase 1 — Acquisition: LiME vs AVML

Both tools produce a LiME-format image, which is what Volatility 3's `LimeLayer`
parses. The choice is operational, not a format difference.

### 2.1 LiME (Linux Memory Extractor)

LiME is a loadable kernel module that reads physical System RAM ranges from
inside the kernel and writes them to a local file or over TCP
([LiME](https://github.com/504ensicsLabs/LiME)).

Build against the running kernel headers, then load with `insmod`:

```sh
# on the analysis/build host with matching headers:
make                                  # produces lime-$(uname -r).ko
# on the target, copy the .ko and run:
sudo insmod ./lime-$(uname -r).ko "path=/mnt/evidence/ram.lime format=lime digest=sha256"
sudo rmmod lime
```

Over the network (preferred when the target's own disk must not be modified):

```sh
sudo insmod ./lime-$(uname -r).ko "path=tcp:4444 format=lime digest=sha256"
# collector:
nc <target-ip> 4444 > ram.lime
nc <target-ip> 4444 > ram.lime.sha256     # digest is a second, separate connection
```

Key `format` values (from the LiME README):

- `lime` — each physical range is prefixed with a fixed-size header carrying
  address-space info; **this is what Volatility parses**.
- `padded` — non-System-RAM ranges zero-padded from physical address 0.
- `raw` — concatenated System RAM with no headers; position info is lost and
  most tools cannot analyse it (not recommended).

`digest=sha256` writes a sidecar hash (`ram.lime.sha256`), `compress=1` uses
zlib (decompress with `pigz`/`unpigz`), `dio=1` enables Direct I/O. Note the
README's warning that `digest`/`compress` increase in-kernel code complexity and
overwrite a little extra memory during acquisition — the analyst records that
trade-off.

### 2.2 AVML (Acquire Volatile Memory for Linux)

AVML is a portable, static Rust binary that runs in userland and does **not**
require on-target compilation or an LKM. It reads `/proc/kcore` (falling back to
`/dev/crash`, then `/dev/mem`) and, when uncompressed, writes the **LiME output
format** ([AVML](https://github.com/microsoft/avml)).

```sh
avml acquire output.lime                 # uncompressed LiME-format image
avml acquire --compress output.lime.compressed   # Snappy page compression
avml convert output.lime.compressed output.lime  # decompress for analysis
# stream without touching the target's disk:
avml stream tcp collector.example.com:9000        # collector: nc -l 9000 > snapshot.lime
```

Important constraints (from the AVML README):

- If the kernel feature **`kernel_lockdown`** is enabled, AVML cannot acquire
  memory at all.
- AVML validates source ranges and reads a first chunk before producing output;
  a failed read/write ends acquisition (it does not silently switch sources).
- Output paths are created exclusively; a partial output must be removed before
  retry.

### 2.3 Choosing between them

| Consideration | LiME | AVML |
|---|---|---|
| Requires kernel headers / build | Yes (matching `.ko`) | No (static binary) |
| Requires `insmod` (taints kernel) | Yes | No |
| Works under `kernel_lockdown` | No (module load restricted) | No (acquisition blocked) |
| Footprint during acquisition | Minimal kernel interaction; extra only if digest/compress | Small userland process |
| Format for Volatility | `lime` | LiME format (uncompressed) |
| Network/remote capture | TCP `path=tcp:port` | `stream tcp`/`upload`/Azure Blob |

For the demo, either is realistic. A "forensically sound" story uses
`format=lime digest=sha256` and records the hash, the tool version, the kernel
release, and the time — matching the sibling research in
[`docs/ACQUISITION-METHODS.md`](../docs/ACQUISITION-METHODS.md) and
[`results/`](../results/README.md).

---

## 3. Phase 2 — Orient inside the image

Before carving, confirm the image parses and locate the wallet process.

```sh
vol -f ram.lime banners                       # kernel banner → picks the right symbol table (ISF)
vol -f ram.lime linux.pslist                  # process list
vol -f ram.lime linux.psaux                   # process + full argv
vol -f ram.lime linux.proc.Maps --pid <PID>   # memory maps of the wallet process
vol -f ram.lime linux.elfs --pid <PID>        # loaded libraries
vol -f ram.lime linux.lsmod                   # loaded kernel modules
```

`banners` matters because Volatility 3 selects the Linux symbol table by
matching the `Linux version …` banner; without a usable ISF, the
structure-aware plugins (`pslist`, `proc.Maps`, `vmayarascan`) cannot run. The
wallet process (e.g. `electrum`, `bitcoin-qt`, `monero-wallet-cli`) is
identified in `pslist`/`psaux`; its PID then scopes the VMA scan.

For a raw scan that does **not** depend on kernel symbols, `strings`/`grep` and
`bulk_extractor` still work directly on the image bytes.

---

## 4. Phase 3 — Search and carve

### 4.1 Broad string extraction (`strings` + `grep`)

```sh
strings -a -t x ram.lime > ram.strings

# Extended keys (BIP-32/SLIP-0132), Base58Check excludes 0 O I l:
grep -aoE '(xprv|xpub|zprv|zpub|yprv|ypub|tprv|tpub)[1-9A-HJ-NP-Za-km-z]{107}' ram.strings

# WIF private keys (mainnet 5/K/L, 51-52 chars; testnet 9/c):
grep -aoE '\b[5KLc9][1-9A-HJ-NP-Za-km-z]{50,51}\b' ram.strings

# BIP-39: 12 or 24 lowercase words (naive — many false positives):
grep -aoE '(\b[a-z]{3,8}\b ){11}\b[a-z]{3,8}\b' ram.strings
```

The word-level mnemonic grep is intentionally naive. Mnemonics are often stored
as a joined string, a JSON list, or a Python list, so the analyst also runs a
wordlist intersection against the official
[BIP-39 2048-word list](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki):

```sh
# keep only strings made exclusively of BIP-39 words (12/24 tokens)
# (illustrative awk/grep pipeline over the BIP-39 wordlist)
grep -oE '\b[a-z]+\b' ram.strings | sort -u > words.seen
comm -12 <(sort bip39-english.txt) words.seen > words.bip39
```

### 4.2 Volatility 3 YARA

Volatility 3 ships two relevant plugins (class names confirmed in the 2.28.3
tree — see
[`volatility3.plugins.yarascan`](https://volatility3.readthedocs.io/en/latest/volatility3.plugins.yarascan.html)
and `linux.vmayarascan.VmaYaraScan`):

- **`yarascan.YaraScan`** — scans the **primary (physical) layer** — i.e. the
  whole image — using YARA rules.
- **`linux.vmayarascan.VmaYaraScan`** — walks each task's virtual memory areas
  (VMA) and scans them; accepts `--pid` to scope to the wallet process.

Options (from the `yarascan.py` source): `--yara-file <file>` (or a URI),
`--yara-string <inline>`, `--yara-compiled-file <file>`, `--max-size` (default
`0x40000000` = 1 GiB), `--insensitive`, `--wide`.

```sh
# whole physical image:
vol -f ram.lime yarascan.YaraScan --yara-file wallet_keys.yar

# per-process VMA scan, scoped to the wallet:
vol -f ram.lime linux.vmayarascan.VmaYaraScan --yara-file wallet_keys.yar --pid <PID>

# inline single-string scan:
vol -f ram.lime yarascan.YaraScan --yara-string "xprv" --wide
```

(Naming note: Volatility **2** called these `linux_yarascan` and `yarascan`; in
Volatility **3** the class names are `YaraScan` / `VmaYaraScan` above. On older
3.x builds the class was sometimes spelled `Yarascan` — the analyst runs
`vol -f ram.lime -h` or `vol -h` and uses the exact registered name.)

### 4.3 Purpose-built YARA rules

These are *starting-point* rules, not a guarantee of a clean hit. They exploit
the fixed prefixes and length of BIP-32/SLIP-0132 and WIF encodings.

```yara
rule bip32_extended_keys
{
  meta:
    description = "BIP-32/SLIP-0132 extended keys (xprv/xpub/zprv/zpub/yprv/ypub + testnet)"
    author = "researcher-forensics (illustrative)"
  strings:
    $x = /(xprv|xpub|zprv|zpub|yprv|ypub|tprv|tpub)[1-9A-HJ-NP-Za-km-z]{107}/
  condition:
    $x
}

rule wif_private_keys
{
  meta:
    description = "Wallet Import Format private keys (mainnet + testnet prefixes)"
  strings:
    $w = /\b[5KLc9][1-9A-HJ-NP-Za-km-z]{50,51}\b/
  condition:
    $w
}

rule bip39_mnemonic_candidates
{
  meta:
    description = "12-word lowercase candidate runs; ALWAYS validate against BIP-39 wordlist"
  strings:
    $m = /(\b[a-z]+\b ){11}\b[a-z]+\b/
  condition:
    $m
}
```

Use `--wide` when the wallet stores strings as UTF-16 (less common on Linux than
Windows, but the flag exists for that reason). Every hit is a *candidate*:
YARA proves byte presence, not key validity — validation is Phase 5.

### 4.4 `bulk_extractor`

`bulk_extractor` scans a raw image with independent scanners and writes
per-feature text files
([Kali docs](https://www.kali.org/tools/bulk-extractor/),
[upstream](https://github.com/simsong/bulk_extractor)).

```sh
# AES key scanner is enabled by default (128/256-bit schedules):
bulk_extractor -o be-out ram.lime

# wordlist scanner (BIP-39 words) is OFF by default — enable it:
bulk_extractor -o be-out -e wordlist -S word_min=3 -S word_max=8 ram.lime

# disable everything except one scanner for speed:
bulk_extractor -o be-out -x all -e aes ram.lime
```

Outputs of interest: `aes_keys.txt`, `wordlist.txt`, `find.txt`, and the
histogram files. The AES scanner is the built-in analogue of `aeskeyfind`.

### 4.5 `aeskeyfind` / `keyfind` / `rsakeyfind`

The Princeton key-finders originate from Halderman et al.'s cold-boot work
([Lest We Remember](https://dl.acm.org/doi/10.5555/1496711.1496715),
[Princeton memory code](https://citp.princeton.edu/our-work/memory/code/)).
"`keyfind`" is the family name; the concrete tools are:

```sh
aeskeyfind -q ram.lime                 # locate scheduled AES-128/256 keys
aeskeyfind -t 10 ram.lime              # max bit-errors tolerated in a key schedule
rsakeyfind ram.lime                    # locate BER-encoded RSA private keys
rsakeyfind ram.lime modulus.hex        # locate keys matching a known modulus
```

Usage is confirmed in the Kali package docs
([aeskeyfind](https://www.kali.org/tools/aeskeyfind/),
[rsakeyfind](https://www.kali.org/tools/rsakeyfind/)). `aeskeyfind` performs an
entropy test and tolerates bit decay in the key schedule — it targets **symmetric**
keys. In a wallet investigation that is the right tool when the target is the
wallet file's own encryption key (Electrum uses AES-256-CBC, per the [JFS
paper](https://onlinelibrary.wiley.com/doi/abs/10.1111/1556-4029.70357)) or a
full-disk-encryption key, rather than the wallet's `xprv`/mnemonic (which is
recovered by the string/YARA path above).

---

## 5. Phase 4 — Prior art

The workflow above is assembled from published work; the demo should reference
these, not invent them.

1. **Halderman, Schoen, Heninger, Clarkson, Paul, Calandrino, Feldman,
   Appelbaum, Felten — "Lest We Remember: Cold-Boot Attacks on Encryption Keys",
   USENIX Security 2008 / CACM 2009.**
   The origin of `aeskeyfind`/`rsakeyfind`, key-schedule identification, and
   error-tolerant key reconstruction.
   [ACM DL](https://dl.acm.org/doi/10.5555/1496711.1496715) ·
   [CACM](https://dl.acm.org/doi/fullHtml/10.1145/1506409.1506429) ·
   [Princeton code](https://citp.princeton.edu/our-work/memory/code/).

2. **van der Horst et al. — "Process Memory Investigation of the Bitcoin Clients
   Electrum and Bitcoin Core", IEEE Access, vol. 5, 2017.**
   The canonical memory-forensics study of the two Bitcoin clients: scenario
   matrix (encrypted vs unencrypted wallet, post-unlock, outgoing tx), and
   recovery of private/public keys, addresses and labels from process memory.
   [IEEE Xplore 8058429](https://ieeexplore.ieee.org/document/8058429).

3. **"Cryptocurrency forensics: Forensic analysis of the Electrum wallet to
   uncover artifacts", Journal of Forensic Sciences, vol. 71, issue 5
   (DOI 10.1111/1556-4029.70357).**
   Electrum v4.5.5 on Windows 10 VMs; methodology is Exterro FTK Imager +
   Volatility 3 (`filescan`, `dumpfiles`) + targeted Python scripts. Notably:
   the YARA rule for `xprv` produced **no** valid hit, while a Python script
   recovered the extended private key; a `zpub` (native segwit) was analysed
   instead of legacy `xpub`; recovered addresses/keys were re-imported into
   Electrum to confirm usability, and non-usable "keys" were rejected as false
   positives. [Wiley](https://onlinelibrary.wiley.com/doi/abs/10.1111/1556-4029.70357).

4. **"Advanced Monero wallet forensics: Demystifying off-chain artifacts to trace
   privacy-preserving cryptocurrency transactions", Forensic Science
   International: Digital Investigation, 2025.**
   Open-sources a **Volatility 3 plugin (`MoeyEx`)** that scans memory dumps for
   instances managing Monero spend/view keys, plus decryption scripts for the
   wallet keys/cache files; documents `mlock` + zeroization behaviour and the
   "only while running" recovery window.
   [ScienceDirect](https://www.sciencedirect.com/science/article/pii/S2666281725001283) ·
   [DFRWS PDF](https://dfrws.org/wp-content/uploads/2025/10/Advanced-Monero-wallet-forensics-Demystifying-of_2025_Forensic-Science-Inte.pdf).

5. **"A Study on the Digital Forensics Artifacts Collection and Analysis of
   Browser Extension-Based Crypto Wallet" (2023).**
   Memory-artifact collection/analysis of four browser-extension wallets that
   all follow BIP-39; uses the 2048-word list for mnemonic recognition.
   [KoreaScience](https://koreascience.kr/article/JAKO202319440278570.pub).

6. **IEEE Access 2019 (document 8878085)** — "locate and extract important
   Bitcoin artifacts … acquire the RAM, `pagefile.sys` and `hiberfil.sys`", a
   Python-based tool; relevant specifically because it pairs RAM with the swap
   and hibernation sources this document warns about.
   [IEEE Xplore 8878085](https://ieeexplore.ieee.org/document/8878085).

**Wallet-focused plugins/carve tools to cite in the demo:**

- **MoeyEx** (Monero) — a real Volatility 3 plugin for wallet key material
  ([paper](https://www.sciencedirect.com/science/article/pii/S2666281725001283)).
- **`btcrecover`** / **`pywallet`** — wallet-file password recovery, not memory
  carving, but the standard companion tool for the *locked* case.
- **`hd-wallet-derive`**, **`iancoleman/bip39`**, **libbitcoin `bx`** — key/address
  derivation helpers used in the verification phase (Section 6), not carvers.

There is no widely adopted, maintained *generic* "Electrum/Bitcoin wallet
Volatility plugin"; the published Electrum work uses YARA + custom Python, which
is exactly why the demo's own custom YARA rules (Section 4.3) are the realistic
choice rather than a plug-and-play plugin.

---

## 6. Phase 5 — Verification: proving the carved bytes are the real key

A YARA or `grep` hit is a *candidate string*, nothing more. The analyst proves
it is the wallet's key in escalating steps. Each step raises confidence; step
6.5 is dispositive.

### 6.1 Validate the encoding

- **`xprv`/`xpub` (BIP-32).** Base58Check over an 82-byte payload; version bytes
  `0x0488ADE4` (`xprv`) / `0x0488B21E` (`xpub`) mainnet, `0x04358394` (`tprv`) /
  `0x043587CF` (`tpub`) testnet. Decode, check the 4-byte checksum
  (double-SHA256), check the 78-byte body (version/depth/parent-fp/child/chain
  code/key).
- **`zpub`/`ypub`/`zprv`/`yprv` (SLIP-0132).** Script-type version bytes for
  extended *public* keys: `ypub 0x049D7CB2`, `zpub 0x04B24746` (mainnet); the
  extended *private* key keeps `xprv` — so a carved `xprv` plus a `zpub`/`ypub`
  means the wallet used segwit.
  ([BIP-32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki),
  [SLIP-0132](https://github.com/satoshilabs/slips/blob/master/slip-0132.md)).
- **WIF.** Version byte `0x80` mainnet (`5`), `0xEF` testnet (`9`/`c`); 33-byte
  payload + checksum, optionally a `01` compression suffix.
- **BIP-39.** Every word must be in the 2048-word list; 12/24 words; the
  checksum is the last `ENT/32` bits (length-dependent), verified by
  recomputing the SHA-256 of the entropy.

A candidate that fails Base58Check checksum or wordlist membership is a false
positive (the JFS paper reports exactly this: reconstructed "keys" that failed
import were rejected as non-usable).

### 6.2 Derive the master public key / addresses

From an `xprv`, derive the matching extended public key and a set of addresses,
then compare with the wallet's real addresses. Derivation paths to try, in
order, depending on the wallet:

- **BIP-44 (legacy P2PKH):** `m/44'/0'/0'/0/i` (receive), `/1/i` (change).
- **BIP-49 (P2SH-P2WPKH):** `m/49'/0'/0'/…` — `ypub`.
- **BIP-84 (P2WPKH):** `m/84'/0'/0'/…` — `zpub`.
- **Electrum standard wallets:** `m/0'` account, receive `m/0'/0/i`, change
  `m/0'/1/i` (confirm against the target Electrum version's restore dialog).
- **BIP-39 → seed → master key:** PBKDF2-HMAC-SHA512, password = mnemonic, salt
  = `"mnemonic"` + optional passphrase, 2048 iterations → 64-byte seed → BIP-32
  root ([BIP-39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki),
  [SLIP-0010](https://github.com/satoshilabs/slips/blob/master/slip-0010.md)).

Illustrative offline helper (Python, `bip_utils`; run air-gapped):

```python
from bip_utils import (
    Bip39SeedGenerator, Bip32Slip10Secp256k1, Bip44, Bip44Coins, Bip44Changes,
)

# --- from a mnemonic ---
seed = Bip39SeedGenerator("word1 word2 ... word12").Generate()  # passphrase optional
bip32 = Bip32Slip10Secp256k1.FromSeed(seed)
print("xprv:", bip32.PrivateKey().ToExtended())
print("xpub:", bip32.PublicKey().ToExtended())

acct = Bip44.FromSeed(seed, Bip44Coins.BITCOIN).Purpose().Coin().Account(0)
print("acct xprv:", acct.PrivateKey().ToExtended())
print("acct xpub:", acct.PublicKey().ToExtended())
print("addr 0 (ext):", acct.Change(Bip44Changes.CHAIN_EXT).AddressIndex(0).PublicKey().ToAddress())

# --- from a carved xprv directly (no mnemonic) ---
node = Bip32Slip10Secp256k1.FromExtendedKey(carved_xprv)
print("derived xpub:", node.PublicKey().ToExtended())
```

Command-line equivalents with libbitcoin's `bx`:

```sh
echo <xprv> | bx hd-to-public          # derive xpub from xprv
echo <xprv> | bx hd-to-ec              # master private key (secp256k1)
echo <xprv> | bx hd-to-wif             # WIF
```

### 6.3 Match against addresses the wallet actually used

Collect ground-truth addresses from independent evidence:

- the wallet's own receive/change address history (labels, address book),
- an on-chain explorer lookup for the wallet's transactions/UTXOs,
- any outgoing transaction outputs or QR codes saved by the user.

Then compare the derived addresses. A **match on several consecutive receive
addresses** (not just the first, which a `zpub`/`xpub` alone could produce) is
strong evidence that the carved `xprv` is the wallet's master key.

### 6.4 Import the `xprv` into a fresh wallet

Restore on a clean, air-gapped wallet instance from the carved master key:

- **Electrum:** "Restore a wallet" → "I have a master key" → paste `xprv` (and
  confirm the correct script type) → Electrum derives the same addresses.
- **Bitcoin Core:** `sethdseed` / `importmulti` with the master key or derived
  descriptors.

If the fresh wallet reproduces the exact receive/change addresses (and balances)
the analyst already established in 6.3, the carve is confirmed. This mirrors the
JFS paper's re-import step, which is how they distinguished usable keys from
false positives.

### 6.5 Prove control of funds (dispositive)

Address matching proves *derivation*, not *ownership* — a public key can also
derive addresses. To prove the analyst holds the **private** key, sign a
challenge:

```sh
# sign a unique message with a derived private key, verify against its address:
electrum signmessage <address> "challenge nonce …"
# or with bx / python-ecdsa over the WIF/EC key, then verify the signature.
```

A valid signature under an address that holds a UTXO (or a small, authorised
test spend of a UTXO) is the only step that conclusively proves the recovered
bytes control the funds. For a demo, a `signmessage` round-trip is the clean,
non-destructive equivalent.

---

## 7. End-to-end checklist

1. **Preconditions confirmed:** wallet unlocked and resident; `swapon -s`
   empty / swap off; no hibernation image (`/sys/power/` state, no `hiberfil`/`swsusp`).
2. **Acquire:** LiME `format=lime digest=sha256` (or AVML `acquire`), over TCP or
   to external media; record tool version, kernel, hash, timestamp.
3. **Validate the image:** `vol -f ram.lime banners`; confirm the container
   (LiME headers) parses; record the digest check.
4. **Orient:** `linux.pslist` / `linux.psaux` to find the wallet PID;
   `linux.proc.Maps` and `linux.elfs` for its regions/libraries.
5. **Broad carve:** `strings -a -t x` + `grep` for `xprv/xpub/zprv/zpub/ypub/ypub`,
   WIF, and BIP-39 word runs.
6. **Targeted carve:** Volatility `yarascan.YaraScan` (physical) and
   `linux.vmayarascan.VmaYaraScan --pid <PID>` with the Section 4.3 rules;
   `bulk_extractor` (AES + wordlist); `aeskeyfind`/`rsakeyfind` for symmetric/RSA
   keys if the wallet-file or FDE key is the target.
7. **Validate candidates:** Base58Check/checksum and version bytes; BIP-39
   wordlist + checksum; discard non-usable strings (false positives).
8. **Derive and match:** derive `xpub` + addresses at the wallet's derivation
   path; compare against the wallet's real on-chain addresses.
9. **Re-import:** restore from the `xprv` in a fresh air-gapped wallet; confirm
   identical receive/change addresses.
10. **Prove control:** sign a challenge message (or authorised test-spend a UTXO)
    with a derived private key.

---

## 8. Tool reference

| Step | Tool | Notes / source |
|---|---|---|
| Acquisition | [LiME](https://github.com/504ensicsLabs/LiME) | LKM; `format=lime`, `digest`, `compress`, TCP |
| Acquisition | [AVML](https://github.com/microsoft/avml) | static userland; `/proc/kcore`; LiME format; blocked by `kernel_lockdown` |
| Analysis | [Volatility 3](https://github.com/volatilityfoundation/volatility3) | `banners`, `linux.pslist/psaux`, `linux.proc.Maps`, `linux.elfs`, `yarascan.YaraScan`, `linux.vmayarascan.VmaYaraScan` |
| Carve | `strings` + `grep` | GNU binutils / coreutils |
| Carve | [bulk_extractor](https://github.com/simsong/bulk_extractor) | AES + wordlist scanners |
| Key find | [aeskeyfind](https://www.kali.org/tools/aeskeyfind/) · [rsakeyfind](https://www.kali.org/tools/rsakeyfind/) | Princeton; AES schedules / BER RSA keys |
| Verify | [Electrum](https://electrum.org/) / [Bitcoin Core](https://bitcoincore.org/) | restore-from-master-key / `sethdseed` |
| Derive | [libbitcoin `bx`](https://github.com/libbitcoin/libbitcoin-explorer), `bip_utils`, `iancoleman/bip39` (offline) | address/xpub derivation |
| Standards | [BIP-32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki), [BIP-39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki), [BIP-44](https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki), [SLIP-0010](https://github.com/satoshilabs/slips/blob/master/slip-0010.md), [SLIP-0132](https://github.com/satoshilabs/slips/blob/master/slip-0132.md) | encoding + derivation |

---

## Sources

- LiME — https://github.com/504ensicsLabs/LiME (README: formats, digest, compress, TCP).
- AVML — https://github.com/microsoft/avml (README: subcommands, memory sources, `kernel_lockdown`).
- Volatility 3 — https://volatility3.readthedocs.io/ and
  https://github.com/volatilityfoundation/volatility3 (`yarascan.py`,
  `linux/vmayarascan.py`, plugin index).
- `aeskeyfind` / `rsakeyfind` — https://www.kali.org/tools/aeskeyfind/ ,
  https://www.kali.org/tools/rsakeyfind/ , https://citp.princeton.edu/our-work/memory/code/ .
- `bulk_extractor` — https://www.kali.org/tools/bulk-extractor/ , https://github.com/simsong/bulk_extractor .
- Halderman et al., "Lest We Remember" — https://dl.acm.org/doi/10.5555/1496711.1496715 ,
  https://dl.acm.org/doi/fullHtml/10.1145/1506409.1506429 .
- van der Horst et al., "Process Memory Investigation of the Bitcoin Clients
  Electrum and Bitcoin Core", IEEE Access 5 (2017) — https://ieeexplore.ieee.org/document/8058429 .
- "Cryptocurrency forensics: Forensic analysis of the Electrum wallet to uncover
  artifacts", J. Forensic Sci. 71(5), DOI 10.1111/1556-4029.70357 —
  https://onlinelibrary.wiley.com/doi/abs/10.1111/1556-4029.70357 .
- "Advanced Monero wallet forensics …", Forensic Sci. Int.: Digit. Investig. (2025) —
  https://www.sciencedirect.com/science/article/pii/S2666281725001283 ,
  https://dfrws.org/wp-content/uploads/2025/10/Advanced-Monero-wallet-forensics-Demystifying-of_2025_Forensic-Science-Inte.pdf .
- "A Study on the Digital Forensics Artifacts Collection and Analysis of Browser
  Extension-Based Crypto Wallet" (2023) — https://koreascience.kr/article/JAKO202319440278570.pub .
- Bitcoin artifact acquisition (RAM/pagefile/hiberfil), IEEE Access (2019) —
  https://ieeexplore.ieee.org/document/8878085 .
- BIP-32/39/44 — https://github.com/bitcoin/bips ; SLIP-0010/0132 —
  https://github.com/satoshilabs/slips .
- RFC 3227 — https://www.rfc-editor.org/rfc/rfc3227.txt .
