# Electrum-recovery runbook — analyst control side (host `df-proj`)

**Status: plan only. Nothing in this document has been executed.** No dump was
taken, no wallet installed, no host touched. Every command below is the
procedure to run later; every `[PRE-FLIGHT]` is a step that must be confirmed on
the live host before the command is trusted. There is therefore no measurement
to report yet under the repository's evidence rule (`results/`); this runbook is
the checklist that turns the two research notes into one executable session.

**Purpose.** Produce the *control* leg of the Electrum memory-recovery
demonstration: prove that, on a clean host with **no tripwire loaded**, a
competent analyst recovers a password-protected Electrum wallet's key material
from a single LiME dump. This is the baseline the `00ps` sensor is later judged
against — so the sensor (`tripwire_lkm`, `~/vestige/`) must be **absent** for the
entire run. Do not load anything from `~/vestige/` here.

**Scope.** The ANALYST (control) side only. Wallet install + creation, the
memory-only premise check, ONE LiME dump, search, and verification of the
recovered key. The tripwire/`00ps` test run is explicitly out of scope for this
task and this document.

**Target host facts** (verify each on arrival — the box is shared and may have
drifted):

| Fact | Value |
|---|---|
| Project / cloud | GCP `df-proj` |
| OS / kernel | Ubuntu, `7.0.0-1014-gcp` |
| RAM | ~8.1 GB |
| Swap | none |
| Disk free | ~54 GB |
| LiME | `~/LiME/src/lime-$(uname -r).ko` |
| Sensor module dir | `~/vestige/` (do **not** load from here in this run) |
| SSH | `ssh -i ~/.ssh/id_ed25519_00ps chomkleoo@136.85.118.28` |
| Sharing | shared with a friend — every step low-impact and sequenced |

Record `uname -r` in every artifact; every result in this project is
kernel-specific.

---

## 0. Standing rules for this run

1. **No tripwire.** Confirm `tripwire_lkm` is not in `lsmod` before and after
   every phase. This is a control; a loaded sensor invalidates it.
2. **Low impact.** One dump, one sequential read of it, then delete it. No
   repeated `strings`/`grep`/Volatility passes over an 8.6 GB file on the shared
   box. Heavy tools run off-host or not at all (see §5).
3. **Secrets stay out of git.** The seed, `xprv`, password, and `lightning_xprv`
   are test-only secrets; keep them in `~/electrum-demo/groundtruth/` with mode
   `600`, never commit them, and redact them from any pasted log.
4. **Test wallet, no funds.** Create an empty mainnet wallet (or testnet if the
   operator prefers) run **offline**; it exists only to be recovered. No UTXO,
   no spend.
5. **Log everything.** `script`/`tee` the session; a failed step written down is
   a result, an improvised session is a lost day.

---

## 1. Pre-flight — confirm before spending the single dump

Run §1 entirely before creating the wallet or touching memory acquisition. Every
item is cheap; the expensive step (§4) is not run until all of §1 passes.

```sh
ssh -i ~/.ssh/id_ed25519_00ps chomkleoo@136.85.118.28
mkdir -p ~/electrum-demo/session && cd ~/electrum-demo/session
exec > >(tee -a session.log) 2>&1
set -x

uname -a
cat /etc/os-release | head -3
nproc; free -h; df -h ~ /var/tmp
cat /proc/sys/kernel/tainted
lsmod | grep -E 'tripwire|lime' || echo "no tripwire, no lime loaded (good)"
```

### 1.1 LiME module is present and loadable

```sh
LIME="$HOME/LiME/src/lime-$(uname -r).ko"
ls -l "$LIME"                                   # [PRE-FLIGHT] exact path/vermagic
modinfo "$LIME" | grep -E '^vermagic|^version'  # must match uname -r

# Module-load prerequisites (same checks as docs/RUNBOOK-HOST.md §1)
cat /sys/kernel/security/lockdown 2>/dev/null || echo "no lockdown interface"
mokutil --sb-state 2>/dev/null || echo "mokutil not installed"
cat /proc/sys/kernel/modules_disabled            # must be 0
ls -d "/lib/modules/$(uname -r)/build" 2>/dev/null || echo "headers not installed"
```

`[PRE-FLIGHT]` If the prebuilt `.ko`'s vermagic differs from `uname -r` (kernel
was updated after LiME was built), the load fails; rebuild LiME first or obtain
the matching `.ko`. Do **not** attempt a dump with a mismatched module.

### 1.2 Memory-only premise holds (before the wallet exists)

```sh
swapon --show                       # expect: no output
free -h                             # Swap: 0B
cat /proc/swaps                     # expect: only the header line
grep -R swap /etc/fstab 2>/dev/null # expect: nothing
# Hibernation absent:
cat /sys/power/state                # [PRE-FLIGHT] no 'disk' state, or not usable
cat /sys/power/disk 2>/dev/null     # 'disabled'/'platform' with no swsusp image
ls /sys/power/resume* 2>/dev/null   # [PRE-FLIGHT] no resume device configured
cat /sys/power/image_size 2>/dev/null
```

`[PRE-FLIGHT]` Confirm `/sys/power/disk` and `image_size` match "no hibernation"
on this exact GCP guest (GCP guests typically have no hibernation support). If a
resume device or swap appears, the RAM-only story is broken; stop and record it.

### 1.3 Dump target is disk-backed, not tmpfs

```sh
df -T ~/electrum-demo /var/tmp
```

`[PRE-FLIGHT]` The image must land on a real filesystem (`ext4`/`xfs`/`btrfs`),
**not** `tmpfs` — a tmpfs image consumes the very RAM being dumped (see
`docs/RUNBOOK-HOST.md` §5). Verify free space ≥ ~10 GB (8.6 GB image + margin).

### 1.4 Python / Electrum environment

```sh
python3 --version                                  # [PRE-FLIGHT] CPython 3.x, not PyPy
python3 -c 'import sys; print(sys.maxunicode)'     # UCS-4 build is fine; the point is 1-byte ASCII str buffers
~/electrum-demo/venv/bin/electrum version 2>/dev/null || echo "not installed yet (§2)"
```

`[PRE-FLIGHT]` These are t1's "needs empirical pre-flight" items 1–2: confirm the
target runs **CPython 3** (ASCII `str` buffers findable by `strings`) and note
that the 32-byte scalar inside `electrum_ecc` is binary and not `strings`-findable.

### 1.5 Schedule — the shared-host gate

The single dump (§4) plus its one extraction pass is a bounded, ~2–4 minute
burst of disk/CPU. Before it: tell the friend, pick a quiet window, and confirm
nothing else heavy is running (`uptime`, `top -bn1 | head`). The dump is ONE
shot; do not retry because a retry is a second 8.6 GB write.

---

## 2. Install Electrum headless and create the password-protected wallet

### 2.1 Install (venv, pinned)

```sh
python3 -m venv ~/electrum-demo/venv
~/electrum-demo/venv/bin/pip install --upgrade pip setuptools wheel
~/electrum-demo/venv/bin/pip install "electrum==4.8.4"     # [PRE-FLIGHT] pin parity with t1 (a2f0ce2)
~/electrum-demo/venv/bin/electrum version                   # record exact version
```

`[PRE-FLIGHT]` t1 analyzed Electrum `master` at `ELECTRUM_VERSION = '4.8.4'`,
commit `a2f0ce2`. Pin to `4.8.4` if it is on PyPI; otherwise record the exact
installed version and **re-run t1's nine pre-flight checks against it** — the
whole search strategy is version-dependent. In particular confirm (t1 pre-flight
#4, #5): a native-segwit wallet has `wallet_type='standard'`, `seed_type='segwit'`
(or `'electrum'`), `use_encryption` on, and a plaintext `lightning_xprv` in the DB.

### 2.2 Create the wallet (offline, isolated data dir)

Isolate everything under `~/electrum-demo` so no real wallet on the box is
touched. Run the wizard once and capture the seed:

```sh
mkdir -p ~/electrum-demo/walletdata ~/electrum-demo/groundtruth
cd ~/electrum-demo
script -q -c "$HOME/electrum-demo/venv/bin/electrum -D $HOME/electrum-demo/walletdata --offline create" \
        ~/electrum-demo/groundtruth/create.log
```

Wizard choices (record them): **Standard wallet → Create a new seed → Segwit
(native, default) → enter the password twice.** The wizard prints the 12-word
**Electrum-native mnemonic** and the first addresses; save them to the ground-truth
file in §2.3. `[PRE-FLIGHT]` Confirm the exact `-D`/`--dir` and `--offline` flag
spellings on the installed build; the data-dir flag is the only isolation
guarantee, so it must be right.

> Password choice: use a distinctive, unique passphrase such as
> `ElectrumCtrlDemo-$(openssl rand -hex 8)`. Uniqueness is what makes the later
> `grep -F` for the password in RAM unambiguous.

### 2.3 Record ground truth

The task requires the **seed**, the **xprv**, and **one derived address**. t1
adds three more anchors that make the search and verification deterministic, so
record all six. Put them in a `600` file **and also keep them in the operator's
head/notes** — this file is itself the secret the demo is trying to protect.

```sh
GT=~/electrum-demo/groundtruth/gt.txt
: > "$GT"; chmod 600 "$GT"

# 1. Start the daemon and load/unlock the wallet.
~/electrum-demo/venv/bin/electrum -D ~/electrum-demo/walletdata daemon -d
~/electrum-demo/venv/bin/electrum -D ~/electrum-demo/walletdata load_wallet
~/electrum-demo/venv/bin/electrum -D ~/electrum-demo/walletdata unlock   # enter password

# 2. The three required values (the password is entered during the wizard and
#    recorded manually by the operator into gt.txt — it is never echoed).
~/electrum-demo/venv/bin/electrum -D ~/electrum-demo/walletdata getseed            # seed (12 words)
~/electrum-demo/venv/bin/electrum -D ~/electrum-demo/walletdata getmasterprivate   # on-chain account key
~/electrum-demo/venv/bin/electrum -D ~/electrum-demo/walletdata getunusedaddress   # one derived receive address

# 3. t1 anchors not exposed by the plain CLI — extract with a small helper (§2.4).
WALLET_FILE=$(ls ~/electrum-demo/walletdata/wallets/* | head -1)   # [PRE-FLIGHT] exact path
PASSWORD='<the operator-recorded wallet password>'                  # never echo it to a log
~/electrum-demo/venv/bin/python ~/electrum-demo/groundtruth/record_gt.py \
    "$WALLET_FILE" "$PASSWORD" >> "$GT"
```

`[PRE-FLIGHT]` `getmasterprivate`/`getseed`/`unlock` command names and their
prompt behaviour must be confirmed on the installed build (these are real
`commands.py` endpoints, but the prompt flow varies). For a native-segwit wallet
expect the on-chain account key to be a **`zprv…`** and `getmpk`/`xpub` to be a
**`zpub…`** (t1 §4.3; confirm prefix — mainnet vs testnet changes it).

### 2.4 Helper to read the t1 anchors out of the wallet DB

The CLI does not print `lightning_xprv`, `keystore.xpub`, or the `keystore.xprv`
**ciphertext blob**. Those are the deterministic RAM targets (t1 §6 pattern #1,
#2, #6), so a tiny helper reads them from the decrypted storage:

```python
#!/usr/bin/env python3
# ~/electrum-demo/groundtruth/record_gt.py  — [PRE-FLIGHT] validate APIs on the
# installed Electrum version before relying on this. Illustrative only.
import json, sys
from electrum import storage, keystore

wallet_file, pw = sys.argv[1], sys.argv[2]
st = storage.WalletStorage(wallet_file)
st.decrypt(pw)
d = json.loads(st.decrypted)
ks_d = d["keystore"]
ks = keystore.load_keystore(ks_d)          # name differs across versions — confirm
print("wallet_type=", d.get("wallet_type"))
print("seed_type=", ks_d.get("seed_type"))
print("use_encryption=", ks_d.get("use_encryption", "?"))
print("keystore.xprv_ciphertext=", ks_d.get("xprv"))   # AES-256-CBC base64 (at rest)
print("keystore.xpub=", ks_d.get("xpub"))               # zpub/xpub — always plaintext
print("lightning_xprv=", d.get("lightning_xprv"))       # plaintext zprv (m/67')
print("lightning_privkey2=", d.get("lightning_privkey2"))
print("onchain_xprv_plaintext=", ks.get_master_private_key(pw))  # transient plaintext
```

`[PRE-FLIGHT]` The `keystore.load_keystore` entry point, the `wallet_type` field
name, and `get_master_private_key`'s argument must be checked against the
installed version. This helper is the non-essential leg; if it does not run
cleanly, the demo can still proceed from the CLI values plus the wallet file
itself (decrypt with `storage.decrypt` is the same code t1 cites).

### 2.5 Keep the wallet resident and unlocked for the dump

The memory-only premise needs the wallet **unlocked** and its daemon **resident**
at dump time. After §2.3 the daemon holds `storage.decrypted` (plaintext JSON),
`keystore.xpub` (zpub), `lightning_xprv` (zprv), and `_password_in_memory`
(t1 §4). Confirm the daemon is the process to dump, not the one-shot CLI:

```sh
pgrep -af electrum          # [PRE-FLIGHT] t1 #3: the long-lived daemon PID
```

`[PRE-FLIGHT]` Record the daemon PID; every later per-process reference uses it.
In headless mode the wallet lives in the **daemon** process and the CLI is a
short-lived JSON-RPC client (t1 §1), so the daemon PID is what must be resident.

---

## 3. Verify the memory-only premise (post-wallet, pre-dump)

Three independent checks; all must pass or the demo's claim changes from
"recovered from RAM" to "recovered from disk/swap".

### 3.1 The wallet file is encrypted on disk

```sh
WALLET_FILE=$(ls ~/electrum-demo/walletdata/wallets/* | head -1)   # [PRE-FLIGHT] exact path
strings -a "$WALLET_FILE" \
  | grep -aoE '(xprv|xpub|zprv|zpub|yprv|ypub|tprv|tpub|uprv|upub|vprv|vpub)[1-9A-HJ-NP-Za-km-z]{30,}' \
  && echo "FAIL: plaintext leaked to the wallet file" || echo "PASS: wallet file is ciphertext"
head -c 160 "$WALLET_FILE" | od -c | head    # expect base64-ish, not readable JSON
```

Expected: **no** `xprv`/`zprv`/`xpub`/`zpub`/seed word in the file. The whole
file is ECIES storage-encrypted, so even `xpub` and `lightning_xprv` are
ciphertext on disk and plaintext only in RAM (t1 §2).

### 3.2 Swap is off

```sh
swapon --show; free -h | grep -i swap; cat /proc/swaps
```

Expected: no swap device, `Swap: 0B`. (Already checked in §1.2; re-check now
that the wallet daemon is running, in case anything re-enabled swap.)

### 3.3 No hibernation

```sh
cat /sys/power/state; cat /sys/power/disk 2>/dev/null
```

Expected: no usable `disk` state / hibernation image. Combined with §3.2, the
only place the plaintext secrets live is the daemon's RAM.

---

## 4. The ONE LiME dump (and immediate single-pass extraction)

This is the only expensive step and it happens **once**. Sequence is fixed to
keep the shared host's exposure to one sequential write + one sequential read.

### 4.1 Pre-dump, in order

```sh
# 0. Confirm the tripwire is still absent (control validity).
lsmod | grep -E 'tripwire|lime' || echo "control: no sensor, no lime loaded"
# 1. Drop page cache so we dump anonymous/heap memory, not a stale page-cache
#    copy of the (encrypted) wallet file. Deliberate: it removes the disk echo
#    of the wallet file from the image and keeps the "RAM only" story clean.
sync
sudo sh -c 'echo 3 > /proc/sys/vm/drop_caches'
# 2. Confirm the daemon is still resident and unlocked.
pgrep -af electrum
```

### 4.2 Acquire (`format=lime` only, disk-backed path)

```sh
DUMP=~/electrum-demo/electrum-control.lime
cd ~/LiME/src
time sudo insmod "./lime-$(uname -r).ko" path="$DUMP" format=lime
sudo rmmod lime
```

`[PRE-FLIGHT]` Insmod arguments are passed as **separate `key=value` args**, not
a quoted single string — Ubuntu 26.04's `insmod` rejects the quoted form
(`docs/RUNBOOK-HOST.md` §5). `format=lime` only, no `digest`/`compress`: the
task specifies `format=lime`, and omitting the in-kernel extras keeps the
acquisition path minimal (the control later has to be compared against a
poisoned run, so do not add in-kernel complexity). The `time` output is the
50–90 s dump duration; record it.

### 4.3 Validate, extract once, delete immediately

The image is an 8.6 GB RAM snapshot that may contain the *friend's* data too, so
it is read exactly once and deleted in the same sitting. One pass extracts the
small candidate artifacts and the hash; nothing else ever re-reads the file.

```sh
set -o pipefail
BASE='[1-9A-HJ-NP-Za-km-z]'
BLIND="(xprv|xpub|zprv|zpub|yprv|ypub|tprv|tpub|uprv|upub|vprv|vpub)${BASE}{107}"
WIF="\b[5KLc9]${BASE}{50,51}\b"
MNE="(\b[a-z]{3,8}\b ){11}\b[a-z]{3,8}\b"

strings -a -t x "$DUMP" \
  | tee >(sha256sum > "$DUMP.sha256") \
  | tee >(grep -aF -e "$ZPUB" -e "$LIGHTNING_ZPRV" -e "$ONCHAIN_ZPRV" \
                 -e "$SEED_JOINED" -e "$PASSWORD" -e "$XPRV_CIPHERTEXT" \
            > ~/electrum-demo/known-hits.txt) \
  | grep -aoE "($BLIND|$WIF|$MNE)" \
  > ~/electrum-demo/candidates.txt

# Size sanity before deleting.
ls -l "$DUMP"; stat -c %s "$DUMP"        # expect ~8.6 GB (≈ MemTotal + LiME headers)
cat "$DUMP.sha256"
rm -f "$DUMP"                            # delete immediately — shared host, and it may hold the friend's RAM
```

`[PRE-FLIGHT]` The three-way `tee` pipeline (hash + known-value grep + blind
regex, one sequential read) must be smoke-tested with a tiny file before the
real dump — process substitution and `pipefail` behave differently across shells.
The shell variables `$ZPUB`, `$LIGHTNING_ZPRV`, `$ONCHAIN_ZPRV`, `$SEED_JOINED`,
`$PASSWORD`, `$XPRV_CIPHERTEXT` come from §2.3's ground-truth file.

**Sequencing note (why delete immediately vs. the "search the .lime" step).**
The search in §5 runs on `known-hits.txt` + `candidates.txt` (a few KB), not on
the 8.6 GB image. The strings/grep leg of t2 is the search that the image
supports in a single pass. The heavier t2 tools — Volatility
`yarascan.YaraScan`/`linux.vmayarascan.VmaYaraScan`, `bulk_extractor`,
`aeskeyfind`/`rsakeyfind` — each need the full image and are **out of the
default budget** on a shared box. If full-image analysis is genuinely required,
do it off-host by streaming the dump over LiME TCP (`path=tcp:<port> format=lime`)
to an analysis machine, so the shared host's disk is never written; that is a
separate pre-planned acquisition, not an extra read of this file.

---

## 5. Search the dump for the key (t1 patterns + t2 tools)

Everything below operates on the small extraction artifacts, so it is safe to
re-run freely.

### 5.1 Blind candidates (the "analyst doesn't know the wallet" pass)

```sh
sort -u ~/electrum-demo/candidates.txt | head -200
```

Look for, in t1's preferred order (t1 §6): `zprv` (the `lightning_xprv` and any
transient on-chain `zprv`) → `zpub`/`xpub`/`ypub` (locator + fingerprint) → the
password string (unlock) → the `keystore.xprv` AES blob → the on-chain `zprv`.

### 5.2 Grade against ground truth (the "control knows the answer" pass)

```sh
# The command script (tests/host/electrum_recovery.sh) does this explicitly:
for pair in "ZPUB:$ZPUB" "LIGHTNING_ZPRV:$LIGHTNING_ZPRV" \
            "ONCHAIN_ZPRV:$ONCHAIN_ZPRV" "SEED:$SEED_JOINED" \
            "PASSWORD:$PASSWORD" "XPRV_CIPHERTEXT:$XPRV_CIPHERTEXT"; do
  name="${pair%%:*}"; val="${pair#*:}"
  if grep -aqF "$val" ~/electrum-demo/known-hits.txt; then
    echo "FOUND   $name"
  else
    echo "ABSENT  $name"
  fi
done
```

Expected results, per t1's confidence table — record **which tier was actually
confirmed**, do not fold "absent" into "found":

| Value | t1 expectation (native-segwit, password-protected) | Confidence |
|---|---|---|
| `zpub` | **FOUND** — always plaintext | HIGH (locator) |
| `lightning_xprv` (`zprv`) | **FOUND** — the one plaintext extended private key | HIGH |
| `password` | **FOUND** — `_password_in_memory` while unlocked | HIGH (if `unlock` used) |
| `keystore.xprv` ciphertext blob | **FOUND** — always resident, as base64 | HIGH presence |
| on-chain `zprv` | **ABSENT or transient** — plaintext only during sign/export/`getmasterprivate` | MED (transient) |
| seed (12 words) | **ABSENT or transient** — AES ciphertext at rest | MED/LOW |

`[PRE-FLIGHT]` These are exactly t1's "needs empirical pre-flight" #5–#7: confirm
`lightning_xprv` is plaintext, `_password_in_memory` survives an explicit
`unlock`, and measure the transient window for the on-chain `zprv`/seed.

### 5.3 Force a transient plaintext window (optional, pre-dump)

If the demo must show the **on-chain** `zprv` or the **seed** in plaintext, force
it *before* §4.2 by materializing it through the daemon, then dump while the
freed-heap copy may linger:

```sh
~/electrum-demo/venv/bin/electrum -D ~/electrum-demo/walletdata getmasterprivate >/dev/null  # on-chain zprv, transient
~/electrum-demo/venv/bin/electrum -D ~/electrum-demo/walletdata getseed          >/dev/null  # seed words, transient
```

`[PRE-FLIGHT]` t1 #6: whether the freed CPython `str` copies are still resident
in the image is probabilistic and must be measured. The **deterministic** hits
remain `lightning_xprv` + `zpub` + password + ciphertext blob; the transient
on-chain `zprv`/seed are bonus, never the headline.

### 5.4 Recover the on-chain key by decryption (the t1 "crux" path)

The on-chain account key is AES-256-CBC ciphertext at rest. With the password
recovered from RAM and the ciphertext blob recovered from RAM, decrypt offline:

```python
#!/usr/bin/env python3
# [PRE-FLIGHT] validate against t1 pre-flight #8 on the installed build.
import base64, hashlib, sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

cipher_b64, password = sys.argv[1], sys.argv[2].encode()
raw = base64.b64decode(cipher_b64)
iv, ct = raw[:16], raw[16:]                       # IV = first 16 bytes of the decoded blob
key = hashlib.sha256(hashlib.sha256(password).digest()).digest()   # sha256d(pw)
dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
pt = dec.update(ct) + dec.finalize()
print(pt.decode().rstrip("\x00").rstrip())        # [PRE-FLIGHT] exact padding scheme
```

Expected output: the plaintext on-chain `zprv…`. This demonstrates the complete
t1 chain — *password (RAM) + keystore.xprv blob (RAM) → sha256d → AES-256-CBC →
on-chain zprv* — without ever touching the transient window.

---

## 6. Verify the recovered key

Carving is not proof (t2 §6). Escalate in order; 6.1–6.3 are the required match,
6.4–6.5 are the dispositive controls.

### 6.1 Validate the encoding

```sh
# Base58Check + checksum + version-byte checks (bip_utils or bx, air-gapped):
~/electrum-demo/venv/bin/python - <<'PY'
from bip_utils import Bip32Slip10Secp256k1
for label, s in [("recovered", RECOVERED_ZPRV), ("groundtruth", ONCHAIN_ZPRV)]:
    node = Bip32Slip10Secp256k1.FromExtendedKey(s)
    print(label, "OK", node.PublicKey().ToExtended())
PY
```

Every candidate must pass Base58Check (double-SHA256 checksum) and the SLIP-0132
`zprv`/`zpub` version bytes. A string that fails is a false positive — reject it
(t2 §6.1; the JFS paper reports exactly this).

### 6.2 Derive and match the recorded address

```sh
# From the recovered on-chain zprv, derive the account xpub and the receive
# addresses at m/0'/0/i (Electrum standard path; confirm per t2 §6.2), then diff
# against the §2.3 recorded address AND the next few consecutive addresses.
~/electrum-demo/venv/bin/python ~/electrum-demo/groundtruth/derive_match.py \
    "$RECOVERED_ZPRV" "$GROUNDTRUTH_ADDRESS"
```

`[PRE-FLIGHT]` The derivation path must match what the installed Electrum build
uses for the created wallet (standard/segwit → `m/0'` account, receive `m/0'/0/i`).
A match on **several consecutive** receive addresses (not just the first, which a
`zpub` alone would also produce) is strong evidence the recovered `zprv` is the
real master key.

### 6.3 Re-import into a fresh wallet

```sh
script -q -c "~/electrum-demo/venv/bin/electrum -D ~/electrum-demo/reimport --offline restore" \
        ~/electrum-demo/groundtruth/reimport.log
#   wizard: "I have a master key" -> paste the recovered zprv -> confirm segwit
~/electrum-demo/venv/bin/electrum -D ~/electrum-demo/reimport listaddresses
```

The fresh wallet must reproduce the §2.3 address set exactly. This is the JFS
paper's usable-vs-false-positive distinction.

### 6.4 Prove control (dispositive, optional)

```sh
~/electrum-demo/venv/bin/electrum -D ~/electrum-demo/walletdata \
    signmessage "$GROUNDTRUTH_ADDRESS" "electrum-recovery control <nonce>"
~/electrum-demo/venv/bin/electrum -D ~/electrum-demo/walletdata \
    verifymessage "$GROUNDTRUTH_ADDRESS" "<signature>" "electrum-recovery control <nonce>"
```

A valid signature under the recorded address proves the recovered bytes *control*
the key (not merely derive the same public addresses). For a demo this
`signmessage` round-trip is the non-destructive equivalent of a UTXO spend.

---

## 7. Artifacts to keep (small, text-only)

- `session.log` (§0/§1) — full command/echo record.
- `groundtruth/gt.txt` (mode `600`) — seed/xprv/address/password/anchors; **delete
  or redact after the session; never commit**.
- `known-hits.txt`, `candidates.txt` — the extraction results.
- `electrum-control.lime.sha256` — image integrity, the only surviving trace of
  the 8.6 GB image.
- `create.log`, `reimport.log` — wizard transcripts (redact the seed before
  committing any part of them).
- `uname -a`, `/proc/sys/kernel/tainted`, `lsmod` before/after, `swapon --show`,
  `/sys/power/disk` — the premise evidence.
- The wall-clock dump duration (`time insmod`) and image size.

The `.lime` image itself is **deleted in §4.3** and must never be committed or
retained. Commit only redacted text under `results/<date>/` once the session has
actually run.

---

## 8. Cleanup and shared-host etiquette

```sh
# Stop the wallet daemon (frees the plaintext RAM we just dumped).
~/electrum-demo/venv/bin/electrum -D ~/electrum-demo/walletdata stop 2>/dev/null || \
  pkill -f 'electrum.*daemon' 2>/dev/null || true
sudo rmmod lime 2>/dev/null           # already unloaded in §4.2; belt-and-braces
rm -f ~/electrum-demo/electrum-control.lime*   # image + sidecar (if not kept for evidence)
lsmod | grep -E 'tripwire|lime' || echo "clean: no sensor, no lime"
df -h ~; free -h                      # confirm the box is back to normal
```

Tell the friend the session is over. Leave no `.lime`, no resident unlocked
daemon, and no `600` ground-truth file unless it is deliberately retained.

---

## 9. Troubleshooting

| Symptom | Likely cause | Check |
|---|---|---|
| `insmod lime` → `Invalid parameters` | quoted single-string form | pass `path=… format=lime` as separate args |
| `insmod lime` → `Operation not permitted` | lockdown / Secure Boot / `modules_disabled` | §1.1 lockdown, `mokutil`, `modules_disabled` |
| `insmod lime` → vermagic mismatch | kernel updated after LiME built | `uname -r` vs `modinfo`; rebuild LiME |
| image far smaller than 8.6 GB | tmpfs target, or no free space | `df -T` §1.3; disk-backed path only |
| `getmasterprivate` returns an `xprv` not `zprv` | wallet is p2pkh, not native segwit | re-check wizard choice; native segwit → `zprv` |
| on-chain `zprv` absent from the dump | at-rest ciphertext (expected) | use §5.4 decrypt path, or §5.3 transient window |
| `lightning_xprv` absent | wallet predates Lightning key / legacy only | §2.4 helper; record `lightning_privkey2` fallback |
| Volatility `banners`/`pslist` needed but image deleted | full-image tools need the file | stream off-host via LiME TCP next time (§4.3 note) |

---

## 10. Pre-flight summary (every step that must be confirmed before it is trusted)

| # | Step | What to confirm | Source |
|---|---|---|---|
| P1 | LiME `.ko` present + vermagic | `~/LiME/src/lime-$(uname -r).ko` matches `uname -r` | §1.1 |
| P2 | Module load permitted | lockdown mode, Secure Boot, `modules_disabled=0` | §1.1 |
| P3 | No swap / no hibernation | `swapon --show`, `/proc/swaps`, `/sys/power/disk`, `image_size` | §1.2 |
| P4 | Disk-backed dump target | `df -T` shows ext4/xfs, ≥10 GB free, not tmpfs | §1.3 |
| P5 | CPython 3, ASCII `str` buffers | `python3 --version`; t1 #1 | §1.4 |
| P6 | Electrum version parity + wallet flags | pin `4.8.4`; `wallet_type`/`seed_type`/`use_encryption`/`lightning_xprv` | §2.1, t1 #4–5 |
| P7 | Daemon process model | headless = daemon PID holds the wallet (t1 #3) | §2.5 |
| P8 | `unlock` keeps `_password_in_memory` | password recoverable from RAM (t1 #7) | §5.2 |
| P9 | `lightning_xprv` plaintext in RAM | t1 #5; confirm not re-encrypted | §5.2 |
| P10 | Transient on-chain zprv/seed window | timing of `getmasterprivate`/`getseed` vs dump (t1 #6) | §5.3 |
| P11 | AES blob decrypt layout | `sha256d(pw)`, IV = first 16 bytes of decoded blob (t1 #8) | §5.4 |
| P12 | Base58 prefix/length per network | `zprv/zpub` mainnet vs `vprv/vpub` testnet; ~111 chars (t1 #9) | §6.1 |
| P13 | Derivation path of the created wallet | `m/0'/0/i` receive for standard/segwit | §6.2 |
| P14 | Three-way `tee` extraction pipeline | smoke-test hash+greps on a small file first | §4.3 |
| P15 | `-D/--dir`, `--offline`, `daemon -d` spellings | exact CLI flags on installed build | §2.2 |

Until a pre-flight passes, treat the dependent step as **not yet run**, and if a
pre-flight fails, record it and stop rather than improvising past it.
