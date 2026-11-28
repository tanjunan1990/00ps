# Electrum in-memory secrets when a password-protected wallet is unlocked

Research note — source-grounded analysis of what a password-protected Electrum
wallet holds in process memory while unlocked, so a forensic analyst knows the
byte-exact patterns to search for.

- Target: [Electrum](https://github.com/spesmilo/electrum) `master`
- Version pinned: `ELECTRUM_VERSION = '4.8.4'` ([`electrum/version.py`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/version.py))
- Commit pinned for all line citations: `a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7`
- Method: source-only static analysis (no wallet installed/run, no host memory scanned).
  All claims below cite the source; anything that must be confirmed by dumping a
  live process is listed under §8 “needs empirical pre-flight”.

---

## 0. Headline findings

1. **“Unlocked” ≠ “decrypted xprv sitting in RAM as a string.”** In current Electrum,
   the on-chain extended **private** key and the seed words are held in the
   `Keystore` object **password-encrypted** (AES‑256‑CBC, base64), not in plaintext.
   The plaintext `xprv…`/`zprv…` string exists only **transiently** while a key is
   actually derived (signing / exporting / “getmasterprivate”).
2. **The one extended *private* key that IS persistently plaintext in RAM is the
   Lightning key** (`lightning_xprv` / `lightning_privkey2`) for native-segwit
   (the default) wallets. It is a `zprv…` base58 string stored **unencrypted** in the
   wallet DB.
3. **The extended *public* key (`xpub`/`zpub`/`ypub`) is always plaintext** and is the
   most reliable live-memory locator (not secret, but byte-exact and always present).
4. **The wallet password itself is held as a plaintext Python `str` in
   `wallet._password_in_memory` while unlocked** — and it is sufficient to derive both
   the keystore AES key and the storage ECIES key offline.
5. **BIP39 seed words are not retained at all.** A BIP39/SLIP39 mnemonic is converted
   to a 64-byte root seed transiently and discarded; only the derived xprv/xpub remain.
   Electrum’s *native* mnemonic **is** retained, but AES-encrypted when a password is set.
6. **A naive `strings | grep xprv` fails for the most common wallet** for two reasons:
   the default wallet is native-segwit so the prefix is `zprv`/`zpub` (not `xprv`), and
   the on-chain xprv/zprv is AES ciphertext at rest. Grep for `zprv`/`zpub`/`xpub` and
   for the plaintext `lightning_xprv` instead.

---

## 1. Process model — where the wallet object lives

- The wallet graph is rooted at `Daemon._wallets: Dict[str, Abstract_Wallet]`
  ([`daemon.py#L427`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/daemon.py#L427),
  [`daemon.py#L566`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/daemon.py#L566)).
- `Daemon._load_wallet` does `storage.decrypt(password)` then `Wallet(db, config=config)`
  ([`daemon.py#L537-L560`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/daemon.py#L537-L560)).
- **Desktop (Qt) mode: the Daemon and the GUI are the same process.** `Daemon.run_gui`
  constructs `gui.ElectrumGui(config=..., daemon=self, ...)` and runs the Qt event loop
  in that process; the daemon’s asyncio loop runs in a background thread
  ([`daemon.py#L669-L694`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/daemon.py#L669-L694)).
  `ElectrumGui` keeps `self.daemon` as a plain object reference
  ([`gui/qt/__init__.py#L175-L176`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/gui/qt/__init__.py#L175-L176)).
  → dump the **single `electrum`/`python` process**.
- **Headless mode** (`electrum daemon`): the wallet lives in the long-lived daemon
  process; the CLI talks JSON-RPC. → dump the **daemon** process, not the CLI.

Object graph inside the process:

```
Daemon
└─ _wallets[wallet_key]
   └─ Abstract_Wallet (Standard_Wallet / Imported_Wallet / Multisig_Wallet)
      ├─ .storage  = WalletStorage      (holds .decrypted  → full plaintext wallet JSON str)
      ├─ .db       = WalletDB           (holds .data       → parsed wallet dict)
      ├─ .keystore = KeyStore           (holds .xprv/.seed/.xpub/.keypairs …)
      └─ ._password_in_memory           (plaintext password str when unlocked)
```

(`Abstract_Wallet.__init__` wires `self.storage`, `self.keystore=None`,
`self._password_in_memory=None`, then `self.load_keystore()`:
[`wallet.py#L418-L456`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/wallet.py#L418-L456).)

---

## 2. Two independent encryption layers (this is the crux)

Electrum has **two orthogonal** password mechanisms. Both default to *on* when you
create a wallet with a password.

| Layer | What it protects | Key derivation | Cipher | At rest in RAM (open wallet) |
|---|---|---|---|---|
| **Storage encryption** | the whole wallet *file* on disk | ECIES: `pbkdf2_hmac('sha512', password, b'', 1024)` → EC key ([`storage.py#L194-L197`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/storage.py#L194-L197)) | ECIES (AES-128-CBC + HMAC-SHA256) | **fully decrypted** JSON held in `WalletStorage.decrypted` (`str`) |
| **Keystore encryption** (`use_encryption`) | the secret fields *inside* the keystore (`xprv`, `seed`, `passphrase`, imported WIF keys) | `sha256d(password)` = SHA256(SHA256(pw)) ([`crypto.py#L229-L234`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/crypto.py#L229-L234)) | AES-256-CBC, 16-byte random IV, **no MAC** ([`crypto.py#L181-L185`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/crypto.py#L181-L185)) | `keystore.xprv`/`.seed` stay **ciphertext** (base64) |

Implication that trips people up: after the file is opened, `storage.decrypted` is a
**plaintext JSON string** — but the `xprv`/`seed` values inside that JSON are *themselves*
the AES base64 ciphertext produced by keystore encryption, because
`keystore.dump()` writes `self.xprv` (already `pw_encode`d) back to the DB
([`keystore.py#L676-L682`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/keystore.py#L676-L682)).
So “full plaintext wallet JSON in RAM” does **not** imply “plaintext xprv in RAM”.

`pw_encode` returns the input unchanged when there is no password; `pw_decode` returns
the input unchanged when `password is None`
([`crypto.py#L309-L320`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/crypto.py#L309-L320)).
→ For a wallet **without** a password, `keystore.xprv`/`.seed` *are* plaintext strings.

---

## 3. Keystore types and which retain a master key / seed

`load_keystore` picks the class from the stored `type` field
([`keystore.py#L1139-L1155`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/keystore.py#L1139-L1155)).

| Keystore class (`type`) | Used for | Retains master private key? | Retains mnemonic/seed? |
|---|---|---|---|
| `BIP32_KeyStore` (`bip32`) | Electrum “standard”/“segwit”/“2fa” seeds; **imported xprv**; BIP39/SLIP39 restores; multisig cosigner | **Yes** — `self.xprv` (base58 `xprv/yprv/zprv`, password-encrypted when pw set) [`keystore.py#L664`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/keystore.py#L664) | Electrum-native seeds: **Yes** (`self.seed`, encrypted when pw set). BIP39/SLIP39/imported-xprv: **No** |
| `Old_KeyStore` (`old`) | legacy 12/24-word Electrum hex-seed wallets | **Yes** — hex seed + `mpk` | **Yes** — `self.seed` (hex str, encrypted when pw set) [`keystore.py#L760-L778`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/keystore.py#L760-L778) |
| `Imported_KeyStore` (`imported`) | individually imported WIF private keys | **Yes** (per-key WIF, not BIP32) — `self.keypairs = {pubkey_hex: pw_encode(WIF)}` [`keystore.py#L272-L304`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/keystore.py#L272-L304) | **No** (not deterministic) |
| `Hardware_KeyStore` (`hardware`) | Trezor/Ledger/etc. | **No** — only `xpub` in RAM; secret stays on device [`keystore.py#L924-L946`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/keystore.py#L924-L946) | **No** |

Notes on the two cases the brief calls out:

- **“standard (BIP39 12/24-word seed)”** — this is a common conflation worth correcting.
  Electrum’s *native* “standard” wallet mnemonic is **not** BIP39: it is an Electrum
  mnemonic (~132-bit entropy, version-prefix HMAC checksum), and its seed derivation is
  `PBKDF2-HMAC-SHA512` with salt `b"electrum" + passphrase`, 2048 rounds
  ([`mnemonic.py#L171-L176`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/mnemonic.py#L171-L176)).
  BIP39 is a *restore/import* option; its derivation is
  `PBKDF2-HMAC-SHA512` with salt `b"mnemonic" + passphrase`, 2048 rounds
  ([`keystore.py#L1039-L1046`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/keystore.py#L1039-L1046)).
- **“imported (xprv)”** — importing an xprv creates a `BIP32_KeyStore` via
  `from_xprv`/`from_master_key` ([`keystore.py#L1261-L1264`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/keystore.py#L1261-L1264),
  [`wallet.py#L4695-L4696`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/wallet.py#L4695-L4696)).
  It holds `self.xprv` (encrypted when pw set) but **no seed/mnemonic** (`add_xprv`
  never calls `add_seed`), so `has_seed()` is false.

---

## 4. Exact in-memory representation, per secret

### 4.1 Extended private key (on-chain account/master key)

- **Logical form:** a Python `str` holding the base58 encoding of the 78-byte BIP32
  payload: `version(4) ‖ depth(1) ‖ parent_fingerprint(4) ‖ child_number(4) ‖
  chaincode(32) ‖ 0x00(1) ‖ secret_key(32)`, then 4-byte checksum
  ([`bip32.py#L194-L205`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/bip32.py#L194-L205),
  [`bitcoin.py#L606-L608`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/bitcoin.py#L606-L608)).
  Result: a ~111-character base58 string beginning with a 4-char type prefix.
- **Prefix depends on script type (network mainnet):** `xprv` (p2pkh/`standard`),
  `yprv` (p2wpkh-p2sh), `zprv` (p2wpkh), `Yprv` (p2wsh-p2sh), `Zprv` (p2wsh); testnet
  `tprv/uprv/vprv/Uprv/Vprv`
  ([`constants.py#L159-L173`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/constants.py#L159-L173)).
- **At rest in `BIP32_KeyStore.xprv`:** with a password it is the **base64 AES-256-CBC
  ciphertext** (a `str` of `+A–Za–z0–9=/`), not the base58 key. Plaintext only when no
  password. `get_master_private_key(password)` returns `pw_decode(self.xprv, password)`
  ([`keystore.py#L684-L685`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/keystore.py#L684-L685)).
- **Transient plaintext** appears in `get_private_key`
  ([`keystore.py#L732-L736`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/keystore.py#L732-L736)),
  `get_lightning_xprv`, `export_private_key`
  ([`wallet.py#L900-L911`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/wallet.py#L900-L911)),
  and the `getmasterprivate` RPC ([`commands.py#L832-L834`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/commands.py#L832-L834)).
- **Raw secret scalar:** `BIP32Node.from_xkey` base58-decodes into `chaincode: bytes` and
  `eckey = ECPrivkey(secret_32_bytes)` ([`bip32.py#L127-L172`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/bip32.py#L127-L172)).
  The 32-byte scalar lives inside `electrum_ecc` (a compiled libsecp256k1 binding), i.e.
  **binary, not a Python `str`**, and not `strings`-findable.

### 4.2 Lightning extended private key — the plaintext “zprv” that IS in RAM

- `lightning_xprv` (m/67′) and legacy `lightning_privkey2` are stored in the wallet DB
  **without `pw_encode`**:
  [`wallet.py#L593-L594`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/wallet.py#L593-L594),
  [`wallet.py#L4634-L4635`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/wallet.py#L4634-L4635),
  [`wizard.py#L852-L853`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/wizard.py#L852-L853).
- They are read back raw into `LNWallet` at wallet load
  ([`wallet.py#L4177-L4181`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/wallet.py#L4177-L4181)).
- Consequently, for an Electrum-native **segwit** wallet (the default new-wallet type),
  `db.data['lightning_xprv']` and `storage.decrypted` contain a **plaintext `zprv…`
  string** at all times, even with a password. (Storage encryption protects it on disk;
  nothing re-encrypts it in RAM.)

### 4.3 Extended public key (locator, always plaintext)

- `BIP32_KeyStore.xpub` is set from `d['xpub']` and is **never** `pw_encode`d
  ([`keystore.py#L663`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/keystore.py#L663),
  [`keystore.py#L678`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/keystore.py#L678)).
- Always a plaintext base58 `str`: `xpub`/`ypub`/`zpub`/`Ypub`/`Zpub` (testnet
  `tpub`/`upub`/`vpub`/`Upub`/`Vpub`). Present in `keystore.xpub`, `db.data`,
  `storage.decrypted`, and (for multisig) every cosigner keystore.

### 4.4 Seed words / mnemonic

- **Electrum-native mnemonic (standard/segwit/2fa/old):** retained in
  `Deterministic_KeyStore.seed` ([`keystore.py#L363`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/keystore.py#L363)).
  With a password it is AES base64 ciphertext; plaintext only via `get_seed(password)`
  ([`keystore.py#L402-L405`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/keystore.py#L402-L405))
  or the “show seed” dialog. Stored `format_seed`-normalized (NFKD, lower-cased,
  single-spaced) so the transient plaintext is `"word1 word2 … word12"`.
- **BIP39 / SLIP39 mnemonic: discarded after derivation.** The wizard builds the keystore
  via `from_bip43_rootseed` (no `add_seed`), so `keystore.seed` stays empty and
  `has_seed()` is false
  ([`wizard.py#L755-L766`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/wizard.py#L755-L766),
  [`keystore.py#L1083-L1093`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/keystore.py#L1083-L1093)).
- **Imported xprv:** no mnemonic at all.

### 4.5 Hex seed / BIP32 root seed

- **Old wallets:** `Old_KeyStore.seed` is a hex `str`, AES-encrypted when pw set
  ([`keystore.py#L773-L778`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/keystore.py#L773-L778)).
- **The 64-byte BIP32/BIP39 root seed is transient and discarded.** It is computed
  (`mnemonic_to_seed` / `bip39_to_seed`), passed straight into `BIP32Node.from_rootseed`
  (HMAC-SHA512 key `b"Bitcoin seed"` → master_k ‖ master_c), and never stored
  ([`bip32.py#L174-L181`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/bip32.py#L174-L181),
  [`keystore.py#L726-L729`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/keystore.py#L726-L729)).

### 4.6 Wallet password (unlocked)

- `wallet.unlock(password)` stores `self._password_in_memory = password`
  ([`wallet.py#L3722-L3726`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/wallet.py#L3722-L3726)),
  cleared by `lock_wallet()` ([`wallet.py#L3728-L3729`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/wallet.py#L3728-L3729)).
  The Qt GUI calls this from `unlock_wallet`
  ([`main_window.py#L365-L366`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/gui/qt/main_window.py#L365-L366)),
  and the CLI via the `unlock` RPC ([`commands.py#L488-L490`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/commands.py#L488-L490)).
- The password is the master secret for both layers: keystore key = `sha256d(password)`,
  storage EC key = `pbkdf2_hmac('sha512', password, b'', 1024)`.

---

## 5. Why a naive `strings | grep xprv` fails

1. **Wrong prefix.** The default wallet is native segwit → account key is `zprv`/`zpub`
   (headers `0x04b2430c`/`0x04b24746`), not `xprv`/`xpub`. p2sh-segwit uses `yprv`/`ypub`.
2. **The on-chain xprv/zprv is ciphertext at rest.** With a password,
   `keystore.xprv` is an AES-256-CBC **base64** string (no `xprv` prefix). Plaintext
   exists only transiently, as a short-lived local `str` inside key derivation/signing.
3. **BIGNUM / native bytes form.** The actual secret is a 32-byte scalar inside
   `electrum_ecc.ECPrivkey` (compiled libsecp256k1), and the chaincode is a 32-byte
   `bytes` object — both binary, not ASCII. `strings` never sees them.
4. **No zeroing.** Electrum’s Python layer does **not** wipe decrypted strings or key
   bytes (no `memset`/zeroize in these modules). Python `str`/`bytes` are immutable and
   freed copies linger in the CPython allocator until reuse. So a *transient* plaintext
   `zprv`/mnemonic may still be recoverable from freed heap, but not deterministically,
   and not as a live object.
5. **Python object layout.** A base58 `str` is a CPython `str` object with an ASCII
   buffer (1 byte/char) — `strings` can find it *if the buffer is resident*. The AES
   ciphertext is a separate base64 `str`. There is no contiguous “wallet secret struct”;
   the xprv/seed/xpub are independent attributes on different objects.
6. **Chunking/derivation.** The 64-byte root seed is split (master_k ‖ master_c) and the
   child keys are derived via HMAC-SHA512; the key you might search for (root xprv) is
   often not even the node Electrum stores (segwit stores the **account-level m/0′**
   key; BIP44 restores store `m/44'/0'/0'`).

---

## 6. Ranked byte patterns to search for

Confidence legend: **HIGH** = deterministic, live object, always present for that wallet
type. **MED** = real but transient / conditional. **LOW** = binary or weak guarantee.
**NEG** = expected absent (do not rely on).

| # | Pattern (regex-ish, ASCII) | Where it lives | When plaintext | Confidence | Notes |
|---|---|---|---|---|---|
| 1 | `zprv…`, `yprv…`, `xprv…` (111-char base58, 4-char prefix) — **`lightning_xprv`** | `db.data['lightning_xprv']`, `storage.decrypted`, `LNWallet` | **Always** (while wallet open) | **HIGH** for native-segwit (default); N/A for legacy-only | The one extended *private* key that is plaintext in RAM even when locked with a password. |
| 2 | `xpub…`/`zpub…`/`ypub…`/`Ypub…`/`Zpub…` (testnet `tpub/upub/vpub/…`) | `keystore.xpub`, `db.data`, `storage.decrypted`, every multisig cosigner | Always | **HIGH** | Not secret, but the best byte-exact locator + fingerprint anchor. |
| 3 | wallet password (arbitrary user string) | `wallet._password_in_memory` | While unlocked | **HIGH** (only when `unlock()` was used) | Recovers both encryption keys offline: keystore = `sha256d(pw)`, storage = `pbkdf2_hmac('sha512', pw, b'', 1024)`. |
| 4 | on-chain `zprv…`/`yprv…`/`xprv…` (account/master key) | transient in `get_master_private_key`/`get_private_key`/`export_private_key`/`getmasterprivate` | Only during signing/export (freed copies may linger) | **MED** | At rest it is AES base64 ciphertext in `keystore.xprv`. |
| 5 | Electrum-native mnemonic `word word … word` (12/24 words) | `Deterministic_KeyStore.seed` | ciphertext at rest; plaintext transient in `get_seed` / show-seed dialog | **MED** (transient) / **LOW** (at rest = ciphertext) | Not present for BIP39/SLIP39/imported-xprv. |
| 6 | AES-256-CBC base64 blob (`keystore.xprv` / `.seed` / `keypairs` values) | `keystore.xprv`/`.seed`, `db.data`, `storage.decrypted` | Always (ciphertext) | **HIGH** presence / value depends on password | Decrypt with key `sha256d(password)`, IV = first 16 bytes of base64-decoded blob. |
| 7 | WIF private key (imported wallet) | transient in `Imported_KeyStore.get_private_key`/`export_private_key` | ciphertext at rest; plaintext transient | **MED** | At rest `keypairs[pubkey]` is AES base64. |
| 8 | hex seed (old wallets) | `Old_KeyStore.seed` | ciphertext at rest; plaintext transient | **LOW** | Legacy only. |
| 9 | 32-byte secret scalar + 32-byte chaincode (binary) | `electrum_ecc.ECPrivkey`, `BIP32Node.chaincode` | during derivation | **LOW** (binary) | Need a known-value / YARA-style byte pattern; not `strings`-findable. |
| 10 | BIP39 mnemonic; 64-byte BIP39/BIP32 root seed | — | creation/restore only, then discarded | **NEG** (post-restore) | Only findable during an active restore/wizard. |

**Preferred search order for a password-protected, native-segwit wallet:**
`zprv` (find `lightning_xprv`) → `zpub`/`xpub`/`ypub` (locate + fingerprint) →
password string (unlock) → decrypt the AES blob of `keystore.xprv` → confirm the
on-chain `zprv`.

---

## 7. Needs empirical pre-flight

These are code-derived conclusions that must be confirmed on a live process dump before
the pattern list is used operationally. None of this was executed here.

1. **CPython version / `str` representation.** Confirm the target runs CPython 3.x
   (1-byte-per-char ASCII `str` buffers) vs. a PyPy/other build, which changes heap layout
   and `strings` findability.
2. **`electrum_ecc` object layout.** Confirm the 32-byte secret scalar and chaincode are
   stored in native (non-Python-heap) memory; verify whether that extension zeroizes on
   free (not verifiable from `electrum/` Python source).
3. **Which process.** On desktop confirm GUI+daemon are one process (no `electrum daemon`
   subprocess) on the exact OS/build (Windows/macOS/Linux AppImage may differ in how the
   daemon is spawned). Dump the right PID.
4. **Wallet type + flags.** Verify `wallet_type` (`standard`/`imported`/`multisig`),
   `seed_type`, `use_encryption`, and presence of `lightning_xprv`/`lightning_privkey2`
   for the specific wallet — the confidence table above is wallet-type-dependent.
5. **`lightning_xprv` plaintext claim.** Confirm `db.data['lightning_xprv']` is a plaintext
   `zprv…` `str` in a password-protected segwit wallet (it is never `pw_encode`d in
   source, but confirm no plugin/patch encrypts it).
6. **Transient-window timing.** Measure how long the plaintext on-chain `zprv`/mnemonic
   `str` survives (and how many copies accumulate in freed heap) across repeated
   sign/export operations — this determines whether “MED (transient)” is practically
   recoverable.
7. **`_password_in_memory` lifetime.** Confirm the GUI actually holds the password after
   an explicit Unlock (vs. re-prompting per-sign); verify `lock_wallet()` clears it.
8. **AES blob format sanity check.** On a known wallet, decrypt `keystore.xprv` with
   `key = sha256d(password)` and IV = first 16 bytes of the base64-decoded value, to
   validate the exact cipher layout before writing the decryptor.
9. **Base58 length/prefix exactness.** Confirm the ~111-char length and the exact 4-char
   prefix per script type on the network in use (mainnet vs testnet) from a real key.

---

## 8. Source references (pinned to commit `a2f0ce2`)

- Keystore classes & seed/xprv retention:
  [`electrum/keystore.py`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/keystore.py)
  — `Deterministic_KeyStore` L359–L411, `BIP32_KeyStore` L656–L749, `Old_KeyStore`
  L760–L820, `Imported_KeyStore` L265–L356, `from_seed` L1221–L1243, `from_xprv`
  L1261–L1264, `from_bip43_rootseed` L1083–L1093, `bip39_to_seed` L1039–L1046.
- BIP32 serialization/derivation:
  [`electrum/bip32.py`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/bip32.py)
  — `BIP32Node` L119–L296.
- Base58 & version-byte headers:
  [`electrum/bitcoin.py#L544-L619`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/bitcoin.py#L544-L619),
  [`electrum/constants.py#L159-L173`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/constants.py#L159-L173).
- Password crypto (keystore layer):
  [`electrum/crypto.py#L181-L320`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/crypto.py#L181-L320).
- Storage (whole-file) encryption:
  [`electrum/storage.py#L58-L260`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/storage.py#L58-L260).
- Wallet object graph, unlock, export:
  [`electrum/wallet.py`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/wallet.py)
  — L404–L478, L3239–L3310, L3720–L3742, L4177–L4181, L4611–L4717.
- Daemon & GUI process model:
  [`electrum/daemon.py`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/daemon.py)
  L405–L694;
  [`electrum/gui/qt/__init__.py`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/gui/qt/__init__.py)
  L169–L216;
  [`electrum/gui/qt/main_window.py#L365-L366`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/gui/qt/main_window.py#L365-L366).
- Wizard (BIP39/SLIP39 path and lightning_xprv write):
  [`electrum/wizard.py`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/wizard.py)
  L363–L388, L714–L831, L852–L853.
- RPC endpoints that materialize plaintext:
  [`electrum/commands.py#L832-L852`](https://github.com/spesmilo/electrum/blob/a2f0ce2ff1d564408807c450fb5f634c4ce7f1d7/electrum/commands.py#L832-L852).
