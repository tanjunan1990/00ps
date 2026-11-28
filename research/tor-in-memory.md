# Tor in memory — what a running tor daemon + Tor Browser hold in RAM, and which artifacts are memory-only

Research note — source-grounded analysis of what a running Tor setup holds in
process memory, so a forensic analyst knows which artifacts are genuinely
**memory-only** (recoverable from a RAM dump, absent from disk) versus which are
**on disk** (already persisted and merely mirrored in RAM). Demo flavor:
**"A vendor logged into a darknet market via Tor Browser."**

- Targets: the `tor` daemon ([`tpo/core/tor`](https://gitlab.torproject.org/tpo/core/tor))
  and Tor Browser (Firefox ESR based; see the
  [Tor Browser design document](https://gitlab.torproject.org/tpo/applications/tor-browser-spec)).
- Spec grounding: [tor-spec — "Setting circuit keys"](https://spec.torproject.org/tor-spec/setting-circuit-keys.html),
  [tor-spec — "Relay cells"](https://spec.torproject.org/tor-spec/relay-cells.html),
  [rend-spec v3](https://spec.torproject.org/rend-spec/),
  [tor(1) manual](https://2019.www.torproject.org/docs/tor-manual.html.en).
- Method: source + specification static analysis only. **No host access, no
  execution, no memory dump taken.** Every structural claim is cited to a
  documented source or a source-tree name; anything that must be confirmed by
  dumping a live process is listed under §8 "needs empirical pre-flight". Nothing
  here is a measurement, per `AGENTS.md`.

---

## 0. Headline findings

1. **The genuinely memory-only, incriminating artifacts are exactly three
   classes:** (a) the live **circuit state** in the tor daemon — which relays the
   current circuits traverse, in order, plus the **per-hop symmetric keys**;
   (b) the **TLS session keys** on the daemon's OR connections; and (c) the
   **Tor Browser private-browsing session** — the market's `.onion` URL, the
   **login session cookie**, page content, and typed form data.
2. **Guard state, the consensus, and descriptor caches are NOT memory-only.**
   They live in RAM but are *persisted to disk* under the tor `DataDirectory`
   (`state`, `cached-consensus`, `cached-descriptors`, `cached-microdescs`, …).
   Reading the `state` file tells the analyst *which guards this client uses*;
   reading the cached consensus/descriptors tells them *about every relay*.
   Neither tells them *which path this client's live circuits actually took*
   — that specific path exists only in RAM.
3. **Client-auth keys and onion-service keys are on disk** (`.auth_private`
   files / `HiddenServiceDir` keys). They are *credentials*, not live session
   state; their secrecy is a file-permission problem, not a RAM problem.
4. **Tor Browser runs in Firefox private browsing by default**
   (`browser.privatebrowsing.autostart = true`), so the market login cookie and
   visited `.onion` URLs are **memory-only out of the box** — they are held in an
   in-memory cookie jar and per-tab session history and are *not* written to
   `cookies.sqlite` / `places.sqlite` / `sessionstore`. The "normal browsing
   persists them" contrast only applies to a stock Firefox ESR profile or a Tor
   Browser whose persistence prefs were manually re-enabled.
5. **"Memory-only" is a promise the OS can break.** RAM-only artifacts still hit
   disk through **swap and hibernation**. The demo hygiene is the same as the
   wallet demo: `swapon --show` empty, no hibernation image, and (for the vendor)
   leave Tor Browser's default private-browsing posture on.

---

## 1. Process model — what to dump

| Process | Role | Holds the incriminating session state? |
|---|---|---|
| `tor` | the bundled daemon (single long-lived C process, libevent loop) | **Yes** — circuit state, per-hop keys, TLS session keys |
| `firefox` | Tor Browser = Firefox ESR, multi-process (parent + content + GPU + utility/network + privileged) | **Yes** — URL, cookie, page content, form data |
| `obfs4proxy` / `lyrebird` | optional pluggable-transport bridge client (only when using bridges) | Transient handshake state only |

For the demo (vendor browsing a market), dump **two processes**: the `tor`
daemon and the Firefox **parent + the market's content process(es)**. Tor Browser
bundles and launches its own `tor` with a dedicated
`DataDirectory` under the Tor Browser install
(`…/Browser/TorBrowser/Data/Tor`), so the on-disk artifacts in §2.5–§2.8 land
there — not in the user's home profile.

---

## 2. The tor daemon — what it holds in RAM

### 2.1 Current circuit state — MEMORY-ONLY (the core artifact)

- A client circuit is an **`origin_circuit_t`**
  ([`src/core/or/origin_circuit_st.h`](https://gitlab.torproject.org/tpo/core/tor/-/blob/main/src/core/or/origin_circuit_st.h)),
  which carries a doubly-linked list of **`crypt_path_t`** entries, **one per
  hop**, holding "ciphers for each hop" and "integrity-checking digests for each
  hop" (source-tree comment quoted in the or.h definition).
- Each `crypt_path_t`
  ([`src/core/or/crypt_path_st.h`](https://gitlab.torproject.org/tpo/core/tor/-/blob/main/src/core/or/crypt_path_st.h))
  binds one hop to its **`extend_info`** — the relay's identity fingerprint,
  ed25519 identity key, and IP/OR-port — so the ordered path
  `guard → middle → exit` (or `guard → middle → rendezvous` for `.onion`) is
  fully reconstructable from the live object graph. `crypt_path.c` describes the
  structure as "hold[ing] crypto information about a specific hop of a circuit"
  ([`src/core/or/crypt_path.c`](https://gitlab.torproject.org/tpo/core/tor/-/blob/main/src/core/or/crypt_path.c)).
- **`or_circuit_t`** ([`src/core/or/or_circuit_st.h`](https://gitlab.torproject.org/tpo/core/tor/-/blob/main/src/core/or/or_circuit_st.h))
  is the *relay-side* circuit structure (it stores the previous/next channel
  `p_chan`/`n_chan` and the two circuit IDs). A **client** allocates one only
  when it is *itself* acting as an onion service (rendezvous / introduction
  point). For the vendor-as-client demo the structure that matters is
  `origin_circuit_t` + its `crypt_path_t` list; `or_circuit_t` matters only if
  the vendor also runs their own `.onion` shop.
- **Classification: MEMORY-ONLY, HIGH confidence.** The *specific* path a live
  circuit traverses is not written to disk. (It *is* readable by a local control
  protocol client via `GETINFO circuit-status` / `stream-status`, and by debug
  logging — so "memory-only" assumes no controller and no `Log … debug` file.)

### 2.2 Per-circuit ephemeral crypto keys — MEMORY-ONLY

Both parties to a hop derive a shared key set as the final step of circuit
extension ([tor-spec "Setting circuit keys"](https://spec.torproject.org/tor-spec/setting-circuit-keys.html)):

- **KDF-RFC5869 (modern `ntor` handshake):** HKDF-SHA256 from the ntor secret
  input, partitioned into **Df** (forward digest, `SHA1_LEN`), **Db** (backward
  digest), **Kf** (forward encrypt), **Kb** (backward encrypt), plus a trailing
  nonce standing in for KH.
- **KDF-TOR (legacy `CREATE_FAST` / TAP):** `K = SHA1(K0|[00]) | SHA1(K0|[01]) | …`,
  partitioned into **KH, Df, Db, Kf, Kb**.
- These keys are held in the hop's **`relay_crypto_t`**
  ([`src/core/crypto/relay_crypto.h`](https://gitlab.torproject.org/tpo/core/tor/-/blob/main/src/core/crypto/relay_crypto.h))
  referenced from `crypt_path_t.crypto`, as forward/backward **AES-128-CTR** stream
  ciphers (`f_crypto`/`b_crypto`) and SHA-1 integrity digests (`f_digest`/`b_digest`).
  The `.onion` end-to-end layer is the exception: rendezvous traffic uses
  AES-256 + SHA3-256 ([rend-spec "Encrypting user data"](https://spec.torproject.org/rend-spec/encrypting-user-data.html)).
- The **`ntor` ephemeral keypair / handshake state** (`dh_handshake_state`) exists
  only while a circuit is being built, then is discarded.
- **Classification: MEMORY-ONLY, HIGH confidence.** These are per-hop symmetric
  keys derived inside the process, destroyed when the circuit closes, and never
  written to disk. They are the byte-level keys that let an analyst decrypt the
  captured cells if they also hold the ciphertext.

### 2.3 TLS session keys — MEMORY-ONLY (transient)

- OR connections (to the guard and to directory servers) are TLS-wrapped; the
  per-connection TLS state is an OpenSSL `SSL*` owned by the channel layer
  ([`src/core/or/channeltls.c`](https://gitlab.torproject.org/tpo/core/tor/-/blob/main/src/core/or/channeltls.c)).
  The TLS master secret / traffic keys live in that `SSL` object in RAM.
- Tor does not use TLS session resumption for OR links (session reuse would
  link circuits), so there is no on-disk session-ticket store for these
  connections; the keys die with the connection.
- **Classification: MEMORY-ONLY, MED confidence (transient).** Confirmed as the
  design intent; the exact OpenSSL build behavior (session cache/ticket settings)
  is flagged for pre-flight §8.

### 2.4 Active stream / edge state — MEMORY-ONLY

- `entry_connection_t` / `edge_connection_t` map an application stream (the
  browser's SOCKS request) to a circuit and carry the **destination address** —
  for the demo, the market's `.onion` address — plus the stream's own state.
- **Classification: MEMORY-ONLY, HIGH confidence while the stream is open.** The
  `.onion` destination of an *active* stream is in RAM only (again, modulo a
  control-port query or debug log).

### 2.5 Guard-node state — ON DISK (mirrored in RAM)

- The sampled/primary guard list is held in RAM (`entry_guards`) **and persisted**
  to **`DataDirectory/state`** — "a set of persistent key-value mappings …
  The current entry guards and their status" ([tor(1) manual](https://2019.www.torproject.org/docs/tor-manual.html.en)).
- **Classification: ON-DISK, HIGH confidence. NOT memory-only.** The `state` file
  survives process exit; the analyst reads it to learn which guards this client
  uses. It does *not* reveal which guard→middle→exit path a specific live circuit
  took.

### 2.6 Consensus — ON DISK (mirrored in RAM)

- `DataDirectory/cached-consensus` and `cached-microdesc-consensus` on disk;
  parsed in RAM as `networkstatus_t` objects.
- **Classification: ON-DISK, HIGH confidence. NOT memory-only.** The consensus is
  the network directory, not client-specific state; there is a brief window where
  a freshly fetched consensus is RAM-only before it is flushed, but the steady
  state is disk-backed.

### 2.7 Descriptor caches — ON DISK (mirrored in RAM)

- `cached-descriptors` / `.new`, `cached-microdescs` / `.new`, `cached-extrainfo`,
  `cached-certs` on disk; parsed in RAM as `routerinfo_t` / `microdesc_t`.
- **Classification: ON-DISK, HIGH confidence. NOT memory-only.**

### 2.8 Client-authorization keys — ON DISK

- v3 client auth: `ClientOnionAuthDir` holds one **`.auth_private`** file per
  authorized service, format `<onion>:descriptor:x25519:<base32 privkey>`
  ([tor(1) manual](https://2019.www.torproject.org/docs/tor-manual.html.en),
  [rend-spec Appendix G](https://spec.torproject.org/rend-spec/restricted-discovery.html)).
  The x25519 private key is a long-term credential **on disk**; only the derived
  per-introduction ephemeral keys (`hs-ntor`) are memory-only.
- Legacy v2 `HidServAuth` cookies lived in `torrc` (also disk).
- **Classification: ON-DISK, HIGH confidence.** Secrecy is a file-permission
  problem, not a RAM problem.

### 2.9 Onion-service keys (if the vendor runs their own `.onion`) — ON DISK

- `HiddenServiceDir` contains `hs_ed25519_public_key`, `hs_ed25519_secret_key`,
  `hostname`, and `authorized_clients/`. The long-term identity/secret keys are
  **on disk**; only the current-time-period **blinded** signing keys and descriptor
  encryption keys (derived from the disk secret + the time period) are transient
  in RAM.
- **Classification: ON-DISK (long-term keys), HIGH confidence.** Flag as separate
  hygiene.

### 2.10 Control-port auth cookie — ON DISK (conditional)

- `control_auth_cookie` exists only when `CookieAuthentication 1`; it is a file.
  **Classification: ON-DISK, conditional.**

---

## 3. Tor Browser (Firefox ESR) — what it holds in RAM

Tor Browser enables Firefox private browsing **by default**
([design doc](https://gitlab.torproject.org/tpo/applications/tor-browser-spec)):
`browser.privatebrowsing.autostart = true`, and it additionally turns off the
disk cache and the signon/formfill persist paths
(`browser.cache.disk.enable`, `signon.rememberSignons`, `browser.formfill.enable`
— the "MUST NOT store any identifiers (cookies, cache, DOM storage, HTTP auth…)"
requirement in the design doc). Consequences for each artifact class:

### 3.1 `.onion` URLs currently / recently visited

- Held per-tab in the **session history** (`nsSHistory` / `nsSHEntry`,
  `docshell/shistory/`) and in the **session store** (`browser/components/sessionstore/`).
- **Private browsing:** the session history and the tab's URL live in RAM and are
  **not** written to `sessionstore.jsonlz4` / `sessionstore-backups/` or to
  `places.sqlite`. → **MEMORY-ONLY, HIGH confidence.**
- **Normal (stock ESR) browsing:** history is appended to **`places.sqlite`**
  (`toolkit/components/places/`) and the session is checkpointed to
  `sessionstore.jsonlz4` on disk. → **ON DISK.**

### 3.2 Page content

- The rendered market page lives in the content process's DOM and the SpiderMonkey
  JS heap, plus the back/forward cache (bfcache) of recently visited documents.
  → **MEMORY-ONLY while loaded, HIGH confidence.**
- Tor Browser disables the disk cache, so rendered content is not cached to disk;
  a stock ESR with disk cache enabled *can* write page resources to `cache2/`.

### 3.3 Session cookies (the market login) — the linchpin

- Firefox's **`nsCookieService`** keeps a cookie jar in memory and chooses its
  backing store by origin's `privateBrowsingId`: `mDefaultDBState` (SQLite
  **`cookies.sqlite`** on disk) vs **`mPrivateDBState`** (in-memory jar). The
  switch is literally
  `mDBState = (privateBrowsingId > 0) ? mPrivateDBState : mDefaultDBState`
  ([`netwerk/cookie/nsCookieService.cpp`](https://hg.mozilla.org/releases/mozilla-release/rev/114095814191ba58c741c045dd1d501993607de7)).
- **Private browsing (Tor Browser default):** the market's session cookie sits in
  the **in-memory** `mPrivateDBState` jar and is **never written to
  `cookies.sqlite`**. → **MEMORY-ONLY, HIGH confidence** — this is the artifact
  that authenticates the vendor's market login.
- **Normal browsing:** session cookies are held in RAM and may be flushed to
  `cookies.sqlite`; persistent cookies are written to `cookies.sqlite`. → **ON DISK.**

### 3.4 Form data / login credentials typed into the market

- Form history is handled by the satchel component (**`formhistory.sqlite`** on
  disk); saved logins by the password manager (**`logins.json`** +
  **`key4.db`**/**`key3.db`** on disk).
- **Private browsing:** typed form data and the username/password live in RAM and
  are **not** written to `formhistory.sqlite` / `logins.json`. Tor Browser also
  sets `signon.rememberSignons = false` and `signon.autofillForms = false`.
  → **MEMORY-ONLY, HIGH confidence.**
- **Normal browsing:** form history and (if the user saves) logins are persisted.
  → **ON DISK.**

### 3.5 History / permissions / DOM storage / downloads

- Same split: in private browsing these are **memory-only** (or not recorded at
  all); in normal browsing they land in `places.sqlite`, `permissions.sqlite`,
  `webappsstore.sqlite` (DOM storage), `downloads.json`, etc. — **ON DISK.**

---

## 4. The memory-only premise for this demo

The genuinely **memory-only, incriminating** artifacts a RAM dump can recover —
and which a `00ps`-style sensor withholds — are:

1. **tor daemon — the live circuit path** (guard → middle → exit/rendezvous, in
   order) and the **per-hop keys** (§2.1–§2.2).
2. **tor daemon — the TLS session keys** on the OR links (§2.3) and the active
   stream's **`.onion` destination** (§2.4).
3. **Tor Browser — the private-browsing market session**: the market `.onion`
   URL(s), the **login session cookie**, page content, and typed form data
   (§3.1–§3.4).

The **on-disk** artifacts — which an analyst can get without any RAM dump, and
which therefore are *separate hygiene*, exactly like "no swap" in the wallet demo
— are:

- the tor `DataDirectory`: guard **`state`**, **`cached-consensus`**,
  **`cached-descriptors`/`cached-microdescs`**, client-auth **`.auth_private`**
  files, and (if present) onion-service **`hs_ed25519_*`** keys;
- the Tor Browser profile (only if the vendor re-enabled persistence or uses a
  stock ESR profile): `places.sqlite`, `cookies.sqlite`, `logins.json`,
  `formhistory.sqlite`, `sessionstore.jsonlz4`, cache/`webappsstore`.

**The demo's "no swap" equivalent:** "memory-only" is defeated by **swap** and
**hibernation**, which page RAM-only secrets out to disk. The vendor-side hygiene
is (a) `swapon --show` empty and no hibernation image, and (b) leave Tor
Browser's default private-browsing posture on so the market session never reaches
the profile's SQLite files in the first place. The circuit/keys side has no disk
mirror at all, so the only disk-escape route there is swap/hibernation or a
control-port/debug-log leak (§2.1).

---

## 5. Ranked artifact list (memory-only vs on-disk)

Confidence legend: **HIGH** = deterministic, live object, always present while
the component runs. **MED** = real but transient/conditional or build-dependent.
**LOW** = weak guarantee / binary layout not pinned. **NEG** = expected absent.

| # | Artifact | Where it lives | Memory-only? | Confidence | Notes |
|---|---|---|---|---|---|
| 1 | Live circuit path (which relays, in order) | `origin_circuit_t.cpath[]` → `crypt_path_t.extend_info` | **YES** | HIGH | The one thing the on-disk consensus/descriptors do *not* tell you. |
| 2 | Per-hop relay keys `Kf/Kb/Df/Db` (+`KH`) | `crypt_path_t.crypto` → `relay_crypto_t` | **YES** | HIGH | AES-128-CTR + SHA-1; derived per hop, freed on circuit close. |
| 3 | `ntor` ephemeral keypair / handshake state | `dh_handshake_state` (during build) | **YES** | MED | Transient, per-extension. |
| 4 | TLS session keys (guard/dir OR links) | OpenSSL `SSL*` in `channeltls` | **YES** | MED | Transient; no on-disk session ticket store for OR links (design intent). |
| 5 | Active stream destination (market `.onion`) | `edge_connection_t` / `entry_connection_t` | **YES** | HIGH | Memory-only while open; visible to a control-port `stream-status` query. |
| 6 | Guard-node state (which guards this client uses) | RAM `entry_guards` + **`DataDirectory/state`** | **NO** | HIGH | Persisted to `state` on disk. |
| 7 | Consensus | RAM `networkstatus_t` + **`cached-consensus`** | **NO** | HIGH | Network directory, disk-backed. |
| 8 | Relay descriptors / microdescs | RAM `routerinfo_t`/`microdesc_t` + **`cached-descriptors`/`cached-microdescs`** | **NO** | HIGH | Disk-backed caches. |
| 9 | v3 client-auth private key | **`.auth_private`** in `ClientOnionAuthDir` | **NO** | HIGH | Long-term credential on disk; only derived `hs-ntor` keys are RAM-only. |
| 10 | Onion-service identity/secret keys | **`hs_ed25519_*`** in `HiddenServiceDir` | **NO** | HIGH | Long-term keys on disk; time-period blinded keys transient. |
| 11 | Control-port auth cookie | **`control_auth_cookie`** | **NO** | HIGH (conditional) | Only if `CookieAuthentication 1`. |
| 12 | Visited `.onion` URL(s) | `nsSHistory`/`nsSHEntry`, session store | **YES** (private) | HIGH | Not written to `places.sqlite`/`sessionstore` in private mode. |
| 13 | Market login **session cookie** | `nsCookieService` `mPrivateDBState` | **YES** (private) | HIGH | In-memory jar; `cookies.sqlite` untouched in private mode. |
| 14 | Page content / DOM / JS heap / bfcache | content-process DOM + SpiderMonkey heap | **YES** | HIGH | Disk cache disabled in Tor Browser. |
| 15 | Typed form data / login credentials | in-memory form/login state | **YES** (private) | HIGH | `formhistory.sqlite`/`logins.json` untouched in private mode. |
| 16 | History, DOM storage, downloads, permissions | places / webappsstore / downloads | **YES** (private) | HIGH | Private mode: not persisted. |
| 17 | Client-side DNS cache | `CacheDNS`/`CacheIPv4DNS` state | **YES** | LOW/NEG | Default off; only when the operator enables `CacheDNS`. |
| 18 | Relay identity/signing keys (`keys/`) | **`DataDirectory/keys`** | **NO** | NEG (client) | Only relays have these; a client has no relay keys. |

---

## 6. Search order for a forensic pass

1. **tor daemon dump** → locate `origin_circuit_t` instances and walk `cpath` to
   recover the ordered hop list + each hop's `extend_info` (fingerprint/IP).
2. Same objects → recover the per-hop `relay_crypto_t` key material (binary; needs
   a YARA/known-value pattern, not `strings`).
3. Correlate with the on-disk `state`/`cached-*` files to confirm guard/consensus
   and to distinguish *live path* from *directory*.
4. **Tor Browser dump** → find the market `.onion` string (URL bar + session
   history + session store) and the login cookie in the `nsCookieService` in-memory
   jar; then the DOM/page content in the market's content process.

---

## 7. Flag: separate on-disk hygiene (the "no swap" parallel)

Like the wallet demo's `swapon --show` check, the on-disk Tor/Browser artifacts
must be treated as an independent cleanup surface, not as memory-only evidence:

- `DataDirectory/state`, `cached-consensus`, `cached-descriptors`, `cached-microdescs`,
  client-auth `.auth_private`, onion-service `hs_ed25519_*`.
- Tor Browser profile SQLite files (`places.sqlite`, `cookies.sqlite`, `logins.json`,
  `formhistory.sqlite`, `sessionstore.jsonlz4`, `webappsstore.sqlite`, cache).
- **Swap + hibernation** on the host (the disk escape route for every "memory-only"
  artifact above).

---

## 8. Needs empirical pre-flight

None of the following was executed; each is a code-derived claim to confirm on a
live process dump before this list is used operationally.

1. **tor source pin.** Confirm the exact `tpo/core/tor` release/commit shipped in
   the Tor Browser build under test, and re-pin the header field layout
   (`origin_circuit_t.cpath`, `crypt_path_t.{extend_info,crypto}`,
   `relay_crypto_t.{f_crypto,b_crypto,f_digest,b_digest}`) from that tag — field
   names/ordering drift across releases.
2. **`or_circuit_t` vs `origin_circuit_t` on the exact role.** Confirm a
   client-only vendor daemon holds no `or_circuit_t` (only `origin_circuit_t`),
   i.e. the vendor is not also serving their own `.onion`.
3. **KDF/key bytes.** Verify on the pinned build whether current relay crypto is
   AES-128-CTR + SHA-1 (tor-spec) or a newer SHA-256 variant, so the per-hop key
   byte pattern is exact before writing a YARA rule.
4. **TLS session handling.** Confirm the linked OpenSSL is built/configured so OR
   connections leave no session ticket on disk (no `SSL_OP_NO_TICKET` override
   changed by the distro), and that no TLS key material is logged.
5. **Tor Browser private-browsing prefs.** Confirm the shipped `000-tor-browser.js`
   still sets `browser.privatebrowsing.autostart=true` (and that the profile has
   not had it flipped) — this is what makes §3.1–§3.4 memory-only.
6. **Cookie jar location.** Confirm on the target Firefox ESR that private-context
   cookies land in `nsCookieService::mPrivateDBState` and never touch
   `cookies.sqlite` (the `mDefaultDBState`/`mPrivateDBState` switch is version
   sensitive across ESR lines).
7. **Session-store leak.** Verify private windows are excluded from
   `sessionstore.jsonlz4`/backups on the target build (Firefox has changed the
   exact checkpoint rules across versions).
8. **Which content process.** Confirm the market page's content process PID (not
   just the parent) so the DOM/JS-heap dump leg targets the right PID.
9. **Control/log exfiltration absent.** Confirm no `ControlPort`/controller is
   attached and no `Log … debug` file is configured, else §2.1/§2.4 circuit/stream
   state has a disk/control copy and "memory-only" is false.
10. **Swap/hibernation off.** Re-run the wallet demo's `swapon --show` +
    `/sys/power/disk` checks on the Tor demo host; without it no artifact is truly
    memory-only.

---

## 9. Sources

- tor-spec — [Setting circuit keys](https://spec.torproject.org/tor-spec/setting-circuit-keys.html),
  [Relay cells](https://spec.torproject.org/tor-spec/relay-cells.html).
- rend-spec v3 — [Encrypting user data](https://spec.torproject.org/rend-spec/encrypting-user-data.html),
  [Appendix G: client authorization](https://spec.torproject.org/rend-spec/restricted-discovery.html).
- tor(1) manual — [DataDirectory / state / cached-* / ClientOnionAuthDir](https://2019.www.torproject.org/docs/tor-manual.html.en).
- tor source (`tpo/core/tor`): [`origin_circuit_st.h`](https://gitlab.torproject.org/tpo/core/tor/-/blob/main/src/core/or/origin_circuit_st.h),
  [`or_circuit_st.h`](https://gitlab.torproject.org/tpo/core/tor/-/blob/main/src/core/or/or_circuit_st.h),
  [`crypt_path_st.h`](https://gitlab.torproject.org/tpo/core/tor/-/blob/main/src/core/or/crypt_path_st.h),
  [`crypt_path.c`](https://gitlab.torproject.org/tpo/core/tor/-/blob/main/src/core/or/crypt_path.c),
  [`relay_crypto.h`](https://gitlab.torproject.org/tpo/core/tor/-/blob/main/src/core/crypto/relay_crypto.h),
  [`channeltls.c`](https://gitlab.torproject.org/tpo/core/tor/-/blob/main/src/core/or/channeltls.c).
- Tor Browser design document — [`tpo/applications/tor-browser-spec`](https://gitlab.torproject.org/tpo/applications/tor-browser-spec)
  (private-browsing-by-default and the disk-write-avoidance requirements).
- Mozilla `nsCookieService` — [`netwerk/cookie/nsCookieService.cpp`](https://hg.mozilla.org/releases/mozilla-release/rev/114095814191ba58c741c045dd1d501993607de7)
  (`mDefaultDBState` vs `mPrivateDBState`).
- Firefox support — [session cookies in memory / private browsing cookie jar](https://support.mozilla.org/en-US/questions/1264227).
