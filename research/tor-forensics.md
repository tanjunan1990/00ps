# Recovering Tor activity from a Linux RAM dump — the forensic analyst's workflow

**Date:** 2026-11-28 · **Author:** researcher-tor-forensics (task t2-tor-forensics) · **Audience:** architect + team

**Question.** When a user has been *actively* using Tor — a live circuit, a
private-browsing session in Tor Browser, a logged-in `.onion` session — what is
the real, defensible end-to-end workflow a forensic analyst follows to acquire
the RAM, recover the onion hostnames, session cookies and circuit information,
and **prove** that the recovered artifacts are the user's actual Tor activity
(not noise), so that our demo reflects a legitimate analyst rather than an
invented one?

**Bottom line.**

- Tor activity exists in two layers: the **browser** (Tor Browser / Firefox with
  a SOCKS proxy) and the **tor client** (`tor` / `tor.real`). The browser layer
  holds the `.onion` URLs, cookies, and session state; the tor client layer
  holds the circuit table, stream table, and the consensus/descriptors it uses
  to build paths.
- A **private-browsing session** and a **live circuit** are recoverable **only
  from RAM** when all three conditions hold: (1) the session/circuit is active
  or freshly terminated so its pages are still resident; (2) the pages were
  **not swapped out** (no swap, or swap encrypted with a key the analyst cannot
  obtain); and (3) the system was **not hibernated** (suspend-to-disk writes the
  whole of RAM, including these artifacts, to the hibernation image on disk).
  Private windows deliberately do not persist history/cookies/session to disk,
  and the tor client never persists its *active* circuit/stream table — so RAM
  is the only place those two artifacts live.
- Search is a funnel: **broad `strings`/`grep` for the base32
  `[a-z2-7]{16,56}\.onion` pattern** → **carve `cookies.sqlite` /
  `sessionstore` / `places.sqlite`** and parse with `sqlite3`/`mozlz4` →
  **Volatility 3 `strings`/`yarascan`/`linux.vmayarascan` + process-memory dump**
  for browser and tor-client artifacts → **circuit-table reconstruction from the
  tor process heap**, cross-checked against the consensus.
- **A regex hit is not proof.** The analyst proves an artifact is real by (a)
  validating the `.onion` address's base32 version byte and checksum, (b)
  showing the **URL + cookie pair** co-occurs across independent memory
  structures (cookie store, sessionstore, history, and the tor stream mapping)
  and re-imports as a live session, and (c) showing every **recovered circuit
  relay fingerprint resolves to a real relay in the tor consensus with the
  correct flags/role**, the guard matches the client's persisted guard state,
  and the timestamps fall inside the consensus validity window.

This document is **methodology only**: no dump was taken and no host was
touched. There is therefore no measurement to report under the repository's
evidence rule; everything below is cited procedure plus illustrative commands
and rule fragments to be run in the analyst's (air-gapped) analysis
environment.

---

## 0. Standing rules for the analyst

These constraints make the rest of the workflow coherent:

1. **Volatility order.** Collect volatile data before touching disk or powering
   down ([RFC 3227](https://www.rfc-editor.org/rfc/rfc3227.txt),
   [NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final)). RAM is step ~3
   of the collection sequence, before filesystem and logs.
2. **Capture live tor state first (if possible).** If the target is still
   running and the control port is available, query
   `GETINFO circuit-status` / `stream-status` **before** acquisition. This is a
   live-triage reference (ground truth) against which the RAM-derived circuits
   are later verified — it is *not* a substitute for the dump.
3. **Authorisation and chain of custody.** The analyst works under lawful
   authority (incident response, court order, or the owner's own recovery).
   Every copy is hashed and logged.
4. **Air-gap and promptness.** A recovered session cookie and a live circuit are
   *secrets* and are *transient* (cookies expire/rotate; circuits are torn down
   and keys discarded). Verification that re-uses a cookie or queries a relay is
   done offline or with minimal, documented network contact.
5. **Do not trust the host's own tools blindly.** RFC 3227 itself warns that the
   system's programs may be subverted; the analyst records what was run and
   cross-checks the memory view against disk and logs (see
   [`docs/ACQUISITION-ANALYST-PATH-RESEARCH.md`](../docs/ACQUISITION-ANALYST-PATH-RESEARCH.md)).

---

## 1. Why live circuits and private-browsing sessions are RAM-only

### 1.1 The two layers and where each artifact lives

| Layer | Process (typical) | Artifact | Persisted to disk by the app? |
|---|---|---|---|
| Browser | `firefox` / `firefox.real` (+ `-childID` children) in Tor Browser, or stock Firefox | visited `.onion` URLs, tab/session state, cookies, TLS/session data | **No** in a private window — history/cookies/session restore are deliberately not written |
| Browser | same | `cookies.sqlite`, `places.sqlite`, `sessionstore.jsonlz4`, `prefs.js` | Yes in a **normal** (non-private) profile — but still present in RAM as open files/WAL/page cache |
| tor client | `tor` / `tor.real` | active circuit table (`origin_circuit_t`), stream table, per-hop crypto key material, in-memory consensus/descriptors | **No** — circuits/streams/keys are RAM-only |
| tor client | same | `cached-microdesc-consensus`, `cached-microdescs`, `cached-certs`, `state` (guard entries), `torrc`, `control_auth_cookie` | Yes (under `DataDirectory`) — but also present in RAM/page cache |

The key asymmetry: the tor client **does** write consensus/descriptors/guard
state to disk (its `DataDirectory`), but it **never** writes the active circuit
or stream table to disk. The browser in **private browsing mode** writes none of
the session to disk. Therefore those two classes of artifact exist *only* in
RAM, and only while the pages are resident.

### 1.2 The three preconditions for the RAM-only story

1. **Active / freshly terminated.** A live circuit's hop identities and the
   browser's session objects are in the process heap/stack and mapped buffers
   only while the process is running (or just after, before the pages are
   reused). Tor Browser's default posture is private (history disabled, cookies
   cleared on exit), and a "New Private Window" writes nothing to disk at all;
   once the window closes, the only copy is whatever is left in RAM until it is
   overwritten.
2. **No swap.** Under memory pressure the Linux kernel writes anonymous pages
   (the browser heap holding cookies/onion strings, the tor heap holding the
   circuit table) to swap — at that point the artifact is on disk, not RAM. The
   analyst checks `/proc/swaps`, `swapon --show`, and the fstab before choosing
   RAM as the acquisition target. Encrypted swap only changes the calculus if
   the analyst cannot obtain the swap key.
3. **No hibernation.** Suspend-to-disk (S4) writes the whole of RAM to the
   hibernation image (`/sys/power/image_size`, `swsusp`). A system that has
   hibernated has the artifacts on disk even if it is currently running; a
   RAM-only dump is then the wrong target. Runa Sandvik's Tor Browser forensics
   report flags swap/paging as an explicit evidence-placement issue
   ([Tor Tech Report 2013](https://research.torproject.org/techreports/tbb-forensic-analysis-2013-06-28.pdf),
   §"Issue 8: Swap").

**Practical consequence for the demo.** The realistic scenario is a
short-lived, deliberately configured test host: `swapoff -a` and no swap
partition, hibernation disabled, Tor Browser (or Firefox + system `tor`) opened
with an active private session and a logged-in `.onion` site, and the dump taken
while both the browser and `tor` are still resident. The analyst documents the
preconditions before acquisition:

```sh
swapon --show            # expect empty
cat /proc/swaps          # expect no active swap target
cat /sys/power/state     # record; "disk" must not be in use
cat /sys/power/disk      # record suspend-to-disk mode (should be none/disabled)
```

---

## 2. Phase 1 — Acquisition: LiME vs AVML

Both tools produce a LiME-format image that Volatility 3's `LimeLayer` parses.
The choice is operational, not a format difference. (Full mechanics are shared
with the wallet-recovery research in
[`research/recovery-methodology.md`](recovery-methodology.md); the commands
relevant to a Tor investigation are repeated here.)

### 2.1 LiME (Linux Memory Extractor)

Loadable kernel module that reads physical System RAM ranges in-kernel and
writes them locally or over TCP
([LiME](https://github.com/504ensicsLabs/LiME)).

```sh
# on the analysis/build host with matching headers:
make                                  # produces lime-$(uname -r).ko
# on the target:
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

Key `format` values: `lime` (per-range header with address-space info — **what
Volatility parses**), `padded` (zero-padded from phys 0), `raw` (no headers;
position lost). `digest=sha256` writes a sidecar hash, `compress=1` zlib,
`dio=1` Direct I/O.

### 2.2 AVML (Acquire Volatile Memory for Linux)

Portable static Rust binary, no LKM and no on-target compile; reads
`/proc/kcore` (fallback `/dev/crash`, then `/dev/mem`) and writes the LiME
format when uncompressed ([AVML](https://github.com/microsoft/avml),
[crates.io](https://crates.io/crates/avml)).

```sh
avml acquire output.lime                 # uncompressed LiME-format image
avml acquire --compress output.lime.compressed   # Snappy page compression
avml convert output.lime.compressed output.lime  # decompress for analysis
# stream without touching the target's disk:
avml stream tcp collector.example.com:9000        # collector: nc -l 9000 > snapshot.lime
```

Constraints: `kernel_lockdown` blocks AVML entirely; AVML does not silently
switch sources; output paths are created exclusively (remove a partial file
before retry). AVML writes no SHA-256 sidecar by default — the analyst hashes
the image themselves immediately.

### 2.3 Choosing between them

| Consideration | LiME | AVML |
|---|---|---|
| Requires kernel headers / build | Yes (matching `.ko`) | No (static binary) |
| Requires `insmod` (taints kernel) | Yes | No |
| Works under `kernel_lockdown` | No (module load restricted) | No (acquisition blocked) |
| Format for Volatility | `lime` | LiME format (uncompressed) |
| Network/remote capture | TCP `path=tcp:port` | `stream tcp` / `upload` / Azure Blob |

For the demo either is realistic; a defensible story records the tool version,
the kernel release, the hash, and the time, matching
[`docs/ACQUISITION-METHODS.md`](../docs/ACQUISITION-METHODS.md) and
[`results/README.md`](../results/README.md).

---

## 3. Phase 2 — Orient inside the image

Before carving, confirm the image parses and locate both processes.

```sh
vol -f ram.lime banners                        # kernel banner → picks the right symbol table (ISF)
vol -f ram.lime linux.pslist                   # process list
vol -f ram.lime linux.psaux                    # process + full argv (reveals torrc paths, DataDirectory)
vol -f ram.lime linux.pstree                   # parent/child tree (tor spawned by Tor Browser)
vol -f ram.lime linux.proc.Maps --pid <PID>    # memory maps of the browser / tor process
vol -f ram.lime linux.elfs --pid <PID>         # loaded libraries
vol -f ram.lime linux.lsof --pid <PID>         # open files (cookies.sqlite, sessionstore, consensus)
vol -f ram.lime linux.lsmod                    # loaded kernel modules
```

`banners` matters because Volatility 3 selects the Linux symbol table by
matching the `Linux version …` banner; without a usable ISF the
structure-aware plugins cannot run (see
[`docs/FAKE-DUMP-LEGITIMACY-RESEARCH.md`](../docs/FAKE-DUMP-LEGITIMACY-RESEARCH.md)
for the container-vs-content distinction). The two processes of interest:

- **Browser:** in Tor Browser the main binary is usually `firefox` (with
  `firefox -childID N` / `-contentproc` children); a stock-Firefox + system-tor
  setup shows `firefox` plus a separate `tor` process. Identify it by argv,
  loaded libraries (`libxul.so`), and open files (`cookies.sqlite`,
  `places.sqlite`, `prefs.js`).
- **tor client:** `tor` or `tor.real`, argv shows
  `--defaults-torrc .../torrc-defaults`, `-f .../torrc`,
  `DataDirectory .../tor-browser/.../Browser/TorBrowser/Data/Tor`,
  `SocksPort`, `ControlPort`.

For a raw scan that does **not** depend on kernel symbols, `strings`/`grep` and
`bulk_extractor` still work directly on the image bytes.

---

## 4. Phase 3 — Search and recover

### 4.1 Onion hostnames: `strings` + base32 regex

The `.onion` label is base32 (RFC 4648, alphabet `a-z2-7`, no padding):
**16 chars** for the deprecated v2 address (80-bit truncated SHA-1 of the
identity key) and **56 chars** for v3 (256-bit ed25519 pubkey + 2-byte checksum
+ 1-byte version). See [torspec rend-spec-v3.txt §ONIONADDRESS](https://gitweb.torproject.org/torspec.git/tree/rend-spec-v3.txt)
and [Wikipedia `.onion`](https://en.wikipedia.org/wiki/.onion).

```sh
strings -a -t x ram.lime > ram.strings

# Broad catch-all (the demo's headline pattern):
grep -aoE '[a-z2-7]{16,56}\.onion' ram.strings | sort -u

# Refined — exact v3 (56) and exact v2 (16) labels separately:
grep -aoE '\b[a-z2-7]{56}\.onion\b' ram.strings | sort -u
grep -aoE '\b[a-z2-7]{16}\.onion\b' ram.strings | sort -u

# With URL scheme/port context (onion services are almost always http(s)://):
grep -aoE 'https?://[a-z2-7]{16,56}\.onion(:[0-9]+)?(/[^"[:space:]]*)?' ram.strings | sort -u
```

Notes the analyst records:

- The broad `{16,56}` pattern deliberately over-matches; the two precise
  patterns above are what is actually validated (Section 6.1). A 56-char v3
  label also contains a 16-char suffix that can look like a v2 address — the
  OnionScan source notes this exact substring trap and filters v2 matches that
  are substrings of a v3 match
  ([onionscan/tor](https://pkg.go.dev/github.com/nao1215/onionscan/internal/tor)).
- Gecko/XPCOM strings are often 16-bit, so run the same greps over
  `strings -el` output too:
  `strings -a -el -t x ram.lime | grep -aoE '[a-z2-7]{16,56}\.onion'`.
- A `.onion` hit is a *candidate label*, not proof — Section 6.1 decides.

### 4.2 Session-cookie extraction

Firefox-family profiles store cookies in SQLite (`cookies.sqlite`, table
`moz_cookies`). In a private window the cookie DB is **not written to disk**, but
the in-memory cookie objects and the SQLite page cache/WAL may still be in RAM.
Recovery paths, in order:

1. **Carve the SQLite file** from the image, then query it:

   ```sh
   # carve any SQLite databases from the raw image:
   bulk_extractor -o be-out -x all -e sqlite ram.lime        # be-out/sqlite_*.db candidates
   # or a filename-aware carve:
   foremost -t sqlite -i ram.lime -o carve-out

   # parse a recovered cookies.sqlite:
   sqlite3 recovered-cookies.sqlite \
     'SELECT host, name, value, path, expiry, isSecure, isHttpOnly, creationTime, lastAccessed
        FROM moz_cookies
       WHERE host LIKE "%.onion" OR host LIKE "%onion%";'
   ```

   Firefox timestamps are microseconds since the Unix epoch; divide by 1e6.
   `isSecure=1` is expected (onion services are reached over an encrypted
   circuit), and `isHttpOnly` reflects the site's `HttpOnly` flag.

2. **Dump the browser process memory** with Volatility, then strings/grep for
   cookie material:

   ```sh
   vol -f ram.lime linux.pslist --pid <firefox_pid> --dump    # writes process memory
   # then over the dumped files:
   strings -a -t x <dumpdir>/* | grep -aE 'Set-Cookie|\.onion' 
   ```

3. **Session state** (open tabs, including the private window's onion tabs):
   Firefox session restore is `sessionstore.jsonlz4` /
   `sessionstore-backups/recovery.jsonlz4` — `mozLZ4`-compressed JSON. In RAM
   the decompressed JSON may appear as plain text. Extract and parse:

   ```sh
   strings -a ram.lime | grep -aoE '"url":"[^"]+\.onion[^"]*"' | sort -u
   # offline decompress a carved .jsonlz4 (mozLZ4: magic "mozLz40\0" + LZ4):
   # use dejsonlz4 (https://github.com/avih/dejsonlz4) or python-lz4:
   python3 - <<'PY'
   import lz4.block, sys
   data = open(sys.argv[1],'rb').read()
   assert data[:8] == b'mozLz40\0'
   sys.stdout.buffer.write(lz4.block.decompress(data[12:]))
   PY
   ```

4. **History** (non-private profiles): `places.sqlite` tables `moz_places` /
   `moz_historyvisits` — parse with `sqlite3` for `url LIKE '%.onion'` and join
   visit timestamps. In a private window this is empty on disk, which is itself
   a finding (it corroborates "private session, RAM-only").

5. **Profile config** `prefs.js`: Tor Browser fingerprints include
   `extensions.torlauncher.*`, `extensions.torbutton.*`,
   `browser.privatebrowsing.autostart`, `places.history.enabled=false`, and the
   SOCKS proxy `network.proxy.socks` = `127.0.0.1:9150` — evidence the browser
   was configured for Tor.

### 4.3 Volatility 3 for Firefox / Tor Browser memory

Volatility 3 **core ships no Firefox-specific plugin**. The realistic Volatility
3 approach is the generic scanner + process-dump path:

- **`strings.Strings`** — extract all ASCII (and with options, UTF-16) strings
  from the physical layer.
- **`yarascan.YaraScan`** — scan the whole (physical) image with YARA rules.
- **`linux.vmayarascan.VmaYaraScan`** — walk a process's virtual memory areas;
  accepts `--pid` to scope to the browser or tor process.
- **`linux.pslist --pid <PID> --dump`** / **`linux.proc.Maps --pid <PID> --dump`**
  — dump a process's memory for offline `strings`/`sqlite3`/carving.

```sh
vol -f ram.lime strings.Strings > all.strings

# whole-image YARA:
vol -f ram.lime yarascan.YaraScan --yara-file tor.rules

# per-process, scoped to the browser then the tor client:
vol -f ram.lime linux.vmayarascan.VmaYaraScan --yara-file tor.rules --pid <firefox_pid>
vol -f ram.lime linux.vmayarascan.VmaYaraScan --yara-file tor.rules --pid <tor_pid>
```

(Plugin naming note: Volatility **2** called these `yarascan` / `linux_yarascan`;
in Volatility 3 the classes are `YaraScan` / `VmaYaraScan`, and older 3.x builds
spelled the class `Yarascan`. Run `vol -h` and use the exact registered name.)

The **Volatility 2** era had community Firefox plugins —
`firefoxhistory`, `firefoxcookies`, `firefoxdownloads` — that parse
`moz_places`/`moz_cookies`/`moz_downloads` out of a Windows Firefox profile
([roerohan/volatility-plugins](https://github.com/roerohan/volatility-plugins);
demonstrated in the ISC SANS diary
[“Some Memory Forensic with Forensic Suite (Volatility plugins)”](https://isc.sans.edu/diary/Some+Memory+Forensic+with+Forensic+Suite+%28Volatility+plugins%29/19071)).
Those are Windows/Volatility-2 oriented and are cited as prior art, not run as-is
on a Linux Volatility 3 image.

### 4.4 Purpose-built YARA rules (starting points)

```yara
rule onion_hostnames
{
  meta:
    description = "Tor onion service hostnames (v2 16-char + v3 56-char base32)"
  strings:
    $v3 = /[a-z2-7]{56}\.onion/
    $v2 = /[a-z2-7]{16}\.onion/
  condition:
    any of them
}

rule tor_browser_profile
{
  meta:
    description = "Tor Browser / tor-launcher configuration tokens"
  strings:
    $a = "extensions.torlauncher." 
    $b = "extensions.torbutton."
    $c = "TorBrowser/Data/Tor"
    $d = "browser.privatebrowsing.autostart"
    $e = "network.proxy.socks"
  condition:
    any of them
}

rule tor_client_consensus
{
  meta:
    description = "tor client consensus / state-file anchors"
  strings:
    $c = "network-status-version 3 microdesc"
    $v = "valid-after"
    $f = "valid-until"
    $s = "EntryGuard"
    $a = "cached-microdesc-consensus"
  condition:
    any of them
}
```

Every hit is a *candidate*. YARA proves byte presence, not that a string is a
real onion address or a real circuit hop — validation is Section 6.

### 4.5 Circuit-table reconstruction from the tor process

The tor client does not persist circuits. There is **no off-the-shelf Volatility
plugin that reconstructs `origin_circuit_t` from RAM**; the honest workflow is
structured strings/carving plus consensus validation:

1. **Live ground truth first (if possible).** Before the dump, read the control
   port (default `ControlPort 9051`, authenticated by
   `control_auth_cookie` or `HashedControlPassword`):

   ```sh
   # hex cookie from DataDirectory/control_auth_cookie (32 bytes):
   COOKIE=$(xxd -p -c 64 control_auth_cookie)
   printf 'AUTHENTICATE %s\r\nGETINFO circuit-status\r\nGETINFO stream-status\r\nQUIT\r\n' "$COOKIE" \
     | nc 127.0.0.1 9051
   ```

   `circuit-status` lines are
   `CIRCUIT_ID LAUNCHED FLAGS PURPOSE [HS_STATE] [REND_QUERY] [TIME_CREATED] [REASON] [REMOTE_REASON] SOCKS_USERNAME SOCKS_PASSWORD`,
   with each hop as `$FINGERPRINT~NICKNAME` (or `$FINGERPRINT=NICKNAME`).
   `stream-status` lines are `STREAM_ID STREAM_STATUS CIRCUIT_ID TARGET` where
   `TARGET` is `host:port` — for an onion site this is the `.onion` host. See
   [control-spec.txt](https://gitweb.torproject.org/torspec.git/tree/control-spec.txt)
   (§`GETINFO`). This is the reference the RAM-derived circuits are checked
   against.

2. **Dump the tor process memory and mine it:**

   ```sh
   vol -f ram.lime linux.pslist --pid <tor_pid> --dump
   strings -a -t x <dumpdir>/* > tor.strings

   # relay identity fingerprints (40 hex chars = 20-byte SHA-1 of identity key):
   grep -aoE '\$[0-9A-Fa-f]{40}' tor.strings | sort -u
   grep -aoE '\b[0-9A-Fa-f]{40}\b'  tor.strings | sort -u

   # consensus anchors + relay descriptor fragments:
   grep -aE '^(r|s|m|v|w) |network-status-version|valid-after|fingerprint' tor.strings

   # circuit/stream fragments and onion targets:
   grep -aE 'circuit|stream|SENTCONNECT|RELAY_|EXTENDED|\.onion' tor.strings
   ```

3. **Pair the RAM view with the disk view.** The client's `DataDirectory`
   (`state`, `cached-microdesc-consensus`, `cached-microdescs`) is on disk and
   usually also present in RAM page cache. The consensus is the *authoritative*
   directory of relays used in Section 6.3:

   ```sh
   grep -aE '^r ' cached-microdesc-consensus | head    # r <nick> <identity-b64> <ed25519> <ip> <orport> <dirport>
   grep -aE '^s ' cached-microdesc-consensus | head    # s <flags...>
   grep -aE '^m ' cached-microdesc-consensus | head    # m <microdescriptor-digest>
   ```

   Format reference: [dir-spec.txt](https://gitweb.torproject.org/torspec.git/tree/dir-spec.txt).

---

## 5. Phase 4 — Prior art (the "Tor forensics" literature)

The workflow above is assembled from published work; the demo should reference
these, not invent them.

1. **Muir, Leimich, Buchanan — “A Forensic Audit of the Tor Browser Bundle”,
   Digital Investigation 29:118–128 (2019).**
   Experimental methodology + evidence-trail results for Tor Browser across
   installation, use, and uninstall — the canonical modern audit.
   [DOI 10.1016/j.diin.2019.03.009](https://doi.org/10.1016/j.diin.2019.03.009) ·
   [ACM DL](https://dl.acm.org/doi/10.1016/j.diin.2019.03.009) ·
   [DBLP](https://dblp.org/rec/journals/di/MuirLB19.html).

2. **Runa Sandvik — “Forensic Analysis of the Tor Browser Bundle on OS X, Linux,
   and Windows”, Tor Project Tech Report 2013-06-28.**
   The original Tor-sponsored artifact survey; documents disk traces, the swap
   issue, and the "bundle path in memory" trail.
   [PDF](https://research.torproject.org/techreports/tbb-forensic-analysis-2013-06-28.pdf).

3. **Aron Warren — “Tor Browser Artifacts in Windows 10”, SANS GIAC (GCFA) Gold
   paper, 2017.**
   Filesystem + in-memory artifact walkthrough; concludes memory analysis yields
   the install location and the internet locations the browser connected to.
   [GIAC](https://www.giac.org/paper/gcfa/10332/tor-browser-artifacts-windows-10/114292).

4. **“A Framework of Darknet Forensics”, ACM (2022, 10.1145/3503047.3503082).**
   Survey whose comparison table of Tor-browser forensics papers (registry vs
   memory artifacts, OS/version coverage) includes Jadoon et al. 2019, Darcie et
   al. 2014, and Al-Khaleel et al. — useful for situating the field.
   [ACM DL](https://dl.acm.org/doi/10.1145/3503047.3503082).

5. **Digitala Vetenskapliga Arkivet (DiVA) thesis (2024), diva2:1874113.**
   Storage + memory analysis of Tor and I2P; reports recovering onion site URLs
   and relay-node information from memory, and finding `cached-microdesc-consensus`
   / `cached-cert` in slack/storage space.
   [PDF](http://www.diva-portal.org/smash/get/diva2:1874113/FULLTEXT02.pdf).

6. **ISC SANS Internet Storm Center diary — “Some Memory Forensic with Forensic
   Suite (Volatility plugins)”.**
   Demonstrates the Volatility 2 `firefoxhistory` / `firefoxcookies` plugins
   parsing `places.sqlite`/`cookies.sqlite` from a memory image.
   [SANS ISC](https://isc.sans.edu/diary/Some+Memory+Forensic+with+Forensic+Suite+%28Volatility+plugins%29/19071).

7. **Amari (SANS) — Tor Browser volatile-memory analysis** (as surveyed in the
   University of Ljubljana *Digital Forensics* 2020 proceedings), which also
   identifies Muir–Leimich–Buchanan as the most detailed Tor Browser results.
   [Proceedings](https://lusy.fri.uni-lj.si/sites/lusy.fri.uni-lj.si/files/courses/fri-courses/kpov/Kolokviji/DigFor_2020_proceedings.pdf).

**Specifications the verification phase depends on (also prior art, in the
standards sense):**

- [rend-spec-v3.txt §ONIONADDRESS](https://gitweb.torproject.org/torspec.git/tree/rend-spec-v3.txt)
  — v3 onion address = `base32(PUBKEY(32) || CHECKSUM(2) || VERSION(1=0x03))`.
- [dir-spec.txt](https://gitweb.torproject.org/torspec.git/tree/dir-spec.txt) —
  consensus/`r`/`s`/`m` line formats, validity windows.
- [control-spec.txt](https://gitweb.torproject.org/torspec.git/tree/control-spec.txt)
  — `GETINFO circuit-status` / `stream-status` format.
- [tor(1)](https://manpage.me/?manpath=FreeBSD+11.1-RELEASE+and+Ports&q=tor&sektion=1)
  — `DataDirectory` file layout (`cached-microdesc-consensus`, `cached-descriptors`,
  `state`).

---

## 6. Phase 5 — Verification: proving the artifacts are real

A regex/YARA hit is a *candidate*. The analyst proves reality in three
escalating strands: the onion address is well-formed, the URL+cookie pair is a
real session, and the circuit is consistent with the consensus.

### 6.1 Validate the `.onion` address (base32 version + checksum)

A v3 address is self-authenticating: decode the 56-char base32 label to 35
bytes, check the trailing version byte is `0x03`, and recompute the 2-byte
checksum (`SHA3-256(".onion checksum" || PUBKEY || VERSION)` truncated to 2
bytes). A random base32 run fails the version byte or the checksum with
overwhelming probability — this is what separates a *real* onion label from a
false positive.

```python
# offline, analysis env — validate a recovered v3 .onion host
import base64, hashlib

ALPHABET = set("abcdefghijklmnopqrstuvwxyz234567")

def onion_valid(host: str) -> bool:
    host = host.lower().rstrip(".")
    if len(host) != 56 or not set(host) <= ALPHABET:
        return False
    raw = base64.b32decode(host.upper())               # 56 chars -> 35 bytes, no padding
    pubkey, checksum, version = raw[:32], raw[32:34], raw[34]
    if version != 3:
        return False
    return checksum == hashlib.sha3_256(b".onion checksum" + pubkey + bytes([version])).digest()[:2]

for h in {candidate_hosts}:
    print(h, onion_valid(h))
```

For the deprecated 16-char v2 label there is no checksum (it is a truncated
SHA-1 of the identity key), so v2 validation stops at "16 valid base32 chars";
v2 addresses are removed from modern Tor releases anyway
([Wikipedia `.onion`](https://en.wikipedia.org/wiki/.onion)).

### 6.2 Prove the URL + cookie pair is a real logged-in session

A single `.onion` string plus a random `name=value` is weak. The analyst
establishes a *session* by requiring **independent, mutually consistent
structures**:

1. **Cookie↔host binding.** In the recovered `moz_cookies` row(s), the cookie's
   `host` must equal (or be a subdomain of) the recovered `.onion` host, with a
   sane `path`, non-empty `name`/`value`, and `isSecure=1` (onion traffic is
   end-to-end authenticated/encrypted). A cookie whose `host` does not match the
   onion URL is not evidence of a logged-in session to *that* site.
2. **Cross-structure agreement.** The same onion host must appear independently
   in (a) the session store (`"url":"http://<host>.onion/..."`), (b) history
   (`moz_places.url`), and (c) the tor client's stream mapping
   (`stream-status ... TARGET=<host>.onion:443`). Two or three independent
   views agreeing on the same host is strong evidence the browser really
   connected there; a host that appears only once is a weaker candidate.
3. **Timing consistency.** Cookie `creationTime`/`lastAccessed` (µs since epoch)
   and sessionstore timestamps must be in the past, ordered, and within the
   window ending at acquisition time. An impossible timestamp (future, or after
   acquisition) invalidates the artifact.
4. **Re-import / resume (the decisive session test).** Restore the recovered
   `cookies.sqlite` (and sessionstore) into a clean, offline Tor Browser /
   Firefox profile and confirm the site loads as the logged-in user. This is the
   cookie analogue of the wallet "re-import" step: it proves the cookie is a
   *usable session credential*, not a random `name=value` pair. Because session
   cookies can expire or rotate, this must be done promptly and with documented
   network care (ideally against a mirror, or recorded as "credential valid at
   time T").
5. **Onion identity corroboration.** A valid v3 address *is* the ed25519 public
   key of the service (the checksum ties pubkey↔address). The analyst can
   cross-check the recovered pubkey against the HS descriptor the client fetched
   (or against a trusted directory), confirming the address corresponds to a
   real, reachable service rather than a typo-like string.

### 6.3 Prove a recovered circuit is consistent with the tor consensus

A recovered hop fingerprint is real only if it resolves in the network the
client actually used. The consensus (`cached-microdesc-consensus`, or a fresh
consensus from a directory authority mirror) is the ground truth:

1. **Identity resolution.** Convert each recovered 40-hex fingerprint to the
   consensus's base64 identity and require an exact match on an `r` line
   (`r <nickname> <identity-base64> ...`). 40 hex chars ↔ 20 bytes ↔ 27-char
   base64 (with `=` padding).
2. **Role/flag consistency.** For an `origin_circuit` of `guard → middle →
   exit`, the flags on the matched relays must fit the role: the guard hop's
   `s` line carries `Guard` (and `Fast`/`Stable`); the middle hop is a
   `Fast`/`Stable` relay; the exit hop carries `Exit` **and** its exit policy
   (from the microdescriptor, matching the consensus `m` line's microdesc
   digest) must permit the stream's `host:port`. If the stream target is an
   onion service, the final hop is a rendezvous point and there is additionally
   an introduction point — neither needs the `Exit` flag.
3. **Guard-state agreement.** The guard hop's fingerprint must also appear in
   the client's persisted `state` file (`EntryGuard` / `Guard` entries), because
   Tor selects guards from its persistent guard set. A "circuit" whose guard is
   not in the client's guard list is not this client's circuit.
4. **Validity window.** The consensus `valid-after` / `valid-until` must bracket
   the circuit's `TIME_CREATED` (from `circuit-status`) or the recovered
   timestamp. A circuit cannot legitimately use relays outside the client's
   current consensus window.
5. **Microdescriptor digest.** The consensus `m` line for each hop must match a
   descriptor present in `cached-microdescs`/`cached-microdescs.new`; nickname ↔
   fingerprint ↔ IP/ORPort must be internally consistent across the recovered
   strings and the consensus.
6. **Path sanity.** No duplicate relay in the path, and the path obeys Tor's
   guard/middle/exit and same-/16 constraints (the consensus gives each relay's
   IP, so the analyst checks the path is topologically legal).

**What "proved" means for the demo.** A defensible claim is the conjunction:
the onion label validates (6.1), the URL+cookie+stream triple agrees on one host
and the cookie re-imports (6.2), and every recovered circuit hop resolves to a
correctly-flagged consensus relay whose guard is in the client's `state` file
and whose timestamps sit inside the consensus window (6.3). That is the standard
an expert analyst reaches *without* claiming to have reconstructed the transient
per-hop session keys (which are not needed to attribute the activity).

---

## 7. End-to-end checklist

1. **Preconditions confirmed:** Tor Browser/`tor` running or freshly closed;
   `swapon --show`/`/proc/swaps` empty; no hibernation image (`/sys/power/`).
2. **Live triage (if possible):** `AUTHENTICATE` + `GETINFO circuit-status` /
   `stream-status` saved as ground truth.
3. **Acquire:** LiME `format=lime digest=sha256` (or AVML `acquire`), over TCP
   or to external media; record tool version, kernel, hash, timestamp.
4. **Validate the image:** `vol -f ram.lime banners`; confirm the LiME container
   parses; record the digest check.
5. **Orient:** `linux.pslist`/`linux.psaux`/`linux.pstree` to find the browser
   and `tor` PIDs; `linux.proc.Maps`, `linux.elfs`, `linux.lsof` for their
   regions/libraries/open files.
6. **Broad carve:** `strings -a -t x` + the base32
   `[a-z2-7]{16,56}\.onion` regex (plus `-el` UTF-16 pass); cookie/session
   material via `sqlite3` on a carved `cookies.sqlite` and `sessionstore`
   strings.
7. **Targeted carve:** Volatility `strings.Strings`, `yarascan.YaraScan`,
   `linux.vmayarascan.VmaYaraScan --pid <PID>` with the Section 4.4 rules; dump
   the browser and `tor` process memory with `linux.pslist --dump`.
8. **Circuit reconstruction:** mine the tor process heap for `$<40-hex>`
   fingerprints, consensus anchors, circuit/stream fragments; pair with the
   `DataDirectory` consensus/`state`.
9. **Validate addresses:** decode base32, check v3 version byte + SHA3-256
   checksum; discard random base32 false positives.
10. **Prove the session:** cookie↔host binding, cross-structure agreement
    (cookie + sessionstore + history + stream target), timing sanity, offline
    re-import of the cookie.
11. **Prove the circuit:** fingerprint→consensus `r`-line match, role/flag and
    exit-policy consistency, guard in `state`, timestamps inside the validity
    window, microdesc digest and path-sanity checks.

---

## 8. Tool reference

| Step | Tool | Notes / source |
|---|---|---|
| Acquisition | [LiME](https://github.com/504ensicsLabs/LiME) | LKM; `format=lime`, `digest`, `compress`, TCP |
| Acquisition | [AVML](https://github.com/microsoft/avml) · [crates.io](https://crates.io/crates/avml) | static userland; `/proc/kcore`; LiME format; blocked by `kernel_lockdown` |
| Analysis | [Volatility 3](https://github.com/volatilityfoundation/volatility3) | `banners`, `linux.pslist/psaux/pstree`, `linux.proc.Maps`, `linux.elfs`, `linux.lsof`, `strings.Strings`, `yarascan.YaraScan`, `linux.vmayarascan.VmaYaraScan` |
| Search | `strings` + `grep` | GNU binutils / coreutils (also `strings -el` for UTF-16) |
| Carve | [bulk_extractor](https://github.com/simsong/bulk_extractor) · `foremost` | SQLite carving |
| Cookies | `sqlite3` (`moz_cookies`) | parse recovered `cookies.sqlite` |
| Session | [dejsonlz4](https://github.com/avih/dejsonlz4) / `python-lz4` | `mozLZ4` sessionstore decompress |
| Live triage | `nc` + control port, or [stem](https://stem.torproject.org/) | `GETINFO circuit-status` / `stream-status` |
| Verify | `hashlib`/`base64` (offline Python) | onion base32 version + SHA3-256 checksum; hex↔base64 fingerprint |
| Standards | [rend-spec-v3](https://gitweb.torproject.org/torspec.git/tree/rend-spec-v3.txt) · [dir-spec](https://gitweb.torproject.org/torspec.git/tree/dir-spec.txt) · [control-spec](https://gitweb.torproject.org/torspec.git/tree/control-spec.txt) | onion encoding, consensus, circuit-status |

---

## Sources

- LiME — https://github.com/504ensicsLabs/LiME (README: formats, digest, compress, TCP).
- AVML — https://github.com/microsoft/avml · https://crates.io/crates/avml
  (subcommands, memory sources, `kernel_lockdown`).
- Volatility 3 — https://volatility3.readthedocs.io/ ·
  https://github.com/volatilityfoundation/volatility3 ·
  [linux plugins](https://volatility3.readthedocs.io/en/v2.4.0/volatility3.plugins.linux.html).
- Muir, Leimich, Buchanan, “A Forensic Audit of the Tor Browser Bundle”, Digit.
  Investig. 29:118–128 (2019) — https://doi.org/10.1016/j.diin.2019.03.009 ·
  https://dl.acm.org/doi/10.1016/j.diin.2019.03.009 ·
  https://dblp.org/rec/journals/di/MuirLB19.html .
- Runa Sandvik, “Forensic Analysis of the Tor Browser Bundle on OS X, Linux, and
  Windows”, Tor Tech Report 2013-06-28 —
  https://research.torproject.org/techreports/tbb-forensic-analysis-2013-06-28.pdf .
- Aron Warren, “Tor Browser Artifacts in Windows 10”, SANS GIAC (GCFA) 2017 —
  https://www.giac.org/paper/gcfa/10332/tor-browser-artifacts-windows-10/114292 .
- “A Framework of Darknet Forensics”, ACM 2022 — https://dl.acm.org/doi/10.1145/3503047.3503082 .
- DiVA thesis (2024), diva2:1874113 (Tor/I2P storage + memory artifacts) —
  http://www.diva-portal.org/smash/get/diva2:1874113/FULLTEXT02.pdf .
- ISC SANS diary — Firefox Volatility plugins —
  https://isc.sans.edu/diary/Some+Memory+Forensic+with+Forensic+Suite+%28Volatility+plugins%29/19071 .
- roerohan/volatility-plugins (firefoxhistory/cookies/downloads) —
  https://github.com/roerohan/volatility-plugins .
- Univ. of Ljubljana Digital Forensics 2020 proceedings (Tor Browser survey) —
  https://lusy.fri.uni-lj.si/sites/lusy.fri.uni-lj.si/files/courses/fri-courses/kpov/Kolokviji/DigFor_2020_proceedings.pdf .
- Tor specifications — https://gitweb.torproject.org/torspec.git/tree/rend-spec-v3.txt ,
  https://gitweb.torproject.org/torspec.git/tree/dir-spec.txt ,
  https://gitweb.torproject.org/torspec.git/tree/control-spec.txt .
- `.onion` (v2/v3 lengths, base32, deprecation) — https://en.wikipedia.org/wiki/.onion ·
  https://graphsearch.epfl.ch/en/concept/3648703 .
- onion address v2-inside-v3 substring caveat — https://pkg.go.dev/github.com/nao1215/onionscan/internal/tor .
- RFC 3227 — https://www.rfc-editor.org/rfc/rfc3227.txt .
- NIST SP 800-86 — https://csrc.nist.gov/pubs/sp/800/86/final .
