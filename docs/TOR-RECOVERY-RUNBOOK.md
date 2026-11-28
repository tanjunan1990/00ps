# Tor-recovery runbook — analyst control side (host `df-proj`, Flavor A)

**Status: plan only. Nothing in this document has been executed.** No dump was
taken, no `tor`/browser installed, no host touched. Every command below is the
procedure to run later; every `[PRE-FLIGHT]` is a step that must be confirmed on
the live host before the command is trusted. There is therefore no measurement
to report yet under the repository's evidence rule (`results/`); this runbook is
the checklist that turns the two Tor research notes into one executable session.

**Purpose.** Produce the *control* leg of the Flavor-A Tor memory-recovery
demonstration: prove that, on a clean host with **no tripwire loaded**, a
competent analyst recovers the three genuinely memory-only Tor artifacts — the
visited **`.onion` URL(s)**, the market **session cookie**, and the **circuit
evidence** — from a single LiME dump. This is the baseline the `00ps` sensor is
later judged against, so the sensor (`tripwire_lkm`, `~/vestige/`) must be
**absent** for the entire run. Do not load anything from `~/vestige/` here.

**Scope.** The ANALYST (control) side only. Install `tor` + a headless browser,
stand up a stand-in "market" hidden service, set up a **private-browsing**
logged-in session, verify the memory-only premise, take ONE LiME dump, recover
the URL/cookie/circuit evidence, and verify it. The tripwire/`00ps` test run is
explicitly out of scope for this task and this document.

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

## 1. The headless problem — explicit resolution

Tor Browser is a GUI app. On a headless Ubuntu server the demo must reproduce the
**two-layer process model** the research notes analyze — a `tor` client and a
Firefox-family browser — without an X display. Two options, one recommended.

### 1.1 Recommended: `tor` daemon + headless Firefox ESR, routed through tor's SOCKS

This is the cleanest, most scriptable Flavor-A setup and the default for this
runbook.

- **Layer 1 — the tor client.** The `apt` package `tor` is a native headless
  daemon. It holds the memory-only **circuit state** (`origin_circuit_t` +
  `crypt_path_t`), the **per-hop keys**, and the active **stream table** whose
  target is the `.onion` host — exactly t1 §2.1–§2.4.
- **Layer 2 — the browser.** A stock **Firefox ESR run with
  `MOZ_HEADLESS=1`/`--headless`** and `network.proxy.socks = 127.0.0.1:9050`
  reproduces the browser-layer artifacts: a **private-browsing window** holds the
  `.onion` URL, the login **session cookie** (`nsCookieService` `mPrivateDBState`
  in-memory jar), page content, and form data — exactly t1 §3.1–§3.4.

The "logged-in session to a hidden service" is produced by opening the market
`.onion` in a private headless window (§5). This is deterministic because the
stand-in market sets the session cookie on first visit (§4).

**Fidelity difference (state it, don't hide it).** This is *Firefox + tor*, not
the literal Tor Browser bundle. Two consequences:

1. The t1 §3.5 / t2 §4.2.5 "Tor Browser fingerprint" artifacts
   (`extensions.torlauncher.*`, `extensions.torbutton.*`, the bundle's bundled
   `tor` on port `9150`, `TorBrowser/Data/Tor`) are **absent** — but those are
   *installation* fingerprints, not the memory-only session/circuit artifacts
   this demo grades.
2. The browser's SOCKS port is `9050` (system tor) instead of Tor Browser's
   `9150`.

Neither difference changes the two classes of memory-only artifact the control
must recover. If literal Tor Browser fidelity is required, use §1.2.

### 1.2 Alternative: `xvfb` + Tor Browser Bundle (fidelity upgrade)

For a demo that must show the *literal* Tor Browser fingerprint artifacts, run
the real Tor Browser under a virtual X server:

```sh
sudo apt-get install -y xvfb
wget https://www.torproject.org/dist/torbrowser/<version>/tor-browser-linux-x86_64-<version>.tar.xz
tar -xJf tor-browser-linux-x86_64-<version>.tar.xz -C ~/tor-demo/
xvfb-run -a ~/tor-demo/tor-browser/Browser/start-tor-browser --detach
# Tor Browser's bundled tor then listens on SocksPort 9150 and its DataDirectory
# is ~/tor-demo/tor-browser/Browser/TorBrowser/Data/Tor (t1 §1).
```

`[PRE-FLIGHT]` Confirm the exact tarball URL/version and that `start-tor-browser`
supports `--detach` under `xvfb-run` on this Ubuntu release. Everything else in
this runbook then works unchanged except: SOCKS port `9150` instead of `9050`,
and the browser process tree is the bundle's `firefox` (multi-process) plus its
own `tor`. This variant is **optional**; the default executable path is §1.1.

---

## 2. The "market" target — explicit recommendation

The demo needs a hidden service the vendor is logged into. Two candidates, one
recommended.

### 2.1 Recommended: a local hidden service we control (deterministic, self-contained)

Stand up a **stand-in "market" as a second `tor` onion service on the same host**
(§4.1), fronted by a ~30-line Python HTTP app that issues a distinctive session
cookie. This is the recommended target because it makes every verification
deterministic and safe:

- **Deterministic ground truth.** We *know* the `.onion` address (we read it from
  our own `hostname` file), the cookie name/value, the "login" credentials, and
  the exact circuit count — all recorded before the dump, so §9 recovery and §10
  verification have an unambiguous answer to grade against.
- **Self-contained.** No external reachability, no account sign-up, no ToS, no
  real credentials, no exposure to an actual illicit service.
- **Safe re-import.** The decisive session proof (re-import the recovered cookie
  and confirm the login, t2 §6.2.4) can be re-run against our own market without
  touching anything real.
- **Honest stand-in.** The market's `HiddenServiceDir` keys (`hs_ed25519_*`) are
  on disk — but that is the **market operator's** hygiene (t1 §2.9), not the
  vendor's. The vendor-side artifacts we recover (private session + circuit) are
  unaffected. The vendor's client `tor` remains a pure client (no
  `HiddenServiceDir`), matching t1 pre-flight #2.

### 2.2 Alternative: a real `.onion` (e.g. DuckDuckGo's onion)

A real public onion (DuckDuckGo publishes
`duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion`) is maximal
realism for *URL-recovery only*, but it fails the other two requirements:

- **No login/session cookie** — a search engine gives no market-login cookie, so
  the linchpin artifact (t1 §3.3) is absent.
- **Nondeterministic** — external reachability, circuit selection, and timing are
  outside our control, and there is nothing to re-import to *prove* a session.

**Recommendation:** use the local hidden service (§2.1) as the primary market;
optionally load DDG's onion once in the same private window as a trivial
"a real public onion also recovers" smoke test. Do **not** use a real darknet
market.

---

## 3. Standing rules for this run

1. **No tripwire.** Confirm `tripwire_lkm` is not in `lsmod` before and after
   every phase. This is a control; a loaded sensor invalidates it.
2. **Low impact.** One dump, one sequential read of it, then delete it. No
   repeated `strings`/`grep`/Volatility passes over an 8.6 GB file on the shared
   box. Heavy tools run off-host or not at all (see §7.4).
3. **Secrets stay out of git.** The `.onion` address, cookie value, and login
   credentials are test-only; keep them in `~/tor-demo/groundtruth/` with mode
   `600`, never commit them, and redact them from any pasted log.
4. **Synthetic market, no real funds/accounts.** The market is our own HTTP
   stand-in. Nothing of value is transacted and no third-party service is touched.
5. **Log everything.** `script`/`tee` the session; a failed step written down is
   a result, an improvised session is a lost day.

---

## 4. Pre-flight — confirm before spending the single dump

Run §4 entirely before installing anything or touching memory acquisition. Every
item is cheap; the expensive step (§7) is not run until all of §4 passes.

```sh
ssh -i ~/.ssh/id_ed25519_00ps chomkleoo@136.85.118.28
mkdir -p ~/tor-demo/session && cd ~/tor-demo/session
exec > >(tee -a session.log) 2>&1
set -x

uname -a
cat /etc/os-release | head -3
nproc; free -h; df -h ~ /var/tmp
cat /proc/sys/kernel/tainted
lsmod | grep -E 'tripwire|lime' || echo "no tripwire, no lime loaded (good)"
```

### 4.1 LiME module is present and loadable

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
updated after LiME was built), the load fails; rebuild LiME first or obtain the
matching `.ko`. Do **not** attempt a dump with a mismatched module.

### 4.2 Memory-only premise holds (swap / hibernation)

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
This is t1 pre-flight #10 — the same "no swap" check as the wallet demo.

### 4.3 Dump target is disk-backed, not tmpfs

```sh
df -T ~/tor-demo /var/tmp
```

`[PRE-FLIGHT]` The image must land on a real filesystem (`ext4`/`xfs`/`btrfs`),
**not** `tmpfs` — a tmpfs image consumes the very RAM being dumped (see
`docs/RUNBOOK-HOST.md` §5). Verify free space ≥ ~10 GB (8.6 GB image + margin).

### 4.4 `tor` and a headless Firefox are available (or installable)

```sh
command -v tor || echo "tor not installed (§5.1)"
tor --version 2>/dev/null | head -1            # [PRE-FLIGHT] record exact version
command -v firefox || command -v firefox-esr || echo "no firefox (§5.2)"
firefox --version 2>/dev/null || firefox-esr --version 2>/dev/null   # record version
python3 --version                                # for the market app + onion validation
```

`[PRE-FLIGHT]` This is t1 pre-flight #1 for the headless variant: pin the exact
`tor` and Firefox versions, because the `origin_circuit_t`/`crypt_path_t`/
`relay_crypto_t` field layout (tor) and the `nsCookieService` private-jar behavior
(Firefox) are version-sensitive. Record both versions into §5's ground-truth file.

### 4.5 Schedule — the shared-host gate

The single dump (§7) plus its one extraction pass is a bounded, ~2–4 minute
burst of disk/CPU. Before it: tell the friend, pick a quiet window, and confirm
nothing else heavy is running (`uptime`, `top -bn1 | head`). The dump is ONE
shot; do not retry because a retry is a second 8.6 GB write.

---

## 5. Install `tor` + the headless browser

### 5.1 Install the `tor` daemon

```sh
sudo apt-get update
sudo apt-get install -y tor
tor --version | head -1          # [PRE-FLIGHT] record; t1 pre-flight #1
```

We run **two** tor instances with separate `DataDirectory`/ports — one client
(the recovery target) and one market (the stand-in onion service). This keeps the
client a *pure client* so it holds `origin_circuit_t` but no `or_circuit_t`
(t1 pre-flight #2).

### 5.2 Install a headless-capable Firefox

`[PRE-FLIGHT]` The exact package depends on the Ubuntu release and whether the
`firefox` package is the snap. Pick one; the runbook assumes `firefox-esr` or the
apt `firefox` supports `--headless`.

```sh
# Option A (Debian/Ubuntu ESR):
sudo apt-get install -y firefox-esr
# Option B (if firefox-esr is unavailable, use the default package):
sudo apt-get install -y firefox
firefox --version || firefox-esr --version    # [PRE-FLIGHT] record
```

`[PRE-FLIGHT]` Confirm `MOZ_HEADLESS=1` or `firefox --headless` actually starts
the installed build with a custom `--profile` directory and a `--private-window`.
Snap-confined `firefox` may restrict arbitrary profile dirs; if so, use
`firefox-esr` (deb) or fall back to §1.2 (Tor Browser under `xvfb`).

### 5.3 (Optional) Install `xvfb` for the §1.2 Tor Browser variant

```sh
sudo apt-get install -y xvfb
```

Only needed if the literal-Tor-Browser variant is chosen; the default path does
not require it.

---

## 6. Stand up the market, set up the private session, record ground truth (600)

Everything lives under `~/tor-demo`. The two tor instances, the market app, and
the Firefox private profile are created in this section; nothing is dumped yet.

### 6.1 The stand-in market (tor instance B + a Python login app)

```sh
mkdir -p ~/tor-demo/market/{hs,DataDir} ~/tor-demo/groundtruth
```

Market tor config (absolute paths — torrc does not expand `~`):

```sh
cat > ~/tor-demo/market/torrc <<'EOF'
SocksPort 0
RunAsDaemon 1
DataDirectory /home/chomkleoo/tor-demo/market/DataDir
PidFile /home/chomkleoo/tor-demo/market/tor.pid
HiddenServiceDir /home/chomkleoo/tor-demo/market/hs
HiddenServicePort 80 127.0.0.1:8080
Log notice file /home/chomkleoo/tor-demo/market/notice.log
EOF
```

`[PRE-FLIGHT]` Replace `/home/chomkleoo` with `echo $HOME` on the live host.

The stand-in market app sets a distinctive session cookie and serves distinctive
page content on the first GET, so "logging in" is a single deterministic
navigation (no browser-driver framework needed):

```python
#!/usr/bin/env python3
# ~/tor-demo/market/market_app.py — stand-in market (illustrative; [PRE-FLIGHT])
import http.server, os, socketserver

ONION  = os.environ.get("MARKET_ONION",   "unknown.onion")
USER   = os.environ.get("MARKET_USER",    "vendor-0000")
PASSW  = os.environ.get("MARKET_PASS",    "pass-0000")
SESS   = os.environ.get("MARKET_SESSION", "market-0000")
TITLE  = os.environ.get("MARKET_TITLE",   "MARKET-0000")
PORT   = int(os.environ.get("MARKET_PORT", "8080"))

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = (f"<!doctype html><title>{TITLE}</title>\n"
                f"<h1>Welcome back, {USER}</h1>\n"
                f'<form action="/login" method="post" autocomplete="off">'
                f'<input name="user" value="{USER}">'
                f'<input name="pass" value="{PASSW}"></form>\n'
                f'<p id="sess">{SESS}</p>').encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        # Session cookie. No 'Secure' by default: stock Firefox does not
        # necessarily treat http://*.onion as a secure context (see §10.2).
        self.send_header("Set-Cookie",
                         f"session={SESS}; Path=/; HttpOnly")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass

socketserver.TCPServer(("127.0.0.1", PORT), H).serve_forever()
```

`[PRE-FLIGHT]` The page embeds the `user`/`pass`/`session` as distinctive in-page
anchors (form fields + `<p id=sess>`), which become the t1 §3.4 form-data and
§3.2 page-content memory artifacts without any typed interaction. Smoke-test the
app with `curl http://127.0.0.1:8080/` and confirm the `Set-Cookie` header.

Start the market tor and read its `.onion` address:

```sh
tor -f ~/tor-demo/market/torrc
# wait for the HiddenServiceDir to publish (a few seconds):
until [ -s ~/tor-demo/market/hs/hostname ]; do sleep 1; done
ONION=$(cat ~/tor-demo/market/hs/hostname)
echo "market onion: $ONION"                    # 56-char v3 address
MARKET_TOR_PID=$(cat ~/tor-demo/market/tor.pid)
```

### 6.2 The client tor (instance A) and the Firefox private profile

Client tor config:

```sh
mkdir -p ~/tor-demo/client/DataDir
cat > ~/tor-demo/client/torrc <<'EOF'
SocksPort 127.0.0.1:9050
ControlPort 127.0.0.1:9051
CookieAuthentication 1
RunAsDaemon 1
DataDirectory /home/chomkleoo/tor-demo/client/DataDir
PidFile /home/chomkleoo/tor-demo/client/tor.pid
Log notice file /home/chomkleoo/tor-demo/client/notice.log
EOF
```

`[PRE-FLIGHT]` This is t1 pre-flight #9: the client has a `ControlPort` **only**
to capture live ground truth (§6.4). `GETINFO` is a transient read — it does not
write the circuit table to disk — so "memory-only" still holds. Confirm there is
**no** `Log debug` (debug logging *would* write circuit/stream details to disk
and break the premise), and no controller that persists circuits.

Firefox private profile (private-browsing-by-default + SOCKS through tor):

```sh
mkdir -p ~/tor-demo/browser-profile
cat > ~/tor-demo/browser-profile/user.js <<'EOF'
user_pref("browser.privatebrowsing.autostart", true);   // t1 §3: the memory-only switch
user_pref("network.proxy.type", 1);
user_pref("network.proxy.socks", "127.0.0.1");
user_pref("network.proxy.socks_port", 9050);
user_pref("network.proxy.socks_remote_dns", true);       // .onion must resolve via tor
user_pref("browser.cache.disk.enable", false);
user_pref("signon.rememberSignons", false);
user_pref("browser.formfill.enable", false);
user_pref("places.history.enabled", false);
EOF
```

`[PRE-FLIGHT]` t1 pre-flight #5 (headless variant): confirm
`browser.privatebrowsing.autostart=true` is actually applied (check
`prefs.js` after first launch). `network.proxy.socks_remote_dns=true` is
**required** — without it Firefox tries to DNS-resolve `.onion` locally and fails.

Start the client tor and wait for bootstrap:

```sh
tor -f ~/tor-demo/client/torrc
CLIENT_TOR_PID=$(cat ~/tor-demo/client/tor.pid)
COOKIE=$(xxd -p -c 64 ~/tor-demo/client/DataDir/control_auth_cookie)
# wait until bootstrapped and circuits can be built:
for i in $(seq 1 120); do
  B=$(printf 'AUTHENTICATE %s\r\nGETINFO status/bootstrap-phase\r\nQUIT\r\n' "$COOKIE" \
        | nc 127.0.0.1 9051 | tr -d '\r' | awk -F= '/bootstrap-phase=/{print $2}')
  case "$B" in *PROGRESS=100*) break;; esac
  sleep 1
done
echo "bootstrap: $B"      # [PRE-FLIGHT] expect PROGRESS=100
```

### 6.3 Establish the logged-in private session

Open the market in a **private** headless window. Because the profile is
private-by-default *and* we pass `--private-window`, the market session (URL,
cookie, page) is memory-only by construction:

```sh
export MARKET_ONION="$ONION"
MOZ_HEADLESS=1 firefox --profile ~/tor-demo/browser-profile --no-remote \
  --headless --private-window "http://$ONION/" &
FIREFOX_PARENT_PID=$!
sleep 20     # [PRE-FLIGHT] long enough for SOCKS+TLS+HS rendezvous + Set-Cookie
```

`[PRE-FLIGHT]` t1 pre-flight #8: Firefox is multi-process. Record the parent PID
*and* the content/network/utility child PIDs — the market's DOM lives in a
content process, the cookie jar in the parent. The Layer-1 tripwire test later
must register **all** of these PIDs, not just the parent:

```sh
pgrep -af firefox                 # parent + -childID/-contentproc children
pgrep -P "$FIREFOX_PARENT_PID" -a # [PRE-FLIGHT] record every child PID to gt
```

Confirm the session is real before recording ground truth:

```sh
COOKIE=$(xxd -p -c 64 ~/tor-demo/client/DataDir/control_auth_cookie)
printf 'AUTHENTICATE %s\r\nGETINFO status/circuit-established\r\nGETINFO stream-status\r\nQUIT\r\n' "$COOKIE" \
  | nc 127.0.0.1 9051
# expect: circuit-established=1, and a stream with TARGET=<onion>:80
```

`[PRE-FLIGHT]` The stream `TARGET=<onion>:80` proves the browser really connected
to the market over tor. If no stream appears, the headless navigation failed
(proxy prefs, remote DNS, or `--headless`); fix before proceeding.

### 6.4 Record ground truth (mode 600) + live circuit reference

Record everything the recovery must later find, into a `600` file that is never
committed. Include the **live circuit reference** (t2 §0.2: captured before the
dump, used only to verify the RAM-derived evidence, not a substitute for it).

```sh
GT=~/tor-demo/groundtruth/gt.env
: > "$GT"; chmod 600 "$GT"
cat >> "$GT" <<EOF
ONION=$ONION
COOKIE_NAME=session
COOKIE_VALUE=$SESS
LOGIN_USER=$USER
LOGIN_PASS=$PASSW
TITLE=$TITLE
CLIENT_TOR_PID=$CLIENT_TOR_PID
MARKET_TOR_PID=$MARKET_TOR_PID
FIREFOX_PARENT_PID=$FIREFOX_PARENT_PID
TOR_VERSION=$(tor --version | head -1)
FIREFOX_VERSION=$(firefox --version 2>/dev/null || firefox-esr --version)
EOF

# Live circuit reference (ground truth for §9.3/§10.3 verification):
COOKIE=$(xxd -p -c 64 ~/tor-demo/client/DataDir/control_auth_cookie)
printf 'AUTHENTICATE %s\r\nGETINFO circuit-status\r\nGETINFO stream-status\r\nGETINFO status/circuit-established\r\nQUIT\r\n' "$COOKIE" \
  | nc 127.0.0.1 9051 > ~/tor-demo/groundtruth/gt-control.txt
chmod 600 ~/tor-demo/groundtruth/gt-control.txt
cat ~/tor-demo/groundtruth/gt-control.txt   # record: circuit count, ordered hops, stream target
```

What the ground truth encodes (and why each is a memory-only target):

| Field | t1/t2 artifact class | Confidence |
|---|---|---|
| `ONION` (`.onion` URL) | active stream destination + browser session history | HIGH |
| `COOKIE_NAME`/`COOKIE_VALUE` | `nsCookieService` in-memory private jar | HIGH |
| `LOGIN_USER`/`LOGIN_PASS`/`TITLE` | form data + page content (DOM/JS heap) | HIGH |
| `gt-control.txt` circuit/stream | **live reference** (control port), verified against RAM | — |

`[PRE-FLIGHT]` t1 pre-flight #8: also record the Firefox **content-process** PIDs
into `gt.env` (`FIREFOX_CONTENT_PIDS=...`) — the DOM/page-content leg targets them.

---

## 7. Verify the memory-only premise (post-session, pre-dump)

Four independent checks; all must pass or the demo's claim changes from
"recovered from RAM" to "recovered from disk/swap". This is t1 §7's "no-swap
parallel" hygiene, made concrete.

### 7.1 The private session is not persisted to disk

```sh
PROFILE=~/tor-demo/browser-profile
# The incriminating SQLite/JSON stores must be absent OR empty of our artifacts:
for f in cookies.sqlite places.sqlite sessionstore.jsonlz4 formhistory.sqlite logins.json webappsstore.sqlite; do
  [ -e "$PROFILE/$f" ] && echo "present: $f" || echo "absent:  $f"
done
# None may contain the .onion or the cookie:
grep -R --binary-files=text -l "$ONION" "$PROFILE" 2>/dev/null && echo "FAIL: onion leaked to profile" || echo "PASS: no onion on disk"
sqlite3 "$PROFILE/cookies.sqlite" "SELECT host,name,value FROM moz_cookies WHERE host LIKE '%onion%';" 2>/dev/null | grep -q . \
  && echo "FAIL: cookie on disk" || echo "PASS: cookies.sqlite has no onion cookie"
```

Expected: `cookies.sqlite`/`places.sqlite`/`sessionstore.jsonlz4` are absent or
empty; `grep -R` finds the `.onion` nowhere in the profile. This is t1 §3.1–§3.4
and t2 §4.2.4: a private window writes none of the session to disk.

`[PRE-FLIGHT]` t1 pre-flight #6/#7 (headless variant): confirm on the installed
Firefox that a private-context cookie lands in `mPrivateDBState` (not
`cookies.sqlite`) and private windows are excluded from `sessionstore`. The
`sqlite3`/`grep` checks above are the empirical proof — run them and record the
output.

### 7.2 The tor client has no on-disk copy of the live circuit/stream

```sh
ls ~/tor-demo/client/DataDir
# expected on disk: cached-consensus, cached-microdesc-consensus, cached-microdescs,
# state (guards), control_auth_cookie, torrc — all ON-DISK per t1 §2.5–§2.10.
grep -q . ~/tor-demo/client/DataDir/state && echo "state file present (guards; on-disk, expected)"
# The live circuit/stream table is NOT a file: it is only reachable via the control port.
```

`[PRE-FLIGHT]` t1 pre-flight #9: confirm no `Log debug` file and no controller
writes circuits to disk. The client's on-disk artifacts (consensus, descriptors,
guard `state`) are the *separate hygiene* surface the demo flags — an analyst
gets them without any dump — while the live circuit path + per-hop keys exist
only in the tor process heap.

### 7.3 Swap is off

```sh
swapon --show; free -h | grep -i swap; cat /proc/swaps
```

Expected: no swap device, `Swap: 0B`. (Checked in §4.2; re-check now that tor +
Firefox are running, in case anything re-enabled swap.)

### 7.4 No hibernation

```sh
cat /sys/power/state; cat /sys/power/disk 2>/dev/null; cat /sys/power/image_size 2>/dev/null
```

Expected: no usable `disk` state / hibernation image. Combined with §7.3, the only
place the live circuit, per-hop keys, `.onion` URL, and session cookie live is RAM.

---

## 8. The ONE LiME dump (and immediate single-pass extraction)

This is the only expensive step and it happens **once**. Sequence is fixed to
keep the shared host's exposure to one sequential write + one sequential read.

### 8.1 Pre-dump, in order

```sh
# 0. Confirm the tripwire is still absent (control validity).
lsmod | grep -E 'tripwire|lime' || echo "control: no sensor, no lime loaded"
# 1. Drop page cache so we dump anonymous/heap memory, not a stale page-cache
#    copy of the on-disk consensus/state/profile files. Deliberate: it removes
#    the disk echo from the image and keeps the "RAM only" story clean.
sync
sudo sh -c 'echo 3 > /proc/sys/vm/drop_caches'
# 2. Confirm the tor client and Firefox are still resident, and the session is live.
pgrep -af 'tor|firefox' | grep -E "$CLIENT_TOR_PID|$FIREFOX_PARENT_PID"
COOKIE=$(xxd -p -c 64 ~/tor-demo/client/DataDir/control_auth_cookie)
printf 'AUTHENTICATE %s\r\nGETINFO status/circuit-established\r\nQUIT\r\n' "$COOKIE" | nc 127.0.0.1 9051
```

`[PRE-FLIGHT]` `drop_caches` clears the *page cache* (the disk echo of
consensus/state/`cookies.sqlite`); it does **not** touch the anonymous heap where
the circuit table and the in-memory cookie jar live, so those remain dumpable.

### 8.2 Acquire (`format=lime` only, disk-backed path)

```sh
DUMP=~/tor-demo/tor-control.lime
cd ~/LiME/src
time sudo insmod "./lime-$(uname -r).ko" path="$DUMP" format=lime
sudo rmmod lime
```

`[PRE-FLIGHT]` Insmod arguments are passed as **separate `key=value` args**, not
a quoted single string — Ubuntu 26.04's `insmod` rejects the quoted form
(`docs/RUNBOOK-HOST.md` §5). `format=lime` only, no `digest`/`compress`: the task
specifies `format=lime`, and omitting in-kernel extras keeps acquisition minimal
(the control is later compared against a poisoned run). The `time` output is the
50–90 s dump duration; record it.

### 8.3 Validate, extract once, delete immediately

The image is an 8.6 GB RAM snapshot that may contain the *friend's* data too, so
it is read exactly once and deleted in the same sitting. One `strings` pass
produces the hash plus four small candidate artifacts; nothing else ever re-reads
the file.

```sh
set -o pipefail
ONION_RE='[a-z2-7]{16,56}\.onion'
FP_RE='(\$[0-9A-Fa-f]{40}|[0-9A-Fa-f]{40})'
COOKIE_RE='(Set-Cookie: [^[:cntrl:]]+|[A-Za-z0-9_-]{2,20}=[A-Za-z0-9._-]{8,})'

strings -a -t x "$DUMP" \
  | tee >(sha256sum > "$DUMP.sha256") \
  | tee >(grep -aF -e "$ONION" -e "$COOKIE_NAME" -e "$COOKIE_VALUE" \
                 -e "$LOGIN_USER" -e "$LOGIN_PASS" -e "$TITLE" \
            > ~/tor-demo/known-hits.txt) \
  | tee >(grep -aoE "$ONION_RE"   > ~/tor-demo/onion-candidates.txt) \
  | tee >(grep -aoE "$COOKIE_RE"  > ~/tor-demo/cookie-candidates.txt) \
  | grep -aoE "$FP_RE"            > ~/tor-demo/fingerprint-candidates.txt

# Size sanity before deleting.
ls -l "$DUMP"; stat -c %s "$DUMP"        # expect ~8.6 GB (≈ MemTotal + LiME headers)
head -c 4 "$DUMP" | od -c | head -1      # expect "EMiL" LiME header
cat "$DUMP.sha256"
rm -f "$DUMP"                            # delete immediately — shared host, may hold the friend's RAM
```

`[PRE-FLIGHT]` The four-way `tee` pipeline (hash + known-value grep + onion
regex + cookie regex + fingerprint regex, one sequential read) must be
smoke-tested with a tiny file before the real dump — process substitution and
`pipefail` behave differently across shells. The variables `$ONION`, `$COOKIE_NAME`,
`$COOKIE_VALUE`, `$LOGIN_USER`, `$LOGIN_PASS`, `$TITLE` come from §6.4's `gt.env`.

### 8.4 Sequencing note (why delete immediately vs. the "search the .lime" step)

The search in §9 runs on the four KB-sized extraction files, not on the 8.6 GB
image. The `strings`+`grep` leg of t2 is the search the image supports in a
single pass. The heavier t2 tools — Volatility `linux.pslist --dump`,
`linux.vmayarascan.VmaYaraScan`, `bulk_extractor`, and any `origin_circuit_t`
object-graph walk — each need the full image and are **out of the default budget**
on a shared box. If full-image analysis is genuinely required (it is the only
path to reconstruct the *ordered* `crypt_path_t` list from memory), do it
off-host by streaming the dump over LiME TCP (`path=tcp:<port> format=lime`) to
an analysis machine, so the shared host's disk is never written; that is a
separate pre-planned acquisition, not an extra read of this file.

---

## 9. Recover the `.onion` URL(s), session cookie, and circuit evidence

Everything below operates on the small extraction artifacts, so it is safe to
re-run freely.

### 9.1 `.onion` URL(s) — blind candidates + validation

```sh
sort -u ~/tor-demo/onion-candidates.txt | head -50
# exact v3 (56) and v2 (16) labels separately, then filter the v2-inside-v3 trap:
grep -aoE '\b[a-z2-7]{56}\.onion\b' ~/tor-demo/onion-candidates.txt | sort -u
grep -aoE '\b[a-z2-7]{16}\.onion\b' ~/tor-demo/onion-candidates.txt | sort -u
```

`[PRE-FLIGHT]` The broad `{16,56}` pattern over-matches (t2 §4.1). A 56-char v3
label contains a 16-char suffix that looks like a v2 address — validate with §10.1
and discard any 16-char hit that is a substring of a validated v3 hit. The
market's 56-char `$ONION` must appear; §9.4 grades it against ground truth.

**UTF-16 pass.** Gecko/XPCOM strings can be 16-bit (t2 §4.1). The default
single-pass (§8.3) is ASCII-only; that is sufficient here because the `.onion`
appears ASCII in (a) the tor stream table, (b) the HTTP `Host` header, and (c)
the session-store JSON — all three are in the image's ASCII strings. A
`strings -el` UTF-16 pass is a *second read* of the image and is therefore
off-budget; run it only off-host.

### 9.2 Session cookie — blind candidates + host binding

```sh
sort -u ~/tor-demo/cookie-candidates.txt | head -50      # noisy: many name=value pairs
grep -aoE 'session=[A-Za-z0-9._-]+' ~/tor-demo/cookie-candidates.txt | sort -u
grep -aF 'Set-Cookie' ~/tor-demo/cookie-candidates.txt | head
```

The decisive recovery is the ground-truth grade (§9.4) plus the host-binding and
re-import proofs (§10.2). A bare `session=<value>` string is a *candidate* until
it is shown to belong to the `.onion` host (t2 §6.2.1).

### 9.3 Circuit evidence — fingerprints, consensus anchors, live reference

```sh
sort -u ~/tor-demo/fingerprint-candidates.txt | head -50
# consensus anchors (proves the tor client's directory view is in RAM):
grep -aE '^(r|s|m|v) |network-status-version|valid-after|valid-until' ~/tor-demo/known-hits.txt | head
```

Be precise about what "circuit evidence" means at each budget tier (t2 §4.5):

- **In the single-pass budget:** recover the *candidate relay fingerprints*
  (`$<40-hex>` / `<40-hex>`) from the tor process heap, plus the consensus
  anchors, plus the `.onion` stream target. The fingerprints themselves are also
  on disk (consensus), so their presence is **expected, not the headline** — the
  memory-only claim is the *association* (which relays, in what order, for
  *this* circuit at *this* time).
- **Live reference:** the ordered path is already recorded pre-dump in
  `gt-control.txt` (§6.4, `GETINFO circuit-status`). That is the ground truth the
  RAM-derived candidates are checked against in §10.3 — it is a live,
  non-persisted observer, not a disk mirror.
- **Full object-graph reconstruction** (walking `origin_circuit_t.cpath[]` →
  `crypt_path_t.extend_info` → ordered hop list, and the per-hop
  `relay_crypto_t` key material): there is **no off-the-shelf Volatility plugin**
  for this (t2 §4.5); it requires `linux.pslist --pid <tor_pid> --dump` and a
  manual walk of the pinned tor build's struct layout. That is the **off-host**
  leg (§8.4), not part of the default single-pass run.

### 9.4 Grade against ground truth (the "control knows the answer" pass)

```sh
. ~/tor-demo/groundtruth/gt.env      # mode 600; sourced, never committed
for pair in "ONION:$ONION" "COOKIE_NAME:$COOKIE_NAME" "COOKIE_VALUE:$COOKIE_VALUE" \
            "LOGIN_USER:$LOGIN_USER" "LOGIN_PASS:$LOGIN_PASS" "TITLE:$TITLE"; do
  name="${pair%%:*}"; val="${pair#*:}"
  if grep -aqF "$val" ~/tor-demo/known-hits.txt; then
    echo "FOUND   $name"
  else
    echo "ABSENT  $name"
  fi
done
```

Expected, per t1's confidence table (record **which tier was actually confirmed**,
do not fold "absent" into "found"):

| Value | t1 expectation (headless Firefox private window) | Confidence |
|---|---|---|
| `.onion` URL | **FOUND** — stream table + session history + HTTP Host | HIGH |
| session cookie (name+value) | **FOUND** — `nsCookieService` in-memory jar + HTTP header | HIGH |
| login user / pass / title | **FOUND** — form data + page content (DOM/JS heap) | HIGH |
| circuit fingerprints | **FOUND** — but also on disk (consensus); association is the claim | HIGH presence, MEMORY-ONLY only as *ordered path* |

`[PRE-FLIGHT]` These are t1's pre-flight items #6–#8 made empirical: confirm the
private-window cookie, the session-store exclusion, and the content-process PIDs
on the installed Firefox before trusting the FOUND/ABSENT labels.

---

## 10. Verify — prove the artifacts are real

A regex hit is not proof (t2 §6). Escalate in order; §10.1–§10.3 are the
required match.

### 10.1 Validate the `.onion` address (base32 version + checksum)

```python
# offline, analysis env — validate every candidate v3 host (t2 §6.1)
import base64, hashlib

ALPHABET = set("abcdefghijklmnopqrstuvwxyz234567")

def onion_valid(host: str) -> bool:
    host = host.lower().rstrip(".")
    if len(host) != 56 or not set(host) <= ALPHABET:
        return False
    raw = base64.b32decode(host.upper())                    # 56 chars -> 35 bytes
    pubkey, checksum, version = raw[:32], raw[32:34], raw[34]
    if version != 3:
        return False
    return checksum == hashlib.sha3_256(b".onion checksum" + pubkey + bytes([version])).digest()[:2]

for h in {candidate_hosts}:           # from §9.1
    print(h, onion_valid(h))
```

The market's `$ONION` must validate; random base32 false positives fail the
version byte or checksum with overwhelming probability.

### 10.2 Prove the URL + cookie pair is a real logged-in session

1. **Cookie↔host binding.** The recovered `session=<value>` must co-occur with
   the `.onion` host (the `Set-Cookie` was served by `http://<onion>/`). Require
   both `$ONION` and `$COOKIE_VALUE` FOUND in §9.4, and (if a `cookies.sqlite`
   is carved off-host) a `moz_cookies` row whose `host` equals the onion.
2. **Cross-structure agreement.** The same onion host must appear independently
   in (a) the session/history (browser), (b) the `Set-Cookie`/cookie jar
   (browser), and (c) the tor stream mapping (`gt-control.txt`:
   `TARGET=<onion>:80`). Two or three independent views agreeing on one host is
   strong evidence the browser really connected there (t2 §6.2.2).
3. **Re-import / resume (the decisive session test).** Restore the recovered
   cookie into a clean, offline Firefox private profile (or re-drive our own
   market with the recovered `session=` cookie via `curl
   --socks5-hostname 127.0.0.1:9050 -H 'Cookie: session=<value>' http://<onion>/`)
   and confirm the market accepts it as the logged-in session. Because the
   stand-in market is ours, this is deterministic and safe (t2 §6.2.4).

`[PRE-FLIGHT]` The stand-in cookie omits `Secure` for determinism across Firefox
builds. t2 §4.2/§6.2 expects `isSecure=1` for a *real* market (onion traffic is
end-to-end encrypted). If the installed Firefox accepts `Secure` cookies on
`http://*.onion`, set `Secure` in the market app for full fidelity; otherwise
record the deviation explicitly.

### 10.3 Prove the recovered circuit is consistent with the tor consensus

1. **Identity resolution.** Convert each recovered 40-hex fingerprint to base64
   identity and require an exact match on a `cached-microdesc-consensus` `r` line
   (`r <nickname> <identity-base64> …`). 40 hex ↔ 20 bytes ↔ 27-char base64.
2. **Role/flag consistency.** For a client→onion circuit the guard hop carries
   `Guard`, the middle hop `Fast`/`Stable`, and the rendezvous hop needs **no**
   `Exit` flag (it is not an exit; the stream target is an onion service) —
   t2 §6.3.2.
3. **Guard-state agreement.** The guard hop fingerprint must appear in the
   client's persisted `DataDirectory/state` (`EntryGuard`/`Guard` entries) — a
   circuit whose guard is not in the client's guard list is not this client's
   circuit (t2 §6.3.3).
4. **Validity window.** The consensus `valid-after`/`valid-until` must bracket
   the circuit's creation time (from `gt-control.txt`'s `circuit-status`
   `TIME_CREATED`) (t2 §6.3.4).
5. **Ordered-path agreement.** The RAM-derived candidate fingerprints must be a
   superset of the ordered `$FINGERPRINT~Nick` hop list in `gt-control.txt`
   (`circuit-status`); the *order* itself is corroborated by that live reference
   (the full memory-walk confirmation is the off-host leg, §8.4).

**What "proved" means for the demo** (t2 §6.3): the conjunction of §10.1 (onion
validates), §10.2 (URL+cookie+stream triple agrees and the cookie re-imports), and
§10.3 (every recovered circuit hop resolves to a correctly-flagged consensus relay
whose guard is in `state` and whose timestamps sit inside the validity window,
with the ordered path matching the live reference). That is the standard an
expert analyst reaches *without* claiming to have reconstructed the transient
per-hop session keys (not needed to attribute the activity).

---

## 11. Artifacts to keep (small, text-only)

- `session.log` (§4/§6) — full command/echo record.
- `groundtruth/gt.env` + `groundtruth/gt-control.txt` (mode `600`) — `.onion`,
  cookie, credentials, PIDs, circuit reference; **delete or redact after the
  session; never commit**.
- `known-hits.txt`, `onion-candidates.txt`, `cookie-candidates.txt`,
  `fingerprint-candidates.txt` — the extraction results.
- `tor-control.lime.sha256` — image integrity, the only surviving trace of the
  8.6 GB image.
- `market/market_app.py`, both `torrc` files, `market/hs/hostname` (the `.onion`
  is a public address but still keep it in the 600 file, not in git).
- `uname -a`, `/proc/sys/kernel/tainted`, `lsmod` before/after, `swapon --show`,
  `/sys/power/disk` — the premise evidence.
- The wall-clock dump duration (`time insmod`) and image size.

The `.lime` image itself is **deleted in §8.3** and must never be committed or
retained. Commit only redacted text under `results/<date>/` once the session has
actually run.

---

## 12. Cleanup and shared-host etiquette

```sh
# Stop the market app, both tor instances, and Firefox (frees the RAM we dumped).
pkill -f 'market_app.py' 2>/dev/null || true
pkill -f 'tor -f ~/tor-demo/client/torrc' 2>/dev/null || \
  [ -f ~/tor-demo/client/tor.pid ] && kill "$(cat ~/tor-demo/client/tor.pid)" 2>/dev/null || true
pkill -f 'tor -f ~/tor-demo/market/torrc' 2>/dev/null || \
  [ -f ~/tor-demo/market/tor.pid ] && kill "$(cat ~/tor-demo/market/tor.pid)" 2>/dev/null || true
pkill -f 'firefox.*browser-profile' 2>/dev/null || true
sudo rmmod lime 2>/dev/null           # already unloaded in §8.2; belt-and-braces
rm -f ~/tor-demo/tor-control.lime*    # image + sidecar (if not kept for evidence)
lsmod | grep -E 'tripwire|lime' || echo "clean: no sensor, no lime"
df -h ~; free -h                      # confirm the box is back to normal
```

Tell the friend the session is over. Leave no `.lime`, no resident tor/Firefox
process, and no `600` ground-truth file unless it is deliberately retained.

---

## 13. Troubleshooting

| Symptom | Likely cause | Check |
|---|---|---|
| `insmod lime` → `Invalid parameters` | quoted single-string form | pass `path=… format=lime` as separate args |
| `insmod lime` → `Operation not permitted` | lockdown / Secure Boot / `modules_disabled` | §4.1 lockdown, `mokutil`, `modules_disabled` |
| `insmod lime` → vermagic mismatch | kernel updated after LiME built | `uname -r` vs `modinfo`; rebuild LiME |
| image far smaller than 8.6 GB | tmpfs target, or no free space | `df -T` §4.3; disk-backed path only |
| no `stream-status` TARGET onion | headless nav failed / proxy or remote-DNS | §6.2 `socks_remote_dns`, proxy prefs; `--headless` smoke test |
| `tor` won't start second instance | port/DataDirectory collision | distinct `SocksPort`/`ControlPort`/`DataDirectory`/`PidFile` |
| `hostname` file empty / no `.onion` | market tor not bootstrapped | wait for bootstrap; check `market/notice.log` |
| cookie absent from `cookies.sqlite` (expected) but also absent from RAM | session not established before dump | re-check §6.3 stream; ensure `--private-window` + `Set-Cookie` |
| onion candidate is a 16-char substring | v2-inside-v3 trap | §9.1 filter substrings of validated v3 |
| circuit fingerprints absent from RAM | tor heap strings not ASCII-contiguous | expected; use off-host Volatility walk (§8.4) |
| Volatility `banners`/`pslist` needed but image deleted | full-image tools need the file | stream off-host via LiME TCP next time (§8.4) |

---

## 14. Pre-flight summary (every step that must be confirmed before it is trusted)

| # | Step | What to confirm | Source |
|---|---|---|---|
| P1 | LiME `.ko` present + vermagic | `~/LiME/src/lime-$(uname -r).ko` matches `uname -r` | §4.1 |
| P2 | Module load permitted | lockdown mode, Secure Boot, `modules_disabled=0` | §4.1 |
| P3 | No swap / no hibernation | `swapon --show`, `/proc/swaps`, `/sys/power/disk`, `image_size` | §4.2 |
| P4 | Disk-backed dump target | `df -T` shows ext4/xfs, ≥10 GB free, not tmpfs | §4.3 |
| P5 | `tor` + Firefox versions pinned | `tor --version`, `firefox --version` (t1 #1, headless variant) | §4.4/§5 |
| P6 | Headless Firefox + `--private-window` + custom profile works | `MOZ_HEADLESS=1`/`--headless`, `--profile`, snap vs deb | §5.2 |
| P7 | SOCKS + remote DNS correct | `network.proxy.socks=127.0.0.1:9050`, `socks_remote_dns=true` | §6.2 |
| P8 | Private-browsing-by-default applied | `browser.privatebrowsing.autostart=true` in `prefs.js` (t1 #5) | §6.2/§7.1 |
| P9 | Private cookie + session-store exclusion | cookie in memory jar, not `cookies.sqlite`; no `sessionstore` (t1 #6–7) | §7.1 |
| P10 | Client tor is a pure client, no debug log | no `HiddenServiceDir` on client, no `Log debug`, ControlPort live-only (t1 #2, #9) | §6.2/§7.2 |
| P11 | Firefox process model recorded | parent + content/network/utility child PIDs (t1 #8) | §6.3/§6.4 |
| P12 | Session actually established | `stream-status` shows `TARGET=<onion>:80`; `circuit-established=1` | §6.3 |
| P13 | Four-way `tee` extraction pipeline | smoke-test hash+greps on a small file first | §8.3 |
| P14 | Onion validation script correct | `SHA3-256(".onion checksum" || pubkey || 0x03)` on the target Python | §10.1 |
| P15 | Cookie `Secure`/`HttpOnly` fidelity | set `Secure` only if the build accepts it on `http://*.onion` | §6.1/§10.2 |

Until a pre-flight passes, treat the dependent step as **not yet run**, and if a
pre-flight fails, record it and stop rather than improvising past it.
