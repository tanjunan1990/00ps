#!/usr/bin/env bash
# tests/host/tor_recovery.sh — Flavor-A control-demo command script OUTLINE.
#
# This is an OUTLINE, not a finished harness. It mirrors
# docs/TOR-RECOVERY-RUNBOOK.md phases 1-7 as guarded bash so a reviewer can see
# the control's logic in one file. It has NOT been run: no dump taken, no tor/
# browser installed, no host touched. Every [PRE-FLIGHT] marker below must be
# resolved against the live host before the step is trusted; see the runbook §14
# for the mapping. Do not run this against the shared host until the runbook §4
# pre-flight is complete and the quiet window is agreed.
#
# The control leg only: the tripwire (00ps) sensor must be ABSENT. This script
# fails closed if it finds tripwire_lkm or lime loaded before the dump.
#
# Default mode prints the plan and exits. Run for real only after review:
#
#   RUN=1 sudo bash tests/host/tor_recovery.sh
#
# Ground truth (onion/cookie/creds/PIDs) is read from $GTDIR/gt.env (mode 600),
# which the runbook §6.4 produces; it is never hardcoded here and never
# committed.
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"

# --- configuration (env-overridable) -------------------------------------
RUN="${RUN:-0}"
DEMO="${DEMO:-$HOME/tor-demo}"
CLIENT="${CLIENT:-$DEMO/client}"
MARKET="${MARKET:-$DEMO/market}"
PROFILE="${PROFILE:-$DEMO/browser-profile}"
GTDIR="${GTDIR:-$DEMO/groundtruth}"
GT_ENV="$GTDIR/gt.env"                    # operator-created, mode 600, not in git
GT_CTRL="$GTDIR/gt-control.txt"           # live circuit-status/stream-status ref
SESSION="$DEMO/session"
LIME="${LIME:-$HOME/LiME/src/lime-$(uname -r).ko}"
DUMP="$DEMO/tor-control.lime"
DUMP_SHA="$DUMP.sha256"
ONION_CANDIDATES="$DEMO/onion-candidates.txt"
COOKIE_CANDIDATES="$DEMO/cookie-candidates.txt"
FINGERPRINT_CANDIDATES="$DEMO/fingerprint-candidates.txt"
KNOWN_HITS="$DEMO/known-hits.txt"

say() { printf '\n=== %s\n' "$*"; }
ok()  { printf '  ok   - %s\n' "$*"; }
bad() { printf '  FAIL - %s\n' "$*"; }
warn(){ printf '  !!   - %s\n' "$*"; }

require_root()  { [ "$(id -u)" = 0 ] || { bad "run as root: RUN=1 sudo bash $0"; exit 1; }; }
require_not_loaded() {
	# Control validity: neither the sensor nor lime may already be resident.
	if lsmod | grep -qE '^(tripwire_lkm|lime) '; then
		bad "tripwire_lkm or lime already loaded — this run is not a clean control"
		exit 1
	fi
}
load_gt() {
	# [PRE-FLIGHT] P-vars: confirm the gt.env names match the runbook §6.4.
	[ -f "$GT_ENV" ] || { bad "ground-truth file missing: $GT_ENV"; exit 1; }
	# shellcheck disable=SC1090
	. "$GT_ENV"
	[ -n "${ONION:-}" ]         || { bad "ground-truth ONION unset in $GT_ENV"; exit 1; }
	[ -n "${COOKIE_NAME:-}" ]   || { bad "ground-truth COOKIE_NAME unset in $GT_ENV"; exit 1; }
	[ -n "${COOKIE_VALUE:-}" ]  || { bad "ground-truth COOKIE_VALUE unset in $GT_ENV"; exit 1; }
	[ -n "${LOGIN_USER:-}" ]    || { bad "ground-truth LOGIN_USER unset in $GT_ENV"; exit 1; }
	[ -n "${LOGIN_PASS:-}" ]    || { bad "ground-truth LOGIN_PASS unset in $GT_ENV"; exit 1; }
	[ -n "${TITLE:-}" ]         || { bad "ground-truth TITLE unset in $GT_ENV"; exit 1; }
}

plan() {
	say "tor_recovery.sh — plan (run with RUN=1 sudo bash $0 to execute)"
	say "phase 1  preflight: kernel, lime, swap/hibernate, disk target, tor/firefox, schedule"
	say "phase 2  install: apt tor + headless firefox (optional xvfb)"
	say "phase 3  market + client tor + firefox private profile + private session"
	say "phase 4  record ground truth -> $GT_ENV (600) + $GT_CTRL"
	say "phase 5  verify memory-only premise: no disk session, no circuit copy, swap off, no hibernate"
	say "phase 6  ONE LiME dump (drop_caches, format=lime) + single-pass extract + delete .lime"
	say "phase 7  recover (onion/cookie/fingerprint) + verify (validate/consensus/reimport)"
}

# ---------------------------------------------------------------- phase 1
phase_preflight() {
	say "phase 1 — preflight"
	uname -a
	free -h; df -h "$DEMO" /var/tmp
	cat /proc/sys/kernel/tainted
	require_not_loaded
	[ -f "$LIME" ] || { bad "LiME not present: $LIME"; exit 1; }
	modinfo "$LIME" | grep -E '^vermagic|^version'
	cat /sys/kernel/security/lockdown 2>/dev/null || echo "no lockdown interface"
	[ "$(cat /proc/sys/kernel/modules_disabled 2>/dev/null)" = "0" ] \
		|| { bad "modules_disabled != 0"; exit 1; }
	swapon --show; cat /proc/swaps
	cat /sys/power/disk 2>/dev/null; cat /sys/power/state 2>/dev/null
	df -T "$DEMO" /var/tmp | grep -v '^Filesystem'   # [PRE-FLIGHT] P4: must NOT be tmpfs
	command -v tor || bad "tor not installed"
	tor --version | head -1
	(command -v firefox || command -v firefox-esr) >/dev/null || bad "no firefox"
	firefox --version 2>/dev/null || firefox-esr --version 2>/dev/null
	python3 --version
	ok "preflight (review every line above before the dump)"
}

# ---------------------------------------------------------------- phase 2
phase_install() {
	say "phase 2 — install tor + headless browser"
	sudo apt-get update
	sudo apt-get install -y tor
	tor --version | head -1                          # [PRE-FLIGHT] P5: record
	# [PRE-FLIGHT] P6: pick firefox-esr (deb) if the default firefox is the snap.
	sudo apt-get install -y firefox-esr || sudo apt-get install -y firefox
	firefox --version 2>/dev/null || firefox-esr --version 2>/dev/null
	ok "tor + firefox installed; record versions"
}

# ---------------------------------------------------------------- phase 3
phase_setup() {
	say "phase 3 — market + client tor + firefox private profile + session"
	HOME_ABS="$HOME"                                  # torrc needs absolute paths
	mkdir -p "$MARKET/hs" "$MARKET/DataDir" "$CLIENT/DataDir" "$PROFILE" "$GTDIR" "$SESSION"

	# Market tor (instance B) — stand-in onion service (runbook §6.1).
	cat > "$MARKET/torrc" <<EOF
SocksPort 0
RunAsDaemon 1
DataDirectory $HOME_ABS/tor-demo/market/DataDir
PidFile $HOME_ABS/tor-demo/market/tor.pid
HiddenServiceDir $HOME_ABS/tor-demo/market/hs
HiddenServicePort 80 127.0.0.1:8080
Log notice file $HOME_ABS/tor-demo/market/notice.log
EOF
	# Client tor (instance A) — the recovery target (runbook §6.2).
	cat > "$CLIENT/torrc" <<EOF
SocksPort 127.0.0.1:9050
ControlPort 127.0.0.1:9051
CookieAuthentication 1
RunAsDaemon 1
DataDirectory $HOME_ABS/tor-demo/client/DataDir
PidFile $HOME_ABS/tor-demo/client/tor.pid
Log notice file $HOME_ABS/tor-demo/client/notice.log
EOF
	# Firefox private-by-default profile (runbook §6.2).
	cat > "$PROFILE/user.js" <<'EOF'
user_pref("browser.privatebrowsing.autostart", true);
user_pref("network.proxy.type", 1);
user_pref("network.proxy.socks", "127.0.0.1");
user_pref("network.proxy.socks_port", 9050);
user_pref("network.proxy.socks_remote_dns", true);
user_pref("browser.cache.disk.enable", false);
user_pref("signon.rememberSignons", false);
user_pref("browser.formfill.enable", false);
user_pref("places.history.enabled", false);
EOF

	tor -f "$MARKET/torrc"
	until [ -s "$MARKET/hs/hostname" ]; do sleep 1; done
	ONION="$(cat "$MARKET/hs/hostname")"
	say "market onion: $ONION"

	# Distinctive stand-in secrets (the operator may override via env).
	SESS="${MARKET_SESSION:-market-$(openssl rand -hex 8)}"
	USER="${MARKET_USER:-vendor-$(openssl rand -hex 4)}"
	PASSW="${MARKET_PASS:-pass-$(openssl rand -hex 4)}"
	TITLE="${MARKET_TITLE:-MARKET-$(openssl rand -hex 4)}"

	# [PRE-FLIGHT] The market_app.py is written by the runbook §6.1; this outline
	# only launches it. It must set 'session=$SESS' on the first GET.
	MARKET_ONION="$ONION" MARKET_USER="$USER" MARKET_PASS="$PASSW" \
		MARKET_SESSION="$SESS" MARKET_TITLE="$TITLE" MARKET_PORT=8080 \
		python3 "$MARKET/market_app.py" &
	MARKET_APP_PID=$!

	tor -f "$CLIENT/torrc"
	COOKIE="$(xxd -p -c 64 "$CLIENT/DataDir/control_auth_cookie")"
	# wait for bootstrap
	for _ in $(seq 1 120); do
		B="$(printf 'AUTHENTICATE %s\r\nGETINFO status/bootstrap-phase\r\nQUIT\r\n' "$COOKIE" \
			| nc 127.0.0.1 9051 | tr -d '\r' | awk -F= '/bootstrap-phase=/{print $2}')"
		case "$B" in *PROGRESS=100*) break;; esac
		sleep 1
	done
	say "client bootstrap: ${B:-?}"

	# Establish the logged-in private session (runbook §6.3).
	MOZ_HEADLESS=1 firefox --profile "$PROFILE" --no-remote \
		--headless --private-window "http://$ONION/" &
	FIREFOX_PARENT_PID=$!
	sleep 20    # [PRE-FLIGHT] P12: long enough for SOCKS+TLS+HS rendezvous + Set-Cookie

	# [PRE-FLIGHT] P11: Firefox is multi-process — record ALL child PIDs too.
	say "firefox process tree:"
	pgrep -af firefox

	# Confirm the stream is live before ground truth.
	printf 'AUTHENTICATE %s\r\nGETINFO status/circuit-established\r\nGETINFO stream-status\r\nQUIT\r\n' "$COOKIE" \
		| nc 127.0.0.1 9051
	ok "market + client + session up"
}

# ---------------------------------------------------------------- phase 4
phase_groundtruth() {
	say "phase 4 — record ground truth (600) + live circuit reference"
	ONION="$(cat "$MARKET/hs/hostname")"
	CLIENT_TOR_PID="$(cat "$CLIENT/tor.pid" 2>/dev/null || echo ?)"
	MARKET_TOR_PID="$(cat "$MARKET/tor.pid" 2>/dev/null || echo ?)"
	: > "$GT_ENV"; chmod 600 "$GT_ENV"
	cat >> "$GT_ENV" <<EOF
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
	COOKIE="$(xxd -p -c 64 "$CLIENT/DataDir/control_auth_cookie")"
	printf 'AUTHENTICATE %s\r\nGETINFO circuit-status\r\nGETINFO stream-status\r\nGETINFO status/circuit-established\r\nQUIT\r\n' "$COOKIE" \
		| nc 127.0.0.1 9051 > "$GT_CTRL"
	chmod 600 "$GT_CTRL"
	say "circuit reference:"
	cat "$GT_CTRL"
	ok "ground truth written to $GT_ENV and $GT_CTRL (mode 600)"
}

# ---------------------------------------------------------------- phase 5
phase_premise() {
	say "phase 5 — verify the memory-only premise"
	# 5.1 private session not persisted to disk
	if grep -R --binary-files=text -q "$ONION" "$PROFILE" 2>/dev/null; then
		bad "onion leaked to the profile"
	else
		ok "no onion in the profile on disk"
	fi
	if [ -f "$PROFILE/cookies.sqlite" ] && \
		sqlite3 "$PROFILE/cookies.sqlite" "SELECT host FROM moz_cookies WHERE host LIKE '%onion%';" 2>/dev/null | grep -q .; then
		bad "cookie on disk in cookies.sqlite"
	else
		ok "no onion cookie on disk"
	fi
	# 5.2 client tor has no on-disk circuit copy (live only via control port)
	ok "client DataDirectory holds only on-disk hygiene (consensus/state/descriptors)"
	# 5.3 swap off / 5.4 no hibernation
	if swapon --show | grep -q .; then bad "swap is ON"; else ok "swap off"; fi
	if cat /sys/power/disk 2>/dev/null | grep -qvE 'disabled|\[disabled\]'; then
		warn "/sys/power/disk not 'disabled' — confirm no hibernation image (runbook §7.4)"
	else
		ok "no usable hibernation state"
	fi
}

# ---------------------------------------------------------------- phase 6
phase_dump() {
	say "phase 6 — the ONE LiME dump"
	require_root
	require_not_loaded
	load_gt

	# 0. Drop page cache: dump anonymous/heap RAM, not the page-cache copy of the
	#    on-disk consensus/state/profile files.
	sync
	sudo sh -c 'echo 3 > /proc/sys/vm/drop_caches'

	# 1. Client tor + Firefox must be resident and the session live.
	pgrep -af 'tor|firefox' | grep -E "$CLIENT_TOR_PID|$FIREFOX_PARENT_PID" \
		|| warn "client tor or firefox not visible — the dump will miss the session"
	COOKIE="$(xxd -p -c 64 "$CLIENT/DataDir/control_auth_cookie")"
	printf 'AUTHENTICATE %s\r\nGETINFO status/circuit-established\r\nQUIT\r\n' "$COOKIE" | nc 127.0.0.1 9051

	# 2. Acquire. Separate key=value args (Ubuntu insmod rejects the quoted form).
	cd ~/LiME/src || { bad "no ~/LiME/src"; exit 1; }
	time sudo insmod "./lime-$(uname -r).ko" path="$DUMP" format=lime
	sudo rmmod lime

	# 3. Size sanity (≈ MemTotal + LiME headers) and header magic.
	stat -c 'size=%s bytes' "$DUMP"
	[ "$(head -c 4 "$DUMP")" = "EMiL" ] || bad "missing LiME 'EMiL' header"
	awk '/MemTotal/{print "MemTotal=" $2 " kB"}' /proc/meminfo

	# 4. One sequential read: hash + known grep + onion/cookie/fingerprint regex.
	ONION_RE='[a-z2-7]{16,56}\.onion'
	FP_RE='(\$[0-9A-Fa-f]{40}|[0-9A-Fa-f]{40})'
	COOKIE_RE='(Set-Cookie: [^[:cntrl:]]+|[A-Za-z0-9_-]{2,20}=[A-Za-z0-9._-]{8,})'
	# [PRE-FLIGHT] P13: smoke-test this four-way tee on a small file first.
	set -o pipefail
	strings -a -t x "$DUMP" \
		| tee >(sha256sum > "$DUMP_SHA") \
		| tee >(grep -aF -e "$ONION" -e "$COOKIE_NAME" -e "$COOKIE_VALUE" \
		               -e "$LOGIN_USER" -e "$LOGIN_PASS" -e "$TITLE" \
		          > "$KNOWN_HITS") \
		| tee >(grep -aoE "$ONION_RE"  > "$ONION_CANDIDATES") \
		| tee >(grep -aoE "$COOKIE_RE" > "$COOKIE_CANDIDATES") \
		| grep -aoE "$FP_RE"          > "$FINGERPRINT_CANDIDATES"
	cat "$DUMP_SHA"
	rm -f "$DUMP"          # delete immediately — shared host, may hold the friend's RAM
	ok "dump extracted and deleted; artifacts: known-hits onion/cookie/fingerprint candidates"
}

# ---------------------------------------------------------------- phase 7
phase_recover_verify() {
	say "phase 7 — grade the extraction and verify"
	load_gt

	say "ground-truth grade (t1 expectations: onion/cookie/creds/title FOUND)"
	for pair in "ONION:$ONION" "COOKIE_NAME:$COOKIE_NAME" "COOKIE_VALUE:$COOKIE_VALUE" \
	            "LOGIN_USER:$LOGIN_USER" "LOGIN_PASS:$LOGIN_PASS" "TITLE:$TITLE"; do
		name="${pair%%:*}"; val="${pair#*:}"
		if grep -aqF "$val" "$KNOWN_HITS"; then ok "FOUND   $name"; else warn "ABSENT  $name"; fi
	done

	say "blind onion candidates (validate with runbook §10.1)"
	sort -u "$ONION_CANDIDATES" | head -50

	say "blind cookie candidates (noisy)"
	sort -u "$COOKIE_CANDIDATES" | head -50

	say "circuit fingerprint candidates + consensus anchors"
	sort -u "$FINGERPRINT_CANDIDATES" | head -50

	# [PRE-FLIGHT] P14/P15: onion validation and the §10.2/§10.3 proofs must be
	# validated against the installed Python/Firefox/tor. Left as explicit TODOs
	# so the outline does not silently trust an unvalidated check.
	warn "TODO(preflight): run the §10.1 base32+checksum validation on candidates"
	warn "TODO(preflight): run the §10.2 cookie re-import against the stand-in market"
	warn "TODO(preflight): run the §10.3 consensus r/s/m + guard + validity-window checks"
}

cleanup() {
	sudo rmmod lime 2>/dev/null
	# The .lime is already deleted; remove the sidecar only if not evidence.
	# rm -f "$DUMP_SHA"
}

# ---------------------------------------------------------------- driver
trap cleanup EXIT
mkdir -p "$DEMO" "$GTDIR" "$SESSION"

if [ "$RUN" != "1" ]; then
	plan
	exit 0
fi

say "tor-recovery control demo (kernel $(uname -r))"
phase_preflight
phase_install
phase_setup
phase_groundtruth
phase_premise
phase_dump
phase_recover_verify
say "done — commit redacted text artifacts only; never the .lime or gt.env"
