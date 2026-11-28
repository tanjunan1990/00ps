#!/usr/bin/env bash
# tests/host/electrum_recovery.sh — control-demo command script OUTLINE.
#
# This is an OUTLINE, not a finished harness. It mirrors
# docs/ELECTRUM-RECOVERY-RUNBOOK.md phases 1-6 as guarded bash so a reviewer can
# see the control's logic in one file. It has NOT been run: no dump taken, no
# wallet installed, no host touched. Every [PRE-FLIGHT] marker below must be
# resolved against the live host before the step is trusted; see the runbook §10
# for the mapping. Do not run this against the shared host until the runbook §1
# pre-flight is complete and the quiet window is agreed.
#
# The control leg only: the tripwire (00ps) sensor must be ABSENT. This script
# fails closed if it finds tripwire_lkm or lime loaded before the dump.
#
# Default mode prints the plan and exits. Run for real only after review:
#
#   RUN=1 sudo bash tests/host/electrum_recovery.sh
#
# Secrets (seed/xprv/password/anchors) are read from $GTDIR/gt.env (mode 600),
# which the runbook §2.3 produces; they are never hardcoded here and never
# committed.
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"

# --- configuration (env-overridable) -------------------------------------
RUN="${RUN:-0}"
DEMO="${DEMO:-$HOME/electrum-demo}"
WALLETDIR="${WALLETDIR:-$DEMO/walletdata}"
GTDIR="${GTDIR:-$DEMO/groundtruth}"
GT_ENV="$GTDIR/gt.env"                    # operator-created, mode 600, not in git
SESSION="$DEMO/session"
VENV="$DEMO/venv"
LIME="${LIME:-$HOME/LiME/src/lime-$(uname -r).ko}"
DUMP="$DEMO/electrum-control.lime"
DUMP_SHA="$DUMP.sha256"
CANDIDATES="$DEMO/candidates.txt"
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
	# [PRE-FLIGHT] P15: confirm the gt.env variable names match the runbook §2.3.
	[ -f "$GT_ENV" ] || { bad "ground-truth file missing: $GT_ENV"; exit 1; }
	# shellcheck disable=SC1090
	. "$GT_ENV"
	[ -n "${PASSWORD:-}" ]           || { bad "ground-truth PASSWORD unset in $GT_ENV"; exit 1; }
	[ -n "${ZPUB:-}" ]               || { bad "ground-truth ZPUB unset in $GT_ENV"; exit 1; }
	[ -n "${LIGHTNING_ZPRV:-}" ]     || { bad "ground-truth LIGHTNING_ZPRV unset in $GT_ENV"; exit 1; }
	[ -n "${ONCHAIN_ZPRV:-}" ]       || { bad "ground-truth ONCHAIN_ZPRV unset in $GT_ENV"; exit 1; }
	[ -n "${SEED_JOINED:-}" ]        || { bad "ground-truth SEED_JOINED unset in $GT_ENV"; exit 1; }
	[ -n "${XPRV_CIPHERTEXT:-}" ]    || { bad "ground-truth XPRV_CIPHERTEXT unset in $GT_ENV"; exit 1; }
	[ -n "${GROUNDTRUTH_ADDRESS:-}" ] || { bad "ground-truth GROUNDTRUTH_ADDRESS unset in $GT_ENV"; exit 1; }
}

plan() {
	say "electrum_recovery.sh — plan (run with RUN=1 sudo bash $0 to execute)"
	say "phase 1  preflight: kernel, lime, swap/hibernate, disk target, python, schedule"
	say "phase 2  install + create wallet: venv, pip electrum==4.8.4, offline native-segwit wallet"
	say "phase 3  record ground truth -> $GT_ENV (mode 600)"
	say "phase 4  verify memory-only premise: wallet file ciphertext, swap off, no hibernation"
	say "phase 5  ONE LiME dump (drop_caches, format=lime) + single-pass extract + delete .lime"
	say "phase 6  search (blind regex + ground-truth grade) and verify (derive/match/reimport)"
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
	python3 --version
	ok "preflight (review every line above before the dump)"
}

# ---------------------------------------------------------------- phase 2
phase_install() {
	say "phase 2 — install Electrum headless (venv)"
	python3 -m venv "$VENV"
	"$VENV/bin/pip" install --upgrade pip setuptools wheel
	"$VENV/bin/pip" install "electrum==4.8.4"     # [PRE-FLIGHT] P6: pin parity with t1
	"$VENV/bin/electrum" version                   # record exact version
	ok "electrum installed; record the version"
}

# ---------------------------------------------------------------- phase 3
phase_create_wallet() {
	# [PRE-FLIGHT] P15: confirm -D/--dir, --offline, daemon -d spellings.
	say "phase 3 — create password-protected native-segwit wallet (interactive, offline)"
	mkdir -p "$WALLETDIR" "$GTDIR" "$SESSION"
	script -q -c "$VENV/bin/electrum -D $WALLETDIR --offline create" \
		"$GTDIR/create.log"
	warn "record the 12-word seed and the first address into $GT_ENV (runbook §2.3)"
	ok "wallet created; write gt.env before continuing"
}

# ---------------------------------------------------------------- phase 4
phase_premise() {
	say "phase 4 — verify the memory-only premise"
	WALLET_FILE="$(ls "$WALLETDIR"/wallets/* 2>/dev/null | head -1)"  # [PRE-FLIGHT] exact path
	[ -n "$WALLET_FILE" ] || { bad "wallet file not found under $WALLETDIR/wallets"; exit 1; }
	if strings -a "$WALLET_FILE" | grep -aqE \
		'(xprv|xpub|zprv|zpub|yprv|ypub|tprv|tpub|vprv|vpub)'; then
		bad "wallet file leaked plaintext extended keys"
	else
		ok "wallet file is ciphertext on disk"
	fi
	if swapon --show | grep -q .; then
		bad "swap is ON"
	else
		ok "swap off"
	fi
	if cat /sys/power/disk 2>/dev/null | grep -qvE 'disabled|\[disabled\]'; then
		warn "/sys/power/disk not 'disabled' — confirm no hibernation image (§3.3)"
	else
		ok "no usable hibernation state"
	fi
}

# ---------------------------------------------------------------- phase 5
phase_dump() {
	say "phase 5 — the ONE LiME dump"
	require_root
	require_not_loaded
	load_gt

	# 0. Drop page cache so we dump anonymous/heap RAM, not the encrypted
	#    wallet file's page-cache copy.
	sync
	sudo sh -c 'echo 3 > /proc/sys/vm/drop_caches'

	# 1. Daemon must be resident and unlocked (t1: dump the daemon PID).
	pgrep -af electrum || warn "no electrum daemon visible — the dump will miss the wallet"

	# 2. Acquire. Separate key=value args (Ubuntu insmod rejects the quoted form).
	cd ~/LiME/src || { bad "no ~/LiME/src"; exit 1; }
	time sudo insmod "./lime-$(uname -r).ko" path="$DUMP" format=lime
	sudo rmmod lime

	# 3. Size sanity (≈ MemTotal + LiME headers) and header magic.
	stat -c 'size=%s bytes' "$DUMP"
	[ "$(head -c 4 "$DUMP")" = "EMiL" ] || bad "missing LiME 'EMiL' header"
	# MemTotal in bytes (approx): 8.1 GB -> ~8.6 GB image. [PRE-FLIGHT] record exact.
	awk '/MemTotal/{print "MemTotal=" $2 " kB"}' /proc/meminfo

	# 4. One sequential read: hash + known-value grep + blind regex, then delete.
	BASE='[1-9A-HJ-NP-Za-km-z]'
	BLIND="(xprv|xpub|zprv|zpub|yprv|ypub|tprv|tpub|uprv|upub|vprv|vpub)${BASE}{107}"
	WIF="\\b[5KLc9]${BASE}{50,51}\\b"
	MNE="(\\b[a-z]{3,8}\\b ){11}\\b[a-z]{3,8}\\b"
	# [PRE-FLIGHT] P14: smoke-test this three-way tee on a small file first.
	set -o pipefail
	strings -a -t x "$DUMP" \
		| tee >(sha256sum > "$DUMP_SHA") \
		| tee >(grep -aF -e "$ZPUB" -e "$LIGHTNING_ZPRV" -e "$ONCHAIN_ZPRV" \
		               -e "$SEED_JOINED" -e "$PASSWORD" -e "$XPRV_CIPHERTEXT" \
		          > "$KNOWN_HITS") \
		| grep -aoE "($BLIND|$WIF|$MNE)" > "$CANDIDATES"
	cat "$DUMP_SHA"
	rm -f "$DUMP"          # delete immediately — shared host, may hold the friend's RAM
	ok "dump extracted and deleted; artifacts: candidates.txt known-hits.txt"
}

# ---------------------------------------------------------------- phase 6
phase_search_verify() {
	say "phase 6 — grade the extraction and verify"
	load_gt

	say "ground-truth grade (t1 expectations: zpub/lightning/password/blob FOUND;"
	say "on-chain zprv and seed ABSENT-or-transient at rest)"
	for pair in "ZPUB:$ZPUB" "LIGHTNING_ZPRV:$LIGHTNING_ZPRV" \
	            "ONCHAIN_ZPRV:$ONCHAIN_ZPRV" "SEED:$SEED_JOINED" \
	            "PASSWORD:$PASSWORD" "XPRV_CIPHERTEXT:$XPRV_CIPHERTEXT"; do
		name="${pair%%:*}"; val="${pair#*:}"
		if grep -aqF "$val" "$KNOWN_HITS"; then ok "FOUND   $name"; else warn "ABSENT  $name"; fi
	done

	say "blind candidates (review for false positives)"
	sort -u "$CANDIDATES" | head -200

	# [PRE-FLIGHT] P11/P13: decrypt + derive must be validated against the
	# installed Electrum (runbook §5.4, §6.2). Left as explicit TODOs so the
	# outline does not silently trust an unvalidated decryptor.
	warn "TODO(preflight): run the §5.4 AES decrypt to recover on-chain zprv"
	warn "TODO(preflight): run the §6.2 derive+match against GROUNDTRUTH_ADDRESS"
	warn "TODO(preflight): run the §6.3 re-import and §6.4 signmessage round-trip"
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

say "electrum-recovery control demo (kernel $(uname -r))"
phase_preflight
phase_install
phase_create_wallet
# Between create_wallet and the rest, the operator fills gt.env per the runbook.
[ -f "$GT_ENV" ] || { bad "complete $GT_ENV (runbook §2.3) before continuing"; exit 1; }
phase_premise
phase_dump
phase_search_verify
say "done — commit redacted text artifacts only; never the .lime or gt.env"
