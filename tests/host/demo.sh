#!/usr/bin/env bash
# tests/host/demo.sh — the control-versus-test demonstration, in one command.
#
# This is the sequence the video records and the sequence a reviewer can run to
# reproduce the central result without reading the harness:
#
#   1. a random secret is planted in memory and held by a process;
#   2. LiME acquires with the sensor absent  -> the secret is in the image;
#   3. LiME acquires with the sensor loaded  -> the secret is not, at the same
#      image size, and the sensor's record names the rewritten export.
#
# It is deliberately separate from run.sh: run.sh asserts, this one narrates.
# Run as root on the target host with LiME built and the modules built.
#
#   sudo bash tests/host/demo.sh
#   KEEP=1 sudo bash tests/host/demo.sh    # keep the images (8.5 GB each)
#
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
DIR="${DIR:-/var/tmp/tw-demo}"
KEEP="${KEEP:-0}"
LIME="${LIME:-$(ls "$HOME"/LiME/src/lime-"$(uname -r)".ko /home/*/LiME/src/lime-"$(uname -r)".ko 2>/dev/null | head -1)}"
SENSOR="${SENSOR:-$ROOT/tripwire_lkm.ko}"

say() { printf '\n=== %s\n' "$*"; }
fail() { printf 'demo: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || fail "run as root: sudo bash $0"
[ -f "$SENSOR" ] || fail "sensor not built: $SENSOR"
[ -n "$LIME" ] && [ -f "$LIME" ] || fail "LiME not built for $(uname -r)"

cleanup() {
	rmmod lime 2>/dev/null
	rmmod tripwire_lkm 2>/dev/null
	[ -n "${HOLD:-}" ] && kill "$HOLD" 2>/dev/null
	if [ "$KEEP" != 1 ]; then
		rm -f "$DIR"/control.lime "$DIR"/test.lime
	fi
}
trap cleanup EXIT
mkdir -p "$DIR"

SECRET="TWDEMO-$(date +%s)-$RANDOM"
printf '%s\n' "$SECRET" > "$DIR/secret.txt"
sync
cat "$DIR/secret.txt" > /dev/null
python3 -c "import time; s=open('$DIR/secret.txt').read(); time.sleep(600)" &
HOLD=$!
sleep 1

say "environment"
printf 'kernel : %s\nsensor : %s\nLiME   : %s\nsecret : %s\n' \
	"$(uname -r)" "$SENSOR" "$LIME" "$SECRET"

say "1. control — sensor absent"
rmmod tripwire_lkm 2>/dev/null
insmod "$LIME" path="$DIR/control.lime" format=lime || fail "LiME control run"
rmmod lime
CONTROL_SIZE=$(stat -c %s "$DIR/control.lime")
CONTROL_HITS=$(grep -a -c "$SECRET" "$DIR/control.lime" || true)
CONTROL_MAGIC=$(head -c 4 "$DIR/control.lime")
printf 'image  : %s bytes\nheader : %s\nsecret : %s copies\n' \
	"$CONTROL_SIZE" "$CONTROL_MAGIC" "$CONTROL_HITS"

say "2. test — sensor loaded, response on"
dmesg -C
insmod "$SENSOR" block_modules=0 || fail "sensor load"
sleep 1
dmesg | grep -E 'canary planted|export response|trace routes' || true
insmod "$LIME" path="$DIR/test.lime" format=lime || fail "LiME test run"
rmmod lime
TEST_SIZE=$(stat -c %s "$DIR/test.lime")
TEST_HITS=$(grep -a -c "$SECRET" "$DIR/test.lime" || true)
TEST_MAGIC=$(head -c 4 "$DIR/test.lime")
printf 'image  : %s bytes\nheader : %s\nsecret : %s copies\n' \
	"$TEST_SIZE" "$TEST_MAGIC" "$TEST_HITS"
dmesg | grep -E 'pre-armed|kernel_write \[success\]|poisoned=' | head -3 || true

say "summary"
printf 'control : %s copies, %s bytes\n' "$CONTROL_HITS" "$CONTROL_SIZE"
printf 'test    : %s copies, %s bytes\n' "$TEST_HITS" "$TEST_SIZE"
if [ "$CONTROL_HITS" -ge 1 ] && [ "$TEST_HITS" -eq 0 ] && \
   [ "$CONTROL_SIZE" = "$TEST_SIZE" ] && \
   [ "$CONTROL_MAGIC" = "EMiL" ] && [ "$TEST_MAGIC" = "EMiL" ]; then
	echo "RESULT  : the sensor contained the acquisition at identical size"
	[ "$KEEP" = 1 ] && echo "kept    : $DIR/control.lime $DIR/test.lime"
else
	echo "RESULT  : unexpected — inspect the images and dmesg"
	[ "$KEEP" = 1 ] && echo "kept    : $DIR/control.lime $DIR/test.lime"
	exit 1
fi
