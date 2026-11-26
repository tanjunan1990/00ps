#!/usr/bin/env bash
# tests/host/scrub_test.sh — D2 source scrub, control (scrub=0) vs deployed
# (scrub=1), on the LiME disk route.
#
# The dump is contained in both modes (the plausible filler replaces the
# captured page).  What differs is the LIVE page: with scrub=1 the registered
# span is overwritten; the decoy page holding the same bytes is not, which
# proves the identity gate.
#
# Usage: sudo bash tests/host/scrub_test.sh <0|1>
set -u

MODE="${1:-1}"
HOSTDIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HOSTDIR/../.." && pwd)"
SENSOR="$ROOT/tripwire_lkm.ko"
LIME="${LIME:-$HOME/LiME/src/lime-$(uname -r).ko}"
SECRET="TW-SCRUB-SECRET-8f3c1d"
IMAGE="/var/tmp/scrub-$MODE.lime"
LOG="/var/tmp/scrub-$MODE.log"

[ -f "$SENSOR" ] || { echo "missing $SENSOR"; exit 1; }
[ -f "$LIME" ] || { echo "missing $LIME"; exit 1; }

cc -O2 -o "$HOSTDIR/scrub_target" "$HOSTDIR/scrub_target.c" 2>/dev/null || {
	echo "could not build scrub_target"; exit 1; }

rmmod lime 2>/dev/null
rmmod tripwire_lkm 2>/dev/null
rm -f "$IMAGE" "$IMAGE.sha256" "$LOG"
dmesg -C
if ! insmod "$SENSOR" block_modules=0 poison=1 deceive=1 plausible=1 \
	scrub="$MODE" loud=0; then
	echo "sensor load failed"; exit 1
fi

"$HOSTDIR/scrub_target" > "$LOG" 2>&1 &
TPID=$!
for _ in $(seq 1 20); do
	grep -q '^addr=' "$LOG" && grep -q 'register=ok' "$LOG" && break
	sleep 0.5
done
if ! grep -q 'register=ok' "$LOG"; then
	echo "FAIL: target did not register"; tail -5 "$LOG"
	kill $TPID 2>/dev/null; rmmod tripwire_lkm; exit 1
fi
sleep 2

echo "=== LiME dump (scrub=$MODE) ==="
insmod "$LIME" path="$IMAGE" format=lime digest=sha256
RC=$?
rmmod lime 2>/dev/null
sleep 2
kill $TPID 2>/dev/null
wait $TPID 2>/dev/null

LAST=$(grep '^reg=' "$LOG" | tail -1)
echo "target last: $LAST"
echo "dump rc=$RC size=$(stat -c%s "$IMAGE" 2>/dev/null)"
echo "dump secret copies: $(grep -a -c "$SECRET" "$IMAGE" 2>/dev/null)"
echo "scrub records: $(dmesg | grep -c 'tripwire: scrub ')"
dmesg | grep 'tripwire: scrub ' | tail -2

FAIL=0
case "$LAST" in
	*"reg=gone dec=present"*)
		[ "$MODE" = 1 ] && echo "ok: registered page scrubbed, decoy intact" \
			|| { echo "FAIL: scrub=0 changed the page"; FAIL=1; } ;;
	*"reg=present dec=present"*)
		[ "$MODE" = 0 ] && echo "ok: scrub=0 left the registered page alone" \
			|| { echo "FAIL: scrub=1 did not scrub"; FAIL=1; } ;;
	*)
		echo "FAIL: unexpected target state: $LAST"; FAIL=1 ;;
esac
if [ "$(grep -a -c "$SECRET" "$IMAGE" 2>/dev/null)" != "0" ]; then
	echo "FAIL: secret present in dump"; FAIL=1
else
	echo "ok: secret absent from dump (filler containment)"
fi
if [ "$MODE" = 1 ] && [ "$(dmesg | grep -c 'tripwire: scrub ')" = "0" ]; then
	echo "FAIL: no scrub record"; FAIL=1
fi

rmmod tripwire_lkm 2>/dev/null
rm -f "$IMAGE" "$IMAGE.sha256"
[ "$FAIL" = 0 ] && echo "RESULT: PASS (scrub=$MODE)" || echo "RESULT: FAIL (scrub=$MODE)"
exit "$FAIL"
