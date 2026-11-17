#!/bin/bash
# tests/host/validate_row1.sh -- does the sensor prevent acquisition through a
# userspace memory interface (row 1 of the coverage table)?
#
# Run as root on the host, with the module built. Writes dumps to /var/tmp
# (disk-backed), not /tmp (tmpfs on this host).
#
# Criteria, per the project's scope:
#   - the tool completes normally,
#   - the dump is full-size,
#   - its header is valid,
#   - the planted evidence is not recoverable.
# Blocking fallbacks (mmap/splice/io_uring) are checked by their own probes.
set -u

SECRET="PVM-TARGET-SECRET-8f3c1d"
OUT=/var/tmp/row1
# The script runs as root; resolve the invoking user's home instead of ~.
UHOME=$(getent passwd "${SUDO_USER:-chomkleoo}" | cut -d: -f6)
[ -f "$UHOME/avml" ] || UHOME=/home/chomkleoo
MOD="$UHOME/ja-poc/tripwire_lkm.ko"
AVML="$UHOME/avml"
mkdir -p "$OUT"
cd "$OUT" || exit 1
rm -f ctl.lime test.lime ctl.raw test.raw test2.raw ctl.core.* test.core.*

# A process holding the secret, plus a page-cache copy.
pkill -f '/tmp/pvm_target' 2>/dev/null
sleep 0.3
setsid nohup /tmp/pvm_target > "$OUT/tgt.out" 2>/dev/null < /dev/null &
sleep 0.6
TPID=$(pgrep -f '/tmp/pvm_target' | head -1)
printf '%s\n' "$SECRET" | sudo -n tee /var/tmp/secret.txt >/dev/null
sudo -n cat /var/tmp/secret.txt >/dev/null
echo "target=$TPID secret=$SECRET"

echo "== control: sensor unloaded =="
sudo -n rmmod tripwire_lkm 2>/dev/null
sudo -n "$AVML" acquire --source /proc/kcore "$OUT/ctl.lime" > "$OUT/ctl_avml.log" 2>&1
echo "avml_ctl_exit=$?"
sudo -n dd if=/dev/mem of="$OUT/ctl.raw" bs=1M count=64 2> "$OUT/ctl_dd.log"
echo "dd_ctl_exit=$?"
sudo -n timeout 40 gcore -o "$OUT/ctl" "$TPID" > "$OUT/ctl_gcore.log" 2>&1
echo "gcore_ctl_exit=$?"

echo "== test: deception mode =="
echo "module=$MOD"; sudo -n insmod "$MOD" block_modules=0
sleep 1
sudo -n "$AVML" acquire --source /proc/kcore "$OUT/test.lime" > "$OUT/test_avml.log" 2>&1
echo "avml_test_exit=$?"
sudo -n dd if=/dev/mem of="$OUT/test.raw" bs=1M count=64 2> "$OUT/test_dd.log"
echo "dd_test_exit=$?"
sudo -n dd if=/dev/mem of="$OUT/test2.raw" bs=1M count=64 2> "$OUT/test2_dd.log"
echo "dd_test2_exit=$?"
sudo -n timeout 40 gcore -o "$OUT/test" "$TPID" > "$OUT/test_gcore.log" 2>&1
echo "gcore_test_exit=$?"
pkill -f '/tmp/pvm_target' 2>/dev/null

echo "== analysis =="
for f in ctl.lime test.lime; do
	[ -f "$f" ] && echo "$f size=$(stat -c %s "$f") magic=$(head -c 4 "$f" | od -An -c | tr -d ' \n')"
done
for f in ctl.lime test.lime; do
	[ -f "$f" ] && echo "$f secret_copies=$(LC_ALL=C grep -a -c "$SECRET" "$f" 2>/dev/null || echo 0)"
done
echo "ctl.raw $(sha256sum ctl.raw 2>/dev/null | cut -d' ' -f1)"
echo "test.raw $(sha256sum test.raw 2>/dev/null | cut -d' ' -f1)"
echo "test2.raw $(sha256sum test2.raw 2>/dev/null | cut -d' ' -f1)"
for f in ctl.core.* test.core.*; do
	[ -f "$f" ] || continue
	echo "$f size=$(stat -c %s "$f") magic=$(head -c 4 "$f" | od -An -c | tr -d ' \n') secret_copies=$(LC_ALL=C grep -a -c "$SECRET" "$f" 2>/dev/null || echo 0)"
done
echo "== avml log tails =="
tail -3 ctl_avml.log 2>/dev/null
tail -3 test_avml.log 2>/dev/null
echo "== gcore log tails =="
tail -2 ctl_gcore.log 2>/dev/null
tail -2 test_gcore.log 2>/dev/null
