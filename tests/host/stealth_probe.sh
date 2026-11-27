#!/usr/bin/env bash
# P-STL-1 / P-STL-6 probe: compare the named live surfaces with the sensor
# loaded against a control run with it unloaded. Root required.
#
# Usage: sudo bash tests/host/stealth_probe.sh [output-dir]
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
SENSOR="${SENSOR:-$ROOT/tripwire_lkm.ko}"
OUT="${1:-/tmp/stealth-probe}"
MOD=tripwire_lkm

[ -f "$SENSOR" ] || { echo "missing $SENSOR"; exit 1; }
mkdir -p "$OUT"; rm -f "$OUT"/*.txt "$OUT"/*.diff

snapshot() {
	local tag=$1

	ps -eo pid,ppid,user,comm,args > "$OUT/ps-$tag.txt"
	ps -eLf > "$OUT/psthreads-$tag.txt"
	pgrep -a "$MOD" > "$OUT/pgrep-$tag.txt" 2>/dev/null || true
	pgrep -af "$MOD" > "$OUT/pgrepf-$tag.txt" 2>/dev/null || true
	{
		echo "-- lsmod --"
		lsmod | grep "$MOD" || echo "not present"
		echo "-- /proc/modules --"
		grep "$MOD" /proc/modules || echo "not present"
		echo "-- /sys/module --"
		ls "/sys/module/$MOD/parameters/" 2>/dev/null || echo "not present"
		echo "-- tainted --"
		cat /proc/sys/kernel/tainted
		echo "-- kallsyms --"
		grep -i "$MOD" /proc/kallsyms | head -5 || true
		echo "-- kprobes --"
		cat /sys/kernel/debug/kprobes/list 2>/dev/null |
			grep -E "$MOD|copy_mc_to_kernel|do_init_module|kernel_write|kernel_sendmsg" || true
		echo "-- vmallocinfo --"
		grep -i "$MOD" /proc/vmallocinfo || echo "not observed"
		echo "-- dmesg --"
		dmesg | grep -i "$MOD" | tail -5 || true
	} > "$OUT/surfaces-$tag.txt"
}

sudo rmmod "$MOD" 2>/dev/null
snapshot control
sudo insmod "$SENSOR" loud=0 || { echo "insmod failed"; exit 1; }
sleep 1
snapshot loaded
sudo rmmod "$MOD"

FAIL=0
for f in ps psthreads pgrep pgrepf; do
	diff -u "$OUT/$f-control.txt" "$OUT/$f-loaded.txt" > "$OUT/$f.diff" || true
	if [ -s "$OUT/$f.diff" ]; then
		echo "FAIL: $f delta (see $OUT/$f.diff)"; FAIL=1
	else
		echo "ok: $f unchanged"
	fi
done

echo "== surfaces (loaded) =="
cat "$OUT/surfaces-loaded.txt"
[ "$FAIL" = 0 ] && echo "RESULT: PASS (no process/thread footprint)" ||
	echo "RESULT: FAIL (process/thread footprint)"
exit "$FAIL"
