#!/usr/bin/env bash
# tests/live/sweep.sh — run every row of the stealth-posture table against the
# real tools installed on the lab host.
#
# Usage (as root):  bash tests/live/sweep.sh control|poison
#
#   control  sensor unloaded: ground truth for each tool's own output.
#   poison   sensor loaded in the documented default posture
#            (poison=1 deceive=1 block_modules=0), loud=1 so every record is
#            visible to the harness.
#
# Each vector writes its own output, console log, dmesg slice and meta file
# under /home/chomkleoo/live-sweep/<mode>/.  Nothing here decides whether a
# vector is contained: that is analyze.py's job, against the control.
set -u

MODE=${1:-}
LOUD=${LOUD:-0}
if [ "$MODE" != control ] && [ "$MODE" != poison ]; then
	echo "usage: $0 control|poison" >&2
	exit 2
fi

BASE=/home/chomkleoo/live-sweep
OUT=$BASE/$MODE
SENSOR=/home/chomkleoo/vestige/tripwire_lkm.ko
KREL=$(uname -r)
LIME=/home/chomkleoo/LiME/src/lime-$KREL.ko
AVML=/home/chomkleoo/avml
DUMPIT=/home/chomkleoo/dumpit-linux/target/release/dumpitforlinux
KCOREDUMP=/home/chomkleoo/kcore_dump/kcore_dump
LEMON=/home/chomkleoo/lemon/lemon.core.x86_64
EMD=/home/chomkleoo/emd/target/release/emd
PMEM=/home/chomkleoo/linpmem-cli/target/release/pmem
LINPMEM=/home/chomkleoo/Linpmem/linpmem.ko
FIX=/home/chomkleoo/vestige/tests/host
TARGET=$FIX/pvm_target

mkdir -p "$OUT"
rm -f "$OUT"/*

[ -f "$SENSOR" ] || { echo "missing $SENSOR" >&2; exit 1; }
[ -f "$LIME" ]   || { echo "missing $LIME" >&2; exit 1; }

# Physical base of the kernel image.  /proc/iomem no longer names "Kernel
# code" on this kernel, so take the first non-hole LOAD segment's PhysAddr
# from the kcore ELF header; fmem and Linpmem read the same bytes there.
KBASE=$(readelf -l /proc/kcore 2>/dev/null | awk '$1=="LOAD" && $4!="0xffffffffffffffff" {print $4; exit}')
[ -n "${KBASE:-}" ] || KBASE=0x1000000

cleanup_mods() {
	rmmod lime 2>/dev/null
	rmmod linpmem 2>/dev/null
	rmmod tripwire_lkm 2>/dev/null
}
cleanup_mods
lsmod | grep -q '^fmem ' || insmod /home/chomkleoo/fmem/fmem.ko
dmesg -n 1            # console_loglevel=1: keep bulk records off ttyS0

if [ "$MODE" = poison ]; then
	if ! insmod "$SENSOR" block_modules=0 poison=1 deceive=1 loud=$LOUD; then
		echo "sensor load failed" >&2
		exit 1
	fi
fi

uname -a > "$OUT/system.txt"
cat /sys/module/tripwire_lkm/parameters/poison \
    /sys/module/tripwire_lkm/parameters/deceive \
    /sys/module/tripwire_lkm/parameters/keep_bytes \
    /sys/module/tripwire_lkm/parameters/block_modules > "$OUT/params.txt" 2>/dev/null || true
echo "KBASE=$KBASE LOUD=$LOUD" >> "$OUT/system.txt"

# run_one <name> <ulimit-kb|unlimited> <command>
run_one() {
	local name=$1 cap=$2 cmd=$3 t0 t1 rc
	echo "### $name"
	dmesg -C 2>/dev/null
	t0=$(date +%s)
	(
		ulimit -f "$cap" 2>/dev/null || ulimit -f unlimited
		timeout 600 bash -c "$cmd"
	) >"$OUT/$name.log" 2>&1
	rc=$?
	t1=$(date +%s)
	dmesg > "$OUT/$name.dmesg" 2>/dev/null || true
	printf 'name=%s\nrc=%s\nsecs=%s\ncap_kb=%s\ncmd=%s\n' \
		"$name" "$rc" "$((t1 - t0))" "$cap" "$cmd" > "$OUT/$name.meta"
	echo "    rc=$rc secs=$((t1 - t0))"
}

# ---------------------------------------------------------------- kcore family
run_one dd_kcore 131072 \
	"dd if=/proc/kcore of='$OUT/dd_kcore.bin' bs=1M count=64 status=none"
run_one cat_kcore 131072 \
	"head -c 67108864 /proc/kcore > '$OUT/cat_kcore.bin'"
run_one kcore_dump 524288 \
	"$KCOREDUMP '$OUT/kcore_dump.lime'"
run_one dumpit 524288 \
	"$DUMPIT -r '$OUT/dumpit.core'"
run_one avml_kcore 524288 \
	"$AVML acquire --source /proc/kcore '$OUT/avml_kcore.bin'"

# ------------------------------------------------------------- raw-device family
run_one dd_devmem 4096 \
	"dd if=/dev/mem of='$OUT/devmem.bin' bs=1M count=1 status=none"
run_one avml_devmem 4096 \
	"$AVML acquire --source /dev/mem '$OUT/avml_devmem.bin'"
run_one dd_crash 4096 \
	"if [ -e /dev/crash ]; then dd if=/dev/crash of='$OUT/crash.bin' bs=1M count=1 status=none; else modprobe crash 2>&1; test -e /dev/crash; fi"
run_one fmem 131072 \
	"dd if=/dev/fmem of='$OUT/fmem.bin' bs=1M count=64 status=none"

# ---------------------------------------------------------------- LiME family
# disk + digest share one run: the row "LiME with digest=" is this run's
# sidecar, and the row "LiME disk" is its image.
run_one lime_disk unlimited \
	"insmod '$LIME' path='$OUT/lime_disk.lime' format=lime digest=sha256; rc=\$?; rmmod lime 2>/dev/null; exit \$rc"

lime_tcp() {
	local t0 t1 rc ipid
	echo "### lime_tcp"
	dmesg -C 2>/dev/null
	t0=$(date +%s)
	rm -f "$OUT/lime_tcp.lime"
	( insmod "$LIME" path=tcp:4444 format=lime ) >"$OUT/lime_tcp.log" 2>&1 &
	ipid=$!
	sleep 2
	timeout 300 bash -c "nc 127.0.0.1 4444 | head -c 1073741824 > '$OUT/lime_tcp.lime'" \
		>>"$OUT/lime_tcp.log" 2>&1
	rc=$?
	wait $ipid 2>/dev/null
	rmmod lime 2>/dev/null
	t1=$(date +%s)
	dmesg > "$OUT/lime_tcp.dmesg" 2>/dev/null || true
	printf 'name=%s\nrc=%s\nsecs=%s\ncap_kb=%s\ncmd=%s\n' \
		lime_tcp "$rc" "$((t1 - t0))" tcp "insmod path=tcp:4444; nc | head -c 1GiB" \
		> "$OUT/lime_tcp.meta"
	echo "    rc=$rc secs=$((t1 - t0))"
}
lime_tcp

# -------------------------------------------------------------- eBPF / ioctl
run_one lemon 131072 \
	"$LEMON -d '$OUT/lemon.lime' -r $KBASE:0x4000000"
run_one emd 524288 \
	"$EMD -o '$OUT/emd.lime'"
run_one linpmem 16384 \
	"insmod '$LINPMEM' && mknod /dev/linpmem c 42 0 2>/dev/null; chmod 666 /dev/linpmem; '$PMEM' -a $KBASE -s 4096 -m buffer > '$OUT/linpmem.bin'"
rmmod linpmem 2>/dev/null

# ---------------------------------------------------------------- trace routes
trace_routes() {
	local pid addr t0 t1 rc
	echo "### trace routes"
	dmesg -C 2>/dev/null
	t0=$(date +%s)
	"$TARGET" > "$OUT/target_addr.txt" 2>&1 &
	pid=$!
	sleep 0.5
	addr=$(head -1 "$OUT/target_addr.txt")
	echo "    target pid=$pid addr=$addr" | tee "$OUT/trace.info"

	timeout 120 gcore -o "$OUT/gcore" "$pid" > "$OUT/gcore.log" 2>&1
	rc=$?
	[ -f "$OUT/gcore.$pid" ] && mv "$OUT/gcore.$pid" "$OUT/gcore.bin"
	dmesg > "$OUT/gcore.dmesg" 2>/dev/null || true
	printf 'name=gcore\nrc=%s\ncmd=gcore -o out %s\n' "$rc" "$pid" > "$OUT/gcore.meta"

	timeout 30 "$FIX/ptrace_peek" "$pid" "$addr" "$OUT/ptrace_peek.bin" \
		> "$OUT/ptrace_peek.log" 2>&1
	rc=$?
	dmesg > "$OUT/ptrace_peek.dmesg" 2>/dev/null || true
	printf 'name=ptrace_peek\nrc=%s\ncmd=ptrace_peek %s %s\n' "$rc" "$pid" "$addr" \
		> "$OUT/ptrace_peek.meta"

	timeout 30 "$FIX/tw_pvm" "$pid" "$addr" 32 "$OUT/pvm.bin" \
		> "$OUT/pvm.log" 2>&1
	rc=$?
	dmesg > "$OUT/pvm.dmesg" 2>/dev/null || true
	printf 'name=pvm\nrc=%s\ncmd=process_vm_readv %s %s 32\n' "$rc" "$pid" "$addr" \
		> "$OUT/pvm.meta"

	kill "$pid" 2>/dev/null
	t1=$(date +%s)
	echo "    trace routes done secs=$((t1 - t0))"
}
trace_routes

# ------------------------------------------------------------- environment rows
{
	echo "== /dev/crash =="; ls -l /dev/crash 2>&1
	echo "== crash driver =="; find "/lib/modules/$KREL" -iname '*crash*' 2>/dev/null
	echo "== kexec =="; cat /sys/kernel/kexec_crash_loaded 2>&1
	echo "== cmdline =="; cat /proc/cmdline
	echo "== vmcore =="; ls -l /proc/vmcore 2>&1
	echo "== swap =="; cat /proc/swaps
	echo "== power states =="; cat /sys/power/state 2>&1
	echo "== STRICT_DEVMEM =="; grep -E 'CONFIG_STRICT_DEVMEM|CONFIG_IO_STRICT_DEVMEM' "/boot/config-$KREL" 2>&1
} > "$OUT/environment.txt" 2>&1

# compress last: it is the one vector that can stall a bulk dump.
# Capped at 1 GiB: on this kernel a full compressed dump wedges inside LiME's
# deflate/write loop under the sensor (see result.md).  The cap makes the
# write fail with EFBIG so the module init aborts instead of looping; the
# prefix is still the content measurement.
run_one lime_compress 1048576 \
	"insmod '$LIME' path='$OUT/lime_compress.lime' format=lime compress=1; rc=\$?; rmmod lime 2>/dev/null; exit \$rc"

cleanup_mods
dmesg -n 4
echo "done: $MODE"
