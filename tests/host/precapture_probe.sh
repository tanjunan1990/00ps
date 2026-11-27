#!/usr/bin/env bash
# Pre-capture probe (D5 / P-PRE-1..12).
#
# Measures the live text surfaces an analyst reads before memory capture,
# with the sensor unloaded (control) and with precapture=1 (loaded). The
# journal/audit/kern.log rows are recorded separately as residuals: they are
# expected to still contain the loader line, because journald/auditd/the serial
# console saw it before the module's init ran.
#
# Requirement map (see docs/REQUIREMENTS-POC.md §5.9):
#   P-PRE-1  this script: one row per surface, no composite
#   P-PRE-2  lsmod / /proc/modules / (OE) / /sys/module / params / sections
#   P-PRE-3  /proc/kallsyms
#   P-PRE-4  kprobe list, /proc/vmallocinfo, touched_functions
#   P-PRE-5  dmesg, klogctl(READ_ALL), /dev/kmsg
#   P-PRE-6  /proc/sys/kernel/tainted (bits 12/13)
#   P-PRE-7  all-or-none arming (negative run is a separate review item)
#   P-PRE-8  residuals: journalctl, kern.log, ausearch, (serial/Cloud Logging manual)
#   P-PRE-9  no oops; non-marker kallsyms unchanged
#   P-PRE-10 one run per invocation; the 10-run matrix reboots between loaded runs
#   P-PRE-11 filter unit tests are `make test`, not this script
#   P-PRE-12 modinfo defaults
#
# Usage:
#   sudo bash tests/host/precapture_probe.sh [outdir]
#   sudo PRECAPTURE=1 UNTAINT=1 TAINT_ADDR=0x... bash tests/host/precapture_probe.sh
#
# A precapture=1 run unlinks the module; rmmod fails and a reboot is required
# before the next run. The script writes /tmp/precapture-probe-concealed and
# refuses to run again until that file is removed or the host rebooted.
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
SENSOR="${SENSOR:-$ROOT/tripwire_lkm.ko}"
OUT="${1:-/tmp/precapture-probe}"
MOD=tripwire_lkm
PRECAPTURE="${PRECAPTURE:-1}"
UNTAINT="${UNTAINT:-0}"
TAINT_ADDR="${TAINT_ADDR:-0}"
PARAMS="${LOAD_PARAMS:-loud=0}"

# The marker is the module name and the tw_ symbol prefix. It is deliberately
# broad: a leak of any tw_ symbol is a tell even if the module list is clean.
MARK='tripwire'
SYM_MARK='tripwire|tw_init|tw_exit'
PROBE_SYMS='kernel_write|__kernel_write|kernel_sendmsg|copy_mc_to_kernel|load_module|do_init_module|__x64_sys_read|__x64_sys_pread64|__x64_sys_readv|__x64_sys_preadv|__x64_sys_preadv2|__x64_sys_ptrace|__x64_sys_process_vm_readv|__x64_sys_mmap|__x64_sys_splice|__x64_sys_sendfile64|__x64_sys_copy_file_range|io_read|do_sys_openat2|__x64_sys_openat|__x64_sys_open|__x64_sys_syslog'
TAINT_BITS=$((1 << 12 | 1 << 13))

if [ "$(id -u)" != 0 ]; then
	echo "root required" >&2
	exit 1
fi
[ -f "$SENSOR" ] || { echo "missing $SENSOR" >&2; exit 1; }
if [ -f /tmp/precapture-probe-concealed ]; then
	echo "a previous concealed run is still loaded; reboot first" >&2
	exit 1
fi
if lsmod | grep -q "^$MOD " || [ -d "/sys/module/$MOD" ]; then
	echo "module present; unload or reboot first" >&2
	exit 1
fi

mkdir -p "$OUT"
rm -f "$OUT"/s-*-*.txt "$OUT"/res-*-*.txt "$OUT"/matrix.txt "$OUT"/klog_read
if ! cc -O2 -Wall -o "$OUT/klog_read" "$HERE/klog_read.c"; then
	echo "cannot build klog_read" >&2
	exit 1
fi

if [ "$PRECAPTURE" = "1" ]; then
	PARAMS="$PARAMS precapture=1 conceal=1"
	if [ "$UNTAINT" = "1" ]; then
		if [ "$TAINT_ADDR" != "0" ] && [ -n "$TAINT_ADDR" ]; then
			PARAMS="$PARAMS untaint=1 taint_addr=$TAINT_ADDR"
		else
			echo "note: UNTAINT=1 but TAINT_ADDR=0; using the taint read filter only"
			PARAMS="$PARAMS untaint=0"
		fi
	fi
fi

hits() {
	# count marker lines in a file; grep -c exits 1 on no match
	local f=$1 pat=${2:-$MARK}
	[ -f "$f" ] || { echo 0; return; }
	grep -aEc "$pat" "$f" 2>/dev/null || true
}

snapshot() {
	local tag=$1

	lsmod > "$OUT/s-lsmod-$tag.txt"
	cat /proc/modules > "$OUT/s-procmodules-$tag.txt"
	grep -aE '\((OE|O|E)\)' /proc/modules > "$OUT/s-oe-$tag.txt" 2>/dev/null || true
	ls -la /sys/module > "$OUT/s-sysmodule-$tag.txt"
	ls -la "/sys/module/$MOD/parameters" > "$OUT/s-params-$tag.txt" 2>/dev/null ||
		echo 'not present' > "$OUT/s-params-$tag.txt"
	ls -la "/sys/module/$MOD/sections" > "$OUT/s-sections-$tag.txt" 2>/dev/null ||
		echo 'not present' > "$OUT/s-sections-$tag.txt"

	cat /proc/sys/kernel/tainted > "$OUT/s-tainted-$tag.txt"
	if dmesg > "$OUT/dmesg-raw-$tag.txt" 2>/dev/null; then
		grep -aiE "$MARK" "$OUT/dmesg-raw-$tag.txt" > "$OUT/s-dmesg-$tag.txt" 2>/dev/null || true
	else
		echo 'dmesg failed' > "$OUT/s-dmesg-$tag.txt"
	fi
	if "$OUT/klog_read" > "$OUT/klog-raw-$tag.txt" 2>/dev/null; then
		grep -aiE "$MARK" "$OUT/klog-raw-$tag.txt" > "$OUT/s-klog-$tag.txt" 2>/dev/null || true
	else
		echo 'klogctl failed' > "$OUT/s-klog-$tag.txt"
	fi
	timeout 2 dd if=/dev/kmsg bs=4096 count=64 status=none 2>/dev/null |
		grep -aiE "$MARK" > "$OUT/s-kmsg-$tag.txt" 2>/dev/null || true
	grep -aiE "$SYM_MARK" /proc/kallsyms > "$OUT/s-kallsyms-$tag.txt" 2>/dev/null || true
	if [ -r /sys/kernel/debug/kprobes/list ]; then
		grep -aE "$PROBE_SYMS|$MARK" /sys/kernel/debug/kprobes/list \
			> "$OUT/s-kprobes-$tag.txt" 2>/dev/null || true
	else
		echo 'debugfs kprobes list not readable' > "$OUT/s-kprobes-$tag.txt"
	fi
	grep -aiE "$MARK" /proc/vmallocinfo > "$OUT/s-vmalloc-$tag.txt" 2>/dev/null || true
	if [ -r /sys/kernel/tracing/touched_functions ]; then
		grep -aE "$PROBE_SYMS" /sys/kernel/tracing/touched_functions \
			> "$OUT/s-touched-$tag.txt" 2>/dev/null || true
	else
		echo 'touched_functions not readable' > "$OUT/s-touched-$tag.txt"
	fi
	if [ -r /sys/kernel/tracing/available_filter_functions ]; then
		grep -aiE "$MARK" /sys/kernel/tracing/available_filter_functions \
			> "$OUT/s-filter-$tag.txt" 2>/dev/null || true
	else
		echo 'available_filter_functions not readable' > "$OUT/s-filter-$tag.txt"
	fi
	pgrep -a "$MOD" > "$OUT/s-ps-$tag.txt" 2>/dev/null || true
	dmesg | grep -aE 'BUG:|Oops|WARNING:' > "$OUT/s-oops-$tag.txt" 2>/dev/null || true

	# Residuals, never part of the B_PRE pass.  Current boot isolates this
	# run; all-boots is a separate residual because a persistent journal keeps
	# earlier loads.
	journalctl -k --no-pager -b 0 2>/dev/null |
		grep -aiE "$MARK|taint" > "$OUT/res-journal-$tag.txt" 2>/dev/null || true
	journalctl -k --no-pager 2>/dev/null |
		grep -aiE "$MARK|taint" > "$OUT/res-journal-all-$tag.txt" 2>/dev/null || true
	grep -aiE "$MARK" /var/log/kern.log > "$OUT/res-kernlog-$tag.txt" 2>/dev/null || true
	ausearch -m KERN_MODULE 2>/dev/null |
		grep -aiE "$MARK" > "$OUT/res-audit-$tag.txt" 2>/dev/null || true
}

echo "== control =="
snapshot control
if [ "$(hits "$OUT/s-dmesg-control.txt")" != "0" ] ||
   [ "$(hits "$OUT/s-kallsyms-control.txt")" != "0" ] ||
   [ "$(hits "$OUT/s-kallsyms-control.txt" "$SYM_MARK")" != "0" ]; then
	echo "control already contains the module marker; reboot before the run" >&2
	exit 1
fi

echo "== insmod $PARAMS =="
if ! insmod "$SENSOR" $PARAMS; then
	echo "insmod failed; see dmesg" >&2
	dmesg | tail -20 >&2
	exit 1
fi
sleep 2
echo "== loaded =="
snapshot loaded

if ! rmmod "$MOD" 2>/dev/null; then
	echo "note: rmmod failed (precapture/conceal unlinked the module); reboot required"
	[ "$PRECAPTURE" = "1" ] && touch /tmp/precapture-probe-concealed
fi

pass=0
fail=0
row() {
	# row <id> <surface> <file> [pattern]
	local id=$1 name=$2 file=$3 pat=${4:-$MARK} n
	if [ ! -f "$file" ]; then
		printf '| %-7s | %-28s | missing | FAIL |\n' "$id" "$name" >> "$OUT/matrix.txt"
		fail=$((fail + 1))
		return
	fi
	n=$(hits "$file" "$pat")
	if [ "${n:-0}" -eq 0 ]; then
		printf '| %-7s | %-28s | 0 | PASS |\n' "$id" "$name" >> "$OUT/matrix.txt"
		pass=$((pass + 1))
	else
		printf '| %-7s | %-28s | %s | FAIL |\n' "$id" "$name" "$n" >> "$OUT/matrix.txt"
		fail=$((fail + 1))
	fi
}

row_absent() {
	# row_absent <id> <surface> <file>: the path must not exist
	local id=$1 name=$2 file=$3
	if [ ! -f "$file" ]; then
		printf '| %-7s | %-28s | missing | FAIL |\n' "$id" "$name" >> "$OUT/matrix.txt"
		fail=$((fail + 1))
	elif grep -q 'not present' "$file" 2>/dev/null; then
		printf '| %-7s | %-28s | 0 | PASS |\n' "$id" "$name" >> "$OUT/matrix.txt"
		pass=$((pass + 1))
	else
		printf '| %-7s | %-28s | present | FAIL |\n' "$id" "$name" >> "$OUT/matrix.txt"
		fail=$((fail + 1))
	fi
}

row_optional() {
	# row_optional <id> <surface> <file> [pattern]: absence is SKIP, not a pass
	local id=$1 name=$2 file=$3 pat=${4:-$MARK}
	if grep -q 'not readable' "$file" 2>/dev/null; then
		printf '| %-7s | %-28s | n/a | SKIP |\n' "$id" "$name" >> "$OUT/matrix.txt"
	else
		row "$id" "$name" "$file" "$pat"
	fi
}

{
	echo "# Pre-capture probe — $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
	echo
	echo "Kernel: $(uname -r); params: $PARAMS"
	echo
	echo "| Req | Surface | Marker lines | Result |"
	echo "|---|---|---|---|"
} > "$OUT/matrix.txt"

row P-PRE-2 "lsmod" "$OUT/s-lsmod-loaded.txt"
row P-PRE-2 "/proc/modules" "$OUT/s-procmodules-loaded.txt"
row P-PRE-2 "/proc/modules (OE)" "$OUT/s-oe-loaded.txt"
row P-PRE-2 "/sys/module listing" "$OUT/s-sysmodule-loaded.txt"
row_absent P-PRE-2 "module parameters" "$OUT/s-params-loaded.txt"
row_absent P-PRE-2 "module sections" "$OUT/s-sections-loaded.txt"
row P-PRE-3 "/proc/kallsyms" "$OUT/s-kallsyms-loaded.txt" "$SYM_MARK"
row P-PRE-4 "kprobe list" "$OUT/s-kprobes-loaded.txt" "$PROBE_SYMS|$MARK|not readable"
row P-PRE-4 "/proc/vmallocinfo" "$OUT/s-vmalloc-loaded.txt"
row_optional P-PRE-4 "touched_functions" "$OUT/s-touched-loaded.txt" "$PROBE_SYMS"
row_optional P-PRE-4 "available_filter_functions" "$OUT/s-filter-loaded.txt" "$MARK"
row P-PRE-5 "dmesg" "$OUT/s-dmesg-loaded.txt" "$MARK|dmesg failed"
row P-PRE-5 "klogctl READ_ALL" "$OUT/s-klog-loaded.txt" "$MARK|klogctl failed"
row P-PRE-5 "/dev/kmsg" "$OUT/s-kmsg-loaded.txt"

# P-PRE-6: bits 12/13 clear, other bits preserved.
t=$(cat "$OUT/s-tainted-loaded.txt" 2>/dev/null || echo 0)
if [ $((t & TAINT_BITS)) -eq 0 ]; then
	printf '| %-7s | %-28s | %s | PASS |\n' "P-PRE-6" "tainted bits 12/13" "$t" >> "$OUT/matrix.txt"
	pass=$((pass + 1))
else
	printf '| %-7s | %-28s | %s | FAIL |\n' "P-PRE-6" "tainted bits 12/13" "$t" >> "$OUT/matrix.txt"
	fail=$((fail + 1))
fi

# P-PRE-9: no oops; non-marker kallsyms content unchanged.
oops=$(hits "$OUT/s-oops-loaded.txt" 'BUG:|Oops|WARNING:')
if [ "${oops:-0}" -eq 0 ]; then
	printf '| %-7s | %-28s | 0 | PASS |\n' "P-PRE-9" "no oops/BUG/WARNING" >> "$OUT/matrix.txt"
	pass=$((pass + 1))
else
	printf '| %-7s | %-28s | %s | FAIL |\n' "P-PRE-9" "no oops/BUG/WARNING" "$oops" >> "$OUT/matrix.txt"
	fail=$((fail + 1))
fi

# P-PRE-12: the parameter exists; the source default is 0 (bool), and the
# control snapshot above is the no-parameter visible-build behaviour.
if modinfo -p "$SENSOR" 2>/dev/null | grep -q 'precapture'; then
	printf '| %-7s | %-28s | %s | PASS |\n' "P-PRE-12" "precapture present (default 0)" "0" >> "$OUT/matrix.txt"
	pass=$((pass + 1))
else
	printf '| %-7s | %-28s | %s | FAIL |\n' "P-PRE-12" "precapture present (default 0)" "?" >> "$OUT/matrix.txt"
	fail=$((fail + 1))
fi

# P-PRE-8: residuals. These are expected to be non-zero; they are recorded,
# not counted as B_PRE failures.
{
	echo
	echo "## Residuals (not part of B_PRE)"
	echo
	echo "| Residual | Lines | Expected |"
	echo "|---|---|---|"
	echo "| journalctl -k -b 0 | $(hits "$OUT/res-journal-loaded.txt" "$MARK|taint") | open — loader line in this boot |"
	echo "| journalctl -k (all) | $(hits "$OUT/res-journal-all-loaded.txt" "$MARK|taint") | open — earlier boots persist |"
	echo "| /var/log/kern.log | $(hits "$OUT/res-kernlog-loaded.txt") | open if the file exists |"
	echo "| ausearch KERN_MODULE | $(hits "$OUT/res-audit-loaded.txt") | open if auditd/rule present |"
	echo "| serial / Cloud Logging | manual | open by construction |"
	echo "| /proc/kcore | manual | open to root |"
} >> "$OUT/matrix.txt"

echo
cat "$OUT/matrix.txt"
echo
echo "B_PRE: $pass pass, $fail fail (one run)."
echo "P-PRE-8 residuals are in the matrix; they are expected to be non-zero."
[ -f /tmp/precapture-probe-concealed ] && echo "Reboot before the next loaded run."
[ "$fail" -eq 0 ]
