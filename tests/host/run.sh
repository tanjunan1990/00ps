#!/usr/bin/env bash
# tests/host/run.sh — the P1 case matrix.
#
# Every case states what it expects BEFORE it looks, and asserts against the
# sensor's own record. Ground truth is the fixture's behaviour, never the
# alert: a case that expects no alert passes because the export happened, not
# because nothing ran.
#
# Run as root on the target host. Records `uname -r` in the summary, because
# every result in this project is kernel-specific.
#
# Four deviations from the plan's version of this file, each one a defect the
# plan could not have run correctly with. They are recorded here because this
# file is the artifact a reader will actually run:
#
#   1. block_modules=0 on every sensor load.  The parameter now defaults to 0
#      (poison-only), so a plain load would work; the explicit 0 keeps the
#      harness independent of the default.  Loads with block_modules=1 still
#      reject every later insmod, including this file's own fixture.
#
#   2. The canary address is read BEFORE the dmesg clear, once, at load.  The
#      plan cleared dmesg a second time and then read the address, so CANARY
#      came back empty and every positive case was skipped as unrunnable.
#
#   3. C1 expects owner=vmlinux, not owner=module:tw_fixture.  A kprobe's
#      regs->ip is the PROBED instruction, not the caller: it is inside
#      __kernel_write itself, which no module owns.  The plan's expectation
#      describes an unwind the sensor does not do, and its delay_s=5 remedy
#      does not change an answer that is decided by the probe's own address.
#      The test's job is to state what the sensor can actually report.
#
#   4. C4's boundary assertion keeps its assertion but loses the plan's reason.
#      The plan expected ordinary kernel writes not to reach the hook at all,
#      via a gate Task 6 does not have.  They reach it, or rather bulk
#      userspace writes do not call __kernel_write at all -- so the assertion
#      is still worth making, as a check that the hook is narrow rather than a
#      log of every write on the host.
#
#   5. loud=1 on every load.  The printk rate limiter is correct for a
#      deployment and wrong for a harness that counts records: a 7-byte-chunk
#      export spends the whole 10-per-5-seconds budget before the record the
#      case is waiting for is printed, which read as "the marker was not found"
#      when it had been found.  loud=1 is a test-only parameter.
#
# C9 is the containment case: the same export twice, once with the response
# off and once on, asserting that the marker is in the control's file and not
# in the deceived one.  Without the control, absence would only prove the
# fixture failed to export.
#
# C8 was replaced. The plan asserted owner=self never appears; owner is
# vmlinux at every P1 hook point, so that assertion could not fail for any
# reason connected to the self-check. What it tests here is the capability
# manifest -- a real property that breaks if the optional-hook accounting is
# wrong -- and the policy-layer self-check stays covered by the unit test
# test_self_is_never_acquisition in tests/test_policy.c.
set -u

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PASS=0; FAIL=0; SKIP=0

say()  { printf '\n=== %s\n' "$*"; }
ok()   { PASS=$((PASS+1)); printf '  ok   - %s\n' "$*"; }
bad()  { FAIL=$((FAIL+1)); printf '  FAIL - %s\n' "$*"; }
skip() { SKIP=$((SKIP+1)); printf '  skip - %s\n' "$*"; }

cleanup() {
	sudo rmmod tw_fixture 2>/dev/null
	sudo rmmod tripwire_lkm 2>/dev/null
}
trap cleanup EXIT

# Open each case with an empty dmesg AND a full rate-limit budget.
#
# pr_warn_ratelimited is one global budget of 10 lines per 5 seconds, and a
# chunked export (C6) spends it in a few milliseconds. Without this wait, a
# later case's record can be suppressed by an earlier case's volume, and the
# count below would read as "the ratelimiter had room for N" instead of "this
# case produced N records".
case_begin() { sleep 6; sudo dmesg -C; }

# Assert that the tripwire records exactly N blocks in which $2 appears.
expect_count() {
	local n="$1" pat="$2" desc="$3" got

	got=$(sudo dmesg | grep -c "tripwire:.*$pat")
	if [ "$got" -eq "$n" ]; then
		ok "$desc (found $got)"
	else
		bad "$desc (expected $n, found $got)"
		sudo dmesg | grep tripwire | tail -5 | sed 's/^/       /'
	fi
}

expect_absent() {
	local pat="$1" desc="$2"

	if sudo dmesg | grep -q "tripwire:.*$pat"; then
		bad "$desc"
		sudo dmesg | grep tripwire | tail -5 | sed 's/^/       /'
	else
		ok "$desc"
	fi
}

canary_addr() {
	sudo dmesg | grep -o 'canary planted at [0-9a-f]*' | tail -1 | awk '{print $4}'
}

load_sensor() {
	sudo insmod "$ROOT/tripwire_lkm.ko" block_modules=0 loud=1
}

printf 'tripwire P1 case matrix\nkernel: %s\nfixture: %s\n' \
	"$(uname -r)" "$(uname -v)"

# ------------------------------------------------------ session setup
cleanup
sudo dmesg -C
load_sensor || { bad "sensor load"; exit 1; }
# Read the canary now, before any case clears dmesg. It is random per load and
# is the only way the fixture can be pointed at host memory the sensor knows.
CANARY=$(canary_addr)
if [ -z "$CANARY" ]; then
	bad "no canary address in dmesg -- every positive case is unrunnable"
fi

# ---------------------------------------------------------------- C1
say "C1  init-time module capture — the requirement this stage exists for"
case_begin
if [ -z "$CANARY" ]; then
	skip "C1: no canary address"
else
	sudo insmod "$ROOT/tools/tw_fixture.ko" mode=0 ptr="0x$CANARY" len=4096 delay_s=0
	# confirmed=1 and content=present are produced ONLY by the canary match at
	# the export boundary; the open hook's context records are confirmed=0
	# content=absent, so these patterns isolate the export without being
	# inflated by background /proc opens from systemd-journal and sudo.
	expect_count 1 "confirmed=1" \
		"a module exporting host memory is confirmed, at the export hook"
	expect_count 1 "content=present" "the content signal fired"
	# The known limit, asserted rather than hoped past: Q1 names the code that
	# ran, which is the kernel's own export primitive. Naming the CALLING
	# module needs a stack unwind that P1 does not do (§5 records this as a
	# limit, not a guess). Asserting module:tw_fixture here would be asserting
	# a capability the sensor does not have.
	# Scope to the export record (boundary=1): every open-hook context record
	# is also owner=vmlinux, so an unscoped count matches background opens.
	expect_count 1 "boundary=1.*owner=vmlinux" \
		"attribution names the code that ran (the caller is not recoverable from regs->ip)"
	sudo rmmod tw_fixture
fi

# ---------------------------------------------------------------- C2
say "C2  delayed capture from a workqueue — attribution must not name the worker"
case_begin
if [ -z "$CANARY" ]; then
	skip "C2: no canary address"
else
	sudo insmod "$ROOT/tools/tw_fixture.ko" mode=0 ptr="0x$CANARY" len=4096 delay_s=5
	sleep 8
	expect_count 1 "confirmed=1" "delayed capture is confirmed"
	# task=kthread and auid=unset are asserted on the export record only
	# (boundary=1): background systemd-journal opens are also auid=unset, and
	# scoping keeps the assertion about the delayed export, not the host.
	expect_count 1 "boundary=1.*task=kthread" "the worker is recorded, not blamed"
	expect_count 1 "boundary=1.*auid=unset" "an unset auid is unknown, not zero"
	expect_absent   "task=user:.*kworker" "kworker is never presented as the actor"
	sudo rmmod tw_fixture
fi

# ---------------------------------------------------------------- C3
say "C3  negative — an export of non-memory through the same primitive"
case_begin
sudo insmod "$ROOT/tools/tw_fixture.ko" mode=1 len=65536 delay_s=0
# boundary=1 marks the export primitive being entered, and only the export hook
# sets it -- so it counts this one non-memory export, not the open-hook records
# (boundary=0) that ordinary /proc activity produces in the same window.
expect_count 1 "boundary=1" "the boundary is recorded as an attempt"
expect_count 1 "content=absent.*boundary=1" "and is positively recorded as content-free"
expect_absent  "confirmed=1" "an export of non-memory is never confirmed"
sudo rmmod tw_fixture

# ---------------------------------------------------------------- C4
say "C4  negative — ordinary kernel and userspace activity"
case_begin
for i in $(seq 1 200); do logger -t twtest "ordinary line $i"; done
dd if=/dev/zero of=/tmp/tw-bulk bs=1M count=10 status=none
sync; lsmod > /dev/null; cat /proc/meminfo > /dev/null
expect_absent "confirmed=1" "ordinary activity never confirms"
# Ten megabytes through write(2) produce no boundary record, because write(2)
# does not call __kernel_write -- that path is for writes the KERNEL makes to a
# file. The assertion is worth making anyway: it is the check that the hook is
# narrow (an export primitive) and not a log of every write on the host.
expect_count  0 "boundary=1" "bulk userspace I/O does not reach the export hook"
rm -f /tmp/tw-bulk

# ---------------------------------------------------------------- C5
say "C5  userspace acquisition — context only, never a confirmation"
case_begin
if [ ! -e /proc/kcore ]; then
	skip "C5: /proc/kcore absent (CONFIG_PROC_KCORE off) — cannot exercise the case"
else
	head -c 1000000 /proc/kcore > /dev/null 2>&1
	expect_absent "confirmed=1" "a userspace /proc/kcore read is not a kernel export"
	# The record carries no path, so a kcore open cannot be isolated from the
	# background /proc opens that are also owner=vmlinux. The property that is
	# both true and testable is that a userspace read never crosses the kernel
	# export boundary -- that is what separates acquisition-by-syscall from
	# acquisition-by-kernel-module, which is the whole point of this case.
	expect_absent "boundary=1" "a userspace read never reaches the kernel export boundary"
fi

# ---------------------------------------------------------------- C6
say "C6  chunked export — the canary split across many small writes"
case_begin
if [ -z "$CANARY" ]; then
	skip "C6: no canary address"
else
	sudo insmod "$ROOT/tools/tw_fixture.ko" mode=0 ptr="0x$CANARY" len=4096 \
		chunk=16 delay_s=0
	expect_count 1 "confirmed=1" "a canary split across 16-byte writes is still found"
	sudo rmmod tw_fixture
fi

# ---------------------------------------------------------------- C6b
say "C6b chunked export, shifted — the canary does not start at a chunk boundary"
# The case C6 cannot make: with pad=0 the marker begins at offset 0 of the
# export, so its start always coincides with a chunk boundary and only the
# alignment the truncating matcher tested is exercised. Eight filler bytes move
# it to offset 8, so the marker spans chunks 0-2 with its head 8 bytes into the
# first -- and the marker is only reassembled by searching every alignment of
# the joined window. This is the host-side reproduction of the false negative
# test_canary_split_at_a_non_boundary_alignment pins in the unit suite.
case_begin
if [ -z "$CANARY" ]; then
	skip "C6b: no canary address"
else
	sudo insmod "$ROOT/tools/tw_fixture.ko" mode=0 ptr="0x$CANARY" len=4096 \
		chunk=16 pad=8 delay_s=0
	expect_count 1 "confirmed=1" \
		"a canary whose start is not chunk-aligned is still found"
	sudo rmmod tw_fixture
fi

# ---------------------------------------------------------------- C7
say "C7  negative — a failed module load"
case_begin
sudo insmod /tmp/does-not-exist.ko 2>/dev/null
expect_absent "confirmed=1" "a failed load is not an acquisition"

# ---------------------------------------------------------------- C8
say "C8  capability manifest — the sensor reports what it actually armed"
sudo rmmod tripwire_lkm 2>/dev/null
case_begin
load_sensor || bad "sensor reload"
expect_count 1 "capability manifest" "the manifest is printed at load"
expect_count 1 "ARMED (kernel_write)" \
	"the export boundary reports as armed, which is the claim the rest of this file tests"
expect_absent "confirmed=1" "loading the sensor is not itself an acquisition"
sudo rmmod tripwire_lkm
expect_absent "confirmed=1" "unloading the sensor is not itself an acquisition"

# ---------------------------------------------------------------- C9
say "C9  containment — a confirmed export is rewritten, and the control is not"
# The control is the same export with the response switched off. Without it,
# "the marker is absent from the output" could mean the fixture never exported
# it. With it, the difference is the response and nothing else.
sudo rmmod tripwire_lkm 2>/dev/null
case_begin
load_sensor || bad "sensor reload"
CANARY2=$(canary_addr)
REAL=/var/tmp/tw-c9-real.bin
POIS=/var/tmp/tw-c9-poisoned.bin
rm -f "$REAL" "$POIS"

if [ -z "$CANARY2" ]; then
	skip "C9: no canary address"
elif [ ! -e /sys/module/tripwire_lkm/parameters/deceive ]; then
	skip "C9: this build has no deceive parameter"
else
	# Control: response off. The buffer reaches the file unmodified.
	echo 0 | sudo tee /sys/module/tripwire_lkm/parameters/deceive >/dev/null
	sudo insmod "$ROOT/tools/tw_fixture.ko" mode=0 ptr="0x$CANARY2" len=4096 \
		file="$REAL" delay_s=0
	sudo rmmod tw_fixture; sleep 1

	# Test: response on. Same export, same address, same length.
	echo 1 | sudo tee /sys/module/tripwire_lkm/parameters/deceive >/dev/null
	sudo insmod "$ROOT/tools/tw_fixture.ko" mode=0 ptr="0x$CANARY2" len=4096 \
		file="$POIS" delay_s=0
	sudo rmmod tw_fixture; sleep 1

	if [ -s "$REAL" ] && [ "$(stat -c %s "$REAL")" = 4096 ]; then
		ok "control export is full size ($(stat -c %s "$REAL") bytes)"
	else
		bad "control export missing or wrong size"
	fi
	if [ -s "$POIS" ] && [ "$(stat -c %s "$POIS")" = 4096 ]; then
		ok "deceived export keeps the requested size"
	else
		bad "deceived export missing or wrong size -- size is itself a tell"
	fi

	MARKER=$(od -An -v -tx1 -N32 "$REAL" | tr -d ' \n')
	REALHEX=$(od -An -v -tx1 "$REAL" | tr -d ' \n')
	POISHEX=$(od -An -v -tx1 "$POIS" | tr -d ' \n')

	case "$REALHEX" in
	*"$MARKER"*) ok "control contains the marker, so the export happened" ;;
	*)           bad "control does not contain the marker -- test invalid" ;;
	esac
	case "$POISHEX" in
	*"$MARKER"*) bad "deceived export still contains the marker" ;;
	*)           ok "deceived export does not contain the marker" ;;
	esac

	expect_count 1 "poisoned=4096" "the export record reports the rewritten bytes"
	expect_count 2 "confirmed=1" "both exports were confirmed before the response"
fi

rm -f "$REAL" "$POIS" 2>/dev/null

# ---------------------------------------------------------------- C10
say "C10 readv/preadv — the path response follows iovecs, not just read(2)"
# Two modes, because the window is applied differently. preadv carries an
# explicit offset, so a read at 1 MiB is past the 64 KiB window immediately.
# Sequential readv has no offset, so the first 64 KiB is kept and the second
# call must be junk -- two runs differ only in that tail if the hook works.
# The control is preadv with the window raised, compared against dd at the
# same offset: readv and read(2) must agree when nothing is rewritten.
READER=/var/tmp/tw_readv
if cc -O2 -o "$READER" "$ROOT/tests/host/tw_readv.c" 2>/dev/null && [ -x "$READER" ]; then
	KB=/sys/module/tripwire_lkm/parameters/keep_bytes
	OFFSET=1048576

	echo 100000000 | sudo tee "$KB" >/dev/null
	sudo "$READER" /var/tmp/rv-control "$OFFSET" || bad "control preadv failed"
	sudo dd if=/proc/kcore of=/var/tmp/rv-dd bs=4096 skip=256 count=2 status=none 2>/dev/null
	if cmp -s /var/tmp/rv-control /var/tmp/rv-dd; then
		ok "pass-through preadv returns the same bytes as read(2)"
	else
		bad "pass-through preadv disagrees with read(2) at the same offset"
	fi

	# Offset 0 is the ELF header, so the source is non-zero.  Offset 1 MiB
	# can be an all-zero page; the filler passes all-zero blocks through by
	# design (P-DEC), so two runs of a zero page are identical and cannot
	# distinguish poisoning from pass-through.
	echo 0 | sudo tee "$KB" >/dev/null

	sudo "$READER" /var/tmp/rv-1 0 || bad "poisoned preadv run 1 failed"
	sudo "$READER" /var/tmp/rv-2 0 || bad "poisoned preadv run 2 failed"
	if [ "$(stat -c %s /var/tmp/rv-1 2>/dev/null)" = 8192 ] &&
	   [ "$(stat -c %s /var/tmp/rv-2 2>/dev/null)" = 8192 ]; then
		ok "poisoned preadv keeps the requested size"
	else
		bad "poisoned preadv output missing or wrong size"
	fi
	if cmp -s /var/tmp/rv-1 /var/tmp/rv-2; then
		bad "two poisoned preadv runs returned identical bytes"
	else
		ok "two poisoned preadv runs differ, so the iovecs were rewritten"
	fi

	sudo "$READER" /var/tmp/rv-s1 -1 || bad "sequential readv run 1 failed"
	sudo "$READER" /var/tmp/rv-s2 -1 || bad "sequential readv run 2 failed"
	if [ "$(stat -c %s /var/tmp/rv-s1 2>/dev/null)" = 131072 ] &&
	   [ "$(stat -c %s /var/tmp/rv-s2 2>/dev/null)" = 131072 ]; then
		ok "sequential readv keeps the requested size"
	else
		bad "sequential readv output missing or wrong size"
	fi
	if cmp -s /var/tmp/rv-s1 /var/tmp/rv-s2; then
		bad "two sequential readv runs identical -- the post-window call was not rewritten"
	else
		ok "sequential readv differs across runs, so the second call was rewritten"
	fi

	expect_count 1 "read family: read pread64 readv" "the read family reports readv armed"

	sudo rm -f /var/tmp/rv-control /var/tmp/rv-dd /var/tmp/rv-1 /var/tmp/rv-2 /var/tmp/rv-s1 /var/tmp/rv-s2
else
	skip "C10: could not build the readv reader"
fi

# ----------------------------------------------------------------
cleanup
say "summary  kernel $(uname -r)"
printf '  passed %d, failed %d, skipped %d\n' "$PASS" "$FAIL" "$SKIP"
# A skipped case is not a pass. If nothing could be exercised, the run has not
# demonstrated anything, so it does not exit clean.
[ "$FAIL" -eq 0 ] && [ "$PASS" -gt 0 ]
