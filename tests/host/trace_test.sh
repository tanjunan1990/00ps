#!/usr/bin/env bash
# tests/host/trace_test.sh — verify ptrace PEEK and process_vm_readv containment.
#
# Ground truth first (sensor absent), then containment (sensor present).
# The secret is "PVM-TARGET-SECRET-8f3c1d" held by pvm_target. A reader that
# sees those bytes got real memory; absence means the route was poisoned.
set -u
HOSTDIR="$(cd "$(dirname "$0")" && pwd)"
SENSOR="$HOSTDIR/../../tripwire_lkm.ko"
SECRET="PVM-TARGET-SECRET-8f3c1d"
ADDR=""
PID=""

start_target() {
	pkill -f pvm_target 2>/dev/null
	sleep 0.3
	nohup "$HOSTDIR/pvm_target" > /tmp/trace_addr.txt 2>/dev/null &
	sleep 0.6
	ADDR="$(cat /tmp/trace_addr.txt)"
	PID="$(pgrep -n pvm_target)"
}

stop_target() {
	pkill -f pvm_target 2>/dev/null
}

peek_bytes() {
	# first 8 bytes read via ptrace PEEK (data-buffer form)
	sudo "$HOSTDIR/ptrace_peek" "$PID" "$ADDR" /tmp/trace_pt.out 2>/tmp/trace_pt.err
	xxd -p /tmp/trace_pt.out | tr -d '\n'
}

pvm_bytes() {
	sudo "$HOSTDIR/tw_pvm" "$PID" "$ADDR" 22 /tmp/trace_pvm.out 2>/tmp/trace_pvm.err
	cat /tmp/trace_pvm.out
}

echo "trace test: kernel $(uname -r)"
echo "secret=$SECRET"

echo "=== 1. control (sensor absent) ==="
sudo rmmod tripwire_lkm 2>/dev/null
start_target
PT=$(peek_bytes); PVM=$(pvm_bytes)
echo "ptrace first8: $PT"
echo "pvm bytes:     $PVM"
case "$PT$PVM" in
	*"PVM-TARGET"*) echo "control: REAL MEMORY READ (expected)";;
	*) echo "control: UNEXPECTED — fixtures did not read the secret";;
esac
stop_target

echo "=== 2. deployed (sensor present, deceive=1) ==="
sudo dmesg -C
sudo insmod "$SENSOR" loud=1
start_target
PT=$(peek_bytes); PVM=$(pvm_bytes)
echo "ptrace first8: $PT"
echo "pvm bytes:     $PVM"
stop_target

echo "--- sensor records ---"
sudo dmesg | grep -E "tripwire: (ptrace|process_vm_readv)" | tail -6

if printf '%s' "$PT$PVM" | grep -q "PVM-TARGET"; then
	echo "RESULT: LEAK — secret still present"
else
	echo "RESULT: CONTAINED — secret absent from both routes"
fi

echo "=== 3. deceive=0 (detect-only) ==="
sudo rmmod tripwire_lkm 2>/dev/null
sudo dmesg -C
sudo insmod "$SENSOR" deceive=0 loud=1
start_target
PT=$(peek_bytes); PVM=$(pvm_bytes)
echo "ptrace first8: $PT"
echo "pvm bytes:     $PVM"
stop_target
sudo dmesg | grep -E "tripwire: (ptrace|process_vm_readv)" | tail -2

if printf '%s' "$PT$PVM" | grep -q "PVM-TARGET"; then
	echo "RESULT: detect-only — real bytes leave (expected)"
else
	echo "RESULT: UNEXPECTED — detect-only should NOT poison"
fi

sudo rmmod tripwire_lkm 2>/dev/null
