#!/usr/bin/env bash
# phase1_value.sh -- value-based targeting: a real C2/drop-site service.
#   control  (module unloaded)            -> secret present in dump, live present
#   deployed (redact=1 scrub=1 + value_register) -> secret absent (deceive), live gone (destroy)
set -u
REPO=/home/chomkleoo/vestige
LIME=/home/chomkleoo/LiME/src/lime-$(uname -r).ko
SENSOR="$REPO/tripwire_lkm.ko"
SVC="$REPO/tests/host/c2_drop.py"
BASE=/var/tmp/phase1-value
RUN="$BASE/$(date +%Y-%m-%d-%H%M%S)"
mkdir -p "$RUN"
echo "RUN=$RUN" | tee "$RUN/run.out"

[ -f "$SENSOR" ] || { echo NO_SENSOR; exit 2; }
[ -f "$LIME" ] || { echo NO_LIME; exit 2; }

# The secret is kept as HEX so the harness's own copy survives the value-based
# live scrub; the raw bytes are decoded only transiently when counting the dump.
HEX=$(python3 -c 'print("C2-AUTH-TOKEN-8f3c1d7a2b5e4f0a8c6d2e1b3a5c7e9f".encode().hex())')
echo "secret_hex=$HEX len=$(( ${#HEX} / 2 ))" | tee -a "$RUN/run.out"

cmark() {  # count raw-secret occurrences in a dump, given the hex
  python3 - "$HEX" "$1" <<'PY'
import sys
m = bytes.fromhex(sys.argv[1])
c = 0
with open(sys.argv[2], 'rb') as f:
    for chunk in iter(lambda: f.read(1 << 20), b''):
        c += chunk.count(m)
print(c)
PY
}

pkill -f c2_drop.py 2>/dev/null || true
plant() { python3 "$SVC" > "$1" 2>&1 & local p=$!; for _ in $(seq 1 20); do grep -q 'secret=' "$1" 2>/dev/null && break; sleep 0.5; done; echo "$p"; }
run_lime() { insmod "$LIME" path="$1" format=lime; local rc=$?; rmmod lime 2>/dev/null; echo "$rc"; }
cleanup() { rmmod lime 2>/dev/null; rmmod tripwire_lkm 2>/dev/null; pkill -f c2_drop.py 2>/dev/null; true; }
dropcaches() { sync; echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true; }
banner() { grep -a -m1 -c 'Linux version' "$1" 2>/dev/null; }

# ---------- CONTROL (module unloaded) ----------
cleanup; dropcaches; dmesg -C 2>/dev/null || true
TPID=$(plant "$RUN/ctl.log")
RC=$(run_lime "$RUN/control.lime")
sleep 2; kill "$TPID" 2>/dev/null; wait "$TPID" 2>/dev/null
echo "CONTROL rc=$RC secret=$(cmark "$RUN/control.lime") live=$(grep '^secret=' "$RUN/ctl.log" | tail -1)" | tee -a "$RUN/run.out"
rm -f "$RUN/control.lime"; dropcaches

# ---------- DEPLOYED (redact=1 scrub=1 + value_register) ----------
cleanup; dropcaches; dmesg -C 2>/dev/null || true
insmod "$SENSOR" block_modules=0 poison=1 deceive=1 plausible=1 redact=1 scrub=1 loud=0
echo "$HEX" > /sys/module/tripwire_lkm/parameters/value_register
dmesg | grep -o 'tripwire: value registered [0-9]* bytes' | tail -1 | tee -a "$RUN/run.out"
TPID=$(plant "$RUN/dep.log")
RC=$(run_lime "$RUN/deployed.lime")
sleep 3; kill "$TPID" 2>/dev/null; wait "$TPID" 2>/dev/null
dmesg > "$RUN/dep-dmesg.txt" 2>/dev/null
rmmod tripwire_lkm 2>/dev/null
echo "DEPLOYED rc=$RC secret=$(cmark "$RUN/deployed.lime") banner=$(banner "$RUN/deployed.lime") live=$(grep '^secret=' "$RUN/dep.log" | tail -1)" | tee -a "$RUN/run.out"
grep -E 'scrub \[|copy_mc_to_kernel \[success\].*confirmed=1|pre-armed' "$RUN/dep-dmesg.txt" | tail -4 | tee -a "$RUN/run.out"
rm -f "$RUN/deployed.lime"

cleanup; dropcaches
echo "DONE $RUN" | tee -a "$RUN/run.out"
