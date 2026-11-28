#!/usr/bin/env bash
# phase1_user.sh <deceive|destroy> -- user-space secret test (LiME disk route).
#   deceive: redact=1           -> secret absent from dump, rest real, live intact
#   destroy: redact=1 scrub=1   -> secret absent from dump AND scrubbed from live RAM
set -u
MODE="${1:-deceive}"
REPO=/home/chomkleoo/vestige
LIME=/home/chomkleoo/LiME/src/lime-$(uname -r).ko
SENSOR="$REPO/tripwire_lkm.ko"
BASE=/var/tmp/phase1-user
RUN="$BASE/$(date +%Y-%m-%d-%H%M%S)"
mkdir -p "$RUN"
echo "RUN=$RUN MODE=$MODE" | tee "$RUN/run.out"

[ -f "$SENSOR" ] || { echo NO_SENSOR; exit 2; }
[ -f "$LIME" ] || { echo NO_LIME; exit 2; }

pkill -f redact_scrub_target 2>/dev/null || true
cc -O2 -o "$REPO/tests/host/redact_scrub_target" "$REPO/tests/host/redact_scrub_target.c" || { echo COMPILE_FAIL; exit 2; }

cpat() {  # count 64-byte runs of a byte in a dump file (streaming)
  python3 - "$1" "$2" <<'PY'
import sys
m = bytes.fromhex(sys.argv[1] * 64)
k = len(m) - 1
tail = b''; count = 0
with open(sys.argv[2], 'rb') as f:
    while True:
        c = f.read(1 << 20)
        if not c: break
        b = tail + c
        count += b.count(m)
        tail = b[-k:] if k else b''
print(count)
PY
}

plant() { "$REPO/tests/host/redact_scrub_target" > "$1" 2>&1 & local p=$!; for _ in $(seq 1 20); do grep -q 'register=' "$1" 2>/dev/null && break; sleep 0.5; done; echo "$p"; }
run_lime() { insmod "$LIME" path="$1" format=lime; local rc=$?; rmmod lime 2>/dev/null; echo "$rc"; }
cleanup() { rmmod lime 2>/dev/null; rmmod tripwire_lkm 2>/dev/null; pkill -f redact_scrub_target 2>/dev/null; true; }
dropcaches() { sync; echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true; }
banner() { grep -a -m1 -c 'Linux version' "$1" 2>/dev/null; }

PARAMS="redact=1 scrub=0"; [ "$MODE" = destroy ] && PARAMS="redact=1 scrub=1"

# ---------- CONTROL (module unloaded) ----------
cleanup; dropcaches; dmesg -C 2>/dev/null || true
TPID=$(plant "$RUN/ctl.log")
sleep 1
RC=$(run_lime "$RUN/control.lime")
sleep 2; kill "$TPID" 2>/dev/null; wait "$TPID" 2>/dev/null
echo "CONTROL rc=$RC secret=$(cpat 9a "$RUN/control.lime") decoy=$(cpat 1b "$RUN/control.lime") live=$(grep '^secret=' "$RUN/ctl.log" | tail -1)" | tee -a "$RUN/run.out"
rm -f "$RUN/control.lime"; dropcaches

# ---------- DEPLOYED ----------
cleanup; dropcaches; dmesg -C 2>/dev/null || true
insmod "$SENSOR" block_modules=0 poison=1 deceive=1 plausible=1 loud=0 $PARAMS
echo "params: redact=$(cat /sys/module/tripwire_lkm/parameters/redact) scrub=$(cat /sys/module/tripwire_lkm/parameters/scrub)" | tee -a "$RUN/run.out"
TPID=$(plant "$RUN/dep.log")
grep -q 'register=ok' "$RUN/dep.log" || echo "WARN no register=ok"
grep 'register=ok' "$RUN/dep.log" | tee -a "$RUN/run.out"
sleep 1
RC=$(run_lime "$RUN/deployed.lime")
sleep 3; kill "$TPID" 2>/dev/null; wait "$TPID" 2>/dev/null
dmesg > "$RUN/dep-dmesg.txt" 2>/dev/null
rmmod tripwire_lkm 2>/dev/null
echo "DEPLOYED rc=$RC secret=$(cpat 9a "$RUN/deployed.lime") decoy=$(cpat 1b "$RUN/deployed.lime") banner=$(banner "$RUN/deployed.lime") live=$(grep '^secret=' "$RUN/dep.log" | tail -1)" | tee -a "$RUN/run.out"
rm -f "$RUN/deployed.lime"
grep -E 'scrub \[|confirmed=1|pre-armed' "$RUN/dep-dmesg.txt" | tail -4 | tee -a "$RUN/run.out"

cleanup; dropcaches
echo "DONE $RUN" | tee -a "$RUN/run.out"
