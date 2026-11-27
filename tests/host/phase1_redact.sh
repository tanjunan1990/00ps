#!/usr/bin/env bash
# Phase-1 redact=1 evaluation -- LiME disk route, three-way contrast.
#   control (module unloaded) -> deadbeef marker present (one page), image real
#   redact=0 (whole-image)    -> marker absent, image fully synthetic
#   redact=1 (selective)      -> marker absent (registered page redacted),
#                                rest of image still real
#
# Run as root:  sudo bash tests/host/phase1_redact.sh
set -u

REPO=/home/chomkleoo/vestige
LIME=/home/chomkleoo/LiME/src/lime-$(uname -r).ko
SENSOR="$REPO/tripwire_lkm.ko"
BASE=/var/tmp/phase1-redact
RUN="$BASE/$(date +%Y-%m-%d-%H%M%S)"
mkdir -p "$RUN"
echo "RUN=$RUN" | tee "$RUN/run.out"

[ -f "$SENSOR" ] || { echo NO_SENSOR; exit 2; }
[ -f "$LIME" ] || { echo NO_LIME; exit 2; }
command -v python3 >/dev/null || { echo NO_PYTHON3; exit 2; }

pkill -f redact_target 2>/dev/null || true
cc -O2 -o "$REPO/tests/host/redact_target" "$REPO/tests/host/redact_target.c" || { echo COMPILE_FAIL; exit 2; }

plant() {  # plant <logfile> ; echoes pid
  "$REPO/tests/host/redact_target" > "$1" 2>&1 &
  local p=$!
  for _ in $(seq 1 20); do grep -q 'register=' "$1" 2>/dev/null && break; sleep 0.5; done
  echo "$p"
}

run_lime() {  # run_lime <out.lime> ; echoes rc
  insmod "$LIME" path="$1" format=lime digest=sha256
  local rc=$?
  rmmod lime 2>/dev/null || true
  echo "$rc"
}

cleanup() { rmmod lime 2>/dev/null || true; rmmod tripwire_lkm 2>/dev/null || true; }
dropcaches() { sync; echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true; }

# stream-count the 64-byte "deadbeef"*16 marker in a dump file
cmark() {
  python3 - "$1" <<'PY'
import sys
m = bytes.fromhex('deadbeef' * 16)
k = len(m) - 1
tail = b''; count = 0
with open(sys.argv[1], 'rb') as f:
    while True:
        c = f.read(1 << 20)
        if not c: break
        b = tail + c
        count += b.count(m)
        tail = b[-k:] if k else b''
print(count)
PY
}

cbanner() { grep -a -m1 -c 'Linux version' "$1" 2>/dev/null; }

# ---------- control (module unloaded) ----------
cleanup; dropcaches; dmesg -C 2>/dev/null || true
TPID=$(plant "$RUN/ctl-target.log")
sleep 1
RC=$(run_lime "$RUN/control.lime")
sleep 1; kill "$TPID" 2>/dev/null || true; wait "$TPID" 2>/dev/null || true
echo "CONTROL rc=$RC marker=$(cmark "$RUN/control.lime") banner=$(cbanner "$RUN/control.lime")" | tee -a "$RUN/run.out"
rm -f "$RUN/control.lime"; dropcaches

# ---------- redact=0 (whole-image) ----------
cleanup; dmesg -C 2>/dev/null || true
insmod "$SENSOR" block_modules=0 poison=1 deceive=1 redact=0 plausible=1 loud=0
TPID=$(plant "$RUN/whole-target.log")
grep -q 'register=ok' "$RUN/whole-target.log" || echo "WARN whole: no register=ok"
sleep 1
RC=$(run_lime "$RUN/redact0.lime")
sleep 1; kill "$TPID" 2>/dev/null || true; wait "$TPID" 2>/dev/null || true
dmesg > "$RUN/whole-dmesg.txt" 2>/dev/null
rmmod tripwire_lkm 2>/dev/null || true
echo "WHOLE(redact=0) rc=$RC marker=$(cmark "$RUN/redact0.lime") banner=$(cbanner "$RUN/redact0.lime")" | tee -a "$RUN/run.out"
rm -f "$RUN/redact0.lime"; dropcaches

# ---------- redact=1 (selective) ----------
cleanup; dmesg -n 1 2>/dev/null || true; dmesg -C 2>/dev/null || true
insmod "$SENSOR" block_modules=0 poison=1 deceive=1 redact=1 loud=0
echo "redact_param=$(cat /sys/module/tripwire_lkm/parameters/redact)" | tee -a "$RUN/run.out"
TPID=$(plant "$RUN/redact-target.log")
grep -q 'register=ok' "$RUN/redact-target.log" || echo "WARN redact: no register=ok"
grep -E 'addr=|register=' "$RUN/redact-target.log" | tee -a "$RUN/run.out"
sleep 1
RC=$(run_lime "$RUN/redact1.lime")
sleep 1; kill "$TPID" 2>/dev/null || true; wait "$TPID" 2>/dev/null || true
dmesg > "$RUN/redact-dmesg.txt" 2>/dev/null
dmesg -n 4 2>/dev/null || true
rmmod tripwire_lkm 2>/dev/null || true
echo "REDACT(redact=1) rc=$RC marker=$(cmark "$RUN/redact1.lime") banner=$(cbanner "$RUN/redact1.lime")" | tee -a "$RUN/run.out"
grep -E 'confirmed=1|scrub registered|pre-armed' "$RUN/redact-dmesg.txt" | tail -5 | tee -a "$RUN/run.out"

cleanup; dmesg -n 4 2>/dev/null || true
echo "DONE $RUN" | tee -a "$RUN/run.out"
