#!/usr/bin/env bash
# phase1_value_min.sh -- minimal value-based targeting check (single page, one copy).
#   control  (module unloaded)              -> marker present in dump
#   deployed (redact=1 scrub=1 + value_register) -> marker absent (deceive), live gone (destroy)
set -u
REPO=/home/chomkleoo/vestige
LIME=/home/chomkleoo/LiME/src/lime-$(uname -r).ko
SENSOR="$REPO/tripwire_lkm.ko"
BASE=/var/tmp/phase1-value-min
RUN="$BASE/$(date +%Y-%m-%d-%H%M%S)"
mkdir -p "$RUN"
echo "RUN=$RUN" | tee "$RUN/run.out"

[ -f "$SENSOR" ] || { echo NO_SENSOR; exit 2; }
[ -f "$LIME" ] || { echo NO_LIME; exit 2; }

cat > "$RUN/vt.c" <<'EOF'
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>
int main(void) {
	unsigned char *p = mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
	if (p == (void*)-1) return 1;
	memset(p, 0xE7, 4096);
	{
		int fd = open("/proc/self/pagemap", O_RDONLY);
		unsigned long e = 0;
		if (fd >= 0) { pread(fd, &e, 8, ((unsigned long)p >> 12) * 8); close(fd); }
		printf("pfn=0x%lx\n", e & ((1UL<<55)-1));
	}
	for (;;) {
		printf("live=%s\n", (p[0]==0xE7 && p[1]==0xE7 && p[2]==0xE7 && p[3]==0xE7) ? "present" : "gone");
		fflush(stdout);
		sleep(1);
	}
}
EOF
cc -O2 -o "$RUN/vt" "$RUN/vt.c" || { echo COMPILE_FAIL; exit 2; }

HEX=$(python3 -c 'print("e7"*64)')

cmark() {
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

pkill -f '/var/tmp/phase1-value-min/.*/vt' 2>/dev/null || true
plant() { "$RUN/vt" > "$1" 2>&1 & local p=$!; for _ in $(seq 1 20); do grep -q 'live=' "$1" 2>/dev/null && break; sleep 0.5; done; echo "$p"; }
run_lime() { insmod "$LIME" path="$1" format=lime; local rc=$?; rmmod lime 2>/dev/null; echo "$rc"; }
cleanup() { rmmod lime 2>/dev/null; rmmod tripwire_lkm 2>/dev/null; pkill -f '/var/tmp/phase1-value-min/.*/vt' 2>/dev/null; true; }
dropcaches() { sync; echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true; }

# control
cleanup; dropcaches; dmesg -C 2>/dev/null || true
TPID=$(plant "$RUN/ctl.log")
RC=$(run_lime "$RUN/control.lime")
sleep 2; kill "$TPID" 2>/dev/null; wait "$TPID" 2>/dev/null
echo "CONTROL rc=$RC marker=$(cmark "$RUN/control.lime") live=$(grep '^live=' "$RUN/ctl.log" | tail -1)" | tee -a "$RUN/run.out"
grep '^pfn=' "$RUN/ctl.log" | head -1 | tee -a "$RUN/run.out"
rm -f "$RUN/control.lime"; dropcaches

# deployed
cleanup; dropcaches; dmesg -C 2>/dev/null || true
insmod "$SENSOR" block_modules=0 poison=1 deceive=1 plausible=1 redact=1 scrub=1 loud=0
echo "$HEX" > /sys/module/tripwire_lkm/parameters/value_register
dmesg | grep -o 'tripwire: value registered [0-9]* bytes' | tail -1 | tee -a "$RUN/run.out"
TPID=$(plant "$RUN/dep.log")
RC=$(run_lime "$RUN/deployed.lime")
sleep 3; kill "$TPID" 2>/dev/null; wait "$TPID" 2>/dev/null
dmesg > "$RUN/dep-dmesg.txt" 2>/dev/null
rmmod tripwire_lkm 2>/dev/null
echo "DEPLOYED rc=$RC marker=$(cmark "$RUN/deployed.lime") live=$(grep '^live=' "$RUN/dep.log" | tail -1)" | tee -a "$RUN/run.out"
grep '^pfn=' "$RUN/dep.log" | head -1 | tee -a "$RUN/run.out"
rm -f "$RUN/deployed.lime"

cleanup; dropcaches
echo "DONE $RUN" | tee -a "$RUN/run.out"
