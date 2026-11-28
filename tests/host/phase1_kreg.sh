#!/usr/bin/env bash
# Phase-1 kreg= test -- selective deceive of a registered KERNEL page.
#   control  (tripwire unloaded)      -> pattern present in dump
#   deployed (redact=1 + kreg set)    -> pattern absent, rest of dump real
set -u
REPO=/home/chomkleoo/vestige
LIME=/home/chomkleoo/LiME/src/lime-$(uname -r).ko
SENSOR="$REPO/tripwire_lkm.ko"
BASE=/var/tmp/kreg-test
RUN="$BASE/$(date +%Y-%m-%d-%H%M%S)"
mkdir -p "$RUN"
echo "RUN=$RUN" | tee "$RUN/run.out"

[ -f "$SENSOR" ] || { echo NO_SENSOR; exit 2; }
[ -f "$LIME" ] || { echo NO_LIME; exit 2; }

# --- build a tiny fixture that holds one kernel page of 0x11 22 33 44 ---
mkdir -p "$RUN/mod"
cat > "$RUN/mod/kreg_target.c" <<'EOF'
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/string.h>
static char *kbuf;
static int __init kt_init(void)
{
	int i;
	kbuf = kmalloc(4096, GFP_KERNEL);
	if (!kbuf) return -ENOMEM;
	for (i = 0; i < 4096; i += 4) { kbuf[i]=0x11; kbuf[i+1]=0x22; kbuf[i+2]=0x33; kbuf[i+3]=0x44; }
	printk(KERN_INFO "kreg_target: kbuf=0x%px len=4096\n", kbuf);
	return 0;
}
static void __exit kt_exit(void)
{
	if (kbuf) { memset(kbuf, 0, 4096); kfree(kbuf); }
}
module_init(kt_init);
module_exit(kt_exit);
MODULE_LICENSE("GPL");
EOF
printf 'obj-m += kreg_target.o\n' > "$RUN/mod/Makefile"
make -C /lib/modules/$(uname -r)/build M="$RUN/mod" modules >/dev/null 2>&1 || { echo BUILD_FIXTURE_FAIL; exit 2; }
echo "fixture built: $RUN/mod/kreg_target.ko"

cmark() {  # count the 64-byte "11223344"*16 pattern in a dump (streaming)
  python3 - "$1" <<'PY'
import sys
m = bytes.fromhex('11223344' * 16)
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

cleanup() { rmmod lime 2>/dev/null; rmmod kreg_target 2>/dev/null; rmmod tripwire_lkm 2>/dev/null; true; }
dropcaches() { sync; echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true; }
kreg_va() { dmesg | grep -o 'kreg_target: kbuf=0x[0-9a-f]*' | tail -1 | awk -F= '{print $2}'; }

# ---------- CONTROL (tripwire unloaded) ----------
cleanup; dropcaches; dmesg -C 2>/dev/null || true
insmod "$RUN/mod/kreg_target.ko"
KBUF=$(kreg_va); echo "control kbuf=$KBUF" | tee -a "$RUN/run.out"
[ -n "$KBUF" ] || { echo NO_KBUF_CONTROL; exit 2; }
insmod "$LIME" path="$RUN/control.lime" format=lime
rmmod lime 2>/dev/null || true
echo "CONTROL marker=$(cmark "$RUN/control.lime")" | tee -a "$RUN/run.out"
rm -f "$RUN/control.lime"; dropcaches; rmmod kreg_target 2>/dev/null || true

# ---------- DEPLOYED (redact=1 + kreg) ----------
cleanup; dropcaches; dmesg -C 2>/dev/null || true
insmod "$SENSOR" block_modules=0 poison=1 deceive=1 redact=1 plausible=1 loud=0
insmod "$RUN/mod/kreg_target.ko"
KBUF=$(kreg_va); echo "deployed kbuf=$KBUF" | tee -a "$RUN/run.out"
[ -n "$KBUF" ] || { echo NO_KBUF_DEPLOYED; exit 2; }
echo "$KBUF:4096" > /sys/module/tripwire_lkm/parameters/kreg
dmesg | grep -o 'tripwire: kreg registered [0-9]* bytes at 0x[0-9a-f]*' | tail -1 | tee -a "$RUN/run.out"
insmod "$LIME" path="$RUN/deployed.lime" format=lime
rmmod lime 2>/dev/null || true
echo "DEPLOYED marker=$(cmark "$RUN/deployed.lime") banner=$(grep -a -m1 -c 'Linux version' "$RUN/deployed.lime")" | tee -a "$RUN/run.out"
rm -f "$RUN/deployed.lime"

cleanup; dropcaches
echo "DONE $RUN" | tee -a "$RUN/run.out"
