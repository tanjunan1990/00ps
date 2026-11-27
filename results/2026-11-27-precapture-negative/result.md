# Pre-capture all-or-none negative test — 27 November 2026

**Expected.** With `precapture=1`, if the required kprobe-list surface cannot be
opened, the module must **refuse the load**, name the missing surface, and leave
no module behind. A partially concealed sensor is not allowed.

**Observed.**

```sh
sudo umount /sys/kernel/debug
sudo insmod tripwire_lkm.ko loud=0 precapture=1 conceal=1
# insmod: ERROR: could not insert module: Unknown symbol in module
# lsmod: no tripwire_lkm
# dmesg:
#   tripwire_lkm: loading out-of-tree module taints kernel.
#   tripwire_lkm: module verification failed: ...
#   tripwire: precapture: cannot open /sys/kernel/debug/kprobes/list (-2)
```

**Verdict.** **PASS** for P-PRE-7. The load failed, the module was not left
loaded, and the dmesg record names the missing surface. The generic `insmod`
error is the wrapper's message; the sensor's own `pr_err` is the actionable one.
Debugfs was remounted after the test.

**Limit.** This tests a missing path, not every required-surface failure; the
source preflight covers kallsyms, tainted and kprobes, and syslog registration
fails the same way.
