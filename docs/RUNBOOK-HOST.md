# Host runbook — what a validation session must produce

Prepared 2026-11-03, before the P1 merge. Update the build and hook steps after
the merge; the preflight, the containment test and the artifacts list do not
change.

**Purpose.** A host session is expensive and easy to waste. This is the ordered
procedure that clears the four paused P1 tasks and produces the evidence the
report needs. If a step fails, stop and record the failure — a failed step that
is written down is a result; a session that improvises is a lost day.

**Target:** x86_64 Ubuntu, kernel `7.0.0-1012-aws`, root. Record the exact
`uname -r` in every artifact: every result in this project is kernel-specific.

---

## 0. Before touching anything

```sh
mkdir -p ~/tw-session/$(date +%F)
exec > >(tee -a ~/tw-session/$(date +%F)/session.log) 2>&1
set -x

uname -a
cat /etc/os-release | head -3
nproc; free -h; df -h /tmp
cat /proc/sys/kernel/tainted
```

Save `session.log`. Everything below is appended to it.

---

## 1. Preflight

```sh
# Headers for the running kernel
sudo apt-get update
sudo apt-get install -y "linux-headers-$(uname -r)" build-essential git

ls -d "/lib/modules/$(uname -r)/build"

# Config the sensor needs
for o in CONFIG_KPROBES CONFIG_KALLSYMS CONFIG_PROC_KCORE CONFIG_MODULES; do
  printf '%-18s ' "$o"; grep -E "^$o=" "/boot/config-$(uname -r)" || echo MISSING
done

# Lockdown. "integrity" (Ubuntu default) keeps kprobes and kcore;
# "confidentiality" denies them and the sensor cannot work.
cat /sys/kernel/security/lockdown 2>/dev/null || echo "no lockdown interface"

# Secure Boot: an unsigned module will not load if this is on.
mokutil --sb-state 2>/dev/null || echo "mokutil not installed"
```

### Symbol audit

For each name, record **kallsyms: yes/no** and **Module.symvers: yes/no**. A
symbol in kallsyms but not in `Module.symvers` is kprobe-able but not linkable;
a name in neither is not a symbol at all (`static inline`), which is not a gap.

```sh
SYMS="__kernel_write kernel_write kernel_sendmsg sprint_symbol \
      copy_from_kernel_nofault copy_mc_to_kernel copy_page \
      do_init_module load_module __x64_sys_read __x64_sys_pread64 \
      __x64_sys_readv __x64_sys_preadv __x64_sys_close __fput \
      __x64_sys_process_vm_readv"

for s in $SYMS; do
  k=$(grep -qw "$s" /proc/kallsyms && echo yes || echo no)
  m=$(grep -qw "$s" "/lib/modules/$(uname -r)/build/Module.symvers" 2>/dev/null \
      && echo yes || echo no)
  printf '%-28s kallsyms:%-3s symvers:%-3s\n' "$s" "$k" "$m"
done
```

The 2026-09-25 audit found `__module_address` unexported and
`kernel_sendmsg_locked` absent entirely. Re-run this on the day: the kernel may
have moved.

### Probe surface

```sh
sudo mount -t debugfs none /sys/kernel/debug 2>/dev/null
ls /sys/kernel/debug/kprobes/ 2>/dev/null
ls /sys/kernel/tracing/ 2>/dev/null | head
```

This file is also the concealment leak: `/sys/kernel/debug/kprobes/list`
shows every registered probe, including ours.

---

## 2. Build

```sh
cd <repo>
make clean
make            # the sensor
make -C tools   # the fixture
make test       # 51 policy tests, no kernel needed
```

Both `.ko` files must be present and `modinfo` must show the running vermagic.

---

## 3. Load

```sh
sudo dmesg -C
sudo insmod tripwire_lkm.ko
sudo dmesg | tail -20
```

`block_modules` defaults to `0`: the sensor poisons rather than blocking, so
the fixture and LiME can load. Passing `block_modules=1` restores the overt
posture that rejects every later `insmod` (including the fixture) and locks the
session out until `rmmod` or reboot; it is not needed for the normal session.

Expected in dmesg:

```
tripwire: canary planted at <addr> len 4096
tripwire: open hook armed on do_sys_openat2
tripwire: capability manifest -- export boundary (optional, ...): ARMED (kernel_write)
tripwire: loaded (...)
```

Record the canary address **now**, before any case clears dmesg:

```sh
sudo dmesg | grep -o 'canary planted at [0-9a-f]*' | tail -1 | awk '{print $4}'
```

---

## 4. The case matrix

```sh
sudo bash tests/host/run.sh 2>&1 | tee ~/tw-session/$(date +%F)/matrix.log
```

The script sleeps six seconds at the start of every case, past the printk
rate-limit interval; without that, one case's records suppress the next case's
and the matrix reads as "no record" instead of "no room to print".

Expect `owner=vmlinux` in C1/C2. A kprobe's `regs->ip` is the probed
instruction inside `kernel_write`, not the caller, so the calling module is
not recoverable without a stack unwind. The task field distinguishes `insmod`
from `kworker`, which is what the cases assert.

---

## 5. The containment test — the one that matters

This is the experiment the report's central claim rests on. It has a **control
run**, and without the control the result proves nothing.

Use a **disk-backed** path for the images (`df -T /tmp`): a dump written to
tmpfs consumes the RAM being dumped and changes the experiment.

Pass LiME's parameters as separate `key=value` arguments. On Ubuntu 26.04's
`insmod`, the older quoted single-string form fails with `Invalid parameters`;
verified on the target host.

### 5a. Control: no sensor

```sh
sudo rmmod tripwire_lkm 2>/dev/null   # sensor must be out
cd ~/LiME/src && sudo insmod lime.ko path=/tmp/control.lime format=lime
sudo rmmod lime

# Plant a secret that will be in RAM, then confirm it is in the control dump.
SECRET="TW-CONTROL-$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
printf '%s\n' "$SECRET" > /tmp/secret.txt
grep -a -c "$SECRET" /tmp/control.lime     # MUST be >= 1
echo "$SECRET" > ~/tw-session/$(date +%F)/secret.txt
```

### 5b. Test: sensor loaded

```sh
sudo insmod tripwire_lkm.ko
sudo dmesg | grep 'canary planted'

cd ~/LiME/src && sudo insmod lime.ko path=/tmp/poisoned.lime format=lime
sudo rmmod lime

ls -l /tmp/control.lime /tmp/poisoned.lime   # sizes must match closely
sha256sum /tmp/control.lime /tmp/poisoned.lime
grep -a -c "$SECRET" /tmp/poisoned.lime    # MUST be 0
```

Record both counts, both sizes, both `sha256sum`s. If the poisoned dump is
truncated, the size difference is itself a tell and the run is a failure even if
the secret is absent.

### 5c. The assertions

| Result | Meaning |
|---|---|
| control has the secret, poisoned does not, sizes match | the sensor contained the dump |
| both have it | the export path is not covered — record where |
| neither has it | the secret was not in RAM; the test is invalid, redo |
| poisoned is truncated or malformed | deception failed; size/format is the tell |

Also run LiME with `format=lime` and `format=raw`; `format` does not change the
write path; the page-copy rewrite now covers `compress=1` before deflate. The
current run and its evidence are in `results/2026-11-18-lime-compress/`. Earlier
notes described `compress=1` as a known gap because the canary and the secret
are compressed, so a content scan at the export boundary found nothing. The
copy-time rewrite replaces the page before deflate, where the canary is still
visible, and leaves the zlib stream and the digest consistent.

---

## 6. Negative cases

The host must remain usable. Run each and record that nothing broke:

```sh
ps aux >/dev/null; top -bn1 >/dev/null
sudo apt-get install -y --reinstall coreutils
tar czf /tmp/backup.tgz /etc >/dev/null
dd if=/dev/zero of=/tmp/bulk bs=1M count=64 2>/dev/null
```

The sensor must not fire `confirmed=1` on any of these, and `dmesg` must contain
no `BUG`, `WARNING`, `Oops` or stack trace.

---

## 7. Artifacts to bring back

- `session.log`, `matrix.log`
- `uname -a`, `/proc/sys/kernel/tainted`, `lsmod` before and after
- full `dmesg` for every case
- both LiME images, their sizes and hashes
- the secret, and the four grep counts
- the symbol-audit table from §1
- wall-clock timings: load, dump, unload

Commit the text artifacts under `results/<date>/`; keep the images out of git.

---

## 8. Cleanup

```sh
sudo rmmod lime 2>/dev/null
sudo rmmod tw_fixture 2>/dev/null
sudo rmmod tripwire_lkm 2>/dev/null
```

If `rmmod tripwire_lkm` reports "Module is in use", a poisoned fd outlived its
process; reboot. If `insmod` of anything fails with `-EPERM`, the sensor is
still loaded with `block_modules=1` — remove it, or reboot.

---

## 9. Troubleshooting

| Symptom | Likely cause | Check |
|---|---|---|
| `Unknown symbol ...` on insmod | symbol not exported on this kernel | §1 audit; the module must not link it |
| `Operation not permitted` | lockdown or Secure Boot | `/sys/kernel/security/lockdown`, `mokutil` |
| probe never fires | kprobes disabled or symbol inlined | `/sys/kernel/debug/kprobes/list`, symbol audit |
| no canary line | load failed before `tw_canary_init()` | full dmesg, not `tail -1` |
| fixture insmod returns `-EPERM` | sensor loaded with `block_modules=1` | reload without it (default is poisoning) |
| records missing in one case only | rate limit | the six-second wait in `run.sh` |
| `copy_from_kernel_nofault` unreadable | buffer not a kernel address | fixture `ptr=` parsing |
