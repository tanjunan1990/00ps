# Pre-capture host run 01 — 27 November 2026

**Expected (before the run).** On a clean boot with `precapture=1 conceal=1
untaint=1`, the `B_PRE` probe reports no marker on the module inventory,
kallsyms, kprobe list, vmalloc, dmesg/klogctl//dev/kmsg, taint and process
surfaces. The journal is expected to retain the kernel loader line; that is a
`B_LOG` residual, not a `B_PRE` failure.

**Observed.**

| Check | Result |
|---|---|
| `B_PRE` matrix | **16 pass, 0 fail** (`matrix.txt`) |
| `lsmod`, `/proc/modules`, `(OE)`, `/sys/module`, parameters, sections | no marker |
| `/proc/kallsyms` | no `tripwire`/`tw_init`/`tw_exit` |
| kprobe list / vmalloc / `touched_functions` | no marker |
| `dmesg`, `klogctl(READ_ALL)`, `/dev/kmsg` | no marker |
| tainted | 0 (variable cleared; read filter agrees) |
| process / oops | no sensor process; no oops/BUG/WARNING |
| `journalctl -k -b 0` | **1 line** — `tripwire_lkm: loading out-of-tree module taints kernel.` |
| `/var/log/kern.log` | 155,660 historical `tripwire` lines (prior sessions; B_LOG residual) |
| `ausearch -m KERN_MODULE` | 0 (auditd inactive) |

**Verdict.** `B_PRE` pass for this run, but the **pre-compaction build** left
blank/space lines where filtered lines were: `cat /sys/kernel/debug/kprobes/list`
returned 21 lines (spaces) instead of the control's 1, and `dmesg` showed two
blank lines. That is a line-count tell and the reason the build was changed to
**remove** lines on `read`/`syslog` and blank only on `pread64`. This run is
retained as evidence of the tell, not as the final build result.

**Limits.** One run, no repeat; the module unlinked itself, so `rmmod` fails
and a reboot is required. Host is GCP; serial/Cloud Logging is a `B_OUT`
residual not measured here. The journal line and the historical `kern.log` are
`B_LOG` residuals; the claim is `B_PRE` only.

**Commands.**

```sh
make -j4 && make -C tools -j4 && make test
sudo env PRECAPTURE=1 UNTAINT=1 TAINT_ADDR=0xffffffff950c4088 \
  bash tests/host/precapture_probe.sh /tmp/precapture-03
```
