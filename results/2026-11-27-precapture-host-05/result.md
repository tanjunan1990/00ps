# Pre-capture host run 05 — 27 November 2026

**Build.** `precapture=1`, `conceal=1`, `untaint=1`, message-blank filter
(filtered `dmesg`/`kmsg` records keep their timestamp and blank only the
message; `read`/`syslog` remove lines elsewhere; `pread64` blanks).

**Expected (before the run).** `B_PRE` 16/16 unless a surface fails; the
journal keeps the two loader records (`B_LOG` residual); `dmesg` may show the
loader records as timestamped empty messages, and the kprobe list as one space
because a fully filtered record cannot return 0 without triggering EOF.

**Observed.**

| Check | Result |
|---|---|
| `B_PRE` matrix | **16 pass, 0 fail** |
| module inventory / sysfs / parameters / sections | no marker |
| `/proc/kallsyms` | no `tripwire`/`tw_init`/`tw_exit` |
| kprobe list / vmalloc / `touched_functions` | no marker |
| `dmesg`, `klogctl(READ_ALL)`, `/dev/kmsg` | no marker |
| tainted | 0 |
| oops/BUG/WARNING | 0 |
| `journalctl -k -b 0` | **2 lines** — OOT and unsigned loader records |
| `/var/log/kern.log` | 155,668 historical `tripwire` lines (B_LOG residual) |
| `dmesg` blanks / zero-time lines | 0 / 38 (control 0 / 38) |
| kprobe list | `wc -l` 0, one space byte (`grep -c .` 1) |
| `dmesg` tail | two timestamped empty messages at the load time |

**Verdict.** `B_PRE` pass. Residuals that remain visible to a root analyst:
the journal's two loader lines, the two timestamped empty `dmesg` records, the
one-space kprobe list, and the historical `kern.log`. The journal is the
decisive `B_LOG` residual; the claim is `B_PRE` only, not "undetectable".

**Limits.** One run; the module unlinks itself, so `rmmod` fails and each repeat
needs a reboot. GCP serial/Cloud Logging is a `B_OUT` residual not measured
from inside the guest.
