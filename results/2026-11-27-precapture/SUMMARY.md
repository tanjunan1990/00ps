# Pre-capture (D5) — measured summary, 27 November 2026

**Claim.** `B_PRE` live-text concealment only. The analyst's pre-capture text
checks return no sensor marker. The load event remains in the journal, on disk
and (potentially) off-host; that is a named residual, not a pass.

**Final build.** `precapture=1 conceal=1 untaint=1` on `df-proj`,
`7.0.0-1014-gcp`; 256 KiB filter buffer; `read`/`syslog` remove marker lines,
`pread64` blanks in place, `/dev/kmsg` keeps the record timestamp with a blank
message; `available_filter_functions` is filtered by the module tag.

## Ten final-build runs (17–26)

| Run | Dir | Result | Notes |
|---|---|---|---|
| 17 | `2026-11-27-precapture-host-17/` | 17/17 | raw files lost to tmpfs; `run.out` retained |
| 18 | `2026-11-27-precapture-host-18/` | 17/17 | |
| 19 | `2026-11-27-precapture-host-19/` | 17/17 | |
| 20 | `2026-11-27-precapture-host-20/` | 17/17 | |
| 21 | `2026-11-27-precapture-host-21/` | 17/17 | |
| 22 | `2026-11-27-precapture-host-22/` | 17/17 | |
| 23 | `2026-11-27-precapture-host-23/` | 17/17 | |
| 24 | `2026-11-27-precapture-host-24/` | 17/17 | |
| 25 | `2026-11-27-precapture-host-25/` | 17/17 | |
| 26 | `2026-11-27-precapture-host-26/` | 17/17 | final run |

**10/10 final-build runs: 17/17 each.** Earlier runs 05–16 (16/16) used the
same filter without `available_filter_functions`; 01 (blanking) and 02 (8 KiB
compaction) are retained as evidence of the blank-line tell and are not part of
the matrix.

## Residuals measured

| Residual | Observation | Where |
|---|---|---|
| `journalctl -k -b 0` | 2 loader lines (OOT + unsigned) | every run |
| `/var/log/kern.log` | ~155,600 historical `tripwire` lines | every run |
| `dmesg` | two timestamped empty records at load time | 05 onward |
| kprobe list | one space byte when every line is filtered | 05 onward |
| `available_filter_functions` | no `tripwire` tag after filtering | 17–26 |
| `ausearch -m KERN_MODULE` | 0 (auditd inactive) | every run |
| GCP serial / Cloud Logging | not measured from inside the guest | `B_OUT` |
| `/proc/kcore` | readable to root | `B_OUT` |
| disk `.ko` / build tree / history | not cleaned | `B_DISK` |
| `readv`/`preadv` text-filter bypass | untested | P-PRE-8 |

## Other gates

- **P-PRE-7 all-or-none:** with debugfs unmounted, `insmod` fails, the module is
  not loaded, and dmesg names `/sys/kernel/debug/kprobes/list (-2)` —
  `2026-11-27-precapture-negative/`.
- **P-PRE-11 filter unit tests:** 65 policy + 57 filter assertions pass —
  `2026-11-27-precapture-local/`.
- **P-PRE-12 default build:** visible, taint 12288, `rmmod` works; P1 host
  regression **33/33** — `2026-11-27-precapture-regression/`. The first
  regression runs failed C10 because the test read an all-zero `/proc/kcore`
  page; the zero-preserving filler passes it through. The test now uses offset 0
  and documents why.

## Honest verdict

`B_PRE` is measured and passes 10/10 on the final build. The tool is **not
undetectable**: a root analyst reading `journalctl -k`, the disk, `/proc/kcore`
or the hypervisor/serial console can still establish that an out-of-tree module
loaded. P-PRE-8 is PARTIAL for that reason. Never report this as "undetectable".
