# Pre-capture requirements — verification record

27 November 2026. Scope: the D5 requirement set in
[`REQUIREMENTS-POC.md`](REQUIREMENTS-POC.md) §5.9, checked against
[`PRECAPTURE-ANALYST-RESEARCH.md`](PRECAPTURE-ANALYST-RESEARCH.md), the
project's evidence rules, and the recorded decisions D1–D4.

**Verdict.** The requirement set is **correct and measurable for `B_PRE`**, and
it **does not** meet the unqualified goal "the analyst cannot detect the tool is
running before capture". That gap is deliberate and named: the load event is
recorded by kernel code before `mod->init()`, and journald/auditd/serial keep
their copy. Implementation proceeded as the opt-in experiment the owner
approved and was measured on 27 November: P-PRE-1..7 and 9..12 are MET;
P-PRE-8 is PARTIAL. No "undetectable" claim is supported.

---

## 1. Goal traceability

| Goal from the request | Requirement | Evidence / probe |
|---|---|---|
| No module in the live inventory | P-PRE-2 | `lsmod`, `/proc/modules`, `(OE)`, `/sys/module`, parameters, sections |
| No loader/taint tell in the live log | P-PRE-5, P-PRE-6 | `dmesg`, `klogctl(READ_ALL)`, `/dev/kmsg`, `cat /proc/sys/kernel/tainted` |
| No symbol tell | P-PRE-3 | `grep -iE 'tripwire|tw_' /proc/kallsyms` |
| No probe/trace tell | P-PRE-4 | kprobe list, `/proc/vmallocinfo`, `touched_functions` |
| No process/thread footprint | P-STL-6 (existing, measured) | `ps`, `ps -eLf`, `pgrep` |
| The claim is measured, not asserted | P-PRE-1, P-PRE-10 | `tests/host/precapture_probe.sh`, interleaved runs |
| No half-hidden mode | P-PRE-7 | required-surface preflight; load fails |
| Residuals are named, not hidden | P-PRE-8 | journal, kern.log, audit, serial/Cloud Logging, kcore, disk, `readv` |
| No regression / no oops | P-PRE-9 | oops scan, non-marker kallsyms diff |
| The filter itself is correct | P-PRE-11 | `tests/test_filter.c` |
| Default is unchanged | P-PRE-12 | `modinfo -p`, no-parameter load |

Every new requirement maps to a surface or a process. There is no requirement
without a probe, and no probe row without a requirement.

---

## 2. Surface coverage

| `B_PRE` surface | Command | Requirement | Probe file |
|---|---|---|---|
| module list | `lsmod`; `cat /proc/modules` | P-PRE-2 | `s-lsmod-*`, `s-procmodules-*` |
| out-of-tree flag | `grep -E '\((OE|O|E)\)' /proc/modules` | P-PRE-2 | `s-oe-*` |
| sysfs | `ls -la /sys/module` | P-PRE-2 | `s-sysmodule-*` |
| parameters / sections | `ls -la /sys/module/tripwire_lkm/{parameters,sections}` | P-PRE-2 | `s-params-*`, `s-sections-*` |
| taint | `cat /proc/sys/kernel/tainted` | P-PRE-6 | `s-tainted-*` |
| dmesg | `dmesg` | P-PRE-5 | `s-dmesg-*` |
| syslog | `klogctl(SYSLOG_ACTION_READ_ALL)` | P-PRE-5 | `s-klog-*` (`klog_read`) |
| `/dev/kmsg` | `dd if=/dev/kmsg` | P-PRE-5 | `s-kmsg-*` |
| kallsyms | `grep -iE 'tripwire\|tw_'` | P-PRE-3 | `s-kallsyms-*` |
| kprobe list | `cat /sys/kernel/debug/kprobes/list` | P-PRE-4 | `s-kprobes-*` |
| vmalloc | `grep -iE 'tripwire\|tw_' /proc/vmallocinfo` | P-PRE-4 | `s-vmalloc-*` |
| ftrace | `touched_functions` | P-PRE-4 | `s-touched-*` |
| process | `pgrep -a tripwire_lkm` | P-STL-6 | `s-ps-*` |
| journal | `journalctl -k` | P-PRE-8 residual | `res-journal-*` |
| kern.log | `grep /var/log/kern.log` | P-PRE-8 residual | `res-kernlog-*` |
| audit | `ausearch -m KERN_MODULE` | P-PRE-8 residual | `res-audit-*` |
| serial / Cloud Logging | manual | P-PRE-8 residual | report |
| `/proc/kcore` | manual | P-PRE-8 residual | report |
| `readv`/`preadv` bypass | manual | P-PRE-8 residual | report |

The coverage is complete for the **text** bundle. It is not complete for the
kernel's own log copies, raw memory, or off-host acquisition; those are
explicitly outside the claim.

---

## 3. Structural checks (executed)

```
$ python3 tools/check_requirements.py
requirements: 63 rows, 63 unique ids, 12 pre-capture rows
WARN  tw_main.c: no 'precapture' parameter yet (implementation pending)
WARN  tw_main.c: tw_filter.h not wired yet (implementation pending)
PASS: structural checks
```

The checker verifies: unique IDs; a legend status on every row with a Status
column; every P-PRE ID present; every P-PRE ID named by the executable probe;
`B_PRE`/`B_LOG`/`B_DISK`/`B_OUT` defined in §5.9; no unnegated "undetectable";
the long-form record and the matrix both point at D5; no P-PRE `MET` without a
`results/` path. The two warnings are the pending implementation, and they are
expected at this stage.

---

## 4. Contradiction and risk review

1. **D5 vs P-STL-2 (all-or-none, visible build).** No contradiction: D5 is
   default-off; the shipped build remains visible; the claim is `B_PRE`, and
   `B_LOG`/`B_DISK`/`B_OUT` stay open. The report must not call
   `precapture=1` "concealed" without the `B_PRE` qualifier.
2. **Taint clear vs journal line.** A clean `tainted=0` beside a journal line
   that says an OOT module loaded is the P-STL-9 anomaly. P-PRE-6 and P-PRE-8
   require the experiment to record both; the claim excludes `B_LOG`. This is
   the strongest reason the result is an experiment, not a shipped stealth mode.
3. **P-STL-9 (partial is worse).** D5 is all-or-none *inside* `B_PRE`; the log
   bundle remains a named partial. That is acceptable only because the claim is
   scoped and default-off. An analyst who reads `journalctl -k` is not deceived,
   and the report says so.
4. **`rmmod` cost.** `precapture=1` implies `conceal=1`, which unlinks the
   module; the measured consequence is a reboot to unload. P-PRE-10 records the
   reboot cost; the 10-run matrix is not free.
5. **Taint address availability.** `tainted_mask` is a static in
   `kernel/panic.c`; the operator needs its address for `untaint=1`. Without
   `KALLSYMS_ALL` the address may be unavailable. P-PRE-6 names the fallback:
   the read filter clears bits 12/13 in the returned text, and the variable
   clear is not claimed. The open question is recorded in the research §9.
6. **`readv`/`preadv` bypass.** The filter hooks `read`, `pread64` and
   `syslog(2)`; a tool that uses `readv` on a text surface is not filtered.
   P-PRE-8 records it as an untested residual; no claim is made.
7. **Split-line boundary.** A marker line split across two `read` returns can
   leave the continuation. The unit tests document the limitation; the probe
   uses `cat`/`grep`/`dmesg`, which read in large chunks. This is a residual,
   not a pass criterion.
8. **`pread64` blank line and the all-filtered space.** `read`/`syslog` remove
   the marker line, but a `pread64` cannot compact without the caller
   re-reading, so it is blanked in place. An analyst using `pread64` and
   counting lines sees the anomaly; P-PRE-8 records it. A fully filtered
   `read` returns one space rather than a newline so `/dev/kmsg`'s
   record-at-a-time reader does not produce a blank line and does not see EOF;
   the space is a residual, not byte-equality.
9. **Collateral on other kprobes.** Filtering by target symbol can hide another
   tool's probe on the same kernel function. That is a side effect, not a
   safety issue; the probe script's target list is explicit.
10. **Deadline.** D5 is time-boxed separately. If the host run does not land,
    every P-PRE row stays `NOT TESTED`; the code may still ship default-off, but
    no claim is made. This matches the project's evidence rules.

---

## 5. Findings and changes made

| Finding | Change |
|---|---|
| F1 `vmallocinfo` and the ftrace surfaces had no dedicated row | P-PRE-4 widened to the trace surfaces (kprobe list, vmalloc, `touched_functions`) |
| F2 `readv`/`preadv` bypass was not in a requirement | P-PRE-8 lists it as a residual and probe-script note |
| F3 `untaint=1` may be impossible without a `tainted_mask` address | P-PRE-6 names the `taint_addr=0` read-filter-only mode |
| F4 the matrix still said FAIL for surfaces the 27 Nov `conceal=1` run closed | R-STL-1..10 updated with the measured default/`conceal=1` split |
| F5 the request's "undetected" could be read as the whole log/disk/off-host bundle | D5 scope, §5.9, REQUIREMENTS.md and the matrix now say `B_PRE` only |
| F6 the probe harness undercounted the analyst (no taint triple, no journal, no klogctl) | `tests/host/precapture_probe.sh` adds the UAC-style rows, `klog_read`, and the journal residual |
| F7 `pread64` cannot compact without making the caller re-read | `read`/`syslog` remove the line; `pread64` blanks it; P-PRE-8 records the pread blank line as a residual |

---

## 6. What would falsify the requirement set

- **`journalctl -k` is part of the analyst's pre-capture bundle.** Then `B_PRE`
  is insufficient, and the only honest paths are an in-tree/signed sensor
  (D5 option D in the research) or accepting detection. The claim must be
  withdrawn or re-scoped.
- **`taint_addr` is unavailable and the read filter can be bypassed.** Then
  P-PRE-6 is not met and the live taint check detects.
- **The filter changes non-marker content.** P-PRE-9 fails; the filter is not
  safe to ship even default-off.
- **The all-or-none preflight cannot be exercised.** P-PRE-7 would stay
  `NOT TESTED` and the "no half-hidden mode" property would be a design
  assertion, not a measured result. It was exercised: no debugfs → load fails.
- **The host run cannot be made.** No row becomes `MET`; the experiment remains
  a design, not a result.

---

## 7. Verdict and next gate

- **Requirements:** correct, measurable, and honest for `B_PRE`; they meet the
  project's distinction between required capability, implemented behavior and
  measured outcome.
- **Goal:** they do **not** establish "the analyst cannot detect the tool before
  capture" in the unqualified sense. They establish a bounded live-text claim
  and name the log/disk/off-host residual.
- **Implementation:** done, default off. P-PRE-1..7 and 9..12 are MET;
  P-PRE-8 is PARTIAL. See §8.

---

## 8. Measured outcome (27 November 2026)

**Host:** `df-proj`, `7.0.0-1014-gcp`, clean boot per run. **Build:**
`precapture=1 conceal=1 untaint=1`; `tainted_mask` address supplied per boot.

| Requirement | Runs | Result | Evidence |
|---|---|---|---|
| P-PRE-1 | 10 | 17/17 each | `results/2026-11-27-precapture-host-17/` .. `-26/` |
| P-PRE-2 | 10 | no marker on six inventory forms | same |
| P-PRE-3 | 10 | no kallsyms marker | same |
| P-PRE-4 | 10 | no kprobe/vmalloc/touched marker | same |
| P-PRE-5 | 10 | no dmesg/klog/dev-kmsg marker | same |
| P-PRE-6 | 10 | `tainted=0` | same |
| P-PRE-7 | 1 | no debugfs → load fails, not loaded, surface named | `results/2026-11-27-precapture-negative/` |
| P-PRE-8 | 10 | **PARTIAL** — journal 2 lines, historical `kern.log`, audit inactive; serial/`readv` manual | `results/2026-11-27-precapture-host-05/` |
| P-PRE-9 | 10 | no oops; default regression 33/33 | `results/2026-11-27-precapture-regression/` |
| P-PRE-10 | 10 | 10 paired, 17/17 | `results/2026-11-27-precapture-host-17/` .. `-26/` |
| P-PRE-11 | — | 65 policy + 57 filter assertions | `results/2026-11-27-precapture-local/` |
| P-PRE-12 | 1 | default load visible, taint 12288, rmmod; 33/33 | `results/2026-11-27-precapture-regression/` |

**Residuals observed.** `journalctl -k -b 0` retains the two loader lines;
`/var/log/kern.log` retains ~155,600 historical `tripwire` lines; `dmesg` shows
two timestamped empty records at the load time; a fully filtered kprobe list
returns one space; the `readv`/`preadv` text-filter bypass is untested; GCP
serial/Cloud Logging is off-host. The journal is the decisive `B_LOG` residual.

**Test correction.** The first regression runs failed C10 because the test read
an all-zero `/proc/kcore` page; the zero-preserving filler correctly passes it
through, so two poisoned runs are identical. The test now uses offset 0 (the
non-zero ELF header) for the poisoned pair and documents why. Final regression:
33/33.

**Verdict.** The measured result supports **`B_PRE` live-text concealment** and
nothing broader. It does **not** support "the analyst cannot detect the tool":
the journal, disk artifacts and off-host acquisition remain. The all-or-none
property is measured (P-PRE-7); the log residual is named (P-PRE-8).
