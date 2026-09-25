# Historical validation notes

> **Historical, marked 2026-09-25.** Measurements of the **obsolete userspace
> tool**, on EC2. They say nothing about the current kernel module. The one
> result that still drives the project is **LiME — NOT CAUGHT**, near the end of
> this file: that gap is what `REQUIREMENTS.md` calls the project's substance.

Preserved from the earlier project briefing during the 2026-09-20 source audit.
These are reported prior EC2 observations, **not measurements reproduced in the
2026-09-20 review**. No raw benchmark dataset or complete run configurations are
present in this checkout. Keep the original logs, commands, binary versions,
kernel version and configurations with the assignment if making these claims.

Interpretation corrections:

- An alert at 80.6% does not establish the final amount AVML captured; it is a
  snapshot when evaluated. The earlier conclusion that AVML skipped 19% is not
  established by that record alone.
- An open event is generated after successful open; asynchronous delivery and
  executable hashing mean the warning is not guaranteed to arrive before reads.
- The 390 ms synthetic read and roughly 9–11 second AVML runs are different
  workloads. Neither timing is a universal detection latency.
- “All four silent” cannot mean all tiers under an empty allowlist for programs
  opening kcore. The memory readers must be allowlisted, the early tier disabled,
  or the result limited to streaming/confirmed tiers. The saved prose does not
  supply enough configuration detail to settle which.
- A few silent examples do not establish a false-positive rate or zero false
  positives. Legitimate acquisition can satisfy every behavioral rule.
- The old flat-count results predate weighted scoring; current whole-machine
  memory hits carry weight 2.
- A full memory self-test can trigger independently of process/network lineage
  correlation. Inspect root IDs and evidence rather than treating any alert as
  proof that all helpers were correctly grouped.
- Proposed kernel-output monitoring remains unimplemented and unvalidated.
  The presence of observable output functions does not prove reliable detection.

The excerpts below preserve historical wording; use [PROJECT-BRIEFING.md](PROJECT-BRIEFING.md)
and [SOURCE-AUDIT.md](SOURCE-AUDIT.md) for current behavior.

---

## 9. What was actually tested, and what happened

All on a live Ubuntu EC2 instance, ~2 GiB RAM, kernel 6.17.0-1017-aws.

### AVML (Microsoft's memory acquisition tool) — CAUGHT

```
actor lineage : pid 44836  sudo ./avml acquire memory.lime
worked by     : pid 44837  avml    memory    405 event(s)
HIT memory:
    /proc/kcore   coverage 0.806  (1682567167 of 2086596608 bytes, 2 runs)
```

A real third-party tool, never referenced anywhere in the code, detected purely
by measurement.

**Important finding: it cleared the 0.80 threshold by 0.006.** AVML skipped
about 19% of memory. On a slightly different machine it could fall under the
line and be missed. This is the strongest available argument that the default
threshold is too tight, and it is the kind of thing only a test against a real
tool reveals.

### The built-in self-test — CAUGHT, all three categories

```
coverage 1.000  (2086596608 of 2086596608 bytes, 4 runs)
breadth 1.000   (124 of 124 processes, 124 deep)
network: 6 tables + 1 confirmed sock_diag dump
```

Three separate short-lived helper processes, all correctly attributed to the
single shell that launched them — confirming lineage attribution works.
Coverage of exactly 100% confirms the interval arithmetic is exact, including
across four discontinuous chunks read out of order.

### needrestart (via `apt install`) — FALSE POSITIVE under `--sensitive`

```
namespaces hit : process  (1 of 1 required)
actor lineage  : sudo apt install -y git build-essential linux-headers-...
worked by      : needrestart   process   900 event(s)
breadth 0.985  (133 of 135 processes), 133 deep
```

`needrestart` runs automatically after package installs to determine which
services need restarting. To do that it inspects every running process, reading
`exe`, `environ`, `cmdline`, `status`, `stat` and `cwd`.

That is **structurally indistinguishable from harvesting the process list.**
There is no behavioural way to tell them apart, because behaviourally they are
the same act. Only intent differs, and intent is not visible from the kernel.

Verified: silent under the default 2-of-3 rule, fires under `--sensitive`.

### LiME — NOT CAUGHT

LiME is a kernel module. It is loaded *into* the kernel and copies memory from
the inside, never using any of the four interfaces. Nothing passes the
observation point, so nothing is measured.

Verified separately: loading a kernel module and doing nothing else produces
**no report and no record at all**. The module load is noticed internally but
only ever surfaces as a footnote attached to a report that fired for some other
reason.

**However** — the machine retained three structural traces afterwards:

```
kernel tainted flag = 12288   (bit 12 = out-of-tree, bit 13 = unsigned)
lime still resident in the kernel
loaded from /home/ubuntu/LiME/src/lime-*.ko, not /lib/modules/
```

And LiME's own source uses `kernel_write` and `kernel_sendmsg` to emit the
dump — both of which are observable kernel functions. **The gap is closable**
(see section 11, item 3); the original assessment that it was structurally
impossible was wrong.

### AVML again, against the rare-door allowlist — CAUGHT EARLIER

With the allowlist empty, under **default settings**:

```
[EARLY WARNING] Something is reading this computer's memory
  Who:  program "avml" (PID 123209)
     running: /home/ubuntu/avml-test/avml
     started from an interactive shell session
  What: opened /proc/kcore, the direct window onto the computer's memory
  Why flagged: almost nothing on a normal computer opens this, and this
               program is not on the approved list
  Confidence:  high  (an early warning -- it may not have taken much yet)
```

This fired on the **open**, before AVML had read a single byte — and under the
default 2-of-3 rule, which previously missed AVML entirely.

Adding AVML to the allowlist (`volatile-tripwire --hash ./avml`) and repeating
it produced **zero early warnings**, while leaving it fully subject to the
completeness rule.

### The throttle, against real AVML

```
baseline:            9.19 seconds
with --throttle:    33.77 seconds        (3.7x slower)
```

Afterwards the throttle cgroup was **removed cleanly** with nothing left
capped.

Note the gap between this and the 24x measured on a synthetic pure-read loop.
The difference is honest and instructive: AVML also writes a 2 GB file to
disk, and a CPU quota does nothing about I/O. **You can only throttle the part
that is CPU-bound**, so the effect against a real tool is smaller than a
microbenchmark suggests.

### The shape rule, against real AVML — CAUGHT AT 3.25% INSTEAD OF 86%

Run 2026-09-18 on the same box. AVML was **added to the allowlist on purpose**,
so the rare-door flag stays quiet and the only thing that can speak is the new
shape rule.

| | Before | After |
|---|---|---|
| First record | none — AVML hit only memory, and memory alone did not fire | **in-progress tier at 0.106 s** |
| Memory taken at that point | — | **3.25%** (67,760,127 of 2,086,596,608 bytes) |
| What was observed | — | 2 unbroken runs, 638 MB/s, projecting 3.27 s to take all of it |
| Confirmed alert | missed entirely | fires at 11.1 s, 86.3% coverage, weight 2 |

Two separate things to notice.

The **in-progress record arrives 105× earlier** than the confirmed one — 0.106
seconds into the read rather than 11.1 seconds.

And the **confirmed alert now fires at all**, which it did not before. That is
the weighting change, not the shape rule: whole-machine memory is worth two, so
it reaches the threshold alone. Under the old flat count this exact run produced
nothing.

Under full default settings all three tiers fire in order: early at the open,
in-progress 102 ms later, confirmed 10.5 s after that.

### The false-positive checks — all four silent

| Case | What it did | Result |
|---|---|---|
| Scattered reader | 400 MB of kcore in random 1 MiB pokes — **6× more than the amount that flagged AVML** | silent |
| Slow sequential reader | 200 MB of kcore, contiguous, at ~5 MiB/s | silent |
| `ps aux` | broad routine process sweep | silent |
| `needrestart` | breadth 1.0, 115 deep pids | silent |

The scattered reader is the important one. It read **six times the volume** that
triggered the alert on AVML and stayed quiet, because volume is not what the
rule measures. That is the specificity claim demonstrated rather than argued —
detecting earlier did not come at the cost of more false alarms.

The `needrestart` check was verified not to be vacuous: the same run under
`--sensitive` fires with weight 1, which proves it did perform the full process
sweep and that the weighting is what keeps it silent at the default.

### The splice bypass — found to be real, then closed

Before this work, `splice()` could move memory out of a watched file descriptor
**without issuing a single `read()` syscall**, so the byte accounting saw
nothing and neither rule could speak. Demonstrated and then caught:

```
64 MiB spliced out of /proc/kcore, zero read() calls
caught by the in-progress tier in 41 ms, at 1.63 GB/s
```

`sendfile` and `copy_file_range` turned out **not** to be usable routes on this
kernel — `sendfile` returns `EOVERFLOW` at kcore's high file offsets and
`EINVAL` on `/dev/mem`. Their probes are kept because they share the same
accounting path and cost nothing, but only `splice` closed a hole that was
demonstrably open, and it is worth saying that rather than implying three.

### The key tension these tests expose

| | Categories touched | Default (2 of 3) | `--sensitive` (1 of 3) |
|---|---|---|---|
| AVML — real acquisition | memory only | missed | caught |
| needrestart — routine | process only | silent | false alarm |

Neither setting is right. They fail in opposite directions. This is not
fixable by adjusting a number — it requires treating the categories as having
different evidential weight.

**This is now fixed.** Weighting whole-machine memory at 2 resolves both rows
at once, and it was verified on the box: AVML fires under default settings,
`needrestart` stays silent under the same settings.

| | Categories touched | Old default | Old `--sensitive` | **New default** |
|---|---|---|---|---|
| AVML — real acquisition | memory only | missed | caught | **caught, at 3.25%** |
| needrestart — routine | process only | silent | false alarm | **silent** |

---

