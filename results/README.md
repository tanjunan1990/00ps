# Results — run artifacts

**Rule: no number goes in the report unless it traces to a directory here.**
If a claim cannot be regenerated from these directories, it is not a result.

Images (`.lime`, `.img`, `.raw`) are never committed — they are large and may
contain host data. They are recorded by path, size and SHA-256 in `hashes.txt`
and kept on the session host or an external volume.

---

## Layout

```
results/
  INDEX.md
  2026-11-15-7.0.0-1012-aws-ec2/
    env.txt                     # once per session
    P-LIME-DISK/
      01/  cmd.txt  dmesg.txt  result.md  hashes.txt  timing.txt
      02/  ...
    P-AVML/
    N-PS/
    ...
```

One directory per **run**, numbered from `01`. Never overwrite a run; a
re-run is a new number. A failed run stays exactly as it failed.

## Case IDs

| Prefix | Meaning | Examples |
|---|---|---|
| `P-` | positive: an acquisition that should be detected (and contained, if the route is a deception route) | `P-LIME-DISK`, `P-LIME-TCP`, `P-LIME-COMPRESS`, `P-AVML`, `P-DD-DEVMEM`, `P-KCORE-READ`, `P-GCORE`, `P-PVM-READV`, `P-FIXTURE-CANARY`, `P-SWEEP` |
| `N-` | negative: ordinary activity that must not confirm | `N-PS`, `N-TOP`, `N-APT`, `N-BACKUP`, `N-COMPILE`, `N-KEXEC`, `N-MODLOAD-FAIL` |
| `C-` | control: the same positive with the sensor disabled | `C-LIME-DISK` |

The control is not optional. Without `C-LIME-DISK` the containment claim is
correlation, not causation.

## Per-run files

| File | Content |
|---|---|
| `cmd.txt` | Every command, in order, copy-pasteable. No elisions, no "…". |
| `dmesg.txt` | The **full** dmesg for the run, not `tail`. |
| `result.md` | Expected (written **before** the run), observed, verdict `pass` / `fail` / `skip`, and a note on anything surprising. |
| `hashes.txt` | `sha256sum` and `stat -c %s` for every image the run produced. |
| `timing.txt` | Wall-clock start/end and the measured latency, if the case measures one. |

`env.txt`, once per session:

```sh
uname -a
head -3 /etc/os-release
nproc; free -h
cat /sys/kernel/security/lockdown 2>/dev/null
cat /proc/sys/kernel/tainted
git rev-parse HEAD
lsmod | grep -E 'tripwire|tw_fixture|lime'
modinfo tripwire_lkm.ko | grep -E 'vermagic|version'
```

Tool versions go in `env.txt` too: LiME commit, AVML release, `gdb` version for
`gcore`.

## Rules

1. **Expectations before observations.** `result.md` starts with the expected
   line copied from the matrix; the observed line is added after the run.
2. **Never delete a failed run.** A failure with a log is a result; a deleted
   failure is a gap that will be discovered.
3. **Do not hand-copy counts into the report.** Generate Table II from
   `INDEX.md` and the `result.md` verdicts. If they disagree, the table is
   wrong.
4. **Lab-only secrets.** The planted secret must be randomly generated for the
   session and contain no real data. It may be committed so the grep is
   reproducible; a real credential never may.
5. **Strip the host.** Remove public IPs, account names and hostnames from
   `cmd.txt` and `dmesg.txt` before committing, or record that the session was
   on a disposable instance.

## INDEX.md

`INDEX.md` is the single summary table. Its columns are the report's Table II:
case, tool, route, runs, detected, contained, p95 latency, notes. It is updated
at the end of a session, from the run directories, not during.

### What the two verdict columns mean

- **Detected** — a record exists for the attempt (an open, a refused call, or a
  trace-route hit), with attribution. It does **not** mean memory is proven to
  have left the host; only the export route can confirm that, with the canary.
- **Contained** — the collector's output did not contain the protected
  evidence. A tool that completes and writes a full-size dump of garbage is
  contained, and so is a tool whose call was refused. The column describes the
  evidence the examiner ends up with, not whether a dump file exists.

"Contained" is therefore the project's success condition, not a weaker
consolation for a failed block. See *Scope of prevention* in the top-level
`README.md` for the deception-first rationale.
