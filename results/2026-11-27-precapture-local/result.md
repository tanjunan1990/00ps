# Pre-capture local verification — 27 November 2026

**Expected (written from the requirement before the run).**

- P-PRE-11: `make test` runs the policy tests and the new filter tests; all
  pass, including the no-marker byte-identical, blank-in-place, CRLF, final-line
  and split-line-limitation cases.
- Compile gate: the module compiles against x86_64 Linux headers (the lab is
  7.0.0-1014-gcp; this check uses the available 6.8 headers and is not a
  substitute for the host build).
- Requirements check: the P-PRE rows are unique, have legend statuses, are named
  by the probe, and the D5 section never claims "undetectable" unnegated.

**Observed.**

| Check | Result |
|---|---|
| `make test` | 65 policy + 57 filter assertions pass; 0 failures (`unit.txt`) |
| Filter safety cases | marker line blanked, length/newlines preserved, no-marker bytes unchanged, taint bits 12/13 cleared, other bits preserved |
| Docker compile | `CC [M] tw_main.o`, `tw_canary.o`, `tw_attrib.o`; `LD [M] tripwire_lkm.ko`; exit 0 against `6.8.0-151-generic` |
| `tools/check_requirements.py` | PASS (`requirements.txt`) |

**Verdict.** P-PRE-11 **pass** on the development host. The compile gate
**pass** for x86_64 syntax/API; it does **not** validate the 7.0 runtime, the
kprobe symbol set, or any host surface. P-PRE-1..10 and P-PRE-12 remain
`NOT TESTED` until the lab host run.

**Commands.**

```sh
make test
python3 tools/check_requirements.py
# compile check (Docker, amd64):
#   ubuntu:24.04 + linux-headers-generic (6.8.0-151-generic)
#   make -j4 KDIR=/usr/src/linux-headers-6.8.0-151-generic
```

**Limits.** macOS cannot load the module; Docker's kernel is the Docker Desktop
VM, not the lab kernel; the 6.8 headers are not the 7.0 target. No live surface
was measured here. `.ko` is a build artifact, not committed.
