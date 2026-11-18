# Project instructions — volatile tripwire

## The repository

**Canonical remote: https://github.com/tanjunan1990/vestige.git**

`ja-poc/` is the working tree for it; `origin` is already configured. Work here,
commit here, and push to this repo — do not create another remote or a new
repo for this project.

Branch layout on the remote:

| Branch | Contents |
|---|---|
| `main` | The kernel module — the current version. This is the deliverable. |
| `userspace-v1.0.0` | The old userspace Python/eBPF tool (v1.0.0, 2026-09-22). Historical baseline; keep it, do not delete it. |
| `codex/partial-memory-detection` | Old feature branch; historical. |

Push ordinary commits to `main` (plain fast-forward). Never force-push `main`
and never delete the branches above. If a rewrite is genuinely needed, say so
first — the old userspace history only survives on `userspace-v1.0.0`.

Related local directories, both historical: `../code/` is an older clone of the
same remote; `../wf-new-poc/` is the archived v0.5 tree. Neither is the
deliverable.

## What this project is

A loadable Linux kernel module that detects volatile-memory acquisition,
attributes it, and (for the covered routes) contains it. `tw_main.c` observes,
`tw_policy.h` decides — all policy lives there and is unit-tested in user space.
Do not put a decision anywhere else.

## Build and run

The module builds only on x86_64 Linux with matching headers; macOS cannot
build it. On the target host:

```sh
make && make -C tools -j4 && make test   # unit tests need no root
sudo insmod tripwire_lkm.ko
sudo dmesg | tail -20                    # capability manifest
sudo bash tests/host/run.sh
sudo rmmod tripwire_lkm
```

`block_modules=0` is the default: the module poisons, it does not block. Pass
`block_modules=1` only when you want the overt "reject every later module load"
posture; it also rejects the test fixture. See `docs/RUNBOOK-HOST.md` for the full
session procedure and `docs/USER-MANUAL.md` for parameters and record fields.

## Evidence rules

Every report claim must map to a coverage row and a run under `results/`. If
there is no run, write it as future work. Never report a measurement that was
not made, and never fold "unreadable" or "not run" into a clean result.
