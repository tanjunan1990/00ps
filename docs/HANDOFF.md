# Session handoff — 00ps (volatile-tripwire POC)

> Plain-text state snapshot so work can resume from any session.
> Last updated: 2026-11-27 (main = `9ad9d66`).

## 1. What this project is

**00ps** is an academic **anti-forensics POC** (closed-lab testing only; not for
real-world use). It is a Linux **loadable kernel module** that detects live
volatile-memory acquisition and **poisons** the captured data so the analyst
gets a fake image instead of real memory.

**Threat model / scenario:** the operator runs 00ps on their own machine; if the
machine is seized and an examiner runs a memory-acquisition tool (LiME / AVML),
00ps silently falsifies the dump so incriminating runtime state is absent.

**Scope decisions (27 Nov):**
- Target tools: **AVML** (default `/proc/kcore`) and **LiME** (disk / TCP /
  `digest=`). gcore/ptrace/PVM are declared **out of phase** in
  `docs/REQUIREMENTS-POC.md`.
- 00ps is **packaged to start before any collector**, so "collector loaded
  before the sensor" is **OUT of scope** (see ordering, below).
- `/dev/mem` and `/dev/crash` are **deferred** (out of POC scope).
- eBPF (LEMON, emd) and ioctl (Linpmem) collectors are **recorded as gaps**,
  outside the AVML/LiME target.
- LiME `compress=1` full-run completion is an **open item owned by the friend**.
- Stealth is **not started yet** (plausible filler is the first, partial step).

## 2. Repository & host

- **Canonical remote:** `https://github.com/tanjunan1990/00ps.git` (renamed from
  `vestige.git`). Branch `main` (fast-forward only; never force-push).
- **Local (Mac) repo:** `~/Desktop/Repositories/vestige` — this is where work
  and commits happen. Has GitHub credentials via keychain.
- **Lab host:** GCP `df-proj` (asia-southeast1-a), IP `136.85.111.34`, kernel
  `7.0.0-1014-gcp`, 7 GB RAM, `CONFIG_STRICT_DEVMEM=y`, active serial console
  (`ttyS0`).
  - SSH: `ssh -i ~/forensics.pem -o IdentitiesOnly=yes chomkleoo@136.85.111.34`
  - Host repo: `~/vestige`, currently at `9ad9d66` (built, `make test` 64/64).
  - Host has **no GitHub auth** (repo is private). Sync method = **bundle**:
    ```sh
    # on Mac
    git pull && git bundle create /tmp/vestige.bundle main
    scp /tmp/vestige.bundle chomkleoo@136.85.111.34:/tmp/
    # on host
    cd ~/vestige && git pull /tmp/vestige.bundle main
    make clean && make -j4 && make -C tools -j4 && make test
    ```
  - A read-only **deploy key** is pending (repo owner must add it:
    `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDyTWlUxkFbp/endV0eCu040IETiOSf7hRjx4I0PTxrf chomkleoo`).
    Until then, use the bundle method.

## 3. What the code does (coverage map)

Hooked symbols in `tw_main.c`:
- **Userspace reads (path poison):** `open`, `__x64_sys_read`, `__x64_sys_pread64`,
  `__x64_sys_readv`, `__x64_sys_preadv`, `__x64_sys_preadv2`, `io_read`
  (io_uring).
- **Kernel-module export:** `kernel_write` (candidates `kernel_write` /
  `__kernel_write`), `kernel_sendmsg` (LiME TCP), `copy_mc_to_kernel`
  (page-copy rewrite, before LiME hashes/compresses).
- **Module load:** `do_init_module` / `load_module` (pre-arm; `block_modules=0`
  default = poison, not refuse).
- **Trace routes:** `__x64_sys_ptrace`, `__x64_sys_process_vm_readv`
  (`deceive=1` poisons; `block_traces=1` refuses).
- **Bypass guard:** `__x64_sys_mmap`, `__x64_sys_splice`,
  `__x64_sys_sendfile64`, `__x64_sys_copy_file_range` (`-EACCES`).
- **Not hooked:** `NETLINK_SOCK_DIAG` (network), `/proc/<pid>/stat|cmdline|...`
  poison (process metadata is detect-only), any eBPF/bpf path, `unlocked_ioctl`
  (Linpmem).

Parameters (`tw_main.c`):
`poison` (default 1), `keep_bytes` (65536, kcore header), `junk_random` (1),
`loud` (0), `plausible` (**default 1**), `scrub` (0), `scrub_register`
(write-only), `deceive` (1), `block_traces` (0), `block_modules` (0).

**Filler (`tw_fill.h`):** `plausible=1` keeps the zero map and replaces only
non-zero bytes with a mix — ~18% zero runs, 15% benign text, 27% kernel/user
pointers, 40% noise. NOT null bytes and NOT uniform random. `plausible=0` falls
back to `junk_random` (random) or zeros.

## 4. Status summary (patched vs open)

**Contained (memory acquisition, verified on host):**
- AVML (`/proc/kcore`) — secret 3→0, size equal.
- LiME disk / TCP / `digest=sha256` — full 8.59 GB junk; digest sidecar == image
  (page-copy rewrite happens before LiME hashes).
- gcore, ptrace PEEK, process_vm_readv — under `deceive=1` (declared out of
  phase scope, but working).
- `/dev/mem`/`/dev/fmem` — junked from byte 0 (fmem full; /dev/mem only 1 MiB
  due to STRICT_DEVMEM).

**Open items (the todo list):**
1. **Live-response coverage** — process metadata (`/proc/<pid>/stat|status|
   cmdline|environ|maps|fd`) is detect-only; `/proc/net/*` detect-only;
   `NETLINK_SOCK_DIAG` unhooked.
2. **Stealth / plausible dump** — PARTIAL. Done: plausible filler. Open tells:
   module in `lsmod`, `tripwire:` dmesg records, printed canary address, dump
   timing ~1.84×, per-page deflate tail, compressed size 0.881×, absent real
   kernel strings.
3. **Anti-removal / persistence** — `rmmod` removes it; reboot loses it; params
   are root-writable (`echo 0 > .../poison` disables it!). See §5.
4. **Selective targeting** — let the operator choose what to erase/hide.
5. **Secure-deletion countermeasure (disk)** — later, out of current scope.
6. **LiME `compress=1` full run** — OPEN, owned by the friend (26 Nov sweep
   recorded a wedge at ~8.0 GB; 27 Nov filler build measured completion; needs
   re-test).

**Out of scope (declared):** eBPF (LEMON/emd), ioctl (Linpmem), kdump,
hibernation/swap, DMA/hypervisor/cold boot, `/dev/mem` full run, `/dev/crash`.

## 5. Anti-removal fix (suggested, not yet implemented)

1. `__module_get(THIS_MODULE)` in init → `rmmod` fails "in use".
2. Params `0644` → `0444` (or a secret-gated setter) → blocks
   `echo 0 > /sys/module/tripwire_lkm/parameters/{poison,deceive,plausible}`.
3. kprobe on `__x64_sys_delete_module` → refuse `tripwire_lkm` even with
   `rmmod -f`/`O_TRUNC`.
4. Load from initramfs → persistence + ordering assumption in one step.
5. Concealment (hide from lsmod/sysfs/getdents) → later, with stealth.

## 6. Key files

- `tw_main.c` — mechanisms/hooks. `tw_policy.h` — all decisions (unit-tested).
  `tw_fill.h` — plausible filler. `tw_canary.c/.h`, `tw_attrib.c/.h` — support.
- `docs/REQUIREMENTS-POC.md` — **phase authority** (LiME+AVML scope, D1-D3
  decisions, P-CON/P-DEC status). `docs/PROJECT-MAP.md` — map.
  `docs/ROADMAP.md` — todo + brainstorm (this snapshot's source).
- `docs/USER-MANUAL.md`, `docs/RUNBOOK-HOST.md` — params + session procedure.
- `results/2026-11-26-live-vector-sweep/` — the live sweep of every vector.
  `results/2026-11-27-plausible-filler/`, `results/2026-11-27-source-scrub/` —
  friend's filler/scrub evidence.
- `tests/live/sweep.sh`, `ordering.sh`, `analyze.py` — the sweep harness.

## 7. Build & test

```sh
make && make -C tools -j4 && make test   # unit tests (64/64), no root needed
sudo insmod tripwire_lkm.ko              # load
sudo dmesg | tail -20                    # manifest
sudo bash tests/host/run.sh              # host matrix (root)
sudo rmmod tripwire_lkm                  # (only works while NOT self-pinned)
```

## 8. Next steps (suggested order)

1. Implement anti-removal §5 items 1–3 (small, unit-testable).
2. Stealth: silence `tripwire:` logs + hide canary address + module concealment.
3. Live-response: poison process metadata + hook sock_diag.
4. Re-test LiME `compress=1` (friend).
5. Selective targeting + disk countermeasure — later.

## 9. Uncommitted right now

- `docs/ROADMAP.md` (todo + brainstorm) — untracked, not pushed.
- `~$ps-stealth-posture-block-modules-0.docx` — Word lock file, **never commit**.
