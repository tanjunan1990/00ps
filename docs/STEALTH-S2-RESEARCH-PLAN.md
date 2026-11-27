# S2 stealth cycle — research, requirements and plan (27 November 2026)

**Scope.** The remaining stealth surfaces after S1.1 (`conceal=1` hides the module
list, sysfs, the module's own dmesg/records and the process/thread surface).
Question: can the `tw_init` kallsyms line, the kprobe list, the kernel loader
messages and the dump-side structures be closed?

## 1. Research findings

### F1. The `tw_init` kallsyms line is ftrace-sourced, not the module kallsyms

`/proc/kallsyms` is one seq_file of sections: core → modules → **ftrace** → bpf →
kprobe trampolines. After `list_del_init` the module section is empty; the
survivor `T tw_init [tripwire_lkm]` comes from `ftrace_mod_maps`
(`kernel/trace/ftrace.c`, l.7782), populated by `save_ftrace_mod_rec()` when
`do_init_module` frees the module's init text and `ftrace_ops_list` is non-empty.
The module's own ftrace-based kprobes (`CONFIG_KPROBES_ON_FTRACE`) make that list
non-empty, so the map is self-inflicted. The uppercase `T` and the one-line-only
output match this path; `get_ksymbol_mod()`/`module_get_kallsym()` walk the
`modules` list, not `mod_tree`.

### F2. Kprobes: 21 entries, not 4

The module registers 12 kprobes + 9 kretprobes (21 lines in
`/sys/kernel/debug/kprobes/list`); the earlier probe grepped only 4 target
symbols. All are `[FTRACE]`. Hiding a probe in place is not possible: the
dispatcher resolves the probe from `kprobe_table`, so unlinking the entry kills
the hook. `[__builtin__kprobes]` is for insn-slot pages only and does not apply.
`enabled_functions` and `touched_functions` also name the probed functions;
`touched_functions` persists after unregister.

**The best substitution is a module notifier:** `register_module_notifier`
(exported) fires `MODULE_STATE_COMING` for every load, with **zero** kprobe /
ftrace / tracefs footprint. It replaces the `do_init_module` kprobe (one fewer
probe) and keeps the pre-arm.

### F3. Loader messages, taint, journal, serial: not closable by the loaded module

`module_augment_kernel_taints()` prints the OOT/unsigned lines **before**
`do_init_module()` calls the module's `init`; the module cannot arm a hook first.
`tainted_mask` is static and `proc_taint()` only ORs bits; clearing it needs a
raw write (not worth the risk). `dmesg -C` only latches `clear_seq`; journald
reads `/dev/kmsg` with its own sequence and keeps a copy. On GCE, the serial
console/Cloud Logging retains the same line off-host. `mod->taints` also remains.

### F4. Dump vs live: the dump is the real artifact

The project’s analyst analyzes a **memory dump**, not the live `/proc`. The dump
contains the module’s text, name, `struct module`, kprobe table, ftrace map,
taint and the loader records in the ring. Any **live** read filter
(`/proc/kallsyms`, kprobe list, `/dev/kmsg`, `syslog`) changes only what a live
reader sees; it does **not** change the dump. Dump-side closure is the 7-source
cross-view problem (Nagy et al., 55/55 with module list, kset, mod_tree, vmap,
bug list, ftrace maps, memory carving); no published recipe closes it on ≥6.4.

## 2. Requirements

### P-STL-11 — hook substitution (module notifier) — **MET**

Replace the `do_init_module` kprobe with `register_module_notifier`. Acceptance:
the module’s probe count drops by one (21 → 20), no `do_init_module` line, the
pre-arm still fires on a LiME load, no oops. Residual: the notifier chain entry
in memory.

### P-STL-12 — ftrace-map neutralisation — **NOT TESTED**

The `tw_init` line is in `ftrace_mod_maps`. Options: zero the map’s
`funcs[i].name[0]` (needs the `ftrace_mod_maps` address, local struct layout,
delayed work after `do_init_module`; the map remains in memory), defer hook
arming (KoviD; ordering-dependent), or accept. Acceptance: `/proc/kallsyms` has
no `tw_init` line; residual: the map with `mod` pointer in a dump.

### P-STL-13 — live text-surface filter — **NOT TESTED**

Filter `/proc/kallsyms`, `/sys/kernel/debug/kprobes/list`, `/dev/kmsg` and
`syslog(2)` reads. Acceptance: the userland greps are empty. Residual: raw
`kprobe_table`, `/proc/kcore`, `crash`/`drgn`, journald copy, serial, strace
short reads; consistency tells (a symbol line for a module absent from `lsmod`).
Prior art: VoidLink, Singularity.

### P-STL-14 — dump-side and off-host non-goals — **MET (documented)**

Not claimable: the module text/name in the dump, the kprobe table, the ftrace
map, the taint, the printk ring, the journal copy, the GCE serial/Cloud Logging
retention, `/proc/kcore`, and `B_OUT` (hypervisor/DMA/kdump/cold boot).

## 3. Plan

| Stage | Work | Gate |
|---|---|---|
| S2.1 | Module notifier replaces `do_init_module` | **done: 20 probes, pre-arm fires, no oops** |
| S2.2 | `ftrace_map_addr` param + delayed work zeroes the map’s function names | `/proc/kallsyms` has no `tw_init`; no oops; map residual documented |
| S2.3 | Extend the read hook to the text surfaces; add the `syslog` return filter | userland greps empty; consistency tells documented |
| S2.4 | Dump verification: LiME dump, `grep -a` for `tw_init`/`tripwire_lkm` | the dump contains the module text/name regardless of live filters; recorded |

S2.2 and S2.3 are **staged**, not shipped: S2.2 needs the static `ftrace_mod_maps`
address (available in `/proc/kallsyms`, supplied via a module parameter), a local
struct layout, and a 2 s delayed work; S2.3 creates consistency tells and does not
affect the dump. The all-or-none gate remains: the build is declared **visible**.

## 4. Verification

- **P-STL-11:** `wc -l /sys/kernel/debug/kprobes/list` = 20; `grep
  do_init_module` = 0; loading LiME prints `kernel module loading: lime` and
  `out-of-tree module lime -- pre-armed`; 0 oops.
- **P-STL-12/13/14:** pending; the dump test is the acceptance for the residual.
  The current LiME module failed to load with “Unknown symbol in module” on the
  lab VM; the earlier dumps worked, so this is a lab build/version issue to
  resolve before the dump test.

## 5. Sources

- `kernel/kallsyms.c`, `kernel/module/kallsyms.c`, `kernel/module/main.c`,
  `kernel/trace/ftrace.c`, `kernel/kprobes.c`, `arch/x86/kernel/kprobes/ftrace.c`
  (7.0).
- Nagy et al., DFRWS US 2025 (55/55 across 7 sources);
  [paper](https://www.crysys.hu/~rnagy/publications/files/Nagy2025DFRWSUS.pdf).
- VoidLink/Singularity read filtering:
  [Sysdig](https://www.sysdig.com/blog/voidlink-threat-analysis-sysdig-discovers-c2-compiled-kernel-rootkits),
  [LWN](https://lwn.net/Articles/1054411/).
- Taint: [docs.kernel.org](https://docs.kernel.org/admin-guide/tainted-kernels.html);
  journald: [journald.conf(5)](https://www.freedesktop.org/software/systemd/man/latest/journald.conf.html);
  GCE serial: [GCP docs](https://cloud.google.com/compute/docs/troubleshooting/viewing-serial-port-output).
