# S1.1 concealment experiment — 27 November 2026

**Question.** Does the opt-in `conceal=1` build close the live-surface
requirements (P-STL-1), and what remains?

**Method.** `tests/host/stealth_probe.sh` with `CONCEAL=1` on `df-proj`. The
module is loaded with `conceal=1`; it unlinks from the module list and removes
its sysfs directory. `rmmod` then fails; the VM is rebooted to unload. Run 1
(top-level files) had two module-print leaks; run 2 (`run2/`) fixed them.

## Result

| Surface | `conceal=1` | Evidence |
|---|---|---|
| `lsmod` / `/proc/modules` | **closed** | module absent from the unfiltered inventory |
| `/sys/module/tripwire_lkm` | **closed** | directory absent |
| Module's own `dmesg` and records | **closed** | no `tripwire:` line from the module |
| Process/thread (`ps`, `ps -eLf`, `pgrep`) | **closed** | unchanged vs control (P-STL-6) |
| `/proc/vmallocinfo` | not observed | root probe; allocator-dependent |
| **Kernel loader `dmesg`** | **open** | `tripwire_lkm: loading out-of-tree module taints kernel`; `module verification failed: signature and/or required key missing` |
| **`/proc/kallsyms`** | **open** | `ffffffffc0292010 T tw_init [tripwire_lkm]` |
| **kprobe list** | **open** | `copy_mc_to_kernel`, `do_init_module`, `kernel_sendmsg`, `kernel_write` |
| **taint** | **open** | `12288` |

## Findings

1. **`list_del_init` + `kobject_del` work for the list and sysfs.** The module
   disappears from `lsmod`, `/proc/modules` and `/sys/module`; the process and
   thread lists are unchanged.
2. **The kernel itself names the module.** The loader prints
   `tripwire_lkm: loading out-of-tree module taints kernel` and the signature
   warning. The module cannot suppress these; they are the kernel's own
   messages. It also cannot clear the 12288 taint.
3. **`/proc/kallsyms` still shows `tw_init [tripwire_lkm]` after the list
   unlink.** The survivor is the **ftrace section**, fed by `ftrace_mod_maps`:
   the module's own ftrace-based kprobes create that map when `do_init_module`
   frees the init text. The module section is empty; `mod_tree` is not the
   cause. This is S2 work (see `STEALTH-S2-RESEARCH-PLAN.md`).
4. **The kprobe list remains.** The probes are still registered on four
   vmlinux symbols; converting them to tracepoints (or removing them) is S1.2.
5. **The all-or-none gate declares the build visible.** Four ordinary surfaces
   remain open, so P-STL-2 does not permit a concealment claim.

## Assessment against the requirements

| ID | Status | Note |
|---|---|---|
| **P-STL-1** | **PARTIAL** | list, sysfs, module dmesg and process/thread close; kernel loader messages, kallsyms, kprobes and taint remain |
| **P-STL-2** | **PARTIAL** | build declared **visible**; report statement pending |
| **P-STL-3** | NOT TESTED | the concealed build cannot `rmmod`; a reboot is required; 10-cycle test pending |
| **P-STL-4** | PARTIAL | S0 + P-STL-6 + this probe; no 10-run S(B) matrix |
| **P-STL-5** | PARTIAL | residual list exists; report statement pending |
| **P-STL-6** | **MET** | no persistent process/thread |

**Good enough?** For S1.1: it proves the first two surfaces close, and it
identifies the hard residuals. For stealth as a whole: **no** — the kernel
loader names the module, kallsyms still exposes a symbol, the kprobes remain, and
the taint is permanent for the boot. The next work is S2 (ftrace map,
kprobes → tracepoints); the taint and kernel loader messages are documented
residuals, not closable by the module.

## Limits

- One boot per run; the concealed build is not unloadable without a reboot.
- Run 1 leaked the canary and open-hook lines; run 2 suppresses them. The
  visible build keeps the canary line for the fixture (`tw_quiet` guard).
- The kernel loader messages and taint are outside the module's control.
- The probe is control-relative; a kernel message that names the module is a
  pass-through, not a module print.


## Final run (`run2/`)

The final run was taken immediately after a reboot, so the ring had no prior
`tripwire:` records. It shows only the kernel loader messages
(`tripwire_lkm: loading out-of-tree module taints kernel` and the signature
warning); the module's own prints are absent. The `ps` and `pgrep` diffs are
empty; `ps -eLf` differs by one polkitd pool worker (normal thread-pool churn,
not a sensor thread). The three `lsmod` forms: the unfiltered inventory has no
`tripwire_lkm`; the acquisition-module form (`lime|avml`) does not detect it;
the name-targeted form is empty.
