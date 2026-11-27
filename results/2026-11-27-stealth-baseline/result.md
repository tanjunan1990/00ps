# Stealth baseline — visible build, 27 November 2026

**Question.** With the module loaded as shipped (no concealment), which analyst
probes expose it? This is the baseline against which any concealment measure
would be measured.

**Method.** VM `df-proj`, kernel `7.0.0-1014-gcp`. `insmod tripwire_lkm.ko loud=0`;
run the probe set as root; `rmmod`. Raw output in `analyst-view.txt`. No dumps
were taken; the probe run leaves no image.

## Result

| # | Probe | Result | Exposes |
|---|---|---|---|
| 1 | `lsmod` | `tripwire_lkm 86016 0` | name, size, refcount |
| 2 | `/proc/modules` | `tripwire_lkm 86016 0 - Live 0x0000000000000000 (OE)` | name, out-of-tree flag |
| 3 | `/sys/module/tripwire_lkm/parameters/` | 10 parameters incl. `deceive`, `plausible`, `block_modules`, `keep_bytes` | intent, controls |
| 4 | `dmesg` | manifest, canary line, open-hook line, records | name, canary, routes |
| 5 | `/proc/sys/kernel/tainted` | **12288** | out-of-tree + unsigned; sticky after `rmmod` |
| 6 | kprobe list | `copy_mc_to_kernel`, `do_init_module`, `kernel_sendmsg`, `kernel_write` | hook surface |
| 7 | `/proc/kallsyms` | `tw_scrub_register_get`, `poison_bump`, `tw_context_add`, … `[tripwire_lkm]` | module symbols |
| 8 | `modinfo` | “Kernel-space anti-acquisition tripwire…” | description, srcversion, unsigned |
| 9 | `/sys/module/tripwire_lkm/sections/` | `.bss`, `.call_sites`, … | loaded sections |
| 10 | `/proc/vmallocinfo` | no match observed | not a reliable surface here |
| 11 | disk | `tripwire_lkm.ko`, `.tripwire_lkm.ko.cmd` | build path, compile line |
| 12 | journal | same `tripwire:` lines as dmesg | persistent copy |

**11 of 12 probes expose the tool.** The visible build has `S(B_UNPRIV) = 0`,
`S(B_ROOT) ≈ 0`, `S(B_DISK) = 0`; `S(B_IMAGE)` fails separately because the
dump is structurally invalid; `S(B_OUT) = 0` by construction.

This is the intended state: `PROJECT-PLAN.md` P4 recorded a provisional no-go on
concealment (2026-11-16), and the module “deliberately does NOT hide itself.”
The baseline is the control for any future concealment branch.

## Limits

- One run, one boot; the probes are deterministic.
- `dmesg`/journal output depends on `dmesg_restrict` and journald configuration;
  this host allows both.
- `vmallocinfo` did not show the module in this run; it is listed as “not
  observed,” not “absent.”
- No timing measurement; the dump-time comparison is a separate, noisy test.
