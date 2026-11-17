# Prevention mode — does the acquisition actually fail?

**Date:** 2026-11-17.
**Tree:** `block_traces` added in this run (commit recorded below).
**Host:** `7.0.0-1014-gcp`, Ubuntu 26.04, 4 vCPU.
**Target string:** `PVM-TARGET-SECRET-8f3c1d`, in a `pvm_target` process.

## What "prevented" means here

A route is counted as prevented only when **both** hold:

1. the acquisition tool exits with an error, and
2. no output file (dump, core) is produced.

Anything that produces an output file — even one missing the secret — is
*contained*, not prevented. That distinction is the point of this run.

**Scope note, added after the proposal's wording was applied.** This run
measures the *blocking fallback* only. Under the project's deception-first
scope, a completed full-size dump with no recoverable evidence is also a
prevention success (see *Scope of prevention* in the top-level README). This
matrix answers the narrower question — can refusal mode make the tools fail —
and should be read that way, not as the project's definition of prevention.

## Matrix

| Route | Mode A: `poison=0` | Mode B: `poison=0 block_traces=1` |
|---|---|---|
| reader on `/proc/kcore` | exit 1, no file | exit 1, no file |
| `dd if=/dev/mem` | exit 1, no file | exit 1, no file |
| `process_vm_readv` | **exit 0, secret read** | exit 1, no file |
| `gcore` | **exit 0, core written** | exit 1, no core |
| control: `ps`, `/proc/self/status` | work | work |

Mode A is not prevention. Blocking the channel opens leaves two routes that
never open one: `process_vm_readv` read the 32-byte region and the secret was
in the output, and `gcore` fell back to `ptrace` and still reported success.

Mode B denies `ptrace` outright (not just PEEK: denying PEEK alone still let
`gcore` attach and synthesise a header-only core, which is an acquisition
tool telling its operator it succeeded). With both closed, all four tools
fail and none writes an output.

## What this does not claim

- **One run per row.** Existence, not a rate.
- **Four tools, two routes.** `io_uring` reads are not covered, and a channel
  fd that existed before the module loaded is not bound.
- **`block_traces` breaks every debugger and profiler** on the host. It is a
  separate switch for that reason, and the manual says so.
- **Root can still undo it**: `rmmod`, or rewriting the module parameters in
  `/sys/module/tripwire_lkm/parameters/`. Prevention here means "the
  acquisition tools fail as configured", not "no root can ever acquire".
- The mode-A `gcore` core did not contain the secret, but the tool reported
  success and wrote 2 MB of process state. That is why it is scored as not
  prevented.
