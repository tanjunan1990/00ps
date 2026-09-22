#!/usr/bin/env python3
"""volatile-tripwire -- behavioural detection of live volatile-data acquisition.

Run as root:   sudo python3 tripwire.py --foreground

Detects the structural act of acquisition -- systematic, near-complete,
read-only enumeration of a volatile namespace by a single actor in a short
window -- across three namespaces: physical memory, the running process set,
and network connection state.  It matches on BEHAVIOUR, never on tool names or
command lines, because in a real deployment you do not know what the examiner
will run.

The response is log-only and non-destructive.
"""

import argparse
import errno
import os
import re
import shutil
import signal
import sys
import time

# realpath, not abspath: abspath does not resolve symlinks, and the
# installed entry point is a symlink from /usr/local/bin.
HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)

from tripwire import __version__                   # noqa: E402
from tripwire import config as config_mod          # noqa: E402
from tripwire import response as response_mod      # noqa: E402
from tripwire.engine import Engine                 # noqa: E402
from tripwire.extents import MemoryExtents, human  # noqa: E402
from tripwire.identity import Allowlist, IdentityResolver  # noqa: E402
from tripwire.lineage import seed_bpf_map          # noqa: E402
from tripwire.throttle import CpuThrottle, NullThrottle, ThrottleUnavailable  # noqa: E402

BPF_SOURCE = os.path.join(HERE, "bpf", "probes.c")

# ksys_setsid is the modern in-kernel entry point; the others are fallbacks for
# older or differently-configured kernels.  See _attach_setsid().
SETSID_SYMBOLS = ("ksys_setsid", "__x64_sys_setsid", "sys_setsid")


# ---------------------------------------------------------------------------
# Prerequisites -- fail loudly, with the actual command to fix it
# ---------------------------------------------------------------------------

def require_root():
    if os.geteuid() != 0:
        die(
            "must run as root.\n"
            "  eBPF program loading, /proc/iomem and /proc/kcore all require it.\n"
            "  try:  sudo %s" % invocation()
        )


def import_bcc():
    try:
        from bcc import BPF                                     # noqa: F401
    except ImportError as exc:
        die(
            "could not import bcc (%s).\n"
            "\n"
            "  Install it on Ubuntu with:\n"
            "      sudo apt-get update\n"
            "      sudo apt-get install -y bpfcc-tools python3-bpfcc "
            "libbpfcc linux-headers-$(uname -r)\n"
            "\n"
            "  Note that python3-bpfcc installs into the SYSTEM python3. If you\n"
            "  are inside a virtualenv, either leave it or create it with\n"
            "  --system-site-packages." % exc
        )
    from bcc import BPF
    return BPF


def check_kernel_headers():
    release = os.uname().release
    build = "/lib/modules/%s/build" % release
    if os.path.isdir(build) or os.path.exists("/sys/kernel/btf/vmlinux"):
        return
    die(
        "no kernel headers and no BTF found.\n"
        "  looked for: %s\n"
        "              /sys/kernel/btf/vmlinux\n"
        "\n"
        "  bcc compiles its C at runtime and needs one of them. Install with:\n"
        "      sudo apt-get install -y linux-headers-%s\n"
        "\n"
        "  On EC2 with the AWS kernel flavour you may need:\n"
        "      sudo apt-get install -y linux-headers-aws" % (build, release)
    )


def invocation():
    """How to re-invoke this program, phrased the way the user actually ran it.

    Installed, that is the `volatile-tripwire` command on PATH; from a source
    checkout it is `python3 /path/to/tripwire.py`. Printing the wrong one in
    the banner sends people to a command that does not exist on their box.
    """
    argv0 = sys.argv[0] or ""
    name = os.path.basename(argv0)
    # sudo resolves the command and hands us an ABSOLUTE argv[0], so "does it
    # contain a slash" is not a usable test. Ask PATH instead, and confirm it
    # resolves to this very file before advertising it.
    if name and not name.endswith(".py"):
        found = shutil.which(name)
        if found and os.path.realpath(found) == os.path.realpath(__file__):
            return name
    return "python3 %s" % os.path.realpath(__file__)


def die(msg):
    sys.stderr.write("volatile-tripwire: FATAL: %s\n" % msg)
    sys.exit(1)


# ---------------------------------------------------------------------------
# BPF loading
# ---------------------------------------------------------------------------

TRACEFS_DIRS = ("/sys/kernel/tracing/events", "/sys/kernel/debug/tracing/events")


def tracepoint_exists(category, event):
    """Is this tracepoint present on the running kernel?

    Returns True if we cannot tell (tracefs not mounted), so an unreadable
    tracefs never causes us to silently drop probes that would have worked.
    """
    seen_any = False
    for base in TRACEFS_DIRS:
        if os.path.isdir(base):
            seen_any = True
            if os.path.isdir(os.path.join(base, category, event)):
                return True
    return not seen_any


def strip_probe(text, category, event):
    """Remove one TRACEPOINT_PROBE block from the source, braces and all.

    Needed because bcc loads every program in one go: a single tracepoint that
    does not exist on this kernel would otherwise fail the whole load. Syscall
    tracepoint availability varies (openat2 is 5.6+, plain open does not exist
    on some architectures), and losing one probe is much better than losing the
    sensor.
    """
    marker = "TRACEPOINT_PROBE(%s, %s)" % (category, event)
    start = text.find(marker)
    if start < 0:
        return text
    brace = text.find("{", start)
    if brace < 0:
        return text
    depth, i = 0, brace
    while i < len(text):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                break
        i += 1
    return text[:start] + text[i + 1:]


def prune_missing_probes(text):
    """Drop probes for tracepoints this kernel does not have.

    Returns (text, dropped_names).  The sched_* tracepoints are not pruned:
    they exist on every kernel we can run on, and losing lineage tracking would
    make every other signal meaningless rather than merely incomplete.
    """
    dropped = []
    for name in sorted(set(re.findall(r"TRACEPOINT_PROBE\(syscalls,\s*(\w+)\)", text))):
        if not tracepoint_exists("syscalls", name):
            text = strip_probe(text, "syscalls", name)
            dropped.append(name)
    return text, dropped


def load_bpf(BPF, verbose=False):
    with open(BPF_SOURCE) as fh:
        text = fh.read()

    # Exclude ourselves in the kernel rather than in userspace. The tool reads
    # /proc constantly (live pid counts, lineage seeding, cmdline capture); if
    # those reads were emitted as events the sensor would detect itself as a
    # process-set sweep on the very first tick.
    text = text.replace("SELF_TGID", str(os.getpid()))

    text, dropped = prune_missing_probes(text)

    # These warnings come from the KERNEL's own headers meeting a newer clang,
    # not from probes.c. Left on, they bury the one line that actually matters
    # when a compile fails. --verbose turns everything back on.
    cflags = [
        "-Wno-macro-redefined",
        "-Wno-tautological-compare",
        "-Wno-duplicate-decl-specifier",
        "-Wno-address-space",
        "-Wno-unknown-warning-option",
    ]
    if verbose:
        cflags = ["-Wno-macro-redefined"]
    try:
        bpf = BPF(text=text, cflags=cflags, debug=4 if verbose else 0)
    except Exception as exc:                                    # noqa: BLE001
        die(
            "failed to compile or load the eBPF programs:\n\n%s\n\n"
            "  This is usually missing kernel headers, a kernel without\n"
            "  CONFIG_FTRACE_SYSCALLS, or a bcc too old for this kernel.\n"
            "  Re-run with --verbose for the full compiler output." % exc
        )
    return bpf, dropped


def attach_setsid(bpf):
    """Attach the setsid kretprobe, tolerating a missing symbol.

    Without it, lineage roots are still correct for every process that existed
    at startup and for their descendants -- but a NEW session created later
    (a fresh SSH login, a daemonising collector) inherits its parent's root
    instead of starting its own, which merges distinct actors.  Degraded, not
    broken, so a missing symbol is a warning rather than a fatal error.
    """
    for sym in SETSID_SYMBOLS:
        try:
            bpf.attach_kretprobe(event=sym, fn_name="trace_setsid_ret")
            return sym
        except Exception:                                       # noqa: BLE001
            continue
    return None


# ---------------------------------------------------------------------------
# Startup banner
# ---------------------------------------------------------------------------

def banner(cfg, extents, args, setsid_sym, seeded, dropped,
           allowlist=None, throttle=None, throttle_error=None):
    line = "=" * 72
    out = [line, "  volatile-tripwire -- live volatile acquisition detector", line]

    out.append("")
    out.append("  LOGFILE: %s" % cfg.logfile)
    out.append("")
    out.append("      read it with:   sudo %s --tail" % invocation())
    out.append("      or raw JSONL:   sudo cat %s" % cfg.logfile)
    out.append("      or with jq:     sudo jq . %s" % cfg.logfile)
    out.append("")

    out.append("  memory extents")
    for entry in extents.summary():
        out.append("      %s" % entry)
    if extents.degraded:
        out.append("")
        out.append("  *** DEGRADED: %s" % extents.degraded_reason)
        out.append("  *** /proc/kcore coverage will be computed against total RAM with")
        out.append("  *** no sparse-region handling, and will OVER-report. Every other")
        out.append("  *** namespace is unaffected.")
    out.append("")

    out.append("  detection")
    out.append(
        "      trigger        : weight >= %d from 3 namespaces within %.0fs%s"
        % (
            cfg.trigger_namespaces_required,
            cfg.window_seconds,
            "   [--sensitive]" if cfg.trigger_namespaces_required == 1 else "",
        )
    )
    out.append("      memory         : coverage >= %.2f of a target's real extent"
               % cfg.memory_coverage_threshold)
    out.append("      memory sweep   : >= %d pids in >= %d target lineage groups,"
               % (cfg.memory_cross_process_min_pids, cfg.memory_cross_process_min_groups))
    out.append("                       >= %d bytes/pid and >= %d bytes total (successful reads)"
               % (cfg.memory_cross_process_min_bytes_per_pid, cfg.memory_cross_process_min_total_bytes))
    if cfg.memory_whole_machine_weight > 1:
        out.append("                       (a WHOLE-MACHINE target counts %d, so it"
                   % cfg.memory_whole_machine_weight)
        out.append("                        fires on its own; others count 1)")
    out.append(
        "      process        : breadth >= %.2f with a sensitive artifact, "
        "OR >= %d deep pids"
        % (cfg.process_breadth_threshold, cfg.process_deep_pids_threshold)
    )
    out.append("      network        : >= %d /proc/net tables, OR any sock_diag dump"
               % cfg.network_tables_threshold)
    out.append("")

    out.append("  in-progress detection (shape of the read, not the total)")
    if not cfg.enable_trajectory_tier:
        out.append("      trajectory     : DISABLED by config")
    else:
        out.append(
            "      trajectory     : >= %.0f MiB from a whole-machine target in <= %d run(s),"
            % (cfg.trajectory_floor_bytes / float(1 << 20), cfg.trajectory_max_runs))
        out.append(
            "                       at a rate that would take ALL of it within %.0fs"
            % cfg.trajectory_projection_seconds)
        out.append(
            "                       a gap of %.0fs ends the burst and resets the shape"
            % cfg.trajectory_gap_seconds)
    out.append("")

    out.append("  rare memory doors (/dev/mem, /dev/crash, /proc/kcore)")
    if not cfg.flag_unallowlisted_rare_door:
        out.append("      early flag     : DISABLED by config")
    elif allowlist is not None and len(allowlist):
        out.append("      allowlist      : %d program(s); anything else opening"
                   % len(allowlist))
        out.append("                       one of these is flagged at once")
        for entry in allowlist.entries[:6]:
            pinned = (entry["sha256"][:12] + "...") if entry["sha256"] else "NOT PINNED"
            out.append("                       %-44s %s" % (entry["path"], pinned))
        if allowlist.unpinned:
            out.append("      *** %d entry/entries have no sha256 -- a binary at that"
                       % len(allowlist.unpinned))
            out.append("      *** path will be trusted whatever its contents")
    else:
        out.append("      allowlist      : EMPTY -- every program opening one of")
        out.append("                       these is flagged. Use --hash to add one.")
    if throttle is not None and getattr(throttle, "enabled", False):
        out.append("      throttle       : ARMED -- unrecognised actors capped at")
        out.append("                       %.1f%% CPU for %.0fs (reversible)"
                   % (cfg.throttle_cpu_percent, cfg.throttle_duration_seconds))
    elif throttle_error:
        out.append("      throttle       : REQUESTED BUT UNAVAILABLE")
        out.append("                       %s" % throttle_error)
    else:
        out.append("      throttle       : off (log only). Enable with --throttle.")
    out.append("")

    out.append("  attribution")
    out.append("      lineage seeded : %d live pids -> session-leader roots" % seeded)
    if setsid_sym:
        out.append("      setsid probe   : attached to %s" % setsid_sym)
    else:
        out.append("      setsid probe   : NOT ATTACHED -- new sessions created from now")
        out.append("                       on will inherit their parent's lineage root")
    out.append("")

    if dropped:
        out.append("  *** these syscall tracepoints are absent on this kernel and their")
        out.append("  *** probes were dropped, so the paths they cover are NOT watched:")
        out.append("  ***   %s" % ", ".join(dropped))
        out.append("")

    out.append("  response       : log-only, non-destructive%s"
               % (" + stdout echo" if args.foreground else ""))
    out.append("")
    out.append(line)
    out.append("  watching. ctrl-c to stop.")
    out.append(line)
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Main loop
# ---------------------------------------------------------------------------

class Runner(object):
    def __init__(self, engine, args):
        self.engine = engine
        self.args = args
        self.running = True
        self.lost = 0
        # bpf_ktime_get_ns() is CLOCK_MONOTONIC. Convert to wall clock once so
        # every timestamp in the log is a real time an examiner can correlate.
        self.mono_to_wall = time.time() - time.clock_gettime(time.CLOCK_MONOTONIC)

    def on_event(self, _cpu, data, _size):
        e = self.bpf["events"].event(data)
        ts = e.ts / 1e9 + self.mono_to_wall
        self.engine.handle_event(
            ts=ts,
            evt_type=e.type,
            root_pid=e.root_pid,
            leaf_pid=e.leaf_pid,
            leaf_comm=e.comm.decode("utf-8", "replace"),
            target_pid=e.target_pid,
            target_root_pid=e.target_root_pid,
            leaf_tgid=e.leaf_tgid,
            arg32=e.arg32,
            off=e.off,
            length=e.len,
        )

    def on_lost(self, count):
        self.lost += count

    def stop(self, *_):
        self.running = False

    def reopen_logs(self, *_):
        """SIGHUP: reopen the logfile so logrotate can rotate under us."""
        reopen = getattr(self.engine.hook, "reopen", None)
        if reopen:
            reopen()

    def run(self, bpf):
        self.bpf = bpf
        bpf["events"].open_perf_buffer(
            self.on_event, page_cnt=256, lost_cb=self.on_lost
        )
        signal.signal(signal.SIGINT, self.stop)
        signal.signal(signal.SIGTERM, self.stop)
        signal.signal(signal.SIGHUP, self.reopen_logs)

        interval = self.engine.config.eval_interval_seconds
        next_tick = time.time() + interval
        while self.running:
            try:
                bpf.perf_buffer_poll(timeout=200)
            except KeyboardInterrupt:
                break
            except IOError as exc:
                if exc.errno == errno.EINTR:
                    continue
                raise
            now = time.time()
            if now >= next_tick:
                self.engine.tick(now)
                next_tick = now + interval
        return self.lost


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def parse_args(argv=None):
    p = argparse.ArgumentParser(
        prog="tripwire.py",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("-c", "--config", metavar="PATH",
                   help="JSON config file (see tripwire.conf.example)")
    p.add_argument("-l", "--logfile", metavar="PATH",
                   help="where to append event records "
                        "(default: %s)" % config_mod.DEFAULTS["logfile"])
    p.add_argument("-w", "--window", type=float, metavar="SECONDS",
                   help="sliding burst window (default: %s)"
                        % config_mod.DEFAULTS["window_seconds"])
    p.add_argument("--sensitive", action="store_true",
                   help="fire on a SINGLE namespace hit instead of 2 of 3")
    p.add_argument("-f", "--foreground", action="store_true",
                   help="also echo fires to stdout (the tool never daemonises;"
                        " this only adds the echo)")
    p.add_argument("--tail", action="store_true",
                   help="pretty-print the logfile and exit")
    p.add_argument("--show-extents", action="store_true",
                   help="print the computed memory extents and exit "
                        "(no eBPF loading; useful for checking the kcore maths)")
    p.add_argument("--show-config", action="store_true",
                   help="print the effective config with rationale and exit")
    p.add_argument("--verbose", action="store_true",
                   help="dump the generated BPF C on a compile failure")
    p.add_argument("--plain", action="store_true",
                   help="show detections in plain language instead of the "
                        "technical view (display only -- the logfile format "
                        "is unchanged)")
    p.add_argument("--throttle", action="store_true",
                   help="ALSO slow down an unrecognised program that opens "
                        "/dev/mem, /dev/crash or /proc/kcore. Off by default: "
                        "this is the one feature that interferes with the "
                        "system rather than only observing it.")
    p.add_argument("--hash", metavar="BINARY",
                   help="print a ready-to-paste allowlist entry for a binary "
                        "and exit")
    p.add_argument("--version", action="version",
                   version="volatile-tripwire %s" % __version__)
    return p.parse_args(argv)


def build_config(args):
    overrides = {}
    if args.logfile:
        overrides["logfile"] = args.logfile
    if args.window:
        overrides["window_seconds"] = args.window
    if args.sensitive:
        overrides["trigger_namespaces_required"] = 1
    try:
        return config_mod.load(args.config, overrides)
    except (IOError, OSError, ValueError) as exc:
        die("config: %s" % exc)


def do_hash(path):
    """Print an allowlist entry for a binary.

    Hashing the file at a path is the right thing HERE (you are vouching for
    a file you have inspected), even though at detection time the tool hashes
    /proc/<pid>/exe instead -- the kernel's own view of what is running, which
    the process cannot forge.
    """
    import hashlib
    import json as _json

    real = os.path.realpath(path)
    if not os.path.isfile(real):
        die("not a file: %s" % path)
    h = hashlib.sha256()
    with open(real, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    entry = {"path": real, "sha256": h.hexdigest(),
             "comment": "added %s" % time.strftime("%Y-%m-%d")}
    print("Add this to \"rare_door_allowlist\" in your config file:\n")
    print(_json.dumps(entry, indent=2))
    if real != os.path.realpath(path):
        print("\nnote: %s resolves to %s" % (path, real))
    print("\nVouch for a binary only after you have satisfied yourself what it")
    print("is. An allowlist entry exempts it from the early rare-door flag.")
    return 0


def build_allowlist(cfg):
    try:
        allowlist = Allowlist(cfg.rare_door_allowlist)
    except (ValueError, TypeError) as exc:
        die("rare_door_allowlist: %s" % exc)
    return allowlist


def build_throttle(cfg, args):
    if not args.throttle:
        return NullThrottle(), None
    try:
        return CpuThrottle(cpu_percent=cfg.throttle_cpu_percent,
                           duration_seconds=cfg.throttle_duration_seconds), None
    except ThrottleUnavailable as exc:
        # Not fatal: detection is the point, throttling is a bonus. But say so
        # loudly rather than letting the operator believe it is armed.
        return NullThrottle(), str(exc)


def main(argv=None):
    args = parse_args(argv)
    cfg = build_config(args)

    if args.show_config:
        print("effective configuration:\n")
        print(cfg.describe())
        print("\nrationale:\n")
        for key in sorted(config_mod.RATIONALE):
            print("  %s" % key)
            print("      %s" % config_mod.RATIONALE[key])
        return 0

    if args.hash:
        return do_hash(args.hash)

    if args.tail:
        print(response_mod.tail(cfg.logfile, plain=args.plain))
        return 0

    require_root()

    extents = MemoryExtents()
    if args.show_extents:
        for entry in extents.summary():
            print(entry)
        if extents.degraded:
            print("DEGRADED: %s" % extents.degraded_reason)
        else:
            print("\nkcore RAM-backed file-offset runs (first 8):")
            for i, (lo, hi) in enumerate(extents.kcore_extent):
                if i >= 8:
                    print("  ... and %d more" % (len(extents.kcore_extent) - 8))
                    break
                print("  0x%012x - 0x%012x  (%s)" % (lo, hi, human(hi - lo)))
        return 0

    check_kernel_headers()
    BPF = import_bcc()

    hooks = [response_mod.JsonlLogHook(cfg.logfile)]
    if args.foreground:
        hooks.append(response_mod.StdoutHook(plain=args.plain))
    hook = response_mod.MultiHook(hooks)

    allowlist = build_allowlist(cfg)
    throttle, throttle_error = build_throttle(cfg, args)
    engine = Engine(cfg, extents, hook, allowlist=allowlist, throttle=throttle,
                    identity=IdentityResolver())

    bpf, dropped = load_bpf(BPF, verbose=args.verbose)
    setsid_sym = attach_setsid(bpf)
    seeded = seed_bpf_map(bpf["lineage"], skip_pid=os.getpid())

    print(banner(cfg, extents, args, setsid_sym, seeded, dropped,
                 allowlist, throttle, throttle_error))
    sys.stdout.flush()

    runner = Runner(engine, args)
    try:
        lost = runner.run(bpf)
    finally:
        # Release any throttle BEFORE anything else. A process left capped
        # because the tool exited is the main operational risk here.
        throttle.close()
        hook.close()

    print("\nstopped. %d alert(s), %d in-progress and %d early warning(s) "
          "written to %s"
          % (engine.fire_count, engine.streaming_count, engine.early_count,
             cfg.logfile))
    if lost:
        # Honest reporting: dropped samples mean coverage was UNDER-counted,
        # so a miss is possible. Never silently swallow this.
        print(
            "WARNING: the kernel dropped %d perf sample(s). Coverage figures\n"
            "         for that period are under-counted. Raise page_cnt or\n"
            "         FLUSH_BYTES if this recurs." % lost
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
