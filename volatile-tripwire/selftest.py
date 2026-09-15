#!/usr/bin/env python3
"""volatile-tripwire self-test -- PLUMBING VALIDATION ONLY.

=============================================================================
READ THIS BEFORE CHANGING ANYTHING HERE OR IN THE DETECTOR
=============================================================================

The purpose of this file is to prove that the eBPF plumbing and the coverage
accounting work end to end: that opens are classified into the right bucket,
that reads are attributed to the right lineage, that byte intervals merge
correctly, and that the three namespace scorers produce the numbers you would
expect.

It is NOT a tuning fixture, and it is NOT a definition of what acquisition
looks like.

  * The detector must never reference this file, its process names, its
    command lines, or its access patterns.  Grep the detector for "selftest"
    and you must find nothing.  Detection is behavioural and tool-agnostic by
    construction; a detector that needs its own test to be special-cased is a
    signature matcher wearing a disguise.

  * If a threshold only passes because the self-test does something in a
    particular order or with a particular chunk size, the threshold is wrong.
    Fix the threshold, not the test.

  * Passing this test proves the machinery runs.  It proves nothing whatsoever
    about false-positive or false-negative rates against real tooling.

Everything here is read-only.  Nothing is modified, no process is signalled,
no module is loaded.
=============================================================================

Usage (normally driven by selftest.sh, which runs each probe as its own child
process so that lineage attribution is exercised too):

    sudo python3 selftest.py mem-kcore [--fraction 1.0]
    sudo python3 selftest.py mem-self
    sudo python3 selftest.py proc
    sudo python3 selftest.py net
"""

import argparse
import os
import socket
import struct
import sys
import time

# realpath, not abspath: abspath does not resolve symlinks, and the
# installed entry point is a symlink from /usr/local/bin.
HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)

from tripwire.extents import human, kcore_backed_ranges, parse_maps  # noqa: E402

CHUNK = 1 << 20


def log(msg):
    sys.stdout.write("  %s\n" % msg)
    sys.stdout.flush()


# ---------------------------------------------------------------------------
# Namespace 1: physical memory
# ---------------------------------------------------------------------------

def probe_mem_kcore(fraction):
    """Read the RAM-backed extent of /proc/kcore.

    Deliberately uses pread() at explicit offsets rather than a sequential
    walk, so the interval accounting is exercised on the harder of the two
    paths (arbitrary offsets, no implicit position advance).

    Only the physical-RAM-backed file-offset ranges are touched.  The vast
    sparse remainder of kcore is skipped, which is exactly the point: it is
    unbacked, reads as zero, and must not count towards coverage on either
    side of the fraction.
    """
    extent = kcore_backed_ranges()
    if extent is None:
        log("FAIL: could not derive the kcore RAM-backed extent.")
        log("      run: sudo python3 tripwire.py --show-extents")
        return 1

    total = extent.covered
    budget = int(total * fraction)
    log("kcore RAM-backed extent: %s across %d run(s)" % (human(total), len(extent)))
    log("reading %s (%.0f%%) via pread()" % (human(budget), fraction * 100))

    fd = os.open("/proc/kcore", os.O_RDONLY)
    read_bytes = 0
    errors = 0
    started = time.time()
    try:
        for lo, hi in extent:
            off = lo
            while off < hi and read_bytes < budget:
                n = min(CHUNK, hi - off, budget - read_bytes)
                try:
                    got = os.pread(fd, n, off)
                except OSError:
                    errors += 1
                    got = b""
                    # A hole or an unreadable page: skip it and keep going,
                    # exactly as a real dumper would.
                    off += n
                    continue
                if not got:
                    off += n
                    continue
                read_bytes += len(got)
                off += len(got)
            if read_bytes >= budget:
                break
    finally:
        os.close(fd)

    elapsed = time.time() - started
    log(
        "read %s in %.1fs (%s/s), %d unreadable chunk(s)"
        % (human(read_bytes), elapsed, human(read_bytes / max(elapsed, 0.001)), errors)
    )
    return 0


def probe_mem_self():
    """Read this process's own /proc/self/mem across its mapped extent.

    The cheap variant: seconds rather than minutes, and it exercises the
    /proc/<pid>/mem bucket, whose extent comes from /proc/<pid>/maps rather
    than from /proc/iomem.
    """
    extent = parse_maps(os.getpid())
    log("own mapped extent: %s across %d range(s)" % (human(extent.covered), len(extent)))

    fd = os.open("/proc/self/mem", os.O_RDONLY)
    read_bytes = 0
    unreadable = 0
    try:
        for lo, hi in extent:
            off = lo
            while off < hi:
                n = min(CHUNK, hi - off)
                try:
                    got = os.pread(fd, n, off)
                except OSError:
                    # PROT_NONE guard pages and [vvar] cannot be read. A real
                    # acquisition tool hits exactly the same walls, which is
                    # why the coverage threshold is 0.8 and not 1.0.
                    unreadable += n
                    off += n
                    continue
                if not got:
                    off += n
                    continue
                read_bytes += len(got)
                off += len(got)
    finally:
        os.close(fd)

    log("read %s, %s unreadable" % (human(read_bytes), human(unreadable)))
    return 0


# ---------------------------------------------------------------------------
# Namespace 2: running process set
# ---------------------------------------------------------------------------

SENSITIVE = ("environ", "maps", "smaps")
ROUTINE = ("stat", "status", "cmdline")


def probe_proc():
    """Enumerate per-process metadata broadly and deeply.

    Touches both tiers so the scorer's breadth AND depth dimensions are both
    exercised: routine artifacts drive breadth, sensitive ones drive depth.
    """
    pids = sorted(int(p) for p in os.listdir("/proc") if p.isdigit())
    log("%d live pids" % len(pids))

    touched = 0
    deep = 0
    links = 0
    for pid in pids:
        base = "/proc/%d/" % pid
        hit = False
        for name in ROUTINE:
            if _slurp(base + name):
                hit = True
        for name in SENSITIVE:
            if _slurp(base + name):
                hit = True
                deep = deep + 1 if name == "environ" else deep
        # exe and fd/ are reached through readlink(), not open(), which is a
        # separate probe path in the detector and needs exercising too.
        try:
            os.readlink(base + "exe")
            links += 1
        except OSError:
            pass
        try:
            for entry in os.listdir(base + "fd"):
                os.readlink(base + "fd/" + entry)
                links += 1
                break            # one per pid is enough to mark the artifact
        except OSError:
            pass
        if hit:
            touched += 1

    log("touched %d pids, %d with environ readable, %d readlinks" % (touched, deep, links))
    return 0


def _slurp(path):
    try:
        with open(path, "rb") as fh:
            fh.read(65536)
        return True
    except (IOError, OSError):
        return False


# ---------------------------------------------------------------------------
# Namespace 3: network connection state
# ---------------------------------------------------------------------------

NET_TABLES = ("tcp", "tcp6", "udp", "udp6", "unix", "raw")

NETLINK_SOCK_DIAG = 4
SOCK_DIAG_BY_FAMILY = 20
NLM_F_REQUEST = 0x001
NLM_F_DUMP = 0x300           # NLM_F_ROOT | NLM_F_MATCH


def probe_net():
    """Read the /proc/net tables AND issue a real sock_diag netlink dump.

    Both paths matter.  Older and simpler tools read /proc/net; modern
    ss-style tools use sock_diag and never touch /proc/net at all.  A detector
    that only watches one of them has an obvious hole, so the self-test
    exercises both.
    """
    read = []
    for table in NET_TABLES:
        path = "/proc/net/" + table
        if _slurp(path):
            read.append(table)
    log("read /proc/net tables: %s" % ", ".join(read))

    try:
        n = _sock_diag_dump()
        log("sock_diag dump returned %d bytes" % n)
    except OSError as exc:
        log("sock_diag dump failed: %s" % exc)
        return 1
    return 0


def _sock_diag_dump():
    """Issue an INET_DIAG dump for all TCP sockets over NETLINK_SOCK_DIAG.

    struct inet_diag_req_v2 {
        __u8 sdiag_family; __u8 sdiag_protocol; __u8 idiag_ext; __u8 pad;
        __u32 idiag_states; struct inet_diag_sockid id;  /* 48 bytes */
    };
    """
    req = struct.pack("=BBBBI", socket.AF_INET, socket.IPPROTO_TCP, 0, 0, 0xFFFFFFFF)
    req += b"\0" * 48
    hdr = struct.pack(
        "=IHHII", 16 + len(req), SOCK_DIAG_BY_FAMILY,
        NLM_F_REQUEST | NLM_F_DUMP, 1, 0,
    )

    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_SOCK_DIAG)
    try:
        sock.bind((0, 0))
        sock.send(hdr + req)
        total = 0
        sock.settimeout(2.0)
        while True:
            try:
                data = sock.recv(65536)
            except socket.timeout:
                break
            if not data:
                break
            total += len(data)
            # NLMSG_DONE == 3 in the first message header of the batch.
            if struct.unpack_from("=IHHII", data, 0)[1] == 3:
                break
        return total
    finally:
        sock.close()


# ---------------------------------------------------------------------------

PROBES = {
    "mem-kcore": lambda a: probe_mem_kcore(a.fraction),
    "mem-self": lambda a: probe_mem_self(),
    "proc": lambda a: probe_proc(),
    "net": lambda a: probe_net(),
}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("probe", choices=sorted(PROBES))
    p.add_argument("--fraction", type=float, default=1.0,
                   help="fraction of the memory extent to read (mem-kcore only)")
    args = p.parse_args(argv)

    if os.geteuid() != 0:
        sys.stderr.write("selftest: must run as root\n")
        return 1

    print("[selftest] %s  (pid %d, ppid %d)" % (args.probe, os.getpid(), os.getppid()))
    return PROBES[args.probe](args)


if __name__ == "__main__":
    sys.exit(main())
