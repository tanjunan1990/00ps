"""Lineage attribution.

A live-response collector is usually a shell script driving many short-lived
child tools.  Attributing evidence per-pid would see four unrelated actors,
each below every threshold, and miss the collection entirely.

We therefore attribute everything to a LINEAGE ROOT: the nearest session-leader
ancestor.  A session is the natural boundary for "one actor doing one thing" --
an interactive SSH login, a cron job, a systemd service.  Going no further than
the leaf is too granular; going all the way to pid 1 merges every actor on the
box into one.

The kernel side maintains the pid -> root map going forward (fork inherits,
setsid starts a new root).  This module handles the two things that have to
happen in userspace: seeding the map for processes that already existed when we
started, and remembering who a root WAS once it has exited.
"""

import os


def read_stat(pid):
    """Return (comm, ppid, sid) from /proc/<pid>/stat.

    The comm field is wrapped in parentheses and may itself contain spaces and
    parentheses, so it must be sliced off at the LAST ')' before the remaining
    fields can be split.  Naive whitespace splitting is the classic bug here.
    """
    with open("/proc/%d/stat" % pid) as fh:
        data = fh.read()
    open_paren = data.index("(")
    close_paren = data.rindex(")")
    comm = data[open_paren + 1:close_paren]
    rest = data[close_paren + 2:].split()
    # rest[0]=state rest[1]=ppid rest[2]=pgrp rest[3]=session
    return comm, int(rest[1]), int(rest[3])


def read_cmdline(pid):
    try:
        with open("/proc/%d/cmdline" % pid, "rb") as fh:
            raw = fh.read(4096)
    except (IOError, OSError):
        return None
    if not raw:
        return None
    return " ".join(p.decode("utf-8", "replace") for p in raw.split(b"\0") if p)


def resolve_root(pid, max_depth=64):
    """Walk up from ``pid`` to its nearest session-leader ancestor.

    Returns ``pid`` itself if it is a session leader, if the walk reaches init,
    or if any step fails (a process that exited mid-walk).  Never returns 0.
    """
    cur = pid
    for _ in range(max_depth):
        try:
            _comm, ppid, sid = read_stat(cur)
        except (IOError, OSError, ValueError, IndexError):
            return cur
        if cur == sid:
            return cur          # session leader: this is the root
        if ppid <= 1:
            return cur          # reached init without finding one
        cur = ppid
    return cur


def live_pids():
    """Every live pid, from a single getdents on /proc.

    Cheap on purpose: this runs on every evaluation tick to keep the process-
    breadth denominator current, and it must not itself look like a sweep.
    (It cannot: the tool excludes its own tgid in the kernel.)
    """
    out = []
    try:
        names = os.listdir("/proc")
    except OSError:
        # No procfs. The detector cannot run here at all, but the pure-logic
        # modules are unit-tested on other platforms, so this must not raise.
        return out
    for name in names:
        if name.isdigit():
            out.append(int(name))
    return out


def seed_bpf_map(bpf_lineage_map, skip_pid=None):
    """Populate the kernel pid -> root map for processes that already exist.

    Only correct for processes alive right now, which is why the kernel side
    also hooks setsid: a new session created later must start a new lineage
    rather than inherit its parent's.

    Returns the number of entries written.
    """
    from ctypes import c_uint32

    count = 0
    for pid in live_pids():
        if skip_pid is not None and pid == skip_pid:
            continue
        root = resolve_root(pid)
        try:
            bpf_lineage_map[c_uint32(pid)] = c_uint32(root)
            count += 1
        except Exception:                                  # noqa: BLE001
            # Process exited between listing and insertion, or the map is
            # full.  Neither is fatal: an unseeded pid becomes its own root.
            continue
    return count


class LineageCache(object):
    """Remembers what a lineage root looked like the first time we saw it.

    A collector's root may well have exited by the time we fire, so the comm
    and cmdline are captured on first sighting and kept.  Without this the
    event record would say "pid 4127" and nothing else.
    """

    def __init__(self):
        self._info = {}

    def describe(self, root_pid):
        info = self._info.get(root_pid)
        if info is None:
            info = self._capture(root_pid)
            self._info[root_pid] = info
        return info

    def _capture(self, root_pid):
        try:
            comm, _ppid, _sid = read_stat(root_pid)
        except (IOError, OSError, ValueError, IndexError):
            return {"comm": None, "cmdline": None, "alive_at_first_sight": False}
        return {
            "comm": comm,
            "cmdline": read_cmdline(root_pid),
            "alive_at_first_sight": True,
        }

    def forget(self, root_pid):
        self._info.pop(root_pid, None)
