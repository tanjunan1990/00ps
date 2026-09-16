"""The throttle: slow an unrecognised actor down, reversibly.

OFF BY DEFAULT. The tool's stated principle is that it observes and reports
and does not interfere. A throttle interferes -- gently, reversibly, but it
interferes -- so it is opt-in via --throttle and never happens unless someone
asks for it.

WHY A CPU QUOTA, AND NOT WHAT YOU MIGHT EXPECT
----------------------------------------------
The obvious approach is to make the kernel delay or refuse the read. Neither
works:

  * eBPF has no sleep or delay helper, on any kernel. Programs must terminate
    promptly -- that is the verifier's core guarantee, not a configuration
    option. There is no in-kernel way to make a read take longer.

  * Refusing the read needs a BPF-LSM hook. On the test kernel, BPF-LSM
    programs LOAD AND ATTACH SUCCESSFULLY AND ARE NEVER CALLED, because 'bpf'
    is absent from the active LSM stack. That silent no-op is worse than an
    error. Enabling it needs a kernel boot parameter and a reboot -- and even
    then it gives deny, not delay, which is the opposite of what is wanted.

  * Truncating the returned byte count needs bpf_override_return, which only
    works on functions explicitly marked error-injectable. The native 64-bit
    read entry points are not marked.

What does work is a cgroup v2 CPU quota. Dumping memory is CPU-bound -- it is
a memcpy out of kernel memory, not disk I/O -- so capping CPU throttles it
directly. Measured on the test machine: 5.07 GiB/s unthrottled, 0.21 GiB/s at
a 5% quota. A 24x slowdown, applied by writing one file, undone by writing
another.

ORDER OF OPERATIONS: THROTTLE FIRST, VERIFY SECOND
--------------------------------------------------
Identifying an executable means hashing it, which takes milliseconds. Reacting
to the open takes ~0.08ms. A full memory dump takes ~390ms. So verifying first
would let an unrecognised actor run at full speed during the check.

Instead the actor is throttled the moment a rare door opens, then identified,
then released immediately if allowlisted. A recognised tool loses a few
milliseconds and nobody notices; an unrecognised one is slow from the start.

WHAT THIS IS NOT
----------------
It is not containment. The actor is root -- they can read /proc/self/cgroup,
find the quota and move themselves out of it. The honest claim is that it
raises the cost and buys time to observe, not that it stops anyone.
"""

import os
import time

CGROUP_ROOT = "/sys/fs/cgroup"
DEFAULT_NAME = "volatile-tripwire-throttle"
PERIOD_US = 100000          # 100ms scheduling period; the cgroup v2 default


class ThrottleUnavailable(Exception):
    pass


class CpuThrottle(object):
    """Applies and removes a cgroup v2 CPU quota on individual processes."""

    def __init__(self, cpu_percent=5.0, duration_seconds=30.0,
                 name=DEFAULT_NAME, root=CGROUP_ROOT):
        self.cpu_percent = float(cpu_percent)
        self.duration = float(duration_seconds)
        self.root = root
        self.path = os.path.join(root, name)
        self._active = {}        # pid -> {"until": ts, "origin": str, ...}
        self.applied = 0
        self.released = 0
        self._prepare()

    # -- setup ---------------------------------------------------------------

    def _prepare(self):
        if not os.path.isdir(self.root):
            raise ThrottleUnavailable("%s does not exist" % self.root)
        try:
            with open(os.path.join(self.root, "cgroup.controllers")) as fh:
                controllers = fh.read().split()
        except OSError as exc:
            raise ThrottleUnavailable("cannot read cgroup controllers: %s" % exc)
        if "cpu" not in controllers:
            raise ThrottleUnavailable(
                "the cgroup v2 'cpu' controller is not available (found: %s)"
                % " ".join(controllers)
            )

        # The cpu controller must be delegated to children before a child
        # cgroup gains a cpu.max file. Harmless if already enabled.
        try:
            self._write(os.path.join(self.root, "cgroup.subtree_control"), "+cpu")
        except OSError:
            pass

        try:
            os.makedirs(self.path, exist_ok=True)
        except OSError as exc:
            raise ThrottleUnavailable("cannot create %s: %s" % (self.path, exc))

        quota_file = os.path.join(self.path, "cpu.max")
        if not os.path.exists(quota_file):
            raise ThrottleUnavailable(
                "%s has no cpu.max -- the cpu controller was not delegated"
                % self.path
            )

        quota = max(int(PERIOD_US * self.cpu_percent / 100.0), 1000)
        try:
            self._write(quota_file, "%d %d" % (quota, PERIOD_US))
        except OSError as exc:
            raise ThrottleUnavailable("cannot set cpu.max: %s" % exc)

    # -- apply / release ------------------------------------------------------

    def unsafe_to_throttle(self, pid):
        """Reasons never to touch a process. Returns a string, or None if ok."""
        if pid <= 2:
            return "pid %d is init or kthreadd" % pid
        if pid == os.getpid():
            return "that is this tool itself"
        try:
            # Kernel threads have no executable. Throttling one could stall
            # the machine, and none of them read /dev/mem anyway.
            os.readlink("/proc/%d/exe" % pid)
        except OSError:
            return "pid %d has no executable (kernel thread, or already gone)" % pid
        return None

    def apply(self, pid, now=None):
        """Throttle ``pid``. Returns (ok, detail)."""
        now = time.time() if now is None else now
        unsafe = self.unsafe_to_throttle(pid)
        if unsafe:
            return False, "refused: %s" % unsafe
        if pid in self._active:
            self._active[pid]["until"] = now + self.duration
            return True, "already throttled; timer extended"

        origin = self._current_cgroup(pid)
        try:
            self._write(os.path.join(self.path, "cgroup.procs"), str(pid))
        except OSError as exc:
            return False, "could not move pid %d into the throttle: %s" % (pid, exc)

        self._active[pid] = {"until": now + self.duration, "origin": origin,
                             "since": now}
        self.applied += 1
        return True, "throttled to %.1f%% of one CPU for %.0fs" % (
            self.cpu_percent, self.duration)

    def release(self, pid):
        """Undo the throttle, putting the process back where it came from."""
        state = self._active.pop(pid, None)
        if state is None:
            return False, "not throttled"
        target = state.get("origin")
        # Restoring the original cgroup keeps systemd's accounting intact.
        # Falling back to the root cgroup is correct but coarser.
        for candidate in (target, self.root):
            if not candidate:
                continue
            try:
                self._write(os.path.join(candidate, "cgroup.procs"), str(pid))
                self.released += 1
                return True, "released back to %s" % candidate
            except OSError:
                continue
        # The process most likely exited, which releases it anyway.
        self.released += 1
        return False, "could not move pid %d back (it has probably exited)" % pid

    def expire(self, now=None):
        """Release anything whose timer has run out. Call once per tick."""
        now = time.time() if now is None else now
        done = [pid for pid, st in self._active.items() if st["until"] <= now]
        for pid in done:
            self.release(pid)
        return done

    def release_all(self):
        """Unconditional cleanup. MUST run on exit.

        If the tool dies while a process is throttled, that process stays slow
        until someone notices. That is the main operational risk of this
        feature and the reason it is off by default.
        """
        for pid in list(self._active):
            self.release(pid)

    def close(self):
        self.release_all()
        try:
            os.rmdir(self.path)
        except OSError:
            pass

    @property
    def active_pids(self):
        return sorted(self._active)

    # -- helpers --------------------------------------------------------------

    @staticmethod
    def _current_cgroup(pid):
        """Where the process lives now, so it can be put back there."""
        try:
            with open("/proc/%d/cgroup" % pid) as fh:
                for line in fh:
                    parts = line.strip().split(":", 2)
                    if len(parts) == 3 and parts[0] == "0":
                        return os.path.join(CGROUP_ROOT, parts[2].lstrip("/"))
        except OSError:
            pass
        return None

    @staticmethod
    def _write(path, value):
        with open(path, "w") as fh:
            fh.write(value)


class NullThrottle(object):
    """What you get when --throttle is not passed. Does nothing, on purpose."""

    enabled = False

    def apply(self, pid, now=None):
        return False, "throttling is disabled (--throttle not given)"

    def release(self, pid):
        return False, "throttling is disabled"

    def expire(self, now=None):
        return []

    def release_all(self):
        pass

    def close(self):
        pass

    @property
    def active_pids(self):
        return []


CpuThrottle.enabled = True
