"""Response hooks.

The response is a pluggable hook with a deliberately narrow interface.  The
default -- and the only implementation shipped -- appends a structured record
to a logfile.

NO DESTRUCTIVE ACTION, EVER.  This is a detection proof of concept.  If you
write your own hook, the contract is that ``fire()`` observes and reports; it
does not kill processes, unmount volumes, wipe keys, or otherwise interfere
with the machine or with an examiner's work.  A hook that raises is logged and
swallowed so that one bad hook cannot take down the sensor.
"""

import abc
import json
import os
import sys

from .constants import ALL_NAMESPACES


class ResponseHook(object):
    """Interface for anything that should happen when the tripwire fires.

    Implement ``fire``.  It receives the event record as a plain dict (the same
    structure that gets serialised to JSON) and returns nothing.
    """

    __metaclass__ = abc.ABCMeta

    @abc.abstractmethod
    def fire(self, event):
        raise NotImplementedError

    def close(self):
        pass


class JsonlLogHook(ResponseHook):
    """Append one JSON object per fire to a logfile.

    Strict JSONL, so `jq` and friends work on it directly.  Opened append-only
    and flushed on every write, because a record that is still sitting in a
    buffer when the machine is powered off for imaging is a record that never
    existed.
    """

    def __init__(self, path):
        self.path = path
        directory = os.path.dirname(os.path.abspath(path))
        if directory and not os.path.isdir(directory):
            os.makedirs(directory)
        self._fh = None
        self.reopen()

    def reopen(self):
        """Close and reopen the logfile. Called on SIGHUP.

        This is what makes ordinary logrotate work. The alternative,
        ``copytruncate``, races: anything written between logrotate's copy and
        its truncate is lost, and losing a detection record is the one thing
        this file exists to prevent.
        """
        if self._fh is not None:
            try:
                self._fh.close()
            except (IOError, OSError):
                pass
        self._fh = open(self.path, "a")
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def fire(self, event):
        self._fh.write(json.dumps(event, sort_keys=True) + "\n")
        self._fh.flush()
        os.fsync(self._fh.fileno())

    def close(self):
        try:
            self._fh.close()
        except (IOError, OSError):
            pass


class StdoutHook(ResponseHook):
    """Echo a human rendering of each fire to the terminal (--foreground)."""

    def __init__(self, stream=None):
        self._stream = stream or sys.stdout

    def fire(self, event):
        self._stream.write(render_human(event) + "\n")
        self._stream.flush()


class MultiHook(ResponseHook):
    """Fan a fire out to several hooks; one failing does not stop the others."""

    def __init__(self, hooks):
        self.hooks = list(hooks)

    def fire(self, event):
        for hook in self.hooks:
            try:
                hook.fire(event)
            except Exception as exc:                      # noqa: BLE001
                sys.stderr.write(
                    "volatile-tripwire: response hook %s failed: %s\n"
                    % (type(hook).__name__, exc)
                )

    def close(self):
        for hook in self.hooks:
            hook.close()

    def reopen(self):
        for hook in self.hooks:
            reopen = getattr(hook, "reopen", None)
            if reopen:
                reopen()


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

def render_human(event):
    """Turn an event record into something readable in a terminal."""
    actor = event.get("actor", {})
    trig = event.get("trigger", {})
    ev = event.get("evidence", {})

    out = []
    out.append("=" * 72)
    out.append("VOLATILE ACQUISITION DETECTED  %s" % event.get("timestamp", "?"))
    out.append("=" * 72)
    out.append(
        "  namespaces hit : %s  (%d of %d required)"
        % (
            ", ".join(trig.get("namespaces", [])) or "-",
            len(trig.get("namespaces", [])),
            trig.get("required", 0),
        )
    )
    out.append("  actor lineage  : pid %s  %s" % (actor.get("root_pid"), actor.get("root_comm")))
    if actor.get("root_cmdline"):
        out.append("                   %s" % actor["root_cmdline"])
    leaves = actor.get("leaves") or []
    if leaves:
        out.append("  worked by      : %d process(es) in this lineage" % len(leaves))
        for leaf in leaves:
            out.append(
                "                     pid %-7s %-16s %-22s %d event(s)"
                % (
                    leaf.get("pid"),
                    leaf.get("comm") or "?",
                    ",".join(leaf.get("namespaces", [])) or "-",
                    leaf.get("events", 0),
                )
            )
    else:
        out.append(
            "  worked by leaf : pid %s  %s"
            % (actor.get("leaf_pid"), actor.get("leaf_comm"))
        )

    for ns in ALL_NAMESPACES:
        detail = ev.get(ns)
        if not detail:
            continue
        marker = "HIT " if ns in trig.get("namespaces", []) else "    "
        out.append("  %s%s:" % (marker, ns))
        for line in _render_namespace(ns, detail):
            out.append("        %s" % line)

    supp = ev.get("supplementary") or []
    if supp:
        out.append("  supplementary (weak, not scored):")
        for item in supp:
            out.append(
                "        kernel module load by pid %s (%s) -- LKM acquisition "
                "cannot be seen by read coverage" % (item.get("pid"), item.get("comm"))
            )
    out.append("=" * 72)
    return "\n".join(out)


def _render_namespace(ns, detail):
    lines = []
    if ns == "memory":
        for tgt in detail.get("targets", []):
            lines.append(
                "%-18s coverage %.3f  (%d of %d bytes, %d run(s))"
                % (
                    tgt.get("target"),
                    tgt.get("coverage", 0.0),
                    tgt.get("covered_bytes", 0),
                    tgt.get("extent_bytes", 0),
                    tgt.get("runs", 0),
                )
            )
            if tgt.get("degraded"):
                lines.append("%-18s (DEGRADED extent: coverage over-reports)" % "")
    elif ns == "process":
        lines.append(
            "breadth %.3f  (%d of %d live pids)"
            % (
                detail.get("breadth", 0.0),
                detail.get("pids_touched", 0),
                detail.get("live_pids", 0),
            )
        )
        lines.append(
            "deep pids %d   sensitive artifacts: %s"
            % (
                detail.get("deep_pids", 0),
                ", ".join(detail.get("sensitive_artifacts", [])) or "none",
            )
        )
        if detail.get("routine_artifacts"):
            lines.append("routine artifacts: %s" % ", ".join(detail["routine_artifacts"]))
    elif ns == "network":
        lines.append("/proc/net tables read: %s" % (", ".join(detail.get("tables", [])) or "none"))
        lines.append(
            "sock_diag dumps: %d (%d with NLM_F_DUMP confirmed)"
            % (detail.get("sock_diag_dumps", 0), detail.get("sock_diag_confirmed", 0))
        )
    return lines


def tail(path, limit=None):
    """Render the JSONL logfile human-readably.  Used by `tripwire.py --tail`."""
    if not os.path.exists(path):
        return "no logfile at %s -- nothing has fired" % path
    records = []
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except ValueError:
                continue
    if not records:
        return "%s exists but contains no records -- nothing has fired" % path
    if limit:
        records = records[-limit:]
    return "\n".join(render_human(r) for r in records)
