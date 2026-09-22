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
    """Echo each fire to the terminal (--foreground).

    ``plain=True`` selects the non-technical rendering. This only changes what
    is DISPLAYED -- the logfile format is untouched either way, because it is
    the evidence trail and must stay stable and machine-readable.
    """

    def __init__(self, stream=None, plain=False):
        self._stream = stream or sys.stdout
        self.plain = plain

    def fire(self, event):
        render = render_plain if self.plain else render_human
        self._stream.write(render(event) + "\n")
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

    tier = event.get("tier")
    early = tier == "early"
    headlines = {
        "early": "EARLY WARNING: UNRECOGNISED PROGRAM ON A RARE MEMORY DOOR",
        "streaming": "ACQUISITION IN PROGRESS: READ ON TRACK TO TAKE EVERYTHING",
    }
    out = []
    out.append("=" * 72)
    out.append("%s  %s" % (
        headlines.get(tier, "VOLATILE ACQUISITION DETECTED"),
        event.get("timestamp", "?")))
    out.append("=" * 72)
    out.append("  tier / confidence : %s / %s"
               % (event.get("tier", "?"), event.get("confidence", "?")))
    rare = (event.get("evidence") or {}).get("rare_door")
    if rare:
        out.append("  door             : %s" % rare.get("door"))
        out.append("  allowlist        : %s" % rare.get("reason"))
    exe = (event.get("actor") or {}).get("executable")
    if exe:
        out.append("  executable       : %s" % (exe.get("exe_path") or "?"))
        out.append("  sha256           : %s" % (exe.get("exe_sha256") or exe.get("error")))
    resp = event.get("response") or {}
    if resp:
        out.append("  response         : %s" % (
            ("THROTTLED -- " + str(resp.get("detail"))) if resp.get("throttled")
            else "log only (%s)" % resp.get("detail")))
    traj = (event.get("evidence") or {}).get("trajectory")
    if traj:
        out.append("  target           : %s" % traj.get("target"))
        out.append(
            "  burst so far     : %d bytes in %d run(s) over %.3fs  (%.2f%% of extent)"
            % (traj.get("burst_bytes", 0), traj.get("burst_runs", 0),
               traj.get("burst_seconds", 0.0),
               traj.get("burst_fraction", 0.0) * 100.0))
        rate = traj.get("bytes_per_second")
        out.append(
            "  rate / projected : %s  ->  whole target in %.1fs (horizon %.0fs)"
            % ("instantaneous" if rate is None
               else "%.1f MiB/s" % (rate / float(1 << 20)),
               traj.get("projected_seconds", 0.0),
               traj.get("projection_seconds", 0.0)))
    if trig.get("rule"):
        # Rule-based tiers (early, streaming) are not scored by category
        # weight, so a tally would be noise. They carry their own reasoning.
        for reason in trig.get("reasons", []):
            out.append("  why            : %s" % reason)
    else:
        out.append(
            "  namespaces hit : %s  (weight %s of %d required)"
            % (
                ", ".join(trig.get("namespaces", [])) or "-",
                trig.get("weight", len(trig.get("namespaces", []))),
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
        cross = detail.get("cross_process", {})
        if cross.get("qualified_pids"):
            lines.append("%d bytes across %d processes in %d target lineage groups"
                         % (cross["read_bytes"], cross["qualified_pids"], cross["target_groups"]))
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


# ---------------------------------------------------------------------------
# Plain-language rendering
#
# Aimed at someone reading over your shoulder during a demo who does not know
# the tool's internals. It answers four questions -- who, what, why, how sure
# -- and nothing else. Every number it shows is also in the JSON record; this
# is a view, not a summary that could drift from the evidence.
# ---------------------------------------------------------------------------

def _describe_origin(actor):
    """Where did this come from, in words a person recognises?

    Inferred from the lineage root, which is the session the work belongs to.
    Deliberately conservative: an unrecognised shape is described plainly
    rather than guessed at.
    """
    comm = (actor.get("root_comm") or "").lower()
    cmdline = (actor.get("root_cmdline") or "").lower()

    if "sshd" in comm or "sshd" in cmdline:
        return "a remote SSH login"
    if comm.startswith("cron") or "cron" in cmdline:
        return "a scheduled job (cron)"
    if comm in ("login", "getty", "agetty"):
        return "someone logged in at the console"
    if comm == "systemd" or cmdline.startswith("/lib/systemd"):
        return "a background system service"
    if comm == "sudo" or cmdline.startswith("sudo "):
        return "a command run with sudo"
    if comm in ("bash", "sh", "zsh", "dash", "-bash"):
        return "an interactive shell session"
    if comm:
        return 'a session started by "%s"' % comm
    return "an unknown session"


def _plain_seconds(s):
    """A duration as a person would say it, ready to follow "in ...".

    Rounded hard on purpose: the point is how alarming the number is, not its
    precision, and the exact figure is in the record either way.
    """
    if s < 1:
        return "in under a second"
    if s < 90:
        return "in about %d seconds" % round(s)
    return "in about %d minutes" % round(s / 60.0)


def _plain_bytes(n):
    for unit, size in (("GB", 1 << 30), ("MB", 1 << 20), ("KB", 1 << 10)):
        if n >= size:
            return "%.1f %s" % (n / float(size), unit)
    return "%d bytes" % n


def _plain_what(event):
    """One line per thing the actor actually did."""
    ev = event.get("evidence", {})
    out = []

    rare = ev.get("rare_door")
    if rare:
        out.append(
            "opened %s, the direct window onto the computer's memory"
            % rare.get("door")
        )

    traj = ev.get("trajectory")
    if traj:
        runs = traj.get("burst_runs", 0)
        out.append(
            "started copying the computer's memory through %s -- %s so far, "
            "taken in %d unbroken %s"
            % (traj.get("target"), _plain_bytes(traj.get("burst_bytes", 0)),
               runs, "stretch" if runs == 1 else "stretches")
        )
        out.append(
            "at the speed it is going, it would have all of it %s"
            % _plain_seconds(traj.get("projected_seconds", 0.0))
        )

    mem = ev.get("memory")
    cross = (mem or {}).get("cross_process", {})
    if cross.get("qualified_pids"):
        out.append("read %s across %d processes in %d target lineage groups"
                   % (_plain_bytes(cross["read_bytes"]), cross["qualified_pids"], cross["target_groups"]))
    if mem and mem.get("targets"):
        top = mem["targets"][0]
        out.append(
            "covered %d%% of the modeled target (%s of %s) via %s"
            % (round(top.get("coverage", 0) * 100),
               _plain_bytes(top.get("covered_bytes", 0)),
               _plain_bytes(top.get("extent_bytes", 0)),
               top.get("target"))
        )

    proc = ev.get("process")
    if proc:
        line = ("looked up %d of the %d running programs"
                % (proc.get("pids_touched", 0), proc.get("live_pids", 0)))
        if proc.get("deep_pids"):
            line += (", reading private details (%s) for %d of them"
                     % (", ".join(proc.get("sensitive_artifacts", [])[:3]),
                        proc["deep_pids"]))
        out.append(line)

    net = ev.get("network")
    if net:
        bits = []
        if net.get("table_count"):
            bits.append("listed %d kinds of network connection" % net["table_count"])
        if net.get("sock_diag_dumps"):
            bits.append("asked the system for a full connection dump")
        if bits:
            out.append(" and ".join(bits))

    if ev.get("supplementary"):
        out.append("loaded code into the operating system itself "
                   "(note: that route can copy memory unseen)")
    return out or ["activity that crossed a threshold -- see the full record"]


def _plain_why(event):
    trig = event.get("trigger", {})
    if trig.get("rule") == "unallowlisted_rare_door":
        return ("almost nothing on a normal computer opens this, and this "
                "program is not on the approved list")
    if trig.get("rule") == "read_on_track_to_take_everything":
        return ("it is reading straight through the computer's memory at full "
                "speed, which is what copying all of it looks like -- normal "
                "programs read small scattered pieces and stop")
    if trig.get("rule") == "cross_process_memory_reads":
        return ("successful memory reads crossed the byte, process and target-group "
                "thresholds; legitimate diagnostic or security tools can do this too")
    hits = trig.get("namespaces", [])
    names = {"memory": "copied memory", "process": "swept the program list",
             "network": "dumped network connections"}
    parts = [names.get(h, h) for h in hits]
    if len(parts) > 1:
        joined = " + also ".join(parts)
        return "%s -- doing several of these together is what collection looks like" % joined
    if parts:
        return "%s, past the threshold for what any normal program does" % parts[0]
    return "crossed a detection threshold"


def render_plain(event):
    """The non-technical view. See the module comment above."""
    actor = event.get("actor", {})
    tier = event.get("tier")
    early = tier == "early"
    streaming = tier == "streaming"
    confidence = event.get("confidence", "unknown")

    if streaming:
        label = "[IN PROGRESS]"
        headline = "Something is copying this computer's memory right now"
    elif early:
        label = "[EARLY WARNING]"
        headline = "Something is reading this computer's memory"
    else:
        label = "[ALERT]"
        headline = "Suspicious activity detected"

    exe = (actor.get("executable") or {}).get("exe_path")
    who = 'program "%s" (PID %s)' % (actor.get("leaf_comm") or "?",
                                     actor.get("leaf_pid"))
    if exe:
        who += "\n     running: %s" % exe
    who += "\n     started from %s" % _describe_origin(actor)
    if actor.get("root_cmdline"):
        who += '\n     which was: %s' % actor["root_cmdline"]

    out = []
    out.append("")
    out.append("%s %s" % (label, headline))
    out.append("  When: %s" % event.get("timestamp", "?"))
    out.append("  Who:  %s" % who)
    what = _plain_what(event)
    out.append("  What: %s" % what[0])
    for extra in what[1:]:
        out.append("        %s" % extra)
    out.append("  Why flagged: %s" % _plain_why(event))
    qualifier = ""
    if early:
        qualifier = "  (an early warning -- it may not have taken much yet)"
    elif streaming:
        qualifier = "  (caught while it is still going -- it has not finished yet)"
    out.append("  Confidence:  %s%s" % (confidence, qualifier))

    resp = event.get("response") or {}
    if resp.get("throttled"):
        out.append("  Action taken: slowed this program down (%s)" % resp.get("detail"))
    elif early or streaming:
        out.append("  Action taken: none -- recorded only")
    out.append("")
    return "\n".join(out)


def tail(path, limit=None, plain=False):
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
    render = render_plain if plain else render_human
    return "\n".join(render(r) for r in records)
