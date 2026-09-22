"""The correlation engine: sliding window, trigger logic, event construction.

Everything above this reports facts.  This is the only place that decides
anything, which keeps the policy in one reviewable file.
"""

import datetime
import time

from .constants import (
    ALL_NAMESPACES,
    ARTIFACT_NAME,
    BUCKET_NAME,
    B_PIDMEM,
    EV_MEM_MMAP,
    EV_MEM_READ,
    EV_MODULE,
    EV_NET_TABLE,
    EV_PROC_META,
    EV_RARE_OPEN,
    EV_SOCK_DIAG,
    NS_MEMORY,
    NS_NETWORK,
    NS_PROCESS,
    TIER_CONFIRMED,
    TIER_EARLY,
    TIER_STREAMING,
)
from .identity import Allowlist, IdentityResolver
from .throttle import NullThrottle
from collections import OrderedDict

from .lineage import LineageCache, live_pids
from .namespaces import MemoryEvidence, NetworkEvidence, ProcessEvidence


# Which namespace each kernel event belongs to, for per-leaf attribution.
_EVENT_NAMESPACE = {
    EV_MEM_READ: NS_MEMORY,
    EV_MEM_MMAP: NS_MEMORY,
    EV_PROC_META: NS_PROCESS,
    EV_NET_TABLE: NS_NETWORK,
    EV_SOCK_DIAG: NS_NETWORK,
}


class Lineage(object):
    """All evidence attributed to one lineage root."""

    def __init__(self, root_pid, extents, config):
        self.root_pid = root_pid
        self.memory = MemoryEvidence(extents, config)
        self.process = ProcessEvidence()
        self.network = NetworkEvidence()
        self.last_activity = 0.0
        # None, not 0.0: "never fired" is not the same as "fired at the epoch",
        # and treating it as a timestamp makes the first fire depend on how far
        # the clock happens to be from zero.
        self.last_fire = None
        self.last_leaf = (0, None)     # (pid, comm) that most recently acted
        # Every leaf that contributed, not just the last one. A collector is a
        # script driving several short-lived children; naming only whichever
        # happened to act last tells an investigator almost nothing, and can
        # actively mislead -- the last thing to run is often the least
        # interesting. Bounded so a busy lineage cannot grow without limit.
        self.leaves = OrderedDict()
        # Rare doors this actor opened, and whether it was recognised.
        self.rare_doors = {}

    MAX_LEAVES = 256

    def note_leaf(self, ts, leaf_pid, leaf_comm, evt_type):
        entry = self.leaves.get(leaf_pid)
        if entry is None:
            if len(self.leaves) >= self.MAX_LEAVES:
                self.leaves.popitem(last=False)
            entry = {
                "pid": leaf_pid,
                "comm": leaf_comm,
                "first_seen": round(ts, 6),
                "events": 0,
                "namespaces": set(),
            }
            self.leaves[leaf_pid] = entry
        entry["last_seen"] = round(ts, 6)
        entry["events"] += 1
        ns = _EVENT_NAMESPACE.get(evt_type)
        if ns:
            entry["namespaces"].add(ns)

    @property
    def idle(self):
        return self.memory.empty and self.process.empty and self.network.empty


class Engine(object):
    def __init__(self, config, extents, hook, clock=time.time, pid_source=None,
                 allowlist=None, throttle=None, identity=None):
        self.config = config
        self.extents = extents
        self.hook = hook
        self.clock = clock
        # Injectable so the trigger logic can be tested without a procfs.
        self.pid_source = pid_source or live_pids
        self.allowlist = allowlist if allowlist is not None else Allowlist([])
        self.throttle = throttle if throttle is not None else NullThrottle()
        self.identity = identity if identity is not None else IdentityResolver()
        self.lineages = {}
        self.cache = LineageCache()
        self.fire_count = 0
        self.early_count = 0
        self.streaming_count = 0
        # Dedupe: one early check per (actor, leaf, door). A program that
        # reopens /proc/kcore in a loop should not produce a record per open.
        self._rare_checked = {}
        # Dedupe: one streaming record per (actor, target) per cooldown. The
        # kernel delivers an event every few megabytes, and a dump that fired
        # once must not fire again on every subsequent flush.
        self._streaming_fired = {}
        self._live_pid_count = max(len(self.pid_source()), 1)

    # -- ingest ---------------------------------------------------------------

    def _lineage(self, root_pid):
        lin = self.lineages.get(root_pid)
        if lin is None:
            lin = Lineage(root_pid, self.extents, self.config)
            self.lineages[root_pid] = lin
        return lin

    def handle_event(self, ts, evt_type, root_pid, leaf_pid, leaf_comm,
                     target_pid, arg32, off, length, target_root_pid=0, leaf_tgid=None):
        """Ingest one kernel event.  ``ts`` is wall-clock seconds."""
        lin = self._lineage(root_pid)
        lin.last_activity = ts
        lin.last_leaf = (leaf_pid, leaf_comm)
        lin.note_leaf(ts, leaf_pid, leaf_comm, evt_type)

        if (evt_type == EV_MEM_READ and arg32 == B_PIDMEM
                and target_pid != (leaf_tgid if leaf_tgid is not None else leaf_pid)
                and target_root_pid != root_pid):
            lin.memory.record_process_read(ts, target_pid, target_root_pid, off, length)

        if evt_type in (EV_MEM_READ, EV_MEM_MMAP):
            onto = lin.memory.record_read(ts, arg32, target_pid, off, length)
            if onto is not None:
                # Inline, not on the next tick. A full dump finishes in well
                # under a second, so a one-second evaluation would report a
                # read that was already over.
                return self._handle_streaming(ts, lin, leaf_pid, leaf_comm,
                                              onto[0], onto[1])
        elif evt_type == EV_PROC_META:
            lin.process.record(ts, target_pid, arg32)
        elif evt_type == EV_NET_TABLE:
            lin.network.record_table(ts, arg32)
        elif evt_type == EV_SOCK_DIAG:
            lin.network.record_sock_diag(ts, arg32)
        elif evt_type == EV_MODULE:
            lin.memory.record_module_load(ts, leaf_pid, leaf_comm)
        elif evt_type == EV_RARE_OPEN:
            # Handled inline rather than on the next tick. A full memory dump
            # finishes in well under a second, so waiting for the 1s
            # evaluation would mean responding after it was over.
            return self._handle_rare_open(ts, lin, leaf_pid, leaf_comm, arg32)
        return None

    # -- streaming tier: the shape of the read --------------------------------

    def _handle_streaming(self, ts, lin, leaf_pid, leaf_comm, label, detail):
        """A read whose shape says it is on track to take the whole target."""
        key = (lin.root_pid, label)
        last = self._streaming_fired.get(key)
        if last is not None and ts - last < self.config.refire_cooldown_seconds:
            return None
        self._streaming_fired[key] = ts

        self.streaming_count += 1
        event = self._build_streaming_event(lin, ts, label, detail,
                                            leaf_pid, leaf_comm)
        self.hook.fire(event)
        return event

    def _build_streaming_event(self, lin, now, label, detail, leaf_pid, leaf_comm):
        info = self.cache.describe(lin.root_pid)
        pct = detail["burst_fraction"] * 100.0
        rate = detail["bytes_per_second"]
        return {
            "timestamp": _iso_utc(now),
            "epoch": round(now, 6),
            "event": "volatile_acquisition_in_progress",
            "tier": TIER_STREAMING,
            # High confidence about the TRAJECTORY. Nothing legitimate streams
            # a whole-machine memory interface end to end at this rate. It says
            # nothing about how much has been taken yet -- deliberately, since
            # the whole point is to speak before that is a large number.
            "confidence": "high",
            "trigger": {
                "rule": "read_on_track_to_take_everything",
                "target": label,
                "namespaces": [NS_MEMORY],
                "required": 0,
                "window_seconds": self.config.window_seconds,
                "reasons": [
                    "read %d bytes of %s in %d run(s) over %.3fs (%.2f%% so far)"
                    % (detail["burst_bytes"], label, detail["burst_runs"],
                       detail["burst_seconds"], pct),
                    "at this rate the whole target would be taken in %.1fs, "
                    "inside the %.0fs window"
                    % (detail["projected_seconds"],
                       self.config.trajectory_projection_seconds),
                ] + ([] if rate is None else
                     ["sustained %.1f MiB/s" % (rate / float(1 << 20))]),
            },
            "actor": {
                "root_pid": lin.root_pid,
                "root_comm": info.get("comm"),
                "root_cmdline": info.get("cmdline"),
                "root_alive_at_first_sight": info.get("alive_at_first_sight"),
                "leaf_pid": leaf_pid,
                "leaf_comm": leaf_comm,
                "leaves": _leaves(lin, now, self.config.window_seconds),
            },
            "evidence": {"trajectory": dict(detail, target=label)},
            "detector": {"version": 3, "thresholds": self.config.as_dict()},
        }

    # -- early tier: the rare-door allowlist ----------------------------------

    def _handle_rare_open(self, ts, lin, leaf_pid, leaf_comm, bucket):
        """One of the three whole-machine memory doors was opened.

        Order matters here. Identifying the caller means hashing its
        executable, which takes milliseconds, while reacting to the open takes
        a fraction of one. So the actor is throttled FIRST and released
        immediately if it turns out to be recognised -- a legitimate tool
        loses a few milliseconds, where checking first would let an
        unrecognised one run at full speed for the whole check.
        """
        if not self.config.flag_unallowlisted_rare_door:
            return None

        key = (lin.root_pid, leaf_pid, bucket)
        if key in self._rare_checked:
            return None
        self._rare_checked[key] = ts

        door = BUCKET_NAME.get(bucket, "bucket%d" % bucket)

        throttled, throttle_detail = self.throttle.apply(leaf_pid, now=ts)

        identity = self.identity.resolve(leaf_pid)
        allowed, reason = self.allowlist.check(identity)

        if allowed:
            if throttled:
                released, release_detail = self.throttle.release(leaf_pid)
                throttle_detail = "released immediately: " + (
                    release_detail if released else throttle_detail)
            # Recognised. No early record -- but it stays fully subject to the
            # normal completeness rule, which is unchanged. Being on the
            # allowlist exempts you from the early flag, not from being
            # measured.
            lin.rare_doors[door] = {"allowed": True, "reason": reason,
                                    "identity": identity.as_dict()}
            return None

        lin.rare_doors[door] = {"allowed": False, "reason": reason,
                                "identity": identity.as_dict()}
        self.early_count += 1
        event = self._build_early_event(lin, ts, door, leaf_pid, leaf_comm,
                                        identity, reason,
                                        throttled, throttle_detail)
        self.hook.fire(event)
        return event

    def _build_early_event(self, lin, now, door, leaf_pid, leaf_comm,
                           identity, reason, throttled, throttle_detail):
        info = self.cache.describe(lin.root_pid)
        return {
            "timestamp": _iso_utc(now),
            "epoch": round(now, 6),
            "event": "volatile_acquisition_suspected",
            "tier": TIER_EARLY,
            # High confidence about the ANOMALY -- essentially nothing on a
            # normal system opens these three interfaces -- but this says
            # nothing yet about how much was taken. That is what the
            # confirmed tier measures.
            "confidence": "high",
            "trigger": {
                "rule": "unallowlisted_rare_door",
                "door": door,
                "namespaces": [],
                "required": 0,
                "window_seconds": self.config.window_seconds,
                "reasons": [
                    "%s opened %s and %s"
                    % (identity.path or leaf_comm or "an unidentified program",
                       door, reason)
                ],
            },
            "actor": {
                "root_pid": lin.root_pid,
                "root_comm": info.get("comm"),
                "root_cmdline": info.get("cmdline"),
                "root_alive_at_first_sight": info.get("alive_at_first_sight"),
                "leaf_pid": leaf_pid,
                "leaf_comm": leaf_comm,
                "leaves": _leaves(lin, now, self.config.window_seconds),
                "executable": identity.as_dict(),
            },
            "evidence": {"rare_door": {"door": door, "allowlisted": False,
                                       "reason": reason}},
            "response": {
                "throttled": bool(throttled),
                "detail": throttle_detail,
            },
            "detector": {"version": 3, "thresholds": self.config.as_dict()},
        }

    # -- evaluate -------------------------------------------------------------

    def tick(self, now=None):
        """Evaluate every lineage.  Returns the list of events fired."""
        now = self.clock() if now is None else now
        self._live_pid_count = max(len(self.pid_source()), 1)
        # Throttles are time-limited so a mistake self-corrects.
        self.throttle.expire(now)
        fired = []

        for root_pid, lin in list(self.lineages.items()):
            results = self._evaluate(lin, now)
            hits = [ns for ns, (hit, _detail) in results.items() if hit]
            weight = self._weigh(hits, results)

            if weight >= self.config.trigger_namespaces_required:
                cooled = (
                    lin.last_fire is None
                    or now - lin.last_fire >= self.config.refire_cooldown_seconds
                )
                if cooled:
                    lin.last_fire = now
                    event = self._build_event(lin, now, hits, results, weight)
                    self.hook.fire(event)
                    self.fire_count += 1
                    fired.append(event)

            # Forget lineages that have gone quiet, to bound memory on a
            # long-running sensor.
            if lin.idle and now - lin.last_activity > self.config.lineage_idle_gc_seconds:
                del self.lineages[root_pid]
                self.cache.forget(root_pid)
                # The dedupe maps are keyed by lineage, so they must be
                # forgotten alongside it or they grow without bound on a
                # long-running sensor.
                for key in [k for k in self._streaming_fired if k[0] == root_pid]:
                    del self._streaming_fired[key]
                for key in [k for k in self._rare_checked if k[0] == root_pid]:
                    del self._rare_checked[key]

        return fired

    def _weigh(self, hits, results):
        """Count memory once at its strongest applicable weight.

        Whole-machine coverage and broad process-memory reads can each carry
        a default alert. Single-process coverage needs another namespace.
        """
        weight = 0
        for ns in hits:
            _hit, detail = results[ns]
            ns_weight = 1
            if ns == NS_MEMORY and detail:
                if detail.get("whole_machine_hit"):
                    ns_weight = self.config.memory_whole_machine_weight
                if detail.get("cross_process", {}).get("hit"):
                    ns_weight = max(ns_weight, 2)
            weight += ns_weight
        return weight

    def _evaluate(self, lin, now):
        return {
            NS_MEMORY: lin.memory.evaluate(now, self.config),
            NS_PROCESS: lin.process.evaluate(now, self.config, self._live_pid_count),
            NS_NETWORK: lin.network.evaluate(now, self.config),
        }

    # -- event record ---------------------------------------------------------

    def _build_event(self, lin, now, hits, results, weight=None):
        info = self.cache.describe(lin.root_pid)
        leaf_pid, leaf_comm = lin.last_leaf
        if weight is None:
            weight = self._weigh(hits, results)

        evidence = {}
        for ns in ALL_NAMESPACES:
            _hit, detail = results[ns]
            if detail:
                evidence[ns] = detail
        supp = lin.memory.supplementary(now, self.config.window_seconds)
        if supp:
            evidence["supplementary"] = supp
        if lin.rare_doors:
            evidence["rare_doors"] = lin.rare_doors

        cross_hit = results[NS_MEMORY][1] and results[NS_MEMORY][1].get("cross_process", {}).get("hit")
        return {
            "timestamp": _iso_utc(now),
            "epoch": round(now, 6),
            "event": "volatile_acquisition_detected",
            "tier": TIER_CONFIRMED,
            # Weight, not count. Two independent categories is a strong
            # statement, and so is all of physical memory on its own;
            # --sensitive deliberately accepts weaker evidence than either,
            # and the record says which you are looking at.
            "confidence": "high" if weight >= 2 and not cross_hit else "medium",
            "trigger": {
                "rule": "cross_process_memory_reads" if cross_hit else "namespace_thresholds",
                "namespaces": hits,
                "weight": weight,
                "required": self.config.trigger_namespaces_required,
                "window_seconds": self.config.window_seconds,
                "reasons": _reasons(hits, results),
            },
            "actor": {
                "root_pid": lin.root_pid,
                "root_comm": info.get("comm"),
                "root_cmdline": info.get("cmdline"),
                "root_alive_at_first_sight": info.get("alive_at_first_sight"),
                "leaf_pid": leaf_pid,
                "leaf_comm": leaf_comm,
                "leaves": _leaves(lin, now, self.config.window_seconds),
            },
            "evidence": evidence,
            "detector": {
                "version": 3,
                "thresholds": self.config.as_dict(),
            },
        }


def _leaves(lin, now, window):
    """Every leaf that acted inside the window, most recent first."""
    cutoff = now - window
    out = []
    for entry in lin.leaves.values():
        if entry.get("last_seen", 0) < cutoff:
            continue
        item = dict(entry)
        item["namespaces"] = sorted(entry["namespaces"])
        out.append(item)
    out.sort(key=lambda e: e.get("last_seen", 0), reverse=True)
    return out


def _iso_utc(epoch):
    """ISO-8601 UTC. utcfromtimestamp() is deprecated from Python 3.12, so use
    the timezone-aware form and normalise the offset back to a trailing Z."""
    dt = datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc)
    return dt.replace(tzinfo=None).isoformat() + "Z"


def _reasons(hits, results):
    """One short human sentence per namespace that crossed threshold."""
    out = []
    for ns in hits:
        _hit, detail = results[ns]
        if not detail:
            continue
        if ns == NS_MEMORY:
            cross = detail.get("cross_process", {})
            if cross.get("hit"):
                out.append("read %d distinct bytes across %d processes in %d target lineage groups"
                           % (cross["read_bytes"], cross["qualified_pids"], cross["target_groups"]))
            crossed = [t for t in detail["targets"] if t["crossed_threshold"]]
            if not crossed:
                continue
            top = crossed[0]
            out.append(
                "read %.1f%% of %s (%d of %d bytes, threshold %.0f%%)"
                % (
                    top["coverage"] * 100.0,
                    top["target"],
                    top["covered_bytes"],
                    top["extent_bytes"],
                    detail["threshold"] * 100.0,
                )
            )
        elif ns == NS_PROCESS:
            out.append(
                "%s: breadth %.2f over %d/%d pids, %d deep (%s)"
                % (
                    detail.get("reason") or "process enumeration",
                    detail["breadth"],
                    detail["pids_touched"],
                    detail["live_pids"],
                    detail["deep_pids"],
                    ", ".join(detail["sensitive_artifacts"]) or "no sensitive artifacts",
                )
            )
        elif ns == NS_NETWORK:
            out.append(
                "%s: %d /proc/net table(s) [%s], %d sock_diag dump(s)"
                % (
                    detail.get("reason") or "connection-state enumeration",
                    detail["table_count"],
                    ", ".join(detail["tables"]),
                    detail["sock_diag_dumps"],
                )
            )
    return out


def artifact_names(ids):
    return sorted(ARTIFACT_NAME.get(i, str(i)) for i in ids)
