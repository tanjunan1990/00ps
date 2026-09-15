"""The correlation engine: sliding window, trigger logic, event construction.

Everything above this reports facts.  This is the only place that decides
anything, which keeps the policy in one reviewable file.
"""

import datetime
import time

from .constants import (
    ALL_NAMESPACES,
    ARTIFACT_NAME,
    EV_MEM_MMAP,
    EV_MEM_READ,
    EV_MODULE,
    EV_NET_TABLE,
    EV_PROC_META,
    EV_SOCK_DIAG,
    NS_MEMORY,
    NS_NETWORK,
    NS_PROCESS,
)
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
    def __init__(self, config, extents, hook, clock=time.time, pid_source=None):
        self.config = config
        self.extents = extents
        self.hook = hook
        self.clock = clock
        # Injectable so the trigger logic can be tested without a procfs.
        self.pid_source = pid_source or live_pids
        self.lineages = {}
        self.cache = LineageCache()
        self.fire_count = 0
        self._live_pid_count = max(len(self.pid_source()), 1)

    # -- ingest ---------------------------------------------------------------

    def _lineage(self, root_pid):
        lin = self.lineages.get(root_pid)
        if lin is None:
            lin = Lineage(root_pid, self.extents, self.config)
            self.lineages[root_pid] = lin
        return lin

    def handle_event(self, ts, evt_type, root_pid, leaf_pid, leaf_comm,
                     target_pid, arg32, off, length):
        """Ingest one kernel event.  ``ts`` is wall-clock seconds."""
        lin = self._lineage(root_pid)
        lin.last_activity = ts
        lin.last_leaf = (leaf_pid, leaf_comm)
        lin.note_leaf(ts, leaf_pid, leaf_comm, evt_type)

        if evt_type in (EV_MEM_READ, EV_MEM_MMAP):
            lin.memory.record_read(ts, arg32, target_pid, off, length)
        elif evt_type == EV_PROC_META:
            lin.process.record(ts, target_pid, arg32)
        elif evt_type == EV_NET_TABLE:
            lin.network.record_table(ts, arg32)
        elif evt_type == EV_SOCK_DIAG:
            lin.network.record_sock_diag(ts, arg32)
        elif evt_type == EV_MODULE:
            lin.memory.record_module_load(ts, leaf_pid, leaf_comm)

    # -- evaluate -------------------------------------------------------------

    def tick(self, now=None):
        """Evaluate every lineage.  Returns the list of events fired."""
        now = self.clock() if now is None else now
        self._live_pid_count = max(len(self.pid_source()), 1)
        fired = []

        for root_pid, lin in list(self.lineages.items()):
            results = self._evaluate(lin, now)
            hits = [ns for ns, (hit, _detail) in results.items() if hit]

            if len(hits) >= self.config.trigger_namespaces_required:
                cooled = (
                    lin.last_fire is None
                    or now - lin.last_fire >= self.config.refire_cooldown_seconds
                )
                if cooled:
                    lin.last_fire = now
                    event = self._build_event(lin, now, hits, results)
                    self.hook.fire(event)
                    self.fire_count += 1
                    fired.append(event)

            # Forget lineages that have gone quiet, to bound memory on a
            # long-running sensor.
            if lin.idle and now - lin.last_activity > self.config.lineage_idle_gc_seconds:
                del self.lineages[root_pid]
                self.cache.forget(root_pid)

        return fired

    def _evaluate(self, lin, now):
        return {
            NS_MEMORY: lin.memory.evaluate(now, self.config),
            NS_PROCESS: lin.process.evaluate(now, self.config, self._live_pid_count),
            NS_NETWORK: lin.network.evaluate(now, self.config),
        }

    # -- event record ---------------------------------------------------------

    def _build_event(self, lin, now, hits, results):
        info = self.cache.describe(lin.root_pid)
        leaf_pid, leaf_comm = lin.last_leaf

        evidence = {}
        for ns in ALL_NAMESPACES:
            _hit, detail = results[ns]
            if detail:
                evidence[ns] = detail
        supp = lin.memory.supplementary(now, self.config.window_seconds)
        if supp:
            evidence["supplementary"] = supp

        return {
            "timestamp": _iso_utc(now),
            "epoch": round(now, 6),
            "event": "volatile_acquisition_detected",
            "trigger": {
                "namespaces": hits,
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
                "version": 1,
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
            top = detail["targets"][0]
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
