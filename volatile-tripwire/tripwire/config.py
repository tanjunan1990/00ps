"""Configuration: defaults, rationale, and JSON loading.

Every threshold carries the reasoning for its default alongside it.  A tripwire
whose numbers cannot be defended is not much of a tripwire.
"""

import json

DEFAULTS = {
    "window_seconds": 60.0,
    "eval_interval_seconds": 1.0,
    "memory_coverage_threshold": 0.8,
    "process_breadth_threshold": 0.7,
    "process_deep_pids_threshold": 20,
    "network_tables_threshold": 2,
    "trigger_namespaces_required": 2,
    "refire_cooldown_seconds": None,      # None -> same as window_seconds
    "logfile": "/var/log/volatile-tripwire.log",
    "max_journal_records": 20000,
    "lineage_idle_gc_seconds": 300.0,
}

RATIONALE = {
    "window_seconds":
        "Burst window. Long enough to span a scripted collection sequence "
        "(dump memory, walk /proc, read the connection tables), short enough "
        "that unrelated routine activity does not accumulate into a hit.",
    "eval_interval_seconds":
        "How often thresholds are re-evaluated. Bounds detection latency; "
        "cheap because evaluation is pure arithmetic over small structures.",
    "memory_coverage_threshold":
        "Fraction of a target's real extent one lineage must read. Acquisition "
        "takes EVERYTHING; partial reads of memory are normal (debuggers, "
        "profilers, crash handlers). 0.8 leaves room for the unreadable holes "
        "and skipped reserved regions that real dumpers hit.",
    "process_breadth_threshold":
        "Distinct pids touched / live pid count. A collector enumerates nearly "
        "the whole process table. 0.7 tolerates processes that start or exit "
        "part-way through a sweep.",
    "process_deep_pids_threshold":
        "Processes whose SENSITIVE artifacts (environ/maps/smaps/fd/exe) were "
        "read. Sufficient on its own, because reading these across dozens of "
        "processes has no routine explanation. Well above what a debugger or a "
        "single ps invocation touches.",
    "network_tables_threshold":
        "Distinct /proc/net protocol tables read. Reading one is routine -- a "
        "health check reads /proc/net/tcp. Reading several protocol families "
        "in a burst is enumeration. A sock_diag dump counts on its own.",
    "trigger_namespaces_required":
        "Namespaces that must be hit by one lineage in one window before we "
        "fire. 2-of-3 is the low-false-positive default: cross-namespace "
        "sweeping is what live-response collection looks like and what a "
        "single-purpose monitoring agent does not do. --sensitive sets this "
        "to 1.",
    "refire_cooldown_seconds":
        "Per-lineage suppression after a fire. Without it a collector that "
        "runs for ten minutes writes hundreds of near-identical records and "
        "the log becomes unreadable. Defaults to one window.",
    "logfile":
        "Where the structured event records are appended, one JSON object per "
        "line.",
    "max_journal_records":
        "Cap on retained coverage records per (lineage, target). Sequential "
        "readers coalesce to a handful; only a random-offset reader can grow "
        "this. On overflow the OLDEST records are dropped, which can only "
        "ever UNDER-report coverage.",
    "lineage_idle_gc_seconds":
        "Lineages with no evidence for this long are forgotten, bounding "
        "memory on a long-running sensor.",
}

_FLOAT_KEYS = {
    "window_seconds",
    "eval_interval_seconds",
    "memory_coverage_threshold",
    "process_breadth_threshold",
    "refire_cooldown_seconds",
    "lineage_idle_gc_seconds",
}
_INT_KEYS = {
    "process_deep_pids_threshold",
    "network_tables_threshold",
    "trigger_namespaces_required",
    "max_journal_records",
}


class Config(object):
    def __init__(self, values):
        self._values = values
        for key, val in values.items():
            setattr(self, key, val)

    def as_dict(self):
        return dict(self._values)

    def describe(self):
        width = max(len(k) for k in self._values)
        out = []
        for key in sorted(self._values):
            out.append("  %-*s  %s" % (width, key, self._values[key]))
        return "\n".join(out)


def load(path=None, overrides=None):
    """Build a Config from defaults, an optional JSON file, and CLI overrides.

    Unknown keys in the file are an error rather than a silent no-op: a typo in
    a threshold name would otherwise leave the tool running on a default the
    operator believes they changed.
    """
    values = dict(DEFAULTS)

    if path:
        with open(path) as fh:
            loaded = json.load(fh)
        if not isinstance(loaded, dict):
            raise ValueError("%s: top level must be a JSON object" % path)
        # Keys beginning with "_" are treated as comments -- JSON has none,
        # and the shipped example uses "_comment" to explain itself.
        loaded = {k: v for k, v in loaded.items() if not k.startswith("_")}
        unknown = set(loaded) - set(DEFAULTS)
        if unknown:
            raise ValueError(
                "%s: unknown config key(s): %s" % (path, ", ".join(sorted(unknown)))
            )
        values.update(loaded)

    for key, val in (overrides or {}).items():
        if val is not None:
            values[key] = val

    for key in _FLOAT_KEYS:
        if values.get(key) is not None:
            values[key] = float(values[key])
    for key in _INT_KEYS:
        if values.get(key) is not None:
            values[key] = int(values[key])

    if values["refire_cooldown_seconds"] is None:
        values["refire_cooldown_seconds"] = values["window_seconds"]

    _validate(values)
    return Config(values)


def _validate(v):
    if v["window_seconds"] <= 0:
        raise ValueError("window_seconds must be > 0")
    if not 0 < v["memory_coverage_threshold"] <= 1.0:
        raise ValueError("memory_coverage_threshold must be in (0, 1]")
    if not 0 < v["process_breadth_threshold"] <= 1.0:
        raise ValueError("process_breadth_threshold must be in (0, 1]")
    if v["process_deep_pids_threshold"] < 1:
        raise ValueError("process_deep_pids_threshold must be >= 1")
    if v["network_tables_threshold"] < 1:
        raise ValueError("network_tables_threshold must be >= 1")
    if not 1 <= v["trigger_namespaces_required"] <= 3:
        raise ValueError("trigger_namespaces_required must be 1, 2 or 3")
