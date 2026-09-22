"""Configuration: defaults, rationale, and JSON loading.

Every threshold carries the reasoning for its default alongside it.  A tripwire
whose numbers cannot be defended is not much of a tripwire.
"""

import json

DEFAULTS = {
    "window_seconds": 60.0,
    "eval_interval_seconds": 1.0,
    "memory_coverage_threshold": 0.1,
    "memory_cross_process_min_pids": 5,
    "memory_cross_process_min_groups": 3,
    "memory_cross_process_min_bytes_per_pid": 64 << 10,
    "memory_cross_process_min_total_bytes": 1 << 20,
    "process_breadth_threshold": 0.7,
    "process_deep_pids_threshold": 20,
    "network_tables_threshold": 2,
    "trigger_namespaces_required": 2,
    "refire_cooldown_seconds": None,      # None -> same as window_seconds
    "logfile": "/var/log/volatile-tripwire.log",
    "max_journal_records": 20000,
    "lineage_idle_gc_seconds": 300.0,

    # --- trajectory tier: shape of the reading, judged early ---------------
    "enable_trajectory_tier": True,
    "trajectory_floor_bytes": 64 << 20,
    "trajectory_max_runs": 8,
    "trajectory_projection_seconds": None,   # None -> window_seconds
    "trajectory_gap_seconds": 2.0,

    # --- evidential weight -------------------------------------------------
    "memory_whole_machine_weight": 2,

    # --- rare-door allowlist (the three whole-machine memory interfaces) ---
    "rare_door_allowlist": [],
    "flag_unallowlisted_rare_door": True,

    # --- throttle response tier (OFF unless --throttle is also given) ------
    "throttle_cpu_percent": 5.0,
    "throttle_duration_seconds": 30.0,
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
        "Fraction of a target extent read in the window. 0.10 detects partial "
        "capture earlier; one process still needs another namespace by default.",
    "memory_cross_process_min_pids":
        "Distinct external process-memory targets with qualifying successful "
        "reads. Five excludes ordinary single-process debugging.",
    "memory_cross_process_min_groups":
        "Known target lineage groups required among qualifying pids. Three "
        "reduces alerts for debugging one process family; not proof of unrelatedness.",
    "memory_cross_process_min_bytes_per_pid":
        "Distinct bytes successfully read per qualifying pid. 64 KiB filters "
        "tiny inspection reads without requiring a fraction of its mappings.",
    "memory_cross_process_min_total_bytes":
        "Sum of distinct virtual-address bytes across qualifying pids. 1 MiB "
        "is a tunable evidence floor, not proof of malicious intent or unique RAM.",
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
        "Cap on retained records per (lineage, target) journal. Adjacent reads "
        "merge only at equal timestamps. On overflow oldest records are "
        "dropped, conservatively under-reporting coverage.",
    "lineage_idle_gc_seconds":
        "Lineages with no evidence for this long are forgotten, bounding "
        "memory on a long-running sensor.",
    "enable_trajectory_tier":
        "Whether to judge the SHAPE of a read as well as its total. The "
        "completeness rule can only speak once most of the damage is done; "
        "this tier asks instead whether a read is on track to take everything, "
        "which is answerable within the first few megabytes. Set false to rely "
        "purely on the completeness thresholds.",
    "trajectory_floor_bytes":
        "Bytes one actor must newly read from one whole-machine target before "
        "the shape is judged at all. An evidence floor, not a threshold: never "
        "draw a conclusion from a trickle. 64 MiB is about 3% of a 2 GiB "
        "machine, and is reached a few milliseconds into a real dump.",
    "trajectory_max_runs":
        "Maximum number of discontiguous pieces the bytes may have arrived in. "
        "Acquisition sweeps; a debugger or profiler pokes. A purely sequential "
        "reader lands in 1 run, and a target made of several real chunks lands "
        "in as many, so this sits just above the number of chunks a machine's "
        "memory is genuinely split into.",
    "trajectory_projection_seconds":
        "The horizon the projection is measured against: fire only if the "
        "observed rate would consume the target's WHOLE extent within this "
        "long. Expressed as a projection rather than a byte rate so the rule "
        "scales itself to the size of the machine instead of needing tuning "
        "per host. Defaults to one window.",
    "trajectory_gap_seconds":
        "Silence that ends a burst. After this long with no reads from a "
        "target the shape state is discarded and the next read starts over. "
        "This is what makes slow, paused reading fall outside this tier -- a "
        "known and deliberate gap.",
    "memory_whole_machine_weight":
        "How much a memory hit on a WHOLE-MACHINE target (/dev/mem, "
        "/dev/crash, /proc/kcore) counts toward the trigger. 2 means it fires "
        "on its own, which is correct: taking all of memory needs no "
        "corroboration, and requiring a second category is what let a "
        "memory-only acquisition pass. Process and network stay at 1 so a "
        "broad but routine sweep still needs a partner. Set to 1 to restore "
        "the flat count.",
    "rare_door_allowlist":
        "Programs permitted to open /dev/mem, /dev/crash or /proc/kcore, as "
        "{path, sha256} entries. BOTH must match: hash alone would accept a "
        "trusted binary copied anywhere, path alone would be defeated by "
        "overwriting the file. Applies to these three interfaces ONLY -- an "
        "allowlist for /proc or the network tables would be endless, and the "
        "completeness rule already handles those correctly.",
    "flag_unallowlisted_rare_door":
        "Whether opening a rare door without being on the allowlist is itself "
        "suspicious, regardless of how much has been read. Justified because "
        "on a normal system essentially nothing opens these three interfaces "
        "at all, so the open is the anomaly. Set false to rely purely on the "
        "completeness thresholds.",
    "throttle_cpu_percent":
        "CPU quota applied to an unrecognised actor on a rare door. 5% "
        "measured as a ~24x slowdown on memory dumping, which is CPU-bound. "
        "Only used when --throttle is passed.",
    "throttle_duration_seconds":
        "How long a throttle lasts before automatic release. Bounded so a "
        "mistake self-corrects rather than needing intervention.",
}

_FLOAT_KEYS = {
    "window_seconds",
    "eval_interval_seconds",
    "memory_coverage_threshold",
    "process_breadth_threshold",
    "refire_cooldown_seconds",
    "lineage_idle_gc_seconds",
    "trajectory_projection_seconds",
    "trajectory_gap_seconds",
    "throttle_cpu_percent",
    "throttle_duration_seconds",
}
_INT_KEYS = {
    "memory_cross_process_min_pids",
    "memory_cross_process_min_groups",
    "memory_cross_process_min_bytes_per_pid",
    "memory_cross_process_min_total_bytes",
    "process_deep_pids_threshold",
    "network_tables_threshold",
    "trigger_namespaces_required",
    "max_journal_records",
    "trajectory_floor_bytes",
    "trajectory_max_runs",
    "memory_whole_machine_weight",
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
            value = self._values[key]
            if key == "rare_door_allowlist":
                value = "%d entr%s" % (len(value), "y" if len(value) == 1 else "ies")
            out.append("  %-*s  %s" % (width, key, value))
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
    if values["trajectory_projection_seconds"] is None:
        values["trajectory_projection_seconds"] = values["window_seconds"]

    _validate(values)
    return Config(values)


def _validate(v):
    for key in ("memory_cross_process_min_pids", "memory_cross_process_min_groups",
                "memory_cross_process_min_bytes_per_pid", "memory_cross_process_min_total_bytes"):
        if v[key] < 1:
            raise ValueError("%s must be >= 1" % key)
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
    if not 0 < v["throttle_cpu_percent"] <= 100:
        raise ValueError("throttle_cpu_percent must be in (0, 100]")
    if v["throttle_duration_seconds"] <= 0:
        raise ValueError("throttle_duration_seconds must be > 0")
    if v["trajectory_floor_bytes"] < 1:
        raise ValueError("trajectory_floor_bytes must be >= 1")
    if v["trajectory_max_runs"] < 1:
        raise ValueError("trajectory_max_runs must be >= 1")
    if v["trajectory_projection_seconds"] <= 0:
        raise ValueError("trajectory_projection_seconds must be > 0")
    if v["trajectory_gap_seconds"] <= 0:
        raise ValueError("trajectory_gap_seconds must be > 0")
    if not 1 <= v["memory_whole_machine_weight"] <= 3:
        raise ValueError("memory_whole_machine_weight must be 1, 2 or 3")
    if not isinstance(v["rare_door_allowlist"], list):
        raise ValueError("rare_door_allowlist must be a list of objects")
