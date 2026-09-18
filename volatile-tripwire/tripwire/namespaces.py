"""Per-namespace evidence accumulation and scoring.

Each namespace collects facts from the kernel over a sliding window and answers
one question: did this lineage cross the threshold?

Nothing here knows about tool names, and nothing here knows about the
self-test.  The detection logic is general by construction.
"""

from collections import deque

from .constants import (
    ARTIFACT_NAME,
    B_CRASH,
    B_DEVMEM,
    B_KCORE,
    B_PIDMEM,
    BUCKET_NAME,
    TABLE_NAME,
    is_sensitive,
    is_whole_machine,
)
from .intervals import IntervalSet
from .trajectory import StreamTracker


class TimedCoverage(object):
    """Byte coverage of one target by one lineage, over a sliding window.

    Records are kept as a journal of (ts, start, end) rather than folded
    straight into an IntervalSet, because the window slides: bytes read 61
    seconds ago must stop counting.  An IntervalSet cannot un-merge, so the
    merged view is rebuilt from the surviving journal entries on evaluation.

    A sequential reader appends contiguous runs, which coalesce into the
    previous record.  A 4 GiB sequential dump therefore lands as a handful of
    journal entries, not millions.  Only a random-offset reader can grow the
    journal, and that is what ``max_records`` bounds.
    """

    def __init__(self, extent, extent_bytes, max_records, degraded=False):
        # ``extent`` may be None in degraded mode, meaning "count everything".
        self.extent = extent
        self.extent_bytes = extent_bytes
        self.degraded = degraded
        self.max_records = max_records
        self._journal = deque()
        self._dropped = 0
        self.last_ts = 0.0

    def record(self, ts, start, end):
        if end <= start or self.extent_bytes <= 0:
            return
        self.last_ts = ts
        if self.extent is None:
            # Degraded: we cannot tell which bytes were real, so count the
            # read as-is against total RAM.  Over-reports; flagged in output.
            self._append(ts, start, end)
            return
        for seg_start, seg_end in self.extent.overlaps(start, end):
            lo, hi = max(seg_start, start), min(seg_end, end)
            if lo < hi:
                self._append(ts, lo, hi)

    def _append(self, ts, lo, hi):
        journal = self._journal
        if journal and journal[-1][2] == lo:
            # Contiguous with the previous record: extend it in place and
            # refresh its timestamp so the whole run ages as one unit.
            journal[-1][0] = ts
            journal[-1][2] = hi
            return
        journal.append([ts, lo, hi])
        while len(journal) > self.max_records:
            # Dropping the OLDEST records can only ever under-report coverage,
            # never over-report it.  That is the safe direction to fail.
            journal.popleft()
            self._dropped += 1

    def evaluate(self, now, window):
        """Expire old records, then return (coverage, covered_bytes, runs)."""
        cutoff = now - window
        journal = self._journal
        while journal and journal[0][0] < cutoff:
            journal.popleft()
        if not journal or self.extent_bytes <= 0:
            return 0.0, 0, 0
        merged = IntervalSet()
        for _ts, lo, hi in journal:
            merged.add(lo, hi)
        covered = merged.covered
        if self.extent is None:
            # Degraded mode: clamp so the fraction stays meaningful even
            # though the numerator is not trustworthy.
            covered = min(covered, self.extent_bytes)
        return covered / float(self.extent_bytes), covered, len(merged)

    @property
    def empty(self):
        return not self._journal


class MemoryEvidence(object):
    """Physical-memory acquisition evidence for one lineage.

    A hit is scored per-target, never aggregated: reading 40% of /dev/mem and
    40% of /proc/kcore is not 80% of anything, and adding them would double
    count the same physical bytes reached through two different doors.

    Two independent things are measured per target.  ``TimedCoverage`` answers
    "how much has been taken", which is the completeness rule and can only
    speak late.  ``StreamTracker`` answers "is this on track to take
    everything", which speaks within the first few megabytes.  They share the
    same stream of reads and neither affects the other.
    """

    def __init__(self, extents, config):
        self._extents = extents
        self._config = config
        self._targets = {}                 # key -> TimedCoverage
        self._streams = {}                 # key -> StreamTracker
        self._labels = {}
        self._buckets = {}                 # key -> bucket id
        self.module_loads = deque(maxlen=64)

    def _target(self, bucket, target_pid):
        key = (bucket, target_pid if bucket == B_PIDMEM else 0)
        cov = self._targets.get(key)
        if cov is None:
            extent, denom = self._extents.for_bucket(bucket, target_pid)
            degraded = bucket == B_KCORE and extent is None
            cov = TimedCoverage(
                extent, denom, self._config.max_journal_records, degraded
            )
            self._targets[key] = cov
            label = BUCKET_NAME.get(bucket, "bucket%d" % bucket)
            if bucket == B_PIDMEM:
                label = "/proc/%d/mem" % target_pid
            self._labels[key] = label
            self._buckets[key] = bucket
            # Phase 1 judges shape on the whole-machine doors only. Reading all
            # of ONE process's memory is what a debugger or a checkpoint tool
            # does routinely, so it needs a discriminator this rule does not
            # have yet and is left to the completeness rule.
            if is_whole_machine(bucket):
                self._streams[key] = StreamTracker(denom, self._config)
        return cov

    def record_read(self, ts, bucket, target_pid, off, length):
        """Record one read.  Returns (label, detail) if the SHAPE of the
        reading now says this is on track to take the whole target, else None.

        Returned rather than acted on here: this module reports, and the engine
        decides. Deduplication and cooldown are the engine's business.
        """
        if bucket not in (B_DEVMEM, B_CRASH, B_KCORE, B_PIDMEM):
            return None
        cov = self._target(bucket, target_pid)
        cov.record(ts, off, off + length)

        if not self._config.enable_trajectory_tier:
            return None
        key = (bucket, target_pid if bucket == B_PIDMEM else 0)
        stream = self._streams.get(key)
        if stream is None:
            return None
        # Clip to the countable extent for the same reason coverage is clipped:
        # bytes that are not real memory must not make a read look bigger or
        # faster than it was.
        if cov.extent is not None:
            for seg_start, seg_end in cov.extent.overlaps(off, off + length):
                lo, hi = max(seg_start, off), min(seg_end, off + length)
                if lo < hi:
                    stream.record(ts, lo, hi)
        else:
            stream.record(ts, off, off + length)

        fires, detail = stream.evaluate()
        if not fires:
            return None
        return self._labels[key], detail

    def record_module_load(self, ts, pid, comm):
        self.module_loads.append({"ts": ts, "pid": pid, "comm": comm})

    def evaluate(self, now, config):
        """Return (hit, detail)."""
        targets = []
        hit = False
        whole_machine_hit = False
        for key, cov in list(self._targets.items()):
            coverage, covered, runs = cov.evaluate(now, config.window_seconds)
            if covered == 0:
                continue
            crossed = coverage >= config.memory_coverage_threshold
            hit = hit or crossed
            whole = is_whole_machine(self._buckets.get(key))
            if crossed and whole:
                whole_machine_hit = True
            targets.append(
                {
                    "target": self._labels[key],
                    "coverage": round(coverage, 6),
                    "covered_bytes": covered,
                    "extent_bytes": cov.extent_bytes,
                    "runs": runs,
                    "degraded": cov.degraded,
                    "crossed_threshold": crossed,
                    "whole_machine": whole,
                }
            )
        if not targets:
            return False, None
        targets.sort(key=lambda t: t["coverage"], reverse=True)
        return hit, {
            "targets": targets,
            "threshold": config.memory_coverage_threshold,
            # Taking all of PHYSICAL memory is a different statement from
            # reading all of one process's. The engine weights them
            # differently, so the distinction is reported rather than inferred
            # from the target label.
            "whole_machine_hit": whole_machine_hit,
        }

    def supplementary(self, now, window):
        cutoff = now - window
        return [m for m in self.module_loads if m["ts"] >= cutoff]

    @property
    def empty(self):
        return all(c.empty for c in self._targets.values()) and not self.module_loads


class ProcessEvidence(object):
    """Process-set enumeration evidence for one lineage.

    Stored as (target_pid, artifact) -> last timestamp.  Deduplicating this way
    bounds memory at roughly (live pids x artifact classes) regardless of how
    many times the actor re-reads the same file, which a raw event journal
    would not.
    """

    def __init__(self):
        self._seen = {}

    def record(self, ts, target_pid, artifact):
        self._seen[(target_pid, artifact)] = ts

    def evaluate(self, now, config, live_pid_count):
        cutoff = now - config.window_seconds
        pids = set()
        deep = set()
        sensitive = set()
        routine = set()
        for (pid, artifact), ts in list(self._seen.items()):
            if ts < cutoff:
                del self._seen[(pid, artifact)]
                continue
            pids.add(pid)
            if is_sensitive(artifact):
                deep.add(pid)
                sensitive.add(artifact)
            else:
                routine.add(artifact)

        if not pids:
            return False, None

        # The denominator is counted at evaluation time, but the numerator
        # accumulated over the whole window -- so processes that exited
        # mid-sweep can leave us having touched MORE pids than are currently
        # alive, and a naive ratio reports "128 of 127 live pids" = 1.008.
        # Those pids were real and alive when they were read, so the honest
        # denominator is "processes that existed during the window": at least
        # as many as we actually touched.
        live = max(live_pid_count, len(pids), 1)
        breadth = len(pids) / float(live)
        deep_pids = len(deep)

        # The rule, and why it is not the literal "breadth OR depth":
        #
        #   A routine monitoring agent reads /stat (and maybe /statm, /status)
        #   for every process on the box.  That scores breadth 1.0.  Firing on
        #   breadth alone would make every metrics collector a detection.
        #
        #   So broad enumeration only counts when at least one SENSITIVE
        #   artifact is in the mix -- and a narrow but deep sweep, dozens of
        #   processes' environ/maps/fd, counts on its own regardless of how
        #   small a fraction of the process table it represents.
        broad_and_deep = (
            breadth >= config.process_breadth_threshold and len(sensitive) >= 1
        )
        deep_enough = deep_pids >= config.process_deep_pids_threshold
        hit = broad_and_deep or deep_enough

        return hit, {
            "breadth": round(breadth, 6),
            "pids_touched": len(pids),
            "live_pids": live,
            "deep_pids": deep_pids,
            "sensitive_artifacts": sorted(ARTIFACT_NAME[a] for a in sensitive),
            "routine_artifacts": sorted(ARTIFACT_NAME[a] for a in routine),
            "breadth_threshold": config.process_breadth_threshold,
            "deep_pids_threshold": config.process_deep_pids_threshold,
            "reason": (
                "broad enumeration with sensitive artifacts"
                if broad_and_deep
                else ("deep sweep of %d processes" % deep_pids if deep_enough else None)
            ),
        }

    @property
    def empty(self):
        return not self._seen


class NetworkEvidence(object):
    """Connection-state acquisition evidence for one lineage.

    Both paths are covered.  /proc/net is what older and simpler tools read;
    sock_diag netlink is what modern ss-style tools use, and it never touches
    /proc/net at all.  A detector watching only one of them has an obvious gap.
    """

    def __init__(self):
        self._tables = {}                  # table id -> last ts
        self._dumps = deque(maxlen=256)    # (ts, confirmed)

    def record_table(self, ts, table_id):
        self._tables[table_id] = ts

    def record_sock_diag(self, ts, confirmed):
        self._dumps.append((ts, bool(confirmed)))

    def evaluate(self, now, config):
        cutoff = now - config.window_seconds
        for tid, ts in list(self._tables.items()):
            if ts < cutoff:
                del self._tables[tid]
        dumps = [d for d in self._dumps if d[0] >= cutoff]

        if not self._tables and not dumps:
            return False, None

        n_tables = len(self._tables)
        hit = n_tables >= config.network_tables_threshold or len(dumps) >= 1

        return hit, {
            "tables": sorted(TABLE_NAME.get(t, str(t)) for t in self._tables),
            "table_count": n_tables,
            "sock_diag_dumps": len(dumps),
            "sock_diag_confirmed": sum(1 for d in dumps if d[1]),
            "tables_threshold": config.network_tables_threshold,
            "reason": (
                "sock_diag dump"
                if dumps
                else ("%d protocol tables read" % n_tables if hit else None)
            ),
        }

    @property
    def empty(self):
        return not self._tables and not self._dumps
