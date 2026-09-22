"""Whole-machine read shape, independent of coverage and process breadth.

A burst qualifies after its byte floor, merged-range limit and projected
full-target duration pass. Merged ranges do not prove forward read order;
legitimate bulk readers can also qualify. Slow or paused reads can evade this
rule. Modeled coverage now defaults to 10%, and successful reads across process
targets have a separate rule in namespaces.py.
"""

from .intervals import IntervalSet


class StreamTracker(object):
    """The shape of one actor's reading of one target, over the current burst.

    Coverage is held as an ``IntervalSet`` rather than a running byte count so
    that re-reading the same region cannot inflate the total.  ``add()``
    returns only NEWLY covered bytes, and ``len()`` is the run count, so both
    quantities the rule needs come from one structure that is already
    unit-tested on its own.
    """

    def __init__(self, extent_bytes, config):
        self.extent_bytes = int(extent_bytes)
        self._config = config
        self._covered = IntervalSet()
        self.first_ts = None
        self.last_ts = None
        self.bursts = 0

    # -- ingest ---------------------------------------------------------------

    def record(self, ts, start, end):
        """Add one read.  Starts a new burst if the previous one went quiet."""
        if end <= start:
            return
        if (self.last_ts is not None
                and ts - self.last_ts > self._config.trajectory_gap_seconds):
            self._reset(ts)
        if self.first_ts is None:
            self.first_ts = ts
            self.bursts += 1
        self.last_ts = ts
        self._covered.add(start, end)

    def _reset(self, ts):
        self._covered = IntervalSet()
        self.first_ts = None
        self.last_ts = None

    # -- judgement ------------------------------------------------------------

    @property
    def floor_bytes(self):
        """Evidence floor: never judge a trickle.

        Clamped to the extent so the rule still means something on a target
        smaller than the configured floor.
        """
        return min(int(self._config.trajectory_floor_bytes), self.extent_bytes)

    @property
    def elapsed(self):
        if self.first_ts is None or self.last_ts is None:
            return 0.0
        return max(self.last_ts - self.first_ts, 0.0)

    def evaluate(self):
        """Return (fires, detail).  Pure arithmetic over the burst so far."""
        covered = self._covered.covered
        runs = len(self._covered)
        if covered <= 0 or self.extent_bytes <= 0:
            return False, None

        elapsed = self.elapsed
        # Everything arrived inside one timestamp: that is as fast as reading
        # gets, so the rate test cannot sensibly fail.
        if elapsed <= 0:
            rate = None
            projected = 0.0
        else:
            rate = covered / elapsed
            projected = self.extent_bytes / rate

        enough = covered >= self.floor_bytes
        sequential = runs <= self._config.trajectory_max_runs
        on_track = projected <= self._config.trajectory_projection_seconds

        return (enough and sequential and on_track), {
            "burst_bytes": covered,
            "burst_runs": runs,
            "burst_seconds": round(elapsed, 6),
            "burst_fraction": round(covered / float(self.extent_bytes), 6),
            "extent_bytes": self.extent_bytes,
            "bytes_per_second": None if rate is None else round(rate, 1),
            "projected_seconds": round(projected, 3),
            "floor_bytes": self.floor_bytes,
            "max_runs": self._config.trajectory_max_runs,
            "projection_seconds": self._config.trajectory_projection_seconds,
            "enough_evidence": enough,
            "sequential": sequential,
            "on_track": on_track,
        }
