"""Is this read on track to take everything?

The completeness rule in ``namespaces.py`` measures how much has been taken.
That question cannot be answered early: by the time the fraction is large the
acquisition is finished, and the record is accurate and useless.

This module measures something else -- the SHAPE of the reading -- which is
answerable within the first few megabytes.  An acquisition is distinguishable
from every legitimate reader almost immediately:

  * its reads are CONTIGUOUS and forward-moving -- a few large runs, not
    thousands of scattered pokes
  * it is SUSTAINED at a rate that would consume the whole target quickly

A debugger reads small regions and stops.  A profiler samples.  A crash handler
takes one region.  None of them stream a memory device end to end at line rate.

WHY THE RATE BAR IS A PROJECTION AND NOT A NUMBER
-------------------------------------------------
Hardcoding "100 MB/s is suspicious" would be wrong on a different-sized
machine.  The bar asked here is instead:

    at the current rate, would this consume the target's ENTIRE real extent
    within the window?

That scales itself.  On a 2 GiB machine the bar works out around 35 MB/s; on a
512 GiB server the same rule demands about 8.5 GB/s before it will say
anything.  No per-machine tuning, and the threshold means the same thing
everywhere.

WHY THIS DOES NOT COST SPECIFICITY
-----------------------------------
Detecting earlier normally means accepting more false positives.  Here it does
not, because the filter moved axis rather than loosening.

The 0.80 threshold exists to exclude legitimate partial readers.  This rule
excludes them too, and more strictly: they fail the run-count test and the
projection test regardless of how many bytes they eventually read.  Something
that reads 90% of a target in ten thousand scattered reads over fifty seconds
trips the completeness rule and not this one.  Both answers are correct; this
one also catches the dump at 3%.

WHAT IT GIVES UP
----------------
A burst ends after a gap of silence, and the projection explicitly rejects
anything not on track to finish quickly.  So an actor who reads slowly, or
pauses every couple of seconds, defeats this tier completely.  That is a known
and deliberate trade: this tier buys earliness against fast acquisition and
takes nothing away from the completeness rule, but it does not extend cover to
the patient case.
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
