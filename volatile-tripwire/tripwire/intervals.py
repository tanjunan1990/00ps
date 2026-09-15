"""Merged byte-interval sets.

This is the coverage-accounting core, and it is the easiest thing in the whole
tool to get subtly wrong, so it lives alone in a module with no dependencies
and is unit-tested on its own.

An IntervalSet holds half-open byte intervals [start, end) that are kept
sorted, disjoint and non-adjacent.  Adjacent intervals are coalesced: adding
[0, 100) then [100, 200) yields the single interval [0, 200) and a covered
total of 200, not two intervals.  That matters because a sequential reader
produces exactly that pattern, and without coalescing the structure would grow
by one entry per read() call.

The running ``covered`` total is maintained incrementally on insert rather than
recomputed, so a caller can poll it cheaply.
"""

import bisect


class IntervalSet:
    __slots__ = ("_starts", "_ends", "_covered")

    def __init__(self, intervals=None):
        # Two parallel sorted lists.  Because the intervals are disjoint,
        # sorting by start is the same as sorting by end, so a single index
        # addresses both.
        self._starts = []
        self._ends = []
        self._covered = 0
        for s, e in intervals or ():
            self.add(s, e)

    # -- construction --------------------------------------------------------

    def add(self, start, end):
        """Add [start, end).  Returns the number of NEWLY covered bytes."""
        if end <= start:
            return 0

        # i = first interval that could touch or overlap us on the left.
        #     bisect_left on ends finds the first interval whose end >= start,
        #     so an interval ending exactly at `start` is included and merged.
        i = bisect.bisect_left(self._ends, start)
        # j = first interval strictly beyond us on the right.
        #     bisect_right on starts finds the first interval whose start > end,
        #     so an interval starting exactly at `end` is included and merged.
        j = bisect.bisect_right(self._starts, end)

        removed = 0
        if i < j:
            # Everything in [i, j) overlaps or abuts the new interval; absorb it.
            start = min(start, self._starts[i])
            end = max(end, self._ends[j - 1])
            for k in range(i, j):
                removed += self._ends[k] - self._starts[k]

        self._starts[i:j] = [start]
        self._ends[i:j] = [end]

        added = (end - start) - removed
        self._covered += added
        return added

    def add_clamped(self, start, end, extent):
        """Add [start, end) but only the parts that fall inside ``extent``.

        This is what keeps the coverage numerator honest.  Reads outside the
        countable extent -- unbacked regions of /proc/kcore, memory holes in
        /dev/mem -- contribute to neither numerator nor denominator, so the
        fraction can never exceed 1.0 no matter what an actor reads.
        """
        added = 0
        for s, e in extent.overlaps(start, end):
            added += self.add(max(s, start), min(e, end))
        return added

    # -- inspection ----------------------------------------------------------

    @property
    def covered(self):
        return self._covered

    def overlaps(self, start, end):
        """Yield the stored intervals intersecting [start, end), in order."""
        if end <= start:
            return
        i = bisect.bisect_right(self._ends, start)
        n = len(self._starts)
        while i < n and self._starts[i] < end:
            yield self._starts[i], self._ends[i]
            i += 1

    def __iter__(self):
        return iter(zip(self._starts, self._ends))

    def __len__(self):
        return len(self._starts)

    def __bool__(self):
        return self._covered > 0

    def __repr__(self):
        return "IntervalSet(covered=%d, runs=%d)" % (self._covered, len(self._starts))

    def shifted(self, delta):
        """A copy with every interval moved by ``delta``.

        Used to translate between physical addresses and /proc/kcore file
        offsets, which differ by a constant per ELF segment.
        """
        out = IntervalSet()
        out._starts = [s + delta for s in self._starts]
        out._ends = [e + delta for e in self._ends]
        out._covered = self._covered
        return out

    def intersection(self, other):
        """The set of bytes present in both.  Classic two-pointer sweep."""
        out = IntervalSet()
        i = j = 0
        a_s, a_e = self._starts, self._ends
        b_s, b_e = other._starts, other._ends
        while i < len(a_s) and j < len(b_s):
            lo = max(a_s[i], b_s[j])
            hi = min(a_e[i], b_e[j])
            if lo < hi:
                out.add(lo, hi)
            # Advance whichever interval ends first.
            if a_e[i] < b_e[j]:
                i += 1
            else:
                j += 1
        return out
