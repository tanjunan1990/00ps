#!/usr/bin/env python3
"""Unit tests for the parts of the detector that are pure logic.

These run anywhere -- no root, no eBPF, no Linux.  They cover the things most
likely to be subtly wrong: interval merging, the kcore extent derivation, and
the namespace scoring rules (including the false-positive cases the thresholds
exist to exclude).

    python3 -m unittest discover -s tests -v

The eBPF plumbing is validated separately and on a real box by selftest.sh.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tripwire import config as config_mod                      # noqa: E402
from tripwire.constants import (                               # noqa: E402
    A_CMDLINE, A_ENVIRON, A_MAPS, A_STAT, B_DEVMEM, B_KCORE,
    T_TCP, T_UDP, is_sensitive,
)
from tripwire.extents import kcore_countable_extent            # noqa: E402
from tripwire.intervals import IntervalSet                     # noqa: E402
from tripwire.namespaces import (                              # noqa: E402
    MemoryEvidence, NetworkEvidence, ProcessEvidence, TimedCoverage,
)


def cfg(**over):
    return config_mod.load(None, over)


class TestIntervalSet(unittest.TestCase):
    def test_disjoint(self):
        s = IntervalSet()
        s.add(0, 10)
        s.add(20, 30)
        self.assertEqual(s.covered, 20)
        self.assertEqual(len(s), 2)

    def test_adjacent_coalesce(self):
        """A sequential reader produces exactly this pattern."""
        s = IntervalSet()
        for i in range(1000):
            s.add(i * 4096, (i + 1) * 4096)
        self.assertEqual(s.covered, 1000 * 4096)
        self.assertEqual(len(s), 1, "adjacent runs must collapse to one entry")

    def test_overlap_not_double_counted(self):
        s = IntervalSet()
        s.add(0, 100)
        s.add(50, 150)
        self.assertEqual(s.covered, 150)
        self.assertEqual(len(s), 1)

    def test_idempotent(self):
        s = IntervalSet()
        s.add(0, 100)
        self.assertEqual(s.add(0, 100), 0, "re-reading the same bytes adds nothing")
        self.assertEqual(s.covered, 100)

    def test_descending_and_random_order(self):
        """pread/lseek give arbitrary order; the result must not depend on it."""
        a = IntervalSet()
        for i in reversed(range(100)):
            a.add(i * 10, (i + 1) * 10)
        b = IntervalSet()
        for i in (37, 0, 99, 50, 12):
            b.add(i * 10, (i + 1) * 10)
        self.assertEqual(a.covered, 1000)
        self.assertEqual(len(a), 1)
        self.assertEqual(b.covered, 50)

    def test_bridging_merge(self):
        s = IntervalSet()
        s.add(0, 10)
        s.add(20, 30)
        s.add(40, 50)
        s.add(5, 45)
        self.assertEqual(len(s), 1)
        self.assertEqual(s.covered, 50)

    def test_empty_and_inverted(self):
        s = IntervalSet()
        self.assertEqual(s.add(10, 10), 0)
        self.assertEqual(s.add(10, 5), 0)
        self.assertEqual(s.covered, 0)

    def test_clamped_cannot_exceed_extent(self):
        """The numerator must never be able to outrun the denominator."""
        extent = IntervalSet([(1000, 2000)])
        s = IntervalSet()
        s.add_clamped(0, 100000, extent)
        self.assertEqual(s.covered, 1000)
        self.assertLessEqual(s.covered, extent.covered)

    def test_clamped_across_holes(self):
        extent = IntervalSet([(0, 100), (200, 300)])
        s = IntervalSet()
        s.add_clamped(50, 250, extent)
        self.assertEqual(s.covered, 100)      # 50..100 plus 200..250

    def test_intersection(self):
        a = IntervalSet([(0, 100), (200, 300)])
        b = IntervalSet([(50, 250)])
        self.assertEqual(a.intersection(b).covered, 100)

    def test_shifted(self):
        s = IntervalSet([(10, 20)])
        self.assertEqual(list(s.shifted(5)), [(15, 25)])
        self.assertEqual(s.shifted(5).covered, 10)


class TestKcoreExtent(unittest.TestCase):
    """The kcore maths, against a synthetic layout shaped like a real one.

    Physical RAM: [0x1000, 0x9f000) and [0x100000, 0x40000000)  (~1 GiB)
    PAGE_OFFSET:  0xffff888000000000 (the usual x86_64 value)
    Segments:     two direct-map PT_LOADs matching the RAM ranges, plus a
                  vmalloc PT_LOAD that is FAR LARGER than either -- which is
                  what makes "pick the biggest PT_LOAD" the wrong algorithm.
    """

    PAGE_OFFSET = 0xFFFF888000000000

    def setUp(self):
        self.ram = IntervalSet([(0x1000, 0x9F000), (0x100000, 0x40000000)])
        self.phdrs = [
            # (p_offset, p_vaddr, p_filesz)
            (0x1000, self.PAGE_OFFSET + 0x1000, 0x9E000),
            (0x100000, self.PAGE_OFFSET + 0x100000, 0x3FF00000),
            # vmalloc: 32 TiB window, dwarfs the direct map
            (0x50000000, 0xFFFFC90000000000, 32 * (1 << 40)),
            # kernel text
            (0x60000000, 0xFFFFFFFF81000000, 0x2000000),
        ]

    def test_recovers_page_offset(self):
        extent, k = kcore_countable_extent(self.ram, self.phdrs)
        self.assertIsNotNone(extent)
        self.assertEqual(k, self.PAGE_OFFSET)

    def test_extent_equals_ram_not_kcore_size(self):
        extent, _ = kcore_countable_extent(self.ram, self.phdrs)
        self.assertEqual(extent.covered, self.ram.covered)
        self.assertLess(extent.covered, 1 << 31)

    def test_vmalloc_and_text_excluded(self):
        """Reading vmalloc or kernel text must contribute nothing."""
        extent, _ = kcore_countable_extent(self.ram, self.phdrs)
        s = IntervalSet()
        s.add_clamped(0x50000000, 0x50000000 + (1 << 30), extent)   # vmalloc
        s.add_clamped(0x60000000, 0x62000000, extent)               # text
        self.assertEqual(s.covered, 0)

    def test_full_sequential_sweep_scores_one(self):
        """A tool that reads kcore end to end still scores ~1.0."""
        extent, _ = kcore_countable_extent(self.ram, self.phdrs)
        s = IntervalSet()
        s.add_clamped(0, 1 << 46, extent)
        self.assertAlmostEqual(s.covered / float(extent.covered), 1.0)

    def test_offsets_translate_correctly(self):
        extent, _ = kcore_countable_extent(self.ram, self.phdrs)
        runs = list(extent)
        self.assertEqual(runs[0], (0x1000, 0x9F000))
        self.assertEqual(runs[1], (0x100000, 0x40000000))

    def test_no_plausible_hypothesis_is_reported(self):
        """A layout we cannot model must degrade, not invent a number."""
        bogus = [(0x1000, 0xFFFFC90000000000, 1 << 40)]
        extent, k = kcore_countable_extent(self.ram, bogus)
        self.assertIsNone(extent)
        self.assertIsNone(k)

    def test_empty_ram(self):
        extent, k = kcore_countable_extent(IntervalSet(), self.phdrs)
        self.assertIsNone(extent)
        self.assertIsNone(k)


class FakeExtents(object):
    """Stand-in for MemoryExtents so scoring can be tested without /proc."""

    def __init__(self, size=1000):
        self.size = size

    def for_bucket(self, bucket, target_pid=0):
        return IntervalSet([(0, self.size)]), self.size


class TestTimedCoverage(unittest.TestCase):
    def test_window_expiry(self):
        c = TimedCoverage(IntervalSet([(0, 1000)]), 1000, 100)
        c.record(0.0, 0, 800)
        self.assertAlmostEqual(c.evaluate(10.0, 60.0)[0], 0.8)
        # Same bytes, now outside the window.
        self.assertEqual(c.evaluate(100.0, 60.0)[1], 0)

    def test_reads_outside_extent_ignored(self):
        c = TimedCoverage(IntervalSet([(0, 1000)]), 1000, 100)
        c.record(0.0, 5000, 90000)
        self.assertEqual(c.evaluate(1.0, 60.0)[1], 0)

    def test_sequential_coalesces_in_journal(self):
        c = TimedCoverage(IntervalSet([(0, 1 << 20)]), 1 << 20, 100)
        for i in range(256):
            c.record(1.0, i * 4096, (i + 1) * 4096)
        coverage, covered, runs = c.evaluate(2.0, 60.0)
        self.assertEqual(covered, 1 << 20)
        self.assertEqual(runs, 1)
        self.assertEqual(len(c._journal), 1)

    def test_journal_cap_under_reports(self):
        """Dropping oldest records must lose coverage, never gain it."""
        c = TimedCoverage(IntervalSet([(0, 100000)]), 100000, max_records=10)
        for i in range(100):
            c.record(1.0, i * 1000, i * 1000 + 500)   # non-contiguous
        _cov, covered, _runs = c.evaluate(2.0, 60.0)
        self.assertEqual(covered, 10 * 500)


class TestMemoryScoring(unittest.TestCase):
    def test_hit_at_threshold(self):
        c = cfg()
        m = MemoryEvidence(FakeExtents(1000), c)
        m.record_read(1.0, B_DEVMEM, 0, 0, 800)
        hit, detail = m.evaluate(2.0, c)
        self.assertTrue(hit)
        self.assertAlmostEqual(detail["targets"][0]["coverage"], 0.8)

    def test_partial_read_is_not_a_hit(self):
        """Debuggers and profilers read memory. Acquisition reads all of it."""
        c = cfg()
        m = MemoryEvidence(FakeExtents(1000), c)
        m.record_read(1.0, B_DEVMEM, 0, 0, 500)
        self.assertFalse(m.evaluate(2.0, c)[0])

    def test_targets_are_not_aggregated(self):
        """40% of /dev/mem plus 40% of kcore is not 80% of anything."""
        c = cfg()
        m = MemoryEvidence(FakeExtents(1000), c)
        m.record_read(1.0, B_DEVMEM, 0, 0, 400)
        m.record_read(1.0, B_KCORE, 0, 0, 400)
        hit, detail = m.evaluate(2.0, c)
        self.assertFalse(hit)
        self.assertEqual(len(detail["targets"]), 2)

    def test_rereading_does_not_inflate(self):
        c = cfg()
        m = MemoryEvidence(FakeExtents(1000), c)
        for _ in range(10):
            m.record_read(1.0, B_DEVMEM, 0, 0, 500)
        self.assertFalse(m.evaluate(2.0, c)[0])


class TestProcessScoring(unittest.TestCase):
    def test_metrics_collector_does_not_fire(self):
        """THE false-positive case the depth rule exists for.

        An agent that reads /stat for every process on the box scores breadth
        1.0. Firing on breadth alone would make every metrics collector a
        detection.
        """
        c = cfg()
        p = ProcessEvidence()
        for pid in range(1, 201):
            p.record(1.0, pid, A_STAT)
        hit, detail = p.evaluate(2.0, c, live_pid_count=200)
        self.assertAlmostEqual(detail["breadth"], 1.0)
        self.assertEqual(detail["deep_pids"], 0)
        self.assertFalse(hit, "breadth alone must not fire")

    def test_ps_aux_does_not_fire(self):
        """cmdline across every pid is plain `ps`, not acquisition."""
        c = cfg()
        p = ProcessEvidence()
        for pid in range(1, 201):
            p.record(1.0, pid, A_STAT)
            p.record(1.0, pid, A_CMDLINE)
        self.assertFalse(p.evaluate(2.0, c, 200)[0])

    def test_broad_plus_sensitive_fires(self):
        c = cfg()
        p = ProcessEvidence()
        for pid in range(1, 201):
            p.record(1.0, pid, A_STAT)
        p.record(1.0, 42, A_ENVIRON)
        hit, detail = p.evaluate(2.0, c, 200)
        self.assertTrue(hit)
        self.assertEqual(detail["reason"], "broad enumeration with sensitive artifacts")

    def test_narrow_deep_sweep_fires(self):
        """20 processes' environ has no routine explanation, however few."""
        c = cfg()
        p = ProcessEvidence()
        for pid in range(1, 21):
            p.record(1.0, pid, A_ENVIRON)
        hit, detail = p.evaluate(2.0, c, live_pid_count=2000)
        self.assertTrue(hit)
        self.assertLess(detail["breadth"], 0.02)
        self.assertEqual(detail["deep_pids"], 20)

    def test_debugger_on_one_process_does_not_fire(self):
        c = cfg()
        p = ProcessEvidence()
        for artifact in (A_STAT, A_MAPS, A_ENVIRON, A_CMDLINE):
            p.record(1.0, 1234, artifact)
        self.assertFalse(p.evaluate(2.0, c, 200)[0])

    def test_breadth_never_exceeds_one(self):
        """Processes exiting mid-sweep must not produce a >100% fraction.

        Observed on a real run: 128 pids touched, 127 alive at evaluation
        time, reported as breadth 1.008.
        """
        c = cfg()
        p = ProcessEvidence()
        for pid in range(1, 129):
            p.record(1.0, pid, A_ENVIRON)
        hit, detail = p.evaluate(2.0, c, live_pid_count=127)
        self.assertTrue(hit)
        self.assertLessEqual(detail["breadth"], 1.0)
        self.assertEqual(detail["breadth"], 1.0)
        self.assertEqual(detail["live_pids"], 128)

    def test_window_expiry(self):
        c = cfg(window_seconds=10.0)
        p = ProcessEvidence()
        for pid in range(1, 51):
            p.record(1.0, pid, A_ENVIRON)
        self.assertTrue(p.evaluate(5.0, c, 100)[0])
        self.assertFalse(p.evaluate(100.0, c, 100)[0])

    def test_sensitivity_tiers(self):
        self.assertFalse(is_sensitive(A_STAT))
        self.assertFalse(is_sensitive(A_CMDLINE))
        self.assertTrue(is_sensitive(A_ENVIRON))
        self.assertTrue(is_sensitive(A_MAPS))


class TestNetworkScoring(unittest.TestCase):
    def test_one_table_is_not_a_hit(self):
        """A health check reading /proc/net/tcp is routine."""
        c = cfg()
        n = NetworkEvidence()
        n.record_table(1.0, T_TCP)
        self.assertFalse(n.evaluate(2.0, c)[0])

    def test_two_tables_fires(self):
        c = cfg()
        n = NetworkEvidence()
        n.record_table(1.0, T_TCP)
        n.record_table(1.0, T_UDP)
        self.assertTrue(n.evaluate(2.0, c)[0])

    def test_sock_diag_alone_fires(self):
        """ss-style tools never touch /proc/net at all."""
        c = cfg()
        n = NetworkEvidence()
        n.record_sock_diag(1.0, confirmed=True)
        hit, detail = n.evaluate(2.0, c)
        self.assertTrue(hit)
        self.assertEqual(detail["sock_diag_confirmed"], 1)

    def test_repeated_same_table_is_not_two(self):
        c = cfg()
        n = NetworkEvidence()
        for _ in range(50):
            n.record_table(1.0, T_TCP)
        self.assertFalse(n.evaluate(2.0, c)[0])


class TestStreamTracker(unittest.TestCase):
    """The shape rule on its own: does a read look like it will take it all?"""

    EXTENT = 1 << 30                       # a 1 GiB target

    def _cfg(self, **over):
        over.setdefault("trajectory_floor_bytes", 64 << 20)
        over.setdefault("trajectory_projection_seconds", 60.0)
        return cfg(**over)

    def _tracker(self, **over):
        from tripwire.trajectory import StreamTracker
        return StreamTracker(self.EXTENT, self._cfg(**over))

    def _sweep(self, tracker, total, chunk=4 << 20, rate=None, start_ts=0.0):
        """Feed a contiguous forward sweep at ``rate`` bytes per second."""
        off, ts = 0, start_ts
        while off < total:
            n = min(chunk, total - off)
            tracker.record(ts, off, off + n)
            off += n
            ts += 0.0 if rate is None else n / float(rate)
        return ts

    def test_fast_sequential_sweep_fires_far_below_the_old_threshold(self):
        """The whole point: flagged at a few percent, not at eighty."""
        t = self._tracker()
        self._sweep(t, 80 << 20, rate=1 << 30)          # 80 MiB at 1 GiB/s
        fires, detail = t.evaluate()
        self.assertTrue(fires)
        self.assertLess(detail["burst_fraction"], 0.10)
        self.assertEqual(detail["burst_runs"], 1)

    def test_below_the_evidence_floor_is_silent(self):
        """Never draw a conclusion from a trickle, however fast it is."""
        t = self._tracker()
        self._sweep(t, 8 << 20, rate=1 << 30)
        fires, detail = t.evaluate()
        self.assertFalse(fires)
        self.assertFalse(detail["enough_evidence"])
        self.assertTrue(detail["on_track"])

    def test_scattered_reads_never_fire(self):
        """A debugger pokes. Volume alone is not the signal -- shape is."""
        t = self._tracker()
        for i in range(400):
            off = i * (1 << 22) * 3                     # gaps between each
            t.record(i * 0.001, off, off + (1 << 20))
        fires, detail = t.evaluate()
        self.assertFalse(fires)
        self.assertFalse(detail["sequential"])
        self.assertGreater(detail["burst_runs"], detail["max_runs"])

    def test_slow_reader_never_fires(self):
        """Contiguous, large, unbroken -- and still rejected by the projection.

        Small chunks keep it inside the burst gap, so the ONLY thing turning
        this down is the rate. That is the case the projection exists for.
        """
        t = self._tracker()
        self._sweep(t, 128 << 20, chunk=1 << 20, rate=1 << 20)     # 1 MiB/s
        fires, detail = t.evaluate()
        self.assertFalse(fires)
        self.assertTrue(detail["enough_evidence"])
        self.assertTrue(detail["sequential"])
        self.assertFalse(detail["on_track"])
        self.assertGreater(detail["projected_seconds"], 60.0)

    def test_rereading_the_same_region_does_not_accumulate(self):
        """Spinning on one block must not look like progress through a target."""
        t = self._tracker()
        for i in range(200):
            t.record(i * 0.001, 0, 8 << 20)
        fires, detail = t.evaluate()
        self.assertFalse(fires)
        self.assertEqual(detail["burst_bytes"], 8 << 20)

    def test_a_gap_ends_the_burst(self):
        """Pausing resets the shape -- the known, deliberate hole."""
        t = self._tracker(trajectory_gap_seconds=2.0)
        end = self._sweep(t, 80 << 20, rate=1 << 30)
        self.assertTrue(t.evaluate()[0])
        t.record(end + 5.0, 1 << 30, (1 << 30) + 4096)
        fires, detail = t.evaluate()
        self.assertFalse(fires)
        self.assertEqual(detail["burst_bytes"], 4096)
        self.assertEqual(t.bursts, 2)

    def test_projection_scales_with_the_machine(self):
        """The bar is a projection, not a byte rate, so it sizes itself.

        The same 200 MiB/s read is on track on a small machine and nowhere
        near it on a large one -- with no threshold changed between them.
        """
        from tripwire.trajectory import StreamTracker
        rate = 200 << 20
        small = StreamTracker(2 << 30, self._cfg())        # 2 GiB of RAM
        large = StreamTracker(512 << 30, self._cfg())      # 512 GiB of RAM
        for t in (small, large):
            self._sweep(t, 128 << 20, rate=rate)
        self.assertTrue(small.evaluate()[0])
        self.assertFalse(large.evaluate()[0])

    def test_floor_is_clamped_to_a_small_target(self):
        """The rule still means something on a target smaller than the floor."""
        from tripwire.trajectory import StreamTracker
        t = StreamTracker(1000, self._cfg())
        self.assertEqual(t.floor_bytes, 1000)


class TestTrajectoryTier(unittest.TestCase):
    """The shape rule wired into the engine, where it must speak immediately."""

    EXTENT = 1 << 30

    def setUp(self):
        from tripwire.engine import Engine
        from tripwire.response import ResponseHook

        class Recorder(ResponseHook):
            def __init__(self):
                self.events = []

            def fire(self, event):
                self.events.append(event)

        self.rec = Recorder()
        self.Engine = Engine

    def _engine(self, **over):
        over.setdefault("flag_unallowlisted_rare_door", False)
        return self.Engine(
            cfg(**over), FakeExtents(self.EXTENT), self.rec, clock=lambda: 0.0,
            pid_source=lambda: list(range(1, 201)),
        )

    def _dump(self, eng, bucket=B_KCORE, total=80 << 20, rate=1 << 30,
              root=900, chunk=4 << 20):
        from tripwire.constants import EV_MEM_READ
        off, ts, last = 0, 1.0, None
        while off < total:
            n = min(chunk, total - off)
            last = eng.handle_event(ts, EV_MEM_READ, root, root + 1, "child",
                                    0, bucket, off, n) or last
            off += n
            ts += n / float(rate)
        return last

    def test_fires_during_the_read_not_on_the_tick(self):
        """The record must exist before tick() is ever called.

        A dump finishes in well under a second, so anything waiting for the
        evaluation interval reports a read that is already over.
        """
        eng = self._engine()
        ev = self._dump(eng)
        self.assertIsNotNone(ev)
        self.assertEqual(ev["tier"], "streaming")
        self.assertEqual(ev["confidence"], "high")
        self.assertEqual(ev["trigger"]["rule"], "read_on_track_to_take_everything")
        self.assertEqual(len(self.rec.events), 1)

    def test_fires_far_below_the_completeness_threshold(self):
        eng = self._engine()
        ev = self._dump(eng)
        taken = ev["evidence"]["trajectory"]["burst_fraction"]
        self.assertLess(taken, 0.10)
        # And the completeness rule, judged on the same bytes, still says no.
        eng.tick(2.0)
        confirmed = [e for e in self.rec.events if e["tier"] == "confirmed"]
        self.assertEqual(confirmed, [])

    def test_one_dump_produces_one_record(self):
        """Events arrive every few megabytes; the log must not get one each."""
        eng = self._engine()
        self._dump(eng, total=512 << 20)
        self.assertEqual(len(self.rec.events), 1)

    def test_can_be_disabled(self):
        eng = self._engine(enable_trajectory_tier=False)
        self.assertIsNone(self._dump(eng))
        self.assertEqual(self.rec.events, [])

    def test_one_process_memory_is_not_judged_on_shape_yet(self):
        """Phase 1 covers the whole-machine doors only.

        Reading all of ONE process's memory is what a debugger or a checkpoint
        tool does routinely, so it needs a discriminator this rule does not
        have and stays with the completeness rule.
        """
        from tripwire.constants import B_PIDMEM
        eng = self._engine()
        self.assertIsNone(self._dump(eng, bucket=B_PIDMEM))
        self.assertEqual(self.rec.events, [])

    def test_slow_dump_is_not_flagged(self):
        """The patient attacker, stated as a known gap rather than hidden."""
        eng = self._engine()
        self.assertIsNone(self._dump(eng, total=128 << 20, rate=1 << 20))
        self.assertEqual(self.rec.events, [])

    def test_record_is_json_serialisable(self):
        import json
        eng = self._engine()
        ev = self._dump(eng)
        json.loads(json.dumps(ev))

    def test_both_renderings_survive_the_new_tier(self):
        from tripwire.response import render_human, render_plain
        eng = self._engine()
        ev = self._dump(eng)
        self.assertIn("ACQUISITION IN PROGRESS", render_human(ev))
        plain = render_plain(ev)
        self.assertIn("[IN PROGRESS]", plain)
        for jargon in ("breadth", "lineage", "coverage", "namespace", "extent"):
            self.assertNotIn(jargon, plain.lower())


class TestConfig(unittest.TestCase):
    def test_defaults_documented(self):
        missing = set(config_mod.DEFAULTS) - set(config_mod.RATIONALE)
        self.assertEqual(missing, set(), "every default needs a documented rationale")

    def test_cooldown_defaults_to_window(self):
        c = cfg(window_seconds=30.0)
        self.assertEqual(c.refire_cooldown_seconds, 30.0)

    def test_sensitive_override(self):
        self.assertEqual(cfg(trigger_namespaces_required=1).trigger_namespaces_required, 1)

    def test_rejects_bad_values(self):
        for bad in (
            {"memory_coverage_threshold": 1.5},
            {"process_breadth_threshold": 0},
            {"trigger_namespaces_required": 4},
            {"window_seconds": -1},
            {"network_tables_threshold": 0},
            {"trajectory_max_runs": 0},
            {"trajectory_gap_seconds": 0},
            {"trajectory_floor_bytes": 0},
            {"memory_whole_machine_weight": 0},
            {"memory_whole_machine_weight": 4},
        ):
            with self.assertRaises(ValueError):
                cfg(**bad)


class TestEngineTrigger(unittest.TestCase):
    """End-to-end trigger logic with a recording hook, no kernel involved."""

    def setUp(self):
        from tripwire.engine import Engine
        from tripwire.response import ResponseHook

        class Recorder(ResponseHook):
            def __init__(self):
                self.events = []

            def fire(self, event):
                self.events.append(event)

        self.Engine = Engine
        self.rec = Recorder()

    def _engine(self, **over):
        # These tests are about the CONFIRMED tier. The shape rule is off
        # unless a test asks for it, so one failure never implicates two rules.
        over.setdefault("enable_trajectory_tier", False)
        return self.Engine(
            cfg(**over), FakeExtents(1000), self.rec,
            clock=lambda: 0.0,
            pid_source=lambda: list(range(1, 201)),
        )

    def _feed(self, eng, ts, evt_type, root, arg32=0, target=0, off=0, length=0):
        eng.handle_event(ts, evt_type, root, root + 1, "child", target, arg32, off, length)

    def test_weak_namespace_alone_does_not_fire(self):
        """A broad process sweep on its own stays silent -- the needrestart case."""
        from tripwire.constants import A_ENVIRON, EV_PROC_META
        eng = self._engine()
        for pid in range(1, 190):
            self._feed(eng, 1.0, EV_PROC_META, 100, arg32=A_ENVIRON, target=pid)
        eng.tick(2.0)
        self.assertEqual(self.rec.events, [])

    def test_whole_machine_memory_fires_alone(self):
        """Taking ALL of physical memory needs no corroborating category.

        This is the behaviour change: requiring a second namespace is what let
        a memory-only acquisition pass unreported.
        """
        from tripwire.constants import EV_MEM_READ
        eng = self._engine()
        self._feed(eng, 1.0, EV_MEM_READ, 100, arg32=B_DEVMEM, length=1000)
        eng.tick(2.0)
        self.assertEqual(len(self.rec.events), 1)
        ev = self.rec.events[0]
        self.assertEqual(ev["trigger"]["namespaces"], ["memory"])
        self.assertEqual(ev["trigger"]["weight"], 2)
        self.assertEqual(ev["confidence"], "high")

    def test_one_process_memory_does_not_fire_alone(self):
        """Reading one process's memory is weaker evidence and still needs a partner."""
        from tripwire.constants import B_PIDMEM, EV_MEM_READ
        eng = self._engine()
        self._feed(eng, 1.0, EV_MEM_READ, 100, arg32=B_PIDMEM, target=42, length=1000)
        eng.tick(2.0)
        self.assertEqual(self.rec.events, [])

    def test_flat_count_can_be_restored(self):
        """memory_whole_machine_weight=1 reproduces the previous behaviour exactly."""
        from tripwire.constants import EV_MEM_READ
        eng = self._engine(memory_whole_machine_weight=1)
        self._feed(eng, 1.0, EV_MEM_READ, 100, arg32=B_DEVMEM, length=1000)
        eng.tick(2.0)
        self.assertEqual(self.rec.events, [])

    def test_two_namespaces_fire(self):
        from tripwire.constants import EV_MEM_READ, EV_SOCK_DIAG
        eng = self._engine()
        self._feed(eng, 1.0, EV_MEM_READ, 100, arg32=B_DEVMEM, length=1000)
        self._feed(eng, 1.0, EV_SOCK_DIAG, 100, arg32=1)
        eng.tick(2.0)
        self.assertEqual(len(self.rec.events), 1)
        ev = self.rec.events[0]
        self.assertEqual(sorted(ev["trigger"]["namespaces"]), ["memory", "network"])
        self.assertEqual(ev["actor"]["root_pid"], 100)
        self.assertEqual(ev["actor"]["leaf_pid"], 101)

    def test_sensitive_fires_on_one(self):
        from tripwire.constants import EV_MEM_READ
        eng = self._engine(trigger_namespaces_required=1)
        self._feed(eng, 1.0, EV_MEM_READ, 100, arg32=B_DEVMEM, length=1000)
        eng.tick(2.0)
        self.assertEqual(len(self.rec.events), 1)

    def test_evidence_is_not_merged_across_lineages(self):
        """Two unrelated actors, each doing one namespace, must not combine.

        Both halves are deliberately worth ONE, so the only way to reach the
        threshold is by wrongly pooling them.
        """
        from tripwire.constants import B_PIDMEM, EV_MEM_READ, EV_SOCK_DIAG
        eng = self._engine()
        self._feed(eng, 1.0, EV_MEM_READ, 100, arg32=B_PIDMEM, target=42, length=1000)
        self._feed(eng, 1.0, EV_SOCK_DIAG, 200, arg32=1)
        eng.tick(2.0)
        self.assertEqual(self.rec.events, [])

    def test_lineage_merges_separate_leaf_pids(self):
        """The whole point of lineage attribution: a script and its children."""
        from tripwire.constants import EV_MEM_READ, EV_SOCK_DIAG
        eng = self._engine()
        eng.handle_event(1.0, EV_MEM_READ, 500, 501, "dd", 0, B_DEVMEM, 0, 1000)
        eng.handle_event(1.0, EV_SOCK_DIAG, 500, 502, "ss", 0, 1, 0, 0)
        eng.tick(2.0)
        self.assertEqual(len(self.rec.events), 1)
        self.assertEqual(self.rec.events[0]["actor"]["root_pid"], 500)

    def test_refire_cooldown(self):
        from tripwire.constants import EV_MEM_READ, EV_SOCK_DIAG
        eng = self._engine(window_seconds=60.0)
        self._feed(eng, 1.0, EV_MEM_READ, 100, arg32=B_DEVMEM, length=1000)
        self._feed(eng, 1.0, EV_SOCK_DIAG, 100, arg32=1)
        eng.tick(2.0)
        eng.tick(3.0)
        eng.tick(30.0)
        self.assertEqual(len(self.rec.events), 1, "cooldown must suppress re-fires")
        eng.tick(70.0)   # past cooldown, evidence still inside no window
        self.assertEqual(len(self.rec.events), 1)

    def test_record_is_json_serialisable(self):
        import json
        from tripwire.constants import EV_MEM_READ, EV_SOCK_DIAG
        eng = self._engine()
        self._feed(eng, 1.0, EV_MEM_READ, 100, arg32=B_DEVMEM, length=1000)
        self._feed(eng, 1.0, EV_SOCK_DIAG, 100, arg32=1)
        eng.tick(2.0)
        line = json.dumps(self.rec.events[0], sort_keys=True)
        self.assertEqual(json.loads(line)["actor"]["root_pid"], 100)

    def test_human_rendering_does_not_crash(self):
        from tripwire.constants import EV_MEM_READ, EV_PROC_META, EV_SOCK_DIAG
        from tripwire.response import render_human
        eng = self._engine()
        self._feed(eng, 1.0, EV_MEM_READ, 100, arg32=B_DEVMEM, length=1000)
        self._feed(eng, 1.0, EV_SOCK_DIAG, 100, arg32=1)
        for pid in range(1, 200):
            eng.handle_event(1.0, EV_PROC_META, 100, 101, "c", pid, A_ENVIRON, 0, 0)
        eng.tick(2.0)
        text = render_human(self.rec.events[0])
        self.assertIn("VOLATILE ACQUISITION DETECTED", text)
        self.assertIn("memory", text)


class FakeIdentity(object):
    """Stands in for reading and hashing /proc/<pid>/exe."""

    def __init__(self, mapping):
        self.mapping = mapping

    def resolve(self, pid):
        from tripwire.identity import ExecIdentity
        spec = self.mapping.get(pid)
        if spec is None:
            return ExecIdentity(pid, error="no such process")
        return ExecIdentity(pid, path=spec[0], sha256=spec[1], size=100)


class RecordingThrottle(object):
    enabled = True

    def __init__(self):
        self.applied, self.released = [], []

    def apply(self, pid, now=None):
        self.applied.append(pid)
        return True, "throttled"

    def release(self, pid):
        self.released.append(pid)
        return True, "released"

    def expire(self, now=None):
        return []

    def release_all(self):
        pass

    def close(self):
        pass


class TestAllowlist(unittest.TestCase):
    """Identity is the executable's contents, not its name."""

    GOOD = "a" * 64
    OTHER = "b" * 64

    def _list(self, **kw):
        from tripwire.identity import Allowlist
        return Allowlist([dict(path="/usr/bin/trusted", sha256=self.GOOD, **kw)])

    def _ident(self, path, digest):
        from tripwire.identity import ExecIdentity
        return ExecIdentity(1, path=path, sha256=digest)

    def test_path_and_hash_match(self):
        ok, _ = self._list().check(self._ident("/usr/bin/trusted", self.GOOD))
        self.assertTrue(ok)

    def test_right_path_wrong_contents_is_refused(self):
        """The attack a path-only allowlist cannot survive: overwrite the file."""
        ok, why = self._list().check(self._ident("/usr/bin/trusted", self.OTHER))
        self.assertFalse(ok)
        self.assertIn("CONTENTS DO NOT MATCH", why)

    def test_right_contents_wrong_path_is_refused(self):
        """A trusted binary copied to /tmp is not the trusted binary."""
        ok, _ = self._list().check(self._ident("/tmp/trusted", self.GOOD))
        self.assertFalse(ok)

    def test_unknown_binary_refused(self):
        ok, why = self._list().check(self._ident("/usr/bin/other", self.OTHER))
        self.assertFalse(ok)
        self.assertIn("not on the allowlist", why)

    def test_unidentifiable_fails_closed(self):
        """A program we cannot identify is MORE suspicious, not less."""
        from tripwire.identity import ExecIdentity
        ok, why = self._list().check(ExecIdentity(1, error="process exited"))
        self.assertFalse(ok)
        self.assertIn("could not identify", why)

    def test_unpinned_entry_is_recorded_as_such(self):
        from tripwire.identity import Allowlist
        al = Allowlist([{"path": "/usr/bin/trusted"}])
        self.assertEqual(len(al.unpinned), 1)
        ok, why = al.check(self._ident("/usr/bin/trusted", self.OTHER))
        self.assertTrue(ok)
        self.assertIn("not pinned", why)

    def test_malformed_hash_rejected_at_load(self):
        from tripwire.identity import Allowlist
        with self.assertRaises(ValueError):
            Allowlist([{"path": "/x", "sha256": "abc"}])
        with self.assertRaises(ValueError):
            Allowlist([{"sha256": self.GOOD}])


class TestEarlyTier(unittest.TestCase):
    """The rare-door check, which fires before any threshold is reached."""

    GOOD = "a" * 64

    def setUp(self):
        from tripwire.engine import Engine
        from tripwire.identity import Allowlist
        from tripwire.response import ResponseHook

        class Recorder(ResponseHook):
            def __init__(self):
                self.events = []

            def fire(self, event):
                self.events.append(event)

        self.rec = Recorder()
        self.Engine = Engine
        self.Allowlist = Allowlist
        self.throttle = RecordingThrottle()

    def _engine(self, allow=None, ident=None, **over):
        over.setdefault("enable_trajectory_tier", False)
        return self.Engine(
            cfg(**over), FakeExtents(1000), self.rec, clock=lambda: 0.0,
            pid_source=lambda: list(range(1, 201)),
            allowlist=self.Allowlist(allow or []),
            throttle=self.throttle,
            identity=FakeIdentity(ident or {}),
        )

    def _open(self, eng, pid=501, bucket=B_KCORE, ts=1.0):
        from tripwire.constants import EV_RARE_OPEN
        return eng.handle_event(ts, EV_RARE_OPEN, 500, pid, "dumper", 0, bucket, 0, 0)

    def test_unknown_program_fires_immediately(self):
        eng = self._engine(ident={501: ("/tmp/grabber", "f" * 64)})
        ev = self._open(eng)
        self.assertIsNotNone(ev)
        self.assertEqual(ev["tier"], "early")
        self.assertEqual(ev["confidence"], "high")
        self.assertEqual(ev["trigger"]["rule"], "unallowlisted_rare_door")
        self.assertEqual(len(self.rec.events), 1)

    def test_fires_with_zero_bytes_read(self):
        """The whole point: no threshold has been crossed yet."""
        eng = self._engine(ident={501: ("/tmp/grabber", "f" * 64)})
        ev = self._open(eng)
        self.assertNotIn("memory", ev.get("evidence", {}))
        self.assertEqual(ev["trigger"]["namespaces"], [])

    def test_allowlisted_program_does_not_fire(self):
        eng = self._engine(allow=[{"path": "/usr/sbin/dumper", "sha256": self.GOOD}],
                           ident={501: ("/usr/sbin/dumper", self.GOOD)})
        self.assertIsNone(self._open(eng))
        self.assertEqual(self.rec.events, [])

    def test_allowlisted_program_is_released_from_throttle(self):
        eng = self._engine(allow=[{"path": "/usr/sbin/dumper", "sha256": self.GOOD}],
                           ident={501: ("/usr/sbin/dumper", self.GOOD)})
        self._open(eng)
        self.assertEqual(self.throttle.applied, [501], "throttle applies first")
        self.assertEqual(self.throttle.released, [501], "and is undone on a match")

    def test_unknown_program_stays_throttled(self):
        eng = self._engine(ident={501: ("/tmp/grabber", "f" * 64)})
        self._open(eng)
        self.assertEqual(self.throttle.applied, [501])
        self.assertEqual(self.throttle.released, [])

    def test_repeated_opens_do_not_spam(self):
        eng = self._engine(ident={501: ("/tmp/grabber", "f" * 64)})
        for _ in range(25):
            self._open(eng)
        self.assertEqual(len(self.rec.events), 1)

    def test_can_be_disabled(self):
        eng = self._engine(ident={501: ("/tmp/grabber", "f" * 64)},
                           flag_unallowlisted_rare_door=False)
        self.assertIsNone(self._open(eng))
        self.assertEqual(self.throttle.applied, [])

    def test_allowlisted_still_subject_to_completeness_rule(self):
        """Being recognised exempts you from the early flag, not from measurement."""
        from tripwire.constants import EV_MEM_READ, EV_SOCK_DIAG
        eng = self._engine(allow=[{"path": "/usr/sbin/dumper", "sha256": self.GOOD}],
                           ident={501: ("/usr/sbin/dumper", self.GOOD)})
        self._open(eng)
        eng.handle_event(1.0, EV_MEM_READ, 500, 501, "dumper", 0, B_DEVMEM, 0, 1000)
        eng.handle_event(1.0, EV_SOCK_DIAG, 500, 501, "dumper", 0, 1, 0, 0)
        eng.tick(2.0)
        confirmed = [e for e in self.rec.events if e["tier"] == "confirmed"]
        self.assertEqual(len(confirmed), 1)

    def test_confirmed_tier_confidence_reflects_evidence(self):
        from tripwire.constants import EV_MEM_READ, EV_SOCK_DIAG
        eng = self._engine()
        eng.handle_event(1.0, EV_MEM_READ, 700, 701, "x", 0, B_DEVMEM, 0, 1000)
        eng.handle_event(1.0, EV_SOCK_DIAG, 700, 701, "x", 0, 1, 0, 0)
        eng.tick(2.0)
        self.assertEqual(self.rec.events[-1]["confidence"], "high")

        # Weight 1 -- one process's memory, accepted only because --sensitive
        # lowered the bar -- is the weaker evidence "medium" now describes.
        from tripwire.constants import B_PIDMEM
        eng2 = self._engine(trigger_namespaces_required=1)
        eng2.handle_event(1.0, EV_MEM_READ, 800, 801, "y", 42, B_PIDMEM, 0, 1000)
        eng2.tick(2.0)
        self.assertEqual(self.rec.events[-1]["confidence"], "medium")


class TestPlainRendering(unittest.TestCase):
    def _event(self, **over):
        base = {
            "timestamp": "2026-09-16T00:00:00Z",
            "tier": "confirmed",
            "confidence": "high",
            "trigger": {"namespaces": ["memory", "process"], "required": 2},
            "actor": {"leaf_pid": 4021, "leaf_comm": "avml",
                      "root_comm": "sshd", "root_cmdline": "sshd: ubuntu@pts/0",
                      "executable": {"exe_path": "/home/ubuntu/avml"}},
            "evidence": {
                "memory": {"targets": [{"target": "/proc/kcore", "coverage": 0.82,
                                        "covered_bytes": 1 << 30,
                                        "extent_bytes": 2 << 30}]},
                "process": {"pids_touched": 133, "live_pids": 135,
                            "deep_pids": 133,
                            "sensitive_artifacts": ["environ", "maps"]},
            },
        }
        base.update(over)
        return base

    def test_answers_the_four_questions(self):
        from tripwire.response import render_plain
        text = render_plain(self._event())
        for expected in ("[ALERT]", "Who:", "What:", "Why flagged:", "Confidence:"):
            self.assertIn(expected, text)

    def test_uses_plain_words_not_jargon(self):
        from tripwire.response import render_plain
        text = render_plain(self._event()).lower()
        self.assertIn("82%", text)
        self.assertIn("remote ssh login", text)
        for jargon in ("breadth", "lineage", "coverage", "namespace", "extent"):
            self.assertNotIn(jargon, text)

    def test_early_tier_is_labelled_differently(self):
        from tripwire.response import render_plain
        text = render_plain(self._event(
            tier="early",
            trigger={"rule": "unallowlisted_rare_door", "door": "/proc/kcore"},
            evidence={"rare_door": {"door": "/proc/kcore", "allowlisted": False}},
            response={"throttled": True, "detail": "capped at 5% CPU"},
        ))
        self.assertIn("[EARLY WARNING]", text)
        self.assertIn("not on the approved list", text)
        self.assertIn("slowed this program down", text)

    def test_origin_descriptions(self):
        from tripwire.response import _describe_origin
        self.assertEqual(_describe_origin({"root_comm": "cron"}),
                         "a scheduled job (cron)")
        self.assertEqual(_describe_origin({"root_comm": "sudo"}),
                         "a command run with sudo")
        self.assertIn("console", _describe_origin({"root_comm": "login"}))
        self.assertIn("unknown", _describe_origin({}))


class TestThrottleSafety(unittest.TestCase):
    """Things it must refuse to do, regardless of what fires."""

    def test_refuses_dangerous_pids(self):
        from tripwire.throttle import CpuThrottle
        t = CpuThrottle.__new__(CpuThrottle)     # no cgroup setup needed
        self.assertIsNotNone(t.unsafe_to_throttle(1))
        self.assertIsNotNone(t.unsafe_to_throttle(2))
        self.assertIsNotNone(t.unsafe_to_throttle(os.getpid()))

    def test_null_throttle_does_nothing(self):
        from tripwire.throttle import NullThrottle
        n = NullThrottle()
        ok, why = n.apply(1234)
        self.assertFalse(ok)
        self.assertIn("disabled", why)
        self.assertEqual(n.active_pids, [])


class TestNoSelfTestCoupling(unittest.TestCase):
    """The detector must contain no reference to the self-test, in any form.

    This is a structural guarantee, not a style check: a detector that knows
    about its own test is a signature matcher in disguise, and the whole claim
    of this tool is that detection is behavioural and tool-agnostic.
    """

    DETECTOR_FILES = [
        "tripwire.py",
        os.path.join("bpf", "probes.c"),
        os.path.join("tripwire", "config.py"),
        os.path.join("tripwire", "constants.py"),
        os.path.join("tripwire", "engine.py"),
        os.path.join("tripwire", "extents.py"),
        os.path.join("tripwire", "intervals.py"),
        os.path.join("tripwire", "lineage.py"),
        os.path.join("tripwire", "namespaces.py"),
        os.path.join("tripwire", "trajectory.py"),
        os.path.join("tripwire", "response.py"),
        os.path.join("tripwire", "identity.py"),
        os.path.join("tripwire", "throttle.py"),
    ]

    BANNED = ("selftest", "self-test", "self_test")

    # Tool names that would indicate signature matching. Checked against CODE
    # only -- prose is free to name LiME as the documented blind spot, and to
    # explain what ss-style tools do. What must not exist is a comparison
    # against any of them.
    TOOLS = ("dd", "ss", "ps", "lime", "volatility", "avml", "netstat", "lsof",
             "memdump", "insmod", "gcore")

    @staticmethod
    def _strip(path):
        """Return source with comments and docstrings removed.

        Crude but adequate: the point is to check the executable text, and a
        false NEGATIVE here would only weaken a test, never the detector.
        """
        with open(path) as fh:
            src = fh.read()
        if path.endswith(".c"):
            out, i, n = [], 0, len(src)
            while i < n:
                if src.startswith("/*", i):
                    end = src.find("*/", i + 2)
                    i = n if end < 0 else end + 2
                elif src.startswith("//", i):
                    end = src.find("\n", i)
                    i = n if end < 0 else end
                elif src[i] in "\"'":
                    quote, j = src[i], i + 1
                    while j < n and src[j] != quote:
                        j += 2 if src[j] == "\\" else 1
                    out.append(src[i:j + 1])
                    i = j + 1
                else:
                    out.append(src[i])
                    i += 1
            return "".join(out).lower()

        import io as _io
        import tokenize
        out = []
        prev = tokenize.INDENT
        with open(path, "rb") as fh:
            for tok in tokenize.tokenize(_io.BytesIO(fh.read()).readline):
                if tok.type == tokenize.COMMENT:
                    continue
                # A string that stands alone as a statement is a docstring.
                if tok.type == tokenize.STRING and prev in (
                    tokenize.INDENT, tokenize.DEDENT, tokenize.NEWLINE,
                    tokenize.NL, tokenize.ENCODING,
                ):
                    prev = tok.type
                    continue
                out.append(tok.string)
                if tok.type not in (tokenize.NL,):
                    prev = tok.type
        return " ".join(out).lower()

    def _sources(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        return [(rel, self._strip(os.path.join(root, rel)))
                for rel in self.DETECTOR_FILES]

    def test_detector_never_mentions_the_selftest(self):
        offenders = []
        for rel, body in self._sources():
            for word in self.BANNED:
                if word in body:
                    offenders.append("%s contains %r" % (rel, word))
        self.assertEqual(offenders, [], "; ".join(offenders))

    def test_detector_never_matches_on_tool_names(self):
        """No process-name or command-line matching in the detection path."""
        import re
        offenders = []
        for rel, body in self._sources():
            for tool in self.TOOLS:
                # As a whole word inside a string literal: that would be a
                # signature. Bare identifiers are fine (e.g. a variable `ss`).
                if re.search(r'["\']%s["\']' % re.escape(tool), body):
                    offenders.append("%s matches on %r" % (rel, tool))
        self.assertEqual(offenders, [], "; ".join(offenders))

    def test_strip_actually_strips(self):
        """Guard the guard: if _strip broke, the checks above become vacuous."""
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        body = self._strip(os.path.join(root, "tripwire", "namespaces.py"))
        self.assertNotIn("self-test", body)
        self.assertIn("process_breadth_threshold", body)
        c_body = self._strip(os.path.join(root, "bpf", "probes.c"))
        self.assertNotIn("lime", c_body)
        self.assertIn("bpf_get_current_pid_tgid", c_body)


class TestConstantMirrors(unittest.TestCase):
    """constants.py mirrors #defines in probes.c by hand. Prove they agree.

    Nothing at runtime would catch a drift here: a bucket id that means
    B_KCORE in the kernel and B_PIDMEM in Python would silently score reads
    against the wrong extent and produce plausible-looking garbage.
    """

    def test_c_and_python_constants_match(self):
        import re
        from tripwire import constants as C

        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "bpf", "probes.c")) as fh:
            src = fh.read()

        cdefs = {
            name: int(value)
            for name, value in re.findall(
                r"^#define\s+((?:B_|A_|T_|EV_)\w+)\s+(\d+)\s*$", src, re.M
            )
        }
        self.assertGreater(len(cdefs), 20, "constant scan found suspiciously few")

        mismatches = []
        for name, value in sorted(cdefs.items()):
            have = getattr(C, name, None)
            if have is None:
                mismatches.append("%s is not in constants.py" % name)
            elif have != value:
                mismatches.append("%s: probes.c=%d constants.py=%d" % (name, value, have))
        self.assertEqual(mismatches, [], "; ".join(mismatches))

    def test_every_bucket_and_artifact_has_a_name(self):
        from tripwire.constants import (
            ARTIFACT_NAME, BUCKET_NAME, TABLE_NAME,
            A_STAT, A_EXE, T_TCP, T_RAW6, B_DEVMEM, B_PIDMEM,
        )
        for i in range(A_STAT, A_EXE + 1):
            self.assertIn(i, ARTIFACT_NAME)
        for i in range(T_TCP, T_RAW6 + 1):
            self.assertIn(i, TABLE_NAME)
        for i in range(B_DEVMEM, B_PIDMEM + 1):
            self.assertIn(i, BUCKET_NAME)


if __name__ == "__main__":
    unittest.main(verbosity=2)
