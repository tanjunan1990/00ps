"""Behavioral regressions for partial process-memory collection."""
import unittest
from test_logic import cfg, FakeExtents
from tripwire.constants import B_PIDMEM, B_DEVMEM, EV_MEM_READ, EV_MEM_MMAP, EV_PROC_META, A_MAPS
from tripwire.engine import Engine
from tripwire.namespaces import TimedCoverage
from tripwire.intervals import IntervalSet


class Recorder:
    def __init__(self):
        self.events = []
    def fire(self, event):
        self.events.append(event)


class PartialMemoryTests(unittest.TestCase):
    def engine(self, extent=1 << 30, **over):
        return Engine(cfg(**over), FakeExtents(extent), Recorder(),
                      pid_source=lambda: list(range(200)))

    def read(self, eng, pid, size=256 << 10, ts=1, off=0, group=None,
             root=900, kind=EV_MEM_READ, name='reader'):
        eng.handle_event(ts, kind, root, root + 1, name, pid,
                         B_PIDMEM, off, size, target_root_pid=pid if group is None else group)

    def test_small_reads_across_processes_fire_without_other_namespaces(self):
        e = self.engine()
        for pid in range(10, 15):
            self.read(e, pid)
        events = e.tick(2)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]['trigger']['rule'], 'cross_process_memory_reads')
        self.assertEqual(events[0]['evidence']['memory']['cross_process']['qualified_pids'], 5)
        self.assertEqual(e.tick(3), [])

    def test_one_debuggee_and_its_maps_stay_quiet(self):
        e = self.engine()
        self.read(e, 10, size=1 << 30)
        e.handle_event(1, EV_PROC_META, 900, 901, 'debugger', 10, A_MAPS, 0, 0)
        self.assertEqual(e.tick(2), [])

    def test_boundaries_and_duplicate_reads(self):
        for sizes, expected in [([256 << 10] * 4, False),
                                ([64 << 10] * 5, False),
                                ([64 << 10] * 4 + [768 << 10], True),
                                ([65535] + [256 << 10] * 4, False)]:
            with self.subTest(sizes=sizes):
                e = self.engine()
                for pid, size in enumerate(sizes, 10):
                    for _ in range(3):
                        self.read(e, pid, size=size)
                self.assertEqual(bool(e.tick(2)), expected)

    def test_family_self_mmap_and_split_actors_do_not_qualify(self):
        for mode in ('family', 'own_family', 'mmap', 'actors', 'unknown'):
            with self.subTest(mode=mode):
                e = self.engine()
                for pid in range(10, 15):
                    self.read(e, pid, group={'family': 100, 'own_family': 900,
                                           'unknown': 0}.get(mode, pid),
                              root=pid + 1000 if mode == 'actors' else 900,
                              kind=EV_MEM_MMAP if mode == 'mmap' else EV_MEM_READ)
                self.assertEqual(e.tick(2), [])

    def test_three_groups_are_enough_and_names_do_not_matter(self):
        for name in ('debugger', 'collector', 'anything'):
            e = self.engine()
            for pid, group in zip(range(10, 15), [1, 1, 2, 2, 3]):
                self.read(e, pid, group=group, name=name)
            self.assertEqual(len(e.tick(2)), 1)

    def test_unavailable_maps_do_not_hide_successful_reads(self):
        e = self.engine(extent=0)
        for pid in range(10, 15):
            self.read(e, pid)
        self.assertEqual(len(e.tick(2)), 1)

    def test_expiry_and_no_old_byte_refresh(self):
        e = self.engine()
        for pid in range(10, 15):
            self.read(e, pid, ts=1)
            self.read(e, pid, ts=62, off=256 << 10, size=1)
        self.assertEqual(e.tick(62), [])
        c = TimedCoverage(IntervalSet([(0, 1000)]), 1000, 100)
        c.record(1, 0, 900)
        c.record(62, 900, 901)
        self.assertEqual(c.evaluate(62, 60)[1], 1)

    def test_ten_percent_whole_memory_boundary(self):
        for size, expected in [(99, False), (100, True)]:
            e = self.engine(extent=1000, enable_trajectory_tier=False)
            e.handle_event(1, EV_MEM_READ, 900, 901, 'reader', 0, B_DEVMEM, 0, size)
            self.assertEqual(bool(e.tick(2)), expected)

    def test_invalid_thresholds_rejected(self):
        for key in ('memory_cross_process_min_pids', 'memory_cross_process_min_groups',
                    'memory_cross_process_min_bytes_per_pid', 'memory_cross_process_min_total_bytes'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                cfg(**{key: 0})

    def test_one_debuggee_on_small_host_stays_quiet(self):
        e = self.engine()
        e.pid_source = lambda: [10]
        self.read(e, 10, size=1 << 30)
        e.handle_event(1, EV_PROC_META, 900, 901, 'debugger', 10, A_MAPS, 0, 0)
        self.assertEqual(e.tick(2), [])

    def test_breadth_event_renders_and_logs_without_maps(self):
        import json
        import tempfile
        from pathlib import Path
        from tripwire.response import render_plain, render_human, JsonlLogHook
        e = self.engine(extent=0)
        for pid in range(10, 15):
            self.read(e, pid)
        event = e.tick(2)[0]
        self.assertIn('5 processes', render_plain(event))
        self.assertIn('5 processes', render_human(event))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'events.jsonl'
            hook = JsonlLogHook(str(path))
            hook.fire(event)
            hook.close()
            self.assertEqual(json.loads(path.read_text())['trigger']['rule'],
                             'cross_process_memory_reads')

    def test_breadth_keeps_weight_when_whole_machine_weight_is_lower(self):
        e = self.engine(extent=1 << 30, memory_whole_machine_weight=1,
                        enable_trajectory_tier=False)
        for pid in range(10, 15):
            self.read(e, pid)
        e.handle_event(1, EV_MEM_READ, 900, 901, 'reader', 0, B_DEVMEM, 0, 1 << 29)
        events = e.tick(2)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]['trigger']['weight'], 2)

    def test_read_rule_never_requests_identity_or_throttling(self):
        class ForbiddenResponse:
            def resolve(self, *args, **kwargs):
                raise AssertionError('read detection must not resolve identity')
            def apply(self, *args, **kwargs):
                raise AssertionError('read detection must not throttle')
            def expire(self, now):
                pass
        e = self.engine()
        e.identity = e.throttle = ForbiddenResponse()
        for pid in range(10, 15):
            self.read(e, pid)
        self.assertEqual(len(e.tick(2)), 1)
