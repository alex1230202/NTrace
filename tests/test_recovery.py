import csv
import io
import json
import random
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock

from lab.audit import check
from lab.supervise import Supervisor
from ntrace.__main__ import CLASSES


class Recovery(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.start = Mock(side_effect=[Mock(pid=i) for i in range(10, 15)])
        self.stop = Mock()
        self.monitor = Supervisor(self.root, self.start, self.stop)
        self.schedule = CLASSES.copy()
        random.Random(49).shuffle(self.schedule)

    def run_rounds(self, interrupt=0, failures=()):
        self.monitor.event("plan", seed=49, repeats=1, interrupt=interrupt)

        def capture(dest, label, slot, attempt, proc):
            proc.poll.return_value = None
            if slot == interrupt and attempt == 1:
                self.monitor.event("inject_term", pid=proc.pid, key=dest.name)
                proc.poll.return_value = -15
            if (slot, attempt) in failures:
                proc.poll.return_value = -11

        with redirect_stdout(io.StringIO()):
            self.monitor.run(self.schedule, capture)
        with (self.root / "labels.csv").open() as f:
            labels = dict(csv.reader(f))
        events = list(map(json.loads, (self.root / "events.jsonl").read_text().splitlines()))
        return events, labels

    def test_no_restart_for_any_network_fault(self):
        e, labels = self.run_rounds()
        self.assertEqual(check(e, labels)[2], [])
        self.assertEqual(self.start.call_count, 1)
        self.stop.assert_called_once()

    def test_keeps_both_windows_on_interruption(self):
        e, labels = self.run_rounds(interrupt=3)
        _, slots, restarts = check(e, labels)
        self.assertEqual(slots[2], ["r003", "r004"])
        self.assertEqual(restarts[0]["rc"], -15)
        self.assertEqual(labels["r003"], labels["r004"])
        self.assertEqual(len(labels), 6)

    def test_two_distinct_unplanned_losses(self):
        e, labels = self.run_rounds(failures={(1,1),(5,1)})
        _, slots, restarts = check(e, labels)
        self.assertEqual([r["rc"] for r in restarts], [-11,-11])
        self.assertEqual(slots[-1], ["r006","r007"])

    def test_stop_on_repeat_exit(self):
        with self.assertRaisesRegex(RuntimeError, "twice"):
            self.run_rounds(failures={(1,1),(1,2)})
        self.assertEqual(self.start.call_count, 2)
        self.stop.assert_called_once()

    def test_restart_budget(self):
        self.monitor.budget = 1
        with self.assertRaisesRegex(RuntimeError, "budget"):
            self.run_rounds(failures={(1,1),(2,1)})

    def test_incomplete_or_duplicate_journal(self):
        e, labels = self.run_rounds(2)
        for broken in [e[:-1], e+e[-1:], e[:4]+e[5:]]:
            with self.assertRaises(ValueError):
                check(broken, labels)

    def test_reject_cherry_picking(self):
        e, labels = self.run_rounds(2)
        del labels["r002"]
        with self.assertRaises(ValueError):
            check(e, labels)

    def test_reject_unrelated_retry(self):
        e, labels = self.run_rounds(2)
        labels["r003"] = labels["r001"]
        with self.assertRaises(ValueError):
            check(e, labels)

    def test_no_retry_without_exit(self):
        e, labels = self.run_rounds(failures={(1,1)})
        next(item for item in e if item["event"] == "end")["rc"] = None
        with self.assertRaises(ValueError):
            check(e, labels)
