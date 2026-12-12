import hashlib
import json
import unittest
from pathlib import Path
from unittest.mock import patch
from tempfile import TemporaryDirectory
from shutil import copytree
from ntrace.engine import diagnose, read_bundle, classify
from ntrace.__main__ import score

ROOT = Path(__file__).resolve().parents[1]
DEV = ROOT / "examples"


class Diagnostics(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = []
        for case in sorted(DEV.glob("r*")):
            s, p = read_bundle(case)
            cls.cases.append(
                (
                    s,
                    p,
                    *[
                        (case / file).read_text() if (case / file).exists() else ""
                        for file in ["ue.log", "amf.log", "ping.log"]
                    ],
                )
            )

    def test_five_scenarios(self):
        for i, label in enumerate(
            ["healthy", "dnn_mismatch", "forwarding_off", "return_missing", "unknown"]
        ):
            with self.subTest(label=label):
                r = classify(*self.cases[i])
                self.assertEqual(r["verdict"], label)
                self.assertTrue(r["next"])
                times = [x["epoch"] for x in r["timeline"]]
                self.assertEqual(times, sorted(times))

    def test_silent_is_not_a_route_failure(self):
        s, p, *logs = self.cases[3]
        self.assertEqual(
            classify(
                {
                    **s,
                    "route_rc": 0,
                    "route": s["ue_ip"] + " via 198.51.100.1 dev eth0",
                },
                p,
                *logs,
            )["verdict"],
            "unknown",
        )

    def test_dual_fault(self):
        s, p, *logs = self.cases[2]
        self.assertEqual(
            classify({**s, "route_rc": 2, "route": "Network is unreachable"}, p, *logs)[
                "verdict"
            ],
            "unknown",
        )

    def test_matching_subscription_blocks_dnn_diagnosis(self):
        s, p, *logs = self.cases[1]
        dnn = next(x.dnn for x in p["core"] if x.sm == "0xc1")
        self.assertEqual(
            classify({**s, "subscribed": [dnn]}, p, *logs)["verdict"], "unknown"
        )

    def test_missing_registration(self):
        s, p, *logs = self.cases[0]
        self.assertEqual(
            classify(
                s, {**p, "core": [x for x in p["core"] if "0x43" not in x.mm]}, *logs
            )["stage"],
            "注册",
        )

    def test_wrong_ue(self):
        s, p, *logs = self.cases[0]
        self.assertEqual(
            classify({**s, "ue_ip": "10.45.100.100"}, p, *logs)["verdict"], "unknown"
        )

    def test_different_icmp_id(self):
        s, p, *logs = self.cases[0]
        dn = [x._replace(ident="99999") for x in p["dn"]]
        self.assertEqual(classify(s, {**p, "dn": dn}, *logs)["verdict"], "unknown")

    def test_missing_capture(self):
        with TemporaryDirectory() as temp:
            dest = Path(temp) / "forwarding_off"
            copytree(DEV / "r003", dest)
            (dest / "dn.pcap").unlink()
            self.assertEqual(diagnose(dest)["stage"], "采集或解析")

    def test_kernel_drop(self):
        with TemporaryDirectory() as temp:
            dest = Path(temp) / "r003"
            copytree(DEV / "r003", dest)
            (dest / "dn.stats").write_text(
                "0 packets captured\n1 packets dropped by kernel\n"
            )
            self.assertEqual(diagnose(dest)["stage"], "采集或解析")

    def test_relabel_directory(self):
        with TemporaryDirectory() as temp:
            dest = Path(temp) / "return_missing"
            copytree(DEV / "r001", dest)
            (dest / "labels.csv").write_text("r001,forwarding_off")
            self.assertEqual(diagnose(dest)["verdict"], "healthy")

    def test_reject_spurious_tshark_success(self):
        with patch("ntrace.engine.subprocess.run") as run:
            run.return_value.returncode = 2
            run.return_value.stderr = "truncated capture"
            self.assertEqual(diagnose(DEV / "r001")["stage"], "采集或解析")

    def test_denominators(self):
        labels = {"a": "silent_dn", "b": "healthy", "c": "dnn_mismatch"}
        m = score(
            labels,
            {
                "a": {"verdict": "return_missing"},
                "b": {"verdict": "healthy"},
                "c": {"verdict": "unknown"},
            },
        )
        self.assertEqual(m["false_alarms"], [1, 2])
        self.assertEqual(m["errors"], [1, 2])
        self.assertEqual(m["coverage"], [1, 2])
        self.assertEqual(m["missed_or_wrong"], [1, 1])

    def test_no_label_drops(self):
        with self.assertRaises(ValueError):
            score({"a": "healthy"}, {})

    def test_frozen_code(self):
        for row in (ROOT / "docs/freeze.sha256").read_text().splitlines():
            digest, file = row.split()
            self.assertEqual(
                hashlib.sha256((ROOT / file).read_bytes()).hexdigest(), digest
            )

    def test_distinct_sessions(self):
        files = list((ROOT / "heldout").glob("r*/core.pcap"))
        self.assertEqual(len(files), 30)
        hashes = {hashlib.sha256(p.read_bytes()).digest() for p in files}
        self.assertEqual(len(hashes), len(files))
        for f in DEV.glob("r*/core.pcap"):
            self.assertNotIn(hashlib.sha256(f.read_bytes()).digest(), hashes)
        all_ids = [
            json.loads(f.read_text())["imsi"]
            for where in ["examples", "heldout"]
            for f in (ROOT / where).glob("r*/state.json")
        ]
        self.assertEqual(len(all_ids), len(set(all_ids)))
