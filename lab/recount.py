"""Recount the two trials using only ordinal indices and outcome categories."""
import csv
import json
from pathlib import Path
from lab.audit import require
from lab.evidence import SETS, ROOT
from ntrace.__main__ import score


def export(name, batch):
    with (batch / "cases/labels.csv").open() as f:
        labels = dict(csv.reader(f))
    predictions = json.loads((batch / "report/predictions.json").read_text())
    with (ROOT / name / "outcomes.csv").open("w") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(["window", "plan", "verdict", "stage"])
        for key, r in predictions.items():
            writer.writerow([key, labels[key], r["verdict"], r["stage"]])


def recount(name):
    src = ROOT / name
    record = json.loads((src / "audit.json").read_text())
    require((record["seed"],record["interrupt"]) == SETS[name], "Different trial")
    with (src / "outcomes.csv").open() as f:
        rows = list(csv.DictReader(f))
    ids = [r["window"] for r in rows]
    slots = record["slots"]
    require(len(slots) == 30 and all(1 <= len(s) <= 2 for s in slots), "Unexpected slots")
    require(ids == [k for slot in slots for k in slot] and len(set(ids)) == len(ids),
            "Missing, out-of-order or duplicate attempt")
    lookup = {r["window"]:r for r in rows}
    for slot in slots:
        require(lookup[slot[0]]["plan"] == lookup[slot[-1]]["plan"], "Retry differs")
    for group, keys in [("first",[s[0] for s in slots]), ("final",[s[-1] for s in slots]),
                        ("all_windows",ids)]:
        counts = score({k:lookup[k]["plan"] for k in keys},{k:lookup[k] for k in keys})
        require(all(v == record[group][k] for k,v in counts.items()), "Count mismatch")
        print(name, group, len(keys), "errors", counts["errors"],
              "false alarms", counts["false_alarms"])


if __name__ == "__main__":
    for name in SETS:
        recount(name)
