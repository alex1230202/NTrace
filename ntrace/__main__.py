"""CLI for single-run triage and blinded, run-level replay."""

import argparse
import csv
import hashlib
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from .engine import diagnose

CLASSES = ["healthy", "dnn_mismatch", "forwarding_off", "return_missing", "silent_dn"]
TARGETS = CLASSES[1:4]


def score(labels, pred):
    if set(labels) != set(pred) or not pred:
        raise ValueError("Each capture must have exactly one label")
    matrix = {k: dict.fromkeys(CLASSES[:-1] + ["unknown"], 0) for k in CLASSES}
    for name, truth in labels.items():
        matrix[truth][pred[name]["verdict"]] += 1
    active = [i for i, t in labels.items() if t != "silent_dn"]
    negative = [i for i, t in labels.items() if t not in TARGETS]
    positive = [i for i, t in labels.items() if t in TARGETS]
    decided = [i for i in active if pred[i]["verdict"] != "unknown"]

    controls = [i for i in negative if labels[i] == "silent_dn"]
    unresolved = [i for i in labels if pred[i].get("stage") in {"采集或解析", "注册"}]

    def count(keys, fn):
        return [sum(fn(labels[i], pred[i]["verdict"]) for i in keys), len(keys)]

    return dict(
        matrix=matrix,
        early_stops=unresolved,
        control_localized=[
            sum(
                pred[i].get("stage") == "DN 应答" and pred[i]["verdict"] == "unknown"
                for i in controls
            ),
            len(controls),
        ],
        errors=count(active, lambda t, p: t != p),
        decided_errors=count(decided, lambda t, p: t != p),
        false_alarms=count(negative, lambda t, p: p in TARGETS),
        missed_or_wrong=count(positive, lambda t, p: p != t),
        coverage=[len(decided), len(active)],
        control_abstentions=count(
            [i for i in negative if labels[i] == "silent_dn"],
            lambda t, p: p == "unknown",
        ),
        per_fault_fpr={
            c: count([i for i, t in labels.items() if t != c], lambda t, p: p == c)
            for c in TARGETS
        },
    )


def dump(file, obj):
    file.write_text(
        json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


def evaluate(folder, out):
    from .report import write_report

    out.mkdir(exist_ok=True, parents=True)
    cases = sorted(p for p in folder.glob("r[0-9]*") if p.is_dir())
    with ThreadPoolExecutor(3) as pool:
        results = {p.name: r for p, r in zip(cases, pool.map(diagnose, cases))}
    dump(out / "predictions.json", results)
    # Open the answer key only after serializing all verdicts.
    with (folder / "labels.csv").open() as f:
        rows = list(csv.reader(f))
    labels = dict(rows)
    if len(rows) != len(labels) or any(t not in CLASSES for t in labels.values()):
        raise ValueError("Duplicate or invalid labels")
    summary = score(labels, results)
    summary["engine_sha256"] = hashlib.sha256(
        Path(__file__).with_name("engine.py").read_bytes()
    ).hexdigest()
    summary["tshark"] = subprocess.check_output(
        ["tshark", "-v"], text=True
    ).splitlines()[0]
    summary["runs"] = len(labels)
    dump(out / "metrics.json", summary)
    write_report(out / "index.html", summary, labels, results)
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return summary


def main():
    cli = argparse.ArgumentParser(prog="python -m ntrace")
    sub = cli.add_subparsers(dest="cmd", required=True)
    one = sub.add_parser("diagnose")
    one.add_argument("folder", type=Path)
    batch = sub.add_parser("evaluate")
    batch.add_argument("folder", type=Path)
    batch.add_argument("-o", "--output", type=Path, required=True)
    batch.add_argument(
        "--check", action="store_true", help="exit nonzero on regression"
    )
    args = cli.parse_args()
    if args.cmd == "diagnose":
        result = diagnose(args.folder)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        if result["stage"] == "采集或解析":
            raise SystemExit(2)
    else:
        summary = evaluate(args.folder, args.output)
        if args.check and (
            summary["errors"][0]
            or summary["false_alarms"][0]
            or summary["control_localized"][0] != summary["control_localized"][1]
            or not all(sum(row.values()) for row in summary["matrix"].values())
        ):
            raise SystemExit(1)


if __name__ == "__main__":
    main()
