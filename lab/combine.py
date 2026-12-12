"""Join complete cold boots without changing packet bytes or omitting failed runs."""

import csv
import shutil
import sys
from pathlib import Path


def combine(output, folders):
    output.mkdir()
    serial = 0
    with (
        (output / "labels.csv").open("w") as labels,
        (output / "boots.csv").open("w") as record,
    ):
        print("run,batch,original", file=record)
        for src in folders:
            if (src / "result").read_text().strip() != "success":
                raise ValueError(f"Incomplete VM batch: {src}")
            cases = src / "cases"
            with (cases / "labels.csv").open() as f:
                rows = list(csv.reader(f))
            ids = {p.name for p in cases.glob("r[0-9]*") if p.is_dir()}
            if not rows or len(rows) != len(ids) or {r[0] for r in rows} != ids:
                raise ValueError(f"Answer key mismatch: {src}")
            shutil.copy(cases / "gnb.log", output / (src.name + "-gnb.log"))
            for old, truth in rows:
                serial += 1
                key = f"r{serial:03}"
                shutil.copytree(cases / old, output / key)
                print(key, truth, sep=",", file=labels)
                print(key, src.name, old, sep=",", file=record)


if __name__ == "__main__":
    combine(Path(sys.argv[1]), [Path(p) for p in sys.argv[2:]])
