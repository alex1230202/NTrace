"""Pack completed VM outputs, or replay the immutable archives from scratch."""
import argparse
import hashlib
import json
import shutil
import tempfile
import zipfile
from pathlib import Path

from lab.audit import audit, require

SETS = {"matched": (912126, 0), "interrupted": (694512, 25)}
ROOT = Path("recovery")


def digest(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()


def pack(name, batch):
    require((batch / "result").read_text().strip() == "success", "Incomplete VM")
    report = batch / "report"
    summary = json.loads((report / "audit.json").read_text())
    require((summary["seed"],summary["interrupt"]) == SETS[name], "Wrong batch")
    require(len(summary["slots"]) == 30, "Must retain all 30 scheduled slots")
    target = ROOT / name
    target.mkdir(parents=True)
    with zipfile.ZipFile(target / "cases.zip", "x") as dest:
        for path in sorted((batch / "cases").rglob("*")):
            if path.is_file():
                entry = zipfile.ZipInfo(path.relative_to(batch).as_posix())
                dest.writestr(entry, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
    for file in ("audit.json", "index.html"):
        shutil.copyfile(report / file, target / file)
    (target / "predictions.sha256").write_text(digest(report / "predictions.json")+"\n")


def replay(name):
    src = ROOT / name
    dst = Path("build/recovery") / name
    with tempfile.TemporaryDirectory() as d:
        with zipfile.ZipFile(src / "cases.zip") as archive:
            archive.extractall(d)
        passed = audit(Path(d) / "cases", dst)
    require((dst / "audit.json").read_bytes() == (src / "audit.json").read_bytes(),
            "Audit differs from checked-in result. Check TShark version.")
    require(digest(dst / "predictions.json") == (src / "predictions.sha256").read_text().strip(),
            "Per-window predictions differ")
    require(passed, "Scheduled slots did not all pass")


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("--pack", choices=SETS)
    cli.add_argument("--batch", type=Path)
    args = cli.parse_args()
    if args.pack and args.batch:
        pack(args.pack,args.batch)
    elif args.pack or args.batch:
        cli.error("Pass both --pack and --batch")
    else:
        for key in SETS:
            replay(key)
