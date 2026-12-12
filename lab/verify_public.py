"""Reproduce the sanitized NTrace results with no private input files."""

import json
import subprocess
import tempfile
import zipfile
from pathlib import Path

from lab.audit import audit, require
from lab.evidence import ROOT, SETS, digest
from lab.sanitize import PUBLIC, frames, verify


def packet_checks(tmp, stats):
    # Independent TShark checksum verification including encapsulated IP/ICMP.
    for kind in ("core", "tun", "dn"):
        files = sorted(tmp.glob(f"*/cases/r*/{kind}.pcap"))
        require(len(files) == 61, "Missing observation point")
        merged = tmp / f"{kind}.pcap"
        subprocess.run(
            ["mergecap", "-a", "-F", "pcap", "-w", merged, *files], check=True
        )
        n = sum(1 for _ in frames(merged.read_bytes()))
        require(n == stats[kind + "_frames"], "Packet count mismatch")
        cmd = [
            "tshark",
            "-n",
            "-r",
            merged,
            "-o",
            "sctp.checksum:CRC 32c",
            "-o",
            "udp.check_checksum:TRUE",
            "-o",
            "ip.check_checksum:TRUE",
            "-o",
            "nas-5gs.null_decipher:TRUE",
            "-T",
            "fields",
        ]
        for field in (
            "ip.checksum.status",
            "udp.checksum.status",
            "sctp.checksum.status",
            "icmp.checksum.status",
            "data.data",
            "_ws.malformed",
        ):
            cmd.extend(["-e", field])
        rows = subprocess.check_output(cmd, text=True).splitlines()
        require(len(rows) == n, "Frame count mismatch")
        for row in rows:
            ip, udp, sctp, icmp, payload, malformed = row.split("\t")
            require(not malformed and ip and any([udp, sctp, icmp]), "Unexpected frame")
            for col in (ip, udp, sctp, icmp):
                if col:
                    require(set(col.split(",")) == {"1"}, f"Bad checksum in {kind}")
            require(not payload.strip("0:"), "Unexpected payload")
        print(kind, n, "packets checked")


def main():
    stats = json.loads((PUBLIC / "validation.json").read_text())
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        for name in SETS:
            with zipfile.ZipFile(PUBLIC / name / "captures.zip") as z:
                z.extractall(tmp / name)
        verify(tmp)
        packet_checks(tmp, stats)
        for name in SETS:
            output = Path("build/public") / name
            require(audit(tmp / name / "cases", output), "Public audit failed")
            require(
                (output / "audit.json").read_bytes()
                == (ROOT / name / "audit.json").read_bytes(),
                "Audit differs from the original. Check TShark version.",
            )
            require(
                digest(output / "predictions.json")
                == (PUBLIC / name / "predictions.sha256").read_text().strip(),
                "Unexpected per-window prediction",
            )
            print(name, "PASS")


if __name__ == "__main__":
    main()
