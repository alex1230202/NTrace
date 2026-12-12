"""Publish ONLY the two pinned NTrace lab sets. Not a general PCAP anonymizer."""

import collections
import json
import re
import struct
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from lab.audit import audit, require
from lab.evidence import ROOT, SETS, digest

PUBLIC = Path("public")
FIELDS = {
    "nas-5gs.mm.suci.msin": (5, 120),
    "e212.imsi": (8, 48),
    "nas-5gs.mm.imeisv": (9, 60),
    "ngap.MaskedIMEISV": (8, 60),
    "pfcp.user_id.imei": (8, 48),
    "nas-5gs.5g_tmsi": (4, 60),
    "ngap.SecurityKey": (32, 60),
    "nas-5gs.msg_auth_code": (4, 420),
    "gsm_a.dtap.rand": (16, 120),
    "gsm_a.dtap.autn": (16, 120),
    "gsm_a.dtap.auts": (14, 60),
    "nas-eps.emm.res": (16, 60),
}
EXPECTED = {k: v[1] for k, v in FIELDS.items()}
UUID = re.compile(r"\b[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}\b", re.IGNORECASE)


def tbcd(digits):
    if len(digits) % 2:
        digits += "f"
    return bytes.fromhex(
        "".join(digits[i + 1] + digits[i] for i in range(0, len(digits), 2))
    )


def checksum(data):
    data = bytes(data) + bytes(len(data) % 2)
    n = sum(x[0] for x in struct.iter_unpack("!H", data))
    while n >> 16:
        n = (n >> 16) + (n & 65535)
    return (~n) & 65535


def crc32c(data):
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF


def frames(data):
    require(data[:4] == bytes.fromhex("d4c3b2a1"), "Unsupported capture format")
    link = struct.unpack_from("<I", data, 20)[0]
    require(link in (1, 101), "Unsupported link layer")
    off = 24
    while off < len(data):
        n, wire = struct.unpack_from("<II", data, off + 8)
        off += 16
        require(n == wire and off + n <= len(data), "Short packet")
        yield off, bytearray(data[off : off + n]), 14 if link == 1 else 0
        off += n


def decode(files, root):
    """PDML positions are absolute for this unfragmented lab corpus."""
    merged = root / "all.pcap"
    subprocess.run(["mergecap", "-a", "-F", "pcap", "-w", merged, *files], check=True)
    with (root / "fields.xml").open("wb") as out:
        subprocess.run(
            [
                "tshark",
                "-n",
                "-r",
                merged,
                "-o",
                "nas-5gs.null_decipher:TRUE",
                "-T",
                "pdml",
            ],
            stdout=out,
            check=True,
        )
    with (root / "fields.xml").open("rb") as stream:
        for _, node in ET.iterparse(stream):
            if node.tag == "packet":
                fields = []
                for f in node.iter("field"):
                    key = f.get("name")
                    require(key != "_ws.malformed", "Malformed packet")
                    if key in FIELDS:
                        value = bytes.fromhex(f.attrib["value"])
                        require(
                            len(value) == int(f.attrib["size"]) == FIELDS[key][0], key
                        )
                        fields.append((key, int(f.attrib["pos"]), value))
                yield fields
                node.clear()


def replacements(alias):
    result = {k: bytes(v[0]) for k, v in FIELDS.items()}
    result.update(
        {
            "nas-5gs.mm.suci.msin": tbcd(alias[5:]),
            "e212.imsi": tbcd(alias),
            "nas-5gs.mm.imeisv": b"\x05" + bytes(7) + b"\xf0",
            "nas-5gs.5g_tmsi": struct.pack(">I", int(alias[5:])),
        }
    )
    return result


def transport(p, ip):
    """Clear synthetic ping payloads and recalculate affected checksums."""
    if ip:
        require(p[12:14] == b"\x08\x00", "Non-IPv4")
        if any(p[:12]):
            # Two locally administered placeholders for the isolated veth pair.
            a, b = bytes.fromhex("020000000001"), bytes.fromhex("020000000002")
            p[:12] = (
                a + b if p[ip + 12 : ip + 16] == bytes([198, 51, 100, 2]) else b + a
            )
    require(
        p[ip] == 69 and len(p) - ip == int.from_bytes(p[ip + 2 : ip + 4], "big"),
        "IPv4 layout",
    )
    proto, t = p[ip + 9], ip + 20
    p[ip + 10 : ip + 12] = bytes(2)
    struct.pack_into("!H", p, ip + 10, checksum(p[ip:t]))
    if proto == 132:
        p[t + 8 : t + 12] = bytes(4)
        struct.pack_into("<I", p, t + 8, crc32c(p[t:]))
    elif proto == 17:
        ports = struct.unpack_from("!HH", p, t)
        if 2152 in ports:
            g = t + 8
            require(p[g : g + 2] == b"\x34\xff", "GTP-U layout")
            pos = g + 12
            while p[pos - 1]:
                require(p[pos] > 0, "Bad extension length")
                pos += 4 * p[pos]
            require(p[pos + 9] == 1, "Unexpected inner protocol")
            transport(p, pos)
        else:
            require(8805 in ports, "Unexpected UDP")
        p[t + 6 : t + 8] = bytes(2)
        pseudo = p[ip + 12 : ip + 20] + struct.pack("!HH", 17, len(p) - t)
        struct.pack_into("!H", p, t + 6, checksum(pseudo + p[t:]) or 65535)
    else:
        require(proto == 1 and p[t] in (0, 8), "Expected ping")
        p[t + 8 :] = bytes(len(p) - t - 8)
        p[t + 2 : t + 4] = bytes(2)
        struct.pack_into("!H", p, t + 2, checksum(p[t:]))


def scrub_text(text, aliases):
    for old, new in aliases.items():
        text = text.replace(old, "UE-" + new[-3:])
    return text


def minimize(path, aliases):
    """Keep only diagnostic lines, retaining their one-based line numbers."""
    name = path.name
    if name in ("smf.log", "upf.log"):
        path.unlink()
        return
    text = scrub_text(path.read_text(), aliases)
    if name == "state.json":
        obj = json.loads(text)
        keys = (
            "ue_ip",
            "target",
            "subscribed",
            "sst",
            "imsi",
            "ip_forward",
            "route_rc",
            "route",
            "observed",
        )
        text = json.dumps({k: obj[k] for k in keys if k in obj}, indent=2) + "\n"
    elif name == "events.jsonl":
        events = []
        for line in text.splitlines():
            e = json.loads(line)
            require(
                set(e)
                <= {
                    "event",
                    "generation",
                    "seconds",
                    "seed",
                    "repeats",
                    "interrupt",
                    "key",
                    "slot",
                    "attempt",
                    "rc",
                    "pid",
                    "slots",
                    "windows",
                },
                "Unexpected event",
            )
            if "pid" in e:
                e["pid"] = e["generation"]
            events.append(json.dumps(e))
        text = "\n".join(events) + "\n"
    elif name == "labels.csv":
        require(
            all(re.fullmatch(r"r\d{3},[a-z_]+", x) for x in text.splitlines()),
            "Unexpected label",
        )
    else:
        if name == "amf.log":
            keep = r"(?:\[imsi-UE-\d{3}\] (?:Registration complete|Ue requested DNN \"[a-z]+\" Not Supported OR Not Subscribed)|gNB-N2\[127\.0\.0\.1\] connection refused)"
        elif name == "ue.log":
            keep = r"uesimtun0|DNN_NOT_SUPPORTED|PLMN selection failure, no cells in coverage"
        elif name.startswith("gnb-"):
            keep = r"NG Setup procedure is successful"
        elif name == "ping.log":
            keep = r"^\d+ packets transmitted, \d+ received"
        elif name.endswith(".stats"):
            keep = r"^\d+ packets (captured|received by filter|dropped by kernel)$"
        else:
            raise ValueError("Unexpected member type")
        text = "".join(
            (line if re.search(keep, line) else "") + "\n" for line in text.splitlines()
        )
    require(
        not UUID.search(text)
        and not re.search(
            r"(?<!\d)\d{10,}(?![.\d])|\b(?:suci|opc|rand|autn|auts|imei|imeisv|sqn)\b",
            text,
            re.IGNORECASE,
        ),
        "Unexpected text field in " + name,
    )
    path.write_text(text)


def scrub(root, aliases, forbidden):
    pcaps = sorted(root.glob("*/cases/r*/core.pcap"))
    require(len(pcaps) == 61, "Window count")
    fields = decode(pcaps, root)
    counts = collections.Counter()
    totals = collections.Counter()
    for core in pcaps:
        old = json.loads((core.parent / "state.json").read_text())["imsi"]
        replace = replacements(aliases[old])
        for file in sorted(core.parent.glob("*.pcap")):
            data = bytearray(file.read_bytes())
            totals["pcaps"] += 1
            for off, p, ip in frames(data):
                totals[file.stem + "_frames"] += 1
                if file == core:
                    for k, i, v in next(fields):
                        require(p[i : i + len(v)] == v, "PDML offset mismatch: " + k)
                        if k in ("nas-5gs.mm.suci.msin", "e212.imsi"):
                            require(
                                v == tbcd(old[5:] if len(v) == 5 else old),
                                "Unexpected subscriber",
                            )
                        # Four-byte temporary IDs can coincide with unrelated
                        # IPv4 headers or record timestamps. Check them by field.
                        if k != "nas-5gs.5g_tmsi":
                            forbidden.add(v)
                        p[i : i + len(v)] = replace[k]
                        counts[k] += 1
                n = len(p)
                transport(p, ip)
                require(len(p) == n, "Length changed")
                data[off : off + n] = p
            file.write_bytes(data)
    require(
        next(fields, None) is None and counts == EXPECTED, "Unexpected field inventory"
    )
    require(totals["pcaps"] == 183, "Missing PCAP")
    for path in root.glob("*/cases/**/*"):
        if path.is_file() and path.suffix != ".pcap":
            require(
                path.suffix in (".json", ".jsonl", ".stats", ".csv", ".log"),
                "Unexpected file",
            )
            minimize(path, aliases)
    return dict(totals), dict(counts)


def verify(root):
    files = sorted(root.glob("*/cases/r*/core.pcap"))
    fields = decode(files, root)
    counts = collections.Counter()
    for core in files:
        alias = json.loads((core.parent / "state.json").read_text())["imsi"]
        require(
            re.fullmatch(r"UE-0[0-9]{2}", alias) is not None,
            "Unexpected alias",
        )
        rep = replacements(f"99970{int(alias[-3:]):010d}")
        for _, p, _ in frames(core.read_bytes()):
            for k, i, v in next(fields):
                require(p[i : i + len(v)] == v == rep[k], "Unmasked field: " + k)
                counts[k] += 1
    require(
        next(fields, None) is None and counts == EXPECTED,
        "Public field inventory changed",
    )


def public_zip(folder, dest):
    with zipfile.ZipFile(dest, "w") as z:
        for file in sorted(folder.rglob("*")):
            if file.is_file():
                entry = zipfile.ZipInfo(file.relative_to(folder.parent).as_posix())
                z.writestr(entry, file.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)


def build(tmp):
    for line in Path("docs/windows.sha256").read_text().splitlines():
        sha, path = line.split()
        require(digest(Path(path)) == sha, "Unrecognized private archive")
        name = Path(path).parent.name
        require(name in SETS, "Unexpected set")
        with zipfile.ZipFile(path) as z:
            z.extractall(tmp / name)
    aliases = {}
    forbidden = set()
    for i, file in enumerate(sorted(tmp.glob("*/cases/r*/state.json")), 1):
        old = json.loads(file.read_text())["imsi"]
        aliases[old] = f"99970{i:010d}"
        forbidden.update([old.encode(), old[5:].encode(), tbcd(old), tbcd(old[5:])])
    require(
        len(aliases) == 61 and not set(aliases).intersection(aliases.values()),
        "Alias collision",
    )
    totals, counts = scrub(tmp, aliases, forbidden)
    verify(tmp)
    for name in SETS:
        path = tmp / name
        dst = tmp / "out" / name
        require(audit(path / "cases", dst), "Failed after redaction")
        require(
            (dst / "audit.json").read_bytes()
            == (ROOT / name / "audit.json").read_bytes(),
            "Summary changed",
        )
        orig = Path("build/recovery") / name / "predictions.json"
        require(
            digest(orig) == (ROOT / name / "predictions.sha256").read_text().strip(),
            "Source predictions",
        )
        require(
            scrub_text(orig.read_text(), aliases)
            == (dst / "predictions.json").read_text(),
            "Evidence or predictions changed",
        )
        html = dst / "index.html"
        html.write_text(
            html.read_text().replace(
                "<h1>一次会话，三个观测点</h1>",
                "<h1>一次会话，三个观测点 · 脱敏版</h1><p>使用 UE 编号和最小日志摘录，设备标识、鉴权材料和探测载荷已清理。保留帧号、时间与诊断证据。该副本用于离线排障。</p>",
            )
        )
        for f in [*path.rglob("*"), *dst.glob("*")]:
            if f.is_file():
                data = f.read_bytes()
                require(
                    not any(token in data for token in forbidden),
                    "Residual source data in " + f.name,
                )
        public_zip(path / "cases", dst / "captures.zip")
    PUBLIC.mkdir(exist_ok=True)
    for name in SETS:
        dest = PUBLIC / name
        dest.mkdir(exist_ok=True)
        src = tmp / "out" / name
        for a, b in [("index.html", "report.html"), ("captures.zip", "captures.zip")]:
            (dest / b).write_bytes((src / a).read_bytes())
        (dest / "predictions.sha256").write_text(
            digest(src / "predictions.json") + "\n"
        )
    (PUBLIC / "validation.json").write_text(
        json.dumps(
            dict(
                **totals,
                windows=len(aliases),
                fields=counts,
                normalized_prediction_differences=0,
                residual_scanned_tokens=0,
                temporary_ids_checked_by_field=60,
            ),
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as d:
        build(Path(d))
