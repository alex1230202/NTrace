"""Single UE per run. Guest only. The analyst never receives the scenario name as input."""

import json
import random
import signal
import subprocess as sp
import sys
import time
from pathlib import Path

import yaml
from pymongo import MongoClient

ROOT = Path("/tmp/nt")
DN = "198.51.100.2"
FORWARD = Path("/proc/sys/net/ipv4/ip_forward")
RETURN = ["ip", "-n", "dn", "route"]
LOGS = [Path("/var/log/open5gs", f"{nf}.log") for nf in ("amf", "smf", "upf")]
UE = ["ip", "netns", "exec", "ue"]
SCENARIOS = ["healthy", "dnn_mismatch", "forwarding_off", "return_missing"]


def run(cmd):
    return sp.run(cmd, check=True, capture_output=True, text=True).stdout


def wait_for(fn, seconds=15):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if fn():
            return True
        time.sleep(0.12)
    return False


def launch(cmd, log):
    with log.open("wb") as f:
        return sp.Popen(cmd, stdout=f, stderr=sp.STDOUT)


def stop(p):
    if p.poll() is None:
        p.send_signal(signal.SIGINT)
        try:
            p.wait(2)
        except sp.TimeoutExpired:
            p.kill()
            p.wait()


def provision(db, ue, imsi):
    ambr = {k: dict(value=1, unit=3) for k in ["uplink", "downlink"]}
    qos = dict(
        index=9,
        arp=dict(
            priority_level=8, pre_emption_capability=1, pre_emption_vulnerability=2
        ),
    )
    service = dict(name="internet", type=3, qos=qos, ambr=ambr, pcc_rule=[])
    db.insert_one(
        dict(
            imsi=imsi,
            schema_version=1,
            msisdn=[],
            ambr=ambr,
            security=dict(k=ue["key"], opc=ue["op"], amf=ue["amf"], op=None),
            slice=[dict(sst=1, default_indicator=True, session=[service])],
            access_restriction_data=32,
            network_access_mode=0,
            subscriber_status=0,
            operator_determined_barring=0,
            subscribed_rau_tau_timer=12,
        )
    )
    return [x["name"] for x in db.find_one(dict(imsi=imsi))["slice"][0]["session"]]


def restore():
    FORWARD.write_text("1\n")
    run(RETURN + ["replace", "10.45.0.0/16", "via", "198.51.100.1"])
    run(
        [
            "ip",
            "netns",
            "exec",
            "dn",
            "sh",
            "-c",
            "echo 0 >/proc/sys/net/ipv4/icmp_echo_ignore_all",
        ]
    )


def capture(db, dest, scenario, rng):
    dest.mkdir()
    restore()
    ue = yaml.safe_load(Path("open5gs-ue.yaml").read_text())
    imsi = "99970" + str(rng.randrange(1000000000, 9999999999))
    ue["supi"] = "imsi-" + imsi
    ue["gnbSearchList"] = ["192.0.2.1"]
    sub = provision(db, ue, imsi)
    if scenario == "dnn_mismatch":
        ue["sessions"][0]["apn"] = rng.choice(["lab", "corp", "media"])
    Path("/tmp/ue.yaml").write_text(yaml.safe_dump(ue))
    starts = {log: log.stat().st_size for log in LOGS}
    procs = []
    try:
        for name, iface, prefix, bpf in [
            ("core", "lo", [], "sctp or udp port 8805 or udp port 2152"),
            ("tun", "ogstun", [], "icmp"),
            ("dn", "eth0", ["ip", "netns", "exec", "dn"], "icmp"),
        ]:
            log = dest / (name + ".stats")
            p = launch(
                prefix
                + [
                    "tcpdump",
                    "--immediate-mode",
                    "-Z",
                    "root",
                    "-ni",
                    iface,
                    "-s",
                    "0",
                    "-U",
                    "-w",
                    str(dest / (name + ".pcap")),
                    bpf,
                ],
                log,
            )
            procs.append(p)
            if (
                not wait_for(
                    lambda log=log, p=p: (
                        "listening on" in log.read_text() or p.poll() is not None
                    ),
                    5,
                )
                or p.poll() is not None
            ):
                raise RuntimeError(log.read_text())
        log = dest / "ue.log"
        procs.append(launch(UE + ["nr-ue", "-c", "/tmp/ue.yaml", "-r"], log))
        wait_for(
            lambda: any(
                w in log.read_text()
                for w in [
                    "uesimtun",
                    "Reject received",
                    "DNN_NOT_SUPPORTED",
                    "not forwarded",
                    "forwarding failure",
                ]
            ),
            20,
        )
        time.sleep(0.4)
        info = json.loads(run(["ip", "-n", "ue", "-j", "-4", "addr"]))
        ip = next(
            (
                item["addr_info"][0]["local"]
                for item in info
                if item["ifname"] == "uesimtun0" and item["addr_info"]
            ),
            None,
        )
        state = dict(ue_ip=ip, target=DN, subscribed=sub, sst=1, imsi=imsi)
        if ip:
            if scenario == "forwarding_off":
                FORWARD.write_text("0\n")
            if scenario == "return_missing":
                run(RETURN + ["del", "10.45.0.0/16"])
            if scenario == "silent_dn":
                run(
                    [
                        "ip",
                        "netns",
                        "exec",
                        "dn",
                        "sh",
                        "-c",
                        "echo 1 >/proc/sys/net/ipv4/icmp_echo_ignore_all",
                    ]
                )
            query = sp.run(RETURN + ["get", ip], text=True, capture_output=True)
            state.update(
                ip_forward=int(FORWARD.read_text()),
                route_rc=query.returncode,
                route=(query.stdout + query.stderr).strip(),
                observed=time.time(),
            )
            probe = sp.run(
                UE
                + [
                    "ping",
                    "-n",
                    "-I",
                    "uesimtun0",
                    "-c",
                    str(rng.randrange(3, 6)),
                    "-i",
                    "0.24",
                    "-s",
                    str(rng.randrange(36, 181)),
                    "-W",
                    "1",
                    DN,
                ],
                text=True,
                capture_output=True,
                timeout=12,
            )
            (dest / "ping.log").write_text(probe.stdout + probe.stderr)
        (dest / "state.json").write_text(json.dumps(state, indent=2) + "\n")
        time.sleep(0.45)
    finally:
        for p in procs:
            stop(p)
        for f, pos in starts.items():
            (dest / f.name).write_bytes(f.read_bytes()[pos:])
        restore()
        time.sleep(0.45)


def main():
    assert Path("/etc/ntrace-guest").exists()
    out = Path(sys.argv[1]).resolve()
    out.mkdir()
    rng = random.Random(int(sys.argv[2]))
    sequence = sys.argv[3:]
    if sequence[0].isdigit():
        sequence = (SCENARIOS + ["silent_dn"]) * int(sequence[0])
        rng.shuffle(sequence)
    assert set(sequence) <= set(SCENARIOS + ["silent_dn"])
    gnb = yaml.safe_load(Path("open5gs-gnb.yaml").read_text())
    gnb["linkIp"] = "192.0.2.1"
    Path("/tmp/gnb.yaml").write_text(yaml.safe_dump(gnb))
    g = launch(["nr-gnb", "-c", "/tmp/gnb.yaml"], out / "gnb.log")
    try:
        if not wait_for(
            lambda: "NG Setup procedure is successful" in (out / "gnb.log").read_text()
        ):
            raise RuntimeError((out / "gnb.log").read_text())
        with MongoClient("mongodb://127.0.0.1:27017") as client:
            for i, label in enumerate(sequence):
                key = f"r{i + 1:03}"
                print(key, flush=True)
                capture(client.open5gs.subscribers, out / key, label, rng)
                with (out / "labels.csv").open("a") as f:
                    print(key, label, sep=",", file=f)
    finally:
        stop(g)


if __name__ == "__main__":
    main()
