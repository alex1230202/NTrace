"""Evidence-constrained classifier for one IPv4 session per capture window."""

import json
import re
import subprocess
from collections import defaultdict, namedtuple
from datetime import datetime, timezone
from pathlib import Path

FIELDS = """frame.number frame.time_epoch ngap.RAN_UE_NGAP_ID nas-5gs.mm.message_type
nas-5gs.sm.message_type nas-5gs.mm.5gmm_cause nas-5gs.sm.5gsm_cause nas-5gs.cmn.dnn
nas-5gs.mm.sst nas-5gs.pdu_session_id nas-5gs.sm.pdu_addr_inf_ipv4
pfcp.msg_type pfcp.cause ip.src ip.dst gtp.teid icmp.type icmp.ident icmp.seq""".split()
Packet = namedtuple(
    "Packet",
    "num time ran mm sm mmcause smcause dnn sst psi addr pfcp cause src dst teid icmp ident seq",
)
POINTS = ("core", "tun", "dn")
HINTS = {
    "healthy": "已验证 ICMP 双向通流。若业务仍失败，单独复测 DNS、目标端口及 MTU。",
    "forwarding_off": "在 UPF 命名空间读 sysctl net.ipv4.ip_forward，恢复为 1 后复抓 ogstun 与 DN，核查 FORWARD 链。",
    "return_missing": "在 DN 执行 ip -n dn route get {ip}。本拓扑应经 198.51.100.1 返回 10.45.0.0/16，补路由后核对回复。",
    "dnn_mismatch": "核对 nr-ue sessions[].apn 与该 SUPI 在 SST 1 下的签约 DNN，统一为 internet 后重新注册。",
}


def decode(file):
    cmd = [
        "tshark",
        "-n",
        "-r",
        str(file),
        "-o",
        "nas-5gs.null_decipher:TRUE",
        "-T",
        "fields",
        "-E",
        "occurrence=a",
    ]
    for field in FIELDS:
        cmd.extend(["-e", field])
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
    if p.returncode:
        raise ValueError(f"{file.name}: {p.stderr.strip()[-400:]}")
    return [Packet(*line.split("\t")) for line in p.stdout.splitlines()]


def read_bundle(folder):
    state = json.loads((folder / "state.json").read_text())
    packets = {}
    for name in POINTS:
        stats = (folder / f"{name}.stats").read_text()
        frames = decode(folder / f"{name}.pcap")
        if not re.search(
            r"^0 packets dropped by kernel$", stats, re.M
        ) or not re.search(rf"^{len(frames)} packets captured$", stats, re.M):
            raise ValueError(f"{name} 抓包计数不符或发生丢包")
        packets[name] = frames
    return state, packets


def diagnose(folder):
    folder = Path(folder)
    try:
        state, packets = read_bundle(folder)
        return classify(
            state,
            packets,
            (folder / "ue.log").read_text(),
            (folder / "amf.log").read_text(),
            (folder / "ping.log").read_text() if (folder / "ping.log").exists() else "",
        )
    except (
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        OSError,
        subprocess.TimeoutExpired,
    ) as exc:
        return dict(
            verdict="unknown",
            stage="采集或解析",
            reason=str(exc),
            timeline=[],
            counts={},
            next="检查文件完整性、tcpdump 统计和 TShark 字段版本，重新采集。",
        )


def classify(s, pc, ue, amf, ping):
    events = []
    counts = {}

    def event(t, source, description):
        events.append(dict(epoch=float(t), source=source, text=description))

    def result(stage, reason, verdict="unknown", hint=None):
        events.sort(key=lambda x: x["epoch"])
        if events:
            for e in events:
                e["ms"] = round(1000 * (e["epoch"] - events[0]["epoch"]), 3)
        return dict(
            verdict=verdict,
            stage=stage,
            reason=reason,
            counts=counts,
            next=hint or HINTS[verdict].format(ip=s.get("ue_ip")),
            timeline=events,
        )

    def find(log, name, phrase, t):
        for n, line in enumerate(log.splitlines(), 1):
            if phrase in line:
                stamp = re.search(
                    r"(\d{4}-\d{2}-\d{2}|\d{2}/\d{2}) (\d{2}:\d{2}:\d{2}\.\d+)", line
                )
                if stamp:
                    day = stamp[1]
                    if "/" in day:
                        day = (
                            str(datetime.fromtimestamp(float(t), timezone.utc).year)
                            + "-"
                            + day.replace("/", "-")
                        )
                    t = datetime.fromisoformat(
                        day + "T" + stamp[2] + "+00:00"
                    ).timestamp()
                event(t, f"{name}.log:{n}", line)
                return True
        return False

    def uncertain(stage, msg, hint):
        return result(stage, msg, hint=hint)

    ctrl = defaultdict(list)
    for p in pc["core"]:
        ref = f"core.pcap #{p.num}"
        for code, title in [
            ("0x41", "Registration Request"),
            ("0x42", "Registration Accept"),
            ("0x43", "Registration Complete"),
            ("0x44", "Registration Reject"),
            ("0x59", "Authentication Failure · cause " + p.mmcause),
            ("0x57", "Authentication Response"),
            ("0x64", "5GMM Status · cause " + p.mmcause),
        ]:
            if code in p.mm.split(","):
                ctrl[code].append(p)
                if code != "0x41" or len(ctrl[code]) == 1:
                    event(p.time, ref, title + " · RAN UE " + p.ran.split(",")[0])
        for code, title in [
            ("0xc1", "Request"),
            ("0xc2", "Accept"),
            ("0xc3", "Reject"),
        ]:
            if code in p.sm.split(","):
                ctrl[code].append(p)
                event(
                    p.time,
                    ref,
                    "PDU Session Establishment "
                    + title
                    + " · PSI "
                    + p.psi.split(",")[0]
                    + " · "
                    + (p.dnn or p.smcause)
                    + " "
                    + p.addr,
                )
        if p.pfcp in ("50", "51", "52", "53"):
            label = {
                "50": "Establishment Request",
                "51": "Establishment Response",
                "52": "Modification Request",
                "53": "Modification Response",
            }[p.pfcp]
            event(
                p.time,
                ref,
                "PFCP Session " + label + (" · cause " + p.cause if p.cause else ""),
            )
    if not (ctrl["0x41"] and ctrl["0x42"] and ctrl["0x43"]) or ctrl["0x44"]:
        return uncertain(
            "注册",
            "缺少完整注册链或存在拒绝",
            "检查 SCTP、PLMN、鉴权、NAS 解码与 AMF 注册日志。",
        )
    complete = ctrl["0x43"][0]
    if not (
        float(ctrl["0x41"][0].time)
        <= float(ctrl["0x42"][0].time)
        <= float(complete.time)
    ):
        return uncertain("注册", "注册事件顺序异常", "按 RAN UE ID 重新划分采集窗口。")
    if not find(amf, "amf", f"[imsi-{s['imsi']}] Registration complete", complete.time):
        return uncertain(
            "注册", "缺少对应 SUPI 的 AMF 注册完成记录", "复核日志采集窗口与用户标识。"
        )
    if len(ctrl["0xc1"]) != 1 or len(ctrl["0xc2"]) > 1:
        return uncertain(
            "PDU 会话",
            "请求缺失或存在多个事务",
            "检查 UE 是否发起会话，按 PSI 和 UE 分割抓包。",
        )
    req = ctrl["0xc1"][0]
    ran = {
        x
        for k in ["0x42", "0x43", "0xc1", "0xc2", "0x64"]
        for p in ctrl[k]
        for x in p.ran.split(",")
    }
    psi = {x for k in ["0xc1", "0xc2"] for p in ctrl[k] for x in p.psi.split(",")}
    if (
        len(ran) != 1
        or "" in ran
        or len(psi) != 1
        or "" in psi
        or float(req.time) < float(complete.time)
    ):
        return uncertain(
            "PDU 会话", "会话标识或时序冲突", "复核 RAN UE ID、PSI 和 NAS 时间戳。"
        )
    match = next(
        (
            p
            for p in ctrl["0x64"]
            if p.mmcause == "91" and float(p.time) >= float(req.time)
        ),
        None,
    )
    if not ctrl["0xc2"]:
        if (
            match
            and req.dnn
            and req.sst == str(s["sst"])
            and s["subscribed"]
            and req.dnn.lower() not in [x.lower() for x in s["subscribed"]]
            and not s["ue_ip"]
            and find(
                amf,
                "amf",
                f'[imsi-{s["imsi"]}] Ue requested DNN "{req.dnn}" Not Supported OR Not Subscribed',
                match.time,
            )
        ):
            find(ue, "ue", "DNN_NOT_SUPPORTED", match.time)
            event(
                req.time,
                "state.json",
                "签约 SST %s · %s" % (s["sst"], ", ".join(s["subscribed"])),
            )
            return result(
                "PDU 会话建立",
                f"注册完成。请求 {req.dnn}，签约为 {', '.join(s['subscribed'])}，AMF 返回 5GMM 91。",
                "dnn_mismatch",
            )
        return uncertain(
            "PDU 会话建立",
            "没有 Accept，签约错配证据不足",
            "核查切片、签约 DNN、SMF 选择与 PFCP 响应。",
        )
    accept = ctrl["0xc2"][0]
    ip = s["ue_ip"]
    if (
        not req.dnn
        or req.dnn != accept.dnn
        or match
        or ctrl["0xc3"]
        or not ip
        or accept.addr != ip
        or float(accept.time) < float(req.time)
        or not find(ue, "ue", f"TUN interface[uesimtun0, {ip}] is up", accept.time)
    ):
        return uncertain(
            "PDU 会话",
            "NAS、UE 地址或会话结论冲突",
            "核对 PDU Address 与 UE TUN 日志，拆分重试。",
        )
    target = s["target"]
    event(
        s["observed"],
        "state.json",
        f"ip_forward={s['ip_forward']} · DN route get {ip} → {s['route'].splitlines()[0]}",
    )
    seen = defaultdict(dict)
    for name in POINTS:
        for p in pc[name]:
            if p.icmp not in ("0", "8") or not p.ident or not p.seq:
                continue
            if name == "core" and not p.teid:
                continue
            reply = p.icmp == "0"
            if (p.src.split(",")[-1], p.dst.split(",")[-1]) != (
                (target, ip) if reply else (ip, target)
            ):
                continue
            key = (p.ident, p.seq)
            leg = name + ("_reply" if reply else "_request")
            seen[leg][key] = float(p.time)
            event(
                p.time,
                f"{name}.pcap #{p.num}",
                ("GTP-U " + p.teid + " · " if p.teid else "")
                + ("Echo Reply" if reply else "Echo Request")
                + f" · id {p.ident} / seq {p.seq}",
            )
    for name in POINTS:
        counts[name] = [len(seen[name + "_" + kind]) for kind in ["request", "reply"]]
    sent = set(seen["core_request"])
    stats = re.search(r"(\d+) packets transmitted, (\d+) received", ping)
    if (
        not stats
        or len(sent) < 2
        or len(sent) != int(stats[1])
        or sent != set(seen["tun_request"])
        or not (
            float(accept.time) <= s["observed"] <= min(seen["core_request"].values())
        )
    ):
        return uncertain(
            "用户面上行",
            "探测样本不全或时序异常",
            "核对 ping 发送数、N3 的 TEID、UPF 解封装及 ogstun 抓包。",
        )
    dn = set(seen["dn_request"])
    replies = [set(seen[x + "_reply"]) for x in POINTS]
    fwd = s["ip_forward"]
    route_ok = s["route_rc"] == 0 and s["route"].startswith(ip + " via 198.51.100.1 ")
    missing = s["route_rc"] == 2 and "Network is unreachable" in s["route"]
    received = int(stats[2])
    if (
        fwd == 1
        and route_ok
        and dn == sent
        and received == len(sent)
        and all(r == sent for r in replies)
    ):
        order = [
            "core_request",
            "tun_request",
            "dn_request",
            "dn_reply",
            "tun_reply",
            "core_reply",
        ]
        if all(
            all(seen[a][k] <= seen[b][k] for a, b in zip(order, order[1:]))
            for k in sent
        ):
            return result(
                "通流完成",
                f"{received}/{len(sent)} 组 ICMP 请求与回复在三个观测点完整匹配。",
                "healthy",
            )
    if not any(replies) and received == 0:
        if (
            fwd == 0
            and not dn
            and route_ok
            and not any(p.icmp == "8" for p in pc["dn"])
        ):
            return result(
                "用户面上行转发",
                "N3 和 ogstun 收到请求，DN 未见请求，UPF 主机 IPv4 转发关闭。",
                "forwarding_off",
            )
        if (
            fwd == 1
            and dn == sent
            and missing
            and all(
                seen["core_request"][k]
                <= seen["tun_request"][k]
                <= seen["dn_request"][k]
                for k in sent
            )
        ):
            return result(
                "用户面回程",
                "请求全部抵达 DN，DN 到 UE 的路由查询返回不可达。",
                "return_missing",
            )
        if dn == sent and route_ok and fwd == 1:
            return uncertain(
                "DN 应答",
                "请求已到，回程路由存在，未见回复。",
                "检查 DN 的 icmp_echo_ignore_all、主机防火墙和服务响应。",
            )
    return uncertain(
        "用户面",
        "观测冲突、部分丢包或存在多重故障",
        "逐跳对比 ICMP ID、序号与路由快照，扩大抓包窗口。",
    )
