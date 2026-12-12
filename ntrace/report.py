"""Offline report with native disclosure controls. No external assets."""

from html import escape

NAMES = {
    "healthy": "双向通流",
    "dnn_mismatch": "DNN 错配",
    "forwarding_off": "转发关闭",
    "return_missing": "回程缺路由",
    "silent_dn": "DN 静默",
    "unknown": "待排查",
}
STYLE = """
*{box-sizing:border-box}body{margin:0;background:#eff3f5;color:#122e3d;font:15px/1.65 system-ui,"Microsoft YaHei",sans-serif}main{max-width:1120px;margin:auto;padding:34px 4% 64px}
header{background:#102f40;color:white;padding:30px 34px;border-radius:18px}small,.eyebrow{font:600 12px ui-monospace,monospace;letter-spacing:.09em;color:#60e1bf}
h1{font-size:clamp(24px,4vw,36px);margin:10px 0 6px;line-height:1.35}h2{font-size:20px;margin:27px 0 12px}header p{color:#c7d6dc;margin:0}
.stats,.path{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:16px 0}.stats div,.panel,details,.path div{background:white;border:1px solid #dbe5e9;border-radius:13px;padding:18px}
strong{display:block;font:650 30px/1.4 ui-monospace,monospace;letter-spacing:-1px}span,.muted,footer{color:#4f6876;font-size:13px}
.panel{overflow:auto}table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums;font-size:14px}th,td{text-align:center;padding:8px 6px;white-space:nowrap;border-bottom:1px solid #e3eaed}th{font-weight:600;color:#45606e}th:first-child{text-align:left}.hit{background:#dcf6eb;color:#006349;font-weight:bold}.miss{background:#fee4ce;color:#9c4718}.muted{margin:10px 0 0}
details{padding:0;margin:9px 0;overflow:hidden}summary{padding:14px 18px;cursor:pointer}summary b{margin:0 14px}summary:hover{background:#f3faf9}details[open] summary{border-bottom:1px solid #dae5ea}article{padding:0 20px 15px}code,.ref,time{font:13px ui-monospace,monospace;color:#155c71}
.path{grid-template-columns:repeat(3,1fr)}.path div{background:#f4f8fa;padding:10px 15px}.path b{display:block}p.action{border-left:3px solid #069879;padding:8px 13px;background:#effaf6}
.row{display:grid;grid-template-columns:108px 145px minmax(0,1fr);align-items:baseline;gap:7px;border-top:1px solid #edf1f3;padding:7px 0;font-size:14px;overflow-wrap:anywhere}
nav{display:flex;flex-wrap:wrap;gap:8px;margin:16px 0}a{color:#006451;text-decoration:none;border:1px solid #a8cbc3;border-radius:25px;padding:5px 13px;background:#f8fffd}h3{font-size:16px;margin:18px 0 5px}footer{margin-top:22px;overflow-wrap:anywhere}
@media(max-width:650px){main{padding:14px 3%}header{padding:22px}.stats{grid-template-columns:repeat(2,1fr);gap:8px}.stats div{padding:12px}.row{grid-template-columns:1fr 1fr}.row div{grid-column:span 2}.path{gap:5px}.path div{padding:7px}summary b{margin:0 5px}summary span{display:block}article{padding:0 12px 12px}.panel{padding:8px}table{font-size:11px;table-layout:fixed}th,td{padding:6px 1px;white-space:normal;overflow-wrap:anywhere;line-height:1.35}th:first-child{width:20%}}
"""


def write_report(file, metrics, labels, results):
    n = metrics["runs"]
    parts = [
        f"""<!DOCTYPE html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>NTrace · 5G SA 会话诊断</title><style>{STYLE}</style><main>
<header><div class="eyebrow">NTRACE &nbsp; / &nbsp; 5G SA &nbsp; + &nbsp; OPEN5GS × UERANSIM</div>
<h1>一次会话，三个观测点</h1><p>注册 → PDU 会话建立 → 用户面通流　·　{n} 轮分窗采集，按轮计分</p></header><section class="stats">"""
    ]
    for key, title in [
        ("errors", "四类场景错分或拒判"),
        ("false_alarms", "非目标样本误报"),
        ("missed_or_wrong", "目标故障漏判或错分"),
        ("control_localized", "静默组定位至 DN 应答"),
    ]:
        a, b = metrics[key]
        parts.append(f"<div><span>{title}</span><strong>{a} / {b}</strong></div>")
    parts.append(
        '</section><h2>故障注入与诊断结果</h2><div class="panel"><table><tr><th>实际 ↓　预测 →</th>'
    )
    cols = list(metrics["matrix"]["healthy"])
    for col in cols:
        parts.append("<th>" + NAMES[col] + "</th>")
    parts.append("</tr>")
    for truth, row in metrics["matrix"].items():
        parts.append("<tr><th>" + NAMES[truth] + "</th>")
        for col, num in row.items():
            style = (
                (
                    "hit"
                    if col == ("unknown" if truth == "silent_dn" else truth)
                    else "miss"
                )
                if num
                else ""
            )
            parts.append(f'<td class="{style}">{num or "·"}</td>')
        parts.append("</tr>")
    parts.append("""</table><p class="muted">四类场景包含正常通流与三类目标故障。非目标样本包括正常通流与 DN 静默。静默组保留回程路由，关闭 ICMP 响应，用于检验过度归因。各轮共享同一软件拓扑。</p></div>
<h2>逐轮复核</h2><div class="muted">按注入条件分组。展开任一轮查看判定依据与下一步。时间以首个展示事件为零点，单位为 ms。签约快照附在请求处。</div><nav>""")
    if metrics["early_stops"]:
        parts.append(
            '<p class="action">注册或采集阶段提前停止　'
            + escape("、".join(metrics["early_stops"]))
            + "。这些轮次保留原计划标签，未验证预定场景。</p>"
        )
    for t in metrics["matrix"]:
        parts.append(f'<a href="#{t}">{NAMES[t]}</a>')
    parts.append("</nav>")
    for t in metrics["matrix"]:
        parts.append(f'<h3 id="{t}">{NAMES[t]}</h3>')
        for i, k in enumerate(k for k, v in labels.items() if v == t):
            r = results[k]
            op = " open" if i == 0 and t == "healthy" else ""
            parts.append(
                f"<details{op}><summary><code>{escape(k)}</code><b>{NAMES[r['verdict']]}</b><span>{escape(r['stage'])}　·　{escape(r['reason'])}</span></summary><article>"
            )
            if r["counts"]:
                parts.append('<div class="path">')
                for name, display in [
                    ("core", "N3 · GTP-U"),
                    ("tun", "UPF · ogstun"),
                    ("dn", "DN · eth0"),
                ]:
                    a, b = r["counts"][name]
                    parts.append(
                        f"<div><b>{display}</b><span>请求 {a}　回复 {b}</span></div>"
                    )
                parts.append("</div>")
            parts.append(f'<p class="action">{escape(r["next"])}</p>')
            for e in r["timeline"]:
                parts.append(
                    f'<div class="row"><time>+{e["ms"]:.3f}</time><span class="ref">{escape(e["source"])}</span><div>{escape(e["text"])}</div></div>'
                )
            parts.append("</article></details>")
    parts.append(
        f"<footer>分析器 SHA-256　{metrics['engine_sha256']}<br>{escape(metrics['tshark'])}</footer></main></html>"
    )
    file.write_text("".join(parts), encoding="utf-8")
