"""Score every observed window and two projections of the same schedule."""
from collections import deque
import csv
import json
import random
import sys
from pathlib import Path

from ntrace.__main__ import CLASSES, dump, evaluate, score
from ntrace.report import NAMES


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def check(events, labels):
    """Validate the complete journal before grouping by first/last attempt."""
    stream = deque(events)
    last = -1

    def take(kind):
        nonlocal last
        e = stream.popleft() if stream else None
        require(e is not None and e["event"] == kind, f"Expected {kind}")
        require(e["seconds"] >= last, "Non-monotonic journal")
        last = e["seconds"]
        return e

    plan = take("plan")
    require(1 <= plan["repeats"] <= 6, "Invalid repeats")
    schedule = CLASSES * plan["repeats"]
    random.Random(plan["seed"]).shuffle(schedule)
    require(0 <= plan["interrupt"] <= len(schedule), "Invalid test slot")
    generation = serial = 0
    restarts = []
    slots = []
    prev = None
    for slot, truth in enumerate(schedule, 1):
        keys = []
        for attempt in (1, 2):
            if not generation or prev["rc"] is not None or (stream and stream[0]["event"] == "exit"):
                if generation:
                    loss = take("exit")
                    require(loss["generation"] == generation and loss["pid"] == pid
                            and isinstance(loss["rc"], int), "Bad gNB exit")
                    if prev["rc"] is not None:
                        require(loss["rc"] == prev["rc"], "Exit status mismatch")
                generation += 1
                require(generation <= 4, "Restart budget exceeded")
                start = take("starting")
                ready = take("ready")
                require(ready["generation"] == start["generation"] == generation,
                        "Generation mismatch")
                pid = ready["pid"]
                if generation > 1:
                    restarts.append(dict(before=slot, rc=loss["rc"],
                                         from_exit_event_s=round(ready["seconds"]-loss["seconds"],3)))
            serial += 1
            key = f"r{serial:03}"
            require(labels.get(key) == truth, "Window missing or wrong scenario")
            keys.append(key)
            begin = take("begin")
            injected = slot == plan["interrupt"] and attempt == 1
            if injected:
                injection = take("inject_term")
                require(injection["key"] == key and injection["pid"] == pid and
                        injection["generation"] == generation, "Wrong injected process")
                injection_time = injection["seconds"]
            prev = take("end")
            for e in (begin, prev):
                require((e["key"], e["slot"], e["attempt"], e["generation"]) ==
                        (key, slot, attempt, generation), "Window order mismatch")
            if injected:
                require(prev["rc"] is not None, "Exit not observed in injected window")
            if prev["rc"] is None:
                break
            require(attempt == 1, "Retry failed")
        if slot == plan["interrupt"]:
            restarts[-1]["from_injection_to_ready_s"] = round(
                ready["seconds"]-injection_time, 3)
        slots.append(keys)
    done = take("complete")
    require(len(labels) == done["windows"] == serial and len(slots) == done["slots"]
            and not stream, "Incomplete or excess records")
    return plan, slots, restarts


def audit(folder, output):
    # evaluate serializes all predictions before reading the answer key.
    all_windows = evaluate(folder, output)
    predictions = json.loads((output / "predictions.json").read_text())
    events = [json.loads(line) for line in (folder / "events.jsonl").read_text().splitlines()]
    with (folder / "labels.csv").open() as f:
        labels = dict(csv.reader(f))
    plan, slots, restarts = check(events, labels)
    for i in range(1, len(restarts)+2):
        require("NG Setup procedure is successful" in
                (folder / f"gnb-{i}.log").read_text(), "Missing NG Setup")

    def projection(index):
        keys = [s[index] for s in slots]
        return score({k: labels[k] for k in keys}, {k: predictions[k] for k in keys})

    final = projection(-1)
    passed = not (final["early_stops"] or final["errors"][0] or final["false_alarms"][0]
                  or final["control_localized"] != [plan["repeats"]]*2)
    info = dict(seed=plan["seed"], interrupt=plan["interrupt"], slots=slots,
                restarts=restarts, first=projection(0), final=final,
                all_windows=all_windows, passed=passed)
    dump(output / "audit.json", info)
    page = output / "index.html"
    rows = []
    for title, r in [("首次尝试", info["first"]), ("所有窗口", all_windows),
                     ("每轮末次尝试", final)]:
        cells = "".join(f'<td>{r[k][0]} / {r[k][1]}</td>'
                        for k in ["errors","false_alarms","control_localized"])
        rows.append(f'<tr><th>{title}</th>{cells}</tr>')
    details = []
    for n, keys in enumerate(slots,1):
        if len(keys) != 2:
            continue
        a,b = keys
        status = "受控中断" if n == plan["interrupt"] else "进程退出"
        details.append(f'<p class="action">第 {n} 轮 · {status} · 计划 {NAMES[labels[a]]}'
                       f'<br>{a}　{NAMES[predictions[a]["verdict"]]} → '
                       f'{b}　{NAMES[predictions[b]["verdict"]]}</p>')
    for r in restarts:
        if "from_injection_to_ready_s" in r:
            details.append(f'<p>从受控中断到新 gNB 的 NG Setup 成功用时 '
                           f'{r["from_injection_to_ready_s"]} 秒，包含等待本轮采集结束。'
                           f'从记录退出到恢复用时 {r["from_exit_event_s"]} 秒。</p>')
    panel = f"""<h2>单次启动 · {len(slots)} 轮计划 · {len(labels)} 个采集窗口</h2>
<div class="panel">{''.join(details)}<table><tr><th>计分口径</th><th>主任务错分或拒判</th>
<th>对照误报</th><th>静默定位</th></tr>{''.join(rows)}</table>
<p class="muted">只在进程退出时补采。首次与末次均按计划计分，所有窗口包含中断和重试。
下方矩阵与逐轮证据使用所有窗口。各组共享样本，请勿累加。</p></div>"""
    page.write_text(page.read_text().replace("</header>", "</header>"+panel, 1))
    print(f"Scheduled={len(slots)}, windows={len(labels)}, restarts={len(restarts)}, passed={passed}")
    return passed


if __name__ == "__main__":
    raise SystemExit(0 if audit(*map(Path,sys.argv[1:])) else 1)
