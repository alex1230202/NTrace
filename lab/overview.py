"""Combine the two self-contained HTML reports for reading outside the repo."""

from pathlib import Path
from ntrace.report import STYLE


def main():
    base = Path("reports")
    pages = []
    for key in ("heldout", "endurance"):
        data = (
            (base / key / "index.html")
            .read_text(encoding="utf-8")
            .split("<main>")[1]
            .split("</main>")[0]
        )
        pages.append(
            data.replace('id="', f'id="{key}-').replace('href="#', f'href="#{key}-')
        )
    doc = f"""<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NTrace · 会话诊断复核</title><style>{STYLE}
input{{position:absolute;opacity:0}}label{{cursor:pointer;padding:10px 16px;display:inline-block;border-radius:9px;background:#fff;color:#365366;margin:0 3px 12px 0;font-weight:600}}
input:checked+label{{background:#056956;color:white}}input:focus-visible+label{{outline:3px solid #eba846}}
#cold:checked~.warm,#long:checked~.fresh{{display:none}}.notice{{margin:15px 0 0;padding:14px 18px;background:#fff;border-radius:12px}}
</style><main><input id="cold" type="radio" name="batch" checked><label for="cold">分批复测 · 30 轮</label>
<input id="long" type="radio" name="batch"><label for="long">连续运行 · 30 轮</label>
<section class="fresh">{pages[0].replace("</header>", '</header><p class="notice">两次冷启动，每次 15 轮。诊断规则在首次留出采集前冻结。请同时查看连续运行结果，了解分批复测的原因。</p>')}</section>
<section class="warm">{pages[1].replace("</header>", '</header><p class="notice">首批连续运行。第 25 轮 gNB 进程崩溃，核心侧抓包记录 31 个内核丢包。第 26 至 30 轮未完成注册。表中保留全部计划标签，第 28 轮未抵达 DN 应答阶段。</p>')}</section></main></html>"""
    (base / "NTrace.html").write_text(doc, encoding="utf-8")


if __name__ == "__main__":
    main()
