"""The client's monitoring room: what happens on their sites, live, like a SOC console.

`/_aegis/c/<token>/soc` is the page, `/_aegis/c/<token>/api` its data (refreshed every 15 seconds):
attacks by the hour and by the day, who attacks and what, every stopped request with its payload and the
signals that caught it, whether each site answers, and what the agent on the client's server found in the
code and files. The same page with data from a lab run, built into docs/shield/soc, is the public demo.
"""
from __future__ import annotations

import time
from collections import Counter, defaultdict
from datetime import date, timedelta
from pathlib import Path
from typing import TYPE_CHECKING

from ..shield.core import REASONS_RU
from .panel import recent_incidents

if TYPE_CHECKING:
    from .clients import Client
    from .server import Edge
    from .sites import Site

SHORT_RU = {
    "sqli": "SQL-инъекции", "xss": "Внедрение скриптов", "path_traversal": "Чтение файлов сервера",
    "command_injection": "Команды сервера", "ssti": "Внедрение в шаблоны", "code_injection": "Выполнение кода",
    "ssrf": "Запросы во внутреннюю сеть", "recon": "Сканеры уязвимостей", "header_injection": "Подмена заголовков",
    "xxe": "Атаки через XML", "format_string": "Строки формата", "anomaly": "Необычные запросы",
    "brute_force": "Подбор паролей", "rate_limit": "Слишком частые запросы", "virtual_patch": "Известные уязвимости",
    "injection_point": "Поиск уязвимых мест", "trap": "Попался в ловушку", "canary": "Пароль из ловушки", "exploit_confirmed": "Подтверждённый эксплойт", "data_leak": "Утечка данных",
}
EVENT_FIELDS = ("timestamp", "method", "path", "location", "param", "payload", "attack_type", "score", "blocked",
                "client", "signals")


def soc_data(edge: "Edge", client: "Client", sites: list["Site"], now: float | None = None) -> dict:
    now = now or time.time()
    today = date.fromtimestamp(now)
    day_ago = now - 86400
    hour0 = int(now // 3600) * 3600 - 23 * 3600
    hours = [{"t": hour0 + i * 3600, "blocked": 0, "seen": 0} for i in range(24)]
    events, attackers = [], defaultdict(lambda: {"count": 0, "blocked": 0, "types": Counter(), "sites": set(), "last": 0})
    month_series: dict[str, list[int]] = {}
    month = {"requests": 0, "attacks": 0, "blocked": 0, "by_type": Counter(), "paths": Counter()}
    site_rows, issues, code, scripts = [], [], [], []

    for site in sites:
        log = Path(edge.home) / "logs" / f"{site.domain}.incidents.jsonl"
        for inc in recent_incidents(log, limit=4000, tail_bytes=2_000_000):
            ts = float(inc.get("timestamp") or 0)
            row = {k: inc.get(k) for k in EVENT_FIELDS}
            row.update(site=site.domain, type_ru=SHORT_RU.get(str(inc.get("attack_type")), str(inc.get("attack_type"))),
                       why=REASONS_RU.get(str(inc.get("attack_type")), "подозрительный запрос"),
                       payload=str(inc.get("payload") or "")[:400], signals=list(inc.get("signals") or [])[:8])
            events.append(row)
            if ts >= hour0:
                slot = hours[min(23, int((ts - hour0) // 3600))]
                slot["blocked" if inc.get("blocked") else "seen"] += 1
            if ts >= day_ago:
                who = attackers[str(inc.get("client") or "?")]
                who["count"] += 1
                who["blocked"] += int(bool(inc.get("blocked")))
                who["types"][row["type_ru"]] += 1
                who["sites"].add(site.domain)
                who["last"] = max(who["last"], ts)

        period = edge.stats.period(site.domain, today - timedelta(days=29), today)
        for day, requests, blocked, attacks in period["series"]:
            acc = month_series.setdefault(day, [0, 0, 0])
            acc[0] += requests
            acc[1] += blocked
            acc[2] += attacks
        for key in ("requests", "attacks", "blocked"):
            month[key] += period[key]
        month["by_type"].update(period["by_type"])
        month["paths"].update({f"{site.domain}{p}": n for p, n in period["paths"].items()})

        summary = edge.panel.site_summary(site, today)
        mode = "learning" if site.learning(today) else site.effective_mode(today)
        today_stats = summary["today"]
        agent = edge.agents.entry(site.domain)
        report = agent.get("report") or {}
        site_rows.append({
            "domain": site.domain, "mode": mode, "learn_until": site.learn_until, "siege": summary["siege"],
            "up": not summary["down_since"], "down_since": summary["down_since"], "guarded": summary["guarded"],
            "today": {k: today_stats[k] for k in ("requests", "attacks", "blocked")},
            "gate": {"on": edge.gate.enabled(site.domain), "devices": len(edge.gate.devices(site.domain))},
            "agent": {"installed": bool(agent.get("key")), "seen": agent.get("seen", 0),
                      "proposals": len(report.get("proposals") or []),
                      "suspicious": len(report.get("suspicious") or []), "applied": len(report.get("applied") or [])},
        })
        if summary["down_since"]:
            issues.append({"level": "high", "site": site.domain, "text": "Сайт не отвечает", "since": summary["down_since"]})
        for item in report.get("suspicious") or []:
            issues.append({"level": "high", "site": site.domain,
                           "text": f"Подозрительный файл {item.get('file', '')}: {item.get('why', '')}"})
        for prop in report.get("proposals") or []:
            hit = prop.get("attacked")
            issues.append({"level": "high" if hit else "medium", "site": site.domain,
                           "text": (f"Дыру в {prop.get('file', '')} атакуют прямо сейчас — исправление готово"
                                    if hit else f"Дыра в {prop.get('file', '')}: исправление готово"),
                           "command": f"/fix {site.domain} {prop.get('id', '')}"})
        if summary["siege"]:
            issues.append({"level": "medium", "site": site.domain,
                           "text": "Включён режим осады: посетители проходят быструю проверку браузера"})
        if agent.get("key") and agent.get("seen") and now - agent["seen"] > 3600:
            issues.append({"level": "medium", "site": site.domain, "text": "Агент на сервере сайта не выходил на связь больше часа"})
        if mode == "learning":
            issues.append({"level": "info", "site": site.domain,
                           "text": f"Обучение до {site.learn_until}: атаки записываются, но пока не блокируются"})
        code.append({"site": site.domain, "proposals": report.get("proposals") or [], "advice": report.get("advice") or [],
                     "suspicious": report.get("suspicious") or [], "applied": report.get("applied") or []})
        for user, item in edge.passwords.of(site.domain).items():
            times = f"{item['count']:,}".replace(",", " ")
            issues.append({"level": "high", "site": site.domain,
                           "text": f"{'«' + user + '»' if user else 'Кто-то'} входит в админку с паролем из утечек "
                                   f"(встречался {times} раз): смените его"})
        inventory = edge.scripts.inventory(site.domain)
        for host, item in sorted(inventory["hosts"].items(), key=lambda kv: -kv[1]["count"]):
            scripts.append({"site": site.domain, "host": host, "state": item["state"], "first": item["first"],
                            "last": item["last"], "count": item["count"], "pages": item["pages"][:3]})
            if item["state"] in ("new", "alerted"):
                issues.append({"level": "high" if item["state"] == "alerted" else "medium", "site": site.domain,
                               "text": f"Новый внешний скрипт {host} на страницах {', '.join(item['pages'][:2])}",
                               "command": f"/trust {site.domain} {host}"})

    events.sort(key=lambda r: -float(r.get("timestamp") or 0))
    day_events = [r for r in events if float(r.get("timestamp") or 0) >= day_ago]
    top = sorted(attackers.items(), key=lambda kv: -kv[1]["count"])[:12]
    order = {"high": 0, "medium": 1, "info": 2}
    return {
        "generated": now, "client": client.name, "brand": edge.settings.brand, "contact": edge.settings.contact,
        "kpi": {"requests_30d": month["requests"], "blocked_30d": month["blocked"], "attacks_30d": month["attacks"],
                "attacks_24h": len(day_events), "blocked_24h": sum(1 for r in day_events if r.get("blocked")),
                "attackers_24h": len(attackers), "sites": len(site_rows), "sites_up": sum(1 for s in site_rows if s["up"]),
                "issues": sum(1 for i in issues if i["level"] != "info")},
        "hours": hours,
        "days": [[d, *v] for d, v in sorted(month_series.items())],
        "types": [[SHORT_RU.get(t, t), n] for t, n in month["by_type"].most_common(10)],
        "paths": month["paths"].most_common(8),
        "attackers": [{"ip": ip, "count": a["count"], "blocked": a["blocked"], "last": a["last"],
                       "types": [t for t, _ in a["types"].most_common(3)], "sites": sorted(a["sites"])} for ip, a in top],
        "sites": site_rows,
        "issues": sorted(issues, key=lambda i: order[i["level"]])[:30],
        "code": code,
        "scripts": scripts[:60],
        "traps": sum(1 for r in events if r.get("attack_type") in ("trap", "canary") and float(r.get("timestamp") or 0) >= now - 30 * 86400),
        "events": events[:200],
    }


def soc_html(title: str = "Центр наблюдения", demo_json: str = "", fonts: str = "") -> str:
    """The page. With `demo_json` it shows that data and replays it as live (the public demo)."""
    head = f"<script>window.AEGIS_DEMO={demo_json};</script>" if demo_json else ""
    return SOC_PAGE.replace("{{TITLE}}", title).replace("{{FONTS}}", fonts).replace("{{DEMO}}", head)


SOC_PAGE = r"""<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>{{TITLE}} — Aegis Щит</title>
<style>{{FONTS}}
:root{--bg:#060607;--panel:#0F0F11;--panel2:#151518;--line:#232327;--red:#F2312B;--red-hi:#FF5A4C;--red-lo:#3A0A08;
  --ink:#F5F5F7;--grey:#9A9AA2;--dim:#75757E;--ok:#E8E8EC;
  --mono:ui-monospace,"SF Mono","Cascadia Mono",Menlo,Consolas,monospace;color-scheme:dark}
*{box-sizing:border-box;min-width:0}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 Geologica,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
  font-variant-numeric:tabular-nums;-webkit-font-smoothing:antialiased}
a{color:var(--red-hi)}
button,input,select{font:inherit;color:inherit}
:focus-visible{outline:2px solid var(--red-hi);outline-offset:2px}
.wrap{max-width:1440px;margin:0 auto;padding:0 clamp(14px,2.4vw,32px)}
header{position:sticky;top:0;z-index:5;background:rgba(6,6,7,.86);backdrop-filter:blur(12px);border-bottom:1px solid var(--line)}
.bar{display:flex;align-items:center;gap:14px;min-height:60px}
.mark{width:26px;height:26px;flex:none}
.brand{font-weight:600;letter-spacing:.01em}
.brand small{display:block;font-size:12.5px;font-weight:400;color:var(--grey)}
.live{display:flex;align-items:center;gap:8px;margin-left:auto;font-size:13.5px;color:var(--grey);white-space:nowrap}
.dot{width:8px;height:8px;border-radius:50%;background:var(--red);box-shadow:0 0 0 0 rgba(242,49,43,.7);animation:ping 2s infinite}
.live.stale .dot{background:var(--dim);animation:none}
@keyframes ping{70%{box-shadow:0 0 0 8px rgba(242,49,43,0)}100%{box-shadow:0 0 0 0 rgba(242,49,43,0)}}
.btn{display:inline-flex;align-items:center;gap:6px;height:36px;padding:0 14px;border-radius:10px;border:1px solid var(--line);
  background:var(--panel2);cursor:pointer;font-size:14px;text-decoration:none;color:var(--ink);white-space:nowrap}
.btn:hover{border-color:#3a3a40}
main{padding:22px 0 60px;display:grid;gap:16px}
.demo{padding:10px 14px;border-radius:12px;background:var(--red-lo);color:#FFD3CE;font-size:14px}
.issues{display:grid;gap:8px}
.issue{display:flex;gap:12px;align-items:baseline;padding:12px 16px;border-radius:12px;background:var(--panel);border:1px solid var(--line)}
.issue[data-l="high"]{border-color:rgba(242,49,43,.55);background:linear-gradient(90deg,rgba(242,49,43,.12),var(--panel) 40%)}
.issue b{font-weight:600}
.issue .site{color:var(--grey);font-size:13.5px;white-space:nowrap}
.issue code{margin-left:auto;font:13px var(--mono);color:var(--red-hi);white-space:nowrap}
.kpis{display:grid;grid-template-columns:repeat(5,1fr);gap:1px;background:var(--line);border:1px solid var(--line);border-radius:16px;overflow:hidden}
.kpi{background:var(--panel);padding:16px 18px}
.kpi span{display:block;font-size:13px;color:var(--grey)}
.kpi b{display:block;margin-top:4px;font-size:clamp(24px,2.6vw,34px);font-weight:600;line-height:1.1;letter-spacing:-.01em}
.kpi b.red{color:var(--red-hi)}
.kpi em{font-style:normal;font-size:13px;color:var(--dim)}
.card{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:18px}
.card h2{margin:0;font-size:16px;font-weight:600}
.head{display:flex;align-items:center;gap:12px;margin-bottom:14px;flex-wrap:wrap}
.head p{margin:0;color:var(--grey);font-size:13.5px}
.tabs{display:flex;gap:4px;margin-left:auto;padding:3px;border-radius:10px;background:var(--panel2);border:1px solid var(--line)}
.tabs button{border:0;background:none;padding:5px 12px;border-radius:7px;cursor:pointer;font-size:13.5px;color:var(--grey)}
.tabs button[aria-pressed="true"]{background:#26262b;color:var(--ink)}
.legend{display:flex;gap:14px;font-size:13px;color:var(--grey)}
.legend i{display:inline-block;width:10px;height:10px;border-radius:3px;margin-right:6px;vertical-align:-1px}
#chart{position:relative;height:230px}
#chart svg{display:block;width:100%;height:100%}
.tip{position:absolute;pointer-events:none;padding:8px 10px;border-radius:9px;background:#1d1d21;border:1px solid #333;
  font-size:13px;white-space:nowrap;transform:translate(-50%,-110%);display:none}
.grid3{display:grid;grid-template-columns:1.1fr 1.2fr 1fr;gap:16px}
.bars{display:grid;gap:9px}
.bars div{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:4px 10px;font-size:14px}
.bars s{grid-column:1/-1;display:block;height:6px;border-radius:3px;background:var(--panel2);text-decoration:none;overflow:hidden}
.bars s i{display:block;height:100%;border-radius:3px;background:var(--red)}
.bars b{font-weight:500}
table{width:100%;border-collapse:collapse;font-size:14px}
th{text-align:left;font-weight:500;color:var(--grey);font-size:12.5px;padding:0 10px 8px 0}
td{padding:8px 10px 8px 0;border-top:1px solid var(--line);vertical-align:top}
td.n,th.n{text-align:right;padding-right:0}
.ip{font:13.5px var(--mono)}
.muted{color:var(--grey)}
.feedbar{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.chip{height:32px;padding:0 12px;border-radius:999px;border:1px solid var(--line);background:var(--panel2);cursor:pointer;font-size:13.5px}
.chip[aria-pressed="true"]{border-color:var(--red);color:#fff;background:rgba(242,49,43,.16)}
.feedbar input,.feedbar select{height:32px;border-radius:9px;border:1px solid var(--line);background:var(--panel2);padding:0 10px;font-size:13.5px}
.feedbar input{flex:1 1 180px}
.feed{max-height:560px;overflow:auto;margin-top:12px}
.feed table{min-width:720px}
.feed tr{cursor:pointer}
.feed tbody tr:hover td{background:rgba(255,255,255,.025)}
.feed tr.new td{animation:flash 2.4s ease-out}
@keyframes flash{from{background:rgba(242,49,43,.22)}to{background:transparent}}
.t{white-space:nowrap;color:var(--grey);font-size:13.5px}
.tag{display:inline-block;padding:1px 8px;border-radius:6px;font-size:12.5px;white-space:nowrap}
.tag.stop{background:rgba(242,49,43,.18);color:var(--red-hi)}
.tag.rec{background:#1f1f23;color:var(--grey)}
.path{font:13px var(--mono);word-break:break-all;color:#D6D6DC}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.site{display:grid;grid-template-columns:auto minmax(0,1fr) auto;gap:4px 12px;align-items:center;padding:12px 0;border-top:1px solid var(--line)}
.site:first-of-type{border-top:0}
.state{width:10px;height:10px;border-radius:50%;background:var(--ok)}
.state.down{background:var(--red);box-shadow:0 0 10px var(--red)}
.site b{font-weight:600}
.site p{grid-column:2/-1;margin:0;font-size:13.5px;color:var(--grey)}
.code li{padding:9px 0;border-top:1px solid var(--line);font-size:14px;list-style:none}
.code ul{margin:0;padding:0}
.code li:first-child{border-top:0}
.code code{font:12.5px var(--mono);color:var(--red-hi)}
dialog{width:min(720px,94vw);max-height:88vh;border:1px solid var(--line);border-radius:18px;background:var(--panel);color:var(--ink);padding:0}
dialog::backdrop{background:rgba(0,0,0,.6);backdrop-filter:blur(3px)}
.dlg{padding:22px}
.dlg h3{margin:0 0 4px;font-size:20px}
.dlg dl{display:grid;grid-template-columns:150px minmax(0,1fr);gap:8px 14px;margin:18px 0 0;font-size:14.5px}
.dlg dt{color:var(--grey)}
.dlg dd{margin:0}
.dlg pre{margin:0;padding:12px;border-radius:10px;background:#09090a;border:1px solid var(--line);font:13px/1.5 var(--mono);
  white-space:pre-wrap;word-break:break-all;color:#FFC9C3}
.close{float:right}
.empty{padding:28px 0;text-align:center;color:var(--grey)}
@media (max-width:1100px){.grid3{grid-template-columns:1fr 1fr}.grid3>:last-child{grid-column:1/-1}.kpis{grid-template-columns:repeat(3,1fr)}}
@media (max-width:760px){.grid3,.grid2{grid-template-columns:1fr}.grid3>:last-child{grid-column:auto}
  .kpis{grid-template-columns:1fr 1fr}.kpi:last-child{grid-column:1/-1}.brand small{display:none}
  .issue{flex-wrap:wrap}.issue code{margin-left:0}.dlg dl{grid-template-columns:1fr}.dlg dt{margin-top:6px}
  #chart{height:190px}.hide-s{display:none}}
@media (max-width:480px){#ago{display:none}.brand{font-size:14px}}
@media (prefers-reduced-motion:reduce){.dot,.feed tr.new td{animation:none}}
</style>{{DEMO}}</head>
<body>
<header><div class="wrap bar">
  <svg class="mark" viewBox="0 0 32 32" aria-hidden="true"><path d="M16 2 4 7v8c0 7.4 5.1 13.6 12 15 6.9-1.4 12-7.6 12-15V7L16 2Z" fill="#F2312B"/><path d="M16 8v16M10 12h12" stroke="#060607" stroke-width="2.4" stroke-linecap="round"/></svg>
  <div class="brand">Центр наблюдения<small id="who"></small></div>
  <div class="live" id="live"><span class="dot"></span><span id="ago">загрузка…</span></div>
  <button class="btn hide-s" id="csv" type="button">Выгрузить CSV</button>
  <a class="btn" id="back" href="./">Кабинет</a>
</div></header>
<main class="wrap">
  <p class="demo" id="demo" hidden>Демо на данных лабораторного прогона: атаки настоящие и разобраны движком Щита, но время событий разнесено по суткам, а объёмы за 30 дней сгенерированы. Новые события появляются каждые несколько секунд. Клиент видит здесь свои сайты.</p>
  <section class="issues" id="issues" aria-label="Требует внимания"></section>
  <section class="kpis" id="kpis" aria-label="Главное"></section>
  <section class="card">
    <div class="head"><h2 id="chart-title">Атаки за 24 часа</h2>
      <div class="legend" id="legend"></div>
      <div class="tabs" role="group" aria-label="Период"><button type="button" data-p="24" aria-pressed="true">24 часа</button><button type="button" data-p="30" aria-pressed="false">30 дней</button></div></div>
    <div id="chart"><div class="tip" id="tip"></div></div>
  </section>
  <section class="grid3">
    <div class="card"><div class="head"><h2>Типы атак</h2><p>за 30 дней</p></div><div class="bars" id="types"></div></div>
    <div class="card"><div class="head"><h2>Кто атакует</h2><p>за 24 часа</p></div><div id="attackers"></div></div>
    <div class="card"><div class="head"><h2>Что атакуют</h2><p>за 30 дней</p></div><div class="bars" id="paths"></div></div>
  </section>
  <section class="card">
    <div class="head"><h2>Журнал событий</h2><p id="feed-count"></p></div>
    <div class="feedbar">
      <button class="chip" type="button" data-f="all" aria-pressed="true">Все</button>
      <button class="chip" type="button" data-f="stop" aria-pressed="false">Остановлено</button>
      <button class="chip" type="button" data-f="rec" aria-pressed="false">Только записано</button>
      <select id="ftype" aria-label="Тип атаки"><option value="">Все типы</option></select>
      <input id="q" type="search" placeholder="Поиск: адрес, IP, параметр" aria-label="Поиск по журналу">
    </div>
    <div class="feed"><table><thead><tr><th>Когда</th><th>Итог</th><th>Что было</th><th>Сайт</th><th>Запрос</th><th>Откуда</th></tr></thead><tbody id="feed"></tbody></table></div>
  </section>
  <section class="grid2">
    <div class="card"><div class="head"><h2>Сайты</h2></div><div id="sites"></div></div>
    <div class="card code"><div class="head"><h2>Код и файлы на сервере</h2><p>агент Aegis</p></div><div id="code"></div></div>
  </section>
  <section class="card"><div class="head"><h2>Скрипты на страницах</h2><p>что загружают браузеры посетителей: новый чужой скрипт на оплате — признак скиммера</p></div><div id="scripts"></div></section>
</main>
<dialog id="dlg"><div class="dlg" id="dlg-body"></div></dialog>
<script>
(() => {
  const $ = (s) => document.querySelector(s);
  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };
  const fmt = (n) => Number(n || 0).toLocaleString("ru-RU");
  const when = (ts) => { const d = new Date(ts * 1000), now = new Date();
    const t = d.toLocaleTimeString("ru-RU", {hour: "2-digit", minute: "2-digit", second: "2-digit"});
    return d.toDateString() === now.toDateString() ? t : d.toLocaleDateString("ru-RU", {day: "numeric", month: "short"}) + " " + t.slice(0, 5); };
  const WHERE = {query: "в адресе", body: "в теле запроса", path: "в пути", header: "в заголовке", cookie: "в cookie", ip: "по адресу"};
  const MODE = {block: "Защита включена", monitor: "Пауза: атаки только записываются", learning: "Обучение"};
  const DEMO = window.AEGIS_DEMO || null;
  const API = location.pathname.replace(/\/soc\/?$/, "/api");
  let data = null, period = "24", filter = "all", lastOk = 0, seen = new Set(), first = true;

  function kpis(k) {
    const tiles = [["Атак остановлено за 24 часа", fmt(k.blocked_24h), "red", `из ${fmt(k.attacks_24h)} замеченных`],
      ["Атакующих адресов за 24 часа", fmt(k.attackers_24h), "", ""],
      ["Остановлено за 30 дней", fmt(k.blocked_30d), "", `${fmt(k.requests_30d)} запросов всего`],
      ["Сайты на связи", `${k.sites_up} из ${k.sites}`, k.sites_up < k.sites ? "red" : "", ""],
      ["Требует внимания", fmt(k.issues), k.issues ? "red" : "", k.issues ? "список вверху" : "всё спокойно"]];
    if (data && data.traps) tiles[1][3] = `в ловушки попались: ${fmt(data.traps)} за 30 дней`;
    $("#kpis").replaceChildren(...tiles.map(([label, value, cls, note]) => {
      const d = el("div", "kpi"); d.append(el("span", "", label), el("b", cls, value)); if (note) d.append(el("em", "", note)); return d; }));
  }

  function issues(list) {
    $("#issues").replaceChildren(...list.filter((i) => i.level !== "info" || list.length < 4).map((i) => {
      const d = el("div", "issue"); d.dataset.l = i.level;
      d.append(el("b", "", i.text), el("span", "site", i.site)); if (i.command) d.append(el("code", "", i.command)); return d; }));
  }

  function chart() {
    const box = $("#chart"), tip = $("#tip"), W = box.clientWidth || 800, H = box.clientHeight || 230, padL = 34, padB = 22, padT = 8;
    const days = period === "30";
    const rows = days ? data.days.map(([d, req, blk, att]) => ({label: new Date(d + "T00:00").toLocaleDateString("ru-RU", {day: "numeric", month: "short"}), a: blk, b: att - blk, line: req}))
                      : data.hours.map((h) => ({label: new Date(h.t * 1000).toLocaleTimeString("ru-RU", {hour: "2-digit", minute: "2-digit"}), a: h.blocked, b: h.seen}));
    $("#chart-title").textContent = days ? "Атаки и запросы за 30 дней" : "Атаки за 24 часа";
    $("#legend").replaceChildren(...[["#F2312B", "остановлено"], ["#4A4A52", "записано"], ...(days ? [["#E8E8EC", "запросы, шкала справа"]] : [])].map(([c, t]) => {
      const s = el("span"); const i = el("i"); i.style.background = c; s.append(i, t); return s; }));
    const max = Math.max(1, ...rows.map((r) => r.a + r.b)), maxLine = Math.max(1, ...rows.map((r) => r.line || 0));
    const bw = (W - padL - 8) / rows.length, ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg"); svg.setAttribute("viewBox", `0 0 ${W} ${H}`); svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", $("#chart-title").textContent);
    const y = (v) => H - padB - (v / max) * (H - padB - padT);
    for (let i = 0; i <= 3; i++) { const v = Math.round(max * i / 3), yy = y(v);
      const g = document.createElementNS(ns, "line"); Object.entries({x1: padL, x2: W, y1: yy, y2: yy, stroke: "#202024"}).forEach(([k, v2]) => g.setAttribute(k, v2)); svg.append(g);
      const t = document.createElementNS(ns, "text"); Object.entries({x: padL - 6, y: yy + 4, "text-anchor": "end", fill: "#75757E", "font-size": 11}).forEach(([k, v2]) => t.setAttribute(k, v2)); t.textContent = fmt(v); svg.append(t); }
    let path = "";
    rows.forEach((r, i) => {
      const x = padL + i * bw + bw * 0.16, w = Math.max(2, bw * 0.68);
      [[r.b, "#4A4A52", r.a], [r.a, "#F2312B", 0]].forEach(([v, c, base]) => { if (!v) return;
        const rect = document.createElementNS(ns, "rect"); Object.entries({x, width: w, y: y(base + v), height: Math.max(1, y(base) - y(base + v)), rx: 2, fill: c}).forEach(([k, v2]) => rect.setAttribute(k, v2)); svg.append(rect); });
      if (days) path += (i ? "L" : "M") + (padL + i * bw + bw / 2).toFixed(1) + "," + (H - padB - (r.line / maxLine) * (H - padB - padT)).toFixed(1);
      if (i % Math.ceil(rows.length / (W < 600 ? 5 : 9)) === 0) { const t = document.createElementNS(ns, "text");
        Object.entries({x: padL + i * bw + bw / 2, y: H - 6, "text-anchor": "middle", fill: "#75757E", "font-size": 11}).forEach(([k, v2]) => t.setAttribute(k, v2)); t.textContent = r.label; svg.append(t); }
      const hit = document.createElementNS(ns, "rect"); Object.entries({x: padL + i * bw, width: bw, y: padT, height: H - padB - padT, fill: "transparent"}).forEach(([k, v2]) => hit.setAttribute(k, v2));
      hit.addEventListener("pointerenter", () => { tip.style.display = "block"; tip.style.left = (padL + i * bw + bw / 2) / W * 100 + "%"; tip.style.top = y(r.a + r.b) + "px";
        tip.textContent = `${r.label}: остановлено ${fmt(r.a)}, записано ${fmt(r.b)}` + (days ? `, запросов ${fmt(r.line)}` : ""); });
      hit.addEventListener("pointerleave", () => { tip.style.display = "none"; }); svg.append(hit);
    });
    if (path) { const p = document.createElementNS(ns, "path"); Object.entries({d: path, fill: "none", stroke: "#E8E8EC", "stroke-width": 1.6, "stroke-linejoin": "round", opacity: .85}).forEach(([k, v2]) => p.setAttribute(k, v2)); svg.append(p); }
    box.querySelector("svg")?.remove(); box.prepend(svg);
  }

  function bars(target, rows, mono) {
    const max = Math.max(1, ...rows.map((r) => r[1]));
    $(target).replaceChildren(...(rows.length ? rows.map(([name, n]) => { const d = el("div"); const s = el("s"); const i = el("i"); i.style.width = (n / max * 100) + "%"; s.append(i);
      const label = el(mono ? "code" : "span", mono ? "path" : "", name); d.append(label, el("b", "", fmt(n)), s); return d; }) : [el("p", "empty", "Пока пусто")]));
  }

  function attackers(list) {
    if (!list.length) return $("#attackers").replaceChildren(el("p", "empty", "За сутки атак не было"));
    const t = el("table"); t.innerHTML = "<thead><tr><th>Адрес</th><th>Что делал</th><th class=n>Раз</th></tr></thead>";
    const tb = el("tbody");
    list.forEach((a) => { const tr = el("tr"); const td = el("td"); td.append(el("span", "ip", a.ip), el("div", "t", "последний раз " + when(a.last)));
      tr.append(td, el("td", "", a.types.join(", ")), el("td", "n", fmt(a.count))); tr.addEventListener("click", () => { $("#q").value = a.ip; feed(); $("#q").scrollIntoView({block: "center"}); }); tb.append(tr); });
    t.append(tb); $("#attackers").replaceChildren(t);
  }

  function feed() {
    const q = $("#q").value.trim().toLowerCase(), type = $("#ftype").value;
    const rows = data.events.filter((e) => (filter === "all" || (filter === "stop") === !!e.blocked) && (!type || e.type_ru === type)
      && (!q || [e.path, e.client, e.param, e.site, e.payload].some((v) => String(v || "").toLowerCase().includes(q))));
    $("#feed-count").textContent = `${fmt(rows.length)} из ${fmt(data.events.length)} последних`;
    $("#feed").replaceChildren(...(rows.length ? rows.slice(0, 150).map((e) => { const tr = el("tr"); const key = e.site + e.timestamp + e.client;
      if (!first && !seen.has(key)) tr.className = "new"; seen.add(key);
      const r = el("td"); r.append(el("span", "tag " + (e.blocked ? "stop" : "rec"), e.blocked ? "остановлено" : "записано"));
      const p = el("td"); p.append(el("code", "path", `${e.method || ""} ${e.path || ""}`.slice(0, 90)));
      tr.append(el("td", "t", when(e.timestamp)), r, el("td", "", e.type_ru), el("td", "muted", e.site), p, el("td", "ip", e.client || ""));
      tr.tabIndex = 0; tr.addEventListener("click", () => detail(e)); tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter") detail(e); }); return tr; })
      : [(() => { const tr = el("tr"); const td = el("td", "empty", "Событий нет"); td.colSpan = 6; tr.append(td); return tr; })()]));
    first = false;
  }

  function detail(e) {
    const b = $("#dlg-body"); b.replaceChildren();
    const close = el("button", "btn close", "Закрыть"); close.type = "button"; close.addEventListener("click", () => $("#dlg").close());
    const dl = el("dl");
    [["Когда", new Date(e.timestamp * 1000).toLocaleString("ru-RU")], ["Сайт", e.site], ["Итог", e.blocked ? "Остановлено: запрос не дошёл до сайта" : "Записано: защита в режиме наблюдения"],
     ["Откуда", e.client], ["Запрос", `${e.method || ""} ${e.path || ""}`], ["Где атака", [WHERE[e.location] || e.location, e.param ? `параметр ${e.param}` : ""].filter(Boolean).join(", ") || "—"],
     ["Уверенность", e.score != null ? Math.round(e.score * 100) + "%" : "—"], ["Признаки", (e.signals || []).join(", ") || "—"]].forEach(([k, v]) => { dl.append(el("dt", "", k), el("dd", "", v)); });
    const pre = el("pre", "", e.payload || "—"); dl.append(el("dt", "", "Что прислали"), (() => { const dd = el("dd"); dd.append(pre); return dd; })());
    b.append(close, el("h3", "", e.type_ru), el("p", "muted", e.why ? e.why[0].toUpperCase() + e.why.slice(1) : ""), dl);
    $("#dlg").showModal();
  }

  function sites(list) {
    $("#sites").replaceChildren(...list.map((s) => { const d = el("div", "site");
      d.append(el("span", "state" + (s.up ? "" : " down")), el("b", "", s.domain), el("span", "muted", s.up ? "на связи" : "не отвечает"));
      const mode = s.mode === "learning" ? `${MODE.learning} до ${new Date(s.learn_until + "T00:00").toLocaleDateString("ru-RU")}` : MODE[s.mode] || s.mode;
      d.append(el("p", "", `${mode}${s.siege ? ", режим осады" : ""}. Сегодня ${fmt(s.today.requests)} запросов, остановлено ${fmt(s.today.blocked)}.`
        + (s.gate && s.gate.on ? ` Второй замок на админку: устройств с доступом ${s.gate.devices}.` : "")
        + (s.agent.installed ? ` Агент: ${s.agent.seen ? "на связи " + when(s.agent.seen) : "ещё не выходил на связь"}.` : ""))); return d; }));
  }

  function code(list) {
    const items = [];
    list.forEach((c) => {
      c.suspicious.forEach((s) => items.push(["⚠️", `${c.site}: ${s.file}`, s.why]));
      c.proposals.forEach((p) => items.push(["🛠", `${c.site}: ${p.file}`, (p.attacked ? "атакуют сейчас. " : "") + "Исправление проверено, применить: ", `/fix ${c.site} ${p.id}`]));
      c.advice.forEach((a) => items.push(["✍️", `${c.site}: ${a.file}:${a.line}`, `${a.title}: исправит программист`]));
      c.applied.forEach((a) => items.push(["✅", `${c.site}: ${a.file}`, "исправлено, вернуть: ", `/unfix ${c.site} ${a.id}`]));
    });
    if (!items.length) return $("#code").replaceChildren(el("p", "muted", list.some((c) => c) ? "Дыр в коде и подозрительных файлов не найдено. Агент на сервере сайта проверяет код и файлы каждые 5 минут, если он установлен." : ""));
    const ul = el("ul"); items.slice(0, 30).forEach(([icon, head, text, cmd]) => { const li = el("li"); li.append(icon + " ", el("b", "", head), el("div", "muted", text));
      if (cmd) li.lastChild.append(el("code", "", cmd)); ul.append(li); }); $("#code").replaceChildren(ul);
  }

  function scriptsTable(list) {
    if (!list || !list.length) return $("#scripts").replaceChildren(el("p", "muted", "Браузеры посетителей ещё не сообщали о внешних скриптах."));
    const STATE = {alerted: ["tag stop", "новый"], new: ["tag stop", "новый, проверяем"], known: ["tag rec", "обычный"], trusted: ["tag rec", "доверенный"]};
    const t = el("table"); t.innerHTML = "<thead><tr><th>Домен скрипта</th><th>Статус</th><th class=hide-s>Сайт и страницы</th><th>Впервые</th><th class=n>Загрузок</th></tr></thead>";
    const tb = el("tbody");
    list.forEach((s) => { const tr = el("tr"); const st = el("td"); const [cls, txt] = STATE[s.state] || ["tag rec", s.state]; st.append(el("span", cls, txt));
      const pages = el("td", "muted hide-s", `${s.site} ${s.pages.join(", ")}`);
      tr.append((() => { const td = el("td"); td.append(el("code", "path", s.host)); return td; })(), st, pages, el("td", "t", when(s.first)), el("td", "n", fmt(s.count))); tb.append(tr); });
    t.append(tb); $("#scripts").replaceChildren(t);
  }

  function render() {
    $("#who").textContent = data.client;
    kpis(data.kpi); issues(data.issues); chart(); bars("#types", data.types); attackers(data.attackers);
    bars("#paths", data.paths, true); sites(data.sites); code(data.code); scriptsTable(data.scripts);
    const types = [...new Set(data.events.map((e) => e.type_ru))].sort(), sel = $("#ftype"), cur = sel.value;
    sel.replaceChildren(el("option", "", "Все типы"), ...types.map((t) => el("option", "", t))); sel.options[0].value = ""; sel.value = cur; feed();
  }

  async function load() {
    try { const res = await fetch(API, {cache: "no-store", credentials: "same-origin"}); if (!res.ok) throw new Error(res.status);
      data = await res.json(); lastOk = Date.now(); render(); } catch (_) { /* keep the last picture, mark it stale */ }
  }
  setInterval(() => { const s = Math.round((Date.now() - lastOk) / 1000); const live = $("#live");
    live.classList.toggle("stale", !lastOk || s > 60); $("#ago").textContent = !lastOk ? "нет связи" : s < 5 ? "в реальном времени" : `обновлено ${s} с назад`; }, 1000);

  document.querySelectorAll(".tabs button").forEach((b) => b.addEventListener("click", () => { period = b.dataset.p;
    document.querySelectorAll(".tabs button").forEach((x) => x.setAttribute("aria-pressed", String(x === b))); chart(); }));
  document.querySelectorAll(".chip").forEach((b) => b.addEventListener("click", () => { filter = b.dataset.f;
    document.querySelectorAll(".chip").forEach((x) => x.setAttribute("aria-pressed", String(x === b))); feed(); }));
  $("#q").addEventListener("input", feed); $("#ftype").addEventListener("change", feed);
  $("#dlg").addEventListener("click", (ev) => { if (ev.target === $("#dlg")) $("#dlg").close(); });
  window.addEventListener("resize", () => data && chart());
  $("#csv").addEventListener("click", () => { const q = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
    const lines = [["время", "сайт", "итог", "тип", "метод", "путь", "параметр", "IP", "что прислали"].join(";"),
      ...data.events.map((e) => [new Date(e.timestamp * 1000).toISOString(), e.site, e.blocked ? "остановлено" : "записано", e.type_ru, e.method, e.path, e.param, e.client, e.payload].map(q).join(";"))];
    const a = el("a"); a.href = URL.createObjectURL(new Blob(["﻿" + lines.join("\n")], {type: "text/csv"})); a.download = "aegis-events.csv"; a.click(); });

  if (DEMO) {
    $("#demo").hidden = false; $("#back").href = "../"; $("#back").textContent = "На сайт";
    const shift = Date.now() / 1000 - DEMO.generated;
    const move = (o) => { o.timestamp && (o.timestamp += shift); o.last && (o.last += shift); o.t && (o.t += shift); o.seen && (o.seen += shift); };
    DEMO.events.forEach(move); DEMO.hours.forEach(move); DEMO.attackers.forEach(move); DEMO.sites.forEach((s) => move(s.agent));
    data = DEMO; lastOk = Date.now(); render();
    const pool = DEMO.events.slice(20);
    setInterval(() => { if (!pool.length) return; const e = {...pool[Math.floor(Math.random() * pool.length)], timestamp: Date.now() / 1000};
      data.events.unshift(e); data.events.length = Math.min(data.events.length, 200); const h = data.hours[data.hours.length - 1]; e.blocked ? h.blocked++ : h.seen++;
      data.kpi.attacks_24h++; if (e.blocked) data.kpi.blocked_24h++; lastOk = Date.now(); kpis(data.kpi); feed(); if (period === "24") chart(); }, 4500);
  } else { $("#back").href = location.pathname.replace(/\/soc\/?$/, "/"); load(); setInterval(load, 15000); }
})();
</script>
</body></html>
"""
