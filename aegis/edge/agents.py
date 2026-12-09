"""The edge's side of the agent that runs on a client's own server (aegis/agent.py).

The agent calls out, the edge never calls in: every few minutes it posts its report to
`POST /_aegis/agent/sync` (on any protected domain or the panel host) with its site's key, and gets back
the attacks the shield stopped on that site since last time and the fixes the owner approved in Telegram.

The edge only ever sends ids. Every fix is computed, checked and applied by the agent from the code on the
client's server, so a compromised edge can approve the agent's own proposals or ask to undo them, nothing
more: it cannot send code.

agents.json keeps, per domain, the key's SHA-256 (the key itself is shown once), the last report, what was
already announced, and the approvals and undo requests waiting for the agent.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import threading
import time
from html import escape as e
from pathlib import Path
from typing import TYPE_CHECKING

from .panel import recent_incidents

if TYPE_CHECKING:
    from .server import Edge

MAX_REPORT = 512 * 1024


def key_hash(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


class Agents:
    def __init__(self, edge: "Edge"):
        self.edge = edge
        self.path = Path(edge.home) / "agents.json"
        self._lock = threading.Lock()

    # ---------------------------------------------------------------- store --
    def _load(self) -> dict:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (FileNotFoundError, ValueError):
            return {}

    def _save(self, data: dict) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
        tmp.replace(self.path)

    def issue(self, domain: str) -> str:
        """A new key for the site's agent; an older key stops working."""
        key = "agk_" + secrets.token_urlsafe(24)
        with self._lock:
            data = self._load()
            entry = data.setdefault(domain, {})
            entry.update(key=key_hash(key), issued=int(time.time()))
            self._save(data)
        return key

    def entry(self, domain: str) -> dict:
        return self._load().get(domain, {})

    def _domain_for(self, key: str) -> str | None:
        wanted = key_hash(key)
        for domain, entry in self._load().items():
            if secrets.compare_digest(entry.get("key", ""), wanted) and self.edge.site(domain) is not None:
                return domain
        return None

    # ------------------------------------------------------------- requests --
    def __call__(self, environ, start_response):
        if environ.get("PATH_INFO") != "/_aegis/agent/sync":
            return None
        if environ.get("REQUEST_METHOD", "GET").upper() != "POST":
            return self._json(start_response, "405 Method Not Allowed", {"error": "POST"})
        auth = environ.get("HTTP_AUTHORIZATION", "")
        domain = self._domain_for(auth[7:].strip()) if auth.startswith("Bearer ") else None
        if domain is None:
            return self._json(start_response, "401 Unauthorized", {"error": "unknown key"})
        try:
            size = int(environ.get("CONTENT_LENGTH") or 0)
            if size > MAX_REPORT:
                return self._json(start_response, "413 Payload Too Large", {"error": "report too large"})
            body = json.loads(environ["wsgi.input"].read(size).decode("utf-8") or "{}") if size else {}
        except (ValueError, UnicodeDecodeError, KeyError):
            return self._json(start_response, "400 Bad Request", {"error": "bad json"})
        return self._json(start_response, "200 OK", self.sync(domain, body if isinstance(body, dict) else {}))

    def sync(self, domain: str, report: dict) -> dict:
        """Store the report, announce what is new, hand back attacks and decisions."""
        cursor = float(report.get("cursor") or 0)
        log = Path(self.edge.home) / "logs" / f"{domain}.incidents.jsonl"
        events = [{k: inc.get(k) for k in ("id", "timestamp", "path", "location", "param", "attack_type", "blocked")}
                  for inc in reversed(recent_incidents(log, limit=200)) if float(inc.get("timestamp", 0)) > cursor]
        with self._lock:
            data = self._load()
            entry = data.setdefault(domain, {})
            announced = set(entry.get("announced", []))
            fresh = self._news(domain, report, announced)
            applied = {a.get("id") for a in report.get("applied", []) if isinstance(a, dict)}
            restored = set(report.get("restored", []))
            entry["approved"] = [i for i in entry.get("approved", []) if i not in applied]
            entry["rollback"] = [i for i in entry.get("rollback", []) if i not in restored]
            entry["announced"] = sorted(announced | {item_id for item_id, _ in fresh})[-2000:]
            entry["report"] = {k: report.get(k) for k in ("version", "root", "cms", "proposals", "advice",
                                                          "suspicious", "changed", "applied", "errors")}
            entry["seen"] = int(time.time())
            self._save(data)
            approved, rollback = list(entry["approved"]), list(entry["rollback"])
        for _, text in fresh:
            self._tell(domain, text)
        return {"events": events, "cursor": max([cursor, *(float(ev["timestamp"] or 0) for ev in events)]),
                "approved": approved, "rollback": rollback}

    def _news(self, domain: str, report: dict, announced: set) -> list[tuple[str, str]]:
        out = []
        for item in report.get("suspicious", [])[:20]:
            item_id = "s:" + str(item.get("file", "")) + ":" + str(item.get("sha", ""))
            if item_id not in announced:
                out.append((item_id, f"⚠️ <b>{e(domain)}</b>: подозрительный файл на сервере сайта\n"
                                     f"<code>{e(item.get('file', ''))}</code> — {e(item.get('why', ''))}\n"
                                     "Если вы его не загружали, сайт, скорее всего, уже взломан: не удаляйте файл "
                                     "сами, напишите нам — посмотрим, как он попал на сервер."))
        for prop in report.get("proposals", [])[:20]:
            item_id = "p:" + str(prop.get("id", ""))
            attacked = prop.get("attacked") or {}
            key = item_id + (":hit" if attacked else "")   # announced once, and again when it gets attacked
            if key in announced:
                continue
            titles = ", ".join(sorted({str(f.get("title", "")) for f in prop.get("findings", [])}))
            head = (f"🛠 <b>{e(domain)}</b>: дыра в коде — {e(titles)}\n<code>{e(prop.get('file', ''))}</code>\n")
            if attacked:
                head += f"Её атакуют прямо сейчас: {attacked.get('count', 1)} попыток, параметр {e(attacked.get('param', ''))}.\n"
            if prop.get("vendor"):
                head += "Это чужой модуль: обновление затрёт правку, сообщите автору или обновите модуль.\n"
            diff = str(prop.get("diff", ""))
            diff = diff if len(diff) < 2500 else diff[:2500] + "\n…"
            out.append((key, head + "Исправление проверено (синтаксис PHP, повторная проверка кода):\n"
                                    f"<pre>{e(diff)}</pre>\nПрименить: /fix {e(domain)} {e(prop.get('id', ''))}"))
            out.append((item_id, ""))
        for item in report.get("applied", [])[:20]:
            item_id = "a:" + str(item.get("id", "")) + ":" + str(item.get("at", ""))
            if item_id not in announced:
                out.append((item_id, f"✅ <b>{e(domain)}</b>: исправление {e(item.get('id', ''))} применено в "
                                     f"<code>{e(item.get('file', ''))}</code>. Оригинал сохранён: "
                                     f"/unfix {e(domain)} {e(item.get('id', ''))} вернёт его."))
        for item_id in report.get("restored", [])[:20]:
            key = "r:" + str(item_id) + ":" + str(int(time.time() // 3600))
            if key not in announced:
                out.append((key, f"↩️ <b>{e(domain)}</b>: исправление {e(item_id)} отменено, файл возвращён."))
        return out

    def _tell(self, domain: str, text: str) -> None:
        if not text:
            return
        bot, site = self.edge.bot, self.edge.site(domain)
        if bot is None:
            return
        for chat in sorted(set(self.edge.settings.owner_chats) | set(site.chats if site else [])):
            bot.send(chat, text)

    # ------------------------------------------------------------- decisions --
    def decide(self, domain: str, item_id: str, undo: bool = False) -> str:
        """`/fix` or `/unfix` from Telegram."""
        entry = self.entry(domain)
        if not entry.get("key"):
            return f"На сервере {e(domain)} нет агента. Ключ для установки: aegis edge agent-key {e(domain)}"
        report = entry.get("report") or {}
        if undo:
            if not any(a.get("id") == item_id for a in report.get("applied") or []):
                return f"Исправление {e(item_id)} на {e(domain)} не применялось."
        elif not any(p.get("id") == item_id for p in report.get("proposals") or []):
            return f"Нет такого исправления для {e(domain)}. Список: /code {e(domain)}"
        with self._lock:
            data = self._load()
            queue = data.setdefault(domain, {}).setdefault("rollback" if undo else "approved", [])
            if item_id not in queue:
                queue.append(item_id)
            self._save(data)
        return (f"Принято. Агент на сервере {e(domain)} {'вернёт оригинал' if undo else 'применит исправление'} "
                "при следующей связи (до 5 минут) и напишет сюда.")

    def summary(self, domain: str) -> str:
        entry = self.entry(domain)
        if not entry.get("key"):
            return (f"На сервере {e(domain)} агента нет. Он проверяет код сайта, ищет подменённые файлы и "
                    f"готовит исправления. Ключ: aegis edge agent-key {e(domain)}")
        report = entry.get("report") or {}
        seen = entry.get("seen")
        lines = [f"<b>{e(domain)}</b>: агент " + (
            f"на связи {time.strftime('%d.%m %H:%M', time.localtime(seen))}" if seen else "ещё не выходил на связь")]
        for prop in report.get("proposals") or []:
            hit = " — атакуют" if prop.get("attacked") else ""
            lines.append(f"🛠 {e(prop.get('file', ''))}{hit}: /fix {e(domain)} {e(prop.get('id', ''))}")
        for item in report.get("advice") or []:
            lines.append(f"✍️ {e(item.get('file', ''))}:{item.get('line', '')} — {e(item.get('title', ''))} "
                         "(исправит программист)")
        for item in report.get("suspicious") or []:
            lines.append(f"⚠️ {e(item.get('file', ''))} — {e(item.get('why', ''))}")
        for item in report.get("applied") or []:
            lines.append(f"✅ {e(item.get('file', ''))}: /unfix {e(domain)} {e(item.get('id', ''))}")
        if len(lines) == 1 and seen:
            lines.append("Дыр в коде и подозрительных файлов не найдено.")
        return "\n".join(lines[:40])

    @staticmethod
    def _json(start_response, status: str, data: dict):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        start_response(status, [("Content-Type", "application/json; charset=utf-8"), ("Cache-Control", "no-store"),
                                ("Content-Length", str(len(body)))])
        return [body]
