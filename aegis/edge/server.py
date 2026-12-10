"""Aegis Edge: one server that protects many client sites.

    visitor ─► Caddy (HTTPS, certificates for every client domain) ─► Aegis Edge :8080 ─► client's server
                                                                     │  shield per site (CMS preset)
                                                                     ├─ Telegram: alerts and commands
                                                                     └─ stats per day ─► monthly report

Everything lives in one folder (default /var/lib/aegis):
    sites.json      the sites (aegis edge add / remove / pause / resume)
    clients.json    who pays for which sites, until when, cabinet links (aegis edge client ...)
    signups.json    requests from the self-service connection page
    settings.json   Telegram token, owner chats, retention, seller details for invoices
    logs/           incidents per site (attacks only, personal data masked)
    stats/          counts per site per day
"""
from __future__ import annotations

import json
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import date
from pathlib import Path

from ..gateway import Gateway, serve
from ..shield.cdn import cloudflare_ranges
from .clients import ClientBook
from .sites import Registry, Site
from .stats import Stats, prune_jsonl


@dataclass
class Settings:
    telegram_token: str = ""
    owner_chats: list[int] = field(default_factory=list)   # you: every site, every command
    server_ip: str = ""                                    # shown in DNS instructions
    edge_domain: str = ""                                  # your zone for failover names: shop-kz.<edge_domain>
    brand: str = "Aegis Щит"
    contact: str = ""                                      # shown to clients in reports (@telegram, phone)
    retention_days: int = 90
    alert_cooldown: int = 600                              # seconds between alerts of one kind per site
    guard_interval: int = 300                              # seconds between site-guard looks (0 = off)
    cloudflare: bool = False                               # Cloudflare proxies in front: find visitors behind it
    intel: list[str] = field(default_factory=lambda: ["spamhaus-drop"])  # public blocklists (shield/intel.py)
    cache_mb: int = 64                                     # static files kept in memory for all sites (0 = off)
    panel_host: str = ""                                   # clients' cabinet and the connection page: panel.shield.kz
    signup: str = "off"                                    # self-service connection: off | approve | auto
    bot_username: str = ""                                 # the Telegram bot, for "get alerts" links in the cabinet
    seller: dict = field(default_factory=dict)             # invoice details: name, iin, iban, bank, bik, kbe, address
    payment_note: str = ""                                 # how to pay, printed on invoices ("Kaspi: ...")
    landing_host: str = ""                                 # your website, served by the edge: shield.kz
    landing_dir: str = ""                                  # its files (default: /app/site in the image, docs/shield)
    breach_check: bool = True                              # warn when someone signs in with a leaked password
    site_origins: list[str] = field(default_factory=lambda: ["https://facei7505-droid.github.io"])
    # ^ other addresses of the website that may call /api/check and /api/lead from the browser

    @classmethod
    def load(cls, path: Path) -> "Settings":
        if not path.exists():
            return cls()
        raw = json.loads(path.read_text(encoding="utf-8") or "{}")
        return cls(**{k: v for k, v in raw.items() if k in cls.__dataclass_fields__})

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(asdict(self), ensure_ascii=False, indent=1) + "\n", encoding="utf-8")


class Edge:
    """The running edge: gateway, registry watcher, stats, Telegram bot."""

    def __init__(self, home: str | Path, telegram_api: str = "https://api.telegram.org"):
        self.home = Path(home)
        self.registry = Registry(self.home / "sites.json")
        self.settings = Settings.load(self.home / "settings.json")
        self.stats = Stats(self.home / "stats")
        self.clients = ClientBook(self.home / "clients.json")
        self.sites: dict[str, Site] = {}
        self._mtime = 0.0
        self._day = date.today()
        self._counted: dict[str, int] = {}
        self._stop = threading.Event()
        self.gateway = Gateway([], log_dir=str(self.home / "logs"), cache_bytes=max(0, self.settings.cache_mb) << 20)
        self.gateway.tls_names = self.knows
        from .agents import Agents
        from .badge import Badge
        from .gate import AdminGate
        from .panel import Panel
        from .passwords import PasswordWatch
        from .scripts import ScriptWatch
        from .traps import Traps
        from .webapi import Website
        self.panel = Panel(self)
        self.website = Website(self)
        self.agents = Agents(self)
        self.scripts = ScriptWatch(self)
        self.traps = Traps(self)
        self.passwords = PasswordWatch(self)
        self.gate = AdminGate(self)
        self.badge = Badge(self)

        def front_door(spec, shield, client, environ, start_response):
            answer = self.traps(spec, shield, client, environ, start_response) \
                or self.gate(spec, client, environ, start_response)
            if answer is None:
                self.passwords.capture(spec, environ)
            return answer
        self.gateway.decoys = front_door
        self.gateway.on_headers = lambda spec, environ, status, headers: self.passwords.after(
            spec, environ, status, self.scripts.headers(spec, environ, status, headers))
        self.gateway.panel = lambda environ, start_response: (self.website(environ, start_response)
                                                              or self.agents(environ, start_response)
                                                              or self.scripts(environ, start_response)
                                                              or self.gate.status(environ, start_response)
                                                              or self.badge(environ, start_response)
                                                              or self.panel(environ, start_response))
        self.gateway.on_incident.append(lambda spec, inc: self.stats.incident(spec.name, inc))
        if self.settings.intel:
            from ..shield.intel import Blocklist
            self.gateway.intel = Blocklist.load(self.home, self.settings.intel)
        self.intel_refresher = None
        self.bot = None
        if self.settings.telegram_token:
            from .telegram import Bot
            self.bot = Bot(self, api=telegram_api)
            self.gateway.on_incident.append(self.bot.alert)
            self.gateway.on_siege = self.bot.siege_alert
        self.reload(force=True)

    # ------------------------------------------------------------ sites --
    def knows(self, domain: str) -> bool:
        if domain and domain in self.website.hosts():
            return True
        return any(domain in s.hosts() for s in self.sites.values())

    def site(self, domain: str) -> Site | None:
        domain = domain.lower()
        return next((s for s in self.sites.values() if domain in s.hosts()), None)

    def reload(self, force: bool = False) -> dict | None:
        """Re-read sites.json when it changed, or when a day passed (learning periods end at midnight)."""
        mtime, today = self.registry.mtime(), date.today()
        if not force and mtime == self._mtime and today == self._day:
            return None
        self._mtime, self._day = mtime, today
        sites = self.registry.load()
        self.sites = {s.domain: s for s in sites}
        cdn = cloudflare_ranges(self.home) if self.settings.cloudflare else ()
        return self.gateway.set_apps([s.to_spec(today, cdn) for s in sites])

    def shield(self, domain: str):
        site = self.site(domain)
        return self.gateway.shields.get(site.domain) if site else None

    # ------------------------------------------------------------- loops --
    def _tick(self) -> None:
        last_flush = last_prune = 0.0
        billed = ""
        while not self._stop.wait(2.0):
            try:
                self.reload()
                now = time.time()
                if now - last_flush >= 10:
                    with self.gateway._lock:
                        counts = dict(self.gateway.requests)
                    for name, total in counts.items():
                        self.stats.requests(name, total - self._counted.get(name, 0))
                        self._counted[name] = total
                    self.stats.flush()
                    last_flush = now
                if self.bot and billed != date.today().isoformat() and time.localtime().tm_hour >= 10:
                    billed = date.today().isoformat()
                    self.remind_payments()
                if now - last_prune >= 86400:
                    keep = self.settings.retention_days
                    self.stats.prune(keep)
                    for log in (self.home / "logs").glob("*.incidents.jsonl"):
                        prune_jsonl(log, keep)
                    last_prune = now
            except Exception:  # the watcher must survive anything a bad file can do
                pass

    def remind_payments(self, today: date | None = None) -> int:
        """Once a day: clients hear before their paid period ends, the owner hears when it is overdue."""
        from .panel import reminders
        state = self.home / "billing-reminded.json"
        today = today or date.today()
        try:
            if json.loads(state.read_text(encoding="utf-8")).get("day") == today.isoformat():
                return 0   # a restart the same day must not send them twice
        except (FileNotFoundError, ValueError):
            pass
        sent = 0
        for chat, text in reminders(self, today):
            self.bot.send(chat, text)
            sent += 1
        state.write_text(json.dumps({"day": today.isoformat(), "sent": sent}), encoding="utf-8")
        return sent

    def start(self, port: int = 8080, host: str = "127.0.0.1") -> list:
        servers = serve(self.gateway, port, host)
        threading.Thread(target=self._tick, daemon=True, name="aegis-edge-tick").start()
        if self.bot:
            self.bot.start()
        if self.settings.intel:
            from ..shield.intel import Refresher
            self.intel_refresher = Refresher(self.home, self.settings.intel,
                                             apply=lambda blocklist: setattr(self.gateway, "intel", blocklist))
            self.intel_refresher.start()
        if self.settings.guard_interval:
            from .guard import Guard
            self.guard = Guard(self, interval=self.settings.guard_interval)
            self.guard.start()
        return servers

    def stop(self) -> None:
        self._stop.set()
        self.scripts.flush()
        if self.intel_refresher:
            self.intel_refresher.stop()
        if self.bot:
            self.bot.stop()
        if getattr(self, "guard", None):
            self.guard.stop()
        if self.gateway.shared_bans is not None:
            self.gateway.shared_bans.flush()
        self.stats.flush()
