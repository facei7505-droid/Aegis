"""The "protected" seal: a badge for the site's footer and a page that proves it.

`/_aegis/badge.svg` and `/_aegis/verify` answer on every protected domain, from the edge itself. The seal
cannot be copied onto a site Aegis does not protect: there, `/_aegis/verify` simply does not exist. The page
says only what a visitor may know (protection is on, how many attacks were stopped in 30 days, the site
answers); no addresses, paths or payloads. It links to the company's site, so each seal is also a referral.

    <a href="/_aegis/verify"><img src="/_aegis/badge.svg" alt="Сайт под защитой Aegis Щит" width="168" height="44"></a>

`/badge shop.kz` in Telegram sends this snippet.
"""
from __future__ import annotations

from datetime import date, timedelta
from html import escape as e
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .server import Edge

SNIPPET = ('<a href="/_aegis/verify"><img src="/_aegis/badge.svg" alt="Сайт под защитой Aegis Щит" '
           'width="168" height="44"></a>')
HOME = "https://facei7505-droid.github.io/Aegis/shield/"


def _num(n: int) -> str:
    return f"{n:,}".replace(",", " ")


class Badge:
    def __init__(self, edge: "Edge"):
        self.edge = edge

    def _facts(self, domain: str) -> dict:
        site = self.edge.site(domain)
        today = date.today()
        period = self.edge.stats.period(domain, today - timedelta(days=29), today)
        down = self.edge.panel.site_summary(site, today)["down_since"] if site else None
        mode = "learning" if site.learning(today) else site.effective_mode(today)
        return {"blocked": period["blocked"], "mode": mode, "up": not down}

    def __call__(self, environ, start_response):
        path = environ.get("PATH_INFO", "")
        if path not in ("/_aegis/badge.svg", "/_aegis/verify"):
            return None
        host = environ.get("HTTP_HOST", "").split(":")[0].lower()
        site = self.edge.site(host)
        if site is None:
            return None
        facts = self._facts(site.domain)
        brand = self.edge.settings.brand
        if path.endswith(".svg"):
            body = self.svg(brand, facts).encode()
            headers = [("Content-Type", "image/svg+xml"), ("Cache-Control", "public, max-age=300"),
                       ("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")]
        else:
            landing = self.edge.settings.landing_host
            body = self.page(site.domain, brand, facts, f"https://{landing}/" if landing else HOME).encode()
            headers = [("Content-Type", "text/html; charset=utf-8"), ("Cache-Control", "public, max-age=60"),
                       ("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")]
        start_response("200 OK", headers + [("Content-Length", str(len(body))), ("X-Content-Type-Options", "nosniff")])
        return [body if environ.get("REQUEST_METHOD", "GET").upper() != "HEAD" else b""]

    @staticmethod
    def svg(brand: str, facts: dict) -> str:
        line = "защита включена" if facts["mode"] == "block" else "защита настраивается"
        return (f'<svg xmlns="http://www.w3.org/2000/svg" width="168" height="44" viewBox="0 0 168 44" role="img" '
                f'aria-label="Сайт под защитой {e(brand)}"><rect width="168" height="44" rx="10" fill="#0B0B0D"/>'
                '<rect x=".5" y=".5" width="167" height="43" rx="9.5" fill="none" stroke="#2A2A30"/>'
                '<path d="M22 8 11 12.5v7.2c0 6.8 4.7 12.4 11 13.8 6.3-1.4 11-7 11-13.8v-7.2L22 8Z" fill="#F2312B"/>'
                '<path d="m17.2 20.6 3.4 3.4 6.4-6.6" fill="none" stroke="#0B0B0D" stroke-width="2.4" '
                'stroke-linecap="round" stroke-linejoin="round"/>'
                f'<text x="42" y="19" fill="#F5F5F7" font-family="system-ui,-apple-system,Segoe UI,Roboto,sans-serif" '
                f'font-size="12.5" font-weight="600">{e(brand)}</text>'
                f'<text x="42" y="33" fill="#9A9AA2" font-family="system-ui,-apple-system,Segoe UI,Roboto,sans-serif" '
                f'font-size="11">{line}</text></svg>')

    @staticmethod
    def page(domain: str, brand: str, facts: dict, home: str = HOME) -> str:
        state = {"block": "Защита включена: опасные запросы не доходят до сайта.",
                 "learning": "Защита настраивается под сайт: атаки записываются, скоро начнёт их останавливать.",
                 "monitor": "Защита в режиме наблюдения."}.get(facts["mode"], "Защита подключена.")
        rows = [("Сайт", domain), ("Состояние", state),
                ("Остановлено атак за 30 дней", _num(facts["blocked"])),
                ("Сайт отвечает", "да" if facts["up"] else "сейчас нет, мы уже знаем")]
        table = "".join(f"<dt>{e(k)}</dt><dd>{e(v)}</dd>" for k, v in rows)
        return ("<!doctype html><html lang=ru><meta charset=utf-8><meta name=viewport content='width=device-width,"
                f"initial-scale=1'><title>{e(domain)} под защитой {e(brand)}</title><style>body{{margin:0;min-height:100vh;"
                "display:grid;place-items:center;background:#060607;color:#F5F5F7;font:16px/1.55 system-ui,sans-serif}"
                "main{max-width:520px;padding:32px}h1{font-size:26px;line-height:1.2;margin:14px 0 18px}"
                "dl{display:grid;grid-template-columns:auto 1fr;gap:10px 18px;margin:0 0 24px}dt{color:#9A9AA2}dd{margin:0}"
                "a{color:#FF5A4C}p{color:#9A9AA2;font-size:14px}</style><main>"
                '<svg width="40" height="44" viewBox="0 0 24 26" aria-hidden="true"><path d="M12 1 1 5.5v7.2C1 19.5 5.7 25.1 '
                '12 26.5c6.3-1.4 11-7 11-13.8V5.5L12 1Z" fill="#F2312B"/><path d="m7.2 13.6 3.4 3.4 6.4-6.6" fill="none" '
                'stroke="#060607" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/></svg>'
                f"<h1>{e(domain)} под защитой {e(brand)}</h1><dl>{table}</dl>"
                "<p>Эта страница открыта на домене самого сайта и отвечает только там, где защита действительно "
                f"работает: скопировать знак на другой сайт нельзя.</p><p><a href='{e(home)}'>Защитить свой сайт</a></p>"
                "</main></html>")
