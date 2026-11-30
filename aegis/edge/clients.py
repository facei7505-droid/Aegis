"""Clients: who pays for which sites, until when, and the secret link to their cabinet.

clients.json, next to sites.json:

    {"ИП Ромашка": {"token": "...", "plan": "business", "price": 0, "paid_until": "2026-12-31",
                    "contact": "@romashka", "bin": "", "created": "2026-11-30"}}

A site belongs to a client through its `client` field (the same name). A site without a client is billed
under its own domain. Payments are recorded by hand (`aegis edge client pay`, /paid in Telegram) when the
money arrives: this module issues invoices and reminders, it does not move money.
"""
from __future__ import annotations

import calendar
import hashlib
import hmac
import html
import json
import os
import secrets
import tempfile
import threading
from dataclasses import asdict, dataclass
from datetime import date, timedelta
from pathlib import Path

from .sites import PLANS

PRICES = {"start": 9900, "business": 19900, "studio": 79000}   # тенге в месяц (за сайт; «Студия» — за 10 сайтов)
STUDIO_SITES, STUDIO_EXTRA = 10, 7000
MONTHS_GEN = ["января", "февраля", "марта", "апреля", "мая", "июня", "июля", "августа", "сентября", "октября",
              "ноября", "декабря"]
MONTHS_NOM = ["январь", "февраль", "март", "апрель", "май", "июнь", "июль", "август", "сентябрь", "октябрь", "ноябрь",
              "декабрь"]
REMIND_BEFORE = (7, 3, 1, 0)          # days before paid_until when the client hears about it
OVERDUE_OWNER = (1, 7, 14, 30)        # days after it when the owner hears about it


@dataclass
class Client:
    name: str
    token: str = ""                   # the cabinet link's secret
    plan: str = "start"
    price: int = 0                    # тенге в месяц за всё; 0 — по тарифу
    paid_until: str = ""              # ISO date; empty: not billed yet (trial, a friend's site)
    contact: str = ""                 # @telegram or phone, for the invoice
    bin: str = ""                     # БИН/ИИН покупателя, for the invoice
    created: str = ""

    def __post_init__(self):
        self.name = self.name.strip()
        if not self.name:
            raise ValueError("нужно имя клиента")
        if self.plan not in PLANS:
            raise ValueError(f"plan: один из {', '.join(PLANS)}")
        if self.paid_until:
            date.fromisoformat(self.paid_until)

    @property
    def link_code(self) -> str:
        """What the client sends the bot (/start c_<code>) to get alerts: derived from the token, not the token."""
        return hashlib.sha256(self.token.encode()).hexdigest()[:20]


def monthly_price(client: Client, sites: int) -> int:
    if client.price:
        return client.price
    if client.plan == "studio":
        return PRICES["studio"] + max(0, sites - STUDIO_SITES) * STUDIO_EXTRA
    return PRICES[client.plan] * max(1, sites)


def add_months(day: date, months: int) -> date:
    month = day.month - 1 + months
    year, month = day.year + month // 12, month % 12 + 1
    return date(year, month, min(day.day, calendar.monthrange(year, month)[1]))


def billing_state(client: Client, today: date | None = None) -> tuple[str, int]:
    """("none", 0) not billed; ("paid", days left); ("due", days left, a week or less); ("overdue", days late)."""
    if not client.paid_until:
        return "none", 0
    left = (date.fromisoformat(client.paid_until) - (today or date.today())).days
    if left < 0:
        return "overdue", -left
    return ("due" if left <= 7 else "paid"), left


def billing_ru(client: Client, today: date | None = None) -> str:
    state, days = billing_state(client, today)
    until = date.fromisoformat(client.paid_until) if client.paid_until else None
    if state == "none":
        return "оплата не подключена"
    if state == "overdue":
        return f"оплата просрочена на {days} дн. (было оплачено до {until:%d.%m.%Y})"
    if days == 0:
        return "оплачено по сегодня включительно"
    return f"оплачено до {until:%d.%m.%Y} (осталось {days} дн.)"


class ClientBook:
    """clients.json. Writes are atomic; the edge re-reads the file on every look-up (it is small)."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._lock = threading.Lock()

    def load(self) -> dict[str, Client]:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8") or "{}")
        except FileNotFoundError:
            return {}
        return {name: Client(name=name, **{k: v for k, v in data.items() if k in Client.__dataclass_fields__
                                            and k != "name"}) for name, data in raw.items()}

    def save(self, clients: dict[str, Client]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {c.name: {k: v for k, v in asdict(c).items() if k != "name"}
                   for c in sorted(clients.values(), key=lambda c: c.name.lower())}
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".clients.", suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, ensure_ascii=False, indent=1) + "\n")
        os.chmod(tmp, 0o600)   # cabinet tokens
        os.replace(tmp, self.path)

    def get(self, name: str) -> Client | None:
        return self.load().get(name.strip())

    def ensure(self, name: str, **fields) -> Client:
        """The client by that name, created (with a cabinet token) if new. `fields` fill only a new client."""
        with self._lock:
            clients = self.load()
            client = clients.get(name.strip())
            if client is None:
                client = Client(name=name, token=secrets.token_urlsafe(24), created=date.today().isoformat(),
                                **{k: v for k, v in fields.items() if v not in (None, "")})
                clients[client.name] = client
                self.save(clients)
            return client

    def update(self, name: str, **changes) -> Client:
        with self._lock:
            clients = self.load()
            if name.strip() not in clients:
                raise KeyError(f"нет такого клиента: {name}")
            data = {**asdict(clients[name.strip()]), **changes}
            clients[name.strip()] = Client(**data)
            self.save(clients)
            return clients[name.strip()]

    def pay(self, name: str, months: int = 1, today: date | None = None) -> Client:
        """Record a payment: paid_until moves `months` forward from the later of today and the old date."""
        if not 1 <= months <= 36:
            raise ValueError("месяцев: от 1 до 36")
        client = self.get(name)
        if client is None:
            raise KeyError(f"нет такого клиента: {name}")
        today = today or date.today()
        start = max(today - timedelta(days=1), date.fromisoformat(client.paid_until)) if client.paid_until \
            else today - timedelta(days=1)
        return self.update(client.name, paid_until=add_months(start, months).isoformat())

    def new_token(self, name: str) -> Client:
        """A new cabinet link; the old one stops working at once."""
        return self.update(name, token=secrets.token_urlsafe(24))

    def by_token(self, token: str) -> Client | None:
        if not token or len(token) > 64:
            return None
        found = None
        for client in self.load().values():   # compare against all of them: timing says nothing about which
            if client.token and hmac.compare_digest(client.token.encode(), token.encode()):
                found = client
        return found

    def by_link_code(self, code: str) -> Client | None:
        found = None
        for client in self.load().values():
            if client.token and hmac.compare_digest(client.link_code.encode(), code.encode()):
                found = client
        return found


def client_name(site) -> str:
    """The name a site is billed under."""
    return (site.client or site.domain).strip()


def sites_of(edge_sites, name: str) -> list:
    return sorted((s for s in edge_sites if client_name(s) == name.strip()), key=lambda s: s.domain)


# --------------------------------------------------------------- invoice --
_ONES = {"m": ["", "один", "два", "три", "четыре", "пять", "шесть", "семь", "восемь", "девять"],
         "f": ["", "одна", "две", "три", "четыре", "пять", "шесть", "семь", "восемь", "девять"]}
_TEENS = ["десять", "одиннадцать", "двенадцать", "тринадцать", "четырнадцать", "пятнадцать", "шестнадцать",
          "семнадцать", "восемнадцать", "девятнадцать"]
_TENS = ["", "", "двадцать", "тридцать", "сорок", "пятьдесят", "шестьдесят", "семьдесят", "восемьдесят", "девяносто"]
_HUNDREDS = ["", "сто", "двести", "триста", "четыреста", "пятьсот", "шестьсот", "семьсот", "восемьсот", "девятьсот"]
_SCALES = [("f", ("тысяча", "тысячи", "тысяч")), ("m", ("миллион", "миллиона", "миллионов"))]


def _plural(n: int, forms: tuple[str, str, str]) -> str:
    n = abs(n) % 100
    if 10 < n < 20:
        return forms[2]
    return forms[0] if n % 10 == 1 else forms[1] if 2 <= n % 10 <= 4 else forms[2]


def _triple(n: int, gender: str) -> list[str]:
    words = [_HUNDREDS[n // 100]]
    rest = n % 100
    if 10 <= rest < 20:
        words.append(_TEENS[rest - 10])
    else:
        words += [_TENS[rest // 10], _ONES[gender][rest % 10]]
    return [w for w in words if w]


def amount_in_words(amount: int) -> str:
    """19900 -> "Девятнадцать тысяч девятьсот тенге 00 тиын" (for the «сумма прописью» line)."""
    if not 0 <= amount < 10**9:
        raise ValueError("сумма вне диапазона")
    if amount == 0:
        return "Ноль тенге 00 тиын"
    words = _triple(amount % 1000, "m")
    rest, i = amount // 1000, 0
    while rest:
        part = rest % 1000
        if part:
            gender, forms = _SCALES[i]
            words = _triple(part, gender) + [_plural(part, forms)] + words
        rest, i = rest // 1000, i + 1
    text = " ".join(words)
    return text[:1].upper() + text[1:] + " тенге 00 тиын"


def money(amount: int) -> str:
    return f"{amount:,}".replace(",", " ") + " ₸"


def invoice_number(client: Client, month: str) -> str:
    return month.replace("-", "") + "-" + hashlib.sha256(client.name.encode()).hexdigest()[:4].upper()


def invoice_lines(client: Client, sites: list, month: str) -> list[tuple[str, int]]:
    year, mon = map(int, month.split("-"))
    period = f"{MONTHS_NOM[mon - 1]} {year}"
    if client.price or client.plan == "studio":
        names = ", ".join(s.domain for s in sites) or "—"
        title = f"Защита сайтов «{PLANS[client.plan]}» за {period}: {names}"
        return [(title, monthly_price(client, len(sites)))]
    return [(f"Защита сайта {s.domain}, тариф «{PLANS[client.plan]}», за {period}", PRICES[client.plan])
            for s in sites] or [(f"Защита сайта, тариф «{PLANS[client.plan]}», за {period}", PRICES[client.plan])]


SELLER_FIELDS = {"name": "Исполнитель", "iin": "ИИН/БИН", "iban": "ИИК", "bank": "Банк", "bik": "БИК", "kbe": "КБе",
                 "address": "Адрес", "phone": "Телефон"}


def invoice_html(client: Client, sites: list, month: str, seller: dict, payment_note: str = "",
                 today: date | None = None) -> str:
    """A printable «Счёт на оплату» (A4, print to PDF from the browser). Seller details come from settings."""
    today = today or date.today()
    e = html.escape
    lines = invoice_lines(client, sites, month)
    total = sum(price for _, price in lines)
    filled = [(label, seller.get(key, "").strip()) for key, label in SELLER_FIELDS.items()]
    missing = not seller.get("name") or not seller.get("iin") or not seller.get("iban")
    rows = "".join(f"<tr><td>{i}</td><td>{e(text)}</td><td>1</td><td>мес.</td><td class=n>{money(price)}</td>"
                   f"<td class=n>{money(price)}</td></tr>" for i, (text, price) in enumerate(lines, 1))
    seller_rows = "".join(f"<tr><th>{e(label)}</th><td>{e(value) or '—'}</td></tr>" for label, value in filled)
    buyer = e(client.name) + (f", ИИН/БИН {e(client.bin)}" if client.bin else "")
    warn = ('<p class=warn>Реквизиты исполнителя не заполнены: '
            '<code>aegis edge seller --name … --iin … --iban … --bank … --bik …</code></p>') if missing else ""
    note = f"<p>{e(payment_note)}</p>" if payment_note else ""
    return f"""<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8"><title>Счёт № {e(invoice_number(client, month))}</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
@page{{size:A4;margin:16mm}}
body{{font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif;color:#111;max-width:760px;margin:24px auto;padding:0 16px}}
h1{{font-size:22px;margin:24px 0 4px}} .sub{{color:#555;margin:0 0 20px}}
table{{width:100%;border-collapse:collapse;margin:12px 0}} th,td{{text-align:left;padding:6px 8px;vertical-align:top}}
.req th{{width:120px;color:#555;font-weight:500}} .items th,.items td{{border:1px solid #bbb}} .items th{{background:#f2f2f2}}
.n{{text-align:right;white-space:nowrap}} .total td{{border:0;font-weight:600}}
.warn{{background:#fff1f0;border:1px solid #f2312b;padding:10px 12px;border-radius:6px}}
.sign{{margin-top:40px;display:flex;justify-content:space-between;gap:24px}}
@media print{{.warn,.print{{display:none}}}}
.print{{margin-top:24px}}
</style></head><body>
{warn}
<table class=req>{seller_rows}</table>
<h1>Счёт на оплату № {e(invoice_number(client, month))} от {today.day} {MONTHS_GEN[today.month - 1]} {today.year} г.</h1>
<p class=sub>Покупатель: {buyer}</p>
<table class=items><tr><th>№</th><th>Услуга</th><th>Кол-во</th><th>Ед.</th><th class=n>Цена</th><th class=n>Сумма</th></tr>
{rows}
<tr class=total><td colspan=5 class=n>Итого:</td><td class=n>{money(total)}</td></tr>
<tr class=total><td colspan=5 class=n>Без НДС</td><td class=n>—</td></tr></table>
<p>Всего к оплате: <b>{e(amount_in_words(total))}</b></p>
{note}
<div class=sign><span>Исполнитель ____________________ / {e(seller.get("name", "") or "            ")} /</span></div>
<p class=print><button onclick="print()">Сохранить в PDF или распечатать</button></p>
</body></html>
"""
