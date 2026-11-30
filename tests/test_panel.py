"""The client's side of the edge: cabinet, invoices and reminders, self-service connection."""
from __future__ import annotations

import os
import time
from datetime import date

import pytest

from aegis.cli import main
from aegis.edge import panel as panel_mod
from aegis.edge.clients import (Client, ClientBook, add_months, amount_in_words, billing_state, invoice_html,
                                invoice_lines, monthly_price)
from aegis.edge.server import Edge, Settings
from aegis.edge.sites import Registry, Site
from aegis.models import Incident

from test_edge import FakeTelegram, free_port, get, messages, shop, telegram, wait_for  # noqa: F401


# ----------------------------------------------------------------- money --
def test_amounts_in_words_for_invoices():
    assert amount_in_words(9900) == "Девять тысяч девятьсот тенге 00 тиын"
    assert amount_in_words(19900) == "Девятнадцать тысяч девятьсот тенге 00 тиын"
    assert amount_in_words(79000) == "Семьдесят девять тысяч тенге 00 тиын"
    assert amount_in_words(1_021_000) == "Один миллион двадцать одна тысяча тенге 00 тиын"
    assert amount_in_words(2_000) == "Две тысячи тенге 00 тиын"


def test_prices_follow_the_plans():
    assert monthly_price(Client("a", plan="start"), 2) == 19800
    assert monthly_price(Client("a", plan="studio"), 10) == 79000
    assert monthly_price(Client("a", plan="studio"), 12) == 79000 + 2 * 7000
    assert monthly_price(Client("a", plan="business", price=15000), 3) == 15000     # an agreed price wins


def test_payments_extend_from_the_later_date(tmp_path):
    book = ClientBook(tmp_path / "clients.json")
    c = book.ensure("ИП Ромашка", plan="business")
    assert len(c.token) >= 32 and book.by_token(c.token).name == "ИП Ромашка" and book.by_token("x" * 32) is None
    assert billing_state(c) == ("none", 0)
    c = book.pay("ИП Ромашка", 1, today=date(2026, 1, 31))
    assert c.paid_until == "2026-02-28"                       # a month from yesterday, short month respected
    c = book.pay("ИП Ромашка", 2, today=date(2026, 2, 10))
    assert c.paid_until == "2026-04-28"                       # paying early adds to the end, not to today
    assert billing_state(c, date(2026, 4, 25)) == ("due", 3)
    assert billing_state(c, date(2026, 5, 5)) == ("overdue", 7)
    assert add_months(date(2026, 12, 15), 1) == date(2027, 1, 15)
    old = c.token
    assert book.new_token("ИП Ромашка").token != old and book.by_token(old) is None
    if os.name != "nt":                                                 # tokens: owner-only file
        assert (tmp_path / "clients.json").stat().st_mode & 0o077 == 0
    with pytest.raises(ValueError):
        book.pay("ИП Ромашка", 0)


def test_invoice_has_lines_total_and_words():
    sites = [Site("a.kz", "1.2.3.4"), Site("b.kz", "1.2.3.5")]
    client = Client("ТОО <Ромашка>", plan="start", bin="123456789012")
    assert [p for _, p in invoice_lines(client, sites, "2026-12")] == [9900, 9900]
    page = invoice_html(client, sites, "2026-12", {"name": "ИП Тест", "iin": "1", "iban": "KZ00"}, "Kaspi",
                        today=date(2026, 12, 1))
    assert "Счёт на оплату №" in page and "19 800 ₸" in page and "Девятнадцать тысяч восемьсот" in page
    assert "&lt;Ромашка&gt;" in page and "<Ромашка>" not in page          # escaped
    assert "Реквизиты исполнителя не заполнены" in invoice_html(client, sites, "2026-12", {})


# --------------------------------------------------------------- cabinet --
@pytest.fixture
def edge(tmp_path, shop):  # noqa: F811
    Settings(panel_host="panel.shield.kz", signup="approve", server_ip="203.0.113.10", bot_username="aegis_bot",
             seller={"name": "ИП Тест"}).save(tmp_path / "settings.json")
    reg = Registry(tmp_path / "sites.json")
    for d in ("shop.kz", "cafe.kz"):
        reg.add(Site(d, shop, "wordpress", client="Студия Веб", plan="studio", rate_limit=100_000, siege_auto=0), learn_days=0)
    reg.add(Site("other.kz", shop, client="Чужой клиент"), learn_days=0)
    e = Edge(tmp_path)
    port = free_port()
    servers = e.start(port)
    yield e, port
    e.stop()
    for s in servers:
        s.shutdown()


def test_cabinet_shows_every_site_of_one_client_only(edge):
    e, port = edge
    get(port, "shop.kz", "/?q=%27%20OR%201%3D1%20--")
    e.stats.incident("cafe.kz", Incident("x", time.time(), "198.51.100.7", "GET", "/wp-login.php", "query", "q",
                                         "***", "brute_force", 0.9, True, 0.1))
    client = e.clients.ensure("Студия Веб", plan="studio")
    status, body = get(port, "panel.shield.kz", f"/_aegis/c/{client.token}")
    page = body.decode()
    assert status == 200 and "2 сайта под охраной" in page
    assert "shop.kz" in page and "cafe.kz" in page and "other.kz" not in page
    assert "SQL-инъекции" in page and "t.me/aegis_bot?start=c_" in page
    # the same link works on the client's own domain; the site behind it is never reached for it
    status, body = get(port, "shop.kz", f"/_aegis/c/{client.token}")
    assert status == 200 and "Магазин".encode() not in body
    assert get(port, "panel.shield.kz", "/_aegis/c/" + "A" * 32)[0] == 404
    status, body = get(port, "panel.shield.kz", f"/_aegis/c/{client.token}/invoice")
    assert status == 200 and "79 000 ₸".encode() in body
    assert e.knows("panel.shield.kz") and not e.knows("evil.example")       # Caddy may issue its certificate


def test_cabinet_pages_are_locked_down(edge):
    e, port = edge
    import http.client
    client = e.clients.ensure("Студия Веб")
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request("GET", f"/_aegis/c/{client.token}", headers={"Host": "panel.shield.kz"})
    resp = conn.getresponse()
    resp.read()
    assert "default-src 'none'" in resp.getheader("Content-Security-Policy")
    assert resp.getheader("Cache-Control") == "no-store" and resp.getheader("Referrer-Policy") == "no-referrer"
    assert resp.getheader("X-Frame-Options") == "DENY"


# ------------------------------------------------------------ connection --
def test_self_service_connection_needs_approval_and_a_public_origin(edge, monkeypatch):
    e, port = edge
    answers = {"new.kz": ["185.22.67.20"], "inside.kz": ["10.0.0.5"], "ours.kz": ["203.0.113.10"]}
    monkeypatch.setattr(panel_mod, "resolve", lambda d, timeout=3.0: answers.get(d, []))
    p = e.panel
    assert p.submit("inside.kz", "wordpress", "start", "@x", "")[1].startswith("Домен указывает на внутренний")
    assert "уже указывает на сервер защиты" in p.submit("ours.kz", "wordpress", "start", "@x", "")[1]
    assert "не найден" in p.submit("ghost.kz", "wordpress", "start", "@x", "")[1]
    assert "уже под защитой" in p.submit("shop.kz", "wordpress", "start", "@x", "")[1]
    req, why = p.submit("https://New.kz/", "bitrix", "business", "@new", "ТОО Новый", visitor="198.51.100.1")
    assert why == "" and req["origin"] == "185.22.67.20" and e.site("new.kz") is None   # waits for the owner
    assert "уже есть" in p.submit("new.kz", "bitrix", "business", "@new", "", visitor="198.51.100.1")[1]
    status, body = get(port, "panel.shield.kz", f"/_aegis/connect/{req['token']}")
    assert status == 200 and "Заявка у нас".encode() in body
    assert "добавлен" in p.approve("new.kz")
    site = e.site("www.new.kz")
    assert site.origin == "https://185.22.67.20" and site.cms == "bitrix" and site.learning()
    assert e.clients.get("ТОО Новый").plan == "business"
    status, body = get(port, "panel.shield.kz", f"/_aegis/connect/{req['token']}")
    assert "Поменяйте A-запись".encode() in body and "203.0.113.10".encode() in body and b"/_aegis/c/" in body
    answers["new.kz"] = ["203.0.113.10"]
    assert "DNS настроен".encode() in get(port, "panel.shield.kz", f"/_aegis/connect/{req['token']}")[1]
    assert "уже одобрена" in p.approve("new.kz")


def test_connection_form_round_trip_and_limits(edge, monkeypatch):
    e, port = edge
    monkeypatch.setattr(panel_mod, "resolve", lambda d, timeout=3.0: ["185.22.67.30"])
    status, body = get(port, "panel.shield.kz", "/")
    assert status == 303
    status, body = get(port, "panel.shield.kz", "/_aegis/connect")
    assert status == 200 and "Подключить защиту".encode() in body
    form = "domain=form.kz&cms=wordpress&plan=start&contact=%40me&name=%D0%98%D0%9F"
    status, body = get(port, "panel.shield.kz", "/_aegis/connect", "POST", {
        "Content-Type": "application/x-www-form-urlencoded", "Content-Length": str(len(form))}, form)
    assert status == 303
    assert get(port, "shop.kz", "/_aegis/connect")[0] == 404              # never on a client's domain
    for i in range(6):
        _, why = e.panel.submit(f"spam{i}.kz", "wordpress", "start", "@s", "", visitor="198.51.100.99")
    assert "Слишком много заявок" in why


def test_signup_off_hides_the_page(tmp_path):
    Settings(panel_host="panel.shield.kz").save(tmp_path / "settings.json")
    e = Edge(tmp_path)
    seen = {}
    out = e.panel({"PATH_INFO": "/_aegis/connect", "HTTP_HOST": "panel.shield.kz", "REQUEST_METHOD": "GET"},
                  lambda status, headers: seen.setdefault("status", status))
    assert seen["status"].startswith("404") and out


# ------------------------------------------------------------- telegram --
@pytest.fixture
def bot_edge(tmp_path, shop, telegram):  # noqa: F811
    Settings(telegram_token="TEST:TOKEN", owner_chats=[111], panel_host="panel.shield.kz",
             signup="approve").save(tmp_path / "settings.json")
    Registry(tmp_path / "sites.json").add(Site("shop.kz", shop, "wordpress", client="ИП Ромашка", chats=[222]),
                                          learn_days=0)
    e = Edge(tmp_path, telegram_api=telegram)
    e.bot.poll_timeout = 0
    servers = e.start(free_port())
    yield e
    e.stop()
    for srv in servers:
        srv.shutdown()


def test_bot_gives_cabinet_links_and_joins_chats(bot_edge):
    e = bot_edge
    bot = e.bot
    text = bot.handle(222, "/cabinet")
    client = e.clients.get("ИП Ромашка")
    assert f"https://panel.shield.kz/_aegis/c/{client.token}" in text
    assert bot.handle(333, "/cabinet shop.kz") is None                  # strangers get nothing
    assert "не подошла" in bot.handle(444, "/start c_" + "0" * 20)
    assert "получает тревоги" in bot.handle(444, f"/start c_{client.link_code}")
    assert 444 in e.registry.get("shop.kz").chats


def test_owner_commands_for_payments_and_signups(bot_edge, monkeypatch):
    e = bot_edge
    bot = e.bot
    assert bot.handle(222, "/paid shop.kz") is None and bot.handle(222, "/approve x.kz") is None
    assert "оплачено до" in bot.handle(111, "/paid shop.kz 3")
    assert e.clients.get("ИП Ромашка").paid_until
    monkeypatch.setattr(panel_mod, "resolve", lambda d, timeout=3.0: ["185.22.67.40"])
    e.panel.submit("fresh.kz", "generic", "start", "@f", "")
    assert wait_for(lambda: any("/approve fresh.kz" in m["text"] for m in messages(111)))
    assert "fresh.kz" in bot.handle(111, "/signups")
    assert "отклонена" in bot.handle(111, "/reject fresh.kz") and "Новых заявок нет" in bot.handle(111, "/signups")


def test_payment_reminders_once_a_day(bot_edge):
    e = bot_edge
    e.clients.ensure("ИП Ромашка")
    e.clients.update("ИП Ромашка", paid_until="2026-12-10")
    assert e.remind_payments(date(2026, 12, 7)) == 1                    # three days left: the client hears
    assert e.remind_payments(date(2026, 12, 7)) == 0                    # a restart the same day: nothing again
    assert e.remind_payments(date(2026, 12, 8)) == 0                    # two days left: no reminder that day
    assert e.remind_payments(date(2026, 12, 17)) == 1                   # a week overdue: the owner hears
    assert wait_for(lambda: len(messages()) >= 2)
    assert "осталось 3 дн." in messages(222)[0]["text"] and "просрочена на 7" in messages(111)[0]["text"]


# ------------------------------------------------------------------ cli --
def test_cli_clients_and_seller(tmp_path, capsys):
    home = str(tmp_path / "edge")
    assert main(["edge", "--home", home, "init", "--panel-host", "panel.shield.kz", "--signup", "approve"]) == 0
    assert main(["edge", "--home", home, "add", "shop.kz", "--origin", "198.51.100.7", "--client", "ИП Ромашка"]) == 0
    capsys.readouterr()
    assert main(["edge", "--home", home, "client", "pay", "shop.kz", "--months", "2"]) == 0
    out = capsys.readouterr().out
    assert "ИП Ромашка" in out and "оплачено до" in out and "https://panel.shield.kz/_aegis/c/" in out
    assert main(["edge", "--home", home, "seller", "--name", "ИП Койлыбай", "--iin", "000000000000"]) == 0
    capsys.readouterr()
    assert main(["edge", "--home", home, "client", "invoice", "ИП Ромашка", "--month", "2026-12"]) == 0
    assert "ИП Койлыбай" in capsys.readouterr().out
    assert main(["edge", "--home", home, "client", "list"]) == 0
    assert "ИП Ромашка" in capsys.readouterr().out
    assert main(["edge", "--home", home, "client", "link", "nobody"]) == 2
