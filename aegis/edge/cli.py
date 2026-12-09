"""`aegis edge ...`: run the protection service for client sites.

    aegis edge init --telegram-token ... --owner-chat 123 --server-ip 203.0.113.10
    aegis edge add shop.kz --origin 198.51.100.7 --cms wordpress --client "ИП Ромашка"
    aegis edge origin-test shop.kz        # before the client changes DNS
    aegis edge connector shop.kz          # PHP file for the site: only Aegis may reach it
    aegis edge serve                      # behind Caddy (deploy/)
    aegis edge report shop.kz --month 2026-11
    aegis edge client link "ИП Ромашка"   # the client's cabinet: every site, events, reports, payment
    aegis edge client pay "ИП Ромашка" --months 3
    aegis edge client invoice "ИП Ромашка" --month 2026-12 > invoice.html
    aegis edge seller --name "ИП Койлыбай" --iin ... --iban KZ... --bank ... --bik ...
"""
from __future__ import annotations

import os
import re
import ssl
import sys
import time
from datetime import date
from pathlib import Path

DEFAULT_HOME = os.environ.get("AEGIS_HOME", "/var/lib/aegis")

CADDYFILE = """# Caddy in front of Aegis Edge: HTTPS certificates for every client domain, on demand.
# A certificate is requested only for domains Aegis knows (the `ask` check), so nobody can make
# this server fetch certificates for random names.
{{
	email {email}
	on_demand_tls {{
		ask http://{aegis}/_aegis/tls-ask
	}}
	servers {{
		timeouts {{
			read_header 10s
			read_body 120s
			idle 2m
		}}{trusted}
	}}
}}

https:// {{
	tls {{
		on_demand
	}}
	encode zstd gzip
	reverse_proxy {aegis} {{
		header_up X-Forwarded-Proto {{scheme}}
		transport http {{
			read_timeout 75s
		}}
	}}
}}

http:// {{
	redir https://{{host}}{{uri}} permanent
}}
"""


def register(sub) -> None:
    edge = sub.add_parser("edge", help="protect client sites from one server (managed service)")
    edge.add_argument("--home", default=DEFAULT_HOME, help=f"data folder (default {DEFAULT_HOME}, or $AEGIS_HOME)")
    edge.set_defaults(func=run)
    cmds = edge.add_subparsers(dest="edge_command", required=True)

    i = cmds.add_parser("init", help="create the data folder and settings")
    i.add_argument("--telegram-token", default=os.environ.get("AEGIS_TELEGRAM_TOKEN", ""),
                   help="from @BotFather (or $AEGIS_TELEGRAM_TOKEN, which keeps it out of the shell history)")
    i.add_argument("--owner-chat", type=int, action="append", default=[])
    i.add_argument("--server-ip", default="")
    i.add_argument("--contact", default="", help="shown to clients in reports (@telegram or phone)")
    i.add_argument("--brand", default="Aegis Щит")
    i.add_argument("--edge-domain", default="", help="your zone for client CNAMEs and failover (e.g. shield.kz)")
    i.add_argument("--panel-host", default="", help="clients' cabinet and connection page (e.g. panel.shield.kz)")
    i.add_argument("--signup", default="", choices=["", "off", "approve", "auto"],
                   help="self-service connection page: approve = you confirm each request in Telegram")
    i.add_argument("--bot-username", default="", help="the Telegram bot's @name, for links in the cabinet")
    i.add_argument("--landing-host", default="", help="your website, served by this server (e.g. shield.kz)")
    i.add_argument("--site-origin", action="append", default=[],
                   help="another address of your website allowed to call /api/check (e.g. https://you.github.io)")

    a = cmds.add_parser("add", help="protect a site")
    a.add_argument("domain")
    a.add_argument("--origin", required=True, help="the site's real server: IP or https://IP")
    a.add_argument("--cms", default="generic", choices=["generic", "wordpress", "bitrix", "opencart"])
    a.add_argument("--alias", action="append", default=[], help="other names (www. is added automatically)")
    a.add_argument("--no-www", action="store_true", help="do not add www.<domain>")
    a.add_argument("--client", default="")
    a.add_argument("--plan", default="start", choices=["start", "business", "studio"])
    a.add_argument("--chat", type=int, action="append", default=[], help="client's Telegram chat id")
    a.add_argument("--learn-days", type=int, default=7, help="record only for this many days (0 = block now)")
    a.add_argument("--no-verify", action="store_true", help="origin has a self-signed certificate")
    a.add_argument("--rate-limit", type=int, default=300)
    a.add_argument("--login-limit", type=int, default=10)
    a.add_argument("--no-harden", action="store_true",
                   help="do not add missing security headers (a site whose pages are embedded on other domains)")

    cmds.add_parser("list", help="list protected sites")
    for name, text in (("remove", "stop protecting a site"), ("pause", "stop blocking (keep recording)"),
                       ("resume", "block attacks now (also ends the learning period)"), ("origin-test", "check the origin before DNS moves")):
        c = cmds.add_parser(name, help=text)
        c.add_argument("domain")
    ak = cmds.add_parser("agent-key", help="a key for the agent on a client's own server (shown once)")
    ak.add_argument("domain")
    s = cmds.add_parser("serve", help="run the edge server")
    s.add_argument("--port", type=int, default=8080)
    s.add_argument("--host", default="127.0.0.1", help="0.0.0.0 inside Docker")
    r = cmds.add_parser("report", help="monthly PDF report for a client")
    r.add_argument("domain")
    r.add_argument("--month", default=date.today().strftime("%Y-%m"))
    r.add_argument("--output", default=None)
    k = cmds.add_parser("connector", help="PHP file for the site's server: origin lock, real IP, editor pass")
    k.add_argument("domain")
    k.add_argument("--verify", action="store_true", help="check the installed connector and start relying on it")
    k.add_argument("--mode", default="enforce", choices=["enforce", "report", "off"],
                   help="enforce: refuse requests that bypass Aegis (default); report: only mark them")
    k.add_argument("--output", default=None, help="folder for the file(s) (default: current folder)")
    cmds.add_parser("failover-export", help="config for the failover watchdog (contains site secrets)")
    w = cmds.add_parser("watchdog", help="run on a second machine: switch sites to their servers if Aegis dies")
    w.add_argument("--config", required=True, help="from `aegis edge failover-export`, with your DNS provider filled in")
    w.add_argument("--once", action="store_true", help="one check, for cron or testing")
    cf = cmds.add_parser("cloudflare", help="Cloudflare in front of Aegis: DDoS absorption and CDN for free")
    cf.add_argument("action", choices=["on", "off", "refresh", "status"],
                    help="on/off: find visitors behind Cloudflare; refresh: download its current IP ranges")
    cf.add_argument("--only", metavar="DOMAIN", action="append", default=[],
                    help="with on: refuse requests to this site that skip Cloudflare (repeatable)")
    cf.add_argument("--allow-direct", metavar="DOMAIN", action="append", default=[],
                    help="accept direct requests to this site again")
    cf.add_argument("--firewall", action="store_true",
                    help="print ufw commands that open 80/443 to Cloudflare's networks only")
    ti = cmds.add_parser("intel", help="public blocklists of criminal networks (Spamhaus DROP, FireHOL)")
    ti.add_argument("action", choices=["refresh", "status"])
    ti.add_argument("--enable", action="append", default=[], help="feed to use: spamhaus-drop, firehol-level1")
    ti.add_argument("--disable", action="append", default=[], help="feed to stop using")
    cl = cmds.add_parser("client", help="clients: cabinet links, payments, invoices")
    cl.add_argument("action", choices=["list", "add", "link", "new-link", "pay", "invoice", "set"])
    cl.add_argument("name", nargs="?", default="", help='client name as in `edge add --client` ("ИП Ромашка") or a domain')
    cl.add_argument("--plan", choices=["start", "business", "studio"])
    cl.add_argument("--price", type=int, help="тенге в месяц за всё (по умолчанию по тарифу)")
    cl.add_argument("--paid-until", help="YYYY-MM-DD")
    cl.add_argument("--months", type=int, default=1, help="with pay: how many months were paid")
    cl.add_argument("--month", default=date.today().strftime("%Y-%m"), help="with invoice: YYYY-MM")
    cl.add_argument("--contact", help="@telegram or phone")
    cl.add_argument("--bin", help="БИН/ИИН клиента для счёта")
    se = cmds.add_parser("seller", help="your details printed on invoices")
    for key in ("name", "iin", "iban", "bank", "bik", "kbe", "address", "phone"):
        se.add_argument(f"--{key}")
    se.add_argument("--payment-note", help='how to pay, e.g. "Kaspi Gold по номеру +7 ..."')
    c = cmds.add_parser("caddyfile", help="print the Caddy config for HTTPS on demand")
    c.add_argument("--email", required=True, help="for Let's Encrypt")
    c.add_argument("--aegis", default="aegis:8080", help="where Caddy reaches Aegis (127.0.0.1:8080 without Docker)")
    c.add_argument("--cloudflare", action="store_true", help="Cloudflare proxies in front (also on with `edge cloudflare on`)")


def agent_key(args, home: Path, registry) -> int:
    from types import SimpleNamespace

    from .agents import Agents
    from .server import Settings
    site = registry.get(args.domain)
    if site is None:
        print(f"aegis edge: нет такого сайта: {args.domain}", file=sys.stderr)
        return 2
    key = Agents(SimpleNamespace(home=home, site=registry.get)).issue(site.domain)
    edge = Settings.load(home / "settings.json").panel_host or site.domain
    print(f"Ключ агента для {site.domain} (показан один раз; новый ключ отменяет старый):\n  {key}\n")
    print("На сервере сайта (нужны SSH, Python 3.10+ и PHP в командной строке):")
    print('  pip install "git+https://github.com/facei7505-droid/Aegis.git"')
    print(f"  export AEGIS_AGENT_KEY='{key}'")
    print(f"  sudo -E aegis agent init --edge https://{edge} --root /var/www/html   # папка сайта")
    print("  sudo aegis agent run                                                # первый проход")
    print("  echo '*/5 * * * * root aegis agent run >> /var/log/aegis-agent.log 2>&1' | sudo tee /etc/cron.d/aegis-agent")
    print("\nОтчёты придут в Telegram; /code " + site.domain + " — что найдено, /fix — применить исправление.")
    return 0


def run(args) -> int:
    from .server import Edge, Settings
    from .sites import Registry, Site

    home = Path(args.home)
    registry = Registry(home / "sites.json")
    cmd = args.edge_command

    if cmd == "init":
        home.mkdir(parents=True, exist_ok=True)
        (home / "logs").mkdir(exist_ok=True)
        (home / "stats").mkdir(exist_ok=True)
        settings = Settings.load(home / "settings.json")
        for key in ("telegram_token", "server_ip", "contact", "brand", "edge_domain", "panel_host", "signup",
                    "bot_username", "landing_host"):
            value = getattr(args, key)
            if value:
                setattr(settings, key, value)
        settings.owner_chats = sorted(set(settings.owner_chats) | set(args.owner_chat))
        settings.site_origins = list(dict.fromkeys([*settings.site_origins, *(o.rstrip("/") for o in args.site_origin)]))
        settings.save(home / "settings.json")
        if not registry.path.exists():
            registry.save([])
        print(f"Aegis Edge: {home}")
        print("  settings.json  " + ("Telegram подключён" if settings.telegram_token else
                                     "без Telegram (добавьте --telegram-token от @BotFather)"))
        if settings.landing_host:
            print(f"  сайт компании  https://{settings.landing_host} (A-записи {settings.landing_host} и "
                  f"www.{settings.landing_host} → {settings.server_ip or 'IP этого сервера'}); проверка и заявки — /api/")
        print("Дальше: aegis edge add shop.kz --origin <IP сервера сайта> --cms wordpress")
        return 0

    if cmd == "add":
        try:
            aliases = list(args.alias)
            bare = re.sub(r"^www\.", "", args.domain.lower())
            if not args.no_www and not args.domain.lower().startswith("www."):
                aliases.append(f"www.{bare}")
            site = Site(args.domain, args.origin, cms=args.cms, aliases=aliases, client=args.client, plan=args.plan,
                        chats=args.chat, tls_verify=not args.no_verify, rate_limit=args.rate_limit,
                        login_limit=args.login_limit, harden=not args.no_harden)
            site = registry.add(site, learn_days=args.learn_days)
        except ValueError as exc:
            print(f"aegis edge: {exc}", file=sys.stderr)
            return 2
        settings = Settings.load(home / "settings.json")
        ip = settings.server_ip or "<IP этого сервера>"
        print(f"{site.domain}: добавлен ({site.cms}), {site.status_ru()}")
        print("\nПроверьте origin до смены DNS:  aegis edge origin-test " + site.domain)
        if settings.edge_domain:
            from .watchdog import label as failover_label
            target = f"{failover_label(site.domain)}.{settings.edge_domain}"
            print(f"\nВам — в своей зоне {settings.edge_domain} (TTL 60):  A  {failover_label(site.domain)}  →  {ip}")
            print("\nКлиенту — изменить DNS (у регистратора или хостинга):")
            for host in site.hosts():
                name = "@" if host == site.domain else host[: -len(site.domain) - 1]
                if name == "@":
                    print(f"  @       →  {target}  (ALIAS/ANAME, если регистратор умеет; иначе A @ → {ip},"
                          " но тогда корень без аварийного переключения)")
                else:
                    print(f"  CNAME {name:<6} →  {target}")
            print("  (AAAA-записи для этих имён удалить)")
        else:
            print("\nКлиенту — изменить DNS (у регистратора или хостинга):")
            for host in site.hosts():
                name = "@" if host == site.domain else host[: -len(site.domain) - 1]
                print(f"  A  {name:<6} →  {ip}")
            print("  (AAAA-записи для этих имён удалить; TTL можно поставить 300)")
            print("  Совет: aegis edge init --edge-domain <ваш домен> даёт CNAME и аварийное переключение.")
        return 0

    if cmd == "list":
        sites = registry.load()
        if not sites:
            print("Сайтов пока нет: aegis edge add shop.kz --origin <IP>")
            return 0
        for s in sites:
            print(f"{s.domain:<32} {s.cms:<10} {s.status_ru():<48} {s.client}")
        return 0

    if cmd in ("remove", "pause", "resume"):
        try:
            if cmd == "remove":
                site = registry.remove(args.domain)
                print(f"{site.domain}: больше не защищается. Верните DNS клиента на {site.origin}.")
            else:
                changes = {"mode": "monitor"} if cmd == "pause" else {"mode": "block", "learn_until": ""}
                site = registry.update(args.domain, **changes)  # resume = block now, learning or not
                print(f"{site.domain}: {site.status_ru()}")
        except (KeyError, ValueError) as exc:
            print(f"aegis edge: {exc.args[0] if exc.args else exc}", file=sys.stderr)
            return 2
        return 0

    if cmd == "cloudflare":
        return cloudflare_command(args, home, registry)

    if cmd == "intel":
        return intel_command(args, home)

    if cmd == "agent-key":
        return agent_key(args, home, registry)

    if cmd == "origin-test":
        site = registry.get(args.domain)
        if site is None:
            print(f"aegis edge: нет такого сайта: {args.domain}", file=sys.stderr)
            return 2
        return origin_test(site)

    if cmd == "serve":
        edge = Edge(home)
        edge.start(args.port, args.host)
        from ..shield import libinjection
        print(f"Aegis Edge: {len(edge.sites)} сайт(ов), http://{args.host}:{args.port}"
              + (", Telegram включён" if edge.bot else "")
              + (", libinjection включён" if libinjection.available() else
                 ", только сигнатуры (aegis build-engine добавит libinjection)"), flush=True)
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            edge.stop()
        return 0

    if cmd == "report":
        site = registry.get(args.domain)
        if site is None:
            print(f"aegis edge: нет такого сайта: {args.domain}", file=sys.stderr)
            return 2
        from .report import build_report
        edge_like = _Offline(home)
        try:
            pdf = build_report(edge_like, site, args.month)
        except ValueError as exc:
            print(f"aegis edge: {exc}", file=sys.stderr)
            return 2
        out = Path(args.output or f"aegis-{site.domain}-{args.month}.pdf")
        out.write_bytes(pdf)
        print(f"{out} ({len(pdf) // 1024} КБ)")
        return 0

    if cmd == "connector":
        return connector_command(registry, home, args)

    if cmd == "failover-export":
        import json as _json
        settings = Settings.load(home / "settings.json")
        if not settings.edge_domain or not settings.server_ip:
            print("aegis edge: сначала aegis edge init --edge-domain <зона> --server-ip <IP>", file=sys.stderr)
            return 2
        export = {
            "server": f"https://{settings.server_ip}", "edge_domain": settings.edge_domain,
            "interval": 30, "fail_after": 3, "recover_after": 5,
            "dns": {"provider": "cloudflare", "zone_id": "<zone id>", "token": "<API token: Zone.DNS:Edit>"},
            "telegram": {"token": settings.telegram_token, "chats": settings.owner_chats},
            "sites": [{"domain": s.domain, "origin": s.origin, "secret": s.secret, "tls_verify": s.tls_verify}
                      for s in registry.load()],
        }
        print(_json.dumps(export, ensure_ascii=False, indent=1))
        return 0

    if cmd == "watchdog":
        import json as _json
        from .watchdog import from_config
        dog = from_config(_json.loads(Path(args.config).read_text(encoding="utf-8")))
        print(f"watchdog: {len(dog.sites)} сайт(ов), Aegis {dog.server}, зона {dog.edge_domain}", flush=True)
        if args.once:
            print(dog.tick())
            return 0
        try:
            dog.run()
        except KeyboardInterrupt:
            pass
        return 0

    if cmd == "client":
        return client_command(args, home, registry)

    if cmd == "seller":
        settings = Settings.load(home / "settings.json")
        changed = {k: getattr(args, k) for k in ("name", "iin", "iban", "bank", "bik", "kbe", "address", "phone")
                   if getattr(args, k) is not None}
        settings.seller = {**settings.seller, **changed}
        if args.payment_note is not None:
            settings.payment_note = args.payment_note
        settings.save(home / "settings.json")
        from .clients import SELLER_FIELDS
        for key, label in SELLER_FIELDS.items():
            print(f"{label:<12} {settings.seller.get(key, '') or '—'}")
        print(f"{'Оплата':<12} {settings.payment_note or '—'}")
        return 0

    if cmd == "caddyfile":
        from ..shield.cdn import cloudflare_ranges
        from .server import Settings
        trusted = ""
        if args.cloudflare or Settings.load(home / "settings.json").cloudflare:
            # Behind Cloudflare, Caddy must keep the visitor address Cloudflare wrote in X-Forwarded-For (by
            # default it replaces the header for clients it does not trust), so Aegis can find the visitor.
            trusted = "\n\t\t# Cloudflare's networks: keep the X-Forwarded-For they send\n\t\ttrusted_proxies static " + \
                      " ".join(cloudflare_ranges(home))
        print(CADDYFILE.format(email=args.email, aegis=args.aegis, trusted=trusted), end="")
        return 0
    return 2


def client_command(args, home: Path, registry) -> int:
    from .clients import ClientBook, billing_ru, client_name, invoice_html, monthly_price, money, sites_of
    from .server import Settings
    book, settings, sites = ClientBook(home / "clients.json"), Settings.load(home / "settings.json"), registry.load()
    if args.action == "list":
        names = sorted({client_name(s) for s in sites} | set(book.load()), key=str.lower)
        for name in names:
            client = book.get(name)
            mine = sites_of(sites, name)
            bill = billing_ru(client) if client else "оплата не подключена"
            price = money(monthly_price(client, len(mine))) if client else "—"
            print(f"{name:<28} {len(mine):>2} сайт(ов)  {price:>12}  {bill}")
        return 0
    if not args.name:
        print("aegis edge client: укажите клиента (имя или домен)", file=sys.stderr)
        return 2
    site = next((s for s in sites if args.name.lower() in s.hosts()), None)
    name = client_name(site) if site else args.name
    if args.action != "add" and book.get(name) is None and not sites_of(sites, name):
        print(f"aegis edge client: нет такого клиента: {name}", file=sys.stderr)
        return 2
    fields = {k: getattr(args, k) for k in ("plan", "price", "paid_until", "contact", "bin") if getattr(args, k) is not None}
    try:
        client = book.ensure(name, plan=fields.get("plan") or (site.plan if site else "start"))
        if args.action in ("add", "set") and fields:
            client = book.update(name, **fields)
        if args.action == "pay":
            client = book.pay(name, args.months)
        if args.action == "new-link":
            client = book.new_token(name)
    except (ValueError, KeyError) as exc:
        print(f"aegis edge client: {exc}", file=sys.stderr)
        return 2
    mine = sites_of(sites, name)
    if args.action == "invoice":
        print(invoice_html(client, mine, args.month, settings.seller, settings.payment_note), end="")
        return 0
    host = settings.panel_host or (mine[0].domain if mine else "<домен>")
    print(f"{client.name}: {len(mine)} сайт(ов), тариф {client.plan}, {money(monthly_price(client, len(mine)))}/мес, "
          f"{billing_ru(client)}")
    print(f"Кабинет: https://{host}/_aegis/c/{client.token}")
    if args.action == "new-link":
        print("Старая ссылка больше не работает.")
    return 0


class _Offline:
    """Enough of an Edge for building reports from the files on disk."""

    def __init__(self, home: Path):
        from .server import Settings
        from .stats import Stats
        self.settings = Settings.load(home / "settings.json")
        self.stats = Stats(home / "stats")


def connector_command(registry, home: Path, args) -> int:
    from . import connector
    from ..shield.signing import new_secret
    from .server import Settings

    site = registry.get(args.domain)
    if site is None:
        print(f"aegis edge: нет такого сайта: {args.domain}", file=sys.stderr)
        return 2
    if not site.secret:  # sites added before v1.4
        site = registry.update(site.domain, secret=new_secret())

    if args.verify:
        check = connector.verify(site)
        if check.error:
            print(f"  ✗ сервер сайта не отвечает: {check.error}")
            return 1
        if check.signed_answer == "bad-signature":
            print("  ✗ коннектор стоит, но секрет не совпадает: перезалейте файл из `aegis edge connector "
                  f"{site.domain}` (или часы сервера сайта сильно спешат/отстают)")
            return 1
        if not check.installed:
            print(f"  ✗ коннектор не найден (ответ сайта {check.signed_status}). Проверьте, что файл подключён.")
            return 1
        print(f"  ✓ коннектор отвечает на подписанные запросы Aegis ({check.signed_status})")
        if check.enforced:
            print("  ✓ запросы в обход Aegis получают 403: прямой IP сервера больше не лазейка")
        else:
            print(f"  ! запросы в обход Aegis пока пропускаются (ответ {check.unsigned_status}). Причины:\n"
                  "    • коннектор в режиме report (перевыпустите файл с --mode enforce);\n"
                  "    • перед PHP на том же сервере стоит nginx или другой прокси, и сайт видит всех посетителей\n"
                  "      как 127.0.0.1: перед подключением коннектора добавьте define('AEGIS_TRUST_LOCAL', false);")
        if not site.connector:
            registry.update(site.domain, connector=True)
        if site.cms == "wordpress":
            print("  ✓ редакторы теперь узнаются по подписанному пропуску, поддельная cookie входа не поможет")
        return 0

    files = connector.render(site.cms, site.secret, args.mode)
    folder = Path(args.output or ".")
    folder.mkdir(parents=True, exist_ok=True)
    for name, source in files:
        out = folder / name
        out.write_text(source, encoding="utf-8")
        try:
            out.chmod(0o640)
        except OSError:
            pass
        print(f"{out}: коннектор для {site.domain} ({site.cms}, режим {args.mode})")
    name = files[0][0]
    print("В файле секрет этого сайта: передавайте его клиенту лично, не в общий чат.\n")
    print(connector.INSTALL.get(site.cms, connector.INSTALL["generic"]).format(name=name, domain=site.domain))
    print()
    print(connector.firewall_rules(Settings.load(home / "settings.json").server_ip))
    return 0


def origin_test(site) -> int:
    """Fetch the home page from the origin the way Aegis will: Host and SNI = the site name."""
    import http.client

    from ..proxy import Origin, _TLSConnection

    origin = Origin(site.origin, preserve_host=True, tls_verify=site.tls_verify)
    print(f"{site.domain} → {origin.scheme}://{origin.host}:{origin.port}")
    try:
        if origin.scheme == "https":
            ctx = ssl.create_default_context()
            if not site.tls_verify:
                ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            conn = _TLSConnection(origin.host, origin.port, site.domain, ctx, 15)
        else:
            conn = http.client.HTTPConnection(origin.host, origin.port, timeout=15)
        t0 = time.time()
        conn.request("GET", "/", headers={"Host": site.domain, "User-Agent": "AegisEdge-origin-test/1.0",
                                          "Accept": "text/html"})
        resp = conn.getresponse()
        body = resp.read(200_000)
        ms = (time.time() - t0) * 1000
    except ssl.SSLCertVerificationError as exc:
        print(f"  ✗ сертификат origin не подходит для {site.domain}: {exc.verify_message}")
        print("    Если у сайта самоподписанный сертификат: aegis edge remove и add с --no-verify")
        return 1
    except (OSError, http.client.HTTPException) as exc:
        print(f"  ✗ origin не отвечает: {exc}")
        return 1
    title = re.search(rb"<title[^>]*>(.*?)</title>", body, re.S | re.I)
    print(f"  ✓ {resp.status} {resp.reason} за {ms:.0f} мс")
    if title:
        print(f"  заголовок страницы: {title.group(1).decode('utf-8', 'replace').strip()[:100]}")
    if resp.status in (301, 302, 307, 308):
        print(f"  редирект на {resp.getheader('Location')} — это нормально, если ведёт на тот же домен")
    if resp.status >= 500:
        print("  ✗ origin отвечает ошибкой — DNS пока не переключайте")
        return 1
    print("Можно переключать DNS.")
    return 0


CLOUDFLARE_STEPS = """Схема «Cloudflare + Aegis»: Cloudflare бесплатно гасит DDoS и раздаёт статику, Aegis защищает сам сайт.
  1. Клиент переносит DNS домена в Cloudflare (бесплатный тариф) или вы ведёте его у себя.
  2. Запись домена в Cloudflare: CNAME (или A) на ваш сервер Aegis, оранжевое облако включено.
  3. SSL/TLS в Cloudflare: режим «Full (strict)». Caddy на сервере Aegis выпустит свой сертификат сам.
  4. Если сайт за Cloudflare целиком: aegis edge cloudflare on --only {example}
     тогда запросы мимо Cloudflare (на IP Aegis напрямую) получат 403 и не съедят ресурсы.
  5. Раз в месяц: aegis edge cloudflare refresh (Cloudflare изредка добавляет сети)."""


def firewall_rules(ranges) -> str:
    """Commands that open the web ports to Cloudflare's networks only, so a flood cannot be aimed at the
    server's own IP. SSH and every other port keep their rules.

    Ports Docker publishes (deploy/docker-compose.yml) skip ufw entirely: those need the DOCKER-USER chain."""
    v4 = [n for n in ranges if ":" not in n]
    v6 = [n for n in ranges if ":" in n]
    lines = ["# SSH не трогаем. Проверьте, что сайты открываются через Cloudflare, прежде чем закрывать сессию.", "",
             "# Caddy в Docker (deploy/docker-compose.yml): Docker обходит ufw, правила идут в цепочку DOCKER-USER.",
             "iptables -I DOCKER-USER -p tcp -m multiport --dports 80,443 -j DROP",
             "iptables -I DOCKER-USER -p udp --dport 443 -j DROP"]
    lines += [f"iptables -I DOCKER-USER -s {net} -p tcp -m multiport --dports 80,443 -j ACCEPT" for net in v4]
    lines += ["ip6tables -I DOCKER-USER -p tcp -m multiport --dports 80,443 -j DROP"]
    lines += [f"ip6tables -I DOCKER-USER -s {net} -p tcp -m multiport --dports 80,443 -j ACCEPT" for net in v6]
    lines += ["# после перезагрузки правила пропадут: apt install iptables-persistent && netfilter-persistent save", "",
              "# Caddy без Docker: ufw."]
    lines += [f"ufw allow proto tcp from {net} to any port 80,443" for net in ranges]
    lines += ["ufw deny proto tcp to any port 80,443", "ufw deny proto udp to any port 443", "ufw reload"]
    return "\n".join(lines)


def cloudflare_command(args, home: Path, registry) -> int:
    from ..shield.cdn import cloudflare_ranges, refresh_cloudflare
    from .server import Settings

    settings_path = home / "settings.json"
    settings = Settings.load(settings_path)
    if args.action == "refresh":
        try:
            ranges = refresh_cloudflare(home)
        except Exception as exc:  # network, odd answer: keep what we have
            print(f"aegis edge: не удалось обновить сети Cloudflare ({exc}); остаётся прежний список", file=sys.stderr)
            return 1
        print(f"Сети Cloudflare обновлены: {len(ranges)}. Edge подхватит их при следующей перезагрузке списка сайтов.")
        return 0
    if args.action in ("on", "off"):
        settings.cloudflare = args.action == "on"
        settings.save(settings_path)
    try:
        for domain in args.only:
            registry.update(domain, cloudflare_only=True)
        for domain in args.allow_direct:
            registry.update(domain, cloudflare_only=False)
    except (KeyError, ValueError) as exc:
        print(f"aegis edge: {exc.args[0] if exc.args else exc}", file=sys.stderr)
        return 2
    if args.firewall:
        print(firewall_rules(cloudflare_ranges(home)))
        return 0
    only = [s.domain for s in registry.load() if s.cloudflare_only]
    state = "включён" if settings.cloudflare else "выключен"
    print(f"Режим Cloudflare {state}; сетей в списке: {len(cloudflare_ranges(home))}.")
    if settings.cloudflare:
        print("Только через Cloudflare: " + (", ".join(only) if only else "ни один сайт (прямые запросы тоже принимаются)"))
        if args.action == "on":
            print(CLOUDFLARE_STEPS.format(example=only[0] if only else "shop.kz"))
    elif only:
        print("Внимание: у сайтов " + ", ".join(only) + " стоит «только через Cloudflare», но режим выключен: "
              "это правило сейчас не действует.")
    return 0


def intel_command(args, home: Path) -> int:
    from ..shield.intel import FEEDS, Blocklist, refresh
    from .server import Settings

    settings_path = home / "settings.json"
    settings = Settings.load(settings_path)
    unknown = [n for n in args.enable + args.disable if n not in FEEDS]
    if unknown:
        print(f"aegis edge: нет такого списка: {', '.join(unknown)} (есть: {', '.join(FEEDS)})", file=sys.stderr)
        return 2
    if args.enable or args.disable:
        names = [n for n in settings.intel if n not in args.disable]
        names += [n for n in args.enable if n not in names]
        settings.intel = names
        settings.save(settings_path)
    if args.action == "refresh":
        for name, outcome in refresh(home, settings.intel).items():
            print(f"  {name}: " + (f"{outcome} сетей" if isinstance(outcome, int) else f"не обновлён ({outcome})"))
    blocklist = Blocklist.load(home, settings.intel)
    print(f"Списки: {', '.join(settings.intel) or 'выключены'}; диапазонов в работе: {len(blocklist)}"
          + "".join(f"\n  {name}: {count} сетей" for name, count in blocklist.sources.items()))
    for name in settings.intel:
        print(f"  источник: {FEEDS[name].credit}")
    return 0
