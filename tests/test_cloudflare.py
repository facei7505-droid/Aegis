"""Aegis behind Cloudflare: the visitor is found past Cloudflare's edge, and nobody can pose as someone else."""
from __future__ import annotations

import json

import pytest

from aegis.cli import main as edge_main
from aegis.edge.sites import Registry, Site
from aegis.shield.cdn import CLOUDFLARE, cloudflare_ranges
from aegis.shield.core import ShieldConfig, ShieldCore

CF_EDGE = "172.64.33.4"          # inside 172.64.0.0/13
CADDY = "127.0.0.1"


def core(**options):
    return ShieldCore(ShieldConfig(trust_proxy=True, cdn_networks=CLOUDFLARE, **options))


@pytest.mark.parametrize("forwarded, visitor", [
    ("198.51.100.7, " + CF_EDGE, "198.51.100.7"),               # Cloudflare wrote the visitor, Caddy the edge
    ("6.6.6.6, 198.51.100.7, " + CF_EDGE, "198.51.100.7"),      # whatever the visitor prepended stays ignored
    ("104.16.0.5, 203.0.113.9", "203.0.113.9"),                 # direct, posing as a Cloudflare edge: no step
    ("203.0.113.9", "203.0.113.9"),                             # direct, no Cloudflare at all
    ("2001:db8::5, 2606:4700::1", "2001:db8::5"),               # IPv6 through Cloudflare
    ("garbage, " + CF_EDGE, CADDY),                             # nonsense: judge the connection
])
def test_visitor_behind_cloudflare(forwarded, visitor):
    assert core().client_ip(CADDY, forwarded) == visitor


def test_without_the_setting_cloudflare_is_the_visitor():
    plain = ShieldCore(ShieldConfig(trust_proxy=True))
    assert plain.client_ip(CADDY, "198.51.100.7, " + CF_EDGE) == CF_EDGE


def test_only_a_trusted_proxy_may_speak_for_visitors():
    assert core().client_ip("203.0.113.50", "198.51.100.7, " + CF_EDGE) == "203.0.113.50"


def test_via_cdn():
    c = core()
    assert c.via_cdn(CADDY, "198.51.100.7, " + CF_EDGE)
    assert not c.via_cdn(CADDY, "104.16.0.5, 203.0.113.9")       # a forged entry left of the real one
    assert not c.via_cdn(CADDY, None)
    assert not c.via_cdn("203.0.113.50", CF_EDGE)                 # not from our proxy at all


def test_gateway_refuses_requests_that_skip_cloudflare():
    from aegis.gateway import AppSpec, Gateway
    spec = AppSpec("shop", "http://127.0.0.1:9", ["shop.kz"], heal="off", preserve_host=True,
                   options={"trust_proxy": True, "cdn_networks": CLOUDFLARE, "require_cdn": True})
    gw = Gateway([spec])
    seen = {}

    def start_response(status, headers):
        seen["status"] = status
    environ = {"HTTP_HOST": "shop.kz", "PATH_INFO": "/", "REQUEST_METHOD": "GET", "REMOTE_ADDR": CADDY,
               "HTTP_X_FORWARDED_FOR": "203.0.113.9", "wsgi.input": None}
    gw(environ, start_response)
    assert seen["status"].startswith("403")


def test_edge_settings_reach_every_site(tmp_path):
    site = Site(domain="shop.kz", origin="https://10.0.0.5", cms="wordpress", cloudflare_only=True)
    plain = site.to_spec()
    assert plain.options["cdn_networks"] == () and plain.options["require_cdn"] is False
    behind = site.to_spec(cdn=CLOUDFLARE)
    assert behind.options["cdn_networks"] == CLOUDFLARE and behind.options["require_cdn"] is True


def test_cloudflare_command(tmp_path, capsys):
    home = tmp_path / "edge"
    assert edge_main(["edge", "--home", str(home), "init"]) == 0
    Registry(home / "sites.json").add(Site(domain="shop.kz", origin="https://10.0.0.5"))
    assert edge_main(["edge", "--home", str(home), "cloudflare", "on", "--only", "shop.kz"]) == 0
    out = capsys.readouterr().out
    assert "Full (strict)" in out and "shop.kz" in out
    assert json.loads((home / "settings.json").read_text())["cloudflare"] is True
    assert Registry(home / "sites.json").load()[0].cloudflare_only is True
    assert edge_main(["edge", "--home", str(home), "cloudflare", "status", "--allow-direct", "shop.kz"]) == 0
    assert Registry(home / "sites.json").load()[0].cloudflare_only is False


def test_saved_ranges_win(tmp_path):
    (tmp_path / "cloudflare-ips.txt").write_text("# test\n10.9.0.0/16\n")
    assert cloudflare_ranges(tmp_path) == ("10.9.0.0/16",)
    assert cloudflare_ranges(tmp_path / "missing") == CLOUDFLARE


def test_firewall_rules_cover_docker_and_ufw(tmp_path, capsys):
    from aegis.cli import main
    assert main(["edge", "--home", str(tmp_path), "cloudflare", "status", "--firewall"]) == 0
    out = capsys.readouterr().out
    assert "DOCKER-USER -s 173.245.48.0/20" in out and "ip6tables -I DOCKER-USER -s 2400:cb00::/32" in out
    assert out.index("-j DROP") < out.index("-j ACCEPT")  # inserted first, so it ends up last
    assert "ufw allow proto tcp from 103.21.244.0/22 to any port 80,443" in out and "ufw deny" in out
