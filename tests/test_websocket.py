"""WebSocket through the edge: the handshake is inspected like any request, then the bytes are relayed."""
from __future__ import annotations

import base64
import hashlib
import socket
import threading

import pytest

from aegis.edge.server import Edge
from aegis.edge.sites import Registry, Site
from test_edge import free_port

MAGIC = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def echo_origin():
    """A WebSocket server that answers the handshake, then echoes raw bytes back."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    seen = {}

    def one(conn):
        with conn:
            head = b""
            while b"\r\n\r\n" not in head:
                head += conn.recv(4096)
            lines = head.decode("latin-1").split("\r\n")
            seen["request"] = lines[0]
            seen["headers"] = {k.lower(): v.strip() for k, _, v in (ln.partition(":") for ln in lines[1:] if ln)}
            key = seen["headers"].get("sec-websocket-key", "").encode()
            accept = base64.b64encode(hashlib.sha1(key + MAGIC).digest()).decode()
            conn.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                          f"Sec-WebSocket-Accept: {accept}\r\nX-Aegis-Connector: secret\r\n\r\n").encode())
            while True:
                data = conn.recv(4096)
                if not data:
                    return
                conn.sendall(data)

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=one, args=(conn,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv, seen


@pytest.fixture
def edge(tmp_path):
    srv, seen = echo_origin()
    reg = Registry(tmp_path / "sites.json")
    reg.add(Site("chat.kz", f"http://127.0.0.1:{srv.getsockname()[1]}", siege_auto=0, rate_limit=100_000), learn_days=0)
    e = Edge(tmp_path)
    port = free_port()
    servers = e.start(port)
    yield port, seen
    e.stop()
    for s in servers:
        s.shutdown()
    srv.close()


def handshake(port, path="/ws"):
    sock = socket.create_connection(("127.0.0.1", port), timeout=10)
    sock.sendall((f"GET {path} HTTP/1.1\r\nHost: chat.kz\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                  "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = sock.recv(4096)
        if not chunk:
            break
        head += chunk
    return sock, head


def test_websocket_is_relayed_both_ways(edge):
    port, seen = edge
    sock, head = handshake(port)
    with sock:
        assert head.startswith(b"HTTP/1.1 101")
        assert b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" in head          # the origin's accept key reaches the browser
        assert b"x-aegis" not in head.lower()                   # Aegis' own headers never do
        assert seen["headers"]["upgrade"] == "websocket" and "x-forwarded-for" in seen["headers"]
        for message in (b"\x81\x05hello", b"\x81\x06privet"):
            sock.sendall(message)
            got = b""
            while len(got) < len(message):
                got += sock.recv(4096)
            assert got == message


def test_an_attack_in_the_handshake_is_stopped(edge):
    port, seen = edge
    sock, head = handshake(port, "/ws?room=%27%20OR%201%3D1%20--")
    with sock:
        assert b" 403 " in head.split(b"\r\n")[0]
    assert "request" not in seen          # the site never saw it
