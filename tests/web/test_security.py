"""Security regressions for the web client (docs/web-client.md).

Passing tests pin properties that held under attack. A strict xfail is a defect
found and not yet fixed: it starts failing (XPASS) once someone fixes it, and the
marker should then be removed. Every server here listens on 127.0.0.1 only.
"""

import contextlib
import logging
import re
import socket
import threading
import time
from pathlib import Path

import pytest

pytest.importorskip("starlette")
pytest.importorskip("uvicorn")
pytest.importorskip("httpx")

from starlette.testclient import TestClient

from talos.web import sensor, server
from talos.web.auth import Auth
from talos.web.hub import Hub
from talos.web.model import flow_from_zeek
from talos.web.sources.player import Catalogue, Player

TOKEN = "security-test-token-0123456789"
BASE = "http://localhost"
FORM = {"content-type": "application/x-www-form-urlencoded"}


def app(**kwargs):
    return server.create_app(Hub("demo"), Player(Catalogue(None)), **kwargs)


@contextlib.contextmanager
def client(**kwargs):
    with TestClient(app(**kwargs), base_url=BASE, follow_redirects=False) as c:
        yield c


@contextlib.contextmanager
def listening(application):
    """A real uvicorn server, for what TestClient cannot show. Yields the port."""
    sock = socket.create_server(("127.0.0.1", 0))
    srv = server.make_server(application)
    thread = threading.Thread(target=srv.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    try:
        end = time.monotonic() + 5
        while not srv.started:
            assert time.monotonic() < end, "server did not start"
            time.sleep(0.01)
        yield sock.getsockname()[1]
    finally:
        srv.should_exit = True
        thread.join(8)
        sock.close()


def exchange(port, data: bytes, timeout=3.0) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout) as s:
        s.sendall(data)
        out = b""
        with contextlib.suppress(OSError):
            while chunk := s.recv(4096):
                out += chunk
        return out


def record(**extra):
    return {"uid": "C1", "ts": 1.0, "id.orig_h": "10.0.0.1", "id.orig_p": 1,
            "id.resp_h": "10.0.0.2", "id.resp_p": 2, "proto": "tcp", **extra}


# -- cross-site requests -------------------------------------------------------

@pytest.mark.parametrize("path", ["/api/play", "/api/reset"])
@pytest.mark.parametrize("headers", [
    # what a form on another site can send
    {"origin": "http://evil.test", **FORM},
    {"origin": "http://evil.test", "content-type": "multipart/form-data; boundary=x"},
    {"origin": "http://evil.test", "content-type": "text/plain"},
    {"origin": "null", "content-type": "text/plain"},
    {"origin": "http://localhost:3000", "content-type": "application/json"},
    {"sec-fetch-site": "cross-site", "content-type": "application/json"},
    # without an Origin the content type is the last line
    {"content-type": "text/plain"},
    {"content-type": "text/plain;application/json"},
    {},
])
def test_another_site_cannot_change_playback(path, headers):
    with client() as c:
        response = c.post(path, content=b'{"id":"office"}', headers=headers)
        assert response.status_code in (403, 415)


def test_no_preflight_is_ever_granted():
    with client() as c:
        for method in ("OPTIONS", "PUT", "DELETE", "TRACE", "PATCH"):
            response = c.request(method, "/api/play", headers={
                "origin": "http://evil.test", "access-control-request-method": "POST"})
            assert response.status_code == 405
            assert not [h for h in response.headers if h.startswith("access-control-")]


@pytest.mark.parametrize("host", [
    "evil.test", "127.0.0.1.evil.test", "localhost.evil.test", "localhost.", "0.0.0.0",
    "127.1", "[::ffff:127.0.0.1]", "localhost@evil.test", "localhost:8787.evil.test", "",
])
def test_rebound_host_names_are_refused(host):
    with client() as c:
        assert c.get("/api/snapshot", headers={"host": host}).status_code == 400


@pytest.mark.parametrize("header", ["Forwarded", "X-Forwarded-For", "X-Forwarded-Host",
                                    "X-Real-IP"])
def test_an_undeclared_proxy_is_refused(header):
    with client(loopback_bind=True) as c:
        assert c.get("/api/snapshot", headers={header: "203.0.113.9"}).status_code == 400


# -- paths, headers, specs -----------------------------------------------------

@pytest.mark.parametrize("path", [
    "/js/%00", "/vendor/%00x", "/js/" + "a" * 300, "/js/" + "a/" * 2000,
    "/js/..%2f..%2fserver.py", "/js/%2e%2e/%2e%2e/server.py", "/js/..%5c..%5cserver.py",
    "/vendor/%2fetc%2fpasswd", "/js//etc/passwd", "/js/main.js%0d%0aX-Evil:1",
])
def test_hostile_paths_are_a_plain_404(path):
    with client() as c:
        response = c.get(path)
        assert response.status_code == 404 and response.text == "Not Found"
        assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
        assert "x-evil" not in response.headers


def test_pages_cannot_be_framed_and_allow_no_inline_script():
    with client(auth=Auth(TOKEN)) as c:
        for path in ("/login", "/api/snapshot"):
            policy = c.get(path).headers["content-security-policy"]
            assert "frame-ancestors 'none'" in policy and "unsafe" not in policy
            assert "base-uri 'none'" in policy and "object-src 'none'" in policy


@pytest.mark.parametrize("body", [
    b'{"id":"../../../etc/passwd"}', b'{"id":"file:/etc/passwd"}', b'{"id":"lake:../../x"}',
    b'{"id":"office","path":"/etc/passwd"}', b'{"id":"office","rate":101}',
    b'{"id":"office","attackers":1e999}', b'{"id":"office","seed":' + b"9" * 3000 + b"}",
    b'{"id":"office","benign":NaN}', b'{"id":"' + b"[" * 3000,
])
def test_a_spec_reads_no_file_and_is_never_clamped(body):
    with client() as c:
        response = c.post("/api/play", content=body,
                          headers={"content-type": "application/json"})
        assert response.status_code == 400 and "root:" not in response.text


def test_an_oversized_body_is_refused_without_reading_it():
    with client() as c:
        assert c.post("/api/play", content=b" " * 100_000,
                      headers={"content-type": "application/json"}).status_code == 413


def test_request_text_cannot_forge_a_log_line(caplog):
    caplog.set_level(logging.DEBUG)
    with client() as c:
        response = c.post("/api/play", json={"id": "x\r\nFAKE ERROR line"})
        assert response.status_code == 400 and "\r" not in response.json()["error"]
    assert "FAKE ERROR" not in caplog.text


@pytest.mark.parametrize("head", [
    b"Content-Length: 2\r\nContent-Length: 30",
    b"Transfer-Encoding : chunked",
])
def test_ambiguous_framing_is_rejected(head):
    with listening(app()) as port:
        out = exchange(port, b"POST /api/reset HTTP/1.1\r\nHost: localhost\r\n"
                       b"Content-Type: application/json\r\n" + head + b"\r\n\r\n{}")
        assert out.startswith(b"HTTP/1.1 400")


def test_streams_are_capped():
    with listening(app()) as port:
        held = []
        try:
            for i in range(server.MAX_STREAMS + 1):
                s = socket.create_connection(("127.0.0.1", port), 3)
                s.sendall(b"GET /api/stream HTTP/1.1\r\nHost: localhost\r\n\r\n")
                held.append(s)
                status = s.recv(12)
                assert status.endswith(b"503" if i == server.MAX_STREAMS else b"200")
        finally:
            for s in held:
                s.close()


# -- login ---------------------------------------------------------------------

def login(c, token=TOKEN, **headers):
    return c.post("/login", content=f"token={token}&next=http://evil.test",
                  headers={**FORM, **headers})


def test_login_cannot_be_forced_or_fixed_and_redirects_only_home(caplog):
    caplog.set_level(logging.DEBUG)
    with client(auth=Auth(TOKEN)) as c:
        assert login(c, origin="http://evil.test").status_code == 403
        assert login(c, origin="null").status_code == 403
        response = login(c, cookie="talos_session=chosen-by-attacker")
        assert response.headers["location"] == "/"
        cookie = response.headers["set-cookie"]
        session = re.search(r"talos_session=([^;]+)", cookie).group(1)
        assert session != "chosen-by-attacker" and TOKEN not in cookie
        assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
        c.cookies.clear()
        for fixed in ("chosen-by-attacker", TOKEN):
            assert c.get("/api/snapshot",
                         headers={"cookie": f"talos_session={fixed}"}).status_code == 401
    assert TOKEN not in caplog.text and session not in caplog.text


def test_guesses_are_limited_whatever_x_forwarded_for_says():
    with client(auth=Auth(TOKEN), public_hosts=["localhost"]) as c:
        codes = [login(c, "wrong-wrong-wrong-wrong",
                       **{"x-forwarded-for": f"10.0.0.{i}"}).status_code for i in range(13)]
        assert codes == [401] * 10 + [429] * 3
        assert login(c).status_code == 429


def test_a_public_name_gets_a_secure_cookie():
    with client(auth=Auth(TOKEN), public_hosts=["talos.example"]) as c:
        assert "Secure" in login(c, host="talos.example").headers["set-cookie"]


@pytest.mark.parametrize("path", [
    "/", "/api/snapshot", "/api/stream", "/api/scenarios", "/metrics", "/js/main.js",
    "/css/app.css/../playback.css", "//api/snapshot", "/login/",
])
def test_nothing_but_the_public_paths_without_a_session(path):
    with client(auth=Auth(TOKEN)) as c:
        assert c.get(path).status_code in (303, 401)


# -- traffic strings -----------------------------------------------------------

def test_no_script_sink_in_the_browser_code():
    sink = re.compile(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function")
    found = [str(p) for p in (server.STATIC / "js").rglob("*.js")
             if sink.search(p.read_text(encoding="utf-8"))]
    assert not found


def test_an_address_from_traffic_is_only_an_address():
    try:
        flow = flow_from_zeek(record(**{"id.orig_h": "fe80::1%<img src=x>\n\u202e"}), "s1")
    except ValueError:
        return
    assert re.fullmatch(r"[0-9a-f:.]+(%[\w.-]{1,15})?", flow.src)


# -- resources -----------------------------------------------------------------

def test_a_half_sent_request_is_eventually_closed():
    with listening(app(auth=Auth(TOKEN))) as port:
        with socket.create_connection(("127.0.0.1", port), 3) as s:
            s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n")
            s.settimeout(15)
            try:
                while s.recv(4096):
                    pass
            except TimeoutError:
                pytest.fail("still open after 15 s")


def test_a_stalled_client_pins_a_bounded_number_of_flows():
    hub = Hub("demo")
    queue = hub.subscribe()
    for batch in range(250):
        hub.add_flows([flow_from_zeek(record(uid=f"C{batch}-{i}"), "s1") for i in range(200)])
        hub._flush_flows()      # what run() does every 100 ms
    held = 0
    while not queue.empty():
        held += len(queue.get_nowait()[1].get("flows", ()))
    assert held <= 20_000


# -- the sensor ----------------------------------------------------------------

def test_interface_names_cannot_inject_options_or_shell():
    for bad in ("-h", "eth0;id", "eth0 -x", "$(id)", "a" * 16, "../x", ""):
        with pytest.raises(sensor.SensorError):
            sensor.interface_networks(bad)


def test_the_containers_get_only_the_log_directory_and_capture_rights(tmp_path):
    from talos.data.extraction.extractors.zeek import ZeekExtractor

    cmd = sensor.zeek_command(ZeekExtractor(), "eth0", tmp_path, tmp_path / "cid")
    joined = " ".join(cmd)
    assert "--privileged" not in cmd and "docker.sock" not in joined
    assert [cmd[i + 1] for i, a in enumerate(cmd) if a == "-v"] == [f"{tmp_path}:/out"]
    assert cmd[cmd.index("--cap-drop") + 1] == "ALL" and "no-new-privileges" in cmd


# The containers parse hostile packets and can write to --out, so a link they (or
# another user of a shared --out) leave there must not be followed on the host.

def test_the_heartbeat_does_not_write_through_a_symlink(tmp_path):
    victim, out = tmp_path / "victim", tmp_path / "out"
    victim.write_text("keep me")
    out.mkdir()
    (out / ".sensor.json.tmp").symlink_to(victim)
    with contextlib.suppress(OSError):
        sensor.write_heartbeat(out, {"id": "s"})
    assert victim.read_text() == "keep me"


def test_the_console_log_does_not_write_through_a_symlink(tmp_path):
    victim, out = tmp_path / "victim", tmp_path / "out"
    victim.write_text("keep me")
    out.mkdir()
    (out / "zeek-console.log").symlink_to(victim)
    with contextlib.suppress(OSError):
        capture = sensor.Capture("zeek", ["true"], out / "cid", out / "zeek-console.log")
        capture.proc.wait(5)
    assert victim.read_text() == "keep me"
