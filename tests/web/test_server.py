"""talos.web.server against small fakes, plus the real hub when it is there."""

import contextlib
import asyncio
import base64
import hashlib
import json
import logging
import shutil
import socket
import ssl
import subprocess
import types
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import pytest

pytest.importorskip("starlette")
pytest.importorskip("uvicorn")
httpx = pytest.importorskip("httpx")

from starlette.testclient import TestClient

from talos.web import auth as auth_module
from talos.web import server

LOGIN_HTML = (server.STATIC / "login.html").read_text(encoding="utf-8")
TOKEN = "correct-horse-battery-staple"
IMPORT_MAP = '\n{"imports": {"three": "/vendor/three/three.module.js"}}\n'
BASE = "http://localhost"


class FakeHub:
    def __init__(self):
        self.subscribers = []
        self.sensors = {}
        self.running = self.cancelled = False

    def snapshot(self):
        return {"v": 1, "sensors": list(self.sensors.values()), "flows": []}

    def subscribe(self):
        self.loop = asyncio.get_running_loop()
        queue = asyncio.Queue(maxsize=256)
        self.subscribers.append(queue)
        return queue

    def unsubscribe(self, queue):
        if queue in self.subscribers:
            self.subscribers.remove(queue)

    def update_sensor(self, sensor):
        self.sensors[sensor.id] = sensor.to_dict()

    async def run(self):
        self.running = True
        try:
            await asyncio.Event().wait()
        finally:
            self.cancelled = True

    def emit(self, event, data):
        """Thread-safe: queues belong to the server's loop."""
        for queue in list(self.subscribers):
            self.loop.call_soon_threadsafe(queue.put_nowait, (event, data))


class FakeSource:
    mode = "demo"

    def __init__(self, error=None):
        self.error = error
        self.cancelled = False

    async def run(self, hub):
        if self.error:
            raise self.error
        try:
            await asyncio.Event().wait()
        finally:
            self.cancelled = True


@pytest.fixture
def static(tmp_path, monkeypatch):
    root = tmp_path / "static"
    for name in ("js", "css", "vendor"):
        (root / name).mkdir(parents=True)
    (root / "index.html").write_bytes(
        ('<!doctype html>\r\n<script type="importmap">' + IMPORT_MAP
         + '</script>\r\n').replace("\n{", "\r\n{").encode())
    (root / "js" / "main.js").write_text("export {};\n")
    (root / "css" / "app.css").write_text("body{}\n")
    (root / "login.html").write_text(LOGIN_HTML, encoding="utf-8")
    (tmp_path / "secret.txt").write_text("secret")
    (root / "secret.txt").write_text("secret")
    (root / "js" / "link.js").symlink_to(tmp_path / "secret.txt")
    monkeypatch.setattr(server, "STATIC", root)
    return root


def make_app(hub=None, source=None, **kwargs):
    return server.create_app(hub or FakeHub(), source or FakeSource(), **kwargs)


@contextmanager
def serving(app):
    """uvicorn in a thread on an ephemeral port, stopped within 5 s."""
    sock = socket.create_server(("127.0.0.1", 0))
    srv = server.make_server(app)
    thread = threading.Thread(target=srv.run, kwargs={"sockets": [sock]},
                              daemon=True)
    thread.start()
    try:
        wait_for(lambda: srv.started)
        yield srv, f"http://127.0.0.1:{sock.getsockname()[1]}"
    finally:
        srv.should_exit = True
        thread.join(5)
        sock.close()
        assert not thread.is_alive(), "server did not stop"


def wait_for(condition, timeout=5.0):
    end = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < end, "timed out"
        time.sleep(0.01)


def read_event(lines):
    """Next SSE event as (name, data); comments are returned as (':', text)."""
    name = data = None
    for line in lines:
        if line.startswith(":"):
            name, data = ":", line
        elif line.startswith("event: "):
            name = line[7:]
        elif line.startswith("data: "):
            data = json.loads(line[6:])
        elif not line and name:
            return name, data
    return None


# ---------------------------------------------------------------- routes

def test_api_routes(static):
    with TestClient(make_app(), base_url=BASE) as client:
        health = client.get("/healthz")
        assert health.json() == {"ok": True, "mode": "demo"}
        snapshot = client.get("/api/snapshot")
        assert snapshot.json()["v"] == 1
        assert snapshot.headers["content-type"] == "application/json"
        assert client.get("/favicon.ico").status_code == 204
        for response in (health, snapshot):
            assert response.headers["cache-control"] == "no-store"


def test_security_headers_and_import_map_hash(static):
    digest = base64.b64encode(hashlib.sha256(IMPORT_MAP.encode()).digest()).decode()
    with TestClient(make_app(), base_url=BASE) as client:
        index = client.get("/")
        csp = index.headers["content-security-policy"]
        assert f"script-src 'self' 'sha256-{digest}'" in csp
        assert "default-src 'self'" in csp and "unsafe" not in csp
        for path in ("/", "/js/main.js", "/api/snapshot", "/nope"):
            headers = client.get(path).headers
            assert headers["x-content-type-options"] == "nosniff"
            assert headers["referrer-policy"] == "no-referrer"
            assert "default-src 'self'" in headers["content-security-policy"]
            assert not [h for h in headers if h.startswith("access-control-")]


def test_static_files(static):
    with TestClient(make_app(), base_url=BASE) as client:
        script = client.get("/js/main.js")
        assert script.status_code == 200
        assert script.headers["content-type"].startswith("text/javascript")
        assert script.headers["cache-control"] == "no-cache"
        assert client.head("/css/app.css").status_code == 200
        again = client.get("/js/main.js",
                           headers={"if-none-match": script.headers["etag"]})
        assert again.status_code == 304
        assert again.headers["cache-control"] == "no-cache"


@pytest.mark.parametrize("path", [
    "/js/%2e%2e/secret.txt", "/js/..%2fsecret.txt", "/js/%2e%2e%2f%2e%2e%2fsecret.txt",
    "/js//etc/passwd", "/js/%2fetc%2fpasswd", "/js/link.js", "/js/", "/js", "/css/",
    "/secret.txt", "/index.html", "/static/index.html",
])
def test_nothing_outside_static_and_no_listing(static, path):
    with TestClient(make_app(), base_url=BASE) as client:
        response = client.get(path)
        assert response.status_code == 404
        assert "secret" not in response.text and "main.js" not in response.text


@pytest.mark.parametrize("host", [
    "localhost", "LOCALHOST:8787", "127.0.0.1", "127.0.0.1:1", "[::1]", "[::1]:8787"])
def test_loopback_hosts_allowed(static, host):
    with TestClient(make_app(), base_url=BASE) as client:
        assert client.get("/healthz", headers={"host": host}).status_code == 200


@pytest.mark.parametrize("host", [
    "evil.example", "localhost.evil.example", "127.0.0.1.evil.example", "",
    "localhost:8787@evil.example", "evil.example:80", "192.168.1.5", "::1"])
def test_other_hosts_refused(static, host):
    with TestClient(make_app(), base_url=BASE) as client:
        for path in ("/", "/api/snapshot", "/api/stream", "/js/main.js"):
            response = client.get(path, headers={"host": host})
            assert response.status_code == 400
            assert response.headers["x-content-type-options"] == "nosniff"


def test_bound_and_wildcard_hosts(static):
    with TestClient(make_app(allowed_hosts=["192.168.1.5"]), base_url=BASE) as client:
        assert client.get("/healthz", headers={"host": "192.168.1.5:8787"}).status_code == 200
        assert client.get("/healthz", headers={"host": "192.168.1.6"}).status_code == 400
    app = make_app(allowed_hosts=["0.0.0.0", "box"])
    with TestClient(app, base_url=BASE) as client:
        for host in ("10.0.0.7:8787", "[fe80::1]", "box", "localhost"):
            assert client.get("/healthz", headers={"host": host}).status_code == 200
        assert client.get("/healthz", headers={"host": "evil.example"}).status_code == 400


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"])
def test_read_only(static, method):
    with TestClient(make_app(), base_url=BASE) as client:
        for path in ("/", "/api/snapshot", "/api/stream", "/js/main.js", "/nope"):
            response = client.request(method, path)
            assert response.status_code == 405
            assert response.headers["allow"] == "GET, HEAD"


def test_nan_is_never_sent(static):
    hub = FakeHub()
    hub.snapshot = lambda: {"x": float("nan")}
    with TestClient(make_app(hub), base_url=BASE,
                    raise_server_exceptions=False) as client:
        response = client.get("/api/snapshot")
        assert response.status_code == 500 and "NaN" not in response.text


# ---------------------------------------------------------------- lifespan

def test_lifespan_starts_and_cancels_hub_and_source(static):
    hub, source = FakeHub(), FakeSource()
    with TestClient(make_app(hub, source), base_url=BASE) as client:
        client.get("/healthz")
        assert hub.running and not hub.cancelled
    assert hub.cancelled and source.cancelled


def failing_snapshot(hub):
    pytest.importorskip("talos.web.model")
    source = FakeSource(RuntimeError("no such table"))
    with TestClient(make_app(hub, source), base_url=BASE) as client:
        health = client.get("/healthz")
        assert health.status_code == 503
        assert health.json() == {"ok": False, "mode": "demo"}
        return client.get("/api/snapshot").json()["sensors"]


def test_failed_source_adds_a_down_sensor(static, caplog):
    (sensor,) = failing_snapshot(FakeHub())
    assert sensor["state"] == "down" and sensor["kind"] == "demo"
    assert "no such table" in sensor["message"]
    assert "stopped with an error" in caplog.text


# ---------------------------------------------------------------- the stream

def test_real_stream(static, monkeypatch):
    monkeypatch.setattr(server, "PING_SECONDS", 0.05)
    hub = FakeHub()
    with serving(make_app(hub)) as (_, url):
        with httpx.stream("GET", url + "/api/stream", timeout=5) as response:
            assert response.headers["content-type"].startswith("text/event-stream")
            assert response.headers["cache-control"] == "no-store"
            lines = response.iter_lines()
            name, data = read_event(lines)
            assert name == "snapshot" and data["v"] == 1
            assert read_event(lines) == (":", ": ping")
            hub.emit("stats", {"hosts": 3, "text": "a\nb\u2028c"})
            while (event := read_event(lines))[0] == ":":
                pass
            assert event == ("stats", {"hosts": 3, "text": "a\nb\u2028c"})
            hub.emit("resync", {})
            names = []
            while (event := read_event(lines)) is not None:
                names.append(event[0])
            assert "resync" in names        # and then the response ended
        wait_for(lambda: not hub.subscribers)


def test_head_on_stream_does_not_subscribe(static):
    hub = FakeHub()
    with serving(make_app(hub)) as (_, url):
        assert httpx.head(url + "/api/stream", timeout=5).status_code == 200
        assert not hub.subscribers


def test_disconnect_removes_the_subscriber(static):
    hub = FakeHub()           # default 15 s ping: not what notices the client left
    with serving(make_app(hub)) as (_, url):
        with httpx.stream("GET", url + "/api/stream", timeout=5) as response:
            lines = response.iter_lines()   # dropping it closes the connection
            read_event(lines)
            assert len(hub.subscribers) == 1
        wait_for(lambda: not hub.subscribers, timeout=3)


@pytest.mark.parametrize("reading", [True, False])
def test_shutdown_with_an_open_stream(static, reading):
    hub = FakeHub()
    started = time.monotonic()
    with httpx.Client(timeout=5) as client:
        with serving(make_app(hub)) as (srv, url):
            response = client.send(client.build_request("GET", url + "/api/stream"),
                                   stream=True)
            wait_for(lambda: hub.subscribers)
            if not reading:     # a client that stops reading, with data backed up
                for _ in range(40):
                    hub.emit("stats", {"pad": "x" * 500_000})
                time.sleep(0.3)
            started = time.monotonic()
        assert time.monotonic() - started < 5
        response.close()
    assert not hub.subscribers and hub.cancelled


# ---------------------------------------------------------------- the real hub

@pytest.mark.parametrize("error", [None, RuntimeError("boom")])
def test_with_the_real_hub(error):
    hub_module = pytest.importorskip("talos.web.hub")
    model = pytest.importorskip("talos.web.model")
    hub = hub_module.Hub("demo")

    class Source(FakeSource):
        async def run(self, hub):
            flow = model.flow_from_zeek(
                {"ts": time.time(), "uid": "C1", "id.orig_h": "10.0.0.1",
                 "id.orig_p": 1234, "id.resp_h": "1.1.1.1", "id.resp_p": 443,
                 "proto": "tcp"}, "s1")
            if self.error:
                hub.update_sensor(model.Sensor(
                    id="s1", name="s1", kind="demo", host="h", interface=None,
                    networks=["10.0.0.0/24"], tools=["zeek"], state="up",
                    started=time.time(), last_seen=time.time(), flows_total=0,
                    flows_per_s=0.0, alerts_total=0, capture_loss=None, message=None))
                hub.add_flows([flow])
                raise self.error
            while True:
                hub.add_flows([flow])
                await asyncio.sleep(0.05)

    with serving(server.create_app(hub, Source(error))) as (_, url):
        with httpx.stream("GET", url + "/api/stream", timeout=5) as response:
            lines = response.iter_lines()
            name, data = read_event(lines)
            assert name == "snapshot" and data["mode"] == "demo"
            seen = {}
            deadline = time.monotonic() + 4
            while not {"sensors", "stats"} <= seen.keys() or (
                    not error and "flows" not in seen):
                assert time.monotonic() < deadline, sorted(seen)
                name, data = read_event(lines)
                seen[name] = data
        snapshot = httpx.get(url + "/api/snapshot", timeout=5).json()
        assert snapshot["flows"][0]["id"] == "s1:C1"
        if error:
            (sensor,) = snapshot["sensors"]
            assert sensor["id"] == "s1" and sensor["state"] == "down"
            assert "boom" in sensor["message"]
            assert sensor["flows_total"] == 1
        wait_for(lambda: not hub_subscribers(hub), timeout=3)


def hub_subscribers(hub):
    for name in ("_subscribers", "subscribers", "_queues"):
        if hasattr(hub, name):
            return getattr(hub, name)
    raise AssertionError("cannot find the hub's subscriber list")


# ---------------------------------------------------------------- playback

class FakeEntry:
    def to_dict(self):
        return {"id": "office", "name": "Office"}


class FakePlayer(FakeSource):
    """The Player as the server sees it."""

    def __init__(self, error=None, mode="demo"):
        super().__init__()
        self.mode, self.boom = mode, error
        self.catalogue = types.SimpleNamespace(note="a note", entries=lambda: [FakeEntry()])
        self.played, self.resets, self.runs = [], 0, 0
        self.die = False

    async def run(self, hub):
        self.runs += 1
        if self.die:
            self.die = False
            raise RuntimeError("player died")
        await super().run(hub)

    async def play(self, spec):
        if self.boom:
            raise self.boom
        self.played.append(spec)
        return {"id": spec["id"]}

    async def reset(self):
        if self.boom:
            raise self.boom
        self.resets += 1


@pytest.fixture
def limits(monkeypatch):
    import talos.web.sources.player  # noqa: F401  (before simulate is replaced)

    import talos.web.sources as package

    module = types.ModuleType("talos.web.sources.simulate")
    module.LIMITS = {"rate": (1, 100)}
    monkeypatch.setitem(sys.modules, module.__name__, module)
    monkeypatch.setattr(package, "simulate", module, raising=False)


def post(client, path, body, **headers):
    content = body if isinstance(body, (str, bytes)) else json.dumps(body)
    return client.post(path, content=content,
                       headers={"content-type": "application/json", **headers})


def test_scenarios(static, limits):
    with TestClient(make_app(source=FakePlayer()), base_url=BASE) as client:
        response = client.get("/api/scenarios")
        assert response.json() == {
            "enabled": True, "signed_in": False, "note": "a note",
            "limits": {"rate": [1, 100], "speed": [0.1, 1000.0]},
            "entries": [{"id": "office", "name": "Office"}]}
        assert response.headers["cache-control"] == "no-store"
    for source in (FakeSource(), FakePlayer(mode="live")):
        with TestClient(make_app(source=source), base_url=BASE) as client:
            body = client.get("/api/scenarios").json()
            assert body["enabled"] is False and body["entries"] == []
            assert body["signed_in"] is False


def test_scenarios_say_whether_there_is_a_session(static, limits):
    for source in (FakePlayer(), FakePlayer(mode="live")):
        with peer(make_app(source=source, auth=make_auth())) as client:
            sign_in(client)
            assert client.get("/api/scenarios").json()["signed_in"] is True


def test_play_and_reset(static):
    player = FakePlayer()
    with TestClient(make_app(source=player), base_url=BASE) as client:
        spec = {"id": "office", "attackers": 3, "attack": None}
        response = post(client, "/api/play", spec, origin="http://localhost",
                        **{"sec-fetch-site": "same-origin"})
        assert response.status_code == 200
        assert response.json() == {"playback": {"id": "office"}}
        assert post(client, "/api/reset", {}).json() == {"ok": True}
        assert post(client, "/api/reset", {"x": 1}).status_code == 400
        assert client.get("/api/play").status_code == 405
        assert client.get("/api/play").headers["allow"] == "POST"
    assert player.played == [spec] and player.resets == 1


def test_player_refusal_is_one_line_and_crash_is_generic(static, caplog):
    player = FakePlayer(ValueError("unknown id 'x'\nsecond line"))
    with TestClient(make_app(source=player), base_url=BASE) as client:
        response = post(client, "/api/play", {"id": "x"})
        assert response.status_code == 400
        assert response.json() == {"error": "unknown id 'x'"}
        player.boom = KeyError("/home/secret/path")
        for path, body in (("/api/play", {"id": "x"}), ("/api/reset", {})):
            response = post(client, path, body)
            assert response.status_code == 500
            assert response.json() == {"error": "internal error; see the server log"}
        assert "/home/secret/path" in caplog.text
        assert client.get("/healthz").status_code == 200       # not a dead server


def test_live_mode(static):
    hub = FakeHub()
    resets = []
    hub.reset = lambda **kwargs: resets.append(kwargs)
    source = FakeSource()
    source.mode = "live"
    with TestClient(make_app(hub, source), base_url=BASE) as client:
        response = post(client, "/api/play", {"id": "office"})
        assert response.status_code == 409 and "live" in response.json()["error"]
        assert post(client, "/api/reset", {}).json() == {"ok": True}
    assert resets == [{"keep_sensors": True}]


def test_a_dead_player_is_run_again(static):
    player = FakePlayer()
    player.die = True
    with TestClient(make_app(source=player), base_url=BASE) as client:
        assert client.get("/healthz").status_code == 503
        assert post(client, "/api/play", {"id": "office"}).status_code == 200
        assert client.get("/healthz").status_code == 200
    assert player.runs == 2


@pytest.mark.parametrize("error", [None, RuntimeError("hub bug")])
def test_healthz_when_the_hub_stops(static, error):
    hub = FakeHub()

    async def run():
        if error:
            raise error

    hub.run = run
    with TestClient(make_app(hub), base_url=BASE) as client:
        response = client.get("/healthz")
        assert response.status_code == 503 and response.json()["ok"] is False


@pytest.mark.parametrize("headers", [
    {"origin": "http://evil.example"}, {"origin": "null"},
    {"origin": "http://localhost:9999"}, {"origin": "http://localhost.evil.example"},
    {"origin": "file://localhost"}, {"sec-fetch-site": "cross-site"},
    {"sec-fetch-site": "Cross-Site", "origin": "http://localhost"},
])
def test_cross_site_posts_are_refused(static, headers):
    player = FakePlayer()
    with TestClient(make_app(source=player), base_url=BASE) as client:
        for path, body in (("/api/play", {"id": "office"}), ("/api/reset", {})):
            assert post(client, path, body, **headers).status_code == 403
        forged = post(client, "/api/play", {"id": "office"}, host="evil.example",
                      origin="http://evil.example")
        assert forged.status_code == 400
    assert not player.played and not player.resets


@pytest.mark.parametrize("content_type", [
    None, "text/plain", "application/x-www-form-urlencoded", "multipart/form-data",
    "application/jsonp"])
def test_post_needs_json(static, content_type):
    player = FakePlayer()
    with TestClient(make_app(source=player), base_url=BASE) as client:
        headers = {"content-type": content_type} if content_type else {}
        response = client.post("/api/play", content='{"id":"office"}', headers=headers)
        assert response.status_code == 415
    assert not player.played


@pytest.mark.parametrize("body", [
    b"", b"not json", b"[]", b'"x"', b"null", b'{"id":["a"]}', b'{"id":{"a":1}}',
    b'{"rate":NaN}', b'{"rate":Infinity}', b'{"rate":1e999}',
    b'{"seed":' + b"9" * 30 + b"}", b"\xff\xfe", b"[" * 4000,
    b'{"a":' * 600 + b"1" + b"}" * 600,
])
def test_bad_json(static, body):
    player = FakePlayer()
    with TestClient(make_app(source=player), base_url=BASE) as client:
        response = post(client, "/api/play", body)
        assert response.status_code == 400 and response.json()["error"]
    assert not player.played


def test_body_limit(static):
    player = FakePlayer()
    with TestClient(make_app(source=player), base_url=BASE) as client:
        fits = b'{"id":"office"}'.ljust(server.MAX_BODY)
        assert post(client, "/api/play", fits).status_code == 200
        assert post(client, "/api/play", fits + b" ").status_code == 413
    assert len(player.played) == 1


def raw_post(url, head, parts=(), pause=0.0):
    """Send a request byte by byte as written; the response's first bytes."""
    port = int(url.rsplit(":", 1)[1])
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(("POST /api/play HTTP/1.1\r\nHost: localhost\r\n"
                      "Content-Type: application/json\r\n" + head + "\r\n").encode())
        for part in parts:
            time.sleep(pause)
            sock.sendall(part)
        return sock.recv(4096)


def test_oversized_and_slow_bodies_on_the_wire(static, monkeypatch):
    monkeypatch.setattr(server, "BODY_SECONDS", 0.3)
    player = FakePlayer()
    with serving(make_app(source=player)) as (_, url):
        # declared too big: answered without waiting for the body
        assert b" 413 " in raw_post(url, "Content-Length: 100000000\r\n")
        # no Content-Length, and never finishing: answered at the limit
        chunk = b"1000\r\n" + b" " * 4096 + b"\r\n"
        assert b" 413 " in raw_post(url, "Transfer-Encoding: chunked\r\n",
                                    [chunk, b"1\r\n \r\n"])
        # promises more than it sends
        assert b" 408 " in raw_post(url, "Content-Length: 50\r\n", [b"{"])
        # a false, small Content-Length: only that much is read
        assert b" 400 " in raw_post(url, "Content-Length: 2\r\n", [b"{" * 9000])
        assert httpx.get(url + "/healthz", timeout=5).status_code == 200
    assert not player.played


def test_stream_limit(static):
    hub = FakeHub()
    with serving(make_app(hub)) as (_, url), httpx.Client(timeout=5) as client:
        def open_stream():
            return client.send(client.build_request("GET", url + "/api/stream"),
                               stream=True)

        with httpx.Client(timeout=5, limits=httpx.Limits(max_connections=64)) as client:
            streams = [open_stream() for _ in range(server.MAX_STREAMS)]
            assert all(r.status_code == 200 for r in streams)
            extra = open_stream()
            assert extra.status_code == 503 and extra.headers["retry-after"] == "5"
            extra.close()
            streams.pop().close()
            wait_for(lambda: len(hub.subscribers) == server.MAX_STREAMS - 1)

            def freed():
                response = open_stream()
                streams.append(response)
                return response.status_code == 200

            wait_for(freed)
    assert not hub.subscribers


def test_metrics(static):
    hub = FakeHub()
    hub.snapshot = lambda: {
        "stats": {"flows_total": 7, "alerts_total": 2, "dropped": 1},
        "sensors": [{"id": 's"1\\\n', "state": "up"}, {"id": "s2", "state": "stale"}]}
    with TestClient(make_app(hub), base_url=BASE) as client:
        response = client.get("/metrics")
        assert response.headers["content-type"].startswith("text/plain")
        lines = response.text.splitlines()
    for line in ("talos_flows_total 7", "talos_alerts_total 2",
                 "talos_dropped_events_total 1", "talos_stream_clients 0",
                 'talos_sensor_up{sensor="s\\"1\\\\\\n"} 1',
                 'talos_sensor_up{sensor="s2"} 0', "talos_healthy 1"):
        assert line in lines, (line, lines)
    assert any(l.startswith("talos_uptime_seconds ") for l in lines)


def test_reset_reaches_an_open_stream_with_the_real_hub():
    hub = pytest.importorskip("talos.web.hub").Hub("live")
    source = FakeSource()
    source.mode = "live"
    with serving(server.create_app(hub, source)) as (_, url):
        with httpx.stream("GET", url + "/api/stream", timeout=5) as response:
            lines = response.iter_lines()
            _, first = read_event(lines)
            assert post(httpx, url + "/api/reset", {}).status_code == 200
            while (event := read_event(lines))[0] != "snapshot":
                pass
            assert event[1]["epoch"] != first["epoch"]


# ---------------------------------------------------------------- remote access

def make_auth(**kwargs):
    return auth_module.Auth(TOKEN, **kwargs)


def sign_in(client, token=TOKEN, **headers):
    return client.post("/login", data={"token": token}, headers=headers,
                       follow_redirects=False)


@pytest.mark.parametrize("path", [
    "/", "/index.html", "/api/snapshot", "/api/stream", "/api/scenarios", "/metrics",
    "/js/main.js", "/js/%2e%2e/css/app.css", "/css/other.css", "/vendor/x",
    "/nope", "/healthz/",
])
def test_everything_needs_a_session(static, path):
    with TestClient(make_app(auth=make_auth()), base_url=BASE) as client:
        response = client.get(path, follow_redirects=False,
                              headers={"cookie": "talos_session=" + TOKEN})
        if path == "/":
            assert response.status_code == 303
            assert response.headers["location"] == "/login"
        else:
            assert response.status_code == 401
        if path.startswith("/api/"):
            assert response.json() == {"error": "sign in required"}
        assert "export" not in response.text


def test_public_paths_and_posts_without_a_session(static):
    player = FakePlayer()
    with TestClient(make_app(source=player, auth=make_auth()), base_url=BASE) as client:
        assert client.get("/healthz").status_code == 200
        assert client.get("/css/app.css").status_code == 200
        assert client.get("/login").status_code == 200
        assert post(client, "/api/play", {"id": "office"}).status_code == 401
        assert post(client, "/api/reset", {}).status_code == 401
    assert not player.played and not player.resets


def test_login_logout(static, caplog):
    caplog.set_level(logging.DEBUG)
    with TestClient(make_app(auth=make_auth()), base_url=BASE) as client:
        page = client.get("/login")
        csp = page.headers["content-security-policy"]
        assert "form-action 'self'" in csp and "unsafe" not in csp
        assert "<script" not in page.text and "style=" not in page.text
        assert page.headers["referrer-policy"] == "same-origin"
        assert page.headers["cache-control"] == "no-store"
        assert 'data-slot="signout" hidden' in page.text
        assert "form-action 'none'" in client.get("/healthz").headers["content-security-policy"]

        wrong = sign_in(client, "wrong-" + TOKEN)
        assert wrong.status_code == 401 and "not right" in wrong.text
        assert "set-cookie" not in wrong.headers and "wrong-" not in wrong.text

        response = client.post("/login?next=//evil.example", follow_redirects=False,
                               data={"token": TOKEN, "next": "http://evil.example"})
        assert response.status_code == 303 and response.headers["location"] == "/"
        cookie = response.headers["set-cookie"]
        assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
        assert "Secure" not in cookie and TOKEN not in cookie
        session = client.cookies["talos_session"]
        assert client.get("/api/snapshot").status_code == 200
        assert client.get("/js/main.js").status_code == 200
        signed_in = client.get("/login").text
        assert 'data-slot="signin" hidden' in signed_in

        out = client.post("/logout", follow_redirects=False)
        assert out.status_code == 303 and out.headers["location"] == "/login"
        assert "Max-Age=0" in out.headers["set-cookie"]
        client.cookies.set("talos_session", session)       # replayed after logout
        assert client.get("/api/snapshot").status_code == 401
    assert TOKEN not in caplog.text and session not in caplog.text
    assert "failed login from" in caplog.text


def test_login_refusals(static):
    with TestClient(make_app(auth=make_auth()), base_url=BASE) as client:
        assert sign_in(client, origin="http://evil.example").status_code == 403
        assert sign_in(client, origin="null").status_code == 403
        assert sign_in(client, **{"sec-fetch-site": "cross-site"}).status_code == 403
        assert client.post("/logout", headers={"origin": "http://evil.example"}
                           ).status_code == 403
        assert client.post("/login", json={"token": TOKEN}).status_code == 415
        assert sign_in(client, "x" * 5000).status_code == 413
        many = "&".join(f"a{i}=1" for i in range(20))
        assert client.post("/login", content=many, headers={
            "content-type": "application/x-www-form-urlencoded"}).status_code == 400
        assert client.get("/logout").status_code == 405


def test_brute_force_is_limited(static):
    now = [1000.0]
    with TestClient(make_app(auth=make_auth(clock=lambda: now[0])), base_url=BASE) as client:
        for _ in range(auth_module.MAX_FAILURES):
            assert sign_in(client, "guess-guess-guess").status_code == 401
        blocked = sign_in(client)           # even the right one, or guessing would go on
        assert blocked.status_code == 429 and "set-cookie" not in blocked.headers
        assert blocked.headers["retry-after"] == "60" and "60 seconds" in blocked.text
        now[0] += auth_module.WINDOW_S
        assert sign_in(client).status_code == 303


def test_an_ended_session_ends_its_stream(static, monkeypatch):
    monkeypatch.setattr(server, "PING_SECONDS", 0.05)
    now = [1000.0]
    hub = FakeHub()
    with serving(make_app(hub, auth=make_auth(clock=lambda: now[0]))) as (_, url):
        with httpx.Client(base_url=url, timeout=5) as client:
            assert sign_in(client).status_code == 303
            with client.stream("GET", "/api/stream") as response:
                lines = response.iter_lines()
                assert read_event(lines)[0] == "snapshot"
                now[0] += auth_module.SESSION_S
                hub.emit("stats", {"secret": 1})
                rest = []
                while (event := read_event(lines)) is not None:
                    rest.append(event[0])
                assert "stats" not in rest
            expired = client.get("/api/stream")
            assert expired.status_code == 401
            assert expired.json() == {"error": "sign in required"}
        wait_for(lambda: not hub.subscribers)


def test_tls(static, tmp_path):
    openssl = shutil.which("openssl")
    if not openssl:
        pytest.skip("no openssl")
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", str(key), "-out", str(cert)],
                   check=True, capture_output=True, timeout=30)
    app = make_app(auth=make_auth(secure=True))
    sock = socket.create_server(("127.0.0.1", 0))
    srv = server.make_server(app, ssl_certfile=str(cert), ssl_keyfile=str(key))
    thread = threading.Thread(target=srv.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    try:
        wait_for(lambda: srv.started)
        url = f"https://127.0.0.1:{sock.getsockname()[1]}"
        context = ssl.create_default_context(cafile=str(cert))
        with httpx.Client(base_url=url, verify=context, timeout=5) as client:
            response = sign_in(client, origin=url)
            assert response.status_code == 303
            assert response.headers["set-cookie"].endswith("; Secure")
            assert client.get("/api/snapshot").status_code == 200
    finally:
        srv.should_exit = True
        thread.join(5)
        sock.close()
    assert not thread.is_alive()


# ---------------------------------------------------------------- behind a proxy

PUBLIC = "talos.example"
NAMED = {"host": PUBLIC, "origin": "https://" + PUBLIC}


def proxied_app(clock=time.monotonic, **kwargs):
    return make_app(auth=make_auth(clock=clock), public_hosts=[PUBLIC],
                    loopback_bind=True, **kwargs)


def peer(app, address="127.0.0.1"):
    return TestClient(app, base_url=BASE, client=(address, 50000))


def test_public_hosts_need_auth(static):
    with pytest.raises(ValueError):
        make_app(public_hosts=[PUBLIC])


def test_login_through_a_proxy(static):
    player = FakePlayer()
    with peer(proxied_app(source=player)) as client:
        assert client.get("/api/snapshot", headers=NAMED).status_code == 401
        assert client.get("/api/snapshot").status_code == 401      # direct too
        assert client.get("/api/snapshot", headers={"host": "x.example"}).status_code == 400
        response = sign_in(client, **NAMED)
        assert response.status_code == 303
        cookie = response.headers["set-cookie"]
        assert cookie.endswith("; Secure") and "HttpOnly" in cookie
        session = {**NAMED, "cookie": cookie.split(";")[0]}
        assert client.get("/api/snapshot", headers=session).status_code == 200
        assert post(client, "/api/play", {"id": "office"}, **session).status_code == 200
        # the proxy spelling out the default port
        assert post(client, "/api/reset", {}, **{**session, "host": PUBLIC + ":443"}
                    ).status_code == 200
        for origin in ("https://evil.example", "https://talos.example:8443",
                       "http://localhost"):
            refused = post(client, "/api/reset", {}, **{**session, "origin": origin})
            assert refused.status_code == 403, origin
        out = client.post("/logout", headers=session, follow_redirects=False)
        assert out.headers["set-cookie"].endswith("; Secure")
    assert len(player.played) == 1 and player.resets == 1


def test_a_direct_cookie_is_not_forced_secure(static):
    with peer(proxied_app()) as client:
        assert not sign_in(client).headers["set-cookie"].endswith("Secure")


@pytest.mark.parametrize("header", ["x-forwarded-host", "forwarded", "x-forwarded-for", "x-real-ip"])
def test_an_undeclared_proxy_is_refused(static, header):
    value = {header: "host=talos.example"}
    with peer(make_app(loopback_bind=True)) as client:
        assert client.get("/api/snapshot").status_code == 200      # no login on loopback
        for extra in ({}, {"host": PUBLIC}):
            for path in ("/", "/api/snapshot", "/healthz", "/js/main.js"):
                response = client.get(path, headers={**value, **extra})
                assert response.status_code == 400
                assert "--public-host" in response.text
                assert response.text.count("\n") == 1
        assert post(client, "/api/reset", {}, **value).status_code == 400
    with peer(make_app()) as client:        # not a loopback bind: just a header
        assert client.get("/api/snapshot", headers=value).status_code == 200


def test_a_stranger_behind_the_proxy_cannot_lock_the_owner_out(static):
    now = [1000.0]
    with peer(proxied_app(clock=lambda: now[0])) as client:
        for i in range(auth_module.MAX_FAILURES):      # a new "address" each time
            response = sign_in(client, "guess-guess-guess",
                               **{**NAMED, "x-forwarded-for": f"198.51.100.{i}"})
            assert response.status_code == 401
        for headers in (NAMED, {**NAMED, "x-forwarded-for": "203.0.113.9"},
                        {"x-forwarded-for": "203.0.113.9"}):   # Host: localhost
            assert sign_in(client, **headers).status_code == 429
        assert sign_in(client).status_code == 303      # straight to the server
        now[0] += auth_module.WINDOW_S
        assert sign_in(client, **NAMED).status_code == 303


def test_forwarded_for_never_chooses_the_bucket(static):
    with serving(make_app(auth=make_auth())) as (_, url):
        for i in range(auth_module.MAX_FAILURES + 1):
            response = httpx.post(url + "/login", data={"token": "guess-guess-guess"},
                                  headers={"x-forwarded-for": f"198.51.100.{i}"}, timeout=5)
        assert response.status_code == 429


# ---------------------------------------------------------------- scraping

BEARER = {"authorization": "Bearer " + TOKEN}


def test_bearer_token_opens_metrics_only(static, caplog):
    caplog.set_level(logging.DEBUG)
    player = FakePlayer()
    with peer(make_app(source=player, auth=make_auth())) as client:
        response = client.get("/metrics", headers=BEARER)
        assert response.status_code == 200 and "talos_uptime_seconds" in response.text
        assert "set-cookie" not in response.headers
        assert client.get("/metrics", headers={"authorization": "bearer " + TOKEN}
                          ).status_code == 200
        for path in ("/", "/api/snapshot", "/api/stream", "/api/scenarios",
                     "/js/main.js"):
            assert client.get(path, headers=BEARER, follow_redirects=False
                              ).status_code in (303, 401), path
        assert post(client, "/api/reset", {}, **BEARER).status_code == 401
        for bad in ("Basic " + TOKEN, TOKEN, "Bearer", ""):
            assert client.get("/metrics", headers={"authorization": bad}
                              ).status_code == 401, bad
        assert client.get("/metrics?access_token=" + TOKEN).status_code == 401
    ours = [r.getMessage() for r in caplog.records if r.name.startswith("talos")]
    assert not player.resets and not any(TOKEN in line for line in ours)


def test_wrong_bearer_tokens_count_like_failed_logins(static, caplog):
    now = [1000.0]
    wrong = {"authorization": "Bearer wrong-" + TOKEN}
    with peer(make_app(auth=make_auth(clock=lambda: now[0]))) as client:
        for _ in range(auth_module.MAX_FAILURES - 1):
            response = client.get("/metrics", headers=wrong)
            assert response.status_code == 401
            assert response.headers["www-authenticate"] == "Bearer"
        # a working scraper does not wipe someone else's failures
        assert client.get("/metrics", headers=BEARER).status_code == 200
        assert client.get("/metrics", headers=wrong).status_code == 401
        limited = client.get("/metrics", headers=BEARER)
        assert limited.status_code == 429 and limited.headers["retry-after"] == "60"
        assert sign_in(client).status_code == 429
        now[0] += auth_module.WINDOW_S
        assert client.get("/metrics", headers=BEARER).status_code == 200
    assert TOKEN not in caplog.text


def test_bearer_header_is_ignored_without_auth(static):
    with peer(make_app(loopback_bind=True)) as client:
        assert client.get("/metrics", headers={"authorization": "Bearer nonsense"}
                          ).status_code == 200


# ---------------------------------------------------------------- cross-site reads

@pytest.mark.parametrize("path", ["/api/snapshot", "/api/stream", "/api/scenarios",
                                  "/api/nope"])
def test_cross_site_reads_are_refused(static, path):
    hub = FakeHub()
    with TestClient(make_app(hub), base_url=BASE) as client:
        for method in ("GET", "HEAD"):
            response = client.request(method, path,
                                      headers={"sec-fetch-site": "Cross-Site"})
            assert response.status_code == 403
        assert client.get("/", headers={"sec-fetch-site": "cross-site"}).status_code == 200
        for site in ("same-origin", "none"):
            assert client.get("/api/snapshot",
                              headers={"sec-fetch-site": site}).status_code == 200
    assert not hub.subscribers


# ---------------------------------------------------------------- held connections

PARTIAL = b"GET / HTTP/1.1\r\nHost: localhost\r\n"
HEALTH = b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n"


def connect(url, data=b""):
    sock = socket.create_connection(("127.0.0.1", int(url.rsplit(":", 1)[1])), timeout=5)
    sock.sendall(data)
    return sock


def closed(sock, timeout=3.0, trickle=b""):
    """Whether the server ends the connection within `timeout`."""
    end = time.monotonic() + timeout
    sock.settimeout(0.1)
    while time.monotonic() < end:
        try:
            if trickle:
                sock.sendall(trickle)
            if not sock.recv(4096):
                return True
        except socket.timeout:
            pass
        except OSError:
            return True
    return False


@pytest.fixture
def quick(monkeypatch):
    monkeypatch.setattr(server, "HEADER_SECONDS", 0.6)
    monkeypatch.setattr(server, "BODY_SECONDS", 0.2)      # dropped at 2.2 s


@pytest.mark.parametrize("sent,trickle", [
    (b"", b""), (PARTIAL, b""), (PARTIAL, b"a"), (b"GET", b""),
], ids=["silent", "half", "trickled", "three-bytes"])
def test_an_unfinished_request_is_dropped(static, quick, sent, trickle):
    with serving(make_app()) as (_, url), connect(url, sent) as sock:
        assert closed(sock, trickle=trickle)


def test_a_kept_alive_connection_that_stalls_is_dropped(static, quick):
    with serving(make_app()) as (_, url), connect(url, HEALTH) as sock:
        assert b"200 OK" in sock.recv(4096)
        sock.sendall(PARTIAL)
        assert closed(sock)


def test_a_body_trickled_after_the_response_is_dropped(static, quick):
    head = b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nContent-Length: 9999\r\n\r\n"
    with serving(make_app()) as (_, url), connect(url, head) as sock:
        assert b"200 OK" in sock.recv(4096)
        assert closed(sock, timeout=4, trickle=b"a")


def test_a_stream_outlives_the_deadline(static, quick, monkeypatch):
    monkeypatch.setattr(server, "PING_SECONDS", 0.2)
    with serving(make_app()) as (_, url):
        with httpx.stream("GET", url + "/api/stream", timeout=5) as response:
            lines = response.iter_lines()
            end = time.monotonic() + 3
            while time.monotonic() < end:
                assert read_event(lines) is not None


def test_the_connection_cap(static, monkeypatch):
    monkeypatch.setattr(server, "MAX_CONNECTIONS", 20)
    monkeypatch.setattr(server, "PING_SECONDS", 0.2)
    with serving(make_app()) as (srv, url):
        held = [connect(url, PARTIAL) for _ in range(60)]
        try:
            # the longest waiting made room, and others are still served
            assert closed(held[0])
            wait_for(lambda: len(srv.server_state.connections) <= 20)
            assert httpx.get(url + "/healthz", timeout=2).status_code == 200
            assert not closed(held[-1], timeout=0.3)
        finally:
            for sock in held:
                sock.close()
        wait_for(lambda: not srv.server_state.connections)

        # every place taken by a response in progress: the newcomer is refused
        streams = [connect(url, b"GET /api/stream HTTP/1.1\r\nHost: localhost\r\n\r\n")
                   for _ in range(20)]
        try:
            for sock in streams:
                assert b"200 OK" in sock.recv(4096)
            with connect(url) as extra:
                assert closed(extra)
            streams[0].settimeout(5)            # the snapshot may still come first
            got = b""
            while b"ping" not in got:
                chunk = streams[0].recv(4096)
                assert chunk, "the stream ended"
                got += chunk
        finally:
            for sock in streams:
                sock.close()
        wait_for(lambda: not srv.server_state.connections)     # and it recovers
        assert httpx.get(url + "/healthz", timeout=2).status_code == 200


def not_reading(url, requests=1):
    """A client with a tiny buffer that asks for far more than it will ever read."""
    port = int(url.rsplit(":", 1)[1])
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
    sock.connect(("127.0.0.1", port))
    sock.setblocking(False)
    data = b"GET /css/app.css HTTP/1.1\r\nHost: localhost\r\n\r\n" * requests
    with contextlib.suppress(BlockingIOError):
        while data:
            data = data[sock.send(data):]
    return sock


@pytest.mark.parametrize("requests,size", [(3000, 20_000), (1, 20_000_000)],
                         ids=["many-queued", "one-large"])
def test_clients_that_never_read_do_not_shut_others_out(requests, size, static, monkeypatch):
    (static / "css").mkdir(exist_ok=True)
    (static / "css" / "app.css").write_text("x" * size)
    monkeypatch.setattr(server, "MAX_CONNECTIONS", 8)
    monkeypatch.setattr(server, "STALL_SECONDS", 2.0)
    with serving(make_app()) as (srv, url):
        held = [not_reading(url, requests) for _ in range(12)]
        try:
            wait_for(lambda: len(srv.server_state.connections) <= 8)
            time.sleep(0.5)
            assert httpx.get(url + "/healthz", timeout=3).status_code == 200
            wait_for(lambda: not srv.server_state.connections, timeout=8)
        finally:
            for sock in held:
                sock.close()


def test_a_stalled_tls_handshake_is_dropped(static, quick, tmp_path):
    openssl = shutil.which("openssl")
    if not openssl:
        pytest.skip("no openssl")
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(cert)],
                   check=True, capture_output=True, timeout=30)
    sock = socket.create_server(("127.0.0.1", 0))
    srv = server.make_server(make_app(), ssl_certfile=str(cert), ssl_keyfile=str(key))
    thread = threading.Thread(target=srv.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    try:
        wait_for(lambda: srv.started)
        url = f"https://127.0.0.1:{sock.getsockname()[1]}"
        with connect(url, b"\x16\x03\x01") as stalled:
            assert closed(stalled)
    finally:
        srv.should_exit = True
        thread.join(5)
        sock.close()
    assert not thread.is_alive()


FEW_FILES = """
import resource, socket, sys
sys.path.insert(0, sys.argv[1])
import test_server as t
from talos.web import server
server._connection_cap = lambda: 1000       # as if descriptors ran out some other way
server.HEADER_SECONDS = 2.0
sock = socket.create_server(("127.0.0.1", 0))
resource.setrlimit(resource.RLIMIT_NOFILE, (48, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
print(sock.getsockname()[1], flush=True)
server.make_server(t.make_app()).run(sockets=[sock])
"""


def answers(url):
    try:
        return httpx.get(url + "/healthz", timeout=1).status_code == 200
    except httpx.HTTPError:
        return False


def test_running_out_of_descriptors_is_quiet_and_passes(tmp_path):
    pytest.importorskip("resource")
    log = tmp_path / "stderr"
    with log.open("w") as errors:
        process = subprocess.Popen(
            [sys.executable, "-B", "-c", FEW_FILES, str(Path(__file__).parent)],
            stdout=subprocess.PIPE, stderr=errors, text=True)
    held = []
    try:
        url = f"http://127.0.0.1:{int(process.stdout.readline())}"
        wait_for(lambda: answers(url))
        held = [connect(url, PARTIAL) for _ in range(100)]
        time.sleep(3)
        for sock in held:
            sock.close()
        wait_for(lambda: answers(url), timeout=15)
    finally:
        for sock in held:
            sock.close()
        process.kill()
        process.wait()
    text = log.read_text()
    assert "cannot accept connections" in text, text[:2000]
    assert len(text) < 4000, (len(text), text[:2000])
