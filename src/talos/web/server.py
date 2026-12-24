"""The HTTP face of the web client: snapshot, SSE stream, playback, static files.

See docs/web-client.md. Nothing here interprets traffic; it serialises what the
hub holds. The only things a browser can change are what is being played and,
with remote access, its own login.
"""

import asyncio
import base64
import contextlib
import functools
import hashlib
import ipaddress
import json
import logging
import math
import mimetypes
import re
import time
from dataclasses import replace
from pathlib import Path
from urllib.parse import parse_qs

import h11
from starlette.applications import Starlette
from starlette.datastructures import Headers, MutableHeaders
from starlette.middleware import Middleware
from starlette.requests import ClientDisconnect
from starlette.responses import PlainTextResponse, Response, StreamingResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

logger = logging.getLogger(__name__)

STATIC = Path(__file__).with_name("static")
PING_SECONDS = 15.0
LOOPBACK_HOSTS = ("localhost", "127.0.0.1", "[::1]")
WILDCARD_HOSTS = ("0.0.0.0", "::")
MAX_BODY = 4096
BODY_SECONDS = 10.0       # to send a whole request body
MAX_STREAMS = 32
MAX_CONNECTIONS = 256     # also at most half the file descriptor limit
HEADER_SECONDS = 10.0     # to send a request line and its headers
STALL_SECONDS = 60.0         # a client that reads nothing for this long is dropped
ACCEPT_BACKLOG = 128      # asyncio accepts this many at a go, before the cap sees them
# Reachable without a session: app.css styles the login page, the favicon is empty.
PUBLIC_PATHS = ("/healthz", "/login", "/logout", "/css/app.css", "/favicon.ico")
_FORWARDING = ("forwarded", "x-forwarded-for", "x-forwarded-host", "x-real-ip")
_PROXY_REFUSAL = ("talos web was reached through a proxy it was not told about; "
                  "restart it with --public-host NAME\n")
_CROSS_SITE = {"error": "cross-site request refused"}
_LIVE_REFUSAL = "live mode shows what the sensors see; there is nothing to play"

_HOST_HEADER = re.compile(r"(\[[0-9a-f:.]+\]|[^\[\]:/]+)(:\d{1,5})?")
_IMPORT_MAP = re.compile(
    r"<script\b[^>]*\btype\s*=\s*[\"']importmap[\"'][^>]*>(.*?)</script>",
    re.DOTALL | re.IGNORECASE)

# Some platforms map .js to text/plain, which browsers refuse to run as a module.
mimetypes.add_type("text/javascript", ".js")


def _csp(script_hashes=(), form_action="'none'") -> str:
    scripts = " ".join(["'self'", *script_hashes])
    return (f"default-src 'self'; script-src {scripts}; style-src 'self'; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
            f"form-action {form_action}")


def _host_name(scope) -> str | None:
    """The name in the one Host header, lower case and without its port."""
    values = [v for k, v in scope["headers"] if k == b"host"]
    if len(values) != 1:
        return None
    match = _HOST_HEADER.fullmatch(values[0].decode("latin-1").lower())
    return match.group(1) if match else None


def _is_loopback_peer(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_loopback
    except ValueError:
        return False


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


class _Guard:
    """Host allow-list, allowed methods, same-origin POSTs, the session, and
    security and cache headers.

    Plain ASGI, not BaseHTTPMiddleware, which gets in the way of noticing that
    a streaming client has gone.
    """

    def __init__(self, app, allowed_hosts, auth=None, public_hosts=(),
                 loopback_bind=False):
        self.app = app
        self.auth = auth
        self.public_hosts = frozenset(public_hosts)
        # Loopback with no public name: anything forwarding to us is a mistake
        # that would publish the page, perhaps with no login.
        self.refuse_forwarded = loopback_bind and not self.public_hosts
        self.posts = {"/api/play": "POST", "/api/reset": "POST"}
        if auth is not None:
            self.posts.update({"/login": "GET, HEAD, POST", "/logout": "POST"})
        extra = {h.lower() for h in allowed_hosts or ()}
        # A wildcard bind is reached by whatever address the machine has. IP
        # literals are safe to accept: DNS rebinding needs a domain name.
        self.any_ip = bool(extra.intersection(WILDCARD_HOSTS))
        self.hosts = set(LOOPBACK_HOSTS) | self.public_hosts | {
            f"[{h}]" if ":" in h and not h.startswith("[") else h for h in extra}

    def _host_allowed(self, scope) -> bool:
        host = _host_name(scope)
        if host is None:
            return False
        return host in self.hosts or (self.any_ip and _is_ip(host))

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            return await self.app(scope, receive, send)
        if scope["type"] != "http":
            return await send({"type": "websocket.close", "code": 1008})

        path = scope["path"]
        cache = ("no-store" if path in ("/healthz", "/metrics", "/login", "/logout")
                 or path.startswith("/api/") else "no-cache")

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers.setdefault("content-security-policy", _csp())
                headers["x-content-type-options"] = "nosniff"
                headers.setdefault("referrer-policy", "no-referrer")
                headers["cache-control"] = cache
            await send(message)

        app = self._refusal(scope) or self.app
        await app(scope, receive, send_with_headers)

    def _refusal(self, scope):
        """The response that ends this request here, or None."""
        if self.refuse_forwarded and any(
                k.decode("latin-1").lower() in _FORWARDING for k, _ in scope["headers"]):
            return PlainTextResponse(_PROXY_REFUSAL, status_code=400,
                                     headers={"connection": "close"})
        if not self._host_allowed(scope):
            return PlainTextResponse("host not allowed\n", status_code=400)
        method, path = scope["method"], scope["path"]
        if method == "POST" and path in self.posts:
            if not _same_origin(scope):
                return _json(_CROSS_SITE, 403, {"connection": "close"})
        elif method not in ("GET", "HEAD"):
            return PlainTextResponse(
                "method not allowed\n", status_code=405,
                headers={"allow": self.posts.get(path, "GET, HEAD")})
        elif path.startswith("/api/") and _cross_site(scope):
            return _json(_CROSS_SITE, 403)
        if (self.auth is None or path in PUBLIC_PATHS
                or self.auth.valid(Headers(scope=scope).get("cookie"))):
            return None
        if path == "/metrics":      # the one route a scraper's token opens
            scheme, _, token = Headers(scope=scope).get("authorization", "").partition(" ")
            if scheme.lower() == "bearer":
                return self._bearer_refusal(scope, token.strip())
        closing = {"connection": "close"}    # a request body is left unread
        if path.startswith("/api/"):
            return _json({"error": "sign in required"}, 401, closing)
        if method != "POST" and (
                path == "/" or "text/html" in Headers(scope=scope).get("accept", "")):
            return Response(status_code=303, headers={"location": "/login"})
        return PlainTextResponse("sign in required\n", status_code=401,
                                 headers=closing)

    def bucket(self, scope) -> str:
        """Whose failed attempts these are. A proxy on this machine is one
        client, whatever X-Forwarded-For says, since anyone can write that."""
        peer = (scope.get("client") or ("",))[0]
        if (self.public_hosts and _is_loopback_peer(peer)
                and (_host_name(scope) in self.public_hosts
                     or any(k.decode("latin-1") in _FORWARDING
                            for k, _ in scope["headers"]))):
            return "proxy"
        return peer

    def _bearer_refusal(self, scope, token: str):
        client = self.bucket(scope)
        wait = self.auth.retry_after(client)
        if wait:
            return PlainTextResponse("too many failed attempts\n", status_code=429,
                                     headers={"retry-after": str(wait)})
        if self.auth.check(token, client):
            return None
        logger.warning("wrong bearer token from %s", client)
        return PlainTextResponse("wrong token\n", status_code=401,
                                 headers={"www-authenticate": "Bearer"})


def _cross_site(scope) -> bool:
    """The browser says another site started this request."""
    return "cross-site" in (
        v.strip().lower() for v in Headers(scope=scope).getlist("sec-fetch-site"))


def _same_origin(scope) -> bool:
    """A browser may only POST from our own page; other clients send no Origin."""
    headers = Headers(scope=scope)
    if _cross_site(scope):
        return False
    origins = headers.getlist("origin")
    if not origins:
        return True
    scheme, _, netloc = origins[0].lower().partition("://")
    if len(origins) != 1 or scheme not in ("http", "https"):
        return False
    # A proxy may spell out the default port that the browser leaves off.
    port = ":443" if scheme == "https" else ":80"
    return netloc.removesuffix(port) == headers.get("host", "").lower().removesuffix(port)


class _Refused(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


async def _read_body(request, content_type: str) -> bytes:
    """At most MAX_BODY bytes, whatever Content-Length says, and not forever."""
    given = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if given != content_type:
        raise _Refused(415, f"Content-Type must be {content_type}")
    too_big = _Refused(413, f"request body over {MAX_BODY} bytes")
    length = request.headers.get("content-length", "")
    if length.isdigit() and (len(length) > 9 or int(length) > MAX_BODY):
        raise too_big

    async def read():
        body = bytearray()
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_BODY:
                raise too_big
        return bytes(body)

    try:
        return await asyncio.wait_for(read(), BODY_SECONDS)
    except asyncio.TimeoutError:
        raise _Refused(408, "request body took too long") from None
    except ClientDisconnect:
        raise _Refused(400, "request body cut short") from None


def _bounded_int(text: str) -> int:
    if len(text) > 20:
        raise ValueError("number too long")
    return int(text)


def _finite_float(text: str) -> float:
    number = float(text)
    if not math.isfinite(number):
        raise ValueError("number out of range")
    return number


async def _read_object(request) -> dict:
    """A flat JSON object: no Spec has anything nested."""
    body = await _read_body(request, "application/json")
    try:
        data = json.loads(body.decode("utf-8"), parse_int=_bounded_int,
                          parse_float=_finite_float, parse_constant=_finite_float)
    except (ValueError, RecursionError):
        raise _Refused(400, "body is not valid JSON") from None
    if not isinstance(data, dict) or any(
            isinstance(v, (dict, list)) for v in data.values()):
        raise _Refused(400, "body must be a JSON object of plain values")
    return data


class _EventStream(StreamingResponse):

    def __init__(self, content, on_close, **kwargs):
        super().__init__(content, **kwargs)
        self.on_close = on_close

    async def __call__(self, scope, receive, send):
        try:
            await super().__call__(scope, receive, send)
        finally:
            # A disconnect can land while sending, outside the generator; close
            # it now so its subscriber is not left for the garbage collector.
            try:
                await self.body_iterator.aclose()
            finally:
                self.on_close()


def _dumps(data) -> str:
    return json.dumps(data, allow_nan=False, separators=(",", ":"))


def _json(data, status: int = 200, headers=None) -> Response:
    return Response(_dumps(data), status_code=status, headers=headers,
                    media_type="application/json")


def _event(name: str, data) -> bytes:
    return f"event: {name}\ndata: {_dumps(data)}\n\n".encode()


def _source_failed(hub, source, exc: BaseException) -> None:
    """Show the failure where the person is looking: on the sensors."""
    from talos.web.model import Sensor

    message = f"source failed: {type(exc).__name__}: {exc}"[:300]
    sensors = [Sensor(**d) for d in hub.snapshot()["sensors"]] or [
        Sensor("source", "source", {"live": "zeek"}.get(source.mode, source.mode))]
    for sensor in sensors:
        hub.update_sensor(replace(sensor, state="down", message=message))


def _metrics(snapshot: dict, clients: int, uptime: float, healthy: bool) -> str:
    """Prometheus text format."""
    stats = snapshot.get("stats", {})
    lines = []

    def metric(name, kind, help_text, *samples):
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} {kind}")
        lines.extend(f"{name}{labels} {value}" for labels, value in samples)

    def label(text):
        return str(text).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")

    for name, key, help_text in (
            ("talos_flows_total", "flows_total", "Flows since the last reset."),
            ("talos_alerts_total", "alerts_total", "Alerts since the last reset."),
            ("talos_dropped_events_total", "dropped",
             "Events dropped for slow stream clients since the last reset.")):
        metric(name, "counter", help_text, ("", stats.get(key, 0)))
    metric("talos_stream_clients", "gauge", "Open event streams.", ("", clients))
    metric("talos_sensor_up", "gauge", "1 when the sensor is up.",
           *((f'{{sensor="{label(x["id"])}"}}', int(x["state"] == "up"))
             for x in snapshot.get("sensors", [])))
    metric("talos_healthy", "gauge", "0 when the hub or the source has stopped by error.",
           ("", int(healthy)))
    metric("talos_uptime_seconds", "gauge", "Seconds since the server started.",
           ("", round(uptime, 3)))
    return "\n".join(lines) + "\n"


def create_app(hub, source, allowed_hosts=None, auth=None, public_hosts=(),
               loopback_bind=False) -> Starlette:
    """Build the app. `allowed_hosts` are names accepted besides loopback; with
    `auth` (web.auth.Auth) everything but PUBLIC_PATHS needs a session.

    `public_hosts` are the names a reverse proxy serves us under: they are
    accepted, get Secure cookies, and require `auth`. `loopback_bind` says we
    listen on loopback only, so without them a forwarded request is refused."""
    if public_hosts and auth is None:
        raise ValueError("public hosts need auth")
    guard_options = dict(allowed_hosts=allowed_hosts, auth=auth,
                         public_hosts=public_hosts, loopback_bind=loopback_bind)
    buckets = _Guard(None, **guard_options)
    streams: set[asyncio.Queue] = set()
    clients: set[object] = set()     # one per stream response, taken before it starts
    failed: set[str] = set()         # "hub", "source": stopped by error
    tasks: dict[str, asyncio.Task] = {}
    closing = False
    started = time.monotonic()
    player = source if hasattr(source, "catalogue") else None

    def close_streams() -> None:
        nonlocal closing
        closing = True
        for queue in streams:
            if queue.full():
                queue.get_nowait()
            queue.put_nowait(None)

    async def run_source():
        try:
            await source.run(hub)
        except Exception as exc:
            failed.add("source")
            logger.exception("the %s source stopped with an error", source.mode)
            _source_failed(hub, source, exc)

    async def run_hub():
        try:
            await hub.run()
            logger.error("the hub stopped")
        except Exception:
            logger.exception("the hub stopped with an error")
        failed.add("hub")

    @contextlib.asynccontextmanager
    async def lifespan(app):
        nonlocal closing, started
        closing = False
        started = time.monotonic()
        failed.clear()
        tasks["hub"] = asyncio.create_task(run_hub())
        tasks["source"] = asyncio.create_task(run_source())
        try:
            yield
        finally:
            close_streams()
            for task in tasks.values():
                task.cancel()
            await asyncio.gather(*tasks.values(), return_exceptions=True)

    async def index(request):
        # Read once, so the hash is of exactly the bytes served. read_text
        # turns CRLF into LF, as the HTML parser does before hashing.
        html = (STATIC / "index.html").read_text(encoding="utf-8")
        hashes = [
            "'sha256-%s'" % base64.b64encode(
                hashlib.sha256(text.encode()).digest()).decode()
            for text in _IMPORT_MAP.findall(html)]
        return Response(html, media_type="text/html",
                        headers={"content-security-policy": _csp(hashes)})

    async def favicon(request):       # browsers ask unprompted; there is none
        return Response(status_code=204)

    async def healthz(request):
        return _json({"ok": not failed, "mode": source.mode}, 503 if failed else 200)

    async def metrics(request):
        text = _metrics(hub.snapshot(), len(clients),
                        time.monotonic() - started, not failed)
        return Response(text, media_type="text/plain; version=0.0.4")

    async def snapshot(request):
        return _json(hub.snapshot())

    async def scenarios(request):
        # tells the page whether there is a session to sign out of
        signed_in = bool(auth and auth.valid(request.headers.get("cookie")))
        if player is None or source.mode == "live":
            return _json({"enabled": False, "signed_in": signed_in, "limits": {},
                          "entries": [], "note":
                          _LIVE_REFUSAL if source.mode == "live"
                          else "this source cannot be changed from the page"})
        from talos.web.sources import simulate
        from talos.web.sources.player import SPEED

        catalogue = player.catalogue
        return _json({"enabled": True, "signed_in": signed_in, "note": catalogue.note,
                      "limits": {**simulate.LIMITS, "speed": SPEED},
                      "entries": [e.to_dict() for e in catalogue.entries()]})

    def revive() -> bool:
        """A player that died takes a new Spec, then has to be run again."""
        task = tasks.get("source")
        if "source" in failed and task and task.done() and not closing:
            failed.discard("source")
            tasks["source"] = asyncio.create_task(run_source())
            return True
        return False

    async def change(request, action):
        """Run a playback action on the request body; errors become {error}."""
        try:
            return _json(await action(await _read_object(request)))
        except _Refused as exc:
            return _json({"error": str(exc)}, exc.status, {"connection": "close"})
        except ValueError as exc:
            line = (str(exc).strip().splitlines() or ["invalid request"])[0]
            return _json({"error": line[:300]}, 400)
        except Exception:
            logger.exception("%s failed", request.url.path)
            return _json({"error": "internal error; see the server log"}, 500)

    async def play(request):
        async def action(spec):
            if player is None or source.mode == "live":
                raise _Refused(409, _LIVE_REFUSAL if source.mode == "live"
                               else "this source cannot be changed from the page")
            playback = await player.play(spec)
            if revive():        # it starts the Spec only now: wait to say what plays, not null
                for _ in range(50):
                    if playback is not None:
                        break
                    await asyncio.sleep(0.1)
                    playback = getattr(hub, "playback", None)
            logger.info("now playing %s", spec.get("id"))
            return {"playback": playback}
        return await change(request, action)

    async def reset(request):
        async def action(body):
            if body:
                raise _Refused(400, "reset takes an empty object")
            if source.mode == "live":
                hub.reset(keep_sensors=True)
            elif player is None:
                raise _Refused(409, "this source cannot be reset from the page")
            else:
                await player.reset()
                revive()
            logger.info("reset")
            return {"ok": True}
        return await change(request, action)

    async def events(cookie):
        if closing:
            return
        # Subscribe before the snapshot so nothing falls between the two.
        queue = hub.subscribe()
        streams.add(queue)
        try:
            yield _event("snapshot", hub.snapshot())
            while True:
                try:
                    item = await asyncio.wait_for(queue.get(), PING_SECONDS)
                except asyncio.TimeoutError:
                    item = ()
                # A session that ended stops receiving traffic; the reconnect gets 401.
                if item is None or closing or (auth and not auth.valid(cookie)):
                    return
                if not item:
                    yield b": ping\n\n"
                    continue
                yield _event(*item)
                # The hub has dropped this queue; ending the response makes the
                # browser reconnect and start from a fresh snapshot.
                if item[0] == "resync":
                    return
        finally:
            streams.discard(queue)
            hub.unsubscribe(queue)

    async def stream(request):
        if request.method == "HEAD":
            return Response(media_type="text/event-stream")
        if len(clients) >= MAX_STREAMS:
            logger.info("refused a stream: %d are open", MAX_STREAMS)
            return _json({"error": "too many open streams"}, 503, {"retry-after": "5"})
        slot = object()
        clients.add(slot)
        return _EventStream(events(request.headers.get("cookie")),
                            on_close=lambda: clients.discard(slot),
                            media_type="text/event-stream",
                            headers={"x-accel-buffering": "no"})

    def login_page(request, status=200, error="", retry_after=0):
        html = (STATIC / "login.html").read_text(encoding="utf-8")
        if error:     # fixed text from this file, never anything from the request
            html = html.replace('data-slot="error" hidden></p>',
                                f'data-slot="error">{error}</p>')
        elif auth.valid(request.headers.get("cookie")):
            html = html.replace('data-slot="signin">', 'data-slot="signin" hidden>')
            html = html.replace('data-slot="signout" hidden>', 'data-slot="signout">')
        headers = {
            "content-security-policy": _csp(form_action="'self'"),
            # no-referrer would make the browser send `Origin: null` with the form
            "referrer-policy": "same-origin"}
        if retry_after:
            headers["retry-after"] = str(retry_after)
        return Response(html, status_code=status, media_type="text/html",
                        headers=headers)

    async def login(request):
        if request.method != "POST":
            return login_page(request)
        client = buckets.bucket(request.scope)
        try:
            body = await _read_body(request, "application/x-www-form-urlencoded")
            fields = parse_qs(body.decode("latin-1"), max_num_fields=4)
        except (_Refused, ValueError) as exc:
            return login_page(request, getattr(exc, "status", 400),
                              "That request could not be read.")
        wait = auth.retry_after(client)
        if wait:
            return login_page(request, 429, "Too many failed attempts. Wait "
                              f"{wait} seconds and try again.", wait)
        session = auth.login(fields.get("token", [""])[0].strip(), client)
        if session is None:
            logger.warning("failed login from %s", client)
            return login_page(request, 401, "That token is not right.")
        auth.logout(request.headers.get("cookie"))
        logger.info("login from %s", client)
        return Response(status_code=303, headers={
            "location": "/", "set-cookie": auth.set_cookie(
                session, secure=_host_name(request.scope) in public_hosts)})

    async def logout(request):
        auth.logout(request.headers.get("cookie"))
        return Response(status_code=303, headers={
            "location": "/login", "set-cookie": auth.clear_cookie(
                secure=_host_name(request.scope) in public_hosts),
            "connection": "close"})

    routes = [
        Route("/", index),
        Route("/favicon.ico", favicon),
        Route("/healthz", healthz),
        Route("/metrics", metrics),
        Route("/api/snapshot", snapshot),
        Route("/api/stream", stream),
        Route("/api/scenarios", scenarios),
        Route("/api/play", play, methods=["POST"]),
        Route("/api/reset", reset, methods=["POST"]),
    ]
    if auth is not None:
        routes += [Route("/login", login, methods=["GET", "POST"]),
                   Route("/logout", logout, methods=["POST"])]
    app = Starlette(
        routes=[*routes,
                *(Mount(f"/{name}", StaticFiles(directory=STATIC / name, check_dir=False))
                  for name in ("js", "css", "vendor"))],
        middleware=[Middleware(_Guard, **guard_options)],
        lifespan=lifespan,
    )
    app.state.close_streams = close_streams
    return app


def _connection_cap() -> int:
    try:
        import resource

        files = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    except (ImportError, OSError):
        return MAX_CONNECTIONS
    return MAX_CONNECTIONS if files < 0 else min(MAX_CONNECTIONS, max(16, files // 2))


def _guarded_protocol():
    """uvicorn's HTTP/1.1 protocol with what it lacks: a deadline for sending a
    request and a cap on open connections.

    At the cap the connection that has waited longest without finishing its
    request makes room, else the one that has gone longest without reading its
    response, so someone holding sockets open does not shut others out. A
    response that is being read, such as an event stream, has no deadline and is
    never dropped for room; one nobody reads is dropped after STALL_SECONDS.
    """
    from uvicorn.protocols.http.h11_impl import H11Protocol

    cap = _connection_cap()
    waiting: dict = {}        # protocols owing us the rest of a request, oldest first
    stalled: dict = {}        # protocols whose client has stopped reading, oldest first

    class Protocol(H11Protocol):
        deadline_handle = None
        stall_handle = None
        phase = None          # "headers" or "body" while waiting, else None

        def connection_made(self, transport):
            super().connection_made(transport)
            if len(self.connections) > cap:
                victim = next(iter(waiting), None) or next(iter(stalled), self)
                victim.drop()
                if victim is self:
                    return
            self.watch()

        def data_received(self, data):
            super().data_received(data)
            # The next request sent before this response is done: allowed, but no browser
            # does it, and thousands queued so would keep this place busy. Answer one, close.
            if self.conn.their_state is h11.DONE and self.conn.trailing_data[0] and self.cycle:
                self.cycle.keep_alive = False
            self.watch()

        def connection_lost(self, exc):
            self.unwatch()
            self.unstall()
            super().connection_lost(exc)

        def pause_writing(self):        # the client is not reading: its buffers are full
            super().pause_writing()
            self.unstall()
            self.stall_handle = self.loop.call_later(STALL_SECONDS, self.drop)
            stalled[self] = None

        def resume_writing(self):
            self.unstall()
            super().resume_writing()

        def unstall(self):
            if self.stall_handle:
                self.stall_handle.cancel()
            self.stall_handle = None
            stalled.pop(self, None)

        def shutdown(self):
            if self.stall_handle:       # waiting for it would only run out the clock
                self.drop()
            else:
                super().shutdown()

        def watch(self):
            """Start the deadline for the part of a request still to come. It runs
            from when that part began; trickling bytes does not extend it."""
            state = self.conn.their_state
            phase = ("headers" if state is h11.IDLE
                     else "body" if state is h11.SEND_BODY else None)
            if phase == self.phase or self.transport.is_closing():
                return
            self.unwatch()
            if phase:
                # a slow body gets the app's 408 first
                seconds = HEADER_SECONDS if phase == "headers" else BODY_SECONDS + 2
                self.phase = phase
                self.deadline_handle = self.loop.call_later(seconds, self.drop)
                waiting[self] = None

        def unwatch(self):
            if self.deadline_handle:
                self.deadline_handle.cancel()
            self.deadline_handle = self.phase = None
            waiting.pop(self, None)

        def drop(self):
            self.unwatch()
            self.unstall()
            self.connections.discard(self)     # its place is free from now
            self.transport.abort()

    return Protocol


def _quiet_accept_errors(loop) -> None:
    """Out of descriptors, asyncio logs a traceback for every waiting connection."""
    last = -math.inf

    def handle(loop, context):
        nonlocal last
        if not str(context.get("message", "")).startswith("socket.accept()"):
            loop.default_exception_handler(context)
        elif loop.time() - last >= 60:
            last = loop.time()
            logger.error("cannot accept connections: %s",
                         context.get("exception") or "out of resources")

    loop.set_exception_handler(handle)


def make_server(app: Starlette, **options):
    """A uvicorn server that can stop while browsers hold streams open.

    uvicorn waits for open responses before it runs the lifespan shutdown, so
    an endless stream has to be ended first.
    """
    import uvicorn

    class Server(uvicorn.Server):
        async def startup(self, sockets=None):
            loop = asyncio.get_running_loop()
            _quiet_accept_errors(loop)
            if self.config.is_ssl:      # a stalled handshake never reaches the protocol
                loop.create_server = functools.partial(
                    loop.create_server, ssl_handshake_timeout=HEADER_SECONDS)
            await super().startup(sockets=sockets)

        async def shutdown(self, sockets=None):
            app.state.close_streams()
            await super().shutdown(sockets=sockets)

    # timeout_graceful_shutdown: a client that stopped reading blocks its send.
    # proxy_headers: uvicorn would otherwise take a client address from
    # X-Forwarded-For, which would let a caller choose its own rate-limit bucket.
    # loop and http are fixed: the limits above are written against these two.
    settings = dict(log_config=None, log_level="warning", access_log=False,
                    loop="asyncio", http=_guarded_protocol(), ws="none",
                    backlog=ACCEPT_BACKLOG, proxy_headers=False,
                    server_header=False, timeout_graceful_shutdown=2)
    return Server(uvicorn.Config(app, **{**settings, **options}))
