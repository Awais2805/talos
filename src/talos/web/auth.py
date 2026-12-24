"""Sessions for remote access: one shared token in, a session cookie out.

See docs/web-client.md, Remote access. Everything is in memory and bounded, and
runs on the event loop thread, so nothing here locks. A restart signs everyone
out. Neither the token nor a session id is ever logged.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import math
import secrets
import time
from collections import OrderedDict, deque

MIN_TOKEN = 16
MAX_TOKEN = 1024            # percent-encoded it still fits the 4 KB login body
COOKIE = "talos_session"
SESSION_S = 12 * 3600       # from login; use does not extend it
MAX_SESSIONS = 64           # only a correct token makes one; the oldest goes first
MAX_FAILURES = 10           # per client address ...
WINDOW_S = 60               # ... in this many seconds
MAX_CLIENTS = 1024          # addresses remembered


def _digest(text: str) -> bytes:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).digest()


def _client(host: str) -> str:
    """One IPv6 machine holds a whole /64, so that is what gets limited."""
    try:
        address = ipaddress.ip_address(host.split("%")[0])
    except ValueError:
        return host
    if address.version == 4:
        return str(address)
    if address.ipv4_mapped:
        return str(address.ipv4_mapped)
    return str(ipaddress.ip_network((int(address) >> 64 << 64, 64)))


def _sessions_in(cookie_header: str | None):
    for part in (cookie_header or "").split(";"):
        name, _, value = part.strip().partition("=")
        if name == COOKIE and value:
            yield _digest(value)


class Auth:
    """Failed attempts are limited per address, never globally, and the limit
    lapses on its own.

    Everyone behind a reverse proxy shares one address, so a stranger guessing
    through it can keep the owner from signing in *through the proxy* for as long
    as they keep at it. They cannot lock the owner out for good: attempts made
    straight to the server (on the machine, or over an SSH tunnel) are counted
    apart, sessions already open carry on, and the limit ends WINDOW_S after the
    guessing does. Letting the right token through while limited would avoid
    this, but would also let guesses run at full speed."""

    def __init__(self, token: str, *, secure: bool = False, clock=time.monotonic):
        if len(token) < MIN_TOKEN:
            raise ValueError(f"the access token must be at least {MIN_TOKEN} characters")
        self._token = _digest(token)
        self.secure = secure
        self.clock = clock
        self._sessions: OrderedDict[bytes, float] = OrderedDict()   # digest -> expiry
        self._failures: OrderedDict[str, deque] = OrderedDict()

    def retry_after(self, client: str) -> int:
        """Seconds this address must wait before another attempt; 0 if none."""
        key = _client(client)
        times = self._failures.get(key)
        if times is None:
            return 0
        now = self.clock()
        while times and now - times[0] >= WINDOW_S:
            times.popleft()
        if not times:
            del self._failures[key]
        if len(times) < MAX_FAILURES:
            return 0
        return max(1, math.ceil(times[0] + WINDOW_S - now))

    def check(self, token: str, client: str) -> bool:
        """Is this the token? A wrong one counts against the address, and while
        the address is limited even the right one is refused."""
        if self.retry_after(client):
            return False
        key = _client(client)
        # Comparing digests takes the same time whatever the guess or its length.
        if not hmac.compare_digest(_digest(token), self._token):
            self._failures.setdefault(key, deque(maxlen=MAX_FAILURES)).append(self.clock())
            self._failures.move_to_end(key)
            while len(self._failures) > MAX_CLIENTS:
                self._failures.popitem(last=False)
            return False
        return True

    def login(self, token: str, client: str) -> str | None:
        """A new session id, or None."""
        if not self.check(token, client):
            return None
        self._failures.pop(_client(client), None)
        session = secrets.token_urlsafe(32)
        self._sessions[_digest(session)] = self.clock() + SESSION_S
        while len(self._sessions) > MAX_SESSIONS:
            self._sessions.popitem(last=False)
        return session

    def valid(self, cookie_header: str | None) -> bool:
        now = self.clock()
        for key in _sessions_in(cookie_header):
            expiry = self._sessions.get(key)
            if expiry is not None:
                if now < expiry:
                    return True
                del self._sessions[key]
        return False

    def logout(self, cookie_header: str | None) -> None:
        for key in _sessions_in(cookie_header):
            self._sessions.pop(key, None)

    def _cookie(self, value: str, age: int, secure: bool) -> str:
        secure = "; Secure" if self.secure or secure else ""
        return f"{COOKIE}={value}; Path=/; Max-Age={age}; HttpOnly; SameSite=Strict{secure}"

    def set_cookie(self, session: str, *, secure: bool = False) -> str:
        """`secure` forces the flag for a request that came in over HTTPS elsewhere."""
        return self._cookie(session, SESSION_S, secure)

    def clear_cookie(self, *, secure: bool = False) -> str:
        return self._cookie("", 0, secure)
