"""talos.web.auth: the token, sessions, expiry and the failed-login limit."""

import pytest

from talos.web import auth as auth_module
from talos.web.auth import Auth

TOKEN = "correct-horse-battery-staple"


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


def header(session):
    return f"other=1; talos_session={session}; x=y"


def test_short_tokens_are_refused():
    with pytest.raises(ValueError):
        Auth("x" * (auth_module.MIN_TOKEN - 1))
    Auth("x" * auth_module.MIN_TOKEN)


@pytest.mark.parametrize("guess", [
    "", TOKEN[:-1], TOKEN + "x", TOKEN.upper(), "é" * 30, "\udcff" * 20, "x" * 4000])
def test_wrong_tokens(guess):
    assert Auth(TOKEN).login(guess, "10.0.0.1") is None


def test_a_non_ascii_token_works():
    token = "pässwörter-sind-lang"
    assert Auth(token).login(token, "10.0.0.1")


def test_sessions():
    clock = Clock()
    auth = Auth(TOKEN, clock=clock)
    one, two = auth.login(TOKEN, "a"), auth.login(TOKEN, "a")
    assert one != two and TOKEN not in one and len(one) >= 40
    assert auth.valid(header(one)) and auth.valid(header(two))
    assert auth.valid(f"talos_session=stale; talos_session={one}")    # a tossed cookie
    for bad in (None, "", "talos_session=", "talos_session=nope", one,
                f"x_talos_session={one}", f"talos_session={one}x"):
        assert not auth.valid(bad), bad
    auth.logout(header(one))
    assert not auth.valid(header(one)) and auth.valid(header(two))
    clock.now += auth_module.SESSION_S - 1
    assert auth.valid(header(two))              # use does not extend it
    clock.now += 1
    assert not auth.valid(header(two)) and not auth._sessions


def test_the_session_store_is_bounded():
    auth = Auth(TOKEN)
    sessions = [auth.login(TOKEN, "a") for _ in range(auth_module.MAX_SESSIONS + 5)]
    assert len(auth._sessions) == auth_module.MAX_SESSIONS
    assert not auth.valid(header(sessions[0])) and auth.valid(header(sessions[-1]))


def test_limit_is_per_address_and_lapses():
    clock = Clock()
    auth = Auth(TOKEN, clock=clock)
    for _ in range(auth_module.MAX_FAILURES):
        assert auth.retry_after("10.0.0.1") == 0
        auth.login("guess", "10.0.0.1")
        clock.now += 1
    assert auth.retry_after("10.0.0.1") == 50
    assert auth.login(TOKEN, "10.0.0.1") is None
    assert auth.login(TOKEN, "10.0.0.2")            # the owner, elsewhere
    for _ in range(100):                            # trying while limited adds nothing
        auth.login("guess", "10.0.0.1")
    clock.now += 50
    assert auth.retry_after("10.0.0.1") == 0 and auth.login(TOKEN, "10.0.0.1")
    assert not auth._failures


@pytest.mark.parametrize("first,second,same", [
    ("2001:db8:1:2::1", "2001:db8:1:2:ffff::9", True),
    ("2001:db8:1:2::1", "2001:db8:1:3::1", False),
    ("fe80::1%eth0", "fe80::2%eth1", True),
    ("::ffff:10.0.0.1", "10.0.0.1", True),
    ("::ffff:10.0.0.1", "::ffff:10.0.0.2", False),
    ("testclient", "testclient", True)])
def test_what_counts_as_one_address(first, second, same):
    auth = Auth(TOKEN)
    for _ in range(auth_module.MAX_FAILURES):
        auth.login("guess", first)
    assert bool(auth.retry_after(second)) is same


def test_remembered_failures_are_bounded():
    auth = Auth(TOKEN)
    for i in range(auth_module.MAX_CLIENTS * 2):
        auth.login("guess", f"10.{i >> 16}.{(i >> 8) & 255}.{i & 255}")
    assert len(auth._failures) == auth_module.MAX_CLIENTS


def test_cookie_flags():
    assert Auth(TOKEN).set_cookie("s") == (
        "talos_session=s; Path=/; Max-Age=43200; HttpOnly; SameSite=Strict")
    secure = Auth(TOKEN, secure=True)
    assert secure.set_cookie("s").endswith("; Secure")
    assert "Max-Age=0" in secure.clear_cookie()
