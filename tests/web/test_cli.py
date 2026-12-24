"""`talos web` argument handling, source choice and serving."""

import contextlib
import json
import logging
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import time
import types

import pytest

httpx = pytest.importorskip("httpx")

from talos import cli as talos_cli
from talos.web import cli


class Recorder:
    def __init__(self):
        self.calls = []


TOKEN = "correct-horse-battery-staple"


@pytest.fixture(autouse=True)
def no_token_env(monkeypatch):
    monkeypatch.delenv(cli.TOKEN_ENV, raising=False)


@pytest.fixture
def sources(monkeypatch):
    """Fake source modules, so only the choosing is under test."""
    made = Recorder()

    class Live:
        mode = "live"

        def __init__(self, dirs):
            made.calls.append(("live", dirs))

    class Catalogue:
        def __init__(self, config=None):
            made.config = config

        def add_file(self, path, **kwargs):
            made.calls.append(("file", path, kwargs))
            return "file:c.log"

        def add_dataset(self, name, **kwargs):
            made.calls.append(("dataset", name, kwargs))
            return f"lake:{name}"

        def entries(self):
            return [types.SimpleNamespace(id=i, group="simulation")
                    for i in ("office", "ddos")]

        def build(self, spec):
            if spec.get("attackers", 0) > 60:
                raise ValueError("attackers must be a whole number from 0 to 60")
            return types.SimpleNamespace(mode="demo")

    class Player:
        mode = "demo"

        def __init__(self, catalogue, spec):
            made.calls.append(("player", spec))

    for name, attrs in (("zeek", {"ZeekLogSource": Live}),
                        ("player", {"Catalogue": Catalogue, "Player": Player})):
        module = types.ModuleType(f"talos.web.sources.{name}")
        vars(module).update(attrs)
        monkeypatch.setitem(sys.modules, module.__name__, module)
    return made


@pytest.fixture
def served(monkeypatch):
    """Stand in for the server; records what would have been served."""
    seen = Recorder()

    def create_app(hub, source, allowed_hosts=None, auth=None, public_hosts=(),
                   loopback_bind=False):
        seen.hub, seen.source, seen.allowed = hub, source, allowed_hosts
        seen.auth, seen.public, seen.loopback = auth, public_hosts, loopback_bind

    def make_server(app, **tls):
        seen.tls = tls

        def run(sockets):
            seen.address = sockets[0].getsockname()
        return types.SimpleNamespace(run=run)

    module = types.ModuleType("talos.web.server")
    module.create_app, module.make_server = create_app, make_server
    monkeypatch.setitem(sys.modules, "talos.web.server", module)
    hub = types.ModuleType("talos.web.hub")
    hub.Hub = lambda mode: ("hub", mode)
    monkeypatch.setitem(sys.modules, "talos.web.hub", hub)
    pytest.importorskip("uvicorn")
    return seen


def run(*argv, **kwargs):
    return cli.main(["--port", "0", *argv], **kwargs)


def test_demo_by_default(sources, served, capsys):
    assert run() == 0
    assert sources.calls == [("player", {"id": "office"})]
    assert served.hub == ("hub", "demo") and served.auth is None and served.tls == {}
    assert served.public == [] and served.loopback
    host, port = served.address
    assert host == "127.0.0.1"
    out = capsys.readouterr().out
    assert f"http://127.0.0.1:{port}/" in out
    assert "demo (SIMULATED" in out and "warning" not in out and "token" not in out


def test_live(sources, served, capsys, tmp_path):
    assert run("--logs", str(tmp_path), "--logs", str(tmp_path / "later")) == 0
    assert sources.calls == [("live", [tmp_path, tmp_path / "later"])]
    captured = capsys.readouterr()
    assert "mode       live" in captured.out
    assert "does not exist yet" in captured.err


def test_replay_file(sources, served, capsys):
    assert run("--conn-log", "c.log", "--eve", "e.json", "--limit", "5") == 0
    assert sources.calls == [
        ("file", "c.log", {"eve": "e.json", "speed": 10.0, "limit": 5}),
        ("player", {"id": "file:c.log"})]
    assert "replay (c.log at 10x)" in capsys.readouterr().out


def test_replay_dataset(sources, served, tmp_path):
    config = tmp_path / "config.yml"
    config.write_text("lake:\n  root: ./lake\n")
    assert run("--dataset", "d", "--method", "schedule", "--speed", "2",
               config_path=str(config)) == 0
    assert sources.calls == [
        ("dataset", "d", {"method": "schedule", "speed": 2.0, "limit": None}),
        ("player", {"id": "lake:d"})]
    assert sources.config.source == config


def test_scenario_and_setup(sources, served, capsys):
    assert run("--scenario", "ddos", "--attackers", "5", "--victims", "2", "--benign", "0",
               "--rate", "9", "--attack", "LOIC", "--seed", "3") == 0
    assert sources.calls == [("player", {
        "id": "ddos", "attackers": 5, "victims": 2, "benign": 0, "rate": 9,
        "attack": "LOIC", "seed": 3})]
    assert "SIMULATED traffic, not from any network: ddos" in capsys.readouterr().out


def test_random(sources, served, capsys):
    assert run("--random", "--seed", "4") == 0
    assert sources.calls == [("player", {"id": "random", "seed": 4})]
    assert "random mix (SIMULATED" in capsys.readouterr().out


@pytest.mark.parametrize("argv,message", [
    (["--scenario", "nope"], "one of: office, ddos"),
    (["--scenario", "ddos", "--attackers", "99"], "from 0 to 60")])
def test_bad_setup_is_one_line(argv, message, sources, served, capsys):
    assert run(*argv) == 2
    error = capsys.readouterr().err
    assert message in error and error.count("\n") == 1
    assert not hasattr(served, "address")


def test_dataset_without_a_config(sources, served, capsys, tmp_path):
    assert run("--dataset", "d", config_path=str(tmp_path / "none.yml")) == 2
    error = capsys.readouterr().err
    assert error.startswith("error: no config at") and error.count("\n") == 1
    assert not hasattr(served, "address")


@pytest.mark.parametrize("argv", [
    ["--logs", "a", "--conn-log", "b"], ["--logs", "a", "--dataset", "d"],
    ["--conn-log", "b", "--dataset", "d"], ["--eve", "e"], ["--method", "schedule"],
    ["--speed", "2"], ["--limit", "3"], ["--logs", "a", "--speed", "2"],
    ["--port", "70000"], ["--nonsense"],
    ["--random", "--logs", "a"], ["--scenario", "ddos", "--dataset", "d"],
    ["--scenario", "ddos", "--random"], ["--attackers", "3"], ["--rate", "3"],
    ["--random", "--victims", "1"], ["--logs", "a", "--attack", "x"], ["--seed", "1"],
    ["--scenario", "ddos", "--speed", "2"], ["--scenario", "ddos", "--attackers", "x"],
    ["--token-file", "t"], ["--tls-cert", "c"], ["--tls-key", "k"],
    *(["--public-host", bad] for bad in (
        "", ".", "http://a.example", "a.example:443", "a.example/x", "*.example",
        "10.0.0.1", "[::1]", "a_b", "-a.example", "a..b", "a b", "ex\u00e4mple",
        "\u212a.example", "x" * 64, ("a" * 60 + ".") * 5 + "com")),
    ["--log-format", "xml"], ["--log-level", "trace"],
])
def test_bad_arguments(argv, capsys):
    with pytest.raises(SystemExit) as caught:
        cli.main(argv)
    assert caught.value.code == 2
    assert "error:" in capsys.readouterr().err


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.0.2.1", "example.org", ""])
def test_remote_needs_the_flag(host, served, sources, capsys):
    assert run("--host", host) == 2
    assert "--allow-remote" in capsys.readouterr().err
    assert not hasattr(served, "address") and not sources.calls


def test_allow_remote_makes_a_token_and_warns(sources, served, capsys):
    assert run("--host", "0.0.0.0", "--allow-remote") == 0
    out = capsys.readouterr().out
    assert "without TLS" in out and "http://127.0.0.1:" in out
    token = re.search(r"^token      (\S+)$", out, re.M).group(1)
    assert len(token) >= 16 and out.count(token) == 1
    assert served.auth.login(token, "1.2.3.4") and not served.auth.secure
    assert "0.0.0.0" in served.allowed and socket.gethostname() in served.allowed


def test_allow_remote_on_loopback_needs_the_token_too(sources, served, capsys):
    assert run("--allow-remote") == 0
    assert served.auth is not None
    assert "without TLS" not in capsys.readouterr().out


def test_token_from_the_environment_is_not_printed(sources, served, capsys, monkeypatch):
    monkeypatch.setenv(cli.TOKEN_ENV, TOKEN)
    assert run("--allow-remote") == 0
    captured = capsys.readouterr()
    assert TOKEN not in captured.out + captured.err
    assert served.auth.login(TOKEN, "1.2.3.4")


def test_token_without_allow_remote_is_noted(sources, served, capsys, monkeypatch):
    monkeypatch.setenv(cli.TOKEN_ENV, TOKEN)
    assert run() == 0
    captured = capsys.readouterr()
    assert served.auth is None and "ignored without --allow-remote" in captured.err
    assert TOKEN not in captured.out + captured.err


@pytest.mark.parametrize("mode,warns", [(0o600, False), (0o400, False),
                                        (0o640, True), (0o604, True)])
def test_token_file(mode, warns, sources, served, capsys, tmp_path):
    path = tmp_path / "token"
    path.write_text(TOKEN + "\n")
    path.chmod(mode)
    assert run("--allow-remote", "--token-file", str(path)) == 0
    captured = capsys.readouterr()
    assert ("can be read by other users" in captured.err) is warns
    assert TOKEN not in captured.out + captured.err
    assert served.auth.login(TOKEN, "1.2.3.4")


@pytest.mark.parametrize("mode,warns", [(0o440, False), (0o444, True)])
def test_a_systemd_credential_may_show_group_access(mode, warns, sources, served, capsys,
                                                    tmp_path, monkeypatch):
    path = tmp_path / "token"
    path.write_text(TOKEN + "\n")
    path.chmod(mode)
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path))
    assert run("--allow-remote", "--token-file", str(path)) == 0
    assert ("can be read by other users" in capsys.readouterr().err) is warns


@pytest.mark.parametrize("content", [b"", b"short", b"x" * 15, b"x" * 2000,
                                     b"two lines of token\nsecond line", b"\xff" * 20,
                                     None])
def test_bad_tokens(content, sources, served, capsys, tmp_path, monkeypatch):
    path = tmp_path / "token"
    if content is not None:
        path.write_bytes(content)
        path.chmod(0o600)
    assert run("--allow-remote", "--token-file", str(path)) == 2
    error = capsys.readouterr().err
    assert error.startswith("error: ") and error.count("\n") == 1
    assert not hasattr(served, "address") and not sources.calls


def test_short_env_token_and_two_tokens(sources, served, capsys, monkeypatch, tmp_path):
    monkeypatch.setenv(cli.TOKEN_ENV, "short-secret")
    assert run("--allow-remote") == 2
    error = capsys.readouterr().err
    assert "16" in error and "short-secret" not in error
    assert run("--allow-remote", "--token-file", str(tmp_path / "t")) == 2
    assert "use one" in capsys.readouterr().err


@pytest.fixture(scope="module")
def pair(tmp_path_factory):
    openssl = shutil.which("openssl")
    if not openssl:
        pytest.skip("no openssl")
    d = tmp_path_factory.mktemp("tls")
    base = [openssl, "req", "-x509", "-newkey", "rsa:2048", "-days", "1",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1"]
    for name, extra in (("", ["-nodes"]), ("other-", ["-nodes"]),
                        ("locked-", ["-passout", "pass:hunter2"])):
        subprocess.run([*base, *extra, "-keyout", str(d / f"{name}key.pem"),
                        "-out", str(d / f"{name}cert.pem")],
                       check=True, capture_output=True, timeout=30)
    (d / "junk.pem").write_text("junk\n")
    return d


def test_tls(pair, sources, served, capsys):
    cert, key = str(pair / "cert.pem"), str(pair / "key.pem")
    assert run("--host", "0.0.0.0", "--allow-remote", "--tls-cert", cert,
               "--tls-key", key) == 0
    out = capsys.readouterr().out
    assert "https://127.0.0.1:" in out and "without TLS" not in out
    assert served.tls == {"ssl_certfile": cert, "ssl_keyfile": key}
    assert served.auth.secure


@pytest.mark.parametrize("cert,key,message", [
    ("none.pem", "key.pem", "cannot read --tls-cert"),
    ("cert.pem", "none.pem", "cannot read --tls-key"),
    ("cert.pem", "other-key.pem", "cannot use"),
    ("junk.pem", "key.pem", "cannot use"),
    ("cert.pem", "junk.pem", "cannot use"),
    ("locked-cert.pem", "locked-key.pem", "password protected")])
def test_bad_tls(cert, key, message, pair, sources, served, capsys):
    assert run("--tls-cert", str(pair / cert), "--tls-key", str(pair / key)) == 2
    error = capsys.readouterr().err
    assert message in error and error.startswith("error: ") and error.count("\n") == 1
    assert not hasattr(served, "address")


def test_json_log_format(capsys):
    before = logging.getLogger().handlers[:]
    with cli._logging("json", "warning"):
        log = logging.getLogger("talos.web.test")
        log.info("hidden")
        log.warning("two\nlines %s", "here")
        try:
            raise KeyError("why")
        except KeyError:
            log.exception("failed")
    assert logging.getLogger().handlers == before
    first, second = [json.loads(x) for x in capsys.readouterr().err.splitlines()]
    assert first["message"] == "two\nlines here" and first["level"] == "warning"
    assert first["logger"] == "talos.web.test" and first["time"].endswith("Z")
    assert "KeyError" in second["exception"]


@pytest.mark.parametrize("host,url", [("localhost", "http://localhost:"),
                                      ("127.0.0.2", "http://127.0.0.2:"),
                                      ("[::1]", "http://[::1]:")])
def test_other_loopback_hosts(host, url, sources, served, capsys):
    assert run("--host", host) == 0
    assert url in capsys.readouterr().out


def test_port_in_use(sources, served, capsys):
    with socket.create_server(("127.0.0.1", 0)) as taken:
        port = taken.getsockname()[1]
        assert cli.main(["--port", str(port)]) == 2
    error = capsys.readouterr().err
    assert error.startswith(f"error: cannot listen on 127.0.0.1 port {port}: ")
    assert error.count("\n") == 1


@pytest.mark.parametrize("missing", ["starlette", "uvicorn"])
def test_missing_web_extra(missing, monkeypatch, capsys):
    for name in [n for n in sys.modules if n == "talos.web.server"
                 or n.split(".")[0] == missing]:
        monkeypatch.delitem(sys.modules, name)
    monkeypatch.setitem(sys.modules, missing, None)     # import now fails
    assert run() == 2
    error = capsys.readouterr().err
    assert "talos[web]" in error and error.count("\n") == 1


def test_bad_replay_file_is_one_line(served, capsys, tmp_path):
    pytest.importorskip("talos.web.sources.lake")
    pytest.importorskip("talos.web.sources.simulate")
    assert run("--conn-log", str(tmp_path / "missing.log")) == 2
    error = capsys.readouterr().err
    assert error.startswith("error: no conn log") and error.count("\n") == 1


@pytest.mark.parametrize("command", ["web", "sensor"])
def test_talos_forwards(command, monkeypatch):
    seen = []
    module = types.ModuleType(f"talos.web.{command}")
    if command == "web":
        module = cli
        monkeypatch.setattr(cli, "main", lambda argv, config_path=None:
                            seen.append((argv, config_path)) or 7)
    else:
        module.main = lambda argv, config_path=None: seen.append((argv, config_path)) or 7
        monkeypatch.setitem(sys.modules, module.__name__, module)
    assert talos_cli.main([command, "--help", "--port", "1"]) == 7
    assert talos_cli.main(["--config", "c.yml", command]) == 7
    assert seen == [(["--help", "--port", "1"], None), ([], "c.yml")]


def test_cli_import_does_not_need_the_web_extra():
    code = ("import sys, talos.cli; "
            "print(sorted({'starlette', 'uvicorn', 'talos.web.cli'} & set(sys.modules)))")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True,
                         text=True, timeout=30, check=True).stdout
    assert out.strip() == "[]"


# ------------------------------------------------- the real command, end to end

@contextlib.contextmanager
def talos_web(*argv, env=None):
    """The real command; yields (process, banner lines by first word)."""
    for name in ("hub", "sources.simulate", "sources.player", "server"):
        pytest.importorskip(f"talos.web.{name}")
    process = subprocess.Popen(
        [sys.executable, "-m", "talos.cli", "web", "--port", "0", *argv],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        env={**os.environ, "PYTHONUNBUFFERED": "1", **(env or {})})
    try:
        banner = {}
        for line in process.stdout:
            if line.startswith("Ctrl-C"):
                break
            words = line.split()
            banner[words[0].rstrip(":")] = words[-1]
        assert "talos" in banner, process.stderr.read()
        yield process, banner
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


def wait_up(client, url):
    for _ in range(100):
        try:
            return client.get(url + "healthz")
        except httpx.ConnectError:
            time.sleep(0.05)
    raise AssertionError("not listening")


def stop(process):
    process.send_signal(signal.SIGINT)
    started = time.monotonic()
    out, errors = process.communicate(timeout=5)
    assert time.monotonic() - started < 5
    assert process.returncode == 0, errors
    assert "Traceback" not in errors and "ERROR" not in errors, errors
    return out + errors


@pytest.mark.parametrize("stream_open", [False, True])
def test_real_process_serves_and_stops_on_ctrl_c(stream_open):
    with talos_web() as (process, banner), httpx.Client(timeout=5) as client:
        url = banner["talos"]
        assert url.startswith("http://127.0.0.1:")
        assert wait_up(client, url).json() == {"ok": True, "mode": "demo"}
        assert client.get(url + "api/scenarios").json()["enabled"] is True
        response = client.post(url + "api/play", json={"id": "ddos", "attackers": 3})
        assert response.status_code == 200, response.text
        assert response.json()["playback"]["id"] == "ddos"
        refused = client.post(url + "api/play", json={"id": "ddos", "attackers": 999})
        assert refused.status_code == 400 and "attackers" in refused.json()["error"]
        assert client.post(url + "api/reset", json={}).json() == {"ok": True}
        if stream_open:
            stream = client.send(client.build_request("GET", url + "api/stream"),
                                 stream=True)
            assert next(stream.iter_lines()) == "event: snapshot"
        stop(process)


@pytest.mark.parametrize("tls", [False, True])
def test_real_process_remote_access(tls, pair):
    argv = ["--allow-remote", "--log-level", "debug", "--log-format", "json"]
    if tls:
        argv += ["--tls-cert", str(pair / "cert.pem"), "--tls-key", str(pair / "key.pem")]
    context = ssl.create_default_context(cafile=str(pair / "cert.pem"))
    with talos_web(*argv) as (process, banner), \
            httpx.Client(timeout=5, verify=context) as client:
        url, token = banner["talos"], banner["token"]
        assert url.startswith("https://" if tls else "http://")
        assert wait_up(client, url).status_code == 200
        assert client.get(url + "api/snapshot").status_code == 401
        wrong = client.post(url + "login", data={"token": "wrong-" + token})
        assert wrong.status_code == 401
        assert client.post(url + "login", data={"token": token}).status_code == 303
        session = client.cookies["talos_session"]
        stream = client.send(client.build_request("GET", url + "api/stream"), stream=True)
        assert next(stream.iter_lines()) == "event: snapshot"
        output = stop(process)
    assert token not in output and session not in output
    for line in output.splitlines():
        assert json.loads(line)["message"] is not None
    assert "failed login" in output and "login from" in output


def test_real_process_random_and_scenario():
    for argv in (["--random", "--seed", "1"], ["--scenario", "scan", "--seed", "2"]):
        with talos_web(*argv) as (process, banner), httpx.Client(timeout=5) as client:
            assert wait_up(client, banner["talos"]).status_code == 200
            stop(process)


def test_public_host_needs_a_login_even_on_loopback(sources, served, capsys, tmp_path):
    token = tmp_path / "token"
    token.write_text(TOKEN)
    token.chmod(0o600)
    assert run("--public-host", "Talos.Example.org.", "--public-host", "talos",
               "--token-file", str(token)) == 0
    assert served.public == ["talos.example.org", "talos"] and served.loopback
    assert served.auth.login(TOKEN, "1.2.3.4")
    out = capsys.readouterr().out
    assert "public     https://talos.example.org/" in out and TOKEN not in out


def test_public_host_makes_a_token_and_keeps_the_bind_rule(sources, served, capsys):
    assert run("--public-host", "talos.example") == 0
    assert re.search(r"^token      \S{16,}$", capsys.readouterr().out, re.M)
    assert run("--public-host", "talos.example", "--host", "0.0.0.0") == 2
    assert "--allow-remote" in capsys.readouterr().err
    assert run("--public-host", "talos.example", "--host", "0.0.0.0",
               "--allow-remote") == 0
    assert not served.loopback and served.auth


def test_help_explains_the_proxy_lockout(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    text = " ".join(capsys.readouterr().out.split())
    assert "--public-host NAME" in text and "counted separately" in text


@pytest.mark.parametrize("argv", [[], ["--public-host", "talos.example"]])
def test_real_process_behind_a_proxy(argv):
    with talos_web(*argv) as (process, banner), httpx.Client(timeout=5) as client:
        url = banner["talos"]
        assert wait_up(client, url).status_code == 200
        forwarded = {"x-forwarded-host": "talos.example"}
        snapshot = client.get(url + "api/snapshot", headers=forwarded)
        if not argv:        # plain loopback: no login, and no proxy either
            assert client.get(url + "api/snapshot").status_code == 200
            assert snapshot.status_code == 400 and "--public-host" in snapshot.text
            assert client.get(url + "metrics").status_code == 200
        else:
            token = banner["token"]
            assert snapshot.status_code == 401
            assert client.get(url + "api/snapshot").status_code == 401
            named = {"host": "talos.example", "origin": "https://talos.example"}
            response = client.post(url + "login", data={"token": token}, headers=named)
            assert response.status_code == 303
            assert response.headers["set-cookie"].endswith("; Secure")
            bearer = {"authorization": "Bearer " + token}
            assert client.get(url + "metrics", headers=bearer).status_code == 200
        stop(process)


@pytest.mark.parametrize("argv", [
    ["--token", "SECRET-VALUE-123456"], ["--token=SECRET-VALUE-123456"],
    ["--allow-remote", "--token-f", "SECRET-VALUE-123456"], ["SECRET-VALUE-123456"]])
def test_a_mistyped_option_is_not_echoed(argv, capsys, sources, served):
    with pytest.raises(SystemExit) as caught:
        cli.main(argv)
    assert caught.value.code == 2
    captured = capsys.readouterr()
    assert "SECRET" not in captured.out + captured.err and "error:" in captured.err
    assert not sources.calls


def test_an_eve_file_without_alerts_is_said_once(served, capsys, tmp_path):
    log, eve = tmp_path / "conn.log", tmp_path / "eve.json"
    log.write_text(json.dumps({"ts": 1.0, "uid": "C1", "id.orig_h": "10.0.0.1",
                               "id.orig_p": 1, "id.resp_h": "10.0.0.2", "id.resp_p": 80,
                               "proto": "tcp"}) + "\n")
    eve.write_text('{"event_type": "stats"}\n')
    assert run("--conn-log", str(log), "--eve", str(eve)) == 0
    assert capsys.readouterr().err.count("note: eve.json holds no usable") == 1


@pytest.mark.parametrize("flag", ["--conn-log", "--dataset", "--scenario", "--logs"])
def test_an_empty_value_never_starts_something_else(flag, capsys):
    with pytest.raises(SystemExit) as stopped:
        run(flag, "")
    assert stopped.value.code == 2
    assert f"{flag} needs a value" in capsys.readouterr().err
