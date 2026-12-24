"""`talos web`: pick a traffic source and serve the page. See docs/web-client.md."""

import argparse
import contextlib
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import ssl
import stat
import sys
import time
from pathlib import Path

LOCAL = "127.0.0.1"
TOKEN_ENV = "TALOS_WEB_TOKEN"
_SETUP = ("attackers", "victims", "benign", "rate", "attack")
_LABEL = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
_DNS_NAME = re.compile(rf"(?=.{{1,253}}$)({_LABEL}\.)*(?![0-9]+$){_LABEL}")


class _Error(Exception):
    """A problem the user can fix, reported as one line."""


def _dns_name(text: str) -> str:
    name = text.lower().removesuffix(".")
    if not text.isascii() or not _DNS_NAME.fullmatch(name):
        raise argparse.ArgumentTypeError(
            f"{text!r} is not a plain DNS name (no scheme, port, path or IP address)")
    return name


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="talos web",
        allow_abbrev=False,     # --token SECRET must not be taken for --token-file
        description="Show network traffic in 3D and where the sensors are "
                    "operating. With no source, plays a simulated office "
                    "network. Talos has no detector: nothing shown here was "
                    "detected by Talos.")
    source = p.add_mutually_exclusive_group()
    source.add_argument("--logs", action="append", metavar="DIR",
                        help="live: a `talos sensor` log directory (repeatable)")
    source.add_argument("--conn-log", metavar="FILE", help="replay a Zeek conn.log")
    source.add_argument("--dataset", metavar="D", help="replay a dataset from the lake")
    source.add_argument("--scenario", metavar="ID",
                        help="start with this simulation (office, ddos, scan, ...)")
    source.add_argument("--random", action="store_true",
                        help="start with random mixes")
    p.add_argument("--eve", metavar="FILE",
                   help="Suricata eve.json to go with --conn-log")
    p.add_argument("--method", help="with --dataset: show this method's labels "
                                    "(e.g. schedule)")
    p.add_argument("--speed", type=float, help="replay speed (default 10)")
    p.add_argument("--limit", type=int, metavar="N",
                   help="replay only the first N flows")
    setup = p.add_argument_group("simulation setup (with --scenario)")
    setup.add_argument("--attackers", type=int, metavar="N")
    setup.add_argument("--victims", type=int, metavar="N")
    setup.add_argument("--benign", type=int, metavar="N", help="benign users")
    setup.add_argument("--rate", type=int, metavar="N", help="flows per second")
    setup.add_argument("--attack", metavar="NAME", help="play only this attack")
    setup.add_argument("--seed", type=int, metavar="N",
                       help="with --scenario or --random: repeat the same run")
    p.add_argument("--host", default=LOCAL, help=f"address to bind (default {LOCAL})")
    p.add_argument("--port", type=int, default=8787, help="default 8787")
    p.add_argument("--allow-remote", action="store_true",
                   help="require a login token, and allow a non-loopback --host")
    p.add_argument("--public-host", action="append", type=_dns_name, default=[],
                   metavar="NAME",
                   help="a DNS name this server is reached by, through a reverse "
                        "proxy or as a container name (repeatable). Requests with "
                        "that Host are accepted, a login token is required even on "
                        "a loopback bind, and their session cookie is always "
                        "Secure, so browsers must reach NAME over HTTPS. The "
                        "proxy must pass the Host header through unchanged. A "
                        "proxy on this machine counts as one client for the "
                        "failed-login limit, so a stranger guessing through it "
                        "can delay your sign-in there while they keep trying; "
                        "signing in directly (on this machine or over an SSH "
                        "tunnel) is counted separately and keeps working")
    p.add_argument("--token-file", metavar="FILE",
                   help=f"with --allow-remote or --public-host: read the token from "
                        f"FILE (or set {TOKEN_ENV}); otherwise one is made and "
                        "printed once")
    p.add_argument("--tls-cert", metavar="FILE", help="serve HTTPS: certificate (PEM)")
    p.add_argument("--tls-key", metavar="FILE", help="serve HTTPS: its private key")
    p.add_argument("--log-format", choices=("text", "json"), default="text")
    p.add_argument("--log-level", choices=("debug", "info", "warning", "error"),
                   default="info")
    return p


def _parse(argv) -> argparse.Namespace:
    p = build_parser()
    a, unknown = p.parse_known_args(argv)
    if unknown:     # names only: a mistyped option's value may be a secret
        names = [x.split("=")[0] for x in unknown if x.startswith("-")]
        p.error(f"unrecognized arguments: {' '.join(names)} (values not shown)")
    for flag, value in (("--conn-log", a.conn_log), ("--dataset", a.dataset),
                        ("--scenario", a.scenario), *(("--logs", d) for d in a.logs or ())):
        if value == "":         # an unset shell variable must not start the demo
            p.error(f"{flag} needs a value")
    if a.scenario == "random":      # the name the page uses for --random
        a.scenario, a.random = None, True
    replay = a.conn_log or a.dataset
    scenario = a.scenario is not None
    for flag, value, ok, needs in (
            ("--eve", a.eve, a.conn_log, "--conn-log"),
            ("--method", a.method, a.dataset, "--dataset"),
            ("--speed", a.speed, replay, "--conn-log or --dataset"),
            ("--limit", a.limit, replay, "--conn-log or --dataset"),
            *((f"--{name}", getattr(a, name), scenario, "--scenario")
              for name in _SETUP),
            ("--seed", a.seed, scenario or a.random, "--scenario or --random"),
            ("--token-file", a.token_file, a.allow_remote or a.public_host,
             "--allow-remote or --public-host"),
            ("--tls-cert", a.tls_cert, a.tls_key, "--tls-key"),
            ("--tls-key", a.tls_key, a.tls_cert, "--tls-cert")):
        if value is not None and not ok:
            p.error(f"{flag} needs {needs}")
    if not 0 <= a.port <= 65535:
        p.error("--port must be between 0 and 65535")
    if a.speed is None:
        a.speed = 10.0
    a.host = a.host.strip("[]")
    return a


def _is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _config(a, config_path):
    """The Talos config, or None. Only --dataset and an explicit --config need one."""
    from talos.common.config import Config

    try:
        return Config.load(config_path)
    except Exception as exc:        # ConfigError, or a config that does not parse
        if a.dataset or config_path is not None:
            raise _Error(" ".join(str(exc).split())) from exc
        return None


def _source(a, config_path):
    """(source, one line describing the mode)."""
    if a.logs:
        from talos.web.sources.zeek import ZeekLogSource

        dirs = [Path(d) for d in a.logs]
        for d in dirs:
            if d.exists() and not d.is_dir():
                raise _Error(f"--logs {d} is not a directory")
            if not d.exists():
                print(f"note: {d} does not exist yet; waiting for it", file=sys.stderr)
        return ZeekLogSource(dirs), f"live ({', '.join(map(str, dirs))})"

    from talos.web.sources.player import Catalogue, Player

    try:
        catalogue = Catalogue(_config(a, config_path))
        if a.conn_log or a.dataset:
            if a.conn_log:
                entry = catalogue.add_file(a.conn_log, eve=a.eve,
                                           speed=a.speed, limit=a.limit)
                if note := getattr(catalogue, "file_note", None):
                    print(f"note: {note}", file=sys.stderr)
            else:
                entry = catalogue.add_dataset(a.dataset, method=a.method,
                                              speed=a.speed, limit=a.limit)
            spec = {"id": entry}
            mode = f"replay ({a.conn_log or a.dataset} at {a.speed:g}x)"
        elif a.random:
            spec = {"id": "random"}
            real = any(e.group == "dataset" for e in catalogue.entries())
            mode = ("random mix of real replays and SIMULATED traffic" if real
                    else "random mix (SIMULATED traffic, not from any network)")
        else:
            spec = {"id": a.scenario or "office"}
            spec.update({name: getattr(a, name) for name in _SETUP
                         if getattr(a, name) is not None})
            mode = f"demo (SIMULATED traffic, not from any network: {spec['id']})"
        if a.seed is not None:
            spec["seed"] = a.seed
        if a.scenario:
            known = [e.id for e in catalogue.entries()]
            if a.scenario not in known:
                raise ValueError(f"unknown --scenario {a.scenario!r}; "
                                 f"one of: {', '.join(known)}")
            built = catalogue.build(spec)       # a bad setup fails now, not mid-run
            if built.mode == "replay":
                mode = f"replay ({a.scenario})"
        return Player(catalogue, spec), mode
    except (ValueError, OSError) as exc:
        raise _Error(str(exc)) from exc


def _token(a) -> tuple[str, bool]:
    """(token, whether it was made here and so has to be printed)."""
    env = os.environ.get(TOKEN_ENV, "").strip()
    if a.token_file is not None:
        if env:
            raise _Error(f"both {TOKEN_ENV} and --token-file are set; use one")
        try:
            with open(a.token_file, "rb") as f:
                info = os.fstat(f.fileno())
                raw = f.read(4096)
            token = raw.decode("utf-8").strip()
        except UnicodeDecodeError:
            raise _Error(f"--token-file {a.token_file} is not text") from None
        except OSError as exc:
            raise _Error(f"cannot read --token-file {a.token_file}: "
                         f"{exc.strerror or exc}") from exc
        # systemd grants a credential through an ACL, which shows up as group access
        given = os.environ.get("CREDENTIALS_DIRECTORY")
        ours = given and Path(a.token_file).resolve().parent == Path(given).resolve()
        if stat.S_ISREG(info.st_mode) and info.st_mode & (0o007 if ours else 0o077):
            print(f"warning: {a.token_file} can be read by other users; "
                  f"chmod 600 {a.token_file}", file=sys.stderr)
    elif env:
        token = env
    else:
        return secrets.token_urlsafe(24), True
    from talos.web.auth import MAX_TOKEN, MIN_TOKEN

    if not MIN_TOKEN <= len(token) <= MAX_TOKEN or not token.isprintable():
        raise _Error(f"the access token must be one line of {MIN_TOKEN} to "
                     f"{MAX_TOKEN} characters")
    return token, False


def _check_tls(cert: str, key: str) -> None:
    """Fail in one line now, not with a traceback or a password prompt later."""
    for flag, path in (("--tls-cert", cert), ("--tls-key", key)):
        try:
            with open(path, "rb") as f:
                f.read(1)
        except OSError as exc:
            raise _Error(f"cannot read {flag} {path}: {exc.strerror or exc}") from exc

    def no_password():
        raise _Error(f"--tls-key {key} is password protected; use an unencrypted "
                     "key that only this user can read")

    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(
            cert, key, password=no_password)
    except (OSError, ValueError) as exc:        # SSLError is an OSError
        reason = getattr(exc, "reason", None) or exc
        raise _Error(f"cannot use --tls-cert {cert} with --tls-key {key}: "
                     f"{reason}") from exc


class _JsonLog(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        line = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(record.created)),
                "level": record.levelname.lower(), "logger": record.name,
                "message": record.getMessage()}
        if record.exc_info:
            line["exception"] = self.formatException(record.exc_info)
        return json.dumps(line)


@contextlib.contextmanager
def _logging(fmt: str, level: str):
    """Send every log record to stderr in the asked format, while serving."""
    handler = logging.StreamHandler()
    handler.setFormatter(_JsonLog() if fmt == "json" else logging.Formatter(
        "%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root = logging.getLogger()
    before = root.handlers[:], root.level
    root.handlers[:] = [handler]
    root.setLevel(level.upper())
    try:
        yield
    finally:
        root.handlers[:] = before[0]
        root.setLevel(before[1])


def _listen(host: str, port: int) -> socket.socket:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    try:
        return socket.create_server((host, port), family=family)
    except OSError as exc:
        raise _Error(f"cannot listen on {host} port {port}: "
                     f"{exc.strerror or exc}") from exc


def _serve(a, config_path) -> None:
    exposed = not _is_loopback(a.host)
    if exposed and not a.allow_remote:
        raise _Error(f"{a.host or 'an empty host'} is not a loopback address; pass "
                     "--allow-remote to serve it anyway (a login token is then required)")
    try:
        import uvicorn  # noqa: F401
        from talos.web.server import create_app, make_server
    except ModuleNotFoundError as exc:
        if (exc.name or "").split(".")[0] not in ("starlette", "uvicorn"):
            raise
        raise _Error("`talos web` needs the web extra: "
                     "pip install 'talos[web]'") from exc
    from talos.web.hub import Hub

    tls = {}
    if a.tls_cert is not None:
        _check_tls(a.tls_cert, a.tls_key)
        tls = {"ssl_certfile": a.tls_cert, "ssl_keyfile": a.tls_key}
    auth = token = None
    if a.allow_remote or a.public_host:
        from talos.web.auth import Auth

        token, made = _token(a)
        auth = Auth(token, secure=bool(tls))
        token = token if made else None
    elif os.environ.get(TOKEN_ENV):
        print(f"note: {TOKEN_ENV} is ignored without --allow-remote or --public-host",
              file=sys.stderr)

    source, mode = _source(a, config_path)
    with _listen(a.host, a.port) as sock:
        bound, port = sock.getsockname()[:2]
        allowed = [a.host, bound]
        wildcard = ipaddress.ip_address(bound).is_unspecified
        if wildcard:
            allowed.append(socket.gethostname())
        app = create_app(Hub(source.mode), source, allowed_hosts=allowed, auth=auth,
                         public_hosts=a.public_host, loopback_bind=not exposed)
        server = make_server(app, **tls)
        shown = LOCAL if wildcard else a.host
        scheme = "https" if tls else "http"
        print(f"talos web  {scheme}://{f'[{shown}]' if ':' in shown else shown}:{port}/")
        for name in dict.fromkeys(a.public_host):
            print(f"public     https://{name}/")
        print(f"mode       {mode}")
        if token:
            print(f"token      {token}")
        if exposed and not tls:
            print(f"warning: listening on {a.host} without TLS; the traffic shown "
                  "and the token are not encrypted (--tls-cert, --tls-key)")
        print("Ctrl-C to stop", flush=True)
        with _logging(a.log_format, a.log_level):
            server.run(sockets=[sock])


def main(argv, config_path=None) -> int:
    a = _parse(argv)
    try:
        _serve(a, config_path)
    except _Error as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:       # uvicorn re-raises it after shutting down
        pass
    return 0
