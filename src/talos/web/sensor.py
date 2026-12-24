"""`talos sensor`: live Zeek (and optionally Suricata) on one interface, in containers.

Writes the log directory described in docs/web-client.md: conn.log, eve.json and
a sensor.json heartbeat that says "running" only while every container it
started is running. It also keeps that directory from growing without bound.

Rotation is by rename, which the tailer follows without losing or repeating
records: Zeek rotates its own logs on a timer, and Suricata reopens its logs on
SIGHUP after they have been renamed here.

The capture containers parse hostile packets and can write to that directory, so
nothing here follows a link in it, or opens anything it did not just create (the
lock excepted, which must be a plain file).
"""

from __future__ import annotations

import argparse
import fcntl
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path

from talos.common.config import Config, ConfigError, default_config
from talos.data.extraction.extractors.zeek import ZeekExtractor
from talos.data.labelling.oracle.suricata import DEFAULT_IMAGE as SURICATA_IMAGE

IFACE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}")
SENSOR_ID = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}")
BEAT = 2.0
START_TIMEOUT = 120.0
ROTATE_S = 600              # how often a new log file is started
MAX_LOG_MB = 2048
MEMORY_MB = 2048            # per container
KEEP_FILES = 1000           # rotated files, however small
CONSOLE_MAX = 10 * 1024 * 1024
CONSOLE_READ = 1024 * 1024  # most of a console that is ever read back
SURICATA_LOGS = ("eve.json", "fast.log", "stats.log", "suricata.log")
# Only these are ever deleted: rotated logs, and the last run's conn.log and eve.json.
ROTATED = re.compile(r"[A-Za-z0-9_]+\.\d{4}(-\d\d){5}\.(log|json)|(conn|capture_loss)\.log\.1|eve\.json\.1")
CURRENT = re.compile(r"[A-Za-z0-9_]+\.log|eve\.json")

HELP = """
--out must belong to the user running the sensor and not be world-writable.

network card:
  The sensor may capture but not change the interface (no NET_ADMIN), so it cannot
  turn off receive offloading; Suricata says so in its console. On a physical
  interface, do it once on the host, or large merged packets can be cut short:
  ethtool -K IFACE gro off lro off

disk use:
  A new log file is started every {minutes:g} minutes (Suricata also early, when its
  logs pass an eighth of --max-log-mb) and renamed with its time, for example
  conn.2026-01-31-10-00-00.log. When the logs in --out exceed --max-log-mb, the
  oldest renamed files are deleted. Files still being written are counted but
  never deleted, so a very busy network can exceed the limit until they rotate.
  `talos web` reads everything written while it runs, rotated or not, without
  losing records; it does not show files rotated before it started.
  At most 1000 renamed files are kept, however small; with many log types that can
  be less than a day.
  conn.log.1 and eve.json.1 hold what the previous run wrote last: after a clean
  stop, only the connections still open then. The rest is in the timed files.

stopping:
  Ctrl-C, SIGTERM (systemd, docker stop) and SIGHUP stop the containers. If the
  sensor is killed outright they keep running, and the next start names them.
"""
OUT_LABEL = "talos.sensor.out"

# Zeek writes a UDP or ICMP record only once the flow has been idle this long.
# Its default is a minute, too slow to watch live.
LIVE_TIMEOUTS = ("udp_inactivity_timeout=10sec", "icmp_inactivity_timeout=10sec")

# Line each tool prints once it is actually capturing.
READY = {"zeek": "listening on ", "suricata": "Engine started"}


class SensorError(Exception):
    pass


def _run(cmd: list[str]) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return subprocess.CompletedProcess(cmd, 127, "", str(exc))


def interface_networks(iface: str) -> list[str]:
    """The networks configured on `iface`, link-local excluded."""
    if not IFACE.fullmatch(iface):
        raise SensorError(f"not an interface name: {iface!r}")
    result = _run(["ip", "-j", "addr", "show", "dev", iface])
    if result.returncode != 0:
        raise SensorError(f"interface {iface!r} not found: {result.stderr.strip()}")
    nets = []
    for link in json.loads(result.stdout or "[]"):
        for addr in link.get("addr_info", []):
            if "local" in addr and addr.get("scope") != "link":
                net = str(ipaddress.ip_interface(
                    f"{addr['local']}/{addr['prefixlen']}").network)
                if net not in nets:
                    nets.append(net)
    return nets


def zeek_settings(config_path=None) -> ZeekExtractor:
    """The `zeek:` section of config.yml, read the way extraction reads it."""
    path = Path(config_path) if config_path else default_config()
    if not config_path and not path.exists():
        return ZeekExtractor()
    try:
        return ZeekExtractor(**(Config.load(path).doc.get("zeek") or {}))
    except (ConfigError, TypeError) as exc:
        raise SensorError(f"bad configuration in {path}: {exc}") from exc


def _container(cidfile: Path, out: Path, memory_mb: int) -> list[str]:
    """`docker run` up to the image: host network, the capture capability only.

    NET_RAW opens the packet socket, promiscuous mode included; NET_ADMIN is not
    needed and would let a compromised parser reconfigure the host's network.
    SETUID/SETGID exist only for setpriv, which drops to the calling user (so the
    logs are theirs) and keeps NET_RAW.
    """
    cmd = ["docker", "run", "--rm", "--pull", "never", "--network", "host",
           "--cidfile", str(cidfile), "--label", f"{OUT_LABEL}={out}",
           "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
           # No swap: a thrashing capture only drops packets. No CPU limit for
           # the same reason. The console is kept in --out, not by the daemon.
           "--memory", f"{memory_mb}m", "--memory-swap", f"{memory_mb}m",
           "--pids-limit", "1024", "--log-driver", "none"]
    for cap in ("NET_RAW", "SETUID", "SETGID"):
        cmd += ["--cap-add", cap]
    return cmd + ["-e", "TZ=UTC", "-v", f"{out}:/out", "-w", "/out",
                  "--entrypoint", "setpriv"]


def _as_user() -> list[str]:
    caps = "+net_raw"
    return [f"--reuid={os.getuid()}", f"--regid={os.getgid()}", "--clear-groups",
            f"--inh-caps={caps}", f"--ambient-caps={caps}"]


def zeek_command(zeek: ZeekExtractor, iface: str, out: Path, cidfile: Path,
                 memory_mb: int = MEMORY_MB) -> list[str]:
    cmd = [*_container(cidfile, out, memory_mb), zeek.image, *_as_user(),
           "zeek", *zeek.flags, "-i", iface]
    if zeek.json_logs:
        cmd.append("LogAscii::use_json=T")
    return [*cmd, *LIVE_TIMEOUTS, f"Log::default_rotation_interval={ROTATE_S}secs",
            *zeek.scripts]


def suricata_command(iface: str, out: Path, cidfile: Path, conf: Path,
                     rules: Path | None, memory_mb: int = MEMORY_MB) -> list[str]:
    cmd = _container(cidfile, out, memory_mb) + ["-v", f"{conf}:/etc/talos:ro"]
    if rules:
        cmd += ["-v", f"{rules}:/rules/talos.rules:ro"]
    cmd += [SURICATA_IMAGE, *_as_user(),
            "suricata", "-c", "/etc/talos/suricata.yaml",
            "-i", iface, "-l", "/out",
            "-k", "none",                   # offloaded checksums look invalid on capture
            "-S", "/rules/talos.rules" if rules else "/dev/null"]
    for setting in ("classification-file=/etc/talos/classification.config",
                    "reference-config-file=/etc/talos/reference.config",
                    "threshold-file=/etc/talos/threshold.config",
                    "unix-command.enabled=no", "detect.sgh-mpm-caching=no"):
        cmd += ["--set", setting]
    return cmd


def suricata_config(into: Path) -> None:
    """Copy the image's config out: it is readable only by the image's own user,
    and Suricata runs here as the caller. `docker cp` needs no running container."""
    created = _run(["docker", "create", "--pull", "never", "--network", "none",
                    SURICATA_IMAGE])
    if created.returncode != 0:
        raise SensorError(f"cannot read the config in {SURICATA_IMAGE}: "
                          f"{created.stderr.strip()[:300]}")
    cid = created.stdout.strip()
    try:
        result = _run(["docker", "cp", f"{cid}:/etc/suricata", str(into)])
        if result.returncode != 0:
            raise SensorError(f"cannot copy the config out of {SURICATA_IMAGE}: "
                              f"{result.stderr.strip()[:300]}")
    finally:
        _run(["docker", "rm", "-v", cid])     # -v: the image declares volumes


def _create(path: Path, flags: int = os.O_WRONLY) -> int:
    """A new file at `path`. Whatever was planted there is removed, never opened;
    a directory there is an OSError."""
    path.unlink(missing_ok=True)
    fd = os.open(path, flags | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    os.fchmod(fd, 0o644)        # whatever the umask: `talos web` must read it
    return fd


def write_heartbeat(out: Path, doc: dict) -> None:
    tmp = out / ".sensor.json.tmp"
    with os.fdopen(_create(tmp), "w") as fh:
        fh.write(json.dumps({**doc, "heartbeat": time.time()}) + "\n")
    os.replace(tmp, out / "sensor.json")    # replaces a link, does not follow it


def rotate_suricata(out: Path, cid: str) -> None:
    """Rename Suricata's logs, then have it reopen them."""
    stamp = time.strftime("%Y-%m-%d-%H-%M-%S", time.gmtime())
    for name in SURICATA_LOGS:
        stem, suffix = name.split(".")
        target = out / f"{stem}.{stamp}.{suffix}"
        if _size(out / name) is not None and not os.path.lexists(target):
            os.replace(out / name, target)
    # Sent even when nothing was renamed: it repairs an earlier signal that failed.
    result = _run(["docker", "kill", "--signal", "HUP", cid])
    if result.returncode != 0:
        raise OSError(f"cannot signal suricata: {result.stderr.strip()[:200]}")


def _size(path: Path) -> int | None:
    """The size of the plain file at `path`; None for anything else or nothing."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    return info.st_size if stat.S_ISREG(info.st_mode) else None


def prune(out: Path, limit: int) -> None:
    """Delete the oldest rotated logs until the logs fit in `limit` bytes."""
    total, old = 0, []
    with os.scandir(out) as entries:
        for entry in entries:
            rotated = ROTATED.fullmatch(entry.name)
            if not (rotated or CURRENT.fullmatch(entry.name)):
                continue
            try:
                info = entry.stat(follow_symlinks=False)
            except FileNotFoundError:
                continue
            if stat.S_ISDIR(info.st_mode):
                continue        # not a log, and unlink could not remove it
            total += info.st_size
            if rotated:
                old.append((info.st_mtime, entry.name, info.st_size))
    count = len(old)
    for _, name, size in sorted(old):
        if total <= limit and count <= KEEP_FILES:
            break
        (out / name).unlink(missing_ok=True)
        total, count = total - size, count - 1


def check_docker(images: list[str]) -> None:
    if not shutil.which("docker"):
        raise SensorError("docker is not installed; the sensor runs Zeek in a container")
    result = _run(["docker", "version", "--format", "{{.Server.Version}}"])
    if result.returncode != 0:
        raise SensorError(f"docker is not usable (daemon down, or no permission): "
                          f"{result.stderr.strip()[:300]}")
    for image in images:
        if _run(["docker", "image", "inspect", "--format", "{{.Id}}", image]).returncode:
            raise SensorError(f"image {image} is not present: run `docker pull {image}`")


def claim(out: Path):
    """Lock `out` for this process; refuse if a sensor or its containers hold it."""
    try:
        out.mkdir(mode=0o755, parents=True, exist_ok=True)
        info = os.stat(out)
        if info.st_uid != os.geteuid() or info.st_mode & stat.S_IWOTH:
            raise SensorError(f"refusing {out}: it must belong to you and not be "
                              "world-writable, or others could redirect what is written")
        path = out / ".sensor.lock"
        # Not recreated each time: a new file would not carry the holder's lock.
        if os.path.lexists(path) and _size(path) is None:
            path.unlink()
        # O_NONBLOCK: a FIFO swapped in just now fails the open instead of hanging it.
        lock = os.fdopen(os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT
                                 | os.O_NOFOLLOW | os.O_NONBLOCK, 0o644), "a")
    except OSError as exc:
        raise SensorError(f"cannot write to {out}: {exc}") from exc
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        lock.close()
        raise SensorError(f"{out} is already in use by a live sensor") from None
    # A sensor killed with SIGKILL drops the lock but leaves containers writing.
    left = _run(["docker", "ps", "-q", "--filter", f"label={OUT_LABEL}={out}"]).stdout.split()
    if left:
        lock.close()
        raise SensorError(f"{out} is still being written by container(s) "
                          f"{' '.join(left)}; stop them with `docker stop`")
    return lock


class Capture:
    """One `docker run` in the foreground, its console kept in the log directory."""

    def __init__(self, name: str, cmd: list[str], cidfile: Path, console: Path):
        self.name, self.cidfile = name, cidfile
        # Held open: the console is only ever read, sized and truncated through
        # this descriptor. Append, so that truncation works.
        self.fd = _create(console, os.O_RDWR | os.O_APPEND)
        try:
            # Own session: a terminal Ctrl-C must reach us, not the docker client.
            self.proc = subprocess.Popen(cmd, stdout=self.fd, stderr=subprocess.STDOUT,
                                         stdin=subprocess.DEVNULL, start_new_session=True)
        except OSError:
            os.close(self.fd)
            raise

    def output(self) -> str:
        size = os.fstat(self.fd).st_size
        data = os.pread(self.fd, CONSOLE_READ, max(0, size - CONSOLE_READ))
        return data.decode(errors="replace")

    def trim(self) -> None:
        if os.fstat(self.fd).st_size > CONSOLE_MAX:
            os.ftruncate(self.fd, 0)

    @property
    def id(self) -> str:
        try:
            return self.cidfile.read_text().strip()
        except OSError:
            return ""

    def running(self) -> bool:
        if self.proc.poll() is not None or not self.id:
            return False
        result = _run(["docker", "inspect", "-f", "{{.State.Running}}", self.id])
        return result.stdout.strip() == "true"

    def ready(self) -> bool:
        return READY[self.name] in self.output()

    def failure(self) -> str:
        lines = [x for x in self.output().splitlines() if x.strip()]
        errors = [x for x in lines if "error" in x.lower() or x.startswith("E:")]
        code = self.proc.poll()
        return (f"{self.name} stopped unexpectedly"
                + (f" (exit {code})" if code is not None else "")
                + (" (killed: if out of memory, raise --memory-mb)" if code == 137 else "")
                + "".join(f": {x.strip()[:200]}" for x in (errors or lines)[-1:]))

    def stop(self) -> None:
        # The id appears a moment after launch; without it we cannot stop anything.
        deadline = time.monotonic() + 15
        while not self.id and self.proc.poll() is None and time.monotonic() < deadline:
            time.sleep(0.1)
        if self.id:     # even if the client is gone: its container may still be capturing
            _run(["docker", "stop", "-t", "10", self.id])
        try:
            self.proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            if self.id:
                _run(["docker", "rm", "-f", self.id])
            self.proc.kill()
            self.proc.wait()
        os.close(self.fd)


def supervise(args, zeek: ZeekExtractor, networks: list[str], out: Path,
              rules: Path | None, stopping: threading.Event) -> int:
    doc = {"id": args.id, "name": args.name, "host": socket.gethostname(),
           "interface": args.iface, "networks": networks,
           "tools": ["zeek", "suricata"] if args.suricata else ["zeek"],
           "state": "stopped", "started": time.time(), "message": "starting"}
    captures: list[Capture] = []
    code = 0
    with tempfile.TemporaryDirectory(prefix="talos-sensor-") as tmp:
        tmp = Path(tmp)
        try:
            write_heartbeat(out, doc)
            # A previous run's records must not pass for this one's: Zeek only
            # replaces conn.log at its first record, and Suricata appends.
            for log in ("conn.log", "eve.json", "capture_loss.log"):
                if os.path.lexists(out / log):
                    os.replace(out / log, out / f"{log}.1")
            tag = uuid.uuid4().hex
            commands = {"zeek": zeek_command(zeek, args.iface, out, tmp / f"zeek-{tag}",
                                             args.memory_mb)}
            if args.suricata:
                suricata_config(tmp / "conf")
                commands["suricata"] = suricata_command(
                    args.iface, out, tmp / f"suricata-{tag}", tmp / "conf", rules,
                    args.memory_mb)
            for name, cmd in commands.items():
                captures.append(Capture(name, cmd, tmp / f"{name}-{tag}",
                                        out / f"{name}-console.log"))

            warning = ("suricata has no rules (no --rules): it will raise no alerts"
                       if args.suricata and not rules else "")
            deadline = time.monotonic() + START_TIMEOUT
            up = False
            beat = 0.0
            limit = args.max_log_mb * 1024 * 1024
            rotated = time.monotonic()
            # Sleep, not Event.wait: a signal handler setting an Event that the
            # same thread is waiting on can deadlock.
            while not stopping.is_set():
                due = time.monotonic() - beat >= BEAT
                dead = [c for c in captures
                        if c.proc.poll() is not None or (up and due and not c.running())]
                # A signal to the whole service also reaches the docker clients.
                if dead and not stopping.is_set():
                    raise SensorError("; ".join(c.failure() for c in dead))
                if not up:
                    up = all(c.ready() and c.running() for c in captures)
                    if up:
                        doc.update(state="running", message=warning)
                        due = True
                        print(f"talos sensor: capturing on {args.iface} into {out}"
                              + (f" ({warning})" if warning else ""), flush=True)
                    elif time.monotonic() > deadline:
                        raise SensorError(
                            f"not capturing after {START_TIMEOUT:.0f} s; see the "
                            f"*-console.log files in {out}")
                if due and up:
                    try:
                        for c in captures:
                            c.trim()
                            if c.name == "suricata" and (
                                    time.monotonic() - rotated >= ROTATE_S
                                    or sum(_size(out / n) or 0
                                           for n in SURICATA_LOGS) > limit / 8):
                                rotate_suricata(out, c.id)
                                rotated = time.monotonic()
                        prune(out, limit)
                        doc["message"] = warning
                    except OSError as exc:      # capture goes on; say why on the page
                        doc["message"] = f"log rotation failed: {exc}"
                if due:
                    write_heartbeat(out, doc)
                    beat = time.monotonic()
                time.sleep(0.2)
            doc["message"] = "stopped by request"
        except (SensorError, OSError) as exc:
            doc["message"] = str(exc)
            print(f"talos sensor: {exc}", file=sys.stderr)
            code = 1
        finally:
            # Say so first: from here on the containers are no longer all running.
            doc["state"] = "stopped"
            try:
                write_heartbeat(out, doc)
            except OSError as exc:      # a full disk: the containers still stop
                print(f"talos sensor: cannot write sensor.json: {exc}", file=sys.stderr)
                code = 1
            finally:
                for capture in captures:
                    capture.stop()
    return code


def main(argv=None, config_path=None) -> int:
    parser = argparse.ArgumentParser(
        prog="talos sensor",
        description="Run Zeek (and optionally Suricata) live on one interface.",
        epilog=HELP.format(minutes=ROTATE_S / 60),
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--iface", required=True, help="interface to capture on")
    parser.add_argument("--out", required=True, help="log directory to write")
    parser.add_argument("--suricata", action="store_true", help="also run Suricata")
    parser.add_argument("--rules", help="Suricata rules file, used exclusively")
    parser.add_argument("--id", help="sensor id (default: <host>-<iface>)")
    parser.add_argument("--name", help="display name (default: the id)")
    parser.add_argument("--max-log-mb", type=int, default=MAX_LOG_MB, metavar="MB",
                        help=f"disk limit for the logs in --out (default {MAX_LOG_MB})")
    parser.add_argument("--memory-mb", type=int, default=MEMORY_MB, metavar="MB",
                        help=f"memory limit of each container (default {MEMORY_MB}); "
                             "large rule sets need more")
    args = parser.parse_args(argv)

    stopping = threading.Event()
    previous = {}
    try:
        networks = interface_networks(args.iface)
        args.id = args.id or re.sub(r"[^A-Za-z0-9_.-]", "-",
                                    f"{socket.gethostname()}-{args.iface}")[-64:].lstrip(".-")
        if not SENSOR_ID.fullmatch(args.id):
            raise SensorError(f"--id must match {SENSOR_ID.pattern}: {args.id!r}")
        args.name = args.name or args.id
        if args.max_log_mb < 1:
            raise SensorError("--max-log-mb must be at least 1")
        if args.memory_mb < 256:
            raise SensorError("--memory-mb must be at least 256")
        if args.rules and not args.suricata:
            raise SensorError("--rules is for Suricata: add --suricata")
        rules = Path(args.rules).resolve() if args.rules else None
        if rules and not rules.is_file():
            raise SensorError(f"rules file not found: {rules}")
        out = Path(args.out).resolve()
        if ":" in f"{out}{rules or ''}":
            raise SensorError("paths containing ':' cannot be mounted into a container")
        zeek = zeek_settings(config_path)
        check_docker([zeek.image] + ([SURICATA_IMAGE] if args.suricata else []))
        with claim(out):
            for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                previous[sig] = signal.signal(sig, lambda *_: stopping.set())
            return supervise(args, zeek, networks, out, rules, stopping)
    except SensorError as exc:
        print(f"talos sensor: {exc}", file=sys.stderr)
        return 2
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


if __name__ == "__main__":
    sys.exit(main())
