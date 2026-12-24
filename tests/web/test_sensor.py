"""`talos sensor`, against a fake `docker` on PATH, plus one real lab run."""

import asyncio
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from talos.web import sensor
from talos.web.model import alert_from_eve
from talos.web.sources.zeek import ZeekLogSource

sys.path.insert(0, str(Path(__file__).parent / "lab"))
import lab as lab_module  # noqa: E402

# A docker CLI just faithful enough: `run` stays in the foreground while its
# container "runs", which is until a `stop` or a die-<name> file.
FAKE_DOCKER = r'''
import os, sys, time
from pathlib import Path
state = Path(os.environ["FAKE_DOCKER"])
args = sys.argv[1:]
with open(state / "calls", "a") as fh:
    fh.write(" ".join(args) + "\n")
verb = args[0]
if verb == "version":
    if (state / "denied").exists():
        sys.exit("permission denied while trying to connect to the Docker daemon socket")
    print("29.0")
elif verb == "image":
    sys.exit(1 if (state / "no-image").exists() else 0)
elif verb == "ps":
    print((state / "orphan").read_text() if (state / "orphan").exists() else "")
elif verb == "create":
    print("created-id")
elif verb == "run":
    name = "suricata" if "suricata" in args else "zeek"
    cid = name + "-id"
    (state / cid).write_text("up")
    Path(args[args.index("--cidfile") + 1]).write_text(cid)
    print("listening on fake0" if name == "zeek" else "Engine started", flush=True)
    while (state / cid).exists():
        if (state / ("die-" + name)).exists():
            print("fatal error: it broke", flush=True)
            (state / cid).unlink()
            sys.exit(3)
        time.sleep(0.05)
elif verb == "inspect":
    print("true" if (state / args[-1]).exists() else "false")
elif verb in ("stop", "rm"):
    (state / args[-1]).unlink(missing_ok=True)
'''


@pytest.fixture
def fake(tmp_path, monkeypatch):
    state = tmp_path / "docker-state"
    state.mkdir()
    script = tmp_path / "bin" / "docker"
    script.parent.mkdir()
    script.write_text(f"#!{sys.executable}\n{FAKE_DOCKER}")
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{script.parent}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("FAKE_DOCKER", str(state))
    monkeypatch.setattr(sensor, "interface_networks", lambda iface: ["10.1.0.0/24"])
    monkeypatch.setattr(sensor, "BEAT", 0.2)
    monkeypatch.chdir(tmp_path)         # no config.yml: defaults
    return state


def calls(state, verb):
    path = state / "calls"
    lines = path.read_text().splitlines() if path.exists() else []
    return [x for x in lines if x.split()[0] == verb]


def heartbeat(out):
    try:
        if not (out / "sensor.json").is_file():     # a planted FIFO would block here
            return {}
        return json.loads((out / "sensor.json").read_text())
    except (OSError, ValueError):
        return {}


def run_sensor(out, argv=(), when_running=None):
    """main() in this thread; `when_running(doc)` fires once it reports running."""
    seen = []
    done = threading.Event()

    def watch():
        while not done.is_set():
            doc = heartbeat(out)
            if doc.get("state") == "running":
                seen.append(doc)
                when_running(doc)
                return
            time.sleep(0.05)

    def give_up(*_):
        raise TimeoutError("sensor did not finish")

    previous = signal.signal(signal.SIGALRM, give_up)
    signal.alarm(20)
    watcher = threading.Thread(target=watch)
    if when_running:
        watcher.start()
    try:
        code = sensor.main(["--iface", "fake0", "--out", str(out), *argv])
    finally:
        done.set()
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)
        if when_running:
            watcher.join()
    return code, seen


def interrupt(sig):
    return lambda doc: os.kill(os.getpid(), sig)


# ----------------------------------------------------------------- commands

def test_zeek_command(tmp_path):
    zeek = sensor.ZeekExtractor(image="zeek/zeek:9", flags="-C -b", scripts=["local"])
    cmd = sensor.zeek_command(zeek, "br-1", tmp_path, tmp_path / "cid")
    assert cmd[:5] == ["docker", "run", "--rm", "--pull", "never"]
    assert cmd[cmd.index("--network") + 1] == "host"
    assert [cmd[i + 1] for i, x in enumerate(cmd) if x == "--cap-drop"] == ["ALL"]
    assert {cmd[i + 1] for i, x in enumerate(cmd) if x == "--cap-add"} == {
        "NET_RAW", "SETUID", "SETGID"}
    assert "--inh-caps=+net_raw" in cmd and "--ambient-caps=+net_raw" in cmd
    assert "--privileged" not in cmd
    assert f"--reuid={os.getuid()}" in cmd
    tail = cmd[cmd.index("zeek/zeek:9"):]
    assert tail[tail.index("zeek"):][:5] == ["zeek", "-C", "-b", "-i", "br-1"]
    assert "LogAscii::use_json=T" in tail and tail[-1] == "local"


def test_suricata_command_uses_only_the_given_rules(tmp_path):
    rules = tmp_path / "my.rules"
    cmd = sensor.suricata_command("br-1", tmp_path, tmp_path / "cid", tmp_path / "conf", rules)
    assert f"{rules}:/rules/talos.rules:ro" in cmd
    assert cmd[cmd.index("-S") + 1] == "/rules/talos.rules"
    assert cmd[cmd.index("-i") + 1] == "br-1"
    bare = sensor.suricata_command("br-1", tmp_path, tmp_path / "cid", tmp_path / "conf", None)
    assert bare[bare.index("-S") + 1] == "/dev/null"


def test_zeek_settings_come_from_config(tmp_path):
    config = tmp_path / "config.yml"
    config.write_text("lake:\n  root: /x\nzeek:\n  image: zeek/zeek:1\n  flags: '-C -b'\n")
    zeek = sensor.zeek_settings(config)
    assert (zeek.image, zeek.flags) == ("zeek/zeek:1", ("-C", "-b"))
    with pytest.raises(sensor.SensorError):
        sensor.zeek_settings(tmp_path / "missing.yml")


def test_interface_networks(monkeypatch):
    reply = [{"ifname": "br-1", "addr_info": [
        {"local": "10.5.0.1", "prefixlen": 24, "scope": "global"},
        {"local": "fd00::1", "prefixlen": 64, "scope": "global"},
        {"local": "fe80::1", "prefixlen": 64, "scope": "link"}]}]
    monkeypatch.setattr(sensor, "_run", lambda cmd: subprocess.CompletedProcess(
        cmd, 0, json.dumps(reply), ""))
    assert sensor.interface_networks("br-1") == ["10.5.0.0/24", "fd00::/64"]
    for bad in ("", "a b", "eth0;reboot", "-i", "x" * 16, "../x", "eth0\n"):
        with pytest.raises(sensor.SensorError, match="not an interface name"):
            sensor.interface_networks(bad)


@pytest.mark.skipif(not shutil.which("ip"), reason="needs iproute2")
def test_missing_interface_is_refused(tmp_path, capsys):
    assert sensor.main(["--iface", "nosuch0", "--out", str(tmp_path / "o")]) == 2
    assert "interface 'nosuch0' not found" in capsys.readouterr().err
    assert not (tmp_path / "o").exists()


# ----------------------------------------------------------------- refusals

@pytest.mark.parametrize("marker, message", [
    ("denied", "no permission"), ("no-image", "docker pull zeek/zeek")])
def test_unusable_docker_is_refused(fake, tmp_path, capsys, marker, message):
    (fake / marker).touch()
    assert run_sensor(tmp_path / "out")[0] == 2
    assert message in capsys.readouterr().err
    assert not calls(fake, "run")


def test_missing_docker_is_refused(fake, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sensor.shutil, "which", lambda name: None)
    assert run_sensor(tmp_path / "out")[0] == 2
    assert "docker is not installed" in capsys.readouterr().err


@pytest.mark.parametrize("argv, message", [
    (["--rules", "x.rules"], "add --suricata"),
    (["--suricata", "--rules", "nope.rules"], "rules file not found"),
    (["--id", "a b"], "--id must match")])
def test_bad_arguments_are_refused(fake, tmp_path, capsys, argv, message):
    assert run_sensor(tmp_path / "out", argv)[0] == 2
    assert message in capsys.readouterr().err


def test_out_held_by_a_live_sensor_is_refused(fake, tmp_path, capsys):
    out = tmp_path / "out"
    with sensor.claim(out):
        assert run_sensor(out)[0] == 2
    assert "already in use" in capsys.readouterr().err
    assert not calls(fake, "run") and not (out / "sensor.json").exists()


def test_out_written_by_orphaned_containers_is_refused(fake, tmp_path, capsys):
    (fake / "orphan").write_text("abc123\n")
    assert run_sensor(tmp_path / "out")[0] == 2
    assert "abc123" in capsys.readouterr().err
    assert not calls(fake, "run") and not calls(fake, "stop")


# ------------------------------------------------------------ run and stop

@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM])
def test_runs_then_stops_its_own_containers_by_id(fake, tmp_path, sig):
    out = tmp_path / "out"
    rules = tmp_path / "r.rules"
    rules.write_text("")
    before = signal.getsignal(sig)
    code, seen = run_sensor(out, ["--suricata", "--rules", str(rules), "--id", "s1",
                                  "--name", "One"], interrupt(sig))
    assert code == 0
    running = seen[0]
    assert set(running) == {"id", "name", "host", "interface", "networks", "tools",
                            "state", "started", "heartbeat", "message"}
    assert (running["id"], running["name"], running["interface"]) == ("s1", "One", "fake0")
    assert running["networks"] == ["10.1.0.0/24"]
    assert running["tools"] == ["zeek", "suricata"] and running["message"] == ""
    final = heartbeat(out)
    assert final["state"] == "stopped" and final["heartbeat"] >= running["heartbeat"]
    assert [x.split()[-1] for x in calls(fake, "stop")] == ["zeek-id", "suricata-id"]
    assert calls(fake, "rm") == ["rm -v created-id"]
    assert (out / "sensor.json").stat().st_mode & 0o777 == 0o644
    assert signal.getsignal(sig) is before


def test_heartbeat_is_rewritten(fake, tmp_path):
    out = tmp_path / "out"
    beats = []

    def collect(doc):
        def later():
            beats.append(heartbeat(out)["heartbeat"])
            time.sleep(0.8)
            beats.append(heartbeat(out)["heartbeat"])
            os.kill(os.getpid(), signal.SIGTERM)
        later()

    assert run_sensor(out, when_running=collect)[0] == 0
    assert beats[1] > beats[0]
    assert not (out / ".sensor.json.tmp").exists()


def test_previous_run_logs_are_moved_aside(fake, tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    for log in ("conn.log", "eve.json"):
        (out / log).write_text(f"old {log}\n")
    assert run_sensor(out, when_running=interrupt(signal.SIGTERM))[0] == 0
    for log in ("conn.log", "eve.json"):
        assert not (out / log).exists()
        assert (out / f"{log}.1").read_text() == f"old {log}\n"


def test_suricata_without_rules_says_so(fake, tmp_path):
    code, seen = run_sensor(tmp_path / "out", ["--suricata"], interrupt(signal.SIGTERM))
    assert code == 0 and "no rules" in seen[0]["message"]


@pytest.mark.parametrize("name", ["zeek", "suricata"])
def test_a_dead_container_stops_the_sensor(fake, tmp_path, name):
    out = tmp_path / "out"
    code, seen = run_sensor(out, ["--suricata"],
                            lambda doc: (fake / f"die-{name}").touch())
    assert code == 1 and seen
    final = heartbeat(out)
    assert final["state"] == "stopped"
    assert f"{name} stopped unexpectedly (exit 3)" in final["message"]
    assert "it broke" in final["message"]
    # both: a client that died says nothing about its container
    assert {x.split()[-1] for x in calls(fake, "stop")} == {"zeek-id", "suricata-id"}


def test_never_reports_running_if_capture_does_not_start(fake, tmp_path, monkeypatch):
    monkeypatch.setitem(sensor.READY, "zeek", "never printed")
    monkeypatch.setattr(sensor, "START_TIMEOUT", 0.5)
    out = tmp_path / "out"
    code, seen = run_sensor(out, when_running=lambda doc: None)
    assert code == 1 and not seen
    assert heartbeat(out)["state"] == "stopped"
    assert "not capturing" in heartbeat(out)["message"]
    assert [x.split()[-1] for x in calls(fake, "stop")] == ["zeek-id"]


# ---------------------------------------------------- disk, limits, shutdown

def test_containers_are_limited_and_zeek_rotates(tmp_path):
    zeek = sensor.zeek_command(sensor.ZeekExtractor(), "br-1", tmp_path, tmp_path / "c", 512)
    suricata = sensor.suricata_command("br-1", tmp_path, tmp_path / "c", tmp_path, None, 512)
    for cmd in (zeek, suricata):
        options = dict(zip(cmd, cmd[1:]))
        assert options["--memory"] == options["--memory-swap"] == "512m"
        assert options["--pids-limit"] == "1024" and options["--log-driver"] == "none"
        assert "--cpus" not in cmd
    assert f"Log::default_rotation_interval={sensor.ROTATE_S}secs" in zeek


def test_prune_deletes_only_the_oldest_rotated_logs(tmp_path):
    def make(name, age, size=100):
        (tmp_path / name).write_bytes(b"x" * size)
        os.utime(tmp_path / name, (time.time() - age,) * 2)

    make("conn.2026-01-01-00-00-00.log", 400)
    make("eve.2026-01-01-00-10-00.json", 300)
    make("conn.log.1", 200)
    make("dns.2026-01-01-00-20-00.log", 100)
    for name in ("conn.log", "eve.json"):
        make(name, 1000)
    for name in ("notes.txt", "my-data.log", "zeek-console.log", "r.rules"):
        make(name, 5000, 10_000)
    kept = {"conn.log", "eve.json", "notes.txt", "my-data.log", "zeek-console.log", "r.rules"}
    sensor.prune(tmp_path, 400)
    assert {p.name for p in tmp_path.iterdir()} == kept | {
        "conn.log.1", "dns.2026-01-01-00-20-00.log"}
    sensor.prune(tmp_path, 1)       # the files being written are never deleted
    assert {p.name for p in tmp_path.iterdir()} == kept


def test_prune_bounds_the_number_of_files(tmp_path, monkeypatch):
    monkeypatch.setattr(sensor, "KEEP_FILES", 3)
    for i in range(6):
        path = tmp_path / f"conn.2026-01-01-00-00-{i:02}.log"
        path.write_text("")
        os.utime(path, (i, i))
    sensor.prune(tmp_path, 10**9)
    assert sorted(p.name[-6:-4] for p in tmp_path.iterdir()) == ["03", "04", "05"]


def test_suricata_logs_are_renamed_then_reopened(fake, tmp_path):
    (tmp_path / "eve.json").write_text("one")
    (tmp_path / "stats.log").write_text("two")
    sensor.rotate_suricata(tmp_path, "cid-1")
    names = sorted(p.name for p in tmp_path.glob("*.*-*"))
    assert [n.split(".")[0] for n in names if n != "docker-state"] == ["eve", "stats"]
    assert all(sensor.ROTATED.fullmatch(n) for n in names)
    assert not (tmp_path / "eve.json").exists()
    assert calls(fake, "kill") == ["kill --signal HUP cid-1"]


def test_running_sensor_rotates_prunes_and_truncates_its_console(fake, tmp_path, monkeypatch):
    monkeypatch.setattr(sensor, "ROTATE_S", 0.3)
    monkeypatch.setattr(sensor, "CONSOLE_MAX", 5)
    out = tmp_path / "out"

    def work(doc):
        (out / "eve.json").write_text("x" * 100)
        deadline = time.monotonic() + 5
        while (not list(out.glob("eve.*.json")) or (out / "zeek-console.log").stat().st_size
               ) and time.monotonic() < deadline:
            time.sleep(0.05)
        os.kill(os.getpid(), signal.SIGTERM)

    assert run_sensor(out, ["--suricata", "--max-log-mb", "1"], work)[0] == 0
    assert list(out.glob("eve.*.json")) and (out / "zeek-console.log").stat().st_size == 0
    assert calls(fake, "kill")[0] == "kill --signal HUP suricata-id"


def test_a_rotation_failure_is_shown_and_capture_goes_on(fake, tmp_path, monkeypatch):
    def fail(out, limit):
        raise OSError("disk trouble")

    monkeypatch.setattr(sensor, "prune", fail)
    out = tmp_path / "out"
    seen = []

    def work(doc):
        time.sleep(0.6)
        seen.append(heartbeat(out))
        os.kill(os.getpid(), signal.SIGTERM)

    assert run_sensor(out, when_running=work)[0] == 0
    assert seen[0]["state"] == "running"
    assert seen[0]["message"] == "log rotation failed: disk trouble"


def test_containers_stop_even_if_the_last_heartbeat_cannot_be_written(
        fake, tmp_path, monkeypatch, capsys):
    real = sensor.write_heartbeat

    def full_disk(out, doc):
        if doc["message"] == "stopped by request":
            raise OSError(28, "No space left on device")
        real(out, doc)

    monkeypatch.setattr(sensor, "write_heartbeat", full_disk)
    assert run_sensor(tmp_path / "out", when_running=interrupt(signal.SIGTERM))[0] == 1
    assert [x.split()[-1] for x in calls(fake, "stop")] == ["zeek-id"]
    assert "No space left" in capsys.readouterr().err


@pytest.mark.parametrize("argv", [["--max-log-mb", "0"], ["--memory-mb", "10"]])
def test_limits_are_validated(fake, tmp_path, capsys, argv):
    assert run_sensor(tmp_path / "out", argv)[0] == 2
    assert argv[0] in capsys.readouterr().err


def test_help_describes_rotation_and_stopping(capsys):
    with pytest.raises(SystemExit):
        sensor.main(["--help"])
    text = capsys.readouterr().out
    for word in ("--max-log-mb", "--memory-mb", "every 10 minutes", "SIGTERM", "deleted"):
        assert word in text


# ------------------------------------------- a --out the containers can write

def plant(path, kind, victim):
    if kind == "link":
        path.symlink_to(victim)
    elif kind == "dangling":
        path.symlink_to(victim.with_name("must-not-appear"))
    elif kind == "fifo":
        os.mkfifo(path)
    else:
        path.mkdir()


PLANTED = [".sensor.lock", ".sensor.json.tmp", "sensor.json", "zeek-console.log",
           "conn.log", "conn.log.1", "eve.json"]
# A directory under one of these cannot be removed: the sensor must say so and stop.
BLOCKS = (".sensor.lock", ".sensor.json.tmp", "sensor.json", "zeek-console.log", "conn.log.1")


@pytest.mark.parametrize("kind", ["link", "dangling", "fifo", "dir"])
@pytest.mark.parametrize("name", PLANTED)
def test_planted_entries_neither_escape_nor_hang(fake, tmp_path, capsys, name, kind):
    victim, out = tmp_path / "victim", tmp_path / "out"
    victim.write_text("keep me")
    out.mkdir()
    plant(out / name, kind, victim)
    if name == "conn.log.1":
        (out / "conn.log").write_text("old")
    blocked = kind == "dir" and name in BLOCKS
    code, _ = run_sensor(out, when_running=None if blocked else interrupt(signal.SIGTERM))
    assert victim.read_text() == "keep me"
    assert not (tmp_path / "must-not-appear").exists()
    assert not (fake / "zeek-id").exists(), "a container was left running"
    if blocked:
        assert code in (1, 2) and "talos sensor:" in capsys.readouterr().err
    else:
        assert code == 0


@pytest.mark.parametrize("kind", ["link", "dangling", "fifo", "dir"])
def test_rotation_and_pruning_ignore_planted_entries(fake, tmp_path, kind):
    victim, out = tmp_path / "victim", tmp_path / "out"
    victim.write_text("keep me" * 100)
    out.mkdir()
    old = "conn.2026-01-01-00-00-00.log"
    for name in ("eve.json", "stats.log", old):
        plant(out / name, kind, victim)
    (out / "fast.log").write_text("x")
    (out / "dns.2026-01-01-00-00-00.log").write_text("y" * 100)
    sensor.rotate_suricata(out, "cid")
    sensor.prune(out, 0)
    assert victim.read_text() == "keep me" * 100
    assert [p.name for p in out.glob("fast.*")] == []          # rotated, then pruned
    assert not (out / "dns.2026-01-01-00-00-00.log").exists()  # the limit still holds
    assert os.path.lexists(out / "eve.json")                   # never renamed


def test_console_is_never_read_or_truncated_by_path(tmp_path, monkeypatch):
    monkeypatch.setattr(sensor, "CONSOLE_MAX", 3)
    victim, log = tmp_path / "victim", tmp_path / "zeek-console.log"
    victim.write_text("secret error line")
    capture = sensor.Capture("zeek", ["echo", "listening on x"], tmp_path / "cid", log)
    capture.proc.wait(5)
    log.unlink()
    log.symlink_to(victim)          # swapped while the sensor runs
    assert capture.ready() and "secret" not in capture.failure()
    capture.trim()
    assert capture.output() == "" and victim.read_text() == "secret error line"
    capture.stop()


def test_a_world_writable_out_is_refused(fake, tmp_path, capsys):
    out = tmp_path / "out"
    out.mkdir()
    out.chmod(0o777)
    assert run_sensor(out)[0] == 2
    assert "world-writable" in capsys.readouterr().err
    assert not list(out.iterdir()) and not calls(fake, "run")


def test_an_out_of_another_user_is_refused(fake, tmp_path, monkeypatch, capsys):
    real = os.geteuid()
    monkeypatch.setattr(sensor.os, "geteuid", lambda: real + 1)
    assert run_sensor(tmp_path / "out")[0] == 2
    assert "must belong to you" in capsys.readouterr().err


def test_a_created_out_is_not_world_writable(fake, tmp_path):
    previous = os.umask(0)
    try:
        assert run_sensor(tmp_path / "out", when_running=interrupt(signal.SIGTERM))[0] == 0
    finally:
        os.umask(previous)
    assert (tmp_path / "out").stat().st_mode & 0o002 == 0


# --------------------------------------------------------------------- real

def _missing() -> str:
    if not shutil.which("docker") or not shutil.which("ip"):
        return "needs docker and iproute2"
    for image in (lab_module.IMAGE, sensor.SURICATA_IMAGE):
        if subprocess.run(["docker", "image", "inspect", image],
                          capture_output=True).returncode:
            return f"needs docker and the image {image}"
    return ""


def _records(path):
    records = []
    for line in path.read_text().splitlines() if path.exists() else []:
        try:
            records.append(json.loads(line))
        except ValueError:
            pass                # a line still being written
    return records


@pytest.mark.skipif(bool(_missing()), reason=_missing() or "docker")
def test_lab_end_to_end(tmp_path):
    began = time.monotonic()
    out = tmp_path / "logs"
    with lab_module.Lab() as lab:
        network, containers = lab.network, list(lab.containers.values())
        lab.start_sensor(out)
        lab.generate()
        server, client, scanner = (lab.ips[r] for r in ("server", "client", "scanner"))
        while True:
            conn = _records(out / "conn.log")
            flows = {(r["proto"], r["id.orig_h"], r["id.resp_h"], r["id.resp_p"]) for r in conn}
            swept = {p for proto, src, dst, p in flows
                     if (proto, src, dst) == ("tcp", scanner, server)}
            alerts = {r["alert"]["signature"] for r in _records(out / "eve.json")
                      if r["event_type"] == "alert"}
            have = (("tcp", client, server, 80) in flows,
                    ("tcp", client, server, 7000) in flows,
                    ("udp", client, server, 9000) in flows,
                    swept >= set(lab_module.SWEEP_PORTS),
                    alerts >= {"LAB marker request", "LAB port sweep"})
            if all(have) or time.monotonic() - began > 55:
                break
            time.sleep(0.5)
        assert all(have), f"http, echo, udp, sweep, alerts = {have}"
        assert any(r.get("service") == "http" for r in conn)
        assert heartbeat(out)["state"] == "running"
        assert heartbeat(out)["networks"] == [lab.subnet]
        assert lab.stop_sensor() == 0

    assert heartbeat(out)["state"] == "stopped"
    for path in out.iterdir():
        assert path.stat().st_uid == os.getuid() and os.access(path, os.R_OK), path
    ids = subprocess.run(["docker", "ps", "-aq", "--no-trunc"], capture_output=True,
                         text=True, check=True).stdout.split()
    assert not set(containers) & set(ids)
    assert subprocess.run(["docker", "network", "inspect", network],
                          capture_output=True).returncode
    assert not subprocess.run(["docker", "ps", "-aq", "--filter", f"label={sensor.OUT_LABEL}={out}"],
                              capture_output=True, text=True).stdout.strip()
    assert time.monotonic() - began < 60


def _all(out, pattern):
    return [r for path in out.glob(pattern) for r in _records(path)]


@pytest.mark.skipif(bool(_missing()), reason=_missing() or "docker")
def test_lab_rotation_loses_nothing(tmp_path, monkeypatch):
    """Real traffic without pause while both tools rotate every few seconds and a
    tailer follows: it must see every record written, exactly once."""
    monkeypatch.setattr(sensor, "ROTATE_S", 5)
    out = tmp_path / "logs"
    out.mkdir()
    collected = Collect()
    source = ZeekLogSource([out], poll=0.25)
    stop, finished = threading.Event(), threading.Event()

    def tail():
        async def main():
            while not finished.is_set():
                await source.poll_once(collected)
                await asyncio.sleep(source.interval)
            await source.poll_once(collected)

        asyncio.run(main())

    with lab_module.Lab() as lab:
        def traffic():
            deadline = time.monotonic() + 60
            while heartbeat(out).get("state") != "running" and time.monotonic() < deadline:
                time.sleep(0.2)
            rounds = 0
            while not stop.is_set() and rounds < 14 and not done.is_set():
                lab.generate()
                rounds += 1
                time.sleep(1.5)
            time.sleep(13)          # past Zeek's UDP timeout and one more rotation
            if not done.is_set():
                os.kill(os.getpid(), signal.SIGTERM)

        done = threading.Event()
        threads = [threading.Thread(target=tail), threading.Thread(target=traffic)]
        previous = signal.signal(signal.SIGTERM, lambda *_: None)
        for thread in threads:
            thread.start()
        try:
            code = sensor.main(["--iface", lab.iface, "--out", str(out), "--id", "lab",
                                "--suricata", "--rules", str(lab_module.RULES)])
        finally:
            done.set()
            stop.set()
            threads[1].join()
            finished.set()
            threads[0].join()
            signal.signal(signal.SIGTERM, previous)

    assert code == 0
    conn_files = sorted(p.name for p in out.glob("conn*.log"))
    eve_files = sorted(p.name for p in out.glob("eve*.json"))
    assert len(conn_files) >= 4 and len(eve_files) >= 3, (conn_files, eve_files)
    written = [r["uid"] for r in _all(out, "conn*.log")]
    assert len(written) == len(set(written))
    # Ids carry the directory name here: the tailer started before sensor.json.
    seen = [f.id.split(":", 1)[1] for f in collected.flows]
    assert len(seen) == len(set(seen)), "a record was read twice"
    # The tailer's last poll is after the stop, so it must have every record.
    lost = set(written) - set(seen)
    assert not lost, (len(lost), len(written), len(seen), conn_files)
    sensor_id = collected.alerts[0].sensor
    alerts = [alert_from_eve(r, sensor_id) for r in _all(out, "eve*.json")]
    alerts = {a.id for a in alerts if a}
    got = [a.id for a in collected.alerts]
    assert alerts == set(got) and len(got) == len(alerts)
    print(f"written {len(written)} seen {len(seen)} lost {len(lost)} alerts {len(alerts)} "
          f"files {len(conn_files)}/{len(eve_files)}")


class Collect:
    def __init__(self):
        self.flows, self.alerts = [], []

    def add_flows(self, flows):
        self.flows += flows

    def add_alert(self, alert):
        self.alerts.append(alert)

    def update_sensor(self, sensor):
        pass
