import asyncio
import json
import os
import time

import pytest

from talos.web.hub import Hub
from talos.web.sources import zeek
from talos.web.sources.zeek import ZeekLogSource


class FakeHub:
    def __init__(self):
        self.calls = []
        self.flows = []
        self.alerts = []
        self.sensors = {}

    def add_flows(self, flows):
        self.calls.append("flows")
        self.flows.extend(flows)

    def add_alert(self, alert):
        self.calls.append("alert")
        self.alerts.append(alert)

    def update_sensor(self, sensor):
        self.calls.append("sensor")
        self.sensors[sensor.id] = sensor

    @property
    def uids(self):
        return [flow.id.split(":", 1)[1] for flow in self.flows]


def conn(uid, **extra):
    return json.dumps({
        "ts": 1700000000.0, "uid": uid, "id.orig_h": "10.0.0.2", "id.orig_p": 1234,
        "id.resp_h": "1.1.1.1", "id.resp_p": 443, "proto": "tcp", **extra,
    }) + "\n"


def alert_line():
    return json.dumps({
        "timestamp": "2023-11-14T22:13:20.000000+0000", "event_type": "alert",
        "src_ip": "10.0.0.2", "src_port": 1234, "dest_ip": "1.1.1.1", "dest_port": 443,
        "proto": "TCP", "alert": {"signature": "test", "category": "c", "severity": 2},
    }) + "\n"


def state_file(directory, **extra):
    meta = {"id": "s1", "name": "Sensor one", "host": "box", "interface": "br0",
            "networks": ["10.0.0.0/24"], "tools": ["zeek", "suricata"], "state": "running",
            "started": time.time() - 100, "heartbeat": time.time(), "message": None, **extra}
    (directory / "sensor.json").write_text(json.dumps(meta))


def append(path, text):
    with open(path, "a") as handle:
        handle.write(text)


def poller(*directories):
    source = ZeekLogSource(list(directories))
    hub = FakeHub()

    def poll():
        # Twice: message and tools are published before the records are read.
        for _ in range(2):
            asyncio.run(source.poll_once(hub))
        return hub

    return poll


def only(hub):
    (sensor,) = hub.sensors.values()
    return sensor


def test_existing_content_then_follows(tmp_path):
    state_file(tmp_path)
    (tmp_path / "conn.log").write_text(conn("a") + conn("b"))
    (tmp_path / "eve.json").write_text(alert_line() + '{"event_type": "dns"}\n')
    poll = poller(tmp_path)
    hub = poll()
    assert hub.uids == ["a", "b"]
    assert hub.flows[0].id == "s1:a"
    assert len(hub.alerts) == 1
    assert hub.calls[0] == "sensor"
    append(tmp_path / "conn.log", conn("c"))
    append(tmp_path / "eve.json", alert_line())
    poll()
    assert hub.uids == ["a", "b", "c"]
    assert len(hub.alerts) == 2
    assert only(hub).message is None


def test_files_not_there_yet(tmp_path):
    directory = tmp_path / "later"
    poll = poller(directory)
    sensor = only(poll())
    assert sensor.state == "down"
    assert "log directory not found" in sensor.message
    directory.mkdir()
    poll()
    (directory / "conn.log").write_text(conn("a"))
    (directory / "eve.json").write_text(alert_line())
    hub = poll()
    assert hub.uids == ["a"]
    assert len(hub.alerts) == 1


def test_file_appearing_later_is_read_from_the_start(tmp_path, monkeypatch):
    monkeypatch.setattr(zeek, "BACKLOG_CONN", 2)
    poll = poller(tmp_path)
    poll()
    (tmp_path / "conn.log").write_text("".join(conn(str(i)) for i in range(5)))
    assert poll().uids == ["0", "1", "2", "3", "4"]


def test_partial_line_completed_later(tmp_path):
    line = conn("b")
    (tmp_path / "conn.log").write_text(conn("a") + line[:20])
    poll = poller(tmp_path)
    assert poll().uids == ["a"]
    append(tmp_path / "conn.log", line[20:])
    hub = poll()
    assert hub.uids == ["a", "b"]
    assert "malformed" not in only(hub).message


@pytest.mark.parametrize("regrown", [1, 30])
def test_truncation(tmp_path, regrown):
    """Shorter than before, or already longer than the old read position."""
    (tmp_path / "conn.log").write_text("".join(conn(f"old{i}") for i in range(10)))
    poll = poller(tmp_path)
    poll()
    new = [f"new{i}" for i in range(regrown)]
    (tmp_path / "conn.log").write_text("".join(map(conn, new)))
    hub = poll()
    assert hub.uids[10:] == new
    assert "malformed" not in only(hub).message


def test_rotation_finishes_the_old_file(tmp_path, monkeypatch):
    monkeypatch.setattr(zeek, "CHUNK", 128)  # old file needs more than one poll
    monkeypatch.setattr(zeek, "CHUNKS_PER_POLL", 1)
    path = tmp_path / "conn.log"
    path.write_text("")
    source = ZeekLogSource([tmp_path])
    hub = FakeHub()
    asyncio.run(source.poll_once(hub))
    old = [f"old{i}" for i in range(5)]
    append(path, "".join(map(conn, old)) + conn("unterminated").rstrip("\n"))
    path.rename(tmp_path / "conn.old.log")
    path.write_text(conn("new"))
    for _ in range(30):
        asyncio.run(source.poll_once(hub))
    assert hub.uids == [*old, "unterminated", "new"]


def test_removed_then_recreated(tmp_path):
    path = tmp_path / "conn.log"
    path.write_text(conn("a"))
    poll = poller(tmp_path)
    poll()
    path.unlink()
    poll()
    path.write_text(conn("b"))
    assert poll().uids == ["a", "b"]


def test_malformed_lines_counted_and_logged_once(tmp_path, caplog):
    (tmp_path / "conn.log").write_bytes(
        b"garbage\n[1,2]\n5\n\xff\xfe\n" + b"[" * 100000 + b"\n{}\n\n" + conn("a").encode())
    (tmp_path / "eve.json").write_text("nope\n" + alert_line())
    poll = poller(tmp_path)
    hub = poll()
    assert hub.uids == ["a"]
    assert len(hub.alerts) == 1
    message = only(hub).message
    assert "conn.log: 6 malformed lines skipped" in message
    assert "eve.json: 1 malformed lines skipped" in message
    assert len([r for r in caplog.records if "conn.log" in r.getMessage()]) == 1


def test_oversize_line_is_dropped(tmp_path, monkeypatch):
    monkeypatch.setattr(zeek, "CHUNK", 1024)
    monkeypatch.setattr(zeek, "MAX_LINE", 2048)
    (tmp_path / "conn.log").write_text("x" * 3500 + "\n" + conn("a"))
    poll = poller(tmp_path)
    poll()
    hub = poll()
    assert hub.uids == ["a"]
    assert "1 malformed" in only(hub).message


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads anything")
def test_unreadable_file(tmp_path, monkeypatch):
    monkeypatch.setattr(zeek, "BACKLOG_CONN", 1)
    path = tmp_path / "conn.log"
    path.write_text(conn("a") + conn("b"))
    path.chmod(0)
    poll = poller(tmp_path)
    hub = poll()
    assert hub.flows == []
    assert "cannot read conn.log: Permission denied" in only(hub).message
    path.chmod(0o600)
    poll()
    assert hub.uids == ["b"]  # still tailed, not read whole
    assert "cannot read" not in only(hub).message


def test_fifo_does_not_hang(tmp_path):
    os.mkfifo(tmp_path / "conn.log")
    os.mkfifo(tmp_path / "sensor.json")
    sensor = only(poller(tmp_path)())
    assert "cannot read conn.log: not a regular file" in sensor.message
    assert sensor.state == "down"


def test_backlog_is_the_last_records_only(tmp_path):
    (tmp_path / "conn.log").write_text("".join(conn(str(i)) for i in range(5000))
                                       + conn("partial")[:10])
    hub = poller(tmp_path)()
    assert hub.uids == [str(i) for i in range(3000, 5000)]
    assert "malformed" not in only(hub).message


def test_huge_backlog_is_bounded_in_bytes(tmp_path):
    path = tmp_path / "conn.log"
    with open(path, "wb") as handle:  # sparse 1 GiB with no newline in it
        handle.seek(1 << 30)
        handle.write(b"\n" + conn("a").encode())
    start = time.monotonic()
    poll = poller(tmp_path)
    for _ in range(3):
        hub = poll()
    assert hub.uids == ["a"]
    assert time.monotonic() - start < 5


def test_event_loop_keeps_running_while_reading(tmp_path, monkeypatch):
    monkeypatch.setattr(zeek, "CHUNK", 4096)
    (tmp_path / "conn.log").write_text("".join(conn(str(i)) for i in range(2000)))

    async def main():
        source = ZeekLogSource([tmp_path], poll=0.01)
        hub = FakeHub()
        task = asyncio.create_task(source.run(hub))
        sizes = set()
        deadline = time.monotonic() + 10
        while len(hub.flows) < 2000:
            assert time.monotonic() < deadline
            sizes.add(len(hub.flows))
            await asyncio.sleep(0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert len(sizes) > 10  # other tasks ran between chunks
        assert source._dirs[0].conn.fd is None

    asyncio.run(main())


def test_heartbeat_states(tmp_path):
    poll = poller(tmp_path)
    state_file(tmp_path)
    beat = json.loads((tmp_path / "sensor.json").read_text())["heartbeat"]
    sensor = only(poll())
    assert (sensor.state, sensor.last_seen, sensor.message) == ("up", beat, None)
    assert (sensor.id, sensor.name, sensor.kind, sensor.host, sensor.interface) == (
        "s1", "Sensor one", "zeek", "box", "br0")
    assert sensor.networks == ["10.0.0.0/24"]
    assert sensor.tools == ["zeek", "suricata"]
    assert sensor.capture_loss is None
    state_file(tmp_path, heartbeat=time.time() - 11)
    assert only(poll()).state == "stale"
    state_file(tmp_path, state="stopped", message="bye")
    sensor = only(poll())
    assert sensor.state == "down"
    assert sensor.message == "sensor stopped; bye"
    (tmp_path / "sensor.json").unlink()
    sensor = only(poll())
    assert (sensor.state, sensor.message) == ("down", "no heartbeat file: logs only")


def test_no_sensor_json(tmp_path):
    (tmp_path / "conn.log").write_text(conn("a"))
    sensor = only(poller(tmp_path)())
    assert (sensor.id, sensor.state, sensor.last_seen) == (tmp_path.name, "down", None)
    assert sensor.message == "no heartbeat file: logs only"
    assert sensor.tools == ["zeek"]


@pytest.mark.parametrize("raw", [b"", b"{", b"[1]", b"\xff\xfe", b"null", b"[" * 60000])
def test_corrupt_sensor_json(tmp_path, raw):
    (tmp_path / "sensor.json").write_bytes(raw)
    sensor = only(poller(tmp_path)())
    assert sensor.state == "down"
    assert "sensor.json is corrupt" in sensor.message


def test_corrupt_after_good_keeps_last_values(tmp_path):
    state_file(tmp_path, heartbeat=time.time() - 60)
    poll = poller(tmp_path)
    poll()
    (tmp_path / "sensor.json").write_text("{")
    sensor = only(poll())
    assert (sensor.id, sensor.name, sensor.state) == ("s1", "Sensor one", "stale")
    assert "corrupt" in sensor.message


def test_wrong_types_in_sensor_json(tmp_path):
    (tmp_path / "sensor.json").write_text(
        '{"id": 7, "name": ["x"], "host": {}, "interface": 1, "networks": ["nope", 4, '
        '"10.0.0.0/8"], "tools": "zeek", "state": "running", "started": true, '
        '"heartbeat": "now", "message": "' + "m" * 5000 + '"}')
    sensor = only(poller(tmp_path)())
    assert (sensor.id, sensor.name) == (tmp_path.name, tmp_path.name)
    assert (sensor.host, sensor.interface, sensor.started, sensor.last_seen) == (None,) * 4
    assert sensor.networks == ["10.0.0.0/8"]
    assert sensor.tools == []
    assert sensor.state == "down"
    assert len(sensor.message) < 400
    for heartbeat in ("1e999", "NaN", "1" + "0" * 400):
        (tmp_path / "sensor.json").write_text(
            '{"state": "running", "heartbeat": %s}' % heartbeat)
        assert only(poller(tmp_path)()).state == "down"


def test_capture_loss_latest_value(tmp_path):
    poll = poller(tmp_path)
    assert only(poll()).capture_loss is None
    (tmp_path / "capture_loss.log").write_text(
        '{"percent_lost": 1.5}\n{"percent_lost": 0.25}\n{"percent_lost": "x"}\n')
    assert only(poll()).capture_loss == 0.25
    append(tmp_path / "capture_loss.log", '{"percent_lost": 0.0}\n')
    assert only(poll()).capture_loss == 0.0


def test_duplicate_sensor_ids_do_not_merge(tmp_path):
    first, second = tmp_path / "a", tmp_path / "b"
    for directory in (first, second):
        directory.mkdir()
        state_file(directory)
        (directory / "conn.log").write_text(conn("x"))
    hub = poller(first, second)()
    assert sorted(hub.sensors) == ["s1", "s1-2"]
    assert [flow.id for flow in hub.flows] == ["s1:x", "s1-2:x"]
    assert hub.sensors["s1"].message is None
    assert "'s1' is used by another directory" in hub.sensors["s1-2"].message


# ---------------------------------------------------------------- long running

def open_fds():
    return len(os.listdir("/proc/self/fd"))


@pytest.mark.skipif(not os.path.isdir("/proc/self/fd"), reason="needs /proc")
def test_many_rotations_leak_nothing(tmp_path):
    source = ZeekLogSource([tmp_path])
    hub = FakeHub()

    async def main():
        before = open_fds()     # inside the loop, which has its own descriptors
        for i in range(200):
            for name in ("conn.log", "eve.json"):
                if (tmp_path / name).exists():
                    (tmp_path / name).rename(tmp_path / f"{name}.{i}")
            (tmp_path / "conn.log").write_text(conn(f"u{i}"))
            (tmp_path / "eve.json").write_text(alert_line())
            await source.poll_once(hub)
            assert open_fds() <= before + 3

    asyncio.run(main())
    assert hub.uids == [f"u{i}" for i in range(200)]
    assert len(hub.alerts) == 200
    assert len(source._ids) == 1


def test_directory_goes_away_and_returns(tmp_path):
    directory, away = tmp_path / "logs", tmp_path / "away"
    directory.mkdir()
    (directory / "conn.log").write_text(conn("a"))
    poll = poller(directory)
    poll()
    directory.rename(away)
    assert "log directory not found" in only(poll()).message
    away.rename(directory)          # the same files: nothing is sent twice
    assert poll().uids == ["a"]
    append(directory / "conn.log", conn("b"))
    assert poll().uids == ["a", "b"]
    directory.rename(away)
    poll()
    directory.mkdir()               # new files: read from the start
    (directory / "conn.log").write_text(conn("c"))
    hub = poll()
    assert hub.uids == ["a", "b", "c"]
    assert "not found" not in only(hub).message


@pytest.mark.parametrize("replaced", [False, True])
def test_disk_read_error(tmp_path, monkeypatch, replaced):
    path = tmp_path / "conn.log"
    path.write_text(conn("a"))
    poll = poller(tmp_path)
    poll()
    append(path, conn("b"))
    broken = os.stat(path).st_ino
    real = os.pread

    def pread(fd, size, offset):
        if os.fstat(fd).st_ino == broken:
            raise OSError(5, "Input/output error")
        return real(fd, size, offset)

    monkeypatch.setattr(os, "pread", pread)
    assert "cannot read conn.log: Input/output error" in only(poll()).message
    if replaced:        # a rotation gets past a file that stays unreadable
        path.rename(tmp_path / "conn.old")
        path.write_text(conn("c"))
    else:
        monkeypatch.setattr(os, "pread", real)
    hub = poll()
    assert hub.uids == ["a", "c"] if replaced else ["a", "b"]
    assert "cannot read" not in (only(poll()).message or "")


def test_hub_reset_keeps_following_and_resends_nothing(tmp_path):
    state_file(tmp_path)
    (tmp_path / "conn.log").write_text(conn("a"))
    (tmp_path / "eve.json").write_text(alert_line())
    source = ZeekLogSource([tmp_path])
    hub = Hub("live")
    asyncio.run(source.poll_once(hub))
    hub.reset(keep_sensors=True)
    asyncio.run(source.poll_once(hub))
    snapshot = hub.snapshot()
    assert (snapshot["flows"], snapshot["alerts"]) == ([], [])
    assert [s["id"] for s in snapshot["sensors"]] == ["s1"]
    append(tmp_path / "conn.log", conn("b"))
    append(tmp_path / "eve.json", alert_line().replace("test", "second"))
    asyncio.run(source.poll_once(hub))
    snapshot = hub.snapshot()
    assert [f["id"] for f in snapshot["flows"]] == ["s1:b"]
    assert [a["signature"] for a in snapshot["alerts"]] == ["second"]
    assert snapshot["sensors"][0]["flows_total"] == 1


def test_alert_burst_does_not_force_a_resync(tmp_path):
    state_file(tmp_path)
    (tmp_path / "eve.json").write_text("".join(
        alert_line().replace('"test"', f'"s{i}"') for i in range(1500)))
    source = ZeekLogSource([tmp_path])
    events = []

    async def main():
        hub = Hub("live")
        queue = hub.subscribe()

        async def browser():
            while True:
                events.append((await queue.get())[0])

        reader = asyncio.create_task(browser())
        for _ in range(3):
            await source.poll_once(hub)
        await asyncio.sleep(0)
        reader.cancel()

    asyncio.run(main())
    assert "resync" not in events
    assert events.count("alert") == 1500


# ------------------------------------------------- rotated before it was opened

def stamped(directory, n, name="conn", suffix="log"):
    return directory / f"{name}.2026-01-01-00-00-{n:02}.{suffix}"


@pytest.mark.parametrize("current_open", [True, False])
def test_files_rotated_between_two_polls_are_read_once(tmp_path, current_open):
    conn_log, eve = tmp_path / "conn.log", tmp_path / "eve.json"
    source = ZeekLogSource([tmp_path])
    hub = FakeHub()
    poll = lambda: asyncio.run(source.poll_once(hub))
    if current_open:
        conn_log.write_text(conn("a"))
    poll()
    if current_open:
        conn_log.rename(stamped(tmp_path, 1))       # the open file: not read again
    for n, uid in ((2, "b"), (3, "c")):             # never seen under conn.log
        conn_log.write_text(conn(uid))
        conn_log.rename(stamped(tmp_path, n))
    eve.write_text(alert_line())
    eve.rename(stamped(tmp_path, 4, "eve", "json"))
    conn_log.write_text(conn("d"))
    for _ in range(3):
        poll()
    assert sorted(hub.uids) == (["a"] if current_open else []) + ["b", "c", "d"]
    assert len(hub.alerts) == 1
    conn_log.rename(stamped(tmp_path, 5))
    poll()
    poll()
    assert hub.uids.count("d") == 1


def test_a_missed_file_shows_before_the_next_one_exists(tmp_path):
    poll = poller(tmp_path)
    poll()
    (tmp_path / "conn.log").write_text(conn("a").rstrip("\n"))
    (tmp_path / "conn.log").rename(stamped(tmp_path, 1))
    assert poll().uids == ["a"]


def test_no_backlog_of_older_rotations(tmp_path):
    old = stamped(tmp_path, 1)
    old.write_text(conn("before"))
    os.utime(old, (time.time() - 5,) * 2)
    (tmp_path / "conn.log.1").write_text(conn("previous-run"))
    (tmp_path / "conn.log").write_text(conn("a"))
    assert poller(tmp_path)().uids == ["a"]


def test_rotated_names_do_not_pile_up(tmp_path):
    source = ZeekLogSource([tmp_path])
    hub = FakeHub()
    tail = source._dirs[0].conn

    async def main():
        for i in range(100):
            (tmp_path / "conn.log").write_text(conn(f"u{i}"))
            await source.poll_once(hub)
            (tmp_path / "conn.log").rename(stamped(tmp_path, i % 60))
            await source.poll_once(hub)
            for path in tmp_path.glob("conn.2*"):
                path.unlink()       # what the sensor's size limit does
        await source.poll_once(hub)

    asyncio.run(main())
    assert hub.uids == [f"u{i}" for i in range(100)]
    assert len(tail.seen) == 0 and len(tail.opened) <= 1
