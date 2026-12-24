import asyncio
import gzip
import json
import tempfile
import time
from pathlib import Path

import duckdb
import pytest

from talos.common.config import Config
from talos.data.flows import feature_space_of
from talos.web.hub import Hub
from talos.web.sources import lake as lake_source
from talos.web.sources.lake import ReplaySource

T0 = 1499000000.0


class FakeHub:
    def __init__(self):
        self.flows, self.alerts, self.sensors, self.order, self.times = [], [], [], [], []

    def add_flows(self, flows):
        self.flows += flows
        self.order += [("flow", f.id) for f in flows]
        self.times += [time.monotonic()] * len(flows)

    def add_alert(self, alert):
        self.alerts.append(alert)
        self.order.append(("alert", alert.signature))

    def update_sensor(self, sensor):
        self.sensors.append(sensor)


def play(source, hub=None):
    hub = hub or FakeHub()
    asyncio.run(asyncio.wait_for(source.run(hub), 20))
    return hub


def conn(uid, ts, duration=None, **extra):
    record = {"ts": ts, "uid": uid, "id.orig_h": "10.0.0.1", "id.orig_p": 40000,
              "id.resp_h": "192.0.2.1", "id.resp_p": 443, "proto": "tcp", **extra}
    if duration is not None:
        record["duration"] = duration
    return record


def write_log(path, records, tail=""):
    path.write_text("".join(json.dumps(r) + "\n" for r in records) + tail)
    return path


def ids(hub):
    return [f.id.split(":")[1] for f in hub.flows]


def test_file_replay_releases_on_close_and_keeps_ts(tmp_path):
    log = write_log(tmp_path / "conn.log", [
        conn("late", T0, 100.0, orig_bytes=5, conn_state="SF"),
        conn("quick", T0 + 1, 2.0),
        conn("instant", T0 + 2),
    ], tail='not json\n{"ts": 1')
    hub = play(ReplaySource.from_file(log, speed=1e9))
    assert ids(hub) == ["instant", "quick", "late"]
    late = hub.flows[-1]
    assert (late.ts, late.duration, late.orig_bytes, late.state) == (T0, 100.0, 5, "SF")
    assert hub.flows[0].duration is None and hub.flows[0].orig_bytes is None
    assert all(f.verdict.status == "unscored" for f in hub.flows)
    first, last = hub.sensors[0], hub.sensors[-1]
    assert first.kind == "replay" and first.state == "up" and first.networks == []
    assert first.tools == ["zeek"] and "conn.log" in first.message
    assert last.state == "down" and "ended: 3 flows" in last.message


def test_limit_takes_the_first_connections_by_start(tmp_path):
    log = write_log(tmp_path / "conn.log",
                    [conn("c", T0 + 2, 0.0), conn("a", T0, 50.0), conn("b", T0 + 1, 0.0)])
    assert ids(play(ReplaySource.from_file(log, speed=1e9, limit=2))) == ["b", "a"]


def test_iso_timestamps_are_read(tmp_path):
    log = write_log(tmp_path / "conn.log", [conn("a", "2017-07-02T12:53:20.500000Z")])
    assert play(ReplaySource.from_file(log)).flows[0].ts == 1499000000.5


def test_many_batches(tmp_path, monkeypatch):
    monkeypatch.setattr(lake_source, "BATCH", 7)
    log = write_log(tmp_path / "conn.log", [conn(f"u{i:03}", T0 + i) for i in range(100)])
    hub = play(ReplaySource.from_file(log, speed=1e9))
    assert ids(hub) == [f"u{i:03}" for i in range(100)]


def test_alerts_are_merged_in_time_order_and_match_in_the_real_hub(tmp_path):
    log = write_log(tmp_path / "conn.log", [conn("a", T0, 1.0), conn("b", T0 + 10, 1.0)])

    def eve(second, signature):
        return {"event_type": "alert", "timestamp": T0 + second, "src_ip": "10.0.0.1",
                "src_port": 40000, "dest_ip": "192.0.2.1", "dest_port": 443,
                "proto": "TCP", "alert": {"signature": signature, "severity": 2}}

    path = write_log(tmp_path / "eve.json",
                     [eve(500, "tail"), eve(10.5, "second"), {"event_type": "flow"}],
                     tail='{"alert": truncated')
    hub = play(ReplaySource.from_file(log, eve=path, speed=1e9))
    assert hub.order == [("flow", "replay:a"), ("alert", "second"),
                         ("flow", "replay:b"), ("alert", "tail")]
    assert hub.sensors[0].tools == ["zeek", "suricata"]
    limited = play(ReplaySource.from_file(log, eve=path, speed=1e9, limit=1))
    assert limited.alerts == []

    real = Hub("replay")
    play(ReplaySource.from_file(log, eve=path, speed=1e9), real)
    verdicts = {f["id"]: f["verdict"]["status"] for f in real.snapshot()["flows"]}
    assert verdicts == {"replay:a": "unscored", "replay:b": "alert"}


def test_pacing_divides_by_speed_and_shortens_long_gaps(tmp_path, monkeypatch):
    monkeypatch.setattr(lake_source, "MAX_GAP", 0.4)
    log = write_log(tmp_path / "conn.log",
                    [conn("a", T0), conn("b", T0 + 2), conn("c", T0 + 5000)])
    hub = play(ReplaySource.from_file(log, speed=10))
    first, second = (b - a for a, b in zip(hub.times, hub.times[1:]))
    # 0.2 s and, shortened from minutes, 0.4 s; a busy machine may add to either
    assert 0.15 < first < 1.5 and 0.35 < second < 2


def test_cancel_stops_a_waiting_replay(tmp_path):
    log = write_log(tmp_path / "conn.log", [conn("a", T0), conn("b", T0 + 100)])
    hub = FakeHub()

    async def main():
        task = asyncio.create_task(ReplaySource.from_file(log).run(hub))
        await asyncio.sleep(0.5)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert asyncio.all_tasks() == {asyncio.current_task()}

    asyncio.run(main())
    assert ids(hub) == ["a"]


@pytest.mark.parametrize("content", [None, "", "#separator \\x09\nts\tuid\n",
                                     '{"ts": 1, "uid": "x"}\n'])
def test_bad_conn_log_is_one_line(tmp_path, content):
    path = tmp_path / "conn.log"
    if content is not None:
        path.write_text(content)
    with pytest.raises(ValueError) as exc:
        ReplaySource.from_file(path)
    assert "\n" not in str(exc.value) and "conn" in str(exc.value)


def test_bad_arguments(tmp_path):
    log = write_log(tmp_path / "conn.log", [conn("a", T0)])
    for kwargs in ({"speed": 0}, {"limit": 0}, {"eve": tmp_path / "nope"}):
        with pytest.raises(ValueError):
            ReplaySource.from_file(log, **kwargs)


@pytest.mark.parametrize("content", ["", '{"event_type": "flow"}\n', "not json\n",
                                     '{"event_type": "alert"}\n'])
def test_an_eve_without_alerts_leaves_a_note(tmp_path, content):
    log = write_log(tmp_path / "conn.log", [conn("a", T0)])
    eve = tmp_path / "eve.json"
    eve.write_text(content)
    note = ReplaySource.from_file(log, eve=eve).note
    assert note.startswith("eve.json holds no usable") and "\n" not in note
    assert ReplaySource.from_file(log).note is None


def test_an_eve_with_an_alert_has_no_note(tmp_path):
    log = write_log(tmp_path / "conn.log", [conn("a", T0)])
    eve = write_log(tmp_path / "eve.json", [{
        "event_type": "alert", "timestamp": T0, "src_ip": "10.0.0.1", "dest_ip": "192.0.2.1",
        "proto": "TCP", "alert": {"signature": "x"}}])
    assert ReplaySource.from_file(log, eve=eve).note is None


# ---------------------------------------------------------------- lake

def write_parquet(path, select):
    path.parent.mkdir(parents=True, exist_ok=True)
    duckdb.connect().execute(f"COPY ({select}) TO '{path}' (FORMAT PARQUET)")


def rows(*values):
    return ('SELECT * FROM (VALUES ' + ", ".join(values) + ') AS t(ts, uid, "id.orig_h", '
            '"id.orig_p", "id.resp_h", "id.resp_p", proto, duration, label_class, '
            'label_confidence, label_source, label_quality)')


def row(ts, uid, klass, confidence, source="matched", quality="certain"):
    return (f"({ts}, '{uid}', '10.0.0.1', 1234, '192.0.2.9', 80, 'tcp', 1.0, '{klass}', "
            f"CAST({confidence} AS DOUBLE), '{source}', '{quality}')")


@pytest.fixture
def cfg(tmp_path):
    return Config({"lake": {"root": str(tmp_path / "lake")},
                   "datasets": {"tiny": {"source": "datasets"}}})


def zone_dir(cfg, zone, **scope):
    return Path(cfg.zone(zone, "tiny", feature_space=feature_space_of(cfg), **scope))


def test_a_benign_label_the_method_doubts_is_nobodys_judgement(cfg):
    write_parquet(zone_dir(cfg, "labelled", method="schedule") / "conn.parquet",
                  rows(row(T0, "a", "benign", "NULL", "closed-world", "uncertain"),
                       row(T0 + 1, "b", "dos", 0.5, quality="uncertain")))
    a, b = (f.verdict for f in play(ReplaySource.from_lake(
        cfg, "tiny", method="schedule", speed=1e9)).flows)
    assert (a.status, a.klass, a.source) == ("unscored", None, None)
    assert "undecided" in a.detail and "uncertain" in a.detail
    assert (b.status, b.klass) == ("labelled", "dos")


def test_labelled_lake_replay(cfg):
    write_parquet(zone_dir(cfg, "labelled", method="schedule") / "conn.parquet",
                  rows(row(T0 + 5, "b", "benign", "NULL", "closed-world"),
                       row(T0, "a", "dos", 0.75)))
    source = ReplaySource.from_lake(cfg, "tiny", method="schedule", speed=1e9)
    hub = play(source)
    assert ids(hub) == ["a", "b"]
    a, b = (f.verdict for f in hub.flows)
    assert (a.status, a.klass, a.source, a.confidence) == (
        "labelled", "dos", "label:schedule", 0.75)
    assert a.detail == "label_source=matched, label_quality=certain"
    assert b.klass == "benign" and b.confidence is None
    assert hub.flows[0].ts == T0 and hub.flows[0].service is None
    assert "tiny (labelled, schedule)" in hub.sensors[-1].message

    real = Hub("replay")
    play(ReplaySource.from_lake(cfg, "tiny", method="schedule", speed=1e9), real)
    counts = real.snapshot()["stats"]["by_verdict"]
    assert counts["labelled_attack"] == 1 and counts["labelled_benign"] == 1


def test_parquet_zone_spans_captures_with_timestamp_ts(cfg):
    base = zone_dir(cfg, "parquet")
    select = ('SELECT TIMESTAMP \'2017-07-02 12:53:2{n}\' AS ts, \'{uid}\' AS uid, '
              '\'10.0.0.1\' AS "id.orig_h", 1 AS "id.orig_p", \'192.0.2.9\' AS "id.resp_h", '
              '2 AS "id.resp_p", \'udp\' AS proto{extra}')
    write_parquet(base / "Monday" / "conn.parquet", select.format(n=1, uid="m", extra=""))
    write_parquet(base / "Friday" / "conn.parquet",
                  select.format(n=0, uid="f", extra=", 'dns' AS service"))
    write_parquet(base / "Friday" / "dns.parquet", "SELECT 'x' AS uid")
    hub = play(ReplaySource.from_lake(cfg, "tiny", speed=1e9))
    assert ids(hub) == ["f", "m"]
    assert hub.flows[0].ts == T0 and hub.flows[0].service == "dns"
    assert all(f.verdict.status == "unscored" for f in hub.flows)


def test_missing_dataset_and_columns(cfg):
    with pytest.raises(ValueError, match="tiny.*nothing to read"):
        ReplaySource.from_lake(cfg, "tiny")
    write_parquet(zone_dir(cfg, "parquet") / "c" / "conn.parquet", "SELECT 1.0 AS ts")
    with pytest.raises(ValueError, match="no column uid"):
        ReplaySource.from_lake(cfg, "tiny")
    write_parquet(zone_dir(cfg, "labelled", method="schedule") / "conn.parquet",
                  "SELECT 1.0 AS ts")
    with pytest.raises(ValueError, match="label_class"):
        ReplaySource.from_lake(cfg, "tiny", method="schedule")


# ---------------------------------------------------------------- playback

@pytest.fixture
def spill(tmp_path, monkeypatch):
    """Where every replay of the test spills, so leftovers can be counted."""
    from talos.common.resources import ResourceProfile

    base = tmp_path / "spill"
    profile = ResourceProfile("1GB", 2, str(base), "1GB")
    monkeypatch.setattr(ResourceProfile, "from_config", classmethod(lambda *a, **k: profile))
    return base


def alert_at(ts, signature):
    return {"event_type": "alert", "timestamp": ts, "src_ip": "10.0.0.1",
            "src_port": 40000, "dest_ip": "192.0.2.1", "dest_port": 443,
            "proto": "TCP", "alert": {"signature": signature, "severity": 2}}


@pytest.mark.parametrize("start, expected", [(0.0, "abcde"), (0.5, "cde"),
                                             (0.51, "de"), (1.0, "e")])
def test_start_is_a_fraction_of_the_time_span(tmp_path, start, expected):
    log = write_log(tmp_path / "conn.log",
                    [conn(u, T0 + 10 * i, 1.0) for i, u in enumerate("abcde")])
    eve = write_log(tmp_path / "eve.json", [alert_at(T0 + 0.5, "early"),
                                            alert_at(T0 + 40.5, "late")])
    source = ReplaySource.from_file(log, eve=eve, speed=1e9, start=start)
    hub = play(source)
    assert ids(hub) == list(expected)
    assert [a.signature for a in hub.alerts] == (["early", "late"] if start == 0 else ["late"])


def test_start_then_limit(tmp_path):
    log = write_log(tmp_path / "conn.log", [conn(f"u{i}", T0 + i) for i in range(10)])
    assert ids(play(ReplaySource.from_file(log, speed=1e9, start=0.5, limit=2))) == ["u5", "u6"]


@pytest.mark.parametrize("statistics", [True, False])
def test_lake_start_from_footers_and_without_them(cfg, statistics):
    base = zone_dir(cfg, "parquet")
    select = ("SELECT {ts} AS ts, '{day}' || i AS uid, '10.0.0.1' AS \"id.orig_h\", "
              "1 AS \"id.orig_p\", '192.0.2.9' AS \"id.resp_h\", 2 AS \"id.resp_p\", "
              "'udp' AS proto FROM range(3) t(i)")
    for day, offset in (("Monday", 0), ("Friday", 100)):
        ts = f"make_timestamp(CAST((1499000000 + {offset} + i) * 1000000 AS BIGINT))"
        write_parquet(base / day / "conn.parquet", select.format(ts=ts, day=day))
    if not statistics:      # an all-null column has no min or max in its footer
        write_parquet(base / "Empty" / "conn.parquet",
                      select.format(ts="CAST(NULL AS TIMESTAMP)", day="Empty"))
    hub = play(ReplaySource.from_lake(cfg, "tiny", speed=1e9, start=0.5))
    assert ids(hub) == ["Friday0", "Friday1", "Friday2"]


@pytest.mark.parametrize("name", ["conn.log.gz", "conn.00:00:00-01:00:00.log.gz",
                                  "conn[1]*?.log"])
def test_gzipped_and_awkward_names(tmp_path, name):
    text = "".join(json.dumps(conn(u, T0 + i)) + "\n" for i, u in enumerate("ab"))
    path = tmp_path / name
    if name.endswith(".gz"):
        path.write_bytes(gzip.compress(text.encode()))
    else:
        path.write_text(text)
        (tmp_path / "conn1xy.log").write_text(json.dumps(conn("wrong", T0)) + "\n")
    assert ids(play(ReplaySource.from_file(path, speed=1e9, start=0.5))) == ["b"]
    assert ids(play(ReplaySource.from_file(path, speed=1e9))) == ["a", "b"]


def test_gzipped_eve(tmp_path):
    log = write_log(tmp_path / "conn.log", [conn("a", T0, 1.0)])
    eve = tmp_path / "eve.json.gz"
    eve.write_bytes(gzip.compress((json.dumps(alert_at(T0, "x")) + "\n").encode()))
    assert [a.signature for a in play(ReplaySource.from_file(log, eve, speed=1e9)).alerts] == ["x"]


@pytest.mark.parametrize("content", [b"not gzip", gzip.compress(b"x" * 5000)[:20]])
def test_broken_gzip_is_one_line(tmp_path, content):
    path = tmp_path / "conn.log.gz"
    path.write_bytes(content)
    with pytest.raises(ValueError, match="conn.log.gz") as exc:
        ReplaySource.from_file(path)
    assert "\n" not in str(exc.value)


@pytest.mark.parametrize("start", [-0.1, 1.1, float("nan")])
def test_bad_start(tmp_path, start):
    with pytest.raises(ValueError, match="start"):
        ReplaySource.from_file(write_log(tmp_path / "c", [conn("a", T0)]), start=start)


def test_two_replays_at_once_in_one_hub(tmp_path, spill, monkeypatch):
    monkeypatch.setattr(lake_source, "BATCH", 7)
    log = write_log(tmp_path / "conn.log", [conn(f"u{i:03}", T0 + i, 0.5) for i in range(200)])
    eve = write_log(tmp_path / "eve.json", [alert_at(T0 + 150.1, "x")])
    one = ReplaySource.from_file(log, eve=eve, speed=1e9, sensor_id="replay-1")
    two = ReplaySource.from_file(log, eve=eve, speed=1e9, sensor_id="replay-2", start=0.5)
    hub = Hub("replay")

    async def main():
        await asyncio.wait_for(asyncio.gather(one.run(hub), two.run(hub)), 20)

    asyncio.run(main())
    snapshot = hub.snapshot()
    per = {s["id"]: (s["flows_total"], s["alerts_total"]) for s in snapshot["sensors"]}
    assert per == {"replay-1": (200, 1), "replay-2": (100, 1)}
    assert sorted((a["sensor"], a["flow_id"]) for a in snapshot["alerts"]) == [
        ("replay-1", "replay-1:u149"), ("replay-2", "replay-2:u149")]
    assert snapshot["stats"]["by_verdict"]["alert"] == 2
    assert list(spill.iterdir()) == []


def test_runs_again_after_ending_and_after_cancel(tmp_path, spill, monkeypatch):
    monkeypatch.setattr(lake_source, "MAX_GAP", 0.3)
    log = write_log(tmp_path / "conn.log",
                    [conn("a", T0, 1.0), conn("bad", T0 + 1, proto=""), conn("b", T0 + 90)])
    eve = write_log(tmp_path / "eve.json", [alert_at(T0, "x")])
    source = ReplaySource.from_file(log, eve=eve)
    hubs = [play(source), play(source)]

    async def cancelled():
        hub = FakeHub()
        task = asyncio.create_task(source.run(hub))
        while not hub.flows:
            await asyncio.sleep(0.01)
        assert len(list(spill.iterdir())) == 1
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert list(spill.iterdir()) == []
        return hub

    hubs.append(asyncio.run(cancelled()))
    hubs.append(play(source))
    assert [ids(h) for h in hubs] == [["a", "b"], ["a", "b"], ["a"], ["a", "b"]]
    assert source.skipped == 1
    assert all(len(h.alerts) == 1 and h.alerts[0].flow_id is None for h in hubs)
    assert hubs[0].alerts[0] is not hubs[1].alerts[0]
    assert list(spill.iterdir()) == []


@pytest.mark.parametrize("delay", [0, 0.001, 0.01, 0.05, 0.2])
def test_cancel_while_duckdb_is_working(tmp_path, spill, delay):
    log = write_log(tmp_path / "conn.log", [conn(f"u{i}", T0 + i, 1.0) for i in range(100_000)])
    source = ReplaySource.from_file(log, speed=1e9, start=0.1)

    async def main():
        task = asyncio.create_task(source.run(FakeHub()))
        await asyncio.sleep(delay)
        task.cancel()
        began = time.monotonic()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 10)
        assert time.monotonic() - began < 2

    asyncio.run(main())
    assert not spill.exists() or list(spill.iterdir()) == []


def test_unusable_spill_volume_falls_back(tmp_path, monkeypatch):
    from talos.common.resources import ResourceProfile

    (tmp_path / "file").write_text("")
    profile = ResourceProfile("1GB", 2, str(tmp_path / "file" / "sub"), "1GB")
    monkeypatch.setattr(ResourceProfile, "from_config", classmethod(lambda *a, **k: profile))
    log = write_log(tmp_path / "conn.log", [conn("a", T0)])
    assert ids(play(ReplaySource.from_file(log))) == ["a"]


# ---------------------------------------------------------------- describe

def test_describe_a_file(tmp_path):
    log = write_log(tmp_path / "conn.log", [conn("a", T0)])
    item = ReplaySource.from_file(log, speed=5, start=0.25, sensor_id="r2").describe()
    assert item == {"id": "file:conn.log", "name": "conn.log", "kind": "replay",
                    "basis": "Replay of the recorded Zeek log conn.log. Not live.",
                    "phase": None, "sensors": ["r2"], "setup": None, "speed": 5,
                    "start": 0.25, "published": None, "roles": {}}


def test_describe_a_dataset_with_and_without_manifest(tmp_path):
    from talos.data.labelling.schedule.manifest import ManifestLoader

    cfg = Config({"lake": {"root": str(tmp_path / "lake")},
                  "datasets": {"tiny": {"source": "datasets"},
                               "cic-ids-2017": {"source": "datasets"}}})
    for name in ("tiny", "cic-ids-2017"):
        path = Path(cfg.zone("parquet", name, feature_space=feature_space_of(cfg)))
        write_parquet(path / "c" / "conn.parquet",
                      rows(row(T0, "a", "benign", "NULL")))
    bare = ReplaySource.from_lake(cfg, "tiny").describe()
    assert (bare["id"], bare["setup"], bare["published"], bare["roles"]) == (
        "lake:tiny", None, None, {})

    item = ReplaySource.from_lake(cfg, "cic-ids-2017", sensor_id="s").describe()
    rules = ManifestLoader().load("cic-ids-2017").rules
    attackers = {ip for r in rules for ip in r.attackers or ()}
    victims = {ip for r in rules for ip in r.victims or ()}
    # machines, not addresses: a NATed one is listed twice
    assert item["setup"] == {"attackers": 4, "victims": 8, "benign": None, "rate": None}
    assert item["roles"]["172.16.0.1"] == "attacker"
    assert item["roles"]["192.168.10.50"] == "victim"
    assert set(item["roles"]) == attackers | victims
    assert "benign user" not in item["roles"].values()
    from talos.web.sources.simulate import PUBLISHED

    assert item["published"] == PUBLISHED["cic-ids-2017"]
    json.dumps(item)
