import asyncio
import json
from dataclasses import replace

import pytest

from talos.web.hub import MAX_NETWORKS, MAX_PROTOS, MAX_SENSORS, QUEUE_SIZE, Hub, _address
from talos.web.model import Alert, Flow, Sensor, Verdict


class Clock:
    def __init__(self, now=10_000.0):
        self.now = now

    def __call__(self):
        return self.now


def flow(i="f", ts=1000.0, src="10.0.0.5", sport=5000, dst="1.2.3.4", dport=443,
         proto="tcp", duration=1.0, sensor="s", orig=10, resp=20, verdict=None):
    f = Flow(f"{sensor}:{i}", ts, sensor, src, sport, dst, dport, proto, None, duration,
             orig, resp, None, None, None)
    if verdict:
        f.verdict = verdict
    return f


def alert(i="a", ts=1000.5, src="10.0.0.5", sport=5000, dst="1.2.3.4", dport=443,
          proto="tcp", severity=2, sensor="s"):
    return Alert(i, ts, sensor, src, sport, dst, dport, proto, f"sig-{i}", "cat",
                 severity, "suricata")


def sensor(networks=("10.0.0.0/24",), **kw):
    kw = {"state": "up", "last_seen": 10_000.0, **kw}
    return Sensor("s", "office", "zeek", networks=list(networks), **kw)


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def hub(clock):
    return Hub("live", clock=clock)


def drain(queue):
    out = []
    while not queue.empty():
        out.append(queue.get_nowait())
    return out


def only(snapshot, key="flows"):
    (item,) = snapshot[key]
    return item


def check_consistent(snap):
    stats = snap["stats"]
    assert sum(stats["by_verdict"].values()) == stats["flows_total"]
    assert sum(stats["by_proto"].values()) == stats["flows_total"]
    assert stats["hosts"] == len(snap["hosts"])
    json.dumps(snap, allow_nan=False)


def test_empty_snapshot(hub):
    snap = hub.snapshot()
    assert snap["v"] == 1 and snap["mode"] == "live"
    assert snap["engine"]["l1"]["state"] == snap["engine"]["l2"]["state"] == "not_built"
    assert snap["stats"]["by_verdict"] == {
        "unscored": 0, "alert": 0, "labelled_attack": 0, "labelled_benign": 0}
    check_consistent(snap)


def test_flow_then_alert(hub):
    q = hub.subscribe()
    hub.add_flows([flow()])
    hub._flush_flows()
    drain(q)
    hub.add_alert(alert())
    hub._flush_flows()
    events = dict(drain(q))
    assert events["alert"]["flow_id"] == "s:f"
    (sent,) = events["flows"]["flows"]
    assert sent["id"] == "s:f"
    assert sent["verdict"] == {"status": "alert", "klass": "cat", "source": "suricata",
                               "detail": "sig-a", "confidence": None, "severity": 2}
    assert [h["alerts"] for h in events["flows"]["hosts"]] == [1, 1]
    snap = hub.snapshot()
    assert snap["stats"]["by_verdict"]["alert"] == 1 and snap["stats"]["by_verdict"]["unscored"] == 0
    check_consistent(snap)


def test_alert_then_flow(hub, clock):
    q = hub.subscribe()
    hub.add_alert(alert())
    assert only(hub.snapshot(), "alerts")["flow_id"] is None
    clock.now += 299
    hub.add_flows([flow()])
    events = drain(q)
    assert [e for e, _ in events] == ["alert", "alert"]
    assert events[0][1]["flow_id"] is None and events[1][1]["flow_id"] == "s:f"
    snap = hub.snapshot()
    assert only(snap)["verdict"]["status"] == "alert"
    assert [h["alerts"] for h in snap["hosts"]] == [1, 1]
    assert not hub._pending and not hub._pending_index and not hub._pending_ips


def test_reversed_tuple(hub):
    hub.add_flows([flow()])
    hub.add_alert(alert(src="1.2.3.4", sport=443, dst="10.0.0.5", dport=5000))
    assert only(hub.snapshot())["verdict"]["status"] == "alert"


@pytest.mark.parametrize("other", [{"sport": 5001}, {"proto": "udp"}, {"dst": "1.2.3.5"},
                                   {"ts": 997.9}, {"ts": 1003.1}])
def test_no_match(hub, other):
    hub.add_flows([flow()])
    hub.add_alert(alert(**other))
    assert only(hub.snapshot())["verdict"]["status"] == "unscored"
    assert only(hub.snapshot(), "alerts")["flow_id"] is None


@pytest.mark.parametrize("ts", [998.0, 1003.0])
def test_window_edges(hub, ts):
    hub.add_flows([flow()])
    hub.add_alert(alert(ts=ts))
    assert only(hub.snapshot())["verdict"]["status"] == "alert"


def test_unmeasured_duration(hub):
    hub.add_flows([flow(duration=None)])
    hub.add_alert(alert(ts=1002.0))
    assert only(hub.snapshot())["verdict"]["status"] == "alert"


@pytest.mark.parametrize("alert_first", [False, True])
def test_port_reuse_marks_only_the_flow_in_window(hub, alert_first):
    flows = [flow("old", ts=100), flow("new", ts=1000), flow("later", ts=2000)]
    if alert_first:
        hub.add_alert(alert())
    hub.add_flows(flows)
    if not alert_first:
        hub.add_alert(alert())
    status = {f["id"]: f["verdict"]["status"] for f in hub.snapshot()["flows"]}
    assert status == {"s:old": "unscored", "s:new": "alert", "s:later": "unscored"}


def test_overlapping_windows_pick_nearest(hub):
    hub.add_flows([flow("a", ts=1000, duration=0.1), flow("b", ts=1001.5, duration=0.1)])
    hub.add_alert(alert(ts=1001.55))
    status = {f["id"]: f["verdict"]["status"] for f in hub.snapshot()["flows"]}
    assert status == {"s:a": "unscored", "s:b": "alert"}


def test_icmp_without_ports(hub):
    hub.add_flows([flow(proto="icmp", sport=8, dport=0)])
    hub.add_alert(alert(proto="icmp", sport=None, dport=None))
    assert only(hub.snapshot())["verdict"]["status"] == "alert"


def test_most_severe_alert_wins(hub):
    hub.add_flows([flow()])
    for ident, severity in (("low", 3), ("high", 1), ("mid", 2)):
        hub.add_alert(alert(ident, severity=severity))
    snap = hub.snapshot()
    assert only(snap)["verdict"]["detail"] == "sig-high"
    assert [a["flow_id"] for a in snap["alerts"]] == ["s:f"] * 3
    assert snap["stats"]["by_verdict"]["alert"] == 1
    check_consistent(snap)


def test_duplicate_alert_and_flow_are_not_counted_twice(hub):
    hub.add_flows([flow()])
    hub.add_alert(alert())
    hub.add_alert(alert())
    hub.add_flows([flow()])
    snap = hub.snapshot()
    assert snap["stats"]["flows_total"] == snap["stats"]["alerts_total"] == 1
    assert only(snap)["verdict"]["status"] == "alert"
    assert [h["flows"] for h in snap["hosts"]] == [1, 1]
    check_consistent(snap)


def test_labelled_verdicts(hub):
    hub.add_flows([
        flow("b", verdict=Verdict("labelled", "benign", "label:schedule")),
        flow("x", verdict=Verdict("labelled", "dos", "label:schedule"))])
    stats = hub.snapshot()["stats"]["by_verdict"]
    assert stats["labelled_benign"] == stats["labelled_attack"] == 1


def test_pending_alert_expires(hub, clock):
    hub.add_alert(alert())
    clock.now += 301
    hub.add_flows([flow()])
    snap = hub.snapshot()
    assert only(snap)["verdict"]["status"] == "unscored"
    assert not hub._pending and not hub._pending_index and not hub._pending_ips
    assert only(snap, "alerts")["flow_id"] is None


def test_pending_and_alert_lists_are_bounded(clock):
    hub = Hub("live", max_alerts=3, clock=clock)
    for i in range(100):
        hub.add_alert(alert(str(i), sport=i))
    assert len(hub.snapshot()["alerts"]) == 3
    assert len(hub._pending) == 30 == len(hub._pending_index)
    assert hub.snapshot()["stats"]["alerts_total"] == 100


def test_sensor_counters_survive_update(hub):
    hub.update_sensor(sensor())
    hub.add_flows([flow(ts=9_999)])
    hub.add_alert(alert(ts=9_999))
    mine = sensor(flows_total=999, flows_per_s=999, alerts_total=999, message="ok")
    hub.update_sensor(mine)
    got = only(hub.snapshot(), "sensors")
    assert (got["flows_total"], got["alerts_total"], got["flows_per_s"]) == (1, 1, 0.2)
    assert got["message"] == "ok"
    assert mine.flows_total == 999  # the source's object is not mutated


def test_flows_before_sensor_are_counted(hub):
    hub.add_flows([flow()])
    hub.update_sensor(sensor())
    assert only(hub.snapshot(), "sensors")["flows_total"] == 1


def test_sensor_goes_stale(hub, clock):
    hub.update_sensor(sensor(last_seen=clock.now))
    clock.now += 9.9
    assert only(hub.snapshot(), "sensors")["state"] == "up"
    clock.now += 0.2
    assert only(hub.snapshot(), "sensors")["state"] == "stale"
    hub.update_sensor(sensor(last_seen=clock.now))
    assert only(hub.snapshot(), "sensors")["state"] == "up"
    hub.update_sensor(sensor(state="down", last_seen=clock.now - 100))
    assert only(hub.snapshot(), "sensors")["state"] == "down"


def hosts(hub):
    return {h["ip"]: (h["internal"], h["sensor"]) for h in hub.snapshot()["hosts"]}


def test_internal_without_networks(hub):
    hub.add_flows([
        flow("1", src="172.16.1.1", dst="8.8.8.8"),
        flow("2", src="192.168.1.1", dst="203.0.113.9"),
        flow("3", src="fd00::1", dst="2606:4700::1111"),
        flow("4", src="fe80::1", dst="172.32.0.1")])
    got = hosts(hub)
    # the only sensor declares no networks, so what it saw is what it watches
    assert all(s == ("s" if internal else None) for internal, s in got.values())
    assert {ip for ip, (internal, _) in got.items() if internal} == {
        "172.16.1.1", "192.168.1.1", "fd00::1", "fe80::1"}


def test_internal_with_networks_ipv4_ipv6(hub):
    hub.add_flows([flow("1", src="10.0.0.5", dst="192.168.1.1"),
                   flow("2", src="2001:db8:1::5", dst="fd00::1")])
    q = hub.subscribe()
    hub._flush_flows()
    drain(q)
    hub.update_sensor(sensor(["10.0.0.0/24", "2001:db8:1::/48", "garbage"]))
    assert hosts(hub) == {
        "10.0.0.5": (True, "s"), "192.168.1.1": (True, None),  # private, but nothing watches it
        "2001:db8:1::5": (True, "s"), "fd00::1": (True, None)}
    hub._flush_flows()  # hosts whose placement changed are re-sent
    (first, _), (event, data) = drain(q)
    assert first == "sensors"       # the sensor they belong to is known by then
    assert event == "flows" and data["flows"] == []
    assert {h["ip"] for h in data["hosts"]} == {"192.168.1.1", "2001:db8:1::5", "fd00::1"}


def test_overlapping_networks_prefer_the_seeing_sensor(hub):
    hub.update_sensor(sensor(["10.0.0.0/24"]))
    hub.update_sensor(replace(sensor(["10.0.0.0/24"]), id="t"))
    hub.add_flows([flow(sensor="t")])
    assert hosts(hub)["10.0.0.5"] == (True, "t")


def test_host_bytes(hub):
    hub.add_flows([flow("1", ts=9_999, orig=None, resp=None)])
    assert [h["bytes"] for h in hub.snapshot()["hosts"]] == [None, None]
    assert hub.snapshot()["stats"]["bytes_per_s"] is None
    hub.add_flows([flow("2", orig=10, resp=None), flow("3", src="1.2.3.4", orig=1, resp=2)])
    assert {h["ip"]: h["bytes"] for h in hub.snapshot()["hosts"]} == {"10.0.0.5": 10, "1.2.3.4": 13}


def test_eviction(clock):
    hub = Hub("live", max_flows=5, max_hosts=4, clock=clock)
    q = hub.subscribe()
    hub.add_flows([flow(str(i), src=f"10.0.0.{i}", sport=i) for i in range(20)])
    hub._flush_flows()
    data = dict(drain(q))["flows"]
    assert [f["id"] for f in data["flows"]] == [f"s:{i}" for i in range(15, 20)]
    snap = hub.snapshot()
    assert [f["id"] for f in snap["flows"]] == [f"s:{i}" for i in range(15, 20)]
    # 1.2.3.4 is in every flow, so it stays the most recently seen
    assert {h["ip"] for h in snap["hosts"]} == {"1.2.3.4", "10.0.0.17", "10.0.0.18", "10.0.0.19"}
    assert {h["ip"] for h in data["hosts"]} == {h["ip"] for h in snap["hosts"]}
    assert snap["stats"]["flows_total"] == 20
    assert len(hub._index) == 5 and set(hub._seen_by) == set(hub._hosts)
    check_consistent(snap)
    hub.add_alert(alert(src="10.0.0.1", sport=1))  # evicted flow: nothing to mark
    assert hub.snapshot()["stats"]["by_verdict"]["alert"] == 0


def test_rates_return_to_zero(hub, clock):
    hub.update_sensor(sensor())
    hub.add_flows([flow(str(i), ts=9_999, sport=i) for i in range(10)])
    stats = hub.snapshot()["stats"]
    assert (stats["flows_per_s"], stats["bytes_per_s"]) == (2.0, 60.0)
    clock.now += 6
    snap = hub.snapshot()
    assert (snap["stats"]["flows_per_s"], snap["stats"]["bytes_per_s"]) == (0, 0)
    assert only(snap, "sensors")["flows_per_s"] == 0


def rates(hub):
    snap = hub.snapshot()
    return (snap["stats"]["flows_per_s"], snap["stats"]["bytes_per_s"],
            only(snap, "sensors")["flows_per_s"])


def test_live_backlog_is_totalled_but_not_rated(hub, clock):
    hub.update_sensor(sensor())
    hub.add_flows([
        flow("old", ts=clock.now - 3600, sport=1),
        flow("edge", ts=clock.now - 40, duration=9, sport=2),  # ended 31 s ago
        flow("future", ts=clock.now + 60, sport=3)])
    assert rates(hub) == (0, 0, 0)
    assert hub.snapshot()["stats"]["flows_total"] == 3
    assert only(hub.snapshot(), "sensors")["flows_total"] == 3
    hub.add_flows([
        flow("long", ts=clock.now - 3600, duration=3580, sport=4),  # started long ago, just ended
        flow("skew", ts=clock.now + 2, duration=None, sport=5)])
    assert rates(hub) == (0.4, 12.0, 0.4)


@pytest.mark.parametrize("mode", ["replay", "demo"])
def test_replay_and_demo_rate_by_arrival(mode, clock):
    hub = Hub(mode, clock=clock)
    hub.update_sensor(sensor())
    hub.add_flows([flow(ts=1000.0)])
    assert rates(hub) == (0.2, 6.0, 0.2)


@pytest.mark.parametrize("mode", ["live", "replay", "demo"])
def test_reemitted_flow_is_not_counted_again(mode, clock):
    hub = Hub(mode, clock=clock)
    hub.update_sensor(sensor())
    hub.add_flows([flow(ts=clock.now - 1)])
    before = rates(hub)
    hub.add_alert(alert(ts=clock.now - 0.5))  # new verdict, flow re-emitted
    hub.add_flows([flow(ts=clock.now - 1)])
    snap = hub.snapshot()
    assert only(snap)["verdict"]["status"] == "alert"
    assert rates(hub) == before == (0.2, 6.0, 0.2)
    assert snap["stats"]["flows_total"] == only(snap, "sensors")["flows_total"] == 1
    check_consistent(snap)


def test_slow_subscriber_is_resynced_without_affecting_others(hub):
    slow, fast = hub.subscribe(), hub.subscribe()
    seen = 0
    for i in range(QUEUE_SIZE + 10):
        hub.add_alert(alert(str(i), sport=i))  # synchronous: would hang here if it blocked
        seen += len(drain(fast))
    assert seen == QUEUE_SIZE + 10
    events = drain(slow)
    assert events[0] == ("resync", {})
    assert [e for e, _ in events[1:]] == ["alert"] * 9  # still subscribed
    assert hub.snapshot()["stats"]["dropped"] == QUEUE_SIZE + 1
    hub.unsubscribe(slow)
    hub.unsubscribe(slow)
    hub.add_alert(alert("z"))
    assert slow.empty() and len(drain(fast)) == 1


def test_run_batches_flows_and_emits_every_second(hub):
    async def scenario():
        q = hub.subscribe()
        task = asyncio.create_task(hub.run())
        hub.add_flows([flow("1")])
        hub.add_flows([flow("2", sport=1)])
        first = await asyncio.wait_for(q.get(), 1)
        rest = [(await asyncio.wait_for(q.get(), 2))[0] for _ in range(2)]
        task.cancel()
        return first, rest

    (event, data), rest = asyncio.run(scenario())
    assert event == "flows" and len(data["flows"]) == 2
    assert rest == ["sensors", "stats"]


def test_an_alert_never_marks_another_sensors_flow(hub):
    """Two sites can use the same private addresses."""
    hub.add_flows([flow("x", sensor="s"), flow("x", sensor="other")])
    hub.add_alert(alert(sensor="other"))
    by_id = {f["id"]: f["verdict"]["status"] for f in hub.snapshot()["flows"]}
    assert by_id == {"s:x": "unscored", "other:x": "alert"}


def test_link_local_belongs_to_the_segment_that_saw_it(hub):
    hub.update_sensor(sensor(["10.0.0.0/24"]))
    hub.add_flows([flow(src="fe80::1", dst="8.8.8.8")])
    assert hosts(hub) == {"fe80::1": (True, "s"), "8.8.8.8": (False, None)}


# -- epoch, playback, reset ---------------------------------------------------


def dirty_hub(clock, mode="demo"):
    """A hub holding something of every kind, batches not yet flushed."""
    hub = Hub(mode, clock=clock)
    hub.update_sensor(sensor())
    hub.add_flows([flow(ts=clock.now)])
    hub.add_alert(alert("matched", ts=clock.now))
    hub.add_alert(alert("waiting", ts=clock.now, sport=7))
    return hub


def test_playback_is_published_and_in_the_snapshot(hub):
    assert hub.snapshot()["playback"] is None
    q = hub.subscribe()
    hub.set_playback({"id": "office", "items": []})
    assert drain(q) == [("playback", {"id": "office", "items": []})]
    assert hub.snapshot()["playback"] == {"id": "office", "items": []}


def test_epoch_changes_only_on_reset(hub):
    first = hub.snapshot()["epoch"]
    assert isinstance(first, str) and first == hub.snapshot()["epoch"]
    assert Hub("live").snapshot()["epoch"] != first
    hub.reset()
    assert hub.snapshot()["epoch"] != first


def test_reset_leaves_nothing_behind(clock):
    hub = dirty_hub(clock)
    q = hub.subscribe()
    hub.add_alert(alert("queued", ts=clock.now, sport=8))  # sits in the queue
    old = hub.epoch
    hub.reset(playback={"id": "scan"})
    hub._flush_flows()  # nothing from before may go out late
    ((event, snap),) = drain(q)
    assert event == "snapshot" and snap["epoch"] != old and snap["playback"] == {"id": "scan"}
    assert snap["mode"] == "demo"
    assert snap["sensors"] == snap["hosts"] == snap["flows"] == snap["alerts"] == []
    fresh = Hub("demo", clock=clock).snapshot()
    assert snap["stats"] == fresh["stats"]
    for name in ("_flows", "_index", "_hosts", "_seen_by", "_alerts", "_pending",
                 "_pending_index", "_pending_ips", "_sensors", "_networks", "_counts",
                 "_dirty_flows", "_dirty_hosts"):
        assert not getattr(hub, name), name
    # the alert that was waiting for this flow is gone; counting starts over
    hub.add_flows([flow(ts=clock.now, sport=7)])
    snap = hub.snapshot()
    assert only(snap)["verdict"]["status"] == "unscored" and snap["stats"]["flows_total"] == 1
    assert [h["alerts"] for h in snap["hosts"]] == [0, 0]
    hub._flush_flows()
    assert [e for e, _ in drain(q)] == ["flows"]  # the subscriber is still attached


def test_reset_keeping_sensors(clock):
    hub = dirty_hub(clock, "live")
    hub.reset(keep_sensors=True)
    got = only(hub.snapshot(), "sensors")
    assert (got["id"], got["networks"]) == ("s", ["10.0.0.0/24"])
    assert (got["flows_total"], got["flows_per_s"], got["alerts_total"]) == (0, 0, 0)
    assert hub.snapshot()["mode"] == "live" and hub.playback is None
    hub.add_flows([flow(ts=clock.now)])
    assert hosts(hub)["10.0.0.5"] == (True, "s")  # placement survived
    assert only(hub.snapshot(), "sensors")["flows_total"] == 1


def test_reset_replaces_a_full_queue_with_the_snapshot(hub):
    q = hub.subscribe()
    for i in range(QUEUE_SIZE):
        hub.add_alert(alert(str(i), sport=i))
    hub.reset("mixed")
    assert [e for e, _ in drain(q)] == ["snapshot"]
    assert hub.snapshot()["mode"] == "mixed" and hub.snapshot()["stats"]["dropped"] == 0


def test_mixed_rates_by_arrival(clock):
    hub = Hub("mixed", clock=clock)
    hub.update_sensor(sensor())
    hub.add_flows([flow(ts=1000.0)])
    assert rates(hub) == (0.2, 6.0, 0.2)


def test_rates_survive_a_clock_stepped_backwards(clock):
    hub = Hub("demo", clock=clock)
    for i in range(100):
        clock.now = 10_000.0 - i * 100  # every second is new and older than the last
        hub.add_flows([flow(str(i), sport=i)])
    assert len(hub._rate._buckets) == 1
    assert hub.snapshot()["stats"]["flows_per_s"] == 0.2


# -- weeks of running ---------------------------------------------------------


def sizes(hub):
    return {name: len(value) for name, value in vars(hub).items()
            if isinstance(value, (dict, list)) and name.startswith("_")}


def test_bounded_under_varied_inputs_many_times_the_caps(clock):
    hub = Hub("live", max_flows=200, max_hosts=40, max_alerts=50, clock=clock)
    q = hub.subscribe()
    for i in range(200):
        hub.update_sensor(replace(sensor([f"10.{i % 250}.0.0/16"]), id=f"sensor{i}"))
    for i in range(10_000):
        clock.now += 0.1
        src, dst = f"10.{i >> 16}.{(i >> 8) & 255}.{i & 255}", f"2001:db8::{i >> 16:x}:{i & 0xffff:x}"
        proto = f"proto{i}" if i % 3 else "tcp" + "x" * (i % 40)
        hub.add_flows([flow(str(i), ts=clock.now, src=src, dst=dst, sport=i % 65536,
                            proto=proto, sensor=f"ghost{i % 500}")])
        if i % 3 == 0:  # most never find a flow
            hub.add_alert(alert(str(i), ts=clock.now, src=dst, sport=i % 65536,
                                sensor=f"other{i}"))
        if i % 1000 == 0:
            hub._flush_flows()
    assert hub._bad_count == 0
    got = sizes(hub)
    assert got["_flows"] == got["_index"] == hub.max_flows
    assert got["_hosts"] == got["_seen_by"] == hub.max_hosts
    assert got["_alerts"] == hub.max_alerts
    assert got["_pending"] == got["_pending_index"] == hub.max_alerts * 10
    assert got["_pending_ips"] <= 2 * got["_pending"]
    assert got["_sensors"] == MAX_SENSORS
    assert got["_networks"] == MAX_SENSORS
    assert got["_counts"] <= 2 * MAX_SENSORS
    assert got["_by_proto"] <= MAX_PROTOS + 1 and got["_by_verdict"] == 4
    assert got["_dirty_flows"] <= hub.max_flows and got["_dirty_hosts"] <= hub.max_hosts
    assert len(hub._rate._buckets) <= 5
    assert all(len(c.rate._buckets) <= 5 for c in hub._counts.values())
    assert q.qsize() <= QUEUE_SIZE
    assert _address.cache_info().currsize <= _address.cache_info().maxsize
    check_consistent(hub.snapshot())


def test_networks_per_sensor_are_capped(hub):
    for i in range(MAX_SENSORS + 5):
        hub.update_sensor(replace(sensor([f"10.{i}.{n}.0/24" for n in range(200)]), id=f"s{i}"))
    assert len(hub._networks) == MAX_SENSORS * MAX_NETWORKS
    assert {len(s["networks"]) for s in hub.snapshot()["sensors"]} == {MAX_NETWORKS}


def test_registered_sensors_keep_their_counts_among_unknown_ids(hub):
    hub.update_sensor(sensor())
    hub.add_flows([flow()])
    hub.add_flows([flow(str(i), sensor=f"ghost{i}") for i in range(3 * MAX_SENSORS)])
    assert only(hub.snapshot(), "sensors")["flows_total"] == 1


# -- one bad item -------------------------------------------------------------


@pytest.mark.parametrize("bad", [
    {"src": "not-an-ip-SECRET"}, {"ts": None}, {"ts": float("nan")}, {"proto": None},
    {"duration": "long"}, {"orig": 10**400}, {"resp": "many"}, {"sport": "80", "dst": "10.0.0.5"},
    {"verdict": Verdict("detected")},
])
def test_a_bad_flow_is_skipped_whole_and_logged_without_contents(hub, caplog, bad):
    hub.add_flows([flow("bad", **bad), flow("good")])
    snap = hub.snapshot()
    assert [f["id"] for f in snap["flows"]] == ["s:good"]
    assert snap["stats"]["flows_total"] == 1
    check_consistent(snap)
    assert "skipped unusable flow" in caplog.text and "SECRET" not in caplog.text


def test_bad_alerts_and_sensors_are_skipped(hub, caplog):
    hub.add_alert(alert("x", src="nope"))
    hub.add_alert(alert("y", severity="high"))
    hub.update_sensor(sensor(last_seen="yesterday"))
    hub.update_sensor(replace(sensor(), networks=None))
    hub.add_alert(alert("z"))
    snap = hub.snapshot()
    assert [a["id"] for a in snap["alerts"]] == ["z"] and snap["sensors"] == []
    assert snap["stats"]["alerts_total"] == 1


def test_a_flood_of_bad_items_does_not_flood_the_log(hub, caplog):
    hub.add_flows([flow(str(i), src="x") for i in range(1000)])
    assert len(caplog.records) == 10  # the 1st, 2nd, 4th ... 512th


def test_run_survives_a_failing_batch(hub, caplog):
    class Broken(Flow):
        def to_dict(self):
            raise RuntimeError("SECRET")

    async def scenario():
        q = hub.subscribe()
        task = asyncio.create_task(hub.run())
        hub.add_flows([Broken(**{**vars(flow("broken")), "sensor": "s"})])
        await asyncio.sleep(0.25)
        hub._flows.clear()
        hub._index.clear()
        hub.add_flows([flow("good")])
        event, data = await asyncio.wait_for(q.get(), 1)
        assert not task.done()
        task.cancel()
        return event, data

    event, data = asyncio.run(scenario())
    assert event == "flows" and [f["id"] for f in data["flows"]] == ["s:good"]
    assert "skipped unusable update (RuntimeError)" in caplog.text
    assert "SECRET" not in caplog.text


def test_a_replay_keeps_its_hosts_beside_a_simulation_on_the_same_range(hub):
    """In a mix, a real host must never be placed in a simulated network."""
    hub.update_sensor(sensor(["10.0.0.0/24"]))
    hub.update_sensor(replace(sensor([]), id="replay"))
    hub.add_flows([flow("1", src="10.0.0.5", sensor="replay"), flow("2", src="10.0.0.6", sensor="s")])
    assert hosts(hub)["10.0.0.5"] == (True, "replay")
    assert hosts(hub)["10.0.0.6"] == (True, "s")


def test_an_address_used_by_a_replay_and_a_simulation_is_marked_shared():
    hub = Hub("mixed")
    for name, networks in (("sim", ["10.0.0.0/8"]), ("sim-2", ["10.0.0.0/8"]), ("replay", [])):
        hub.update_sensor(Sensor(name, name, "demo", networks=networks))
    hub.add_flows([Flow("a", 1.0, "sim", "10.0.0.1", 1, "10.0.0.2", 2, "tcp", *[None] * 7),
                   Flow("b", 1.0, "sim-2", "10.0.0.1", 1, "203.0.113.9", 2, "tcp", *[None] * 7),
                   Flow("c", 1.0, "replay", "10.0.0.2", 1, "203.0.113.9", 2, "tcp", *[None] * 7)])
    shared = {h["ip"]: h["shared"] for h in hub.snapshot()["hosts"]}
    assert shared == {"10.0.0.1": False, "10.0.0.2": True, "203.0.113.9": True}


def test_a_new_sensor_is_announced_before_its_first_flows():
    hub = Hub("demo")
    queue = hub.subscribe()
    drain(queue)
    hub.update_sensor(sensor())
    hub.add_flows([flow()])
    hub._flush_flows()
    hub.add_flows([flow("f2")])
    hub._flush_flows()
    assert [event for event, _ in drain(queue)] == ["sensors", "flows", "flows"]


def test_sensors_keep_their_order_and_hosts_come_least_recent_first():
    hub = Hub("demo")
    for name in ("b", "a", "b"):
        hub.update_sensor(Sensor(name, name, "demo", last_seen=1.0))
    assert [s["id"] for s in hub.snapshot()["sensors"]] == ["a", "b"]
    queue = hub.subscribe()
    drain(queue)
    hub.add_flows([flow("1", src="10.0.0.1", dst="10.0.0.2"), flow("2", src="10.0.0.3", dst="10.0.0.1")])
    hub.add_alert(alert(src="10.0.0.2", dst="10.0.0.99"))
    hub._flush_flows()
    (data,) = [data for event, data in drain(queue) if event == "flows"]
    assert [h["ip"] for h in data["hosts"]] == ["10.0.0.3", "10.0.0.1", "10.0.0.2"]
