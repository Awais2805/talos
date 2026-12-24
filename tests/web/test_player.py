import asyncio
import json
import random
import time
from collections import Counter
from pathlib import Path

import duckdb
import pytest

from talos.common.config import Config
from talos.data.flows import feature_space_of
from talos.web.hub import Hub
from talos.web.model import Flow, Sensor
from talos.web.sources import player as player_module
from talos.web.sources import simulate as sim
from talos.web.sources.player import MAX_HOSTS, Catalogue, Player

T0 = 1499000000.0


def run(coro):
    return asyncio.run(asyncio.wait_for(coro, 40))


async def until(condition, timeout=10.0):
    end = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < end, "timed out"
        await asyncio.sleep(0.005)


class Recorder(Hub):
    """The real hub, keeping every write."""

    def __init__(self):
        super().__init__("demo")
        self.writes, self.resets, self.published = [], [], []

    def reset(self, mode=None, playback=None, keep_sensors=False):
        self.resets.append((mode, playback))
        self.writes.clear()
        super().reset(mode=mode, playback=playback, keep_sensors=keep_sensors)

    def set_playback(self, playback):
        self.published.append(playback)
        super().set_playback(playback)

    def add_flows(self, flows):
        self.writes += flows
        super().add_flows(flows)

    def sensors(self):
        return {s["id"]: s for s in self.snapshot()["sensors"]}


def running(player, body):
    """Run the player on a Recorder around `body(hub)`; nothing may outlive it."""
    async def main():
        hub, before = Recorder(), asyncio.all_tasks()  # Python 3.10 has one for wait_for
        task = asyncio.create_task(player.run(hub))
        await until(lambda: hub.resets or task.done())
        try:
            return await body(hub)
        finally:
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert asyncio.all_tasks() == before

    return run(main())


def conn(uid, ts):
    return {"ts": ts, "uid": uid, "id.orig_h": "10.0.0.1", "id.orig_p": 40000,
            "id.resp_h": "192.0.2.1", "id.resp_p": 443, "proto": "tcp"}


def write_log(path, n=3):
    path.write_text("".join(json.dumps(conn(f"u{i}", T0 + i * 0.01)) + "\n" for i in range(n)))
    return path


def write_parquet(path, ts=T0, labelled=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    extra = ", 'dos' AS label_class" if labelled else ""
    duckdb.connect().execute(
        f"COPY (SELECT {ts} + i * 0.01 AS ts, 'u' || i AS uid, '10.0.0.1' AS \"id.orig_h\", "
        f"1234 AS \"id.orig_p\", '192.0.2.9' AS \"id.resp_h\", 80 AS \"id.resp_p\", "
        f"'tcp' AS proto{extra} FROM range(20) t(i)) TO '{path}' (FORMAT PARQUET)")


def lake_config(tmp_path):
    cfg = Config({"lake": {"root": str(tmp_path / "lake")},
                  "datasets": {"cic-ids-2017": {}, "empty": {}}})
    space = feature_space_of(cfg)

    def zone(name, dataset, **scope):
        return Path(cfg.zone(name, dataset, feature_space=space, **scope))

    write_parquet(zone("labelled", "cic-ids-2017", method="schedule") / "conn.parquet",
                  labelled=True)
    write_parquet(zone("parquet", "cic-ids-2017") / "Monday" / "conn.parquet")
    write_parquet(zone("parquet", "found-on-disk") / "Monday" / "conn.parquet")
    write_parquet(zone("parquet", "dns-only") / "Monday" / "dns.parquet")
    return cfg


@pytest.fixture(scope="module")
def catalogue():
    return Catalogue()


# ---------------------------------------------------------------- catalogue

def test_without_a_config_only_simulations_are_listed(catalogue):
    entries = {e.id: e for e in catalogue.entries()}
    assert {"office", "calm", "setup:cic-ids-2017"} <= set(entries)
    assert not any(e.group == "dataset" for e in entries.values())
    assert "config" in catalogue.note and "\n" not in catalogue.note
    assert entries["setup:cic-ids-2017"].published["source"]
    assert entries["office"].published is None
    json.dumps([e.to_dict() for e in entries.values()])


def test_remote_and_broken_lakes_are_a_note_not_an_error():
    remote = Catalogue(Config({"lake": {"root": "s3://bucket/x"}, "datasets": {"d": {}}}))
    assert "--dataset" in remote.note
    broken = Catalogue(Config({"extractor": "nope"}))
    assert "could not be searched" in broken.note and "\n" not in broken.note


def test_local_lake_lists_what_it_holds(tmp_path):
    catalogue = Catalogue(lake_config(tmp_path))
    real = {e.id: e for e in catalogue.entries() if e.group == "dataset"}
    assert set(real) == {"lake:cic-ids-2017", "lake:found-on-disk"}
    assert "schedule" in real["lake:cic-ids-2017"].about          # preferred over parquet
    assert "no labels" in real["lake:found-on-disk"].about
    assert real["lake:cic-ids-2017"].published and catalogue.note is None
    assert real["lake:found-on-disk"].defaults == {"speed": 10.0, "start": 0.0}


def test_empty_lake_says_so(tmp_path):
    assert "no dataset" in Catalogue(Config({"lake": {"root": str(tmp_path)}})).note


def test_lake_replay_plays_ends_and_stays(tmp_path):
    player = Player(Catalogue(lake_config(tmp_path)),
                    {"id": "lake:cic-ids-2017", "speed": 1000}, poll_s=0.02)
    assert player.mode == "replay"

    async def body(hub):
        await until(lambda: hub.sensors().get("replay", {}).get("state") == "down")
        await asyncio.sleep(0.1)
        assert len(hub.snapshot()["flows"]) == 20 and len(hub.resets) == 1
        assert "ended" in hub.sensors()["replay"]["message"]
        assert hub.mode == "replay" and hub.playback["items"][0]["id"] == "lake:cic-ids-2017"
        first = [f.id for f in hub.writes]
        await player.reset()
        await until(lambda: len(hub.writes) == 20)
        assert [f.id for f in hub.writes] == first

    running(player, body)


def test_add_file_and_dataset(tmp_path):
    catalogue = Catalogue(lake_config(tmp_path))
    log = write_log(tmp_path / "conn.log")
    assert catalogue.add_file(log, speed=50, limit=2) == "file:conn.log"
    assert catalogue.get("file:conn.log").defaults == {"speed": 50.0, "start": 0.0}
    assert catalogue.build({"id": "file:conn.log"}).limit == 2
    assert catalogue.add_dataset("cic-ids-2017", speed=2) == "lake:cic-ids-2017"
    assert catalogue.build({"id": "lake:cic-ids-2017"}).method is None   # command line wins
    for bad in (lambda: catalogue.add_file(tmp_path / "nope"),
                lambda: catalogue.add_file(log, speed=0),
                lambda: catalogue.add_file(log, limit=0),
                lambda: catalogue.add_dataset("empty"),
                lambda: catalogue.add_dataset("cic-ids-2017", method="nope"),
                lambda: Catalogue().add_dataset("x")):
        with pytest.raises(ValueError) as exc:
            bad()
        assert "\n" not in str(exc.value)


def test_built_replays_have_their_own_sensor_per_lane(tmp_path):
    catalogue = Catalogue(lake_config(tmp_path))
    spec = {"id": "lake:found-on-disk"}
    assert catalogue.build(spec).sensor_id == "replay"
    other = catalogue.build(spec, lane=2, rng=random.Random(1))
    assert other.sensor_id == "replay-2" and 0 <= other.start <= 0.8 and other.speed >= 5
    assert other.limit == player_module.RANDOM_LIMIT and catalogue.build(spec).limit is None


def test_a_log_that_vanishes_marks_its_replay_down(tmp_path):
    catalogue = Catalogue()
    log = write_log(tmp_path / "conn.log")
    catalogue.add_file(log)
    build = catalogue.build

    def build_then_lose(*args):
        source = build(*args)
        log.unlink(missing_ok=True)
        return source

    catalogue.build = build_then_lose
    player = Player(catalogue, {"id": "file:conn.log"}, poll_s=0.01)

    async def body(hub):
        await until(lambda: hub.sensors().get("replay", {}).get("state") == "down")
        assert "conn.log stopped: " in hub.sensors()["replay"]["message"]
        await player.play({"id": "office"})

    running(player, body)


@pytest.mark.parametrize("spec", [
    None, [], "office", {}, {"id": 3}, {"id": "nope"}, {"id": "../etc/passwd"},
    {"id": "/etc/passwd"}, {"id": "office", "path": "/etc/passwd"},
    {"id": "office", "speed": 2}, {"id": "office", "start": 0},
    {"id": "office", "attackers": True}, {"id": "office", "attackers": 1.5},
    {"id": "office", "attackers": "2"}, {"id": "office", "attackers": None},
    {"id": "office", "attackers": 61}, {"id": "office", "victims": 0},
    {"id": "office", "benign": 151}, {"id": "office", "rate": float("nan")},
    {"id": "office", "rate": float("inf")}, {"id": "office", "rate": 101},
    {"id": "office", "rate": False}, {"id": "office", "seed": 1.0},
    {"id": "office", "seed": 2**60}, {"id": "office", "attack": "nope"},
    {"id": "office", "attack": ["x"]},
    {"id": "random", "rate": 3}, {"id": "random", "seed": "1"},
    {"id": "file:x", "attackers": 2}, {"id": "file:x", "speed": float("nan")},
    {"id": "file:x", "speed": True}, {"id": "file:x", "speed": 0.01},
    {"id": "file:x", "speed": 1001}, {"id": "file:x", "start": 1.1},
    {"id": "file:x", "start": -0.1}, {"id": "file:x", "seed": 1},
])
def test_bad_specs_are_one_line(spec, tmp_path):
    catalogue = Catalogue()
    catalogue.add_file(write_log(tmp_path / "x"))
    with pytest.raises(ValueError) as exc:
        Player(catalogue, {"id": "office"})._checked(spec)
    assert "\n" not in str(exc.value)


def test_a_bad_initial_spec_fails_early(catalogue):
    with pytest.raises(ValueError):
        Player(catalogue, {"id": "nope"})


def test_every_entry_builds_with_its_defaults_and_each_attack(catalogue):
    for entry in catalogue.entries():
        catalogue.build({"id": entry.id, **entry.defaults}).describe()
        for attack in entry.attacks:
            catalogue.build({"id": entry.id, "attack": attack}).describe()


# ---------------------------------------------------------------- swapping

class Fake:
    """A source that writes all the time, even while it is being cancelled."""

    mode = "demo"
    live: set = set()

    def __init__(self, name, lane=0, fail=None, mode="demo"):
        self.name, self.sensor, self.fail, self.mode = name, f"s{lane}", fail, mode
        self.phase = "a"

    def describe(self):
        return {"id": self.name, "name": self.name, "kind": "simulation",
                "phase": self.phase, "sensors": [self.sensor]}

    def write(self, hub):
        hub.update_sensor(Sensor(self.sensor, self.name, "demo", state="up",
                                 last_seen=time.time()))
        hub.add_flows([Flow(f"{self.sensor}:{self.name}", 1.0, self.sensor, "10.0.0.1", 1,
                            "10.0.0.2", 2, "tcp", None, None, None, None, None, None, None)])

    async def run(self, hub):
        Fake.live.add(self)
        try:
            if self.fail:
                await asyncio.sleep(0.02)
                raise RuntimeError(self.fail)
            while True:
                self.write(hub)
                await asyncio.sleep(0.001)
        finally:
            Fake.live.discard(self)
            if not self.fail:
                self.write(hub)                 # a late write
                await asyncio.sleep(0.01)
                self.write(hub)


def faked(catalogue, monkeypatch, delay=0.0, **kwargs):
    def build(spec, lane=0, rng=None):
        time.sleep(delay)
        if spec.get("attack") == "boom":
            raise ValueError("cannot be built")
        return Fake(spec["id"], lane)

    monkeypatch.setattr(catalogue, "build", build)
    monkeypatch.setattr(catalogue, "check",
                        lambda spec: catalogue.get(spec.get("id")) or _raise())
    return Player(catalogue, {"id": "office"}, **kwargs)


def _raise():
    raise ValueError("unknown id")


def names(hub):
    return {f.id.split(":", 1)[1] for f in hub.writes}


def test_a_swap_leaves_nothing_of_the_old_source(monkeypatch):
    player = faked(Catalogue(), monkeypatch, poll_s=0.01)

    async def body(hub):
        for target in ["ddos", "scan", "web", "office"] * 5:
            await player.play({"id": target})
            assert hub.playback["id"] == target and hub.playback["name"]
            await until(lambda: hub.writes)
            assert names(hub) == {target}
            assert [s.name for s in Fake.live] == [target] and len(player._tasks) == 1

    running(player, body)
    assert not Fake.live


def test_rapid_concurrent_calls_apply_in_order_and_the_last_wins(monkeypatch):
    player = faked(Catalogue(), monkeypatch, delay=0.002, poll_s=0.01)

    async def body(hub):
        ids = [e.id for e in player.catalogue.entries()] * 4
        calls = [player.play({"id": i}) for i in ids]
        calls.insert(5, player.reset())
        await asyncio.gather(*calls)
        assert hub.playback["id"] == ids[-1]
        await asyncio.sleep(0.05)
        assert names(hub) == {ids[-1]} and len(Fake.live) == 1 and not player._switching

    running(player, body)


def test_a_failed_build_keeps_what_is_playing(monkeypatch):
    player = faked(Catalogue(), monkeypatch, poll_s=0.01)

    async def body(hub):
        for bad in ({"id": "ddos", "attack": "boom"}, {"id": "nope"}, {"id": "random", "x": 1}):
            with pytest.raises(ValueError):
                await player.play(bad)
        count = len(hub.writes)
        await until(lambda: len(hub.writes) > count)
        assert len(hub.resets) == 1 and hub.playback["id"] == "office"
        await player.reset()                        # still the office
        assert hub.playback["id"] == "office"

    running(player, body)


def test_a_caller_that_goes_away_does_not_break_the_swap(monkeypatch):
    player = faked(Catalogue(), monkeypatch, delay=0.05, poll_s=0.01)

    async def body(hub):
        for wait in (0.0, 0.02, 0.055, 0.065):
            call = asyncio.create_task(player.play({"id": "ddos"}))
            await asyncio.sleep(wait)
            call.cancel()
            await asyncio.gather(call, return_exceptions=True)
            await until(lambda: not player._switching)
            await until(lambda: hub.writes and len(Fake.live) == 1)
            assert names(hub) == {hub.playback["id"]} == {"ddos"}
            await player.play({"id": "office"})

    running(player, body)


def test_stopping_the_player_during_a_build(monkeypatch):
    player = faked(Catalogue(), monkeypatch, delay=0.1)

    async def main():
        hub, before = Recorder(), asyncio.all_tasks()
        task = asyncio.create_task(player.run(hub))
        await until(lambda: hub.resets)
        call = asyncio.create_task(player.play({"id": "ddos"}))
        await asyncio.sleep(0.02)
        task.cancel()
        await asyncio.gather(task, call, return_exceptions=True)
        await asyncio.sleep(0.15)
        assert len(hub.resets) == 1 and not Fake.live
        assert asyncio.all_tasks() == before

    run(main())


def test_one_failed_source_of_a_mix_leaves_the_others(monkeypatch):
    catalogue = Catalogue()
    player = faked(catalogue, monkeypatch, poll_s=0.01, mix_s=1000)

    async def mix(rng, previous):
        return [Fake("good", 0), Fake("bad", 1, fail="disk gone\nsecond line"),
                Fake("real", 2, mode="replay")]

    monkeypatch.setattr(player, "_build_mix", mix)

    async def body(hub):
        await player.play({"id": "random"})
        assert hub.mode == "mixed" and hub.playback["name"] == "Random mix"
        assert hub.playback["random"] and hub.playback["next_at"]
        await until(lambda: hub.sensors().get("s1", {}).get("state") == "down")
        assert hub.sensors()["s1"]["message"] == "bad stopped: disk gone"
        count = len(hub.writes)
        await until(lambda: len(hub.writes) > count + 5)
        assert hub.sensors()["s0"]["state"] == hub.sensors()["s2"]["state"] == "up"

    running(player, body)


def test_a_failed_single_source_shows_and_play_still_works(monkeypatch):
    player = faked(Catalogue(), monkeypatch, poll_s=0.01)
    monkeypatch.setattr(player.catalogue, "build",
                        lambda spec, lane=0, rng=None: Fake(
                            spec["id"], fail="no such table" if spec["id"] == "office" else None))

    async def body(hub):
        await until(lambda: hub.sensors().get("s0", {}).get("state") == "down")
        assert "no such table" in hub.sensors()["s0"]["message"]
        await player.play({"id": "ddos"})
        await until(lambda: hub.sensors().get("s0", {}).get("state") == "up")

    running(player, body)


def test_phase_changes_are_published_once(monkeypatch):
    player = faked(Catalogue(), monkeypatch, poll_s=0.005)

    async def body(hub):
        await asyncio.sleep(0.05)
        assert hub.published == []
        player._sources[0].phase = "b"
        await until(lambda: hub.published)
        await asyncio.sleep(0.05)
        assert [p["items"][0]["phase"] for p in hub.published] == ["b"]

    running(player, body)


# ---------------------------------------------------------------- random

def key(sources):
    return frozenset(s.describe()["id"] for s in sources)


def test_200_random_mixes_are_valid_and_varied(tmp_path):
    catalogue = Catalogue(lake_config(tmp_path))
    catalogue.add_file(write_log(tmp_path / "conn.log"))
    player = Player(catalogue, {"id": "random", "seed": 1})
    sizes, ids, phases, orders = Counter(), Counter(), Counter(), set()
    speeds, combos = set(), []

    async def main():
        rng, previous = random.Random(1), None
        for _ in range(200):
            sources = await player._build_mix(rng, previous)
            items = [s.describe() for s in sources]
            previous = key(sources)
            combos.append(previous)
            sizes[len(sources)] += 1
            ids.update(previous)
            datasets = [player_module._dataset_of(i["id"]) for i in items]
            assert 1 <= len(sources) <= 3 and len(set(datasets)) == len(datasets)
            sensors = [x for i in items for x in i["sensors"]]
            assert len(set(sensors)) == len(sensors)
            hosts = 0
            for source, item in zip(sources, items):
                if item["kind"] == "replay":
                    speeds.add((item["speed"], item["start"]))
                    continue
                setup = item["setup"]
                for name, (low, high) in sim.LIMITS.items():
                    assert low <= setup[name] <= high
                hosts += setup["attackers"] + setup["victims"] + setup["benign"]
                phases[item["id"], tuple(p.name for p in source.phases)] += 1
                orders.add((setup["attackers"], setup["victims"], setup["benign"], setup["rate"]))
            assert hosts <= MAX_HOSTS
            roles = [r for i in items if i["kind"] == "simulation" for r in i["roles"]]
            externals = sum(player_module.SERVICES for i in items if i["kind"] == "simulation")
            assert len(roles) + externals <= MAX_HOSTS

    run(main())
    print(f"\nsizes {dict(sorted(sizes.items()))}\nentries {dict(ids.most_common())}\n"
          f"distinct combinations {len(set(combos))}, setups {len(orders)}, "
          f"replay speed/start {len(speeds)}, (entry, attack order) {len(phases)}")
    assert all(a != b for a, b in zip(combos, combos[1:]))
    assert set(sizes) == {1, 2, 3} and min(sizes.values()) > 40
    assert set(ids) == {e.id for e in catalogue.entries()}
    assert len(set(combos)) > 90 and len(orders) > 150 and len(speeds) > 30 and len(phases) > 40


def test_random_is_deterministic_for_a_seed_and_reset_repeats_it():
    catalogue = Catalogue()

    async def mixes(seed, n=5):
        rng, previous, out = random.Random(seed), None, []
        player = Player(catalogue)
        for _ in range(n):
            sources = await player._build_mix(rng, previous)
            previous = key(sources)
            out.append([(s.describe()["id"], s.describe()["setup"],
                         [p.name for p in getattr(s, "phases", ())]) for s in sources])
        return out

    assert run(mixes(3)) == run(mixes(3)) != run(mixes(4))

    player = Player(catalogue, {"id": "random"}, seed=3, mix_s=0.05, poll_s=0.01)

    def setups(hub):
        return [(i["id"], i["setup"]) for i in hub.playback["items"]]

    async def body(hub):
        first = setups(hub)
        await until(lambda: len(hub.resets) >= 4)
        await player.reset()
        assert setups(hub) == first

    running(player, body)


def test_random_mixes_change_on_time_and_leave_nothing_behind(monkeypatch):
    now = [1000.0]
    player = faked(Catalogue(), monkeypatch, clock=lambda: now[0], poll_s=0.005)

    async def body(hub):
        await player.play({"id": "random", "seed": 5})
        assert hub.playback["next_at"] == 1045.0 and hub.playback["started"] == 1000.0
        await asyncio.sleep(0.05)
        assert len(hub.resets) == 2
        previous = {i["id"] for i in hub.playback["items"]}
        for turn in range(30):
            now[0] += 45
            await until(lambda: len(hub.resets) == 3 + turn)
            current = {i["id"] for i in hub.playback["items"]}
            assert current != previous and hub.playback["next_at"] == now[0] + 45
            previous = current
            await until(lambda: len(Fake.live) == len(current))
        await player.play({"id": "office"})
        now[0] += 100
        await asyncio.sleep(0.05)
        assert hub.playback["id"] == "office" and hub.playback["next_at"] is None

    running(player, body)


def test_a_failing_next_mix_keeps_the_current_one(monkeypatch):
    now = [0.0]
    player = faked(Catalogue(), monkeypatch, clock=lambda: now[0], poll_s=0.005)

    async def body(hub):
        await player.play({"id": "random", "seed": 5})

        def broken(spec, lane=0, rng=None):
            raise ValueError("lake unplugged")

        monkeypatch.setattr(player.catalogue, "build", broken)
        now[0] = 50
        await until(lambda: hub.published)
        assert hub.playback["next_at"] == 95 and len(hub.resets) == 2 and Fake.live
        with pytest.raises(ValueError, match="lake unplugged"):
            await player.play({"id": "random"})

    running(player, body)


def test_an_entry_that_cannot_be_built_is_replaced(tmp_path):
    catalogue = Catalogue(lake_config(tmp_path))
    for path in (tmp_path / "lake").rglob("conn.parquet"):
        path.unlink()                                   # the lake changed after start
    player = Player(catalogue)

    async def main():
        rng = random.Random(2)
        for _ in range(30):
            assert all(not i.startswith("lake:") for i in key(await player._build_mix(rng, None)))

    run(main())


def test_real_simulations_swap_and_reset_repeats_the_same_flows():
    player = Player(Catalogue(), {"id": "ddos", "rate": 50, "seed": 11}, poll_s=0.02)

    def shape(hub):
        return [(f.src, f.dst, f.dport, f.proto) for f in hub.writes[:25]]

    async def body(hub):
        await until(lambda: len(hub.writes) >= 25)
        first = shape(hub)
        await player.play({"id": "scan"})
        await player.play({"id": "ddos", "rate": 50, "seed": 11})
        await until(lambda: len(hub.writes) >= 25)
        assert shape(hub) == first
        await player.reset()
        await until(lambda: len(hub.writes) >= 25)
        assert shape(hub) == first

    running(player, body)


def test_a_source_that_ignores_its_end_cannot_write_into_the_next_playback(catalogue):
    """The guard that holds even when a worker thread outlives its cancelled task."""
    async def body():
        hub = Recorder()
        player = Player(catalogue, {"id": "office"}, seed=1)
        task = asyncio.create_task(player.run(hub))
        try:
            await until(lambda: hub.snapshot()["flows"])
            late = player_module._Lane(player, player._epoch)
            await player.play({"id": "calm"})
            before = {s["id"] for s in hub.snapshot()["sensors"]}
            late.update_sensor(Sensor("ghost", "ghost", "demo"))
            late.add_flows([Flow("ghost:1", 1.0, "ghost", "10.0.0.1", 1, "10.0.0.2", 2, "tcp",
                                 None, None, None, None, None, None, None)])
            after = hub.snapshot()
            assert {s["id"] for s in after["sensors"]} == before
            assert not any(f["sensor"] == "ghost" for f in after["flows"])
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
    asyncio.run(body())
