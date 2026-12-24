"""What can be played, and the source that plays it (docs/web-client.md, Playback).

`Catalogue` lists the simulations, the dataset setups and the datasets on hand,
and turns a Spec into a source. `Player` is the one `Source` the server runs: it
switches playback, resets it and, in random mode, mixes entries.

A Spec arrives from a browser. It may only name catalogue ids, never a path.
"""

from __future__ import annotations

import asyncio
import logging
import math
import random
import time
from dataclasses import asdict, dataclass, replace
from pathlib import Path

from talos.web.model import Sensor
from talos.web.sources import simulate

log = logging.getLogger(__name__)

SIM_KEYS = ("attackers", "victims", "benign", "rate", "attack", "seed")
REPLAY_KEYS = ("speed", "start")
SPEED = (0.1, 1000.0)
MAX_SEED = 2**53            # exact in JavaScript
DEFAULT_SPEED = 10.0
MAX_MIX = 3
MAX_HOSTS = 200             # simulated hosts in one mix
SERVICES = 12               # external hosts a simulation adds to those its setup asks for
MIX_S = 45.0
# A random replay reads this many flows from its start: more than one mix can show,
# and a huge table is not sorted whole before the first flow appears.
RANDOM_LIMIT = 200_000
POLL_S = 0.5
STOP_S = 5.0                # how long a cancelled source gets to finish
_SPEEDS = (5.0, 10.0, 20.0, 50.0, 100.0)    # random replays
_COUNTS = ("attackers", "victims", "benign", "rate")


def _replay():
    from talos.web.sources.lake import ReplaySource
    return ReplaySource


def _line(exc: BaseException) -> str:
    return (str(exc).strip().splitlines() or [type(exc).__name__])[0][:300]


def _integer(name: str, value, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{name} must be a whole number from {low} to {high}")
    return value


def _number(name: str, value, low: float, high: float) -> float:
    # The comparison is False for NaN; bool is not a number here.
    if type(value) not in (int, float) or not low <= value <= high:
        raise ValueError(f"{name} must be a number from {low:g} to {high:g}")
    return float(value)


def _dataset_of(entry_id: str) -> str:
    """setup:X and lake:X are the same dataset."""
    kind, _, name = entry_id.partition(":")
    return name if kind in ("setup", "lake") else entry_id


@dataclass
class Entry:
    id: str
    name: str
    group: str                      # simulation | setup | dataset
    about: str
    attacks: list[str]
    defaults: dict
    published: dict | None = None

    def to_dict(self) -> dict:
        return asdict(self)


class Catalogue:
    """Entries by id. The lake is probed once, here, before any event loop."""

    def __init__(self, config=None):
        self.config = config
        self.note: str | None = None
        self.file_note: str | None = None       # about a log named on the command line
        self._entries: dict[str, Entry] = {}
        self._scenarios: dict = {}
        self._replays: dict[str, dict] = {}     # id -> how to build it
        self._limits = simulate.LIMITS
        for scenario in [*simulate.SCENARIOS.values(), *simulate.dataset_scenarios().values()]:
            self._scenarios[scenario.id] = scenario
            self._entries[scenario.id] = Entry(
                scenario.id, scenario.name, scenario.group, scenario.about,
                list(dict.fromkeys(p.name for p in scenario.phases)),
                {k: getattr(scenario, k) for k in _COUNTS}, scenario.published)
        self._probe()

    def entries(self) -> list[Entry]:
        return list(self._entries.values())

    def get(self, entry_id: str) -> Entry | None:
        return self._entries.get(entry_id)

    # ------------------------------------------------------------- datasets

    def _probe(self) -> None:
        cfg = self.config
        if cfg is None:
            self.note = "No Talos config was found, so no dataset of yours is listed."
            return
        try:
            if cfg.is_remote:
                self.note = ("The lake is remote and is not searched; name a dataset "
                             "with --dataset to list it.")
                return
            found = self._held()
        except Exception as exc:
            log.warning("could not search the lake: %s", _line(exc))
            self.note = f"The lake could not be searched: {_line(exc)}"
            return
        for dataset, method in found:
            self._add_replay(f"lake:{dataset}", dataset, {"dataset": dataset, "method": method},
                             DEFAULT_SPEED)
        if not found:
            self.note = "The lake holds no dataset that can be replayed."

    def _held(self) -> list[tuple[str, str | None]]:
        """(dataset, method) for every dataset with a conn table on disk."""
        from talos.common import zones
        from talos.data.flows import FlowTable, feature_space_of

        cfg = self.config
        lake, space = cfg.lake(), feature_space_of(cfg)
        names = set(map(str, cfg.datasets))
        mark = "\0"
        for zone, method in (("labelled", "schedule"), ("parquet", None)):
            pattern = zones.resolve(cfg.root, lake.templates[zone], mark,
                                    source=zones.DEFAULT_SOURCE,
                                    feature_space=space, method=method)
            parts = Path(pattern).parts
            if mark not in parts:
                continue
            at = parts.index(mark)
            base = Path(*parts[:at])
            if base.is_dir():
                names.update(p.name for p in base.iterdir() if p.is_dir())

        found = []
        for name in sorted(names):
            for zone, method in (("labelled", "schedule"), ("parquet", None)):
                try:
                    base = Path(FlowTable(dataset=name, zone=zone, method=method,
                                          feature_space=space).base(cfg, lake))
                    held = ((base / "conn.parquet").is_file() if method
                            else any(base.rglob("conn.parquet")))
                except Exception as exc:
                    log.warning("dataset %r: %s", name, _line(exc))
                    break
                if held:
                    found.append((name, method))
                    break
        return found

    def _add_replay(self, entry_id: str, what: str, how: dict, speed: float) -> None:
        if "path" in how:
            about = f"Real replay of the Zeek log {what}."
        else:
            labels = f", labelled by {how['method']}" if how["method"] else ", no labels"
            about = f"Real replay of {what} from your lake{labels}."
        dataset = how.get("dataset")
        self._replays[entry_id] = how
        self._entries[entry_id] = Entry(
            entry_id, what, "dataset", about, [], {"speed": speed, "start": 0.0},
            simulate.PUBLISHED.get(dataset))

    def add_file(self, path, eve=None, speed: float = DEFAULT_SPEED,
                 limit: int | None = None) -> str:
        """A conn log named on the command line; ValueError if it cannot be replayed."""
        speed = _number("speed", speed, *SPEED)
        name = Path(path).name
        how = {"path": path, "eve": eve, "limit": limit}
        self.file_note = self._open(how, speed=speed, start=0.0, sensor_id="replay").note
        self._add_replay(f"file:{name}", name, how, speed)
        return f"file:{name}"

    def add_dataset(self, name: str, method: str | None = None,
                    speed: float = DEFAULT_SPEED, limit: int | None = None) -> str:
        """A dataset named on the command line; ValueError if it cannot be replayed."""
        speed = _number("speed", speed, *SPEED)
        if self.config is None:
            raise ValueError(f"cannot replay dataset {name!r}: no Talos config was found")
        how = {"dataset": name, "method": method, "limit": limit}
        self._open(how, speed=speed, start=0.0, sensor_id="replay")
        self._add_replay(f"lake:{name}", name, how, speed)
        return f"lake:{name}"

    def _open(self, how: dict, default_limit: int | None = None, **kwargs):
        limit = default_limit if how.get("limit") is None else how["limit"]
        try:
            if "path" in how:
                return _replay().from_file(how["path"], eve=how["eve"], limit=limit, **kwargs)
            return _replay().from_lake(self.config, how["dataset"], method=how["method"],
                                       limit=limit, **kwargs)
        except Exception as exc:        # OSError, duckdb.Error, a bad config
            raise ValueError(_line(exc)) from exc

    # ---------------------------------------------------------------- specs

    def check(self, spec) -> Entry:
        """The entry a Spec names, or ValueError saying what is wrong with it."""
        if not isinstance(spec, dict) or not isinstance(spec.get("id"), str):
            raise ValueError("a playback request needs a text id")
        entry = self._entries.get(spec["id"])
        if entry is None:
            raise ValueError(f"unknown id {spec['id'][:80]!r}")
        replay = entry.id in self._replays
        allowed = REPLAY_KEYS if replay else SIM_KEYS
        extra = [k for k in spec if k != "id" and k not in allowed]
        if extra:
            kind = "a real replay" if replay else "a simulation"
            raise ValueError(f"{str(extra[0])[:40]!r} is not a setting of {kind}")
        if "speed" in spec:
            _number("speed", spec["speed"], *SPEED)
        if "start" in spec:
            _number("start", spec["start"], 0.0, 1.0)
        for key in ("attackers", "victims", "benign"):
            if key in spec:
                _integer(key, spec[key], *self._limits[key])
        if "rate" in spec:
            _number("rate", spec["rate"], *self._limits["rate"])
        if "seed" in spec:
            _integer("seed", spec["seed"], -MAX_SEED, MAX_SEED)
        attack = spec.get("attack")
        if attack is not None and attack not in entry.attacks:
            raise ValueError(f"{entry.id} has no attack {str(attack)[:80]!r}")
        return entry

    def build(self, spec, lane: int = 0, rng: random.Random | None = None):
        """A source for a Spec. With `rng`, what the Spec leaves open is random:
        the attack subset and order, or a replay's start and speed. Blocking."""
        entry = self.check(spec)
        how = self._replays.get(entry.id)
        if how is not None:
            speed = spec.get("speed", rng.choice(_SPEEDS) if rng else entry.defaults["speed"])
            start = spec.get("start", round(rng.uniform(0.0, 0.8), 3) if rng else 0.0)
            return self._open(how, RANDOM_LIMIT if rng else None,
                              speed=float(speed), start=float(start),
                              sensor_id=f"replay-{lane}" if lane else "replay")
        scenario = self._scenarios[entry.id]
        setup = simulate.Setup(**{k: spec.get(k, entry.defaults[k]) for k in _COUNTS},
                          attack=spec.get("attack"))
        phases = None
        if rng and setup.attack is None and entry.attacks:
            phases = rng.sample(entry.attacks, rng.randint(1, len(entry.attacks)))
        seed = {"seed": spec["seed"]} if "seed" in spec else {}
        try:
            return simulate.Simulation(scenario, setup, lane=lane, phases=phases, **seed)
        except Exception as exc:
            raise ValueError(f"cannot simulate {entry.id}: {_line(exc)}") from exc


class _Lane:
    """The hub as one source sees it; writes stop once its playback is over."""

    def __init__(self, player: "Player", epoch: int):
        self._player, self._epoch = player, epoch
        self.sensors: dict[str, Sensor] = {}

    def _hub(self):
        player = self._player
        return player._hub if player._epoch == self._epoch else None

    def add_flows(self, flows):
        if hub := self._hub():
            hub.add_flows(flows)

    def add_alert(self, alert):
        if hub := self._hub():
            hub.add_alert(alert)

    def update_sensor(self, sensor):
        if hub := self._hub():
            self.sensors[sensor.id] = sensor
            hub.update_sensor(sensor)


def _item(source) -> dict:
    item = source.describe()
    return dict(item) if isinstance(item, dict) else item.to_dict()


class Player:
    """A Source that plays one Spec at a time and can be told to play another."""

    def __init__(self, catalogue: Catalogue, spec: dict | None = None, seed: int | None = None,
                 *, clock=time.time, mix_s: float = MIX_S, poll_s: float = POLL_S):
        spec = {"id": "office"} if spec is None else spec
        if seed is not None and isinstance(spec, dict) and isinstance(spec.get("id"), str):
            entry = catalogue.get(spec["id"])
            if spec["id"] == "random" or (entry and entry.group != "dataset"):
                spec = {"seed": seed, **spec}
        self.catalogue = catalogue
        self.clock, self.mix_s, self.poll_s = clock, mix_s, poll_s
        self._spec = self._checked(spec)
        entry = catalogue.get(self._spec["id"])
        self.mode = "replay" if entry and entry.group == "dataset" else "demo"
        self.playback: dict | None = None
        self._hub = None
        self._epoch = 0                 # bumped by every swap; lanes compare it
        self._lock = asyncio.Lock()     # one build-and-swap at a time, first come first served
        self._switching: set[asyncio.Task] = set()
        self._sources: list = []
        self._tasks: list[asyncio.Task] = []
        self._random: random.Random | None = None
        self._last_mix: frozenset | None = None

    def _checked(self, spec) -> dict:
        if isinstance(spec, dict) and spec.get("id") == "random":
            if set(spec) - {"id", "seed"}:
                raise ValueError("random mode takes only a seed")
            if "seed" in spec:
                _integer("seed", spec["seed"], -MAX_SEED, MAX_SEED)
            else:       # drawn once, so reset can repeat it
                spec = {**spec, "seed": random.SystemRandom().randrange(MAX_SEED)}
        else:
            self.catalogue.check(spec)
        return dict(spec)

    # ------------------------------------------------------------- commands

    async def play(self, spec: dict) -> dict | None:
        """Play a Spec. ValueError if it cannot start; what was playing then goes on."""
        spec = self._checked(spec)
        return await self._shielded(self._switch(spec))

    async def reset(self) -> dict | None:
        """The current playback from its beginning, same setup and seed."""
        return await self._shielded(self._switch(None))

    async def _shielded(self, coro):
        """A caller that goes away must not leave a swap half done."""
        task = asyncio.ensure_future(coro)
        self._switching.add(task)
        task.add_done_callback(self._switched)
        return await asyncio.shield(task)

    def _switched(self, task: asyncio.Task) -> None:
        self._switching.discard(task)
        if not task.cancelled():
            task.exception()        # a caller that left will never collect it

    async def _switch(self, spec: dict | None):
        async with self._lock:
            spec = spec or self._spec
            mixing = spec["id"] == "random"
            rng = random.Random(spec["seed"]) if mixing else None
            if mixing:
                built = await self._build_mix(rng, None)
            else:
                built = [await asyncio.to_thread(self.catalogue.build, spec)]
            if self._hub is None:       # not running yet: run() starts it
                self._spec = spec
                return None
            await self._swap(built, spec, rng)
            return self.playback

    # ---------------------------------------------------------------- swap

    async def _swap(self, sources: list, spec: dict, rng: random.Random | None):
        items = [_item(s) for s in sources]
        modes = {s.mode for s in sources}
        mode = modes.pop() if len(modes) == 1 else "mixed"
        await self._stop()
        self._spec, self._random, self._sources = spec, rng, sources
        self._last_mix = frozenset(i["id"] for i in items) if rng else None
        now = self.clock()
        entry = self.catalogue.get(spec["id"])
        self.mode = mode
        self.playback = {
            "id": spec["id"], "name": "Random mix" if rng else entry.name,
            "random": rng is not None, "started": now,
            "next_at": now + self.mix_s if rng else None, "items": items}
        self._hub.reset(mode=mode, playback=self.playback)
        for source, item in zip(sources, items):
            lane = _Lane(self, self._epoch)
            self._tasks.append(asyncio.create_task(self._drive(source, item, lane)))

    async def _stop(self):
        self._epoch += 1            # from here the old sources cannot write
        tasks, self._tasks, self._sources = self._tasks, [], []
        for task in tasks:
            task.cancel()
        if tasks:
            _, stuck = await asyncio.wait(tasks, timeout=STOP_S)
            if stuck:
                log.warning("%d source(s) ignored cancellation", len(stuck))

    async def _drive(self, source, item: dict, lane: _Lane):
        try:
            await source.run(lane)
        except Exception as exc:
            reason = f"{item['name']} stopped: {_line(exc)}"
            log.error("%s", reason)
            now = self.clock()
            for sensor_id in item["sensors"] or [item["id"]]:
                sensor = lane.sensors.get(sensor_id) or Sensor(
                    id=sensor_id, name=item["name"],
                    kind="replay" if source.mode == "replay" else "demo")
                lane.update_sensor(replace(sensor, state="down", last_seen=now,
                                           message=reason))

    # ---------------------------------------------------------------- random

    async def _build_mix(self, rng: random.Random, previous: frozenset | None) -> list:
        """1 to 3 sources, one per dataset; an entry that cannot be built is skipped."""
        pool = self.catalogue.entries()
        broken: list[str] = []
        while pool:
            size = rng.randint(1, MAX_MIX)
            for _ in range(20):
                picked, used = [], set()
                for entry in rng.sample(pool, len(pool)):
                    if len(picked) < size and _dataset_of(entry.id) not in used:
                        picked.append(entry)
                        used.add(_dataset_of(entry.id))
                if frozenset(e.id for e in picked) != previous:
                    break
            share = MAX_HOSTS // max(1, sum(e.group != "dataset" for e in picked)) - SERVICES
            sources = []
            for lane, entry in enumerate(picked):
                spec = self._random_spec(rng, entry, share)
                try:
                    sources.append(await asyncio.to_thread(self.catalogue.build, spec, lane, rng))
                except ValueError as exc:
                    log.warning("random mode skips %s: %s", entry.id, _line(exc))
                    broken.append(_line(exc))
                    pool.remove(entry)
                    break
            else:
                return sources
        raise ValueError(f"nothing can be played: {broken[0] if broken else 'no entries'}")

    def _random_spec(self, rng: random.Random, entry: Entry, share: int) -> dict:
        if entry.group == "dataset":
            return {"id": entry.id}     # build() draws start and speed
        limits = simulate.LIMITS

        def draw(key: str, floor: int, cap: int) -> int:
            low, high = limits[key]
            low = max(low, floor)
            return rng.randint(low, max(low, min(high, cap)))

        # a calm scenario may stay calm
        attackers = draw("attackers", 1 if entry.defaults["attackers"] else 0, share // 4)
        victims = draw("victims", 1, share // 5)
        return {"id": entry.id, "attackers": attackers, "victims": victims,
                "benign": draw("benign", 0, share - attackers - victims),
                "rate": draw("rate", 2, limits["rate"][1] // 2),
                "seed": rng.randrange(2**32)}

    async def _next_mix(self, epoch: int):
        async with self._lock:
            if self._epoch != epoch:        # something else was played meanwhile
                return
            try:
                sources = await self._build_mix(self._random, self._last_mix)
                await self._swap(sources, self._spec, self._random)
            except Exception as exc:        # keep what is playing and try again later
                log.error("no new random mix: %s", _line(exc))
                self.playback = {**self.playback, "next_at": self.clock() + self.mix_s}
                self._hub.set_playback(self.playback)

    # ------------------------------------------------------------------- run

    def _publish_changes(self):
        try:
            items = [_item(s) for s in self._sources]
        except Exception:
            log.exception("cannot describe what is playing")
            return
        if self.playback and items != self.playback["items"]:
            self.playback = {**self.playback, "items": items}
            self._hub.set_playback(self.playback)

    async def run(self, hub) -> None:
        self._hub = hub
        try:
            await self.reset()
            while True:
                await asyncio.sleep(self.poll_s)
                if self._lock.locked():
                    continue
                if self._random and self.clock() >= self.playback["next_at"]:
                    await self._shielded(self._next_mix(self._epoch))
                else:
                    self._publish_changes()
        finally:
            self._hub = None
            for task in list(self._switching):
                task.cancel()
            await self._stop()
