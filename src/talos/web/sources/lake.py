"""Replay a recorded conn table at its original pace.

Flows are released at `ts + duration`, when a live sensor would have reported
them. DuckDB does that ordering, so Python only ever holds one batch. Over a
large table with no `limit` this sorts on disk before the first flow appears.
`limit` takes the first N connections by start time.

`start` skips to that fraction of the table's own time span (of connection start
times). For parquet the span comes from the footer statistics, so it costs a few
metadata reads however large the table is; a JSON log has none, so a non-zero
`start` reads the whole file once more before the first flow.

Every run() opens its own DuckDB connection and spill directory and removes both
when it ends, so replays can run side by side and a source can be run again.
"""

from __future__ import annotations

import asyncio
import gzip
import ipaddress
import json
import logging
import re
import shutil
import tempfile
import time
import zlib
from contextlib import aclosing
from dataclasses import replace
from pathlib import Path

import duckdb

from talos.web.model import Sensor, Verdict, alert_from_eve, flow_from_zeek

log = logging.getLogger(__name__)

BATCH = 500
MAX_GAP = 2.0       # seconds of wall time
ALERTS_PER_YIELD = 100  # fewer than a subscriber queue holds
ALERT_SLACK = 2.0   # an alert may sit this far outside its connection
ID = "replay"
# Per replay: several run at once, and each would otherwise claim most of the RAM.
MEMORY_LIMIT = "1GB"
THREADS = 2

_COLUMNS = {
    "ts": "DOUBLE", "uid": "VARCHAR",
    "id.orig_h": "VARCHAR", "id.orig_p": "BIGINT",
    "id.resp_h": "VARCHAR", "id.resp_p": "BIGINT",
    "proto": "VARCHAR", "service": "VARCHAR", "duration": "DOUBLE",
    "orig_bytes": "BIGINT", "resp_bytes": "BIGINT",
    "orig_pkts": "BIGINT", "resp_pkts": "BIGINT", "conn_state": "VARCHAR",
}
_REQUIRED = ("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto")
_LABELS = {"label_class": "VARCHAR", "label_confidence": "DOUBLE",
           "label_source": "VARCHAR", "label_quality": "VARCHAR"}


def _literal(text: str) -> str:
    return "'" + str(text).replace("'", "''") + "'"


def _ts(column: str) -> str:
    """Epoch seconds from either an epoch number or a timestamp."""
    return (f"coalesce(TRY_CAST({column} AS DOUBLE), "
            f"epoch(TRY_CAST({column} AS TIMESTAMPTZ)))")


def _query(relation: str, present, types: dict, limit: int | None,
           cut: float | None = None) -> str:
    cols = []
    for name, kind in types.items():
        if name in present:
            column = f'"{name}"'
            value = _ts(column) if name == "ts" else f"TRY_CAST({column} AS {kind})"
            cols.append(f"{value} AS {column}")
    inner = f"SELECT * FROM (SELECT {', '.join(cols)} FROM {relation}) WHERE ts IS NOT NULL"
    if cut is not None:
        inner += f" AND ts >= {cut!r}"
    if limit is not None:
        inner += f" ORDER BY ts LIMIT {int(limit)}"
    end = "ts + coalesce(duration, 0)" if "duration" in present else "ts"
    return f"SELECT * FROM ({inner}) ORDER BY {end}, ts"


def _check(speed: float, limit: int | None, start: float) -> None:
    if not speed > 0:
        raise ValueError(f"speed must be above 0, got {speed}")
    if limit is not None and limit < 1:
        raise ValueError(f"limit must be at least 1, got {limit}")
    if not 0 <= start <= 1:
        raise ValueError(f"start must be between 0 and 1, got {start}")


def _lines(path: Path):
    """Text lines of a log, gzipped (as Zeek archives them) or not."""
    opener = gzip.open if path.suffix == ".gz" else open
    try:
        with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
            yield from fh
    except (OSError, EOFError, zlib.error) as exc:
        raise ValueError(f"cannot read {path}: {exc}") from exc


def _check_conn_log(path: Path) -> None:
    if not path.is_file():
        raise ValueError(f"no conn log at {path}")
    for _, line in zip(range(1000), _lines(path)):
        try:
            record = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if isinstance(record, dict) and all(k in record for k in _REQUIRED):
            return
    raise ValueError(f"{path} is not a Zeek NDJSON conn log: no record with "
                     f"{', '.join(_REQUIRED)}")


def _read_alerts(path: Path, sensor_id: str) -> list:
    if not path.is_file():
        raise ValueError(f"no eve log at {path}")
    alerts = []
    for line in _lines(path):
        if '"alert"' not in line:
            continue
        try:
            alert = alert_from_eve(json.loads(line), sensor_id)
        except (ValueError, KeyError, TypeError, RecursionError):
            continue
        if alert is not None:
            alerts.append(alert)
    return sorted(alerts, key=lambda a: a.ts)


def _engine():
    from talos.common.duck import DuckEngine
    from talos.common.resources import ResourceProfile

    profile = ResourceProfile.from_config(None)
    try:
        return DuckEngine(profile=profile)
    except OSError:     # the roomiest volume may be read-only, as in a container
        return DuckEngine(profile=profile, temp_dir=tempfile.gettempdir())


def _lake_engine(lake):
    try:
        return lake.duck
    except OSError:
        if lake.profile is None:
            raise
        lake.profile = lake.profile.override(temp_dir=tempfile.gettempdir())
        return lake.duck


def _cut(con, pairs: str, start: float) -> float:
    """The time `start` of the way from the lowest `a` to the highest `b`."""
    first, last = con.execute(
        f"SELECT min(a) FILTER (isfinite(a)), max(b) FILTER (isfinite(b)) "
        f"FROM ({pairs})").fetchone()
    return 0.0 if first is None or last is None else first + start * (last - first)


def _setup(dataset: str) -> dict:
    """What describe() may say about a dataset: only what its manifest and its
    authors name. Nothing is derived from the traffic."""
    from talos.data.labelling.schedule.manifest import ManifestLoader

    try:
        rules = ManifestLoader().load(dataset).rules
        attackers = {ipaddress.ip_address(ip).compressed for r in rules for ip in r.attackers or ()}
        victims = {ipaddress.ip_address(ip).compressed for r in rules for ip in r.victims or ()}
    except Exception as exc:        # no manifest, or a user's own broken one
        log.info("no attack manifest for %s: %s", dataset, exc)
        return {"setup": None, "published": None, "roles": {}}
    from talos.web.sources.simulate import dataset_scenarios

    # A NATed machine is listed with two addresses. Both get its role, but it counts once.
    scenario = dataset_scenarios()[f"setup:{dataset}"]
    published = scenario.published
    return {
        "setup": {"attackers": len(scenario.attacker_ips) or None,
                  "victims": len(scenario.victim_ips) or None,
                  "benign": None, "rate": None},
        "published": dict(published) if published else None,
        # An infected victim that goes on to attack is shown as an attacker.
        "roles": {**dict.fromkeys(sorted(victims), "victim"),
                  **dict.fromkeys(sorted(attackers), "attacker")},
    }


class ReplaySource:
    mode = "replay"

    def __init__(self, open_engine, plan, what: str, *, item: dict, speed: float,
                 limit: int | None, start: float, sensor_id: str,
                 method: str | None = None, alerts=(), tools=("zeek",)):
        self._open_engine, self._plan, self._item = open_engine, plan, item
        self.what, self.speed, self.limit, self.method = what, speed, limit, method
        self.start, self.sensor_id = start, sensor_id
        self.alerts, self.tools = list(alerts), list(tools)
        self.skipped = 0
        self.note: str | None = None    # something the user should be told once

    @classmethod
    def from_file(cls, conn_log, eve=None, speed: float = 1.0,
                  limit: int | None = None, sensor_id: str = ID,
                  start: float = 0.0) -> "ReplaySource":
        _check(speed, limit, start)
        path = Path(conn_log)
        _check_conn_log(path)
        alerts = _read_alerts(Path(eve), sensor_id) if eve else []
        # ts is read as text so an ISO-8601 log is not silently dropped.
        declared = {**_COLUMNS, "ts": "VARCHAR"}
        spec = ", ".join(f"{_literal(k)}: {_literal(v)}" for k, v in declared.items())
        # DuckDB reads a path as a glob: bracket its metacharacters.
        literal = _literal(re.sub(r"([*?\[])", r"[\1]", str(path)))
        relation = (f"read_json({literal}, format='newline_delimited', "
                    f"ignore_errors=true, columns={{{spec}}})")

        def plan(con):
            cut = None
            if start:
                cut = _cut(con, f"SELECT {_ts('ts')} AS a, {_ts('ts')} AS b "
                                f"FROM {relation}", start)
            return _query(relation, _COLUMNS, _COLUMNS, limit, cut), cut

        item = {"id": f"file:{path.name}", "name": path.name,
                "basis": f"Replay of the recorded Zeek log {path.name}. Not live.",
                "setup": None, "published": None, "roles": {}}
        source = cls(_engine, plan, path.name, item=item, speed=speed, limit=limit,
                     start=start, sensor_id=sensor_id, alerts=alerts,
                     tools=("zeek", "suricata") if eve else ("zeek",))
        if eve and not alerts:
            source.note = (f"{Path(eve).name} holds no usable Suricata alert, so no "
                           "flow will be marked.")
        return source

    @classmethod
    def from_lake(cls, cfg, dataset: str, method: str | None = None,
                  speed: float = 1.0, limit: int | None = None,
                  sensor_id: str = ID, start: float = 0.0) -> "ReplaySource":
        from talos.data.flows import FlowTable, feature_space_of

        _check(speed, limit, start)
        zone = "labelled" if method else "parquet"
        types = {**_COLUMNS, **(_LABELS if method else {})}
        try:
            lake = cfg.lake()
            globs = FlowTable(dataset=dataset, zone=zone, method=method,
                              feature_space=feature_space_of(cfg)).globs(cfg, lake)
            files = f"[{', '.join(map(_literal, globs))}]"
            relation = f"read_parquet({files}, union_by_name = true)"
            duck = _lake_engine(lake)
            try:
                present = {row[0] for row in
                           duck.sql(f"DESCRIBE SELECT * FROM {relation}")}
            finally:
                duck.con.close()
        except Exception as exc:
            first = (str(exc).strip().splitlines() or [type(exc).__name__])[0]
            raise ValueError(f"cannot replay dataset {dataset!r}: {first}") from exc
        required = _REQUIRED + (("label_class",) if method else ())
        missing = [c for c in required if c not in present]
        if missing:
            raise ValueError(f"cannot replay dataset {dataset!r}: the {zone} table "
                             f"has no column {', '.join(missing)}")

        def plan(con):
            cut = None
            if start:
                # Footer statistics; only a file written without them is scanned.
                stats = (f"SELECT {_ts('stats_min_value')} AS a, "
                         f"{_ts('stats_max_value')} AS b FROM parquet_metadata({files}) "
                         f"WHERE path_in_schema = 'ts'")
                if con.execute(f"SELECT count(*) FROM ({stats}) "
                               f"WHERE a IS NULL OR b IS NULL").fetchone()[0]:
                    stats = f"SELECT {_ts('ts')} AS a, {_ts('ts')} AS b FROM {relation}"
                cut = _cut(con, stats, start)
            return _query(relation, present, types, limit, cut), cut

        what = f"{dataset} ({zone}{f', {method}' if method else ''})"
        basis = f"Replay of recorded {dataset} connections from the lake. Not live."
        if method:
            basis += f" Labels come from the {method} method, not from Talos."
        item = {"id": f"lake:{dataset}", "name": dataset, "basis": basis,
                **_setup(dataset)}
        return cls(lambda: _lake_engine(cfg.lake()), plan, what, item=item,
                   speed=speed, limit=limit, start=start, sensor_id=sensor_id,
                   method=method)

    def describe(self) -> dict:
        """The playback Item of docs/web-client.md."""
        item = self._item
        return {**item, "kind": "replay", "phase": None, "sensors": [self.sensor_id],
                "speed": self.speed, "start": self.start,
                "setup": item["setup"] and dict(item["setup"]),
                "published": item["published"] and dict(item["published"]),
                "roles": dict(item["roles"])}

    # ------------------------------------------------------------------ run

    def _flow(self, row: dict):
        record = {k: v for k, v in row.items() if k in _COLUMNS and v is not None}
        flow = flow_from_zeek(record, self.sensor_id)
        if self.method and row.get("label_class") is not None:
            detail = ", ".join(f"{k}={row[k]}" for k in ("label_source", "label_quality")
                               if row.get(k) is not None)
            if row["label_class"] == "benign" and row.get("label_quality") == "uncertain":
                # The method could not tell: benign is only what it fills in by default.
                return replace(flow, verdict=Verdict("unscored", detail=(
                    f"The {self.method} labels leave this flow undecided ({detail}).")))
            flow = replace(flow, verdict=Verdict(
                "labelled", klass=row["label_class"], source=f"label:{self.method}",
                detail=detail or None, confidence=row.get("label_confidence")))
        return flow

    def _open(self, run: dict) -> None:
        """A connection of this run's own, spilling into a directory of its own:
        two DuckDB instances sharing one would overwrite each other's files."""
        engine = self._open_engine()
        run["con"], run["refresh"] = con, _ = engine.con, engine.refresh
        base = con.execute("SELECT current_setting('temp_directory')").fetchone()[0]
        base = base if base and Path(base).is_dir() else None
        run["spill"] = tempfile.mkdtemp(prefix="replay-", dir=base)
        con.execute(f"SET temp_directory = {_literal(run['spill'])}")
        con.execute(f"SET memory_limit = '{MEMORY_LIMIT}'")
        con.execute(f"SET threads = {THREADS}")

    def _execute(self, run: dict):
        run["refresh"]()
        con = run["con"]
        con.execute("SET TimeZone = 'UTC'")    # naive timestamps are UTC
        query, cut = self._plan(con)
        con.execute(query)
        return [d[0] for d in con.description], cut

    async def _call(self, run: dict, fn, *args):
        """One blocking DuckDB call off the loop; the only user of the connection.

        On cancellation the call is interrupted and waited out, so the caller
        may close the connection."""
        future = asyncio.get_running_loop().run_in_executor(None, fn, *args)
        try:
            return await asyncio.shield(future)
        except asyncio.CancelledError:
            while not future.done():
                if "con" in run:
                    run["con"].interrupt()      # or shutdown waits out a long sort
                try:
                    await asyncio.wait({future}, timeout=0.05)
                except asyncio.CancelledError:
                    pass
            future.exception()
            raise

    async def _events(self, run: dict):
        """(time, is_alert, item) in time order, alerts merged into the flows."""
        await self._call(run, self._open, run)
        names, cut = await self._call(run, self._execute, run)
        alerts = [a for a in self.alerts if cut is None or a.ts >= cut - ALERT_SLACK]
        i, last = 0, None
        while rows := await self._call(run, run["con"].fetchmany, BATCH):
            for values in rows:
                row = dict(zip(names, values))
                end = row["ts"] + (row.get("duration") or 0.0)
                while i < len(alerts) and alerts[i].ts <= end:
                    # A copy: the hub writes flow_id on it, and a rerun starts clean.
                    yield alerts[i].ts, True, replace(alerts[i])
                    i += 1
                try:
                    flow = self._flow(row)
                except ValueError:
                    self.skipped += 1
                    continue
                last = end
                yield end, False, flow
        for alert in alerts[i:]:
            # A limited replay must not raise alerts for traffic it never reached.
            if self.limit is None or (last is not None and alert.ts <= last + ALERT_SLACK):
                yield alert.ts, True, replace(alert)

    async def run(self, hub) -> None:
        loop = asyncio.get_running_loop()
        started = time.time()
        self.skipped = 0
        run: dict = {}      # this run's connection and spill directory

        def report(state: str, message: str) -> None:
            hub.update_sensor(Sensor(
                id=self.sensor_id, name=f"replay: {self.what}", kind="replay", host=None,
                interface=None, networks=[], tools=self.tools, state=state,
                started=started, last_seen=time.time(), flows_total=0,
                flows_per_s=0.0, alerts_total=0, capture_loss=None, message=message))

        playing = (f"Replaying {self.what} at {self.speed:g}x. A flow appears "
                   f"when its connection ended.")

        async def heartbeat():
            while True:
                report("up", playing)
                await asyncio.sleep(1)

        beat = asyncio.create_task(heartbeat())
        pending, count, previous, due = [], 0, None, 0.0
        raised = 0

        def flush():
            if pending:
                hub.add_flows(pending.copy())
                pending.clear()

        try:
            async with aclosing(self._events(run)) as events:
                async for at, is_alert, item in events:
                    now = loop.time()
                    if previous is None:
                        due = now
                    else:
                        due += min((at - previous) / self.speed, MAX_GAP)
                    previous = at
                    if due - now > 0.02:
                        flush()
                        await asyncio.sleep(due - now)
                    elif now - due > MAX_GAP:
                        due = now           # fell behind: keep pace from here
                    if is_alert:
                        flush()
                        hub.add_alert(item)
                        raised += 1
                        if not raised % ALERTS_PER_YIELD:
                            await asyncio.sleep(0)      # or a burst overflows every client's queue
                        continue
                    pending.append(item)
                    count += 1
                    if len(pending) >= BATCH:
                        flush()
                        await asyncio.sleep(0)
                flush()
        except (duckdb.Error, OSError, RuntimeError) as exc:
            first = (str(exc).strip().splitlines() or [type(exc).__name__])[0]
            message = f"replay of {self.what} failed: {first}"
            report("down", message)
            raise ValueError(message) from exc
        finally:
            beat.cancel()
            if "con" in run:
                run["con"].close()
            if "spill" in run:
                shutil.rmtree(run["spill"], ignore_errors=True)
        skipped = f", {self.skipped} unusable rows skipped" if self.skipped else ""
        report("down", f"Replay of {self.what} ended: {count} flows{skipped}.")
