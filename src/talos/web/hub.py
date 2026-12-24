"""Live state of the web client: aggregation, alert matching, subscribers.

Every method runs on the event loop thread, so nothing here locks.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import math
import time
import uuid
from collections import Counter, OrderedDict, deque
from dataclasses import replace
from functools import lru_cache

from talos.web.model import Alert, Flow, Host, Sensor, Verdict

QUEUE_SIZE = 256
MAX_BACKLOG = 20_000  # flows one slow client may leave waiting; events alone say nothing of size
BATCH_S = 0.1
STALE_S = 10.0
PENDING_S = 300.0
SLACK_S = 2.0  # clock slack between Zeek and Suricata
RATE_S = 5  # flows_per_s and bytes_per_s are averages over this many seconds
# Live rates only count flows that ended this recently: a log backlog read at startup is not traffic.
RECENT_S = 30.0
SKEW_S = 5.0  # a sensor clock slightly ahead of ours
# Caps on what would otherwise grow with whatever sources and traffic send.
MAX_SENSORS = 64
MAX_NETWORKS = 64  # per sensor
MAX_PROTOS = 16  # distinct by_proto keys; the rest are counted as "other"

log = logging.getLogger(__name__)

ENGINE = {
    "l1": {"state": "not_built", "note": "Layer 1 is not built. Talos does not score traffic."},
    "l2": {"state": "not_built", "note": "Layer 2 is not built. Talos does not classify traffic."},
}

# ipaddress.is_private also covers documentation ranges, which are not anyone's LAN.
_PRIVATE = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
    "::1/128", "fc00::/7", "fe80::/10")]

_address = lru_cache(maxsize=8192)(ipaddress.ip_address)


def _key(item: Flow | Alert) -> tuple:
    """Sensor plus direction-free 5-tuple; two sites may reuse the same private range.

    ICMP ports are type/code in Zeek and absent in EVE.
    """
    ports = item.proto != "icmp"
    a = (item.src, item.sport if ports and item.sport is not None else -1)
    b = (item.dst, item.dport if ports and item.dport is not None else -1)
    return (item.sensor, item.proto, *((a, b) if a <= b else (b, a)))


def _in_window(alert: Alert, flow: Flow) -> bool:
    return flow.ts - SLACK_S <= alert.ts <= flow.ts + (flow.duration or 0) + SLACK_S


def _verdict_key(verdict: Verdict) -> str:
    if verdict.status == "labelled":
        return "labelled_benign" if verdict.klass == "benign" else "labelled_attack"
    return verdict.status


def _flow_bytes(flow: Flow) -> int | None:
    measured = [n for n in (flow.orig_bytes, flow.resp_bytes) if n is not None]
    return sum(measured) if measured else None


class _Backlog(asyncio.Queue):
    """A subscriber's queue that knows how many flows it holds."""

    held = 0

    def _put(self, item):
        self.held += _flows_in(item)
        super()._put(item)

    def _get(self):
        item = super()._get()
        self.held -= _flows_in(item)
        return item


def _flows_in(item) -> int:
    return len(item[1].get("flows", ())) if item and item[1] else 0


class _Rate:
    def __init__(self):
        self._buckets = deque()  # [second, flows, bytes or None]

    def add(self, now: float, size: int | None):
        second = int(now)
        if not self._buckets or self._buckets[-1][0] != second:
            self._trim(second)
        if not self._buckets or self._buckets[-1][0] != second:
            self._buckets.append([second, 0, None])
        bucket = self._buckets[-1]
        bucket[1] += 1
        if size is not None:
            bucket[2] = (bucket[2] or 0) + size

    def _trim(self, second: int):
        # A clock stepped backwards would strand future buckets and stop all trimming.
        while self._buckets and self._buckets[-1][0] > second:
            self._buckets.pop()
        while self._buckets and self._buckets[0][0] <= second - RATE_S:
            self._buckets.popleft()

    def flows(self, now: float) -> float:
        self._trim(int(now))
        return sum(b[1] for b in self._buckets) / RATE_S

    def bytes(self, now: float) -> float | None:
        """0 when idle; None when there were flows but none had a byte count."""
        self._trim(int(now))
        sizes = [b[2] for b in self._buckets if b[2] is not None]
        if self._buckets and not sizes:
            return None
        return sum(sizes) / RATE_S


def _check(item: Flow | Alert):
    """Raise on anything the hub cannot hold, before any state is touched."""
    _address(item.src)
    _address(item.dst)
    if not math.isfinite(item.ts):
        raise ValueError("time")
    if not (type(item.id) is str and type(item.sensor) is str and type(item.proto) is str):
        raise TypeError("text")


def _check_flow(flow: Flow):
    _check(flow)
    if flow.duration is not None and not math.isfinite(flow.duration):
        raise ValueError("duration")
    for size in (flow.orig_bytes, flow.resp_bytes):
        if size is not None and not 0 <= size < 2**63:  # beyond that the rates overflow
            raise ValueError("bytes")
    if flow.verdict.status not in ("unscored", "alert", "labelled"):
        raise ValueError("verdict")


class _Counts:
    """What the hub counts per sensor."""

    def __init__(self):
        self.flows = 0
        self.alerts = 0
        self.rate = _Rate()


class Hub:
    def __init__(self, mode, max_flows=2000, max_hosts=400, max_alerts=500, clock=time.time):
        self.mode = mode
        self.max_flows = max_flows
        self.max_hosts = max_hosts
        self.max_alerts = max_alerts
        self.clock = clock

        self.playback: dict | None = None
        self._subscribers: list[asyncio.Queue] = []
        self._bad_count = 0
        self._clear()

    def _clear(self):
        """Every piece of state a reset drops."""
        self.epoch = uuid.uuid4().hex
        self._flows: OrderedDict[str, Flow] = OrderedDict()
        self._index: dict[tuple, list[str]] = {}  # 5-tuple -> flow ids
        self._hosts: OrderedDict[str, Host] = OrderedDict()  # least recently seen first
        self._seen_by: dict[str, str] = {}  # host ip -> sensor that first saw it
        self._alerts: OrderedDict[str, Alert] = OrderedDict()
        # Alerts waiting for their flow: Zeek logs a connection when it ends.
        self._pending: OrderedDict[str, tuple[float, Alert]] = OrderedDict()
        self._pending_index: dict[tuple, list[str]] = {}
        self._pending_ips: Counter = Counter()
        self._max_pending = self.max_alerts * 10  # a scan raises many alerts before any conn closes

        self._sensors: OrderedDict[str, Sensor] = OrderedDict()  # least recently updated first
        self._new_sensors = False   # a sensor or its networks changed and nobody was told yet
        self._networks: list[tuple] = []  # (network, sensor id), longest prefix first
        self._counts: OrderedDict[str, _Counts] = OrderedDict()  # per sensor

        self._rate = _Rate()
        self._flows_total = 0
        self._alerts_total = 0
        self._dropped = 0  # events thrown away because a client was too slow
        self._by_proto: Counter = Counter()
        self._by_verdict = Counter(unscored=0, alert=0, labelled_attack=0, labelled_benign=0)

        self._dirty_flows: dict[str, None] = {}
        self._dirty_hosts: dict[str, None] = {}

    def reset(self, mode: str | None = None, playback: dict | None = None,
              keep_sensors: bool = False):
        """Forget everything seen. Subscribers stay and get one `snapshot` in place of their backlog.

        keep_sensors keeps the sensors and their networks, with their counters at zero.
        """
        kept = self._sensors, self._networks
        self._clear()
        if keep_sensors:
            self._sensors, self._networks = kept
        if mode is not None:
            self.mode = mode
        self.playback = playback
        for queue in self._subscribers:
            while not queue.empty():
                queue.get_nowait()
        if self._subscribers:
            self._publish("snapshot", self.snapshot())

    def set_playback(self, playback: dict | None):
        self.playback = playback
        self._publish("playback", playback)

    def _bad(self, what: str, exc: Exception):
        """Count a rejected item. Never logs its contents, and a flood logs ever more rarely."""
        self._bad_count += 1
        if not self._bad_count & (self._bad_count - 1):  # 1st, 2nd, 4th, 8th ...
            log.warning("skipped unusable %s (%s); %d skipped so far",
                        what, type(exc).__name__, self._bad_count)

    def _counts_for(self, sensor_id: str) -> _Counts:
        counts = self._counts.get(sensor_id)
        if counts is None:
            # Flows may arrive before their sensor; registered sensors are never the ones dropped.
            if len(self._counts) >= 2 * MAX_SENSORS:
                del self._counts[next(i for i in self._counts if i not in self._sensors)]
            counts = self._counts[sensor_id] = _Counts()
        return counts

    # -- ingest -----------------------------------------------------------

    def add_flows(self, flows: list[Flow]):
        now = self.clock()
        self._expire(now)
        for flow in flows:
            try:
                _check_flow(flow)
                self._add_flow(flow, _key(flow), now)  # an unusable port fails in _key
            except Exception as exc:  # one bad item must not stop the rest
                self._bad("flow", exc)

    def _add_flow(self, flow: Flow, key: tuple, now: float):
        old = self._flows.get(flow.id)
        if old is not None:  # same id = replace, never counted twice
            if flow.verdict.status == "unscored":
                flow.verdict = old.verdict
            self._unindex(old)
            self._by_verdict[_verdict_key(old.verdict)] -= 1
            self._by_verdict[_verdict_key(flow.verdict)] += 1
        else:
            size = _flow_bytes(flow)
            self._flows_total += 1
            proto = flow.proto  # from traffic, so the set of keys is capped
            if proto not in self._by_proto and (
                    len(self._by_proto) >= MAX_PROTOS or len(proto) > 16):
                proto = "other"
            self._by_proto[proto] += 1
            self._by_verdict[_verdict_key(flow.verdict)] += 1
            counts = self._counts_for(flow.sensor)
            counts.flows += 1
            # replay and demo timestamps are old by design, so they rate by arrival
            end = flow.ts + (flow.duration or 0)
            if self.mode != "live" or now - RECENT_S <= end <= now + SKEW_S:
                self._rate.add(now, size)
                counts.rate.add(now, size)
            for ip in {flow.src: None, flow.dst: None}:
                self._touch_host(ip, flow, size)

        self._flows[flow.id] = flow
        self._index.setdefault(key, []).append(flow.id)
        self._dirty_flows[flow.id] = None

        for alert_id in list(self._pending_index.get(key, ())):
            alert = self._pending[alert_id][1]
            if _in_window(alert, flow):
                self._unpend(alert_id)
                self._match(alert, flow)
                if alert_id in self._alerts:
                    self._publish("alert", alert.to_dict())  # now carries flow_id

        while len(self._flows) > self.max_flows:
            flow_id, evicted = self._flows.popitem(last=False)
            self._unindex(evicted, flow_id)
            self._dirty_flows.pop(flow_id, None)

    def _unindex(self, flow: Flow, flow_id: str | None = None):
        key = _key(flow)
        ids = self._index[key]
        ids.remove(flow_id or flow.id)
        if not ids:
            del self._index[key]

    def _touch_host(self, ip: str, flow: Flow, size: int | None):
        host = self._hosts.get(ip)
        if host is None:
            self._seen_by[ip] = flow.sensor
            internal, sensor = self._locate(ip)
            host = self._hosts[ip] = Host(ip, internal, sensor, alerts=self._pending_ips[ip],
                                          first_seen=flow.ts, last_seen=flow.ts)
        else:
            self._hosts.move_to_end(ip)
            seen = self._seen_by[ip]
            if flow.sensor != seen and (self._undeclared(seen) or self._undeclared(flow.sensor)):
                host.shared = True
        host.flows += 1
        if size is not None:
            host.bytes = (host.bytes or 0) + size
        host.first_seen = min(host.first_seen, flow.ts)
        host.last_seen = max(host.last_seen, flow.ts)
        self._dirty_hosts[ip] = None
        while len(self._hosts) > self.max_hosts:
            evicted, _ = self._hosts.popitem(last=False)
            del self._seen_by[evicted]
            self._dirty_hosts.pop(evicted, None)

    def _undeclared(self, sensor_id: str) -> bool:
        """A known sensor that declares no networks, which a replay never does."""
        sensor = self._sensors.get(sensor_id)
        return sensor is not None and not sensor.networks

    def _locate(self, ip: str) -> tuple[bool, str | None]:
        """(internal, sensor id that watches the address).

        Internal with no sensor means a private network no sensor covers: it was
        only seen because it talked to one that is.
        """
        address = _address(ip)
        seen = self._seen_by.get(ip)
        found = [sensor for network, sensor in self._networks if address in network]
        private = any(address in n for n in _PRIVATE)
        # A sensor that declares no networks is a replay. Its hosts are its own, even where
        # another sensor (a simulation in the same mix) uses the same private range.
        declares = any(sensor == seen for _, sensor in self._networks)
        if private and seen is not None and not declares:
            return True, seen
        if found:
            return True, seen if seen in found else found[0]
        if not private:
            return False, None
        # Link-local never crosses a router, so whoever saw it is on its segment.
        return True, seen if address.is_link_local else None

    def add_alert(self, alert: Alert):
        now = self.clock()
        self._expire(now)
        try:
            _check(alert)
            if not (alert.severity is None or type(alert.severity) is int):
                raise TypeError("severity")
            key = _key(alert)
        except Exception as exc:
            self._bad("alert", exc)
            return
        if alert.id in self._alerts or alert.id in self._pending:
            return
        self._alerts_total += 1
        self._counts_for(alert.sensor).alerts += 1
        self._alerts[alert.id] = alert
        while len(self._alerts) > self.max_alerts:
            self._alerts.popitem(last=False)
        for ip in {alert.src: None, alert.dst: None}:
            host = self._hosts.get(ip)
            if host is not None:
                host.alerts += 1
                self._hosts.move_to_end(ip)
                self._dirty_hosts[ip] = None

        candidates = [f for f in map(self._flows.__getitem__, self._index.get(key, ()))
                      if _in_window(alert, f)]
        if candidates:
            # Port reuse can leave two flows in the window: take the nearest in time.
            self._match(alert, min(candidates, key=lambda f: (
                max(f.ts - alert.ts, alert.ts - f.ts - (f.duration or 0), 0),
                abs(alert.ts - f.ts))))
        else:
            self._pending[alert.id] = (now, alert)
            self._pending_index.setdefault(key, []).append(alert.id)
            self._pending_ips.update({alert.src, alert.dst})
            while len(self._pending) > self._max_pending:
                self._unpend(next(iter(self._pending)))
        self._publish("alert", alert.to_dict())

    def _match(self, alert: Alert, flow: Flow):
        alert.flow_id = flow.id
        current = flow.verdict
        # Several alerts on one flow: keep the most severe (Suricata 1 is highest).
        if current.status == "alert" and (current.severity or 256) <= (alert.severity or 256):
            return
        self._by_verdict[_verdict_key(current)] -= 1
        self._by_verdict["alert"] += 1
        flow.verdict = Verdict("alert", klass=alert.category, source=alert.source,
                               detail=alert.signature, severity=alert.severity)
        self._dirty_flows[flow.id] = None

    def _unpend(self, alert_id: str):
        _, alert = self._pending.pop(alert_id)
        key = _key(alert)
        ids = self._pending_index[key]
        ids.remove(alert_id)
        if not ids:
            del self._pending_index[key]
        for ip in {alert.src, alert.dst}:
            self._pending_ips[ip] -= 1
            if not self._pending_ips[ip]:
                del self._pending_ips[ip]

    def _expire(self, now: float):
        while self._pending:
            alert_id, (received, _) = next(iter(self._pending.items()))
            if now - received <= PENDING_S:
                return
            self._unpend(alert_id)

    def update_sensor(self, sensor: Sensor):
        try:
            if type(sensor.id) is not str or not (
                    sensor.last_seen is None or math.isfinite(sensor.last_seen)):
                raise ValueError("sensor")
            sensor = replace(sensor, networks=list(sensor.networks)[:MAX_NETWORKS],
                             tools=list(sensor.tools))
        except Exception as exc:
            self._bad("sensor", exc)
            return
        previous = self._sensors.get(sensor.id)
        self._sensors[sensor.id] = sensor
        self._sensors.move_to_end(sensor.id)
        changed = previous is None or previous.networks != sensor.networks
        while len(self._sensors) > MAX_SENSORS:
            gone, _ = self._sensors.popitem(last=False)
            self._counts.pop(gone, None)
            changed = True
        if not changed:
            return
        self._new_sensors = True
        networks = []
        for item in self._sensors.values():
            for text in item.networks:
                try:
                    networks.append((ipaddress.ip_network(text, strict=False), item.id))
                except (TypeError, ValueError):
                    pass  # a bad entry in sensor.json must not stop ingest
        networks.sort(key=lambda n: -n[0].prefixlen)
        if networks == self._networks:
            return
        self._networks = networks
        for ip, host in self._hosts.items():
            located = self._locate(ip)
            if located != (host.internal, host.sensor):
                host.internal, host.sensor = located
                self._dirty_hosts[ip] = None

    # -- output -----------------------------------------------------------

    def _sensor_dicts(self, now: float) -> list[dict]:
        out = []
        # by id: the dict's own order is by last heartbeat, and the page would shuffle its cards
        for sensor in sorted(self._sensors.values(), key=lambda s: s.id):
            state = sensor.state
            if state == "up" and (sensor.last_seen is None or now - sensor.last_seen >= STALE_S):
                state = "stale"
            counts = self._counts.get(sensor.id)
            out.append(replace(
                sensor, state=state,
                flows_total=counts.flows if counts else 0,
                flows_per_s=counts.rate.flows(now) if counts else 0.0,
                alerts_total=counts.alerts if counts else 0,
            ).to_dict())
        return out

    def _stats(self, now: float) -> dict:
        return {
            "flows_total": self._flows_total,
            "flows_per_s": self._rate.flows(now),
            "bytes_per_s": self._rate.bytes(now),
            "alerts_total": self._alerts_total,
            "hosts": len(self._hosts),
            "dropped": self._dropped,
            "by_proto": dict(self._by_proto),
            "by_verdict": dict(self._by_verdict),
        }

    def snapshot(self) -> dict:
        now = self.clock()
        self._expire(now)
        return {
            "v": 1,
            "mode": self.mode,
            "epoch": self.epoch,
            "playback": self.playback,
            "now": now,
            "sensors": self._sensor_dicts(now),
            "hosts": [h.to_dict() for h in self._hosts.values()],
            "flows": [f.to_dict() for f in self._flows.values()],
            "alerts": [a.to_dict() for a in self._alerts.values()],
            "stats": self._stats(now),
            "engine": {layer: dict(info) for layer, info in ENGINE.items()},
        }

    def subscribe(self) -> asyncio.Queue:
        queue = _Backlog(QUEUE_SIZE)
        self._subscribers.append(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue):
        if queue in self._subscribers:
            self._subscribers.remove(queue)

    def _publish(self, event: str, data: dict):
        for queue in self._subscribers:
            try:
                if queue.held and queue.held + _flows_in((event, data)) > MAX_BACKLOG:
                    raise asyncio.QueueFull
                queue.put_nowait((event, data))
            except asyncio.QueueFull:
                # Throw the backlog away; the client reloads the snapshot.
                self._dropped += queue.qsize() + 1
                while not queue.empty():
                    queue.get_nowait()
                queue.put_nowait(("resync", {}))

    def _flush_flows(self):
        flows, hosts = self._dirty_flows, self._dirty_hosts
        if not (flows or hosts):
            return
        # Taken before serialising: a batch that fails is not retried for ever.
        self._dirty_flows, self._dirty_hosts = {}, {}
        if self._subscribers:
            if self._new_sensors:       # a page places hosts by their sensor: tell it first
                self._publish_sensors(self.clock())
            self._publish("flows", {
                "flows": [self._flows[i].to_dict() for i in flows],
                # least recently seen first, as they are held: the page drops them in this order
                "hosts": [h.to_dict() for ip, h in self._hosts.items() if ip in hosts],
            })

    def _publish_sensors(self, now: float):
        self._new_sensors = False
        self._publish("sensors", {"sensors": self._sensor_dicts(now)})

    async def run(self):
        """Batch changed flows every 100 ms; sensors and stats every second."""
        loop = asyncio.get_running_loop()
        next_tick = loop.time() + 1.0
        while True:
            await asyncio.sleep(BATCH_S)
            try:
                self._flush_flows()
                if loop.time() >= next_tick:
                    next_tick = loop.time() + 1.0
                    now = self.clock()
                    self._expire(now)
                    self._publish_sensors(now)
                    self._publish("stats", self._stats(now))
            except Exception as exc:  # the page must keep updating
                self._bad("update", exc)
