"""Dataclasses of the web client and their JSON shape (docs/web-client.md)."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
from dataclasses import dataclass, field, fields
from datetime import datetime, timezone
from functools import lru_cache


# Caps on untrusted strings and numbers: the hub and the address cache keep what gets through.
MAX_TEXT = 512
MAX_UID = 128
MAX_ADDRESS = 64  # a full IPv6 address with a zone name fits; a zone can be any length
_ZONE = re.compile(r"[A-Za-z0-9_.-]{1,15}")
MAX_COUNT = 2**63 - 1  # larger ints overflow the float maths of rates


def _finite(value):
    return None if isinstance(value, float) and not math.isfinite(value) else value


def _plain(obj) -> dict:
    """Shallow JSON dict of a dataclass (``asdict`` deep-copies, too slow per batch)."""
    out = {}
    for name in _names(type(obj)):
        value = getattr(obj, name)
        if isinstance(value, Verdict):
            value = _plain(value)
        elif isinstance(value, list):
            value = list(value)
        out[name] = _finite(value)
    return out


@lru_cache(maxsize=None)
def _names(cls) -> tuple[str, ...]:
    return tuple(f.name for f in fields(cls))


class _Json:
    def to_dict(self) -> dict:
        return _plain(self)


@dataclass
class Verdict(_Json):
    status: str  # unscored | alert | labelled
    klass: str | None = None
    source: str | None = None
    detail: str | None = None
    confidence: float | None = None
    severity: int | None = None


@dataclass
class Flow(_Json):
    id: str
    ts: float
    sensor: str
    src: str
    sport: int | None
    dst: str
    dport: int | None
    proto: str
    service: str | None
    duration: float | None
    orig_bytes: int | None
    resp_bytes: int | None
    orig_pkts: int | None
    resp_pkts: int | None
    state: str | None
    verdict: Verdict = field(default_factory=lambda: Verdict("unscored"))


@dataclass
class Alert(_Json):
    id: str
    ts: float
    sensor: str
    src: str
    sport: int | None
    dst: str
    dport: int | None
    proto: str
    signature: str | None
    category: str | None
    severity: int | None
    source: str
    flow_id: str | None = None


@dataclass
class Sensor(_Json):
    id: str
    name: str
    kind: str  # zeek | replay | demo
    host: str | None = None
    interface: str | None = None
    networks: list[str] = field(default_factory=list)
    tools: list[str] = field(default_factory=list)
    state: str = "down"  # up | stale | down
    started: float | None = None
    last_seen: float | None = None
    flows_total: int = 0
    flows_per_s: float = 0.0
    alerts_total: int = 0
    capture_loss: float | None = None
    message: str | None = None


@dataclass
class Host(_Json):
    ip: str
    internal: bool
    sensor: str | None
    flows: int = 0
    bytes: int | None = None
    alerts: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0
    shared: bool = False    # seen by several sensors, one a replay: maybe several machines


# -- parsing of untrusted log records ---------------------------------------


def _number(value) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if math.isfinite(number) and number >= 0 else None


def _count(value) -> int | None:
    if type(value) is not int:  # ints stay exact above 2**53, unlike a trip through float
        number = _number(value)
        value = None if number is None else int(number)
    return value if value is not None and 0 <= value <= MAX_COUNT else None


def _port(value) -> int | None:
    port = _count(value)
    return port if port is not None and port <= 65535 else None


def _text(value) -> str | None:
    return value[:MAX_TEXT] if isinstance(value, str) and value not in ("", "-") else None


def _timestamp(value) -> float:
    if isinstance(value, str):
        number = _number(value)
        if number is not None:
            return number
        # Python 3.10 fromisoformat takes neither "Z", "+0000" nor odd fraction widths.
        text = re.sub(r"[Zz]$", "+00:00", value.strip())
        text = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", text)
        text = re.sub(r"\.(\d+)", lambda m: "." + m[1][:6].ljust(6, "0"), text)
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:  # its message quotes the input, which must not reach a log
            raise ValueError("unusable timestamp") from None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        value = parsed.timestamp()
    number = _number(value)
    if number is None:
        raise ValueError("unusable timestamp")
    return number


@lru_cache(maxsize=8192)
def _canonical_ip(value: str) -> str:
    return ipaddress.ip_address(value).compressed


def _ip(value) -> str:
    # One spelling per address: Zeek compresses IPv6, Suricata expands it.
    if not isinstance(value, str) or len(value) > MAX_ADDRESS:
        raise ValueError("unusable address")
    # Python takes any text after the % as a zone; an interface name is all it can be.
    if "%" in value and not _ZONE.fullmatch(value.partition("%")[2]):
        raise ValueError("unusable address")
    try:
        return _canonical_ip(value)
    except ValueError:
        raise ValueError("unusable address") from None


def _proto(value) -> str:
    if not _text(value):
        raise ValueError("unusable protocol")
    proto = _text(value).lower()
    return "icmp" if proto in ("icmp6", "icmpv6", "ipv6-icmp") else proto


def flow_from_zeek(record: dict, sensor_id: str) -> Flow:
    """One conn.log record; ValueError if it lacks uid, ts, addresses or proto."""
    uid = _text(record.get("uid")) if isinstance(record, dict) else None
    if not uid or len(uid) > MAX_UID:  # truncating could merge two connections
        raise ValueError("conn record without a usable uid")
    get = record.get
    return Flow(
        id=f"{sensor_id}:{uid}",
        ts=_timestamp(get("ts")),
        sensor=sensor_id,
        src=_ip(get("id.orig_h")),
        sport=_port(get("id.orig_p")),
        dst=_ip(get("id.resp_h")),
        dport=_port(get("id.resp_p")),
        proto=_proto(get("proto")),
        service=_text(get("service")),
        duration=_number(get("duration")),
        orig_bytes=_count(get("orig_bytes")),
        resp_bytes=_count(get("resp_bytes")),
        orig_pkts=_count(get("orig_pkts")),
        resp_pkts=_count(get("resp_pkts")),
        state=_text(get("conn_state")),
    )


def alert_from_eve(record: dict, sensor_id: str) -> Alert | None:
    """A Suricata EVE line; None if not an alert, ValueError if it is an unusable one."""
    if not isinstance(record, dict) or record.get("event_type") != "alert":
        return None
    alert = record.get("alert")
    if not isinstance(alert, dict):
        raise ValueError("alert event without an alert object")
    ts = _timestamp(record.get("timestamp"))
    src, dst = _ip(record.get("src_ip")), _ip(record.get("dest_ip"))
    sport, dport = _port(record.get("src_port")), _port(record.get("dest_port"))
    proto = _proto(record.get("proto"))
    # Content-derived so a re-read line replaces itself instead of counting twice.
    identity = json.dumps([ts, src, sport, dst, dport, proto, alert.get("signature_id"),
                           alert.get("signature"), record.get("flow_id"),
                           record.get("tx_id"), record.get("pcap_cnt")])
    return Alert(
        id=f"{sensor_id}:{hashlib.blake2b(identity.encode(), digest_size=8).hexdigest()}",
        ts=ts,
        sensor=sensor_id,
        src=src,
        sport=sport,
        dst=dst,
        dport=dport,
        proto=proto,
        signature=_text(alert.get("signature")),
        category=_text(alert.get("category")),
        severity=_count(alert.get("severity")),
        source="suricata",
    )
