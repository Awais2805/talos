"""The emulator's `schedule_<run>.json`, read strictly.

The format is what `netemDocker/ctl/scripts/run_scenario.py` writes. Times are
epoch seconds taken on the capture host, so unlike a published CIC schedule
there is no UTC offset to guess.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
from dataclasses import dataclass

from talos.data.labelling.base import LabellingError

#: A run's capture and schedule share this timestamp.
CAPTURE = re.compile(r"run_(\d{8}_\d{6})")

#: Seconds added to both ends of a window. The orchestrator takes the start
#: before `docker exec` launches the tool and the end after it returns, so the
#: packets are already inside; this only absorbs clock granularity. Bouts are
#: 45 s or more apart, so it cannot merge two of them.
TOLERANCE = 1.0


def schedule_name(run: str) -> str:
    return f"schedule_{run}.json"


@dataclass(frozen=True)
class Attack:
    family: str
    victim: str
    start: float
    end: float


@dataclass(frozen=True)
class Schedule:
    run: str
    attacker: str
    attacks: tuple[Attack, ...]

    @property
    def span(self) -> tuple[float, float]:
        return (min(a.start for a in self.attacks), max(a.end for a in self.attacks))


def _ip(value) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{value!r} is not an address")
    ipaddress.ip_address(value)
    return value


def _epoch(value) -> float:
    if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
        raise ValueError(f"{value!r} is not an epoch time")
    return float(value)


def parse_schedule(text: str, run: str) -> Schedule:
    """The schedule of `run`, or a LabellingError saying what is wrong with it."""
    try:
        doc = json.loads(text)
        if doc["run_ts"] != run:
            raise ValueError(f"run_ts is {doc['run_ts']!r}")
        attacker = _ip(doc["attacker_ip"])
        attacks = []
        for w in doc["attack_windows"]:
            if _ip(w["src_ip"]) != attacker:
                raise ValueError(f"a window's src_ip {w['src_ip']} is not the attacker")
            attack = Attack(str(w["family"]), _ip(w["dst_ip"]),
                            _epoch(w["start_epoch"]), _epoch(w["end_epoch"]))
            if attack.end <= attack.start:
                raise ValueError(f"a {attack.family} window ends before it starts")
            attacks.append(attack)
        if not attacks:
            raise ValueError("no attack windows")
    except (ValueError, KeyError, TypeError) as exc:
        what = f"no key {exc}" if isinstance(exc, KeyError) else str(exc)
        raise LabellingError(f"{schedule_name(run)}: {what}") from None
    return Schedule(run, attacker, tuple(attacks))
