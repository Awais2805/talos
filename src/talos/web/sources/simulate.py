"""Simulated traffic from a scenario and a setup. None of it was observed on any network.

Time advances in fixed ticks from the first `step`, so the output depends only
on the seed and the injected clock, not on how often the loop woke up.

A setup is exact: every attacker, victim and benign user it asks for shows up in
flows (attackers within one cycle of the phases), and no other host has a role.
External services (web sites, resolvers) are extra.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import math
import random
import re
import time
from dataclasses import dataclass, field

from talos.web.model import Alert, Flow, Sensor, Verdict

log = logging.getLogger(__name__)

TICK = 0.1
MAX_CATCH_UP = 50                   # ticks; after a suspend, skip instead of flooding
FIRST, RUN, PAUSE = 30, 120, 40     # ticks: first attack, its length, the gap after it
STALE_EVERY, STALE_AT, STALE_FOR = 60.0, 30.0, 15.0
ALERT_SHARE = 0.1
MAX_ATTACK_RATE = 40
SOURCE = "label:simulation"


@dataclass(frozen=True)
class Phase:
    name: str
    klass: str              # a taxonomy class
    inside: bool = False    # run by a victim against its own network


@dataclass(frozen=True)
class Scenario:
    id: str
    name: str
    group: str                          # simulation | setup
    about: str
    phases: tuple[Phase, ...]
    attackers: int                      # the four defaults of a Setup
    victims: int
    benign: int
    rate: float
    two: bool = False                   # separate user and server networks and sensors
    outage: bool = False                # the server sensor goes quiet now and then
    basis: str = "SIMULATED traffic on a made-up network. Nothing here was observed."
    attacker_ips: tuple[str, ...] = ()  # addresses a manifest names, in schedule order
    victim_ips: tuple[str, ...] = ()
    named: dict = field(default_factory=dict)  # phase name -> (attacker ips, victim ips)
    published: dict | None = None


@dataclass(frozen=True)
class Setup:
    attackers: int
    victims: int
    benign: int
    rate: float
    attack: str | None = None   # one phase name, or None = all in order


LIMITS = {"attackers": (0, 60), "victims": (1, 40), "benign": (0, 150), "rate": (1, 100)}


def _made_up(id, name, about, phases, attackers, victims, benign, rate, **extra):
    return Scenario(id, f"{name}, simulated", "simulation", about,
                    tuple(Phase(*p) for p in phases), attackers, victims, benign, rate, **extra)


_SCAN = ("PortScan", "portscan")
_SSH = ("SSH brute force", "brute_force")
_FTP = ("FTP brute force", "brute_force")

SCENARIOS: dict[str, Scenario] = {s.id: s for s in (
    _made_up("office", "Office", "Users and servers, with a port scan and password guessing.",
             [_SCAN, _SSH], 2, 6, 20, 25, two=True),
    _made_up("ddos", "DDoS", "Many attackers flood a few servers, one vector after another.",
             [("NTP", "ddos"), ("DNS", "ddos"), ("SYN", "ddos"), ("HTTP flood", "ddos")],
             30, 2, 15, 20),
    _made_up("scan", "Port scanning", "Attackers sweep the ports of several servers.",
             [_SCAN], 2, 10, 12, 15),
    _made_up("bruteforce", "Brute force", "Repeated SSH and FTP logins.",
             [_SSH, _FTP], 3, 4, 12, 15),
    _made_up("botnet", "Botnet", "Infected machines beacon to their controller.",
             [("Bot beacons", "botnet")], 1, 8, 15, 15),
    _made_up("web", "Web attacks", "Login guessing, XSS and SQL injection on web servers.",
             [("Web brute force", "web_attack"), ("XSS", "web_attack"),
              ("SQL injection", "web_attack")], 2, 3, 15, 20, two=True),
    _made_up("insider", "Infiltration", "A server fetches a payload, then scans its own network.",
             [("Infiltration", "infiltration"), ("Internal scan", "portscan", True)],
             1, 5, 20, 20, two=True),
    _made_up("calm", "Calm network", "Ordinary traffic only, unless you add attackers.",
             [_SCAN], 0, 6, 20, 20),
    _made_up("outage", "Sensor outage", "The server sensor stops reporting for 15 s every minute.",
             [_SCAN, _SSH], 2, 6, 12, 20, two=True, outage=True),
)}


def _published(page, attackers, victims, benign) -> dict:
    return {"attackers": attackers, "victims": victims, "benign": benign,
            "source": f"https://www.unb.ca/cic/datasets/{page}.html"}


PUBLISHED: dict[str, dict] = {
    "cic-ids-2017": _published("ids-2017", "4 machines (1 Kali, 3 Windows)",
                               "8 named in the schedule", "25 profiled"),
    "cic-ids-2018": _published("ids-2018", "50 machines, 17 named in the schedule",
                               "420 machines and 30 servers, 14 named in the schedule", None),
    "cic-ddos-2019": _published("ddos-2019", None, "2 named in the schedule (1 web server per day)", "25 profiled"),
}

# name, default (attackers, victims, benign), what is ours rather than published
_DATASETS = {
    "cic-ids-2017": ("CIC-IDS 2017", (4, 8, 25), ""),
    "cic-ids-2018": ("CIC-IDS 2018", (17, 14, 60),
                     "Scaled down: the published testbed had 420 machines and 30 servers; "
                     "our default is 60 benign users."),
    "cic-ddos-2019": ("CIC-DDoS 2019", (20, 2, 25),
                      "The number of attackers is not published: our default is 20, "
                      "at invented documentation addresses."),
}


def _limit(key: str, value: int) -> int:
    low, high = LIMITS[key]
    return min(max(value, low), high)


def _from_manifest(dataset: str, manifest) -> Scenario:
    phases: list[Phase] = []
    named: dict[str, tuple[dict, dict]] = {}
    attackers: dict[str, None] = {}     # dicts as ordered sets
    victims: dict[str, None] = {}

    def split(ips) -> tuple[list[str], list[str]]:
        """(private, public). A NATed machine is listed with one address of each."""
        addresses = sorted(map(ipaddress.ip_address, ips or ()), key=lambda a: (a.version, int(a)))
        return ([a.compressed for a in addresses if a.is_private],
                [a.compressed for a in addresses if not a.is_private])

    rules = sorted(manifest.rules, key=lambda r: r.t0)
    for rule in rules:
        victims.update(dict.fromkeys(split(rule.victims)[0]))
    for rule in rules:
        inner, public = split(rule.attackers)
        targets = split(rule.victims)[0]
        # an infected victim that goes on to attack: no public address among the attackers
        inside = not public and any(ip in victims for ip in inner)
        attackers.update(dict.fromkeys(public))
        hosts = named.setdefault(rule.name, ({}, {}))
        hosts[0].update(dict.fromkeys(public))
        hosts[1].update(dict.fromkeys([ip for ip in inner if ip in victims] if inside
                                      else targets))
        if not phases or phases[-1].name != rule.name:
            phases.append(Phase(rule.name, rule.canonical, inside))
    if not phases:
        raise ValueError("no attacks")

    title, counts, ours = _DATASETS.get(dataset, (
        dataset, (len(attackers) or 4, len(victims) or 4, 25), ""))
    basis = (f"SIMULATED traffic, not the {title} capture. Attack names, order and the named "
             "addresses come from the attack manifest; benign users and any further "
             "addresses are invented.")
    return Scenario(
        f"setup:{dataset}", f"{title} setup, simulated", "setup",
        f"The {title} attack schedule, played as simulated traffic.",
        tuple(phases), _limit("attackers", counts[0]), _limit("victims", counts[1]),
        _limit("benign", counts[2]), 25, two=True, basis=f"{basis} {ours}".strip(),
        attacker_ips=tuple(attackers), victim_ips=tuple(victims),
        named={name: (tuple(a), tuple(v)) for name, (a, v) in named.items()},
        published=PUBLISHED.get(dataset))


def dataset_scenarios() -> dict[str, Scenario]:
    """One simulated setup per attack manifest, the user's own included."""
    try:
        from talos.data.labelling.schedule.manifest import MANIFESTS, ManifestLoader

        names, loader = MANIFESTS.names(), ManifestLoader()
    except Exception as exc:        # no manifests must not take the simulations with it
        log.warning("dataset setups are not available: %s", exc)
        return {}
    out = {}
    for dataset in names:
        try:
            out[f"setup:{dataset}"] = _from_manifest(dataset, loader.load(dataset))
        except Exception as exc:    # a user's own broken manifest
            log.warning("skipping the attack manifest for %s: %s", dataset, exc)
    return out


# weight, service, proto, port, peer (ext | victim), median sent, median received, median seconds
_USER_MIX = [
    (35, "ssl", "tcp", 443, "ext", 1_500, 20_000, 2.0),
    (6, "http", "tcp", 80, "ext", 500, 8_000, 0.5),
    (20, "dns", "udp", 53, "victim", 60, 140, 0.02),
    (10, "ssl", "tcp", 443, "victim", 900, 30_000, 1.0),
    (6, "smb", "tcp", 445, "victim", 8_000, 40_000, 5.0),
    (5, "krb_tcp", "tcp", 88, "victim", 1_400, 1_500, 0.05),
    (4, "ssl", "tcp", 993, "victim", 800, 6_000, 8.0),
    (3, "smtp", "tcp", 25, "victim", 12_000, 400, 1.5),
    (2, "ssh", "tcp", 22, "victim", 4_000, 6_000, 30.0),
    (2, None, "icmp", 0, "victim", 64, 64, 1.0),
]
_SERVER_MIX = [
    (6, "dns", "udp", 53, "ext", 60, 180, 0.05),
    (3, "ntp", "udp", 123, "ext", 48, 48, 0.03),
    (3, "ssl", "tcp", 443, "ext", 1_200, 60_000, 1.0),
    (6, "postgresql", "tcp", 5432, "victim", 700, 4_000, 0.1),
]

_REFLECTORS = {"NTP": 123, "DNS": 53, "LDAP": 389, "MSSQL": 1434, "NETBIOS": 137,
               "SNMP": 161, "SSDP": 1900, "TFTP": 69, "PORTMAP": 111}
_SCAN_PORTS = (21, 22, 23, 25, 80, 135, 139, 443, 445, 1433, 3306, 3389, 5432, 8080)
# class -> (attack flows per second, more per attacker)
_ATTACK_RATE = {"portscan": (15, 1), "brute_force": (6, .5), "dos": (20, 0), "ddos": (12, 1.5),
                "web_attack": (6, .5), "botnet": (6, .5), "infiltration": (12, 1),
                "heartbleed": (6, .2)}
_SEVERITY = {"portscan": 2}


def _check(scenario: Scenario, setup: Setup) -> None:
    for key, (low, high) in LIMITS.items():
        value = getattr(setup, key)
        kinds = (int, float) if key == "rate" else int
        if isinstance(value, bool) or not isinstance(value, kinds) or not low <= value <= high:
            noun = "a number" if key == "rate" else "a whole number"
            raise ValueError(f"{key} must be {noun} from {low} to {high}")
    if setup.attack is not None and setup.attack not in [p.name for p in scenario.phases]:
        raise ValueError(f"{scenario.id} has no attack called {str(setup.attack)[:60]!r}")


class Simulation:
    mode = "demo"

    def __init__(self, scenario: Scenario, setup: Setup, seed: int = 7, lane: int = 0,
                 phases=None, clock=time.time):
        """`phases` (names or Phases) picks and orders the scenario's attacks."""
        _check(scenario, setup)
        if lane not in (0, 1, 2, 3):
            raise ValueError("lane must be 0, 1, 2 or 3")
        self.scenario, self.setup, self.lane, self.clock = scenario, setup, lane, clock
        self.rng = random.Random(seed)

        chosen = scenario.phases
        if phases is not None:
            by_name = {p.name: p for p in scenario.phases}
            names = [p.name if isinstance(p, Phase) else p for p in phases]
            unknown = [n for n in names if n not in by_name]
            if unknown:
                raise ValueError(f"{scenario.id} has no attack called {str(unknown[0])[:60]!r}")
            chosen = [by_name[n] for n in names]
        if setup.attack is not None:
            chosen = [next(p for p in scenario.phases if p.name == setup.attack)]
        self.phases = tuple(chosen) if setup.attackers else ()

        self._addresses()
        self._crews()
        self.roster = self.victims + self.users     # everyone inside speaks at least once
        self.rng.shuffle(self.roster)

        self.start: float | None = None
        self.tick = self.flows = self.alerts = 0
        self.phase: str | None = None
        self.alerted_run = -1
        self.seen: dict[str, float] = {}

    # -- who is where -----------------------------------------------------

    def _addresses(self) -> None:
        scenario, setup, lane = self.scenario, self.setup, self.lane
        external = lane * 60 + 1    # 60 per lane in each documentation /24
        self.services = [f"192.0.2.{external + i}" for i in range(12)]

        def take(named, wanted, invented):
            have = list(named[:wanted])
            for ip in invented:
                if len(have) >= wanted:
                    break
                if ip not in named:
                    have.append(ip)
            return have

        self.attackers = take(scenario.attacker_ips, setup.attackers,
                              (f"203.0.113.{external + i}" for i in range(80)))
        if scenario.group == "setup":
            users_net = f"10.{200 + lane}.0"
            # the /24s the manifest's private victims live in
            prefixes = list(dict.fromkeys(ip.rsplit(".", 1)[0] for ip in scenario.victim_ips
                                          if "." in ip)) or [f"10.{20 + 40 * lane}.0"]
            victim_nets = [f"{p}.0/24" for p in prefixes]
            invented = (f"{prefixes[0]}.{60 + lane * 45 + i}" for i in range(60))
            labels = ("benign user", "victim")
        else:
            users_net, server_net = f"10.{10 + 40 * lane}.0", f"10.{20 + 40 * lane}.0"
            victim_nets = [f"{server_net}.0/24"]
            invented = (f"{server_net}.{10 + i}" for i in range(60))
            labels = ("user", "server")
        self.victims = take(scenario.victim_ips, setup.victims, invented)
        self.users = [f"{users_net}.{100 + i}" for i in range(setup.benign)]

        title = scenario.name.removesuffix(", simulated").removesuffix(" setup")
        suffix = f" {lane + 1}" if lane else ""

        def sensor(role, label, networks):
            name = title if title.endswith(label) else f"{title} {label}"
            return (f"sim{lane}-{role}", f"simulated {name} sensor{suffix}", networks)

        if scenario.two:
            self.sensors = [sensor("users", labels[0], [f"{users_net}.0/24"]),
                            sensor("servers", labels[1], victim_nets)]
        else:
            self.sensors = [sensor("lan", "network", [f"{users_net}.0/24", *victim_nets])]
        first, last = self.sensors[0][0], self.sensors[-1][0]
        self.sensor_of = {**dict.fromkeys(self.users, first),
                          **dict.fromkeys(self.victims, last)}

    def _crews(self) -> None:
        """Who takes part in each attack.

        The manifest's own hosts where the setup has them. Attackers that no chosen
        attack names join every one, so the count asked for is the count seen.
        """
        active_a, active_v = set(self.attackers), set(self.victims)
        named = {p.name: self.scenario.named.get(p.name, ((), ())) for p in self.phases}
        mine = {n: [ip for ip in a if ip in active_a] for n, (a, _) in named.items()}
        covered = {ip for crew in mine.values() for ip in crew}
        extras = [ip for ip in self.attackers if ip not in covered]
        self.crews = {
            n: (mine[n] + extras or self.attackers,
                [ip for ip in v if ip in active_v] or self.victims)
            for n, (_, v) in named.items()}

    # -- time ---------------------------------------------------------------

    async def run(self, hub) -> None:
        while True:
            self.step(hub)
            await asyncio.sleep(TICK)

    def step(self, hub) -> None:
        """Emit everything due up to the clock's current time."""
        now = self.clock()
        if self.start is None:
            self.start = now
        due = int((now - self.start) / TICK + 1e-6)
        self.tick = max(self.tick, due - MAX_CATCH_UP)
        while self.tick <= due:
            self._tick(hub, self.tick)
            self.tick += 1

    def _tick(self, hub, tick: int) -> None:
        elapsed = tick * TICK
        now = self.start + elapsed
        stale = None
        if self.scenario.outage and 0 <= elapsed % STALE_EVERY - STALE_AT < STALE_FOR:
            stale = self.sensors[-1][0]
        if tick % 10 == 0:
            self._report(hub, now, stale)

        flows = [self._ordinary(now) for _ in range(self._poisson(self.setup.rate * TICK))]
        run, attacks = self._attacks(now, tick)
        flows = [f for f in flows + [a[0] for a in attacks] if f.sensor != stale]
        alerts = []
        for flow, phase in attacks:
            if flow.sensor == stale:
                continue
            if run != self.alerted_run or self.rng.random() < ALERT_SHARE:
                self.alerted_run = run
                alerts.append(self._alert(flow, phase))
        if flows:
            hub.add_flows(flows)
        for alert in alerts:
            hub.add_alert(alert)

    def _report(self, hub, now: float, stale: str | None) -> None:
        for sid, name, networks in self.sensors:
            up = sid != stale
            if up:
                self.seen[sid] = now
            hub.update_sensor(Sensor(
                id=sid, name=name, kind="demo", host="simulated", interface=None,
                networks=list(networks), tools=[],     # none is running
                state="up" if up else "stale", started=self.start,
                last_seen=self.seen.get(sid, self.start),
                message="SIMULATED traffic" if up else "SIMULATED outage: no heartbeat"))

    # -- flows --------------------------------------------------------------

    def _poisson(self, mean: float) -> int:
        limit, n, product = math.exp(-mean), 0, self.rng.random()
        while product > limit:
            n, product = n + 1, product * self.rng.random()
        return n

    def _size(self, median: float, sigma: float = 1.6) -> int:
        return min(int(median * self.rng.lognormvariate(0, sigma)), 500_000_000)

    def _flow(self, now, src, dst, dport, service, duration, sent, received, state="SF",
              proto="tcp", sport=None, phase: Phase | None = None) -> Flow:
        self.flows += 1
        sensor = self.sensor_of.get(src) or self.sensor_of.get(dst) or self.sensors[-1][0]
        if sport is None:
            sport = 8 if proto == "icmp" else self.rng.randint(32768, 60999)
        duration = round(duration, 6)
        return Flow(
            id=f"{sensor}:S{self.flows:08d}", ts=now - duration, sensor=sensor,
            src=src, sport=sport, dst=dst, dport=dport, proto=proto, service=service,
            duration=duration, orig_bytes=sent, resp_bytes=received,
            orig_pkts=1 + sent // 1200, resp_pkts=(1 if received else 0) + received // 1200,
            state=state,
            verdict=Verdict("labelled", klass=phase.klass if phase else "benign",
                            source=SOURCE, detail=phase.name if phase else None))

    def _ordinary(self, now: float) -> Flow:
        rng = self.rng
        if self.roster:
            src = self.roster.pop()
            user = src in self.users
        else:
            user = bool(self.users) and rng.random() < 0.85
            src = rng.choice(self.users if user else self.victims)
        mix = _USER_MIX if user else _SERVER_MIX
        _, service, proto, port, peer, sent, received, seconds = \
            rng.choices(mix, [m[0] for m in mix])[0]
        others = [v for v in self.victims if v != src] if peer == "victim" else []
        dst = rng.choice(others or self.services)
        duration = min(seconds * rng.lognormvariate(0, 1.0), 300.0)
        return self._flow(now, src, dst, port, service, duration,
                          self._size(sent), self._size(received), proto=proto)

    def _attacks(self, now: float, tick: int) -> tuple[int, list[tuple[Flow, Phase]]]:
        """(number of the run, the attack flows due this tick)."""
        self.phase = None
        since = tick - FIRST
        if not self.phases or since < 0:
            return -1, []
        run, age = divmod(since, RUN + PAUSE)
        if age >= RUN:
            return run, []
        phase = self.phases[run % len(self.phases)]
        self.phase = phase.name
        crew, targets = self.crews[phase.name]
        base, per = _ATTACK_RATE.get(phase.klass, (10, 1))
        total = int(min(MAX_ATTACK_RATE, base + per * len(crew)) * RUN * TICK)
        out = []
        for k in range(total * age // RUN, total * (age + 1) // RUN):
            flow = self._attack(now, phase, run, k, total, crew, targets)
            if flow:
                out.append((flow, phase))
        return run, out

    def _attack(self, now, phase, run, k, total, crew, targets) -> Flow | None:
        """Flow `k` of `total` in one run of `phase`."""
        rng, klass = self.rng, phase.klass
        attacker, target = crew[k % len(crew)], targets[run % len(targets)]

        def flow(src, dst, dport, service, duration, sent, received, state="SF", **kw):
            return self._flow(now, src, dst, dport, service, duration, sent, received,
                              state, phase=phase, **kw)

        def probe(src, dst, dport):
            return flow(src, dst, dport, None, 0.001, 0, 0, "REJ")

        inside = [ip for ip in self.victims + self.users if ip != target]
        if phase.inside:
            # the last flows report back to the attackers, the rest sweep the network
            report = k - (total - len(crew))
            if report >= 0:
                return flow(target, crew[report], 4444, None, 1.0, self._size(3_000, .5), 200)
            if not inside:
                return None
            return probe(target, inside[k % len(inside)], _SCAN_PORTS[k // len(inside) % 14])
        if klass == "portscan":
            return probe(attacker, target, 1 + (k * 7919 + run * 131) % 10000)
        if klass == "brute_force":
            ftp = "FTP" in phase.name.upper()
            return flow(attacker, target, 21 if ftp else 22, "ftp" if ftp else "ssh",
                        rng.uniform(0.5, 3), rng.randint(900, 2500), rng.randint(900, 3000))
        if klass == "dos":
            attacker = crew[k * len(crew) // total]     # one source at a time
            if "SLOW" in phase.name.upper():
                return flow(attacker, target, 80, "http", rng.uniform(60, 180),
                            rng.randint(200, 600), 0, "S1")
            return flow(attacker, target, 80, "http", rng.uniform(0.01, 0.5),
                        self._size(600, .5), self._size(12_000, .5))
        if klass == "ddos":
            return self._flood(flow, phase.name, attacker, target)
        if klass == "web_attack":
            return flow(attacker, target, 80, "http", rng.uniform(0.05, 1),
                        self._size(900, .5), self._size(4_000, .5))
        if klass == "heartbleed":
            return flow(attacker, target, 444, "ssl", rng.uniform(1, 5),
                        self._size(3_000, .3), self._size(2_000_000, .5))
        if klass == "botnet":
            bot = targets[k % len(targets)]
            return flow(bot, attacker, 8080, "http", rng.uniform(0.1, 1),
                        self._size(400, .3), self._size(300, .3))
        if klass == "infiltration":
            if k < total // 3 or not inside:
                return flow(target, attacker, 443, "ssl", rng.uniform(0.5, 5),
                            self._size(800, .5), self._size(1_500_000, .7))
            return probe(target, inside[k % len(inside)], _SCAN_PORTS[k // len(inside) % 14])
        return flow(attacker, target, 80, None, 0.5, self._size(500), self._size(500))

    def _flood(self, flow, name: str, src: str, dst: str) -> Flow:
        rng, upper = self.rng, name.upper()
        words = re.split(r"[^A-Z0-9]+", upper)
        port = next((_REFLECTORS[w] for w in words if w in _REFLECTORS), None)
        if port:    # reflected: large datagrams from the service's own port, unanswered
            return flow(src, dst, rng.randint(1024, 65535), "dns" if port == 53 else None,
                        rng.uniform(0.1, 2), self._size(120_000, .7), 0, "S0",
                        proto="udp", sport=port)
        if "SYN" in words:
            return flow(src, dst, 80, None, 0.001, 0, 0, "S0")
        if "UDP" in words:
            return flow(src, dst, rng.randint(1, 65535), None, rng.uniform(0.1, 2),
                        self._size(80_000, .7), 0, "S0", proto="udp")
        return flow(src, dst, 80, "http", rng.uniform(0.01, 1),
                    self._size(500, .5), self._size(8_000, .5))

    def _alert(self, flow: Flow, phase: Phase) -> Alert:
        self.alerts += 1
        return Alert(
            id=f"{flow.sensor}:SA{self.alerts:06d}", ts=flow.ts, sensor=flow.sensor,
            src=flow.src, sport=flow.sport, dst=flow.dst, dport=flow.dport,
            proto=flow.proto, signature=f"SIMULATED {phase.name}", category=phase.klass,
            severity=_SEVERITY.get(phase.klass, 1), source=SOURCE)

    # -- what is playing ----------------------------------------------------

    def describe(self) -> dict:
        scenario, setup = self.scenario, self.setup
        basis = scenario.basis
        counts = (setup.attackers, setup.victims, setup.benign)
        if scenario.group == "setup" and counts != (
                scenario.attackers, scenario.victims, scenario.benign):
            basis += " These counts were chosen in the player, not taken from the dataset."
        return {
            "id": scenario.id, "name": scenario.name, "kind": "simulation", "basis": basis,
            "phase": self.phase, "sensors": [s[0] for s in self.sensors],
            "setup": {"attackers": setup.attackers, "victims": setup.victims,
                      "benign": setup.benign, "rate": setup.rate},
            "speed": None, "start": None,
            "published": dict(scenario.published) if scenario.published else None,
            "roles": {**dict.fromkeys(self.users, "benign user"),
                      **dict.fromkeys(self.victims, "victim"),
                      **dict.fromkeys(self.attackers, "attacker")},
        }
