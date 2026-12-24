import asyncio
import ipaddress
import logging
import time
from dataclasses import replace

import pytest

from talos.web.hub import Hub
from talos.web.sources import simulate
from talos.web.sources.simulate import (LIMITS, PUBLISHED, SCENARIOS, Phase, Setup,
                                        Simulation, dataset_scenarios)

START = 1_800_000_000.0
DOC = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "203.0.113.0/24")]
DATASETS = ["cic-ids-2017", "cic-ids-2018", "cic-ddos-2019"]
REAL = dataset_scenarios()


class FakeHub:
    def __init__(self):
        self.flows, self.alerts, self.sensors = [], [], []

    def add_flows(self, flows):
        self.flows += flows

    def add_alert(self, alert):
        self.alerts.append(alert)

    def update_sensor(self, sensor):
        self.sensors.append(sensor)


class Clock:
    def __init__(self):
        self.t = START

    def __call__(self):
        return self.t


def setup_of(scenario, **changes):
    return replace(Setup(scenario.attackers, scenario.victims, scenario.benign, scenario.rate),
                   **changes)


def drive(sim, seconds, hub=None, step=0.1):
    hub = hub or FakeHub()
    for i in range(int(round(seconds / step)) + 1):
        sim.clock.t = START + i * step
        sim.step(hub)
    return hub


def make(scenario, seed=7, lane=0, phases=None, **changes):
    if isinstance(scenario, str):
        scenario = SCENARIOS.get(scenario) or REAL[f"setup:{scenario}"]
    return Simulation(scenario, setup_of(scenario, **changes), seed=seed, lane=lane,
                      phases=phases, clock=Clock())


def cycle(sim):
    """Seconds for every chosen attack to have run once, and then some."""
    return max(3 + 16 * len(sim.phases), 40)


def attacks(hub):
    return [f for f in hub.flows if f.verdict.klass != "benign"]


def check_exact(sim, hub):
    """The addresses in flows are exactly the setup, with the roles describe() gives."""
    roles = sim.describe()["roles"]
    seen = {ip for f in hub.flows for ip in (f.src, f.dst)}
    for role, want in (("attacker", sim.setup.attackers), ("victim", sim.setup.victims),
                       ("benign user", sim.setup.benign)):
        ips = {ip for ip, r in roles.items() if r == role}
        assert len(ips) == want, role
        assert ips <= seen, (role, sorted(ips - seen))
    for ip in seen - set(roles):
        assert ip in sim.services, ip
        assert ipaddress.ip_address(ip) in DOC[0]


EVERY = [*SCENARIOS, *DATASETS]


def test_catalogue():
    assert set(SCENARIOS) == {"office", "ddos", "scan", "bruteforce", "botnet", "web",
                              "insider", "calm", "outage"}
    assert set(REAL) >= {f"setup:{d}" for d in DATASETS}
    for s in [*SCENARIOS.values(), *REAL.values()]:
        assert "simulated" in s.name and s.phases and "SIMULATED" in s.basis
        for key, (low, high) in LIMITS.items():
            assert low <= getattr(s, key) <= high
    for name in ("office", "web", "insider", "outage"):
        assert len(make(name).sensors) == 2
    assert all("simulated" in s[1] for name in EVERY for s in make(name).sensors)


@pytest.mark.parametrize("name", EVERY)
def test_defaults_are_exact_and_labelled(name):
    sim = make(name)
    hub = drive(sim, cycle(sim))
    check_exact(sim, hub)
    assert all(f.verdict.status == "labelled" and f.verdict.source == "label:simulation"
               for f in hub.flows)
    assert len({f.id for f in hub.flows}) == len(hub.flows)
    assert bool(attacks(hub)) == bool(sim.setup.attackers)
    assert all(a.signature.startswith("SIMULATED ") and a.source == "label:simulation"
               for a in hub.alerts)


@pytest.mark.parametrize("name", EVERY)
@pytest.mark.parametrize("counts", [(1, 1, 0), (60, 40, 150), (0, 1, 0), (1, 40, 1),
                                    (60, 1, 0)])
def test_exact_counts_at_the_limits(name, counts):
    sim = make(name, attackers=counts[0], victims=counts[1], benign=counts[2], rate=8)
    check_exact(sim, drive(sim, max(cycle(sim), 60)))


def test_exact_at_the_lowest_rate_and_for_every_single_attack():
    sim = make("office", attackers=3, victims=4, benign=10, rate=1)
    check_exact(sim, drive(sim, 120))
    for name in ["ddos", "insider", *DATASETS]:
        for phase in make(name).scenario.phases:
            for attackers in (1, 4, 60):
                sim = make(name, attackers=attackers, attack=phase.name)
                hub = drive(sim, 20)
                check_exact(sim, hub)
                assert {f.verdict.detail for f in attacks(hub)} == {phase.name}


@pytest.mark.parametrize("bad", [
    {"attackers": -1}, {"attackers": 61}, {"victims": 0}, {"victims": 41}, {"benign": 151},
    {"rate": 0}, {"rate": 101}, {"rate": float("nan")}, {"attackers": 1.5},
    {"victims": True}, {"benign": "3"}, {"attack": "nope"}])
def test_bad_setups_are_refused(bad):
    with pytest.raises(ValueError):
        make("office", **bad)


def test_bad_lane_and_phases_are_refused():
    for kw in ({"lane": 4}, {"lane": -1}, {"phases": ["nope"]}):
        with pytest.raises(ValueError):
            make("office", **kw)
    sim = make("web", phases=["SQL injection", Phase("XSS", "web_attack")])
    assert [p.name for p in sim.phases] == ["SQL injection", "XSS"]


def test_phases_follow_the_timetable():
    sim, hub, seen = make("office"), FakeHub(), {}
    for i in range(520):
        sim.clock.t = START + i * 0.1
        sim.step(hub)
        seen[i] = sim.describe()["phase"]
    assert seen[29] is None and seen[30] == "PortScan" == seen[149]
    assert seen[150] is None and seen[190] == "SSH brute force" and seen[350] == "PortScan"
    assert hub.alerts[0].signature == "SIMULATED PortScan"
    firsts = {a.signature for a in hub.alerts}
    assert firsts == {"SIMULATED PortScan", "SIMULATED SSH brute force"}
    assert 0.05 < len(hub.alerts) / len(attacks(hub)) < 0.2


def one(name, klass_phase, **changes):
    sim = make(name, attack=klass_phase, **changes)
    hub = drive(sim, 15.5)          # exactly one run
    return sim, attacks(hub), hub


def test_portscan_brute_force_dos():
    _, flows, _ = one("scan", "PortScan")
    assert len({f.dport for f in flows}) == len(flows) > 100 and len({f.dst for f in flows}) == 1
    assert all(f.state == "REJ" and f.orig_bytes == f.resp_bytes == 0 for f in flows)
    _, flows, _ = one("bruteforce", "SSH brute force")
    assert {(f.dport, f.service) for f in flows} == {(22, "ssh")}
    assert len(flows) > 50 and max(f.duration for f in flows) <= 3
    _, flows, _ = one("bruteforce", "FTP brute force")
    assert {(f.dport, f.service) for f in flows} == {(21, "ftp")}
    _, flows, _ = one("cic-ids-2017", "DoS-Hulk", attackers=1)
    assert len({f.src for f in flows}) == 1 and {f.service for f in flows} == {"http"}
    _, slow, _ = one("cic-ids-2017", "DoS-Slowloris", attackers=1)
    assert all(f.duration >= 60 and f.orig_bytes < 1000 for f in slow)
    _, flows, _ = one("cic-ids-2017", "DoS-Hulk", attackers=4)
    order = [f.src for f in flows]          # takes turns, never interleaved
    assert sum(a != b for a, b in zip(order, order[1:])) == 3


def test_ddos_vectors():
    for vector, port in (("NTP", 123), ("DNS", 53), ("LDAP", 389), ("MSSQL", 1434),
                         ("NetBIOS", 137), ("SNMP", 161), ("SSDP", 1900), ("TFTP", 69),
                         ("PortMap", 111)):
        sim, flows, _ = one("cic-ddos-2019", vector)
        assert {(f.proto, f.sport, f.state, f.resp_bytes) for f in flows} == \
            {("udp", port, "S0", 0)}, vector
        assert {f.src for f in flows} == set(sim.attackers) and len({f.dst for f in flows}) == 1
        assert sum(f.orig_bytes for f in flows) / len(flows) > 50_000
    _, syn, _ = one("cic-ddos-2019", "SYN")
    assert {(f.proto, f.state, f.orig_bytes, f.resp_bytes) for f in syn} == {("tcp", "S0", 0, 0)}
    _, udp, _ = one("cic-ddos-2019", "UDP")
    assert {f.proto for f in udp} == {"udp"}
    _, web, _ = one("cic-ddos-2019", "WebDDoS")
    assert {(f.proto, f.dport, f.service) for f in web} == {("tcp", 80, "http")}


def test_web_botnet_heartbleed_infiltration():
    sim, flows, _ = one("web", "XSS")
    assert {(f.dport, f.service) for f in flows} == {(80, "http")}
    assert {f.dst for f in flows} <= set(sim.victims)
    sim, flows, _ = one("botnet", "Bot beacons", attackers=2)
    assert {f.src for f in flows} == set(sim.victims)
    assert {f.dst for f in flows} == set(sim.attackers)
    _, flows, _ = one("cic-ids-2017", "Heartbleed")
    assert {(f.dport, f.service) for f in flows} == {(444, "ssl")}
    assert {f.dst for f in flows} == {"192.168.10.51"}
    assert sum(f.resp_bytes for f in flows) / len(flows) > 1_000_000

    sim, flows, _ = one("insider", "Infiltration")
    third = len(flows) // 3
    fetch, sweep = flows[:third], flows[third:]
    assert {f.dst for f in fetch} == set(sim.attackers) and {f.src for f in fetch} <= set(sim.victims)
    assert {f.src for f in sweep} == {fetch[0].src}
    assert {f.dst for f in sweep} <= set(sim.victims + sim.users)
    assert len({f.sensor for f in flows}) == 1

    sim, flows, _ = one("cic-ids-2017", "Infiltration-PortScan")
    assert {f.src for f in flows} == {"192.168.10.8"}
    assert {f.verdict.klass for f in flows} == {"portscan"}
    assert {f.dst for f in flows} >= set(sim.attackers)     # it reports back
    assert len({f.dst for f in flows}) > 20


def test_manifest_setups():
    a, b, c = (REAL[f"setup:{d}"] for d in DATASETS)
    assert a.name == "CIC-IDS 2017 setup, simulated"
    assert (a.attackers, a.victims, a.benign) == (4, 8, 25)
    assert (b.attackers, b.victims, b.benign) == (17, 14, 60) and "Scaled down" in b.basis
    assert c.attackers == 20 and c.victims == 2 and "not published" in c.basis
    assert (len(a.attacker_ips), len(a.victim_ips)) == (4, 8)
    assert (len(b.attacker_ips), len(b.victim_ips)) == (17, 14)
    assert (len(c.attacker_ips), len(c.victim_ips)) == (0, 2)
    assert "172.16.0.1" not in a.attacker_ips
    assert [p.name for p in a.phases][:3] == ["FTP-Patator", "SSH-Patator", "DoS-Slowloris"]
    assert [p.name for p in a.phases].count("Infiltration") == 1
    assert [p.name for p in a.phases if p.inside] == ["Infiltration-PortScan"]
    assert c.phases[0].name == "PortMap" and c.phases[-1].name == "TFTP" and len(c.phases) == 19
    assert a.published == PUBLISHED["cic-ids-2017"]
    assert PUBLISHED["cic-ddos-2019"]["attackers"] is None

    sim = make("cic-ids-2017")
    assert set(sim.attackers) == set(a.attacker_ips) and set(sim.victims) == set(a.victim_ips)
    item = sim.describe()
    assert item["kind"] == "simulation" and "chosen in the player" not in item["basis"]
    assert "chosen in the player" in make("cic-ids-2017", victims=2).describe()["basis"]
    hub = drive(sim, cycle(sim))
    ftp = [f for f in attacks(hub) if f.verdict.detail == "FTP-Patator"]
    assert {f.dst for f in ftp} == {"192.168.10.50"}


def test_a_broken_user_manifest_is_skipped(tmp_path, monkeypatch, caplog):
    from talos.data.labelling.schedule import manifest
    from talos.common.plugins import ConfigPlugins

    (tmp_path / "broken.yaml").write_text("dataset: broken\nattacks: [{name: Nope}]\n")
    (tmp_path / "junk.yaml").write_text(": : [\n")
    plugins = ConfigPlugins("manifest", built_in=manifest.DEFAULT_DIR,
                            error=manifest.ManifestError, addressable=False)
    plugins.add(tmp_path)
    monkeypatch.setattr(manifest, "MANIFESTS", plugins)
    with caplog.at_level(logging.WARNING):
        found = dataset_scenarios()
    assert set(found) == {f"setup:{d}" for d in DATASETS}
    assert "broken" in caplog.text and "junk" in caplog.text


def test_deterministic_whatever_the_polling():
    a, b, c = (drive(make("insider"), 40), drive(make("insider"), 40, step=0.5),
               drive(make("insider", seed=8), 40))
    assert a.flows == b.flows and a.alerts == b.alerts
    assert a.flows != c.flows


def test_a_clock_jump_does_not_flood():
    sim, hub = make("ddos"), FakeHub()
    sim.step(hub)
    sim.clock.t += 3600
    sim.step(hub)
    assert len(hub.flows) < 400


def test_outage_only_stales_the_server_sensor():
    sim = make("outage")
    hub = drive(sim, 120)
    stale = [s for s in hub.sensors if s.state == "stale"]
    assert {s.id for s in stale} == {"sim0-servers"} and len(stale) == 30
    assert {s.last_seen - START for s in stale} == {29.0, 89.0}
    assert not [f for f in hub.flows if f.sensor == "sim0-servers"
                and 31 < f.ts + f.duration - START < 44]
    assert not [s for s in drive(make("office"), 60).sensors if s.state != "up"]


@pytest.mark.parametrize("name", EVERY)
def test_alerts_match_flows_in_the_real_hub(name):
    sim = make(name, attackers=3)
    hub = Hub("demo", max_flows=100_000, clock=sim.clock)
    drive(sim, 60, hub)
    snapshot = hub.snapshot()
    assert snapshot["alerts"] and all(a["flow_id"] for a in snapshot["alerts"])
    assert snapshot["stats"]["by_verdict"]["alert"] == len(snapshot["alerts"])
    flows = {f["id"]: f for f in snapshot["flows"]}
    for alert in snapshot["alerts"]:
        verdict = flows[alert["flow_id"]]["verdict"]
        assert verdict["detail"] == alert["signature"] and verdict["source"] == "label:simulation"
    roles = sim.describe()["roles"]
    for host in snapshot["hosts"]:
        if roles.get(host["ip"]) in ("victim", "benign user"):
            assert host["internal"] and host["sensor"], host
        else:
            assert not host["internal"], host


def test_two_lanes_together():
    a, b = make("office", lane=0), make("office", lane=1)
    hub = Hub("demo", max_flows=100_000, max_hosts=1000, clock=a.clock)
    for i in range(300):
        a.clock.t = b.clock.t = START + i * 0.1
        a.step(hub)
        b.step(hub)
    assert not set(a.describe()["roles"]) & set(b.describe()["roles"])
    assert not set(a.services) & set(b.services)
    assert not set(a.describe()["sensors"]) & set(b.describe()["sensors"])
    snapshot = hub.snapshot()
    assert len(snapshot["sensors"]) == 4
    assert len({f["id"] for f in snapshot["flows"]}) == len(snapshot["flows"])
    for lanes in range(4):
        full = make("ddos", lane=lanes, attackers=60, victims=40, benign=150)
        everyone = [*full.describe()["roles"], *full.services]
        assert len(everyone) == len(set(everyone)) == 262
        for ip in everyone:
            ipaddress.ip_address(ip)


def test_ten_minutes_at_the_maximum_stay_cheap():
    for name in ("ddos", "cic-ids-2017"):
        sim = make(name, attackers=60, victims=40, benign=150, rate=100)
        hub = Hub("demo", clock=sim.clock)
        before = time.process_time()
        drive(sim, 600, hub)
        used = time.process_time() - before
        print(f"{name}: {used:.1f} s CPU for 600 s, {hub.snapshot()['stats']['flows_total']} flows")
        assert used < 60        # under a tenth of one core


def test_run_until_cancelled():
    hub = FakeHub()

    async def main():
        task = asyncio.create_task(
            Simulation(SCENARIOS["office"], setup_of(SCENARIOS["office"])).run(hub))
        await asyncio.sleep(0.5)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    asyncio.run(main())
    assert hub.sensors and hub.flows and simulate.Simulation.mode == "demo"


def test_sensor_names_do_not_repeat_a_word():
    for name in SCENARIOS:
        for _, label, _ in make(name).sensors:
            words = label.lower().split()
            assert all(a != b for a, b in zip(words, words[1:])), label
