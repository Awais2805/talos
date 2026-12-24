"""The netem bridge, on a synthetic pcap, schedule and conn table."""

from __future__ import annotations

import json
import struct
from pathlib import Path

import duckdb
import pytest

from talos import cli
from talos.common.config import Config
from talos.data.canonical.build import build_canonical
from talos.data.feature.featureset import FeatureSetLoader
from talos.data.ingestion import netem as ingest
from talos.data.ingestion.ingest import IngestionError
from talos.data.labelling.base import LabellingError
from talos.data.labelling.method import MethodLoader
from talos.data.labelling.netem.coverage import coverage, render

T = 1_800_000_000
ATTACKER, VICTIM, WS = "172.30.0.99", "172.30.0.10", "172.30.0.20"
RUN = "20270101_000000"


def schedule(run=RUN, at=T, families=("bruteforce", "dos_syn", "portscan")):
    return {"run_ts": run, "attacker_ip": ATTACKER, "attack_windows": [
        {"label": f, "family": f, "src_ip": ATTACKER, "dst_ip": VICTIM,
         "start_epoch": at + 100 * i + 10, "end_epoch": at + 100 * i + 20}
        for i, f in enumerate(families)]}


def write_run(directory, run=RUN, at=T, doc=None, last=400):
    directory.mkdir(exist_ok=True)
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    packets = b"".join(struct.pack("<IIII", t, 0, 4, 4) + b"abcd" for t in (at, at + last))
    (directory / f"run_{run}.pcap").write_bytes(header + packets)
    (directory / f"schedule_{run}.json").write_text(json.dumps(doc or schedule(run, at)))
    return directory


@pytest.fixture
def cfg(tmp_path):
    return Config({"lake": {"root": str(tmp_path / "lake")},
                   "reports": {"dir": str(tmp_path / "reports")},
                   "datasets": {"netem-lab": {"source": "netem"}}})


def conn(cfg, run, rows):
    """A parquet conn table where conversion would have put it."""
    zone = cfg.lake().uri("parquet", dataset="netem-lab", source="netem",
                          feature_space="fs", rel=f"run_{run}/conn.parquet")
    Path(zone).parent.mkdir(parents=True, exist_ok=True)
    con = duckdb.connect()
    con.execute('CREATE TABLE t (ts DOUBLE, uid VARCHAR, "id.orig_h" VARCHAR, '
                '"id.resp_h" VARCHAR, orig_bytes BIGINT, orig_ip_bytes BIGINT, '
                'resp_ip_bytes BIGINT, orig_pkts BIGINT, resp_pkts BIGINT, '
                'duration DOUBLE, proto VARCHAR)')
    con.executemany("INSERT INTO t VALUES (?,?,?,?,?,100,100,2,2,1.0,'tcp')", rows)
    con.execute(f"COPY t TO '{zone}' (FORMAT parquet)")


def test_import_refuses_what_it_cannot_vouch_for(tmp_path, cfg):
    src = write_run(tmp_path / "cap")
    write_run(src, "20270102_000000", T + 90_000, last=50)      # windows run past it
    write_run(src, "20270103_000000", T + 180_000,
              doc=schedule("20270103_000000", T + 180_000, ("worm",)))
    write_run(src, "20270104_000000", T)                         # same time as RUN
    write_run(src, "20270105_000000", T + 270_000)
    (src / "schedule_20270105_000000.json").unlink()
    write_run(src, "20270106_000000", T + 360_000)
    (src / "run_20270106_000000.pcap").unlink()

    report = ingest.import_runs(cfg, src, "netem-lab")
    assert report.imported == [RUN]
    why = {name[4:12]: text for name, text in report.refused.items()}
    assert "outside" in why["20270102"] and "worm" in why["20270103"]
    assert "overlaps" in why["20270104"] and "no schedule_" in why["20270105"]
    assert report.lone_schedules == ["schedule_20270106_000000.json"]
    again = ingest.import_runs(cfg, src, "netem-lab")
    assert again.present == [RUN] and not again.imported
    with pytest.raises(IngestionError, match="declare 'other'"):
        ingest.import_runs(cfg, src, "other")


def test_labels_coverage_and_build(tmp_path, cfg):
    ingest.import_runs(cfg, write_run(tmp_path / "cap"), "netem-lab")
    conn(cfg, RUN, [
        (T + 12, "brute", ATTACKER, VICTIM, 50),
        (T + 13, "attempt", ATTACKER, VICTIM, 0),
        (T + 9.5, "early-but-tolerated", ATTACKER, VICTIM, 50),
        (T + 112, "syn", VICTIM, ATTACKER, 0),           # replies count
        (T + 212, "scan", ATTACKER, VICTIM, 0),
        (T + 50, "between", ATTACKER, VICTIM, 50),       # never the nearest window
        (T + 14, "other-victim", ATTACKER, WS, 50),
        (T + 12, "benign", WS, VICTIM, 50)])

    method = MethodLoader().load("netem").build(cfg)
    report = method.label("netem-lab", "fs")
    assert (report.attack_flows, report.outside, report.total_flows) == (5, 2, 8)
    rows = {r[0]: r[1:] for r in duckdb.sql(
        f"SELECT uid, label_class, label_quality, label_executed, capture "
        f"FROM '{report.output}'").fetchall()}
    assert rows["brute"] == ("brute_force", "certain", True, f"run_{RUN}")
    assert rows["attempt"][2] is False
    assert rows["early-but-tolerated"][0] == "brute_force"
    assert rows["syn"][:3] == ("dos", "certain", None)
    assert rows["scan"][:2] == ("portscan", "out-of-space")
    assert rows["between"][1] == rows["other-victim"][1] == "uncertain"
    assert rows["benign"][:2] == ("benign", "certain")

    duck = cfg.lake().duck
    _, built = build_canonical(duck, [report.output],
                               FeatureSetLoader().load("conn-portable"),
                               label_method="netem")
    assert built.kept == {"netem-lab": {"benign": 1, "brute_force": 2, "dos": 1}}

    runs, families = coverage(duck, report.output)
    assert runs == 1 and families["dos"].blocks == 1 and families["dos"].more_runs == 9
    assert families["brute_force"].flows == 2 and families["ddos"].more_runs is None
    assert not families["portscan"].in_space and "no ddos" in render(runs, families)

    method.label("netem-lab", "fs")                      # same inputs: a re-run is fine


def test_a_capture_without_a_schedule_or_a_silent_window_stops(tmp_path, cfg):
    ingest.import_runs(cfg, write_run(tmp_path / "cap"), "netem-lab")
    method = MethodLoader().load("netem").build(cfg)
    conn(cfg, RUN, [(T + 12, "a", ATTACKER, VICTIM, 50)])
    with pytest.raises(Exception, match="matched nothing"):
        method.label("netem-lab", "fs")
    conn(cfg, "20270109_000000", [(T + 900, "b", WS, VICTIM, 5)])
    with pytest.raises(LabellingError, match="no schedule"):
        method.label("netem-lab", "fs")


def test_the_cli_reaches_it(tmp_path, capsys):
    config = tmp_path / "config.yml"
    config.write_text(f"lake:\n  root: {tmp_path / 'lake'}\n")
    assert cli.main(["--config", str(config), "netem", "import", "--from",
                     str(tmp_path), "--dataset", "netem-lab"]) == 2
    assert "source: netem" in capsys.readouterr().err
