"""The whole experiment on three synthetic networks, through real parquet files.

Nothing here is a result: the flows are drawn by this file. Only temporary lakes,
run directories and ledgers are written.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import duckdb
import numpy as np
import pytest

from talos import cli
from talos.common.config import Config
from talos.data.extraction import get_extractor
from talos.experiment import run as run_module
from talos.experiment.guard import RoleError
from talos.experiment.loader import ExperimentLoader
from talos.experiment.run import ExperimentRunError, run_experiment
from talos.model import export
from talos.model.evaluation.metrics import evaluate
from talos.model.export import load_scorer
from talos.model.frame import FlowFrame
from talos.model.registry import runs
from talos.model.training import trainer

REAL_LEDGER = Path(__file__).resolve().parents[1] / "experiments/xdg/ledger.md"
HEADER = "| " + " | ".join(runs.COLUMNS) + " |\n" + "|---" * len(runs.COLUMNS) + "|\n"

SPEC = """\
name: toy
labels: {labels}
datasets:
  net-a: {{role: train}}
  net-b: {{role: train}}
  net-c: {{role: holdout, reason: its benign is not clean{limit}}}
evaluation:
  fpr_measured_on: [net-a, net-b]
"""


@pytest.fixture(autouse=True)
def small_models(monkeypatch):
    """The wiring is under test, not the fit."""
    for kind in ("xgboost", "random_forest"):
        monkeypatch.setitem(trainer.DEFAULTS, kind, {**trainer.DEFAULTS[kind],
                                                     "n_estimators": 10})


def table(lake: Path, dataset: str, benign: int, dos: int = 300, *, rows_of=None,
          attempts: int = 0, method: str = "schedule"):
    """A labelled table: `benign` + `dos` flows spread over ten time blocks."""
    space = get_extractor("zeek").feature_space
    path = lake / "sources/datasets/labelled" / space / method / dataset / "conn.parquet"
    path.parent.mkdir(parents=True, exist_ok=True)
    name = rows_of or dataset
    con = duckdb.connect(config={"threads": 1})
    con.execute(f"""
        COPY (SELECT '{name}-' || i AS uid, '{name}' AS dataset, 'mon' AS capture,
                     (i % 10) * 600.0 + i % 500 AS ts,
                     CASE WHEN i < {benign} THEN 'benign' ELSE 'dos' END AS label_class,
                     i < {benign + attempts} AND i >= {benign} AS attempted,
                     'certain' AS label_quality, 'matched' AS label_source,
                     '{method}' AS label_method, NULL::DOUBLE AS label_weight,
                     CASE WHEN i < {benign} THEN 1.0 + i % 7 ELSE 0.01 END AS duration,
                     CASE WHEN i < {benign} THEN 100.0 + i % 90
                          ELSE 50000.0 + i % 90 END AS orig_ip_bytes,
                     200.0 + i % 50 AS resp_ip_bytes,
                     10.0 AS orig_bytes, 10.0 AS resp_bytes,
                     2.0 + i % 3 AS orig_pkts, 2.0 AS resp_pkts, 'tcp' AS proto
              FROM range({benign + dos}) t(i)) TO '{path}' (FORMAT parquet)""")
    con.execute(f"""COPY (SELECT * EXCLUDE (attempted),
                          CASE WHEN attempted THEN false END AS label_executed
                          FROM '{path}') TO '{path}.tmp' (FORMAT parquet)""")
    Path(f"{path}.tmp").replace(path)
    con.close()


def world(tmp_path: Path, labels: str = "schedule", limit: str = "",
          title: str = "toy protocol (DRAFT)"):
    lake = tmp_path / "lake"
    study = tmp_path / "toy"
    study.mkdir()
    (study / "experiment.yaml").write_text(SPEC.format(labels=labels, limit=limit))
    (study / "protocol.md").write_text(f"# {title}\n")
    (study / "ledger.md").write_text("# Results ledger\n\n" + HEADER)
    lake.mkdir()
    cfg = Config({"lake": {"root": str(lake)}, "reports": {"dir": str(tmp_path / "reports")}})
    return lake, cfg, ExperimentLoader().load(str(study / "experiment.yaml"))


def test_end_to_end(tmp_path, monkeypatch):
    before = REAL_LEDGER.read_bytes()
    monkeypatch.setattr(runs, "git_state", lambda *a, **k: ("abc123", False))
    lake, cfg, spec = world(tmp_path, title="toy protocol v1")
    table(lake, "net-a", 6000)          # enough calibration benign for 0.1%
    table(lake, "net-b", 900)           # enough for 1% only
    table(lake, "net-c", 600)

    report = run_experiment(spec, cfg, runs_root=tmp_path / "runs", ledger=True)

    # Clean commit, locked protocol, and still no row: nothing was admitted.
    assert report.ledger["rows_from_runs"] == 0
    assert "not admitted" in report.ledger["refused"] and "net-b" in report.ledger["refused"]
    config = str(_config(tmp_path, lake))
    for domain in ("net-a", "net-b", "net-c"):
        assert cli.main(["--config", config, "admit", "--dataset", domain]) == 0
    ledger = spec.path.parent / "ledger.md"
    assert run_module._write_ledger(ledger, report, False, cfg.reports / "admission") == {
        "path": str(ledger), "rows_from_runs": 10, "refused": None}
    assert "PROVISIONAL" not in ledger.read_text()

    assert report.track == "zero-shot" and report.canonical["rows"] == 8400
    assert set(report.uninformative) == {"net-a", "net-b"}
    assert report.fpr_not_measurable == ["net-c"]
    assert set(report.comparisons) == {"net-c"}
    assert set(report.comparisons["net-c"]) == {"xgboost", "random_forest"}
    row = report.comparisons["net-c"]["xgboost"]["families"]["dos"]
    assert row["outcome"] == "not computed" and "FPR on the target is unknown" in row["reason"]
    assert {"difference", "pooled", "best_single"} <= set(row)
    assert row["best_single_train_domain"] in ("net-a", "net-b")
    assert len(report.results) == 2 * 5 and not any(r["skipped"] for r in report.results)

    by = {(r["kind"], r["split"]): r for r in report.results}
    small = by["xgboost", "net-a/single:net-b"]
    assert small["metrics"]["0.001"] is None and "calibration" in small["unavailable"]["0.001"]
    assert by["xgboost", "net-b/single:net-a"]["metrics"]["0.001"] is not None

    for r in report.results:
        saved = json.loads((Path(r["path"]) / "record.json").read_text())["metrics"]
        for point in filter(None, saved.values()):
            for key in ("achieved_fpr", "alerts_per_day", "roc_auc"):
                assert (point[key] is None) == (r["test_domain"] == "net-c"), key
            assert set(point["recall"]) == {"dos"}

    assert report.domain_balance == "equal" and "domain_balance equal" in report.summary()
    pooled = by["xgboost", "net-c/pooled"]
    point = pooled["metrics"]["0.01"]
    per_domain = point["calibration_fpr_by_domain"]
    counts = pooled["calibration_benign_by_domain"]
    assert set(per_domain) == set(counts) == {"net-a", "net-b"}
    assert sum(per_domain[d] * counts[d] for d in counts) == pytest.approx(
        point["calibration_fpr"] * pooled["calibration_benign"])
    assert "calibration FPR by training domain" in report.summary()
    assert "domain balance equal" in ledger.read_text()

    point = small["metrics"]["0.01"]
    assert 0 <= point["calibration_fpr"] <= 0.01
    text = report.summary()
    assert "UNINFORMATIVE" in text and "not measurable" in text and "track 2" in text
    assert "NOT COMPUTED" in text and "n=300 blocks=10" in text
    assert "calibration FPR only" in text      # these separable flows tie heavily
    json.dumps(report.to_dict())

    # A run directory exports to a scorer over the portable inputs, carrying the
    # threshold calibrated for it.
    run = by["xgboost", "net-c/pooled"]
    out = tmp_path / "scorer"
    sent = {}
    real = export.export_scorer
    monkeypatch.setattr(export, "export_scorer", lambda *a, **k: (sent.update(k),
                                                                  real(*a, **k))[1])
    assert cli.main(["--config", config, "export-model", "--run", run["path"],
                     "--out", str(out)]) == 0
    assert sent == {"threshold": run["metrics"]["0.01"]["threshold"],
                    "target_fpr": 0.01, "run_id": run["run_id"]}
    assert "total_pkts" in load_scorer(out).required_features
    assert REAL_LEDGER.read_bytes() == before


def _config(tmp_path: Path, lake: Path) -> Path:
    path = tmp_path / "config.yml"
    path.write_text(f"lake:\n  root: {lake}\nreports:\n  dir: {tmp_path / 'reports'}\n")
    return path


def test_a_holdout_planted_in_a_training_table_is_refused(tmp_path):
    lake, cfg, spec = world(tmp_path)
    table(lake, "net-a", 900, rows_of="net-c")
    table(lake, "net-b", 900)
    with pytest.raises(RoleError, match="net-c"):
        run_experiment(spec, cfg, runs_root=tmp_path / "runs")
    assert not (tmp_path / "runs").exists()


def test_a_label_method_pooling_outside_the_training_domains_is_refused(tmp_path):
    _, cfg, spec = world(tmp_path, labels="ae")     # its pools name the CIC sets
    with pytest.raises(RoleError, match="pool partition"):
        run_experiment(spec, cfg, runs_root=tmp_path / "runs")


def test_placeholder_features_and_an_empty_lake_are_named(tmp_path):
    lake, cfg, spec = world(tmp_path)
    with pytest.raises(ExperimentRunError, match="placeholder"):
        run_experiment(spec, cfg, features="conn-screened")
    with pytest.raises(ExperimentRunError, match="no labelled table"):
        run_experiment(spec, cfg)
    table(lake, "net-a", 0, 0)
    with pytest.raises(ExperimentRunError, match="empty"):
        run_experiment(spec, cfg)


def test_a_missing_domain_and_a_cap_are_said_out_loud(tmp_path, capsys, monkeypatch):
    before = REAL_LEDGER.read_bytes()
    lake, cfg, spec = world(tmp_path, limit=", score_only: [ddos]")
    table(lake, "net-a", 900, attempts=20)
    table(lake, "net-c", 600)           # net-b has no table
    builds = []
    build = run_module.build_canonical
    monkeypatch.setattr(run_module, "build_canonical",
                        lambda *a, **k: (builds.append(1), build(*a, **k))[1])

    report = run_experiment(spec, cfg, runs_root=tmp_path / "runs", cap_per_family=500)

    assert len(builds) == 1             # the lost blocks come out of the one pass
    assert report.canonical["attempts"] == {"net-a": {"dos": 20}}
    assert "excluded: net-a dos 20" in report.summary()
    assert report.score_only == {"net-c": ["ddos"]}
    assert all(not point["recall"] for r in report.results if r["test_domain"] == "net-c"
               for point in filter(None, r["metrics"].values()))
    record = json.loads((Path(report.results[0]["path"]) / "record.json").read_text())
    assert record["capped"] and not record["keep_attempts"]

    assert "net-b" in report.missing and any("NO ROWS for net-b" in w for w in report.warnings)
    assert set(report.uninformative) == {"net-c"} and report.comparisons == {}
    assert any("time blocks" in w for w in report.warnings)
    for r in report.results:
        for point in filter(None, r["metrics"].values()):
            assert point["alerts_per_day"] is None
    assert report.ledger is None
    assert (spec.path.parent / "ledger.md").read_text().endswith(HEADER)
    assert REAL_LEDGER.read_bytes() == before

    args = ["--config", str(_config(tmp_path, lake))]
    assert cli.main([*args, "admit", "--dataset", "net-a", "--reference", "net-c"]) == 0
    assert "admit-with-exclusions" in capsys.readouterr().out
    assert cli.main([*args, "experiment", "--name", str(spec.path),
                     "--runs", str(tmp_path / "cli-runs"),
                     "--domain-balance", "none"]) == 0
    out = capsys.readouterr().out
    assert "UNINFORMATIVE" in out and "domain_balance none" in out
    saved = [json.loads(p.read_text()) for p in (tmp_path / "cli-runs").glob("*/record.json")]
    assert saved and {r["domain_balance"] for r in saved} == {"none"}
    with pytest.raises(ExperimentRunError, match="domain_balance"):
        run_experiment(spec, cfg, domain_balance="both")


def test_the_cli_hands_telemetry_to_its_module(monkeypatch):
    seen = []
    module = SimpleNamespace(main=lambda argv, config_path=None:
                             seen.append((argv, config_path)) or 3)
    monkeypatch.setitem(sys.modules, "talos.data.ingestion.telemetry", module)
    assert cli.main(["--config", "c.yml", "telemetry", "import", "--from", "d"]) == 3
    assert seen == [(["import", "--from", "d"], "c.yml")]


def test_mixed_label_methods_are_recorded_and_admitted(tmp_path, monkeypatch):
    monkeypatch.setattr(runs, "git_state", lambda *a, **k: ("abc123", False))
    lake, cfg, spec = world(tmp_path, title="toy protocol v1")
    declared = spec.path.read_text().replace(
        "net-b: {role: train}", "net-b: {role: train, labels: netem}")
    spec.path.write_text(declared)
    spec = ExperimentLoader().load(str(spec.path))
    table(lake, "net-a", 900)
    table(lake, "net-b", 900, method="netem")
    table(lake, "net-c", 600)

    report = run_experiment(spec, cfg, runs_root=tmp_path / "runs")

    methods = {"net-a": "schedule", "net-b": "netem", "net-c": "schedule"}
    assert report.dataset_labels == methods and report.canonical["rows"] == 3300
    text = report.summary()
    assert "MIXED LABEL METHODS" in text and "net-b netem" in text
    records = {r["split"]: json.loads((Path(r["path"]) / "record.json").read_text())
               for r in report.results if r["kind"] == "xgboost"}
    assert records["net-c/pooled"]["labels"] == "mixed"
    assert records["net-c/pooled"]["dataset_labels"] == methods
    assert records["net-c/single:net-a"]["labels"] == "schedule"

    # Admitted one by one through the CLI, the ledger finds every domain.
    args = ["--config", str(_config(tmp_path, lake)), "admit",
            "--experiment", str(spec.path)]
    for dataset, other in (("net-a", "net-b"), ("net-b", "net-c"), ("net-c", "net-a")):
        assert cli.main([*args, "--dataset", dataset, "--reference", other]) == 0
    ledger = spec.path.parent / "ledger.md"
    filed = run_module._write_ledger(ledger, report, False, cfg.reports / "admission")
    assert filed["refused"] is None and filed["rows_from_runs"] == 10
    assert "labels MIXED net-a=schedule net-b=netem" in ledger.read_text()
    assert cli.main([*args, "--dataset", "net-b", "--method", "netem"]) == 2


def test_no_pass_or_fail_where_the_target_fpr_is_unknown():
    frame = FlowFrame(np.zeros((100, 1), np.float32), ("f",), np.arange(100).astype(str),
                      np.full(100, "t"), np.full(100, "c"), np.repeat(np.arange(10), 10) * 600.0,
                      np.full(100, "ddos"), np.ones(100))
    results = {("xgboost", name): evaluate(np.full(100, score), frame, 0.5)
               for name, score in (("p", 1.0), ("s", 0.0))}
    splits = [SimpleNamespace(name=n, test_domain="t", pooled=n == "p", train_domains=(n,))
              for n in ("p", "s")]
    for dirty, expected in (([], "pass"), (["t"], "not computed")):
        report = SimpleNamespace(comparisons={}, fpr_not_measurable=dirty)
        run_module._compare(report, splits, results)
        row = report.comparisons["t"]["xgboost"]["families"]["ddos"]
        assert row["outcome"] == expected and row["difference"] == 1


@pytest.mark.parametrize("families", ["[]", "[benign]", "[ddos, typo]", "ddos"])
def test_a_score_limit_that_names_no_attack_family_is_refused(tmp_path, families):
    _, cfg, spec = world(tmp_path, limit=f", score_only: {families}")
    with pytest.raises(ExperimentRunError, match="score_only"):
        run_experiment(spec, cfg)


def test_the_reference_study_scores_ddos_only_on_2019():
    spec = ExperimentLoader(REAL_LEDGER.parents[1]).load("xdg")
    assert run_module._score_only(spec) == {"cic-ddos-2019": ["ddos"]}
