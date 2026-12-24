"""An export must feed the model exactly what training fed it."""

from __future__ import annotations

import json
from dataclasses import dataclass, replace

import duckdb
import numpy as np
import pytest

from talos.data.feature.featureset import FeatureSetLoader
from talos.data.feature.vectorise import PassthroughVectoriser
from talos.model import export
from talos.model.export import ExportError, export_scorer, load_scorer

RAW = ("duration", "orig_ip_bytes", "resp_ip_bytes", "total_pkts",
       "proto_tcp", "proto_udp", "proto_icmp")


CAL = {"threshold": 0.067, "target_fpr": 0.01}


def export_cal(model, features, dir):
    return export_scorer(model, features, dir, **CAL)


@pytest.fixture(scope="module")
def features():
    return FeatureSetLoader().load("conn-portable")


@dataclass
class Stub:
    feature_names: tuple
    kind: str = "xgboost"

    def score(self, X):
        return np.full(len(X), 0.25)

    def save(self, dir):
        pass


@pytest.fixture
def stub(features, monkeypatch):
    model = Stub(PassthroughVectoriser(features).columns().names)
    monkeypatch.setattr(export, "_load_model", lambda dir: model)
    return model


def conn_rows(n=300):
    """Zeek-shaped rows, led by the edges: zeros, nulls, huge counts, odd protocols."""
    rng = np.random.default_rng(0)
    rows = [(0.0, 0, 0, 0, 0, "tcp"), (None, 60, 0, 1, 0, "udp"),
            (1e-6, 10**15, 10**18, 10**12, 10**12, "icmp"),
            (86400.0, 1, 10**15, 1, 3, "unknown_transport"), (2.5, 40, 40, 0, 7, None)]
    for _ in range(n - len(rows)):
        rows.append((float(rng.exponential(10)), int(rng.integers(0, 10**7)),
                     int(rng.integers(0, 10**7)), int(rng.integers(0, 5000)),
                     int(rng.integers(0, 5000)),
                     str(rng.choice(["tcp", "udp", "icmp"]))))
    return rows


def as_raw(row):
    duration, orig, resp, orig_pkts, resp_pkts, proto = row
    return {"duration": duration or 0.0, "orig_ip_bytes": orig, "resp_ip_bytes": resp,
            "total_pkts": orig_pkts + resp_pkts, "proto_tcp": proto == "tcp",
            "proto_udp": proto == "udp", "proto_icmp": proto == "icmp"}


def test_serving_reproduces_the_training_matrix(tmp_path, features, stub):
    rows = conn_rows()
    duck = duckdb.connect()
    duck.execute("CREATE TABLE conn (uid VARCHAR, duration DOUBLE, orig_ip_bytes BIGINT, "
                 "resp_ip_bytes BIGINT, orig_pkts BIGINT, resp_pkts BIGINT, proto VARCHAR)")
    values = ", ".join(
        "(" + ", ".join("NULL" if v is None else repr(v) for v in (str(i), *row)) + ")"
        for i, row in enumerate(rows))
    duck.execute(f"INSERT INTO conn VALUES {values}")
    keys, X = PassthroughVectoriser(features).matrix(duck.sql("SELECT * FROM conn"))
    trained = X.astype(np.float32)[np.argsort(keys.astype(int))]

    scorer = load_scorer(export_cal(stub, features, tmp_path))
    served = np.vstack([scorer.vector(as_raw(row)) for row in rows])

    assert scorer.required_features == frozenset(RAW)
    assert np.isfinite(served).all()
    np.testing.assert_array_equal(served, trained)
    assert scorer(as_raw(rows[0])) == 0.25


def test_dropped_features_stay_dropped(tmp_path, features, stub):
    """`build_canonical` encodes the active view, so serving must too."""
    marked = tmp_path / "marked.yaml"
    marked.write_text(features.path.read_text().replace(
        "  byte_rate:\n", "  byte_rate:\n    screen: {verdict: drop}\n"))
    screened = FeatureSetLoader().load(marked)
    stub.feature_names = PassthroughVectoriser(screened.active()).columns().names
    scorer = load_scorer(export_cal(stub, screened, tmp_path / "out"))
    assert scorer.vector(as_raw(conn_rows()[0])).shape == (1, len(stub.feature_names))
    assert "byte_rate" not in stub.feature_names


def test_serving_and_sql_disagreeing_is_refused(features, stub, monkeypatch):
    monkeypatch.setattr(export.Scorer, "_column", staticmethod(lambda c, values: 1.0))
    with pytest.raises(ExportError, match="disagree"):
        export.Scorer(stub, features, **CAL)


@pytest.mark.parametrize("name, value", [
    ("duration", None), ("duration", float("nan")), ("total_pkts", float("inf")),
    ("orig_ip_bytes", -1), ("proto_tcp", 2), ("resp_ip_bytes", "many")])
def test_bad_inputs_are_refused(tmp_path, features, stub, name, value):
    scorer = load_scorer(export_cal(stub, features, tmp_path))
    good = as_raw(conn_rows()[0])
    with pytest.raises(ValueError, match=name):
        scorer({**good, name: value})
    with pytest.raises(ValueError, match=name):
        scorer({k: v for k, v in good.items() if k != name})


def test_the_calibration_travels_with_the_export(tmp_path, features, stub):
    scorer = load_scorer(export_scorer(stub, features, tmp_path, **CAL, run_id="r7"))
    assert (scorer.threshold, scorer.target_fpr, scorer.run_id) == (0.067, 0.01, "r7")
    assert load_scorer(export_cal(stub, features, tmp_path)).run_id is None


@pytest.mark.parametrize("name, value", [
    ("threshold", float("nan")), ("threshold", 1.5), ("threshold", -0.1),
    ("threshold", None), ("target_fpr", 1.0), ("target_fpr", -0.01),
    ("target_fpr", float("inf"))])
def test_bad_calibration_is_refused(tmp_path, features, stub, name, value):
    with pytest.raises(ExportError, match=name):
        export_scorer(stub, features, tmp_path, **{**CAL, name: value})
    assert not list(tmp_path.iterdir())


def test_an_export_without_a_threshold_does_not_load(tmp_path, features, stub):
    export_cal(stub, features, tmp_path)
    path = tmp_path / export.MANIFEST_FILE
    manifest = json.loads(path.read_text())
    del manifest["threshold"]
    path.write_text(json.dumps(manifest))
    with pytest.raises(ExportError, match="no threshold"):
        load_scorer(tmp_path)


def test_an_altered_export_does_not_load(tmp_path, features, stub):
    export_cal(stub, features, tmp_path)
    copy = tmp_path / export.FEATURES_FILE
    copy.write_text(copy.read_text().replace("transform: log1p", "transform: identity"))
    with pytest.raises(ExportError, match="hashes to"):
        load_scorer(tmp_path)


def test_a_model_on_other_columns_is_refused(tmp_path, features, stub):
    export_cal(stub, features, tmp_path)
    stub.feature_names = stub.feature_names[::-1]
    with pytest.raises(ExportError, match="fitted on"):
        load_scorer(tmp_path)


def test_unexportable_models_and_sets_are_refused(tmp_path, features, stub):
    with pytest.raises(ExportError, match="isolation_forest"):
        export_cal(replace(stub, kind="isolation_forest"), features, tmp_path)
    conn = FeatureSetLoader().load("conn")
    other = Stub(PassthroughVectoriser(conn).columns().names)
    with pytest.raises(ExportError, match="one direction"):
        export_cal(other, conn, tmp_path)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("kind", ["xgboost", "random_forest"])
def test_a_trained_model_scores_the_same_after_export(tmp_path, features, kind):
    trainer = pytest.importorskip("talos.model.training.trainer")
    from talos.model.frame import FlowFrame

    names = PassthroughVectoriser(features).columns().names
    X = np.random.default_rng(1).random((80, len(names))).astype(np.float32)
    family = np.where(X[:, 0] > 0.5, "dos", "benign")
    text = np.array(["a"] * 80, dtype=object)
    frame = FlowFrame(X, names, text, text, text, np.zeros(80), family, np.ones(80))
    model = trainer.train_model(kind, frame, params={"n_estimators": 10})

    scorer = load_scorer(export_cal(model, features, tmp_path))
    for row in conn_rows(80)[:8]:
        raw = as_raw(row)
        expected = float(model.score(scorer.vector(raw))[0])
        assert scorer(raw) == pytest.approx(expected, rel=1e-12)
        assert 0.0 <= scorer(raw) <= 1.0
    assert json.loads((tmp_path / export.MANIFEST_FILE).read_text())["features"] == features.name


def test_a_forest_score_tied_with_the_threshold_does_not_alert(features, stub, monkeypatch):
    from types import SimpleNamespace
    import talos.model.export as export

    raw = {"duration": 1.0, "orig_ip_bytes": 100.0, "resp_ip_bytes": 100.0,
           "total_pkts": 2.0, "proto_tcp": 1.0, "proto_udp": 0.0, "proto_icmp": 0.0}
    model = SimpleNamespace(kind="random_forest", estimator=None)
    monkeypatch.setattr(export, "_forest_probability", lambda _e, _X: 0.1 + 0.2)
    scorer = export.Scorer(model, features, threshold=0.3, target_fpr=0.01)
    assert 0.1 + 0.2 > 0.3 and not scorer(raw) > scorer.threshold
