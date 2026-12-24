"""The confident-learning probe: which columns it sees, and how it holds rows out.

The classifier is faked, so these check the split and the plumbing without
training anything.
"""

from __future__ import annotations

import textwrap

import numpy as np
import pytest

from talos.common.config import Config
from talos.data.feature.featureset import FeatureSet
from talos.data.labelling.base import LabellingError
from talos.data.labelling.fusion import probe as probe_module
from talos.data.labelling.fusion.fuse import FusedLabeller, FusionError, FusionReport
from talos.data.labelling.fusion.probe import OutOfSampleProbe
from talos.data.labelling.method import MethodLoader

FEATURES = textwrap.dedent("""\
    name: probe-test
    numeric:
      duration: {}
      rejected:
        screen:
          verdict: drop
""")


class Space:
    name = "toy"
    classes = ("benign", "ddos")
    n_classes = 2

    def index(self, value):
        return self.classes.index(value)


class Fake:
    """Records the `duration` values it was trained on and asked to score."""

    def __init__(self, log):
        self.log = log

    def predict_proba(self, X):
        self.log[-1]["held"] = X[:, 0].astype(int).tolist()
        return np.full((len(X), 2), 0.5)


@pytest.fixture
def features(tmp_path):
    path = tmp_path / "probe-test.yaml"
    path.write_text(FEATURES)
    return str(path)


@pytest.fixture
def duck(tmp_path):
    return Config({"lake": {"root": str(tmp_path / "lake")},
                   "reports": {"dir": str(tmp_path / "reports")}}).lake().duck


@pytest.fixture
def fits(monkeypatch):
    log: list[dict] = []
    monkeypatch.setattr(probe_module, "torch_available", lambda: True)
    monkeypatch.setattr(probe_module, "require_torch", lambda: None)
    monkeypatch.setattr(probe_module.CLASSIFIERS, "get",
                        lambda *a, **k: Fake(log))
    monkeypatch.setattr(
        OutOfSampleProbe, "_fit",
        lambda self, c, X, y, torch: log.append({"train": X[:, 0].astype(int).tolist()}))
    return log


def pool(duck, rows):
    """`rows` of (capture, ts, class). `duration` is the row number.

    No `dataset` column: the fused table has none.
    """
    values = ", ".join(
        f"('u{i:04d}', '{c}', '{ts}', '{cls}', CAST({i} AS DOUBLE), 0.0)"
        for i, (c, ts, cls) in enumerate(rows))
    duck.sql(f"CREATE OR REPLACE TEMP TABLE fused AS SELECT * FROM (VALUES {values}) "
             f"AS t(uid, capture, ts, label_class, duration, rejected)")


def run(duck, features, **settings):
    report = FusionReport("toy", "z", "s", "fused")
    probe = OutOfSampleProbe(None, Space(), {"features": features, **settings})
    probe.run(duck, report)
    return report


def test_a_rejected_column_never_reaches_the_probe(features):
    probe = OutOfSampleProbe(None, Space(), {"features": features})
    assert probe.vectoriser.columns().names == ("duration",)


def test_a_time_block_is_never_split_across_train_and_held_out(duck, features, fits):
    # Three blocks in each of four captures, five flows apiece. The same clock
    # time in another capture is another group.
    rows = [(c, block * 600 + i, "ddos" if i % 2 else "benign")
            for c in ("w", "x", "y", "z")
            for block in range(3) for i in range(5)]
    pool(duck, rows)
    report = run(duck, features)

    group = {i: (r[0], r[1] // 600) for i, r in enumerate(rows)}
    held = [i for fit in fits for i in fit["held"]]
    assert sorted(held) == list(range(len(rows)))
    for fit in fits:
        assert not {group[i] for i in fit["held"]} & {group[i] for i in fit["train"]}
    assert report.extra["oos_folds"] == 5 and report.extra["oos_groups"] == 12
    assert not report.warnings


def test_folds_repeat_under_the_same_seed(duck, features, fits):
    pool(duck, [("x", b * 600, "benign") for b in range(20)])
    run(duck, features, seed=3)
    first = [fit["held"] for fit in fits]
    fits.clear()
    run(duck, features, seed=3)
    assert [fit["held"] for fit in fits] == first


def test_too_few_groups_lowers_the_fold_count_and_says_so(duck, features, fits):
    pool(duck, [("x", b * 600 + i, "benign") for b in range(3) for i in range(4)])
    report = run(duck, features)
    assert len(fits) == 3 and report.extra["oos_folds"] == 3
    assert any("3 time block" in w for w in report.warnings)


def test_a_single_group_is_refused(duck, features, fits):
    pool(duck, [("x", i, "benign") for i in range(10)])
    with pytest.raises(LabellingError, match="time block"):
        run(duck, features)


def test_a_class_missing_from_training_is_recorded(duck, features, fits):
    rows = [("x", b * 600, "benign") for b in range(9)]
    rows += [("x", 9 * 600 + i, "ddos") for i in range(3)]   # one burst
    pool(duck, rows)
    report = run(duck, features)

    missing = report.extra["oos_untrained_classes"]
    assert [(m["class"], m["rows"]) for m in missing] == [("ddos", 3)]
    assert any("ddos" in w for w in report.warnings)


# --------------------------------------------------------------- the labeller

def labeller(tmp_path, **kwargs):
    cfg = Config({"lake": {"root": str(tmp_path / "lake")},
                  "reports": {"dir": str(tmp_path / "reports")}})
    return FusedLabeller(cfg, spec=MethodLoader().load("fused"), **kwargs)


class NoExecutemany:
    def __init__(self, con):
        self.con = con

    def __getattr__(self, name):
        assert name != "executemany", "bulk weights must be registered, not inserted"
        return getattr(self.con, name)


def test_weights_are_loaded_in_bulk_against_their_own_uid(tmp_path, monkeypatch):
    method = labeller(tmp_path)
    labels = np.array([0, 1] * 10)
    probabilities = np.eye(2)[labels] * 0.8 + 0.1
    uids = np.array([f"u{i}" for i in range(20)], dtype=object)
    monkeypatch.setattr(method, "_probabilities",
                        lambda duck, report: (uids, probabilities, labels))
    method.space = Space()
    duck = method.lake.duck
    monkeypatch.setattr(duck, "con", NoExecutemany(duck.con))

    assert method._weigh(duck, FusionReport("toy", "z", "s", "fused"))
    rows = duck.sql("SELECT uid, w FROM weights")
    assert sorted(u for u, _ in rows) == sorted(uids)
    assert all(0 < w <= 1 for _, w in rows)


def placeholder(monkeypatch, value=True):
    monkeypatch.setattr(FeatureSet, "is_placeholder",
                        property(lambda self: value), raising=False)


def test_a_placeholder_feature_set_is_refused(tmp_path, monkeypatch):
    placeholder(monkeypatch)
    monkeypatch.setattr("talos.data.labelling.fusion.fuse.torch_available",
                        lambda: True)
    monkeypatch.setattr(OutOfSampleProbe, "run", lambda *a: pytest.fail("trained"))
    method = labeller(tmp_path, allow_untrained=True)     # not the same waiver
    with pytest.raises(FusionError, match="placeholder"):
        method._probabilities(None, FusionReport("toy", "z", "s", "fused"))


def test_a_placeholder_feature_set_may_be_waived_and_is_recorded(tmp_path, monkeypatch):
    placeholder(monkeypatch)
    monkeypatch.setattr("talos.data.labelling.fusion.fuse.torch_available",
                        lambda: True)
    monkeypatch.setattr(OutOfSampleProbe, "run", lambda *a: ("k", "p", "l"))
    method = labeller(tmp_path, allow_placeholder_features=True)
    report = FusionReport("toy", "z", "s", "fused")
    assert method._probabilities(None, report) == ("k", "p", "l")
    assert any("placeholder" in w for w in report.warnings)


def test_no_placeholder_refusal_when_nothing_will_train(tmp_path, monkeypatch):
    placeholder(monkeypatch)
    monkeypatch.setattr("talos.data.labelling.fusion.fuse.torch_available",
                        lambda: False)
    monkeypatch.setattr(OutOfSampleProbe, "run", lambda *a: (None, None, None))
    method = labeller(tmp_path)
    report = FusionReport("toy", "z", "s", "fused")
    assert method._probabilities(None, report) == (None, None, None)
    assert not report.warnings
