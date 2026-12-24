import json
import sys

import numpy as np
import pytest

from talos.model.frame import FlowFrame
from talos.model.training.trainer import (
    TrainingError, balanced_weights, load_model, train_model)

pytest.importorskip("xgboost")
pytest.importorskip("sklearn")

KINDS = ("xgboost", "random_forest", "isolation_forest")
SUPERVISED = KINDS[:2]
SMALL = {"n_estimators": 10}


def frame(X, attack, weight=None):
    X = np.asarray(X, dtype=np.float32)
    n = len(X)
    return FlowFrame(
        X=X, feature_names=tuple(f"f{i}" for i in range(X.shape[1])),
        uid=np.array([str(i) for i in range(n)]), domain=np.full(n, "toy"),
        capture=np.full(n, "c"), ts=np.arange(n, dtype=float),
        family=np.where(np.asarray(attack, dtype=bool), "dos", "benign"),
        weight=np.ones(n) if weight is None else np.asarray(weight, dtype=float))


def toy(n=80, n_attack=16, seed=1):
    rng = np.random.default_rng(seed)
    attack = np.arange(n) < n_attack
    X = rng.normal(size=(n, 3))
    X[attack] += 1.5
    return frame(X, attack)


@pytest.mark.parametrize("kind", KINDS)
def test_attacks_score_higher(kind):
    data = toy()
    scores = train_model(kind, data, params=SMALL).score(data.X)
    assert scores.shape == (len(data),) and scores.dtype == np.float64
    assert scores[data.is_attack].mean() > scores[~data.is_attack].mean()


@pytest.mark.parametrize("kind", SUPERVISED)
def test_sample_weights_change_the_model(kind):
    """Two points carry both labels, so only the weights can rank them."""
    X = np.repeat([[0.0], [1.0]], 40, axis=0)
    attack = np.tile([True, False], 40)
    at_one = X[:, 0] == 1
    trusted = np.where(attack == at_one, 1.0, 0.05)
    points = [[0.0], [1.0]]

    low, high = train_model(kind, frame(X, attack, trusted), params=SMALL).score(points)
    assert high > low
    low, high = train_model(
        kind, frame(X, attack, 1.05 - trusted), params=SMALL).score(points)
    assert high < low


def test_sample_weights_change_the_isolation_forest():
    X = np.concatenate([np.random.default_rng(0).normal(c, 0.1, (200, 2))
                        for c in (0, 5)])
    benign = np.zeros(400, dtype=bool)
    rare_second = np.repeat([1.0, 0.01], 200)
    first, second = train_model(
        "isolation_forest", frame(X, benign, rare_second),
        params={"n_estimators": 50}).score([[0.0, 0.0], [5.0, 5.0]])
    assert second > first


def test_balance_is_over_weight_and_keeps_order_within_a_class():
    weight = np.array([1.0, 0.5, 1.0, 1.0, 0.2, 0.8])
    attack = np.array([True, True, False, False, False, False])
    out = balanced_weights(weight, attack)
    assert out[attack].sum() == pytest.approx(weight.sum() / 2)
    assert out[~attack].sum() == pytest.approx(weight.sum() / 2)
    assert out[0] / out[1] == pytest.approx(2.0)
    assert out[4] / out[5] == pytest.approx(0.25)


def test_rare_attacks_are_not_drowned():
    """One point, 1 attack in 20: balanced, it is a coin toss and not 0.05."""
    attack = np.arange(200) % 20 == 0
    model = train_model("xgboost", frame(np.zeros((200, 1)), attack), params=SMALL)
    assert model.score([[0.0]])[0] == pytest.approx(0.5, abs=0.02)


def test_isolation_forest_ignores_attack_rows():
    data = toy()
    all_rows = train_model("isolation_forest", data, params=SMALL)
    benign = train_model("isolation_forest", data.take(~data.is_attack), params=SMALL)
    assert np.array_equal(all_rows.score(data.X), benign.score(data.X))


@pytest.mark.parametrize("kind", SUPERVISED)
@pytest.mark.parametrize("only", [True, False])
def test_single_class_is_refused(kind, only):
    data = toy()
    with pytest.raises(TrainingError, match="both classes"):
        train_model(kind, data.take(data.is_attack == only))


def test_isolation_forest_without_benign_rows_is_refused():
    data = toy()
    with pytest.raises(TrainingError, match="benign"):
        train_model("isolation_forest", data.take(data.is_attack))


@pytest.mark.parametrize("value", [np.nan, np.inf])
def test_non_finite_values_are_refused(value):
    data = toy()
    model = train_model("xgboost", data, params=SMALL)
    data.X[3, 1] = value
    with pytest.raises(TrainingError, match="non-finite"):
        train_model("xgboost", data)
    with pytest.raises(TrainingError, match="non-finite"):
        model.score(data.X)


def test_bad_weights_are_refused():
    data = toy()
    data.weight[0] = 0.0
    with pytest.raises(TrainingError, match="weights"):
        train_model("xgboost", data)


@pytest.mark.parametrize("kind", KINDS)
def test_wrong_width_is_refused(kind):
    model = train_model(kind, toy(), params=SMALL)
    with pytest.raises(TrainingError, match="3 features"):
        model.score(np.zeros((2, 4)))


def test_bad_kind_and_params_are_refused():
    data = toy()
    with pytest.raises(TrainingError, match="unknown model kind"):
        train_model("svm", data)
    with pytest.raises(TrainingError, match="scale_pos_weight"):
        train_model("xgboost", data, params={"scale_pos_weight": 4})
    with pytest.raises(TrainingError, match="class_weight"):
        train_model("random_forest", data, params={"class_weight": "balanced"})
    with pytest.raises(TrainingError, match="max_dept"):
        train_model("xgboost", data, params={"max_dept": 3})


@pytest.mark.parametrize("kind", KINDS)
def test_same_seed_same_scores(kind):
    data = toy(n=400, n_attack=80)
    params = {**SMALL, "subsample": 0.5} if kind == "xgboost" else SMALL
    a, b, c = (train_model(kind, data, seed=s, params=params).score(data.X)
               for s in (3, 3, 4))
    assert np.array_equal(a, b)
    assert not np.array_equal(a, c)


@pytest.mark.parametrize("kind", KINDS)
def test_save_and_load_round_trip(kind, tmp_path):
    data = toy()
    model = train_model(kind, data, seed=5, params=SMALL)
    model.save(tmp_path / "m")
    loaded = load_model(tmp_path / "m")
    assert np.array_equal(model.score(data.X), loaded.score(data.X))
    assert (loaded.kind, loaded.feature_names, loaded.seed) == (
        kind, data.feature_names, 5)
    meta = json.loads((tmp_path / "m" / "model_meta.json").read_text())
    assert meta["params"] == dict(model.params)
    assert meta["params"]["n_jobs"] == 2
    assert meta["params"]["n_estimators"] == 10
    saved = {p.name for p in (tmp_path / "m").iterdir()}
    expected = "model.ubj" if kind == "xgboost" else "model.joblib"
    assert saved == {"model_meta.json", expected}


def test_loading_an_empty_directory_is_refused(tmp_path):
    with pytest.raises(TrainingError, match="not a saved model"):
        load_model(tmp_path)


@pytest.mark.parametrize("kind, module", [("xgboost", "xgboost"),
                                          ("random_forest", "sklearn.ensemble")])
def test_a_missing_dependency_names_the_extra(kind, module, monkeypatch):
    monkeypatch.setitem(sys.modules, module, None)      # makes the import fail
    with pytest.raises(ImportError, match=r"talos\[model\]"):
        train_model(kind, toy())
