"""Fit one attack-vs-benign model, score it, and put it on disk.

Three kinds behind one interface, so an experiment can swap the model without
touching the splits or the metrics.

Imbalance and weights. `frame.weight` says how far each label is trusted; class
balance says attacks must not be drowned by benign flows. They are combined once,
here, as

    w_i' = w_i * W / (2 * W_class(i))

where `W` is the total weight and `W_class` the total weight of the row's class.
Each class then carries `W / 2`, rows keep their relative weight inside their
class, and the total stays `W`, so regularisation measured in weight
(`min_child_weight`, `reg_lambda`) means what it did before. The balance is over
weight, not row counts, which is why the libraries' own `class_weight` and
`scale_pos_weight` are refused: they count rows, and on top of this would correct
twice.

Domain balance (`domain_balance="equal"`, the default). One network can hold
thirty times the flows of another and would then decide the model. Within each
class, every training domain that has the class gets the same total:

    w_i'' = w_i * W / (2 * D_class(i) * W_cell(i))

where `D_class` is the number of domains with rows of that class and `W_cell`
the total weight of the row's (domain, class) cell. Classes still carry `W / 2`
each, rows keep their relative weight inside their cell, and the total stays `W`.
A domain lacking a class takes no share of it, so the others split that class
and the domain's overall total is smaller. With one training domain this is
exactly the class balance above, which is what `"none"` always applies.
The isolation forest has one class, benign, and balances domains over it.

A saved sklearn model is a joblib pickle: loading it runs whatever it contains.
A model directory is trusted input; never load one you did not write. XGBoost
models are saved as UBJ, which holds no code.
"""

from __future__ import annotations

import importlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

import numpy as np

from talos.model.frame import FlowFrame

#: Two threads by default: the shared laptop matters more than the fit time.
DEFAULTS: dict[str, dict[str, Any]] = {
    "xgboost": {"n_estimators": 200, "max_depth": 6, "learning_rate": 0.1,
                "n_jobs": 2},
    "random_forest": {"n_estimators": 100, "n_jobs": 2},
    "isolation_forest": {"n_estimators": 100, "n_jobs": 2},
}

#: XGBoost only warns about a parameter it does not know, and the run record
#: would then claim a setting that was never applied.
XGBOOST_PARAMS = frozenset({
    "n_estimators", "max_depth", "learning_rate", "min_child_weight", "gamma",
    "subsample", "colsample_bytree", "colsample_bylevel", "reg_lambda",
    "reg_alpha", "max_bin", "n_jobs"})

#: "equal": every training domain carries the same weight within a class.
DOMAIN_BALANCE = ("equal", "none")

#: Set by `train_model` itself, so a caller's value would be a second correction
#: or a second seed.
RESERVED = frozenset({"class_weight", "scale_pos_weight", "sample_weight",
                      "seed", "random_state"})

META = "model_meta.json"
MODEL_FILES = {"xgboost": "model.ubj", "random_forest": "model.joblib",
               "isolation_forest": "model.joblib"}


class TrainingError(ValueError):
    """The data, the parameters or the matrix cannot be used."""


def _require(module: str):
    try:
        return importlib.import_module(module)
    except ImportError as exc:
        raise ImportError(
            f"{module} is not installed. Install the model extra: "
            f"pip install 'talos[model]'") from exc


def _matrix(X, width: int) -> np.ndarray:
    with np.errstate(over="ignore"):              # an overflow is reported below
        X = np.asarray(X, dtype=np.float32)
    if X.ndim != 2 or X.shape[1] != width:
        raise TrainingError(f"X is {X.shape}, but the model takes {width} features")
    bad = ~np.isfinite(X)
    if bad.any():
        raise TrainingError(f"X has {int(bad.sum())} non-finite values, in columns "
                            f"{np.flatnonzero(bad.any(axis=0)).tolist()}")
    return X


def balanced_weights(weight: np.ndarray, is_attack: np.ndarray,
                     domain: np.ndarray | None = None) -> np.ndarray:
    """Give both classes half the total weight, and within a class each domain
    the same share (one share when `domain` is None). See the module docstring."""
    out = np.array(weight, dtype=np.float64)
    total = out.sum()
    for rows in (is_attack, ~is_attack):
        cells = _cells(rows, domain)
        for cell in cells:
            out[cell] *= total / (2 * len(cells) * out[cell].sum())
    return out


def _cells(rows: np.ndarray, domain: np.ndarray | None) -> list[np.ndarray]:
    """`rows` split by domain, as masks; only domains with such rows."""
    if domain is None:
        return [rows]
    return [rows & (domain == d) for d in np.unique(domain[rows])]


@dataclass(frozen=True)
class FittedModel:
    """A trained model and what is needed to use it again."""

    kind: str
    feature_names: tuple[str, ...]
    params: Mapping[str, Any]          # every setting used, not only the overrides
    seed: int
    estimator: Any                     # xgboost Booster or sklearn estimator
    #: How the training domains were weighted; "none" for models saved before.
    domain_balance: str = "none"

    def score(self, X) -> np.ndarray:
        """One float64 per row; higher is more attack-like.

        The scale differs by kind, so a threshold belongs to one fitted model.
        """
        X = _matrix(X, len(self.feature_names))
        if not len(X):
            return np.empty(0, dtype=np.float64)
        if self.kind == "xgboost":
            xgb = _require("xgboost")
            margin = self.estimator.predict(
                xgb.DMatrix(X, nthread=self.params["n_jobs"]), output_margin=True)
            # In float64: float32 probabilities tie at 1.0, and the low
            # false-positive thresholds are read from exactly that tail.
            return 1.0 / (1.0 + np.exp(-margin.astype(np.float64)))
        if self.kind == "random_forest":
            return self.estimator.predict_proba(X)[:, 1]
        return -self.estimator.score_samples(X)

    def save(self, directory) -> None:
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / MODEL_FILES[self.kind]
        if self.kind == "xgboost":
            self.estimator.save_model(path)
        else:
            _require("joblib").dump(self.estimator, path)
        meta = {"kind": self.kind, "feature_names": list(self.feature_names),
                "params": dict(self.params), "seed": self.seed,
                "domain_balance": self.domain_balance}
        (directory / META).write_text(json.dumps(meta, indent=2) + "\n")


def load_model(directory) -> FittedModel:
    """Read a saved model. The directory is trusted input (see module docstring)."""
    directory = Path(directory)
    if not (directory / META).is_file():
        raise TrainingError(f"{directory} has no {META}: not a saved model")
    meta = json.loads((directory / META).read_text())
    kind = meta["kind"]
    if kind not in MODEL_FILES:
        raise TrainingError(f"{directory / META} names unknown kind {kind!r}")
    path = directory / MODEL_FILES[kind]
    if not path.is_file():
        raise TrainingError(f"{path} is missing")
    if kind == "xgboost":
        estimator = _require("xgboost").Booster(
            params={"nthread": meta["params"]["n_jobs"]}, model_file=path)
    else:
        _require("sklearn")
        estimator = _require("joblib").load(path)
    return FittedModel(kind, tuple(meta["feature_names"]), meta["params"],
                       meta["seed"], estimator, meta.get("domain_balance", "none"))


def train_model(kind: str, frame: FlowFrame, *, seed: int = 0,
                params: Mapping[str, Any] | None = None,
                domain_balance: str = "equal") -> FittedModel:
    """Fit `kind` to `frame`: attack against benign, weighted by `frame.weight`,
    with domains weighted as `domain_balance` says (see the module docstring).

    `isolation_forest` sees the benign rows only, and never an attack label.
    """
    if kind not in DEFAULTS:
        raise TrainingError(f"unknown model kind {kind!r}. Have: {', '.join(DEFAULTS)}")
    if domain_balance not in DOMAIN_BALANCE:
        raise TrainingError(f"domain_balance {domain_balance!r} is not one of "
                            f"{', '.join(DOMAIN_BALANCE)}")
    params = dict(params or {})
    if reserved := sorted(RESERVED & params.keys()):
        raise TrainingError(f"params may not set {reserved}: the seed is an argument "
                            f"and class balance is applied through the weights")
    if kind == "xgboost" and (unknown := sorted(params.keys() - XGBOOST_PARAMS)):
        raise TrainingError(f"unknown xgboost params {unknown}. "
                            f"Have: {', '.join(sorted(XGBOOST_PARAMS))}")
    params = {**DEFAULTS[kind], **params}

    X = _matrix(frame.X, len(frame.feature_names))
    weight = np.asarray(frame.weight, dtype=np.float64)
    if not (np.isfinite(weight) & (weight > 0)).all():
        raise TrainingError("sample weights must all be finite and above 0")
    attack = np.asarray(frame.is_attack, dtype=bool)
    domain = frame.domain if domain_balance == "equal" else None

    if kind == "isolation_forest":
        benign = ~attack
        if not benign.any():
            raise TrainingError("isolation_forest fits benign rows, and there are none")
        ensemble = _require("sklearn.ensemble")
        w = weight[benign]
        if domain is not None:
            total = w.sum()
            cells = _cells(np.ones(len(w), dtype=bool), domain[benign])
            for cell in cells:
                w[cell] *= total / (len(cells) * w[cell].sum())
        estimator = ensemble.IsolationForest(random_state=seed, **params)
        # Any sample_weight makes sklearn draw each tree's rows with replacement,
        # so equal weights, which say nothing, are not passed.
        estimator.fit(X[benign], sample_weight=None if (w == w[0]).all() else w)
    else:
        if attack.all() or not attack.any():
            raise TrainingError(
                f"{kind} needs both classes; the training data has {int(attack.sum())} "
                f"attack and {int((~attack).sum())} benign rows")
        w = balanced_weights(weight, attack, domain)
        y = attack.astype(np.int32)
        if kind == "xgboost":
            xgb = _require("xgboost")
            booster = {k: v for k, v in params.items()
                       if k not in ("n_estimators", "n_jobs")}
            booster.update(objective="binary:logistic", tree_method="hist",
                           nthread=params["n_jobs"], seed=seed)
            data = xgb.DMatrix(X, label=y, weight=w, nthread=params["n_jobs"])
            estimator = xgb.train(booster, data, num_boost_round=params["n_estimators"])
        else:
            ensemble = _require("sklearn.ensemble")
            estimator = ensemble.RandomForestClassifier(random_state=seed, **params)
            estimator.fit(X, y, sample_weight=w)
    return FittedModel(kind, tuple(frame.feature_names), params, int(seed), estimator,
                       domain_balance)
