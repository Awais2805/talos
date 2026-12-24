"""A fitted model leaving Talos: raw flow counters in, P(attack) out.

The risk is train/serve skew. An export carries a copy of the feature
declaration the model was fitted on, and serving derives every column from it.
Running the training vectoriser's SQL costs over 10 ms a row, so one row is
computed in Python instead: the declared expressions are interpreted, and each
load checks the result against that SQL before the scorer is handed out.

The calibrated threshold travels too, because reported recall and FPR describe
only that cut: a flow is an alert when `score > scorer.threshold`, strictly.
"""

from __future__ import annotations

import ast
import json
import math
import numbers
import operator
import re
import shutil
from pathlib import Path
from typing import Mapping

import duckdb
import numpy as np

from talos.common.provenance import content_sha
from talos.data.feature.featureset import LOG1P, FeatureSet, FeatureSetLoader
from talos.data.feature.vectorise import PassthroughVectoriser

FEATURES_FILE = "features.yaml"
MANIFEST_FILE = "scorer.json"

_PROTOS = ("proto_tcp", "proto_udp", "proto_icmp")

#: Each Zeek conn column a portable set may read: the SQL that yields it from
#: raw inputs, and the inputs that SQL reads. All packets are put on one side,
#: which is exact only because `_check_portable` allows the sum and nothing else.
_COLUMNS: dict[str, tuple[str, tuple[str, ...]]] = {
    "duration": ("$duration", ("duration",)),
    "orig_ip_bytes": ("$orig_ip_bytes", ("orig_ip_bytes",)),
    "resp_ip_bytes": ("$resp_ip_bytes", ("resp_ip_bytes",)),
    "orig_pkts": ("$total_pkts", ("total_pkts",)),
    "resp_pkts": ("CAST(0 AS DOUBLE)", ()),
    "proto": ("CASE WHEN $proto_tcp = 1 THEN 'tcp' WHEN $proto_udp = 1 THEN 'udp' "
              "WHEN $proto_icmp = 1 THEN 'icmp' END", _PROTOS),
}
_PACKET_SUM = "orig_pkts + resp_pkts"

_OPERATORS = {ast.Add: operator.add, ast.Sub: operator.sub,
              ast.Mult: operator.mul, ast.Div: operator.truediv}

#: Raw rows every load compares against the SQL: all zero, ordinary, enormous.
_PROBES = tuple(
    {"duration": d, "orig_ip_bytes": o, "resp_ip_bytes": r, "total_pkts": n,
     "proto_tcp": p == 0, "proto_udp": p == 1, "proto_icmp": p == 2}
    for d, o, r, n, p in ((0, 0, 0, 0, 0), (1.5, 400, 9000, 12, 1),
                          (1e-6, 1e15, 0, 1e12, 2), (86400, 0, 1e18, 1, 3)))


class ExportError(Exception):
    pass


def _check_portable(features: FeatureSet) -> tuple[str, ...]:
    """The conn columns the set reads, refusing what serving could not supply."""
    exprs = [f.expr for f in (*features.numeric, *features.categorical)]
    for expr in exprs:
        if re.search(r"\b(orig|resp)_pkts\b", expr.replace(_PACKET_SUM, "")):
            raise ExportError(
                f"{features.name}: {expr!r} reads one direction's packet count. "
                f"Serving only knows the total, so write `{_PACKET_SUM}`")
    return tuple(c for c in _COLUMNS
                 if any(re.search(rf"\b{c}\b", e) for e in exprs))


def _interpret(node: ast.AST, row: Mapping):
    """One declared expression over one row, with SQL's NULL rules."""
    if isinstance(node, ast.Name):
        return row[node.id]
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return float(node.value)
    if isinstance(node, ast.BinOp) and type(node.op) in _OPERATORS:
        left, right = _interpret(node.left, row), _interpret(node.right, row)
        if left is None or right is None:
            return None
        return _OPERATORS[type(node.op)](left, right)
    if (isinstance(node, ast.Call) and getattr(node.func, "id", "") == "nullif"
            and len(node.args) == 2):
        value, other = (_interpret(a, row) for a in node.args)
        return None if value == other else value
    raise ExportError(f"serving cannot evaluate {ast.unparse(node)!r}: only columns, "
                      f"numbers, + - * / and nullif")


def _parse(expr: str) -> ast.AST:
    try:
        return ast.parse(expr, mode="eval").body
    except SyntaxError:
        raise ExportError(f"serving cannot evaluate {expr!r}") from None


def _check_calibration(threshold: float, target_fpr: float) -> None:
    for name, value in (("threshold", threshold), ("target_fpr", target_fpr)):
        if (isinstance(value, bool) or not isinstance(value, numbers.Real)
                or not math.isfinite(value)):
            raise ExportError(f"{name} must be a finite number, got {value!r}")
    if not 0 <= threshold <= 1:
        raise ExportError(f"threshold must be in [0, 1], got {threshold}")
    if not 0 <= target_fpr < 1:
        raise ExportError(f"target_fpr must be in [0, 1), got {target_fpr}")


class Scorer:
    """One loaded export. Call it with a mapping of raw input name to number.

    Alert when the result is above `threshold`; a score equal to it is not one.
    `target_fpr` is the false-positive rate the threshold was calibrated for.
    """

    def __init__(self, model, features: FeatureSet, *, threshold: float,
                 target_fpr: float, run_id: str | None = None):
        _check_calibration(threshold, target_fpr)
        self.threshold = float(threshold)
        self.target_fpr = float(target_fpr)
        self.run_id = run_id
        features = features.active()            # the view `build_canonical` encodes
        self._columns = _check_portable(features)
        self.required_features = frozenset(
            name for c in self._columns for name in _COLUMNS[c][1])
        self._model = model
        self._numeric = tuple((f, _parse(f.expr)) for f in features.numeric)
        self._categorical = tuple((c, _parse(c.expr)) for c in features.categorical)
        self._check_against_sql(features)

    def _check_against_sql(self, features: FeatureSet) -> None:
        vectoriser = PassthroughVectoriser(features)
        source = ", ".join(f"{_COLUMNS[c][0]} AS {c}" for c in self._columns)
        sql = (f"SELECT {vectoriser.select_list()} "
               f"FROM (SELECT '' AS uid, {source})")
        with duckdb.connect(config={"threads": 1}) as duck:
            for probe in _PROBES:
                values = {k: float(probe[k]) for k in self.required_features}
                try:
                    row = duck.execute(sql, values).fetchone()[1:]    # [0] is the key
                except duckdb.Error as exc:
                    raise ExportError(f"{features.name} cannot be computed from the "
                                      f"portable inputs: {exc}") from exc
                expected = np.array(row, dtype=np.float32)
                if not np.allclose(self.vector(probe)[0], expected, rtol=1e-6, atol=0):
                    raise ExportError(f"{features.name}: serving and the training "
                                      f"SQL disagree on {values}")

    def vector(self, raw: Mapping[str, float]) -> np.ndarray:
        """The model's input row, `(1, d)` float32 as in a `FlowFrame`."""
        values = {name: self._number(raw, name) for name in self.required_features}
        row = {c: self._column(c, values) for c in self._columns}
        out: list[float] = []
        for feature, expr in self._numeric:
            found = _interpret(expr, row)
            value = feature.missing if found is None else found
            if feature.transform == LOG1P:
                value = math.log(1 + max(value, 0.0))      # as the SQL writes it
            if feature.standardised:
                value = (value - feature.centre) / feature.scale
            out.append(value)
            if feature.indicator:
                out.append(float(found is None))
        for feature, expr in self._categorical:
            found = _interpret(expr, row)
            out.extend(float(found == v) for v in feature.values)
            out.append(float(found not in feature.values))
        return np.array([out], dtype=np.float32)

    @staticmethod
    def _column(column: str, values: Mapping[str, float]):
        """One conn column from the raw inputs; `_COLUMNS` in Python."""
        if column == "proto":
            return next((p[len("proto_"):] for p in _PROTOS if values[p] == 1), None)
        if column == "resp_pkts":
            return 0.0
        return values[_COLUMNS[column][1][0]]

    @staticmethod
    def _number(raw: Mapping[str, float], name: str) -> float:
        if name not in raw:
            raise ValueError(f"missing input {name!r}")
        try:
            value = float(raw[name])
        except (TypeError, ValueError, OverflowError):
            raise ValueError(f"input {name!r} is not a number: {raw[name]!r}") from None
        if not math.isfinite(value) or value < 0:
            raise ValueError(f"input {name!r} must be finite and not negative, "
                             f"got {value}")
        if name in _PROTOS and value not in (0.0, 1.0):
            raise ValueError(f"input {name!r} must be 0 or 1, got {value}")
        return value

    def __call__(self, raw: Mapping[str, float]) -> float:
        X = self.vector(raw)
        if self._model.kind == "random_forest":
            score = _forest_probability(self._model.estimator, X)
            # Forest scores tie heavily and the threshold is usually one of the
            # tied values. Summing the trees in another order moves the last
            # digit, which would turn every flow at the threshold into an alert.
            if abs(score - self.threshold) < 1e-12:
                score = self.threshold
        else:
            score = float(self._model.score(X)[0])
        if not 0.0 <= score <= 1.0:
            raise ExportError(f"the model returned {score}, which is not a probability")
        return score


def _forest_probability(forest, X: np.ndarray) -> float:
    """`predict_proba` for one row, without sklearn's per-call thread pool.

    That pool makes a single row take tens of milliseconds; walking the trees
    here gives the same mean in a few.
    """
    total = 0.0
    for tree in forest.estimators_:
        leaf = tree.tree_.predict(X)[0]
        total += leaf[1] / leaf.sum()
    return float(total / len(forest.estimators_))


def _check_model(model, features: FeatureSet) -> tuple[str, ...]:
    features = features.active()
    if model.kind == "isolation_forest":
        raise ExportError("isolation_forest scores are not probabilities, so it "
                          "cannot be exported as P(attack)")
    columns = PassthroughVectoriser(features).columns().names
    if tuple(model.feature_names) != columns:
        raise ExportError(
            f"the model was fitted on {list(model.feature_names)}, but feature set "
            f"{features.name} produces {list(columns)}")
    return columns


def export_scorer(model, features: FeatureSet, dir: str | Path, *,
                  threshold: float, target_fpr: float,
                  run_id: str | None = None) -> Path:
    """Write the model, its feature declaration and the manifest binding them."""
    if content_sha(features.path) != features.sha:
        raise ExportError(f"{features.path} has changed since it was loaded")
    # What is copied is the file, so the file must describe the model on its own.
    declared = FeatureSetLoader().load(features.path)
    columns = _check_model(model, declared)
    # Refuses unportable sets and bad calibration before anything is written.
    Scorer(model, declared, threshold=threshold, target_fpr=target_fpr)
    dir = Path(dir)
    dir.mkdir(parents=True, exist_ok=True)
    model.save(dir)
    shutil.copyfile(features.path, dir / FEATURES_FILE)
    (dir / MANIFEST_FILE).write_text(json.dumps(
        {"features": declared.name, "features_sha": declared.sha,
         "feature_names": list(columns), "threshold": float(threshold),
         "target_fpr": float(target_fpr), "run_id": run_id}, indent=2) + "\n")
    return dir


def _load_model(dir: Path):
    from talos.model.training.trainer import load_model
    return load_model(dir)


def load_scorer(dir: str | Path) -> Scorer:
    """Load an export, refusing one whose parts no longer belong together."""
    dir = Path(dir)
    for name in (MANIFEST_FILE, FEATURES_FILE):
        if not (dir / name).is_file():
            raise ExportError(f"{dir} is not a scorer export: no {name}")
    manifest = json.loads((dir / MANIFEST_FILE).read_text())
    absent = [k for k in ("threshold", "target_fpr") if k not in manifest]
    if absent:
        raise ExportError(f"{dir / MANIFEST_FILE} has no {' or '.join(absent)}: it "
                          f"predates calibrated exports, so nothing says when to "
                          f"alert. Export the model again")
    sha = content_sha(dir / FEATURES_FILE)
    if sha != manifest["features_sha"]:
        raise ExportError(f"{dir / FEATURES_FILE} hashes to {sha}, but the model was "
                          f"exported with {manifest['features_sha']}")
    features = FeatureSetLoader().load(dir / FEATURES_FILE)
    model = _load_model(dir)
    if list(_check_model(model, features)) != manifest["feature_names"]:
        raise ExportError(f"{dir}: the feature columns differ from those at export")
    return Scorer(model, features, threshold=manifest["threshold"],
                  target_fpr=manifest["target_fpr"], run_id=manifest.get("run_id"))
