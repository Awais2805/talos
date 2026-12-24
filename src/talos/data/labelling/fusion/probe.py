"""Out-of-sample probabilities for the noise estimate (Eq. 18-19).

F-fold cross-validation over the fused pool: each row is scored by a model that
never saw it. In-sample probabilities would make every self-confidence, every
threshold and every MAD optimistic, and the whole noise estimate with them.

Folds hold whole time blocks of one capture, never single flows. Flows of one
flood are near-copies, so a random split trains on the twins of the rows it
then calls unseen.
"""

from __future__ import annotations

import numpy as np

from talos.data.feature.featureset import DEFAULT_FEATURES, FeatureSetLoader
from talos.data.feature.vectorise import build as build_vectoriser
from talos.data.labelling.base import LabellingError
from talos.data.labelling.behavioural.training import minibatches, train
from talos.model.frame import BLOCK_SECONDS
from talos.parts.base import CLASSIFIERS
from talos.parts.mlp import require_torch, torch_available

#: Paper's CV classifier, Table VII (Confident Learning column).
DEFAULTS = {"folds": 5, "hidden": [128, 64], "dropout": 0.20, "lr": 1e-3,
            "batch": 64, "epochs": 30, "classifier": "mlp", "seed": 0}


class OutOfSampleProbe:
    """Trains F models, each scoring the fold it was not trained on."""

    def __init__(self, method, space, settings: dict):
        self.method = method
        self.space = space
        self.settings = {**DEFAULTS, **(settings or {})}
        # `.active()`, as the branches do: a column the screen rejected must not
        # come back through the model that weighs their labels.
        self.features = FeatureSetLoader().load(
            self.settings.get("features", DEFAULT_FEATURES)).active()
        self.vectoriser = build_vectoriser(
            self.settings.get("vectoriser", "passthrough"), self.features)

    def run(self, duck, report):
        """`(keys, probabilities, labels)`, all from the one scan that built them."""
        if not torch_available():
            raise LabellingError(
                "confident learning needs out-of-sample probabilities, which "
                "need a model to produce. PyTorch is not installed.")
        torch = require_torch()

        # One column, read in the same scan as the features: the label and the
        # group a row is held out with. `ts` may be VARCHAR. The pool is one
        # dataset (`joined` drops the column), so capture and block name a group.
        rel = duck.relation(f"""
            SELECT *, {{'label': label_class, 'block': concat_ws('|', capture,
                       floor(CAST(ts AS DOUBLE) / {BLOCK_SECONDS})::BIGINT)}} AS target
            FROM fused ORDER BY uid""")
        keys, X, targets = self.vectoriser.labelled_matrix(rel, "target")
        labels = np.array([self.space.index(str(t["label"])) for t in targets],
                          dtype=np.int64)

        assignment, folds = self._folds([t["block"] for t in targets], report)
        probabilities = np.zeros((len(labels), self.space.n_classes))
        untrained: list[dict] = []
        for fold in range(folds):
            held = assignment == fold
            untrained += [
                {"fold": fold, "class": self.space.classes[c],
                 "rows": int((labels[held] == c).sum())}
                for c in np.setdiff1d(labels[held], labels[~held])]
            classifier = CLASSIFIERS.get(
                self.settings["classifier"], input_dim=X.shape[1],
                n_classes=self.space.n_classes, hidden=self.settings["hidden"],
                dropout=float(self.settings["dropout"]),
                seed=int(self.settings["seed"]) + fold, device="cpu")
            self._fit(classifier, X[~held], labels[~held], torch)
            probabilities[held] = classifier.predict_proba(X[held])

        report.extra["oos_folds"] = folds
        if untrained:
            report.extra["oos_untrained_classes"] = untrained
            report.warnings += (
                "a fold's training data held no example of a class it scored ("
                + ", ".join(f"{u['class']}: {u['rows']} rows in fold {u['fold']}"
                            for u in untrained)
                + "). Their out-of-sample probability says nothing about their "
                  "labels, so their weights are not evidence of noise.",)
        return keys, probabilities, labels

    def _folds(self, blocks: list[str], report):
        """`(fold per row, fold count)`, whole blocks at a time, seeded.

        Largest block first into the emptiest fold, so folds stay near equal in
        rows; the seed orders blocks of equal size.
        """
        names, group, sizes = np.unique(np.array(blocks, dtype=str),
                                        return_inverse=True, return_counts=True)
        if len(names) < 2:
            raise LabellingError(
                f"the pool holds {len(names)} time block(s) of {BLOCK_SECONDS} s, "
                f"so no row can be scored by a model that did not see its block. "
                f"Fuse a longer capture, or more captures.")

        wanted = int(self.settings["folds"])
        folds = min(wanted, len(names))
        report.extra["oos_groups"] = len(names)
        if folds < wanted:
            report.warnings += (
                f"only {len(names)} time block(s) in the pool, so cross-validation "
                f"ran {folds} folds, not the declared {wanted}.",)

        rng = np.random.default_rng(int(self.settings["seed"]))
        order = rng.permutation(len(names))
        order = order[np.argsort(-sizes[order], kind="stable")]
        fold_of = np.empty(len(names), dtype=np.int64)
        load = np.zeros(folds, dtype=np.int64)
        for block in order:
            fold_of[block] = load.argmin()
            load[fold_of[block]] += sizes[block]
        return fold_of[group], folds

    def _fit(self, classifier, X, y, torch) -> None:
        def loss_fn(features, target):
            return torch.nn.functional.cross_entropy(
                classifier.module(features), target)

        train([classifier],
              minibatches(int(self.settings["batch"]), X, y,
                          seed=int(self.settings["seed"])),
              loss_fn, epochs=int(self.settings["epochs"]),
              lr=float(self.settings["lr"]), device="cpu")
