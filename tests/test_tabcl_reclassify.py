"""TabCL's refresh must count label changes over the WHOLE pool, not one batch."""

import numpy as np

from talos.common.duck import DuckEngine
from talos.data.labelling.behavioural.tabcl import TabCLLabeller


def _labeller(labels):
    """Only what `_reclassify` touches; the label is read off the batch itself."""
    it = object.__new__(TabCLLabeller)
    it.pseudo_labels = lambda X: labels(X[:, 0].astype(int))
    return it


def _stream(duck, rows, size):
    """`fetchmany` on the relation itself, exactly as `Vectoriser.batches` does.

    Not `rel.execute()`: that detaches the result, and the truncation this file
    guards against (2,048 of 4,000 rows kept, no error) then cannot happen.
    """
    def go():
        rel = duck.relation(f"SELECT 'u' || i AS uid, i FROM range({rows}) t(i)")
        while batch := rel.fetchmany(size):
            yield [r[0] for r in batch], np.array([[r[1]] for r in batch], dtype=float)
    return go


def test_churn_covers_every_batch():
    duck = DuckEngine()
    it = _labeller(lambda i: i * 0)
    assert it._reclassify(duck, _stream(duck, 10_000, 1_000)) == 1.0
    assert duck.one("SELECT count(*) FROM probe_now")[0] == 10_000
    # Only rows past the first batch change, so a truncated stream sees 0.
    it.pseudo_labels = lambda X: (X[:, 0] >= 7_500).astype(int)
    assert it._reclassify(duck, _stream(duck, 10_000, 1_000)) == 0.25
