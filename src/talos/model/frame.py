"""The in-memory table every model stage shares.

Metadata travels beside the matrix, never inside it: a domain or capture name
that reached `X` would be the leak this project exists to measure.
"""

from __future__ import annotations

from dataclasses import dataclass, fields, replace

import numpy as np

BENIGN = "benign"

#: Width of a time block, in seconds. Flows in one block of one capture are one
#: burst, so splitting and resampling move whole blocks, never single flows.
BLOCK_SECONDS = 600


@dataclass(frozen=True)
class FlowFrame:
    """`n` flows: a feature matrix, and what is known about each row."""

    X: np.ndarray                    # (n, d) float32
    feature_names: tuple[str, ...]   # length d
    uid: np.ndarray                  # str
    domain: np.ndarray               # str, the dataset name
    capture: np.ndarray              # str
    ts: np.ndarray                   # float64, epoch seconds
    family: np.ndarray               # str, "benign" or an attack family
    weight: np.ndarray               # float64 in (0, 1], 1.0 when unweighted

    def __post_init__(self):
        n = len(self.X)
        if self.X.ndim != 2 or self.X.shape[1] != len(self.feature_names):
            raise ValueError(f"X is {self.X.shape}, but there are "
                             f"{len(self.feature_names)} feature names")
        for f in fields(self)[2:]:
            if len(getattr(self, f.name)) != n:
                raise ValueError(f"{f.name} has {len(getattr(self, f.name))} rows, X has {n}")

    def __len__(self) -> int:
        return len(self.X)

    @property
    def is_attack(self) -> np.ndarray:
        return self.family != BENIGN

    @property
    def block(self) -> np.ndarray:
        """`domain|capture|time block`: the unit that must never be divided."""
        t = np.floor(self.ts / BLOCK_SECONDS).astype(np.int64)
        return np.array([f"{d}|{c}|{b}" for d, c, b in zip(self.domain, self.capture, t)],
                        dtype=object)

    def take(self, index) -> "FlowFrame":
        return replace(self, X=self.X[index], **{
            f.name: getattr(self, f.name)[index] for f in fields(self)[2:]})
