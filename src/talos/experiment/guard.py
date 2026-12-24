"""Enforce the roles an experiment declares.

A role written in YAML stops nothing by itself. Anything about to train on a
dataset, or to draw a training pool from one, asks here first, so a holdout is
refused out loud instead of quietly joining the pool.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Iterable

from talos.experiment.loader import ExperimentError
from talos.experiment.spec import ExperimentSpec

if TYPE_CHECKING:                  # the guard reads one attribute off it
    from talos.data.labelling.behavioural.pool import Partition


class RoleError(ExperimentError):
    pass


def require_trainable(spec: ExperimentSpec, datasets: Iterable[str]) -> None:
    """Raise unless every dataset has role `train` in this experiment.

    All offenders are named at once, each with its role and the declared reason:
    `unassigned` is as much a refusal as `holdout`.
    """
    refused = []
    for name in sorted(set(datasets)):
        role = spec.role(name)
        if role != "train":
            reason = spec.reason(name) or "no reason declared"
            refused.append(f"{name}: role {role} ({reason})")
    if refused:
        raise RoleError(f"experiment {spec.name!r} does not allow training on:\n  "
                        + "\n  ".join(refused))


def require_consistent_pools(spec: ExperimentSpec, partition: Partition) -> None:
    """Refuse a pool partition that draws from any dataset not `train` here.

    A partition lists its own datasets, in its own file, so it can drift from
    the experiment whose roles it is meant to respect.
    """
    try:
        require_trainable(spec, partition.datasets)
    except RoleError as exc:
        raise RoleError(f"pool partition {partition.name!r}: {exc}") from None
