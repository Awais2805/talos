"""Which rows train, calibrate and test, for pooled versus single-domain runs.

Protocol track 1 (zero-shot): nothing from the test domain is used, so
calibration comes from whole time blocks held out of the training domains.
Each domain's calibration blocks are chosen once, from the seed and the block
name alone. A single-domain run therefore calibrates on exactly its domain's
share of the pooled calibration, whatever domain is being tested.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

import numpy as np

from talos.model.frame import FlowFrame


class LeakageError(ValueError):
    """A split lets the model see something it is about to be scored on."""


@dataclass(frozen=True)
class Split:
    name: str
    test_domain: str
    train_domains: tuple[str, ...]
    pooled: bool
    train: np.ndarray         # row indices into the frame
    calibration: np.ndarray   # row indices into the frame
    test: np.ndarray          # row indices into the frame


def make_splits(frame: FlowFrame, roles: dict[str, str], *,
                calibration_share: float = 0.2, seed: int = 0) -> list[Split]:
    """For every `train` or `holdout` domain in the frame: one split per single
    training domain, and a pooled split over all of them.

    A domain with any other role, or none, is left out altogether. Where only
    one training domain remains, pooled would be the same model as the single
    one, so no pooled split is made (see `informative_test_domains`).
    """
    if not 0 < calibration_share < 1:
        raise ValueError(f"calibration_share is {calibration_share}, it must be in (0, 1)")

    domains = sorted(set(frame.domain.tolist()))
    trainable = [d for d in domains if roles.get(d) == "train"]
    tested = [d for d in domains if roles.get(d) in ("train", "holdout")]
    block = frame.block
    held = {d: _calibration_rows(frame, block, d, calibration_share, seed) for d in trainable}

    splits = []
    for test_domain in tested:
        sources = tuple(d for d in trainable if d != test_domain)
        groups = [(d,) for d in sources]
        if len(sources) > 1:
            groups.insert(0, sources)
        test = np.flatnonzero(frame.domain == test_domain)
        for group in groups:
            pooled = len(group) > 1
            calibration = np.logical_or.reduce([held[d] for d in group])
            train = np.isin(frame.domain, group) & ~calibration
            split = Split(
                name=f"{test_domain}/" + ("pooled" if pooled else f"single:{group[0]}"),
                test_domain=test_domain, train_domains=group, pooled=pooled,
                train=np.flatnonzero(train), calibration=np.flatnonzero(calibration),
                test=test)
            check_no_leakage(frame, split, block=block)
            splits.append(split)
    return splits


def _calibration_rows(frame: FlowFrame, block: np.ndarray, domain: str,
                      share: float, seed: int) -> np.ndarray:
    """Boolean mask of the rows of `domain` held out for calibration.

    Blocks with benign flows and attack-only blocks are drawn separately, so a
    domain with long attack-only stretches still calibrates on benign traffic.
    A stratum of one block stays in training.
    """
    rows = frame.domain == domain
    with_benign = set(block[rows & ~frame.is_attack].tolist())
    if len(with_benign) < 2:
        raise ValueError(
            f"calibration would have no benign rows for domain {domain!r}: it has benign "
            f"flows in {len(with_benign)} time block(s), and at least 2 are needed "
            "(one to train on, one to calibrate)")

    chosen = []
    for stratum in (with_benign, set(block[rows].tolist()) - with_benign):
        if len(stratum) < 2:
            continue
        ranked = sorted(stratum, key=lambda b: hashlib.sha256(f"{seed}|{b}".encode()).digest())
        n = min(max(round(share * len(ranked)), 1), len(ranked) - 1)
        chosen += ranked[:n]
    return rows & np.isin(block, chosen)


def check_no_leakage(frame: FlowFrame, split: Split, *,
                     block: np.ndarray | None = None) -> None:
    """Raise `LeakageError` unless `split` keeps the test domain unseen and no
    time block divided. `block` only saves recomputing `frame.block`."""
    block = frame.block if block is None else block
    parts = {"train": split.train, "calibration": split.calibration, "test": split.test}

    if split.test_domain in split.train_domains:
        raise LeakageError(f"{split.name}: test domain {split.test_domain!r} is a training domain")
    allowed = {"train": set(split.train_domains), "calibration": set(split.train_domains),
               "test": {split.test_domain}}
    for part, index in parts.items():
        extra = set(frame.domain[index].tolist()) - allowed[part]
        if extra:
            raise LeakageError(f"{split.name}: {part} holds rows of {sorted(extra)}")

    seen = {part: set(block[index].tolist()) for part, index in parts.items()}
    for a, b in (("train", "calibration"), ("train", "test"), ("calibration", "test")):
        shared = seen[a] & seen[b]
        if shared:
            raise LeakageError(f"{split.name}: {len(shared)} block(s) divided between "
                               f"{a} and {b}, for example {min(shared)!r}")


def informative_test_domains(splits: list[Split]) -> list[str]:
    """Test domains where pooled can be compared with a single domain.

    Any other tested domain had only one training domain to draw on, and the
    report must say that it answers nothing about pooling.
    """
    return sorted({s.test_domain for s in splits if s.pooled})


def scorable_families(frame: FlowFrame, split: Split) -> list[str]:
    """Attack families present in both train and test: the only ones that count.

    Pooled and single splits can differ here, so compare them on families that
    both of them score.
    """
    both = (set(frame.family[split.train][frame.is_attack[split.train]].tolist())
            & set(frame.family[split.test][frame.is_attack[split.test]].tolist()))
    return sorted(both)
