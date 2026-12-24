"""Leakage tests over random toy frames. Nothing here is a result."""

from dataclasses import replace

import numpy as np
import pytest

from talos.model.frame import BENIGN, BLOCK_SECONDS, FlowFrame
from talos.model.training.splits import (LeakageError, check_no_leakage,
                                         informative_test_domains, make_splits,
                                         scorable_families)

ROLES = {"a": "train", "b": "train", "c": "train", "h": "holdout", "x": "audit"}


def frame_of(rows):
    """`rows` is a list of (domain, capture, block number, family)."""
    domain, capture, blocks, family = (np.array(c) for c in zip(*rows))
    n = len(rows)
    return FlowFrame(
        X=np.zeros((n, 1), dtype=np.float32), feature_names=("duration",),
        uid=np.array([str(i) for i in range(n)]), domain=domain, capture=capture,
        ts=blocks.astype(np.float64) * BLOCK_SECONDS + np.arange(n) % BLOCK_SECONDS,
        family=family, weight=np.ones(n))


def random_frame(seed, domains=("a", "b", "c", "h", "x", "u")):
    rng = np.random.default_rng(seed)
    rows = []
    for d in domains:
        for t in range(int(rng.integers(3, 9))):
            capture = f"cap{rng.integers(2)}"
            families = rng.choice([BENIGN, "dos", "ddos", "botnet"], size=rng.integers(1, 6))
            rows += [(d, capture, t, f) for f in families]
        # two benign blocks, the least a training domain may have
        rows += [(d, "base", 0, BENIGN), (d, "base", 1, BENIGN)]
    rng.shuffle(rows := np.array(rows, dtype=object))
    return frame_of([(str(d), str(c), int(t), str(f)) for d, c, t, f in rows])


@pytest.mark.parametrize("seed", range(20))
def test_no_split_leaks(seed):
    frame = random_frame(seed)
    block = frame.block
    splits = make_splits(frame, ROLES, seed=seed)
    assert len(splits) == 3 * 3 + 4          # a, b, c: pooled + 2 singles; h: pooled + 3
    for s in splits:
        check_no_leakage(frame, s)
        train, cal, test = (set(block[i]) for i in (s.train, s.calibration, s.test))
        assert not (train & cal or train & test or cal & test)
        seen = set(frame.domain[s.train]) | set(frame.domain[s.calibration])
        assert seen == set(s.train_domains)
        assert seen <= {"a", "b", "c"} and s.test_domain not in seen
        assert s.test_domain in {"a", "b", "c", "h"}
        assert set(s.test) == set(np.flatnonzero(frame.domain == s.test_domain))
        assert set(s.train) | set(s.calibration) == set(
            np.flatnonzero(np.isin(frame.domain, s.train_domains)))
        assert (~frame.is_attack[s.calibration]).any()
        assert (~frame.is_attack[s.train]).any()


@pytest.mark.parametrize("seed", range(5))
def test_pooled_and_singles_share_test_and_calibration(seed):
    frame = random_frame(seed)
    splits = make_splits(frame, ROLES, seed=seed)
    for pooled in (s for s in splits if s.pooled):
        singles = [s for s in splits if s.test_domain == pooled.test_domain and not s.pooled]
        assert [s.train_domains for s in singles] == [(d,) for d in pooled.train_domains]
        for s in singles:
            np.testing.assert_array_equal(s.test, pooled.test)
            d = s.train_domains[0]
            np.testing.assert_array_equal(
                s.calibration, pooled.calibration[frame.domain[pooled.calibration] == d])


def test_the_seed_and_blocks_decide_the_split_not_the_row_order():
    frame = random_frame(3)
    order = np.random.default_rng(0).permutation(len(frame))
    moved = frame.take(order)
    for a, b in zip(make_splits(frame, ROLES), make_splits(moved, ROLES)):
        assert set(frame.uid[a.calibration]) == set(moved.uid[b.calibration])
    assert any(set(a.calibration) != set(b.calibration) for a, b in
               zip(make_splits(frame, ROLES, seed=0), make_splits(frame, ROLES, seed=1)))


def test_attack_only_blocks_do_not_crowd_out_benign_calibration():
    rows = [(d, "c", t, "dos") for d in "ab" for t in range(40)]
    rows += [(d, "c", t, BENIGN) for d in "ab" for t in (100, 101)]
    frame = frame_of(rows)
    for s in make_splits(frame, {"a": "train", "b": "train"}):
        assert (frame.family[s.calibration] == BENIGN).any()
        assert (frame.family[s.calibration] == "dos").any()


def test_two_train_domains_give_no_pooled_split_when_one_is_left_out():
    frame = random_frame(0, domains=("a", "b"))
    splits = make_splits(frame, ROLES)
    assert [s.name for s in splits] == ["a/single:b", "b/single:a"]
    assert informative_test_domains(splits) == []


def test_two_train_domains_still_compare_on_a_holdout():
    splits = make_splits(random_frame(0, domains=("a", "b", "h")), ROLES)
    assert informative_test_domains(splits) == ["h"]


def test_scorable_families_need_both_train_and_test():
    rows = [(d, "c", t, BENIGN) for d in "ab" for t in (0, 1)]
    rows += [("a", "c", 5, "dos"), ("a", "c", 5, "botnet"),
             ("b", "c", 5, "dos"), ("b", "c", 5, "ddos")]
    frame = frame_of(rows)
    for s in make_splits(frame, {"a": "train", "b": "train"}):
        assert scorable_families(frame, s) == ["dos"]


@pytest.mark.parametrize("benign_blocks", [0, 1])
def test_calibration_without_benign_rows_fails_clearly(benign_blocks):
    rows = [("a", "c", t, BENIGN) for t in (0, 1)]
    rows += [("b", "c", t, BENIGN) for t in range(benign_blocks)]
    rows += [("b", "c", t, "dos") for t in (5, 6, 7)]
    with pytest.raises(ValueError, match="no benign rows for domain 'b'"):
        make_splits(frame_of(rows), {"a": "train", "b": "train"})


def planted(frame, split, part, row):
    return replace(split, **{part: np.append(getattr(split, part), row)})


def test_planted_leaks_are_caught():
    frame = random_frame(1)
    split = make_splits(frame, ROLES)[0]
    assert split.name == "a/pooled"

    for part, row in (("train", split.test[0]), ("calibration", split.test[0]),
                      ("train", np.flatnonzero(frame.domain == "h")[0]),
                      ("calibration", np.flatnonzero(frame.domain == "x")[0]),
                      ("test", split.train[0])):
        with pytest.raises(LeakageError, match="holds rows of"):
            check_no_leakage(frame, planted(frame, split, part, row))

    # one row of a calibration block slipped into train
    with pytest.raises(LeakageError, match="divided between train and calibration"):
        check_no_leakage(frame, planted(frame, split, "train", split.calibration[0]))

    with pytest.raises(LeakageError, match="is a training domain"):
        check_no_leakage(frame, replace(split, train_domains=("a", "b", "c")))
