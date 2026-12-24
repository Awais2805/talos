"""Thresholds, block intervals and the pass mark, on tiny synthetic flows."""

import json
from dataclasses import replace

import numpy as np
import pytest

from talos.model.evaluation import compare_pass_mark, evaluate, threshold_at_fpr
from talos.model.frame import FlowFrame


def frame(family, block, capture=None, domain=None) -> FlowFrame:
    """One flow per entry; `block` numbers the 600 s window it falls in."""
    n = len(family)
    return FlowFrame(
        X=np.zeros((n, 1), dtype=np.float32), feature_names=("f",),
        uid=np.arange(n).astype(str), domain=np.array(domain or ["d"] * n),
        capture=np.array(capture or ["c"] * n),
        ts=np.asarray(block, dtype=np.float64) * 600 + 1,
        family=np.array(family), weight=np.ones(n))


def test_threshold_is_the_lowest_one_within_the_target():
    scores = np.arange(1000.0)
    assert threshold_at_fpr(scores, 0.01) == 989
    assert (scores > 989).mean() == 0.01
    assert threshold_at_fpr(scores, 0.001) == 998
    assert threshold_at_fpr(scores, 0) == 999
    assert threshold_at_fpr(scores, 1) == float("-inf")


def test_threshold_under_heavy_ties_never_exceeds_the_target():
    scores = np.r_[np.zeros(90), np.ones(10)]
    t = threshold_at_fpr(scores, 0.05)          # 10 tied at the top, 5 allowed
    assert t == 1 and (scores > t).sum() == 0
    assert threshold_at_fpr(scores, 0.10) == 0  # exactly 10 allowed
    assert threshold_at_fpr(np.full(100, 0.5), 0.01) == 0.5


def test_threshold_refuses_what_the_sample_cannot_express():
    with pytest.raises(ValueError, match="at least 1000"):
        threshold_at_fpr(np.arange(999.0), 0.001)
    assert threshold_at_fpr(np.arange(5.0), 0) == 4
    for bad in ([], [np.nan]):
        with pytest.raises(ValueError):
            threshold_at_fpr(bad, 0)


def test_recall_is_per_family_and_one_block_gets_no_interval():
    f = frame(["benign"] * 4 + ["ddos"] * 4 + ["dos"] * 2,
              [0, 0, 1, 1, 2, 2, 3, 3, 4, 4])
    scores = np.array([0, 0, 0, 1, 1, 1, 0, 0, 1, 0], dtype=float)
    r = evaluate(scores, f, 0.5)
    assert r.recall["ddos"].value == 0.5 and r.recall["ddos"].blocks == 2
    assert (r.recall["ddos"].lo, r.recall["ddos"].hi) == (0.0, 1.0)
    assert r.recall["dos"].value == 0.5 and r.recall["dos"].lo is None
    assert r.benign_n == 4 and r.achieved_fpr == 0.25 and r.fpr_upper is None
    assert set(r.recall) == {"ddos", "dos"}
    json.dumps(r.to_dict())


def test_intervals_move_whole_blocks():
    # 200 flows, but only two blocks: the interval must be as wide as two units.
    f = frame(["ddos"] * 200, [0] * 100 + [1] * 100)
    r = evaluate(np.r_[np.ones(100), np.zeros(100)], f, 0.5)
    assert (r.recall["ddos"].lo, r.recall["ddos"].hi) == (0.0, 1.0)
    assert r.achieved_fpr is None and r.roc_auc is None


def test_zero_false_positives_reports_the_bound():
    f = frame(["benign"] * 300 + ["dos"], [0] * 150 + [1] * 150 + [2])
    r = evaluate(np.r_[np.zeros(300), 1.0], f, 0.5)
    assert r.achieved_fpr == 0 and r.fpr_upper == pytest.approx(0.01)


def test_alerts_per_day_counts_each_observed_window_once():
    # Two captures over the same window, then one more window after a long gap.
    f = frame(["benign", "dos", "benign"], [0, 0, 100], capture=["a", "b", "a"])
    r = evaluate(np.array([1.0, 1.0, 0.0]), f, 0.5)
    assert r.observed_days == pytest.approx(1200 / 86400)
    assert r.alerts_per_day == pytest.approx(2 * 72)
    assert r.false_alerts_per_day == pytest.approx(72)


def test_auc_counts_ties_as_half():
    f = frame(["benign", "benign", "dos", "dos"], [0, 1, 2, 3])
    assert evaluate(np.array([0.0, 1.0, 1.0, 2.0]), f, 0.5).roc_auc == pytest.approx(0.875)


def pair():
    f = frame(["ddos"] * 40, np.repeat(np.arange(10), 4))
    return f, lambda share: evaluate((np.arange(40) % 4 < share).astype(float), f, 0.5)


def test_pass_mark_paired_outcomes():
    _, at = pair()
    assert compare_pass_mark(at(3), [at(1), at(2)])["families"]["ddos"]["outcome"] == "pass"
    assert compare_pass_mark(at(1), [at(3)])["families"]["ddos"]["outcome"] == "fail"
    tie = compare_pass_mark(at(2), [at(2)])
    assert tie["families"]["ddos"]["outcome"] == "fail"
    assert "outcome" not in tie and tie["undefined"]


def test_pass_mark_is_inconclusive_when_blocks_disagree():
    f, _ = pair()
    block = np.repeat(np.arange(10), 4)
    odd = evaluate((block % 2).astype(float), f, 0.5)
    even = evaluate((block % 2 == 0).astype(float), f, 0.5)
    row = compare_pass_mark(odd, [even])["families"]["ddos"]
    assert row["outcome"] == "inconclusive" and row["difference_lo"] < 0 < row["difference_hi"]


def test_pass_mark_falls_back_to_overlap_and_rejects_other_frames():
    _, at = pair()
    bare = lambda r: replace(r, tallies=None)
    row = compare_pass_mark(bare(at(3)), [bare(at(1))])["families"]["ddos"]
    assert row["method"] == "interval overlap" and row["outcome"] == "pass"
    other = evaluate(np.ones(40), frame(["ddos"] * 40, np.repeat(np.arange(10, 20), 4)), 0.5)
    with pytest.raises(ValueError, match="not the same test frame"):
        compare_pass_mark(at(3), [other])


def test_pass_mark_needs_a_minimum_of_blocks():
    f = frame(["ddos"] * 20, np.repeat([0, 1], 10))
    good, bad = evaluate(np.ones(20), f, 0.5), evaluate(np.zeros(20), f, 0.5)
    out = compare_pass_mark(good, [bad])
    row = out["families"]["ddos"]
    assert row["outcome"] == "inconclusive" and "provisional minimum" in row["reason"]
    assert row["difference"] == 1 and any("provisionally" in u for u in out["undefined"])


def test_pass_mark_one_block_is_inconclusive():
    f = frame(["dos"] * 4, [0] * 4)
    good, bad = evaluate(np.ones(4), f, 0.5), evaluate(np.zeros(4), f, 0.5)
    assert compare_pass_mark(good, [bad])["families"]["dos"]["outcome"] == "inconclusive"
