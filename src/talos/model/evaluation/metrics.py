"""What a scored test set says, in the terms `experiments/xdg/protocol.md` uses.

A flow is an alert when `score > threshold`. Recall is per attack family and
never averaged across families. Intervals are 95% percentile bootstraps over
whole `FlowFrame.block` units, because flows in one block are one burst and
resampling them singly would claim far more evidence than there is. Where the
flows sit in a single block there is nothing to resample, so the interval is
None rather than a zero-width one. With only a few blocks an interval is still
optimistic, which is why every one carries its block count.

Flows are counted once each: `frame.weight` is a training weight and is not used
here.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

import numpy as np

from talos.model.frame import BLOCK_SECONDS, FlowFrame

SECONDS_PER_DAY = 86400
LEVEL = 0.95

#: Provisional, ours, not in the protocol: a percentile bootstrap over very few
#: blocks is far too narrow, so below this no family passes or fails.
MIN_PASS_MARK_BLOCKS = 10


def _scores(values, name: str) -> np.ndarray:
    values = np.asarray(values, dtype=np.float64)
    if values.ndim != 1 or not len(values):
        raise ValueError(f"{name} must be a non-empty 1-d array, got shape {values.shape}")
    if not np.isfinite(values).all():
        raise ValueError(f"{name} holds NaN or infinite values")
    return values


def threshold_at_fpr(benign_scores, fpr: float) -> float:
    """The lowest threshold whose alert rate on `benign_scores` is at most `fpr`.

    Ties are all on one side of `score > threshold`, so the achieved rate can be
    well under the target, down to zero. `fpr=0` returns the highest benign
    score. A non-zero target needs at least `1/fpr` rows: with fewer, the answer
    would silently be the `fpr=0` threshold under another name.
    """
    scores = _scores(benign_scores, "benign_scores")
    if not 0 <= fpr <= 1:
        raise ValueError(f"fpr must be between 0 and 1, got {fpr}")
    n = len(scores)
    if fpr > 0 and fpr * n < 1 - 1e-9:
        raise ValueError(f"{n} benign rows cannot express an FPR of {fpr}: "
                         f"at least {int(np.ceil(1 / fpr - 1e-9))} are needed")
    allowed = int(np.floor(fpr * n + 1e-9))
    if allowed >= n:
        return float("-inf")
    k = n - allowed - 1
    return float(np.partition(scores, k)[k])


@dataclass(frozen=True)
class Interval:
    """A point estimate over `n` flows in `blocks` blocks; lo and hi are None
    when there are too few blocks to resample."""

    value: float
    lo: float | None
    hi: float | None
    n: int
    blocks: int = 0


@dataclass(frozen=True)
class EvalResult:
    threshold: float
    achieved_fpr: float | None              # None when the test set has no benign
    achieved_fpr_interval: Interval | None
    false_positives: int
    #: About 3/N, the 95% upper bound on the rate when no false positive was
    #: seen; None otherwise. N counts flows, which are not independent, so the
    #: true bound is looser.
    fpr_upper: float | None
    benign_n: int
    recall: dict[str, Interval]
    #: See `evaluate` for what counts as observed time.
    alerts_per_day: float
    false_alerts_per_day: float
    observed_days: float
    #: Attack against benign over all test flows, so the family with the most
    #: flows dominates it. None without both classes.
    roc_auc: float | None
    roc_auc_interval: Interval | None
    resamples: int = 200
    seed: int = 0
    #: family -> (block ids, detected per block, flows per block), kept so that
    #: `compare_pass_mark` can pair two models block by block.
    tallies: dict | None = field(default=None, repr=False, compare=False)

    def to_dict(self) -> dict:
        out = {k: v for k, v in vars(self).items() if k != "tallies"}
        out["achieved_fpr_interval"] = (self.achieved_fpr_interval
                                        and asdict(self.achieved_fpr_interval))
        out["roc_auc_interval"] = self.roc_auc_interval and asdict(self.roc_auc_interval)
        out["recall"] = {k: asdict(v) for k, v in self.recall.items()}
        return out


def _draws(blocks: int, resamples: int, seed: int) -> np.ndarray:
    """(resamples, blocks): how often each block appears in each resample."""
    rng = np.random.default_rng(seed)
    return rng.multinomial(blocks, np.full(blocks, 1 / blocks), size=resamples)


def _bounds(replicates: np.ndarray) -> tuple[float, float]:
    tail = 100 * (1 - LEVEL) / 2
    lo, hi = np.percentile(replicates, [tail, 100 - tail])
    return float(lo), float(hi)


def _rate(hit: np.ndarray, total: np.ndarray, resamples: int, seed: int) -> Interval:
    lo = hi = None
    if len(total) > 1:
        w = _draws(len(total), resamples, seed)
        lo, hi = _bounds((w @ hit) / (w @ total))
    return Interval(float(hit.sum() / total.sum()), lo, hi, int(total.sum()), len(total))


def _auc(scores, attack, block, n_blocks, resamples, seed) -> Interval | None:
    if attack.all() or not attack.any():
        return None
    values, tie = np.unique(scores, return_inverse=True)

    def auc(weight):
        pos = np.bincount(tie, weight * attack, len(values))
        neg = np.bincount(tie, weight * ~attack, len(values))
        pairs = pos.sum() * neg.sum()
        return (pos @ (np.cumsum(neg) - neg / 2)) / pairs if pairs else np.nan

    value = float(auc(np.ones(len(scores))))
    lo = hi = None
    if len(np.unique(block[attack])) > 1 and len(np.unique(block[~attack])) > 1:
        replicates = np.array([auc(w[block]) for w in _draws(n_blocks, resamples, seed)])
        # A resample can draw one class only; it has no AUC.
        lo, hi = _bounds(replicates[~np.isnan(replicates)])
    return Interval(value, lo, hi, len(scores), n_blocks)


def evaluate(scores, frame: FlowFrame, threshold: float, *, resamples: int = 200,
             seed: int = 0) -> EvalResult:
    """Measure `scores` (one per row of `frame`) at a threshold set elsewhere.

    Alerts per day is every alert, true or false, over the observed time, so it
    depends on how much attack traffic the test set holds; false alerts per day
    counts benign alerts only. Observed time is the number of distinct
    (domain, 600 s time block) pairs holding at least one flow, times 600 s.
    First-to-last timestamp per capture would be wrong twice: captures taken at
    the same time (one per host) would count the same hours repeatedly, and a
    test half made of alternate blocks would span the hours it does not hold.
    A partly filled block counts in full.
    """
    scores = _scores(scores, "scores")
    if len(scores) != len(frame):
        raise ValueError(f"{len(scores)} scores for {len(frame)} flows")
    if np.isnan(threshold):
        raise ValueError("threshold is NaN")
    if resamples < 1:
        raise ValueError(f"resamples must be at least 1, got {resamples}")
    if not np.isfinite(frame.ts).all():
        raise ValueError("frame.ts holds NaN or infinite values")

    alert = scores > threshold
    attack = np.asarray(frame.is_attack, dtype=bool)
    ids, block = np.unique(frame.block.astype(str), return_inverse=True)

    def tally(rows):
        present, local = np.unique(block[rows], return_inverse=True)
        return (ids[present], np.bincount(local, alert[rows]),
                np.bincount(local).astype(np.float64))

    tallies = {str(f): tally(frame.family == f) for f in np.unique(frame.family[attack])}
    recall = {f: _rate(hit, total, resamples, seed) for f, (_, hit, total) in tallies.items()}

    benign_n = int((~attack).sum())
    fp = int(alert[~attack].sum())
    fpr = None
    if benign_n:
        _, hit, total = tally(~attack)
        fpr = _rate(hit, total, resamples, seed)

    window = np.floor(frame.ts / BLOCK_SECONDS).astype(np.int64)
    days = len(set(zip(frame.domain.tolist(), window.tolist()))) * BLOCK_SECONDS / SECONDS_PER_DAY
    auc = _auc(scores, attack, block, len(ids), resamples, seed)

    return EvalResult(
        threshold=float(threshold),
        achieved_fpr=fpr.value if fpr else None,
        achieved_fpr_interval=fpr,
        false_positives=fp,
        fpr_upper=min(1.0, 3 / benign_n) if benign_n and not fp else None,
        benign_n=benign_n,
        recall=recall,
        alerts_per_day=float(alert.sum()) / days,
        false_alerts_per_day=fp / days,
        observed_days=days,
        roc_auc=auc.value if auc else None,
        roc_auc_interval=auc,
        resamples=resamples,
        seed=seed,
        tallies=tallies,
    )


#: What the protocol's pass mark does not settle. Carried in every comparison so
#: that no one reads per-family outcomes as an overall verdict.
UNDEFINED = (
    "how per-family outcomes combine into one pass or fail for the study",
    "how outcomes for different unseen domains combine",
    "how inconclusive counts",
    f"the fewest blocks or flows at which a family's outcome means anything "
    f"({MIN_PASS_MARK_BLOCKS} blocks is used, provisionally)",
    "the interval level (95% is used here) and any correction for testing many families",
    "what to do when pooled and single models reach different FPRs on the target",
    "whether a single-domain model whose training domain lacks the family competes for it",
)


def compare_pass_mark(pooled: EvalResult, singles: list[EvalResult]) -> dict:
    """Per family: does pooled have higher recall than the best single-domain model?

    Pass the results at the 1% FPR thresholds, all on the same test frame. With
    block tallies (any result from `evaluate`) the interval is a paired block
    bootstrap of pooled recall minus the highest single recall in each resample:
    pass if it lies above zero, fail if none of it does, else inconclusive.
    Without tallies the two intervals must not overlap to decide either way.
    Under `MIN_PASS_MARK_BLOCKS` blocks is always inconclusive. There is deliberately no overall
    outcome; see `undefined`.
    """
    if not singles:
        raise ValueError("no single-domain results to compare against")
    families = {}
    for family, mine in pooled.recall.items():
        missing = [i for i, s in enumerate(singles) if family not in s.recall]
        if missing:
            raise ValueError(f"single results {missing} have no {family!r} recall: "
                             f"not scored on the pooled model's test frame")
        theirs = [s.recall[family] for s in singles]
        if any((t.n, t.blocks) != (mine.n, mine.blocks) for t in theirs):
            raise ValueError(f"{family!r} has different flows or blocks in the pooled and "
                             f"single results: not the same test frame")
        best = max(range(len(singles)), key=lambda i: theirs[i].value)
        row = {"pooled": asdict(mine), "best_single": asdict(theirs[best]),
               "best_single_index": best, "difference": mine.value - theirs[best].value,
               "pooled_fpr": pooled.achieved_fpr,
               "best_single_fpr": singles[best].achieved_fpr,
               "difference_lo": None, "difference_hi": None}

        paired = all(r.tallies is not None for r in (pooled, *singles))
        row["method"] = "paired block bootstrap" if paired else "interval overlap"
        too_few = (f"{mine.blocks} time block(s), under the provisional minimum of "
                   f"{MIN_PASS_MARK_BLOCKS}")
        if mine.blocks < 2:
            outcome, reason = "inconclusive", too_few
        elif paired:
            ids, hit, total = pooled.tallies[family]
            for s in singles:
                other_ids, _, other_total = s.tallies[family]
                if not (np.array_equal(ids, other_ids) and np.array_equal(total, other_total)):
                    raise ValueError(f"{family!r} blocks differ between the pooled and single "
                                     f"results: not the same test frame")
            w = _draws(len(total), pooled.resamples, pooled.seed)
            single_hits = np.stack([w @ s.tallies[family][1] for s in singles])
            lo, hi = _bounds((w @ hit - single_hits.max(axis=0)) / (w @ total))
            row["difference_lo"], row["difference_hi"] = lo, hi
            if lo > 0:
                outcome, reason = "pass", "the difference interval lies above zero"
            elif hi <= 0:
                outcome, reason = "fail", "no part of the difference interval is above zero"
            else:
                outcome, reason = "inconclusive", "the difference interval includes zero"
        elif mine.lo > max(t.hi for t in theirs):
            outcome, reason = "pass", "pooled interval lies above every single interval"
        elif mine.hi < theirs[best].lo:
            outcome, reason = "fail", "pooled interval lies below the best single interval"
        else:
            outcome, reason = "inconclusive", "the intervals overlap"
        if mine.blocks < MIN_PASS_MARK_BLOCKS:    # the difference is still shown
            outcome, reason = "inconclusive", too_few
        families[family] = {"outcome": outcome, "reason": reason, **row}
    return {"families": families, "undefined": list(UNDEFINED)}
