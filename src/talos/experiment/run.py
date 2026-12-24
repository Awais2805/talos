"""Run a declared experiment: labelled tables in, saved runs and verdicts out.

Protocol track 1 (zero-shot) only. Track 2, where target benign may set the
threshold and join training, is not implemented, and neither is its anomaly
detector comparator.

The report says what could not be measured as loudly as what was. A number that
cannot be measured is None, never a zero: benign that is not verified clean
gives no false positive rate, a capped table is not the traffic mix, and too few
calibration flows cannot set a low threshold.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Mapping

from talos.common import zones
from talos.common.config import Config
from talos.data.canonical.build import build_canonical, to_frame
from talos.data.extraction import get_extractor
from talos.data.feature.featureset import FeatureSet, FeatureSetLoader
from talos.data.labelling.method import MethodLoader
from talos.data.labelling.space import LabelSpaceLoader
from talos.experiment.guard import RoleError, require_consistent_pools, require_trainable
from talos.experiment.loader import ExperimentError
from talos.experiment.spec import ExperimentSpec
from talos.model.evaluation.metrics import (UNDEFINED, compare_pass_mark, evaluate,
                                            threshold_at_fpr)
from talos.model.frame import BENIGN, FlowFrame
from talos.model.registry.runs import (AT_1, AT_01, RECORD_FILE, RunError,
                                       append_ledger, data_hash, save_run)
from talos.model.training.splits import (informative_test_domains, make_splits,
                                         scorable_families)
from talos.model.training.trainer import (DOMAIN_BALANCE, TrainingError,
                                          train_model)

#: Portable by default: it needs no constants measured on data, and a model
#: fitted on it can be exported to score Suricata flows. `conn` can do neither.
DEFAULT_FEATURE_SET = "conn-portable"
KINDS = ("xgboost", "random_forest")
TRACK = "zero-shot"
ZERO_FP = "zero_fp"
#: Under the reports directory: where `talos admit` files what the ledger checks.
ADMISSIONS = "admission"
#: Operating points: record key -> target FPR on calibration benign.
POINTS = {AT_1: 0.01, AT_01: 0.001, ZERO_FP: 0.0}


class ExperimentRunError(ExperimentError):
    pass


@dataclass(frozen=True)
class Loaded:
    """The canonical frame, and what did not make it into it."""

    frame: FlowFrame
    canonical: dict
    #: dataset -> why it contributes no rows.
    missing: dict[str, str]


def load_frame(cfg: Config, datasets: list[str], *,
               labels: str | Mapping[str, str], features: FeatureSet,
               feature_space: str, cap_per_family: int | None = None,
               keep_attempts: bool = False) -> Loaded:
    """The labelled tables of `datasets` as one frame. `labels` is one method
    for all of them, or dataset -> method."""
    lake = cfg.lake()
    duck = lake.duck
    methods = {d: labels if isinstance(labels, str) else labels[d] for d in datasets}
    sources, missing = {}, {}
    for dataset in datasets:
        uri = lake.uri("labelled", dataset=dataset, method=methods[dataset],
                       feature_space=feature_space, source=cfg.source_of(dataset),
                       rel="conn.parquet")
        if not lake.exists(uri):
            missing[dataset] = f"no labelled table at {uri}"
            continue
        _require_own_rows(duck, uri, dataset)
        sources[dataset] = uri
    if not sources:
        raise ExperimentRunError("no labelled table for any dataset:\n  "
                                 + "\n  ".join(f"{d}: {w}" for d, w in missing.items()))

    relation, report = build_canonical(duck, list(sources.values()), features,
                                       cap_per_family=cap_per_family,
                                       keep_attempts=keep_attempts,
                                       label_method={uri: methods[d]
                                                     for d, uri in sources.items()})
    for dataset in sources:
        if not report.kept.get(dataset):
            why = ", ".join(f"{reason} {n}" for reason, n in
                            sorted(report.excluded.get(dataset, {}).items()))
            missing[dataset] = ("its labelled table has no usable rows"
                                + (f" (excluded: {why})" if why else " (it is empty)"))
    if not report.rows:
        raise ExperimentRunError("the canonical frame is empty:\n" + report.summary()
                                 + "".join(f"\n{d}: {w}" for d, w in missing.items()))
    return Loaded(to_frame(duck, relation, features), report.to_dict(), missing)


def _require_own_rows(duck, uri: str, dataset: str) -> None:
    """Roles follow the `dataset` column, so a table holding another dataset's
    rows could put a holdout into a training pool under a trainable name."""
    if "dataset" not in duck.columns(uri):
        return                              # build_canonical refuses it by name
    quoted = uri.replace("'", "''")
    others = sorted(r[0] for r in duck.sql(
        f"SELECT DISTINCT \"dataset\" FROM read_parquet('{quoted}')")
        if r[0] is not None and r[0] != dataset)
    if others:
        raise RoleError(f"the labelled table of {dataset!r} ({uri}) holds rows of "
                        f"{', '.join(map(repr, others))}; refused")


def _score_only(spec: ExperimentSpec) -> dict[str, list[str]]:
    """Datasets whose scoring the experiment limits to some attack families."""
    attacks = [c for c in LabelSpaceLoader().load().classes if c != BENIGN]
    limits = {}
    for name, entry in spec.datasets.items():
        if "score_only" not in (entry or {}):
            continue
        families = entry["score_only"]
        if (not isinstance(families, list) or not families
                or any(f not in attacks for f in families)):
            raise ExperimentRunError(
                f"{name}: score_only must list attack families out of "
                f"{', '.join(attacks)}, not {families!r}")
        limits[name] = families
    return limits


def _check_pools(spec: ExperimentSpec, labels: str) -> None:
    """A label method that draws from pools must draw only from training domains."""
    from talos.data.labelling.behavioural.pool import PartitionLoader

    method = MethodLoader().load(labels)
    if pools := method.settings.get("pools"):
        require_consistent_pools(spec, PartitionLoader().load(pools))
    for name in method.settings.get("inputs") or ():
        _check_pools(spec, name)


@dataclass
class ExperimentReport:
    experiment: str
    experiment_sha: str
    #: The experiment-wide method; `dataset_labels` says what each one used.
    labels: str
    feature_set: str
    feature_set_sha: str
    data_hash: str
    #: Includes `keep_attempts` and the attempted rows per dataset and family.
    canonical: dict
    missing: dict[str, str]
    #: test domain -> the only families its declaration lets it be scored on.
    score_only: dict[str, list[str]] = field(default_factory=dict)
    track: str = TRACK
    domain_balance: str = "equal"
    #: dataset -> label method, for every dataset that contributed rows.
    dataset_labels: dict[str, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    #: Test domain -> why it says nothing about pooled versus single.
    uninformative: dict[str, str] = field(default_factory=dict)
    fpr_not_measurable: list[str] = field(default_factory=list)
    results: list[dict] = field(default_factory=list)
    #: test domain -> model kind -> the pass mark outcome per family.
    comparisons: dict[str, dict[str, dict]] = field(default_factory=dict)
    ledger: dict | None = None

    def to_dict(self) -> dict:
        return {**asdict(self), "undefined": list(UNDEFINED)}

    def summary(self) -> str:
        lines = [f"experiment    {self.experiment}  sha {self.experiment_sha}",
                 f"track         {self.track} (track 2, local-benign, is not implemented)",
                 f"labels        {_labels_line(self.dataset_labels) or self.labels}",
                 f"balance       domain_balance {self.domain_balance}",
                 f"features      {self.feature_set}  sha {self.feature_set_sha}",
                 f"data          {self.data_hash}  {self.canonical['rows']:,} rows"]
        for dataset, reasons in sorted(self.canonical["excluded"].items()):
            lines.append(f"excluded      {dataset}: " + ", ".join(
                f"{k} {n:,}" for k, n in sorted(reasons.items())))
        attempts = "; ".join(
            f"{d} " + ", ".join(f"{f} {n:,}" for f, n in sorted(c.items()))
            for d, c in sorted(self.canonical["attempts"].items())) or "none"
        lines.append(
            "attempts      (label_executed false) "
            + ("KEPT as attacks: " if self.canonical["keep_attempts"] else "excluded: ")
            + attempts)
        for domain, families in sorted(self.score_only.items()):
            lines.append(f"score only    {domain}: {', '.join(families)}")
        lines += [f"!! {w}" for w in self.warnings]
        for domain, why in sorted(self.uninformative.items()):
            lines.append(f"!! UNINFORMATIVE for pooled versus single: {domain}: {why}")

        for domain in sorted({r["test_domain"] for r in self.results}):
            lines.append(f"\ntest domain {domain}")
            if domain in self.fpr_not_measurable:
                lines.append("  FPR, alerts/day and AUC: not measurable here (its benign "
                             "is not verified clean)")
            for r in self.results:
                if r["test_domain"] == domain:
                    lines += _result_lines(r)
            for kind, outcome in self.comparisons.get(domain, {}).items():
                lines.append(f"  pass mark, {kind} (recall at 1% FPR, pooled against "
                             f"the best single)")
                if "not_computed" in outcome:
                    lines.append(f"    not computed: {outcome['not_computed']}")
                    continue
                if not outcome["families"]:
                    lines.append("    no family that both pooled and a single model score")
                for family, row in sorted(outcome["families"].items()):
                    lines.append(
                        f"    {family:<12} {row['outcome'].upper():<13} pooled "
                        f"{row['pooled']['value']:.3f} vs {row['best_single']['value']:.3f} "
                        f"({row['best_single_train_domain']}), difference "
                        f"{row['difference']:+.3f}, n={row['pooled']['n']} "
                        f"blocks={row['pooled']['blocks']}: {row['reason']}")
        lines.append("\nThere is no overall verdict: the protocol does not define one.")
        if self.ledger is not None:
            lines.append(f"ledger        {self.ledger['rows_from_runs']} run(s) written "
                         f"to {self.ledger['path']}")
            if self.ledger["refused"]:
                lines.append(f"!! ledger refused: {self.ledger['refused']}")
        return "\n".join(lines)


def _labels_line(methods: Mapping[str, str]) -> str:
    """The one method all datasets share, else each dataset's; "" for none."""
    if len(set(methods.values())) < 2:
        return next(iter(methods.values()), "")
    return ", ".join(f"{d} {m}" for d, m in sorted(methods.items()))


def _number(value, form: str = ".4f") -> str:
    return "n/a" if value is None else format(value, form)


def _result_lines(r: dict) -> list[str]:
    head = (f"  {r['kind']:<14} {'pooled' if r['pooled'] else 'single'} "
            f"train={'+'.join(r['train_domains'])}")
    if r["skipped"]:
        return [f"{head}  SKIPPED: {r['skipped']}"]
    out = [f"{head}  calibration benign {r['calibration_benign']:,}"]
    for key, label in ((AT_1, "1% FPR"), (AT_01, "0.1% FPR"), (ZERO_FP, "0 FP target")):
        m = r["metrics"][key]
        if m is None:
            out.append(f"    {label:<12} not available: {r['unavailable'][key]}")
            continue
        recall = "  ".join(f"{f} {v['value']:.3f}"
                           + ("" if v["lo"] is None else f" [{v['lo']:.3f}, {v['hi']:.3f}]")
                           + f" n={v['n']} blocks={v['blocks']}" for f, v in m["recall"].items()) \
            or "no scorable family"
        rate = (f"FPR {_number(m['achieved_fpr'])}  alerts/day "
                f"{_number(m['alerts_per_day'], ',.0f')}  AUC {_number(m['roc_auc'], '.3f')}")
        if key == ZERO_FP:
            rate = (f"false positives {_number(m['false_positives'], 'd')} of "
                    f"N={m['benign_n']:,} benign")
            if m["achieved_fpr"] is None:
                rate = "false positives n/a"
            elif m["fpr_upper"] is not None:
                rate += f" (only shows a rate below about {m['fpr_upper']:.2g})"
        target = POINTS[key]
        if target and m["calibration_fpr"] < target / 2:
            rate += (f"  (!! calibration FPR only {m['calibration_fpr']:.4f} of the "
                     f"{target:.1%} target: tied scores, so recall is at a stricter "
                     f"point than named)")
        out.append(f"    {label:<12} {recall}  |  {rate}")
        if len(r["train_domains"]) > 1:
            out.append("      calibration FPR by training domain: " + ", ".join(
                f"{d} {v:.4f} (N={r['calibration_benign_by_domain'][d]:,})"
                for d, v in m["calibration_fpr_by_domain"].items()))
    if r["unscored_families"]:
        out.append(f"    not scored (absent from training): "
                   f"{', '.join(r['unscored_families'])}")
    return out


def run_experiment(spec: ExperimentSpec, cfg: Config, *,
                   features: str = DEFAULT_FEATURE_SET,
                   feature_space: str | None = None,
                   runs_root: str | Path | None = None,
                   cap_per_family: int | None = None,
                   allow_placeholder_features: bool = False,
                   ledger: bool = False, provisional: bool = False,
                   keep_attempts: bool = False, seed: int = 0,
                   domain_balance: str | None = None) -> ExperimentReport:
    """Every split and baseline of `spec`, saved, compared and reported.

    The ledger beside the experiment's declaration is written only when asked
    for, and `append_ledger` decides whether it accepts. `domain_balance`
    overrides the declaration's.
    """
    balance = domain_balance or spec.domain_balance
    if balance not in DOMAIN_BALANCE:          # else every split reads as skipped
        raise ExperimentRunError(f"domain_balance {balance!r} is not one of "
                                 f"{', '.join(DOMAIN_BALANCE)}")
    feature_set = FeatureSetLoader().load(features)
    if feature_set.is_placeholder and not allow_placeholder_features:
        raise ExperimentRunError(
            f"feature set {feature_set.name!r} is a placeholder (`measured_on: "
            f"synthetic`). Regenerate it on real data, or allow placeholder features")
    protocol = spec.path.parent / "protocol.md"
    if not protocol.is_file():
        raise ExperimentRunError(f"no protocol at {protocol}; a run records the "
                                 f"protocol it was made under")

    train = spec.datasets_with_role("train")
    require_trainable(spec, train)
    tested = sorted(train + spec.datasets_with_role("holdout"))
    methods = {d: spec.labels_for(d) for d in tested}
    for method in sorted(set(methods.values())):
        _check_pools(spec, method)
    limits = _score_only(spec)

    if spec.lake:
        cfg.root = zones.normalise_root(spec.lake)
    feature_space = feature_space or get_extractor(
        spec.extractor, **cfg.doc.get(spec.extractor, {})).feature_space
    loaded = load_frame(cfg, tested, labels=methods, features=feature_set,
                        feature_space=feature_space, cap_per_family=cap_per_family,
                        keep_attempts=keep_attempts)
    frame = loaded.frame

    present = set(frame.domain.tolist())
    if not present & set(train):
        raise ExperimentRunError("no training domain has any rows:\n  " + "\n  ".join(
            f"{d}: {w}" for d, w in loaded.missing.items()))
    try:
        splits = make_splits(frame, {d: spec.role(d) for d in tested}, seed=seed)
    except ValueError as exc:
        raise ExperimentRunError(f"cannot split the data: {exc}") from exc
    if not splits:
        raise ExperimentRunError(
            f"no split is possible: rows exist for {', '.join(sorted(present))} only, "
            f"so no domain is unseen by some training domain")
    for split in splits:                    # asked again of what will really be fitted
        require_trainable(spec, set(frame.domain[split.train].tolist())
                          | set(frame.domain[split.calibration].tolist()))

    report = ExperimentReport(
        experiment=spec.name, experiment_sha=spec.sha, labels=spec.labels,
        feature_set=feature_set.name, feature_set_sha=str(feature_set.sha),
        data_hash=data_hash(frame), canonical=loaded.canonical, missing=loaded.missing,
        score_only=limits, domain_balance=balance,
        dataset_labels={d: methods[d] for d in sorted(present)})
    if len(set(report.dataset_labels.values())) > 1:
        report.warnings.append(
            f"MIXED LABEL METHODS ({_labels_line(report.dataset_labels)}): a "
            f"difference between domains may come from how they were labelled, "
            f"not from the network")
    domain_hashes = {d: data_hash(frame.take(frame.domain == d))
                     for d in sorted(present)}
    report.warnings += [f"NO ROWS for {d} (role {spec.role(d)}): {why}"
                        for d, why in sorted(loaded.missing.items())]
    capped = bool(loaded.canonical["capped"])
    if capped:
        report.warnings.append(
            f"sample cap of {cap_per_family:,} rows per dataset and family was applied: "
            f"alerts/day are withheld, and AUC is over the capped family mix")
        for d, (before, after) in sorted(loaded.canonical["blocks"].items()):
            rows = sum(loaded.canonical["capped"][d].values())
            report.warnings.append(f"cap: {d} lost {rows:,} rows and {before - after:,} "
                                   f"of {before:,} time blocks")

    informative = informative_test_domains(splits)
    for domain in sorted({s.test_domain for s in splits}):
        if domain not in informative:
            sources = next(s.train_domains for s in splits if s.test_domain == domain)
            report.uninformative[domain] = (f"only one training domain to draw on "
                                            f"({', '.join(sources)}), so there is no "
                                            f"pooled model")
    clean = (spec.doc.get("evaluation") or {}).get("fpr_measured_on")
    report.fpr_not_measurable = sorted(
        {s.test_domain for s in splits} - set(clean)) if clean is not None else []

    root = Path(runs_root) if runs_root else cfg.models / "experiments" / spec.name
    evaluated: dict[tuple[str, str], dict] = {}     # (kind, split) -> EvalResult at 1%
    for kind in KINDS:
        models: dict[tuple[str, ...], tuple] = {}
        for split in splits:
            row = {"split": split.name, "kind": kind, "test_domain": split.test_domain,
                   "train_domains": list(split.train_domains), "pooled": split.pooled,
                   "calibration_benign": 0, "calibration_benign_by_domain": {},
                   "metrics": {}, "unavailable": {},
                   "unscored_families": [], "skipped": None, "run_id": None,
                   "path": None}
            report.results.append(row)
            # A training group always trains and calibrates on the same rows.
            if split.train_domains not in models:
                try:
                    model = train_model(kind, frame.take(split.train), seed=seed,
                                        domain_balance=balance)
                    benign = split.calibration[~frame.is_attack[split.calibration]]
                    models[split.train_domains] = (model, model.score(frame.X[benign]),
                                                   frame.domain[benign], None)
                except TrainingError as exc:
                    models[split.train_domains] = (None, None, None, str(exc))
            model, calibration, origin, row["skipped"] = models[split.train_domains]
            if model is None:
                continue
            row["calibration_benign"] = len(calibration)
            # The threshold is set on all calibration benign together, so the
            # largest domain dominates it; report what each one really gets.
            row["calibration_benign_by_domain"] = {
                d: int((origin == d).sum()) for d in split.train_domains}

            test = frame.take(split.test)
            scores = model.score(test.X)
            families = scorable_families(frame, split)
            row["unscored_families"] = sorted(
                set(test.family[test.is_attack].tolist()) - set(families))
            if split.test_domain in limits:
                families = [f for f in families if f in limits[split.test_domain]]
            for key, fpr in POINTS.items():
                if not len(calibration) or (fpr and fpr * len(calibration) < 1 - 1e-9):
                    row["metrics"][key] = None
                    row["unavailable"][key] = (
                        f"{len(calibration)} calibration benign flows cannot set a "
                        f"{fpr:.1%} threshold")
                    continue
                threshold = threshold_at_fpr(calibration, fpr)
                result = evaluate(scores, test, threshold, seed=seed)
                result = _withhold(result, families, capped,
                                   split.test_domain in report.fpr_not_measurable)
                row["metrics"][key] = {
                    **result.to_dict(),
                    "calibration_fpr": float((calibration > threshold).mean()),
                    "calibration_fpr_by_domain": {
                        d: float((calibration[origin == d] > threshold).mean())
                        for d in split.train_domains}}
                if key == AT_1:
                    evaluated[kind, split.name] = result

            used = {d: methods[d] for d in (*split.train_domains, split.test_domain)}
            path = save_run(root, model, {
                "protocol": protocol, "experiment_sha": spec.sha,
                "data_hash": report.data_hash, "feature_set_sha": report.feature_set_sha,
                "split": split.name, "train_domains": list(split.train_domains),
                "test_domain": split.test_domain, "seed": seed, "track": TRACK,
                "metrics": row["metrics"], "unavailable": row["unavailable"],
                "feature_set": report.feature_set, "dataset_labels": used,
                "labels": (next(iter(used.values())) if len(set(used.values())) == 1
                           else "mixed"),
                "cap_per_family": cap_per_family, "capped": capped,
                "placeholder_override": feature_set.is_placeholder,
                "keep_attempts": keep_attempts, "domain_balance": balance,
                "domain_data_hashes": {d: domain_hashes[d] for d in
                                       (*split.train_domains, split.test_domain)}})
            row["run_id"], row["path"] = path.name, str(path)

    _compare(report, splits, evaluated)
    if ledger:
        report.ledger = _write_ledger(spec.path.parent / "ledger.md", report, provisional,
                                      cfg.reports / ADMISSIONS)
    return report


def _withhold(result, families: list[str], capped: bool, dirty_benign: bool):
    """`result` with only what may be claimed about this test set."""
    changes = {"recall": {f: result.recall[f] for f in families}}
    if capped or dirty_benign:
        changes.update(alerts_per_day=None, false_alerts_per_day=None)
    if dirty_benign:
        changes.update(achieved_fpr=None, achieved_fpr_interval=None,
                       false_positives=None, fpr_upper=None,
                       roc_auc=None, roc_auc_interval=None)
    return replace(result, **changes)


def _compare(report: ExperimentReport, splits, evaluated: Mapping) -> None:
    for domain in informative_test_domains(splits):
        mine = [s for s in splits if s.test_domain == domain]
        for kind in KINDS:
            outcomes = report.comparisons.setdefault(domain, {})
            absent = [s.name for s in mine if (kind, s.name) not in evaluated]
            if absent:
                # "Best single" means all of them; a partial field would flatter pooled.
                outcomes[kind] = {"not_computed": f"no 1% FPR result for {', '.join(absent)}"}
                continue
            pooled = next(evaluated[kind, s.name] for s in mine if s.pooled)
            singles = {s.train_domains[0]: evaluated[kind, s.name]
                       for s in mine if not s.pooled}
            families = {}
            for family in pooled.recall:
                rivals = [d for d, r in singles.items() if family in r.recall]
                if not rivals:
                    continue
                row = compare_pass_mark(
                    replace(pooled, recall={family: pooled.recall[family]}),
                    [singles[d] for d in rivals])["families"][family]
                row["best_single_train_domain"] = rivals[row.pop("best_single_index")]
                row["single_domains_compared"] = rivals
                if domain in report.fpr_not_measurable:
                    row["outcome"] = "not computed"
                    row["reason"] = ("the pooled and single models' real FPR on the "
                                     "target is unknown, so their recalls are not "
                                     "at a known common operating point")
                families[family] = row
            outcomes[kind] = {"families": families,
                              "not_compared": sorted(set(pooled.recall) - set(families))}


def _write_ledger(path: Path, report: ExperimentReport, provisional: bool,
                  admissions: Path) -> dict:
    out = {"path": str(path), "rows_from_runs": 0, "refused": None}
    for row in report.results:
        high = row["metrics"].get(AT_1)
        if not high or not high["recall"]:
            continue                # no family measured, so there is no claim to file
        record = json.loads((Path(row["path"]) / RECORD_FILE).read_text())
        try:
            append_ledger(path, record, provisional=provisional, admissions=admissions)
        except RunError as exc:
            out["refused"] = str(exc)
            break
        out["rows_from_runs"] += 1
    return out
