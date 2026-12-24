"""Labelled tables from several datasets -> one train-ready table.

Every exclusion is counted per dataset and reason: a row that vanishes without a
count changes what a domain contains, and nobody can tell it happened.

The output holds metadata and encoded features only. Addresses, ports and the
rest of the conn record are not carried, so no later stage can pick them up.
"""

from __future__ import annotations

import itertools
import re
import sys
from dataclasses import asdict, dataclass, field
from typing import Mapping

import numpy as np

from talos.data.feature.featureset import FeatureSet
from talos.data.feature.vectorise import PassthroughVectoriser
from talos.data.labelling.base import CORE_COLUMNS
from talos.data.labelling.space import LabelSpaceLoader
from talos.data.preprocess.prelabel.verify import valid_sql
from talos.model.frame import BLOCK_SECONDS, FlowFrame

#: Largest table `to_frame` will pull into memory unless told otherwise.
MAX_ROWS = 5_000_000
_BATCH = 65_536

#: Carried beside the features in the canonical table. None is ever a feature.
METADATA = ("uid", "dataset", "capture", "ts", "family", "label_source",
            "label_method", "weight")

_READS = ("uid", "dataset", "capture", "ts", "label_class", "label_quality",
          "label_source", "label_method", "label_weight")

#: Identity and label columns: an expression that reads one leaks the capture
#: or the answer into the matrix.
_FORBIDDEN = frozenset(CORE_COLUMNS) | {
    "uid", "ts", "id", "id.orig_h", "id.resp_h", "id.orig_p", "id.resp_p",
    "orig_h", "resp_h", "orig_p", "resp_p", "rule_id", "quarantine_reason",
    "label_executed", "label_raw",
    # Imported telemetry carries these: how a row was sampled and who sent it.
    "sample_rate", "stratum", "contributor", "batch_id",
    # COLUMNS(...) can read any of the above without naming it.
    "columns",
}

_CARRY = ("__dataset", "__capture", "__ts", "__family", "__source",
          "__method", "__weight", "__reason", "__tie", "__attempt")

#: The reason counted for an attack that was matched but never executed.
ATTEMPTED = "attempted-not-executed"

_serial = itertools.count()


class CanonicalError(Exception):
    pass


@dataclass
class CanonicalReport:
    """What went in, what came out, and why the difference."""

    sources: tuple[str, ...]
    feature_set: str
    feature_sha: str
    exclude: tuple[str, ...]
    cap_per_family: int | None = None
    rows_in: dict[str, int] = field(default_factory=dict)
    #: dataset -> reason -> rows. The first reason that applies takes the row.
    excluded: dict[str, dict[str, int]] = field(default_factory=dict)
    #: dataset -> family -> rows dropped by the sample cap; empty if it never bit.
    capped: dict[str, dict[str, int]] = field(default_factory=dict)
    #: dataset -> family -> rows kept.
    kept: dict[str, dict[str, int]] = field(default_factory=dict)
    #: Whether rows with `label_executed` false stayed in as attacks.
    keep_attempts: bool = False
    #: dataset -> family -> attempted rows: kept if `keep_attempts`, else dropped.
    attempts: dict[str, dict[str, int]] = field(default_factory=dict)
    #: dataset -> (time blocks before the cap, after it), where the cap bit.
    blocks: dict[str, tuple[int, int]] = field(default_factory=dict)

    @property
    def rows(self) -> int:
        return sum(n for families in self.kept.values() for n in families.values())

    def to_dict(self) -> dict:
        return {**asdict(self), "rows": self.rows}

    def summary(self) -> str:
        lines = [f"canonical     {self.rows:,} rows, features {self.feature_set} "
                 f"sha {self.feature_sha}"]
        for dataset in sorted(self.rows_in):
            lines.append(f"{dataset}: {self.rows_in[dataset]:,} in, "
                         f"{sum(self.kept.get(dataset, {}).values()):,} kept")
            for reason, n in sorted(self.excluded.get(dataset, {}).items()):
                lines.append(f"  excluded  {reason:<20}{n:>12,}")
            for family, n in sorted(self.capped.get(dataset, {}).items()):
                lines.append(f"  !! capped at {self.cap_per_family:,}: {family} "
                             f"lost {n:,} rows")
            for family, n in sorted(self.attempts.get(dataset, {}).items()):
                lines.append(f"  attempts  {family}: {n:,} "
                             f"{'KEPT as attacks' if self.keep_attempts else 'excluded'}")
        return "\n".join(lines)


def _refuse_identity(features: FeatureSet) -> None:
    for feature in (*features.numeric, *features.categorical):
        expr = re.sub(r"'(?:[^']|'')*'", " ", feature.expr)     # literals are data
        tokens = {(quoted or bare).lower() for quoted, bare in
                  re.findall(r'"([^"]*)"|([A-Za-z_][A-Za-z0-9_.]*)', expr)}
        read = sorted(tokens & _FORBIDDEN)
        if read:
            raise CanonicalError(
                f"feature {feature.name!r} reads {', '.join(read)}: identity and "
                f"label columns can never be features")
    names = PassthroughVectoriser(features).columns().names
    clash = sorted(set(names) & (set(METADATA) | _FORBIDDEN))
    if clash:
        raise CanonicalError(f"feature column(s) {', '.join(clash)} take the name "
                             f"of an identity or metadata column")


def _text(value: str) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def _ts_sql(kind: str) -> str:
    """Epoch seconds, whatever type the extractor or converter left `ts` as."""
    kind = kind.upper()
    if "TIMESTAMP" in kind:
        return 'epoch(s."ts")'
    if kind == "VARCHAR":
        return ('coalesce(TRY_CAST(s."ts" AS DOUBLE), '
                'epoch(TRY_CAST(s."ts" AS TIMESTAMPTZ)))')
    return 'CAST(s."ts" AS DOUBLE)'


def build_canonical(duck, sources: list[str], features: FeatureSet, *,
                    exclude=("out-of-space", "uncertain"),
                    cap_per_family: int | None = None,
                    keep_attempts: bool = False,
                    label_method: str | Mapping[str, str] | None = None):
    """`(relation, CanonicalReport)` over labelled parquet paths or globs.

    Columns are `METADATA` then the vectoriser's, for `features.active()`. The
    relation is backed by a temp table on `duck`. `cap_per_family` keeps at
    most that many rows per dataset and family, chosen by a hash of the uid so
    the same input always gives the same sample.

    A row with `label_executed` false is an attempt, not an attack (see the
    default taxonomy), and is left out unless `keep_attempts`. NULL, or no such
    column, is not false. With `label_method`, a table labelled by any other
    method is refused; a mapping names the method of each source, keyed by the
    strings in `sources`, and must name every one.
    """
    if not sources:
        raise CanonicalError("no labelled sources to build from")
    if cap_per_family is not None and cap_per_family < 1:
        raise CanonicalError(f"cap_per_family must be at least 1, got {cap_per_family}")
    features = features.active()
    _refuse_identity(features)
    vectoriser = PassthroughVectoriser(features)
    names = vectoriser.columns().names

    # Checked per source: a union by name would fill a column one table lacks
    # with NULL, and the model would read that as a real missing value.
    probe = vectoriser.select_list()
    for source in sources:
        present = duck.columns(source)
        missing = [c for c in _READS if c not in present]
        if missing:
            raise CanonicalError(f"{source} has no column {', '.join(missing)}; "
                                 f"it is not a labelled table")
        method = label_method
        if isinstance(label_method, Mapping):
            if source not in label_method:
                raise CanonicalError(f"no label method given for {source}")
            method = label_method[source]
        if method is not None:
            others = [str(r[0]) for r in duck.sql(
                f"SELECT DISTINCT label_method FROM read_parquet({_text(source)}) "
                f"WHERE label_method IS DISTINCT FROM {_text(method)}")]
            if others:
                raise CanonicalError(
                    f"{source} was asked for as {method!r} labels but holds "
                    f"label_method {', '.join(sorted(others))}")
        try:
            duck.sql(f"SELECT {probe} FROM read_parquet({_text(source)}) LIMIT 0")
        except Exception as exc:                                    # noqa: BLE001
            raise CanonicalError(f"{source} cannot supply feature set "
                                 f"{features.name!r}: {exc}") from exc

    scan = (f"read_parquet([{', '.join(map(_text, sources))}], "
            f"union_by_name = true)")
    columns = {r[0]: r[1] for r in duck.sql(f"DESCRIBE SELECT * FROM {scan}")}
    ts = _ts_sql(columns["ts"])
    weight = 'coalesce(CAST(s."label_weight" AS DOUBLE), 1.0)'
    classes = ", ".join(map(_text, LabelSpaceLoader().load().classes))
    attempt = ('TRY_CAST(s."label_executed" AS BOOLEAN) IS FALSE'
               if "label_executed" in columns else "false")

    cases = [('s."dataset" IS NULL', "'no-dataset'"),
             ('s."uid" IS NULL', "'no-uid'"),
             ('s."capture" IS NULL', "'no-capture'")]
    if exclude:
        quality = ", ".join(map(_text, exclude))
        cases.append((f's."label_quality" IN ({quality})', 's."label_quality"'))
    cases += [
        ('s."label_quality" IS NULL', "'no-label-quality'"),
        (f's."label_class" IS NULL OR s."label_class" NOT IN ({classes})',
         "'outside-core-5'"),
        *([] if keep_attempts else [(attempt, _text(ATTEMPTED))]),
        (f"NOT ({valid_sql(columns, alias='s')})", "'impossible-row'"),
    ]
    finite = " AND ".join(f"isfinite({f.sql()})" for f in features.numeric)
    if finite:
        cases.append((f"NOT ({finite})", "'non-finite-feature'"))
    cases += [(f"({ts}) IS NULL OR NOT isfinite({ts})", "'no-timestamp'"),
              (f"NOT ({weight} > 0 AND {weight} <= 1)", "'bad-weight'")]
    reason = " ".join(f"WHEN {when} THEN {then}" for when, then in cases)

    inner = (f'SELECT s.*, s."dataset" AS __dataset, s."capture" AS __capture, '
             f'{ts} AS __ts, s."label_class" AS __family, '
             f's."label_source" AS __source, s."label_method" AS __method, '
             f"{weight} AS __weight, CASE {reason} END AS __reason, "
             f"hash(s) AS __tie, {attempt} AS __attempt FROM {scan} AS s")

    n = next(_serial)
    staged, marked, table = (f"canonical_{n}_staged", f"canonical_{n}_marked",
                             f"canonical_{n}")
    duck.sql(f"CREATE TEMP TABLE {staged} AS "
             f"SELECT {vectoriser.select_list(_CARRY)} FROM ({inner})")

    cap = "__reason"
    if cap_per_family is not None:
        cap = (f"CASE WHEN __reason IS NULL AND row_number() OVER ("
               f"PARTITION BY __dataset, __family, __reason IS NULL "
               f"ORDER BY md5(CAST(__key AS VARCHAR)), __tie) > {int(cap_per_family)} "
               f"THEN 'capped' ELSE __reason END")
    # Duplicates go first, so the cap counts distinct flows.
    duck.sql(f"""
        CREATE TEMP TABLE {marked} AS
        SELECT * REPLACE ({cap} AS __reason) FROM (
            SELECT * REPLACE (CASE
                WHEN __reason IS NULL AND row_number() OVER (
                    PARTITION BY __dataset, __key, __reason IS NULL
                    ORDER BY __capture, __ts, __family, __tie) > 1
                THEN 'duplicate-uid' ELSE __reason END AS __reason)
            FROM {staged})""")
    duck.sql(f"DROP TABLE {staged}")

    report = CanonicalReport(
        sources=tuple(sources), feature_set=features.name,
        feature_sha=str(features.sha), exclude=tuple(exclude),
        cap_per_family=cap_per_family, keep_attempts=keep_attempts)
    for dataset, why, family, attempted, rows in duck.sql(
            f"SELECT __dataset, __reason, __family, __attempt, count(*) FROM {marked} "
            f"GROUP BY ALL ORDER BY ALL"):
        dataset = "(none)" if dataset is None else dataset
        if attempted and why == (None if keep_attempts else ATTEMPTED):
            counts = report.attempts.setdefault(dataset, {})
            counts[family] = counts.get(family, 0) + rows
        report.rows_in[dataset] = report.rows_in.get(dataset, 0) + rows
        if why is None:
            counts = report.kept.setdefault(dataset, {})
            counts[family] = counts.get(family, 0) + rows
            continue
        into, key = ((report.capped, family) if why == "capped"
                     else (report.excluded, why))
        counts = into.setdefault(dataset, {})
        counts[key] = counts.get(key, 0) + rows

    if report.capped:
        block = f"(__capture, floor(__ts / {BLOCK_SECONDS}))"
        for dataset, before, after in duck.sql(
                f"SELECT __dataset, count(DISTINCT {block}), count(DISTINCT CASE "
                f"WHEN __reason IS NULL THEN {block} END) FROM {marked} "
                f"WHERE __reason IS NULL OR __reason = 'capped' GROUP BY 1"):
            if dataset in report.capped:
                report.blocks[dataset] = (before, after)

    features_sql = ", ".join(f'"{name}"' for name in names)
    duck.sql(f"""
        CREATE TEMP TABLE {table} AS
        SELECT CAST(__key AS VARCHAR) AS uid, __dataset AS dataset,
               __capture AS capture, __ts AS ts, __family AS family,
               __source AS label_source, __method AS label_method,
               __weight AS weight, {features_sql}
        FROM {marked} WHERE __reason IS NULL
        ORDER BY dataset, capture, ts, uid""")
    duck.sql(f"DROP TABLE {marked}")
    return duck.relation(f"SELECT * FROM {table}"), report


def to_frame(duck, relation, features: FeatureSet, *,
             max_rows: int = MAX_ROWS) -> FlowFrame:
    """The canonical relation in memory, refusing past `max_rows`.

    Ordered by dataset, capture, time and uid, so the same rows always give the
    same frame. `duck` is the connection behind `relation`; nothing else may run
    on it while the rows stream, because it holds one active result at a time.
    """
    names = PassthroughVectoriser(features.active()).columns().names
    absent = [c for c in (*METADATA, *names) if c not in relation.columns]
    if absent:
        raise CanonicalError(
            f"relation has no column {', '.join(absent[:8])}; was it built with "
            f"feature set {features.name!r}?")
    n = relation.aggregate("count(*)").fetchone()[0]
    if n > max_rows:
        raise CanonicalError(
            f"{n:,} rows is over the cap of {max_rows:,} that fits in memory; "
            f"rebuild with cap_per_family, or raise max_rows")

    wanted = ("uid", "dataset", "capture", "ts", "family", "weight", *names)
    stream = relation.order("dataset, capture, ts, uid").project(
        ", ".join(f'"{c}"' for c in wanted))
    X = np.empty((n, len(names)), dtype=np.float32)
    uid, domain, capture, family = (np.empty(n, dtype=object) for _ in range(4))
    ts, weight = np.empty(n), np.empty(n)
    at = 0
    while rows := stream.fetchmany(_BATCH):
        end = at + len(rows)
        uid[at:end] = [r[0] for r in rows]
        # Interned: a few distinct names, repeated across millions of rows.
        domain[at:end] = [sys.intern(r[1]) for r in rows]
        capture[at:end] = [sys.intern(r[2]) for r in rows]
        ts[at:end] = [r[3] for r in rows]
        family[at:end] = [sys.intern(r[4]) for r in rows]
        weight[at:end] = [r[5] for r in rows]
        X[at:end] = [r[6:] for r in rows]
        at = end
    if at != n:
        raise CanonicalError(f"read {at:,} of {n:,} rows: the stream was cut short, "
                             f"usually by another statement on the same connection")
    return FlowFrame(X=X, feature_names=names, uid=uid, domain=domain,
                     capture=capture, ts=ts, family=family, weight=weight)
