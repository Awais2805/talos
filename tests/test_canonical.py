"""The canonical table, on synthetic flows with one planted row per exclusion."""

from __future__ import annotations

from dataclasses import replace

import duckdb
import numpy as np
import pytest

from talos.common.duck import DuckEngine
from talos.data.canonical.build import (
    METADATA, CanonicalError, build_canonical, to_frame,
)
from talos.data.feature.featureset import FeatureSetLoader, Numeric
from talos.data.feature.vectorise import PassthroughVectoriser

FEATURES = FeatureSetLoader().load("conn")

BASE = dict(
    uid="u", ts=1000.0, duration=1.0, orig_bytes=10.0, resp_bytes=20.0,
    orig_pkts=2.0, resp_pkts=2.0, orig_ip_bytes=90.0, resp_ip_bytes=100.0,
    missed_bytes=0.0, history="ShADadFf", proto="tcp", conn_state="SF",
    local_orig=True, local_resp=False, label_class="benign",
    label_quality="certain", label_source="closed-world",
    label_method="schedule", label_weight=None, dataset="a", capture="mon",
    **{"id.orig_h": "10.0.0.1", "id.resp_p": 80})


def write(path, *rows, drop=()):
    """One labelled parquet table; each row overrides `BASE`."""
    types = {k: "DOUBLE" if isinstance(v, float) or k == "label_weight" else
             "BOOLEAN" if isinstance(v, bool) else
             "BIGINT" if isinstance(v, int) else "VARCHAR"
             for k, v in BASE.items() if k not in drop}
    con = duckdb.connect()
    con.execute("CREATE TABLE t (%s)" % ", ".join(f'"{k}" {t}' for k, t in types.items()))
    con.executemany(f"INSERT INTO t VALUES ({', '.join('?' * len(types))})",
                    [[{**BASE, **row}[k] for k in types] for row in rows])
    con.execute(f"COPY t TO '{path}' (FORMAT parquet)")
    return str(path)


@pytest.fixture
def duck():
    return DuckEngine(threads=1)


def test_every_exclusion_is_counted_and_nothing_else_is_lost(tmp_path, duck):
    a = write(tmp_path / "a.parquet",
              dict(uid="ok"), dict(uid="ok"),
              dict(uid="atk", label_class="ddos", label_weight=0.4, ts=2000.0),
              dict(uid="oos", label_class="portscan", label_quality="out-of-space"),
              dict(uid="unc", label_quality="uncertain"),
              dict(uid="web", label_class="web_attack"),
              dict(uid="neg", duration=-1.0),
              dict(uid="inf", duration=float("inf")),
              dict(uid="nots", ts=None))
    # The same uid in another dataset is a different flow.
    b = write(tmp_path / "b.parquet", dict(uid="ok", dataset="b"))
    relation, report = build_canonical(duck, [a, b], FEATURES)

    assert report.excluded == {"a": {
        "duplicate-uid": 1, "out-of-space": 1, "uncertain": 1,
        "outside-core-5": 1, "impossible-row": 1, "non-finite-feature": 1,
        "no-timestamp": 1}}
    assert report.rows_in == {"a": 9, "b": 1}
    assert report.kept == {"a": {"benign": 1, "ddos": 1}, "b": {"benign": 1}}
    assert report.capped == {} and report.to_dict()["rows"] == 3

    names = PassthroughVectoriser(FEATURES).columns().names
    assert tuple(relation.columns) == (*METADATA, *names)

    frame = to_frame(duck, relation, FEATURES)
    assert frame.feature_names == names and frame.X.dtype == np.float32
    assert list(frame.uid) == ["ok", "atk", "ok"]
    assert list(frame.domain) == ["a", "a", "b"]
    assert list(frame.weight) == [1.0, 0.4, 1.0]
    assert list(frame.is_attack) == [False, True, False]
    assert frame.X[0, names.index("orig_bytes")] == pytest.approx(np.log1p(10.0))
    # A second read of the same relation must not come back empty.
    assert len(to_frame(duck, relation, FEATURES)) == 3


def test_attempts_are_not_attacks_and_null_is_not_false(tmp_path, duck):
    path = tmp_path / "a.parquet"
    write(path, *[dict(uid=str(i), label_class="benign" if i == 0 else "dos")
                  for i in range(4)])
    duckdb.sql(f"COPY (SELECT *, CASE uid WHEN '1' THEN false WHEN '2' THEN true END "
               f"AS label_executed FROM '{path}') TO '{path}.x' (FORMAT parquet)")
    # A table without the column is read beside one with it.
    other = write(tmp_path / "b.parquet", dict(uid="b", dataset="b", label_class="dos"))
    sources = [f"{path}.x", other]
    _, report = build_canonical(duck, sources, FEATURES)
    assert report.excluded == {"a": {"attempted-not-executed": 1}}
    assert report.kept == {"a": {"benign": 1, "dos": 2}, "b": {"dos": 1}}
    assert report.attempts == {"a": {"dos": 1}} and not report.keep_attempts
    _, kept = build_canonical(duck, sources, FEATURES, keep_attempts=True)
    assert kept.excluded == {} and kept.kept["a"] == {"benign": 1, "dos": 3}
    assert kept.attempts == {"a": {"dos": 1}} and kept.keep_attempts
    assert "KEPT" in kept.summary()
    assert build_canonical(duck, [other], FEATURES)[1].attempts == {}


def test_a_table_from_another_label_method_is_refused(tmp_path, duck):
    source = write(tmp_path / "a.parquet", dict(uid="x"),
                   dict(uid="y", label_method="ae"))
    with pytest.raises(CanonicalError, match="label_method ae"):
        build_canonical(duck, [source], FEATURES, label_method="schedule")
    assert build_canonical(duck, [source], FEATURES)[1].rows == 2


def test_the_cap_reports_the_blocks_it_removed(tmp_path, duck):
    source = write(tmp_path / "a.parquet",
                   *[dict(uid=str(i), ts=i * 600.0) for i in range(5)])
    _, report = build_canonical(duck, [source], FEATURES, cap_per_family=2)
    assert report.blocks == {"a": (5, 2)} and report.capped == {"a": {"benign": 3}}


def test_the_encoding_is_the_vectorisers(tmp_path, duck):
    source = write(tmp_path / "a.parquet", dict(uid="x", proto="gre", duration=None))
    relation, _ = build_canonical(duck, [source], FEATURES)
    frame = to_frame(duck, relation, FEATURES)
    _, X = PassthroughVectoriser(FEATURES).matrix(
        duck.relation(f"SELECT * FROM read_parquet('{source}')"))
    assert np.array_equal(frame.X, X.astype(np.float32))


def test_the_sample_cap_is_deterministic_and_reported(tmp_path, duck):
    rows = [dict(uid=f"b{i}") for i in range(20)]
    rows.append(dict(uid="d", label_class="ddos"))
    one = write(tmp_path / "one.parquet", *rows)
    two = write(tmp_path / "two.parquet", *reversed(rows))
    kept = []
    for source in (one, two):
        relation, report = build_canonical(duck, [source], FEATURES, cap_per_family=5)
        assert report.capped == {"a": {"benign": 15}}
        assert report.kept == {"a": {"benign": 5, "ddos": 1}}
        assert "capped at 5" in report.summary()
        kept.append(sorted(to_frame(duck, relation, FEATURES).uid))
    assert kept[0] == kept[1]


def test_to_frame_refuses_past_the_row_cap(tmp_path, duck):
    source = write(tmp_path / "a.parquet", dict(uid="1"), dict(uid="2"))
    relation, _ = build_canonical(duck, [source], FEATURES)
    with pytest.raises(CanonicalError, match="over the cap of 1"):
        to_frame(duck, relation, FEATURES, max_rows=1)


@pytest.mark.parametrize("expr", [
    '"id.orig_h"', '"id.resp_p" + 1', "ts", "length(UID)", '"capture"',
    "label_binary", "COLUMNS('id.*')"])
def test_a_feature_reading_identity_is_refused(tmp_path, duck, expr):
    leaky = replace(FEATURES, numeric=(*FEATURES.numeric, Numeric("leak", expr)))
    with pytest.raises(CanonicalError, match="can never be features"):
        build_canonical(duck, [write(tmp_path / "a.parquet", {})], leaky)


def test_a_source_lacking_a_feature_column_is_refused(tmp_path, duck):
    good = write(tmp_path / "a.parquet", {})
    bad = write(tmp_path / "b.parquet", {}, drop=("history",))
    with pytest.raises(CanonicalError, match="cannot supply"):
        build_canonical(duck, [good, bad], FEATURES)


def test_each_source_may_name_its_own_label_method(tmp_path, duck):
    a = write(tmp_path / "a.parquet", dict(uid="x"))
    b = write(tmp_path / "b.parquet", dict(uid="y", dataset="b", label_method="netem"))
    _, report = build_canonical(duck, [a, b], FEATURES,
                                label_method={a: "schedule", b: "netem"})
    assert report.rows == 2
    with pytest.raises(CanonicalError, match="asked for as 'netem'"):
        build_canonical(duck, [a, b], FEATURES, label_method={a: "netem", b: "netem"})
    with pytest.raises(CanonicalError, match="no label method given"):
        build_canonical(duck, [a, b], FEATURES, label_method={a: "schedule"})


@pytest.mark.parametrize("column", ["sample_rate", "stratum", "contributor", "batch_id"])
def test_telemetry_bookkeeping_can_never_be_a_feature(tmp_path, duck, column):
    leaky = replace(FEATURES, numeric=(*FEATURES.numeric, Numeric("leak", column)))
    path = write(tmp_path / "a.parquet", dict(uid="x"))
    with pytest.raises(CanonicalError, match=column):
        build_canonical(duck, [path], leaky)
