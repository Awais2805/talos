"""The audit file is divided, so nothing is scored on what it was tuned on."""

from __future__ import annotations

import pytest

from talos.common.duck import DuckEngine
from talos.data.labelling.audit import (
    FINETUNE, SCORE, AdjudicationTable, AuditError, LabelBenchmark, split_sql,
)
from talos.data.labelling.space import LabelSpaceLoader

HEADER = "uid,ts,capture,prior_class,analyst_class"
T0 = 1_500_000_000          # the start of a 600 s block


@pytest.fixture
def duck():
    return DuckEngine()


@pytest.fixture
def space():
    return LabelSpaceLoader().load("core-5")


def halves(duck, rows, kind="VARCHAR"):
    """uid -> half for (uid, capture, ts) rows."""
    values = ", ".join(f"('{u}', '{c}', CAST({t} AS {kind}))" for u, c, t in rows)
    return dict(duck.sql(f"SELECT uid, {split_sql('a')} FROM "
                         f"(VALUES {values}) AS a(uid, capture, ts)"))


def blocks(duck, n=200):
    """Block start times, by the half their block falls in."""
    got = halves(duck, [(str(i), "cap-a", T0 + 600 * i) for i in range(n)])
    return {half: [T0 + 600 * int(u) for u in sorted(got, key=int) if got[u] == half]
            for half in (FINETUNE, SCORE)}


def audit_file(tmp_path, rows, header=HEADER):
    path = tmp_path / "audit.csv"
    path.write_text("\n".join([header] + [",".join(map(str, r)) for r in rows]) + "\n")
    return path


def method_table(duck, tmp_path, labels: dict[str, str]):
    values = ", ".join(f"('{u}', '{c}')" for u, c in labels.items())
    path = tmp_path / "m.parquet"
    duck.relation(f"SELECT * FROM (VALUES {values}) AS t(uid, label_class)"
                  ).write_parquet(str(path))
    return {"m": str(path)}


def test_a_block_stays_together_and_both_halves_are_used(duck):
    rows = [(f"{b}-{k}", "cap-a", T0 + 600 * b + k) for b in range(200)
            for k in (0, 599)]
    got = halves(duck, rows)

    assert all(got[f"{b}-0"] == got[f"{b}-599"] for b in range(200))
    share = sum(half == SCORE for half in got.values()) / len(got)
    assert 0.35 < share < 0.65


def test_text_and_numeric_ts_agree_and_the_capture_counts(duck):
    rows = [(str(i), "cap-a", T0 + 600 * i) for i in range(50)]
    assert halves(duck, rows, "VARCHAR") == halves(duck, rows, "DOUBLE")
    assert halves(duck, rows) != halves(duck, [(u, "cap-b", t) for u, _, t in rows])


def test_only_the_score_half_is_scored(duck, space, tmp_path):
    at = blocks(duck)
    rows = [("tuned", at[FINETUNE][0], "cap-a", "ddos", "ddos"),
            ("held", at[SCORE][0], "cap-a", "ddos", "ddos"),
            ("only-tuned", at[FINETUNE][1], "cap-a", "dos", "dos")]
    table = AdjudicationTable(space)
    path = audit_file(tmp_path, rows)
    rel = table.read(duck, path)
    # Wrong on the held row only, right on the fine-tuning ones.
    tables = method_table(duck, tmp_path,
                          {"tuned": "ddos", "held": "benign", "only-tuned": "dos"})

    report = LabelBenchmark(space).run(duck, rel, tables)
    scores = {c.label: c for c in report.methods[0].per_class}

    assert report.adjudicated == 3 and report.methods[0].scored == 1
    assert scores["ddos"].recall == 0.0
    assert scores["dos"].recall is None
    assert dict(report.held)["ddos"] == 1 and dict(report.held)["dos"] == 0
    assert "dos" in report.to_dict()["classes_without_scoring_rows"]
    assert "NOT MEASURED, no scoring rows: benign, dos" in report.describe()


def test_status_shows_each_half_per_class(duck, space, tmp_path):
    at = blocks(duck)
    path = audit_file(tmp_path, [
        ("a", at[FINETUNE][0], "cap-a", "dos", "dos"),
        ("b", at[SCORE][0], "cap-a", "ddos", "ddos")])
    table = AdjudicationTable(space)
    summary = table.summarise(duck, table.read(duck, path), path)

    assert ("dos", 1, 0) in summary.halves and ("ddos", 0, 1) in summary.halves
    assert ("botnet", 0, 0) in summary.halves and summary.unplaced == 0
    assert "no score rows: benign, dos" in summary.describe()


def test_an_old_file_without_the_columns_is_refused(duck, space, tmp_path):
    path = audit_file(tmp_path, [("a", "dos", "dos")],
                      header="uid,prior_class,analyst_class")
    with pytest.raises(AuditError, match="has no ts, capture"):
        AdjudicationTable(space).read(duck, path)


@pytest.mark.parametrize("ts, capture", [("", "cap-a"), (T0, ""), ("noon", "cap-a")])
def test_a_row_with_no_block_is_refused_not_dropped(duck, space, tmp_path, ts, capture):
    table = AdjudicationTable(space)
    path = audit_file(tmp_path, [("a", ts, capture, "dos", "dos")])
    rel = table.read(duck, path)

    with pytest.raises(AuditError, match="cannot be placed"):
        LabelBenchmark(space).run(duck, rel, {})
    assert table.summarise(duck, rel, path).unplaced == 1


def test_a_file_entirely_in_the_fine_tuning_half_scores_nothing(duck, space, tmp_path):
    path = audit_file(tmp_path, [("a", blocks(duck)[FINETUNE][0], "cap-a", "dos", "dos")])
    with pytest.raises(ValueError, match="nothing here that could score"):
        LabelBenchmark(space).run(duck, AdjudicationTable(space).read(duck, path), {})
