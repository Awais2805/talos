"""Run records and the ledger. Only temporary ledgers are ever written."""

import json
import subprocess
from pathlib import Path

import numpy as np
import pytest

from talos.model.evaluation.metrics import evaluate
from talos.model.frame import FlowFrame
from talos.model.registry import runs
from talos.model.registry.runs import (RunError, append_ledger, data_hash,
                                       git_state, save_run)

REAL_LEDGER = Path(__file__).resolve().parents[1] / "experiments/xdg/ledger.md"
HEADER = "| " + " | ".join(runs.COLUMNS) + " |\n" + "|---" * len(runs.COLUMNS) + "|\n"


def frame(**change):
    cols = dict(
        X=np.arange(8, dtype=np.float32).reshape(4, 2),
        feature_names=("a", "b"),
        uid=np.array(["u1", "u2", "u3", "u4"]),
        domain=np.array(["d1", "d1", "d2", "d2"]),
        capture=np.array(["c"] * 4),
        ts=np.zeros(4),
        family=np.array(["benign", "dos", "benign", "ddos"]),
        weight=np.ones(4))
    cols.update(change)
    return FlowFrame(**cols)


class Model:
    kind = "xgboost"
    params = {"depth": np.int64(3)}

    def save(self, directory):
        (Path(directory) / "model.bin").write_text("m")


@pytest.fixture
def clean(monkeypatch):
    monkeypatch.setattr(runs, "git_state", lambda *a, **k: ("abc123", False))


def record(tmp_path, title="# XDG protocol v1 (locked)", **change):
    protocol = tmp_path / "protocol.md"
    protocol.write_text(title + "\n\nbody\n")
    at = {"achieved_fpr": 0.01,
          "recall": {f: {"value": 0.5, "lo": 0.4, "hi": 0.6, "n": 10, "blocks": 5}
                     for f in ("dos", "ddos")}}
    return {"protocol": protocol, "experiment_sha": "e", "data_hash": "h",
            "feature_set_sha": "f", "split": "s", "train_domains": ["d2", "d1"],
            "test_domain": "d3", "seed": 0, "track": "zero-shot",
            "metrics": {"0.01": at, "0.001": at}, "labels": "schedule",
            "feature_set": "conn-portable", "cap_per_family": None, "capped": False,
            "placeholder_override": False, "keep_attempts": False,
            "domain_balance": "equal",
            "dataset_labels": {"d1": "schedule", "d2": "schedule", "d3": "schedule"},
            "domain_data_hashes": {"d1": "h1", "d2": "h2", "d3": "h3"}, **change}


def admitted(tmp_path, **verdicts):
    """Admission reports for the record's three domains."""
    directory = tmp_path / "admission"
    directory.mkdir(exist_ok=True)
    for i in (1, 2, 3):
        runs.admission_path(directory, f"d{i}", f"h{i}").write_text(json.dumps(
            {"domain": f"d{i}", "data_hash": f"h{i}",
             "verdict": verdicts.get(f"d{i}", "admit")}))
    return directory


def saved(tmp_path, **kwargs):
    path = save_run(tmp_path / "runs", Model(), record(tmp_path, **kwargs))
    return json.loads((path / "record.json").read_text())


def ledger(tmp_path, text="# Results ledger\n\n" + HEADER):
    path = tmp_path / "ledger.md"
    path.write_text(text)
    return path


# ------------------------------------------------------------------ data hash

def test_data_hash_ignores_row_order():
    assert data_hash(frame()) == data_hash(frame().take(np.array([3, 1, 0, 2])))


@pytest.mark.parametrize("column, value", [
    ("X", np.arange(1, 9, dtype=np.float32).reshape(4, 2)),
    ("family", np.array(["dos", "benign", "benign", "ddos"])),   # labels swapped
    ("weight", np.array([0.5, 1, 1, 1])),
    ("domain", np.array(["d1", "d2", "d2", "d2"])),
    ("uid", np.array(["u1", "u2", "u3", "u5"])),
    ("capture", np.array(["c", "c", "c", "other"])),
    ("ts", np.array([0.0, 0.0, 0.0, 600.0])),                    # moves a block
])
def test_data_hash_sees_every_covered_column(column, value):
    assert data_hash(frame()) != data_hash(frame(**{column: value}))


# ------------------------------------------------------------------ save_run

def test_save_run_writes_model_and_record(tmp_path, clean):
    path = save_run(tmp_path / "runs", Model(), record(tmp_path))
    got = json.loads((path / "record.json").read_text())
    assert (path / "model.bin").exists()
    assert (got["commit"], got["dirty"], got["run_id"]) == ("abc123", False, path.name)
    assert got["protocol_version"] == "XDG protocol v1 (locked)"
    assert got["train_domains"] == ["d1", "d2"]
    assert got["date"] and got["protocol_sha"]


def test_save_run_never_overwrites(tmp_path, clean):
    first = save_run(tmp_path / "runs", Model(), record(tmp_path))
    before = (first / "record.json").read_text()
    assert save_run(tmp_path / "runs", Model(), record(tmp_path)) == first
    with pytest.raises(RunError, match="metrics"):
        save_run(tmp_path / "runs", Model(), record(tmp_path, metrics={}))
    assert (first / "record.json").read_text() == before
    assert save_run(tmp_path / "runs", Model(), record(tmp_path, seed=1)) != first


def test_domain_balance_is_part_of_the_run_id(tmp_path, clean):
    first = save_run(tmp_path / "runs", Model(), record(tmp_path))
    other = save_run(tmp_path / "runs", Model(), record(tmp_path, domain_balance="none"))
    assert first != other


def test_save_run_names_what_is_missing(tmp_path):
    bad = record(tmp_path)
    del bad["seed"]
    with pytest.raises(RunError, match="seed"):
        save_run(tmp_path / "runs", Model(), bad)


# -------------------------------------------------------------------- ledger

def test_header_matches_the_real_ledger():
    line = next(l for l in REAL_LEDGER.read_text().splitlines() if l.startswith("|"))
    assert runs._cells(line) == list(runs.COLUMNS)


def test_one_row_per_family_and_no_rewrites_or_duplicates(tmp_path, clean):
    path, ok = ledger(tmp_path), admitted(tmp_path)
    before = path.read_text()
    append_ledger(path, saved(tmp_path), admissions=ok)
    once = path.read_text()
    rows = once[len(before):].splitlines()
    assert once.startswith(before) and len(rows) == 2
    assert [runs._cells(r)[7] for r in rows] == ["ddos", "dos"]
    assert runs.PROVISIONAL not in once
    with pytest.raises(RunError, match="already in the ledger"):
        append_ledger(path, {**saved(tmp_path), "date": "2999-01-01"}, admissions=ok)
    assert path.read_text() == once
    append_ledger(path, saved(tmp_path, seed=1), admissions=ok)
    assert path.read_text().startswith(once)


@pytest.mark.parametrize("title, dirty, why", [
    ("# XDG protocol (DRAFT, not locked)", False, "DRAFT"),
    ("# XDG protocol v1", True, "dirty"),
])
def test_unfit_runs_need_provisional_and_are_marked(tmp_path, monkeypatch, title, dirty, why):
    monkeypatch.setattr(runs, "git_state", lambda *a, **k: ("abc123", dirty))
    path, got = ledger(tmp_path), saved(tmp_path, title=title)
    before = path.read_text()
    with pytest.raises(RunError, match=why):
        append_ledger(path, got)
    assert path.read_text() == before
    append_ledger(path, got, provisional=True)
    for row in path.read_text()[len(before):].splitlines():
        assert runs._cells(row)[0].startswith(runs.PROVISIONAL)


@pytest.mark.parametrize("text", [
    "| date | commit |\n|---|---|\n",
    HEADER + "\nnotes after the table\n",
    HEADER + "\n\n",
])
def test_a_ledger_it_cannot_extend_is_refused(tmp_path, clean, text):
    path = ledger(tmp_path, text)
    with pytest.raises(RunError):
        append_ledger(path, saved(tmp_path))
    assert path.read_text() == text


def test_unmeasurable_numbers_are_saved_as_null_and_filed_as_such(tmp_path, clean):
    scores = np.array([0.1, 0.9, 0.2, 0.8])
    real = evaluate(scores, frame(), 0.5).to_dict()        # one block: no interval
    hidden = {**real, "achieved_fpr": None, "achieved_fpr_interval": None,
              "false_positives": None, "roc_auc": None, "alerts_per_day": None}
    got = saved(tmp_path, metrics={"0.01": hidden, "0.001": None})
    assert got["metrics"]["0.01"]["achieved_fpr"] is None and got["metrics"]["0.001"] is None
    path = ledger(tmp_path)
    append_ledger(path, got, admissions=admitted(tmp_path))
    cells = runs._cells(path.read_text().splitlines()[-1])
    assert "[no interval]" in cells[8] and "blocks=1" in cells[8]
    assert cells[9:] == ["not measurable", "not measurable / not measurable"]
    with pytest.raises(RunError, match="pass mark"):
        append_ledger(path, saved(tmp_path, seed=1, metrics={"0.01": None, "0.001": None}))


def test_a_row_needs_every_domain_admitted_on_the_same_rows(tmp_path, clean):
    path, got = ledger(tmp_path), saved(tmp_path)
    before = path.read_text()
    with pytest.raises(RunError, match="d1.*d2.*d3"):
        append_ledger(path, got)
    ok = admitted(tmp_path, d2="reject")
    runs.admission_path(ok, "d3", "h3").unlink()
    with pytest.raises(RunError, match=r"not admitted: d2 \(verdict reject\), d3") as exc:
        append_ledger(path, got, admissions=ok)
    assert "d1" not in str(exc.value) and path.read_text() == before
    other = saved(tmp_path, seed=2,
                  domain_data_hashes={"d1": "changed", "d2": "h2", "d3": "h3"})
    with pytest.raises(RunError, match="d1"):
        append_ledger(path, other, admissions=admitted(tmp_path))


def test_rows_say_what_would_flatter_them(tmp_path, clean):
    path = ledger(tmp_path)
    append_ledger(path, saved(tmp_path), provisional=True)
    append_ledger(path, saved(tmp_path, capped=True, cap_per_family=500,
                              placeholder_override=True, keep_attempts=True),
                  provisional=True)
    plain, marked = (runs._cells(path.read_text().splitlines()[i])[4] for i in (-3, -1))
    assert "labels schedule, features conn-portable, attempts excluded" in plain
    assert "domain balance equal" in plain
    assert "CAPPED" not in plain and "PLACEHOLDER" not in plain
    append_ledger(path, saved(tmp_path, seed=3, labels="mixed", dataset_labels={
        "d1": "netem", "d2": "schedule", "d3": "schedule"}), provisional=True)
    mixed = runs._cells(path.read_text().splitlines()[-1])[4]
    assert "labels MIXED d1=netem d2=schedule d3=schedule" in mixed
    for mark in ("attempts KEPT", "CAPPED at 500", "PLACEHOLDER FEATURES"):
        assert mark in marked


# ----------------------------------------------------------------------- git

def test_no_repository_is_unknown_and_dirty(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    assert git_state(tmp_path) == ("unknown", True)


def test_outputs_do_not_dirty_the_tree_but_code_does(tmp_path):
    def git(*args):
        subprocess.run(["git", "-C", str(tmp_path), "-c", "user.name=t",
                        "-c", "user.email=t@example.invalid", "-c",
                        "commit.gpgsign=false", *args], check=True, capture_output=True)
    git("init", "-q")
    git("commit", "-q", "--allow-empty", "-m", "x")
    (tmp_path / "experiments/xdg").mkdir(parents=True)
    (tmp_path / "experiments/xdg/ledger.md").write_text("row")
    (tmp_path / "out").mkdir()
    (tmp_path / "out/record.json").write_text("{}")
    commit, dirty = git_state(tmp_path, ignore=(tmp_path / "out",))
    assert len(commit) == 12 and not dirty
    (tmp_path / "code.py").write_text("x = 1")
    assert git_state(tmp_path, ignore=(tmp_path / "out",))[1]
