"""The domain admission audit, on tiny synthetic frames."""

from __future__ import annotations

import json

import numpy as np
import pytest

from talos.data.canonical import admission
from talos.data.canonical.admission import audit_domain
from talos.model.frame import FlowFrame

#: Two features with the same distribution for every family and domain.
PLAIN = [(1, 1), (2, 2), (3, 3), (4, 4)]


def frame(domain, families, captures=None, ts=None):
    """`families` maps a family name to its rows of two features."""
    X, family = [], []
    for name, rows in families.items():
        X += rows
        family += [name] * len(rows)
    n = len(X)
    return FlowFrame(
        X=np.array(X, dtype=np.float32), feature_names=("a", "b"),
        uid=np.array([str(i) for i in range(n)], dtype=object),
        domain=np.array([domain] * n, dtype=object),
        capture=np.array(captures or ["c1"] * n, dtype=object),
        ts=np.array(ts or [0.0] * n, dtype=np.float64),
        family=np.array(family, dtype=object), weight=np.ones(n))


def clean(domain="new"):
    return frame(domain, {"benign": PLAIN, "dos": PLAIN})


def supplied(*families):
    return {"label_check": {f: "20 flows checked" for f in families},
            "licence": "CC-BY-4.0", "source": "https://example.org/d"}


def test_a_clean_domain_with_everything_supplied_is_admitted():
    report = audit_domain(clean(), "new", clean("old"), **supplied("benign", "dos"))
    assert report.verdict == "admit"
    assert report.reasons
    assert report.shared_attack_families == ("dos",)
    assert report.shortcut_auc == {"a": 0.5, "b": 0.5}
    assert report.domain_auc == {"a": 0.5, "b": 0.5}
    assert json.loads(json.dumps(report.to_dict()))["verdict"] == "admit"


@pytest.mark.parametrize("missing", ["label_check", "licence", "source"])
def test_each_item_a_person_supplies_is_required_for_a_plain_admit(missing):
    given = supplied("benign", "dos")
    del given[missing]
    report = audit_domain(clean(), "new", clean("old"), **given)
    assert report.verdict == "admit-with-exclusions"
    assert any("not provided" in r for r in report.reasons)


def test_the_label_check_is_needed_for_every_family():
    report = audit_domain(clean(), "new", clean("old"), **supplied("benign"))
    assert report.verdict == "admit-with-exclusions"
    assert any(r.endswith("not provided for: dos") for r in report.reasons)


def test_without_a_reference_it_is_never_a_plain_admit():
    report = audit_domain(clean(), "new", **supplied("benign", "dos"))
    assert report.verdict == "admit-with-exclusions"
    assert report.domain_auc == {"a": None, "b": None}
    assert report.families["dos"].in_reference is None


def test_coverage_counts_flows_captures_blocks_and_duplicates():
    own = frame("new", {"benign": PLAIN, "dos": [(1, 1), (1, 1), (1, 1), (2, 2)]},
                captures=["c1"] * 4 + ["c1", "c1", "c2", "c2"],
                ts=[0, 0, 0, 0, 0, 599, 0, 600])
    dos = audit_domain(own, "new").families["dos"]
    assert (dos.flows, dos.captures, dos.blocks) == (4, 2, 3)
    assert dos.duplicate_share == 0.5


def test_a_separating_feature_is_named_in_either_direction_not_rejected():
    own = frame("new", {"benign": [(5, 1), (6, 2)], "dos": [(0, 1), (1, 2)]})
    report = audit_domain(own, "new", clean("old"), **supplied("benign", "dos"))
    assert report.shortcut_auc["a"] == 1.0
    assert report.verdict == "admit-with-exclusions"
    assert "a" in report.excluded_features and "b" not in report.excluded_features


def test_the_probe_reads_benign_rows_only():
    attack = [(100, 100)] * 4
    own = frame("new", {"benign": [(11, 1), (12, 2), (13, 3), (14, 4)], "dos": attack})
    report = audit_domain(own, "new", clean("old"))
    assert report.domain_auc == {"a": 1.0, "b": 0.5}
    assert any("domain probe: a" in r for r in report.reasons)


def test_ties_take_midranks():
    values = np.array([1, 2, 2, 2, 3, np.nan], dtype=np.float64)
    positive = np.array([False, False, True, True, True, True])
    # pairs: (2 vs 1) = 1, (2 vs 2) = .5, twice; (3 vs 1), (3 vs 2) = 1
    assert admission._auc(values, positive) == pytest.approx(5 / 6)


def test_a_family_the_reference_lacks_is_excluded():
    own = frame("new", {"benign": PLAIN, "dos": PLAIN, "botnet": PLAIN})
    report = audit_domain(own, "new", clean("old"))
    assert report.excluded_families == ("botnet",)
    assert report.families["botnet"].in_reference is False


@pytest.mark.parametrize("families, said", [
    ({"dos": PLAIN}, "no benign"),
    ({"benign": PLAIN}, "no attack"),
    ({"benign": PLAIN, "botnet": PLAIN}, "shares no attack family"),
])
def test_rejections_say_why(families, said):
    report = audit_domain(frame("new", families), "new", clean("old"),
                          **supplied(*families))
    assert report.verdict == "reject"
    assert said in report.reasons[0]


def test_bad_inputs_are_named():
    with pytest.raises(ValueError, match="no rows"):
        audit_domain(clean(), "absent")
    with pytest.raises(ValueError, match="already holds"):
        audit_domain(clean(), "new", clean("new"))
