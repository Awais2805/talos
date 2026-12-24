"""Importing Vigil training telemetry, on synthetic batches."""

from __future__ import annotations

import gzip
import hashlib
import json

import pytest

from talos.common.config import Config
from talos.data.canonical.admission import REJECT, audit_domain
from talos.data.canonical.build import build_canonical, to_frame
from talos.data.feature.featureset import FeatureSetLoader
from talos.data.ingestion import telemetry
from talos.experiment.guard import RoleError, require_trainable
from talos.experiment.spec import ExperimentSpec

A, B = "a" * 32, "b" * 32
FEATURES = FeatureSetLoader().load("conn-portable")


def rec(n, contributor=A, **over):
    base = dict(schema=1, contributor=contributor, row=f"{n:032x}", block=1_800_000,
                duration=1.5, orig_ip_bytes=90, resp_ip_bytes=100, total_pkts=7,
                proto="tcp", stratum="alert", sample_rate=1.0, label="benign",
                label_source="responder")
    return {**base, **over}


def batch(directory, name, records, **manifest):
    directory.mkdir(exist_ok=True)
    text = "".join((r if isinstance(r, str) else json.dumps(r)) + "\n" for r in records)
    data = gzip.compress(text.encode())
    (directory / f"{name}.jsonl.gz").write_bytes(data)
    (directory / f"{name}.json").write_text(json.dumps(
        {"schema": 1, "batch_id": name, "sha256": hashlib.sha256(data).hexdigest(),
         "rows": len(records), "created": 1_800_000, **manifest}))
    return directory


def withdraw(directory, *contributors):
    directory.mkdir(exist_ok=True)
    (directory / "withdrawals.json").write_text(
        json.dumps({"schema": 1, "contributors": list(contributors)}))


@pytest.fixture
def cfg(tmp_path):
    return Config({"lake": {"root": str(tmp_path / "lake")}})


def tables(tmp_path):
    return sorted((tmp_path / "lake").rglob("conn.parquet"))


def test_import_labels_honestly_and_is_read_by_the_canonical_build(tmp_path, cfg):
    src = batch(tmp_path / "in", "b1", [
        rec(1), rec(2, label="malicious"),
        rec(3, label="unlabelled", label_source="none", proto="other",
            stratum="ordinary", sample_rate=0.01),
        rec(4, contributor=B)])
    report = telemetry.import_batches(cfg, src)
    assert report.imported == {"b1": 4} and not report.refused
    assert report.added[f"vigil-{A}"] == {"benign": 1, "malicious": 1, "unlabelled": 1}
    assert "NOT a representative benign sample" in report.summary()
    assert cfg.source_of(f"vigil-{A}") == "telemetry" and not cfg.datasets
    assert cfg.source_of("vigil-other") == "datasets"

    uri = cfg.lake().uri("labelled", dataset=f"vigil-{A}", source="telemetry",
                         method=telemetry.METHOD, rel="conn.parquet",
                         feature_space=report.feature_space)
    assert uri == str(tables(tmp_path)[0])
    duck = cfg.lake().duck
    assert duck.sql(f"SELECT orig_pkts, resp_pkts, sample_rate, stratum FROM "
                    f"read_parquet('{uri}') ORDER BY uid")[2] == (7, 0, 0.01, "ordinary")

    relation, built = build_canonical(duck, [uri], FEATURES,
                                      label_method=telemetry.METHOD)
    assert built.kept == {f"vigil-{A}": {"benign": 1}}
    assert built.excluded == {f"vigil-{A}": {"out-of-space": 1, "uncertain": 1}}
    frame = to_frame(duck, relation, FEATURES)
    assert not {"sample_rate", "stratum", "contributor"} & set(frame.feature_names)

    # No role, and on its own it cannot be admitted: there is no usable attack.
    spec = ExperimentSpec(name="x", lake=None, extractor="zeek", labels="schedule",
                          datasets={}, sha="0")
    with pytest.raises(RoleError, match="unassigned"):
        require_trainable(spec, [f"vigil-{A}"])
    assert audit_domain(frame, f"vigil-{A}").verdict == REJECT


def test_reimport_is_idempotent_and_duplicates_are_counted(tmp_path, cfg):
    src = batch(tmp_path / "in", "b1", [rec(1), rec(1), rec(2)])
    assert telemetry.import_batches(cfg, src).duplicates == 1
    before = tables(tmp_path)[0].read_bytes()
    again = telemetry.import_batches(cfg, src)
    assert again.duplicates == 3 and not again.added
    assert tables(tmp_path)[0].read_bytes() == before
    batch(src, "b2", [rec(2), rec(3)])
    third = telemetry.import_batches(cfg, src)
    assert third.added == {f"vigil-{A}": {"benign": 1}}
    assert cfg.lake().duck.one(
        f"SELECT count(*) FROM read_parquet('{tables(tmp_path)[0]}')") == (3,)


def test_withdrawal_deletes_and_persists(tmp_path, cfg):
    first = batch(tmp_path / "in", "b1", [rec(1), rec(2, contributor=B)])
    telemetry.import_batches(cfg, first)
    assert len(tables(tmp_path)) == 2
    second = tmp_path / "next"
    withdraw(second, A)
    batch(second, "b2", [rec(3)])
    report = telemetry.import_batches(cfg, second)
    assert report.deleted == [A] and report.withdrawn_rows == 1
    assert [B in str(p) for p in tables(tmp_path)] == [True]
    later = telemetry.import_batches(cfg, batch(tmp_path / "later", "b3", [rec(4)]))
    assert later.withdrawn == [A] and later.withdrawn_rows == 1
    assert len(tables(tmp_path)) == 1


def test_bad_withdrawals_stop_everything(tmp_path, cfg):
    src = batch(tmp_path / "in", "b1", [rec(1)])
    withdraw(src, "../../etc")
    with pytest.raises(telemetry.TelemetryError, match="nothing was imported"):
        telemetry.import_batches(cfg, src)
    assert not tables(tmp_path)


@pytest.mark.parametrize("bad, why", [
    (rec(2, src_ip="10.0.0.1"), "wrong keys"),
    ({k: v for k, v in rec(2).items() if k != "proto"}, "wrong keys"),
    (rec(2, schema=2), "schema"),
    (rec(2, contributor="../x"), "contributor"),
    (rec(2, row="A" * 32), "row"),
    (rec(2, block=1_800_001), "block"),
    (rec(2, duration=-1), "duration"),
    (rec(2, total_pkts=1.0), "total_pkts"),
    (rec(2, orig_ip_bytes=True), "orig_ip_bytes"),
    (rec(2, sample_rate=0), "sample_rate"),
    (rec(2, proto="gre"), "proto"),
    (rec(2, label_source="none"), "disagree"),
    (json.dumps(rec(2)).replace("1.5", "NaN"), "not valid JSON"),
    (json.dumps(rec(2))[:-1] + ', "row": "x"}', "repeated"),
    ("x" * 2000, "over 1024 bytes"),
])
def test_one_bad_line_refuses_the_whole_batch(tmp_path, cfg, bad, why):
    src = batch(tmp_path / "in", "bad-batch", [rec(1), bad])
    report = telemetry.import_batches(cfg, src)
    assert why in report.refused["bad-batch"] and not report.imported
    assert not tables(tmp_path)


@pytest.mark.parametrize("manifest, why", [
    (dict(sha256="0" * 64), "sha256"),
    (dict(rows=2), "manifest says"),
    (dict(rows=0), "more rows"),
    (dict(schema=True), "schema"),
    (dict(batch_id="../b"), "batch_id"),
    (dict(extra=1), "wrong keys"),
])
def test_a_bad_manifest_refuses_the_batch(tmp_path, cfg, manifest, why):
    src = batch(tmp_path / "in", "b1", [rec(1)], **manifest)
    batch(src, "good", [rec(2)])
    report = telemetry.import_batches(cfg, src)
    assert why in report.refused["b1"] and report.imported == {"good": 1}


def test_names_and_sizes_are_checked(tmp_path, cfg, monkeypatch):
    src = batch(tmp_path / "in", "bad name", [rec(1)])
    (src / "orphan.jsonl.gz").write_bytes(b"")
    batch(src, "big", [rec(2), rec(3)])
    monkeypatch.setattr(telemetry, "MAX_DECOMPRESSED", 400)
    refused = telemetry.import_batches(cfg, src).refused
    assert "batch id" in refused["bad name"] and "missing" in refused["orphan"]
    assert "decompresses past" in refused["big"]


def test_main_exit_codes(tmp_path, capsys):
    config = tmp_path / "config.yml"
    config.write_text(f"lake:\n  root: {tmp_path / 'lake'}\n")
    text = config.read_text()
    src = batch(tmp_path / "in", "b1", [rec(1)])
    assert telemetry.main(["import", "--from", str(src)], config) == 0
    batch(src, "b2", [rec(2)], rows=9)
    assert telemetry.main(["import", "--from", str(src)], config) == 1
    assert "REFUSED b2" in capsys.readouterr().out
    assert telemetry.main(["import", "--from", str(tmp_path / "none")], config) == 2
    assert config.read_text() == text


def test_the_documented_command_works(tmp_path):
    from talos import cli

    config = tmp_path / "config.yml"
    config.write_text(f"lake:\n  root: {tmp_path / 'lake'}\n")
    src = batch(tmp_path / "in", "b1", [rec(1)])
    assert cli.main(["--config", str(config), "telemetry", "import", "--from", str(src)]) == 0
    assert list((tmp_path / "lake").rglob("vigil-*/conn.parquet"))
