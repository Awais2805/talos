"""Import Vigil training telemetry batches into the lake as source `telemetry`.

A batch directory comes from another machine, carried by hand, so nothing in it
is trusted: a batch is accepted whole or refused whole. Each contributor is its
own network and becomes its own dataset, `vigil-<contributor>`, with one
labelled table under method `vigil-responder`. Importing gives a dataset no role
in any experiment.

The records are pseudonymous, not anonymous: one contributor's rows are
linkable to each other. That is also what makes withdrawal possible.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import math
import os
import re
import shutil
import sys
import tempfile
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from talos.common import zones
from talos.common.config import Config, ConfigError
from talos.data.extraction import get_extractor
from talos.data.labelling.base import CORE_COLUMNS, MATCHED
from talos.data.labelling.space import OUT_OF_SPACE

SOURCE = "telemetry"
#: Its own method name, so these can never be taken for schedule labels.
METHOD = "vigil-responder"
SCHEMA = 1
#: `label_class` of a responder-malicious row. A responder says "attack" but not
#: which family, and guessing one would invent ground truth.
UNKNOWN_FAMILY = "malicious-unknown-family"

#: Caps on untrusted input, our choice. A record is about 350 bytes.
MAX_MANIFEST = 4096
MAX_WITHDRAWALS = 1 << 20
MAX_COMPRESSED = 64 << 20
MAX_DECOMPRESSED = 256 << 20
MAX_LINE = 1024
MAX_ROWS = 500_000
MAX_DURATION = 1e8
MAX_COUNT = 2**53

_HEX32 = re.compile(r"[0-9a-f]{32}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_BATCH_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
_KEYS = frozenset((
    "schema", "contributor", "row", "block", "duration", "orig_ip_bytes",
    "resp_ip_bytes", "total_pkts", "proto", "stratum", "sample_rate", "label",
    "label_source"))
_MANIFEST_KEYS = frozenset(("schema", "batch_id", "sha256", "rows", "created"))
_GZ, _WITHDRAWALS = ".jsonl.gz", "withdrawals.json"

#: Column -> type of the labelled table. `orig_pkts` carries the total and
#: `resp_pkts` is 0 because only the sum was sent; `conn-portable` reads only
#: the sum. `sample_rate` and `stratum` are for weighing what a sample can say,
#: never features.
_TYPES = {
    "uid": "VARCHAR", "ts": "DOUBLE", "capture": "VARCHAR", "dataset": "VARCHAR",
    "duration": "DOUBLE", "orig_ip_bytes": "BIGINT", "resp_ip_bytes": "BIGINT",
    "orig_pkts": "BIGINT", "resp_pkts": "BIGINT", "proto": "VARCHAR",
    "sample_rate": "DOUBLE", "stratum": "VARCHAR", "label_binary": "BOOLEAN",
    "label_class": "VARCHAR", "label_source": "VARCHAR", "label_method": "VARCHAR",
    "method_sha": "VARCHAR", "label_confidence": "DOUBLE", "label_weight": "DOUBLE",
    "label_quality": "VARCHAR", "labelled_at": "VARCHAR",
}
assert set(CORE_COLUMNS) <= set(_TYPES)

#: record label -> (label_binary, label_class, label_source, label_quality)
_LABELS = {
    "benign": (False, "benign", MATCHED, "certain"),
    "malicious": (True, UNKNOWN_FAMILY, MATCHED, OUT_OF_SPACE),
    "unlabelled": (None, None, None, "uncertain"),
}
_METHOD_SHA = hashlib.sha256(
    f"{METHOD}|{SCHEMA}|{sorted(_LABELS.items())}".encode()).hexdigest()[:12]

LIMITS = (
    "responder-benign rows are mostly alerted flows that a person cleared, so "
    "they are NOT a representative benign sample: a false positive rate from "
    "them alone would be biased",
    "responder-malicious rows have no attack family: they are kept and counted "
    "as out-of-space, so no recall can be measured or trained from an import, "
    "and an imported dataset on its own cannot pass admission",
    "unlabelled rows are uncertain, never benign",
    "imported datasets have no role: nothing trains on them until an experiment "
    "gives them one and they pass admission",
    "rows are pseudonymous, not anonymous: one contributor's rows are linkable",
    "a withdrawal deletes the labelled tables this importer wrote; it cannot "
    "undo models, runs or reports already made from them, nor delete the batch "
    "files themselves",
)


class TelemetryError(Exception):
    pass


class BatchRefused(TelemetryError):
    pass


@dataclass
class ImportReport:
    #: batch id -> rows in it.
    imported: dict[str, int] = field(default_factory=dict)
    #: batch name -> why nothing of it was taken.
    refused: dict[str, str] = field(default_factory=dict)
    #: Every contributor withdrawn so far, this directory's and earlier ones.
    withdrawn: list[str] = field(default_factory=list)
    #: Contributors whose data was on disk and was deleted by this run.
    deleted: list[str] = field(default_factory=list)
    #: dataset -> label -> rows newly written.
    added: dict[str, dict[str, int]] = field(default_factory=dict)
    duplicates: int = 0
    withdrawn_rows: int = 0
    feature_space: str = ""
    limits: tuple[str, ...] = LIMITS

    def summary(self) -> str:
        lines = [f"telemetry     {len(self.imported)} batch(es) imported, "
                 f"{len(self.refused)} refused, label method {METHOD}"]
        lines += [f"  REFUSED {name}: {why}" for name, why in sorted(self.refused.items())]
        for dataset, labels in sorted(self.added.items()):
            lines.append(f"  {dataset}: " + ", ".join(
                f"{label} {n:,}" for label, n in sorted(labels.items())))
        lines.append(f"skipped       {self.duplicates:,} duplicate rows, "
                     f"{self.withdrawn_rows:,} rows of withdrawn contributors")
        lines.append(f"withdrawn     {len(self.withdrawn)} contributor(s), data "
                     f"deleted now for {len(self.deleted)}")
        lines += [f"note          {limit}" for limit in self.limits]
        return "\n".join(lines)


# ----------------------------------------------------------- untrusted input

def _no_repeats(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("a key is repeated")
    return out


def _no_constants(name):
    raise ValueError(f"{name} is not JSON")


def _json(data: bytes):
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_no_repeats,
                          parse_constant=_no_constants)
    except (ValueError, RecursionError) as exc:
        raise BatchRefused(f"not valid JSON: {exc}") from None


def _read(path: Path, cap: int) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise BatchRefused(f"{path.name} is missing or is not a regular file")
    with path.open("rb") as fh:
        data = fh.read(cap + 1)
    if len(data) > cap:
        raise BatchRefused(f"{path.name} is over {cap:,} bytes")
    return data


def _object(value, keys: frozenset[str]) -> dict:
    if not isinstance(value, dict):
        raise BatchRefused("not a JSON object")
    if set(value) != keys:
        extra, lacking = sorted(set(value) - keys), sorted(keys - set(value))
        raise BatchRefused(f"wrong keys: extra {extra[:5]}, missing {lacking}")
    if type(value["schema"]) is not int or value["schema"] != SCHEMA:
        raise BatchRefused(f"schema is not {SCHEMA}")
    return value


def _is_int(value, lo: int, hi: int) -> bool:
    return type(value) is int and lo <= value <= hi


def _is_number(value, lo: float, hi: float) -> bool:
    return type(value) in (int, float) and lo <= value <= hi and math.isfinite(value)


def _matches(value, pattern: re.Pattern) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _record(value) -> dict:
    """One flow record, or a refusal naming the field. Values are never echoed:
    a bad file may hold exactly the things that must not be copied around."""
    r = _object(value, _KEYS)
    checks = {
        "contributor": _matches(r["contributor"], _HEX32),
        "row": _matches(r["row"], _HEX32),
        "block": _is_int(r["block"], 1, 2**33) and r["block"] % 600 == 0,
        "duration": _is_number(r["duration"], 0, MAX_DURATION),
        "orig_ip_bytes": _is_int(r["orig_ip_bytes"], 0, MAX_COUNT),
        "resp_ip_bytes": _is_int(r["resp_ip_bytes"], 0, MAX_COUNT),
        "total_pkts": _is_int(r["total_pkts"], 0, MAX_COUNT),
        "proto": r["proto"] in ("tcp", "udp", "icmp", "other"),
        "stratum": r["stratum"] in ("alert", "ordinary"),
        "sample_rate": _is_number(r["sample_rate"], 0, 1) and r["sample_rate"] > 0,
        "label": r["label"] in ("malicious", "benign", "unlabelled"),
        "label_source": r["label_source"] in ("responder", "none"),
    }
    bad = [name for name, ok in checks.items() if not ok]
    if bad:
        raise BatchRefused(f"bad value for {', '.join(bad)}")
    if (r["label"] == "unlabelled") != (r["label_source"] == "none"):
        raise BatchRefused("label and label_source disagree")
    return r


def read_batch(directory: Path, batch_id: str) -> list[dict]:
    """Every record of one batch, verified, or `BatchRefused`."""
    if not _BATCH_ID.fullmatch(batch_id):
        raise BatchRefused("batch id does not match [A-Za-z0-9_-]{1,64}")
    manifest = _object(_json(_read(directory / f"{batch_id}.json", MAX_MANIFEST)),
                       _MANIFEST_KEYS)
    if manifest["batch_id"] != batch_id:
        raise BatchRefused("batch_id in the manifest is not the file's name")
    if not _matches(manifest["sha256"], _HEX64):
        raise BatchRefused("sha256 is not 64 hex characters")
    if not _is_int(manifest["rows"], 0, MAX_ROWS):
        raise BatchRefused(f"rows is not an integer from 0 to {MAX_ROWS:,}")
    created = manifest["created"]
    if not (_is_number(created, 0, 2**33)
            or (isinstance(created, str) and len(created) <= 40)):
        raise BatchRefused("created is not a time")
    data = _read(directory / f"{batch_id}{_GZ}", MAX_COMPRESSED)
    if hashlib.sha256(data).hexdigest() != manifest["sha256"]:
        raise BatchRefused("sha256 does not match the file")

    records, size = [], 0
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as fh:
            while line := fh.readline(MAX_LINE + 1):
                size += len(line)
                if len(line) > MAX_LINE:
                    raise BatchRefused(f"a line is over {MAX_LINE} bytes")
                if size > MAX_DECOMPRESSED:
                    raise BatchRefused(f"decompresses past {MAX_DECOMPRESSED:,} bytes")
                if len(records) >= manifest["rows"]:
                    raise BatchRefused("more rows than the manifest says")
                try:
                    records.append(_record(_json(line)))
                except BatchRefused as exc:
                    raise BatchRefused(f"line {len(records) + 1}: {exc}") from None
    except (OSError, EOFError, zlib.error) as exc:
        raise BatchRefused(f"not a readable gzip file: {exc}") from None
    if len(records) != manifest["rows"]:
        raise BatchRefused(f"{len(records)} rows, the manifest says {manifest['rows']}")
    return records


def _contributors(value) -> set[str]:
    found = value["contributors"]
    if not isinstance(found, list) or not all(_matches(c, _HEX32) for c in found):
        raise BatchRefused("contributors must be a list of 32 hex character ids")
    return set(found)


def _withdrawals(path: Path) -> set[str]:
    """Unreadable withdrawals stop the whole import: without them nothing says
    whose rows may still be taken."""
    if not path.exists() and not path.is_symlink():
        return set()
    try:
        return _contributors(_object(_json(_read(path, MAX_WITHDRAWALS)),
                                     frozenset(("schema", "contributors"))))
    except BatchRefused as exc:
        raise TelemetryError(f"{path}: {exc}; nothing was imported") from None


# -------------------------------------------------------------------- the lake

def _remember(lake, new: set[str]) -> set[str]:
    """Add to the lake's permanent withdrawn list, before anything is deleted,
    so an interrupted run still cannot bring a contributor back."""
    path = Path(zones.join(lake.root, "sources", SOURCE, _WITHDRAWALS))
    known = _withdrawals(path)
    if new - known:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(
            {"schema": SCHEMA, "contributors": sorted(known | new)}))
        os.replace(tmp, path)
    return known | new


def _delete(lake, contributor: str) -> bool:
    """Every directory of this contributor under the telemetry labelled zone,
    whatever feature space or method it was written under."""
    base = Path(zones.join(
        lake.root, zones.fill(lake.templates["labelled"], source=SOURCE)))
    found = [p for p in base.rglob(f"vigil-{contributor}") if p.is_dir()]
    for path in found:
        shutil.rmtree(path)
    return bool(found)


def _row(record: dict, dataset: str, labelled_at: str) -> dict:
    binary, family, source, quality = _LABELS[record["label"]]
    return {
        "uid": record["row"], "ts": record["block"],
        # One capture per contributor: a time block split over two batches must
        # stay one block, or it could fall on both sides of a split.
        "capture": "vigil-telemetry", "dataset": dataset,
        "duration": record["duration"], "orig_ip_bytes": record["orig_ip_bytes"],
        "resp_ip_bytes": record["resp_ip_bytes"], "orig_pkts": record["total_pkts"],
        "resp_pkts": 0, "proto": record["proto"],
        "sample_rate": record["sample_rate"], "stratum": record["stratum"],
        "label_binary": binary, "label_class": family, "label_source": source,
        "label_method": METHOD, "method_sha": _METHOD_SHA, "label_confidence": None,
        "label_weight": None, "label_quality": quality, "labelled_at": labelled_at,
    }


def _quote(value) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def _write(lake, uri: str, records: list[dict], dataset: str,
           report: ImportReport) -> None:
    """Merge new records into one contributor's table; a known row id is skipped."""
    duck = lake.duck
    path = Path(uri)
    old = path.exists()
    seen = ({r[0] for r in duck.sql(f"SELECT uid FROM read_parquet({_quote(path)})")}
            if old else set())
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    fresh, labels = [], {}
    for record in records:
        if record["row"] in seen:
            report.duplicates += 1
            continue
        seen.add(record["row"])
        fresh.append(_row(record, dataset, now))
        labels[record["label"]] = labels.get(record["label"], 0) + 1
    if not fresh:
        return

    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        lines = Path(tmp) / "new.jsonl"
        with lines.open("w") as fh:
            for row in fresh:
                fh.write(json.dumps(row) + "\n")
        columns = ", ".join(f"{_quote(k)}: {_quote(t)}" for k, t in _TYPES.items())
        query = (f"SELECT * FROM read_json({_quote(lines)}, "
                 f"format = 'newline_delimited', columns = {{{columns}}})")
        if old:
            query = f"SELECT * FROM read_parquet({_quote(path)}) UNION ALL BY NAME {query}"
        out = Path(tmp) / "conn.parquet"
        duck.sql(f"COPY ({query}) TO {_quote(out)} (FORMAT parquet)")
        os.replace(out, path)
    report.added[dataset] = labels


def import_batches(cfg: Config, directory: str | Path) -> ImportReport:
    """Apply withdrawals, then import every batch in `directory` that verifies."""
    directory = Path(directory)
    if not directory.is_dir():
        raise TelemetryError(f"{directory} is not a directory")
    if cfg.is_remote:
        raise TelemetryError("telemetry import needs a local lake: a withdrawal "
                             "has to delete, which is not supported for an object store")
    lake = cfg.lake()
    feature_space = get_extractor(
        cfg.extractor, **cfg.doc.get(cfg.extractor, {})).feature_space
    report = ImportReport(feature_space=feature_space)

    withdrawn = _remember(lake, _withdrawals(directory / _WITHDRAWALS))
    report.withdrawn = sorted(withdrawn)
    report.deleted = [c for c in report.withdrawn if _delete(lake, c)]

    names = {p.name for p in directory.iterdir()} - {_WITHDRAWALS}
    batches = sorted({n[:-len(suffix)] for n in names for suffix in (_GZ, ".json")
                      if n.endswith(suffix)})
    by_contributor: dict[str, list[dict]] = {}
    for batch_id in batches:
        try:
            records = read_batch(directory, batch_id)
        except BatchRefused as exc:
            report.refused[batch_id] = str(exc)
            continue
        report.imported[batch_id] = len(records)
        for record in records:
            if record["contributor"] in withdrawn:
                report.withdrawn_rows += 1
                continue
            by_contributor.setdefault(record["contributor"], []).append(record)

    for contributor, records in sorted(by_contributor.items()):
        dataset = f"vigil-{contributor}"
        uri = lake.uri("labelled", dataset=dataset, source=SOURCE, method=METHOD,
                       feature_space=feature_space, rel="conn.parquet")
        _write(lake, uri, records, dataset, report)
    return report


def main(argv: list[str] | None = None, config_path=None) -> int:
    """`talos telemetry import --from DIR`. 1 when any batch was refused."""
    root = argparse.ArgumentParser(prog="talos telemetry")
    p = root.add_subparsers(dest="action", required=True).add_parser(
        "import", help="apply withdrawals, then import the batches")
    p.add_argument("--from", dest="directory", required=True, metavar="DIR",
                   help="directory of batches written by Vigil")
    a = root.parse_args(argv)
    try:
        report = import_batches(Config.load(config_path), a.directory)
    except (TelemetryError, ConfigError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(report.summary())
    return 1 if report.refused else 0


if __name__ == "__main__":
    sys.exit(main())
