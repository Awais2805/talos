"""Run records and the results ledger: "No row, no claim".

A run is saved once, under a hash of what went into it, and its ledger rows are
written from that saved record. Neither is ever edited afterwards: a result that
can be quietly rewritten is not evidence.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from datetime import date
from pathlib import Path

from talos.common.provenance import content_sha, digest
from talos.model.frame import FlowFrame

RECORD_FILE = "record.json"
UNKNOWN = "unknown"
PROVISIONAL = "PROVISIONAL"
TRACKS = ("zero-shot", "local-benign")

#: The header of `experiments/xdg/ledger.md`. A ledger that differs is refused
#: rather than filled with cells under the wrong names.
COLUMNS = ("date", "commit", "protocol version", "data hash", "track",
           "train domains", "test domain", "family", "recall@1%", "recall@0.1%",
           "achieved FPR")

#: Keys of `record["metrics"]`: one `EvalResult.to_dict()` per operating point.
AT_1, AT_01 = "0.01", "0.001"

#: What flatters a number if left out, so a ledger row has to say it.
_FILED = ("labels", "feature_set", "cap_per_family", "capped",
          "placeholder_override", "keep_attempts", "domain_data_hashes",
          "domain_balance", "dataset_labels")

_REQUIRED = ("protocol", "experiment_sha", "data_hash", "feature_set_sha", "split",
             "train_domains", "test_domain", "seed", "track", "metrics")


class RunError(Exception):
    pass


def data_hash(frame: FlowFrame) -> str:
    """One hash of the rows a result came from, whatever order they arrived in.

    Each row is hashed whole, so a label moved from one flow to another changes
    the result, and the row hashes are sorted, so a shuffled read does not.
    Duplicate rows count as often as they appear. `capture` and `ts` are not
    features, but they decide the time blocks and so the splits and intervals.
    """
    X = frame.X.astype("<f4", order="C")
    rows = sorted(
        hashlib.sha256(
            json.dumps([str(u), str(d), str(c), float(t), str(f), float(w)]).encode()
            + x.tobytes()
        ).digest()
        for u, d, c, t, f, w, x in zip(frame.uid, frame.domain, frame.capture,
                                       frame.ts, frame.family, frame.weight, X))
    h = hashlib.sha256(json.dumps(list(frame.feature_names)).encode())
    h.update(b"".join(rows))
    return h.hexdigest()[:12]


def git_state(where: str | Path, *, ignore: tuple[str | Path, ...] = ()) -> tuple[str, bool]:
    """`(commit, dirty)` of the repository holding `where`.

    Anything git cannot answer is `("unknown", True)`: code that cannot be named
    cannot back a claim. Ledgers and the paths in `ignore` are a run's outputs,
    not its code, so writing one result does not dirty the next.
    """
    def git(*args: str) -> str:
        return subprocess.run(["git", "-C", str(where), *args], check=True,
                              capture_output=True, text=True).stdout.strip()

    try:
        top = Path(git("rev-parse", "--show-toplevel")).resolve()
        commit = git("rev-parse", "--short=12", "HEAD")
        skip = [":(top,exclude,glob)experiments/*/ledger.md"]
        for path in ignore:
            path = Path(path).resolve()
            if path != top and path.is_relative_to(top):
                skip.append(f":(top,exclude){path.relative_to(top).as_posix()}")
        changed = git("status", "--porcelain", "--untracked-files=all",
                      "--", ":(top)", *skip)
    except (OSError, subprocess.CalledProcessError):
        return UNKNOWN, True
    return commit, bool(changed)


def _protocol_state(path: str | Path) -> tuple[str, str]:
    """`(sha, version line)`. The protocol states its status in its title."""
    path = Path(path)
    if not path.is_file():
        raise RunError(f"protocol {path} is not a file")
    for line in path.read_text().splitlines():
        if line.strip():
            return content_sha(path), line.lstrip("#").strip()
    raise RunError(f"protocol {path} is empty, so it has no version line")


def _plain(value):
    """NumPy scalars and arrays as JSON; anything else is a mistake to report."""
    if hasattr(value, "tolist"):
        return value.tolist()
    raise TypeError(f"a run record cannot hold a {type(value).__name__}")


def _dump(value) -> str:
    return json.dumps(value, indent=2, sort_keys=True, default=_plain) + "\n"


def save_run(root: str | Path, model, record: dict) -> Path:
    """Write `root/<input hash>/` holding the model and `record.json`.

    `record` needs `protocol` (path to protocol.md), `experiment_sha`,
    `data_hash`, `feature_set_sha`, `split`, `train_domains`, `test_domain`,
    `seed`, `track` and `metrics`. Date, commit, dirty flag, model and protocol
    identity are stamped here, over anything the caller passed.

    Saving the same run again returns the existing directory untouched. The same
    inputs with any other content are refused.
    """
    missing = [k for k in _REQUIRED if k not in record]
    if missing:
        raise RunError(f"run record lacks {', '.join(missing)}")
    if record["track"] not in TRACKS:
        raise RunError(f"track {record['track']!r} is not one of {', '.join(TRACKS)}")

    root = Path(root)
    commit, dirty = git_state(Path(__file__).parent, ignore=(root,))
    protocol_sha, version = _protocol_state(record["protocol"])
    full = {**record,
            "protocol": str(record["protocol"]),
            "protocol_sha": protocol_sha, "protocol_version": version,
            "train_domains": sorted(record["train_domains"]),
            "date": date.today().isoformat(), "commit": commit, "dirty": dirty,
            "model": {"kind": model.kind, "params": model.params}}
    inputs = {k: full[k] for k in (
        "commit", "dirty", "protocol_sha", "experiment_sha", "data_hash",
        "feature_set_sha", "split", "train_domains", "test_domain", "seed",
        "track", "model")}
    inputs.update({k: full.get(k) for k in (
        "labels", "cap_per_family", "placeholder_override", "keep_attempts",
        "domain_balance", "dataset_labels")})
    full["run_id"] = digest(_dump(inputs).encode())
    path = root / full["run_id"]

    if path.exists():
        old = json.loads((path / RECORD_FILE).read_text())
        new = json.loads(_dump(full))
        # Text, not dicts: a NaN metric is never equal to itself.
        for side in (old, new):
            side.pop("date", None)
            side.pop("protocol", None)      # where it was read from; the sha is what counts
        if _dump(old) != _dump(new):
            differs = sorted(k for k in old.keys() | new.keys()
                             if _dump(old.get(k)) != _dump(new.get(k)))
            raise RunError(f"{path} already holds a different record for these "
                           f"inputs (differs in {', '.join(differs)}); runs are "
                           f"never overwritten")
        return path

    text = _dump(full)
    root.mkdir(parents=True, exist_ok=True)
    # Built aside and renamed, so a crash leaves no half run under a real id.
    staging = Path(tempfile.mkdtemp(prefix=".partial-", dir=root))
    try:
        model.save(staging)
        (staging / RECORD_FILE).write_text(text)
        os.rename(staging, path)
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    return path


def _cells(line: str) -> list[str]:
    return [c.strip() for c in line.strip().strip("|").split("|")]


def _ledger_rows(path: Path, text: str) -> list[list[str]]:
    """The existing rows, after checking the table is the one we can append to."""
    lines = text.rstrip().splitlines()
    heads = [i for i, line in enumerate(lines)
             if line.startswith("|") and _cells(line) == list(COLUMNS)]
    if len(heads) != 1:
        raise RunError(f"{path}: expected exactly one table headed "
                       f"| {' | '.join(COLUMNS)} |, found {len(heads)}")
    table = lines[heads[0] + 1:]
    if not table or _cells(table[0]) != ["---"] * len(COLUMNS):
        raise RunError(f"{path}: the header is not followed by its separator row")
    rows = []
    for line in table[1:]:
        if not line.startswith("|") or len(_cells(line)) != len(COLUMNS):
            raise RunError(f"{path}: {line!r} is not a ledger row; the table must "
                           f"be the last thing in the file")
        rows.append(_cells(line))
    return rows


def _identity(cells: list[str]) -> tuple[str, ...]:
    """What makes two rows the same claim: everything but the date and numbers."""
    return tuple(cells[1:8])


#: A cell for a number the run could not measure. Never a zero or a blank.
NOT_MEASURABLE = "not measurable"


def _recall(interval: dict) -> str:
    bounds = ("no interval" if interval["lo"] is None
              else f"{interval['lo']:.4f}, {interval['hi']:.4f}")
    return (f"{interval['value']:.4f} [{bounds}] n={interval['n']} "
            f"blocks={interval['blocks']}")


def _rate(evaluation: dict | None) -> str:
    fpr = None if evaluation is None else evaluation["achieved_fpr"]
    return NOT_MEASURABLE if fpr is None else f"{fpr:.4f}"


def admission_path(directory: str | Path, domain: str, rows_hash: str) -> Path:
    """Where the admission report for exactly these rows of `domain` lives."""
    return Path(directory) / f"{domain}_{rows_hash}.json"


def _require_admitted(record: dict, directory: str | Path | None) -> None:
    """Every train and test domain needs an audit of the very rows that were used.
    The audit's exclusions are not applied here; only its existence and verdict."""
    wanting = []
    for domain in sorted({*record["train_domains"], record["test_domain"]}):
        rows_hash = record["domain_data_hashes"].get(domain)
        found = None
        if directory is not None and rows_hash:
            path = admission_path(directory, domain, rows_hash)
            if path.is_file():
                found = json.loads(path.read_text())
        if not found or (found.get("domain"), found.get("data_hash")) != (domain, rows_hash):
            wanting.append(f"{domain} (no report for data {rows_hash})")
        elif found.get("verdict") not in ("admit", "admit-with-exclusions"):
            wanting.append(f"{domain} (verdict {found.get('verdict')})")
    if wanting:
        raise RunError(f"not admitted: {', '.join(wanting)}; run `talos admit` with "
                       f"the same labels, features, cap and attempts setting")


def _marks(record: dict) -> list[str]:
    cap = record["cap_per_family"]
    labels = record["labels"]
    if len(set(record["dataset_labels"].values())) > 1:
        labels = "MIXED " + " ".join(
            f"{d}={m}" for d, m in sorted(record["dataset_labels"].items()))
    marks = [f"labels {labels}", f"features {record['feature_set']}",
             "attempts KEPT" if record["keep_attempts"] else "attempts excluded",
             f"domain balance {record['domain_balance']}"]
    if record["capped"]:
        marks.append(f"CAPPED at {cap} per family")
    elif cap is not None:
        marks.append(f"cap {cap} dropped nothing")
    if record["placeholder_override"]:
        marks.append("PLACEHOLDER FEATURES")
    return marks


def append_ledger(path: str | Path, record: dict, *, provisional: bool = False,
                  admissions: str | Path | None = None) -> None:
    """Append one row per attack family in `record` to the ledger at `path`.

    `record` is the content of a saved `record.json`. The 0.1% evaluation may be
    None (too little calibration benign), and `achieved_fpr` may be None (the
    target's benign cannot be trusted); both are written as not measurable. The
    1% evaluation decides the pass mark, so without it there is no row.

    A dirty commit, a DRAFT
    protocol, or a domain without a matching report in `admissions` is refused
    unless `provisional`, which marks every row. Nothing is
    written unless every row can be.
    """
    path = Path(path)
    absent = [k for k in (*_REQUIRED, *_FILED, "run_id", "commit", "dirty", "date",
                          "protocol_sha", "protocol_version", "model") if k not in record]
    if absent:
        raise RunError(f"not a saved run record, it lacks {', '.join(absent)}; "
                       f"read {RECORD_FILE} from the directory save_run returned")

    dirty = record["dirty"] or record["commit"] == UNKNOWN
    if not provisional:
        if dirty:
            raise RunError(f"commit {record['commit']} is dirty or unknown, so the "
                           f"result cannot be reproduced; commit first, or pass "
                           f"provisional=True")
        if "DRAFT" in record["protocol_version"].upper():
            raise RunError(f"protocol {record['protocol_version']!r} is still a "
                           f"DRAFT; lock it first, or pass provisional=True")

    metrics = record["metrics"]
    if AT_1 not in metrics or AT_01 not in metrics:
        raise RunError(f"metrics must hold an evaluation under both {AT_1!r} and {AT_01!r}")
    high, low = metrics[AT_1], metrics[AT_01]
    if high is None:
        raise RunError(f"there is no evaluation at {AT_1!r}, which decides the "
                       f"pass mark, so there is nothing to claim")
    families = sorted(high["recall"])
    if not families or (low is not None and families != sorted(low["recall"])):
        raise RunError("both operating points must report the same, non-empty set "
                       "of families")
    if not provisional:
        _require_admitted(record, admissions)

    # The columns have none for model, seed or run, so the track cell carries
    # them: without it two models' rows are indistinguishable.
    track = (f"{record['track']}, {record['model']['kind']}, seed {record['seed']}, "
             f"run {record['run_id']}, " + ", ".join(_marks(record)))
    rows = [[
        f"{PROVISIONAL} {record['date']}" if provisional else record["date"],
        f"{record['commit']}-dirty" if dirty else record["commit"],
        f"{record['protocol_version']} {record['protocol_sha']}",
        record["data_hash"], track,
        ", ".join(record["train_domains"]), record["test_domain"], family,
        _recall(high["recall"][family]),
        NOT_MEASURABLE if low is None else _recall(low["recall"][family]),
        f"{_rate(high)} / {_rate(low)}",
    ] for family in families]
    rows = [[str(c) for c in row] for row in rows]
    for cell in (c for row in rows for c in row):
        if "|" in cell or "\n" in cell:
            raise RunError(f"{cell!r} would break the ledger table")

    text = path.read_text()
    seen = {_identity(r) for r in _ledger_rows(path, text)}
    for row in rows:
        if _identity(row) in seen:
            raise RunError(f"{path}: run {record['run_id']} family {row[7]} is "
                           f"already in the ledger")
    block = "".join(f"| {' | '.join(row)} |\n" for row in rows)
    # A blank line would end the markdown table, so trailing ones are not allowed.
    if text != text.rstrip() + "\n" and text != text.rstrip():
        raise RunError(f"{path}: remove the blank lines after the table; "
                       f"rows appended below them would not be part of it")
    with open(path, "a") as fh:
        fh.write(block if text.endswith("\n") else "\n" + block)
