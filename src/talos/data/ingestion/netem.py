"""Put emulator runs into the lake: each pcap together with its schedule.

Many runs make one dataset, one capture per run. A pcap without its schedule is
refused, because nothing could say which of its flows were attacks, and so is a
schedule whose windows fall outside the pcap. Extraction and conversion are the
ordinary stages afterwards.
"""

from __future__ import annotations

import argparse
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path

from talos.common.config import Config, ConfigError
from talos.common.provenance import content_sha
from talos.data.extraction import get_extractor
from talos.data.ingestion.ingest import IngestionError, IngestionService
from talos.data.labelling.base import LabellingError
from talos.data.labelling.netem import SOURCE, read_schedules
from talos.data.labelling.netem.coverage import coverage, render
from talos.data.labelling.netem.schedule import (
    CAPTURE, TOLERANCE, Schedule, parse_schedule, schedule_name,
)
from talos.data.labelling.taxonomy import TaxonomyError, TaxonomyMapper

#: Classic pcap magic -> (byte order, sub-second units). tcpdump writes these.
_MAGIC = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
          b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9)}


def pcap_span(path: Path) -> tuple[float, float]:
    """First and last packet time, read from the record headers alone."""
    with path.open("rb") as fh:
        magic = fh.read(24)[:4]
        if magic not in _MAGIC:
            raise IngestionError(f"{path.name} is not a classic pcap")
        order, units = _MAGIC[magic]
        first = last = None
        while len(header := fh.read(16)) == 16:
            seconds, fraction, length, _ = struct.unpack(order + "IIII", header)
            last = seconds + fraction / units
            first = last if first is None else min(first, last)
            fh.seek(length, 1)
    if first is None:
        raise IngestionError(f"{path.name} holds no packets")
    return first, last


def check_run(pcap: Path) -> tuple[str, Schedule, Path]:
    """(run, schedule, its path), or a refusal naming the reason."""
    match = CAPTURE.fullmatch(pcap.stem)
    if not match:
        raise IngestionError(f"{pcap.name} is not named run_<YYYYmmdd_HHMMSS>.pcap")
    run = match[1]
    path = pcap.with_name(schedule_name(run))
    if not path.is_file():
        raise IngestionError(f"{pcap.name} has no {path.name} beside it")
    schedule = parse_schedule(path.read_text(), run)
    taxonomy = TaxonomyMapper("netem")
    for attack in schedule.attacks:
        taxonomy.canonical(attack.family)           # unknown families are refused
    first, last = pcap_span(pcap)
    start, end = schedule.span
    if start < first - TOLERANCE or end > last + TOLERANCE:
        raise IngestionError(
            f"{path.name} has windows from {start:.0f} to {end:.0f}, outside "
            f"{pcap.name} which covers {first:.0f} to {last:.0f}")
    return run, schedule, path


@dataclass
class ImportReport:
    dataset: str
    imported: list[str] = field(default_factory=list)
    present: list[str] = field(default_factory=list)
    refused: dict[str, str] = field(default_factory=dict)
    #: Schedules with no pcap beside them: nothing to import.
    lone_schedules: list[str] = field(default_factory=list)

    def summary(self) -> str:
        lines = [f"{self.dataset}: {len(self.imported)} run(s) imported, "
                 f"{len(self.present)} already present, {len(self.refused)} refused"]
        lines += [f"  REFUSED {n}: {w}" for n, w in sorted(self.refused.items())]
        lines += [f"  ignored {n}: no pcap" for n in self.lone_schedules]
        return "\n".join(lines)


def import_runs(cfg: Config, directory: str | Path, dataset: str) -> ImportReport:
    """Every `run_*.pcap` in `directory` with its schedule, into `dataset`."""
    if cfg.source_of(dataset) != SOURCE:
        # Every later stage finds the dataset through this declaration.
        raise IngestionError(
            f"declare {dataset!r} in config.yml first:\n"
            f"  datasets:\n    {dataset}:\n      source: {SOURCE}")
    directory = Path(directory)
    pcaps = sorted(directory.glob("run_*.pcap"))
    if not pcaps:
        raise IngestionError(f"no run_*.pcap in {directory}")
    service = IngestionService(cfg)
    lake = service.lake
    report = ImportReport(dataset)
    report.lone_schedules = sorted(
        p.name for p in directory.glob("schedule_*.json")
        if not (directory / f"run_{p.stem[len('schedule_'):]}.pcap").exists())

    raw = lake.uri("raw", dataset=dataset, source=SOURCE)
    spans = {run: s.span for run, (s, _) in read_schedules(lake, dataset).items()}
    known = {c["file"]: c for c in
             service.read_manifest(dataset, SOURCE).get("captures", [])}
    fresh: list[tuple[Path, Path]] = []
    for pcap in pcaps:
        try:
            run, schedule, path = check_run(pcap)
            prior = known.get(pcap.name)
            if prior and prior.get("sha256_12") != content_sha(pcap):
                raise IngestionError("already in the lake with different contents")
            if run in spans:
                if lake.read_text(f"{raw}/{path.name}") != path.read_text():
                    raise IngestionError(f"{path.name} differs from the one in the lake")
                report.present.append(run)
                continue
            # Two runs on one clock must not overlap: a window of one would
            # claim flows of the other.
            start, end = schedule.span
            clash = [r for r, (s, e) in spans.items() if start <= e and s <= end]
            if clash:
                raise IngestionError(f"overlaps run {clash[0]} in time")
        except (IngestionError, LabellingError, TaxonomyError, OSError,
                UnicodeError) as exc:
            report.refused[pcap.name] = str(exc)
            continue
        spans[run] = schedule.span
        fresh.append((pcap, path))
        report.imported.append(run)

    if fresh:
        service.ingest(dataset, [pcap for pcap, _ in fresh], source=SOURCE, seal=False)
        for _, path in fresh:
            lake.put(path, f"{raw}/{path.name}")
        lake.seal(raw)
    return report


def main(argv: list[str] | None = None, config_path=None) -> int:
    """`talos netem import|coverage`."""
    p = argparse.ArgumentParser(prog="talos netem")
    sub = p.add_subparsers(dest="command", required=True)
    q = sub.add_parser("import", help="copy runs and their schedules into the lake")
    q.add_argument("--from", dest="directory", required=True, metavar="DIR",
                   help="the emulator's capture/ directory")
    q.add_argument("--dataset", required=True)
    q = sub.add_parser("coverage", help="time blocks per family, and what is short")
    q.add_argument("--dataset", required=True)
    q.add_argument("--feature-space", default=None)
    a = p.parse_args(argv)

    try:
        cfg = Config.load(config_path)
        if a.command == "import":
            report = import_runs(cfg, a.directory, a.dataset)
            print(report.summary())
            return 1 if report.refused else 0
        feature_space = a.feature_space or get_extractor(
            cfg.extractor, **cfg.doc.get(cfg.extractor, {})).feature_space
        lake = cfg.lake()
        uri = lake.uri("labelled", dataset=a.dataset, source=SOURCE, method=SOURCE,
                       feature_space=feature_space, rel="conn.parquet")
        if not lake.exists(uri):
            raise LabellingError(f"no labelled table at {uri}; run `talos label "
                                 f"--dataset {a.dataset} --method netem`")
        print(render(*coverage(lake.duck, uri)))
    except (IngestionError, LabellingError, ConfigError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
